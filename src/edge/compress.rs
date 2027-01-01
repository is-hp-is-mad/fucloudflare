//! Edge response compression (brotli / zstd / gzip), negotiated per client.

use super::{collect_limited, full, Body};
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{Response, StatusCode};
use std::io::Write;

const MIN_SIZE: u64 = 1024;
const MAX_SIZE: u64 = 8 * 1024 * 1024;

const COMPRESSIBLE: &[&str] = &[
    "application/json",
    "application/javascript",
    "application/x-javascript",
    "application/xml",
    "application/xhtml+xml",
    "application/rss+xml",
    "application/atom+xml",
    "application/manifest+json",
    "application/ld+json",
    "application/wasm",
    "application/x-www-form-urlencoded",
    "image/svg+xml",
    "image/x-icon",
    "font/ttf",
    "font/otf",
];

/// zstd level for answers compressed on the way out: fast, close to
/// brotli 4 in size. Kept low so a burst of large answers does not eat
/// the CPU; at this level and with bodies capped at [`MAX_SIZE`] the window
/// stays far below the 8 MiB browsers accept (RFC 9659).
const ZSTD_LEVEL: i32 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Encoding {
    Brotli,
    Zstd,
    Gzip,
}

impl Encoding {
    /// The `Content-Encoding` token.
    pub fn name(self) -> &'static str {
        match self {
            Encoding::Brotli => "br",
            Encoding::Zstd => "zstd",
            Encoding::Gzip => "gzip",
        }
    }
}

/// Whether `accept_encoding` names the coding `name` with a non-zero
/// q-value (`q=0` means "not acceptable"). The cache keys answers by the
/// same test, so what one visitor got is only served to another that
/// accepts it too.
pub fn accepts(accept_encoding: &str, name: &str) -> bool {
    accept_encoding.split(',').any(|item| {
        let mut parts = item.split(';');
        let coding = parts.next().unwrap_or("").trim();
        let q = parts.find_map(|p| p.trim().strip_prefix("q=")).and_then(|q| q.trim().parse::<f32>().ok());
        coding.eq_ignore_ascii_case(name) && q != Some(0.0)
    })
}

/// Best encoding the client accepts. The order is fixed, whatever the
/// q-values above zero say: brotli first (as before zstd was added, so
/// browsers that take both keep getting what they got), then zstd, then
/// gzip.
pub fn negotiate(accept_encoding: &str) -> Option<Encoding> {
    [Encoding::Brotli, Encoding::Zstd, Encoding::Gzip].into_iter().find(|e| accepts(accept_encoding, e.name()))
}

/// What a coding of `Content-Encoding` stands for, up to `limit` bytes of it
/// (of a body cut short, what there is). `None`: no coding known here, or not
/// a byte of it can be read.
pub fn decode_start(coding: &str, data: &[u8], limit: usize) -> Option<Vec<u8>> {
    use std::io::Read;
    fn start(from: impl Read, limit: usize) -> Vec<u8> {
        let mut out = Vec::new();
        // (a broken or cut body: what came before the break)
        let _ = from.take(limit as u64).read_to_end(&mut out);
        out
    }
    let out = match coding.to_ascii_lowercase().as_str() {
        "gzip" | "x-gzip" => start(flate2::read::MultiGzDecoder::new(data), limit),
        // (zlib by the standard, bare deflate by some senders)
        "deflate" => match start(flate2::read::ZlibDecoder::new(data), limit) {
            out if out.is_empty() => start(flate2::read::DeflateDecoder::new(data), limit),
            out => out,
        },
        "br" => start(brotli::Decompressor::new(data, 4096), limit),
        "zstd" => {
            let mut decoder = zstd::stream::read::Decoder::new(data).ok()?;
            decoder.window_log_max(23).ok()?;
            start(decoder, limit)
        }
        _ => return None,
    };
    (!out.is_empty()).then_some(out)
}

pub fn encode(encoding: Encoding, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 3 + 64);
    match encoding {
        Encoding::Brotli => {
            let mut w = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
            let _ = w.write_all(data);
            drop(w);
        }
        // a failure leaves the output empty, which `apply` takes as "send it as it is"
        Encoding::Zstd => out = zstd::bulk::compress(data, ZSTD_LEVEL).unwrap_or_default(),
        Encoding::Gzip => {
            let mut w = flate2::write::GzEncoder::new(&mut out, flate2::Compression::new(5));
            let _ = w.write_all(data);
            let _ = w.finish();
        }
    }
    out
}

/// The `fcf-cache-status` of an answer whose body is a cached copy's.
const CACHE_LABELS: [&[u8]; 6] = [b"HIT", b"MISS", b"EXPIRED", b"UPDATING", b"STALE", b"REVALIDATED"];

/// What the bodies of cached copies came to, compressed: a hit is answered
/// with what the first one in its coding was compressed to, without
/// compressing it again (brotli of a 400 KB script takes milliseconds of
/// CPU each time). Kept by the body's own allocation, which the memo holds
/// on to: the same allocation and length are the same bytes (a cached
/// body never changes), so nothing else can ever be taken for it. A copy
/// purged or replaced is a new allocation, so a purge needs nothing here;
/// what is no longer asked for goes as the memo fills.
mod memo {
    use super::Encoding;
    use bytes::Bytes;
    use std::collections::HashMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Mutex, OnceLock};

    /// What the memo may hold, bodies and their compressed forms together
    /// (see [`super::set_memo_budget`]).
    pub(super) static BUDGET: AtomicUsize = AtomicUsize::new(MAX_BUDGET);
    pub(super) const MAX_BUDGET: usize = 64 << 20;

    #[derive(Default)]
    struct Memo {
        map: HashMap<(usize, usize, Encoding), (Bytes, Bytes, u64)>,
        bytes: usize,
        clock: u64,
    }

    fn memo() -> &'static Mutex<Memo> {
        static MEMO: OnceLock<Mutex<Memo>> = OnceLock::new();
        MEMO.get_or_init(Mutex::default)
    }

    fn key(body: &Bytes, encoding: Encoding) -> (usize, usize, Encoding) {
        (body.as_ptr() as usize, body.len(), encoding)
    }

    pub(super) fn get(body: &Bytes, encoding: Encoding) -> Option<Bytes> {
        let mut m = memo().lock().unwrap();
        m.clock += 1;
        let now = m.clock;
        let (source, packed, used) = m.map.get_mut(&key(body, encoding))?;
        // (the memo holds `source`, so its allocation is the body's own)
        debug_assert!(source.as_ptr() == body.as_ptr() && source.len() == body.len());
        *used = now;
        Some(packed.clone())
    }

    pub(super) fn put(body: &Bytes, encoding: Encoding, packed: Bytes) {
        let size = body.len() + packed.len();
        let budget = BUDGET.load(Ordering::Relaxed);
        if body.is_empty() || size > budget / 8 {
            return;
        }
        let mut m = memo().lock().unwrap();
        m.clock += 1;
        let now = m.clock;
        if let Some((s, p, _)) = m.map.insert(key(body, encoding), (body.clone(), packed, now)) {
            m.bytes -= s.len() + p.len();
        }
        m.bytes += size;
        if m.bytes > budget {
            // the least recently used go, down to nine tenths
            let mut all: Vec<_> = m.map.iter().map(|(k, (s, p, used))| (*used, *k, s.len() + p.len())).collect();
            all.sort_unstable_by_key(|(used, _, _)| *used);
            for (_, k, sz) in all {
                if m.bytes <= budget / 10 * 9 {
                    break;
                }
                m.map.remove(&k);
                m.bytes -= sz;
            }
        }
    }

    #[cfg(test)]
    pub(super) fn holds(body: &Bytes, encoding: Encoding) -> bool {
        memo().lock().unwrap().map.contains_key(&key(body, encoding))
    }
}

/// What the memo of compressed copies may hold: at most 64 MiB, less on a
/// node whose cache is small (see crate::memlimit). The memo shrinks to it
/// as it is next filled.
pub fn set_memo_budget(bytes: usize) {
    memo::BUDGET.store(bytes.clamp(4 << 20, memo::MAX_BUDGET), std::sync::atomic::Ordering::Relaxed);
}

fn compressible(resp: &Response<Body>) -> bool {
    let h = resp.headers();
    let text = |name| h.get(name).and_then(|v: &HeaderValue| v.to_str().ok()).unwrap_or("");
    let ctype = text(header::CONTENT_TYPE).split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    resp.status() == StatusCode::OK
        && !h.contains_key(header::CONTENT_ENCODING)
        && !h.contains_key(header::CONTENT_RANGE)
        && !text(header::CACHE_CONTROL).contains("no-transform")
        && (ctype.starts_with("text/") || COMPRESSIBLE.contains(&ctype.as_str()))
}

/// Bytes (in KiB) of answers that may be held at once to be compressed.
const BUDGET_KIB: u32 = 32 * 1024;

/// Room in the node's budget for compressing a body of `bytes`, if any is free.
fn room_for(bytes: u64) -> Option<tokio::sync::SemaphorePermit<'static>> {
    static BUDGET: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(BUDGET_KIB as usize);
    let kib = u32::try_from(bytes.div_ceil(1024)).unwrap_or(u32::MAX).clamp(1, BUDGET_KIB);
    BUDGET.try_acquire_many(kib).ok()
}

/// Does `Vary` already name `Accept-Encoding` (or everything)?
fn varies_on_encoding(headers: &hyper::HeaderMap) -> bool {
    headers
        .get_all(header::VARY)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| v.trim().eq_ignore_ascii_case("accept-encoding") || v.trim() == "*")
}

/// Compress the response body when the client supports it and it is worth
/// it: a compressible type of known, moderate size that shrinks.
pub async fn apply(accept_encoding: Option<String>, head: bool, resp: Response<Body>, ctx: impl FnOnce() -> super::PageCtx) -> Response<Body> {
    let Some(encoding) = accept_encoding.as_deref().and_then(negotiate) else { return resp };
    let size = hyper::body::Body::size_hint(resp.body()).exact();
    if head || !compressible(&resp) || !size.is_some_and(|s| (MIN_SIZE..=MAX_SIZE).contains(&s)) {
        return resp;
    }
    // what is read to be compressed is held twice (as read and compressed):
    // past the node's budget for it the answer goes out as it is
    let Some(_room) = room_for(size.unwrap_or(MAX_SIZE)) else { return resp };
    let (mut parts, body) = resp.into_parts();
    let Ok(data) = collect_limited(body, MAX_SIZE as usize).await else {
        return super::page(502, super::ORIGIN_ERROR, "", "-", &ctx());
    };
    // A copy from the cache is compressed once per coding, not on every hit (see `memo`).
    let from_cache = parts.headers.get("fcf-cache-status").is_some_and(|v| CACHE_LABELS.contains(&v.as_bytes()));
    let packed = match from_cache.then(|| memo::get(&data, encoding)).flatten() {
        Some(packed) => packed,
        None => {
            let packed = Bytes::from(if data.len() > 64 * 1024 {
                let input = data.clone();
                tokio::task::spawn_blocking(move || encode(encoding, &input)).await.unwrap_or_default()
            } else {
                encode(encoding, &data)
            });
            if from_cache && !packed.is_empty() {
                memo::put(&data, encoding, packed.clone());
            }
            packed
        }
    };
    if !varies_on_encoding(&parts.headers) {
        parts.headers.append(header::VARY, HeaderValue::from_static("accept-encoding"));
    }
    if packed.is_empty() || packed.len() >= data.len() {
        return Response::from_parts(parts, full(data));
    }
    parts.headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(encoding.name()));
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(packed.len()));
    // the bytes changed, so a strong validator no longer holds
    let etag = parts.headers.get(header::ETAG).and_then(|v| v.to_str().ok()).filter(|e| !e.starts_with("W/"));
    if let Some(weak) = etag.and_then(|e| HeaderValue::from_str(&format!("W/{e}")).ok()) {
        parts.headers.insert(header::ETAG, weak);
    }
    Response::from_parts(parts, full(packed))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation() {
        assert_eq!(negotiate("gzip, deflate, br"), Some(Encoding::Brotli));
        assert_eq!(negotiate("gzip;q=0.8, br;q=0"), Some(Encoding::Gzip));
        assert_eq!(negotiate("deflate"), None);
        assert_eq!(negotiate("GZIP"), Some(Encoding::Gzip));
        assert_eq!(negotiate(""), None);
    }

    #[test]
    fn zstd_comes_after_brotli_and_before_gzip() {
        assert_eq!(negotiate("gzip, deflate, br, zstd"), Some(Encoding::Brotli), "browsers that take both keep getting brotli");
        assert_eq!(negotiate("gzip, zstd"), Some(Encoding::Zstd));
        assert_eq!(negotiate("ZSTD;q=0.5"), Some(Encoding::Zstd));
        assert_eq!(negotiate("br;q=0, zstd;q=0.1, gzip"), Some(Encoding::Zstd));
        assert_eq!(negotiate("zstd;q=0, gzip"), Some(Encoding::Gzip));
        assert_eq!(negotiate("zstd;q=0"), None);
        assert_eq!(negotiate("zstdx, xzstd"), None, "only the whole token counts");
    }

    #[test]
    fn acceptance_reads_the_q_value_of_each_coding() {
        assert!(accepts("gzip;q=0.001", "gzip"));
        assert!(!accepts("gzip;q=0", "gzip"));
        assert!(!accepts("gzip; q=0.0", "gzip"));
        assert!(accepts("gzip;q=0, gzip", "gzip"), "any acceptable mention is enough");
        assert!(!accepts("br", "gzip") && !accepts("", "gzip"));
        assert!(accepts(" Br ", "br"));
    }

    #[test]
    fn round_trips() {
        let data = "hello fucf ".repeat(500);
        let gz = encode(Encoding::Gzip, data.as_bytes());
        let mut out = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&gz[..]), &mut out).unwrap();
        assert!(out == data && gz.len() < data.len() / 5);
        let br = encode(Encoding::Brotli, data.as_bytes());
        let mut out = Vec::new();
        brotli::BrotliDecompress(&mut &br[..], &mut out).unwrap();
        assert!(out == data.as_bytes() && br.len() < data.len() / 5);
        let zs = encode(Encoding::Zstd, data.as_bytes());
        assert!(zs.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]), "a zstd frame");
        assert!(zstd::stream::decode_all(&zs[..]).unwrap() == data.as_bytes() && zs.len() < data.len() / 5);
    }

    #[tokio::test]
    async fn a_cached_body_is_compressed_once_per_coding() {
        let text = Bytes::from("cached script body; ".repeat(300));
        let resp = |status: &'static str, body: Bytes| {
            Response::builder()
                .header(header::CONTENT_TYPE, "application/javascript")
                .header("fcf-cache-status", status)
                .body(full(body))
                .unwrap()
        };
        let unpack = |b: &[u8]| {
            let mut out = Vec::new();
            brotli::BrotliDecompress(&mut &b[..], &mut out).unwrap();
            out
        };
        let body_of = |r: Response<Body>| async move { http_body_util::BodyExt::collect(r.into_body()).await.unwrap().to_bytes() };
        let first = apply(Some("br".into()), false, resp("HIT", text.clone()), || unreachable!()).await;
        assert_eq!(first.headers()[header::CONTENT_ENCODING], "br");
        let first = body_of(first).await;
        assert!(memo::holds(&text, Encoding::Brotli) && !memo::holds(&text, Encoding::Gzip));
        let again = body_of(apply(Some("br".into()), false, resp("HIT", text.clone()), || unreachable!()).await).await;
        assert_eq!(again.as_ptr(), first.as_ptr(), "the second hit got what the first was compressed to");
        assert_eq!(unpack(&again), text.to_vec());
        // the same bytes in another allocation (another copy): compressed afresh, and right
        let other = Bytes::from(text.to_vec());
        let fresh = body_of(apply(Some("br".into()), false, resp("HIT", other.clone()), || unreachable!()).await).await;
        assert_ne!(fresh.as_ptr(), first.as_ptr());
        assert_eq!(unpack(&fresh), text.to_vec());
        // what is not a cached copy is never kept
        let dynamic = Bytes::from("generated for this visitor; ".repeat(300));
        let _ = body_of(apply(Some("br".into()), false, resp("DYNAMIC", dynamic.clone()), || unreachable!()).await).await;
        assert!(!memo::holds(&dynamic, Encoding::Brotli));
    }

    #[tokio::test]
    async fn vary_names_accept_encoding_once() {
        let text = Bytes::from("vary me please ".repeat(200));
        let resp = |vary: Option<&str>| {
            let mut b = Response::builder().header(header::CONTENT_TYPE, "text/plain");
            if let Some(v) = vary {
                b = b.header(header::VARY, v);
            }
            b.body(full(text.clone())).unwrap()
        };
        let varies = |r: &Response<Body>| r.headers().get_all(header::VARY).iter().map(|v| v.to_str().unwrap().to_string()).collect::<Vec<_>>();
        let out = apply(Some("gzip".into()), false, resp(None), || unreachable!()).await;
        assert_eq!(varies(&out), ["accept-encoding"]);
        let out = apply(Some("gzip".into()), false, resp(Some("Accept-Encoding")), || unreachable!()).await;
        assert_eq!(varies(&out), ["Accept-Encoding"], "already there: not added again");
        let out = apply(Some("gzip".into()), false, resp(Some("Origin, accept-encoding")), || unreachable!()).await;
        assert_eq!(varies(&out), ["Origin, accept-encoding"]);
        let out = apply(Some("gzip".into()), false, resp(Some("Origin")), || unreachable!()).await;
        assert_eq!(varies(&out), ["Origin", "accept-encoding"]);
        assert_eq!(out.headers()[header::CONTENT_ENCODING], "gzip");
    }

    #[tokio::test]
    async fn a_zstd_client_gets_a_zstd_body_and_a_weak_etag() {
        let text = "fucf zstd body ".repeat(400);
        let resp = Response::builder()
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::ETAG, "\"v1\"")
            .body(full(bytes::Bytes::from(text.clone())))
            .unwrap();
        let out = apply(Some("gzip;q=0, zstd".into()), false, resp, || unreachable!("the body is read in full")).await;
        assert_eq!(out.headers()[header::CONTENT_ENCODING], "zstd");
        assert_eq!(out.headers()[header::ETAG], "W/\"v1\"");
        let body = http_body_util::BodyExt::collect(out.into_body()).await.unwrap().to_bytes();
        assert_eq!(zstd::stream::decode_all(&body[..]).unwrap(), text.as_bytes());
    }
}
