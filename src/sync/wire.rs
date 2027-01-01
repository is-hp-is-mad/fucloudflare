//! What sync sends between nodes, compressed with zstd when both ends can
//! take it.
//!
//! A node asks for it with `accept-encoding: zstd` on every call to a peer
//! (a build before this ignores that header and answers as before). Answers
//! of the sync endpoint and the release binary are compressed when asked
//! for; a sync answer also carries [`TAKES_ZSTD`], and only to a peer whose
//! last answer did so are pushes sent compressed (`content-encoding: zstd`):
//! a build that cannot read them never gets one. What is sent is the same
//! JSON or the same bytes as before, only smaller on the way, so nothing
//! about what a peer holds or acknowledges changes.

use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderValue};

/// The coding's name, as `accept-encoding` and `content-encoding` give it.
pub const ZSTD: &str = "zstd";

/// Carried by a sync answer of a build that takes compressed pushes.
pub const TAKES_ZSTD: &str = "fucf-sync-zstd";

/// Bodies smaller than this go as they are: compressing them saves little.
const MIN_SIZE: usize = 512;

/// zstd level for sync's JSON: fast (a report every 15 seconds to every
/// peer), and JSON shrinks to a fifth or less at this level already.
pub const JSON_LEVEL: i32 = 3;

/// zstd level for a release binary: compressed once per release and sent
/// to every node (82 MB to about 22 MB, a couple of seconds of one core).
pub const BINARY_LEVEL: i32 = 9;

/// The most a compressed body may come to once decompressed: a guard
/// against a body that would fill the memory. A full sync of D1 or a
/// release binary is far below it.
pub const MAX_UNPACKED: usize = 1 << 30;

/// The same for what an accelerate node pushes, which is only its own
/// report: as much as it may send uncompressed.
pub const MAX_REPORT: usize = 32 << 20;

/// `data` compressed, when that makes it smaller and it is worth it.
pub fn pack(data: &[u8], level: i32) -> Option<Vec<u8>> {
    if data.len() < MIN_SIZE {
        return None;
    }
    let out = zstd::bulk::compress(data, level).ok()?;
    (out.len() < data.len()).then_some(out)
}

/// A compressed body as it was, at most `limit` bytes of it.
pub fn unpack(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let decoder = zstd::stream::read::Decoder::new(data).map_err(|e| format!("cannot read the compressed body: {e}"))?;
    let mut out = Vec::new();
    decoder
        .take(limit as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("cannot read the compressed body: {e}"))?;
    if out.len() > limit {
        return Err(format!("the compressed body comes to more than {limit} bytes"));
    }
    Ok(out)
}

/// Whether the headers say the body is compressed with zstd.
pub fn is_packed(headers: &HeaderMap) -> bool {
    headers.get(header::CONTENT_ENCODING).and_then(|v| v.to_str().ok()).is_some_and(|v| v.trim().eq_ignore_ascii_case(ZSTD))
}

/// Whether the caller takes answers compressed with zstd.
pub fn wants(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| crate::edge::compress::accepts(v, ZSTD))
}

/// A request body as it was sent: decompressed when it came compressed.
pub fn request_body(headers: &HeaderMap, body: Bytes, limit: usize) -> Result<Bytes, String> {
    match is_packed(headers) {
        true => unpack(&body, limit).map(Bytes::from),
        false => Ok(body),
    }
}

/// An answer of `content_type` with `body`, compressed when `zstd` (the
/// caller takes it) and it is worth it. Returns it with the bytes it puts
/// on the way.
pub fn reply(body: Vec<u8>, content_type: &'static str, zstd: bool, level: i32) -> (axum::response::Response, u64) {
    use axum::response::IntoResponse;
    let packed = if zstd { pack(&body, level) } else { None };
    let is_packed = packed.is_some();
    let body = packed.unwrap_or(body);
    let size = body.len() as u64;
    let mut resp = ([(header::CONTENT_TYPE, content_type)], body).into_response();
    let h = resp.headers_mut();
    h.insert(TAKES_ZSTD, HeaderValue::from_static("1"));
    h.insert(header::VARY, HeaderValue::from_static("accept-encoding"));
    if is_packed {
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static(ZSTD));
    }
    (resp, size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_packed_comes_back_the_same() {
        let json = serde_json::to_vec(&serde_json::json!({ "stats": (0..500).map(|i| format!("host{i}.example.com")).collect::<Vec<_>>() })).unwrap();
        let packed = pack(&json, JSON_LEVEL).expect("worth packing");
        assert!(packed.len() * 4 < json.len(), "{} of {}", packed.len(), json.len());
        assert_eq!(unpack(&packed, MAX_UNPACKED).unwrap(), json);
    }

    #[test]
    fn small_bodies_go_as_they_are() {
        assert!(pack(b"{\"ok\":true}", JSON_LEVEL).is_none());
        // what does not shrink is not sent compressed either
        let noise: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
        assert!(pack(&noise, JSON_LEVEL).is_none_or(|p| p.len() < noise.len()));
    }

    #[test]
    fn a_body_that_would_grow_too_big_is_refused() {
        let zeros = vec![0u8; 4 << 20];
        let packed = pack(&zeros, JSON_LEVEL).unwrap();
        assert!(packed.len() < 4096);
        assert!(unpack(&packed, 1 << 20).is_err());
        assert_eq!(unpack(&packed, 4 << 20).unwrap().len(), 4 << 20);
        assert!(unpack(b"not zstd at all", 1 << 20).is_err());
    }

    #[test]
    fn the_caller_says_what_it_takes() {
        let mut h = HeaderMap::new();
        assert!(!wants(&h) && !is_packed(&h));
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, zstd"));
        assert!(wants(&h));
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("zstd;q=0"));
        assert!(!wants(&h));
        h.insert(header::CONTENT_ENCODING, HeaderValue::from_static("zstd"));
        assert!(is_packed(&h));
        let body = Bytes::from(pack(&vec![b'a'; 2048], JSON_LEVEL).unwrap());
        assert_eq!(request_body(&h, body, 4096).unwrap().len(), 2048);
        assert_eq!(request_body(&HeaderMap::new(), Bytes::from_static(b"plain"), 4096).unwrap(), Bytes::from_static(b"plain"));
    }

    #[test]
    fn answers_are_packed_only_when_asked_for() {
        let body = vec![b'x'; 8192];
        let (plain, size) = reply(body.clone(), "application/json", false, JSON_LEVEL);
        assert_eq!(size, 8192);
        assert!(plain.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(plain.headers().get(TAKES_ZSTD).unwrap(), "1");
        let (packed, size) = reply(body, "application/json", true, JSON_LEVEL);
        assert!(size < 1024);
        assert_eq!(packed.headers().get(header::CONTENT_ENCODING).unwrap(), "zstd");
        let (small, _) = reply(b"{}".to_vec(), "application/json", true, JSON_LEVEL);
        assert!(small.headers().get(header::CONTENT_ENCODING).is_none());
    }
}
