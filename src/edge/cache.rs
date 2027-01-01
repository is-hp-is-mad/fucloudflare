//! Edge cache with Cloudflare-like default eligibility rules: a memory tier
//! for what is hot, and optionally a disk tier that holds more and survives
//! restarts. Both evict what was used least recently. Below the disk tier
//! there may be a third, Cache Reserve (crate::edge::reserve), which keeps
//! what the disk tier lets go.

use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use super::reserve::{Handover, Reserve};

/// Largest single response we will buffer and store.
pub const MAX_OBJECT: u64 = 32 * 1024 * 1024;
/// The same for responses that do not announce their length: they are read
/// before the first byte is passed on, so the limit is lower.
pub const MAX_UNSIZED: usize = 8 * 1024 * 1024;
/// How long past its expiry an object may still be served when the origin
/// is down or answers with a server error.
pub const STALE_IF_ERROR: Duration = Duration::from_secs(24 * 3600);
/// The longest a cache rule (or a Worker's answer) may have a copy served
/// past its expiry; the disk tier keeps expired copies that long.
pub const STALE_MAX: u64 = 7 * 86400;

/// File extensions cached by default (everything else needs explicit
/// `Cache-Control: public` / `s-maxage` from the origin).
const STATIC_EXT: &[&str] = &[
    "7z", "avi", "avif", "apk", "bin", "bmp", "bz2", "class", "css", "csv", "doc", "docx", "dmg", "ejs", "eot",
    "eps", "exe", "flac", "gif", "gz", "ico", "iso", "jar", "jpg", "jpeg", "js", "mid", "midi", "mkv", "mp3",
    "mp4", "ogg", "otf", "pdf", "pict", "pls", "png", "ppt", "pptx", "ps", "rar", "svg", "svgz", "swf", "tar",
    "tif", "tiff", "ttf", "webm", "webp", "woff", "woff2", "xls", "xlsx", "zip", "zst",
];

/// What an entry, its `Arc` and its slot in the map take besides its own
/// bytes; and each of its headers (the map's entry and its allocations).
const ENTRY_OVERHEAD: usize = 512;
const HEADER_OVERHEAD: usize = 64;

/// What the entry under `key` counts for against the memory tier's size.
fn slot_size(key: &str, entry: &Entry) -> usize {
    key.len() + entry.size()
}

pub struct Entry {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    pub stored: Instant,
    pub ttl: Duration,
    pub zone_id: String,
    /// `host/path?query`, used for purge-by-URL.
    pub url: String,
    /// Set on the entries of an object kept in chunks (see
    /// crate::edge::chunked); `None` for every other entry.
    pub piece: Option<Piece>,
}

/// What an entry of an object kept in chunks holds. Every fill of such an
/// object gets a new `fill` id, carried by its entry and each of its
/// chunks: a chunk is only used with the entry of its own fill, so chunks
/// of two versions of an object can never be served together.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Piece {
    /// The object's status, headers and freshness, under the object's key;
    /// its body is empty and `total` bytes long in chunks.
    Meta { fill: String, total: u64 },
    /// Chunk `n` of the fill (see crate::edge::chunked::chunk_key).
    Chunk { fill: String, n: u64 },
}

impl Entry {
    /// What it takes in memory: the body, its headers and strings, and
    /// what the entry itself and its place in the cache come to.
    fn size(&self) -> usize {
        let headers: usize = self.headers.iter().map(|(name, value)| name.as_str().len() + value.len() + HEADER_OVERHEAD).sum();
        let piece = match &self.piece {
            Some(Piece::Meta { fill, .. } | Piece::Chunk { fill, .. }) => fill.len(),
            None => 0,
        };
        self.body.len() + headers + self.url.len() + self.zone_id.len() + piece + ENTRY_OVERHEAD
    }
    /// Can the origin be asked "has this changed?" instead of refetching?
    pub fn has_validator(&self) -> bool {
        self.headers.contains_key(header::ETAG) || self.headers.contains_key(header::LAST_MODIFIED)
    }
    pub fn fresh(&self) -> bool {
        self.stored.elapsed() < self.ttl
    }
    /// Does it hold its place in memory as a fresh one does? The chunks of an
    /// object do whatever their age: that of the object's entry counts for
    /// them, which the origin may renew without them.
    fn holds_place(&self) -> bool {
        matches!(self.piece, Some(Piece::Chunk { .. })) || self.fresh()
    }
    /// Within `window` past its expiry (or still fresh). Never for an error
    /// a rule had kept: only the origin says whether it is over.
    pub fn stale_within(&self, window: Duration) -> bool {
        !self.status.is_server_error() && self.stored.elapsed() < self.ttl + window
    }
    /// How old the copy is, the caches it came through included: what they
    /// said in `Age`, and the time it has been here.
    pub fn age(&self) -> u64 {
        given_age(&self.headers).saturating_add(self.stored.elapsed().as_secs())
    }
}

/// The `Age` an answer came with (0 without one). One past the lifetime the
/// answer states does not count: the cache it comes from keeps it by other
/// terms than it tells (a CDN that keeps for a day what it calls
/// `max-age=60`), and its answers would never be kept here.
fn given_age(headers: &HeaderMap) -> u64 {
    let age = headers.get(header::AGE).and_then(|v| v.to_str().ok()?.trim().parse().ok()).unwrap_or(0);
    if age > 0 && stated_lifetime(headers).is_some_and(|lifetime| age >= lifetime) {
        return 0;
    }
    age
}

/// How long the origin says the answer stays fresh.
fn stated_lifetime(headers: &HeaderMap) -> Option<u64> {
    let cc = directives(headers);
    let secs = |name: &str| cc.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.as_ref()?.parse::<u64>().ok());
    secs("s-maxage").or(secs("max-age")).or_else(|| expires_in(headers).filter(|_| !targeted(headers)))
}

/// Do the headers forbid keeping the answer (`no-store`, `private`, `no-cache`)?
pub(super) fn forbids(headers: &HeaderMap) -> bool {
    directives(headers).iter().any(|(k, _)| matches!(k.as_str(), "no-store" | "private" | "no-cache"))
}

/// What is left of the lifetime the answer states, the caches it came
/// through taken off; `None` when it states none.
pub(super) fn lifetime_left(headers: &HeaderMap) -> Option<u64> {
    stated_lifetime(headers).map(|t| t.saturating_sub(given_age(headers)))
}

/// What to do with an origin response.
#[derive(Debug, PartialEq)]
pub enum Decision {
    Store(Duration),
    /// Eligible content, but the origin's headers forbid caching.
    Bypass,
    /// Not eligible for caching at all.
    Dynamic,
}

/// Headers that speak to caches alone (RFC 9213), the most specific first:
/// where an answer has one, it stands in for `Cache-Control` and `Expires`
/// here, and those are the browser's. The first is for this edge and goes to
/// no visitor (see [`for_visitor`]); the second goes on, to a CDN in front.
pub const TARGETED: [&str; 2] = ["cloudflare-cdn-cache-control", "cdn-cache-control"];

/// The header of [`TARGETED`] the cache goes by, if the answer has one that says something
/// (one that is not ASCII is no structured field, and `Cache-Control` counts).
fn targeted_by(headers: &HeaderMap) -> Option<&'static str> {
    TARGETED.into_iter().find(|name| headers.get_all(*name).iter().any(|v| v.to_str().is_ok_and(|v| !v.trim().is_empty())))
}

/// Does the answer tell caches something of their own (see [`TARGETED`])?
pub fn targeted(headers: &HeaderMap) -> bool {
    targeted_by(headers).is_some()
}

/// Take out what is for this edge alone, before an answer goes to a visitor
/// (another node of the fleet still gets it: it keeps the answer by it).
/// With it goes an `Age` past what browsers are given: the time a copy spent
/// here by a lifetime of its own would have them never keep it.
pub fn for_visitor(headers: &mut HeaderMap) {
    let age = headers.get(header::AGE).and_then(|v| v.to_str().ok()?.trim().parse::<u64>().ok());
    if targeted(headers) && age.zip(max_age(headers)).is_some_and(|(age, given)| given > 0 && age >= given) {
        headers.remove(header::AGE);
    }
    headers.remove(TARGETED[0]);
}

/// The freshness headers of a kept copy the origin just confirmed with a
/// `304`: those the `304` carries take the place of the copy's. One for
/// caches alone that the `304` leaves out stays, unless what it says to
/// browsers changed too: then the origin's word is a new one, and whole.
pub fn renew(kept: &mut HeaderMap, confirmed: &HeaderMap) {
    kept.remove(header::AGE);
    let changed = confirmed.contains_key(header::CACHE_CONTROL) && confirmed.get(header::CACHE_CONTROL) != kept.get(header::CACHE_CONTROL);
    if changed || targeted(confirmed) {
        for name in TARGETED {
            kept.remove(name);
        }
    }
    for name in ["cache-control", "expires", "etag", "last-modified", "date", "age"].into_iter().chain(TARGETED) {
        if confirmed.contains_key(name) {
            kept.remove(name);
            for v in confirmed.get_all(name) {
                kept.append(name, v.clone());
            }
        }
    }
}

/// Does a `304` say anything about how long its answer keeps?
pub fn states_freshness(headers: &HeaderMap) -> bool {
    headers.contains_key(header::CACHE_CONTROL) || headers.contains_key(header::EXPIRES) || targeted(headers)
}

/// What the origin tells caches: `Cache-Control`, or what stands in for it (see [`TARGETED`]).
fn directives(headers: &HeaderMap) -> Vec<(String, Option<String>)> {
    directives_of(headers, targeted_by(headers).unwrap_or("cache-control"))
}

fn directives_of(headers: &HeaderMap, name: &str) -> Vec<(String, Option<String>)> {
    headers
        .get_all(name)
        .iter()
        // (a value that is not ASCII must not hide the `private` beside it)
        .flat_map(|v| String::from_utf8_lossy(v.as_bytes()).split(',').map(str::to_string).collect::<Vec<_>>())
        .map(|d| match d.trim().split_once('=') {
            Some((k, v)) => (k.trim().to_ascii_lowercase(), Some(v.trim().trim_matches('"').to_string())),
            None => (d.trim().to_ascii_lowercase(), None),
        })
        .collect()
}

/// The `max-age` a response declares to browsers, if any.
pub fn max_age(headers: &HeaderMap) -> Option<u64> {
    directives_of(headers, "cache-control").into_iter().find(|(k, _)| k == "max-age").and_then(|(_, v)| v?.parse().ok())
}

/// For how long past its freshness an answer may still be served while a new
/// copy is fetched in the background (`stale-while-revalidate=N`, at most a day).
pub fn stale_while_revalidate(headers: &HeaderMap) -> Duration {
    stale_while_revalidate_up_to(headers, 86400)
}

/// The same with a longest of its own.
pub fn stale_while_revalidate_up_to(headers: &HeaderMap, most: u64) -> Duration {
    let secs = directives(headers).into_iter().find(|(k, _)| k == "stale-while-revalidate").and_then(|(_, v)| v?.parse::<u64>().ok());
    Duration::from_secs(secs.unwrap_or(0).min(most))
}

/// For how long past its freshness an answer may still be served when the
/// origin is down or fails: not at all when the origin said it must be
/// revalidated (`must-revalidate`, `proxy-revalidate`), as long as its
/// `stale-if-error=N` says (at most [`STALE_IF_ERROR`]), else
/// [`STALE_IF_ERROR`].
pub fn stale_if_error(headers: &HeaderMap) -> Duration {
    if must_revalidate(headers) {
        return Duration::ZERO;
    }
    let cc = directives(headers);
    let secs = cc.iter().find(|(k, _)| k == "stale-if-error").and_then(|(_, v)| v.as_ref()?.parse::<u64>().ok());
    secs.map_or(STALE_IF_ERROR, |s| Duration::from_secs(s).min(STALE_IF_ERROR))
}

/// Does the answer say that it is for everybody (`public`, or `s-maxage`)?
pub fn says_public(headers: &HeaderMap) -> bool {
    directives(headers).iter().any(|(k, v)| k == "public" || (k == "s-maxage" && v.as_ref().is_some_and(|v| v.parse::<u64>().is_ok())))
}

/// Did the origin forbid serving the answer past its lifetime?
pub fn must_revalidate(headers: &HeaderMap) -> bool {
    directives(headers).iter().any(|(k, _)| k == "must-revalidate" || k == "proxy-revalidate")
}

pub(super) fn split_tags<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    values.flat_map(|v| v.split(',')).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect()
}

/// The tags the origin put on an answer (`Cache-Tag: a, b`): what is kept can be purged by them.
pub fn tags_of(headers: &HeaderMap) -> Vec<String> {
    split_tags(headers.get_all("cache-tag").iter().filter_map(|v| std::str::from_utf8(v.as_bytes()).ok()))
}

/// May this request be answered from or stored into the cache, asked before
/// it is known who the visitor is: whatever it says of an
/// Access sign-in is the visitor's own word and comes off later
/// (crate::edge::access::to_origin), so the cache may have a part in it yet.
pub fn may_be_cacheable(method: &Method, headers: &HeaderMap) -> bool {
    matches!(not_cacheable(method, headers), None | Some("access"))
}

/// Why a request is neither answered from nor stored into the cache
/// whatever the origin says ([`Why`]'s code), if it is not.
pub fn not_cacheable(method: &Method, headers: &HeaderMap) -> Option<&'static str> {
    if (method != Method::GET && method != Method::HEAD) || headers.contains_key(header::UPGRADE) {
        Some("method")
    } else if headers.contains_key(header::AUTHORIZATION) {
        Some("authorization")
    } else if headers.contains_key("cf-access-jwt-assertion") {
        // a signed-in Access visitor (crate::edge::access, which alone sets it):
        // what they get may be theirs alone, and is kept from every other visitor
        Some("access")
    } else {
        None
    }
}

/// What a `Range` header asks for, of an object of `len` bytes.
#[derive(Debug, PartialEq)]
pub enum Range {
    /// Nothing we act on (no byte range, or several): the whole object.
    Whole,
    /// First and last byte, inclusive.
    Part(u64, u64),
    Unsatisfiable,
}

pub fn parse_range(value: &str, len: u64) -> Range {
    let Some((first, last)) = value.trim().strip_prefix("bytes=").and_then(|spec| spec.split_once('-')) else {
        return Range::Whole;
    };
    let (first, last) = (first.trim(), last.trim());
    match (first.parse::<u64>(), last.parse::<u64>()) {
        (Ok(a), _) if a >= len && (last.is_empty() || last.parse::<u64>().is_ok_and(|b| a <= b)) => Range::Unsatisfiable,
        (Ok(a), Ok(b)) if a <= b => Range::Part(a, b.min(len - 1)),
        (Ok(a), Err(_)) if last.is_empty() => Range::Part(a, len - 1),
        // `-n`: the last n bytes
        (Err(_), Ok(n)) if first.is_empty() && (n == 0 || len == 0) => Range::Unsatisfiable,
        (Err(_), Ok(n)) if first.is_empty() => Range::Part(len - n.min(len), len - 1),
        _ => Range::Whole,
    }
}

/// An HTTP date (`Sun, 06 Nov 1994 08:49:37 GMT`) as Unix seconds.
pub fn http_date(value: &header::HeaderValue) -> Option<i64> {
    chrono::DateTime::parse_from_rfc2822(value.to_str().ok()?.trim()).ok().map(|t| t.timestamp())
}

/// The compressions a visitor's answer may come in, as the last part of
/// its key: those of br, gzip and zstd it accepts (by q-value, as
/// [`super::compress::accepts`] reads it), in that order, comma separated.
/// An origin answers compressed in one of what the visitor asked for, so
/// a copy kept under a bucket only goes to visitors that take every coding
/// of it ([`Cache::put`] refuses the rest).
fn accept_encoding_bucket(headers: &HeaderMap) -> String {
    let ae = headers.get(header::ACCEPT_ENCODING).and_then(|v| v.to_str().ok()).unwrap_or("");
    let taken: Vec<&str> = BUCKET_CODINGS.into_iter().filter(|c| super::compress::accepts(ae, c)).collect();
    taken.join(",")
}

/// The codings a key tells apart; any other one is never stored (see
/// [`Cache::put`]).
const BUCKET_CODINGS: [&str; 3] = ["br", "gzip", "zstd"];

/// Whether an answer in `coding` (lower case) may be kept under `key`:
/// the coding is one of the key's compression part. Keys without one
/// (not from [`cache_key`]) take anything.
fn bucket_allows(key: &str, coding: &str) -> bool {
    match key.rsplit_once(ENC_SEP) {
        Some((_, bucket)) => bucket.split(',').any(|b| b == coding),
        None => true,
    }
}

/// Query parameters that only tell where a visitor came from: left out of
/// the key where the zone asks for it (see [`without_tracking`]).
fn tracking(param: &str) -> bool {
    let name = param.split('=').next().unwrap_or("").to_ascii_lowercase();
    name.starts_with("utm_") || matches!(name.as_str(), "fbclid" | "gclid" | "dclid" | "msclkid" | "yclid" | "mc_eid" | "_ga" | "igshid" | "spm")
}

/// A path and query without the tracking parameters (`utm_*`, `fbclid`,
/// `gclid` and the like), for the key of a zone whose setting
/// `cache_ignore_tracking_params` is on. Only there: the origin still gets
/// them, and a page that shows them (a hidden form field, a canonical link)
/// would otherwise go to every visitor as the one a crafted link made.
pub fn without_tracking(uri: &str) -> std::borrow::Cow<'_, str> {
    match uri.split_once('?') {
        Some((path, query)) if query.split('&').any(tracking) => {
            let kept: Vec<&str> = query.split('&').filter(|p| !p.is_empty() && !tracking(p)).collect();
            if kept.is_empty() { path.to_string().into() } else { format!("{path}?{}", kept.join("&")).into() }
        }
        _ => uri.into(),
    }
}

/// Apply the purge `id` of the configuration to `cache` and note what it
/// took (see [`Cache::note_purge`]); the node that took it from the API and
/// every other node, as it reaches them.
pub fn apply_purge(cache: &Cache, id: &str, scope: &str, everything: bool, files: &[String], prefixes: &[String], tags: &[String]) -> usize {
    let n = if everything {
        cache.purge_zone(scope)
    } else {
        cache.purge_urls(scope, files, false) + cache.purge_urls(scope, prefixes, true) + cache.purge_tags(scope, tags)
    };
    cache.note_purge(id, n);
    n
}

/// A URL (`https://Host:443/path?query`, or as kept: `host/path?query`) as
/// purges compare it: no scheme, the host in lower case and without its
/// default port, a `/` after a bare host, and (`whole`, a URL rather than a
/// prefix) without tracking parameters (see [`without_tracking`]).
pub fn purge_form(url: &str, whole: bool) -> String {
    let url = url.trim();
    let rest = url.strip_prefix("https://").or_else(|| url.strip_prefix("http://")).unwrap_or(url);
    let rest = rest.split_once('#').map_or(rest, |(r, _)| r);
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (host, path) = rest.split_at(at);
    let host = host.to_ascii_lowercase();
    let host = host.strip_suffix(":443").or_else(|| host.strip_suffix(":80")).unwrap_or(&host);
    if host.is_empty() {
        return String::new();
    }
    let path = if path.starts_with('/') { path.to_string() } else if whole || !path.is_empty() { format!("/{path}") } else { String::new() };
    let path = if whole { without_tracking(&path).into_owned() } else { path };
    format!("{host}{path}")
}

/// The key of a request: scheme, host, path and query (as they are: see
/// [`without_tracking`]), what a cache rule adds (`custom`, from
/// crate::edge::cachekey; empty for most), and which compressions the
/// client takes. `custom` goes before the compression part so that
/// [`identity_key`] still finds the copy every compression shares.
pub fn cache_key(ssl: bool, host: &str, uri: &str, custom: &str, req_headers: &HeaderMap) -> String {
    format!("{}|{host}{uri}{custom}|{ENC}{}", if ssl { "https" } else { "http" }, accept_encoding_bucket(req_headers))
}

/// Marks the compression part of a key from [`cache_key`].
const ENC: &str = "ae=";
/// The same with the separator before it (no string built on every lookup).
const ENC_SEP: &str = "|ae=";

/// The key under which an uncompressed answer is kept: one copy serves
/// every client, whatever it accepts (the edge compresses on the way out).
fn identity_key(key: &str) -> Option<String> {
    let (head, bucket) = key.rsplit_once(ENC_SEP)?;
    (!bucket.is_empty()).then(|| format!("{head}|{ENC}"))
}

/// The key under which an answer compressed in `coding` (one of
/// [`BUCKET_CODINGS`]) is kept, for a request with this key: the
/// compression part names that coding alone. `None` for keys not from
/// [`cache_key`].
fn coding_key(key: &str, coding: &str) -> Option<String> {
    let (head, _) = key.rsplit_once(ENC_SEP)?;
    BUCKET_CODINGS.contains(&coding).then(|| format!("{head}|{ENC}{coding}"))
}

/// Where a copy for a request with this key may be, best first: a copy in
/// each coding the visitor takes (brotli, zstd, gzip: the order
/// [`super::compress::negotiate`] prefers), the uncompressed copy every
/// visitor shares, and the key itself (where builds before per-coding keys
/// kept a compressed copy, under the visitor's whole set of codings). A
/// visitor is never offered a copy in a coding it did not ask for.
fn candidates(key: &str) -> Vec<String> {
    let Some((head, bucket)) = key.rsplit_once(ENC_SEP) else {
        return vec![key.to_string()];
    };
    let mut out = Vec::with_capacity(5);
    for coding in ["br", "zstd", "gzip"] {
        if bucket.split(',').any(|b| b == coding) {
            out.push(format!("{head}|{ENC}{coding}"));
        }
    }
    out.push(format!("{head}|{ENC}"));
    if bucket.contains(',') {
        out.push(key.to_string());
    }
    out
}

/// `key` as that of a visitor who takes every coding: [`candidates`] of it
/// are all the copies there may be of the object.
pub(super) fn every_coding(key: &str) -> String {
    match key.rsplit_once(ENC_SEP) {
        Some((head, _)) => format!("{head}|{ENC}{}", BUCKET_CODINGS.join(",")),
        None => key.to_string(),
    }
}

/// Whether `path` names a file of one of the extensions cached by default.
/// With `armor` (Cache Deception Armor), the way an origin may read the
/// path counts: a last segment's `;parameters` are not part of its name
/// (`/account;x.css` is `/account` to Tomcat and Spring), and a path with
/// encoded separators (`/account%2fx.css`, `%3b`, `%5c`, `%3f`, `%23`,
/// `%00`) is no file at all.
pub fn static_path(path: &str, armor: bool) -> bool {
    let mut name = path.rsplit('/').next().unwrap_or("");
    if armor {
        let lower = path.to_ascii_lowercase();
        if ["%2f", "%5c", "%3b", "%3f", "%23", "%00"].iter().any(|s| lower.contains(s)) {
            return false;
        }
        name = name.split(';').next().unwrap_or("");
    }
    let ext = name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase());
    ext.is_some_and(|e| STATIC_EXT.contains(&e.as_str()))
}

/// Media types no file of a [`STATIC_EXT`] extension is served as: a page
/// or an API answer under such a path is the origin answering a path it
/// read as something else (Cache Deception Armor).
fn page_like(headers: &HeaderMap) -> bool {
    let kind = media_type(headers);
    match kind.as_str() {
        "text/html" | "application/json" | "text/json" | "application/xml" | "text/xml" => true,
        // (an image that is written in XML is a file all the same)
        "image/svg+xml" => false,
        k => k.ends_with("+json") || k.ends_with("+xml"),
    }
}

/// What a cache rule and the zone say about keeping an answer.
#[derive(Clone, Copy, Default)]
pub struct Policy<'a> {
    /// Any content type is eligible ("cache everything").
    pub force: bool,
    /// Overrides the origin's freshness directives.
    pub ttl: Option<u64>,
    /// By status, before `ttl` (the rule's `status_code_ttl`).
    pub by_status: &'a [crate::items::StatusTtl],
    /// Only what the origin gives a lifetime itself (the rule's `bypass_by_default`).
    pub stated_only: bool,
    /// The request headers a cache rule made part of the key (lower case),
    /// which the origin's `Vary` may name too.
    pub keyed: &'a [String],
    /// The request headers the zone keeps copies by where an answer names
    /// them in `Vary` (`cache_vary_headers`, see crate::edge::vary).
    pub varies: &'a [String],
    /// Cache Deception Armor (see [`static_path`] and [`page_like`]) for what
    /// is cached for its extension alone.
    pub armor: bool,
}

/// Why an answer was not kept, or not looked for in the cache: a code the
/// request log and the cache analysis carry (docs/api.md lists them).
/// Set on a response as an extension; never sent to visitors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Why(pub &'static str);

/// [`judge`] with a rule that says no more than `force` and `ttl`, without
/// the reason.
pub fn decide(path: &str, status: StatusCode, headers: &HeaderMap, force: bool, ttl: Option<u64>, keyed: &[String], armor: bool) -> Decision {
    judge(path, status, headers, &Policy { force, ttl, keyed, armor, ..Policy::default() }).0
}

/// What to do with an origin's answer to a request for `path`, and for one
/// that is not kept, why ([`Why`]'s code; empty for [`Decision::Store`]).
pub fn judge(path: &str, status: StatusCode, headers: &HeaderMap, policy: &Policy<'_>) -> (Decision, &'static str) {
    let cc = directives(headers);
    let has = |name: &str| cc.iter().any(|(k, _)| k == name);
    let secs = |name: &str| cc.iter().find(|(k, _)| k == name).and_then(|(_, v)| v.as_ref()?.parse::<u64>().ok());
    // what the origin forbids, in its own words
    let forbidden = [("no-store", "no_store"), ("private", "private"), ("no-cache", "no_cache")].into_iter().find(|(d, _)| has(d)).map(|(_, why)| why);

    // a stream of events never ends, and is for the one who opened it
    if media_type(headers) == "text/event-stream" {
        return (Decision::Dynamic, "stream");
    }
    let file = static_path(path, policy.armor);
    let deceived = file && policy.armor && page_like(headers);
    // (a lifetime told to caches alone means them, as `s-maxage` does)
    let explicit = has("public") || secs("s-maxage").is_some() || (targeted(headers) && secs("max-age").is_some());
    if !(file && !deceived) && !explicit && !policy.force {
        return (Decision::Dynamic, if deceived { "page_as_file" } else { forbidden.unwrap_or("not_static") });
    }
    let by_status = policy.by_status.iter().find(|t| t.covers(status.as_u16())).map(|t| t.value);
    let ttl = match by_status {
        Some(value) if value <= 0 => return (Decision::Bypass, "status"),
        Some(value) => Some(value as u64),
        None => policy.ttl,
    };
    let default_ttl = match status.as_u16() {
        200 | 206 => 7200,
        301 | 308 => 1200,
        404 | 410 => 180,
        _ if by_status.is_some() => 0, // (`ttl` is set)
        _ => return (Decision::Dynamic, "status"),
    };
    if status == StatusCode::PARTIAL_CONTENT {
        return (Decision::Bypass, "range");
    }
    if let Some(why) = forbidden.filter(|_| ttl.is_none()) {
        return (Decision::Bypass, why);
    }
    if headers.contains_key(header::SET_COOKIE) {
        return (Decision::Bypass, "set_cookie");
    }
    // Only `Vary` on what is part of the key is supported: `Accept-Encoding`,
    // the headers a cache rule added to it, and those the zone keeps copies by.
    let by = super::vary::names_of(headers, policy.keyed);
    if !by.iter().all(|name| super::vary::allows(policy.varies, name)) {
        return (Decision::Bypass, "vary");
    }
    // An answer to other sites' pages that lets them send the visitor's cookies along
    // may be made for that visitor: kept only where the origin or a rule says it may be.
    let with_credentials = headers.get(header::ACCESS_CONTROL_ALLOW_CREDENTIALS).is_some_and(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"true"));
    if !by.is_empty() && with_credentials && !explicit && !policy.force {
        return (Decision::Bypass, "vary");
    }
    // of a lifetime the origin gave, what the caches before this one used up is gone
    let stated = stated_lifetime(headers).map(|t| t.saturating_sub(given_age(headers)));
    if ttl.is_none() && stated.is_none() && policy.stated_only {
        return (Decision::Bypass, "no_lifetime");
    }
    match ttl.or(stated).unwrap_or(default_ttl) {
        0 => (Decision::Bypass, "expired"),
        ttl => (Decision::Store(Duration::from_secs(ttl.min(31_536_000))), ""),
    }
}

/// The media type of an answer, lower case, without its parameters.
fn media_type(headers: &HeaderMap) -> String {
    let ctype = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    ctype.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

/// How long an answer's `Expires` keeps it fresh, counted from its `Date`
/// (or now): 0 for one already past or not a date (which RFC 9111 reads as
/// already expired, as `Expires: 0`), None without the header.
fn expires_in(headers: &HeaderMap) -> Option<u64> {
    let expires = headers.get(header::EXPIRES)?;
    let Some(at) = http_date(expires) else { return Some(0) };
    let now = headers.get(header::DATE).and_then(http_date).unwrap_or_else(|| chrono::Utc::now().timestamp());
    Some(at.saturating_sub(now).max(0) as u64)
}

/// Does an entry count as an object of its own (what a purge reports)?
/// The chunks of an object kept in chunks do not: they go with it.
pub(super) fn is_object(piece: &Option<Piece>) -> bool {
    !matches!(piece, Some(Piece::Chunk { .. }))
}

#[derive(Default)]
struct Inner {
    /// Entry, when it was last used (a tick of `clock`), and whether it is
    /// protected: asked for again since it was stored (see [`PROTECTED`]).
    map: HashMap<String, (Arc<Entry>, u64, bool)>,
    bytes: usize,
    clock: u64,
}

/// The memory tier is a segmented LRU: an entry is stored on probation and
/// becomes protected once it is asked for again. When room is needed,
/// expired entries go first, then those on probation, least recently used
/// first, and only then protected ones; protected entries take at most this
/// share of the tier (fifths), the least recently used of them going back to
/// probation beyond it. A crawler walking a site, or a burst of objects
/// asked for once, then pushes out other objects asked for once, not those
/// the site's visitors keep coming back to.
const PROTECTED: usize = 4;

pub struct Cache {
    inner: Mutex<Inner>,
    max_bytes: usize,
    disk: Option<Disk>,
    fills: Mutex<Fills>,
    /// Which purges came when: an answer asked for before a purge is not
    /// kept after it (see [`Cache::moment`]).
    purges: Arc<Mutex<Purges>>,
    /// What the purges of the configuration took here (see [`PurgeLog`]).
    purge_log: Mutex<PurgeLog>,
}

/// The latest purges, counted, and what each was to take.
#[derive(Default)]
struct Purges {
    count: u64,
    /// The count when everything was last forgotten.
    all: u64,
    latest: std::collections::VecDeque<PurgeMade>,
    /// For the purges no longer in `latest`, by zone: the count and time of
    /// the last. They are taken to have named everything of the zone.
    before: HashMap<String, (u64, Instant)>,
}

struct PurgeMade {
    n: u64,
    at: Instant,
    zone_id: String,
    takes: Takes,
}

/// What a purge takes of its zone.
enum Takes {
    All,
    /// URLs, or with `true` prefixes, in [`purge_form`].
    Urls(Vec<String>, bool),
    Tags(Vec<String>),
}

/// Purges remembered with what they name, and names remembered of one.
const PURGES_KEPT: usize = 256;
const PURGE_NAMES_KEPT: usize = 1000;

impl Takes {
    fn url(&self, url: &str) -> bool {
        match self {
            Takes::All => true,
            Takes::Urls(wanted, prefix) => url_wanted(wanted, *prefix, url),
            Takes::Tags(_) => false,
        }
    }
    fn takes(&self, url: &str, headers: &HeaderMap) -> bool {
        match self {
            Takes::Tags(tags) => tags_of(headers).iter().any(|t| tags.contains(t)),
            _ => self.url(url),
        }
    }
}

/// Is a kept `url` one of the purged ones (`wanted`, in [`purge_form`])?
fn url_wanted(wanted: &[String], prefix: bool, url: &str) -> bool {
    if prefix {
        let url = purge_form(url, false);
        return wanted.iter().any(|w| url.starts_with(w.as_str()));
    }
    let url = purge_form(url, true);
    let path = url.split_once('?').map_or(url.as_str(), |(p, _)| p);
    wanted.iter().any(|w| *w == url || (!w.contains('?') && w == path))
}

impl Purges {
    /// Did no purge since `moment` name this entry?
    fn spared(&self, entry: &Entry, moment: Moment) -> bool {
        self.spares(&entry.zone_id, &entry.url, &entry.headers, moment)
    }

    fn spares(&self, zone_id: &str, url: &str, headers: &HeaderMap, moment: Moment) -> bool {
        if self.count <= moment.0 {
            return true;
        }
        self.all <= moment.0
            && self.before.get(zone_id).is_none_or(|(n, _)| *n <= moment.0)
            && !self.latest.iter().rev().take_while(|p| p.n > moment.0).any(|p| p.zone_id == zone_id && p.takes.takes(url, headers))
    }

    fn add(&mut self, zone_id: Option<&str>, takes: Takes) {
        self.count += 1;
        let n = self.count;
        let Some(zone_id) = zone_id else {
            self.all = n;
            return;
        };
        let takes = match takes {
            Takes::Urls(names, _) | Takes::Tags(names) if names.len() > PURGE_NAMES_KEPT => Takes::All,
            other => other,
        };
        self.latest.push_back(PurgeMade { n, at: Instant::now(), zone_id: zone_id.to_string(), takes });
        while self.latest.len() > PURGES_KEPT {
            if let Some(old) = self.latest.pop_front() {
                self.before.insert(old.zone_id, (old.n, old.at));
            }
        }
    }
}

/// A point in the order of purges ([`Cache::moment`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Moment(u64);

/// What became of an answer handed to the cache.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    Yes,
    /// It is compressed in a way the visitor did not ask for (see [`Cache::put`]).
    Coding,
    /// A purge that names it came after it was asked for.
    Purged,
}

impl Kept {
    /// [`Why`]'s code for an answer that was not kept.
    pub fn why(self) -> Option<&'static str> {
        match self {
            Kept::Yes => None,
            Kept::Coding => Some("encoding"),
            Kept::Purged => Some("purged"),
        }
    }

    /// Are the requests waiting for this fetch to look again, and one of
    /// them to fetch for the others? (After a purge the next answer can be kept.)
    pub fn look_again(self) -> bool {
        matches!(self, Kept::Yes | Kept::Purged)
    }
}

/// The purges recorded in the configuration that this node applied, and
/// how many objects each one took here, newest last: the node tells them
/// in its status, so the node that took a purge can say what it did on
/// every node and not only on its own.
#[derive(Default)]
pub struct PurgeLog {
    done: std::collections::VecDeque<PurgeDone>,
    /// Applied since the node last told its status.
    news: bool,
    /// Those the configuration held when this process started: they have
    /// nothing to take here any more.
    before: std::collections::HashSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgeDone {
    pub id: String,
    pub objects: usize,
    /// When it was applied here (unix ms).
    pub at: u64,
}

/// How many applied purges a node keeps telling (the configuration keeps
/// the last 50; the panel asks about one just made).
const PURGES_TOLD: usize = 20;

/// How long a request waits for another one's fetch of the same object
/// before it goes to the origin itself.
pub const FILL_WAIT: Duration = Duration::from_secs(20);
/// After a fetch whose answer was not kept (not cacheable, an error, a
/// visitor gone): for how long requests for that key do not wait for one
/// another, so that they are not queued one after the other behind it.
const PASS_FOR: Duration = Duration::from_secs(10);

/// The fetches from the origin under way, by key (see [`Cache::join_fill`]).
#[derive(Default)]
struct Fills {
    running: HashMap<String, Told>,
    passed: HashMap<String, Instant>,
    /// When `passed` was last cleared of what ran out.
    pruned: Option<Instant>,
}

/// Keys kept in `passed` at most: a flood of keys asked for once (a query
/// string made up per request) must neither grow it without end nor make
/// every request walk all of it under the lock. A key that finds no room
/// only means that requests for it wait for one another, as for any other.
const MAX_PASSED: usize = 8192;

/// How those waiting for a fetch hear of it: when it is over (the sender is
/// gone), or before, when its answer is passed on as it comes (crate::edge::filling).
pub type Told = tokio::sync::watch::Receiver<Option<Arc<super::filling::Filling>>>;

/// What a request that missed is to do (see [`Cache::join_fill`]).
pub enum Join {
    /// Fetch it: the others wait until this is dropped.
    Lead(FillGuard),
    /// Another request is fetching it: wait for it to say something (a
    /// [`Told`] that ends: that fetch is over), then look again.
    Wait(Told),
    /// Fetch it without the others waiting (its last fetch was not kept).
    Alone,
}

/// The fetch of one key by the request holding it. Dropped, it lets those
/// waiting look again; unless [`FillGuard::kept`] was called, they then go
/// to the origin each on their own for a while.
pub struct FillGuard {
    cache: Arc<Cache>,
    key: String,
    kept: bool,
    done: tokio::sync::watch::Sender<Option<Arc<super::filling::Filling>>>,
}

impl FillGuard {
    /// The answer is passed on as it comes: those waiting may have it from there.
    pub fn publish(&self, filling: Arc<super::filling::Filling>) {
        self.done.send_replace(Some(filling));
    }

    /// What the origin answered was put in the cache: those waiting will find it.
    pub fn kept(&mut self) {
        self.kept = true;
    }
}

impl Drop for FillGuard {
    fn drop(&mut self) {
        let mut fills = self.cache.fills.lock().unwrap();
        fills.running.remove(&self.key);
        if !self.kept {
            let now = Instant::now();
            let due = fills.pruned.is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1));
            if fills.passed.len() >= MAX_PASSED / 2 && due {
                fills.passed.retain(|_, until| *until > now);
                fills.pruned = Some(now);
            }
            if fills.passed.len() < MAX_PASSED || fills.passed.contains_key(&self.key) {
                fills.passed.insert(self.key.clone(), now + PASS_FOR);
            }
        }
        // (the sender goes after this: those waiting wake with the key already free)
    }
}

pub(super) fn unix_ms(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

impl Cache {
    pub fn new(max_bytes: usize) -> Self {
        Cache { inner: Mutex::default(), max_bytes, disk: None, fills: Mutex::default(), purges: Default::default(), purge_log: Mutex::default() }
    }

    /// With a disk tier of `disk_bytes` in `dir`: what is already there is
    /// loaded (its index; bodies are read when asked for).
    pub fn with_disk(max_bytes: usize, dir: PathBuf, disk_bytes: usize) -> std::io::Result<Self> {
        let purges: Arc<Mutex<Purges>> = Default::default();
        Ok(Cache {
            inner: Mutex::default(),
            max_bytes,
            disk: Some(Disk::open(dir, disk_bytes, purges.clone())?),
            fills: Mutex::default(),
            purges,
            purge_log: Mutex::default(),
        })
    }

    /// Note that the purge `id` of the configuration took `objects` here
    /// (added up when it is applied in more than one go).
    pub fn note_purge(&self, id: &str, objects: usize) {
        let mut log = self.purge_log.lock().unwrap();
        let at = unix_ms(SystemTime::now());
        match log.done.iter_mut().find(|d| d.id == id) {
            Some(done) => {
                done.objects += objects;
                done.at = at;
            }
            None => {
                log.done.push_back(PurgeDone { id: id.to_string(), objects, at });
                while log.done.len() > PURGES_TOLD {
                    log.done.pop_front();
                }
            }
        }
        log.news = true;
    }

    /// What the purge `id` took here, if this node applied it.
    pub fn purged(&self, id: &str) -> Option<usize> {
        self.purge_log.lock().unwrap().done.iter().find(|d| d.id == id).map(|d| d.objects)
    }

    /// The purges the configuration held when this process started.
    pub fn purges_before(&self, ids: impl Iterator<Item = String>) {
        self.purge_log.lock().unwrap().before.extend(ids);
    }

    /// Has the purge `id` reached this node (nothing it names is left here)?
    pub fn heard_of_purge(&self, id: &str) -> bool {
        let log = self.purge_log.lock().unwrap();
        log.before.contains(id) || log.done.iter().any(|d| d.id == id)
    }

    /// The purges applied here, newest last.
    pub fn purges_done(&self) -> Vec<PurgeDone> {
        self.purge_log.lock().unwrap().done.iter().cloned().collect()
    }

    /// Was a purge applied since this was last asked (with `take`, the
    /// news is then told)?
    pub fn purge_news(&self, take: bool) -> bool {
        let mut log = self.purge_log.lock().unwrap();
        let news = log.news;
        if take {
            log.news = false;
        }
        news
    }

    /// Now, in the order of purges. Taken before the origin is asked and
    /// given with its answer ([`Cache::put_since`]): when a purge that names
    /// it came in between, the answer may be what the purge was to take, and
    /// is not kept.
    pub fn moment(&self) -> Moment {
        Moment(self.purges.lock().unwrap().count)
    }

    /// Did no purge name an answer with these headers since `moment`?
    pub fn spares(&self, zone_id: &str, url: &str, headers: &HeaderMap, moment: Moment) -> bool {
        self.purges.lock().unwrap().spares(zone_id, url, headers, moment)
    }

    /// Would [`Cache::put`] keep an answer with these headers under `key`
    /// (its coding is one every request with that key takes)?
    pub fn takes_coding(key: &str, headers: &HeaderMap) -> bool {
        let coding = headers.get(header::CONTENT_ENCODING).map(|v| v.to_str().unwrap_or("?").trim().to_ascii_lowercase());
        coding.is_none_or(|c| c == "identity" || bucket_allows(key, &c))
    }

    /// May a purge within the last `window` have named this URL (`host/path?query`)?
    /// One by tag always may: the tags are on the answer.
    pub fn purged_lately(&self, zone_id: &str, url: &str, window: Duration) -> bool {
        let purges = self.purges.lock().unwrap();
        purges.before.get(zone_id).is_some_and(|(_, at)| at.elapsed() < window)
            || purges.latest.iter().rev().take_while(|p| p.at.elapsed() < window).any(|p| p.zone_id == zone_id && (matches!(p.takes, Takes::Tags(_)) || p.takes.url(url)))
    }

    /// Count a purge (of one zone, or of everything), before anything is
    /// taken: whoever puts an entry checks the count under the lock of the
    /// tier it puts it in, so an entry is either refused or taken by the purge.
    fn purging(&self, zone_id: Option<&str>, takes: Takes) {
        self.purges.lock().unwrap().add(zone_id, takes);
    }

    /// Requests that miss the same key together go to the origin once: the
    /// first leads, the others wait for it and are answered from what it
    /// kept (request collapsing). Keys whose last fetch was not kept are
    /// fetched by each request on its own for a while.
    pub fn join_fill(self: &Arc<Self>, key: &str) -> Join {
        let mut fills = self.fills.lock().unwrap();
        if fills.passed.get(key).is_some_and(|until| *until > Instant::now()) {
            return Join::Alone;
        }
        if let Some(rx) = fills.running.get(key) {
            return Join::Wait(rx.clone());
        }
        let (tx, rx) = tokio::sync::watch::channel(None);
        fills.running.insert(key.to_string(), rx);
        Join::Lead(FillGuard { cache: self.clone(), key: key.to_string(), kept: false, done: tx })
    }

    /// Bytes and objects held, and the size it may grow to (the disk tier's
    /// when there is one: it holds everything the memory tier does).
    pub fn usage(&self) -> (usize, usize, usize) {
        if let Some(disk) = &self.disk {
            let index = disk.index.lock().unwrap();
            return (index.bytes, index.map.len(), disk.max_bytes);
        }
        let inner = self.inner.lock().unwrap();
        (inner.bytes, inner.map.len(), self.max_bytes)
    }

    /// Forget everything, Cache Reserve included.
    pub fn clear(&self) {
        self.purging(None, Takes::All);
        let mut inner = self.inner.lock().unwrap();
        inner.map.clear();
        inner.bytes = 0;
        drop(inner);
        if let Some(disk) = &self.disk {
            disk.clear();
        }
        if let Some(reserve) = self.reserve() {
            reserve.clear();
        }
    }

    /// Put Cache Reserve below the disk tier: from now on what the disk
    /// tier lets go of the zones [`Cache::set_reserve_zones`] names is kept
    /// there. It needs the disk tier (it takes that tier's files as they
    /// are); without one, or a second time, it is handed back.
    pub fn attach_reserve(&self, reserve: Reserve) -> Result<(), Reserve> {
        match &self.disk {
            Some(disk) => disk.reserve.set(reserve),
            None => Err(reserve),
        }
    }

    fn reserve(&self) -> Option<&Reserve> {
        self.disk.as_ref()?.reserve.get()
    }

    /// The zones whose objects go to Cache Reserve and are read back from
    /// it (their setting `cache_reserve` is on); every other zone's stay
    /// where they are until they age out or are purged.
    pub fn set_reserve_zones(&self, zones: std::collections::HashSet<String>) {
        if let Some(reserve) = self.reserve() {
            reserve.set_zones(zones);
        }
    }

    /// Bytes and objects in Cache Reserve and the size it may grow to, if
    /// there is one.
    pub fn reserve_usage(&self) -> Option<(u64, usize, u64)> {
        self.reserve().map(Reserve::usage)
    }

    pub(crate) fn memory_get(&self, key: &str) -> Option<Arc<Entry>> {
        let mut inner = self.inner.lock().unwrap();
        inner.clock += 1;
        let now = inner.clock;
        let slot = inner.map.get_mut(key)?;
        slot.1 = now;
        slot.2 = true;
        Some(slot.0.clone())
    }

    /// From memory only; returns the entry even when stale (check
    /// [`Entry::fresh`]). Of the copies the visitor may have (see
    /// [`candidates`]), the first fresh one, else the first there is.
    pub fn get(&self, key: &str) -> Option<Arc<Entry>> {
        let mut stale = None;
        for k in candidates(key) {
            if let Some(entry) = self.memory_get(&k) {
                if entry.fresh() {
                    return Some(entry);
                }
                stale.get_or_insert(entry);
            }
        }
        stale
    }

    /// From memory, else from disk (then kept in memory again), else from
    /// Cache Reserve (then kept on disk and in memory again).
    pub async fn lookup(&self, key: &str) -> Option<Arc<Entry>> {
        if let Some(hit) = self.get(key) {
            return Some(hit);
        }
        self.disk.as_ref()?;
        let candidates = candidates(key);
        for k in &candidates {
            if let Some(entry) = self.from_disk(k.clone()).await {
                return Some(entry);
            }
        }
        for k in candidates {
            if let Some(entry) = self.read_reserve(k).await {
                return Some(entry);
            }
        }
        None
    }

    /// Exactly the entry under `key` (no shared uncompressed copy is looked
    /// for), from memory, else from disk, else from Cache Reserve: the
    /// chunks of an object, whose keys must never lead to another entry.
    pub async fn lookup_exact(&self, key: &str) -> Option<Arc<Entry>> {
        if let Some(hit) = self.memory_get(key) {
            return Some(hit);
        }
        match self.from_disk(key.to_string()).await {
            Some(hit) => Some(hit),
            None => self.read_reserve(key.to_string()).await,
        }
    }

    /// The entry under `key` on disk, read back into memory. An index entry
    /// whose file cannot be read is forgotten.
    async fn from_disk(&self, key: String) -> Option<Arc<Entry>> {
        let disk = self.disk.as_ref()?;
        let moment = self.moment();
        let file = disk.file_of(&key)?;
        let read = tokio::task::spawn_blocking(move || Disk::read(&file)).await.ok().flatten();
        match read {
            Some(entry) => {
                let entry = Arc::new(entry);
                // (asked for again since the disk tier took it: no one-off; and when a purge
                // came while it was read, it may be what the purge took: not given out)
                self.memory_put(key, entry.clone(), true, moment, false).then_some(entry)
            }
            None => {
                disk.forget(&key);
                None
            }
        }
    }

    /// The entry under `key` in Cache Reserve (of a zone that has it on),
    /// put back on disk and in memory. It is given out only when no purge
    /// came while it was read: a purge must not be undone by a read that
    /// was under way.
    async fn read_reserve(&self, key: String) -> Option<Arc<Entry>> {
        let reserve = self.reserve()?;
        let moment = self.moment();
        let (file, epoch) = reserve.find(&key)?;
        let path = file.clone();
        let Some(entry) = tokio::task::spawn_blocking(move || read_file(&path)).await.ok().flatten() else {
            reserve.forget(&key);
            return None;
        };
        if !reserve.confirm(&key, &file, epoch) {
            return None;
        }
        let entry = Arc::new(entry);
        self.memory_put(key, entry.clone(), false, moment, true).then_some(entry)
    }

    /// The key under which [`Cache::put`] keeps an uncompressed answer to a
    /// request with this key (one copy for every compression). An object
    /// kept in chunks is always uncompressed: its entry is kept there, and
    /// its chunk keys start with it.
    pub fn shared_key(key: &str) -> String {
        identity_key(key).unwrap_or_else(|| key.to_string())
    }

    /// Keep an answer to a request with this key. An uncompressed one goes
    /// under the shared key; a compressed one only under a key whose
    /// compression part names its coding, else it is not kept at all: an
    /// origin that sends zstd, deflate or several codings to a visitor that
    /// did not ask for them (or gzip to one that sent no Accept-Encoding)
    /// must not have that body served to the next visitor from the cache.
    ///
    /// A compressed one is kept under the key of its coding alone
    /// (`…|ae=br`), where every visitor that takes that coding finds it
    /// (see [`candidates`]): not one copy per Accept-Encoding header, so
    /// Chrome (`gzip, deflate, br, zstd`) and Safari (`gzip, deflate, br`)
    /// share the brotli copy the origin made for either.
    pub fn put(&self, key: String, entry: Entry) -> Kept {
        self.put_since(key, entry, self.moment())
    }

    /// [`Cache::put`] of an answer asked for at `moment`.
    pub fn put_since(&self, key: String, entry: Entry, moment: Moment) -> Kept {
        let coding = entry.headers.get(header::CONTENT_ENCODING).map(|v| v.to_str().unwrap_or("?").trim().to_ascii_lowercase());
        let key = match (identity_key(&key), &coding) {
            // an uncompressed answer serves every client
            (Some(shared), None) => shared,
            _ => key,
        };
        let key = match coding.filter(|c| c != "identity") {
            Some(coding) if !bucket_allows(&key, &coding) => return Kept::Coding,
            Some(coding) => coding_key(&key, &coding).unwrap_or(key),
            None => key,
        };
        self.put_exact_since(key, entry, moment)
    }

    /// Keep `entry` under exactly `key`: unlike [`Cache::put`], an
    /// uncompressed one is not moved to the shared key.
    pub fn put_exact(&self, key: String, entry: Entry) {
        self.put_exact_since(key, entry, self.moment());
    }

    /// [`Cache::put_exact`] of an answer asked for at `moment`.
    pub fn put_exact_since(&self, key: String, entry: Entry, moment: Moment) -> Kept {
        if self.memory_put(key, Arc::new(entry), false, moment, true) { Kept::Yes } else { Kept::Purged }
    }

    /// [`Cache::put_exact_since`] in memory alone: not on disk, so that a
    /// script that keeps a great deal pushes nothing of others off it, and
    /// what [`Cache::remove`] took does not come back from a write under way.
    /// One too large for memory is not kept; what was under `key` is gone.
    pub fn put_in_memory(&self, key: String, entry: Entry, moment: Moment) -> bool {
        if slot_size(&key, &entry) > self.max_bytes {
            self.remove(&key);
            return false;
        }
        self.memory_put(key, Arc::new(entry), false, moment, false)
    }

    /// Keep `entry`, asked for at `moment`, in memory, protected or on
    /// probation (see [`PROTECTED`]; one that replaces a protected entry stays
    /// protected), and with `to_disk` on disk where the disk tier takes it.
    /// False when a purge that names it came since: then nothing is kept.
    fn memory_put(&self, key: String, entry: Arc<Entry>, protected: bool, moment: Moment, to_disk: bool) -> bool {
        let mut inner = self.inner.lock().unwrap();
        if !self.purges.lock().unwrap().spared(&entry, moment) {
            return false;
        }
        if let Some(disk) = self.disk.as_ref().filter(|_| to_disk) {
            if entry.ttl >= Duration::from_secs(30) && entry.size() <= disk.max_bytes / 8 {
                disk.write(key.clone(), entry.clone(), moment);
            }
        }
        let size = slot_size(&key, &entry);
        if size > self.max_bytes {
            return true;
        }
        inner.clock += 1;
        let now = inner.clock;
        let old = inner.map.get(&key).map(|(old, _, was)| (slot_size(&key, old), *was));
        let protected = protected || old.is_some_and(|(_, was)| was);
        inner.map.insert(key, (entry, now, protected));
        inner.bytes = inner.bytes - old.map_or(0, |(sz, _)| sz) + size;
        if inner.bytes > self.max_bytes {
            let inner = &mut *inner;
            // Protected entries beyond their share go back to probation, the least
            // recently used first: those used at or before `demoted` are on probation now.
            let mut protected: Vec<(u64, usize)> = inner.map.iter().filter(|(_, (e, _, p))| *p && e.holds_place()).map(|(k, (e, used, _))| (*used, slot_size(k, e))).collect();
            let mut held: usize = protected.iter().map(|(_, sz)| sz).sum();
            let share = self.max_bytes / 5 * PROTECTED;
            let mut demoted = 0;
            if held > share {
                protected.sort_unstable_by_key(|(used, _)| *used);
                for (used, sz) in protected {
                    if held <= share {
                        break;
                    }
                    held -= sz;
                    demoted = used;
                }
            }
            // The order entries go in: expired first, then on probation, then
            // protected, each the least recently used first.
            let rank = |e: &Entry, used: u64, protected: bool| (e.holds_place(), protected && used > demoted, used);
            // Then the entries in that order (no copy of their keys is made) until 10%
            // is free, up to the last one that has to go, then all those up to it.
            let mut all: Vec<((bool, bool, u64), usize)> = inner.map.iter().map(|(k, (e, used, p))| (rank(e, *used, *p), slot_size(k, e))).collect();
            all.sort_unstable_by_key(|(rank, _)| *rank);
            let goal = self.max_bytes / 10 * 9;
            let mut left = inner.bytes;
            let mut last = None;
            for (rank, sz) in all {
                if left <= goal {
                    break;
                }
                left -= sz;
                last = Some(rank);
            }
            if let Some(last) = last {
                let mut bytes = inner.bytes;
                // (an entry that went stale meanwhile may go too)
                inner.map.retain(|k, (e, used, p)| {
                    let goes = rank(e, *used, *p) <= last;
                    if goes {
                        bytes -= slot_size(k, e);
                    } else if *used <= demoted {
                        *p = false;
                    }
                    !goes
                });
                inner.bytes = bytes;
            }
        }
        true
    }

    /// Forget every copy a request with this key may be answered from.
    pub fn remove_copies(&self, key: &str) {
        for k in candidates(key) {
            self.remove(&k);
        }
    }

    /// Forget the entry under exactly `key`, in memory, on disk and in
    /// Cache Reserve.
    pub fn remove(&self, key: &str) {
        let mut inner = self.inner.lock().unwrap();
        if let Some((old, _, _)) = inner.map.remove(key) {
            inner.bytes -= slot_size(key, &old);
        }
        drop(inner);
        if let Some(disk) = &self.disk {
            disk.forget(key);
        }
        if let Some(reserve) = self.reserve() {
            reserve.forget(key);
        }
    }

    /// Take the zone's entries whose URL `takes` names.
    fn remove_where(&self, zone_id: &str, takes: &dyn Fn() -> Takes) -> usize {
        self.purging(Some(zone_id), takes());
        let takes = takes();
        let pred = |zone: &str, url: &str| zone == zone_id && takes.url(url);
        let mut inner = self.inner.lock().unwrap();
        let mut gone = 0;
        inner.map.retain(|_, (e, _, _)| {
            let doomed = pred(&e.zone_id, &e.url);
            gone += usize::from(doomed && is_object(&e.piece));
            !doomed
        });
        inner.bytes = inner.map.iter().map(|(k, (e, _, _))| slot_size(k, e)).sum();
        drop(inner);
        if let Some(disk) = &self.disk {
            gone = gone.max(disk.remove_where(&|m| pred(&m.zone_id, &m.url)));
        }
        // after the disk tier: what it was letting go meanwhile is dropped too (see crate::edge::reserve)
        if let Some(reserve) = self.reserve() {
            gone = gone.max(reserve.remove_where(&|zone, url, _| pred(zone, url)));
        }
        gone
    }

    /// Purge what the origin tagged (its `Cache-Tag` header) with one of `tags`.
    pub fn purge_tags(&self, zone_id: &str, tags: &[String]) -> usize {
        if tags.is_empty() {
            return 0;
        }
        let hit = |have: &[String]| have.iter().any(|t| tags.contains(t));
        self.purging(Some(zone_id), Takes::Tags(tags.to_vec()));
        let mut inner = self.inner.lock().unwrap();
        let mut gone = 0;
        inner.map.retain(|_, (e, _, _)| {
            let doomed = e.zone_id == zone_id && hit(&tags_of(&e.headers));
            gone += usize::from(doomed && is_object(&e.piece));
            !doomed
        });
        inner.bytes = inner.map.iter().map(|(k, (e, _, _))| slot_size(k, e)).sum();
        drop(inner);
        if let Some(disk) = &self.disk {
            gone = gone.max(disk.remove_where(&|m| m.zone_id == zone_id && hit(&m.tags)));
        }
        if let Some(reserve) = self.reserve() {
            gone = gone.max(reserve.remove_where(&|zone, _, tags| zone == zone_id && hit(tags)));
        }
        gone
    }

    pub fn purge_zone(&self, zone_id: &str) -> usize {
        self.remove_where(zone_id, &|| Takes::All)
    }

    /// Purge by full URL (`https://host/path?query`) or URL prefix.
    ///
    /// A URL is matched as the cache keys it: its host in any case, with or
    /// without the default port, and without the tracking parameters
    /// (`utm_*`, `fbclid` and the like, which a zone may leave out of its
    /// keys: the copy kept for `/?utm_source=x` is the one every visitor of
    /// `/` gets). A URL without a query string also takes the copies of its
    /// path kept with one (`/app.js` takes `/app.js?v=3`), which is also
    /// what a cache rule that ignores the query string keeps for `/app.js`.
    pub fn purge_urls(&self, zone_id: &str, urls: &[String], prefix: bool) -> usize {
        let wanted: Vec<String> = urls.iter().map(|u| purge_form(u, !prefix)).filter(|u| !u.is_empty()).collect();
        if wanted.is_empty() {
            return 0;
        }
        self.remove_where(zone_id, &|| Takes::Urls(wanted.clone(), prefix))
    }

    /// Wait until what was handed to the disk tier is written, and what it
    /// let go of is in Cache Reserve (tests, shutdown).
    pub fn flush(&self) {
        if let Some(disk) = &self.disk {
            let (tx, rx) = mpsc::channel();
            if disk.jobs.lock().unwrap().send(Job::Flush(tx)).is_ok() {
                let _ = rx.recv_timeout(Duration::from_secs(10));
            }
        }
        if let Some(reserve) = self.reserve() {
            reserve.flush();
        }
    }
}

// ------------------------------------------------------------- disk tier ----

/// What a cache file starts with (after a 4-byte length). Cache Reserve
/// (crate::edge::reserve) keeps the disk tier's files as they are, so it
/// reads them with [`read_head`] and [`read_file`] too.
#[derive(Serialize, Deserialize)]
pub(super) struct FileHead {
    pub(super) key: String,
    status: u16,
    pub(super) headers: Vec<(String, String)>,
    /// Those whose values are not UTF-8.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    raw_headers: Vec<(String, Vec<u8>)>,
    /// When it was stored, and for how long it is fresh (ms).
    pub(super) stored_ms: u64,
    pub(super) ttl_ms: u64,
    pub(super) zone_id: String,
    pub(super) url: String,
    /// Left out for an entry that is not part of an object kept in chunks,
    /// so such files are written exactly as before chunks existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) piece: Option<Piece>,
}

impl FileHead {
    /// The origin's `Cache-Tag`s.
    pub(super) fn tags(&self) -> Vec<String> {
        split_tags(self.headers.iter().filter(|(n, _)| n == "cache-tag").map(|(_, v)| v.as_str()))
    }
    /// Can the origin be asked whether it changed (see [`Entry::has_validator`])?
    pub(super) fn has_validator(&self) -> bool {
        self.headers.iter().any(|(n, _)| n == "etag" || n == "last-modified")
    }
}

/// The head of a cache file and the file's size.
pub(super) fn read_head(path: &std::path::Path) -> Option<(FileHead, usize)> {
    Disk::head(path)
}

/// The entry a cache file holds.
pub(super) fn read_file(path: &std::path::Path) -> Option<Entry> {
    Disk::read(path)
}

/// Objects the disk tier keeps at most, whatever their size: each costs an
/// entry in memory and a file (an inode, a block) besides its bytes, and a
/// flood of small objects (404s at made-up paths) must not fill those.
const MAX_DISK_ENTRIES: usize = 400_000;

impl Meta {
    /// What the entry takes of the disk tier's budget: its file as the disk
    /// stores it (whole blocks) and its share of the index in memory.
    fn charge(&self) -> usize {
        self.size.div_ceil(4096) * 4096 + self.url.len() * 2 + self.file.as_os_str().len() + 256
    }
}

struct Meta {
    file: PathBuf,
    size: usize,
    zone_id: String,
    url: String,
    /// The origin's `Cache-Tag`s.
    tags: Vec<String>,
    used: u64,
    /// A chunk of an object kept in chunks: not counted as an object of its own.
    chunk: bool,
    /// When it was stored and for how long it is fresh (ms), and whether it
    /// can be revalidated: what Cache Reserve asks before taking it.
    stored_ms: u64,
    ttl_ms: u64,
    validator: bool,
}

impl Meta {
    /// What Cache Reserve is handed when the disk tier lets this go.
    fn handover(self, key: String) -> Handover {
        Handover { key, file: self.file, size: self.size as u64, zone_id: self.zone_id, url: self.url, tags: self.tags, chunk: self.chunk, stored_ms: self.stored_ms }
    }
}

#[derive(Default)]
struct Index {
    map: HashMap<String, Meta>,
    bytes: usize,
    clock: u64,
}

enum Job {
    /// (with when the origin was asked for it)
    Write(String, Arc<Entry>, Moment),
    Remove(Vec<PathBuf>),
    Flush(mpsc::Sender<()>),
}

struct Disk {
    dir: PathBuf,
    max_bytes: usize,
    index: Arc<Mutex<Index>>,
    jobs: Mutex<mpsc::Sender<Job>>,
    /// Cache Reserve, once attached; the writer hands it what it evicts.
    reserve: Arc<OnceLock<Reserve>>,
}

/// Kept on disk this long past expiry, to be served when the origin fails
/// (or while it is asked again): as long as a rule may allow.
pub(super) fn keep_until(stored_ms: u64, ttl_ms: u64) -> u64 {
    stored_ms + ttl_ms + STALE_MAX * 1000
}

impl Disk {
    fn open(dir: PathBuf, max_bytes: usize, purges: Arc<Mutex<Purges>>) -> std::io::Result<Disk> {
        std::fs::create_dir_all(&dir)?;
        let now = unix_ms(SystemTime::now());
        let mut index = Index::default();
        let mut found: Vec<(u64, String, Meta)> = Vec::new();
        for item in std::fs::read_dir(&dir)?.flatten() {
            let path = item.path();
            let name = item.file_name().to_string_lossy().into_owned();
            if name.ends_with(".tmp") {
                let _ = std::fs::remove_file(&path);
                continue;
            }
            // `.k`: the entry of an object kept in chunks (see [`Disk::file_name`])
            if !name.ends_with(".c") && !name.ends_with(".k") {
                continue;
            }
            match Disk::head(&path) {
                Some((head, size)) if keep_until(head.stored_ms, head.ttl_ms) > now => {
                    let meta = Meta { file: path, size, tags: head.tags(), validator: head.has_validator(), zone_id: head.zone_id, url: head.url, used: 0, chunk: !is_object(&head.piece), stored_ms: head.stored_ms, ttl_ms: head.ttl_ms };
                    found.push((head.stored_ms, head.key, meta));
                }
                _ => {
                    let _ = std::fs::remove_file(&path);
                }
            }
        }
        // the most recently stored count as the most recently used
        found.sort_by_key(|(stored, _, _)| *stored);
        for (_, key, mut meta) in found {
            index.clock += 1;
            meta.used = index.clock;
            index.bytes += meta.charge();
            let file = meta.file.clone();
            if let Some(old) = index.map.insert(key, meta) {
                index.bytes -= old.charge();
                // one key in a `.c` and a `.k` file: the older one goes
                if old.file != file {
                    let _ = std::fs::remove_file(&old.file);
                }
            }
        }
        let index = Arc::new(Mutex::new(index));
        let reserve = Arc::new(OnceLock::new());
        let (tx, rx) = mpsc::channel::<Job>();
        let (writer_index, writer_dir, writer_reserve) = (index.clone(), dir.clone(), reserve.clone());
        std::thread::Builder::new().name("fucf-cache-disk".into()).spawn(move || Disk::writer(rx, writer_index, writer_dir, max_bytes, writer_reserve, purges))?;
        let disk = Disk { dir, max_bytes, index, jobs: Mutex::new(tx), reserve };
        disk.evict();
        let (bytes, objects) = {
            let i = disk.index.lock().unwrap();
            (i.bytes, i.map.len())
        };
        tracing::info!("edge cache on disk: {} ({} objects, {} KiB of {} MiB)", disk.dir.display(), objects, bytes / 1024, max_bytes >> 20);
        Ok(disk)
    }

    /// The entry of an object kept in chunks goes to a `.k` file, every
    /// other one to a `.c` file: a binary from before chunks only reads
    /// `.c` files, so after a downgrade it never serves such an entry's
    /// empty body as the object (it ignores those files; chunks it reads are
    /// never asked for and age out).
    fn file_name(key: &str, piece: Option<&Piece>) -> String {
        let ext = if matches!(piece, Some(Piece::Meta { .. })) { "k" } else { "c" };
        format!("{}.{ext}", crate::acme::b64(&crate::acme::sha256(key.as_bytes())))
    }

    fn head(path: &std::path::Path) -> Option<(FileHead, usize)> {
        let mut f = std::fs::File::open(path).ok()?;
        let size = f.metadata().ok()?.len() as usize;
        let mut len = [0u8; 4];
        f.read_exact(&mut len).ok()?;
        let len = u32::from_le_bytes(len) as usize;
        if len > 1 << 20 || len + 4 > size {
            return None;
        }
        let mut head = vec![0u8; len];
        f.read_exact(&mut head).ok()?;
        Some((serde_json::from_slice(&head).ok()?, size))
    }

    fn read(path: &std::path::Path) -> Option<Entry> {
        let data = std::fs::read(path).ok()?;
        let len = u32::from_le_bytes(data.get(..4)?.try_into().ok()?) as usize;
        let head: FileHead = serde_json::from_slice(data.get(4..4 + len)?).ok()?;
        let mut headers = HeaderMap::new();
        for (name, value) in head.headers.iter().map(|(n, v)| (n, v.as_bytes())).chain(head.raw_headers.iter().map(|(n, v)| (n, &v[..]))) {
            if let (Ok(n), Ok(v)) = (HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_bytes(value)) {
                headers.append(n, v);
            }
        }
        // its age, as an instant of this process (old ones become "long expired")
        let age = Duration::from_millis(unix_ms(SystemTime::now()).saturating_sub(head.stored_ms));
        let stored = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        let ttl = if Instant::now().checked_sub(age).is_some() { Duration::from_millis(head.ttl_ms) } else { Duration::ZERO };
        Some(Entry {
            status: StatusCode::from_u16(head.status).ok()?,
            headers,
            body: Bytes::copy_from_slice(data.get(4 + len..)?),
            stored,
            ttl,
            zone_id: head.zone_id,
            url: head.url,
            piece: head.piece,
        })
    }

    fn file_of(&self, key: &str) -> Option<PathBuf> {
        let mut index = self.index.lock().unwrap();
        index.clock += 1;
        let now = index.clock;
        let meta = index.map.get_mut(key)?;
        meta.used = now;
        Some(meta.file.clone())
    }

    fn forget(&self, key: &str) {
        let mut index = self.index.lock().unwrap();
        if let Some(meta) = index.map.remove(key) {
            index.bytes -= meta.charge();
            let _ = self.jobs.lock().unwrap().send(Job::Remove(vec![meta.file]));
        }
    }

    fn write(&self, key: String, entry: Arc<Entry>, moment: Moment) {
        let _ = self.jobs.lock().unwrap().send(Job::Write(key, entry, moment));
    }

    fn remove_where(&self, pred: &dyn Fn(&Meta) -> bool) -> usize {
        let mut index = self.index.lock().unwrap();
        let doomed: Vec<String> = index.map.iter().filter(|(_, m)| pred(m)).map(|(k, _)| k.clone()).collect();
        let (mut files, mut objects) = (Vec::new(), 0);
        for k in &doomed {
            if let Some(m) = index.map.remove(k) {
                index.bytes -= m.charge();
                objects += usize::from(!m.chunk);
                files.push(m.file);
            }
        }
        drop(index);
        if !files.is_empty() {
            let _ = self.jobs.lock().unwrap().send(Job::Remove(files));
        }
        objects
    }

    fn clear(&self) {
        self.remove_where(&|_| true);
    }

    /// Drop the least recently used until the tier fits again (10% to spare).
    /// Only at start, before Cache Reserve can be attached: nothing is handed on.
    fn evict(&self) {
        let (_, gone) = Disk::evict_index(&self.index, self.max_bytes, None);
        Disk::retire(gone, None, 0, &self.jobs.lock().unwrap());
    }

    /// Take the least recently used out of the index until the tier fits
    /// again (10% to spare). Also gives Cache Reserve's purge count as it
    /// was while they were still in the index (see crate::edge::reserve):
    /// a purge that comes after this then voids their handover.
    fn evict_index(index: &Mutex<Index>, max_bytes: usize, reserve: Option<&Reserve>) -> (u64, Vec<(String, Meta)>) {
        let mut index = index.lock().unwrap();
        let epoch = reserve.map_or(0, Reserve::epoch);
        if index.bytes <= max_bytes && index.map.len() <= MAX_DISK_ENTRIES {
            return (epoch, Vec::new());
        }
        let mut all: Vec<(u64, String)> = index.map.iter().map(|(k, m)| (m.used, k.clone())).collect();
        all.sort();
        let goal = max_bytes / 10 * 9;
        let mut gone = Vec::new();
        for (_, k) in all {
            if index.bytes <= goal && index.map.len() <= MAX_DISK_ENTRIES / 10 * 9 {
                break;
            }
            if let Some(m) = index.map.remove(&k) {
                index.bytes -= m.charge();
                gone.push((k, m));
            }
        }
        (epoch, gone)
    }

    /// The files of evicted entries go to Cache Reserve where it takes them,
    /// else they are removed.
    fn retire(gone: Vec<(String, Meta)>, reserve: Option<&Reserve>, epoch: u64, jobs: &mpsc::Sender<Job>) {
        if gone.is_empty() {
            return;
        }
        let now = unix_ms(SystemTime::now());
        let mut files = Vec::new();
        for (key, m) in gone {
            match reserve.filter(|r| r.eligible(&m.zone_id, m.size as u64, m.stored_ms, m.ttl_ms, m.validator, now)) {
                Some(r) => {
                    if let Err(file) = r.take(m.handover(key), epoch) {
                        files.push(file);
                    }
                }
                None => files.push(m.file),
            }
        }
        if !files.is_empty() {
            let _ = jobs.send(Job::Remove(files));
        }
    }

    fn writer(rx: mpsc::Receiver<Job>, index: Arc<Mutex<Index>>, dir: PathBuf, max_bytes: usize, reserve: Arc<OnceLock<Reserve>>, purges: Arc<Mutex<Purges>>) {
        // removals go back through the same queue, so they keep their order with writes
        let (again, more) = mpsc::channel::<Job>();
        loop {
            let job = match more.try_recv() {
                Ok(job) => job,
                Err(_) => match rx.recv() {
                    Ok(job) => job,
                    Err(_) => return,
                },
            };
            match job {
                Job::Flush(done) => {
                    while let Ok(job) = more.try_recv() {
                        Disk::run_removal(job);
                    }
                    let _ = done.send(());
                }
                Job::Remove(_) => Disk::run_removal(job),
                Job::Write(key, entry, moment) => {
                    let path = dir.join(Disk::file_name(&key, entry.piece.as_ref()));
                    let (mut headers, mut raw_headers) = (Vec::new(), Vec::new());
                    for (n, v) in &entry.headers {
                        match std::str::from_utf8(v.as_bytes()) {
                            Ok(text) => headers.push((n.as_str().to_string(), text.to_string())),
                            Err(_) => raw_headers.push((n.as_str().to_string(), v.as_bytes().to_vec())),
                        }
                    }
                    let head = FileHead {
                        key: key.clone(),
                        status: entry.status.as_u16(),
                        headers,
                        raw_headers,
                        stored_ms: unix_ms(SystemTime::now()).saturating_sub(entry.stored.elapsed().as_millis() as u64),
                        ttl_ms: entry.ttl.as_millis() as u64,
                        zone_id: entry.zone_id.clone(),
                        url: entry.url.clone(),
                        piece: entry.piece.clone(),
                    };
                    let Ok(head_json) = serde_json::to_vec(&head) else { continue };
                    let tmp = path.with_extension("tmp");
                    let written = std::fs::File::create(&tmp).and_then(|mut f| {
                        f.write_all(&(head_json.len() as u32).to_le_bytes())?;
                        f.write_all(&head_json)?;
                        f.write_all(&entry.body)?;
                        f.flush()
                    });
                    if written.is_err() {
                        let _ = std::fs::remove_file(&tmp);
                        continue;
                    }
                    let size = 4 + head_json.len() + entry.body.len();
                    {
                        let mut index = index.lock().unwrap();
                        // purged since it was asked for: the purge did not find it in the index, it was still queued
                        // here (the file takes its place only after this, under the lock: an earlier copy the purge
                        // did not name keeps its own)
                        if !purges.lock().unwrap().spared(&entry, moment) || std::fs::rename(&tmp, &path).is_err() {
                            let _ = std::fs::remove_file(&tmp);
                            continue;
                        }
                        index.clock += 1;
                        let used = index.clock;
                        let meta = Meta {
                            file: path.clone(),
                            size,
                            zone_id: entry.zone_id.clone(),
                            url: entry.url.clone(),
                            tags: tags_of(&entry.headers),
                            used,
                            chunk: !is_object(&entry.piece),
                            stored_ms: head.stored_ms,
                            ttl_ms: head.ttl_ms,
                            validator: entry.has_validator(),
                        };
                        let charge = meta.charge();
                        if let Some(old) = index.map.insert(key, meta) {
                            index.bytes -= old.charge();
                            // the key went from a `.c` to a `.k` file or back
                            if old.file != path {
                                let _ = std::fs::remove_file(&old.file);
                            }
                        }
                        index.bytes += charge;
                    }
                    let (epoch, gone) = Disk::evict_index(&index, max_bytes, reserve.get());
                    Disk::retire(gone, reserve.get(), epoch, &again);
                }
            }
        }
    }

    fn run_removal(job: Job) {
        if let Job::Remove(files) = job {
            for f in files {
                let _ = std::fs::remove_file(f);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (header::HeaderName::from_static(k), v.parse().unwrap())).collect()
    }

    #[test]
    fn decisions() {
        let ok = StatusCode::OK;
        let decide = |p, s, h: &HeaderMap| super::decide(p, s, h, false, None, &[], false);
        let html = h(&[("cache-control", "private")]);
        assert_eq!(super::decide("/index.html", ok, &h(&[]), true, None, &[], false), Decision::Store(Duration::from_secs(7200)));
        assert_eq!(super::decide("/index.html", ok, &html, true, None, &[], false), Decision::Bypass);
        assert_eq!(super::decide("/index.html", ok, &html, true, Some(30), &[], false), Decision::Store(Duration::from_secs(30)));
        assert_eq!(decide("/a/app.js", ok, &h(&[])), Decision::Store(Duration::from_secs(7200)));
        assert_eq!(decide("/index.html", ok, &h(&[])), Decision::Dynamic);
        assert_eq!(decide("/api", ok, &h(&[("cache-control", "max-age=60")])), Decision::Dynamic);
        assert_eq!(
            decide("/api", ok, &h(&[("cache-control", "public, max-age=60")])),
            Decision::Store(Duration::from_secs(60))
        );
        assert_eq!(
            decide("/a.css", ok, &h(&[("cache-control", "max-age=60, s-maxage=600")])),
            Decision::Store(Duration::from_secs(600))
        );
        assert_eq!(decide("/a.css", ok, &h(&[("cache-control", "private")])), Decision::Bypass);
        assert_eq!(decide("/a.css", ok, &h(&[("set-cookie", "a=b")])), Decision::Bypass);
        assert_eq!(decide("/a.css", ok, &h(&[("vary", "Cookie")])), Decision::Bypass);
        assert!(matches!(decide("/a.css", ok, &h(&[("vary", "Accept-Encoding")])), Decision::Store(_)));
        // a Vary on headers a cache rule keys by is covered by the key; any other is not
        let keyed = ["accept-language".to_string()];
        let vary = h(&[("vary", "Accept-Encoding, Accept-Language")]);
        assert_eq!(decide("/a.css", ok, &vary), Decision::Bypass);
        assert!(matches!(super::decide("/a.css", ok, &vary, false, None, &keyed, false), Decision::Store(_)));
        for other in ["Accept-Language, Cookie", "*", "Accept-Language-X"] {
            assert_eq!(super::decide("/a.css", ok, &h(&[("vary", other)]), false, None, &keyed, false), Decision::Bypass, "{other}");
        }
        let dated = |expires| h(&[("date", "Tue, 08 Dec 2026 10:00:00 GMT"), ("expires", expires)]);
        assert_eq!(decide("/a.css", ok, &dated("Tue, 08 Dec 2026 10:05:00 GMT")), Decision::Store(Duration::from_secs(300)));
        assert_eq!(decide("/a.css", ok, &dated("Mon, 07 Dec 2026 10:00:00 GMT")), Decision::Bypass);
        assert_eq!(decide("/a.css", ok, &dated("0")), Decision::Bypass);
        let both = h(&[("cache-control", "max-age=60"), ("expires", "Thu, 01 Jan 1970 00:00:00 GMT")]);
        assert_eq!(decide("/a.css", ok, &both), Decision::Store(Duration::from_secs(60)), "max-age wins over Expires");
        assert_eq!(super::decide("/a.css", ok, &dated("0"), false, Some(30), &[], false), Decision::Store(Duration::from_secs(30)));
        assert_eq!(decide("/a.css", StatusCode::NOT_FOUND, &h(&[])), Decision::Store(Duration::from_secs(180)));
        assert_eq!(decide("/a.css", StatusCode::INTERNAL_SERVER_ERROR, &h(&[])), Decision::Dynamic);
    }

    #[test]
    fn the_armor_reads_a_path_as_an_origin_may_and_keeps_no_page_for_its_extension() {
        for (path, plain, armored) in [
            ("/a/app.js", true, true),
            ("/a/app.JS", true, true),
            ("/account;x.css", true, false),
            ("/font;v=2/a.woff2", true, true),
            ("/account%2fx.css", true, false),
            ("/account%5Cx.css", true, false),
            ("/account%3fx.css", true, false),
            ("/account.php/x.css", true, true),
            ("/index.html", false, false),
        ] {
            assert_eq!((static_path(path, false), static_path(path, true)), (plain, armored), "{path}");
        }
        let ok = StatusCode::OK;
        let page = h(&[("content-type", "text/html; charset=utf-8")]);
        assert_eq!(super::decide("/account.php/x.css", ok, &page, false, None, &[], true), Decision::Dynamic);
        assert_eq!(super::decide("/account.php/x.css", ok, &page, false, None, &[], false), Decision::Store(Duration::from_secs(7200)));
        let json = h(&[("content-type", "application/json")]);
        assert_eq!(super::decide("/api/me.png", StatusCode::NOT_FOUND, &json, false, None, &[], true), Decision::Dynamic);
        // what the origin or a rule says may be kept still is
        let public = h(&[("content-type", "text/html"), ("cache-control", "public, max-age=60")]);
        assert_eq!(super::decide("/a.css", ok, &public, false, None, &[], true), Decision::Store(Duration::from_secs(60)));
        assert_eq!(super::decide("/a.css", ok, &page, true, None, &[], true), Decision::Store(Duration::from_secs(7200)));
        let css = h(&[("content-type", "text/css")]);
        assert_eq!(super::decide("/a.css", ok, &css, false, None, &[], true), Decision::Store(Duration::from_secs(7200)));
    }

    #[test]
    fn ranges_and_dates() {
        use Range::*;
        assert_eq!(parse_range("bytes=0-99", 1000), Part(0, 99));
        assert_eq!(parse_range("bytes=500-", 1000), Part(500, 999));
        assert_eq!(parse_range("bytes=990-2000", 1000), Part(990, 999));
        assert_eq!(parse_range("bytes=-100", 1000), Part(900, 999));
        assert_eq!(parse_range("bytes=-5000", 1000), Part(0, 999));
        assert_eq!(parse_range(" bytes = 1-2", 1000), Whole);
        assert_eq!(parse_range("bytes=1000-", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=1000-1001", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=-0", 1000), Unsatisfiable);
        assert_eq!(parse_range("bytes=0-", 0), Unsatisfiable);
        // not acted on: other units, several ranges, nonsense
        for ignored in ["items=0-1", "bytes=0-1,5-6", "bytes=9-1", "bytes=a-b", "bytes=-", "bytes=5"] {
            assert_eq!(parse_range(ignored, 1000), Whole, "{ignored}");
        }

        let date = |s: &'static str| http_date(&header::HeaderValue::from_static(s));
        assert_eq!(date("Thu, 01 Jan 1970 00:01:00 GMT"), Some(60));
        assert!(date("Wed, 21 Oct 2015 07:28:00 GMT") < date("Wed, 21 Oct 2015 07:28:01 GMT"));
        assert_eq!(date("yesterday"), None);
    }

    #[test]
    fn a_url_purge_finds_the_copy_the_key_keeps_for_it() {
        let cache = Cache::new(1 << 20);
        let entry = |url: &str| Entry { status: StatusCode::OK, headers: HeaderMap::new(), body: Bytes::from_static(b"x"), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: url.into(), piece: None };
        let put = |url: &str| cache.put(format!("https|{url}|ae="), entry(url));
        // kept for `/` without the tracking parameters (cache_ignore_tracking_params), as the first visitor asked
        put("a.test/?utm_source=news&fbclid=1");
        assert_eq!(cache.purge_urls("z", &["https://a.test/".into()], false), 1);
        // without a query string: its copies with one too (a cache rule that ignores the query keeps one)
        put("a.test/app.js?v=3");
        put("a.test/app.js?v=4");
        put("a.test/app.jsx");
        assert_eq!(cache.purge_urls("z", &["https://A.TEST:443/app.js".into()], false), 2);
        assert_eq!(cache.usage().1, 1, "not another path that starts the same");
        // with one: that copy alone, tracking parameters or not
        put("a.test/q?x=1");
        put("a.test/q?x=2");
        assert_eq!(cache.purge_urls("z", &["http://a.test/q?x=1&utm_medium=mail".into()], false), 1);
        assert_eq!(cache.purge_urls("z", &["a.test/q?x=2".into()], false), 1, "no scheme");
        assert_eq!(cache.purge_urls("z", &["a.test".into()], true), 1, "a bare host as a prefix: all of it");
        assert_eq!(cache.purge_urls("z", &["".into(), "https://".into()], false), 0);

        assert_eq!(purge_form("https://Example.COM", true), "example.com/");
        assert_eq!(purge_form("http://example.com:80/a?b=1#top", true), "example.com/a?b=1");
        assert_eq!(purge_form("https://example.com/dir", false), "example.com/dir");
    }

    #[test]
    fn purges_are_noted_by_id_and_told_once() {
        let cache = Cache::new(1 << 20);
        assert!(!cache.purge_news(false));
        assert_eq!(apply_purge(&cache, "p1", "z", true, &[], &[], &[]), 0);
        cache.note_purge("p1", 3);
        assert_eq!(cache.purged("p1"), Some(3), "added up");
        assert!(cache.purge_news(true) && !cache.purge_news(false));
        for i in 0..30 {
            cache.note_purge(&format!("q{i}"), i);
        }
        let done = cache.purges_done();
        assert_eq!((done.len(), done.last().unwrap().id.as_str(), cache.purged("p1")), (PURGES_TOLD, "q29", None));
    }

    #[test]
    fn what_the_origin_tagged_is_purged_by_tag() {
        let cache = Cache::new(1 << 20);
        let entry = |zone: &str, tags: &str| {
            let mut headers = HeaderMap::new();
            if !tags.is_empty() {
                headers.insert("cache-tag", tags.parse().unwrap());
            }
            Entry { status: StatusCode::OK, headers, body: Bytes::from_static(b"x"), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: zone.into(), url: "u".into(), piece: None }
        };
        cache.put("a".into(), entry("z", "product-1, listing"));
        cache.put("b".into(), entry("z", "listing"));
        cache.put("c".into(), entry("z", ""));
        cache.put("d".into(), entry("other", "listing"));
        assert_eq!(cache.purge_tags("z", &["product-1".into()]), 1);
        assert_eq!(cache.purge_tags("z", &["listing".into(), "nothing".into()]), 1);
        assert!(cache.get("c").is_some() && cache.get("d").is_some() && cache.get("a").is_none() && cache.get("b").is_none());
    }

    #[test]
    fn store_purge_evict() {
        let cache = Cache::new(4000);
        let entry = |zone: &str, url: &str, n: usize| Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from(vec![0u8; n]),
            stored: Instant::now(),
            ttl: Duration::from_secs(60),
            zone_id: zone.into(),
            url: url.into(),
            piece: None,
        };
        cache.put("k1".into(), entry("z1", "a.test/x.js", 100));
        cache.put("k2".into(), entry("z1", "a.test/img/y.png", 100));
        cache.put("k3".into(), entry("z2", "b.test/x.js", 100));
        assert!(cache.get("k1").unwrap().fresh());
        assert_eq!(cache.purge_urls("z1", &["https://a.test/x.js".into()], false), 1);
        assert_eq!(cache.purge_urls("z1", &["a.test/img/".into()], true), 1);
        assert_eq!(cache.purge_zone("z2"), 1);
        assert!(cache.get("k3").is_none());

        for i in 0..10 {
            cache.put(format!("big{i}"), entry("z", "u", 1000));
        }
        let inner = cache.inner.lock().unwrap();
        assert!(inner.bytes <= 4000 && !inner.map.is_empty());
        assert!(inner.map.contains_key("big9"));
    }

    #[test]
    fn keys_and_headers_count_against_the_size() {
        let cache = Cache::new(64 * 1024);
        let entry = |n: usize| {
            let mut headers = HeaderMap::new();
            headers.insert("x-big", HeaderValue::from_str(&"h".repeat(n)).unwrap());
            Entry {
                status: StatusCode::OK,
                headers,
                body: Bytes::from_static(b"tiny"),
                stored: Instant::now(),
                ttl: Duration::from_secs(60),
                zone_id: "z".into(),
                url: "u".into(),
                piece: None,
            }
        };
        let key = |i: usize| format!("{i}:{}", "k".repeat(2000));
        cache.put_exact(key(0), entry(4000));
        let one = cache.inner.lock().unwrap().bytes;
        assert!(one >= 2000 + 4000 + 4, "{one}");
        // replacing an entry counts the new one alone
        cache.put_exact(key(0), entry(1000));
        assert!(cache.inner.lock().unwrap().bytes < one - 2500);
        for i in 0..100 {
            cache.put_exact(key(i), entry(4000));
        }
        let inner = cache.inner.lock().unwrap();
        let held: usize = inner.map.iter().map(|(k, (e, _, _))| k.len() + e.headers.iter().map(|(_, v)| v.len()).sum::<usize>()).sum();
        assert!(held <= 64 * 1024 && inner.bytes <= 64 * 1024, "{held} {}", inner.bytes);
        assert_eq!(inner.bytes, inner.map.iter().map(|(k, (e, _, _))| slot_size(k, e)).sum::<usize>());
        // the most recent stay
        assert!(inner.map.contains_key(&key(99)) && !inner.map.contains_key(&key(0)));
    }

    #[test]
    fn keys_keep_tracking_unless_asked_and_share_uncompressed_copies() {
        let ae = |v: &str| {
            let mut h = HeaderMap::new();
            if !v.is_empty() {
                h.insert(header::ACCEPT_ENCODING, v.parse().unwrap());
            }
            h
        };
        // the origin gets them and may show them: part of the key unless the zone says otherwise
        assert_eq!(cache_key(true, "a.test", "/x.js?utm_medium=a", "", &ae("")), "https|a.test/x.js?utm_medium=a|ae=");
        let k = cache_key(true, "a.test", &without_tracking("/x.js?v=2&utm_source=tw&fbclid=1"), "", &ae("gzip, br"));
        assert_eq!(k, "https|a.test/x.js?v=2|ae=br,gzip");
        assert_eq!(cache_key(true, "a.test", &without_tracking("/x.js?utm_medium=a"), "", &ae("")), "https|a.test/x.js|ae=");
        assert_eq!(without_tracking("/x.js?v=2"), "/x.js?v=2");
        assert_eq!(identity_key(&k).as_deref(), Some("https|a.test/x.js?v=2|ae="));
        assert_eq!(identity_key("https|a.test/x.js|ae="), None);
        assert_eq!(identity_key("warp|some|key"), None, "other keys are left alone");

        let cache = Cache::new(1 << 20);
        let entry = |encoded: bool| {
            let mut headers = HeaderMap::new();
            if encoded {
                headers.insert(header::CONTENT_ENCODING, "br".parse().unwrap());
            }
            Entry { status: StatusCode::OK, headers, body: Bytes::from_static(b"body"), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: "u".into(), piece: None }
        };
        cache.put(k.clone(), entry(false));
        for bucket in ["", "gzip", "br", "gzip, br"] {
            assert!(cache.get(&cache_key(true, "a.test", "/x.js?v=2", "", &ae(bucket))).is_some(), "{bucket}");
        }
        let br = cache_key(true, "a.test", "/y.js", "", &ae("br"));
        cache.put(br.clone(), entry(true));
        assert!(cache.get(&br).is_some() && cache.get(&cache_key(true, "a.test", "/y.js", "", &ae("gzip"))).is_none(), "compressed copies stay apart");
    }

    #[test]
    fn the_compression_part_of_a_key_follows_the_q_values_and_names_zstd() {
        let bucket = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, v.parse().unwrap());
            accept_encoding_bucket(&h)
        };
        assert_eq!(bucket("gzip, deflate, br, zstd"), "br,gzip,zstd");
        assert_eq!(bucket("gzip, deflate, br"), "br,gzip", "keys of clients without zstd are as before");
        assert_eq!(bucket("zstd"), "zstd");
        assert_eq!(bucket("br;q=0, gzip"), "gzip", "a refused coding is not in the bucket");
        assert_eq!(bucket("zstd;q=0"), "");
        assert_eq!(bucket("deflate, identity, *"), "", "only br, gzip and zstd are told apart");
        assert_eq!(bucket("xbr, gzipped"), "", "whole tokens only");
        assert_eq!(accept_encoding_bucket(&HeaderMap::new()), "");
    }

    #[test]
    fn a_compressed_answer_is_kept_only_where_every_visitor_takes_its_coding() {
        let ae = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, v.parse().unwrap());
            h
        };
        let entry = |coding: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_ENCODING, coding.parse().unwrap());
            Entry { status: StatusCode::OK, headers, body: Bytes::from_static(b"packed"), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: "u".into(), piece: None }
        };
        let key = |path: &str, accept: &str| cache_key(true, "a.test", path, "", &ae(accept));
        let cache = Cache::new(1 << 20);

        cache.put(key("/a.css", "gzip, br, zstd"), entry("zstd"));
        assert!(cache.get(&key("/a.css", "zstd, br, gzip")).is_some());
        for other in ["gzip, br", "gzip", "br", "zstd;q=0, gzip, br", "identity"] {
            assert!(cache.get(&key("/a.css", other)).is_none(), "{other}");
        }
        assert!(cache.get("https|a.test/a.css|ae=").is_none(), "nothing went to the shared key");

        // an origin that answered in a coding the visitor did not ask for: not kept
        cache.put(key("/b.css", "gzip, br"), entry("zstd"));
        cache.put(key("/c.css", "gzip"), entry("deflate"));
        cache.put(key("/d.css", "gzip, br"), entry("gzip, br"));
        cache.put("https|a.test/e.css|ae=".into(), entry("gzip"));
        for path in ["/b.css", "/c.css", "/d.css", "/e.css"] {
            for accept in ["gzip, br, zstd", "gzip", "identity"] {
                assert!(cache.get(&key(path, accept)).is_none(), "{path} {accept}");
            }
        }
        // a coding written in capitals is still the coding, and keys not made by cache_key take anything
        cache.put(key("/f.css", "gzip"), entry(" GZIP "));
        assert!(cache.get(&key("/f.css", "br")).is_none() && cache.get(&key("/f.css", "gzip")).is_some());
        assert!(cache.get(&key("/f.css", "gzip, br")).is_some(), "a visitor that takes gzip among others gets the gzip copy");
        cache.put("warp|x".into(), entry("zstd"));
        assert!(cache.get("warp|x").is_some());
    }

    #[test]
    fn requests_missing_together_wait_for_the_first_unless_its_answer_was_not_kept() {
        let cache = Arc::new(Cache::new(1 << 20));
        let Join::Lead(mut lead) = cache.join_fill("k") else { panic!("the first leads") };
        let Join::Wait(done) = cache.join_fill("k") else { panic!("the second waits") };
        assert!(matches!(cache.join_fill("other"), Join::Lead(_)), "another key is its own fetch");
        assert!(done.has_changed().is_ok(), "still fetching");
        lead.kept();
        drop(lead);
        assert!(done.has_changed().is_err(), "woken when the first is done");
        assert!(matches!(cache.join_fill("k"), Join::Lead(_)), "after a kept answer, the next miss leads again");
        // an answer that was not kept: for a while nobody waits for anybody
        let Join::Lead(lead) = cache.join_fill("p") else { panic!() };
        drop(lead);
        assert!(matches!(cache.join_fill("p"), Join::Alone));
        assert!(matches!(cache.join_fill("p"), Join::Alone));
    }

    #[test]
    fn browsers_with_different_accept_encodings_share_the_copy_in_a_coding_they_all_take() {
        let key = |accept: &str| {
            let mut h = HeaderMap::new();
            h.insert(header::ACCEPT_ENCODING, accept.parse().unwrap());
            cache_key(true, "a.test", "/app.js", "", &h)
        };
        let packed = |coding: &'static str, body: &'static [u8]| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static(coding));
            Entry { status: StatusCode::OK, headers, body: Bytes::from_static(body), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: "a.test/app.js".into(), piece: None }
        };
        let (chrome, safari, curl, plain) = ("gzip, deflate, br, zstd", "gzip, deflate, br", "gzip", "identity");
        let cache = Cache::new(1 << 20);
        // the origin answered Chrome in brotli: Safari takes brotli too
        cache.put(key(chrome), packed("br", b"brotli"));
        assert_eq!(&cache.get(&key(safari)).unwrap().body[..], b"brotli");
        assert!(cache.get(&key(curl)).is_none() && cache.get(&key(plain)).is_none(), "never a coding the visitor did not ask for");
        // a gzip copy serves gzip-only visitors; brotli visitors keep the brotli one
        cache.put(key(curl), packed("gzip", b"gzip"));
        assert_eq!(&cache.get(&key(curl)).unwrap().body[..], b"gzip");
        assert_eq!(&cache.get(&key(chrome)).unwrap().body[..], b"brotli");
        assert!(cache.get(&key("br")).is_some_and(|e| &e.body[..] == b"brotli") && cache.get(&key("zstd")).is_none());
        // a stale copy gives way to a fresh one the visitor may have
        cache.put(key(chrome), Entry { stored: Instant::now() - Duration::from_secs(120), ..packed("br", b"old") });
        assert_eq!(&cache.get(&key(safari)).unwrap().body[..], b"gzip");
        // a copy kept under a whole set of codings (before per-coding keys) is still found
        cache.put_exact(format!("https|a.test/old.js|{ENC}br,gzip"), packed("br", b"kept before"));
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, br"));
        assert!(cache.get(&cache_key(true, "a.test", "/old.js", "", &h)).is_some());
    }

    #[test]
    fn a_custom_key_part_keeps_variants_apart_and_purges_still_find_them() {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT_ENCODING, "gzip".parse().unwrap());
        let (en, de) = ("\u{1f}hx-lang=en", "\u{1f}hx-lang=de");
        let k_en = cache_key(true, "a.test", &without_tracking("/p?v=1&utm_source=x"), en, &h);
        assert_eq!(k_en, "https|a.test/p?v=1\u{1f}hx-lang=en|ae=gzip");
        assert_eq!(identity_key(&k_en).as_deref(), Some("https|a.test/p?v=1\u{1f}hx-lang=en|ae="), "the part stays in the shared key");

        let cache = Cache::new(1 << 20);
        let entry = |body: &'static [u8]| Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: Bytes::from_static(body),
            stored: Instant::now(),
            ttl: Duration::from_secs(60),
            zone_id: "z".into(),
            url: "a.test/p?v=1".into(),
            piece: None,
        };
        cache.put(k_en.clone(), entry(b"en"));
        cache.put(cache_key(true, "a.test", "/p?v=1", de, &h), entry(b"de"));
        cache.put(cache_key(true, "a.test", "/other", de, &h), Entry { url: "a.test/other".into(), ..entry(b"o") });
        assert_eq!(&cache.get(&k_en).unwrap().body[..], b"en");
        assert_eq!(&cache.get(&cache_key(true, "a.test", "/p?v=1", de, &HeaderMap::new())).unwrap().body[..], b"de");
        assert!(cache.get(&cache_key(true, "a.test", "/p?v=1", "", &h)).is_none(), "no part, no variant");

        // purges match the stored URL, so every variant of it goes
        assert_eq!(cache.purge_urls("z", &["https://a.test/p?v=1".into()], false), 2);
        assert!(cache.get(&k_en).is_none());
        assert_eq!(cache.purge_urls("z", &["a.test/oth".into()], true), 1, "by prefix too");
    }

    #[test]
    fn evicts_the_least_recently_used() {
        let cache = Cache::new(3 * 1600);
        let entry = || Entry { status: StatusCode::OK, headers: HeaderMap::new(), body: Bytes::from(vec![0u8; 1000]), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: "u".into(), piece: None };
        cache.put("old-but-busy".into(), entry());
        cache.put("b".into(), entry());
        cache.put("c".into(), entry());
        assert!(cache.get("old-but-busy").is_some());
        cache.put("d".into(), entry());
        assert!(cache.get("old-but-busy").is_some() && cache.get("b").is_none(), "the one nobody asked for goes");
    }

    #[test]
    fn objects_asked_for_once_do_not_push_out_those_asked_for_again() {
        // room for about ten entries
        let cache = Cache::new(10 * 1600);
        let entry = || Entry { status: StatusCode::OK, headers: HeaderMap::new(), body: Bytes::from(vec![0u8; 1000]), stored: Instant::now(), ttl: Duration::from_secs(60), zone_id: "z".into(), url: "u".into(), piece: None };
        for i in 0..4 {
            cache.put(format!("hot{i}"), entry());
            assert!(cache.get(&format!("hot{i}")).is_some());
        }
        // a crawler walking fifty URLs nobody asks for again
        for i in 0..50 {
            cache.put(format!("walked{i}"), entry());
        }
        for i in 0..4 {
            assert!(cache.get(&format!("hot{i}")).is_some(), "hot{i} stays");
        }
        assert!(cache.get("walked0").is_none() && cache.get("walked49").is_some());
        // protected entries take at most four fifths: new favourites still get in
        let cache = Cache::new(10 * 1600);
        for i in 0..20 {
            cache.put(format!("old{i}"), entry());
            cache.get(&format!("old{i}"));
        }
        for round in 0..3 {
            for i in 0..3 {
                cache.put(format!("new{i}"), entry());
                assert!(cache.get(&format!("new{i}")).is_some(), "round {round}: new{i}");
            }
        }
        let inner = cache.inner.lock().unwrap();
        assert!(inner.bytes <= 10 * 1600);
        assert_eq!(inner.bytes, inner.map.iter().map(|(k, (e, _, _))| slot_size(k, e)).sum::<usize>());
        assert!((0..3).all(|i| inner.map.contains_key(&format!("new{i}"))));
    }

    #[tokio::test]
    async fn a_write_still_queued_when_its_purge_comes_never_reaches_the_disk() {
        let dir = std::env::temp_dir().join(format!("fucf-cache-queued-{}", uuid::Uuid::new_v4().simple()));
        let cache = Cache::with_disk(1 << 20, dir.clone(), 1 << 20).unwrap();
        let entry = |tag: &str| {
            let headers = h(&[("content-type", "text/css"), ("cache-tag", if tag == "old" { "old" } else { "secret" })]);
            Entry { status: StatusCode::OK, headers, body: Bytes::from(tag.to_string()), stored: Instant::now(), ttl: Duration::from_secs(600), zone_id: "z".into(), url: "a.test/a.css".into(), piece: None }
        };
        let key = "https|a.test/a.css|ae=";
        cache.put(key.into(), entry("old"));
        cache.flush();
        {
            // the writer waits for the index while the next version and its purge come
            let index = cache.disk.as_ref().unwrap().index.clone();
            let _held = index.lock().unwrap();
            cache.put(key.into(), entry("new"));
            cache.purging(Some("z"), Takes::Tags(vec!["secret".into()]));
        }
        cache.flush();
        cache.inner.lock().unwrap().map.clear();
        assert_eq!(cache.lookup(key).await.unwrap().body, Bytes::from("old"), "the version the purge did not name is still whole");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);

        // many purges on: what they named is not known any more, so all of the zone's is refused; another zone's is not
        let moment = cache.moment();
        for i in 0..PURGES_KEPT + 1 {
            cache.purge_urls("z", &[format!("https://a.test/{i}")], false);
        }
        assert_eq!(cache.put_since(key.into(), entry("new"), moment), Kept::Purged);
        assert_eq!(cache.put_since(key.into(), Entry { zone_id: "y".into(), ..entry("new") }, moment), Kept::Yes);
        assert_eq!(cache.put(key.into(), entry("new")), Kept::Yes);
        assert!(cache.purged_lately("z", "a.test/a.css", Duration::from_secs(60)) && !cache.purged_lately("y", "a.test/a.css", Duration::from_secs(60)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn the_disk_tier_survives_a_restart_and_purges() {
        let dir = std::env::temp_dir().join(format!("fucf-cache-{}", uuid::Uuid::new_v4().simple()));
        let entry = |url: &str, n: usize| {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, "text/css".parse().unwrap());
            headers.insert(header::CONTENT_DISPOSITION, "attachment; filename=\"报告.pdf\"".parse().unwrap());
            headers.insert("x-old", HeaderValue::from_bytes(b"\xb1\xa8\xb8\xe6").unwrap());
            Entry { status: StatusCode::OK, headers, body: Bytes::from(vec![b'x'; n]), stored: Instant::now(), ttl: Duration::from_secs(600), zone_id: "z".into(), url: url.into(), piece: None }
        };
        {
            let cache = Cache::with_disk(2000, dir.clone(), 1 << 20).unwrap();
            cache.put("https|a.test/a.css|ae=gzip".into(), entry("a.test/a.css", 1500));
            cache.put("https|a.test/b.css|ae=".into(), entry("a.test/b.css", 1500)); // pushes a.css out of memory
            cache.put("short".into(), Entry { ttl: Duration::from_secs(5), ..entry("a.test/short", 10) });
            cache.flush();
            assert!(cache.get("https|a.test/a.css|ae=").is_none(), "no longer in memory");
            let back = cache.lookup("https|a.test/a.css|ae=br").await.expect("read back from disk");
            assert!(back.fresh() && back.body.len() == 1500 && back.headers[header::CONTENT_TYPE] == "text/css");
            assert_eq!(back.headers[header::CONTENT_DISPOSITION].as_bytes(), "attachment; filename=\"报告.pdf\"".as_bytes());
            assert_eq!(back.headers["x-old"].as_bytes(), b"\xb1\xa8\xb8\xe6");
            assert_eq!(cache.usage().1, 2, "what is fresh only briefly stays in memory");
        }
        // a new process: the index is rebuilt from the files
        let cache = Cache::with_disk(2000, dir.clone(), 1 << 20).unwrap();
        assert_eq!(cache.usage().1, 2);
        assert!(cache.lookup("https|a.test/b.css|ae=gzip").await.is_some_and(|e| e.fresh()));
        assert_eq!(cache.purge_urls("z", &["https://a.test/a.css".into()], false), 1);
        cache.flush();
        assert!(cache.lookup("https|a.test/a.css|ae=").await.is_none());
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        cache.clear();
        cache.flush();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn the_disk_tier_keeps_to_its_size() {
        let dir = std::env::temp_dir().join(format!("fucf-cache-{}", uuid::Uuid::new_v4().simple()));
        let cache = Cache::with_disk(1 << 20, dir.clone(), 64 * 1024).unwrap();
        for i in 0..40 {
            let e = Entry { status: StatusCode::OK, headers: HeaderMap::new(), body: Bytes::from(vec![0u8; 4000]), stored: Instant::now(), ttl: Duration::from_secs(600), zone_id: "z".into(), url: format!("u{i}"), piece: None };
            cache.put(format!("k{i}"), e);
        }
        cache.flush();
        let (bytes, objects, max) = cache.usage();
        assert!(bytes <= max && objects < 40 && objects > 5, "{bytes} {objects}");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), objects);
        let _ = std::fs::remove_dir_all(dir);
    }
}
