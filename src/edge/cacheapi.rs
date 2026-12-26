//! The Cache API of Workers: `caches.default`, `caches.open(name)` and their
//! `match`, `put` and `delete` (the JavaScript side is in
//! crate::workers' `prelude.js`).
//!
//! What a script puts here is kept in the memory of this node's edge cache,
//! within its size (the least used goes first), as Cloudflare keeps it in the
//! data centre the Worker ran in: another node knows nothing of it, and a
//! restart ends it. It does not go to disk: that tier is the zones' own, and
//! a script that keeps gigabytes would push their files off it.
//!
//! Compressed answers are kept as they are without the compression, which the
//! edge puts back on for each visitor by what that visitor takes.
//!
//! **Whose it is.** A key is a digest of the script's owner, name and birth,
//! the zone it ran for, the cache's name and the URL. No script reads,
//! replaces or deletes what another one kept, nor what it kept itself for
//! another zone, and none of it is ever an answer of the zone's own cache,
//! nor the other way round. That is narrower than Cloudflare, whose
//! `caches.default` is one for the whole zone and shared with `fetch()`: a
//! Worker here cannot be used to read or replace what the edge gives
//! visitors for somebody else's page.
//!
//! **Purging.** Entries carry the zone and the URL of the key, so purging the
//! zone, a URL, a prefix, a host or a tag (`Cache-Tag`) takes them on every
//! node, where `cache.delete()` is for this node alone.
//!
//! **How long.** `Cache-Control` (`s-maxage`, `max-age`), `Expires`, or a
//! header for caches alone; without any, by status as at Cloudflare (two
//! hours for a 200). `no-store`, `no-cache`, `private`, a lifetime of nothing
//! and `Set-Cookie` keep it out, and `put()` still resolves;
//! `private=Set-Cookie` keeps the answer without its cookies.

use super::cache::{self, Entry, Moment};
use super::{cached_response, decoded_body, Conditional, Edge, WORKER_BODY_LIMIT};
use crate::items::WorkerScript;
use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, StatusCode};
use std::time::{Duration, Instant};

/// Whose cache a script's calls go to: made once per invocation.
#[derive(Clone, Debug)]
pub struct Scope {
    owner: String,
    script: String,
    born: String,
    zone_id: String,
}

impl Scope {
    /// `zone_id`: the zone the script runs for; none for a cron run.
    pub fn new(script: &WorkerScript, zone_id: Option<&str>) -> Scope {
        Scope {
            owner: script.owner.clone().unwrap_or_else(|| "\0".into()),
            script: script.name.clone(),
            born: script.created_on.clone(),
            zone_id: zone_id.unwrap_or_default().to_string(),
        }
    }

    /// The key of `url` in the cache `name` (`kind` keeps what is kept for
    /// other reasons apart from what the script names itself).
    fn key(&self, kind: &str, name: &str, url: &str) -> String {
        let mut d = ring::digest::Context::new(&ring::digest::SHA256);
        for part in [&self.owner, &self.script, &self.born, &self.zone_id, kind, name, url] {
            d.update(&(part.len() as u64).to_le_bytes());
            d.update(part.as_bytes());
        }
        // (no key of a zone's own cache starts like this: those start with the scheme)
        format!("worker-cache|{}", crate::acme::b64(d.finish().as_ref()))
    }
}

/// `host/path?query` of a key URL, which purges go by.
fn purge_url(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    if rest.contains('/') { rest.to_string() } else { format!("{rest}/") }
}

/// An answer handed to `put()`.
pub struct Given {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Bytes,
}

/// What `Cache-Control: private=Set-Cookie` (or `no-cache=…`) names: those
/// headers are not kept, the rest of the answer is.
fn without_named_fields(headers: &mut HeaderMap) {
    let values: Vec<String> = headers.get_all(header::CACHE_CONTROL).iter().map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned()).collect();
    let all = values.join(", ");
    let mut left: Vec<String> = Vec::new();
    let mut named: Vec<HeaderName> = Vec::new();
    for directive in split_directives(&all) {
        match directive.split_once('=') {
            Some((k, v)) if matches!(k.trim().to_ascii_lowercase().as_str(), "private" | "no-cache") => {
                named.extend(v.trim().trim_matches('"').split(',').filter_map(|n| HeaderName::from_bytes(n.trim().as_bytes()).ok()));
            }
            _ => left.push(directive),
        }
    }
    if named.is_empty() {
        return;
    }
    for name in named {
        if name != header::CACHE_CONTROL {
            headers.remove(name);
        }
    }
    headers.remove(header::CACHE_CONTROL);
    if let Some(v) = Some(left.join(", ")).filter(|v| !v.is_empty()).and_then(|v| HeaderValue::from_bytes(v.as_bytes()).ok()) {
        headers.insert(header::CACHE_CONTROL, v);
    }
}

/// The directives of a `Cache-Control`, a comma inside quotes not dividing them.
fn split_directives(value: &str) -> Vec<String> {
    let (mut out, mut quoted, mut one) = (Vec::new(), false, String::new());
    for c in value.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                one.push(c);
            }
            ',' if !quoted => out.push(std::mem::take(&mut one)),
            c => one.push(c),
        }
    }
    out.push(one);
    out.into_iter().map(|d| d.trim().to_string()).filter(|d| !d.is_empty()).collect()
}

/// How long an answer is kept; `None`: not at all.
fn lifetime(status: u16, headers: &HeaderMap) -> Option<Duration> {
    if headers.contains_key(header::SET_COOKIE) || cache::forbids(headers) {
        return None;
    }
    let by_status = match status {
        200 | 206 | 301 => 7200,
        302 | 303 => 1200,
        404 | 410 => 180,
        _ => 0,
    };
    match cache::lifetime_left(headers).unwrap_or(by_status) {
        0 => None,
        secs => Some(Duration::from_secs(secs.min(31_536_000))),
    }
}

/// A redirect to an address that has the request's query string, kept under
/// a key without it, would send every visitor where one of them asked to go
/// (Cloudflare refuses the same, silently).
fn redirect_carries_query(status: u16, headers: &HeaderMap, url: &str, asked_query: &str) -> bool {
    matches!(status, 301 | 302 | 303 | 307 | 308)
        && !asked_query.is_empty()
        && !url.contains('?')
        && headers.get(header::LOCATION).is_some_and(|to| String::from_utf8_lossy(to.as_bytes()).contains(asked_query))
}

/// The answer without its compression; false for a coding not known here,
/// and for more than `room` bytes.
fn uncompress(given: &mut Given, room: usize) -> bool {
    let Some(coding) = given.headers.get(header::CONTENT_ENCODING) else { return true };
    let coding = coding.to_str().unwrap_or("?").trim().to_ascii_lowercase();
    if !matches!(coding.as_str(), "" | "identity") {
        let Some(plain) = decoded_body(&coding, &given.body, room) else { return false };
        given.body = plain.into();
        // not byte for byte what the entity tag was given to
        let weak = given.headers.get(header::ETAG).and_then(|v| v.to_str().ok()).filter(|t| !t.starts_with("W/")).and_then(|t| HeaderValue::from_str(&format!("W/{t}")).ok());
        if let Some(tag) = weak {
            given.headers.insert(header::ETAG, tag);
        }
    }
    given.headers.remove(header::CONTENT_ENCODING);
    true
}

/// What a script asks of the cache in `fetch(url, { cf: { … } })`.
///
/// It is the script's own cache too (the kind `fetch` of a [`Scope`]), so a
/// script keeps answers for itself, never for the zone's visitors or other
/// scripts. A request that says who is asking (`Authorization`, `Cookie`) is
/// not answered from it and leaves nothing in it, nor does an answer that
/// sets a cookie: what one visitor may see is not given to the next.
#[derive(Clone, Debug, Default, serde::Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct FetchCache {
    cache_everything: bool,
    cache_ttl: Option<i64>,
    cache_key: Option<String>,
    pub cache_tags: Vec<String>,
    /// `["200-299", 86400]`, `["404", 1]`, …; below 0: not kept.
    cache_ttl_by_status: Vec<(String, i64)>,
}

impl FetchCache {
    /// Under what URL (or name of the script's) the answer is kept; `None`: it is not.
    pub fn place(&self, method: &str, url: &str, headers: &[(String, String)]) -> Option<String> {
        let asked = self.cache_everything || self.cache_ttl.is_some() || !self.cache_ttl_by_status.is_empty();
        let personal = |n: &str| ["authorization", "cookie", "cf-access-jwt-assertion", "range", "upgrade", "if-none-match", "if-modified-since", "if-range"].iter().any(|p| n.eq_ignore_ascii_case(p));
        if !asked || method != "GET" || headers.iter().any(|(n, _)| personal(n)) {
            return None;
        }
        Some(match &self.cache_key {
            Some(name) => format!("key {name}"),
            None => url.split('#').next().unwrap_or_default().to_string(),
        })
    }

    /// How long this answer is kept; `None`: not at all.
    pub fn lifetime(&self, status: u16, headers: &HeaderMap) -> Option<Duration> {
        let stream = headers.get(header::CONTENT_TYPE).is_some_and(|v| v.as_bytes().trim_ascii_start().to_ascii_lowercase().starts_with(b"text/event-stream"));
        if headers.contains_key(header::SET_COOKIE) || stream || matches!(status, 101 | 206 | 304) {
            return None;
        }
        let named = self.cache_ttl_by_status.iter().find(|(of, _)| match of.split_once('-') {
            Some((from, to)) => from.trim().parse::<u16>().is_ok_and(|f| f <= status) && to.trim().parse::<u16>().is_ok_and(|t| status <= t),
            None => of.trim().parse() == Ok(status),
        });
        let ttl = named.map(|(_, ttl)| *ttl).or(self.cache_ttl.filter(|_| (200..300).contains(&status)));
        match ttl {
            Some(secs) if secs <= 0 => None,
            Some(secs) => Some(Duration::from_secs(secs.min(31_536_000) as u64)),
            None => lifetime(status, headers),
        }
    }
}

impl Edge {
    /// What a script's `fetch()` kept under `place` (see [`FetchCache`]).
    pub fn worker_fetch_cached(&self, scope: &Scope, place: &str) -> Option<(StatusCode, HeaderMap, Bytes)> {
        let entry = self.cache.memory_get(&scope.key("fetch", "", place)).filter(|e| e.fresh())?;
        let mut headers = entry.headers.clone();
        headers.insert(header::AGE, HeaderValue::from(entry.stored.elapsed().as_secs()));
        headers.insert("cf-cache-status", HeaderValue::from_static("HIT"));
        Some((entry.status, headers, entry.body.clone()))
    }

    /// Keep the answer to a script's `fetch()` of `url` under `place` for `ttl`.
    #[allow(clippy::too_many_arguments)]
    pub fn worker_fetch_keep(&self, scope: &Scope, place: &str, url: &str, mut given: Given, ttl: Duration, tags: &[String], moment: Moment) {
        let Ok(status) = StatusCode::from_u16(given.status) else { return };
        if !uncompress(&mut given, WORKER_BODY_LIMIT) {
            return;
        }
        for name in ["connection", "keep-alive", "transfer-encoding", "cf-cache-status", "fcf-cache-status"] {
            given.headers.remove(name);
        }
        given.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(given.body.len()));
        if let Some(tags) = Some(tags.join(",")).filter(|t| !t.is_empty()).and_then(|t| HeaderValue::from_str(&t).ok()) {
            given.headers.append("cache-tag", tags);
        }
        let entry = Entry { status, headers: given.headers, body: given.body, stored: Instant::now(), ttl, zone_id: scope.zone_id.clone(), url: purge_url(url), piece: None };
        self.cache.put_in_memory(scope.key("fetch", "", place), entry, moment);
    }

    /// `put()`: keep `given` under `url` in the cache `name`, if it is of no
    /// more than `room` bytes. How many it took, uncompressed; 0 for one not
    /// kept, which is dropped without a word, as at Cloudflare.
    /// `asked_query`: the query string of the request the script answers;
    /// `moment`: when it began (a purge since then may have meant the answer).
    #[allow(clippy::too_many_arguments)]
    pub fn worker_cache_put(&self, scope: &Scope, name: &str, url: &str, mut given: Given, asked_query: &str, moment: Moment, room: usize) -> usize {
        without_named_fields(&mut given.headers);
        // a 304 has no body: it is an answer for one who has a copy, not one to keep
        if given.status == 304 || redirect_carries_query(given.status, &given.headers, url, asked_query) {
            return 0;
        }
        let Some(ttl) = lifetime(given.status, &given.headers) else { return 0 };
        let Ok(status) = StatusCode::from_u16(given.status) else { return 0 };
        if !uncompress(&mut given, room.min(WORKER_BODY_LIMIT)) {
            return 0;
        }
        for name in ["connection", "keep-alive", "transfer-encoding", "content-range", "cf-cache-status", "fcf-cache-status"] {
            given.headers.remove(name);
        }
        given.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(given.body.len()));
        let entry = Entry {
            status,
            headers: given.headers,
            body: given.body,
            stored: Instant::now(),
            ttl,
            zone_id: scope.zone_id.clone(),
            url: purge_url(url),
            piece: None,
        };
        // (one of no bytes is counted as one)
        let size = entry.body.len().max(1);
        self.cache.put_in_memory(scope.key("api", name, url), entry, moment).then_some(size).unwrap_or(0)
    }

    /// `match()`: the kept answer to `url`, cut to what the request headers
    /// ask for (`Range`, `If-None-Match`, `If-Modified-Since`).
    pub async fn worker_cache_match(&self, scope: &Scope, name: &str, url: &str, headers: &HeaderMap) -> Option<(StatusCode, HeaderMap, Bytes)> {
        let key = scope.key("api", name, url);
        let entry = self.cache.memory_get(&key)?;
        if !entry.fresh() {
            self.cache.remove(&key);
            return None;
        }
        let resp = cached_response(&entry, &Method::GET, &Conditional::of(headers), "HIT");
        let (mut parts, body) = resp.into_parts();
        // (in memory already, whole)
        let body = http_body_util::BodyExt::collect(body).await.ok()?.to_bytes();
        parts.headers.remove("fcf-cache-status");
        parts.headers.remove("cache-tag");
        parts.headers.insert("cf-cache-status", HeaderValue::from_static("HIT"));
        Some((parts.status, parts.headers, body))
    }

    /// `delete()`: whether there was one.
    pub fn worker_cache_delete(&self, scope: &Scope, name: &str, url: &str) -> bool {
        let key = scope.key("api", name, url);
        let was = self.cache.memory_get(&key).is_some_and(|e| e.fresh());
        self.cache.remove(&key);
        was
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (HeaderName::from_static(k), HeaderValue::from_static(v))).collect()
    }

    #[test]
    fn an_answer_is_kept_as_long_as_it_says_or_by_its_status() {
        let secs = |status, pairs: &[(&'static str, &'static str)]| {
            let mut headers = h(pairs);
            without_named_fields(&mut headers);
            lifetime(status, &headers).map(|d| d.as_secs())
        };
        assert_eq!(secs(200, &[("cache-control", "public, max-age=10")]), Some(10));
        assert_eq!(secs(200, &[("cache-control", "max-age=10, s-maxage=20")]), Some(20));
        assert_eq!(secs(500, &[("cache-control", "max-age=10")]), Some(10), "a status of any kind, when it says how long");
        assert_eq!(secs(200, &[]), Some(7200));
        assert_eq!(secs(404, &[]), Some(180));
        assert_eq!(secs(500, &[]), None);
        assert_eq!(secs(200, &[("expires", "Thu, 01 Jan 1970 00:00:00 GMT")]), None);
        for cc in ["no-store", "private", "private, max-age=60", "no-cache", "max-age=0"] {
            assert_eq!(secs(200, &[("cache-control", cc)]), None, "{cc}");
        }
        assert_eq!(secs(200, &[("set-cookie", "a=b"), ("cache-control", "max-age=60")]), None);
        assert_eq!(secs(200, &[("set-cookie", "a=b"), ("cache-control", "private=Set-Cookie, max-age=60")]), Some(60));
        assert_eq!(secs(200, &[("set-cookie", "a=b"), ("cache-control", "private=\"set-cookie, x-user\", max-age=60")]), Some(60));
    }

    #[test]
    fn a_fetch_is_kept_as_its_cf_options_say_and_never_for_one_who_says_who_they_are() {
        let of = |json: &str| serde_json::from_str::<FetchCache>(json).unwrap();
        let none: &[(String, String)] = &[];
        let secs = |c: &FetchCache, status, pairs: &[(&'static str, &'static str)]| c.lifetime(status, &h(pairs)).map(|d| d.as_secs());
        let ttl = of(r#"{"cacheTtl":300}"#);
        assert_eq!(ttl.place("GET", "https://a.example/x#y", none).as_deref(), Some("https://a.example/x"));
        assert_eq!(ttl.place("POST", "https://a.example/x", none), None);
        for name in ["Authorization", "cookie", "Range"] {
            assert_eq!(ttl.place("GET", "https://a.example/x", &[(name.into(), "x".into())]), None, "{name}");
        }
        assert_eq!(of(r#"{"cacheKey":"mine"}"#).place("GET", "https://a.example/x", none), None, "a key alone keeps nothing");
        assert_eq!(of(r#"{"cacheEverything":true,"cacheKey":"mine"}"#).place("GET", "https://a.example/x", none).as_deref(), Some("key mine"));
        assert_eq!(secs(&ttl, 200, &[("cache-control", "no-cache")]), Some(300), "whatever the answer says");
        assert_eq!(secs(&ttl, 200, &[("set-cookie", "a=b")]), None);
        assert_eq!(secs(&ttl, 500, &[]), None, "a failure goes by what it says");
        let by = of(r#"{"cacheTtlByStatus":[["200-299",60],["404",1],["500-599",-1]],"cacheTtl":9}"#);
        assert_eq!((secs(&by, 200, &[]), secs(&by, 404, &[]), secs(&by, 503, &[("cache-control", "max-age=5")])), (Some(60), Some(1), None));
        assert_eq!(secs(&of(r#"{"cacheEverything":true}"#), 200, &[("cache-control", "max-age=5")]), Some(5));
        assert_eq!(secs(&of(r#"{"cacheEverything":true}"#), 200, &[("cache-control", "private, max-age=5")]), None);
    }

    #[test]
    fn a_redirect_that_carries_the_visitors_query_is_not_kept_for_the_others() {
        let to = h(&[("location", "https://a.example/x?next=evil")]);
        assert!(redirect_carries_query(302, &to, "https://a.example/go", "next=evil"));
        assert!(!redirect_carries_query(302, &to, "https://a.example/go?next=evil", "next=evil"));
        assert!(!redirect_carries_query(302, &to, "https://a.example/go", ""));
        assert!(!redirect_carries_query(200, &to, "https://a.example/go", "next=evil"));
    }

    #[test]
    fn scopes_share_no_key() {
        let scope = |owner: &str, script: &str, born: &str, zone: &str| Scope { owner: owner.into(), script: script.into(), born: born.into(), zone_id: zone.into() };
        let all = [
            scope("", "a", "1", "z").key("api", "default", "https://x/"),
            scope("u", "a", "1", "z").key("api", "default", "https://x/"),
            scope("", "b", "1", "z").key("api", "default", "https://x/"),
            scope("", "a", "2", "z").key("api", "default", "https://x/"),
            scope("", "a", "1", "y").key("api", "default", "https://x/"),
            scope("", "a", "1", "z").key("api", "other", "https://x/"),
            scope("", "a", "1", "z").key("api", "default", "https://x/y"),
            scope("", "a", "1", "z").key("api", "defaulthttps://x/", ""),
        ];
        let apart: std::collections::HashSet<_> = all.iter().collect();
        assert_eq!(apart.len(), all.len());
        assert_eq!(purge_url("https://x.example/a?b=1"), "x.example/a?b=1");
    }
}
