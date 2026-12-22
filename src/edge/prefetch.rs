//! Prefetch: have the nodes fetch pages and files into their caches before a
//! visitor asks (after a release, or a purge), and say of each what came of
//! it. Asked for through the API (`POST /zones/{id}/cache/prefetch`), never by
//! itself.
//!
//! Every node fetches as a visitor of its own would: the request goes through
//! [`Edge::process`] marked with [`Prefetch`], an extension no request from
//! outside can carry. The mark lets it past what is there to keep visitors in
//! check (the firewall, rate limits, the human check, the waiting room) and
//! leaves it out of the statistics and the log. Access, client certificates
//! and signed URLs hold for it as for anybody: what needs one of these is for
//! those who have it, and never comes into the cache this way.

use super::{cache, limits_state, Edge, EdgeError};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderValue};
use hyper::{Request, Response};
use serde_json::{json, Value};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// URLs one call may name.
pub const MAX_URLS: usize = 30;
const MAX_URL: usize = 2048;
/// Fetched at the same time on a node.
const AT_ONCE: usize = 6;
/// Calls a node works on at the same time.
const CALLS: usize = 2;
/// How long one URL may take, and all of a call on a node.
const EACH_WITHIN: Duration = Duration::from_secs(15);
pub const ALL_WITHIN: Duration = Duration::from_secs(25);
/// How long a node waits for a purge just made to reach it: fetched before,
/// its copies would be taken by it.
const PURGE_WITHIN: Duration = Duration::from_secs(12);
/// Purges older than this have reached every node that is there.
pub const PURGE_NEWS: Duration = Duration::from_secs(120);

/// Marks a request as made here to fill the cache.
#[derive(Clone, Copy)]
pub(super) struct Prefetch;

/// The host and the origin-form of a URL to prefetch, checked: `http(s)`,
/// without a name and password, on the port that goes with its scheme.
pub fn parse(url: &str) -> Result<(bool, String, String), String> {
    let url = url.trim();
    if url.len() > MAX_URL {
        return Err(format!("a URL is at most {MAX_URL} bytes"));
    }
    let uri: hyper::Uri = url.split('#').next().unwrap_or("").parse().map_err(|_| format!("'{url}' is not a URL"))?;
    let ssl = match uri.scheme_str() {
        Some("https") => true,
        Some("http") => false,
        _ => return Err(format!("'{url}' must start with https:// or http://")),
    };
    let authority = uri.authority().ok_or_else(|| format!("'{url}' names no host"))?;
    if authority.as_str().contains('@') || authority.port_u16().is_some_and(|p| p != if ssl { 443 } else { 80 }) {
        return Err(format!("'{url}': only a host name, without a port or a user name"));
    }
    let host = super::request_host(authority.host());
    let path = uri.path_and_query().map_or("/", |p| p.as_str());
    if path.starts_with("/cdn-cgi/") {
        return Err(format!("'{url}': /cdn-cgi/ is the edge's own and never cached"));
    }
    Ok((ssl, host, path.to_string()))
}

/// The URLs of a call, checked against the zone.
pub fn check(snap: &crate::store::Snapshot, zone_id: &str, urls: &[String]) -> Result<(), String> {
    if urls.is_empty() || urls.len() > MAX_URLS {
        return Err(format!("files names 1 to {MAX_URLS} URLs"));
    }
    for url in urls {
        let (_, host, _) = parse(url)?;
        if snap.edge_zone(&host).is_none_or(|z| z.zone.id != zone_id) {
            return Err(format!("'{url}': {host} is not a proxied name of this zone"));
        }
    }
    Ok(())
}

impl Edge {
    /// Fetch `urls` of the zone into this node's cache; what came of each, in
    /// their order. `purges`: the zone's latest, waited for first. An error
    /// when this node has too many such calls to do already.
    pub async fn prefetch(self: Arc<Self>, zone_id: String, urls: Vec<String>, purges: Vec<String>) -> Result<Vec<Value>, &'static str> {
        static BUSY: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(CALLS);
        let _busy = BUSY.try_acquire().map_err(|_| "this node is still at an earlier prefetch")?;
        if limits_state(&self) {
            return Err("this node has used up its traffic allowance");
        }
        let until = tokio::time::Instant::now() + ALL_WITHIN;
        let purged = tokio::time::timeout(PURGE_WITHIN, async {
            while !purges.iter().all(|id| self.cache.purged(id).is_some()) {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });
        if purged.await.is_err() {
            return Ok(urls.iter().map(|url| json!({ "url": url, "result": "failed", "reason": "purge_pending" })).collect());
        }
        // (a set: a call given up takes its fetches with it)
        let mut jobs = tokio::task::JoinSet::new();
        let turns = Arc::new(tokio::sync::Semaphore::new(AT_ONCE));
        for (i, url) in urls.iter().cloned().enumerate() {
            let (edge, turns, zone_id) = (self.clone(), turns.clone(), zone_id.clone());
            jobs.spawn(async move {
                let one = async {
                    let _turn = turns.acquire().await;
                    tokio::time::timeout(EACH_WITHIN, edge.prefetch_one(zone_id, url)).await
                };
                let answer = match tokio::time::timeout_at(until, one).await {
                    Ok(Ok(answer)) => answer,
                    _ => json!({ "result": "failed", "reason": "timeout" }),
                };
                (i, answer)
            });
        }
        let mut answers = vec![json!({ "result": "failed", "reason": "error" }); urls.len()];
        while let Some(done) = jobs.join_next().await {
            if let Ok((i, answer)) = done {
                answers[i] = answer;
            }
        }
        for (answer, url) in answers.iter_mut().zip(&urls) {
            answer["url"] = json!(url);
        }
        Ok(answers)
    }

    fn prefetch_one(self: Arc<Self>, zone_id: String, url: String) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + Send>> {
        Box::pin(self.prefetched(zone_id, url))
    }

    async fn prefetched(self: Arc<Self>, zone_id: String, url: String) -> Value {
        let started = Instant::now();
        let failed = |reason: &str| json!({ "result": "failed", "reason": reason });
        let Ok((ssl, host, path)) = parse(&url) else { return failed("bad_url") };
        // (this node's own configuration has the last word on whose name it is)
        if self.store.snapshot().edge_zone(&host).is_none_or(|z| z.zone.id != zone_id) {
            return failed("not_this_zone");
        }
        let request = Request::get(path)
            .header(header::HOST, &host)
            .header(header::ACCEPT, "*/*")
            .header(header::ACCEPT_ENCODING, "gzip, deflate, br, zstd")
            .header(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (compatible; fucf-prefetch/1.0)"))
            .extension(Prefetch)
            .body(super::full(Bytes::new()));
        let Ok(request) = request else { return failed("bad_url") };
        // the node itself asks: the origin and the rules see its own address
        let me = self.edge_ips.first().copied().unwrap_or(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let ray = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
        let answer = self.clone().process(me, ssl, request, &ray, &mut None).await;
        let (resp, bytes) = match answer {
            Ok(resp) => {
                let (parts, mut body) = resp.into_parts();
                // What is kept is kept by the time its head is here; the rest is read
                // to its end all the same (a connection given up half way is no use to
                // the next request), but not a body the cache has no part in.
                let mut read = 0u64;
                while let Some(frame) = body.frame().await {
                    match frame {
                        Ok(frame) => read += frame.data_ref().map_or(0, |d| d.len() as u64),
                        Err(_) => return failed("cut_off"),
                    }
                    if read > cache::MAX_OBJECT {
                        break;
                    }
                }
                (Response::from_parts(parts, ()), read)
            }
            Err(EdgeError { status, .. }) => {
                return json!({ "result": "failed", "reason": "error", "status": status, "ms": started.elapsed().as_millis() as u64 });
            }
        };
        let label = resp.headers().get("fcf-cache-status").and_then(|v| v.to_str().ok()).unwrap_or("NONE");
        let why = resp.extensions().get::<cache::Why>().map(|w| w.0);
        let result = match (label, why) {
            ("HIT" | "UPDATING", _) => "fresh",
            ("MISS" | "EXPIRED" | "REVALIDATED", None) => "stored",
            _ => "not_cached",
        };
        json!({ "result": result, "reason": why, "status": resp.status().as_u16(), "bytes": bytes, "ms": started.elapsed().as_millis() as u64 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls_are_whole_and_on_the_ports_the_edge_serves() {
        assert_eq!(parse("https://WWW.Example.com/a?b=1#c"), Ok((true, "www.example.com".into(), "/a?b=1".into())));
        assert_eq!(parse(" http://example.com "), Ok((false, "example.com".into(), "/".into())));
        for bad in ["/a", "ftp://example.com/", "https://u:p@example.com/", "https://example.com:8443/", "https://example.com/cdn-cgi/trace", "https:///x", "", "javascript:alert(1)"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&format!("https://example.com/{}", "a".repeat(MAX_URL))).is_err());
    }
}
