//! The edge cache in front of a Worker (Cloudflare's Workers Cache): with
//! `cache_options.enabled` on a script, an answer its `fetch` handler marks as
//! public is kept like an origin's, and the next visitors get it without the
//! script running. Off by default.
//!
//! Where it stands: in place of running the script, so the firewall, Access,
//! rate limits and the waiting room come before it for every visitor, and
//! what the zone does to answers (header rules, injected scripts) comes after
//! it and is never part of a kept copy.
//!
//! What is kept: only an answer that says so itself. It needs `public` or
//! `s-maxage` in its `Cache-Control` (or a header for caches alone, see
//! [`effective`]) and a lifetime, no `Set-Cookie`, and no `Vary` but on
//! `Accept-Encoding`. Cloudflare also keeps a `200` that says nothing about
//! caching for two hours; that is left out on purpose: a page that greets its
//! visitor by name would go to everybody.
//!
//! The key holds a digest of the script and its bindings, so a new version
//! starts with nothing kept (`cross_version_cache` leaves the digest out).
//! Entries carry the zone and the URL, so every way to purge finds them.

use super::cache::{self, Decision, Join, Why};
use super::{cached_response, Body, Conditional, Edge, EdgeError, Refresh};
use crate::expr::ReqInfo;
use crate::items::WorkerScript;
use crate::store::{Snapshot, ZoneSnap};
use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Response, StatusCode};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

/// Headers that speak to caches alone (RFC 9213), the most specific first.
/// The first is for this edge and goes no further.
const FOR_THIS_EDGE: HeaderName = HeaderName::from_static("cloudflare-cdn-cache-control");
const FOR_CDNS: HeaderName = HeaderName::from_static("cdn-cache-control");

/// Is the script's cache switched on?
pub(super) fn on(script: &WorkerScript) -> bool {
    script.cache_options.as_ref().is_some_and(|c| c.enabled)
}

/// The headers the cache goes by: where the answer has a header for caches
/// alone that is not empty, that one stands in for `Cache-Control`, and
/// `Expires` is ignored; the visitor still gets the answer's own.
fn effective(headers: &HeaderMap) -> (HeaderMap, bool) {
    let said = [FOR_THIS_EDGE, FOR_CDNS].into_iter().find_map(|name| headers.get(name).filter(|v| v.to_str().is_ok_and(|v| !v.trim().is_empty())));
    let mut out = headers.clone();
    if let Some(value) = said {
        out.insert(header::CACHE_CONTROL, value.clone());
        out.remove(header::EXPIRES);
    }
    (out, said.is_some())
}

/// What to do with an answer of the script, and why it is not kept.
fn judge(path: &str, status: StatusCode, headers: &HeaderMap, keyed: &[String]) -> (Decision, &'static str) {
    let (said, targeted) = effective(headers);
    if !targeted && !cache::says_public(&said) {
        // (`private` and the like name themselves)
        let (_, why) = cache::judge("/", status, &said, &cache::Policy { armor: true, ..Default::default() });
        return (Decision::Dynamic, if why.is_empty() || why == "not_static" { "not_public" } else { why });
    }
    cache::judge(path, status, &said, &cache::Policy { force: true, stated_only: true, keyed, ..Default::default() })
}

/// The digest of a script that keeps its versions apart, remembered as long
/// as the configuration holds that very script.
#[derive(Default)]
pub(super) struct Digests(Mutex<HashMap<String, (Weak<WorkerScript>, String)>>);

impl Digests {
    fn of(&self, script: &Arc<WorkerScript>) -> String {
        let mut known = self.0.lock().unwrap();
        if let Some((of, digest)) = known.get(&script.name) {
            if std::ptr::eq(of.as_ptr(), Arc::as_ptr(script)) {
                return digest.clone();
            }
        }
        let w = script;
        let parts = serde_json::json!([
            w.owner, w.script, w.vars, w.kv_bindings, w.d1_bindings, w.hyperdrive_bindings, w.analytics_engine_bindings, w.workflow_bindings, w.send_email_bindings,
        ]);
        let digest = crate::acme::b64(&crate::acme::sha256(parts.to_string().as_bytes()))[..22].to_string();
        known.retain(|_, (of, _)| of.strong_count() > 0);
        known.insert(w.name.clone(), (Arc::downgrade(script), digest.clone()));
        digest
    }
}

/// The script's answer to a request, from the cache where it may be.
/// `refresh`: fetching anew what was just answered stale.
#[allow(clippy::too_many_arguments)]
pub(super) async fn answer(edge: &Arc<Edge>, snap: &Arc<Snapshot>, zone: &ZoneSnap, script: &Arc<WorkerScript>, mut info: ReqInfo, headers: &HeaderMap, body: Bytes, refresh: bool) -> Result<Response<Body>, EdgeError> {
    let settings = &zone.zone.settings;
    let method = Method::from_bytes(info.method.as_bytes()).map_err(|_| EdgeError::new(400, "Bad request", "invalid method"))?;
    let rule = zone.cache_rules.iter().find(|(_, e)| e.matches(&info)).map(|(r, _)| r);
    let why = match cache::not_cacheable(&method, headers) {
        _ if zone.zone.paused || settings.development_mode => Some("dev_mode"),
        None if !body.is_empty() => Some("method"),
        None if rule.is_some_and(|r| !r.cache) => Some("rule_bypass"),
        other => other,
    };
    if let Some(why) = why {
        let mut resp = crate::workers::run(edge.clone(), snap.clone(), script.clone(), info, body).await?;
        let label = if why == "rule_bypass" { "BYPASS" } else { "DYNAMIC" };
        finish(&mut resp, label, Some(why));
        return Ok(resp);
    }

    let uri = info.uri();
    let version = match &script.cache_options {
        Some(c) if c.cross_version_cache => String::new(),
        _ => format!("@{}", edge.worker_digests.of(script)),
    };
    // a cache rule may keep one copy whatever the query string, and one per value of the headers and cookies it names
    let by_rule = rule.map(|r| super::cachekey::part(&r.cache_key_headers, &r.cache_key_cookies, headers)).unwrap_or_default();
    let path = if rule.is_some_and(|r| r.ignore_query) {
        std::borrow::Cow::Borrowed(info.path.as_str())
    } else if settings.cache_ignore_tracking_params { cache::without_tracking(&uri) } else { std::borrow::Cow::Borrowed(uri.as_str()) };
    let key = cache::cache_key(info.ssl, &info.host, &path, &format!("\u{1e}w{}{version}{by_rule}", script.name), headers);
    if !by_rule.is_empty() && !super::cachekey::fits(&key) {
        let mut resp = crate::workers::run(edge.clone(), snap.clone(), script.clone(), info, body).await?;
        finish(&mut resp, "BYPASS", Some("long_key"));
        return Ok(resp);
    }
    let conditional = Conditional::of(headers);
    let mut moment = edge.cache.moment();
    // how long past its expiry a copy may go out: as the rule says (unless the answer has `must-revalidate`), else the answer
    let ruled = |s: Option<u32>, said: &HeaderMap| s.map(|s| if cache::must_revalidate(said) { Duration::ZERO } else { Duration::from_secs(s.into()) });
    let updating = |e: &cache::Entry| {
        let said = effective(&e.headers).0;
        e.stale_within(ruled(rule.and_then(|r| r.stale_while_revalidate), &said).unwrap_or_else(|| cache::stale_while_revalidate_up_to(&said, cache::STALE_MAX)))
    };
    let failing = |e: &cache::Entry| {
        let said = effective(&e.headers).0;
        e.stale_within(ruled(rule.and_then(|r| r.stale_if_error), &said).unwrap_or_else(|| cache::stale_if_error(&said)))
    };
    let (mut fallback, mut label, mut fill, mut waited) = (None, "MISS", None, 0);
    loop {
        let found = edge.cache.lookup(&key).await.filter(|e| e.zone_id == zone.zone.id && e.piece.is_none());
        if let Some(entry) = &found {
            if entry.fresh() {
                return Ok(given(cached_response(entry, &method, &conditional, "HIT")));
            }
            if !refresh && updating(entry) {
                let job = Refresh { key: key.clone(), zone_id: zone.zone.id.clone(), info: info.clone(), headers: headers.clone(), leg: super::Leg::Origin, worker: Some(script.name.clone()) };
                if edge.queue_refresh(job) {
                    return Ok(given(cached_response(entry, &method, &conditional, "UPDATING")));
                }
            }
            label = "EXPIRED";
        }
        fallback = found.filter(|e| failing(e)).or(fallback);
        // several visitors missing the same page: the script runs once
        if fill.is_none() && waited < 3 && !refresh {
            match edge.cache.join_fill(&key) {
                Join::Lead(guard) => fill = Some(guard),
                Join::Wait(mut done) => {
                    waited += 1;
                    let over = tokio::time::timeout(cache::FILL_WAIT, done.changed()).await.is_ok();
                    moment = edge.cache.moment();
                    if over {
                        continue;
                    }
                }
                Join::Alone => {}
            }
        }
        break;
    }

    // The script answers a plain GET for the whole page, whatever part of it
    // this visitor asked for: that is cut from it below.
    info.method = "GET".into();
    let partial = [header::RANGE, header::IF_RANGE, header::IF_NONE_MATCH, header::IF_MODIFIED_SINCE];
    info.headers.retain(|(name, _)| !partial.iter().any(|p| name.eq_ignore_ascii_case(p.as_str())));
    let outcome = crate::workers::run(edge.clone(), snap.clone(), script.clone(), info.clone(), body).await;
    let failed = outcome.as_ref().map_or_else(|e| e.status >= 500, |resp| resp.status().is_server_error());
    if let Some(entry) = fallback.filter(|_| failed) {
        return Ok(given(cached_response(&entry, &method, &conditional, "STALE")));
    }
    let resp = outcome?;
    let (parts, body) = resp.into_parts();
    // (a Worker's answer is in memory already, whole)
    let body = body.collect().await.map_err(|e| EdgeError::new(500, "Worker threw exception", format!("reading the Worker's answer: {e}")))?.to_bytes();
    let (decision, mut why) = judge(&info.path, parts.status, &parts.headers, rule.map_or(&[], |r| &r.cache_key_headers));
    let mut answer = cache::Entry {
        status: parts.status,
        headers: parts.headers,
        body,
        stored: Instant::now(),
        ttl: if let Decision::Store(ttl) = decision { ttl } else { Duration::ZERO },
        zone_id: zone.zone.id.clone(),
        url: format!("{}{uri}", info.host),
        piece: None,
    };
    answer.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(answer.body.len()));
    let aged = answer.headers.contains_key(header::AGE);
    let mut resp = cached_response(&answer, &method, &conditional, "MISS");
    if !aged {
        resp.headers_mut().remove(header::AGE);
    }
    match decision {
        Decision::Store(_) => {
            let kept = edge.cache.put_since(key, answer, moment);
            if let Some(not_kept) = kept.why() {
                (label, why) = ("BYPASS", not_kept);
            }
            if let Some(fill) = fill.as_mut().filter(|_| kept.look_again()) {
                fill.kept();
            }
        }
        Decision::Bypass => label = "BYPASS",
        Decision::Dynamic => label = "DYNAMIC",
    }
    finish(&mut resp, label, Some(why).filter(|w| !w.is_empty()));
    Ok(resp)
}

fn finish(resp: &mut Response<Body>, label: &'static str, why: Option<&'static str>) {
    resp.headers_mut().remove(FOR_THIS_EDGE);
    resp.headers_mut().insert("fcf-cache-status", HeaderValue::from_static(label));
    if let Some(why) = why {
        resp.extensions_mut().insert(Why(why));
    }
}

/// A copy as a visitor gets it: without the header that was for this edge.
fn given(mut resp: Response<Body>) -> Response<Body> {
    resp.headers_mut().remove(FOR_THIS_EDGE);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs.iter().map(|(k, v)| (HeaderName::from_static(k), HeaderValue::from_static(v))).collect()
    }

    #[test]
    fn only_what_the_script_marks_public_with_a_lifetime_is_kept() {
        let of = |status: u16, pairs: &[(&'static str, &'static str)]| judge("/a.css", StatusCode::from_u16(status).unwrap(), &h(pairs), &[]);
        let store = |secs| (Decision::Store(Duration::from_secs(secs)), "");
        assert_eq!(of(200, &[("cache-control", "public, max-age=60")]), store(60));
        assert_eq!(of(200, &[("cache-control", "s-maxage=30, max-age=5")]), store(30));
        assert_eq!(of(404, &[("cache-control", "public, max-age=10")]), store(10));
        for (status, pairs, why) in [
            (200, &[] as &[(&'static str, &'static str)], "not_public"),
            (200, &[("cache-control", "max-age=60")], "not_public"),
            (200, &[("cache-control", "public")], "no_lifetime"),
            (200, &[("cache-control", "public, max-age=0")], "expired"),
            (200, &[("cache-control", "private, max-age=60")], "private"),
            (200, &[("cache-control", "public, no-store, max-age=60")], "no_store"),
            (200, &[("cache-control", "public, max-age=60"), ("set-cookie", "a=b")], "set_cookie"),
            (200, &[("cache-control", "public, max-age=60"), ("vary", "cookie")], "vary"),
            (200, &[("cache-control", "public, max-age=60"), ("content-type", "text/event-stream")], "stream"),
            (302, &[("cache-control", "public, max-age=60")], "status"),
            (500, &[("cache-control", "public, max-age=60")], "status"),
        ] {
            let (decision, got) = of(status, pairs);
            assert!(!matches!(decision, Decision::Store(_)), "{status} {pairs:?}");
            assert_eq!(got, why, "{status} {pairs:?}");
        }
    }

    #[test]
    fn a_header_for_caches_alone_stands_in_for_cache_control() {
        let of = |pairs: &[(&'static str, &'static str)]| judge("/", StatusCode::OK, &h(pairs), &[]);
        let store = |secs| (Decision::Store(Duration::from_secs(secs)), "");
        assert_eq!(of(&[("cache-control", "private"), ("cdn-cache-control", "max-age=300")]), store(300));
        assert_eq!(of(&[("cache-control", "public, max-age=9"), ("cdn-cache-control", "max-age=300"), ("cloudflare-cdn-cache-control", "max-age=7")]), store(7));
        assert_eq!(of(&[("cache-control", "public, max-age=9"), ("cdn-cache-control", "no-store")]).1, "no_store");
        assert_eq!(of(&[("cache-control", "public, max-age=9"), ("cdn-cache-control", " ")]), store(9), "an empty one says nothing");
        assert_eq!(of(&[("cdn-cache-control", "public"), ("expires", "Thu, 01 Jan 2099 00:00:00 GMT")]).1, "no_lifetime", "Expires goes with Cache-Control");
    }
}
