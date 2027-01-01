//! The tier fetch. An accelerate node started with its credential is not
//! sent the values of the request headers a zone's transform rules set on
//! the way to the origin (crate::withheld): they are often the origin's
//! credentials. Rather than hand such a zone's requests to a full node
//! whole, it serves them itself (the zone's rules, WAF and rate limits,
//! Access, its cache) and, where it would ask the origin, asks a full node
//! instead, which sets those headers and asks the origin. What comes back
//! is cached on the accelerate node as an origin's answer would be.
//!
//! - The accelerate node takes this way only for a `GET` or `HEAD` without
//!   a body, of a zone with no snippets, not under an Access application,
//!   that no Worker answers, and only when a matching transform rule sets a
//!   header whose value it lacks ([`Edge::tier_rules`]); everything else that
//!   needs a full node still goes there whole (`Edge::needs_full_node`).
//! - The request goes to the full node `Edge::hand_to_full_node` would
//!   pick, over TLS pinned to the relay identity, with [`EDGE_TIER2_HEADER`]:
//!   `<unix secs> <visitor address> <1 over HTTPS, else 0> <zone id> <ids of
//!   the matching transform rules that set such headers, by commas, or ->
//!   <signature>`, signed with the edge secret's key over those, the method,
//!   the host and the path with the query.
//! - A full node takes it only from a node's address, within
//!   `SIGNED_FOR` seconds, signed, and never when it is itself without the
//!   secrets ([`Edge::tier_fetched`]). It removes the header, gives the
//!   headers those rules set the values they leave (only where the
//!   accelerate node set them, empty) and asks the origin, as its own
//!   `fetch` does but with no cache and no upper tier (`Leg::ForNode`): the
//!   visitor-facing part (WAF, rate limits, Access, rules, Workers, the
//!   request log and statistics) ran on the accelerate node, and runs only
//!   there. Its answer says that it did ([`TIER_ANSWER_HEADER`]).
//! - An answer without that word (a full node not upgraded yet, which
//!   answers `508`: the request carries the edge's loop mark), or the full
//!   node's word that it does not take this one (`whole`), has the
//!   accelerate node hand the request over whole after all; a full node that
//!   did not answer at all is handed such requests whole for
//!   [`DECLINED_FOR`]. With no full node up, a copy the cache still has is
//!   served, else `502`.
//! - No loop: a full node never fetches through another node for a tier
//!   fetch (not even the zone's `cache_tier_node`), and an accelerate node
//!   does not take one.

use super::tunnel::{sign, unix, verify, SIGNED_FOR};
use super::upstream::{Target, Tls};
use super::{full, header_pairs, request_host, streaming, Body, Edge, EdgeError, Outgoing, ReqBody};
use crate::expr::ReqInfo;
use crate::items::TransformRule;
use crate::store::ZoneSnap;
use bytes::Bytes;
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// On a request an accelerate node sends a full node in place of the origin
/// (see the module docs).
pub const EDGE_TIER2_HEADER: &str = "fucf-edge-tier2";
/// On the full node's answer: `fetched` (the origin's answer), `error` (the
/// edge's error in reaching it: the status, its reason in
/// [`TIER_REASON_HEADER`], the detail in the body) or `whole` (not taken:
/// hand the request over whole).
pub const TIER_ANSWER_HEADER: &str = "fucf-edge-tier2-answer";
/// With `error`: the reason, in its English words (crate::edge::Reason).
const TIER_REASON_HEADER: &str = "fucf-edge-tier2-reason";
/// How long a full node that did not take a tier fetch is handed such
/// requests whole.
pub const DECLINED_FOR: Duration = Duration::from_secs(600);
/// The detail of the error that has the request handed over whole after all.
pub(super) const DECLINED: &str = "the full node did not take the tier fetch";

/// Where `Edge::fetch` gets what the cache does not have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Leg {
    /// The origin (or the zone's upper tier, `cache_tier_node`).
    #[default]
    Origin,
    /// A full node, which sets the headers that the transform rules with
    /// these ids set and this node has no value of (a tier fetch).
    FullNode(Vec<String>),
    /// The origin, for an accelerate node's tier fetch: nothing cached, no
    /// upper tier, the edge's own headers as that node set them.
    ForNode,
}

/// What a request was before anything of it ran, to hand it over whole
/// after all (a `GET` or `HEAD` without a body).
pub(super) struct Head {
    method: Method,
    uri: hyper::Uri,
    version: hyper::Version,
    headers: HeaderMap,
}

impl Head {
    pub(super) fn of(req: &Request<Body>) -> Head {
        Head { method: req.method().clone(), uri: req.uri().clone(), version: req.version(), headers: req.headers().clone() }
    }

    pub(super) fn headers_mut(&mut self) -> &mut HeaderMap {
        &mut self.headers
    }

    pub(super) fn request(self) -> Request<Body> {
        let mut req = Request::new(full(Bytes::new()));
        *req.method_mut() = self.method;
        *req.uri_mut() = self.uri;
        *req.version_mut() = self.version;
        *req.headers_mut() = self.headers;
        req
    }
}

/// A `GET` or `HEAD` with no body: what may take the tier fetch.
pub(super) fn bodiless_read(method: &Method, headers: &HeaderMap) -> bool {
    let length = headers.get(header::CONTENT_LENGTH).map(|v| v.as_bytes());
    matches!(*method, Method::GET | Method::HEAD)
        && length.is_none_or(|l| l == b"0")
        && !headers.contains_key(header::TRANSFER_ENCODING)
        && !headers.contains_key(header::UPGRADE)
}

/// Reasons a full node may give, by their English words.
fn reason_of(en: &str) -> super::Reason {
    use super::*;
    [ORIGIN_DOWN, ORIGIN_TIMEOUT, ORIGIN_TLS, ORIGIN_BAD_RESPONSE, ORIGIN_NOT_CONFIGURED, ORIGIN_UNRESOLVED, ORIGIN_MISCONFIGURED, ORIGIN_NO_H2, tunnel::TUNNEL_OFFLINE]
        .into_iter()
        .find(|r| r.en == en)
        .unwrap_or(ORIGIN_BAD_RESPONSE)
}

fn declined() -> EdgeError {
    EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, DECLINED)
}

/// Whether `e` asks for the request to be handed over whole after all.
pub(super) fn is_declined(e: &EdgeError) -> bool {
    e.detail == DECLINED
}

/// A full node's answer to a tier fetch it does not serve itself.
fn answer(status: StatusCode, word: &'static str, reason: Option<&'static str>, body: String) -> Response<Body> {
    let mut resp = Response::new(full(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(TIER_ANSWER_HEADER, HeaderValue::from_static(word));
    if let Some(reason) = reason.and_then(|r| HeaderValue::from_str(r).ok()) {
        resp.headers_mut().insert(TIER_REASON_HEADER, reason);
    }
    resp
}

impl Edge {
    /// Of the transform rules that matched (`matching`), the ids of those
    /// that set a request header whose value this node was not sent.
    pub(super) fn tier_rules(zone: &ZoneSnap, matching: &[&TransformRule]) -> Vec<String> {
        let allow = &zone.zone.settings.non_secret_request_headers;
        matching
            .iter()
            .filter(|r| r.set_request_headers.keys().any(|n| crate::withheld::header_withheld(n, allow)))
            .map(|r| r.meta.id.clone())
            .collect()
    }

    /// Whether the full node `node` lately did not take a tier fetch.
    pub(super) fn tier_declined_by(&self, node: &str) -> bool {
        let mut declined = self.tunnels.tier_declined.lock().unwrap();
        let now = Instant::now();
        declined.retain(|_, until| *until > now);
        declined.contains_key(node)
    }

    /// Where a tier fetch goes: the full node a hand-over would go to, with
    /// the signed [`EDGE_TIER2_HEADER`]. `pq`: the path and query asked.
    pub(super) fn tier_target(&self, zone: &ZoneSnap, info: &ReqInfo, rules: &[String], pq: &str) -> Result<(String, Target), EdgeError> {
        let unavailable = |why: &str| {
            EdgeError::origin(502, super::ORIGIN_BAD_RESPONSE, why.to_string())
                .hint("这个域名的改写规则给源站设了加速节点没有的请求头，要经完整节点回源；现在没有可用的完整节点。")
        };
        let key2 = self.tunnels.key2().ok_or_else(|| unavailable("this node holds no edge secret"))?;
        let (node, addr) = self.full_node().ok_or_else(|| unavailable("no full node is up to fetch from the origin"))?;
        let now = unix().to_string();
        let visitor = info.ip.map(|ip| ip.to_canonical().to_string()).unwrap_or_else(|| "-".into());
        let over_tls = if info.ssl { "1" } else { "0" };
        let ids = if rules.is_empty() { "-".to_string() } else { rules.join(",") };
        let signature = sign(&key2, &["edge-tier2", &now, &visitor, over_tls, &zone.zone.id, &ids, &info.method, &info.host, pq]);
        let target = Target {
            host: addr.ip().to_string(),
            alternates: Vec::new(),
            twin: None,
            port: addr.port(),
            // only to a node that shows the fleet's relay identity
            tls: Tls::Pinned,
            sni: info.host.clone(),
            host_header: info.host.clone(),
            h2: false,
            h2_offer: true,
            block_private_ips: false,
            block_fleet: false,
            relay: vec![(EDGE_TIER2_HEADER, format!("{now} {visitor} {over_tls} {} {ids} {signature}", zone.zone.id))],
            upper_tier: false,
        };
        Ok((node, target))
    }

    /// What the full node `node` answered a tier fetch: the origin's answer,
    /// the edge's error in reaching it, or [`DECLINED`].
    pub(super) async fn tier_answer(&self, node: &str, resp: Response<Incoming>) -> Result<Response<Incoming>, EdgeError> {
        let said = resp.headers().get(TIER_ANSWER_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
        match said.as_str() {
            "fetched" => {
                let (mut parts, body) = resp.into_parts();
                for name in [TIER_ANSWER_HEADER, TIER_REASON_HEADER, "fcf-cache-status", "x-cache", "fucf-ray"] {
                    parts.headers.remove(name);
                }
                Ok(Response::from_parts(parts, body))
            }
            "error" => {
                let status = resp.status().as_u16();
                let reason = reason_of(resp.headers().get(TIER_REASON_HEADER).and_then(|v| v.to_str().ok()).unwrap_or_default());
                let detail = super::collect_limited(streaming(resp.into_body()), 4096).await.unwrap_or_default();
                Err(EdgeError::origin(status, reason, format!("through the full node {node}: {}", String::from_utf8_lossy(&detail))))
            }
            "whole" => Err(declined()),
            _ => {
                tracing::warn!(node, status = resp.status().as_u16(), "a full node did not take a tier fetch (not upgraded yet?): such requests go to it whole for a while");
                self.tunnels.tier_declined.lock().unwrap().insert(node.to_string(), Instant::now() + DECLINED_FOR);
                Err(declined())
            }
        }
    }

    /// A tier fetch an accelerate node sent ([`EDGE_TIER2_HEADER`]): its
    /// answer, once the header checks out (from a node of the fleet, fresh,
    /// signed, to a node that holds the secrets). `None` otherwise: the
    /// header is gone and the request goes on as any other.
    pub async fn tier_fetched(self: Arc<Self>, ip: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        #[cfg(test)]
        if self.tunnels.tier_unknown.load(std::sync::atomic::Ordering::Relaxed) {
            return None;
        }
        let value = req.headers_mut().remove(EDGE_TIER2_HEADER)?;
        if self.secrets_elsewhere() {
            return None;
        }
        let value = value.to_str().ok()?.to_string();
        let f: Vec<&str> = value.split(' ').collect();
        let [at, visitor, over_tls, zone_id, ids, signature] = f.as_slice() else {
            tracing::warn!(client = %ip, "a tier fetch header that does not parse: ignored");
            return None;
        };
        let host = req.uri().host().map(str::to_string).or_else(|| req.headers().get(header::HOST).and_then(|h| h.to_str().ok()).map(str::to_string)).unwrap_or_default();
        let host = request_host(&host);
        let pq = req.uri().path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
        let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
        let snap = self.store.snapshot();
        let from_node = super::tunnel::sender(&snap, ip).is_some_and(|s| s.serves(&snap, &host, req.uri().path()));
        let signed = self.tunnels.signed2(&["edge-tier2", at, visitor, over_tls, zone_id, ids, req.method().as_str(), &host, &pq], signature);
        if !(fresh && from_node && signed && matches!(*over_tls, "0" | "1")) {
            tracing::warn!(client = %ip, "a tier fetch that does not verify: ignored");
            return None;
        }
        let visitor = visitor.parse::<IpAddr>().ok();
        let ids: Vec<&str> = if *ids == "-" { Vec::new() } else { ids.split(',').collect() };
        Some(self.serve_tier_fetch(&host, zone_id, &ids, visitor, *over_tls == "1", req).await)
    }

    async fn serve_tier_fetch(&self, host: &str, zone_id: &str, ids: &[&str], visitor: Option<IpAddr>, ssl: bool, req: &mut Request<Body>) -> Response<Body> {
        let whole = |why: &str| {
            tracing::debug!(host, "a tier fetch not taken ({why}): to be handed over whole");
            answer(StatusCode::CONFLICT, "whole", None, String::new())
        };
        let snap = self.store.snapshot();
        let Some(zone) = snap.edge_zone(host).filter(|z| z.zone.id == zone_id) else { return whole("not this zone's host") };
        if !bodiless_read(req.method(), req.headers()) {
            return whole("only a GET or HEAD without a body");
        }
        // what Access guards is fetched only for a visitor checked here
        if !matches!(super::access::app::pick(&zone.access, host, req.uri().path()), super::access::app::Pick::None) {
            return whole("under an Access application");
        }
        let rules: Vec<&TransformRule> = zone.transforms.iter().map(|(r, _)| r).filter(|r| ids.contains(&r.meta.id.as_str())).collect();
        if rules.len() != ids.len() {
            return whole("the transform rules differ from this node's");
        }
        let mut headers = std::mem::take(req.headers_mut());
        headers.remove(header::HOST);
        // the values these rules leave, for the headers the accelerate node set without one
        let allow = &zone.zone.settings.non_secret_request_headers;
        let mut left = std::collections::BTreeMap::new();
        for rule in &rules {
            for name in &rule.remove_request_headers {
                left.remove(name.as_str());
            }
            for (name, value) in &rule.set_request_headers {
                left.insert(name.as_str(), value.as_str());
            }
        }
        for (name, value) in left {
            let unset = headers.get(name).is_some_and(|v| v.is_empty());
            if unset && crate::withheld::header_withheld(name, allow) {
                if let (Ok(n), Ok(v)) = (header::HeaderName::from_bytes(name.as_bytes()), HeaderValue::from_str(value)) {
                    headers.insert(n, v);
                }
            }
        }
        let mut info = ReqInfo {
            ip: visitor,
            ssl,
            method: req.method().as_str().to_string(),
            host: host.to_string(),
            path: req.uri().path().to_string(),
            query: req.uri().query().unwrap_or("").to_string(),
            headers: header_pairs(&headers),
            ..Default::default()
        };
        // where the origin rules look at the visitor's place
        if let (Some(geo), Some(ip)) = (self.geo.get(), visitor) {
            let loc = geo.locate(ip);
            info.country = loc.country.unwrap_or_default();
            info.continent = loc.continent.unwrap_or_default();
            info.region = loc.region.unwrap_or_default();
            info.asn = loc.asn.unwrap_or(0) as i64;
            info.as_org = loc.as_org.unwrap_or_default();
        }
        let out = Outgoing { info, headers, body: ReqBody::Buffered(Bytes::new()), on_upgrade: None, grpc: false, refresh: false, leg: Leg::ForNode };
        match self.fetch(&snap, zone, out).await {
            Ok(mut resp) => {
                resp.headers_mut().insert(TIER_ANSWER_HEADER, HeaderValue::from_static("fetched"));
                resp
            }
            Err(e) => {
                tracing::warn!(host, status = e.status, "a tier fetch for an accelerate node: {}", e.detail);
                let status = StatusCode::from_u16(e.status).unwrap_or(StatusCode::BAD_GATEWAY);
                answer(status, "error", e.origin.map(|f| f.reason.en), e.detail)
            }
        }
    }
}
