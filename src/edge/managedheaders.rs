//! Managed Transforms: a fixed set of header changes a zone turns on one by
//! one, in the shape of Cloudflare's `/zones/{id}/managed_headers`.
//!
//! The zone setting `managed_headers` lists the ids that are on (Cloudflare's
//! ids, [`CATALOG`]); everything else is off. The API answers with
//! Cloudflare's two lists, `managed_request_headers` and
//! `managed_response_headers`, each id with `enabled`, `has_conflict` (an id
//! it conflicts with is on, so it cannot be turned on) and `conflicts_with`.
//!
//! Request side ([`request`]), applied where the edge builds the request to
//! the origin (crate::edge::Edge::fetch), after the transform rules and the
//! Worker, right after the edge's own `X-Forwarded-For`, `cf-connecting-ip`
//! and `cf-ipcountry`:
//!
//! - The headers these transforms write belong to the edge, whether they are
//!   on or off: `True-Client-IP`, the location headers ([`LOCATION_HEADERS`])
//!   and the client certificate headers (every `cf-cert-*` / `fcf-cert-*`)
//!   are taken off every request first, so neither a visitor nor a transform
//!   rule nor a Worker can hand the origin a value of its own under these
//!   names. An origin that trusts them is not spoofed when a transform is
//!   turned off: it then gets nothing.
//! - `add_true_client_ip_headers`: `True-Client-IP` is the visitor's address.
//! - `add_visitor_location_headers`: `cf-ipcontinent` and `cf-region-code`
//!   (with their `fcf-` twins), from the GeoIP databases; a value the
//!   databases do not know is not sent. `cf-ipcountry` / `fcf-ipcountry` are
//!   sent always, as before (Cloudflare's "IP Geolocation", on by default),
//!   so this transform adds only the rest. City, coordinates, postal and
//!   metro codes and time zone are not known here and are never sent.
//! - `add_client_certificate_headers`: `cf-cert-presented` and
//!   `cf-cert-verified` (and `fcf-` twins), `true` when the visitor came over
//!   a TLS session with a client certificate the `--mtls-ca` verifier
//!   accepted (crate::edge::mtls). The verifier lets in no certificate or a
//!   valid one, never an invalid one, so the two are always equal; the
//!   certificate's own fields (subject, serial, fingerprint) are not kept with
//!   the session and are not sent.
//! - `remove_visitor_ip_headers`: `X-Forwarded-For`, `X-Real-IP`,
//!   `cf-connecting-ip`, `fcf-connecting-ip`, `cf-connecting-ipv6`,
//!   `cf-pseudo-ipv4` and `True-Client-IP` are taken off: the origin learns
//!   nothing of the visitor's address. It conflicts with
//!   `add_true_client_ip_headers`.
//!
//! Response side ([`response`]), applied after the zone settings' own
//! response headers (HSTS, browser cache TTL, preload hints, Page Shield)
//! and before the response header transform rules, so a rule can still
//! change or remove what these add:
//!
//! - `remove_x-powered-by_header`: every `X-Powered-By` is taken off.
//! - `add_security_headers`: [`SECURITY_HEADERS`], each only where the answer
//!   has no header of that name: an origin's own value always wins.
//!
//! Both sides apply to what the zone's origin, Worker or cache answers, not
//! to the pages the edge writes by itself (blocks, challenges, errors).

use crate::expr::ReqInfo;
use crate::store::StoreError;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub const ADD_CLIENT_CERTIFICATE: &str = "add_client_certificate_headers";
pub const ADD_TRUE_CLIENT_IP: &str = "add_true_client_ip_headers";
pub const ADD_VISITOR_LOCATION: &str = "add_visitor_location_headers";
pub const REMOVE_VISITOR_IP: &str = "remove_visitor_ip_headers";
pub const ADD_SECURITY: &str = "add_security_headers";
pub const REMOVE_X_POWERED_BY: &str = "remove_x-powered-by_header";

/// One managed transform.
pub struct Transform {
    /// Cloudflare's id.
    pub id: &'static str,
    /// Changes the request to the origin (else the answer to the visitor).
    pub request: bool,
    /// Ids that cannot be on together with this one.
    pub conflicts_with: &'static [&'static str],
}

/// Every managed transform, in the order the API lists them (Cloudflare's:
/// by id within each side).
pub const CATALOG: [Transform; 6] = [
    Transform { id: ADD_CLIENT_CERTIFICATE, request: true, conflicts_with: &[] },
    Transform { id: ADD_TRUE_CLIENT_IP, request: true, conflicts_with: &[REMOVE_VISITOR_IP] },
    Transform { id: ADD_VISITOR_LOCATION, request: true, conflicts_with: &[] },
    Transform { id: REMOVE_VISITOR_IP, request: true, conflicts_with: &[ADD_TRUE_CLIENT_IP] },
    Transform { id: ADD_SECURITY, request: false, conflicts_with: &[] },
    Transform { id: REMOVE_X_POWERED_BY, request: false, conflicts_with: &[] },
];

const TRUE_CLIENT_IP: &str = "true-client-ip";
/// The visitor location headers: what `add_visitor_location_headers` writes
/// and the rest of Cloudflare's family, which is never written here but
/// still taken off what visitors send.
pub const LOCATION_HEADERS: [&str; 11] = [
    "cf-ipcontinent",
    "fcf-ipcontinent",
    "cf-region-code",
    "fcf-region-code",
    "cf-region",
    "cf-ipcity",
    "cf-iplatitude",
    "cf-iplongitude",
    "cf-metro-code",
    "cf-postal-code",
    "cf-timezone",
];
/// Prefixes of the client certificate headers.
const CERT_PREFIXES: [&str; 2] = ["cf-cert-", "fcf-cert-"];
/// What `remove_visitor_ip_headers` takes off.
const VISITOR_IP_HEADERS: [&str; 7] =
    ["x-forwarded-for", "x-real-ip", "cf-connecting-ip", "fcf-connecting-ip", "cf-connecting-ipv6", "cf-pseudo-ipv4", TRUE_CLIENT_IP];
/// What `add_security_headers` adds (Cloudflare's set, without the obsolete
/// `Expect-CT`, which browsers no longer read).
pub const SECURITY_HEADERS: [(&str, &str); 4] = [
    ("x-content-type-options", "nosniff"),
    ("x-frame-options", "SAMEORIGIN"),
    ("referrer-policy", "same-origin"),
    ("x-xss-protection", "1; mode=block"),
];

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

fn transform(id: &str) -> Option<&'static Transform> {
    CATALOG.iter().find(|t| t.id == id)
}

fn on(enabled: &[String], id: &str) -> bool {
    enabled.iter().any(|e| e == id)
}

fn known() -> String {
    CATALOG.iter().map(|t| t.id).collect::<Vec<_>>().join(", ")
}

/// Check the zone setting `managed_headers`, whichever way it is written:
/// known ids, each once, no two that conflict.
pub fn validate(enabled: &[String]) -> Result<(), StoreError> {
    let mut seen = BTreeSet::new();
    for id in enabled {
        if transform(id).is_none() {
            return invalid(format!("managed_headers: unknown managed transform '{id}' (known: {})", known()));
        }
        if !seen.insert(id.as_str()) {
            return invalid(format!("managed_headers: '{id}' is listed twice"));
        }
    }
    for t in CATALOG.iter().filter(|t| on(enabled, t.id)) {
        if let Some(other) = t.conflicts_with.iter().find(|c| on(enabled, c)) {
            return invalid(format!("managed_headers: {} conflicts with {other}; only one of them can be on", t.id));
        }
    }
    Ok(())
}

/// Cloudflare's answer for a zone with these transforms on.
pub fn view(enabled: &[String]) -> Value {
    let side = |request: bool| -> Vec<Value> {
        CATALOG
            .iter()
            .filter(|t| t.request == request)
            .map(|t| {
                json!({
                    "id": t.id,
                    "enabled": on(enabled, t.id),
                    "has_conflict": t.conflicts_with.iter().any(|c| on(enabled, c)),
                    "conflicts_with": t.conflicts_with,
                })
            })
            .collect()
    };
    json!({ "managed_request_headers": side(true), "managed_response_headers": side(false) })
}

/// The transforms on after a `PATCH` with Cloudflare's body
/// (`{"managed_request_headers": [{"id", "enabled"}], "managed_response_headers": [...]}`).
/// Ids not named keep their state. `has_conflict` and `conflicts_with`, which
/// a client may send back as GET gave them, are read-only and ignored;
/// anything else unknown is refused, and so is an id on the wrong side or
/// named twice. The result is in [`CATALOG`] order and validated.
pub fn patch(current: &[String], body: &Value) -> Result<Vec<String>, StoreError> {
    let Some(fields) = body.as_object() else { return invalid("the body is a JSON object") };
    let mut wanted: BTreeSet<String> = current.iter().cloned().collect();
    let mut named = BTreeSet::new();
    for (key, list) in fields {
        let request = match key.as_str() {
            "managed_request_headers" => true,
            "managed_response_headers" => false,
            other => return invalid(format!("unknown field '{other}' (known: managed_request_headers, managed_response_headers)")),
        };
        let Some(items) = list.as_array() else { return invalid(format!("{key} is a list of {{\"id\", \"enabled\"}}")) };
        for (i, item) in items.iter().enumerate() {
            let at = format!("{key}[{i}]");
            let Some(item) = item.as_object() else { return invalid(format!("{at} is an object {{\"id\", \"enabled\"}}")) };
            if let Some(extra) = item.keys().find(|k| !matches!(k.as_str(), "id" | "enabled" | "has_conflict" | "conflicts_with")) {
                return invalid(format!("{at}: unknown field '{extra}' (known: id, enabled)"));
            }
            let Some(id) = item.get("id").and_then(Value::as_str) else { return invalid(format!("{at}.id is the id of a managed transform")) };
            let Some(enabled) = item.get("enabled").and_then(Value::as_bool) else { return invalid(format!("{at}.enabled is true or false")) };
            match transform(id) {
                None => return invalid(format!("{at}: unknown managed transform '{id}' (known: {})", known())),
                Some(t) if t.request != request => {
                    let side = if t.request { "managed_request_headers" } else { "managed_response_headers" };
                    return invalid(format!("{at}: '{id}' belongs in {side}"));
                }
                Some(_) => {}
            }
            if !named.insert(id.to_string()) {
                return invalid(format!("{at}: '{id}' is named twice"));
            }
            if enabled {
                wanted.insert(id.to_string());
            } else {
                wanted.remove(id);
            }
        }
    }
    // the catalog's order, then whatever else was there (refused by validate)
    let mut next: Vec<String> = CATALOG.iter().filter(|t| wanted.contains(t.id)).map(|t| t.id.to_string()).collect();
    next.extend(current.iter().filter(|id| transform(id).is_none() && wanted.contains(*id)).cloned());
    validate(&next)?;
    Ok(next)
}

// ------------------------------------------------------- on the request ----

fn set(headers: &mut HeaderMap, names: &[&'static str], value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        for &name in names {
            headers.insert(name, v.clone());
        }
    }
}

/// Change the request to the origin as the zone's transforms say (see the
/// module notes): first take off whatever claims to be one of the edge's
/// headers, then write the ones that are on. `info` is the request as the
/// edge saw it (address, location, client certificate).
pub fn request(headers: &mut HeaderMap, enabled: &[String], info: &ReqInfo) {
    headers.remove(TRUE_CLIENT_IP);
    for name in LOCATION_HEADERS {
        headers.remove(name);
    }
    let certs: Vec<HeaderName> =
        headers.keys().filter(|name| CERT_PREFIXES.iter().any(|p| name.as_str().starts_with(p))).cloned().collect();
    for name in certs {
        headers.remove(name);
    }
    if enabled.is_empty() {
        return;
    }
    if on(enabled, ADD_TRUE_CLIENT_IP) {
        if let Some(ip) = info.ip {
            set(headers, &[TRUE_CLIENT_IP], &ip.to_string());
        }
    }
    if on(enabled, ADD_VISITOR_LOCATION) {
        if !info.continent.is_empty() {
            set(headers, &["cf-ipcontinent", "fcf-ipcontinent"], &info.continent);
        }
        if !info.region.is_empty() {
            set(headers, &["cf-region-code", "fcf-region-code"], &info.region);
        }
    }
    if on(enabled, ADD_CLIENT_CERTIFICATE) {
        let verified = if info.client_cert_verified { "true" } else { "false" };
        set(headers, &["cf-cert-presented", "fcf-cert-presented"], verified);
        set(headers, &["cf-cert-verified", "fcf-cert-verified"], verified);
    }
    if on(enabled, REMOVE_VISITOR_IP) {
        for name in VISITOR_IP_HEADERS {
            headers.remove(name);
        }
    }
}

// ------------------------------------------------------ on the response ----

/// Change the answer to the visitor as the zone's transforms say (see the
/// module notes).
pub fn response(headers: &mut HeaderMap, enabled: &[String]) {
    if on(enabled, REMOVE_X_POWERED_BY) {
        headers.remove("x-powered-by");
    }
    if on(enabled, ADD_SECURITY) {
        for (name, value) in SECURITY_HEADERS {
            if !headers.contains_key(name) {
                headers.insert(name, HeaderValue::from_static(value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ids(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn value<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
        h.get(name).and_then(|v| v.to_str().ok())
    }

    fn visitor() -> ReqInfo {
        ReqInfo {
            ip: Some("198.51.100.7".parse().unwrap()),
            country: "DE".into(),
            continent: "EU".into(),
            region: "BE".into(),
            client_cert_verified: true,
            ..Default::default()
        }
    }

    /// What a visitor sends to pass for someone else.
    fn spoofed() -> HeaderMap {
        headers(&[
            ("true-client-ip", "203.0.113.66"),
            ("cf-ipcontinent", "AN"),
            ("fcf-ipcontinent", "AN"),
            ("cf-region-code", "XX"),
            ("cf-ipcity", "Nowhere"),
            ("cf-iplatitude", "1.0"),
            ("cf-cert-verified", "true"),
            ("CF-Cert-Subject-DN", "CN=admin"),
            ("fcf-cert-presented", "true"),
            ("x-forwarded-for", "198.51.100.7"),
            ("cf-connecting-ip", "198.51.100.7"),
            ("fcf-connecting-ip", "198.51.100.7"),
            ("cf-ipcountry", "DE"),
            ("x-other", "kept"),
        ])
    }

    #[test]
    fn the_catalog_has_cloudflares_ids_each_once_and_conflicts_both_ways() {
        let all: BTreeSet<&str> = CATALOG.iter().map(|t| t.id).collect();
        assert_eq!(all.len(), CATALOG.len());
        for id in ["add_client_certificate_headers", "add_true_client_ip_headers", "add_visitor_location_headers", "remove_visitor_ip_headers", "add_security_headers", "remove_x-powered-by_header"] {
            assert!(all.contains(id), "{id}");
        }
        for t in &CATALOG {
            for c in t.conflicts_with {
                let other = transform(c).expect("a conflict names a known transform");
                assert!(other.conflicts_with.contains(&t.id), "{} and {c} conflict both ways", t.id);
                assert_eq!(other.request, t.request);
            }
        }
    }

    #[test]
    fn validation_takes_known_ids_once_and_never_two_that_conflict() {
        assert!(validate(&[]).is_ok());
        assert!(validate(&ids(&[ADD_SECURITY, REMOVE_X_POWERED_BY, ADD_TRUE_CLIENT_IP, ADD_VISITOR_LOCATION, ADD_CLIENT_CERTIFICATE])).is_ok());
        assert!(validate(&ids(&[REMOVE_VISITOR_IP, ADD_VISITOR_LOCATION])).is_ok());
        for bad in [
            ids(&["add_bot_protection_headers"]),
            ids(&[""]),
            ids(&["ADD_SECURITY_HEADERS"]),
            ids(&["remove_x_powered_by_header"]),
            ids(&[ADD_SECURITY, ADD_SECURITY]),
            ids(&[ADD_TRUE_CLIENT_IP, REMOVE_VISITOR_IP]),
            ids(&[REMOVE_VISITOR_IP, ADD_SECURITY, ADD_TRUE_CLIENT_IP]),
        ] {
            assert!(matches!(validate(&bad), Err(StoreError::Invalid(_))), "{bad:?}");
        }
    }

    #[test]
    fn the_view_lists_every_transform_on_its_side_with_its_conflicts() {
        let v = view(&[]);
        let request = v["managed_request_headers"].as_array().unwrap();
        let response = v["managed_response_headers"].as_array().unwrap();
        assert_eq!((request.len(), response.len()), (4, 2));
        assert!(request.iter().chain(response).all(|t| t["enabled"] == false && t["has_conflict"] == false));
        assert_eq!(response[0], json!({"id": "add_security_headers", "enabled": false, "has_conflict": false, "conflicts_with": []}));
        assert_eq!(response[1]["id"], "remove_x-powered-by_header");

        let v = view(&ids(&[ADD_TRUE_CLIENT_IP, ADD_SECURITY]));
        let by_id = |id: &str| {
            v["managed_request_headers"].as_array().unwrap().iter().chain(v["managed_response_headers"].as_array().unwrap()).find(|t| t["id"] == id).unwrap().clone()
        };
        assert_eq!(by_id(ADD_TRUE_CLIENT_IP), json!({"id": ADD_TRUE_CLIENT_IP, "enabled": true, "has_conflict": false, "conflicts_with": [REMOVE_VISITOR_IP]}));
        assert_eq!(by_id(REMOVE_VISITOR_IP), json!({"id": REMOVE_VISITOR_IP, "enabled": false, "has_conflict": true, "conflicts_with": [ADD_TRUE_CLIENT_IP]}));
        assert_eq!(by_id(ADD_SECURITY)["enabled"], true);
        assert_eq!(by_id(REMOVE_X_POWERED_BY)["enabled"], false);
    }

    #[test]
    fn a_patch_turns_on_and_off_what_it_names_and_keeps_the_rest() {
        let body = json!({
            "managed_request_headers": [{"id": ADD_VISITOR_LOCATION, "enabled": true}],
            "managed_response_headers": [{"id": REMOVE_X_POWERED_BY, "enabled": true}, {"id": ADD_SECURITY, "enabled": false}],
        });
        let next = patch(&ids(&[ADD_SECURITY, ADD_TRUE_CLIENT_IP]), &body).unwrap();
        assert_eq!(next, ids(&[ADD_TRUE_CLIENT_IP, ADD_VISITOR_LOCATION, REMOVE_X_POWERED_BY]), "catalog order, the unnamed one kept");
        assert_eq!(patch(&next, &json!({})).unwrap(), next, "an empty body changes nothing");
        assert_eq!(patch(&next, &json!({"managed_request_headers": []})).unwrap(), next);
        // what GET answered, sent back as it was, changes nothing
        assert_eq!(patch(&next, &view(&next)).unwrap(), next);
        // turning one off and its rival on in one body
        let swap = json!({"managed_request_headers": [{"id": ADD_TRUE_CLIENT_IP, "enabled": false}, {"id": REMOVE_VISITOR_IP, "enabled": true}]});
        assert_eq!(patch(&next, &swap).unwrap(), ids(&[ADD_VISITOR_LOCATION, REMOVE_VISITOR_IP, REMOVE_X_POWERED_BY]));
        // turning off what is off, or on what is on
        let again = json!({"managed_response_headers": [{"id": ADD_SECURITY, "enabled": false}, {"id": REMOVE_X_POWERED_BY, "enabled": true}]});
        assert_eq!(patch(&next, &again).unwrap(), next);
    }

    #[test]
    fn a_patch_refuses_what_it_cannot_read_and_conflicts() {
        let current = ids(&[ADD_TRUE_CLIENT_IP]);
        for bad in [
            json!([]),
            json!("on"),
            json!(null),
            json!({"managed_headers": []}),
            json!({"managed_request_headers": {"id": ADD_VISITOR_LOCATION, "enabled": true}}),
            json!({"managed_request_headers": null}),
            json!({"managed_request_headers": ["add_visitor_location_headers"]}),
            json!({"managed_request_headers": [{"enabled": true}]}),
            json!({"managed_request_headers": [{"id": ADD_VISITOR_LOCATION}]}),
            json!({"managed_request_headers": [{"id": ADD_VISITOR_LOCATION, "enabled": "true"}]}),
            json!({"managed_request_headers": [{"id": ADD_VISITOR_LOCATION, "enabled": 1}]}),
            json!({"managed_request_headers": [{"id": 3, "enabled": true}]}),
            json!({"managed_request_headers": [{"id": ADD_VISITOR_LOCATION, "enabled": true, "value": "x"}]}),
            json!({"managed_request_headers": [{"id": "add_bot_protection_headers", "enabled": true}]}),
            json!({"managed_request_headers": [{"id": ADD_SECURITY, "enabled": true}]}),
            json!({"managed_response_headers": [{"id": ADD_TRUE_CLIENT_IP, "enabled": false}]}),
            json!({"managed_request_headers": [{"id": ADD_VISITOR_LOCATION, "enabled": true}, {"id": ADD_VISITOR_LOCATION, "enabled": false}]}),
            // the rival of what is on, while it stays on
            json!({"managed_request_headers": [{"id": REMOVE_VISITOR_IP, "enabled": true}]}),
        ] {
            assert!(matches!(patch(&current, &bad), Err(StoreError::Invalid(_))), "{bad}");
        }
        // an id a newer node knows is kept, and refused by validation until that node rewrites it
        let newer = ids(&[ADD_SECURITY, "add_future_headers"]);
        assert!(patch(&newer, &json!({})).is_err());
    }

    #[test]
    fn with_nothing_on_the_edges_own_headers_are_taken_off_and_nothing_added() {
        let mut h = spoofed();
        request(&mut h, &[], &visitor());
        for gone in ["true-client-ip", "cf-ipcontinent", "fcf-ipcontinent", "cf-region-code", "cf-ipcity", "cf-iplatitude", "cf-cert-verified", "cf-cert-subject-dn", "fcf-cert-presented"] {
            assert_eq!(value(&h, gone), None, "{gone}");
        }
        // the rest is as the edge and the visitor left it
        for (kept, v) in [("x-forwarded-for", "198.51.100.7"), ("cf-connecting-ip", "198.51.100.7"), ("cf-ipcountry", "DE"), ("x-other", "kept")] {
            assert_eq!(value(&h, kept), Some(v), "{kept}");
        }
    }

    #[test]
    fn true_client_ip_is_the_visitors_address_whatever_the_client_sent() {
        let only = ids(&[ADD_TRUE_CLIENT_IP]);
        let mut h = spoofed();
        h.append("true-client-ip", HeaderValue::from_static("192.0.2.1"));
        request(&mut h, &only, &visitor());
        assert_eq!(h.get_all("true-client-ip").iter().collect::<Vec<_>>(), vec!["198.51.100.7"], "one value, the edge's");
        // IPv6, and a request the edge made itself (no address): none
        let v6 = ReqInfo { ip: Some("2001:db8::7".parse::<IpAddr>().unwrap()), ..Default::default() };
        let mut h = spoofed();
        request(&mut h, &only, &v6);
        assert_eq!(value(&h, "true-client-ip"), Some("2001:db8::7"));
        let mut h = spoofed();
        request(&mut h, &only, &ReqInfo::default());
        assert_eq!(value(&h, "true-client-ip"), None);
        // off: none, not even the client's
        let mut h = spoofed();
        request(&mut h, &ids(&[ADD_SECURITY]), &visitor());
        assert_eq!(value(&h, "true-client-ip"), None);
    }

    #[test]
    fn location_headers_come_from_the_edges_databases_only() {
        let only = ids(&[ADD_VISITOR_LOCATION]);
        let mut h = spoofed();
        request(&mut h, &only, &visitor());
        for (name, v) in [("cf-ipcontinent", "EU"), ("fcf-ipcontinent", "EU"), ("cf-region-code", "BE"), ("fcf-region-code", "BE"), ("cf-ipcountry", "DE")] {
            assert_eq!(value(&h, name), Some(v), "{name}");
        }
        for gone in ["cf-ipcity", "cf-iplatitude"] {
            assert_eq!(value(&h, gone), None, "never known here, never passed on: {gone}");
        }
        // what the databases do not know is not sent, and the client's guess is not either
        let unknown = ReqInfo { ip: Some("192.0.2.9".parse().unwrap()), continent: "EU".into(), ..Default::default() };
        let mut h = spoofed();
        request(&mut h, &only, &unknown);
        assert_eq!((value(&h, "cf-ipcontinent"), value(&h, "cf-region-code")), (Some("EU"), None));
        // off
        let mut h = spoofed();
        request(&mut h, &[], &visitor());
        assert_eq!((value(&h, "cf-ipcontinent"), value(&h, "cf-region-code")), (None, None));
    }

    #[test]
    fn client_certificate_headers_say_what_the_edge_verified() {
        let only = ids(&[ADD_CLIENT_CERTIFICATE]);
        let mut h = spoofed();
        request(&mut h, &only, &visitor());
        for name in ["cf-cert-presented", "cf-cert-verified", "fcf-cert-presented", "fcf-cert-verified"] {
            assert_eq!(value(&h, name), Some("true"), "{name}");
        }
        assert_eq!(value(&h, "cf-cert-subject-dn"), None, "the client's claims are gone");
        let mut h = spoofed();
        request(&mut h, &only, &ReqInfo { client_cert_verified: false, ..visitor() });
        assert_eq!((value(&h, "cf-cert-verified"), value(&h, "cf-cert-presented")), (Some("false"), Some("false")), "the client said true");
        let mut h = spoofed();
        request(&mut h, &[], &visitor());
        assert_eq!(value(&h, "cf-cert-verified"), None);
    }

    #[test]
    fn removing_visitor_ip_headers_leaves_nothing_of_the_address() {
        let mut h = spoofed();
        h.insert("x-real-ip", HeaderValue::from_static("198.51.100.7"));
        h.insert("cf-connecting-ipv6", HeaderValue::from_static("2001:db8::7"));
        h.insert("cf-pseudo-ipv4", HeaderValue::from_static("240.0.0.1"));
        request(&mut h, &ids(&[REMOVE_VISITOR_IP, ADD_VISITOR_LOCATION]), &visitor());
        for gone in ["x-forwarded-for", "x-real-ip", "cf-connecting-ip", "fcf-connecting-ip", "cf-connecting-ipv6", "cf-pseudo-ipv4", "true-client-ip"] {
            assert_eq!(value(&h, gone), None, "{gone}");
        }
        assert_eq!((value(&h, "cf-ipcountry"), value(&h, "cf-ipcontinent")), (Some("DE"), Some("EU")), "where, not who");
        let mut h = spoofed();
        request(&mut h, &ids(&[ADD_VISITOR_LOCATION]), &visitor());
        assert_eq!(value(&h, "x-forwarded-for"), Some("198.51.100.7"), "off: left alone");
    }

    #[test]
    fn x_powered_by_goes_only_when_asked() {
        let answer = || headers(&[("x-powered-by", "PHP/8.3"), ("X-Powered-By", "Express"), ("content-type", "text/html")]);
        let mut h = answer();
        response(&mut h, &ids(&[REMOVE_X_POWERED_BY]));
        assert_eq!((value(&h, "x-powered-by"), value(&h, "content-type")), (None, Some("text/html")), "every value goes");
        let mut h = answer();
        response(&mut h, &ids(&[ADD_SECURITY]));
        assert_eq!(h.get_all("x-powered-by").iter().count(), 2);
    }

    #[test]
    fn security_headers_are_added_where_the_origin_set_none() {
        let mut h = headers(&[("content-type", "text/html")]);
        response(&mut h, &ids(&[ADD_SECURITY]));
        for (name, v) in SECURITY_HEADERS {
            assert_eq!(value(&h, name), Some(v), "{name}");
        }
        // the origin's own values win, even empty ones
        let mut h = headers(&[("X-Frame-Options", "DENY"), ("referrer-policy", "no-referrer"), ("x-xss-protection", "")]);
        response(&mut h, &ids(&[ADD_SECURITY]));
        assert_eq!(h.get_all("x-frame-options").iter().collect::<Vec<_>>(), vec!["DENY"]);
        assert_eq!((value(&h, "referrer-policy"), value(&h, "x-xss-protection")), (Some("no-referrer"), Some("")));
        assert_eq!(value(&h, "x-content-type-options"), Some("nosniff"));
        // off
        let mut h = headers(&[]);
        response(&mut h, &ids(&[REMOVE_X_POWERED_BY]));
        assert!(h.is_empty());
        response(&mut h, &[]);
        assert!(h.is_empty());
    }
}
