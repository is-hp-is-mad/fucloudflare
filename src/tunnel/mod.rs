//! Tunnels: services on a private network reached through the edge, the way
//! Cloudflare Tunnel does it.
//!
//! - A [`Tunnel`] is an account-level object, replicated with the
//!   configuration: an id, a name, an owner (see crate::tenancy), the
//!   SHA-256 of its secret and its ordered [`IngressRule`]s, which name the
//!   services on the client's side.
//! - The client (`fucf tunnel run`, see [`client`]) dials TCP 443 of an edge
//!   node, speaks TLS 1.3 under a host name the fleet serves, and asks for
//!   `GET /cdn-cgi/tunnel/connect` shaped like a WebSocket upgrade, with its
//!   [`Token`] as a bearer token. After the `101`, the connection carries
//!   HTTP/2 with the edge as the client and the tunnel client as the server:
//!   each visitor request is one stream (see crate::edge::tunnel).
//! - The edge sends the ingress rules down the connection as it opens and
//!   whenever they change; the client never takes a target from anywhere
//!   else (or from its own `--url`).
//!
//! This module holds what both sides share: the token, the ingress rules
//! and how they are matched, and the names of the protocol's headers.

pub mod client;
pub mod select;
pub mod update;

use crate::store::StoreError;
use crate::sync::SyncMeta;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The path the client asks for to open a connection.
pub const CONNECT_PATH: &str = "/cdn-cgi/tunnel/connect";
/// On the `101`: other edge nodes' public addresses (`ip` or `[ip6]`,
/// comma-separated) that the client may dial under the same server name.
pub const EDGES_HEADER: &str = "fucf-tunnel-edges";
/// On the client's connect request: its name and version (`fucf/0.1.0`).
pub const CLIENT_HEADER: &str = "fucf-tunnel-client";
/// On requests the edge makes down a connection that are not a visitor's:
/// `config` carries the ingress rules as JSON (`{"ingress": [...]}`).
pub const CONTROL_HEADER: &str = "fucf-tunnel-control";
/// On the `101`: the name of the node the client reached.
pub const NODE_HEADER: &str = "fucf-tunnel-node";
/// On the `101`: the other nodes by name, `name=ip` or `name=[ip6]`,
/// comma-separated (the addresses of [`EDGES_HEADER`], named).
pub const NODES_HEADER: &str = "fucf-tunnel-nodes";
/// On the client's connect request: the SHA-256 of the binary it runs.
pub const EXE_HEADER: &str = "fucf-tunnel-exe";
/// On the client's connect request: what it understands beyond the
/// basics, comma-separated (`status`: the edge may ask it how it is).
pub const FEATURES_HEADER: &str = "fucf-tunnel-features";
/// What a client asks a node, with its token, to measure it and learn what
/// it runs (JSON, see crate::edge::tunnel::ProbeAnswer). Nodes before it
/// answer as for any unknown path.
pub const PROBE_PATH: &str = "/cdn-cgi/tunnel/probe";
/// `<this>/<sha256>`: the binary the node runs, for a client to update
/// itself to, if that is its digest (with its token; nothing else is sent).
pub const RELEASE_PATH: &str = "/cdn-cgi/tunnel/release/";
/// On a binary from [`RELEASE_PATH`]: its signature, as far as the node knows it.
pub const SIGNATURE_HEADER: &str = "fucf-release-signature";
/// Every header whose name starts with this is the protocol's own: the edge
/// removes such headers from what visitors send before anything else sees it.
pub const HEADER_PREFIX: &str = "fucf-tunnel-";

/// What a node answers a client's probe ([`PROBE_PATH`]).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProbeAnswer {
    /// The node's name.
    pub node: String,
    /// The SHA-256 of the binary it runs (empty: it does not say).
    pub exe: String,
    /// That binary is not a release still on trial there.
    pub trusted: bool,
    /// The load over the last minute per CPU, if known.
    pub load: Option<f64>,
    /// Tunnel connections the node holds.
    pub tunnels: usize,
    /// The release its binary is, if the node knows: tag and signature.
    pub tag: Option<String>,
    pub signature: Option<String>,
}

/// At most this many tunnels in the account.
pub const MAX_TUNNELS: usize = 1000;
/// At most this many ingress rules per tunnel.
pub const MAX_RULES: usize = 64;
const MAX_NAME: usize = 100;
const MAX_PATH: usize = 256;

/// A tunnel as the configuration keeps it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tunnel {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// The user it belongs to (see crate::tenancy); none: the administrators'.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// SHA-256 (hex) of the secret in the client's token. Never shown.
    #[serde(default)]
    pub secret_sha256: String,
    /// The host name put into tokens as the one the client connects to (its
    /// server name): one the fleet serves with a real certificate.
    #[serde(default)]
    pub connect_host: String,
    /// Which service on the client's side gets which request; first match wins.
    #[serde(default)]
    pub ingress: Vec<IngressRule>,
    /// Clients that can update themselves (a release key and a directory of
    /// their own, see crate::tunnel::update) follow the release the fleet
    /// runs. On unless turned off; written only when off, so that nodes
    /// before it keep the same digest.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub auto_update: bool,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

fn yes() -> bool {
    true
}

fn is_true(b: &bool) -> bool {
    *b
}

impl Default for Tunnel {
    fn default() -> Self {
        Tunnel {
            id: String::new(),
            name: String::new(),
            owner: None,
            secret_sha256: String::new(),
            connect_host: String::new(),
            ingress: Vec::new(),
            auto_update: true,
            created_on: String::new(),
            modified_on: String::new(),
            sync: SyncMeta::default(),
        }
    }
}

/// One rule of a tunnel's ingress list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IngressRule {
    /// Exact host name or `*.example.com` (any name below it); empty: any
    /// host (a catch-all, which only the last rule may be).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hostname: String,
    /// A path prefix (`/api`), matched on whole segments.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// `http://host[:port]`, `https://host[:port]` (a service on the
    /// client's network) or `http_status:404` (an answer of its own).
    pub service: String,
    #[serde(alias = "originRequest", skip_serializing_if = "OriginRequest::is_empty")]
    pub origin_request: OriginRequest,
}

/// How the client talks to an HTTPS service.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OriginRequest {
    /// Accept any certificate from the service.
    #[serde(alias = "noTLSVerify", skip_serializing_if = "std::ops::Not::not")]
    pub no_tls_verify: bool,
    /// The server name to present to (and check the certificate of) the service.
    #[serde(alias = "originServerName", skip_serializing_if = "Option::is_none")]
    pub origin_server_name: Option<String>,
    /// The `Host` header the service gets, in place of the visitor's.
    #[serde(alias = "httpHostHeader", skip_serializing_if = "Option::is_none")]
    pub http_host_header: Option<String>,
}

impl OriginRequest {
    pub fn is_empty(&self) -> bool {
        *self == OriginRequest::default()
    }
}

/// Where a rule sends a request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Service {
    /// A service on the client's network.
    Http { https: bool, host: String, port: u16 },
    /// An answer of the client's own, with this status.
    Status(u16),
}

impl Service {
    pub fn parse(raw: &str) -> Result<Service, String> {
        let raw = raw.trim();
        if let Some(code) = raw.strip_prefix("http_status:") {
            let code: u16 = code.trim().parse().map_err(|_| format!("service '{raw}': http_status takes a status code"))?;
            if !(100..=599).contains(&code) {
                return Err(format!("service '{raw}': a status is 100 to 599"));
            }
            return Ok(Service::Status(code));
        }
        let (https, rest) = match (raw.strip_prefix("http://"), raw.strip_prefix("https://")) {
            (Some(rest), _) => (false, rest),
            (_, Some(rest)) => (true, rest),
            _ => return Err(format!("service '{raw}' must be http://host[:port], https://host[:port] or http_status:<code>")),
        };
        let rest = rest.trim_end_matches('/');
        if rest.is_empty() || rest.contains(['/', '?', '#', '@', ' ']) {
            return Err(format!("service '{raw}': only a scheme, a host and a port (no path, query or user)"));
        }
        let uri: hyper::Uri = format!("http://{rest}/").parse().map_err(|_| format!("service '{raw}' is not a URL"))?;
        let authority = uri.authority().ok_or_else(|| format!("service '{raw}' names no host"))?;
        let host = authority.host().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        if host.is_empty() {
            return Err(format!("service '{raw}' names no host"));
        }
        let port = match authority.port_u16() {
            Some(0) => return Err(format!("service '{raw}': port 0")),
            Some(p) => p,
            None => if https { 443 } else { 80 },
        };
        Ok(Service::Http { https, host, port })
    }
}

impl IngressRule {
    /// Does this rule take a request for `host` (lowercase, no port) and `path`?
    pub fn matches(&self, host: &str, path: &str) -> bool {
        host_matches(&self.hostname, host) && self.path.as_deref().is_none_or(|prefix| path_matches(prefix, path))
    }
}

/// `pattern` (exact, `*.example.com` or empty) against a request's host.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.is_empty() {
        return true;
    }
    match pattern.strip_prefix("*.") {
        Some(parent) => host.len() > parent.len() + 1 && host.ends_with(parent) && host[..host.len() - parent.len()].ends_with('.'),
        None => pattern.eq_ignore_ascii_case(host),
    }
}

/// A path prefix on whole segments: `/api` takes `/api` and `/api/x`, not `/apix`.
fn path_matches(prefix: &str, path: &str) -> bool {
    let prefix = prefix.trim_end_matches('/');
    prefix.is_empty() || path == prefix || path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))
}

/// The first rule that takes the request.
pub fn route<'a>(rules: &'a [IngressRule], host: &str, path: &str) -> Option<&'a IngressRule> {
    rules.iter().find(|r| r.matches(host, path))
}

/// A host name of an ingress rule: lowercase, `*.` allowed in front.
fn check_hostname(raw: &str) -> Result<String, String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let bare = h.strip_prefix("*.").unwrap_or(&h);
    crate::edge::widget::check_host(bare).map_err(|why| format!("hostname '{raw}': {why}"))?;
    Ok(h)
}

/// Check and normalize an ingress list: what the API stores and what the
/// client accepts from the edge.
pub fn validate_ingress(rules: Vec<IngressRule>) -> Result<Vec<IngressRule>, String> {
    if rules.len() > MAX_RULES {
        return Err(format!("at most {MAX_RULES} ingress rules"));
    }
    let last = rules.len().saturating_sub(1);
    let mut out = Vec::with_capacity(rules.len());
    for (i, mut r) in rules.into_iter().enumerate() {
        r.hostname = match r.hostname.trim() {
            "" | "*" if i == last => String::new(),
            "" | "*" => return Err("only the last ingress rule may be a catch-all (no hostname)".into()),
            h => check_hostname(h)?,
        };
        r.path = match r.path.map(|p| p.trim().to_string()).filter(|p| !p.is_empty()) {
            Some(p) if !p.starts_with('/') => return Err(format!("path '{p}' must start with /")),
            Some(p) if p.len() > MAX_PATH || p.chars().any(|c| c.is_control() || c == ' ') => {
                return Err(format!("path: at most {MAX_PATH} characters, no spaces or control characters"))
            }
            p => p,
        };
        r.service = r.service.trim().to_string();
        let service = Service::parse(&r.service)?;
        let o = &mut r.origin_request;
        o.origin_server_name = match o.origin_server_name.take().map(|n| n.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|n| !n.is_empty()) {
            Some(n) => {
                crate::edge::widget::check_host(&n).map_err(|why| format!("origin_server_name '{n}': {why}"))?;
                Some(n)
            }
            None => None,
        };
        o.http_host_header = match o.http_host_header.take().map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()) {
            Some(n) if n.len() > 253 || n.contains([' ', '/', '\r', '\n']) => return Err(format!("http_host_header '{n}' is not a host")),
            other => other,
        };
        let https = matches!(service, Service::Http { https: true, .. });
        if !https && (o.no_tls_verify || o.origin_server_name.is_some()) {
            return Err(format!("service '{}': no_tls_verify and origin_server_name are for https services", r.service));
        }
        if matches!(service, Service::Status(_)) && !o.is_empty() {
            return Err(format!("service '{}' answers by itself: it takes no origin_request", r.service));
        }
        out.push(r);
    }
    Ok(out)
}

impl Tunnel {
    /// The tunnel as the API shows it: no secret, not even its digest.
    pub fn public(&self) -> Value {
        json!({
            "id": self.id,
            "name": self.name,
            "owner": self.owner.as_ref().map(|id| json!({ "id": id })),
            "connect_host": self.connect_host,
            "auto_update": self.auto_update,
            "config_src": "cloudflare",
            "remote_config": true,
            "created_at": self.created_on,
            "modified_on": self.modified_on,
            "tun_type": "cfd_tunnel",
        })
    }

    /// Its remotely managed configuration, the way Cloudflare shows it.
    pub fn configuration(&self) -> Value {
        json!({ "tunnel_id": self.id, "config": { "ingress": self.ingress }, "source": "cloudflare", "version": self.sync.updated_ms })
    }

    /// The tunnel to save: `old` (or a new one) with the fields of `body`
    /// (`name`, `connect_host`, `ingress` or Cloudflare's
    /// `config.ingress`). `secret_sha256` is required for a new tunnel and
    /// given on a rotation. `count`: how many tunnels there are now.
    pub fn build(old: Option<&Tunnel>, body: Value, secret_sha256: Option<String>, count: usize) -> Result<Tunnel, StoreError> {
        let invalid = |m: String| StoreError::Invalid(m);
        let Value::Object(body) = body else { return Err(invalid("request body must be a JSON object".into())) };
        let mut t = match old {
            Some(old) => old.clone(),
            None if count >= MAX_TUNNELS => return Err(invalid(format!("at most {MAX_TUNNELS} tunnels"))),
            None => Tunnel::default(),
        };
        let ingress = |v: Value| -> Result<Vec<IngressRule>, StoreError> {
            let rules: Vec<IngressRule> = serde_json::from_value(v).map_err(|e| invalid(format!("ingress: {e}")))?;
            validate_ingress(rules).map_err(invalid)
        };
        for (key, value) in body {
            match key.as_str() {
                "name" => t.name = value.as_str().ok_or_else(|| invalid("name must be a string".into()))?.trim().to_string(),
                "connect_host" => {
                    let h = value.as_str().ok_or_else(|| invalid("connect_host must be a string".into()))?.trim().trim_end_matches('.').to_ascii_lowercase();
                    crate::edge::widget::check_host(&h).map_err(|why| invalid(format!("connect_host '{h}': {why}")))?;
                    t.connect_host = h;
                }
                "ingress" => t.ingress = ingress(value)?,
                "auto_update" => t.auto_update = value.as_bool().ok_or_else(|| invalid("auto_update must be true or false".into()))?,
                "config" => match value.get("ingress") {
                    Some(v) => t.ingress = ingress(v.clone())?,
                    None => return Err(invalid("config takes {\"ingress\": [...]}".into())),
                },
                "id" => match old {
                    Some(old) if value.as_str() == Some(old.id.as_str()) => {}
                    Some(_) => return Err(invalid("id cannot be changed".into())),
                    None => return Err(invalid("id is made by the server".into())),
                },
                "created_at" | "created_on" | "modified_on" | "tun_type" | "remote_config" | "owner" | "status" | "connections" => {}
                "config_src" if value == json!("cloudflare") => {}
                "config_src" => return Err(invalid("config_src: only cloudflare (the edge keeps the configuration) is supported".into())),
                "tunnel_secret" | "secret" | "secret_sha256" | "token" => {
                    return Err(invalid("the secret is made by the server: rotate it with POST …/token".into()))
                }
                other => return Err(invalid(format!("unknown field '{other}'"))),
            }
        }
        if t.name.is_empty() || t.name.chars().count() > MAX_NAME || t.name.chars().any(char::is_control) {
            return Err(invalid(format!("a tunnel needs a name (at most {MAX_NAME} characters, no control characters)")));
        }
        if t.connect_host.is_empty() {
            return Err(invalid("connect_host: the host name the client connects to (one this fleet serves with a real certificate)".into()));
        }
        match secret_sha256 {
            Some(kept) if kept.len() == 64 && kept.bytes().all(|b| b.is_ascii_hexdigit()) => t.secret_sha256 = kept.to_ascii_lowercase(),
            Some(_) => return Err(invalid("a secret's digest is 64 hex digits".into())),
            None if old.is_some() => {}
            None => return Err(invalid("a new tunnel needs a secret".into())),
        }
        Ok(t)
    }
}

/// What the client is given to connect: base64url of
/// `{"t": "<tunnel id>", "s": "<secret>", "e": "<connect host>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Token {
    #[serde(rename = "t")]
    pub tunnel: String,
    #[serde(rename = "s")]
    pub secret: String,
    #[serde(rename = "e")]
    pub host: String,
}

impl Token {
    pub fn encode(&self) -> String {
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_json::to_vec(self).unwrap_or_default())
    }

    /// A token as given (with or without padding); `None` for anything else.
    pub fn decode(raw: &str) -> Option<Token> {
        let raw = raw.trim();
        if raw.is_empty() || raw.len() > 1024 {
            return None;
        }
        let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(raw.trim_end_matches('=')).ok()?;
        let t: Token = serde_json::from_slice(&bytes).ok()?;
        let id_ok = t.tunnel.len() == 32 && t.tunnel.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        (id_ok && !t.secret.is_empty() && t.secret.len() <= 256 && !t.host.is_empty() && t.host.len() <= 253).then_some(t)
    }
}

/// A new secret (32 random bytes, base64url) and its digest.
pub fn new_secret() -> (String, String) {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("the system's random number generator");
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let digest = digest(&secret);
    (secret, digest)
}

/// The digest a tunnel keeps of its secret.
pub fn digest(secret: &str) -> String {
    crate::release::sha256_hex(secret.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(hostname: &str, path: Option<&str>, service: &str) -> IngressRule {
        IngressRule { hostname: hostname.into(), path: path.map(str::to_string), service: service.into(), origin_request: OriginRequest::default() }
    }

    #[test]
    fn hosts_and_paths_match_as_cloudflare_matches_them() {
        assert!(host_matches("app.example.com", "app.example.com"));
        assert!(host_matches("App.Example.com", "app.example.com"));
        assert!(!host_matches("app.example.com", "x.app.example.com"));
        assert!(host_matches("*.example.com", "a.example.com"));
        assert!(host_matches("*.example.com", "a.b.example.com"), "any name below");
        assert!(!host_matches("*.example.com", "example.com"), "not the parent itself");
        assert!(!host_matches("*.example.com", "badexample.com"));
        assert!(!host_matches("*.example.com", ".example.com"));
        assert!(host_matches("", "anything.example"));
        let rules = vec![rule("app.example.com", Some("/api"), "http://127.0.0.1:9000"), rule("app.example.com", None, "http://127.0.0.1:8000"), rule("", None, "http_status:404")];
        assert_eq!(route(&rules, "app.example.com", "/api/x").unwrap().service, "http://127.0.0.1:9000");
        assert_eq!(route(&rules, "app.example.com", "/api").unwrap().service, "http://127.0.0.1:9000");
        assert_eq!(route(&rules, "app.example.com", "/apix").unwrap().service, "http://127.0.0.1:8000", "whole segments");
        assert_eq!(route(&rules, "other.example.com", "/").unwrap().service, "http_status:404");
        assert!(route(&rules[..2], "other.example.com", "/").is_none());
    }

    #[test]
    fn ingress_lists_are_checked() {
        let ok = validate_ingress(vec![rule(" *.Example.COM. ", Some(" /a "), " http://localhost:8080/ "), rule("", None, "http_status:404")]).unwrap();
        assert_eq!((ok[0].hostname.as_str(), ok[0].path.as_deref(), ok[0].service.as_str()), ("*.example.com", Some("/a"), "http://localhost:8080/"));
        assert_eq!(Service::parse(&ok[0].service), Ok(Service::Http { https: false, host: "localhost".into(), port: 8080 }));
        assert_eq!(Service::parse("https://[::1]"), Ok(Service::Http { https: true, host: "::1".into(), port: 443 }));
        for bad in [
            vec![rule("", None, "http_status:404"), rule("a.example.com", None, "http://x")],
            vec![rule("a.example.com", None, "ftp://x")],
            vec![rule("a.example.com", None, "http://x/path")],
            vec![rule("a.example.com", None, "http://user@x")],
            vec![rule("a.example.com", None, "http_status:999")],
            vec![rule("a.*.example.com", None, "http://x")],
            vec![rule("192.0.2.1", None, "http://x")],
            vec![rule("a.example.com", Some("api"), "http://x")],
            vec![rule("a.example.com", None, "http://x:0")],
            vec![IngressRule { origin_request: OriginRequest { no_tls_verify: true, ..Default::default() }, ..rule("a.example.com", None, "http://x") }],
            vec![IngressRule { origin_request: OriginRequest { http_host_header: Some("h".into()), ..Default::default() }, ..rule("a.example.com", None, "http_status:404") }],
        ] {
            assert!(validate_ingress(bad.clone()).is_err(), "{bad:?}");
        }
        assert!(validate_ingress((0..=MAX_RULES).map(|i| rule(&format!("h{i}.example.com"), None, "http://x")).collect()).is_err());
        // Cloudflare's names for the options
        let cf: IngressRule = serde_json::from_value(json!({ "hostname": "a.example.com", "service": "https://x", "originRequest": { "noTLSVerify": true, "originServerName": "x.internal.example" } })).unwrap();
        assert!(cf.origin_request.no_tls_verify && cf.origin_request.origin_server_name.as_deref() == Some("x.internal.example"));
    }

    #[test]
    fn tokens_round_trip_and_junk_is_refused() {
        let t = Token { tunnel: "0123456789abcdef0123456789abcdef".into(), secret: "s3cret".into(), host: "edge.example.com".into() };
        let encoded = t.encode();
        assert!(!encoded.contains(['=', '+', '/']));
        assert_eq!(Token::decode(&encoded), Some(t.clone()));
        assert_eq!(Token::decode(&format!(" {encoded}== ")), Some(t.clone()), "padding and blanks are fine");
        assert_eq!(Token::decode("not a token"), None);
        assert_eq!(Token::decode(""), None);
        let short = Token { tunnel: "abc".into(), ..t.clone() };
        assert_eq!(Token::decode(&short.encode()), None, "an id is 32 hex digits");
        assert_eq!(Token::decode(&"A".repeat(2000)), None);
        let (secret, digest_of) = new_secret();
        assert_eq!((secret.len(), digest_of.len()), (43, 64));
        assert_eq!(digest(&secret), digest_of);
        assert_ne!(new_secret().0, secret);
    }

    #[test]
    fn tunnels_are_built_from_api_bodies() {
        let (_, kept) = new_secret();
        let t = Tunnel::build(None, json!({ "name": "home", "connect_host": "Edge.Example.com", "config_src": "cloudflare" }), Some(kept.clone()), 0).unwrap();
        assert_eq!((t.name.as_str(), t.connect_host.as_str(), t.secret_sha256.as_str()), ("home", "edge.example.com", kept.as_str()));
        assert!(t.public().get("secret_sha256").is_none() && !t.public().to_string().contains(&kept));
        let changed = Tunnel::build(Some(&t), json!({ "config": { "ingress": [{ "hostname": "app.example.com", "service": "http://127.0.0.1:8080" }] } }), None, 1).unwrap();
        assert_eq!((changed.ingress.len(), changed.secret_sha256.as_str()), (1, kept.as_str()));
        for bad in [json!({ "name": "x" }), json!({ "name": "", "connect_host": "e.example.com" }), json!({ "name": "x", "connect_host": "e.example.com", "tunnel_secret": "x" }), json!({ "name": "x", "connect_host": "e.example.com", "config_src": "local" }), json!({ "name": "x", "connect_host": "e.example.com", "what": 1 }), json!([])] {
            assert!(Tunnel::build(None, bad.clone(), Some(kept.clone()), 0).is_err(), "{bad}");
        }
        assert!(Tunnel::build(None, json!({ "name": "x", "connect_host": "e.example.com" }), None, 0).is_err(), "a new tunnel has a secret");
        assert!(Tunnel::build(None, json!({ "name": "x", "connect_host": "e.example.com" }), Some(kept.clone()), MAX_TUNNELS).is_err());
        assert!(Tunnel::build(Some(&t), json!({ "id": "f".repeat(32) }), None, 1).is_err());
    }
}
