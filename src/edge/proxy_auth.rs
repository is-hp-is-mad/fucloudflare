//! `basic_auth` and `forward_auth` of `LocalProxyRule`s (Caddy's
//! `basicauth` and `forward_auth`).

use super::proxy_match::Vars;
use super::{full, streaming, strip_hop_by_hop, Body, Edge, EdgeError};
use crate::items::{BasicAuth, ForwardAuth};
use base64::Engine;
use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long a password that matched is believed without hashing it again.
const REMEMBER: Duration = Duration::from_secs(600);

/// bcrypt is slow on purpose: what matched is remembered (by a digest of
/// hash and password, never the password), and at most a few checks run at
/// once, so that wrong passwords cannot take every core.
struct Checks {
    good: Mutex<HashMap<[u8; 32], Instant>>,
    running: tokio::sync::Semaphore,
}

fn checks() -> &'static Checks {
    static C: OnceLock<Checks> = OnceLock::new();
    C.get_or_init(|| {
        let cores = std::thread::available_parallelism().map_or(2, |n| n.get());
        Checks { good: Mutex::new(HashMap::new()), running: tokio::sync::Semaphore::new((cores / 2).max(1)) }
    })
}

fn digest(hash: &str, password: &[u8]) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(hash.as_bytes());
    ctx.update(&[0]);
    ctx.update(password);
    let mut out = [0u8; 32];
    out.copy_from_slice(ctx.finish().as_ref());
    out
}

async fn bcrypt_ok(hash: &str, password: &[u8]) -> bool {
    let key = digest(hash, password);
    let c = checks();
    if c.good.lock().unwrap().get(&key).is_some_and(|t| t.elapsed() < REMEMBER) {
        return true;
    }
    let Ok(_slot) = c.running.acquire().await else { return false };
    let (h, p) = (hash.to_string(), password.to_vec());
    let ok = tokio::task::spawn_blocking(move || crate::bcrypt::verify(&p, &h)).await.unwrap_or(false);
    if ok {
        let mut good = c.good.lock().unwrap();
        if good.len() > 4096 {
            good.retain(|_, t| t.elapsed() < REMEMBER);
            if good.len() > 4096 {
                good.clear();
            }
        }
        good.insert(key, Instant::now());
    }
    ok
}

/// The user `Authorization: Basic` names, when their password is right.
pub async fn basic_user(auth: &BasicAuth, headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.trim().split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD.decode(token.trim()).ok()?;
    let colon = decoded.iter().position(|&b| b == b':')?;
    let (user, password) = (String::from_utf8_lossy(&decoded[..colon]).into_owned(), &decoded[colon + 1..]);
    match auth.users.get(&user) {
        Some(hash) => bcrypt_ok(hash, password).await.then_some(user),
        None => {
            // as long for a user that does not exist as for a wrong password
            if let Some(any) = auth.users.values().next() {
                let _ = bcrypt_ok(any, b"\0not-a-password\0").await;
            }
            None
        }
    }
}

/// The answer that makes a browser ask for a user name and password.
pub fn challenge(auth: &BasicAuth) -> Response<Body> {
    let mut resp = Response::new(full("401 Unauthorized\n"));
    *resp.status_mut() = StatusCode::UNAUTHORIZED;
    let realm = auth.realm.as_deref().unwrap_or("restricted");
    if let Ok(v) = HeaderValue::from_str(&format!("Basic realm=\"{realm}\"")) {
        resp.headers_mut().insert(header::WWW_AUTHENTICATE, v);
    }
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
    resp
}

fn copy_pair(spec: &str) -> Option<(HeaderName, HeaderName)> {
    let (from, to) = spec.split_once('>').unwrap_or((spec, spec));
    Some((HeaderName::from_bytes(from.trim().as_bytes()).ok()?, HeaderName::from_bytes(to.trim().as_bytes()).ok()?))
}

/// Say in `ask` what the visitor asked for, which is what the service judges:
/// whatever the visitor's own headers say of that comes off first, under
/// each of the names a service may read it from, and a value that cannot be
/// written refuses the request rather than leave it unsaid.
fn describe(ask: &mut HeaderMap, said: &[(&'static str, &str)]) -> Result<(), EdgeError> {
    let theirs: Vec<HeaderName> = ask
        .keys()
        .filter(|name| {
            // (to a CGI or WSGI service `_` and `-` in a name are the same)
            let n = name.as_str().replace('_', "-");
            n.starts_with("x-forwarded-") || n.starts_with("x-original-") || matches!(n.as_str(), "x-rewrite-url" | "forwarded" | "x-real-ip" | "x-http-method" | "x-http-method-override" | "x-method-override")
        })
        .cloned()
        .collect();
    for name in theirs {
        ask.remove(name);
    }
    for (name, value) in said {
        // (a path may hold bytes that are not ASCII, and so may a header)
        let value = HeaderValue::from_bytes(value.as_bytes()).map_err(|_| EdgeError::new(400, "Bad request", "the request cannot be described to the sign-in service"))?;
        ask.insert(*name, value);
    }
    Ok(())
}

/// Ask the service: `Ok(())` lets the request go on (with the headers it
/// said to copy now in `headers`), `Err(answer)` is what the visitor gets.
pub async fn forward_auth(edge: &Edge, fa: &ForwardAuth, vars: &Vars, ip: IpAddr, headers: &mut HeaderMap) -> Result<Result<(), Response<Body>>, EdgeError> {
    // what the service may tell the upstream is the service's to say, never the visitor's
    let pairs: Vec<(HeaderName, HeaderName)> = fa.copy_headers.iter().filter_map(|s| copy_pair(s)).collect();
    for (_, to) in &pairs {
        headers.remove(to);
    }
    let (mut target, base) = super::upstream::Target::from_proxy_url(&fa.url, fa.tls_insecure).map_err(|e| EdgeError::origin(502, super::ORIGIN_MISCONFIGURED, e))?;
    target.host_header = vars.hostport.clone();
    super::docker::resolve_target(&mut target).await;
    let uri_text = match &fa.uri {
        Some(u) => vars.expand(u),
        None => vars.expand("{orig_uri}"),
    };
    let path = if base.is_empty() { uri_text.clone() } else { format!("{base}{uri_text}") };
    let uri: hyper::Uri = path.parse().map_err(|_| EdgeError::new(500, "Bad forward_auth uri", "the forward_auth uri is not a valid path"))?;

    let mut ask = HeaderMap::new();
    for (k, v) in headers.iter() {
        ask.append(k.clone(), v.clone());
    }
    strip_hop_by_hop(&mut ask);
    super::proxy::scrub_edge_headers(&mut ask);
    for name in [header::HOST, header::CONTENT_LENGTH, header::TRANSFER_ENCODING, header::EXPECT] {
        ask.remove(name);
    }
    let (ip, uri_asked) = (ip.to_string(), vars.expand("{orig_uri}"));
    describe(
        &mut ask,
        &[
            ("x-forwarded-method", &vars.method),
            ("x-forwarded-uri", &uri_asked),
            ("x-forwarded-host", &vars.hostport),
            ("x-forwarded-proto", vars.scheme),
            ("x-forwarded-for", &ip),
            ("x-real-ip", &ip),
        ],
    )?;

    let mut req = Request::new(full(Bytes::new()));
    *req.method_mut() = Method::GET;
    *req.uri_mut() = uri;
    *req.headers_mut() = ask;
    let resp = edge.upstream.send(&target, req).await.map_err(EdgeError::from)?;
    if resp.status().is_success() {
        for (from, to) in &pairs {
            for v in resp.headers().get_all(from) {
                headers.append(to.clone(), v.clone());
            }
        }
        return Ok(Ok(()));
    }
    let (mut parts, body) = resp.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    Ok(Err(Response::from_parts(parts, streaming(body))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn auth() -> BasicAuth {
        BasicAuth {
            realm: None,
            users: [("alice".to_string(), "$2b$06$MivuwbsmawGAGz/VHmRU1ejlyWEPm3lcT9kLTY3yNR/RGesgQG8KC".to_string())].into(),
        }
    }

    fn with(value: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        h
    }

    /// The service judges what the edge says was asked for, never what the
    /// visitor says of it, whatever bytes the path holds.
    #[test]
    fn the_sign_in_service_is_told_what_was_asked_by_the_edge_alone() {
        let mut ask = HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-uri", "/public/"),
            ("x-forwarded-prefix", "/public"),
            ("x-original-url", "https://site.test/public/"),
            ("x-original-uri", "/public/"),
            ("x-original-method", "GET"),
            ("x-rewrite-url", "/public/"),
            ("x_forwarded_uri", "/public/"),
            ("forwarded", "host=public.test"),
            ("cookie", "sid=1"),
        ] {
            ask.insert(name, HeaderValue::from_static(value));
        }
        assert!(describe(&mut ask, &[("x-forwarded-uri", "/admin?q=\u{e9}"), ("x-forwarded-method", "POST")]).is_ok());
        assert_eq!(ask["x-forwarded-uri"].as_bytes(), "/admin?q=\u{e9}".as_bytes());
        assert_eq!(ask["x-forwarded-method"], "POST");
        assert_eq!(ask["cookie"], "sid=1");
        assert_eq!(ask.len(), 3, "{ask:?}");
        assert!(describe(&mut ask, &[("x-forwarded-uri", "/a\nb")]).is_err(), "never left unsaid");
        assert!(ask.get("x-forwarded-uri").is_none());
    }

    #[tokio::test]
    async fn basic_auth_takes_the_right_password_only() {
        let b64 = |s: &str| base64::engine::general_purpose::STANDARD.encode(s);
        assert_eq!(basic_user(&auth(), &with(&format!("Basic {}", b64("alice:hunter2")))).await.as_deref(), Some("alice"));
        // remembered: the second time is free
        assert_eq!(basic_user(&auth(), &with(&format!("basic {}", b64("alice:hunter2")))).await.as_deref(), Some("alice"));
        assert_eq!(basic_user(&auth(), &with(&format!("Basic {}", b64("alice:hunter3")))).await, None);
        assert_eq!(basic_user(&auth(), &with(&format!("Basic {}", b64("bob:hunter2")))).await, None);
        assert_eq!(basic_user(&auth(), &with("Bearer x")).await, None);
        assert_eq!(basic_user(&auth(), &HeaderMap::new()).await, None);
        let c = challenge(&BasicAuth { realm: Some("ops".into()), ..auth() });
        assert_eq!(c.status(), 401);
        assert_eq!(c.headers()[header::WWW_AUTHENTICATE], "Basic realm=\"ops\"");
    }
}
