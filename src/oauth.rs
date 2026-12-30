//! The panel's side of OAuth sign-in: talking to the issuer's `/token` and
//! `/userinfo` endpoints, and turning what goes wrong there into short codes
//! that the panel can explain.
//!
//! The codes travel in the address bar (`/#/?oauth_error=<code>`), so they
//! carry no token, code, secret or response body: only fixed words, the
//! provider's OAuth `error` code (checked to be a plain word) and, for the
//! error descriptions our own provider (`workers/auth`) writes, a fixed
//! detail word picked from a table. The full story goes to the node's log.

use crate::edge::upstream::{Target, UpstreamError};
use crate::edge::Edge;
use axum::body::Bytes;
use axum::http::{Method, StatusCode};
use serde_json::Value;
use std::sync::Arc;
use std::time::Duration;

/// How long to wait before asking the issuer again when it does not know the
/// authorization code yet. When the issuer is this fleet's own (the built-in
/// auth service, or a Worker keeping codes in Workers KV), a node that lacks a
/// key reads it from the namespace's primary (crate::workers::kv), so a code
/// is unknown only when it is spent, was never issued, or the primary could
/// not be reached when it was written; a visitor whose code stays unknown
/// starts over, which costs them less than a long wait. A code that is not
/// found is not spent, so asking again is safe. Panel sign-in and Access use
/// the same waits.
pub const NOT_YET_VISIBLE_RETRIES_MS: [u64; 3] = [300, 700, 1000];

/// `{issuer}/{name}`, without a doubled slash when the issuer URL ends in one.
pub fn endpoint(issuer: &str, name: &str) -> String {
    format!("{}/{name}", issuer.trim().trim_end_matches('/'))
}

/// A word safe to put in the address bar: lowercase letters, digits and
/// `_`, at most 40 of them. Anything else is not passed on.
pub fn plain_word(s: &str) -> Option<String> {
    let s = s.trim();
    (!s.is_empty() && s.len() <= 40 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')).then(|| s.to_string())
}

/// What kind of trouble reaching the issuer was, as one word.
pub fn transport_class(e: &UpstreamError) -> &'static str {
    match e {
        UpstreamError::Timeout => "timeout",
        UpstreamError::Tls(_) => "tls",
        UpstreamError::Down(m) | UpstreamError::Other(m) if looks_like_dns(m) => "dns",
        UpstreamError::Down(_) => "connect",
        UpstreamError::Lost(_) | UpstreamError::Other(_) => "other",
    }
}

fn looks_like_dns(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    m.contains("resolve") || m.contains("lookup") || m.contains("name or service not known") || m.contains("no address")
}

/// The detail word for an error description that our own provider
/// (`workers/auth/worker.js`, `handleToken`) writes. Other providers' texts
/// are never passed on.
fn known_detail(description: &str) -> Option<&'static str> {
    Some(match description {
        "invalid or expired code" => "expired",
        "code already used" => "used",
        "client_id mismatch" => "client",
        "redirect_uri mismatch" => "redirect_uri",
        "missing code_verifier" | "PKCE verification failed" => "pkce",
        "user not found" => "user",
        "missing code" => "code",
        _ => return None,
    })
}

/// The provider's OAuth `error` and `error_description`, if the answer is
/// the JSON error object of RFC 6749, section 5.2.
fn oauth_error(body: &[u8]) -> Option<(String, String)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let error = v["error"].as_str()?.to_string();
    Some((error, v["error_description"].as_str().unwrap_or_default().to_string()))
}

/// The code for a refused token request: `token_exchange_rejected:<error>`,
/// with `:<detail>` for our own provider's known descriptions, or
/// `token_exchange_rejected:http_<status>` when the answer names no error.
pub fn rejection_code(status: StatusCode, body: &[u8]) -> String {
    match oauth_error(body) {
        Some((error, description)) => match plain_word(&error) {
            Some(word) => match known_detail(description.trim()) {
                Some(detail) => format!("token_exchange_rejected:{word}:{detail}"),
                None => format!("token_exchange_rejected:{word}"),
            },
            None => format!("token_exchange_rejected:http_{}", status.as_u16()),
        },
        None => format!("token_exchange_rejected:http_{}", status.as_u16()),
    }
}

/// Is this the answer of an issuer that does not know the code (yet)? Only
/// our own provider's exact wording counts, because only for it do we know
/// that the code was not spent by the refusal.
pub fn code_not_yet_visible(status: StatusCode, body: &[u8]) -> bool {
    status == StatusCode::BAD_REQUEST
        && oauth_error(body).is_some_and(|(error, description)| error == "invalid_grant" && description.trim() == "invalid or expired code")
}

/// For the log: the provider's description, short and on one line.
fn log_text(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(160).collect()
}

/// Why a request to the issuer did not get an answer.
#[derive(Debug)]
pub enum Trouble {
    /// The URL is not one we can send to.
    Url(String),
    /// Connecting, the TLS handshake or the answer failed.
    Transport(&'static str, String),
}

/// The most of an issuer's answer that is read: token, user info and
/// discovery answers are a few KiB.
pub const MAX_ANSWER: usize = 1 << 20;

/// How long a request to an issuer that is a Worker of this fleet may take
/// when run on this node.
pub const ISSUER_WORKER_LIMIT: Duration = Duration::from_secs(25);

/// One request to the issuer: run on this node when the issuer is a Worker
/// of this fleet, such as the built-in auth service (see
/// [`Edge::fleet_worker_answer`]), else through this node's own upstream
/// client.
pub async fn send(edge: &Arc<Edge>, url: &str, method: Method, headers: Vec<(&str, String)>, body: Bytes) -> Result<(StatusCode, Bytes), Trouble> {
    use http_body_util::BodyExt;
    // (a Worker run has no wall clock of its own: one stuck on a write to a
    // far primary would hold the visitor's page until the browser gives up)
    match tokio::time::timeout(ISSUER_WORKER_LIMIT, edge.fleet_worker_answer(&method, url, &headers, &body)).await {
        Ok(Some(answer)) => {
            return answer.map_err(|e| {
                tracing::warn!("the issuer's Worker on this node: {e}");
                Trouble::Transport("worker", e)
            })
        }
        Ok(None) => {}
        Err(_) => {
            tracing::warn!("the issuer's Worker on this node did not answer in {} s", ISSUER_WORKER_LIMIT.as_secs());
            return Err(Trouble::Transport("timeout", format!("the issuer's Worker did not answer in {} s", ISSUER_WORKER_LIMIT.as_secs())));
        }
    }
    let uri: hyper::Uri = url.parse().map_err(|e| Trouble::Url(format!("invalid URL: {e}")))?;
    let path_q = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let target = Target::from_url(url).map_err(Trouble::Url)?;
    let mut req = hyper::Request::builder()
        .method(method)
        .uri(path_q)
        .body(crate::edge::full(body))
        .map_err(|e| Trouble::Url(e.to_string()))?;
    for (k, v) in headers {
        if let (Ok(hn), Ok(hv)) = (hyper::header::HeaderName::from_bytes(k.as_bytes()), hyper::header::HeaderValue::from_str(&v)) {
            req.headers_mut().insert(hn, hv);
        }
    }
    let resp = edge.upstream.send(&target, req).await.map_err(|e| Trouble::Transport(transport_class(&e), format!("{e:?}")))?;
    let status = resp.status();
    let bytes = http_body_util::Limited::new(resp.into_body(), MAX_ANSWER)
        .collect()
        .await
        .map_err(|e| Trouble::Transport("read", e.to_string()))?
        .to_bytes();
    Ok((status, bytes))
}

/// What the token request needs.
pub struct Exchange<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub code: &'a str,
    pub redirect_uri: &'a str,
    pub code_verifier: &'a str,
}

/// The form body of the token request (RFC 6749, section 4.1.3, with the
/// PKCE `code_verifier`). The secret goes along only when one is set: a
/// public client such as the panel's built-in registration has none.
pub fn token_form(x: &Exchange<'_>) -> String {
    let enc = |s: &str| percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string();
    let mut form = format!(
        "grant_type=authorization_code&code={}&redirect_uri={}&client_id={}&code_verifier={}",
        enc(x.code),
        enc(x.redirect_uri),
        enc(x.client_id),
        enc(x.code_verifier),
    );
    if !x.client_secret.is_empty() {
        form.push_str(&format!("&client_secret={}", enc(x.client_secret)));
    }
    form
}

/// Trade the authorization code for the issuer's tokens. On failure, the
/// short code for the panel (see the module comment); the details are
/// logged here.
pub async fn exchange(edge: &Arc<Edge>, x: &Exchange<'_>, retries_ms: &[u64]) -> Result<Value, String> {
    exchange_at(edge, &endpoint(x.issuer, "token"), x, retries_ms).await
}

/// [`exchange`] at a token endpoint named by the issuer's discovery
/// document (Access, crate::edge::access) instead of `{issuer}/token`.
pub async fn exchange_at(edge: &Arc<Edge>, url: &str, x: &Exchange<'_>, retries_ms: &[u64]) -> Result<Value, String> {
    let url = url.to_string();
    let host = Target::from_url(&url).map(|t| t.host).unwrap_or_default();
    let form = token_form(x);
    let mut waits = retries_ms.iter();
    loop {
        let headers = vec![
            ("content-type", "application/x-www-form-urlencoded".to_string()),
            ("accept", "application/json".to_string()),
        ];
        let (status, body) = match send(edge, &url, Method::POST, headers, Bytes::from(form.clone())).await {
            Ok(answer) => answer,
            Err(Trouble::Url(e)) => {
                tracing::warn!("oauth: the token endpoint of the issuer is not usable: {e}");
                return Err("token_exchange_failed:url".into());
            }
            Err(Trouble::Transport(class, e)) => {
                tracing::warn!("oauth: could not reach the token endpoint at {host} ({class}): {e}");
                return Err(format!("token_exchange_failed:{class}"));
            }
        };
        if status.is_success() {
            return serde_json::from_slice::<Value>(&body).ok().filter(Value::is_object).ok_or_else(|| {
                tracing::warn!("oauth: the token endpoint at {host} answered {status} with something that is not a JSON object");
                "invalid_token_response".to_string()
            });
        }
        if code_not_yet_visible(status, &body) {
            if let Some(ms) = waits.next() {
                tracing::debug!("oauth: {host} does not know the code yet, asking again in {ms} ms");
                tokio::time::sleep(Duration::from_millis(*ms)).await;
                continue;
            }
        }
        let code = rejection_code(status, &body);
        let description = oauth_error(&body).map(|(_, d)| log_text(&d)).unwrap_or_default();
        tracing::warn!("oauth: the token endpoint at {host} refused the code with {status} ({code}) {description}");
        return Err(code);
    }
}

/// The e-mail address `/userinfo` names for this access token, if it
/// answers. A failure is logged, not fatal: the ID token may name it too.
pub async fn userinfo_email(edge: &Arc<Edge>, issuer: &str, access_token: &str, trust: bool) -> Option<String> {
    let url = endpoint(issuer, "userinfo");
    let headers = vec![("authorization", format!("Bearer {access_token}")), ("accept", "application/json".to_string())];
    match send(edge, &url, Method::GET, headers, Bytes::new()).await {
        Ok((status, body)) if status.is_success() => verified_email(&serde_json::from_slice::<Value>(&body).ok()?, trust),
        Ok((status, _)) => {
            tracing::warn!("oauth: the userinfo endpoint of the issuer answered {status}");
            None
        }
        Err(Trouble::Url(e)) | Err(Trouble::Transport(_, e)) => {
            tracing::warn!("oauth: could not ask the userinfo endpoint of the issuer: {e}");
            None
        }
    }
}

/// The `email` of a userinfo answer or ID token, only when the provider says
/// it verified it (`email_verified` true): a provider that lets anybody
/// claim an address must not open the panel account that has it, and one
/// that says nothing either way has not said it checked.
fn verified_email(claims: &Value, trust: bool) -> Option<String> {
    if !trust && !email_verified(claims) {
        tracing::warn!("oauth: the issuer names an address it has not verified: not signing in with it");
        return None;
    }
    claims["email"].as_str().filter(|e| !e.is_empty()).map(str::to_string)
}

/// Whether claims say their `email` is verified: `true`, or the string "true"
/// some providers send. Absent, or anything else, is not.
pub fn email_verified(claims: &Value) -> bool {
    match &claims["email_verified"] {
        Value::Bool(b) => *b,
        Value::String(s) => s.eq_ignore_ascii_case("true"),
        _ => false,
    }
}

/// The `email` claim of an ID token, read without checking its signature:
/// it came straight from the token endpoint over the connection we opened,
/// which is what OpenID Connect Core 3.1.3.7 allows in place of a check.
/// Its `nonce` must be the one this sign-in sent (3.1.3.7, item 11), so an
/// ID token from another sign-in is not taken for this one.
pub fn id_token_email(id_token: &str, nonce: &str, trust: bool) -> Option<String> {
    verified_email(&id_token_claims(id_token, nonce)?, trust)
}

/// All its claims, on the same terms.
pub fn id_token_claims(id_token: &str, nonce: &str) -> Option<Value> {
    use base64::Engine;
    let payload = id_token.split('.').nth(1)?;
    let bytes = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&bytes).ok()?;
    if !nonce.is_empty() && claims["nonce"].as_str() != Some(nonce) {
        tracing::warn!("oauth: the ID token does not carry this sign-in's nonce");
        return None;
    }
    Some(claims)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_never_get_a_doubled_slash() {
        assert_eq!(endpoint("https://auth.example.com", "token"), "https://auth.example.com/token");
        assert_eq!(endpoint("https://auth.example.com/", "token"), "https://auth.example.com/token");
        assert_eq!(endpoint(" https://auth.example.com/oidc// ", "userinfo"), "https://auth.example.com/oidc/userinfo");
    }

    #[test]
    fn our_own_providers_refusals_get_a_detail_word() {
        let r = |status: u16, body: &str| rejection_code(StatusCode::from_u16(status).unwrap(), body.as_bytes());
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"invalid or expired code"}"#), "token_exchange_rejected:invalid_grant:expired");
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"code already used"}"#), "token_exchange_rejected:invalid_grant:used");
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"redirect_uri mismatch"}"#), "token_exchange_rejected:invalid_grant:redirect_uri");
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"PKCE verification failed"}"#), "token_exchange_rejected:invalid_grant:pkce");
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"missing code_verifier"}"#), "token_exchange_rejected:invalid_grant:pkce");
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"client_id mismatch"}"#), "token_exchange_rejected:invalid_grant:client");
        assert_eq!(r(401, r#"{"error":"invalid_client"}"#), "token_exchange_rejected:invalid_client");
    }

    #[test]
    fn other_providers_texts_and_odd_answers_are_never_passed_on() {
        let r = |status: u16, body: &str| rejection_code(StatusCode::from_u16(status).unwrap(), body.as_bytes());
        assert_eq!(r(400, r#"{"error":"invalid_grant","error_description":"Code abc123 is not valid for you"}"#), "token_exchange_rejected:invalid_grant");
        assert_eq!(r(400, r#"{"error":"Bad Thing <script>","error_description":"x"}"#), "token_exchange_rejected:http_400");
        assert_eq!(r(400, &format!(r#"{{"error":"{}"}}"#, "a".repeat(41))), "token_exchange_rejected:http_400");
        assert_eq!(r(502, "<html>bad gateway</html>"), "token_exchange_rejected:http_502");
        assert_eq!(r(500, ""), "token_exchange_rejected:http_500");
        assert_eq!(r(403, r#"{"error":42}"#), "token_exchange_rejected:http_403");
    }

    #[test]
    fn only_an_unknown_code_from_our_own_provider_is_asked_again() {
        let unknown = br#"{"error":"invalid_grant","error_description":"invalid or expired code"}"#;
        assert!(code_not_yet_visible(StatusCode::BAD_REQUEST, unknown));
        assert!(!code_not_yet_visible(StatusCode::UNAUTHORIZED, unknown));
        assert!(!code_not_yet_visible(StatusCode::BAD_REQUEST, br#"{"error":"invalid_grant","error_description":"code already used"}"#));
        assert!(!code_not_yet_visible(StatusCode::BAD_REQUEST, br#"{"error":"invalid_grant","error_description":"PKCE verification failed"}"#));
        assert!(!code_not_yet_visible(StatusCode::BAD_REQUEST, br#"{"error":"invalid_grant"}"#));
        assert!(!code_not_yet_visible(StatusCode::BAD_REQUEST, b"not json"));
    }

    #[test]
    fn transport_trouble_is_one_word() {
        assert_eq!(transport_class(&UpstreamError::Timeout), "timeout");
        assert_eq!(transport_class(&UpstreamError::Tls("TLS: invalid peer certificate".into())), "tls");
        assert_eq!(transport_class(&UpstreamError::Down("connection refused".into())), "connect");
        assert_eq!(transport_class(&UpstreamError::Down("cannot resolve auth.example.com".into())), "dns");
        assert_eq!(transport_class(&UpstreamError::Other("failed to lookup address information".into())), "dns");
        assert_eq!(transport_class(&UpstreamError::Other("something else".into())), "other");
    }

    #[test]
    fn plain_words_are_lowercase_letters_digits_and_underscores() {
        assert_eq!(plain_word("access_denied").as_deref(), Some("access_denied"));
        assert_eq!(plain_word(" login_required ").as_deref(), Some("login_required"));
        assert_eq!(plain_word(""), None);
        assert_eq!(plain_word("Access Denied"), None);
        assert_eq!(plain_word("a&b=c"), None);
        assert_eq!(plain_word(&"x".repeat(41)), None);
    }

    #[test]
    fn the_secret_goes_along_only_when_there_is_one() {
        let mut x = Exchange {
            issuer: "https://auth.example.com",
            client_id: "dashboard-fucloudflare",
            client_secret: "",
            code: "c/d+e",
            redirect_uri: "https://panel.example.com/client/v4/auth/oauth/callback",
            code_verifier: "v",
        };
        let form = token_form(&x);
        assert!(!form.contains("client_secret"), "{form}");
        assert!(form.contains("code=c%2Fd%2Be"), "{form}");
        assert!(form.contains("redirect_uri=https%3A%2F%2Fpanel%2Eexample%2Ecom%2Fclient%2Fv4%2Fauth%2Foauth%2Fcallback"), "{form}");
        x.client_secret = "test-secret";
        assert!(token_form(&x).ends_with("&client_secret=test%2Dsecret"));
    }

    #[test]
    fn the_id_token_email_is_read_from_its_payload() {
        use base64::Engine;
        let enc = |v: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
        let tok = |claims: &str| format!("{}.{}.sig", enc(r#"{"alg":"ES256"}"#), enc(claims));
        let plain = tok(r#"{"sub":"u1","email":"sso@example.com","nonce":"n1","email_verified":true}"#);
        assert_eq!(id_token_email(&plain, "n1", false).as_deref(), Some("sso@example.com"));
        assert_eq!(id_token_email(&tok(r#"{"sub":"u1","email":"sso@example.com","nonce":"n1"}"#), "n1", false), None, "not said to be verified");
        assert_eq!(id_token_email(&tok(r#"{"sub":"u1","nonce":"n1"}"#), "n1", false), None);
        assert_eq!(id_token_email("garbage", "n1", false), None);
        assert_eq!(id_token_email("a.!!!.c", "n1", false), None);
        // another sign-in's ID token, or one with no nonce, is not this one's
        assert_eq!(id_token_email(&plain, "n2", false), None);
        assert_eq!(id_token_email(&tok(r#"{"sub":"u1","email":"sso@example.com"}"#), "n1", false), None);
        // an address the provider says it has not verified opens nothing
        assert_eq!(id_token_email(&tok(r#"{"email":"sso@example.com","nonce":"n1","email_verified":false}"#), "n1", false), None);
        assert_eq!(id_token_email(&tok(r#"{"email":"sso@example.com","nonce":"n1","email_verified":"false"}"#), "n1", false), None);
        assert_eq!(id_token_email(&tok(r#"{"email":"sso@example.com","nonce":"n1","email_verified":true}"#), "n1", false).as_deref(), Some("sso@example.com"));
        assert_eq!(verified_email(&serde_json::json!({ "email": "a@example.com", "email_verified": false }), false), None);
        assert_eq!(verified_email(&serde_json::json!({ "email": "a@example.com" }), false), None, "saying nothing is not saying it was checked");
        assert_eq!(verified_email(&serde_json::json!({ "email": "a@example.com" }), true).as_deref(), Some("a@example.com"), "unless the issuer is trusted");
        assert_eq!(verified_email(&serde_json::json!({ "email": "a@example.com", "email_verified": "true" }), false).as_deref(), Some("a@example.com"));
    }
}
