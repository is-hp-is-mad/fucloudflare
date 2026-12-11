//! The identity provider's side of a sign-in: its discovery document and
//! keys (cached per node), and the checks an ID token has to pass (OpenID
//! Connect Core 3.1.3.7): its signature by one of the issuer's keys
//! (ES256 or RS256), `iss`, `aud` (and `azp`), `exp`, `iat` and `nonce`.

use super::app::Identity;
use super::keys::{is_loopback, unb64, url_host};
use crate::edge::Edge;
use axum::body::Bytes;
use axum::http::Method;
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

/// How long a discovery document is used before it is read again.
const DISCOVERY_TTL: Duration = Duration::from_secs(3600);
/// How long the issuer's keys are used before they are read again.
const JWKS_TTL: Duration = Duration::from_secs(600);
/// An unknown `kid` reads the keys again, but not more often than this.
const JWKS_REFRESH_MIN: Duration = Duration::from_secs(30);
/// How far the provider's clock may be off ours.
const SKEW_SECS: u64 = 120;
/// The largest answer read from the provider.
const MAX_ANSWER: usize = 256 << 10;

/// What Access uses of a provider's discovery document.
#[derive(Debug, Clone, PartialEq)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    pub userinfo_endpoint: Option<String>,
    pub end_session_endpoint: Option<String>,
}

static DISCOVERY: LazyLock<Mutex<HashMap<String, (Instant, Arc<Discovery>)>>> = LazyLock::new(Default::default);
static JWKS: LazyLock<Mutex<HashMap<String, (Instant, Arc<Value>)>>> = LazyLock::new(Default::default);

/// May the edge send to this endpoint of `issuer`? https, or http when the
/// issuer itself is a loopback address.
fn usable(url: &str, issuer: &str) -> bool {
    let local = issuer.starts_with("http://") && url_host(issuer).is_some_and(|h| is_loopback(&h));
    (url.starts_with("https://") || (local && url.starts_with("http://"))) && url_host(url).is_some() && url.len() <= 2048
}

/// One GET of JSON from the provider.
async fn get_json(edge: &Arc<Edge>, url: &str, bearer: Option<&str>) -> Result<Value, String> {
    let mut headers = vec![("accept", "application/json".to_string())];
    if let Some(token) = bearer {
        headers.push(("authorization", format!("Bearer {token}")));
    }
    match crate::oauth::send(edge, url, Method::GET, headers, Bytes::new()).await {
        Ok((status, body)) if status.is_success() && body.len() <= MAX_ANSWER => {
            serde_json::from_slice::<Value>(&body).ok().filter(Value::is_object).ok_or_else(|| "not a JSON object".to_string())
        }
        Ok((status, _)) => Err(format!("answered {status}")),
        Err(crate::oauth::Trouble::Url(e)) => Err(e),
        // the issuer is a Worker of this fleet that failed here: what it threw is the story
        Err(crate::oauth::Trouble::Transport("worker", why)) => Err(format!("its Worker failed on this node ({why})")),
        Err(crate::oauth::Trouble::Transport(class, _)) => Err(format!("could not be reached ({class})")),
    }
}

/// Read and check a discovery document (no cache).
pub async fn fetch_discovery(edge: &Arc<Edge>, issuer: &str) -> Result<Discovery, String> {
    let url = format!("{issuer}/.well-known/openid-configuration");
    let v = get_json(edge, &url, None).await.map_err(|e| format!("discovery: {e}"))?;
    let text = |k: &str| v[k].as_str().map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
    let named = text("issuer").unwrap_or_default();
    if named.trim_end_matches('/') != issuer {
        return Err(format!("discovery: the document names the issuer '{}', not '{issuer}'", named.chars().take(200).collect::<String>()));
    }
    let need = |k: &str| text(k).filter(|u| usable(u, issuer)).ok_or_else(|| format!("discovery: no usable {k}"));
    Ok(Discovery {
        issuer: named,
        authorization_endpoint: need("authorization_endpoint")?,
        token_endpoint: need("token_endpoint")?,
        jwks_uri: need("jwks_uri")?,
        userinfo_endpoint: text("userinfo_endpoint").filter(|u| usable(u, issuer)),
        end_session_endpoint: text("end_session_endpoint").filter(|u| usable(u, issuer)),
    })
}

/// The issuer's discovery document, cached for an hour.
pub async fn discovery(edge: &Arc<Edge>, issuer: &str) -> Result<Arc<Discovery>, String> {
    if let Some((at, d)) = DISCOVERY.lock().unwrap().get(issuer) {
        if at.elapsed() < DISCOVERY_TTL {
            return Ok(d.clone());
        }
    }
    let d = Arc::new(fetch_discovery(edge, issuer).await?);
    DISCOVERY.lock().unwrap().insert(issuer.to_string(), (Instant::now(), d.clone()));
    Ok(d)
}

/// The issuer's discovery document if this node has it fresh, without
/// asking the provider (for links on pages any visitor can load).
pub fn cached_discovery(issuer: &str) -> Option<Arc<Discovery>> {
    DISCOVERY.lock().unwrap().get(issuer).filter(|(at, _)| at.elapsed() < DISCOVERY_TTL).map(|(_, d)| d.clone())
}

/// The issuer's keys; read again when `kid` is not among them (at most
/// every [`JWKS_REFRESH_MIN`]).
async fn jwks(edge: &Arc<Edge>, uri: &str, kid: Option<&str>) -> Result<Arc<Value>, String> {
    let cached = JWKS.lock().unwrap().get(uri).cloned();
    if let Some((at, set)) = &cached {
        let known = kid.is_none_or(|kid| set["keys"].as_array().is_some_and(|ks| ks.iter().any(|k| k["kid"] == kid)));
        if at.elapsed() < JWKS_TTL && (known || at.elapsed() < JWKS_REFRESH_MIN) {
            return Ok(set.clone());
        }
    }
    let set = Arc::new(get_json(edge, uri, None).await.map_err(|e| format!("jwks: {e}"))?);
    JWKS.lock().unwrap().insert(uri.to_string(), (Instant::now(), set.clone()));
    Ok(set)
}

/// Does the JWK `k` make signature `sig` over `input` with `alg`?
fn verify_with(k: &Value, alg: &str, input: &[u8], sig: &[u8]) -> bool {
    use ring::signature;
    let field = |name: &str| k[name].as_str().and_then(unb64);
    match (alg, k["kty"].as_str()) {
        ("ES256", Some("EC")) if k["crv"] == "P-256" => {
            let (Some(x), Some(y)) = (field("x"), field("y")) else { return false };
            if x.len() != 32 || y.len() != 32 {
                return false;
            }
            let point = [&[4u8][..], &x, &y].concat();
            signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(input, sig).is_ok()
        }
        ("RS256", Some("RSA")) => {
            let (Some(n), Some(e)) = (field("n"), field("e")) else { return false };
            signature::RsaPublicKeyComponents { n, e }.verify(&signature::RSA_PKCS1_2048_8192_SHA256, input, sig).is_ok()
        }
        _ => false,
    }
}

/// What an ID token must be for.
pub struct Expect<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: u64,
}

/// The claims of an ID token, once its signature by one of `keys` and its
/// claims checked out; why not, otherwise.
pub fn check_id_token(token: &str, keys: &Value, x: &Expect<'_>) -> Result<Value, &'static str> {
    if token.len() > 16 << 10 {
        return Err("id_token too long");
    }
    let mut parts = token.split('.');
    let (h, c, s) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(h), Some(c), Some(s), None) => (h, c, s),
        _ => return Err("id_token is not a compact JWS"),
    };
    let header: Value = unb64(h).and_then(|b| serde_json::from_slice(&b).ok()).ok_or("id_token header unreadable")?;
    let alg = header["alg"].as_str().unwrap_or_default();
    if alg != "ES256" && alg != "RS256" {
        return Err("id_token signed with an algorithm Access does not take");
    }
    let sig = unb64(s).ok_or("id_token signature unreadable")?;
    let input = format!("{h}.{c}");
    let kid = header["kid"].as_str();
    let candidates: Vec<&Value> = keys["keys"]
        .as_array()
        .map(|ks| ks.iter().filter(|k| kid.is_none_or(|kid| k["kid"] == kid) && k["use"].as_str().is_none_or(|u| u == "sig")).collect())
        .unwrap_or_default();
    if !candidates.iter().any(|k| verify_with(k, alg, input.as_bytes(), &sig)) {
        return Err("id_token signature does not check out against the issuer's keys");
    }
    let claims: Value = unb64(c).and_then(|b| serde_json::from_slice(&b).ok()).filter(Value::is_object).ok_or("id_token claims unreadable")?;
    if claims["iss"].as_str().map(|i| i.trim_end_matches('/')) != Some(x.issuer.trim_end_matches('/')) {
        return Err("id_token iss is not the issuer");
    }
    let aud_ok = match &claims["aud"] {
        Value::String(a) => a == x.client_id,
        Value::Array(list) => list.iter().any(|a| a == x.client_id) && (list.len() == 1 || claims["azp"] == x.client_id),
        _ => false,
    };
    if !aud_ok {
        return Err("id_token aud is not this client");
    }
    let exp = claims["exp"].as_u64().ok_or("id_token has no exp")?;
    if exp + SKEW_SECS <= x.now {
        return Err("id_token expired");
    }
    if claims["iat"].as_u64().is_some_and(|iat| iat > x.now + SKEW_SECS) {
        return Err("id_token issued in the future");
    }
    match claims["nonce"].as_str() {
        Some(n) if !x.nonce.is_empty() && crate::auth::ct_eq(n.as_bytes(), x.nonce.as_bytes()) => {}
        _ => return Err("id_token nonce does not match"),
    }
    if claims["sub"].as_str().is_none_or(str::is_empty) {
        return Err("id_token has no sub");
    }
    Ok(claims)
}

/// Check an ID token against the issuer's (cached) keys.
pub async fn verify_id_token(edge: &Arc<Edge>, d: &Discovery, token: &str, x: &Expect<'_>) -> Result<Value, String> {
    let kid = token.split('.').next().and_then(unb64).and_then(|b| serde_json::from_slice::<Value>(&b).ok()).and_then(|h| h["kid"].as_str().map(str::to_string));
    let keys = jwks(edge, &d.jwks_uri, kid.as_deref()).await?;
    check_id_token(token, &keys, x).map_err(str::to_string)
}

/// The claims `/userinfo` answers for an access token.
pub async fn userinfo(edge: &Arc<Edge>, d: &Discovery, access_token: &str) -> Result<Value, String> {
    let url = d.userinfo_endpoint.as_deref().ok_or("the issuer has no userinfo endpoint")?;
    let v = get_json(edge, url, Some(access_token)).await.map_err(|e| format!("userinfo: {e}"))?;
    if v["sub"].as_str().is_none_or(str::is_empty) {
        return Err("userinfo has no sub".into());
    }
    Ok(v)
}

/// The groups of a claim: an array of strings, or one string.
fn groups_of(v: &Value) -> Vec<String> {
    match v {
        Value::Array(list) => list.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Value::String(s) if !s.is_empty() => vec![s.clone()],
        _ => Vec::new(),
    }
}

/// The identity in a provider's claims. An e-mail address is kept only when
/// the provider says it verified it (`email_verified: true`), or the
/// settings trust the provider's addresses (`trust_email`); without that,
/// rules on addresses and domains cannot match, and groups still can.
pub fn identity(claims: &Value, groups_claim: &str, trust_email: bool) -> Identity {
    let text = |k: &str| claims[k].as_str().map(str::trim).unwrap_or_default().to_string();
    let verified = trust_email || crate::oauth::email_verified(claims);
    let email = text("email").to_ascii_lowercase();
    let email = if verified && email.contains('@') && email.len() <= 254 && !email.chars().any(char::is_whitespace) { email } else { String::new() };
    let mut groups: Vec<String> = groups_of(&claims[groups_claim]).into_iter().filter(|g| !g.is_empty() && g.len() <= 128 && !g.chars().any(char::is_control)).collect();
    groups.dedup();
    let name = text("name").chars().filter(|c| !c.is_control()).take(128).collect();
    Identity { sub: text("sub").chars().take(256).collect(), email, name, groups }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::access::keys::b64;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};

    fn issuer_key() -> (EcdsaKeyPair, Value) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng).unwrap();
        let p = pair.public_key().as_ref().to_vec();
        let jwks = serde_json::json!({ "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k1", "x": b64(&p[1..33]), "y": b64(&p[33..]) }] });
        (pair, jwks)
    }

    fn token(pair: &EcdsaKeyPair, claims: &Value) -> String {
        let input = format!("{}.{}", b64(br#"{"alg":"ES256","kid":"k1"}"#), b64(claims.to_string().as_bytes()));
        let sig = pair.sign(&ring::rand::SystemRandom::new(), input.as_bytes()).unwrap();
        format!("{input}.{}", b64(sig.as_ref()))
    }

    #[test]
    fn an_id_token_must_be_for_us_from_the_issuer_fresh_and_with_our_nonce() {
        let (pair, jwks) = issuer_key();
        let now = 1_800_000_000;
        let x = Expect { issuer: "https://auth.example.com", client_id: "access", nonce: "n1", now };
        let good = serde_json::json!({ "iss": "https://auth.example.com", "aud": "access", "sub": "u1", "exp": now + 300, "iat": now, "nonce": "n1", "email": "A@Example.com", "email_verified": true });
        let claims = check_id_token(&token(&pair, &good), &jwks, &x).unwrap();
        assert_eq!(identity(&claims, "groups", false).email, "a@example.com");
        let with = |k: &str, v: Value| {
            let mut c = good.clone();
            c[k] = v;
            check_id_token(&token(&pair, &c), &jwks, &x)
        };
        assert_eq!(with("aud", "other".into()).unwrap_err(), "id_token aud is not this client");
        assert!(with("aud", serde_json::json!(["access", "other"])).is_err(), "several audiences need azp");
        assert!(with("aud", serde_json::json!(["access"])).is_ok());
        assert_eq!(with("iss", "https://evil.example.com".into()).unwrap_err(), "id_token iss is not the issuer");
        assert_eq!(with("nonce", "n2".into()).unwrap_err(), "id_token nonce does not match");
        assert_eq!(with("nonce", Value::Null).unwrap_err(), "id_token nonce does not match");
        assert_eq!(with("exp", (now - 3600).into()).unwrap_err(), "id_token expired");
        assert_eq!(with("iat", (now + 3600).into()).unwrap_err(), "id_token issued in the future");
        assert_eq!(with("sub", "".into()).unwrap_err(), "id_token has no sub");
        // another key, the same claims
        let (other, _) = issuer_key();
        assert!(check_id_token(&token(&other, &good), &jwks, &x).is_err());
        // an unsigned token
        let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), b64(good.to_string().as_bytes()));
        assert!(check_id_token(&none, &jwks, &x).is_err());
    }

    #[test]
    fn an_unverified_address_does_not_count_and_groups_come_from_the_named_claim() {
        let id = identity(&serde_json::json!({ "sub": "u", "email": "a@example.com", "email_verified": false, "role": "admin" }), "role", false);
        assert_eq!(id.email, "");
        assert_eq!(id.groups, vec!["admin".to_string()]);
        let id = identity(&serde_json::json!({ "sub": "u", "email": "a@example.com", "groups": ["a", "b", 3] }), "groups", false);
        assert_eq!(id.email, "", "a provider that does not say it checked the address is not taken at its word");
        assert_eq!(id.groups, vec!["a".to_string(), "b".to_string()]);
        let id = identity(&serde_json::json!({ "sub": "u", "email": "A@example.com" }), "groups", true);
        assert_eq!(id.email, "a@example.com", "unless the settings trust the provider's addresses");
    }
}
