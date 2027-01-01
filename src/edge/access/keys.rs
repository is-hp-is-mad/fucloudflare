//! The account's Access settings and signing keys, and what is signed with
//! them: the visitors' `fucf_access` cookies (compact JWS, ES256) and the
//! short-lived values a sign-in passes around (state, grant, the flow
//! cookie), sealed with an HMAC derived from the same keys.
//!
//! Both the settings and the keys are replicated to every node (each newest
//! wins as a whole), so any node can start a sign-in that another finishes,
//! and any node can check any cookie. The settings' `client_secret` and the
//! private keys are never answered by the API, logged or printed by `Debug`;
//! the fleet's own exports and the administrators' backup carry them, as
//! they carry the DKIM key.

use super::app::Identity;
use crate::sync::SyncMeta;
use base64::Engine;
use ring::rand::SecureRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

/// The scopes asked for when the settings name none.
pub const DEFAULT_SCOPES: &str = "openid email profile";
/// At most so many keys are kept: the current one and those still in their grace.
pub const MAX_KEYS: usize = 3;
/// How long a replaced key stays valid when the rotation names no grace.
pub const DEFAULT_GRACE_SECS: u64 = 24 * 3600;
/// The longest grace: as long as the longest session.
pub const MAX_GRACE_SECS: u64 = super::app::MAX_SESSION_SECS;

pub(crate) fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn unb64(s: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s).ok()
}

/// `n` random bytes in base64url, or `None` if the system has no randomness.
pub fn random(n: usize) -> Option<String> {
    let mut bytes = vec![0u8; n];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(b64(&bytes))
}

// ------------------------------------------------------------ settings ----

/// The account's Access settings, as stored.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessSettings {
    /// The host name of this fleet that runs sign-ins
    /// (`/cdn-cgi/access/login` and `/callback`); empty: the issuer's host.
    pub team_host: String,
    /// The OpenID Connect issuer (its discovery document is read from
    /// `{issuer}/.well-known/openid-configuration`).
    pub issuer: String,
    pub client_id: String,
    /// Write-only: the API answers `has_client_secret` instead.
    pub client_secret: String,
    /// Space-separated; empty: [`DEFAULT_SCOPES`].
    pub scopes: String,
    /// Take the issuer's `email` as verified even when it does not say
    /// `email_verified: true` (off by default: only for an issuer that does
    /// check its users' addresses). Left out while off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trust_email: bool,
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// Written out by hand so that the secret never lands in a log line.
impl std::fmt::Debug for AccessSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessSettings")
            .field("team_host", &self.team_host)
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &if self.client_secret.is_empty() { "" } else { "<redacted>" })
            .field("scopes", &self.scopes)
            .field("trust_email", &self.trust_email)
            .finish()
    }
}

/// The settings a sign-in runs with: defaults filled in.
#[derive(Clone, PartialEq)]
pub struct Effective {
    pub team_host: String,
    /// Without a trailing slash.
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub trust_email: bool,
}

impl std::fmt::Debug for Effective {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Effective").field("team_host", &self.team_host).field("issuer", &self.issuer).field("client_id", &self.client_id).finish()
    }
}

impl Effective {
    /// Where the identity provider sends visitors back.
    pub fn redirect_uri(&self) -> String {
        format!("https://{}/cdn-cgi/access/callback", self.team_host)
    }
}

/// The host of a URL (lowercase, without port), if it has one.
pub fn url_host(url: &str) -> Option<String> {
    let uri: hyper::Uri = url.parse().ok()?;
    uri.host().map(|h| h.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase()).filter(|h| !h.is_empty())
}

/// Is this a loopback host (where a plain `http://` issuer is allowed, for tests and local providers)?
pub fn is_loopback(host: &str) -> bool {
    host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// The settings Access runs with, or `None` while there is no issuer or no
/// client: every sign-in then fails closed. This is the one place that
/// turns what is stored into what is used, so a built-in identity provider
/// can later supply defaults here.
pub fn effective(stored: Option<&AccessSettings>) -> Option<Effective> {
    let s = stored?;
    let issuer = s.issuer.trim().trim_end_matches('/').to_string();
    let client_id = s.client_id.trim().to_string();
    if issuer.is_empty() || client_id.is_empty() {
        return None;
    }
    let team_host = match s.team_host.trim() {
        "" => url_host(&issuer)?,
        h => h.trim_end_matches('.').to_ascii_lowercase(),
    };
    let scopes = match s.scopes.split_whitespace().collect::<Vec<_>>() {
        v if v.is_empty() => DEFAULT_SCOPES.to_string(),
        v => v.join(" "),
    };
    Some(Effective { team_host, issuer, client_id, client_secret: s.client_secret.clone(), scopes, trust_email: s.trust_email })
}

/// Check and tidy settings about to be stored. Errors never repeat the secret.
pub fn validate(s: &mut AccessSettings) -> Result<(), String> {
    s.issuer = s.issuer.trim().trim_end_matches('/').to_string();
    s.client_id = s.client_id.trim().to_string();
    s.client_secret = s.client_secret.trim().to_string();
    s.scopes = s.scopes.split_whitespace().collect::<Vec<_>>().join(" ");
    s.team_host = s.team_host.trim().trim_end_matches('.').to_ascii_lowercase();
    if !s.issuer.is_empty() {
        let ok_scheme = s.issuer.starts_with("https://") || (s.issuer.starts_with("http://") && url_host(&s.issuer).is_some_and(|h| is_loopback(&h)));
        if !ok_scheme || s.issuer.len() > 512 || s.issuer.contains(['?', '#']) || s.issuer.chars().any(|c| c.is_whitespace() || c.is_control()) || url_host(&s.issuer).is_none() {
            return Err("issuer: an https:// URL without query or fragment, at most 512 characters (http:// only on a loopback address)".into());
        }
    }
    let printable = |v: &str| v.chars().all(|c| c.is_ascii_graphic());
    if s.client_id.len() > 256 || !printable(&s.client_id) {
        return Err("client_id: at most 256 printable characters, no spaces".into());
    }
    if s.client_secret.len() > 512 || !printable(&s.client_secret) {
        return Err("client_secret: at most 512 printable characters, no spaces".into());
    }
    if s.scopes.len() > 512 || !printable(&s.scopes.replace(' ', "")) {
        return Err("scopes: space-separated words, at most 512 characters".into());
    }
    if !s.scopes.is_empty() && !s.scopes.split(' ').any(|w| w == "openid") {
        return Err("scopes: must include openid".into());
    }
    if !s.team_host.is_empty() {
        let host = crate::dns::wire::normalize_name(&s.team_host).map_err(|e| format!("team_host: {e}"))?;
        if host.contains(['*', '_']) {
            return Err("team_host: one host name of this fleet".into());
        }
        s.team_host = host;
    }
    Ok(())
}

/// What the API shows of the settings: never the secret.
pub fn public(s: Option<&AccessSettings>) -> Value {
    let s = s.cloned().unwrap_or_default();
    let eff = effective(Some(&s));
    serde_json::json!({
        "team_host": s.team_host,
        "issuer": s.issuer,
        "client_id": s.client_id,
        "has_client_secret": !s.client_secret.is_empty(),
        "scopes": s.scopes,
        "trust_email": s.trust_email,
        "modified_on": s.modified_on,
        "effective": eff.map(|e| serde_json::json!({
            "team_host": e.team_host,
            "issuer": e.issuer,
            "scopes": e.scopes,
            "redirect_uri": e.redirect_uri(),
        })),
    })
}

// ---------------------------------------------------------------- keys ----

/// The account's Access signing keys, as stored.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessKeys {
    /// The current key first.
    pub keys: Vec<AccessKey>,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl std::fmt::Debug for AccessKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessKeys").field("keys", &self.keys).finish()
    }
}

/// One P-256 key.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessKey {
    pub kid: String,
    /// The PKCS#8 document, base64url. Never answered by the API.
    pub pkcs8: String,
    /// The public key (uncompressed point, base64url), only where `pkcs8`
    /// was withheld: what an accelerate node started with a credential
    /// gets, which checks sessions and signs nothing (crate::withheld).
    /// Left out otherwise, so the configuration version stays the same.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub public: String,
    pub created_on: String,
    /// Unix seconds after which the key no longer counts (0: the current key).
    pub retires_at: u64,
}

impl std::fmt::Debug for AccessKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessKey").field("kid", &self.kid).field("retires_at", &self.retires_at).field("pkcs8", &"<redacted>").finish()
    }
}

/// A new key, or `None` if the system has no randomness.
pub fn new_key(now_rfc3339: String) -> Option<AccessKey> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng).ok()?;
    Some(AccessKey { kid: random(12)?, pkcs8: b64(pkcs8.as_ref()), public: String::new(), created_on: now_rfc3339, retires_at: 0 })
}

/// `key` without its private part: its public key in place of it (see
/// [`AccessKey::public`]). One that is that already stays as it is; one
/// whose private part does not parse loses it all the same.
pub fn verify_only(key: &mut AccessKey) {
    if key.pkcs8.is_empty() {
        return;
    }
    let rng = ring::rand::SystemRandom::new();
    if let Some(pair) = unb64(&key.pkcs8).and_then(|der| EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).ok()) {
        key.public = b64(pair.public_key().as_ref());
    }
    key.pkcs8.clear();
}

/// `keys` with a new current key: the one it replaces stays valid for
/// `grace` seconds, keys past their grace go.
pub fn rotate(keys: &AccessKeys, now: u64, grace: u64, now_rfc3339: String) -> Option<AccessKeys> {
    let fresh = new_key(now_rfc3339)?;
    let mut kept: Vec<AccessKey> = keys
        .keys
        .iter()
        .cloned()
        .map(|mut k| {
            if k.retires_at == 0 {
                k.retires_at = now + grace;
            }
            k
        })
        .filter(|k| k.retires_at > now)
        .collect();
    kept.sort_by(|a, b| b.retires_at.cmp(&a.retires_at));
    kept.truncate(MAX_KEYS - 1);
    kept.insert(0, fresh);
    Some(AccessKeys { keys: kept, sync: SyncMeta::default() })
}

/// What the API shows of the keys: ids and times, never a private key.
pub fn keys_public(keys: Option<&AccessKeys>) -> Value {
    let list: Vec<Value> = keys
        .map(|k| k.keys.iter().map(|k| serde_json::json!({ "kid": k.kid, "created_on": k.created_on, "current": k.retires_at == 0, "retires_at": (k.retires_at > 0).then_some(k.retires_at) })).collect())
        .unwrap_or_default();
    serde_json::json!({ "keys": list })
}

/// One parsed key, ready to sign and check (or only to check, where the
/// private key was withheld from this node).
pub struct Signer {
    pub kid: String,
    pair: Option<EcdsaKeyPair>,
    /// Uncompressed point (0x04 || x || y).
    public: Vec<u8>,
    /// For the sealed values of a sign-in (state, grant, flow cookie).
    mac: Option<ring::hmac::Key>,
    pub retires_at: u64,
}

/// The parsed keys of a configuration snapshot, the current one first.
#[derive(Default)]
pub struct Keyring {
    pub keys: Vec<Signer>,
}

impl Keyring {
    /// Parse what is stored; keys that do not parse are left out.
    pub fn build(keys: Option<&AccessKeys>) -> Keyring {
        let rng = ring::rand::SystemRandom::new();
        let parsed = keys
            .map(|k| k.keys.as_slice())
            .unwrap_or_default()
            .iter()
            .filter_map(|k| {
                if k.pkcs8.is_empty() {
                    // withheld: checks sessions, signs and seals nothing
                    let public = unb64(&k.public).filter(|p| p.len() == 65)?;
                    return Some(Signer { kid: k.kid.clone(), pair: None, public, mac: None, retires_at: k.retires_at });
                }
                let der = unb64(&k.pkcs8)?;
                let pair = EcdsaKeyPair::from_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &der, &rng).ok()?;
                let digest = ring::digest::digest(&ring::digest::SHA256, &[b"fucf-access-seal-v1:".as_slice(), &der].concat());
                Some(Signer {
                    kid: k.kid.clone(),
                    public: pair.public_key().as_ref().to_vec(),
                    pair: Some(pair),
                    mac: Some(ring::hmac::Key::new(ring::hmac::HMAC_SHA256, digest.as_ref())),
                    retires_at: k.retires_at,
                })
            })
            .collect();
        Keyring { keys: parsed }
    }

    /// The key that signs now (none on a node the private keys were withheld from).
    pub fn current(&self) -> Option<&Signer> {
        self.keys.iter().find(|k| k.retires_at == 0 && k.pair.is_some())
    }

    /// As a node has it that the private keys were withheld from.
    #[cfg(test)]
    pub fn public_only(&self) -> Keyring {
        let keys = self.keys.iter().map(|k| Signer { kid: k.kid.clone(), pair: None, public: k.public.clone(), mac: None, retires_at: k.retires_at });
        Keyring { keys: keys.collect() }
    }

    /// The keys whose signatures count at `now`.
    fn valid(&self, now: u64) -> impl Iterator<Item = &Signer> {
        self.keys.iter().filter(move |k| k.retires_at == 0 || now < k.retires_at)
    }

    /// The JSON Web Key Set of the keys that count at `now`.
    pub fn jwks(&self, now: u64) -> Value {
        let keys: Vec<Value> = self
            .valid(now)
            .filter(|k| k.public.len() == 65)
            .map(|k| serde_json::json!({ "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": k.kid, "x": b64(&k.public[1..33]), "y": b64(&k.public[33..]) }))
            .collect();
        serde_json::json!({ "keys": keys })
    }

    /// A compact JWS (ES256) of `claims` with the current key.
    pub fn sign_jws(&self, claims: &Value) -> Option<String> {
        let key = self.current()?;
        let header = serde_json::json!({ "alg": "ES256", "kid": key.kid, "typ": "JWT" });
        let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
        let sig = key.pair.as_ref()?.sign(&ring::rand::SystemRandom::new(), input.as_bytes()).ok()?;
        Some(format!("{input}.{}", b64(sig.as_ref())))
    }

    /// The claims of a JWS one of the valid keys made (nothing else is
    /// checked here: expiry and audience are the caller's).
    pub fn verify_jws(&self, token: &str, now: u64) -> Option<Value> {
        if token.len() > 8192 {
            return None;
        }
        let mut parts = token.split('.');
        let (h, c, s) = (parts.next()?, parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        let header: Value = serde_json::from_slice(&unb64(h)?).ok()?;
        if header["alg"] != "ES256" {
            return None;
        }
        let kid = header["kid"].as_str()?;
        let key = self.valid(now).find(|k| k.kid == kid)?;
        let sig = unb64(s)?;
        signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &key.public).verify(format!("{h}.{c}").as_bytes(), &sig).ok()?;
        serde_json::from_slice(&unb64(c)?).ok()
    }

    /// `value` sealed for `purpose` (one sealed for another purpose never
    /// opens): base64url JSON, a dot, and the tag.
    pub fn seal<T: Serialize>(&self, purpose: &str, value: &T) -> Option<String> {
        let key = self.current()?;
        let body = b64(&serde_json::to_vec(value).ok()?);
        let tag = ring::hmac::sign(key.mac.as_ref()?, format!("{purpose}\n{body}").as_bytes());
        Some(format!("{body}.{}", b64(tag.as_ref())))
    }

    /// What [`Keyring::seal`] sealed for `purpose` with a key valid at `now`.
    pub fn open<T: DeserializeOwned>(&self, purpose: &str, sealed: &str, now: u64) -> Option<T> {
        if sealed.len() > 8192 {
            return None;
        }
        let (body, tag) = sealed.split_once('.')?;
        let tag = unb64(tag)?;
        let message = format!("{purpose}\n{body}");
        self.valid(now).find(|k| k.mac.as_ref().is_some_and(|mac| ring::hmac::verify(mac, message.as_bytes(), &tag).is_ok()))?;
        serde_json::from_slice(&unb64(body)?).ok()
    }
}

// ------------------------------------------------------------- cookies ----

/// What a `fucf_access` cookie says, once its signature checked out.
///
/// One host has one such cookie, but may have several applications behind
/// it (`/admin` and `/billing`, say): the cookie names each one it was
/// granted for in `aud`, with when that one's session ends in `apps`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Session {
    pub iss: String,
    pub aud: Vec<String>,
    #[serde(flatten)]
    pub identity: Identity,
    /// The application the latest sign-in was for. Left out while there are
    /// sign-in rules (super::rules): a build that does not know them cannot
    /// read a session without it, and so lets nobody past them, while
    /// whoever checks the token themselves goes by `aud`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub app: String,
    /// The end of each application's session (Unix seconds), by app id.
    #[serde(default)]
    pub apps: BTreeMap<String, u64>,
    /// The host the cookie was set on.
    pub host: String,
    pub iat: u64,
    /// The latest end of any of its sessions.
    pub exp: u64,
    #[serde(default)]
    pub typ: String,
    /// What the auth service said of the sign-in, for the rules
    /// (super::rules); a session from before there were any has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fucf: Option<super::rules::Sign>,
}

/// The `typ` of an app's session token (other things this key signs carry another).
pub const SESSION_TYP: &str = "app";

impl Session {
    /// When the session for `app` ends; 0: it has none.
    pub fn ends(&self, app: &str) -> u64 {
        if !self.aud.iter().any(|a| a == app) {
            return 0;
        }
        self.apps.get(app).copied().unwrap_or(self.exp).min(self.exp)
    }
}

/// The session of `token` on `host` at `now`, whatever application it is
/// for (its signature, type, host and times checked).
pub fn read_session(ring: &Keyring, token: &str, host: &str, now: u64) -> Option<Session> {
    let claims = ring.verify_jws(token, now)?;
    let s: Session = serde_json::from_value(claims).ok()?;
    let fits = s.typ == SESSION_TYP && s.host == host && now < s.exp && s.iat <= now + 60 && !s.identity.sub.is_empty();
    fits.then_some(s)
}

/// The session of `token` when it is one for `app` on `host` at `now`.
pub fn check_session(ring: &Keyring, token: &str, app: &str, host: &str, now: u64) -> Option<Session> {
    read_session(ring, token, host, now).filter(|s| now < s.ends(app))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ring_with(keys: &AccessKeys) -> Keyring {
        Keyring::build(Some(keys))
    }

    fn one_key() -> AccessKeys {
        AccessKeys { keys: vec![new_key("2026-01-01T00:00:00Z".into()).unwrap()], sync: SyncMeta::default() }
    }

    #[test]
    fn a_session_opens_only_for_its_app_host_and_time() {
        let keys = one_key();
        let ring = ring_with(&keys);
        let now = 1_800_000_000;
        let claims = serde_json::json!({ "iss": "https://team.example.com", "aud": ["app1"], "sub": "u1", "email": "a@example.com", "app": "app1", "host": "app.example.com", "iat": now, "exp": now + 3600, "typ": SESSION_TYP });
        let token = ring.sign_jws(&claims).unwrap();
        assert_eq!(check_session(&ring, &token, "app1", "app.example.com", now + 10).unwrap().identity.email, "a@example.com");
        assert!(check_session(&ring, &token, "app2", "app.example.com", now).is_none(), "another app");
        assert!(check_session(&ring, &token, "app1", "other.example.com", now).is_none(), "another host");
        assert!(check_session(&ring, &token, "app1", "app.example.com", now + 3600).is_none(), "expired");
        // forged: payload changed, signature kept
        let parts: Vec<&str> = token.split('.').collect();
        let evil = serde_json::json!({ "iss": "x", "aud": ["app1"], "sub": "root", "app": "app1", "host": "app.example.com", "iat": now, "exp": now + 99999, "typ": SESSION_TYP });
        let forged = format!("{}.{}.{}", parts[0], b64(evil.to_string().as_bytes()), parts[2]);
        assert!(check_session(&ring, &forged, "app1", "app.example.com", now).is_none());
        // signed by another key
        let other = ring_with(&one_key());
        assert!(check_session(&other, &token, "app1", "app.example.com", now).is_none());
        // alg none
        let none = format!("{}.{}.", b64(br#"{"alg":"none"}"#), parts[1]);
        assert!(check_session(&ring, &none, "app1", "app.example.com", now).is_none());
    }

    #[test]
    fn a_rotated_key_counts_until_its_grace_ends() {
        let keys = one_key();
        let old = ring_with(&keys);
        let now = 1_800_000_000;
        let token = old.sign_jws(&serde_json::json!({ "x": 1 })).unwrap();
        let sealed = old.seal("grant", &serde_json::json!({ "y": 2 })).unwrap();
        let rotated = rotate(&keys, now, 3600, "t".into()).unwrap();
        assert_eq!(rotated.keys.len(), 2);
        assert_eq!(rotated.keys[0].retires_at, 0);
        let ring = ring_with(&rotated);
        assert_ne!(ring.current().unwrap().kid, old.current().unwrap().kid);
        assert!(ring.verify_jws(&token, now + 10).is_some());
        assert!(ring.open::<Value>("grant", &sealed, now + 10).is_some());
        assert!(ring.verify_jws(&token, now + 3600).is_none(), "the grace is over");
        assert_eq!(ring.jwks(now)["keys"].as_array().unwrap().len(), 2);
        assert_eq!(ring.jwks(now + 3600)["keys"].as_array().unwrap().len(), 1);
        // rotating again and again keeps at most MAX_KEYS
        let mut k = rotated;
        for i in 0..5 {
            k = rotate(&k, now + i, 3600, "t".into()).unwrap();
        }
        assert!(k.keys.len() <= MAX_KEYS);
    }

    #[test]
    fn a_sealed_value_opens_only_for_its_purpose_and_untouched() {
        let ring = ring_with(&one_key());
        let sealed = ring.seal("state", &serde_json::json!({ "app": "a" })).unwrap();
        assert!(ring.open::<Value>("state", &sealed, 0).is_some());
        assert!(ring.open::<Value>("grant", &sealed, 0).is_none(), "a state is no grant");
        let (body, tag) = sealed.split_once('.').unwrap();
        let tampered = format!("{}.{tag}", b64(br#"{"app":"b"}"#));
        assert!(ring.open::<Value>("state", &tampered, 0).is_none());
        assert!(ring.open::<Value>("state", &format!("{body}.AAAA"), 0).is_none());
        assert!(ring.open::<Value>("state", "garbage", 0).is_none());
        assert!(Keyring::default().seal("state", &1).is_none(), "no key, nothing sealed");
    }

    #[test]
    fn settings_are_checked_and_defaults_filled_in() {
        let mut s = AccessSettings { issuer: "https://auth.example.com/".into(), client_id: "access".into(), ..Default::default() };
        validate(&mut s).unwrap();
        let e = effective(Some(&s)).unwrap();
        assert_eq!(e.issuer, "https://auth.example.com");
        assert_eq!(e.team_host, "auth.example.com");
        assert_eq!(e.scopes, DEFAULT_SCOPES);
        assert_eq!(e.redirect_uri(), "https://auth.example.com/cdn-cgi/access/callback");
        for bad in ["http://auth.example.com", "ftp://x", "https://a.example.com/?x=1", "https://a b"] {
            let mut s = AccessSettings { issuer: bad.into(), ..Default::default() };
            assert!(validate(&mut s).is_err(), "{bad}");
        }
        let mut s = AccessSettings { issuer: "http://127.0.0.1:8080".into(), scopes: "email".into(), ..Default::default() };
        assert!(validate(&mut s).is_err(), "openid is needed");
        let mut s = AccessSettings { issuer: "https://auth.example.com".into(), team_host: "*.example.com".into(), ..Default::default() };
        assert!(validate(&mut s).is_err());
        assert!(effective(Some(&AccessSettings { issuer: "https://auth.example.com".into(), ..Default::default() })).is_none(), "no client, no sign-in");
        let printed = format!("{:?}", AccessSettings { client_secret: "test-secret-value".into(), ..Default::default() });
        assert!(!printed.contains("test-secret-value"));
        assert!(!format!("{:?}", one_key()).contains("pkcs8\": \""));
    }
}
