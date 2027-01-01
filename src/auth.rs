//! Accounts of the management panel: users with passwords, two-step
//! verification (TOTP, with single-use backup codes), passkeys (WebAuthn),
//! sessions and an audit trail.
//!
//! All of it lives in one file in the data directory of the node that
//! serves the panel (accounts.json). It is not part of the configuration
//! and is never handed to replicas. The API token keeps working next to it:
//! it is what the fleet's tooling and the replicas use, and it has every
//! right.
//!
//! Passwords are stored as PBKDF2-HMAC-SHA256 hashes, backup codes and
//! session tokens as SHA-256 digests (both are long random strings); TOTP
//! secrets have to be kept as they are.

use crate::acme::{b64, sha256, unb64};
use crate::sync::{unix_ms, DomainDelta, HlcClock, SyncMeta, SyncProvider};
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

#[cfg(not(test))]
const KDF_ROUNDS: u32 = 600_000;
#[cfg(test)]
const KDF_ROUNDS: u32 = 1_000;
const SESSION_DAYS: i64 = 30;
/// A session nobody used for this long ends, however long it had left.
pub const SESSION_IDLE_SECS: i64 = 7 * 86400;
/// How often a session in use tells the other nodes it is (its last use
/// travels with replication, so an idle check anywhere sees it).
const SESSION_SEEN_SYNC_SECS: i64 = 3600;
const SESSION_PREFIX: &str = "fucf_s_";
/// Wrong passwords in a row before an account is locked for a while.
const FREE_ATTEMPTS: u32 = 5;
/// How long `failed` wrong attempts in a row lock what they were made at, if they do yet.
fn lock_secs(failed: u32) -> Option<i64> {
    (failed >= FREE_ATTEMPTS).then(|| (60i64 << (failed - FREE_ATTEMPTS).min(4)).min(900))
}
const BACKUP_CODES: usize = 10;
/// How long a login waits for its second step, and a passkey ceremony for its answer.
const PENDING_SECS: i64 = 300;
/// How long the code that hands an OAuth sign-in over to the panel lives:
/// the panel redeems it the moment it loads, so a minute is plenty.
pub const OAUTH_HANDOFF_SECS: i64 = 60;
/// The kind letter of those codes, so no other pending ticket passes for one.
const OAUTH_HANDOFF_KIND: char = 'o';
const AUDIT_KEPT: usize = 300;

fn now() -> i64 {
    chrono::Utc::now().timestamp()
}

/// The time now, in unix seconds.
pub fn unix_now() -> i64 {
    now()
}

/// SHA-256 of `bytes`, in hex.
pub fn digest_hex(bytes: &[u8]) -> String {
    hex(&sha256(bytes))
}

pub(crate) fn random(len: usize) -> Vec<u8> {
    let mut bytes = vec![0u8; len];
    ring::rand::SystemRandom::new().fill(&mut bytes).expect("the system has randomness");
    bytes
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Write a file holding secrets so that only its owner can read it on Unix.
pub fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    create_private(path)?.write_all(bytes)
}

/// Write `bytes` to `path` in place of what was there, so that a crash or a
/// power cut leaves either the old file or the new one, never an empty or
/// half-written one: written to a file beside it, flushed to the disk,
/// renamed over it, and the rename itself flushed (the directory).
pub fn replace_private(path: &std::path::Path, tmp: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut file = create_private(tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(tmp, path)?;
    sync_dir(path);
    Ok(())
}

/// Flush the directory holding `path` (what a rename into it changed).
pub fn sync_dir(path: &std::path::Path) {
    #[cfg(unix)]
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        if let Ok(d) = std::fs::File::open(dir) {
            let _ = d.sync_all();
        }
    }
}

/// The file [`write_private`] writes, opened (emptied) for whoever writes it a piece at a time.
pub fn create_private(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let file = opts.open(path)?;
    #[cfg(unix)]
    std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    Ok(file)
}

/// Make `dir` (and its parents) and keep it to its owner: the stores keep
/// tenants' data in it, which nobody else on the machine reads.
pub fn private_dir(dir: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
    Ok(())
}

// ------------------------------------------------------------ passwords ----

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PasswordHash {
    salt: String,
    rounds: u32,
    hash: String,
}

impl PasswordHash {
    fn of(password: &str) -> PasswordHash {
        let salt = random(16);
        let mut out = [0u8; 32];
        let rounds = NonZeroU32::new(KDF_ROUNDS).expect("not zero");
        ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, &salt, password.as_bytes(), &mut out);
        PasswordHash { salt: b64(&salt), rounds: KDF_ROUNDS, hash: b64(&out) }
    }

    fn matches(&self, password: &str) -> bool {
        let (Some(salt), Some(hash), Some(rounds)) = (unb64(&self.salt), unb64(&self.hash), NonZeroU32::new(self.rounds)) else { return false };
        ring::pbkdf2::verify(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, &salt, password.as_bytes(), &hash).is_ok()
    }
}

fn check_password(password: &str, email: &str) -> Result<(), AuthError> {
    if password.chars().count() < 8 {
        return Err(AuthError::weak("a password has at least 8 characters"));
    }
    if password.len() > 256 {
        return Err(AuthError::weak("a password has at most 256 bytes"));
    }
    if password.eq_ignore_ascii_case(email) {
        return Err(AuthError::weak("the password must not be the e-mail address"));
    }
    Ok(())
}

/// Characters picked evenly from an alphabet.
fn random_text(alphabet: &[u8], len: usize) -> String {
    // bytes that would favour the start of the alphabet are dropped
    let fair = 256 - 256 % alphabet.len();
    random(len * 4 + 32).into_iter().filter(|b| (*b as usize) < fair).take(len).map(|b| alphabet[b as usize % alphabet.len()] as char).collect()
}

/// A password nobody chose: 20 characters without look-alikes.
pub fn random_password() -> String {
    random_text(b"abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789", 20)
}

fn normalize_email(email: &str) -> Result<String, AuthError> {
    let email = email.trim().to_ascii_lowercase();
    let valid = email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty() && domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.') && !domain.contains('@')
        });
    if valid {
        Ok(email)
    } else {
        Err(AuthError::invalid("that is not an e-mail address"))
    }
}

// ----------------------------------------------------------------- TOTP ----

const BASE32: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32(bytes: &[u8]) -> String {
    let (mut out, mut acc, mut bits) = (String::new(), 0u32, 0);
    for b in bytes {
        acc = acc << 8 | *b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[(acc >> bits & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[(acc << (5 - bits) & 31) as usize] as char);
    }
    out
}

fn unbase32(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes().filter(|c| *c != b'=' && *c != b' ') {
        acc = acc << 5 | BASE32.iter().position(|b| *b == c.to_ascii_uppercase())? as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// The six digits of RFC 6238 (HMAC-SHA1, 30 second steps) for a step.
/// Percent-encode all but the unreserved characters (RFC 3986), for the
/// otpauth:// label and issuer.
fn uri_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn totp_code(secret: &[u8], step: u64) -> String {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let mac = ring::hmac::sign(&key, &step.to_be_bytes());
    let mac = mac.as_ref();
    let at = (mac[mac.len() - 1] & 0x0f) as usize;
    let number = u32::from_be_bytes([mac[at] & 0x7f, mac[at + 1], mac[at + 2], mac[at + 3]]);
    format!("{:06}", number % 1_000_000)
}

/// The code an authenticator app shows for this secret now.
#[cfg(test)]
pub(crate) fn totp_now(secret: &str) -> String {
    totp_code(&unbase32(secret).unwrap(), (now() / 30) as u64)
}

/// The step a code belongs to, if it is one of now, just before or just
/// after (clocks differ a little).
fn totp_step(secret: &[u8], code: &str, at: i64) -> Option<u64> {
    let code: String = code.chars().filter(|c| c.is_ascii_digit()).collect();
    let current = (at.max(0) as u64) / 30;
    [current, current.saturating_sub(1), current + 1].into_iter().find(|step| code.len() == 6 && ct_eq(totp_code(secret, *step).as_bytes(), code.as_bytes()))
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Totp {
    /// Base32, as authenticator apps take it.
    secret: String,
    /// Confirmed with a code: from then on the second step is asked for.
    enabled: bool,
    /// The last step a code was accepted for: a code works once.
    last_step: u64,
}

fn backup_code() -> String {
    let text = random_text(b"abcdefghjkmnpqrstuvwxyz23456789", 10);
    format!("{}-{}", &text[..5], &text[5..])
}

fn backup_digest(code: &str) -> String {
    let plain: String = code.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_lowercase()).collect();
    hex(&sha256(plain.as_bytes()))
}

// ------------------------------------------------------------- passkeys ----

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Passkey {
    /// Credential id (base64url).
    id: String,
    name: String,
    /// COSE algorithm: -7 ES256, -8 EdDSA, -257 RS256.
    alg: i64,
    /// Public key as the browser hands it out (SubjectPublicKeyInfo, base64url).
    key: String,
    sign_count: u32,
    created_on: String,
    #[serde(default)]
    last_used_on: Option<String>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    sync: SyncMeta,
}

/// What a browser returns from navigator.credentials.create().
#[derive(Debug, Clone, Deserialize)]
pub struct Registration {
    pub id: String,
    pub public_key: String,
    pub alg: i64,
    pub client_data: String,
    pub authenticator_data: String,
    #[serde(default)]
    pub name: String,
}

/// What a browser returns from navigator.credentials.get().
#[derive(Debug, Clone, Deserialize)]
pub struct Assertion {
    pub id: String,
    pub client_data: String,
    pub authenticator_data: String,
    pub signature: String,
}

/// The relying party of a ceremony: taken from the origin the browser
/// reports, which must be the panel's own (or localhost, for a panel
/// reached on the node itself).
fn relying_party(origin: &str, panel_host: Option<&str>) -> Option<String> {
    let (scheme, rest) = origin.split_once("://")?;
    let authority = rest.split('/').next()?;
    let host = match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    };
    let host = host.to_ascii_lowercase();
    let allowed = (host == "localhost" && (scheme == "http" || scheme == "https")) || (scheme == "https" && panel_host == Some(host.as_str()));
    allowed.then_some(host)
}

/// Check what the browser says it signed: the kind of ceremony, an origin
/// of ours. Returns the challenge it answered and the relying party.
fn client_data(raw: &[u8], kind: &str, panel_host: Option<&str>) -> Result<(String, String), AuthError> {
    let data: Value = serde_json::from_slice(raw).map_err(|_| AuthError::passkey("the client data is not JSON"))?;
    if data["type"] != kind {
        return Err(AuthError::passkey("the client data is for another kind of ceremony"));
    }
    if data.get("crossOrigin").and_then(Value::as_bool) == Some(true) {
        return Err(AuthError::passkey("passkeys cannot be used from another frame"));
    }
    let origin = data["origin"].as_str().unwrap_or_default();
    let rp = relying_party(origin, panel_host).ok_or_else(|| AuthError::passkey(format!("passkeys do not work from {origin}: open the panel under its own host name")))?;
    Ok((answered_challenge(data["challenge"].as_str().unwrap_or_default()), rp))
}

/// The browser writes the challenge into the client data as base64url of the
/// bytes it was given; the panel hands it our (text) challenge as UTF-8 bytes.
/// Anything that does not decode that way is taken as it is (and will not match).
fn answered_challenge(field: &str) -> String {
    unb64(field).and_then(|raw| String::from_utf8(raw).ok()).filter(|s| s.starts_with(PENDING_PREFIX)).unwrap_or_else(|| field.to_string())
}

/// Check the authenticator data: made for this relying party, with the
/// user present (and verified, where that is asked for). Returns the counter.
fn authenticator_data(raw: &[u8], rp: &str, verified: bool) -> Result<u32, AuthError> {
    if raw.len() < 37 || raw[..32] != sha256(rp.as_bytes()) {
        return Err(AuthError::passkey("the passkey answered for another site"));
    }
    if raw[32] & 0x01 == 0 {
        return Err(AuthError::passkey("the passkey did not confirm that its user is present"));
    }
    if verified && raw[32] & 0x04 == 0 {
        return Err(AuthError::passkey("the passkey did not verify its user (PIN, fingerprint, face)"));
    }
    Ok(u32::from_be_bytes([raw[33], raw[34], raw[35], raw[36]]))
}

/// Verify a passkey's signature over the authenticator data and the client data.
fn verify_signature(alg: i64, spki: &[u8], authenticator_data: &[u8], client_data: &[u8], signature: &[u8]) -> Result<(), AuthError> {
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1, ED25519, RSA_PKCS1_2048_8192_SHA256};
    let mut signed = authenticator_data.to_vec();
    signed.extend_from_slice(&sha256(client_data));
    let tail = |n: usize| spki.len().checked_sub(n).map(|at| &spki[at..]);
    let verified = match alg {
        -7 => tail(65).filter(|point| point[0] == 4).is_some_and(|point| UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point).verify(&signed, signature).is_ok()),
        -8 => tail(32).is_some_and(|key| UnparsedPublicKey::new(&ED25519, key).verify(&signed, signature).is_ok()),
        -257 => {
            // SubjectPublicKeyInfo: SEQUENCE { algorithm, BIT STRING { RSAPublicKey } }
            let key = crate::edge::tls::der(spki)
                .and_then(|(_, body, _)| crate::edge::tls::der(body))
                .and_then(|(_, _, rest)| crate::edge::tls::der(rest))
                .and_then(|(tag, bits, _)| bits.get(1..).filter(|_| tag == 3));
            key.is_some_and(|key| UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key).verify(&signed, signature).is_ok())
        }
        _ => return Err(AuthError::passkey("this kind of passkey is not supported (ES256, EdDSA and RS256 are)")),
    };
    verified.then_some(()).ok_or_else(|| AuthError::passkey("the passkey's signature does not verify"))
}

// --------------------------------------------------------------- errors ----

#[derive(Debug, Clone, PartialEq)]
pub struct AuthError {
    /// 400, 401, 403, 404, 409 or 429.
    pub status: u16,
    /// Stable across wordings; the panel has its own texts for them.
    pub code: u32,
    pub message: String,
}

impl AuthError {
    fn new(status: u16, code: u32, message: impl Into<String>) -> AuthError {
        AuthError { status, code, message: message.into() }
    }
    fn credentials() -> AuthError {
        AuthError::new(401, 2001, "wrong e-mail address or password")
    }
    fn locked(secs: i64) -> AuthError {
        AuthError::new(429, 2002, format!("too many wrong attempts: try again in {secs} s"))
    }
    fn second_step(message: &str) -> AuthError {
        AuthError::new(401, 2003, message)
    }
    fn expired() -> AuthError {
        AuthError::new(401, 2004, "that took too long: sign in again")
    }
    fn disabled() -> AuthError {
        AuthError::new(403, 2005, "this account is disabled")
    }
    pub fn passkey(message: impl Into<String>) -> AuthError {
        AuthError::new(400, 2008, message)
    }
    fn weak(message: &str) -> AuthError {
        AuthError::new(400, 2009, message)
    }
    pub fn invalid(message: impl Into<String>) -> AuthError {
        AuthError::new(400, 2011, message)
    }
    fn not_found() -> AuthError {
        AuthError::new(404, 2012, "no such user")
    }
    fn conflict(message: &str) -> AuthError {
        AuthError::new(409, 2013, message)
    }
}

// ---------------------------------------------------------------- users ----

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Everything, users and nodes included.
    Admin,
    /// The configuration: zones, records, rules, workers.
    Editor,
    /// Looks, and changes nothing but its own account.
    #[default]
    Viewer,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Editor => "editor",
            Role::Viewer => "viewer",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct User {
    id: String,
    email: String,
    role: Role,
    #[serde(default)]
    disabled: bool,
    password: PasswordHash,
    /// Set for passwords somebody else chose (or generated).
    #[serde(default)]
    must_change_password: bool,
    #[serde(default)]
    totp: Option<Totp>,
    /// Digests of the backup codes that are left.
    #[serde(default)]
    backup_codes: Vec<String>,
    #[serde(default)]
    passkeys: Vec<Passkey>,
    created_on: String,
    #[serde(default)]
    last_login_on: Option<String>,
    /// Wrong passwords in a row, and until when the lock they brought holds
    /// (see [`Accounts::held_until`]: anybody who knows the e-mail address can
    /// bring it about).
    #[serde(default)]
    failed: u32,
    #[serde(default)]
    locked_until: i64,
    /// The same for wrong second steps, which only somebody past the first
    /// step can make: that lock holds for everybody.
    #[serde(default)]
    second_failed: u32,
    #[serde(default)]
    second_locked_until: i64,
    /// Digest of the Global API Key (X-Auth-Email + X-Auth-Key), if one was made.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    api_key: Option<String>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    sync: SyncMeta,
}

impl User {
    fn two_factor(&self) -> bool {
        self.totp.as_ref().is_some_and(|t| t.enabled)
    }

    fn view(&self) -> Value {
        json!({
            "id": self.id, "email": self.email, "role": self.role, "disabled": self.disabled,
            "two_factor": self.two_factor(), "passkeys": self.passkeys.len(), "must_change_password": self.must_change_password,
            "created_on": self.created_on, "last_login_on": self.last_login_on, "locked": self.locked_until.max(self.second_locked_until) > now(),
            "api_key": self.api_key.is_some(),
        })
    }

    fn unlock(&mut self) {
        (self.failed, self.locked_until, self.second_failed, self.second_locked_until) = (0, 0, 0, 0);
    }
}

/// Why a panel session token was not taken ([`Accounts::session_miss`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionMiss {
    /// This node has no such session: never had it, or it was signed out.
    Unknown,
    /// This node holds no accounts at all (an accelerate node).
    NoAccounts,
    /// Past its last day.
    Expired,
    /// Unused for longer than [`SESSION_IDLE_SECS`].
    Idle,
    /// Its user is gone or disabled.
    User,
}

impl SessionMiss {
    pub fn as_str(self) -> &'static str {
        match self {
            SessionMiss::Unknown => "unknown",
            SessionMiss::NoAccounts => "no_accounts",
            SessionMiss::Expired => "expired",
            SessionMiss::Idle => "idle",
            SessionMiss::User => "user",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Session {
    /// What the session is called in lists (not the secret).
    id: String,
    /// Digest of the token.
    digest: String,
    user_id: String,
    created: i64,
    last_seen: i64,
    expires: i64,
    ip: String,
    agent: String,
    /// How it was opened: password, password+totp, password+backup_code, password+passkey, passkey.
    #[serde(default)]
    method: String,
    /// Opened through single sign-on at the fleet's own auth service: whose
    /// account there, and how that was signed in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on: Option<SignOn>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    sync: SyncMeta,
}

/// The sign-in at the auth service a panel session stands on, for the
/// sign-in rules (crate::edge::access::rules).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SignOn {
    /// The account's id there.
    pub sub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sign: Option<crate::edge::access::rules::Sign>,
}

/// A panel session that came through single sign-on ([`Accounts::signed_on`]).
pub struct SignedOn {
    pub created: u64,
    /// None: at another provider, or by a build that did not keep it.
    pub on: Option<SignOn>,
}

/// An API token (Cloudflare style): what it may do is in its policies.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ApiToken {
    id: String,
    /// Digest of the value (the value itself is shown once).
    digest: String,
    user_id: String,
    name: String,
    /// active or disabled
    status: String,
    #[serde(default)]
    policies: Vec<crate::tokens::Policy>,
    #[serde(default)]
    condition: crate::tokens::Condition,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_before: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    expires_on: Option<String>,
    issued_on: String,
    modified_on: String,
    #[serde(default)]
    last_used: i64,
    /// Set for an agent's grant (crate::mcp_auth): who asked for it, as the
    /// agent named itself and where it was sent back to. Such a token is
    /// taken only by the MCP endpoint and the API requests its tools make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent: Option<String>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    sync: SyncMeta,
}

impl ApiToken {
    fn view(&self) -> Value {
        json!({
            "id": self.id, "name": self.name, "status": self.status, "issued_on": self.issued_on,
            "modified_on": self.modified_on, "not_before": self.not_before, "expires_on": self.expires_on,
            "last_used_on": (self.last_used > 0).then(|| crate::store::rfc3339(self.last_used)),
            "policies": self.policies, "condition": self.condition, "agent": self.agent,
        })
    }
}

/// What a token is to become (create, or update with PUT). On a PUT a
/// field left out stays as it was; the limits (`condition`, `not_before`,
/// `expires_on`) are taken away only by naming them, as `null` (or an
/// empty condition or time), so that a PUT of a new name or status never
/// lifts them by the way.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct TokenSpec {
    pub name: Option<String>,
    pub status: Option<String>,
    pub policies: Option<Vec<crate::tokens::Policy>>,
    /// `None`: not given; `Some(None)`: given as `null`.
    #[serde(deserialize_with = "given")]
    pub condition: Option<Option<crate::tokens::Condition>>,
    #[serde(deserialize_with = "given")]
    pub not_before: Option<Option<String>>,
    #[serde(deserialize_with = "given")]
    pub expires_on: Option<Option<String>>,
}

/// A field that is there, `null` or not (with `#[serde(default)]`, one
/// that is not there stays `None`).
fn given<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<Option<T>>, D::Error> {
    Option::<T>::deserialize(d).map(Some)
}

/// An RFC 3339 time as kept (UTC, seconds); empty means none.
fn token_time(what: &str, v: Option<String>) -> Result<Option<String>, AuthError> {
    match v.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => chrono::DateTime::parse_from_rfc3339(&v)
            .map(|t| Some(t.with_timezone(&chrono::Utc).format("%Y-%m-%dT%H:%M:%SZ").to_string()))
            .map_err(|_| AuthError::invalid(format!("{what} must be an RFC 3339 time like 2030-01-01T00:00:00Z"))),
    }
}

fn token_secs(v: &Option<String>) -> Option<i64> {
    v.as_deref().and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok()).map(|t| t.timestamp())
}

const TOKENS_PER_USER: usize = 50;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEntry {
    #[serde(default)]
    id: String,
    at: String,
    actor: String,
    action: String,
    #[serde(default)]
    detail: String,
    #[serde(default)]
    ip: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    sync: SyncMeta,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ClusterSecret {
    pub key_b64: String,
    pub created_ms: u64,
    pub node: String,
}

impl ClusterSecret {
    /// Lowest `(created_ms, node)` wins so all peers converge deterministically
    /// onto one cluster secret.
    fn preferred_over(&self, other: &Self) -> bool {
        (self.created_ms, self.node.as_str()) < (other.created_ms, other.node.as_str())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OAuthConfig {
    pub enabled: bool,
    pub issuer_url: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: String,
    pub auto_provision: bool,
    pub default_role: Role,
    pub redirect_base_url: String,
    /// Take the issuer's `email` as verified even when it does not say
    /// `email_verified: true` (off by default: only for an issuer that does
    /// check its users' addresses). Left out while off.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub trust_email: bool,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OAuthStateClaims {
    state: String,
    nonce: String,
    code_verifier: String,
    exp: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Data {
    users: Vec<User>,
    sessions: Vec<Session>,
    audit: Vec<AuditEntry>,
    #[serde(default)]
    oauth_config: OAuthConfig,
    #[serde(default)]
    epoch: String,
    #[serde(default)]
    local_rev: u64,
    #[serde(default)]
    gc_floor_rev: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cluster_secret: Option<ClusterSecret>,
    #[serde(default)]
    deleted_users: BTreeMap<String, SyncMeta>,
    #[serde(default)]
    deleted_passkeys: BTreeMap<String, SyncMeta>,
    #[serde(default)]
    deleted_sessions: BTreeMap<String, SyncMeta>,
    #[serde(default)]
    tokens: Vec<ApiToken>,
    #[serde(default)]
    deleted_tokens: BTreeMap<String, SyncMeta>,
    #[serde(default)]
    spent_jti: BTreeMap<String, i64>,
    #[serde(default)]
    spent_jti_rev: BTreeMap<String, u64>,
    #[serde(default)]
    ticket_wrong: BTreeMap<String, (u32, i64)>,
    #[serde(default)]
    ticket_wrong_rev: BTreeMap<String, u64>,
}

/// Who a request comes from.
#[derive(Debug, Clone)]
pub struct Principal {
    /// None for the API token.
    pub user_id: Option<String>,
    pub email: String,
    pub role: Role,
    pub session_id: Option<String>,
    pub must_change_password: bool,
    /// How the request was let in.
    pub via: Via,
    /// For a user's API token: what it may do.
    pub grant: Option<Arc<crate::tokens::Grant>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Via {
    /// Signed in to the panel.
    Session,
    /// The fleet's own API token.
    System,
    /// A user's API token.
    Token,
    /// A user's Global API Key.
    ApiKey,
    /// An agent's grant (crate::mcp_auth): what its owner may do, through MCP only.
    Agent,
    /// An accelerate node's credential (crate::fleetkey): its own sync, as
    /// the node it names, and nothing else (see [`Principal::accelerate_node`]).
    Accelerate,
}

impl Principal {
    /// Whether what this may do is narrowed by a token's policies: an API
    /// token, or an agent's grant that its owner gave policies to.
    pub fn scoped(&self) -> bool {
        match self.via {
            Via::Token => true,
            Via::Agent => self.grant.as_ref().is_some_and(|g| !g.policies.is_empty()),
            _ => false,
        }
    }

    /// The accelerate node `node`, by its credential.
    pub fn accelerate(node: String) -> Principal {
        Principal {
            user_id: None,
            email: format!("accelerate:{node}"),
            role: Role::Admin,
            session_id: None,
            must_change_password: false,
            via: Via::Accelerate,
            grant: None,
        }
    }

    /// The node an accelerate credential binds this caller to.
    pub fn accelerate_node(&self) -> Option<&str> {
        (self.via == Via::Accelerate).then(|| self.email.strip_prefix("accelerate:")).flatten()
    }

    /// The API token: the fleet's own tooling.
    pub fn system() -> Principal {
        Principal {
            user_id: None,
            email: "api-token".into(),
            role: Role::Admin,
            session_id: None,
            must_change_password: false,
            via: Via::System,
            grant: None,
        }
    }
}

/// Where a request comes from, for the records.
#[derive(Debug, Clone, Default)]
pub struct Client {
    pub ip: String,
    pub agent: String,
}

#[derive(Debug)]
pub enum Login {
    /// Signed in: the session token and the user.
    Session(String, Value),
    /// The password was right; now the second step, within a few minutes.
    SecondStep { ticket: String, methods: Vec<&'static str> },
}

/// Proof for the second step.
pub enum Proof {
    Totp(String),
    BackupCode(String),
    Passkey(Assertion),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingClaims {
    jti: String,
    k: char,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uid: Option<String>,
    /// For a single sign-on under way: the sign-in it stands on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on: Option<SignOn>,
    exp: i64,
}

const PENDING_PREFIX: &str = "fucf_p1.";
const DURABLE_TOMBSTONE_TTL_MS: u64 = 30 * 86_400_000;
const SESSION_TOMBSTONE_TTL_MS: u64 = 3_600_000;

fn pending_key(cluster_secret: &[u8]) -> ring::hmac::Key {
    let derived = sha256(&[b"fucf-pending-v1:", cluster_secret].concat());
    ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &derived)
}

fn seal_pending(secret: &[u8], kind: char, uid: Option<&str>, on: Option<SignOn>, exp: i64) -> String {
    let claims = PendingClaims {
        jti: b64(&random(16)),
        k: kind,
        uid: uid.map(str::to_string),
        on,
        exp,
    };
    let payload = b64(&serde_json::to_vec(&claims).unwrap_or_default());
    let tag = ring::hmac::sign(&pending_key(secret), payload.as_bytes());
    format!("{PENDING_PREFIX}{payload}.{}", b64(tag.as_ref()))
}

fn verify_pending_token(secret: &[u8], token: &str, expected_kind: char) -> Option<PendingClaims> {
    let rest = token.strip_prefix(PENDING_PREFIX)?;
    let (payload, sig_b64) = rest.split_once('.')?;
    let sig = unb64(sig_b64)?;
    ring::hmac::verify(&pending_key(secret), payload.as_bytes(), &sig).ok()?;
    let bytes = unb64(payload)?;
    let claims: PendingClaims = serde_json::from_slice(&bytes).ok()?;
    (claims.k == expected_kind && claims.exp > now()).then_some(claims)
}

struct PersistState {
    path: Option<PathBuf>,
    data: Arc<Mutex<Data>>,
    persist_lock: Mutex<()>,
    dirty_gen: AtomicU64,
    persisted_gen: AtomicU64,
    notify: tokio::sync::Notify,
    started: AtomicBool,
}

impl PersistState {
    fn write_bytes_if_newer(&self, bytes: &[u8], target_gen: u64) {
        let Some(path) = &self.path else {
            self.persisted_gen.fetch_max(target_gen, Ordering::AcqRel);
            return;
        };
        let _guard = self.persist_lock.lock().unwrap();
        if self.persisted_gen.load(Ordering::Acquire) >= target_gen {
            return;
        }
        let tmp = path.with_extension("json.tmp");
        let written = (|| -> std::io::Result<()> {
            replace_private(path, &tmp, bytes)
        })();
        if let Err(e) = written {
            tracing::error!("cannot save {}: {e}", path.display());
        } else {
            self.persisted_gen.fetch_max(target_gen, Ordering::AcqRel);
        }
    }

    fn save_snapshot(&self, snapshot: &Data, target_gen: u64) {
        if self.path.is_none() {
            self.persisted_gen.fetch_max(target_gen, Ordering::AcqRel);
            return;
        }
        let bytes = serde_json::to_vec(snapshot).unwrap_or_default();
        self.write_bytes_if_newer(&bytes, target_gen);
    }

    fn kick_async(self: &Arc<Self>) {
        self.dirty_gen.fetch_add(1, Ordering::AcqRel);
        if self.path.is_none() {
            return;
        }
        if !self.started.load(Ordering::Acquire) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                if !self.started.swap(true, Ordering::AcqRel) {
                    let st = self.clone();
                    handle.spawn(async move { st.run_writer().await });
                }
            }
        }
        self.notify.notify_one();
    }

    async fn run_writer(self: Arc<Self>) {
        loop {
            self.notify.notified().await;
            loop {
                let target_gen = self.dirty_gen.load(Ordering::Acquire);
                if self.persisted_gen.load(Ordering::Acquire) >= target_gen {
                    break;
                }
                let snapshot = self.data.lock().unwrap().clone();
                let st = self.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    st.save_snapshot(&snapshot, target_gen);
                })
                .await;
            }
        }
    }
}

pub struct Accounts {
    #[cfg_attr(not(test), allow(dead_code))]
    path: Option<PathBuf>,
    /// Host name the panel is published under: the only origin passkeys work from.
    panel_host: Option<String>,
    read_only: AtomicBool,
    data: Arc<Mutex<Data>>,
    writer: Arc<PersistState>,
    changed: tokio::sync::watch::Sender<()>,
    clock: Arc<HlcClock>,
    sync_node_id: RwLock<String>,
    /// Wrong sign-ins by address, whatever account they named (this node's
    /// own count; see [`IpFailures`]).
    ip_failures: IpFailures,
}

/// Wrong sign-ins an address may make in [`IP_WINDOW`], whatever accounts
/// they name, before it may not sign in at all for [`IP_LOCK`]: the lock of
/// each account does not stop one address from trying a few passwords on
/// many accounts. An IPv6 address counts with its /64.
const IP_FREE_FAILURES: u32 = 20;
const IP_WINDOW: i64 = 15 * 60;
const IP_LOCK: i64 = 15 * 60;
/// At most so many addresses are counted; past it, those not counting toward
/// a lock go first.
const IP_TRACKED: usize = 10_000;

#[derive(Default)]
struct IpFailures(Mutex<HashMap<String, (i64, u32, i64)>>);

/// Whom an address is counted as: an IPv4 address itself, an IPv6 one with
/// its /64 (one customer's, who can use any address in it).
pub(crate) fn address_key(ip: &str) -> Option<String> {
    match ip.parse::<std::net::IpAddr>().ok()?.to_canonical() {
        std::net::IpAddr::V4(v4) => Some(v4.to_string()),
        std::net::IpAddr::V6(v6) => {
            let s = v6.segments();
            Some(format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3]))
        }
    }
}

impl IpFailures {

    /// Seconds the address must still wait, if it is locked out.
    fn locked(&self, ip: &str, now: i64) -> Option<i64> {
        let key = address_key(ip)?;
        let map = self.0.lock().unwrap();
        map.get(&key).map(|&(_, _, until)| until - now).filter(|&left| left > 0)
    }

    /// The wrong sign-ins of the address in the window it is in.
    fn count(&self, ip: &str, now: i64) -> u32 {
        let Some(key) = address_key(ip) else { return 0 };
        self.0.lock().unwrap().get(&key).filter(|(since, _, _)| now - since < IP_WINDOW).map_or(0, |&(_, count, _)| count)
    }

    fn failed(&self, ip: &str, now: i64) {
        let Some(key) = address_key(ip) else { return };
        let mut map = self.0.lock().unwrap();
        if map.len() >= IP_TRACKED && !map.contains_key(&key) {
            map.retain(|_, (since, _, until)| *until > now || now - *since < IP_WINDOW);
            if map.len() >= IP_TRACKED {
                map.retain(|_, (_, count, until)| *until > now || *count >= IP_FREE_FAILURES / 2);
            }
            if map.len() >= IP_TRACKED {
                return;
            }
        }
        let entry = map.entry(key).or_insert((now, 0, 0));
        if now - entry.0 >= IP_WINDOW {
            *entry = (now, 0, entry.2);
        }
        entry.1 += 1;
        if entry.1 >= IP_FREE_FAILURES {
            entry.2 = now + IP_LOCK;
        }
    }
}

fn stamp_acc(d: &mut Data, clock: &HlcClock, node: &str, deleted: bool) -> SyncMeta {
    d.local_rev = d.local_rev.saturating_add(1);
    clock.stamp(node, deleted, d.local_rev)
}

fn normalize_loaded_accounts(d: &mut Data, clock: &HlcClock) {
    if d.epoch.is_empty() {
        d.epoch = uuid::Uuid::new_v4().simple().to_string();
    }
    let mut max_ver = (0u64, 0u64);
    let mut bump = |m: &mut SyncMeta| {
        if m.is_unset() {
            m.updated_ms = 1;
            m.node = "legacy".into();
        }
        if (m.updated_ms, m.seq) > max_ver {
            max_ver = (m.updated_ms, m.seq);
        }
        if m.local_rev == 0 {
            d.local_rev = d.local_rev.saturating_add(1);
            m.local_rev = d.local_rev;
        } else if m.local_rev > d.local_rev {
            d.local_rev = m.local_rev;
        }
    };
    for u in &mut d.users {
        bump(&mut u.sync);
        for p in &mut u.passkeys {
            bump(&mut p.sync);
        }
    }
    for s in &mut d.sessions {
        bump(&mut s.sync);
    }
    for e in &mut d.audit {
        if e.id.is_empty() {
            let sig = sha256(format!("{}|{}|{}|{}|{}", e.at, e.actor, e.action, e.detail, e.ip).as_bytes());
            e.id = hex(&sig[..16]);
        }
        bump(&mut e.sync);
    }
    for m in d.deleted_users.values_mut() {
        m.deleted = true;
        bump(m);
    }
    for m in d.deleted_passkeys.values_mut() {
        m.deleted = true;
        bump(m);
    }
    for m in d.deleted_sessions.values_mut() {
        m.deleted = true;
        bump(m);
    }
    for t in &mut d.tokens {
        bump(&mut t.sync);
    }
    for m in d.deleted_tokens.values_mut() {
        m.deleted = true;
        bump(m);
    }
    for jti in d.spent_jti.keys() {
        d.spent_jti_rev.entry(jti.clone()).or_insert_with(|| {
            d.local_rev = d.local_rev.saturating_add(1);
            d.local_rev
        });
    }
    for jti in d.ticket_wrong.keys() {
        d.ticket_wrong_rev.entry(jti.clone()).or_insert_with(|| {
            d.local_rev = d.local_rev.saturating_add(1);
            d.local_rev
        });
    }
    clock.advance_floor(max_ver.0, max_ver.1);
}

fn gc_account_state(d: &mut Data, now_secs: i64, now_ms: u64) {
    d.spent_jti.retain(|jti, exp| {
        let keep = *exp > now_secs;
        if !keep {
            d.spent_jti_rev.remove(jti);
        }
        keep
    });
    d.ticket_wrong.retain(|jti, (_, exp)| {
        let keep = *exp > now_secs;
        if !keep {
            d.ticket_wrong_rev.remove(jti);
        }
        keep
    });
    d.deleted_users.retain(|_, m| {
        let keep = now_ms.saturating_sub(m.updated_ms) <= DURABLE_TOMBSTONE_TTL_MS;
        if !keep {
            d.gc_floor_rev = d.gc_floor_rev.max(m.local_rev);
        }
        keep
    });
    d.deleted_passkeys.retain(|_, m| {
        let keep = now_ms.saturating_sub(m.updated_ms) <= DURABLE_TOMBSTONE_TTL_MS;
        if !keep {
            d.gc_floor_rev = d.gc_floor_rev.max(m.local_rev);
        }
        keep
    });
    d.deleted_sessions.retain(|_, m| {
        let keep = now_ms.saturating_sub(m.updated_ms) <= SESSION_TOMBSTONE_TTL_MS;
        if !keep {
            d.gc_floor_rev = d.gc_floor_rev.max(m.local_rev);
        }
        keep
    });
    d.deleted_tokens.retain(|_, m| {
        let keep = now_ms.saturating_sub(m.updated_ms) <= DURABLE_TOMBSTONE_TTL_MS;
        if !keep {
            d.gc_floor_rev = d.gc_floor_rev.max(m.local_rev);
        }
        keep
    });
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct AccountsDeltaPayload {
    #[serde(skip_serializing_if = "Option::is_none")]
    cluster_secret: Option<ClusterSecret>,
    #[serde(skip_serializing_if = "Option::is_none")]
    oauth_config: Option<OAuthConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    users: Vec<User>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    sessions: Vec<Session>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    audit: Vec<AuditEntry>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    deleted_users: BTreeMap<String, SyncMeta>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    deleted_passkeys: BTreeMap<String, SyncMeta>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    deleted_sessions: BTreeMap<String, SyncMeta>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tokens: Vec<ApiToken>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    deleted_tokens: BTreeMap<String, SyncMeta>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    spent_jti: BTreeMap<String, i64>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    ticket_wrong: BTreeMap<String, (u32, i64)>,
}

impl Accounts {
    pub fn open(path: PathBuf, panel_host: Option<String>) -> Accounts {
        let clock = Arc::new(HlcClock::default());
        let mut data = match std::fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes).unwrap_or_else(|e| {
                // kept aside: the next save would otherwise write over the only copy
                let aside = path.with_extension(format!("json.unreadable-{}", chrono::Utc::now().timestamp()));
                let kept = std::fs::copy(&path, &aside).is_ok();
                tracing::error!(
                    "cannot read {}: {e}; starting without accounts until the other nodes send theirs{}",
                    path.display(),
                    if kept { format!(" (the unreadable file is kept as {})", aside.display()) } else { String::new() }
                );
                Data::default()
            }),
            Err(_) => Data::default(),
        };
        normalize_loaded_accounts(&mut data, &clock);
        let sync_node_id = crate::sync::resolve_sync_node_id(path.parent(), "local");
        let data = Arc::new(Mutex::new(data));
        let writer = Arc::new(PersistState {
            path: Some(path.clone()),
            data: data.clone(),
            persist_lock: Mutex::default(),
            dirty_gen: AtomicU64::new(0),
            persisted_gen: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
            started: AtomicBool::new(false),
        });
        Accounts {
            path: Some(path),
            panel_host,
            read_only: AtomicBool::new(false),
            data,
            writer,
            changed: tokio::sync::watch::channel(()).0,
            clock,
            sync_node_id: RwLock::new(sync_node_id),
            ip_failures: IpFailures::default(),
        }
    }

    /// Ephemeral in-memory accounts (`--role accelerate`). Never reads or writes
    /// `accounts.json` and rejects local mutations with `ReadOnly` (`409`).
    pub fn open_ephemeral(panel_host: Option<String>) -> Accounts {
        let clock = Arc::new(HlcClock::default());
        let mut data = Data::default();
        normalize_loaded_accounts(&mut data, &clock);
        let sync_node_id = crate::sync::resolve_sync_node_id(None, "local");
        let data = Arc::new(Mutex::new(data));
        let writer = Arc::new(PersistState {
            path: None,
            data: data.clone(),
            persist_lock: Mutex::default(),
            dirty_gen: AtomicU64::new(0),
            persisted_gen: AtomicU64::new(0),
            notify: tokio::sync::Notify::new(),
            started: AtomicBool::new(false),
        });
        Accounts {
            path: None,
            panel_host,
            read_only: AtomicBool::new(true),
            data,
            writer,
            changed: tokio::sync::watch::channel(()).0,
            clock,
            sync_node_id: RwLock::new(sync_node_id),
            ip_failures: IpFailures::default(),
        }
    }

    pub fn set_sync_identity(&self, clock: Arc<HlcClock>, node_id: String) {
        let (ms, seq) = self.clock.current();
        clock.advance_floor(ms, seq);
        *self.sync_node_id.write().unwrap() = node_id;
        // Keep internal clock synchronized to shared floor; updates use `self.clock`.
        let (cms, cseq) = clock.current();
        self.clock.advance_floor(cms, cseq);
    }

    /// Initialize a deterministic cluster secret from the shared fleet API token
    /// if no cluster secret has been persisted or synced yet.
    pub fn set_api_token_secret(&self, api_token: &str) {
        let mut d = self.data.lock().unwrap();
        if d.cluster_secret.is_none() {
            let key = sha256(&[b"fucf-cluster:", api_token.as_bytes()].concat());
            d.cluster_secret = Some(ClusterSecret { key_b64: b64(&key), created_ms: 1, node: "token".into() });
        }
    }

    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    pub fn spawn_writer(&self) {
        if self.writer.path.is_none() {
            return;
        }
        if !self.writer.started.swap(true, Ordering::AcqRel) {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let w = self.writer.clone();
                handle.spawn(async move { w.run_writer().await });
            }
        }
    }

    pub fn flush_blocking(&self) {
        let target_gen = self.writer.dirty_gen.load(Ordering::Acquire);
        if self.writer.persisted_gen.load(Ordering::Acquire) >= target_gen {
            return;
        }
        let snapshot = self.data.lock().unwrap().clone();
        self.writer.save_snapshot(&snapshot, target_gen);
    }

    fn sync_node(&self) -> String {
        self.sync_node_id.read().unwrap().clone()
    }

    fn cluster_secret_bytes(&self) -> Vec<u8> {
        let mut d = self.data.lock().unwrap();
        if let Some(cs) = &d.cluster_secret {
            if let Some(bytes) = unb64(&cs.key_b64) {
                return bytes;
            }
        }
        let raw = random(32);
        let cs = ClusterSecret {
            key_b64: b64(&raw),
            created_ms: unix_ms().max(2),
            node: self.sync_node(),
        };
        d.cluster_secret = Some(cs);
        raw
    }

    fn check_writable(&self) -> Result<(), AuthError> {
        if self.read_only.load(Ordering::Relaxed) {
            Err(AuthError::new(409, 1003, "this node is in accelerate mode; make changes on a peer node"))
        } else {
            Ok(())
        }
    }

    fn commit_snapshot(&self, snapshot: Data) {
        let gen = self.writer.dirty_gen.fetch_add(1, Ordering::AcqRel) + 1;
        self.writer.save_snapshot(&snapshot, gen);
        self.changed.send_replace(());
    }

    fn record(data: &mut Data, clock: &HlcClock, node: &str, actor: &str, action: &str, detail: impl Into<String>, ip: &str) {
        let sync = stamp_acc(data, clock, node, false);
        data.audit.push(AuditEntry {
            id: uuid::Uuid::new_v4().simple().to_string(),
            at: crate::store::now(),
            actor: actor.to_string(),
            action: action.to_string(),
            detail: detail.into(),
            ip: ip.to_string(),
            sync,
        });
        let excess = data.audit.len().saturating_sub(AUDIT_KEPT);
        data.audit.drain(..excess);
    }

    fn hold_pending(&self, kind: char, uid: Option<&str>) -> String {
        self.hold_pending_on(kind, uid, None)
    }

    fn hold_pending_on(&self, kind: char, uid: Option<&str>, on: Option<SignOn>) -> String {
        let secret = self.cluster_secret_bytes();
        seal_pending(&secret, kind, uid, on, now() + PENDING_SECS)
    }

    fn verify_pending(&self, token: &str, expected_kind: char) -> Option<PendingClaims> {
        let secret = self.cluster_secret_bytes();
        verify_pending_token(&secret, token, expected_kind)
    }

    /// Is there anybody who can sign in? Until then the panel only offers
    /// to set up the first account.
    pub fn initialized(&self) -> bool {
        !self.data.lock().unwrap().users.is_empty()
    }

    /// Add a user. Without a password one is made up and returned -- once;
    /// the user is asked to change it after signing in.
    pub fn create_user(&self, email: &str, role: Role, password: Option<&str>, actor: &str, client: &Client) -> Result<(Value, Option<String>), AuthError> {
        self.check_writable()?;
        let email = normalize_email(email)?;
        let generated = password.is_none().then(random_password);
        let password = password.map(String::from).or(generated.clone()).unwrap_or_default();
        check_password(&password, &email)?;
        let hash = PasswordHash::of(&password);
        let node = self.sync_node();
        let snapshot = {
            let mut data = self.data.lock().unwrap();
            if data.users.iter().any(|u| u.email == email) {
                return Err(AuthError::conflict("there is a user with this e-mail address already"));
            }
            let uid = uuid::Uuid::new_v4().simple().to_string();
            let sync = stamp_acc(&mut data, &self.clock, &node, false);
            data.deleted_users.remove(&uid);
            let user = User {
                id: uid,
                email: email.clone(),
                role,
                disabled: false,
                password: hash,
                must_change_password: actor != email,
                totp: None,
                backup_codes: Vec::new(),
                passkeys: Vec::new(),
                created_on: crate::store::now(),
                last_login_on: None,
                failed: 0,
                locked_until: 0,
                second_failed: 0,
                second_locked_until: 0,
                api_key: None,
                sync,
            };
            let view = user.view();
            data.users.push(user);
            Self::record(&mut data, &self.clock, &node, actor, "user.create", format!("{email} ({})", role.name()), &client.ip);
            (view, data.clone())
        };
        let (view, snap) = snapshot;
        self.commit_snapshot(snap);
        Ok((view, generated))
    }

    pub fn users(&self) -> Vec<Value> {
        self.data.lock().unwrap().users.iter().map(User::view).collect()
    }

    /// Change a user: role, disabled; a new generated password (returned
    /// once); two-step verification and passkeys taken off (for somebody
    /// who lost them).
    #[allow(clippy::too_many_arguments)]
    pub fn update_user(
        &self,
        id: &str,
        role: Option<Role>,
        disabled: Option<bool>,
        reset_password: bool,
        reset_two_factor: bool,
        actor: &Principal,
        client: &Client,
    ) -> Result<(Value, Option<String>), AuthError> {
        self.check_writable()?;
        let generated = reset_password.then(random_password);
        let hash = generated.as_deref().map(PasswordHash::of);
        let node = self.sync_node();
        let (view, snap_opt) = {
            let mut data = self.data.lock().unwrap();
            let admins = data.users.iter().filter(|u| u.role == Role::Admin && !u.disabled).count();
            let idx = data.users.iter().position(|u| u.id == id).ok_or_else(AuthError::not_found)?;
            let own = actor.user_id.as_deref() == Some(id);
            let loses_admin = data.users[idx].role == Role::Admin
                && !data.users[idx].disabled
                && (role.is_some_and(|r| r != Role::Admin) || disabled == Some(true));
            if loses_admin && (own || admins <= 1) {
                return Err(AuthError::conflict(if own { "you cannot take the administrator role from yourself" } else { "this is the only administrator" }));
            }
            let mut changes = Vec::new();
            let mut removed_passkeys = Vec::new();
            {
                let user = &mut data.users[idx];
                if let Some(role) = role.filter(|r| *r != user.role) {
                    user.role = role;
                    changes.push(format!("role {}", role.name()));
                }
                if let Some(disabled) = disabled.filter(|d| *d != user.disabled) {
                    user.disabled = disabled;
                    changes.push(if disabled { "disabled" } else { "enabled" }.to_string());
                }
                if let Some(hash) = hash {
                    (user.password, user.must_change_password) = (hash, true);
                    user.unlock();
                    changes.push("password reset".into());
                    if user.api_key.take().is_some() {
                        changes.push("the Global API Key removed".into());
                    }
                }
            }
            if reset_password {
                let revoked = Self::revoke_tokens(&mut data, &self.clock, &node, id, false);
                if revoked > 0 {
                    changes.push(format!("{revoked} API token(s) revoked"));
                }
            }
            {
                let user = &mut data.users[idx];
                if reset_two_factor {
                    (user.totp, user.backup_codes) = (None, Vec::new());
                    removed_passkeys = user.passkeys.drain(..).map(|p| p.id).collect();
                    changes.push("two-step verification and passkeys removed".into());
                }
            }
            for pk_id in removed_passkeys {
                let t = stamp_acc(&mut data, &self.clock, &node, true);
                data.deleted_passkeys.insert(pk_id, t);
            }
            let signed_out = data.users[idx].disabled || reset_password || reset_two_factor;
            let (view, email) = (data.users[idx].view(), data.users[idx].email.clone());
            if !changes.is_empty() {
                data.users[idx].sync = stamp_acc(&mut data, &self.clock, &node, false);
            }
            if signed_out {
                let keep = if own { actor.session_id.clone() } else { None };
                let mut dropped = Vec::new();
                data.sessions.retain(|s| {
                    let keep_s = s.user_id != id || Some(&s.id) == keep.as_ref();
                    if !keep_s {
                        dropped.push(s.id.clone());
                    }
                    keep_s
                });
                for sid in dropped {
                    let t = stamp_acc(&mut data, &self.clock, &node, true);
                    data.deleted_sessions.insert(sid, t);
                }
            }
            let snap_opt = if !changes.is_empty() {
                Self::record(&mut data, &self.clock, &node, &actor.email, "user.update", format!("{email}: {}", changes.join(", ")), &client.ip);
                Some(data.clone())
            } else {
                None
            };
            (view, snap_opt)
        };
        if let Some(snap) = snap_opt {
            self.commit_snapshot(snap);
        }
        Ok((view, generated))
    }

    pub fn delete_user(&self, id: &str, actor: &Principal, client: &Client) -> Result<(), AuthError> {
        self.check_writable()?;
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            let user = data.users.iter().find(|u| u.id == id).ok_or_else(AuthError::not_found)?;
            if actor.user_id.as_deref() == Some(id) {
                return Err(AuthError::conflict("you cannot delete your own account"));
            }
            let admins = data.users.iter().filter(|u| u.role == Role::Admin && !u.disabled).count();
            if user.role == Role::Admin && !user.disabled && admins <= 1 {
                return Err(AuthError::conflict("this is the only administrator"));
            }
            let email = user.email.clone();
            let pk_ids: Vec<String> = user.passkeys.iter().map(|p| p.id.clone()).collect();
            data.users.retain(|u| u.id != id);
            let mut rm_sessions = Vec::new();
            data.sessions.retain(|s| {
                if s.user_id == id {
                    rm_sessions.push(s.id.clone());
                    false
                } else {
                    true
                }
            });
            let t_user = stamp_acc(&mut data, &self.clock, &node, true);
            data.deleted_users.insert(id.to_string(), t_user);
            for pk in pk_ids {
                let t = stamp_acc(&mut data, &self.clock, &node, true);
                data.deleted_passkeys.insert(pk, t);
            }
            for sid in rm_sessions {
                let t = stamp_acc(&mut data, &self.clock, &node, true);
                data.deleted_sessions.insert(sid, t);
            }
            let rm_tokens: Vec<String> = data.tokens.iter().filter(|t| t.user_id == id).map(|t| t.id.clone()).collect();
            data.tokens.retain(|t| t.user_id != id);
            for tid in rm_tokens {
                let t = stamp_acc(&mut data, &self.clock, &node, true);
                data.deleted_tokens.insert(tid, t);
            }
            Self::record(&mut data, &self.clock, &node, &actor.email, "user.delete", email, &client.ip);
            data.clone()
        };
        self.commit_snapshot(snap);
        Ok(())
    }

    fn open_session(data: &mut Data, clock: &HlcClock, node: &str, user_id: &str, method: &str, on: Option<SignOn>, client: &Client) -> (String, Value) {
        let token = format!("{SESSION_PREFIX}{}", b64(&random(32)));
        let at = now();
        let mut expired = Vec::new();
        data.sessions.retain(|s| {
            if s.expires > at {
                true
            } else {
                expired.push(s.id.clone());
                false
            }
        });
        for sid in expired {
            let t = stamp_acc(data, clock, node, true);
            data.deleted_sessions.insert(sid, t);
        }
        let s_sync = stamp_acc(data, clock, node, false);
        let sid = hex(&random(6));
        data.deleted_sessions.remove(&sid);
        data.sessions.push(Session {
            id: sid,
            digest: hex(&sha256(token.as_bytes())),
            user_id: user_id.to_string(),
            created: at,
            last_seen: at,
            expires: at + SESSION_DAYS * 86400,
            ip: client.ip.clone(),
            agent: client.agent.chars().take(200).collect(),
            method: method.to_string(),
            on,
            sync: s_sync,
        });
        let u_sync = stamp_acc(data, clock, node, false);
        let user = data.users.iter_mut().find(|u| u.id == user_id).expect("the user signing in exists");
        user.unlock();
        user.last_login_on = Some(crate::store::now());
        user.sync = u_sync;
        let (view, email) = (user.view(), user.email.clone());
        Self::record(data, clock, node, &email, "login", method, &client.ip);
        (token, view)
    }

    /// Until when `user` may not sign in with a password from `ip`.
    ///
    /// Whoever knows an e-mail address can make wrong attempts at it, and one
    /// more each time the lock ends keeps it up for good. So the lock that
    /// wrong passwords bring does not hold where the user is signed in now,
    /// for as many wrong attempts of that address as an account has: no more
    /// guesses than without a lock, and nobody elsewhere can shut the user out.
    fn held_until(&self, data: &Data, user: &User, ip: &str) -> i64 {
        let at = now();
        let theirs = address_key(ip).is_some_and(|here| {
            self.ip_failures.count(ip, at) < FREE_ATTEMPTS
                && data.sessions.iter().any(|s| s.user_id == user.id && s.expires > at && s.last_seen + SESSION_IDLE_SECS > at && address_key(&s.ip).as_ref() == Some(&here))
        });
        if theirs { user.second_locked_until } else { user.locked_until.max(user.second_locked_until) }
    }

    /// First step: e-mail address and password. (Slow on purpose: call it
    /// off the async threads.)
    pub fn login(&self, email: &str, password: &str, client: &Client) -> Result<Login, AuthError> {
        self.check_writable()?;
        if let Some(left) = self.ip_failures.locked(&client.ip, now()) {
            return Err(AuthError::locked(left));
        }
        let email = email.trim().to_ascii_lowercase();
        let found = {
            let data = self.data.lock().unwrap();
            data.users.iter().find(|u| u.email == email).map(|u| (u.id.clone(), u.password.clone(), self.held_until(&data, u, &client.ip)))
        };
        let Some((id, hash, held_until)) = found else {
            // the same work as for a user that exists, so that the time taken says nothing
            PasswordHash { salt: b64(&[0u8; 16]), rounds: KDF_ROUNDS, hash: b64(&[0u8; 32]) }.matches(password);
            self.ip_failures.failed(&client.ip, now());
            return Err(AuthError::credentials());
        };
        if held_until > now() {
            return Err(AuthError::locked(held_until - now()));
        }
        let right = hash.matches(password);
        // a right password does not clear the address's count: whoever knows one
        // could otherwise keep guessing at the others between two good sign-ins
        if !right {
            self.ip_failures.failed(&client.ip, now());
        }
        let node = self.sync_node();
        let outcome = {
            let mut data = self.data.lock().unwrap();
            let idx = data.users.iter().position(|u| u.id == id).ok_or_else(AuthError::credentials)?;
            // asked again: of many attempts made at once, each found no lock
            // before its (slow) look at the password
            let held_until = self.held_until(&data, &data.users[idx], &client.ip);
            if held_until > now() {
                return Err(AuthError::locked(held_until - now()));
            }
            if !right {
                let u_sync = stamp_acc(&mut data, &self.clock, &node, false);
                let failed = {
                    let user = &mut data.users[idx];
                    user.failed = user.failed.saturating_add(1);
                    if let Some(wait) = lock_secs(user.failed) {
                        user.locked_until = now() + wait;
                    }
                    user.sync = u_sync;
                    user.failed
                };
                Self::record(&mut data, &self.clock, &node, &email, "login.failed", format!("wrong password ({failed} in a row)"), &client.ip);
                Err((AuthError::credentials(), Some(data.clone())))
            } else if data.users[idx].disabled {
                Err((AuthError::disabled(), None))
            } else if data.users[idx].two_factor() {
                let mut methods = vec!["totp", "backup_code"];
                if !data.users[idx].passkeys.is_empty() {
                    methods.push("passkey");
                }
                Ok(Err(methods))
            } else {
                let (token, view) = Self::open_session(&mut data, &self.clock, &node, &id, "password", None, client);
                Ok(Ok((token, view, data.clone())))
            }
        };
        match outcome {
            Ok(Ok((token, view, snap))) => {
                self.commit_snapshot(snap);
                Ok(Login::Session(token, view))
            }
            Ok(Err(methods)) => {
                let ticket = self.hold_pending('t', Some(&id));
                Ok(Login::SecondStep { ticket, methods })
            }
            Err((err, snap_opt)) => {
                if let Some(snap) = snap_opt {
                    self.commit_snapshot(snap);
                }
                Err(err)
            }
        }
    }

    /// Second step: a code from the authenticator app, a backup code (which
    /// is used up by it), or a passkey.
    pub fn second_step(&self, ticket: &str, proof: Proof, client: &Client) -> Result<(String, Value), AuthError> {
        self.check_writable()?;
        let Some(claims) = self.verify_pending(ticket, 't') else { return Err(AuthError::expired()) };
        let Some(user_id) = claims.uid else { return Err(AuthError::expired()) };
        let node = self.sync_node();
        let panel_host = self.panel_host.as_deref();
        let (res, snap_opt) = {
            let mut data = self.data.lock().unwrap();
            gc_account_state(&mut data, now(), unix_ms());
            if data.spent_jti.contains_key(&claims.jti) {
                return Err(AuthError::expired());
            }
            let wrong = data.ticket_wrong.get(&claims.jti).map(|(w, _)| *w).unwrap_or(0);
            let idx = data
                .users
                .iter()
                .position(|u| u.id == user_id && !u.disabled && u.two_factor())
                .ok_or_else(AuthError::expired)?;
            // an account locked by wrong codes takes no more, not even on tickets
            // fetched before it was: each ticket has wrong guesses of its own,
            // so tickets gathered beforehand would otherwise go on guessing
            let locked_until = data.users[idx].second_locked_until;
            if locked_until > now() {
                return Err(AuthError::locked(locked_until - now()));
            }
            let passed: Result<&str, AuthError> = match proof {
                Proof::Totp(code) => {
                    let totp = data.users[idx].totp.as_mut().expect("two-step verification is on");
                    match unbase32(&totp.secret).and_then(|secret| totp_step(&secret, &code, now())) {
                        Some(step) if step > totp.last_step => {
                            totp.last_step = step;
                            Ok("password+totp")
                        }
                        Some(_) => Err(AuthError::second_step("this code was used already: wait for the next one")),
                        None => Err(AuthError::second_step("wrong code")),
                    }
                }
                Proof::BackupCode(code) => {
                    let digest = backup_digest(&code);
                    match data.users[idx].backup_codes.iter().position(|c| ct_eq(c.as_bytes(), digest.as_bytes())) {
                        Some(at) => {
                            data.users[idx].backup_codes.remove(at);
                            Ok("password+backup_code")
                        }
                        None => Err(AuthError::second_step("wrong backup code (each works once)")),
                    }
                }
                Proof::Passkey(assertion) => {
                    let answered = unb64(&assertion.client_data)
                        .ok_or_else(|| AuthError::passkey("malformed passkey data"))
                        .and_then(|raw| client_data(&raw, "webauthn.get", panel_host))
                        .map(|(challenge, _)| challenge);
                    match answered {
                        Ok(challenge) if challenge == ticket => {
                            assert_passkey(&mut data.users[idx], &assertion, panel_host, false).map(|_| "password+passkey")
                        }
                        Ok(_) => Err(AuthError::passkey("the passkey answered another challenge")),
                        Err(e) => Err(e),
                    }
                }
            };
            match passed {
                Ok(method) => {
                    if method == "password+passkey" {
                        let pk_sync = stamp_acc(&mut data, &self.clock, &node, false);
                        if let Some(pk) = data.users[idx].passkeys.iter_mut().max_by_key(|p| p.last_used_on.clone()) {
                            pk.sync = pk_sync;
                        }
                    }
                    data.local_rev = data.local_rev.saturating_add(1);
                    let rev = data.local_rev;
                    data.spent_jti.insert(claims.jti.clone(), claims.exp);
                    data.spent_jti_rev.insert(claims.jti.clone(), rev);
                    data.ticket_wrong.remove(&claims.jti);
                    data.ticket_wrong_rev.remove(&claims.jti);
                    let (token, view) = Self::open_session(&mut data, &self.clock, &node, &user_id, method, claims.on.clone(), client);
                    (Ok((token, view)), Some(data.clone()))
                }
                Err(e) => {
                    let u_sync = stamp_acc(&mut data, &self.clock, &node, false);
                    let (locked, email) = {
                        let user = &mut data.users[idx];
                        user.second_failed = user.second_failed.saturating_add(1);
                        user.sync = u_sync;
                        let locked = lock_secs(user.second_failed);
                        if let Some(wait) = locked {
                            user.second_locked_until = now() + wait;
                        }
                        (locked, user.email.clone())
                    };
                    if wrong + 1 < FREE_ATTEMPTS {
                        data.local_rev = data.local_rev.saturating_add(1);
                        let rev = data.local_rev;
                        data.ticket_wrong.insert(claims.jti.clone(), (wrong + 1, claims.exp));
                        data.ticket_wrong_rev.insert(claims.jti.clone(), rev);
                    } else {
                        data.local_rev = data.local_rev.saturating_add(1);
                        let rev = data.local_rev;
                        data.ticket_wrong.remove(&claims.jti);
                        data.ticket_wrong_rev.remove(&claims.jti);
                        data.spent_jti.insert(claims.jti.clone(), claims.exp);
                        data.spent_jti_rev.insert(claims.jti.clone(), rev);
                    }
                    Self::record(&mut data, &self.clock, &node, &email, "login.failed", format!("second step: {}", e.message), &client.ip);
                    let err = if let Some(secs) = locked {
                        AuthError::locked(secs)
                    } else if wrong + 1 < FREE_ATTEMPTS {
                        e
                    } else {
                        AuthError::expired()
                    };
                    (Err(err), Some(data.clone()))
                }
            }
        };
        if let Some(snap) = snap_opt {
            self.commit_snapshot(snap);
        }
        res
    }

    /// Who does this session token belong to? Also notes that it is in use
    /// in memory (never performs disk I/O on the auth middleware path).
    pub fn session(&self, token: &str) -> Option<Principal> {
        if !token.starts_with(SESSION_PREFIX) {
            return None;
        }
        let digest = hex(&sha256(token.as_bytes()));
        let node = self.sync_node();
        let writable = !self.read_only.load(Ordering::Relaxed);
        let (principal, stale) = {
            let mut data = self.data.lock().unwrap();
            let at = now();
            let pos = data.sessions.iter().position(|s| s.expires > at && at - s.last_seen <= SESSION_IDLE_SECS && ct_eq(s.digest.as_bytes(), digest.as_bytes()))?;
            let since = at - data.sessions[pos].last_seen;
            let stale = since > 300;
            if stale {
                data.sessions[pos].last_seen = at;
                if writable && since >= SESSION_SEEN_SYNC_SECS {
                    let t = stamp_acc(&mut data, &self.clock, &node, false);
                    data.sessions[pos].sync = t;
                }
            }
            let session = &data.sessions[pos];
            let (user_id, session_id) = (session.user_id.clone(), session.id.clone());
            let user = data.users.iter().find(|u| u.id == user_id && !u.disabled)?;
            let principal = Principal {
                user_id: Some(user.id.clone()),
                email: user.email.clone(),
                role: user.role,
                session_id: Some(session_id),
                must_change_password: user.must_change_password,
                via: Via::Session,
                grant: None,
            };
            (principal, stale)
        };
        if stale && !self.read_only.load(Ordering::Relaxed) {
            self.writer.kick_async();
        }
        Some(principal)
    }

    /// Why [`Accounts::session`] took no one for this token: told with the
    /// answer that ends a panel session (`fucf-session`), so that whoever
    /// is signed out, and whoever looks into it, can see whether the session
    /// ran out or this node never heard of it (a node whose copy of the
    /// accounts is behind, or apart from the others).
    pub fn session_miss(&self, token: &str) -> SessionMiss {
        if !token.starts_with(SESSION_PREFIX) {
            return SessionMiss::Unknown;
        }
        let digest = hex(&sha256(token.as_bytes()));
        let data = self.data.lock().unwrap();
        let at = now();
        let Some(s) = data.sessions.iter().find(|s| ct_eq(s.digest.as_bytes(), digest.as_bytes())) else {
            return if data.users.is_empty() { SessionMiss::NoAccounts } else { SessionMiss::Unknown };
        };
        if s.expires <= at {
            SessionMiss::Expired
        } else if at - s.last_seen > SESSION_IDLE_SECS {
            SessionMiss::Idle
        } else {
            SessionMiss::User
        }
    }

    /// How a session (by id) came through single sign-on; None: it did not.
    pub fn signed_on(&self, session_id: &str) -> Option<SignedOn> {
        let data = self.data.lock().unwrap();
        let s = data.sessions.iter().find(|s| s.id == session_id)?;
        (s.on.is_some() || s.method == "oauth").then(|| SignedOn { created: s.created.max(0) as u64, on: s.on.clone() })
    }

    pub fn logout(&self, session_id: &str) {
        if self.read_only.load(Ordering::Relaxed) {
            return;
        }
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            let before = data.sessions.len();
            data.sessions.retain(|s| s.id != session_id);
            if data.sessions.len() == before {
                return;
            }
            let tomb = stamp_acc(&mut data, &self.clock, &node, true);
            data.deleted_sessions.insert(session_id.to_string(), tomb);
            data.clone()
        };
        self.commit_snapshot(snap);
    }

    /// A user's own account: what protects it, and where it is signed in.
    pub fn me(&self, user_id: &str, session_id: Option<&str>) -> Option<Value> {
        let data = self.data.lock().unwrap();
        let user = data.users.iter().find(|u| u.id == user_id)?;
        let mut view = user.view();
        view["backup_codes_left"] = json!(user.backup_codes.len());
        view["passkey_list"] = user.passkeys.iter().map(|p| json!({ "id": p.id, "name": p.name, "alg": p.alg, "created_on": p.created_on, "last_used_on": p.last_used_on })).collect();
        view["sessions"] = data
            .sessions
            .iter()
            .filter(|s| s.user_id == user_id && s.expires > now() && now() - s.last_seen <= SESSION_IDLE_SECS)
            .map(|s| {
                json!({
                    "id": s.id, "current": Some(s.id.as_str()) == session_id, "ip": s.ip, "agent": s.agent, "method": s.method,
                    "created_on": crate::store::rfc3339(s.created), "last_seen_on": crate::store::rfc3339(s.last_seen),
                })
            })
            .collect();
        Some(view)
    }

    /// Do something to a user's account that takes the password again.
    fn with_password<T>(&self, user_id: &str, password: &str, then: impl FnOnce(&mut Data, usize, &HlcClock, &str) -> Result<T, AuthError>) -> Result<T, AuthError> {
        self.check_writable()?;
        let hash = self.data.lock().unwrap().users.iter().find(|u| u.id == user_id).map(|u| u.password.clone()).ok_or_else(AuthError::not_found)?;
        if !hash.matches(password) {
            return Err(AuthError::new(403, 2014, "the current password is wrong"));
        }
        let node = self.sync_node();
        let (result, snap) = {
            let mut data = self.data.lock().unwrap();
            let at = data.users.iter().position(|u| u.id == user_id).ok_or_else(AuthError::not_found)?;
            let result = then(&mut data, at, &self.clock, &node)?;
            data.users[at].sync = stamp_acc(&mut data, &self.clock, &node, false);
            (result, data.clone())
        };
        self.commit_snapshot(snap);
        Ok(result)
    }

    fn own_id(actor: &Principal) -> Result<&str, AuthError> {
        actor.user_id.as_deref().ok_or_else(|| AuthError::invalid("the API token is not a user: sign in to the panel for this"))
    }

    /// Take away a user's API tokens: all of them, or (with `keep_plain`)
    /// only the grants given to agents. Returns how many went.
    fn revoke_tokens(data: &mut Data, clock: &HlcClock, node: &str, user_id: &str, keep_plain: bool) -> usize {
        let gone: Vec<String> = data.tokens.iter().filter(|t| t.user_id == user_id && (!keep_plain || t.agent.is_some())).map(|t| t.id.clone()).collect();
        data.tokens.retain(|t| !gone.contains(&t.id));
        for tid in &gone {
            let t = stamp_acc(data, clock, node, true);
            data.deleted_tokens.insert(tid.clone(), t);
        }
        gone.len()
    }

    /// Change one's own password. Every other session of the user ends, and
    /// so do the user's API tokens and agents' grants, since whoever knew the
    /// old password may have made some; `keep_tokens` keeps the API tokens and
    /// the Global API Key (never the agents' grants). Returns how many tokens went.
    pub fn change_password(&self, actor: &Principal, current: &str, new: &str, keep_tokens: bool, client: &Client) -> Result<usize, AuthError> {
        let user_id = Self::own_id(actor)?;
        check_password(new, &actor.email)?;
        if current == new {
            return Err(AuthError::weak("the new password is the old one"));
        }
        let hash = PasswordHash::of(new);
        self.with_password(user_id, current, |data, at, clock, node| {
            (data.users[at].password, data.users[at].must_change_password) = (hash, false);
            let mut dropped = Vec::new();
            data.sessions.retain(|s| {
                let keep = s.user_id != user_id || Some(&s.id) == actor.session_id.as_ref();
                if !keep {
                    dropped.push(s.id.clone());
                }
                keep
            });
            for sid in dropped {
                let t = stamp_acc(data, clock, node, true);
                data.deleted_sessions.insert(sid, t);
            }
            let revoked = Self::revoke_tokens(data, clock, node, user_id, keep_tokens);
            let mut notes = Vec::new();
            if revoked > 0 {
                notes.push(format!("{revoked} API token(s) revoked"));
            }
            if !keep_tokens && data.users[at].api_key.take().is_some() {
                notes.push("the Global API Key removed".into());
            }
            let note = notes.join(", ");
            Self::record(data, clock, node, &actor.email, "password.change", note, &client.ip);
            Ok(revoked)
        })
    }

    /// Start setting up the authenticator app: a new secret, not in force
    /// until a code made with it is shown. Returns the secret and the
    /// otpauth:// address that apps scan.
    pub fn totp_begin(&self, actor: &Principal) -> Result<(String, String), AuthError> {
        self.totp_begin_as(actor, crate::deployment::DEFAULT_BRAND)
    }

    /// The same, naming the deployment as `issuer` in the app.
    pub fn totp_begin_as(&self, actor: &Principal, issuer: &str) -> Result<(String, String), AuthError> {
        self.check_writable()?;
        let user_id = Self::own_id(actor)?;
        let node = self.sync_node();
        let (secret, uri, snap) = {
            let mut data = self.data.lock().unwrap();
            let idx = data.users.iter().position(|u| u.id == user_id).ok_or_else(AuthError::not_found)?;
            if data.users[idx].two_factor() {
                return Err(AuthError::conflict("two-step verification is on already: switch it off first to use another app"));
            }
            let secret = base32(&random(20));
            let email = data.users[idx].email.clone();
            data.users[idx].totp = Some(Totp { secret: secret.clone(), enabled: false, last_step: 0 });
            data.users[idx].sync = stamp_acc(&mut data, &self.clock, &node, false);
            let issuer = if issuer.trim().is_empty() { crate::deployment::DEFAULT_BRAND } else { issuer.trim() };
            let label = format!("{}:{}", uri_escape(issuer), uri_escape(&email));
            let uri = format!("otpauth://totp/{label}?secret={secret}&issuer={}&algorithm=SHA1&digits=6&period=30", uri_escape(issuer));
            (secret, uri, data.clone())
        };
        self.commit_snapshot(snap);
        Ok((secret, uri))
    }

    /// Finish it with a code from the app. From now on signing in takes two
    /// steps. Returns the backup codes -- this once.
    pub fn totp_enable(&self, actor: &Principal, code: &str, client: &Client) -> Result<Vec<String>, AuthError> {
        self.check_writable()?;
        let user_id = Self::own_id(actor)?;
        let node = self.sync_node();
        let (codes, snap) = {
            let mut data = self.data.lock().unwrap();
            let idx = data.users.iter().position(|u| u.id == user_id).ok_or_else(AuthError::not_found)?;
            let codes = {
                let user = &mut data.users[idx];
                let totp = user.totp.as_mut().filter(|t| !t.enabled).ok_or_else(|| AuthError::conflict("there is no authenticator app being set up"))?;
                let step = unbase32(&totp.secret).and_then(|secret| totp_step(&secret, code, now())).ok_or_else(|| AuthError::second_step("wrong code"))?;
                (totp.enabled, totp.last_step) = (true, step);
                let codes: Vec<String> = (0..BACKUP_CODES).map(|_| backup_code()).collect();
                user.backup_codes = codes.iter().map(|c| backup_digest(c)).collect();
                codes
            };
            data.users[idx].sync = stamp_acc(&mut data, &self.clock, &node, false);
            Self::record(&mut data, &self.clock, &node, &actor.email, "two_factor.enable", "authenticator app", &client.ip);
            (codes, data.clone())
        };
        self.commit_snapshot(snap);
        Ok(codes)
    }

    /// Switch two-step verification off (the backup codes go with it).
    pub fn two_factor_disable(&self, actor: &Principal, password: &str, client: &Client) -> Result<(), AuthError> {
        self.with_password(Self::own_id(actor)?, password, |data, at, clock, node| {
            (data.users[at].totp, data.users[at].backup_codes) = (None, Vec::new());
            Self::record(data, clock, node, &actor.email, "two_factor.disable", "", &client.ip);
            Ok(())
        })
    }

    /// New backup codes; the old ones stop working. They are only ever a
    /// stand-in for the second step, so there are none without it.
    pub fn backup_codes_regenerate(&self, actor: &Principal, password: &str, client: &Client) -> Result<Vec<String>, AuthError> {
        self.with_password(Self::own_id(actor)?, password, |data, at, clock, node| {
            if !data.users[at].two_factor() {
                return Err(AuthError::conflict("backup codes stand in for the second step: switch two-step verification on first"));
            }
            let codes: Vec<String> = (0..BACKUP_CODES).map(|_| backup_code()).collect();
            data.users[at].backup_codes = codes.iter().map(|c| backup_digest(c)).collect();
            Self::record(data, clock, node, &actor.email, "backup_codes.regenerate", "", &client.ip);
            Ok(codes)
        })
    }

    /// A challenge for registering a passkey, with what the browser needs
    /// to know about the user and the passkeys there are already.
    pub fn passkey_register_begin(&self, actor: &Principal) -> Result<Value, AuthError> {
        self.check_writable()?;
        let user_id = Self::own_id(actor)?.to_string();
        let exclude: Vec<String> =
            self.data.lock().unwrap().users.iter().find(|u| u.id == user_id).map(|u| u.passkeys.iter().map(|p| p.id.clone()).collect()).unwrap_or_default();
        let challenge = self.hold_pending('r', Some(&user_id));
        Ok(json!({ "challenge": challenge, "user": { "id": b64(user_id.as_bytes()), "name": actor.email }, "exclude": exclude, "algorithms": [-7, -257, -8] }))
    }

    pub fn passkey_register(&self, actor: &Principal, registration: &Registration, client: &Client) -> Result<Value, AuthError> {
        self.check_writable()?;
        let malformed = || AuthError::passkey("malformed passkey data");
        let raw_client = unb64(&registration.client_data).ok_or_else(malformed)?;
        let raw_auth = unb64(&registration.authenticator_data).ok_or_else(malformed)?;
        let key = unb64(&registration.public_key).ok_or_else(malformed)?;
        let (challenge, rp) = client_data(&raw_client, "webauthn.create", self.panel_host.as_deref())?;
        let Some(claims) = self.verify_pending(&challenge, 'r') else { return Err(AuthError::expired()) };
        if claims.uid.as_ref() != actor.user_id.as_ref() {
            return Err(AuthError::expired());
        }
        let node = self.sync_node();
        let (res, snap_opt) = {
            let mut data = self.data.lock().unwrap();
            gc_account_state(&mut data, now(), unix_ms());
            if data.spent_jti.contains_key(&claims.jti) {
                return Err(AuthError::expired());
            }
            data.local_rev = data.local_rev.saturating_add(1);
            let rev = data.local_rev;
            data.spent_jti.insert(claims.jti.clone(), claims.exp);
            data.spent_jti_rev.insert(claims.jti.clone(), rev);

            let validate_and_insert = |data: &mut Data| -> Result<Value, AuthError> {
                let _sign_count = authenticator_data(&raw_auth, &rp, false)?;
                if ![-7, -8, -257].contains(&registration.alg) || key.len() < 32 || key.len() > 2048 || unb64(&registration.id).is_none_or(|id| id.is_empty() || id.len() > 1023) {
                    return Err(AuthError::passkey("this kind of passkey is not supported (ES256, EdDSA and RS256 are)"));
                }
                if data.users.iter().any(|u| u.passkeys.iter().any(|p| p.id == registration.id)) {
                    return Err(AuthError::conflict("this passkey is registered already"));
                }
                let user_id = actor.user_id.clone().unwrap_or_default();
                let idx = data.users.iter().position(|u| u.id == user_id).ok_or_else(AuthError::not_found)?;
                let name: String = registration.name.trim().chars().take(60).collect();
                let pk_sync = stamp_acc(data, &self.clock, &node, false);
                let u_sync = stamp_acc(data, &self.clock, &node, false);
                data.deleted_passkeys.remove(&registration.id);
                let passkey = Passkey {
                    id: registration.id.clone(),
                    name: if name.is_empty() { format!("passkey {}", data.users[idx].passkeys.len() + 1) } else { name },
                    alg: registration.alg,
                    key: registration.public_key.clone(),
                    sign_count: _sign_count,
                    created_on: crate::store::now(),
                    last_used_on: None,
                    sync: pk_sync,
                };
                let view = json!({ "id": passkey.id, "name": passkey.name, "created_on": passkey.created_on });
                data.users[idx].passkeys.push(passkey);
                data.users[idx].sync = u_sync;
                Self::record(data, &self.clock, &node, &actor.email, "passkey.add", view["name"].as_str().unwrap_or_default(), &client.ip);
                Ok(view)
            };
            let res = validate_and_insert(&mut data);
            (res, Some(data.clone()))
        };
        if let Some(snap) = snap_opt {
            self.commit_snapshot(snap);
        }
        res
    }

    pub fn passkey_delete(&self, actor: &Principal, id: &str, client: &Client) -> Result<(), AuthError> {
        self.check_writable()?;
        let user_id = Self::own_id(actor)?.to_string();
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            let idx = data.users.iter().position(|u| u.id == user_id).ok_or_else(AuthError::not_found)?;
            let at = data.users[idx].passkeys.iter().position(|p| p.id == id).ok_or_else(|| AuthError::new(404, 2012, "no such passkey"))?;
            let name = data.users[idx].passkeys.remove(at).name;
            let pk_tomb = stamp_acc(&mut data, &self.clock, &node, true);
            data.deleted_passkeys.insert(id.to_string(), pk_tomb);
            data.users[idx].sync = stamp_acc(&mut data, &self.clock, &node, false);
            Self::record(&mut data, &self.clock, &node, &actor.email, "passkey.remove", name, &client.ip);
            data.clone()
        };
        self.commit_snapshot(snap);
        Ok(())
    }

    /// A challenge for signing in with a passkey (no e-mail address needed:
    /// the passkey says whose it is).
    pub fn passkey_login_begin(&self) -> String {
        self.hold_pending('s', None)
    }

    /// Sign in with a passkey alone. It has to verify its user itself (PIN,
    /// fingerprint, face): that is the second factor.
    pub fn passkey_login(&self, assertion: &Assertion, client: &Client) -> Result<(String, Value), AuthError> {
        self.check_writable()?;
        let raw_client = unb64(&assertion.client_data).ok_or_else(|| AuthError::passkey("malformed passkey data"))?;
        let (challenge, _) = client_data(&raw_client, "webauthn.get", self.panel_host.as_deref())?;
        let Some(claims) = self.verify_pending(&challenge, 's') else { return Err(AuthError::expired()) };
        let node = self.sync_node();
        let (res, snap_opt) = {
            let mut data = self.data.lock().unwrap();
            gc_account_state(&mut data, now(), unix_ms());
            if data.spent_jti.contains_key(&claims.jti) {
                return Err(AuthError::expired());
            }
            data.local_rev = data.local_rev.saturating_add(1);
            let rev = data.local_rev;
            data.spent_jti.insert(claims.jti.clone(), claims.exp);
            data.spent_jti_rev.insert(claims.jti.clone(), rev);

            let panel_host = self.panel_host.as_deref();
            let attempt = (|| -> Result<(String, Value), AuthError> {
                let idx = data
                    .users
                    .iter()
                    .position(|u| u.passkeys.iter().any(|p| p.id == assertion.id))
                    .ok_or_else(|| AuthError::passkey("this passkey is not registered here"))?;
                if data.users[idx].disabled {
                    return Err(AuthError::disabled());
                }
                assert_passkey(&mut data.users[idx], assertion, panel_host, true)?;
                let user_id = data.users[idx].id.clone();
                let pk_sync = stamp_acc(&mut data, &self.clock, &node, false);
                if let Some(pk) = data.users[idx].passkeys.iter_mut().find(|p| p.id == assertion.id) {
                    pk.sync = pk_sync;
                }
                Ok(Self::open_session(&mut data, &self.clock, &node, &user_id, "passkey", None, client))
            })();
            (attempt, Some(data.clone()))
        };
        if let Some(snap) = snap_opt {
            self.commit_snapshot(snap);
        }
        res
    }

    /// End one of the user's own sessions.
    pub fn revoke_session(&self, actor: &Principal, session_id: &str) -> Result<(), AuthError> {
        self.check_writable()?;
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            let before = data.sessions.len();
            data.sessions.retain(|s| !(s.id == session_id && Some(&s.user_id) == actor.user_id.as_ref()));
            if data.sessions.len() == before {
                return Err(AuthError::new(404, 2012, "no such session"));
            }
            let tomb = stamp_acc(&mut data, &self.clock, &node, true);
            data.deleted_sessions.insert(session_id.to_string(), tomb);
            data.clone()
        };
        self.commit_snapshot(snap);
        Ok(())
    }

    /// Note something an administrator did that is not about accounts.
    pub fn note(&self, actor: &Principal, action: &str, detail: impl Into<String>, client: &Client) {
        if self.read_only.load(Ordering::Relaxed) {
            return;
        }
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            Self::record(&mut data, &self.clock, &node, &actor.email, action, detail, &client.ip);
            data.clone()
        };
        self.commit_snapshot(snap);
    }

    /// Current OAuth SSO configuration.
    pub fn oauth_config(&self) -> OAuthConfig {
        self.data.lock().unwrap().oauth_config.clone()
    }

    /// Update OAuth SSO configuration (replicated across peers via HLC LWW).
    pub fn set_oauth_config(&self, mut cfg: OAuthConfig, actor: &str, client: &Client) -> Result<OAuthConfig, AuthError> {
        self.check_writable()?;
        cfg.issuer_url = cfg.issuer_url.trim().trim_end_matches('/').to_string();
        cfg.client_id = cfg.client_id.trim().to_string();
        cfg.client_secret = cfg.client_secret.trim().to_string();
        cfg.scopes = cfg.scopes.trim().to_string();
        if cfg.scopes.is_empty() {
            cfg.scopes = "openid profile email".into();
        }
        cfg.redirect_base_url = cfg.redirect_base_url.trim().trim_end_matches('/').to_string();
        if cfg.enabled {
            if cfg.issuer_url.is_empty() || (!cfg.issuer_url.starts_with("https://") && !cfg.issuer_url.starts_with("http://")) {
                return Err(AuthError::invalid("issuer_url must start with https:// or http://"));
            }
            if cfg.client_id.is_empty() {
                return Err(AuthError::invalid("client_id is required when OAuth is enabled"));
            }
        }
        let node = self.sync_node();
        let (out, snap) = {
            let mut d = self.data.lock().unwrap();
            if cfg.client_secret.is_empty() || cfg.client_secret == "***" {
                cfg.client_secret = d.oauth_config.client_secret.clone();
            }
            cfg.sync = stamp_acc(&mut d, &self.clock, &node, false);
            d.oauth_config = cfg.clone();
            Self::record(&mut d, &self.clock, &node, actor, "oauth.config", &cfg.issuer_url, &client.ip);
            (cfg, d.clone())
        };
        self.commit_snapshot(snap);
        Ok(out)
    }

    fn oauth_hmac_key(secret: &[u8]) -> ring::hmac::Key {
        let derived = sha256(&[b"fucf-oauth-state-v1:", secret].concat());
        ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &derived)
    }

    /// Seal stateless PKCE `code_verifier` + `state` + `nonce` into an HMAC-SHA256
    /// cookie value using the replicated `ClusterSecret`.
    pub fn seal_oauth_state(&self, code_verifier: &str, state: &str, nonce: &str) -> Result<String, AuthError> {
        let secret = self.cluster_secret_bytes();
        let claims = OAuthStateClaims {
            state: state.to_string(),
            nonce: nonce.to_string(),
            code_verifier: code_verifier.to_string(),
            exp: now() + 600,
        };
        let payload = b64(&serde_json::to_vec(&claims).unwrap_or_default());
        let tag = ring::hmac::sign(&Self::oauth_hmac_key(&secret), payload.as_bytes());
        Ok(format!("{payload}.{}", b64(tag.as_ref())))
    }

    /// Verify the stateless HMAC-SHA256 OAuth cookie and return `(code_verifier, nonce)`.
    pub fn verify_oauth_state(&self, cookie_val: &str, expected_state: &str) -> Result<(String, String), AuthError> {
        let secret = self.cluster_secret_bytes();
        let (payload, sig_b64) = cookie_val.split_once('.').ok_or_else(AuthError::expired)?;
        let sig = unb64(sig_b64).ok_or_else(AuthError::expired)?;
        ring::hmac::verify(&Self::oauth_hmac_key(&secret), payload.as_bytes(), &sig)
            .map_err(|_| AuthError::expired())?;
        let bytes = unb64(payload).ok_or_else(AuthError::expired)?;
        let claims: OAuthStateClaims = serde_json::from_slice(&bytes).map_err(|_| AuthError::expired())?;
        if claims.exp <= now() || !ct_eq(claims.state.as_bytes(), expected_state.as_bytes()) {
            return Err(AuthError::expired());
        }
        Ok((claims.code_verifier, claims.nonce))
    }

    /// The user an OAuth `/userinfo` e-mail address names (made here first
    /// when auto-provisioning is on), handed over as a short-lived,
    /// single-use code. The session itself is opened only by
    /// [`Accounts::oauth_redeem`], so no session token ever travels in the
    /// address bar: the code is worth nothing after a minute or one use.
    pub fn oauth_handoff(&self, raw_email: &str, on: Option<SignOn>, client: &Client) -> Result<String, AuthError> {
        self.check_writable()?;
        let email = normalize_email(raw_email)?;
        let node = self.sync_node();
        let mut d = self.data.lock().unwrap();
        let auto_provision = d.oauth_config.auto_provision;
        let default_role = d.oauth_config.default_role;
        let existing = d.users.iter().find(|u| u.email == email).map(|u| (u.id.clone(), u.disabled));
        let user_id = if let Some((id, disabled)) = existing {
            if disabled {
                return Err(AuthError::disabled());
            }
            drop(d);
            id
        } else {
            if !auto_provision {
                return Err(AuthError::new(403, 2005, "no panel account exists for this OAuth email"));
            }
            let id = hex(&random(8));
            let sync = stamp_acc(&mut d, &self.clock, &node, false);
            let random_pw = b64(&random(32));
            let user = User {
                id: id.clone(),
                email: email.clone(),
                role: default_role,
                disabled: false,
                password: PasswordHash::of(&random_pw),
                must_change_password: false,
                totp: None,
                backup_codes: Vec::new(),
                passkeys: Vec::new(),
                created_on: crate::store::rfc3339(now()),
                last_login_on: None,
                failed: 0,
                locked_until: 0,
                second_failed: 0,
                second_locked_until: 0,
                api_key: None,
                sync,
            };
            d.users.push(user);
            Self::record(&mut d, &self.clock, &node, &email, "user.create", format!("oauth ({})", default_role.name()), &client.ip);
            let snap = d.clone();
            drop(d);
            self.commit_snapshot(snap);
            id
        };
        let secret = self.cluster_secret_bytes();
        Ok(seal_pending(&secret, OAUTH_HANDOFF_KIND, Some(&user_id), on, now() + OAUTH_HANDOFF_SECS))
    }

    /// Open the panel session an [`Accounts::oauth_handoff`] code stands
    /// for. A code works once (its id joins the replicated spent list, as a
    /// second-step ticket's does) and only for [`OAUTH_HANDOFF_SECS`].
    ///
    /// A user who turned on two-step verification here is asked for it
    /// after OAuth as after a password ([`Login::SecondStep`]): the
    /// provider vouches for an address, which is not this user's second
    /// factor, and a provider that lets anybody claim an address would
    /// otherwise open the account without it.
    pub fn oauth_redeem(&self, code: &str, client: &Client) -> Result<Login, AuthError> {
        self.check_writable()?;
        let Some(claims) = self.verify_pending(code.trim(), OAUTH_HANDOFF_KIND) else { return Err(AuthError::expired()) };
        let Some(user_id) = claims.uid.clone() else { return Err(AuthError::expired()) };
        let node = self.sync_node();
        let (res, snap) = {
            let mut data = self.data.lock().unwrap();
            gc_account_state(&mut data, now(), unix_ms());
            if data.spent_jti.contains_key(&claims.jti) {
                return Err(AuthError::expired());
            }
            data.local_rev = data.local_rev.saturating_add(1);
            let rev = data.local_rev;
            data.spent_jti.insert(claims.jti.clone(), claims.exp);
            data.spent_jti_rev.insert(claims.jti.clone(), rev);
            let res = match data.users.iter().find(|u| u.id == user_id) {
                None => Err(AuthError::expired()),
                Some(u) if u.disabled => Err(AuthError::disabled()),
                // (wrong passwords do not lock this way in: no password is asked for)
                Some(u) if u.second_locked_until > now() => Err(AuthError::locked(u.second_locked_until - now())),
                Some(u) if u.two_factor() => {
                    let mut methods = vec!["totp", "backup_code"];
                    if !u.passkeys.is_empty() {
                        methods.push("passkey");
                    }
                    Ok(Err(methods))
                }
                Some(_) => Ok(Ok(Self::open_session(&mut data, &self.clock, &node, &user_id, "oauth", claims.on.clone(), client))),
            };
            (res, data.clone())
        };
        self.commit_snapshot(snap);
        match res? {
            Ok((token, view)) => Ok(Login::Session(token, view)),
            Err(methods) => Ok(Login::SecondStep { ticket: self.hold_pending_on('t', Some(&user_id), claims.on), methods }),
        }
    }

    // ------------------------------------------------------- API tokens ----

    /// Who does this API token belong to, and may it be used now and from
    /// there? Nothing if it is no token at all.
    pub fn token(&self, value: &str, ip: Option<std::net::IpAddr>) -> Option<Result<Principal, AuthError>> {
        let digest = hex(&sha256(value.as_bytes()));
        let at = now();
        let (result, stale) = {
            let mut data = self.data.lock().unwrap();
            let pos = data.tokens.iter().position(|t| ct_eq(t.digest.as_bytes(), digest.as_bytes()))?;
            let t = &data.tokens[pos];
            let refused = |code: u32, message: String| Some(Err(AuthError::new(if code == 9109 { 403 } else { 401 }, code, message)));
            if t.status != "active" {
                return refused(1000, "Invalid API Token: it is disabled".into());
            }
            if token_secs(&t.not_before).is_some_and(|nb| nb > at) || token_secs(&t.expires_on).is_some_and(|ex| ex <= at) {
                return refused(1000, "Invalid API Token: it is not valid at this time".into());
            }
            if !crate::tokens::ip_allowed(&t.condition, ip) {
                let from = ip.map(|i| i.to_string()).unwrap_or_else(|| "unknown".into());
                return refused(9109, format!("Cannot use the access token from location: {from}"));
            }
            let Some(user) = data.users.iter().find(|u| u.id == t.user_id && !u.disabled) else {
                return refused(1000, "Invalid API Token: its owner cannot sign in".into());
            };
            let principal = Principal {
                user_id: Some(user.id.clone()),
                email: user.email.clone(),
                role: user.role,
                session_id: None,
                must_change_password: false,
                via: if t.agent.is_some() { Via::Agent } else { Via::Token },
                // an agent's grant does what its owner may, through MCP only (crate::api::auth)
                // (an agent's grant with no policies does what its owner may, through MCP only: crate::api::auth)
                grant: Some(Arc::new(crate::tokens::Grant { token_id: t.id.clone(), policies: t.policies.clone() })),
            };
            let stale = at - t.last_used > 300;
            if stale {
                data.tokens[pos].last_used = at;
            }
            (Ok(principal), stale)
        };
        if stale && !self.read_only.load(Ordering::Relaxed) {
            self.writer.kick_async();
        }
        Some(result)
    }

    /// The caller's tokens (all of them for the fleet's own API token).
    pub fn tokens(&self, actor: &Principal) -> Vec<Value> {
        let data = self.data.lock().unwrap();
        data.tokens.iter().filter(|t| actor.user_id.as_deref().is_none_or(|u| u == t.user_id)).map(ApiToken::view).collect()
    }

    pub fn token_view(&self, actor: &Principal, id: &str) -> Result<Value, AuthError> {
        let data = self.data.lock().unwrap();
        data.tokens
            .iter()
            .find(|t| t.id == id && actor.user_id.as_deref().is_none_or(|u| u == t.user_id))
            .map(ApiToken::view)
            .ok_or_else(|| AuthError::new(404, 1003, "no such token"))
    }

    fn token_fields(spec: TokenSpec, base: Option<&ApiToken>) -> Result<ApiToken, AuthError> {
        let name = spec.name.or_else(|| base.map(|b| b.name.clone())).map(|n| n.trim().to_string()).unwrap_or_default();
        if name.is_empty() || name.chars().count() > 120 {
            return Err(AuthError::invalid("a token needs a name (at most 120 characters)"));
        }
        let status = spec.status.or_else(|| base.map(|b| b.status.clone())).unwrap_or_else(|| "active".into());
        if status != "active" && status != "disabled" {
            return Err(AuthError::invalid("status must be active or disabled"));
        }
        let mut policies = spec.policies.or_else(|| base.map(|b| b.policies.clone())).unwrap_or_default();
        // left out: as they were (`null` or empty takes one away)
        let condition = match spec.condition {
            Some(given) => given.unwrap_or_default(),
            None => base.map(|b| b.condition.clone()).unwrap_or_default(),
        };
        crate::tokens::validate(&mut policies, &condition).map_err(AuthError::invalid)?;
        let not_before = match spec.not_before {
            Some(given) => token_time("not_before", given)?,
            None => base.and_then(|b| b.not_before.clone()),
        };
        let expires_on = match spec.expires_on {
            Some(given) => token_time("expires_on", given)?,
            None => base.and_then(|b| b.expires_on.clone()),
        };
        if let (Some(a), Some(b)) = (token_secs(&not_before), token_secs(&expires_on)) {
            if a >= b {
                return Err(AuthError::invalid("expires_on must come after not_before"));
            }
        }
        let at = crate::store::now();
        Ok(ApiToken {
            id: base.map(|b| b.id.clone()).unwrap_or_else(|| hex(&random(16))),
            digest: base.map(|b| b.digest.clone()).unwrap_or_default(),
            user_id: base.map(|b| b.user_id.clone()).unwrap_or_default(),
            name,
            status,
            policies,
            condition,
            not_before,
            expires_on,
            issued_on: base.map(|b| b.issued_on.clone()).unwrap_or_else(|| at.clone()),
            agent: base.and_then(|b| b.agent.clone()),
            modified_on: at,
            last_used: base.map(|b| b.last_used).unwrap_or(0),
            sync: SyncMeta::default(),
        })
    }

    /// A new token; its value is returned this once.
    pub fn create_token(&self, actor: &Principal, spec: TokenSpec, client: &Client) -> Result<(Value, String), AuthError> {
        self.check_writable()?;
        let user_id = Self::own_id(actor)?.to_string();
        let mut token = Self::token_fields(spec, None)?;
        let value = b64(&random(30));
        token.digest = hex(&sha256(value.as_bytes()));
        token.user_id = user_id.clone();
        let node = self.sync_node();
        let (view, snap) = {
            let mut data = self.data.lock().unwrap();
            if data.tokens.iter().filter(|t| t.user_id == user_id).count() >= TOKENS_PER_USER {
                return Err(AuthError::conflict("too many API tokens: delete some first"));
            }
            token.sync = stamp_acc(&mut data, &self.clock, &node, false);
            data.deleted_tokens.remove(&token.id);
            let view = token.view();
            Self::record(&mut data, &self.clock, &node, &actor.email, "token.create", token.name.clone(), &client.ip);
            data.tokens.push(token);
            (view, data.clone())
        };
        self.commit_snapshot(snap);
        Ok((view, value))
    }

    /// An agent's grant for `user_id` (crate::mcp_auth), after they signed in
    /// afresh and allowed it: what they may do, for `days`, through MCP only.
    /// The value is shown this once.
    pub fn create_agent_token(&self, user_id: &str, agent: &str, days: i64, client: &Client) -> Result<(Value, String), AuthError> {
        self.check_writable()?;
        let name: String = format!("Agent: {agent}").chars().take(120).collect();
        let expires = chrono::Utc::now() + chrono::Duration::days(days);
        let value = b64(&random(30));
        let at = crate::store::now();
        let mut token = ApiToken {
            id: hex(&random(16)),
            digest: hex(&sha256(value.as_bytes())),
            user_id: user_id.to_string(),
            name,
            status: "active".into(),
            policies: vec![],
            condition: Default::default(),
            not_before: None,
            expires_on: Some(expires.format("%Y-%m-%dT%H:%M:%SZ").to_string()),
            issued_on: at.clone(),
            modified_on: at,
            last_used: 0,
            agent: Some(agent.chars().take(200).collect()),
            sync: SyncMeta::default(),
        };
        let node = self.sync_node();
        let (view, snap) = {
            let mut data = self.data.lock().unwrap();
            let Some(email) = data.users.iter().find(|u| u.id == user_id && !u.disabled).map(|u| u.email.clone()) else {
                return Err(AuthError::disabled());
            };
            if data.tokens.iter().filter(|t| t.user_id == user_id).count() >= TOKENS_PER_USER {
                return Err(AuthError::conflict("too many API tokens: delete some first"));
            }
            token.sync = stamp_acc(&mut data, &self.clock, &node, false);
            data.deleted_tokens.remove(&token.id);
            let view = token.view();
            Self::record(&mut data, &self.clock, &node, &email, "agent.grant", token.name.clone(), &client.ip);
            data.tokens.push(token);
            (view, data.clone())
        };
        self.commit_snapshot(snap);
        Ok((view, value))
    }

    /// Make the session `session_id` look `secs` older (tests of freshness).
    #[cfg(test)]
    pub fn age_session(&self, session_id: &str, secs: i64) {
        if let Some(s) = self.data.lock().unwrap().sessions.iter_mut().find(|s| s.id == session_id) {
            s.created -= secs;
        }
    }

    /// When the session `session_id` was opened (unix seconds).
    pub fn session_opened(&self, session_id: &str) -> Option<i64> {
        self.data.lock().unwrap().sessions.iter().find(|s| s.id == session_id).map(|s| s.created)
    }

    /// Seal `claims` for an agent's sign-in (crate::mcp_auth): a client
    /// registration (`kind` 'r', kept) or a code (`kind` 'c', good once).
    /// Signed with a key of the fleet's own, so any node can read it.
    pub fn seal_agent(&self, kind: char, claims: &Value, ttl: i64) -> String {
        let secret = self.cluster_secret_bytes();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &sha256(&[b"fucf-agent-v1:".as_slice(), &secret].concat()));
        let body = json!({ "k": kind.to_string(), "jti": b64(&random(16)), "exp": now() + ttl, "c": claims });
        let payload = b64(&serde_json::to_vec(&body).unwrap_or_default());
        let tag = ring::hmac::sign(&key, format!("{kind}.{payload}").as_bytes());
        format!("fucf_{kind}1.{payload}.{}", b64(tag.as_ref()))
    }

    /// The claims of a sealed value of `kind`, if it is ours and not expired;
    /// a code ('c') is spent by reading it (the spent list replicates).
    pub fn open_agent(&self, kind: char, sealed: &str) -> Option<Value> {
        let rest = sealed.trim().strip_prefix(&format!("fucf_{kind}1."))?;
        let (payload, sig) = rest.split_once('.')?;
        let secret = self.cluster_secret_bytes();
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &sha256(&[b"fucf-agent-v1:".as_slice(), &secret].concat()));
        ring::hmac::verify(&key, format!("{kind}.{payload}").as_bytes(), &unb64(sig)?).ok()?;
        let body: Value = serde_json::from_slice(&unb64(payload)?).ok()?;
        let (exp, jti) = (body["exp"].as_i64()?, body["jti"].as_str()?.to_string());
        if body["k"].as_str() != Some(&kind.to_string()) || exp <= now() {
            return None;
        }
        if kind == 'c' {
            if self.check_writable().is_err() {
                return None;
            }
            let snap = {
                let mut data = self.data.lock().unwrap();
                gc_account_state(&mut data, now(), unix_ms());
                if data.spent_jti.contains_key(&jti) {
                    return None;
                }
                data.local_rev = data.local_rev.saturating_add(1);
                let rev = data.local_rev;
                data.spent_jti.insert(jti.clone(), exp);
                data.spent_jti_rev.insert(jti, rev);
                data.clone()
            };
            self.commit_snapshot(snap);
        }
        Some(body["c"].clone())
    }

    fn change_token<T>(&self, actor: &Principal, id: &str, what: &str, change: impl FnOnce(&mut ApiToken) -> Result<T, AuthError>, client: &Client) -> Result<T, AuthError> {
        self.check_writable()?;
        let node = self.sync_node();
        let (out, snap) = {
            let mut data = self.data.lock().unwrap();
            let pos = data
                .tokens
                .iter()
                .position(|t| t.id == id && actor.user_id.as_deref().is_none_or(|u| u == t.user_id))
                .ok_or_else(|| AuthError::new(404, 1003, "no such token"))?;
            let out = change(&mut data.tokens[pos])?;
            data.tokens[pos].sync = stamp_acc(&mut data, &self.clock, &node, false);
            let name = data.tokens[pos].name.clone();
            Self::record(&mut data, &self.clock, &node, &actor.email, what, name, &client.ip);
            (out, data.clone())
        };
        self.commit_snapshot(snap);
        Ok(out)
    }

    /// PUT: what is given replaces what was (the value stays).
    pub fn update_token(&self, actor: &Principal, id: &str, spec: TokenSpec, client: &Client) -> Result<Value, AuthError> {
        self.change_token(
            actor,
            id,
            "token.update",
            |t| {
                // an agent's grant (crate::mcp_auth) may be narrowed by policies, renamed or
                // paused, but keeps its end: a longer one is asked for by signing in again
                if t.agent.is_some() {
                    let mut policies = spec.policies.clone().unwrap_or_else(|| t.policies.clone());
                    let condition = match spec.condition.clone() {
                        Some(given) => given.unwrap_or_default(),
                        None => t.condition.clone(),
                    };
                    if !policies.is_empty() {
                        crate::tokens::validate(&mut policies, &condition).map_err(AuthError::invalid)?;
                    }
                    let name = spec.name.map(|n| n.trim().to_string()).unwrap_or_else(|| t.name.clone());
                    if name.is_empty() || name.chars().count() > 120 {
                        return Err(AuthError::invalid("a token needs a name (at most 120 characters)"));
                    }
                    let status = spec.status.unwrap_or_else(|| t.status.clone());
                    if status != "active" && status != "disabled" {
                        return Err(AuthError::invalid("status must be active or disabled"));
                    }
                    (t.name, t.status, t.policies, t.condition) = (name, status, policies, condition);
                    t.modified_on = crate::store::now();
                    return Ok(t.view());
                }
                *t = Self::token_fields(spec, Some(&*t))?;
                Ok(t.view())
            },
            client,
        )
    }

    /// A new value for a token; the old one stops working.
    pub fn roll_token(&self, actor: &Principal, id: &str, client: &Client) -> Result<String, AuthError> {
        let value = b64(&random(30));
        let digest = hex(&sha256(value.as_bytes()));
        self.change_token(
            actor,
            id,
            "token.roll",
            |t| {
                // an agent's grant is given only by its owner signing in afresh (crate::mcp_auth)
                if t.agent.is_some() {
                    return Err(AuthError::conflict("an agent's grant is not rolled: the agent asks for a new one by signing in again"));
                }
                t.digest = digest;
                t.modified_on = crate::store::now();
                Ok(())
            },
            client,
        )?;
        Ok(value)
    }

    pub fn delete_token(&self, actor: &Principal, id: &str, client: &Client) -> Result<(), AuthError> {
        self.check_writable()?;
        let node = self.sync_node();
        let snap = {
            let mut data = self.data.lock().unwrap();
            let pos = data
                .tokens
                .iter()
                .position(|t| t.id == id && actor.user_id.as_deref().is_none_or(|u| u == t.user_id))
                .ok_or_else(|| AuthError::new(404, 1003, "no such token"))?;
            let gone = data.tokens.remove(pos);
            let tomb = stamp_acc(&mut data, &self.clock, &node, true);
            data.deleted_tokens.insert(gone.id.clone(), tomb);
            Self::record(&mut data, &self.clock, &node, &actor.email, "token.delete", gone.name, &client.ip);
            data.clone()
        };
        self.commit_snapshot(snap);
        Ok(())
    }

    // --------------------------------------------------- Global API Key ----

    /// Somebody presenting X-Auth-Email and X-Auth-Key.
    pub fn api_key(&self, email: &str, key: &str) -> Option<Principal> {
        let digest = hex(&sha256(key.trim().as_bytes()));
        let data = self.data.lock().unwrap();
        let user = data.users.iter().find(|u| u.email.eq_ignore_ascii_case(email.trim()) && !u.disabled)?;
        let kept = user.api_key.as_deref()?;
        if !ct_eq(kept.as_bytes(), digest.as_bytes()) {
            return None;
        }
        Some(Principal {
            user_id: Some(user.id.clone()),
            email: user.email.clone(),
            role: user.role,
            session_id: None,
            must_change_password: false,
            via: Via::ApiKey,
            grant: None,
        })
    }

    /// A new Global API Key (the password again); shown this once. `remove`
    /// takes it away instead.
    pub fn roll_api_key(&self, actor: &Principal, password: &str, remove: bool, client: &Client) -> Result<Option<String>, AuthError> {
        let user_id = Self::own_id(actor)?.to_string();
        let key = (!remove).then(|| hex(&random(19))[..37].to_string());
        let digest = key.as_ref().map(|k| hex(&sha256(k.as_bytes())));
        let what = if remove { "api_key.remove" } else { "api_key.roll" };
        let email = actor.email.clone();
        let ip = client.ip.clone();
        self.with_password(&user_id, password, move |data, at, clock, node| {
            data.users[at].api_key = digest;
            Self::record(data, clock, node, &email, what, String::new(), &ip);
            Ok(())
        })?;
        Ok(key)
    }

    /// What happened lately, newest first.
    pub fn audit(&self) -> Vec<Value> {
        self.data.lock().unwrap().audit.iter().rev().map(|e| serde_json::to_value(e).unwrap_or_default()).collect()
    }
}

impl SyncProvider for Accounts {
    fn domain(&self) -> &'static str {
        "accounts"
    }

    fn current_rev(&self) -> u64 {
        self.data.lock().unwrap().local_rev
    }

    fn epoch(&self) -> String {
        self.data.lock().unwrap().epoch.clone()
    }

    /// Not the cluster secret: it seals sign-in tickets and OAuth hand-off
    /// codes, so whoever held a backup could mint a session for any user,
    /// with no password or second step. A restored fleet keeps its own (or
    /// makes one).
    fn export_for_backup(&self) -> Result<DomainDelta, String> {
        let mut delta = self.export_since(0, None)?;
        if let Value::Object(o) = &mut delta.payload {
            o.remove("cluster_secret");
        }
        Ok(delta)
    }

    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        let mut d = self.data.lock().unwrap().clone();
        gc_account_state(&mut d, now(), unix_ms());
        let full_resync = since_rev == 0 || peer_epoch != Some(d.epoch.as_str()) || since_rev < d.gc_floor_rev;
        let since = if full_resync { 0 } else { since_rev };
        let payload = AccountsDeltaPayload {
            cluster_secret: d.cluster_secret.clone(),
            oauth_config: (!d.oauth_config.sync.is_unset() && (full_resync || d.oauth_config.sync.local_rev > since))
                .then(|| d.oauth_config.clone()),
            users: d
                .users
                .iter()
                .filter(|u| full_resync || u.sync.local_rev > since || u.passkeys.iter().any(|p| p.sync.local_rev > since))
                .cloned()
                .collect(),
            sessions: d.sessions.iter().filter(|s| full_resync || s.sync.local_rev > since).cloned().collect(),
            audit: d.audit.iter().filter(|e| full_resync || e.sync.local_rev > since).cloned().collect(),
            deleted_users: d.deleted_users.iter().filter(|(_, m)| full_resync || m.local_rev > since).map(|(k, v)| (k.clone(), v.clone())).collect(),
            deleted_passkeys: d.deleted_passkeys.iter().filter(|(_, m)| full_resync || m.local_rev > since).map(|(k, v)| (k.clone(), v.clone())).collect(),
            deleted_sessions: d.deleted_sessions.iter().filter(|(_, m)| full_resync || m.local_rev > since).map(|(k, v)| (k.clone(), v.clone())).collect(),
            tokens: d.tokens.iter().filter(|t| full_resync || t.sync.local_rev > since).cloned().collect(),
            deleted_tokens: d.deleted_tokens.iter().filter(|(_, m)| full_resync || m.local_rev > since).map(|(k, v)| (k.clone(), v.clone())).collect(),
            spent_jti: d
                .spent_jti
                .iter()
                .filter(|(jti, _)| full_resync || d.spent_jti_rev.get(*jti).copied().unwrap_or(0) > since)
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            ticket_wrong: d
                .ticket_wrong
                .iter()
                .filter(|(jti, _)| full_resync || d.ticket_wrong_rev.get(*jti).copied().unwrap_or(0) > since)
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
        };
        Ok(DomainDelta {
            domain: "accounts".into(),
            epoch: d.epoch,
            from_rev: since,
            to_rev: d.local_rev,
            full_resync,
            payload: serde_json::to_value(&payload).map_err(|e| e.to_string())?,
        })
    }

    fn merge_delta(&self, delta: &DomainDelta, clock: &HlcClock) -> Result<bool, String> {
        let payload = AccountsDeltaPayload::deserialize(&delta.payload).map_err(|e| e.to_string())?;
        let mut changed = false;
        let snap_opt = {
            let mut d = self.data.lock().unwrap();
            gc_account_state(&mut d, now(), unix_ms());

            if delta.full_resync && self.read_only.load(Ordering::Relaxed) {
                let u_ids: HashSet<String> = payload.users.iter().map(|u| u.id.clone()).collect();
                let s_ids: HashSet<String> = payload.sessions.iter().map(|s| s.id.clone()).collect();
                if d.users.len() != u_ids.len() || d.sessions.len() != s_ids.len() {
                    d.users.retain(|u| u_ids.contains(&u.id));
                    d.sessions.retain(|s| s_ids.contains(&s.id));
                    changed = true;
                }
                let t_ids: HashSet<String> = payload.tokens.iter().map(|t| t.id.clone()).collect();
                if d.tokens.len() != t_ids.len() {
                    d.tokens.retain(|t| t_ids.contains(&t.id));
                    changed = true;
                }
            }

            if let Some(cs) = payload.cluster_secret {
                let take = match &d.cluster_secret {
                    None => true,
                    Some(cur) if cur.created_ms == 0 && cs.created_ms > 0 => true,
                    Some(cur) if cs.created_ms > 0 => cs.preferred_over(cur),
                    _ => false,
                };
                if take && d.cluster_secret.as_ref() != Some(&cs) {
                    d.cluster_secret = Some(cs);
                    changed = true;
                }
            }

            let mut rev = d.local_rev;
            let now_ms = crate::sync::clock::unix_ms();

            if let Some(mut oc) = payload.oauth_config {
                if oc.sync.updated_ms > 0 {
                    oc.sync.clamp_skew(now_ms);
                    clock.observe(oc.sync.updated_ms, oc.sync.seq);
                }
                if oc.sync.wins_over(&d.oauth_config.sync) {
                    rev = rev.saturating_add(1);
                    oc.sync.local_rev = rev;
                    d.oauth_config = oc;
                    changed = true;
                }
            }

            // Merge passkey tombstones first.
            for (pk_id, mut tomb) in payload.deleted_passkeys {
                tomb.deleted = true;
                if tomb.updated_ms > 0 {
                    tomb.clamp_skew(now_ms);
                    clock.observe(tomb.updated_ms, tomb.seq);
                }
                let cur = d.deleted_passkeys.get(&pk_id);
                if cur.is_none_or(|c| tomb.wins_over(c)) {
                    rev = rev.saturating_add(1);
                    tomb.local_rev = rev;
                    d.deleted_passkeys.insert(pk_id.clone(), tomb.clone());
                    for u in &mut d.users {
                        u.passkeys.retain(|p| !(p.id == pk_id && !p.sync.wins_over(&tomb)));
                    }
                    changed = true;
                }
            }

            // Merge users + per-passkey LWW + monotonic totp.last_step.
            for mut incoming in payload.users {
                if incoming.sync.updated_ms > 0 {
                    incoming.sync.clamp_skew(now_ms);
                    clock.observe(incoming.sync.updated_ms, incoming.sync.seq);
                }
                for p in &mut incoming.passkeys {
                    if p.sync.updated_ms > 0 {
                        p.sync.clamp_skew(now_ms);
                        clock.observe(p.sync.updated_ms, p.sync.seq);
                    }
                }
                if let Some(tomb) = d.deleted_users.get(&incoming.id) {
                    if !incoming.sync.wins_over(tomb) {
                        continue;
                    }
                    d.deleted_users.remove(&incoming.id);
                }
                if let Some(pos) = d.users.iter().position(|u| u.id == incoming.id) {
                    let local = &d.users[pos];
                    let incoming_wins = incoming.sync.wins_over(&local.sync);
                    let mut merged = if incoming_wins { incoming.clone() } else { local.clone() };
                    // Monotonic TOTP replay protection when same secret is active.
                    if let (Some(lt), Some(rt)) = (&local.totp, &incoming.totp) {
                        if lt.secret == rt.secret {
                            if let Some(mt) = &mut merged.totp {
                                mt.last_step = lt.last_step.max(rt.last_step);
                            }
                        }
                    }
                    // Per-passkey LWW merge (respecting deleted_passkeys tombstones & max sign_count).
                    let mut pk_map: BTreeMap<String, Passkey> = BTreeMap::new();
                    for p in local.passkeys.iter().chain(incoming.passkeys.iter()) {
                        if let Some(pk_tomb) = d.deleted_passkeys.get(&p.id) {
                            if !p.sync.wins_over(pk_tomb) {
                                continue;
                            }
                        }
                        match pk_map.get_mut(&p.id) {
                            Some(cur) => {
                                let max_sc = cur.sign_count.max(p.sign_count);
                                if p.sync.wins_over(&cur.sync) {
                                    *cur = p.clone();
                                    rev = rev.saturating_add(1);
                                    cur.sync.local_rev = rev;
                                }
                                cur.sign_count = max_sc;
                            }
                            None => {
                                let mut cp = p.clone();
                                if cp.sync.local_rev == 0 {
                                    rev = rev.saturating_add(1);
                                    cp.sync.local_rev = rev;
                                }
                                pk_map.insert(cp.id.clone(), cp);
                            }
                        }
                    }
                    let new_pks: Vec<Passkey> = pk_map.into_values().collect();
                    let pk_changed = new_pks.len() != local.passkeys.len()
                        || new_pks.iter().zip(local.passkeys.iter()).any(|(a, b)| a.id != b.id || a.sign_count != b.sign_count || a.sync != b.sync);
                    let totp_step_changed = merged.totp.as_ref().map(|t| t.last_step) != local.totp.as_ref().map(|t| t.last_step);
                    if incoming_wins || pk_changed || totp_step_changed {
                        merged.passkeys = new_pks;
                        if incoming_wins {
                            rev = rev.saturating_add(1);
                            merged.sync.local_rev = rev;
                        }
                        d.users[pos] = merged;
                        changed = true;
                    }
                } else {
                    incoming.passkeys.retain(|p| d.deleted_passkeys.get(&p.id).is_none_or(|t| p.sync.wins_over(t)));
                    rev = rev.saturating_add(1);
                    incoming.sync.local_rev = rev;
                    for p in &mut incoming.passkeys {
                        rev = rev.saturating_add(1);
                        p.sync.local_rev = rev;
                    }
                    d.users.push(incoming);
                    changed = true;
                }
            }

            // Deleted users
            for (uid, mut tomb) in payload.deleted_users {
                tomb.deleted = true;
                if tomb.updated_ms > 0 {
                    tomb.clamp_skew(now_ms);
                    clock.observe(tomb.updated_ms, tomb.seq);
                }
                let local_sync = d.users.iter().find(|u| u.id == uid).map(|u| &u.sync);
                let cur_best = local_sync.into_iter().chain(d.deleted_users.get(&uid)).max_by(|a, b| a.version_key().cmp(&b.version_key()));
                if cur_best.is_none_or(|b| tomb.wins_over(b)) {
                    rev = rev.saturating_add(1);
                    tomb.local_rev = rev;
                    d.users.retain(|u| u.id != uid);
                    d.sessions.retain(|s| s.user_id != uid);
                    d.deleted_users.insert(uid, tomb);
                    changed = true;
                }
            }

            // Natural-key collision resolution on User.email
            if d.users.len() > 1 {
                d.users.sort_by(|a, b| {
                    (b.sync.updated_ms, b.sync.seq, b.sync.node.as_str(), b.id.as_str())
                        .cmp(&(a.sync.updated_ms, a.sync.seq, a.sync.node.as_str(), a.id.as_str()))
                });
                let mut seen_emails = HashSet::new();
                let mut kept = Vec::with_capacity(d.users.len());
                let users_all = std::mem::take(&mut d.users);
                for u in users_all {
                    if seen_emails.insert(u.email.clone()) {
                        kept.push(u);
                    } else {
                        let mut tomb = u.sync.clone();
                        tomb.deleted = true;
                        rev = rev.saturating_add(1);
                        tomb.local_rev = rev;
                        d.deleted_users.insert(u.id, tomb);
                        changed = true;
                    }
                }
                d.users = kept;
            }

            // Merge sessions
            for mut s in payload.sessions {
                if s.sync.updated_ms > 0 {
                    s.sync.clamp_skew(now_ms);
                    clock.observe(s.sync.updated_ms, s.sync.seq);
                }
                if s.expires <= now() {
                    continue;
                }
                if d.deleted_sessions.get(&s.id).is_some_and(|t| !s.sync.wins_over(t)) {
                    continue;
                }
                if d.deleted_users.get(&s.user_id).is_some_and(|t| !s.sync.wins_over(t)) {
                    continue;
                }
                d.deleted_sessions.remove(&s.id);
                if let Some(pos) = d.sessions.iter().position(|cur| cur.id == s.id) {
                    let max_seen = d.sessions[pos].last_seen.max(s.last_seen);
                    if s.sync.wins_over(&d.sessions[pos].sync) {
                        rev = rev.saturating_add(1);
                        s.sync.local_rev = rev;
                        s.last_seen = max_seen;
                        d.sessions[pos] = s;
                        changed = true;
                    } else if max_seen > d.sessions[pos].last_seen {
                        d.sessions[pos].last_seen = max_seen;
                        changed = true;
                    }
                } else {
                    rev = rev.saturating_add(1);
                    s.sync.local_rev = rev;
                    d.sessions.push(s);
                    changed = true;
                }
            }
            for (sid, mut tomb) in payload.deleted_sessions {
                tomb.deleted = true;
                if tomb.updated_ms > 0 {
                    tomb.clamp_skew(now_ms);
                    clock.observe(tomb.updated_ms, tomb.seq);
                }
                let local_sync = d.sessions.iter().find(|s| s.id == sid).map(|s| &s.sync);
                let cur_best = local_sync.into_iter().chain(d.deleted_sessions.get(&sid)).max_by(|a, b| a.version_key().cmp(&b.version_key()));
                if cur_best.is_none_or(|b| tomb.wins_over(b)) {
                    rev = rev.saturating_add(1);
                    tomb.local_rev = rev;
                    d.sessions.retain(|s| s.id != sid);
                    d.deleted_sessions.insert(sid, tomb);
                    changed = true;
                }
            }

            // Merge API tokens (last writer wins; last use only moves forward)
            for mut t in payload.tokens {
                if t.sync.updated_ms > 0 {
                    t.sync.clamp_skew(now_ms);
                    clock.observe(t.sync.updated_ms, t.sync.seq);
                }
                if d.deleted_tokens.get(&t.id).is_some_and(|tomb| !t.sync.wins_over(tomb)) {
                    continue;
                }
                if d.deleted_users.get(&t.user_id).is_some_and(|tomb| !t.sync.wins_over(tomb)) {
                    continue;
                }
                d.deleted_tokens.remove(&t.id);
                if let Some(pos) = d.tokens.iter().position(|cur| cur.id == t.id) {
                    let last = d.tokens[pos].last_used.max(t.last_used);
                    if t.sync.wins_over(&d.tokens[pos].sync) {
                        rev = rev.saturating_add(1);
                        t.sync.local_rev = rev;
                        t.last_used = last;
                        d.tokens[pos] = t;
                        changed = true;
                    } else if last > d.tokens[pos].last_used {
                        d.tokens[pos].last_used = last;
                        changed = true;
                    }
                } else {
                    rev = rev.saturating_add(1);
                    t.sync.local_rev = rev;
                    d.tokens.push(t);
                    changed = true;
                }
            }
            for (tid, mut tomb) in payload.deleted_tokens {
                tomb.deleted = true;
                if tomb.updated_ms > 0 {
                    tomb.clamp_skew(now_ms);
                    clock.observe(tomb.updated_ms, tomb.seq);
                }
                let local_sync = d.tokens.iter().find(|t| t.id == tid).map(|t| &t.sync);
                let cur_best = local_sync.into_iter().chain(d.deleted_tokens.get(&tid)).max_by(|a, b| a.version_key().cmp(&b.version_key()));
                if cur_best.is_none_or(|b| tomb.wins_over(b)) {
                    rev = rev.saturating_add(1);
                    tomb.local_rev = rev;
                    d.tokens.retain(|t| t.id != tid);
                    d.deleted_tokens.insert(tid, tomb);
                    changed = true;
                }
            }

            // Merge audit log (union by id, sorted chronologically, capped at AUDIT_KEPT)
            let mut audit_added = false;
            let existing_ids: HashSet<String> = d.audit.iter().map(|e| e.id.clone()).collect();
            for mut e in payload.audit {
                if e.id.is_empty() {
                    let sig = sha256(format!("{}|{}|{}|{}|{}", e.at, e.actor, e.action, e.detail, e.ip).as_bytes());
                    e.id = hex(&sig[..16]);
                }
                if e.sync.updated_ms > 0 {
                    e.sync.clamp_skew(now_ms);
                    clock.observe(e.sync.updated_ms, e.sync.seq);
                }
                if !existing_ids.contains(&e.id) && !d.audit.iter().any(|cur| cur.id == e.id) {
                    rev = rev.saturating_add(1);
                    e.sync.local_rev = rev;
                    d.audit.push(e);
                    audit_added = true;
                    changed = true;
                }
            }
            if audit_added {
                d.audit.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.id.cmp(&b.id)));
                let excess = d.audit.len().saturating_sub(AUDIT_KEPT);
                d.audit.drain(..excess);
            }

            // Merge spent_jti & ticket_wrong
            let at = now();
            for (jti, exp) in payload.spent_jti {
                if exp > at && !d.spent_jti.contains_key(&jti) {
                    rev = rev.saturating_add(1);
                    d.spent_jti.insert(jti.clone(), exp);
                    d.spent_jti_rev.insert(jti.clone(), rev);
                    d.ticket_wrong.remove(&jti);
                    d.ticket_wrong_rev.remove(&jti);
                    changed = true;
                }
            }
            for (jti, (w, exp)) in payload.ticket_wrong {
                if exp > at && !d.spent_jti.contains_key(&jti) {
                    let cur = d.ticket_wrong.get(&jti).map(|(cw, _)| *cw).unwrap_or(0);
                    if w > cur {
                        rev = rev.saturating_add(1);
                        d.ticket_wrong.insert(jti.clone(), (w, exp));
                        d.ticket_wrong_rev.insert(jti, rev);
                        changed = true;
                    }
                }
            }

            d.local_rev = rev;
            if changed {
                Some(d.clone())
            } else {
                None
            }
        };
        if let Some(snap) = snap_opt {
            self.commit_snapshot(snap);
        }
        Ok(changed)
    }
}

/// Check a passkey's answer against the user's registered key, and note its use.
fn assert_passkey(user: &mut User, assertion: &Assertion, panel_host: Option<&str>, verified: bool) -> Result<(), AuthError> {
    let malformed = || AuthError::passkey("malformed passkey data");
    let raw_client = unb64(&assertion.client_data).ok_or_else(malformed)?;
    let raw_auth = unb64(&assertion.authenticator_data).ok_or_else(malformed)?;
    let signature = unb64(&assertion.signature).ok_or_else(malformed)?;
    let (_, rp) = client_data(&raw_client, "webauthn.get", panel_host)?;
    let passkey = user.passkeys.iter_mut().find(|p| p.id == assertion.id).ok_or_else(|| AuthError::passkey("this passkey does not belong to this account"))?;
    let count = authenticator_data(&raw_auth, &rp, verified)?;
    verify_signature(passkey.alg, &unb64(&passkey.key).ok_or_else(malformed)?, &raw_auth, &raw_client, &signature)?;
    // a counter that runs backwards means the passkey was copied
    if (count != 0 || passkey.sign_count != 0) && count <= passkey.sign_count {
        return Err(AuthError::passkey("the passkey's counter went backwards: it may have been copied"));
    }
    (passkey.sign_count, passkey.last_used_on) = (count, Some(crate::store::now()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

    fn accounts() -> Accounts {
        let path = std::env::temp_dir().join(format!("fucf-accounts-{}.json", uuid::Uuid::new_v4().simple()));
        Accounts::open(path, Some("panel.example.net".into()))
    }

    fn client() -> Client {
        Client { ip: "198.51.100.7".into(), agent: "tests".into() }
    }

    #[test]
    fn one_address_that_tries_many_accounts_is_locked_out_of_all_of_them() {
        let a = accounts();
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let spray = Client { ip: "2001:db8:1:2:aaaa::1".into(), agent: "tests".into() };
        // a few passwords on many accounts: no account is locked, the address is
        for i in 0..IP_FREE_FAILURES {
            let email = if i % 5 == 0 { "owner@example.com".to_string() } else { format!("nobody{i}@example.com") };
            assert_eq!(a.login(&email, "guess", &spray).unwrap_err().code, 2001, "attempt {i}");
        }
        let err = a.login("owner@example.com", "a good password", &spray).unwrap_err();
        assert_eq!((err.status, err.code), (429, 2002), "the right password too, from that address");
        // the rest of its /64 with it; another address is not held up
        let neighbour = Client { ip: "2001:db8:1:2:bbbb::9".into(), agent: "tests".into() };
        assert_eq!(a.login("owner@example.com", "a good password", &neighbour).unwrap_err().code, 2002);
        assert!(matches!(a.login("owner@example.com", "a good password", &client()).unwrap(), Login::Session(..)));
        // a right password on the way does not clear the address's count
        let other = Client { ip: "203.0.113.5".into(), agent: "tests".into() };
        for _ in 0..IP_FREE_FAILURES - 1 {
            a.login("nobody@example.com", "guess", &other).unwrap_err();
        }
        assert!(matches!(a.login("owner@example.com", "a good password", &other).unwrap(), Login::Session(..)));
        assert_eq!(a.login("nobody@example.com", "guess", &other).unwrap_err().code, 2001, "the 20th wrong one");
        assert_eq!(a.login("owner@example.com", "a good password", &other).unwrap_err().code, 2002);
    }

    fn principal(accounts: &Accounts, token: &str) -> Principal {
        accounts.session(token).unwrap()
    }

    #[test]
    fn a_new_password_ends_the_tokens_whoever_knew_the_old_one_may_have_made() {
        let a = accounts();
        let (first, _) = a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let (editor, _) = a.create_user("editor@example.com", Role::Editor, Some("editor password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&a, &sign_in(&a, "owner@example.com", "a good password"));
        let ed = principal(&a, &sign_in(&a, "editor@example.com", "editor password"));
        let spec = || -> TokenSpec {
            serde_json::from_value(json!({ "name": "certbot", "policies": [{ "effect": "allow", "resources": { "com.cloudflare.api.account.zone.*": "*" }, "permission_groups": [{ "id": "4755a26eedb94da69e1066d98aa820be" }] }] })).unwrap()
        };
        let works = |v: &str| a.token(v, None).is_some_and(|r| r.is_ok());
        let editor_id = editor["id"].as_str().unwrap();
        let (_, plain) = a.create_token(&ed, spec(), &client()).unwrap();
        let (_, agent) = a.create_agent_token(editor_id, "claude", 90, &client()).unwrap();
        let (_, owners) = a.create_token(&owner, spec(), &client()).unwrap();
        let key = a.roll_api_key(&ed, "editor password", false, &client()).unwrap().unwrap();
        // asked to keep the API tokens: the agents' grants still go
        assert_eq!(a.change_password(&ed, "editor password", "second password", true, &client()).unwrap(), 1);
        assert!(works(&plain) && !works(&agent) && a.api_key("editor@example.com", &key).is_some());
        // by default every token of the user goes, and nobody else's
        let (_, agent) = a.create_agent_token(editor_id, "claude", 90, &client()).unwrap();
        assert_eq!(a.change_password(&ed, "second password", "third password", false, &client()).unwrap(), 2);
        assert!(!works(&plain) && !works(&agent) && works(&owners));
        assert!(a.tokens(&ed).is_empty());
        assert!(a.api_key("editor@example.com", &key).is_none(), "nor does the Global API Key outlive it");
        // an administrator's reset of the password ends them too
        let (_, plain) = a.create_token(&ed, spec(), &client()).unwrap();
        let key = a.roll_api_key(&ed, "third password", false, &client()).unwrap().unwrap();
        a.update_user(editor_id, None, None, true, false, &owner, &client()).unwrap();
        assert!(!works(&plain) && works(&owners));
        assert!(a.api_key("editor@example.com", &key).is_none());
        assert!(first["id"].is_string());
    }

    #[test]
    fn api_tokens_sync_roll_expire_and_the_global_key() {
        let a = accounts();
        a.set_sync_identity(Arc::new(HlcClock::default()), "au".into());
        let b = accounts();
        b.set_sync_identity(Arc::new(HlcClock::default()), "eu".into());
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let session = sign_in(&a, "owner@example.com", "a good password");
        let owner = principal(&a, &session);
        let spec = |extra: Value| -> TokenSpec {
            let mut v = json!({
                "name": "certbot",
                "policies": [{ "effect": "allow", "resources": { "com.cloudflare.api.account.zone.*": "*" }, "permission_groups": [{ "id": "4755a26eedb94da69e1066d98aa820be" }] }],
                "condition": { "request.ip": { "in": ["198.51.100.0/24"] } },
            });
            for (k, x) in extra.as_object().unwrap() {
                v[k] = x.clone();
            }
            serde_json::from_value(v).unwrap()
        };
        let (view, value) = a.create_token(&owner, spec(json!({})), &client()).unwrap();
        assert_eq!(value.len(), 40);
        assert_eq!(view["policies"][0]["permission_groups"][0]["name"], "DNS Write");
        assert!(view.get("digest").is_none() && view.get("value").is_none());
        let id = view["id"].as_str().unwrap().to_string();
        let here: Option<std::net::IpAddr> = Some("198.51.100.7".parse().unwrap());
        let who = a.token(&value, here).unwrap().unwrap();
        assert_eq!((who.via, who.email.as_str(), who.role), (Via::Token, "owner@example.com", Role::Admin));
        assert_eq!(a.token(&value, Some("203.0.113.1".parse().unwrap())).unwrap().unwrap_err().code, 9109);
        assert!(a.token("not a token", here).is_none());
        assert_eq!(a.tokens(&owner).len(), 1);
        assert!(a.create_token(&owner, spec(json!({ "policies": [] })), &client()).is_err());
        assert!(a.create_token(&owner, spec(json!({ "expires_on": "tomorrow" })), &client()).is_err());

        // to the other node
        assert!(b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock).unwrap());
        assert!(b.token(&value, here).unwrap().is_ok(), "a token made on one node works on the others");

        // a new value; the old one stops working
        let rolled = a.roll_token(&owner, &id, &client()).unwrap();
        assert!(a.token(&value, here).is_none());
        assert!(a.token(&rolled, here).unwrap().is_ok());
        // a PUT of the status alone: the address condition and the times stay
        let later = "2999-01-01T00:00:00Z";
        a.update_token(&owner, &id, spec(json!({ "expires_on": later })), &client()).unwrap();
        a.update_token(&owner, &id, serde_json::from_value(json!({ "status": "disabled" })).unwrap(), &client()).unwrap();
        assert_eq!(a.token(&rolled, here).unwrap().unwrap_err().code, 1000);
        a.update_token(&owner, &id, serde_json::from_value(json!({ "status": "active" })).unwrap(), &client()).unwrap();
        assert_eq!(a.token(&rolled, Some("203.0.113.1".parse().unwrap())).unwrap().unwrap_err().code, 9109, "the condition stays");
        let view = a.tokens(&owner).into_iter().find(|t| t["id"] == id.as_str()).unwrap();
        assert_eq!(view["expires_on"], later, "so does the end");
        // taken away only by naming them
        a.update_token(&owner, &id, serde_json::from_value(json!({ "condition": null, "expires_on": null })).unwrap(), &client()).unwrap();
        assert!(a.token(&rolled, None).unwrap().is_ok(), "the condition went with the PUT that named it");
        let view = a.tokens(&owner).into_iter().find(|t| t["id"] == id.as_str()).unwrap();
        assert!(view["expires_on"].is_null());

        // out of its time
        let (_, old) = a.create_token(&owner, spec(json!({ "expires_on": "2020-01-01T00:00:00Z" })), &client()).unwrap();
        assert_eq!(a.token(&old, here).unwrap().unwrap_err().code, 1000);
        let (_, later) = a.create_token(&owner, spec(json!({ "not_before": "2999-01-01T00:00:00+08:00" })), &client()).unwrap();
        assert_eq!(a.token(&later, here).unwrap().unwrap_err().code, 1000);

        // deleting reaches the other node too
        a.delete_token(&owner, &id, &client()).unwrap();
        assert!(a.token(&rolled, here).is_none());
        b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock).unwrap();
        assert!(b.token(&value, here).is_none() && b.token(&rolled, here).is_none());
        assert_eq!(b.tokens(&Principal::system()).len(), 2);

        // the Global API Key takes the password, is shown once, and can be taken away
        assert!(a.roll_api_key(&owner, "wrong password", false, &client()).is_err());
        let key = a.roll_api_key(&owner, "a good password", false, &client()).unwrap().unwrap();
        assert_eq!(key.len(), 37);
        assert_eq!(a.api_key("OWNER@example.com", &key).unwrap().via, Via::ApiKey);
        assert!(a.api_key("owner@example.com", "0123").is_none());
        assert_eq!(a.me(owner.user_id.as_deref().unwrap(), None).unwrap()["api_key"], true);
        assert_eq!(a.roll_api_key(&owner, "a good password", true, &client()).unwrap(), None);
        assert!(a.api_key("owner@example.com", &key).is_none());

        // the user goes, the tokens go
        a.create_user("other@example.com", Role::Editor, Some("another good password"), "owner@example.com", &client()).unwrap();
        let other_id = a.users().iter().find(|u| u["email"] == "other@example.com").unwrap()["id"].as_str().unwrap().to_string();
        let mut other = owner.clone();
        other.user_id = Some(other_id.clone());
        other.email = "other@example.com".into();
        let (_, theirs) = a.create_token(&other, spec(json!({})), &client()).unwrap();
        assert!(a.token(&theirs, here).unwrap().is_ok());
        assert!(a.tokens(&owner).len() == 2 && a.tokens(&other).len() == 1, "each sees their own");
        a.delete_user(&other_id, &owner, &client()).unwrap();
        assert!(a.token(&theirs, here).is_none());
    }

    fn sign_in(accounts: &Accounts, email: &str, password: &str) -> String {
        match accounts.login(email, password, &client()).unwrap() {
            Login::Session(token, _) => token,
            Login::SecondStep { .. } => panic!("a second step was asked for"),
        }
    }

    #[test]
    fn codes_and_encodings() {
        // RFC 6238, appendix B (SHA-1, the 8-digit values cut to 6)
        let secret = b"12345678901234567890";
        assert_eq!((totp_code(secret, 59 / 30), totp_code(secret, 1111111109 / 30), totp_code(secret, 2000000000 / 30)), ("287082".into(), "081804".into(), "279037".into()));
        assert_eq!(totp_step(secret, "287 082", 59), Some(1));
        assert_eq!(totp_step(secret, "287082", 59 + 30), Some(1), "the code of the step before is still taken");
        assert_eq!((totp_step(secret, "287082", 59 + 90), totp_step(secret, "28708", 59), totp_step(secret, "abcdef", 59)), (None, None, None));
        // RFC 4648
        assert_eq!((base32(b"foobar"), base32(b"fo"), base32(b"")), ("MZXW6YTBOI".into(), "MZXQ".into(), "".into()));
        assert_eq!(unbase32("mzxw6ytboi").as_deref(), Some(&b"foobar"[..]));
        assert_eq!((unbase32("MZXQ====").as_deref(), unbase32("M1")), (Some(&b"fo"[..]), None));
        let secret = random(20);
        assert_eq!(unbase32(&base32(&secret)), Some(secret));

        let code = backup_code();
        assert!(code.len() == 11 && code.as_bytes()[5] == b'-' && code != backup_code());
        assert_eq!(backup_digest(&code), backup_digest(&code.to_uppercase().replace('-', " ")));
        let password = random_password();
        assert!(password.len() == 20 && password != random_password() && check_password(&password, "a@b.c").is_ok());

        let hash = PasswordHash::of("correct horse");
        assert!(hash.matches("correct horse") && !hash.matches("correct horse ") && !hash.matches(""));
        assert_ne!(hash.hash, PasswordHash::of("correct horse").hash, "salted");
        assert!(check_password("short", "a@b.c").is_err() && check_password("A@B.c-long", "a@b.c-long").is_err());
        assert_eq!(normalize_email(" Admin@Example.COM ").unwrap(), "admin@example.com");
        for bad in ["", "admin", "admin@", "@example.com", "admin@localhost", "a b@example.com", "a@b@example.com", "a@.com"] {
            assert!(normalize_email(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn users_passwords_and_sessions() {
        let accounts = accounts();
        assert!(!accounts.initialized());
        // the first account, with a password of its owner's choosing
        let (first, generated) = accounts.create_user("Owner@Example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        assert!(accounts.initialized() && generated.is_none() && first["email"] == "owner@example.com" && first["must_change_password"] == false);
        assert_eq!(accounts.create_user("owner@example.com", Role::Viewer, None, "x", &client()).unwrap_err().code, 2013);
        assert!(accounts.create_user("not an address", Role::Viewer, None, "x", &client()).is_err());
        assert!(accounts.create_user("weak@example.com", Role::Viewer, Some("1234"), "x", &client()).is_err());

        let token = sign_in(&accounts, " owner@example.COM", "a good password");
        let owner = principal(&accounts, &token);
        assert!(owner.role == Role::Admin && owner.email == "owner@example.com" && owner.session_id.is_some());
        assert!(accounts.session("fucf_s_something-else").is_none() && accounts.session(&token[7..]).is_none());
        assert_eq!(accounts.login("owner@example.com", "wrong", &client()).unwrap_err(), AuthError::credentials());
        assert_eq!(accounts.login("nobody@example.com", "a good password", &client()).unwrap_err(), AuthError::credentials(), "nothing tells an unknown address from a wrong password");

        // a second user gets a made-up password, to be changed
        let (editor, generated) = accounts.create_user("editor@example.com", Role::Editor, None, &owner.email, &client()).unwrap();
        let generated = generated.unwrap();
        assert!(editor["must_change_password"] == true && generated.len() == 20);
        let editor_token = sign_in(&accounts, "editor@example.com", &generated);
        let editor_user = principal(&accounts, &editor_token);
        assert_eq!(accounts.change_password(&editor_user, "wrong", "another password", false, &client()).unwrap_err().code, 2014);
        assert!(accounts.change_password(&editor_user, &generated, "short", false, &client()).is_err());
        let second_session = sign_in(&accounts, "editor@example.com", &generated);
        accounts.change_password(&editor_user, &generated, "another password", false, &client()).unwrap();
        assert!(accounts.session(&editor_token).is_some() && accounts.session(&second_session).is_none(), "the other sessions end");
        assert!(accounts.login("editor@example.com", &generated, &client()).is_err());
        let me = accounts.me(editor_user.user_id.as_deref().unwrap(), editor_user.session_id.as_deref()).unwrap();
        assert!(me["must_change_password"] == false && me["sessions"].as_array().unwrap().len() == 1 && me["sessions"][0]["current"] == true && me["sessions"][0]["ip"] == "198.51.100.7");

        // wrong passwords lock the account for a while
        for _ in 0..FREE_ATTEMPTS - 1 {
            assert_eq!(accounts.login("editor@example.com", "guess", &client()).unwrap_err().code, 2001);
        }
        assert_eq!(accounts.login("editor@example.com", "another password", &client()).unwrap_err().code, 2002, "even the right password has to wait");
        // an administrator's reset lifts it, with a new made-up password
        let editor_id = editor["id"].as_str().unwrap();
        let (_, reset) = accounts.update_user(editor_id, None, None, true, false, &owner, &client()).unwrap();
        assert!(accounts.session(&editor_token).is_none(), "signed out by the reset");
        let editor_token = sign_in(&accounts, "editor@example.com", &reset.unwrap());

        // roles, disabling, deleting -- and the last administrator stays
        let owner_id = first["id"].as_str().unwrap();
        assert_eq!(accounts.update_user(owner_id, Some(Role::Viewer), None, false, false, &owner, &client()).unwrap_err().code, 2013);
        assert_eq!(accounts.delete_user(owner_id, &owner, &client()).unwrap_err().code, 2013);
        assert!(accounts.delete_user(owner_id, &principal(&accounts, &editor_token), &client()).is_err(), "the only administrator");
        let (changed, _) = accounts.update_user(editor_id, Some(Role::Viewer), Some(true), false, false, &owner, &client()).unwrap();
        assert!(changed["role"] == "viewer" && changed["disabled"] == true && accounts.session(&editor_token).is_none());
        assert_eq!(accounts.login("editor@example.com", "whatever it is", &client()).unwrap_err().code, 2001);
        accounts.delete_user(editor_id, &owner, &client()).unwrap();
        assert_eq!((accounts.users().len(), accounts.delete_user(editor_id, &owner, &client()).unwrap_err().code), (1, 2012));

        // sessions end by hand, and everything is still there after a restart
        let other = sign_in(&accounts, "owner@example.com", "a good password");
        let other_id = principal(&accounts, &other).session_id.unwrap();
        accounts.revoke_session(&owner, &other_id).unwrap();
        assert!(accounts.session(&other).is_none() && accounts.revoke_session(&owner, &other_id).is_err());
        let path = accounts.path.clone().unwrap();
        let reopened = Accounts::open(path.clone(), None);
        assert!(reopened.session(&token).is_some() && reopened.users().len() == 1);
        let actions: Vec<String> = reopened.audit().iter().map(|e| e["action"].as_str().unwrap().to_string()).collect();
        for expected in ["user.create", "login", "login.failed", "password.change", "user.update", "user.delete"] {
            assert!(actions.iter().any(|a| a == expected), "{expected} in {actions:?}");
        }
        let stored = std::fs::read_to_string(&path).unwrap();
        assert!(!stored.contains("a good password") && !stored.contains(&token), "neither passwords nor session tokens are stored");
        reopened.logout(owner.session_id.as_deref().unwrap());
        assert!(reopened.session(&token).is_none());
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn two_step_verification_and_backup_codes() {
        let accounts = accounts();
        accounts.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&accounts, &sign_in(&accounts, "owner@example.com", "a good password"));
        let code_at = |secret: &str, offset: i64| totp_code(&unbase32(secret).unwrap(), ((now() + offset) / 30) as u64);

        // backup codes are a stand-in for the second step: none without it
        assert_eq!(accounts.backup_codes_regenerate(&owner, "a good password", &client()).unwrap_err().code, 2013);
        let (secret, uri) = accounts.totp_begin(&owner).unwrap();
        assert!(uri.starts_with("otpauth://totp/fucloudflare:owner%40example.com?secret=") && uri.contains(&secret) && uri.contains("issuer=fucloudflare"));
        // not in force until a code is shown
        assert!(matches!(accounts.login("owner@example.com", "a good password", &client()).unwrap(), Login::Session(..)));
        assert_eq!(accounts.totp_enable(&owner, "000000", &client()).unwrap_err().code, 2003);
        let codes = accounts.totp_enable(&owner, &code_at(&secret, 0), &client()).unwrap();
        assert!(codes.len() == 10 && codes.iter().collect::<std::collections::HashSet<_>>().len() == 10);
        assert!(accounts.totp_begin(&owner).is_err() && accounts.totp_enable(&owner, &code_at(&secret, 0), &client()).is_err());
        let me = accounts.me(owner.user_id.as_deref().unwrap(), None).unwrap();
        assert!(me["two_factor"] == true && me["backup_codes_left"] == 10);

        // now the password alone is not enough
        let ticket = || match accounts.login("owner@example.com", "a good password", &client()).unwrap() {
            Login::SecondStep { ticket, methods } => {
                assert_eq!(methods, ["totp", "backup_code"]);
                ticket
            }
            Login::Session(..) => panic!("signed in without the second step"),
        };
        let first = ticket();
        assert_eq!(accounts.second_step(&first, Proof::Totp("123456".into()), &client()).unwrap_err().code, 2003);
        // the code that switched it on was used; the next one works -- once
        assert!(accounts.second_step(&first, Proof::Totp(code_at(&secret, 0)), &client()).unwrap_err().message.contains("used already"));
        let (token, _) = accounts.second_step(&first, Proof::Totp(code_at(&secret, 30)), &client()).unwrap();
        assert!(accounts.session(&token).is_some());
        assert_eq!(accounts.second_step(&first, Proof::Totp(code_at(&secret, 30)), &client()).unwrap_err().code, 2004, "a ticket is for one login");
        assert!(accounts.second_step(&ticket(), Proof::Totp(code_at(&secret, 30)), &client()).is_err(), "and a code for one, too");

        // a backup code works instead, once, in any spelling
        let (token, _) = accounts.second_step(&ticket(), Proof::BackupCode(codes[3].to_uppercase().replace('-', "")), &client()).unwrap();
        assert!(accounts.session(&token).is_some());
        assert_eq!(accounts.second_step(&ticket(), Proof::BackupCode(codes[3].clone()), &client()).unwrap_err().code, 2003);
        assert_eq!(accounts.me(owner.user_id.as_deref().unwrap(), None).unwrap()["backup_codes_left"], 9);

        // new codes at any time: the old ones are void
        assert_eq!(accounts.backup_codes_regenerate(&owner, "wrong", &client()).unwrap_err().code, 2014);
        let fresh = accounts.backup_codes_regenerate(&owner, "a good password", &client()).unwrap();
        assert!(fresh.len() == 10 && !fresh.contains(&codes[0]));
        assert!(accounts.second_step(&ticket(), Proof::BackupCode(codes[0].clone()), &client()).is_err());
        assert!(accounts.second_step(&ticket(), Proof::BackupCode(fresh[9].clone()), &client()).is_ok());
        let stored = std::fs::read_to_string(accounts.path.as_ref().unwrap()).unwrap();
        assert!(fresh.iter().all(|code| !stored.contains(code.as_str())), "backup codes are stored as digests");

        // too many wrong codes on one ticket: the ticket dies and the account is locked
        let stubborn = ticket();
        for attempt in 0..FREE_ATTEMPTS {
            let code = accounts.second_step(&stubborn, Proof::BackupCode("aaaaa-aaaaa".into()), &client()).unwrap_err().code;
            assert_eq!(code, if attempt + 1 < FREE_ATTEMPTS { 2003 } else { 2002 });
        }
        assert_eq!(accounts.second_step(&stubborn, Proof::BackupCode(fresh[0].clone()), &client()).unwrap_err().code, 2004);
        assert_eq!(accounts.login("owner@example.com", "a good password", &client()).unwrap_err().code, 2002);

        // switched off (and unlocked after reset), the password is enough again and the codes are gone
        assert!(accounts.two_factor_disable(&owner, "wrong", &client()).is_err());
        accounts.two_factor_disable(&owner, "a good password", &client()).unwrap();
        assert_eq!(accounts.me(owner.user_id.as_deref().unwrap(), None).unwrap()["two_factor"], false);
        std::fs::remove_file(accounts.path.as_ref().unwrap()).ok();
    }

    /// A passkey as an authenticator holds it: a P-256 key and a counter.
    struct Authenticator {
        key: EcdsaKeyPair,
        id: String,
        count: u32,
    }

    impl Authenticator {
        fn new() -> Authenticator {
            let rng = ring::rand::SystemRandom::new();
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            Authenticator { key: EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng).unwrap(), id: b64(&random(16)), count: 0 }
        }

        fn spki(&self) -> String {
            let mut der = vec![0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00];
            der.extend_from_slice(self.key.public_key().as_ref());
            b64(&der)
        }

        fn data(&mut self, rp: &str, flags: u8) -> Vec<u8> {
            self.count += 1;
            let mut data = sha256(rp.as_bytes()).to_vec();
            data.push(flags);
            data.extend_from_slice(&self.count.to_be_bytes());
            data
        }

        fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
            // as a browser does it: base64url of the challenge bytes (the panel passes our text as UTF-8)
            json!({ "type": kind, "challenge": b64(challenge.as_bytes()), "origin": origin, "crossOrigin": false }).to_string().into_bytes()
        }

        fn rp(origin: &str) -> String {
            origin.split("://").nth(1).unwrap().split(':').next().unwrap().to_string()
        }

        fn register(&mut self, challenge: &str, origin: &str) -> Registration {
            Registration {
                id: self.id.clone(),
                public_key: self.spki(),
                alg: -7,
                client_data: b64(&Self::client_data("webauthn.create", challenge, origin)),
                authenticator_data: b64(&self.data(&Self::rp(origin), 0x45)),
                name: "laptop".into(),
            }
        }

        fn assert(&mut self, challenge: &str, origin: &str, flags: u8) -> Assertion {
            let (client, auth) = (Self::client_data("webauthn.get", challenge, origin), self.data(&Self::rp(origin), flags));
            let mut signed = auth.clone();
            signed.extend_from_slice(&sha256(&client));
            let signature = self.key.sign(&ring::rand::SystemRandom::new(), &signed).unwrap();
            Assertion { id: self.id.clone(), client_data: b64(&client), authenticator_data: b64(&auth), signature: b64(signature.as_ref()) }
        }
    }

    #[test]
    fn passkeys() {
        const ORIGIN: &str = "https://panel.example.net";
        let accounts = accounts();
        accounts.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&accounts, &sign_in(&accounts, "owner@example.com", "a good password"));
        let mut key = Authenticator::new();

        assert_eq!(relying_party(ORIGIN, Some("panel.example.net")).as_deref(), Some("panel.example.net"));
        assert_eq!(relying_party("http://localhost:8787", None).as_deref(), Some("localhost"));
        for elsewhere in ["https://evil.example", "http://panel.example.net", "https://panel.example.net.evil.example", "http://127.0.0.1:8787", "panel.example.net"] {
            assert_eq!(relying_party(elsewhere, Some("panel.example.net")), None, "{elsewhere}");
        }

        // registering: our challenge, our origin, once
        let options = accounts.passkey_register_begin(&owner).unwrap();
        let challenge = options["challenge"].as_str().unwrap().to_string();
        assert!(options["user"]["name"] == "owner@example.com" && options["exclude"].as_array().unwrap().is_empty());
        assert_eq!(accounts.passkey_register(&owner, &key.register(&challenge, "https://evil.example"), &client()).unwrap_err().code, 2008);
        assert_eq!(accounts.passkey_register(&owner, &key.register("made-up", ORIGIN), &client()).unwrap_err().code, 2004);
        let added = accounts.passkey_register(&owner, &key.register(&challenge, ORIGIN), &client()).unwrap();
        assert_eq!(added["name"], "laptop");
        assert_eq!(accounts.passkey_register(&owner, &key.register(&challenge, ORIGIN), &client()).unwrap_err().code, 2004, "a challenge is for one ceremony");
        let again = accounts.passkey_register_begin(&owner).unwrap();
        assert_eq!(again["exclude"], json!([key.id]));
        assert_eq!(accounts.passkey_register(&owner, &key.register(again["challenge"].as_str().unwrap(), ORIGIN), &client()).unwrap_err().code, 2013);

        // signing in with it alone: it has to have verified its user
        let challenge = accounts.passkey_login_begin();
        assert!(accounts.passkey_login(&key.assert(&challenge, ORIGIN, 0x01), &client()).unwrap_err().message.contains("verify its user"));
        let challenge = accounts.passkey_login_begin();
        let (token, user) = accounts.passkey_login(&key.assert(&challenge, ORIGIN, 0x05), &client()).unwrap();
        assert!(user["email"] == "owner@example.com" && accounts.session(&token).is_some());
        let me = accounts.me(owner.user_id.as_deref().unwrap(), None).unwrap();
        assert!(me["passkey_list"][0]["last_used_on"].is_string() && me["sessions"].as_array().unwrap().iter().any(|s| s["method"] == "passkey"));
        // a signature cannot be moved to other data, an answer cannot be replayed, a stranger's passkey is nobody's
        let challenge = accounts.passkey_login_begin();
        let good = key.assert(&challenge, ORIGIN, 0x05);
        let mut tampered = good.clone();
        tampered.authenticator_data = b64(&key.data("panel.example.net", 0x05));
        assert!(accounts.passkey_login(&tampered, &client()).unwrap_err().message.contains("signature"));
        assert_eq!(accounts.passkey_login(&good, &client()).unwrap_err().code, 2004, "the challenge went with the failed attempt");
        let challenge = accounts.passkey_login_begin();
        assert!(accounts.passkey_login(&Authenticator::new().assert(&challenge, ORIGIN, 0x05), &client()).unwrap_err().message.contains("not registered"));
        // a counter that runs backwards
        let challenge = accounts.passkey_login_begin();
        key.count = 0;
        assert!(accounts.passkey_login(&key.assert(&challenge, ORIGIN, 0x05), &client()).unwrap_err().message.contains("backwards"));
        key.count = 50;

        // as the second step after the password
        let (secret, _) = accounts.totp_begin(&owner).unwrap();
        accounts.totp_enable(&owner, &totp_code(&unbase32(&secret).unwrap(), (now() / 30) as u64), &client()).unwrap();
        let Login::SecondStep { ticket, methods } = accounts.login("owner@example.com", "a good password", &client()).unwrap() else { panic!() };
        assert_eq!(methods, ["totp", "backup_code", "passkey"]);
        assert!(accounts.second_step(&ticket, Proof::Passkey(key.assert("another-challenge", ORIGIN, 0x01)), &client()).is_err());
        let (token, _) = accounts.second_step(&ticket, Proof::Passkey(key.assert(&ticket, ORIGIN, 0x01)), &client()).unwrap();
        assert!(accounts.session(&token).is_some());

        // removed, it opens nothing
        accounts.passkey_delete(&owner, &key.id, &client()).unwrap();
        assert!(accounts.passkey_delete(&owner, &key.id, &client()).is_err());
        let challenge = accounts.passkey_login_begin();
        assert!(accounts.passkey_login(&key.assert(&challenge, ORIGIN, 0x05), &client()).is_err());
        std::fs::remove_file(accounts.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn wrong_passwords_from_elsewhere_do_not_shut_out_whoever_is_signed_in() {
        let a = accounts();
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let at = |ip: &str| Client { ip: ip.into(), agent: "tests".into() };
        let good = |ip: &str| a.login("owner@example.com", "a good password", &at(ip));
        let wrong = |ip: &str| a.login("owner@example.com", "guess", &at(ip)).unwrap_err().code;
        assert!(matches!(good("2001:db8:1:2::7").unwrap(), Login::Session(..)));
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(wrong("203.0.113.5"), 2001);
        }
        assert_eq!(good("203.0.113.5").unwrap_err().code, 2002, "locked where the guesses come from");
        assert_eq!(good("198.51.100.9").unwrap_err().code, 2002, "and anywhere the user is not signed in");
        // single sign-on asks for no password: the lock is not in its way
        // (looked at before a sign-in ends the lock, below)
        assert!(a.data.lock().unwrap().users[0].locked_until > now());
        let code = a.oauth_handoff("owner@example.com", None, &client()).unwrap();
        assert!(matches!(a.oauth_redeem(&code, &at("198.51.100.9")).unwrap(), Login::Session(..)));
        // locked again: where the user is signed in (the /64, for IPv6) the right password still is enough
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(wrong("203.0.113.6"), 2001);
        }
        assert_eq!(good("203.0.113.6").unwrap_err().code, 2002);
        assert!(matches!(good("2001:db8:1:2:aaaa::1").unwrap(), Login::Session(..)));
        // but it gives no more guesses there than an account has without a lock
        for _ in 0..FREE_ATTEMPTS {
            assert_eq!(wrong("203.0.113.7"), 2001);
        }
        for _ in 0..FREE_ATTEMPTS - 1 {
            assert_eq!(wrong("2001:db8:1:2::8"), 2001);
        }
        assert_eq!(wrong("2001:db8:1:2::8"), 2002);
        assert_eq!(good("2001:db8:1:2::8").unwrap_err().code, 2002);
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn guesses_made_at_once_are_no_more_than_guesses_made_in_turn() {
        let a = accounts();
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let codes: Vec<u32> = std::thread::scope(|s| {
            let tries: Vec<_> = (0..FREE_ATTEMPTS + 7)
                .map(|i| {
                    let a = &a;
                    s.spawn(move || a.login("owner@example.com", "guess", &Client { ip: format!("203.0.113.{i}"), agent: "tests".into() }).unwrap_err().code)
                })
                .collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(codes.iter().filter(|c| **c == 2001).count() as u32, FREE_ATTEMPTS, "{codes:?}");
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn second_step_failures_lock_the_account() {
        let accounts = accounts();
        accounts.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&accounts, &sign_in(&accounts, "owner@example.com", "a good password"));
        let (secret, _) = accounts.totp_begin(&owner).unwrap();
        accounts.totp_enable(&owner, &totp_code(&unbase32(&secret).unwrap(), (now() / 30) as u64), &client()).unwrap();
        // even fetching a fresh ticket each time must not bypass lockout
        for attempt in 0..FREE_ATTEMPTS {
            let Login::SecondStep { ticket, .. } = accounts.login("owner@example.com", "a good password", &client()).unwrap() else { panic!() };
            let err = accounts.second_step(&ticket, Proof::Totp("000000".into()), &client()).unwrap_err();
            if attempt + 1 < FREE_ATTEMPTS {
                assert_eq!(err.code, 2003);
            } else {
                assert_eq!(err.code, 2002);
            }
        }
        assert_eq!(accounts.login("owner@example.com", "a good password", &client()).unwrap_err().code, 2002);
        std::fs::remove_file(accounts.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn tickets_fetched_before_the_lock_take_no_more_codes() {
        let accounts = accounts();
        accounts.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&accounts, &sign_in(&accounts, "owner@example.com", "a good password"));
        let (secret, _) = accounts.totp_begin(&owner).unwrap();
        let secret = unbase32(&secret).unwrap();
        accounts.totp_enable(&owner, &totp_code(&secret, (now() / 30) as u64), &client()).unwrap();
        // the right password, asked for many times before any wrong code, locks nothing
        let tickets: Vec<String> = (0..FREE_ATTEMPTS + 2)
            .map(|_| {
                let Login::SecondStep { ticket, .. } = accounts.login("owner@example.com", "a good password", &client()).unwrap() else { panic!() };
                ticket
            })
            .collect();
        for ticket in &tickets[..FREE_ATTEMPTS as usize] {
            accounts.second_step(ticket, Proof::Totp("000000".into()), &client()).unwrap_err();
        }
        // locked now: the tickets kept back take no guesses, not even the right code
        let spare = &tickets[FREE_ATTEMPTS as usize];
        assert_eq!(accounts.second_step(spare, Proof::Totp("111111".into()), &client()).unwrap_err().code, 2002);
        let right = totp_code(&secret, (now() / 30) as u64 + 1);
        assert_eq!(accounts.second_step(&tickets[FREE_ATTEMPTS as usize + 1], Proof::Totp(right), &client()).unwrap_err().code, 2002);
        std::fs::remove_file(accounts.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn accounts_sync_users_passkeys_sessions_audit() {
        const ORIGIN: &str = "https://panel.example.net";
        let a = accounts();
        a.set_sync_identity(Arc::new(HlcClock::default()), "au".into());
        a.set_api_token_secret("shared-token");
        let b = accounts();
        b.set_sync_identity(Arc::new(HlcClock::default()), "eu".into());
        b.set_api_token_secret("shared-token");

        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok_a = sign_in(&a, "owner@example.com", "a good password");
        let owner_a = principal(&a, &tok_a);
        let mut key = Authenticator::new();
        let reg_opts = a.passkey_register_begin(&owner_a).unwrap();
        let reg_chal = reg_opts["challenge"].as_str().unwrap();
        a.passkey_register(&owner_a, &key.register(reg_chal, ORIGIN), &client()).unwrap();

        let (totp_secret, _) = a.totp_begin(&owner_a).unwrap();
        let step0 = totp_code(&unbase32(&totp_secret).unwrap(), (now() / 30) as u64);
        a.totp_enable(&owner_a, &step0, &client()).unwrap();

        // Sync A -> B
        let delta = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&delta, &b.clock).unwrap());
        assert!(b.session(&tok_a).is_some(), "session opened on A works on B");

        // Passkey login works on B
        let ch_b = b.passkey_login_begin();
        let (tok_b, _) = b.passkey_login(&key.assert(&ch_b, ORIGIN, 0x05), &client()).unwrap();
        assert!(b.session(&tok_b).is_some());

        // TOTP step used on A is rejected on B
        let Login::SecondStep { ticket, .. } = b.login("owner@example.com", "a good password", &client()).unwrap() else { panic!() };
        assert!(b.second_step(&ticket, Proof::Totp(step0), &client()).unwrap_err().message.contains("used already"));

        // Logout & passkey delete on B sync back to A
        b.logout(owner_a.session_id.as_deref().unwrap());
        b.passkey_delete(&owner_a, &key.id, &client()).unwrap();
        let delta_b = b.export_since(0, None).unwrap();
        assert!(a.merge_delta(&delta_b, &a.clock).unwrap());
        assert!(a.session(&tok_a).is_none());
        assert!(a.session(&tok_b).is_some());
        assert_eq!(a.users()[0]["passkeys"], 0);

        // Audit merged cleanly without duplicates
        let len_a = a.audit().len();
        assert!(!a.merge_delta(&delta_b, &a.clock).unwrap());
        assert_eq!(a.audit().len(), len_a);

        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
        std::fs::remove_file(b.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn stateless_cross_node_2fa_and_passkey_ceremonies() {
        const ORIGIN: &str = "https://panel.example.net";
        let a = accounts();
        a.set_sync_identity(Arc::new(HlcClock::default()), "au".into());
        a.set_api_token_secret("cluster-secret-shared");
        let b = accounts();
        b.set_sync_identity(Arc::new(HlcClock::default()), "eu".into());
        b.set_api_token_secret("cluster-secret-shared");

        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok = sign_in(&a, "owner@example.com", "a good password");
        let owner = principal(&a, &tok);
        let (totp_secret, _) = a.totp_begin(&owner).unwrap();
        let step0 = totp_code(&unbase32(&totp_secret).unwrap(), (now() / 30) as u64);
        a.totp_enable(&owner, &step0, &client()).unwrap();

        // Sync initial user+totp+session to B BEFORE starting ceremonies
        b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock).unwrap();

        // 1. Cross-node passkey registration: begin on A -> finish on B (zero pending sync!)
        let opts = a.passkey_register_begin(&owner).unwrap();
        let ch = opts["challenge"].as_str().unwrap().to_string();
        assert!(ch.starts_with(PENDING_PREFIX));
        let mut key = Authenticator::new();
        b.passkey_register(&owner, &key.register(&ch, ORIGIN), &client()).unwrap();
        // Sync spent_jti to A and verify replay on A fails
        a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock).unwrap();
        assert_eq!(a.passkey_register(&owner, &key.register(&ch, ORIGIN), &client()).unwrap_err().code, 2004);

        // 2. Cross-node 2FA login: login on A -> second_step on B
        let Login::SecondStep { ticket, .. } = a.login("owner@example.com", "a good password", &client()).unwrap() else { panic!() };
        let next_step = totp_code(&unbase32(&totp_secret).unwrap(), (now() / 30) as u64 + 1);
        let (sess_from_b, _) = b.second_step(&ticket, Proof::Totp(next_step.clone()), &client()).unwrap();
        assert!(b.session(&sess_from_b).is_some());
        a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock).unwrap();
        assert_eq!(a.second_step(&ticket, Proof::Totp(next_step), &client()).unwrap_err().code, 2004);

        // 3. Cross-node passkey sign-in: begin on A -> failed signature on B -> replay fails
        let login_ch = a.passkey_login_begin();
        let good = key.assert(&login_ch, ORIGIN, 0x05);
        let mut bad = good.clone();
        bad.authenticator_data = b64(&key.data("panel.example.net", 0x05));
        assert!(b.passkey_login(&bad, &client()).unwrap_err().message.contains("signature"));
        assert_eq!(b.passkey_login(&good, &client()).unwrap_err().code, 2004);

        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
        std::fs::remove_file(b.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn a_session_left_unused_for_a_week_ends_and_one_in_use_says_so_to_the_other_nodes() {
        let a = accounts();
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok = sign_in(&a, "owner@example.com", "a good password");
        let rev = |a: &Accounts| a.data.lock().unwrap().sessions[0].sync.local_rev;
        // used a few minutes ago: nothing to tell
        a.data.lock().unwrap().sessions[0].last_seen = now() - 400;
        let before = rev(&a);
        assert!(a.session(&tok).is_some());
        assert_eq!(rev(&a), before);
        // used two hours ago: the new last use goes out with replication
        a.data.lock().unwrap().sessions[0].last_seen = now() - 7200;
        assert!(a.session(&tok).is_some());
        assert!(rev(&a) > before);
        // a week and a bit without use: over, though it had weeks left
        a.data.lock().unwrap().sessions[0].last_seen = now() - SESSION_IDLE_SECS - 60;
        assert!(a.session(&tok).is_none());
        assert!(a.data.lock().unwrap().sessions[0].expires > now());
    }

    #[test]
    fn a_session_not_taken_is_told_apart_from_one_this_node_never_heard_of() {
        let a = accounts();
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok = sign_in(&a, "owner@example.com", "a good password");
        assert!(a.session(&tok).is_some());
        // handed out by another node and not here (yet): what a lagging or separate copy of the accounts says
        let elsewhere = format!("{SESSION_PREFIX}{}", b64(&random(32)));
        assert_eq!(a.session_miss(&elsewhere), SessionMiss::Unknown);
        assert_eq!(a.session_miss("not-a-session"), SessionMiss::Unknown);
        a.data.lock().unwrap().sessions[0].last_seen = now() - SESSION_IDLE_SECS - 60;
        assert_eq!(a.session_miss(&tok), SessionMiss::Idle);
        a.data.lock().unwrap().sessions[0].last_seen = now();
        a.data.lock().unwrap().sessions[0].expires = now() - 1;
        assert_eq!(a.session_miss(&tok), SessionMiss::Expired);
        a.data.lock().unwrap().sessions[0].expires = now() + 3600;
        a.data.lock().unwrap().users[0].disabled = true;
        assert!(a.session(&tok).is_none());
        assert_eq!(a.session_miss(&tok), SessionMiss::User);
        // a node with no accounts at all (an accelerate node's)
        assert_eq!(Accounts::open_ephemeral(None).session_miss(&tok), SessionMiss::NoAccounts);
    }

    #[tokio::test]
    async fn coalesced_session_persistence_nonblocking() {
        let acc = Arc::new(accounts());
        acc.spawn_writer();
        acc.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok = sign_in(&acc, "owner@example.com", "a good password");

        // Trigger 100 rapid stale last_seen updates via session()
        for i in 0..100i64 {
            {
                let mut d = acc.data.lock().unwrap();
                d.sessions[0].last_seen = now() - 400 - i;
            }
            assert!(acc.session(&tok).is_some());
        }
        // Wait briefly for coalesced background writer to catch up
        for _ in 0..40 {
            if acc.writer.persisted_gen.load(Ordering::Acquire) >= acc.writer.dirty_gen.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        acc.flush_blocking();
        let path = acc.path.clone().unwrap();
        let reopened = Accounts::open(path.clone(), None);
        assert!(reopened.session(&tok).is_some());
        let expected_last_seen = acc.data.lock().unwrap().sessions[0].last_seen;
        assert_eq!(reopened.data.lock().unwrap().sessions[0].last_seen, expected_last_seen);
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn ephemeral_accounts_writes_no_files() {
        let peer = accounts();
        peer.set_api_token_secret("tok");
        peer.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let tok = sign_in(&peer, "owner@example.com", "a good password");

        let accel = Accounts::open_ephemeral(None);
        assert_eq!(accel.create_user("x@example.com", Role::Viewer, Some("a good password"), "x", &client()).unwrap_err().status, 409);
        accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock).unwrap();
        assert!(accel.session(&tok).is_some());
        assert!(accel.path.is_none());
        std::fs::remove_file(peer.path.as_ref().unwrap()).ok();
    }

    fn sso_on(a: &Accounts, auto_provision: bool) {
        let cfg = OAuthConfig {
            enabled: true,
            issuer_url: "https://auth.example.com/".into(),
            client_id: "dashboard-fucloudflare".into(),
            auto_provision,
            default_role: Role::Viewer,
            ..OAuthConfig::default()
        };
        assert_eq!(a.set_oauth_config(cfg, "owner@example.com", &client()).unwrap().issuer_url, "https://auth.example.com");
    }

    #[test]
    fn an_oauth_handoff_code_opens_one_session_once_and_is_no_session_token_itself() {
        let a = accounts();
        sso_on(&a, true);
        let code = a.oauth_handoff("SSO@Example.com", None, &client()).unwrap();
        assert!(code.starts_with(PENDING_PREFIX) && !code.contains(SESSION_PREFIX));
        assert!(a.session(&code).is_none(), "the code is not a session");
        let Login::Session(token, user) = a.oauth_redeem(&code, &client()).unwrap() else { panic!("no second step is on") };
        assert_eq!(user["email"], "sso@example.com");
        assert_eq!(a.session(&token).unwrap().role, Role::Viewer);
        assert_eq!(a.oauth_redeem(&code, &client()).unwrap_err().code, 2004, "a code is for one sign-in");
        // a second round for the same address makes no second user
        let again = a.oauth_handoff("sso@example.com", None, &client()).unwrap();
        assert!(a.oauth_redeem(&again, &client()).is_ok());
        assert_eq!(a.users().len(), 1);
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn an_oauth_handoff_code_is_spent_on_every_node_and_expires_within_a_minute() {
        let (a, b) = (accounts(), accounts());
        sso_on(&a, true);
        let code = a.oauth_handoff("sso@example.com", None, &client()).unwrap();
        b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock).unwrap();
        assert!(b.oauth_redeem(&code, &client()).is_ok(), "the code is stateless: any node of the fleet takes it");
        a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock).unwrap();
        assert_eq!(a.oauth_redeem(&code, &client()).unwrap_err().code, 2004, "spent there, spent here");

        let uid = a.data.lock().unwrap().users[0].id.clone();
        let secret = a.cluster_secret_bytes();
        let stale = seal_pending(&secret, OAUTH_HANDOFF_KIND, Some(&uid), None, now() - 1);
        assert_eq!(a.oauth_redeem(&stale, &client()).unwrap_err().code, 2004);
        let fresh = a.oauth_handoff("sso@example.com", None, &client()).unwrap();
        let claims = a.verify_pending(&fresh, OAUTH_HANDOFF_KIND).unwrap();
        assert!(claims.exp <= now() + OAUTH_HANDOFF_SECS && OAUTH_HANDOFF_SECS <= 60);
        // other signed tickets are of other kinds, and a forged one does not verify
        let ticket = seal_pending(&secret, 't', Some(&uid), None, now() + 60);
        assert_eq!(a.oauth_redeem(&ticket, &client()).unwrap_err().code, 2004);
        let forged = seal_pending(b"not the cluster secret", OAUTH_HANDOFF_KIND, Some(&uid), None, now() + 60);
        assert_eq!(a.oauth_redeem(&forged, &client()).unwrap_err().code, 2004);
        let nobody = seal_pending(&secret, OAUTH_HANDOFF_KIND, None, None, now() + 60);
        assert_eq!(a.oauth_redeem(&nobody, &client()).unwrap_err().code, 2004);
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
        std::fs::remove_file(b.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn an_oauth_handoff_needs_an_account_that_may_sign_in() {
        let a = accounts();
        sso_on(&a, false);
        let e = a.oauth_handoff("stranger@example.com", None, &client()).unwrap_err();
        assert_eq!((e.code, e.message.contains("no panel account")), (2005, true));
        assert!(a.users().is_empty());
        a.create_user("member@example.com", Role::Editor, Some("a good password"), "member@example.com", &client()).unwrap();
        let code = a.oauth_handoff("member@example.com", None, &client()).unwrap();
        // disabled between the callback and the redeeming
        a.data.lock().unwrap().users[0].disabled = true;
        assert_eq!(a.oauth_redeem(&code, &client()).unwrap_err().code, 2005);
        assert_eq!(a.oauth_handoff("member@example.com", None, &client()).unwrap_err().code, 2005);
        assert_eq!(a.oauth_handoff("not an address", None, &client()).unwrap_err().code, 2011);
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
    }

    #[test]
    fn oauth_asks_for_the_second_step_of_a_user_who_turned_it_on() {
        let a = accounts();
        sso_on(&a, false);
        a.create_user("owner@example.com", Role::Admin, Some("a good password"), "owner@example.com", &client()).unwrap();
        let owner = principal(&a, &sign_in(&a, "owner@example.com", "a good password"));
        let (secret, _) = a.totp_begin(&owner).unwrap();
        let secret = unbase32(&secret).unwrap();
        a.totp_enable(&owner, &totp_code(&secret, (now() / 30) as u64), &client()).unwrap();
        // the provider vouches for the address: that opens no session by itself
        let code = a.oauth_handoff("owner@example.com", None, &client()).unwrap();
        let Login::SecondStep { ticket, methods } = a.oauth_redeem(&code, &client()).unwrap() else { panic!("a session without the second step") };
        assert!(methods.contains(&"totp"));
        assert_eq!(a.oauth_redeem(&code, &client()).unwrap_err().code, 2004, "the code is spent all the same");
        let (token, _) = a.second_step(&ticket, Proof::Totp(totp_code(&secret, (now() / 30) as u64 + 1)), &client()).unwrap();
        assert!(a.session(&token).is_some());
        std::fs::remove_file(a.path.as_ref().unwrap()).ok();
    }
}
