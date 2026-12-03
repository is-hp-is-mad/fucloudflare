//! Signed URLs: links that work until a time their signer chose, and only
//! for the path they were made for (Cloudflare does this with a Worker or
//! with the `is_timed_hmac_valid_v0` rule function; here the edge checks
//! the signature itself and rules read the outcome).
//!
//! A signed URL carries one query parameter, `verify=<expiry>-<mac>`:
//!
//! - `<expiry>` is the last second the link works, in unix seconds, written
//!   in decimal with no sign and no leading zero (at most 12 digits);
//! - `<mac>` is HMAC-SHA256 over `<path>` + `"\n"` + `<expiry>`, in base64url
//!   without padding (43 characters). `<path>` is the path exactly as the
//!   request line has it (still percent-encoded, without the query); the
//!   newline keeps the path and the time apart, since a path cannot hold a
//!   raw one. The HMAC key is the text of the secret, byte for byte.
//!
//! Other query parameters are not covered: anybody can add or change them
//! on a signed link. A signature names the path, not the host, so it is
//! good on every host of the zone.
//!
//! A zone keeps up to [`MAX_KEYS`] keys, each `active` (signatures by it are
//! valid) or `retired` (kept, no longer valid). Rotation: add a key (both
//! are active), move the signers to it, retire the old one (it can be made
//! active again if a signer was forgotten), then delete it. The edge tries
//! every active key; comparing is constant-time (`ring::hmac::verify`).
//!
//! The secrets are kept with the zone, like the DKIM key (crate::dkim):
//! every node has them, so every node can check; the API shows a secret
//! once, in the answer that creates its key, and never again (nor in logs,
//! nor in `Debug` output). Full configuration exports between the nodes of
//! the fleet and the administrators' backup carry them, as they carry the
//! DKIM key.
//!
//! What a request gets:
//!
//! - rules: `fcf.signed_url.valid` (a correct signature by an active key,
//!   not expired) and `fcf.signed_url.expired` (a correct signature by an
//!   active key whose time has passed), so a firewall rule decides, e.g.
//!   `not fcf.signed_url.valid and starts_with(http.request.uri.path, "/private/")`;
//! - the zone's `paths` (the syntax of the leaked-credential paths: exact,
//!   or a prefix ending in `*`; compared decoded, case-insensitively, with
//!   `/` runs merged) need a valid signature before anything else of the
//!   zone runs: a 403 otherwise, whatever the rules say;
//! - once a zone signs URLs (it has keys or paths), every `verify`
//!   parameter is taken off the query after the check, before the rules
//!   (`http.request.uri.query` does not see it), the cache key and the
//!   origin: each signed link of one object shares one cached copy, and the
//!   origin sees the URL as it would unsigned. Zones that do not sign URLs
//!   pass `verify` on untouched.

use super::EdgeError;
use crate::store::{Store, StoreError, Zone};
use base64::Engine;
use ring::hmac;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The query parameter that carries a signature.
pub const PARAM: &str = "verify";
/// At most so many keys per zone, active and retired together: enough to
/// rotate (two active) with room for a retired one or two.
pub const MAX_KEYS: usize = 4;
/// A secret brought by the zone's owner has at least so many characters of
/// the base64 alphabets (32 of them hold at least 192 bits).
pub const MIN_SECRET: usize = 32;
/// And at most so many.
pub const MAX_SECRET: usize = 128;
/// At most so many paths that need a signature.
pub const MAX_PATHS: usize = 32;
/// The longest such path.
pub const MAX_PATH_LEN: usize = 256;
/// The longest expiry, in digits (unix seconds for tens of thousands of years).
const MAX_EXPIRY_DIGITS: usize = 12;
/// An HMAC-SHA256 tag.
const MAC_LEN: usize = 32;
/// The state of a key whose signatures are valid.
pub const ACTIVE: &str = "active";
/// The state of a key kept but no longer valid.
pub const RETIRED: &str = "retired";

fn invalid<T>(m: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(m.into()))
}

/// Unix seconds now.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ------------------------------------------------------------ the keys ----

/// What a zone keeps to check signed URLs. Stored with the zone
/// (`Zone.signed_urls`), never in its settings, which the API shows as
/// they are.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SignedUrls {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<SigningKey>,
    /// Paths that need a valid signature (see the module notes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
}

/// Written out by hand so that no secret lands in a log line.
impl std::fmt::Debug for SignedUrls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignedUrls").field("keys", &self.keys).field("paths", &self.paths).finish()
    }
}

/// One key of a zone.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct SigningKey {
    pub id: String,
    /// The secret text; its bytes are the HMAC key. Never answered by the API.
    pub secret: String,
    /// [`ACTIVE`] or [`RETIRED`].
    pub state: String,
    pub created_on: String,
    pub modified_on: String,
}

/// Written out by hand so that the secret never lands in a log line.
impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("id", &self.id)
            .field("state", &self.state)
            .field("created_on", &self.created_on)
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl SigningKey {
    fn active(&self) -> bool {
        self.state == ACTIVE
    }

    /// What the API shows of the key: never its secret.
    fn public(&self) -> Value {
        json!({ "id": self.id, "state": self.state, "created_on": self.created_on, "modified_on": self.modified_on })
    }
}

/// A new secret: 256 random bits in base64url, or `None` if the system has
/// no randomness.
fn new_secret() -> Option<String> {
    use ring::rand::SecureRandom;
    let mut bytes = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
    Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes))
}

/// Is this a secret a zone may bring? Errors never repeat any of it.
fn check_secret(secret: &str) -> Result<(), StoreError> {
    let body = secret.trim_end_matches('=');
    let alphabet = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'-' | b'_');
    if !(MIN_SECRET..=MAX_SECRET).contains(&secret.len()) || secret.len() - body.len() > 2 || !body.bytes().all(alphabet) {
        return invalid(format!(
            "secret is {MIN_SECRET} to {MAX_SECRET} characters of base64 or base64url (A-Z a-z 0-9 + / - _, up to two = at the end); leave it out to have one made"
        ));
    }
    Ok(())
}

/// Is this a path a zone may ask a signature for?
fn check_path(path: &str) -> Result<(), StoreError> {
    let star = path.find('*');
    if !path.starts_with('/') || path.len() > MAX_PATH_LEN || path.bytes().any(|b| b.is_ascii_control() || b == b' ') || star.is_some_and(|at| at + 1 != path.len()) {
        return invalid(format!("paths: each starts with /, has at most {MAX_PATH_LEN} characters, no spaces or control characters, and a * only at the end"));
    }
    Ok(())
}

// ------------------------------------------------------- the signature ----

/// What is signed.
fn message(path: &str, expiry: &str) -> String {
    format!("{path}\n{expiry}")
}

/// A `verify` value taken apart: the expiry as written and in seconds, and
/// the tag; `None` for anything malformed.
fn parse(value: &str) -> Option<(&str, u64, Vec<u8>)> {
    let (expiry, mac) = value.split_once('-')?;
    let canonical = !expiry.is_empty() && expiry.len() <= MAX_EXPIRY_DIGITS && expiry.bytes().all(|b| b.is_ascii_digit()) && (expiry == "0" || !expiry.starts_with('0'));
    if !canonical {
        return None;
    }
    // the strict engine refuses padding and stray bits, so a tag has one spelling
    let tag = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(mac).ok().filter(|t| t.len() == MAC_LEN)?;
    Some((expiry, expiry.parse().ok()?, tag))
}

/// What the rules see of a request's signature.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    /// `fcf.signed_url.valid`.
    pub valid: bool,
    /// `fcf.signed_url.expired`.
    pub expired: bool,
}

/// The outcome of one `verify` value for `path` at `now`: only a tag that
/// an active key made counts, expired or not.
fn assess(keys: &[SigningKey], path: &str, value: &str, now: u64) -> Outcome {
    let Some((expiry_text, expiry, tag)) = parse(value) else { return Outcome::default() };
    let signed = message(path, expiry_text);
    let genuine = keys.iter().filter(|k| k.active()).any(|k| hmac::verify(&hmac::Key::new(hmac::HMAC_SHA256, k.secret.as_bytes()), signed.as_bytes(), &tag).is_ok());
    Outcome { valid: genuine && now <= expiry, expired: genuine && now > expiry }
}

/// A query's `verify` values (names and values percent-decoded) and the
/// query without them, its other parameters as they were.
fn split_query(query: &str) -> (Vec<String>, String) {
    let decode = |s: &str| percent_encoding::percent_decode_str(s).decode_utf8_lossy().into_owned();
    let (mut values, mut rest) = (Vec::new(), Vec::new());
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        if decode(&name.replace('+', " ")) == PARAM {
            values.push(decode(value));
        } else {
            rest.push(pair);
        }
    }
    (values, rest.join("&"))
}

/// Whether checking this request takes the zone's keys: a path that
/// needs a signature, or a query that carries one (what an accelerate node
/// whose keys were withheld hands to a full node, see crate::withheld).
pub fn needs_key(zone: &Zone, path: &str, query: &str) -> bool {
    zone.signed_urls.as_ref().is_some_and(|s| !s.keys.is_empty() && (required(&s.paths, path) || !split_query(query).0.is_empty()))
}

/// Does a zone that asks a signature for `paths` ask one for `path`?
fn required(paths: &[String], path: &str) -> bool {
    !paths.is_empty() && super::credcheck::covers(paths, path)
}

/// What a request of a zone gets: its outcome for the rules, and the query
/// to go on with when `verify` was taken off it (`None`: as it was).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Checked {
    pub outcome: Outcome,
    pub query: Option<String>,
}

/// Check a request for `path` and `query` (both as the request line has
/// them) of `zone` at `now`. A path the zone asks a signature for is
/// refused (403) without a valid one. One `verify` parameter is looked at;
/// two or more count as no signature.
pub fn check(zone: &Zone, path: &str, query: &str, now: u64) -> Result<Checked, EdgeError> {
    let Some(signed) = zone.signed_urls.as_ref() else { return Ok(Checked::default()) };
    let (values, rest) = split_query(query);
    let outcome = match values.as_slice() {
        [one] => assess(&signed.keys, path, one, now),
        _ => Outcome::default(),
    };
    if required(&signed.paths, path) && !outcome.valid {
        let detail = if outcome.expired { "this link has expired" } else { "this URL needs a valid signature" };
        return Err(EdgeError::new(403, "Forbidden", detail));
    }
    Ok(Checked { outcome, query: (!values.is_empty()).then_some(rest) })
}

// ----------------------------------------------------------------- API ----

/// What the API shows of a zone's signed URLs: its paths and its keys,
/// never a secret.
pub fn view(zone: &Zone) -> Value {
    let signed = zone.signed_urls.clone().unwrap_or_default();
    json!({
        "param": PARAM,
        "paths": signed.paths,
        "keys": signed.keys.iter().map(SigningKey::public).collect::<Vec<_>>(),
        "active_keys": signed.keys.iter().filter(|k| k.active()).count(),
        "max_keys": MAX_KEYS,
    })
}

/// One key as the API shows it.
pub fn key_view(zone: &Zone, key_id: &str) -> Result<Value, StoreError> {
    let keys = zone.signed_urls.as_ref().map(|s| &s.keys[..]).unwrap_or_default();
    keys.iter().find(|k| k.id == key_id).map(SigningKey::public).ok_or(StoreError::NotFound)
}

/// The zone's keys and paths after `update`, nothing kept when both are empty.
async fn change<F>(store: &Store, zone_id: &str, update: F) -> Result<Zone, StoreError>
where
    F: FnOnce(&mut SignedUrls) -> Result<(), StoreError> + Send + 'static,
{
    store
        .set_signed_urls_async(zone_id, move |zone| {
            let mut signed = zone.signed_urls.clone().unwrap_or_default();
            update(&mut signed)?;
            Ok((!signed.keys.is_empty() || !signed.paths.is_empty()).then_some(signed))
        })
        .await
}

/// The body of `PATCH /zones/{id}/signed_urls`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PathsBody {
    pub paths: Vec<String>,
}

/// Set the paths that need a signature (all of them: `[]` removes them).
pub async fn set_paths(store: &Store, zone_id: &str, body: PathsBody) -> Result<Zone, StoreError> {
    let mut paths: Vec<String> = Vec::new();
    for p in body.paths {
        check_path(&p)?;
        if !paths.contains(&p) {
            paths.push(p);
        }
    }
    if paths.len() > MAX_PATHS {
        return invalid(format!("paths holds at most {MAX_PATHS} paths"));
    }
    change(store, zone_id, move |signed| {
        signed.paths = paths;
        Ok(())
    })
    .await
}

/// The body of `POST /zones/{id}/signed_urls/keys`.
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewKey {
    /// A secret of the owner's; left out, the server makes one.
    #[serde(default)]
    pub secret: Option<String>,
}

/// Written out by hand so that the secret never lands in a log line.
impl std::fmt::Debug for NewKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewKey").field("secret", &self.secret.as_ref().map(|_| "<redacted>")).finish()
    }
}

/// Add an active key; the answer holds its secret, the one time the API
/// shows it.
pub async fn add_key(store: &Store, zone_id: &str, body: NewKey) -> Result<Value, StoreError> {
    let secret = match body.secret {
        Some(secret) => {
            check_secret(&secret)?;
            secret
        }
        None => new_secret().ok_or_else(|| StoreError::Io("the system has no randomness to make a secret".into()))?,
    };
    let at = crate::store::now();
    let key = SigningKey { id: uuid::Uuid::new_v4().simple().to_string(), secret, state: ACTIVE.into(), created_on: at.clone(), modified_on: at };
    let (id, answer_secret) = (key.id.clone(), key.secret.clone());
    let zone = change(store, zone_id, move |signed| {
        if signed.keys.len() >= MAX_KEYS {
            return Err(StoreError::Conflict(format!("the zone has {MAX_KEYS} keys already: delete one first")));
        }
        if signed.keys.iter().any(|k| k.secret == key.secret) {
            return Err(StoreError::Conflict("the zone has a key with this secret already".into()));
        }
        signed.keys.push(key);
        Ok(())
    })
    .await?;
    let mut v = key_view(&zone, &id)?;
    v["secret"] = json!(answer_secret);
    Ok(v)
}

/// The body of `PATCH /zones/{id}/signed_urls/keys/{key_id}`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPatch {
    pub state: String,
}

/// Make a key active or retired.
pub async fn set_state(store: &Store, zone_id: &str, key_id: &str, body: KeyPatch) -> Result<Value, StoreError> {
    if body.state != ACTIVE && body.state != RETIRED {
        return invalid(format!("state is {ACTIVE} or {RETIRED}"));
    }
    let id = key_id.to_string();
    let zone = change(store, zone_id, move |signed| {
        let key = signed.keys.iter_mut().find(|k| k.id == id).ok_or(StoreError::NotFound)?;
        if key.state != body.state {
            (key.state, key.modified_on) = (body.state, crate::store::now());
        }
        Ok(())
    })
    .await?;
    key_view(&zone, key_id)
}

/// Delete a key; signatures by it stop being valid.
pub async fn remove_key(store: &Store, zone_id: &str, key_id: &str) -> Result<(), StoreError> {
    let id = key_id.to_string();
    change(store, zone_id, move |signed| {
        let before = signed.keys.len();
        signed.keys.retain(|k| k.id != id);
        if signed.keys.len() == before {
            return Err(StoreError::NotFound);
        }
        Ok(())
    })
    .await?;
    Ok(())
}

// --------------------------------------------------------------- tests ----

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A test-only secret, the one of the worked example in docs/api.md.
    pub const SECRET: &str = "test-only-signing-key-do-not-use-0001";

    /// A `verify` value for `path` until `expiry` with `secret`, made the
    /// way the docs tell signers to.
    pub fn sign(secret: &str, path: &str, expiry: u64) -> String {
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()), message(path, &expiry.to_string()).as_bytes());
        format!("{expiry}-{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(tag.as_ref()))
    }

    fn key(id: &str, secret: &str, state: &str) -> SigningKey {
        SigningKey { id: id.into(), secret: secret.into(), state: state.into(), created_on: String::new(), modified_on: String::new() }
    }

    fn zone(keys: Vec<SigningKey>, paths: &[&str]) -> Zone {
        let mut z = crate::store::testutil::temp_store().create_zone("example.com").unwrap();
        z.signed_urls = Some(SignedUrls { keys, paths: paths.iter().map(|p| p.to_string()).collect() });
        z
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn the_worked_example_of_the_docs_is_what_the_edge_makes_and_takes() {
        let value = sign(SECRET, "/private/report.pdf", 1_893_456_000);
        assert_eq!(value, "1893456000-_jkllIEX_fB_HYVqlXo8x7ekWozuCEwawX6W77W_l2Y");
        let keys = [key("a", SECRET, ACTIVE)];
        assert_eq!(assess(&keys, "/private/report.pdf", &value, NOW), Outcome { valid: true, expired: false });
    }

    #[test]
    fn a_signature_is_valid_until_its_last_second_and_expired_after() {
        let keys = [key("a", SECRET, ACTIVE)];
        let value = sign(SECRET, "/a", NOW);
        assert_eq!(assess(&keys, "/a", &value, NOW - 1), Outcome { valid: true, expired: false });
        assert_eq!(assess(&keys, "/a", &value, NOW), Outcome { valid: true, expired: false });
        assert_eq!(assess(&keys, "/a", &value, NOW + 1), Outcome { valid: false, expired: true });
        assert_eq!(assess(&keys, "/a", &sign(SECRET, "/a", 0), NOW), Outcome { valid: false, expired: true });
    }

    #[test]
    fn a_signature_names_its_path_exactly() {
        let keys = [key("a", SECRET, ACTIVE)];
        let value = sign(SECRET, "/files/a.pdf", NOW + 60);
        for other in ["/files/b.pdf", "/files/a.pdf/", "/files/A.pdf", "/files/%61.pdf", "/files//a.pdf", "/files/a.pdf\n"] {
            assert_eq!(assess(&keys, other, &value, NOW), Outcome::default(), "{other:?}");
        }
        // the expiry is signed too: a later one with the old tag is nothing
        let tag = value.split_once('-').unwrap().1;
        assert_eq!(assess(&keys, "/files/a.pdf", &format!("{}-{tag}", NOW + 3600), NOW), Outcome::default());
    }

    #[test]
    fn the_newline_keeps_a_path_ending_in_digits_apart_from_the_expiry() {
        // "/a1" + "700000000" and "/a" + "1700000000" would be one message without it
        let keys = [key("a", SECRET, ACTIVE)];
        let tag = sign(SECRET, "/a1", 700_000_000).split_once('-').unwrap().1.to_string();
        assert_eq!(assess(&keys, "/a", &format!("1700000000-{tag}"), 1_600_000_000), Outcome::default());
    }

    #[test]
    fn a_signature_by_another_key_is_nothing() {
        let keys = [key("a", SECRET, ACTIVE)];
        let value = sign("another-test-only-key-0000000000000000", "/a", NOW + 60);
        assert_eq!(assess(&keys, "/a", &value, NOW), Outcome::default());
        // not even expired: only a genuine tag says that
        let old = sign("another-test-only-key-0000000000000000", "/a", NOW - 60);
        assert_eq!(assess(&keys, "/a", &old, NOW), Outcome::default());
        assert_eq!(assess(&[], "/a", &sign(SECRET, "/a", NOW + 60), NOW), Outcome::default());
    }

    #[test]
    fn during_a_rotation_both_active_keys_sign_and_a_retired_one_does_not() {
        let (old, new) = ("old-test-only-key-00000000000000000000", "new-test-only-key-00000000000000000000");
        let both = [key("o", old, ACTIVE), key("n", new, ACTIVE)];
        let retired = [key("o", old, RETIRED), key("n", new, ACTIVE)];
        let by = |secret| sign(secret, "/v", NOW + 60);
        assert!(assess(&both, "/v", &by(old), NOW).valid && assess(&both, "/v", &by(new), NOW).valid);
        assert_eq!(assess(&retired, "/v", &by(old), NOW), Outcome::default());
        assert!(assess(&retired, "/v", &by(new), NOW).valid);
        // a retired key's old link does not even count as expired
        assert_eq!(assess(&retired, "/v", &sign(old, "/v", NOW - 1), NOW), Outcome::default());
    }

    #[test]
    fn malformed_verify_values_are_no_signature() {
        let keys = [key("a", SECRET, ACTIVE)];
        let good = sign(SECRET, "/a", NOW + 60);
        let tag = good.split_once('-').unwrap().1.to_string();
        let expiry = (NOW + 60).to_string();
        let padded = format!("{expiry}-{tag}=");
        let standard = format!("{expiry}-{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&tag).unwrap()));
        let bad = [
            String::new(),
            "-".into(),
            expiry.clone(),
            format!("{expiry}-"),
            format!("-{tag}"),
            format!("+{expiry}-{tag}"),
            format!("0{expiry}-{tag}"),
            format!(" {expiry}-{tag}"),
            format!("{expiry}.5-{tag}"),
            format!("1234567890123-{tag}"),
            format!("{expiry}-{}", &tag[..42]),
            format!("{expiry}-{tag}A"),
            format!("{expiry}-{tag}-"),
            format!("{expiry}_{tag}"),
            padded,
            "18446744073709551616-".to_string() + &tag,
        ];
        for value in bad.iter().chain(std::iter::once(&standard).filter(|s| s.contains(['+', '/']))) {
            assert_eq!(assess(&keys, "/a", value, NOW), Outcome::default(), "{value:?}");
        }
        assert!(parse(&good).is_some() && assess(&keys, "/a", &good, NOW).valid);
    }

    #[test]
    fn verify_parameters_come_off_the_query_and_the_rest_stays_as_it_was() {
        assert_eq!(split_query(""), (vec![], String::new()));
        assert_eq!(split_query("a=1&b=%20x"), (vec![], "a=1&b=%20x".to_string()));
        assert_eq!(split_query("a=1&verify=1-x&b=2"), (vec!["1-x".to_string()], "a=1&b=2".to_string()));
        assert_eq!(split_query("verify=1-x"), (vec!["1-x".to_string()], String::new()));
        // spelt differently, it is still the parameter: decoded names, decoded values
        assert_eq!(split_query("ver%69fy=1%2Dx&verify&verifyx=1&xverify=2"), (vec!["1-x".to_string(), String::new()], "verifyx=1&xverify=2".to_string()));
    }

    #[test]
    fn a_zone_that_signs_takes_verify_off_and_one_that_does_not_leaves_it() {
        let value = sign(SECRET, "/a", NOW + 60);
        let query = format!("x=1&verify={value}");
        let mut plain = zone(vec![], &[]);
        plain.signed_urls = None;
        assert_eq!(check(&plain, "/a", &query, NOW).unwrap(), Checked::default());
        let signs = zone(vec![key("a", SECRET, ACTIVE)], &[]);
        let c = check(&signs, "/a", &query, NOW).unwrap();
        assert_eq!((c.outcome.valid, c.query.as_deref()), (true, Some("x=1")));
        // no verify: the query goes on as it was
        assert_eq!(check(&signs, "/a", "x=1&&y", NOW).unwrap(), Checked::default());
        // two of them: no signature, and both come off
        let c = check(&signs, "/a", &format!("verify={value}&verify={value}"), NOW).unwrap();
        assert_eq!((c.outcome, c.query.as_deref()), (Outcome::default(), Some("")));
    }

    #[test]
    fn paths_that_need_a_signature_refuse_requests_without_a_valid_one() {
        let z = zone(vec![key("a", SECRET, ACTIVE)], &["/private/*", "/report.pdf"]);
        let refused = |path: &str, query: &str| check(&z, path, query, NOW).err().map(|e| (e.status, e.detail));
        let signed = |path: &str, expiry: u64| format!("verify={}", sign(SECRET, path, expiry));
        assert_eq!(refused("/private/a", ""), Some((403, "this URL needs a valid signature".into())));
        assert_eq!(refused("/private", ""), Some((403, "this URL needs a valid signature".into())));
        assert_eq!(refused("/private/a", &signed("/private/a", NOW - 1)), Some((403, "this link has expired".into())));
        assert_eq!(refused("/private/a", &signed("/private/b", NOW + 60)), Some((403, "this URL needs a valid signature".into())));
        // the way an origin reads a path does not walk past the check
        for sneaky in ["/Private/a", "/%70rivate/a", "//private/a", "/x/../private/a", "/report.pdf/", "/REPORT.pdf"] {
            assert!(refused(sneaky, "").is_some(), "{sneaky}");
        }
        assert_eq!(refused("/private/a", &signed("/private/a", NOW + 60)), None);
        assert_eq!(refused("/privateer", ""), None);
        assert_eq!(refused("/public/a", ""), None);
        // paths but no key: nothing can be signed, so nothing there is served
        let keyless = zone(vec![], &["/private/*"]);
        assert!(check(&keyless, "/private/a", &signed("/private/a", NOW + 60), NOW).is_err());
        let retired = zone(vec![key("a", SECRET, RETIRED)], &["/private/*"]);
        assert!(check(&retired, "/private/a", &signed("/private/a", NOW + 60), NOW).is_err());
    }

    #[test]
    fn owners_secrets_and_paths_are_checked_without_repeating_them() {
        for good in ["A".repeat(32), "a-b_c+d/e".repeat(4), format!("{}==", "x".repeat(40)), "z".repeat(128)] {
            assert!(check_secret(&good).is_ok(), "{good}");
        }
        let secretish = "s3cr3t-value-that-must-not-echo-!!";
        for bad in ["a".repeat(31), "a".repeat(129), format!("{}===", "a".repeat(40)), format!("{}=a", "a".repeat(40)), secretish.to_string(), format!("{} ", "a".repeat(40)), "ä".repeat(20)] {
            let Err(StoreError::Invalid(why)) = check_secret(&bad) else { panic!("{bad} taken") };
            assert!(!why.contains(&bad) && !why.contains("s3cr3t"), "{why}");
        }
        for good in ["/", "/private/*", "/a*", "/report.pdf"] {
            assert!(check_path(good).is_ok(), "{good}");
        }
        let long = format!("/{}", "a".repeat(MAX_PATH_LEN));
        for bad in ["", "private/", "/a*/b", "/**", "/a b", "/a\n", long.as_str()] {
            assert!(check_path(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn debug_output_never_holds_a_secret() {
        let signed = SignedUrls { keys: vec![key("k1", SECRET, ACTIVE)], paths: vec!["/p/*".into()] };
        let text = format!("{signed:?} {:?} {:?}", signed.keys[0], NewKey { secret: Some(SECRET.into()) });
        assert!(!text.contains(SECRET) && text.contains("k1") && text.contains("/p/*") && text.contains("<redacted>"), "{text}");
        let view = view(&zone(signed.keys.clone(), &[])).to_string();
        assert!(!view.contains(SECRET) && view.contains("k1"), "{view}");
    }

    #[tokio::test]
    async fn keys_are_added_rotated_and_removed_with_their_limits() {
        let store = crate::store::testutil::temp_store();
        let z = store.create_zone("example.com").unwrap().id;
        let made = add_key(&store, &z, NewKey::default()).await.unwrap();
        let secret = made["secret"].as_str().unwrap().to_string();
        assert_eq!((secret.len(), made["state"].clone()), (43, json!(ACTIVE)));
        let stored = || store.get_zone(&z).unwrap().signed_urls.unwrap_or_default();
        assert_eq!(stored().keys[0].secret, secret);
        // an owner's own secret, once
        let own = add_key(&store, &z, NewKey { secret: Some(SECRET.into()) }).await.unwrap();
        assert_eq!(own["secret"], json!(SECRET));
        assert!(matches!(add_key(&store, &z, NewKey { secret: Some(SECRET.into()) }).await, Err(StoreError::Conflict(_))));
        assert!(matches!(add_key(&store, &z, NewKey { secret: Some("short".into()) }).await, Err(StoreError::Invalid(_))));
        add_key(&store, &z, NewKey::default()).await.unwrap();
        add_key(&store, &z, NewKey::default()).await.unwrap();
        assert!(matches!(add_key(&store, &z, NewKey::default()).await, Err(StoreError::Conflict(_))), "four at most");
        assert_eq!(stored().keys.len(), MAX_KEYS);

        let id = own["id"].as_str().unwrap().to_string();
        assert_eq!(set_state(&store, &z, &id, KeyPatch { state: RETIRED.into() }).await.unwrap()["state"], json!(RETIRED));
        assert!(matches!(set_state(&store, &z, &id, KeyPatch { state: "off".into() }).await, Err(StoreError::Invalid(_))));
        assert!(matches!(set_state(&store, &z, "nope", KeyPatch { state: ACTIVE.into() }).await, Err(StoreError::NotFound)));
        assert_eq!(view(&store.get_zone(&z).unwrap())["active_keys"], json!(3));
        assert!(matches!(remove_key(&store, &z, "nope").await, Err(StoreError::NotFound)));
        for k in stored().keys {
            remove_key(&store, &z, &k.id).await.unwrap();
        }
        assert!(store.get_zone(&z).unwrap().signed_urls.is_none(), "nothing is kept once it is all gone");

        set_paths(&store, &z, PathsBody { paths: vec!["/p/*".into(), "/p/*".into()] }).await.unwrap();
        assert_eq!(stored().paths, vec!["/p/*".to_string()]);
        let many = PathsBody { paths: (0..=MAX_PATHS).map(|i| format!("/{i}")).collect() };
        assert!(matches!(set_paths(&store, &z, many).await, Err(StoreError::Invalid(_))));
        set_paths(&store, &z, PathsBody { paths: vec![] }).await.unwrap();
        assert!(store.get_zone(&z).unwrap().signed_urls.is_none());
        assert!(matches!(add_key(&store, "0123456789abcdef0123456789abcdef", NewKey::default()).await, Err(StoreError::ZoneNotFound)));
    }
}
