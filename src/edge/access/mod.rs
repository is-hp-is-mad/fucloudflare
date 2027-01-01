//! Access: hosts and paths of a zone that only signed-in visitors reach, the
//! way Cloudflare Access does it, with the account's own OpenID Connect
//! provider.
//!
//! The pieces:
//! - [`app`]: the per-zone applications (which host and paths, who passes)
//!   and how a request is matched against them;
//! - [`keys`]: the account's settings, the replicated signing keys, the
//!   `fucf_access` session cookie and the sealed values a sign-in passes on;
//! - [`oidc`]: the identity provider's discovery document, keys and ID token;
//! - [`rules`]: the account's sign-in rules, asked here for every request
//!   with a session, besides what the application itself says;
//! - this module: the gate in the request pipeline ([`gate`], [`to_origin`])
//!   and the edge's own endpoints under `/cdn-cgi/access/` ([`serve`]).
//!
//! A sign-in goes from the application's host to the team host and back:
//!
//! 1. `app host /anything`: no valid cookie, a page load: 302 to
//!    `https://<team host>/cdn-cgi/access/login?request=<sealed start>`
//!    (anything else, API calls and WebSocket upgrades included: 401).
//! 2. `team host /cdn-cgi/access/login`: a flow cookie (PKCE verifier,
//!    nonce, a random `s`) and 302 to the provider, `state` sealed with
//!    the same `s`.
//! 3. `team host /cdn-cgi/access/callback`: state and flow cookie checked,
//!    the code exchanged, the ID token checked (or `/userinfo` asked), the
//!    policy applied, then 302 to `https://<app host>/cdn-cgi/access/authorized?grant=<sealed grant>`
//!    (good for 60 seconds, for that host and application, once per node).
//! 4. `app host /cdn-cgi/access/authorized`: the `fucf_access` cookie (a
//!    JWS of the Access key) and 302 back to the path asked for first.
//!
//! On every later request the cookie is checked (signature, host, app,
//! expiry) and the policy applied again to what it says, so a change to
//! an application takes effect at once.
//!
//! A step asked for twice (a reload while the page was slow to come, a
//! browser that sends a request again on a new connection) ends where the
//! first one would have, not on an error page, and without any check
//! being less: the code is still traded once (see [`traded`]), a callback
//! still needs the state and the flow cookie of the browser that started
//! the sign-in, and nobody is signed in by a grant that was used.
//! - The callback again, on the same node: it waits for the trade under
//!   way, or takes what it came to within the last minute.
//! - The callback again where the code's trade is not known (another node,
//!   a restart): the provider says the code is spent; the visitor is sent
//!   back to the page they wanted, which signs them in afresh. Once: a
//!   second refusal within a minute is told as one (see [`AGAIN_COOKIE`]).
//! - A grant again: sent on to the page it was for, where the session the
//!   first use set lets the visitor in (and a visitor without one signs in).

pub mod app;
pub mod keys;
pub mod oidc;
pub mod rules;

use self::app::{AccessApp, Identity, Pick, ALLOW, BYPASS, DENY};
use self::keys::{Keyring, Session, SESSION_TYP};
use self::rules::{Decision, Effect, Facts, Note, Sign};
use super::{cookie_values as cookies, escape as esc, full, Body, Edge};
use crate::store::{Snapshot, ZoneSnap};
use bytes::Bytes;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, LazyLock, Mutex};

/// The session cookie on an application's host.
pub const COOKIE: &str = "fucf_access";
/// The flow cookie on the team host is this and a tag of its sign-in.
const FLOW_COOKIE: &str = "fucf_access_flow_";
/// How long a grant (team host to application host) is good for.
pub const GRANT_SECS: u64 = 60;
/// How long a sign-in may take, from the first redirect to the callback.
const FLOW_SECS: u64 = 600;
/// On the team host, set when a callback whose code the provider no longer
/// took sent the visitor back to start over: the next such callback within
/// [`AGAIN_SECS`] is told as the failure it is, so that a provider that
/// refuses every code does not send a browser round and round.
const AGAIN_COOKIE: &str = "fucf_access_again";
/// How long one start-over counts against the next.
const AGAIN_SECS: u64 = 60;
/// How long a node keeps who a callback's code signed in, for the same
/// callback asked again: as long as the grant it gives is good for.
const TRADE_KEPT_SECS: u64 = GRANT_SECS;
/// A trade not done after this long is forgotten (one cannot take longer:
/// every request to the provider has its own limit).
const TRADE_LIMIT_SECS: u64 = 300;
/// At most so many trades kept; beyond, a callback trades without being kept.
const MAX_TRADES: usize = 10_000;
/// How long to wait before asking a provider of this fleet again for a code
/// it does not know yet: the same short waits as the panel's own sign-in.
const CODE_RETRIES_MS: [u64; 3] = crate::oauth::NOT_YET_VISIBLE_RETRIES_MS;
/// The longest return path kept.
const MAX_RETURN: usize = 2048;
/// Roughly how much of a cookie the visitor's groups may take.
const GROUPS_BUDGET: usize = 1500;
/// At most so many applications in one host's cookie.
const MAX_APPS_PER_COOKIE: usize = 16;
/// The cookie on the team host that remembers which application of an
/// account's own a visitor lets know who they are is this and a tag of the two.
const AGREED_COOKIE: &str = "fucf_access_ok_";
/// For how long.
const AGREED_SECS: u64 = 180 * 24 * 3600;

/// Seconds since the Unix epoch.
pub fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

// ------------------------------------------------------- sealed values ----

/// What the application's host hands the team host (`login?request=`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Start {
    app: String,
    host: String,
    ret: String,
    exp: u64,
}

/// The OpenID Connect `state`: the start, bound to the flow cookie by `s`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct State {
    s: String,
    app: String,
    host: String,
    ret: String,
    exp: u64,
}

/// The flow cookie on the team host: what only the browser that started
/// the sign-in holds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Flow {
    s: String,
    /// The PKCE code verifier.
    v: String,
    /// The nonce the ID token must carry.
    n: String,
    exp: u64,
}

/// What the team host hands the application's host (`authorized?grant=`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct Grant {
    pub(crate) app: String,
    pub(crate) host: String,
    pub(crate) ret: String,
    pub(crate) id: Identity,
    /// What the auth service said of the sign-in (see [`sign_of`]).
    #[serde(default)]
    pub(crate) sign: Option<Sign>,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) jti: String,
}

const START: &str = "access-start";
const STATE: &str = "access-state";
const FLOW: &str = "access-flow";
/// What a grant is sealed for.
pub(crate) const GRANT: &str = "access-grant";
const ASKED: &str = "access-asked";
const AGREED: &str = "access-agreed";

/// Grants this node took already (by `jti`, with their expiry): a grant
/// opens one session, not one per click on a link that leaked.
static USED_GRANTS: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Default::default);

/// Note a grant as used; false when it was used before.
fn first_use(jti: &str, exp: u64, now: u64) -> bool {
    let mut used = USED_GRANTS.lock().unwrap();
    if used.len() > 10_000 {
        used.retain(|_, e| *e >= now);
    }
    used.insert(jti.to_string(), exp).is_none()
}

/// What a visitor is asked before an account's own site hears who they are
/// (`consent?request=`): the sign-in as it stands.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Waiting {
    grant: Grant,
    exp: u64,
}

/// What the cookie says of one that agreed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Agreed {
    who: String,
    exp: u64,
}

impl Agreed {
    /// What was agreed to: this account at this application and host.
    fn about(grant: &Grant) -> String {
        hashed(&[&grant.id.sub, &grant.id.email, &grant.app, &grant.host])
    }

    fn cookie(about: &str) -> String {
        format!("{AGREED_COOKIE}{}", tag(about))
    }
}

fn hashed(parts: &[&str]) -> String {
    let mut d = ring::digest::Context::new(&ring::digest::SHA256);
    for part in parts {
        d.update(&(part.len() as u64).to_be_bytes());
        d.update(part.as_bytes());
    }
    keys::b64(d.finish().as_ref())
}

// -------------------------------------------------------- assertions ----

/// Who a visitor is, for the site of an account of its own: the address
/// they agreed to show, and a name for them that is this account's alone.
fn for_an_account(owner: &str, id: &Identity) -> Identity {
    Identity { sub: hashed(&["who", owner, &id.sub]), email: id.email.clone(), name: String::new(), groups: Vec::new() }
}

/// Whether the origin is given another token than the visitor's session: one
/// that is for the application alone, where the session opens others of the
/// host too, or that says less, where the zone is an account's own.
fn says_more_than_the_origin_may_hear(zone: &ZoneSnap, session: &Session) -> bool {
    zone.zone.owner.is_some() || session.aud.len() > 1
}

/// What the origin gets as `Cf-Access-Jwt-Assertion`; empty: nothing, on a
/// node that cannot sign.
fn assertion(ring: &Keyring, zone: &ZoneSnap, app: &str, session: &Session, token: &str, now: u64) -> String {
    /// Made before, by the session and application, with when they end.
    static MADE: LazyLock<Mutex<HashMap<String, (String, u64)>>> = LazyLock::new(Default::default);
    if !says_more_than_the_origin_may_hear(zone, session) {
        return token.to_string();
    }
    let owner = zone.zone.owner.as_deref();
    let key = hashed(&[token, app, owner.unwrap_or_default()]);
    if let Some((made, _)) = MADE.lock().unwrap().get(&key).filter(|(_, end)| *end > now) {
        return made.clone();
    }
    let end = session.ends(app);
    let said = Session {
        aud: vec![app.to_string()],
        identity: owner.map_or_else(|| session.identity.clone(), |owner| for_an_account(owner, &session.identity)),
        apps: BTreeMap::from([(app.to_string(), end)]),
        exp: end,
        fucf: session.fucf.clone().filter(|_| owner.is_none()),
        ..session.clone()
    };
    let Some(made) = serde_json::to_value(&said).ok().and_then(|claims| ring.sign_jws(&claims)) else { return String::new() };
    let mut all = MADE.lock().unwrap();
    if all.len() >= 4096 {
        all.retain(|_, (_, end)| *end > now);
        if all.len() >= 4096 {
            all.clear();
        }
    }
    all.insert(key, (made.clone(), end));
    made
}

// ------------------------------------------------------------- helpers ----

/// Is `ret` a path on the same host, and nothing a browser could read as
/// another site (`//evil`, `/\evil`, `https://evil`, control characters)?
pub fn local_path(ret: &str) -> bool {
    let bytes = ret.as_bytes();
    ret.len() <= MAX_RETURN
        && bytes.first() == Some(&b'/')
        && bytes.get(1).is_none_or(|b| *b != b'/' && *b != b'\\')
        && !ret.contains('\\')
        && !ret.chars().any(|c| c.is_control() || c.is_whitespace())
        && ret.parse::<hyper::Uri>().is_ok_and(|u| u.scheme().is_none() && u.authority().is_none())
}

fn enc(s: &str) -> String {
    percent_encoding::utf8_percent_encode(s, percent_encoding::NON_ALPHANUMERIC).to_string()
}

/// One parameter of a query string, decoded.
fn param(query: &str, name: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        (k == name).then(|| percent_encoding::percent_decode_str(&v.replace('+', " ")).decode_utf8_lossy().into_owned())
    })
}

fn no_store(resp: &mut Response<Body>) {
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

/// A small page of the edge's own. `body` is HTML written here.
fn page(status: u16, title: &str, body: &str) -> Response<Body> {
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<meta name=\"robots\" content=\"noindex\"><title>{t}</title><style>body{{font-family:system-ui,sans-serif;max-width:36rem;margin:12vh auto;padding:0 1rem;color:#222}}\
h1{{font-size:1.4rem}}p{{line-height:1.5}}a{{color:#0051c3}}small{{color:#666}}</style></head><body><h1>{t}</h1>{body}</body></html>",
        t = esc(title)
    );
    let mut resp = Response::new(full(html));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    resp.headers_mut().insert("x-frame-options", HeaderValue::from_static("DENY"));
    resp.headers_mut().insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    no_store(&mut resp);
    resp
}

/// A small JSON answer.
fn json_answer(status: u16, v: &Value) -> Response<Body> {
    let mut resp = Response::new(full(v.to_string()));
    *resp.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::FORBIDDEN);
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    no_store(&mut resp);
    resp
}

/// A 302 to `location` (the caller made sure it is one of ours).
fn redirect(location: &str) -> Response<Body> {
    let mut resp = Response::new(full(Bytes::new()));
    *resp.status_mut() = StatusCode::FOUND;
    if let Ok(v) = HeaderValue::from_str(location) {
        resp.headers_mut().insert(header::LOCATION, v);
    }
    resp.headers_mut().insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    no_store(&mut resp);
    resp
}

fn set_cookie(resp: &mut Response<Body>, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        resp.headers_mut().append(header::SET_COOKIE, v);
    }
}

/// The `fucf_access` cookie: host-only (no Domain), Secure, HttpOnly, Lax.
fn session_cookie(token: &str, max_age: u64) -> String {
    format!("{COOKIE}={token}; Path=/; Max-Age={max_age}; Secure; HttpOnly; SameSite=Lax")
}

fn refused(what: &str) -> Response<Body> {
    page(400, "Sign-in failed · 登录失败", &format!("<p>{}</p><p><small>Go back to the page you wanted and try again. · 请返回原页面重试。</small></p>", both(what)))
}

/// The page's words in both languages, escaped: the English, then its Chinese where there is one.
fn both(en: &str) -> String {
    let zh = match en {
        "This sign-in link is not valid." => "这个登录链接无效。",
        "This sign-in link has expired." => "这个登录链接已过期。",
        "This sign-in link is for a site that no longer asks for one." | "This sign-in is for a site that no longer asks for one." => "这个站点已经不需要登录了。",
        "This sign-in did not start here, or it was changed on the way." => "这次登录不是从这里发起的，或者途中被改动过。",
        "This sign-in was started in another browser, or it took too long." => "这次登录是在另一个浏览器里发起的，或者耗时太久。",
        "This sign-in took too long." => "这次登录耗时太久。",
        "The identity provider sent no code." => "身份提供方没有返回授权码。",
        "This sign-in is not valid." => "这次登录无效。",
        "This sign-in is for another site." => "这次登录属于另一个站点。",
        "This sign-in has expired." => "这次登录已过期。",
        "This sign-in names a page on another site." => "这次登录指向了另一个站点的页面。",
        "This sign-in was ended: sign in again." => "这次登录已经结束，请重新登录。",
        "this address is covered by two Access applications" => "这个地址同时属于两个 Access 应用。",
        "nobody may open this address" => "任何人都不能打开这个地址。",
        "this address is not open" => "这个地址不对外开放。",
        _ => return esc(en),
    };
    format!("{} · {}", esc(en), esc(zh))
}

/// For what is temporary.
const TRY_LATER: &str = "<p>Try again in a minute. · 请稍后重试。</p>";

/// Is this a page load (an answer it can follow to a sign-in page), not an
/// API call, a form post or a WebSocket?
pub fn is_navigation(method: &Method, headers: &HeaderMap) -> bool {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default();
    (method == Method::GET || method == Method::HEAD)
        && !headers.contains_key(header::UPGRADE)
        && (h("accept").contains("text/html") || h("sec-fetch-mode").eq_ignore_ascii_case("navigate"))
}

/// An application of `snap` by id.
fn find_app<'a>(snap: &'a Snapshot, id: &str) -> Option<&'a AccessApp> {
    snap.zones.values().flat_map(|z| z.access.iter()).find(|a| a.meta.id == id).map(|a| &**a)
}

/// The keys to seal and sign with: the first one is made when there is
/// none yet (an accelerate node, which writes nothing, waits for one).
async fn keyring(edge: &Edge) -> Option<Arc<Keyring>> {
    let ring = edge.store.snapshot().access_keys.clone();
    if ring.current().is_some() {
        return Some(ring);
    }
    if let Err(e) = edge.store.ensure_access_keys_async().await {
        tracing::warn!("access: no signing key and none could be made here: {e:?}");
        return None;
    }
    let ring = edge.store.snapshot().access_keys.clone();
    ring.current().is_some().then_some(ring)
}

// --------------------------------------------------------------- rules ----

/// Where a request comes from, as the rules ask.
#[derive(Debug, Clone, Copy, Default)]
pub struct From<'a> {
    pub ip: Option<IpAddr>,
    /// Two letters; empty: not known.
    pub country: &'a str,
}

/// A session as the sign-in rules look at it ([`rules::decide`]), whenever
/// they are asked: at a request, and again for a WebSocket when they change.
#[derive(Debug, Clone, PartialEq)]
pub struct Held {
    facts: Facts,
    /// When the sign-in it stands on was made.
    at: u64,
    /// When it was given out.
    iat: u64,
    /// The application it is used for.
    app: String,
    name: String,
}

/// For how long a session of our own auth service counts that does not say
/// which sign-in it stands on.
const NAMELESS_SECS: u64 = 600;

/// What the rules say of a session.
enum Ruled {
    In,
    /// The sign-in it stands on ended, or everything this account had open.
    Over,
    No(Decision),
}

impl Held {
    fn new(id: &Identity, sign: Option<&Sign>, iat: u64, app: &str, from: From<'_>) -> Held {
        let sign = match sign {
            Some(s) => s.clone(),
            // from before there were rules: nobody knows how it was opened
            None => Sign { emails: if id.email.is_empty() { Vec::new() } else { vec![id.email.clone()] }, more: true, ..Default::default() },
        };
        Held {
            at: if sign.at > 0 { sign.at } else { iat },
            iat,
            facts: Facts { uid: id.sub.clone(), sign, ip: from.ip, country: from.country.to_string() },
            app: app.to_string(),
            name: if id.email.is_empty() { id.name.clone() } else { id.email.clone() },
        }
    }

    /// Is the session of the auth service it stands on over? One of ours
    /// that does not say which that is could not be ended: it was given out
    /// by a build from before sessions had names, or with a sign-in that
    /// went through one while the nodes are updated, and counts for a few
    /// minutes only ([`NAMELESS_SECS`]; at once would send a browser that
    /// goes on meeting such a node round in circles).
    fn sign_in_over(&self, snap: &Snapshot, now: u64) -> bool {
        let s = &self.facts.sign;
        if s.sid.is_empty() {
            let ours = snap.access_settings.as_ref().is_some_and(|a| snap.auth_issuer.as_deref() == Some(a.issuer.trim_end_matches('/')));
            return ours && self.iat + NAMELESS_SECS < now;
        }
        snap.access_gone.contains(&s.sid) || (s.until > 0 && s.until <= now)
    }

    fn ruled(&self, snap: &Snapshot, now: u64) -> Ruled {
        if self.sign_in_over(snap, now) {
            return Ruled::Over;
        }
        let Some(rules) = &snap.access_rules else { return Ruled::In };
        if rules.over(&self.facts.uid, self.at) {
            return Ruled::Over;
        }
        // (settings taken away meanwhile: the name fucf gives its own client, as in the script)
        let client = format!("client:{}", snap.access_settings.as_ref().map(|s| s.client_id.as_str()).filter(|c| !c.is_empty()).unwrap_or(crate::workers::auth_service::ACCESS_CLIENT));
        let app = format!("access:{}", self.app);
        let d = rules::decide(rules, &self.facts, &[&client, &app], now);
        if d.ok() { Ruled::In } else { Ruled::No(d) }
    }

    /// A line for the decision log.
    fn note(&self, what: &str, d: Option<&Decision>, headers: &HeaderMap) -> Note {
        let why = match d {
            None => String::new(),
            Some(d) if d.effect == Effect::Unknown => format!("unknown:{}", d.lacking),
            Some(d) => d.effect.as_str().to_string(),
        };
        Note {
            what: what.into(),
            uid: self.facts.uid.clone(),
            name: self.name.clone(),
            app: format!("access:{}", self.app),
            first: self.facts.sign.first.clone(),
            steps: self.facts.sign.steps.keys().cloned().collect(),
            rule: d.map(|d| d.rule.clone()).unwrap_or_default(),
            why,
            ip: self.facts.ip.map(|ip| ip.to_string()).unwrap_or_default(),
            country: self.facts.country.clone(),
            ua: headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default().to_string(),
            ..Default::default()
        }
    }
}

/// Keep the visitor's end of a WebSocket only while the rules let the
/// session that opened it in: asked again at every change of the
/// configuration, and the connection breaks when they no longer do (the
/// next one is refused at the door like any request).
pub fn hold(edge: &Arc<Edge>, client: super::websocket::ClientSide, who: &Signed) -> super::websocket::ClientSide {
    let (edge, held) = (Arc::downgrade(edge), who.held.clone());
    let Some(mut changes) = edge.upgrade().map(|e| e.store.subscribe()) else { return client };
    let cut = async move {
        loop {
            match edge.upgrade() {
                Some(e) => {
                    if let Ruled::Over | Ruled::No(_) = held.ruled(&e.store.snapshot(), unix_now()) {
                        e.access_log.lock().unwrap().add(Note { why: "cut".into(), ..held.note("refused", None, &HeaderMap::new()) });
                        return;
                    }
                }
                None => return,
            }
            if changes.changed().await.is_err() {
                return;
            }
        }
    };
    super::websocket::ClientSide::Until(Box::new(client), Box::pin(cut))
}

/// What the provider says of how somebody signed in: the built-in auth
/// service's claim `fucf`; of another provider's accounts only the address
/// is known.
fn sign_of(claims: &Value, id: &Identity, ours: bool) -> Option<Sign> {
    if ours {
        return serde_json::from_value(claims["fucf"].clone()).ok();
    }
    Some(Sign { emails: if id.email.is_empty() { Vec::new() } else { vec![id.email.clone()] }, more: id.email.is_empty(), ..Default::default() })
}

/// A step's name, in both languages.
fn step_name(step: &str) -> (String, String) {
    match step {
        "totp" => ("an authenticator code".into(), "身份验证器验证码".into()),
        "passkey" => ("a passkey".into(), "通行密钥".into()),
        "password" => ("the password".into(), "密码".into()),
        "oauth" => ("a linked account".into(), "已关联的第三方账号".into()),
        s => (format!("the linked {} account", s.trim_start_matches("oauth:")), format!("已关联的 {} 账号", s.trim_start_matches("oauth:"))),
    }
}

/// The answer to a session the rules do not let in and signing in again
/// would not help, or did not. `back`: the page to try once more.
fn ruled_out(nav: bool, d: &Decision, back: Option<&str>) -> Response<Body> {
    let (en, zh) = match d.effect {
        Effect::Step => {
            let (en, zh): (Vec<_>, Vec<_>) = d.missing.iter().map(|s| step_name(s)).unzip();
            (format!("One more check is needed to open this site: {}.", en.join(", ")), format!("打开此站点还需要通过一项验证：{}。", zh.join("、")))
        }
        Effect::Unknown if d.lacking == "from" => ("A sign-in rule of this site depends on where you are, and that could not be told.".into(), "此站点的登录规则要看你所在的位置，而你的位置无法确定。".into()),
        Effect::Unknown => ("A sign-in rule of this site depends on how you signed in, and that could not be told. Sign out and sign in again.".into(), "此站点的登录规则要看你的登录方式，而它无法确定，请退出后重新登录。".into()),
        _ => ("The sign-in rules do not let this account in this way.".to_string(), "登录规则不允许此账号以这种方式进入。".to_string()),
    };
    if !nav {
        let (status, error) = if d.worth_asking() { (401, "access_step_required") } else { (403, "access_denied") };
        return json_answer(status, &json!({ "success": false, "error": error, "message": en, "steps": d.missing }));
    }
    let again = back.map(|b| format!("<p><a href=\"{}\">Try again · 重试</a></p>", esc(b))).unwrap_or_default();
    page(403, "Access denied · 拒绝访问", &format!("<p>{} · {}</p>{again}<p><a href=\"/cdn-cgi/access/logout\">Sign out · 退出登录</a></p>", esc(&en), esc(&zh)))
}

// ---------------------------------------------------------------- gate ----

/// A request as the gate sees it.
pub struct Asked<'a> {
    /// Lowercase, without port.
    pub host: &'a str,
    /// The path as the visitor sent it.
    pub path: &'a str,
    /// The query as the visitor sent it.
    pub query: &'a str,
    pub method: &'a Method,
    pub headers: &'a HeaderMap,
    pub from: From<'a>,
}

/// A signed-in visitor, as the origin is told.
#[derive(Debug, Clone, PartialEq)]
pub struct Signed {
    pub email: String,
    /// For `Cf-Access-Jwt-Assertion` (see [`assertion`]).
    pub token: String,
    /// The cookie's JWS.
    pub session: Arc<str>,
    /// For the rules, should they change while a WebSocket is open.
    pub held: Held,
}

/// What the gate says about a request.
#[derive(Debug)]
pub enum Gate {
    /// No application covers it, or one that lets everybody through.
    Open,
    /// A signed-in visitor the application lets through.
    Signed(Signed),
    /// Answered here: a redirect to the sign-in, a 401, a 403 or a 503.
    Stop(Response<Body>),
}

/// Decide a request for a host of `zone` (see the module notes).
pub async fn gate(edge: &Arc<Edge>, zone: &ZoneSnap, asked: &Asked<'_>) -> Gate {
    if zone.access.is_empty() {
        return Gate::Open;
    }
    let app = match app::pick(&zone.access, asked.host, asked.path) {
        Pick::None => return Gate::Open,
        Pick::Ambiguous => return Gate::Stop(denied(asked, "this address is covered by two Access applications")),
        Pick::App(a) => a,
    };
    match app.decision.as_str() {
        BYPASS => return Gate::Open,
        DENY => return Gate::Stop(denied(asked, "nobody may open this address")),
        ALLOW => {}
        // (validation lets nothing else in; whatever it is, it does not open)
        _ => return Gate::Stop(denied(asked, "this address is not open")),
    }
    let snap = edge.store.snapshot();
    let now = unix_now();
    let ring = &snap.access_keys;
    let session = cookies(asked.headers, COOKIE).find_map(|token| keys::check_session(ring, token, &app.meta.id, asked.host, now).map(|s| (s, token)));
    let nav = is_navigation(asked.method, asked.headers);
    if let Some((session, token)) = session {
        // the policy as it is now, against what the cookie says
        if !app.admits(&session.identity) {
            return Gate::Stop(not_admitted(nav, &session.identity, "/cdn-cgi/access/logout"));
        }
        let held = Held::new(&session.identity, session.fucf.as_ref(), session.iat, &app.meta.id, asked.from);
        match held.ruled(&snap, now) {
            Ruled::In => {
                let shown = assertion(ring, zone, &app.meta.id, &session, token, now);
                return Gate::Signed(Signed { email: session.identity.email.clone(), token: shown, session: token.into(), held });
            }
            // (a page load goes to the sign-in, which asks for what is missing)
            Ruled::No(d) => {
                let asks = d.worth_asking();
                edge.access_log.lock().unwrap().add(held.note(if asks { "step" } else { "refused" }, Some(&d), asked.headers));
                if !nav || !asks {
                    return Gate::Stop(ruled_out(nav, &d, None));
                }
            }
            Ruled::Over => {}
        }
    }
    if !nav {
        return Gate::Stop(json_answer(401, &json!({ "success": false, "error": "access_required", "message": "sign in to this site first" })));
    }
    let Some(settings) = snap.access_settings.clone() else {
        return Gate::Stop(page(503, "Sign-in unavailable · 无法登录", "<p>This site needs a sign-in, but sign-in is not set up yet. · 此站点需要登录，但登录尚未配置。</p>"));
    };
    let Some(ring) = keyring(edge).await else {
        return Gate::Stop(page(503, "Sign-in unavailable · 无法登录", "<p>Sign-in is not ready on this server yet: try again in a minute. · 登录暂不可用，请稍后重试。</p>"));
    };
    let ret = match asked.query {
        "" => asked.path.to_string(),
        q => format!("{}?{q}", asked.path),
    };
    let ret = if local_path(&ret) { ret } else { "/".to_string() };
    let start = Start { app: app.meta.id.clone(), host: asked.host.to_string(), ret, exp: now + FLOW_SECS };
    let Some(sealed) = ring.seal(START, &start) else { return Gate::Stop(page(503, "Sign-in unavailable · 无法登录", TRY_LATER)) };
    Gate::Stop(redirect(&format!("https://{}/cdn-cgi/access/login?request={}", settings.team_host, enc(&sealed))))
}

/// Decide a Worker's `fetch()` to a host of `zone` (crate::edge's
/// `subrequest_stream`), which reaches that host's Worker, cache and origin
/// without passing the front door [`gate`] stands at. As for a visitor, but
/// never a sign-in (nobody would follow it): the session is one the
/// Worker's own visitor brought: what the gate let them in with (`held`),
/// or a cookie or `Cf-Access-Jwt-Assertion` in the request the Worker makes
/// or in the one it was run for (`parent`). A session holds for its application and host
/// only, so a Worker reaches what its visitor may reach and nothing more.
/// The rules hold as for the visitor (`from`: where that one is).
pub fn gate_subrequest(snap: &Snapshot, zone: &ZoneSnap, host: &str, path: &str, headers: &HeaderMap, parent: &HeaderMap, held: &str, from: From<'_>) -> Gate {
    if zone.access.is_empty() {
        return Gate::Open;
    }
    let refused = |status: u16, error: &str, why: &str| Gate::Stop(json_answer(status, &json!({ "success": false, "error": error, "message": why })));
    let app = match app::pick(&zone.access, host, path) {
        Pick::None => return Gate::Open,
        Pick::Ambiguous => return refused(403, "access_denied", "this address is covered by two Access applications"),
        Pick::App(a) => a,
    };
    match app.decision.as_str() {
        BYPASS => return Gate::Open,
        ALLOW => {}
        DENY => return refused(403, "access_denied", "nobody may open this address"),
        _ => return refused(403, "access_denied", "this address is not open"),
    }
    let now = unix_now();
    let ring = &snap.access_keys;
    let carried = |h: &'_ HeaderMap| -> Vec<String> {
        let asserted = h.get_all("cf-access-jwt-assertion").iter().filter_map(|v| v.to_str().ok()).map(str::to_string);
        cookies(h, COOKIE).map(str::to_string).chain(asserted).collect()
    };
    let tokens = carried(headers).into_iter().chain(Some(held.to_string()).filter(|h| !h.is_empty())).chain(carried(parent));
    let session = tokens.filter_map(|t| keys::check_session(ring, &t, &app.meta.id, host, now).map(|s| (s, t))).next();
    match session {
        Some((session, token)) if app.admits(&session.identity) => {
            let held = Held::new(&session.identity, session.fucf.as_ref(), session.iat, &app.meta.id, from);
            match held.ruled(snap, now) {
                Ruled::In => {
                    let shown = assertion(ring, zone, &app.meta.id, &session, &token, now);
                    Gate::Signed(Signed { email: session.identity.email.clone(), token: shown, session: token.into(), held })
                }
                Ruled::Over => refused(401, "access_required", "sign in to this site first"),
                Ruled::No(d) => Gate::Stop(ruled_out(false, &d, None)),
            }
        }
        Some(_) => refused(403, "access_denied", "the account signed in here may not open this address"),
        None => refused(401, "access_required", "sign in to this site first"),
    }
}

/// Whether a request that another node let pass its gate, and that node is
/// one of less trust, may go on to what stands behind `host`: where an
/// application guards the path, with the token of somebody who signed in on
/// this host. What the request says of who that is becomes what the token
/// says.
pub fn vouched(snap: &Snapshot, zone: &ZoneSnap, host: &str, path: &str, headers: &mut HeaderMap) -> bool {
    let now = unix_now();
    let token = headers.get("cf-access-jwt-assertion").and_then(|v| v.to_str().ok()).map(str::to_string);
    let session = token.as_deref().and_then(|t| keys::read_session(&snap.access_keys, t, host, now)).filter(|s| s.aud.iter().any(|a| s.ends(a) > now));
    for name in headers.keys().filter(|k| k.as_str().starts_with("cf-access-")).cloned().collect::<Vec<_>>() {
        headers.remove(name);
    }
    let known = session.is_some();
    if let (Some(s), Some(token)) = (session, token) {
        if let (false, Ok(v)) = (s.identity.email.is_empty(), HeaderValue::from_str(&s.identity.email)) {
            headers.insert("cf-access-authenticated-user-email", v);
        }
        if let Ok(v) = HeaderValue::from_str(&token) {
            headers.insert("cf-access-jwt-assertion", v);
        }
    }
    // (a path that a rule rewrote is not the one the visitor asked for, and was let in by)
    known || !guards(zone, host, path) || zone.transforms.iter().any(|(rule, _)| rule.rewrite_path.is_some())
}

/// Whether an application that does not let everyone through covers this address.
pub fn guards(zone: &ZoneSnap, host: &str, path: &str) -> bool {
    !zone.access.is_empty()
        && match app::pick(&zone.access, host, path) {
            Pick::None => false,
            Pick::Ambiguous => true,
            Pick::App(app) => app.decision != BYPASS,
        }
}

/// Whether [`gate`] would send this request to a sign-in, which seals with
/// the private keys: an application that lets only some through, no session
/// for it (or one the rules want more of), a page load. A node the private keys were withheld from
/// (crate::withheld) hands such a request to a full node.
pub fn sign_in_needed(snap: &Snapshot, zone: &ZoneSnap, host: &str, path: &str, method: &Method, headers: &HeaderMap, from: From<'_>) -> bool {
    let Pick::App(app) = app::pick(&zone.access, host, path) else { return false };
    if app.decision != ALLOW {
        return false;
    }
    let now = unix_now();
    let session = cookies(headers, COOKIE).find_map(|t| keys::check_session(&snap.access_keys, t, &app.meta.id, host, now));
    // (what the origin is told of them has to be signed first)
    if snap.access_keys.current().is_none() && session.as_ref().is_some_and(|s| says_more_than_the_origin_may_hear(zone, s)) {
        return true;
    }
    if !is_navigation(method, headers) {
        return false;
    }
    let Some(session) = session else { return true };
    match Held::new(&session.identity, session.fucf.as_ref(), session.iat, &app.meta.id, from).ruled(snap, now) {
        Ruled::In => false,
        Ruled::Over => true,
        Ruled::No(d) => d.worth_asking(),
    }
}

/// The endpoints of [`handles`] that sign or seal with the private keys.
pub fn signs(endpoint: &str) -> bool {
    matches!(endpoint, "access/login" | "access/callback" | "access/consent" | "access/authorized")
}

/// 403: nobody passes here.
fn denied(asked: &Asked<'_>, why: &str) -> Response<Body> {
    if is_navigation(asked.method, asked.headers) {
        page(403, "Access denied · 拒绝访问", &format!("<p>{}</p>", both(why)))
    } else {
        json_answer(403, &json!({ "success": false, "error": "access_denied", "message": why }))
    }
}

/// 403: signed in, but the policy does not let this account through.
fn not_admitted(nav: bool, who: &Identity, logout: &str) -> Response<Body> {
    let account = if who.email.is_empty() { &who.sub } else { &who.email };
    if nav {
        page(
            403,
            "Access denied · 拒绝访问",
            &format!(
                "<p>You are signed in as <b>{}</b>, and this account may not open this site. · 你当前以 <b>{0}</b> 登录，此账号无权访问此站点。</p><p><a href=\"{}\">Sign out · 退出登录</a> and sign in with another account. · 退出后可换用其他账号登录。</p>",
                esc(account),
                esc(logout)
            ),
        )
    } else {
        json_answer(403, &json!({ "success": false, "error": "access_denied", "message": "this account may not open this site", "account": account }))
    }
}

/// The request headers as the origin, a Worker or a snippet gets them:
/// `Cf-Access-*` that the visitor sent never pass, nor do the Access
/// cookies (every other cookie keeps its bytes, whatever they are); for a
/// signed-in visitor, who they are.
pub fn to_origin(headers: &mut HeaderMap, signed: Option<&Signed>) {
    let theirs: Vec<header::HeaderName> = headers.keys().filter(|k| k.as_str().starts_with("cf-access-")).cloned().collect();
    for name in theirs {
        headers.remove(name);
    }
    let ours = |pair: &[u8]| {
        let name = pair.split(|b| *b == b'=').next().unwrap_or_default().trim_ascii();
        name == COOKIE.as_bytes() || name == AGAIN_COOKIE.as_bytes() || [FLOW_COOKIE, AGREED_COOKIE].iter().any(|n| name.starts_with(n.as_bytes()))
    };
    let sent = || headers.get_all(header::COOKIE).iter().flat_map(|v| v.as_bytes().split(|b| *b == b';'));
    if sent().any(ours) {
        let kept = sent().map(<[u8]>::trim_ascii).filter(|p| !p.is_empty() && !ours(p)).collect::<Vec<_>>().join(&b"; "[..]);
        headers.remove(header::COOKIE);
        if let (false, Ok(v)) = (kept.is_empty(), HeaderValue::from_bytes(&kept)) {
            headers.insert(header::COOKIE, v);
        }
    }
    if let Some(s) = signed {
        if let Ok(v) = HeaderValue::from_str(&s.email) {
            if !s.email.is_empty() {
                headers.insert("cf-access-authenticated-user-email", v);
            }
        }
        if let (false, Ok(v)) = (s.token.is_empty(), HeaderValue::from_str(&s.token)) {
            headers.insert("cf-access-jwt-assertion", v);
        }
    }
}

// ----------------------------------------------------------- endpoints ----

/// Is this one of the edge's Access endpoints (`/cdn-cgi/<endpoint>`)?
pub fn handles(endpoint: &str) -> bool {
    endpoint.strip_prefix("access/").is_some_and(|e| matches!(e, "login" | "callback" | "consent" | "authorized" | "logout" | "get-identity" | "certs"))
}

/// Answer `/cdn-cgi/access/<name>`, on any host.
pub async fn serve(edge: Arc<Edge>, endpoint: String, req: Request<Body>, host: String, from: From<'_>) -> Response<Body> {
    let name = endpoint.strip_prefix("access/").unwrap_or_default();
    let query = req.uri().query().unwrap_or("").to_string();
    let (parts, _) = req.into_parts();
    let headers = parts.headers;
    let mut resp = match name {
        "login" => login(&edge, &host, &query).await,
        "callback" => callback(&edge, &host, &query, &headers, from).await,
        "consent" => consent(&edge, &host, &query).await,
        "authorized" => authorized(&edge, &host, &query, &headers, from).await,
        "logout" => logout(&edge),
        "get-identity" => identity(&edge, &host, &headers),
        "certs" => {
            let mut r = json_answer(200, &edge.store.snapshot().access_keys.jwks(unix_now()));
            r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
            r.headers_mut().insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            r
        }
        _ => page(404, "Not found", ""),
    };
    if parts.method == Method::HEAD {
        *resp.body_mut() = full(Bytes::new());
    }
    resp
}

/// The team host's settings, or the answer for a host that is not it.
fn on_team_host(snap: &Snapshot, host: &str) -> Result<keys::Effective, Response<Body>> {
    match &snap.access_settings {
        Some(s) if s.team_host == host => Ok(s.clone()),
        Some(_) => Err(page(404, "Not found · 未找到", "<p>Sign-ins run on the team host. · 登录在团队域名上进行。</p>")),
        None => Err(page(503, "Sign-in unavailable · 无法登录", "<p>Sign-in is not set up. · 登录尚未配置。</p>")),
    }
}

/// The application a sign-in is for, as it is now: still there, still
/// asking for a sign-in, still covering the host.
fn signing_into<'a>(snap: &'a Snapshot, id: &str, host: &str) -> Option<&'a AccessApp> {
    find_app(snap, id).filter(|a| a.decision == ALLOW && a.host_rank(host).is_some() && snap.edge_zone(host).is_some_and(|z| z.access.iter().any(|x| x.meta.id == id)))
}

/// `login?request=`: off to the identity provider.
async fn login(edge: &Arc<Edge>, host: &str, query: &str) -> Response<Body> {
    let snap = edge.store.snapshot();
    let settings = match on_team_host(&snap, host) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(ring) = keyring(edge).await else { return page(503, "Sign-in unavailable · 无法登录", TRY_LATER) };
    let now = unix_now();
    let Some(start) = param(query, "request").and_then(|r| ring.open::<Start>(START, &r, now)) else {
        return refused("This sign-in link is not valid.");
    };
    if start.exp <= now {
        return refused("This sign-in link has expired.");
    }
    if signing_into(&snap, &start.app, &start.host).is_none() || !local_path(&start.ret) {
        return refused("This sign-in link is for a site that no longer asks for one.");
    }
    let disc = match oidc::discovery(edge, &settings.issuer).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("access: the identity provider's discovery document: {e}");
            return page(502, "Sign-in unavailable · 无法登录", "<p>The identity provider could not be reached. · 无法连接身份提供方。</p>");
        }
    };
    let (Some(s), Some(v), Some(n)) = (keys::random(18), keys::random(32), keys::random(18)) else {
        return page(503, "Sign-in unavailable · 无法登录", TRY_LATER);
    };
    let challenge = keys::b64(ring::digest::digest(&ring::digest::SHA256, v.as_bytes()).as_ref());
    // our own auth service asks for what its rules want for this application
    // (a hint: the answer is checked here again, whatever becomes of it)
    let hint = if snap.auth_issuer.as_deref() == Some(settings.issuer.trim_end_matches('/')) { format!("&fucf_app={}", enc(&start.app)) } else { String::new() };
    let state = State { s: s.clone(), app: start.app, host: start.host, ret: start.ret, exp: now + FLOW_SECS };
    let flow = Flow { s: s.clone(), v, n: n.clone(), exp: now + FLOW_SECS };
    let (Some(state), Some(flow)) = (ring.seal(STATE, &state), ring.seal(FLOW, &flow)) else {
        return page(503, "Sign-in unavailable · 无法登录", TRY_LATER);
    };
    let sep = if disc.authorization_endpoint.contains('?') { '&' } else { '?' };
    let url = format!(
        "{}{sep}response_type=code&client_id={}&redirect_uri={}&scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256{hint}",
        disc.authorization_endpoint,
        enc(&settings.client_id),
        enc(&settings.redirect_uri()),
        enc(&settings.scopes),
        enc(&state),
        enc(&n),
        enc(&challenge),
    );
    let mut resp = redirect(&url);
    set_cookie(&mut resp, &format!("{FLOW_COOKIE}{}={flow}; Path=/cdn-cgi/access/; Max-Age={FLOW_SECS}; Secure; HttpOnly; SameSite=Lax", tag(&s)));
    resp
}

/// The flow cookie's name tag for a sign-in (several tabs may sign in at once).
fn tag(s: &str) -> String {
    s.chars().take(12).collect()
}

/// `callback?code=&state=`: the provider sent the visitor back.
async fn callback(edge: &Arc<Edge>, host: &str, query: &str, headers: &HeaderMap, from: From<'_>) -> Response<Body> {
    let snap = edge.store.snapshot();
    let settings = match on_team_host(&snap, host) {
        Ok(s) => s,
        Err(r) => return r,
    };
    let Some(ring) = keyring(edge).await else { return page(503, "Sign-in unavailable · 无法登录", TRY_LATER) };
    let now = unix_now();
    let Some(state) = param(query, "state").and_then(|s| ring.open::<State>(STATE, &s, now)) else {
        return refused("This sign-in did not start here, or it was changed on the way.");
    };
    let flow = cookies(headers, &format!("{FLOW_COOKIE}{}", tag(&state.s)))
        .filter_map(|c| ring.open::<Flow>(FLOW, c, now))
        .find(|f| crate::auth::ct_eq(f.s.as_bytes(), state.s.as_bytes()));
    let Some(flow) = flow else { return refused("This sign-in was started in another browser, or it took too long.") };
    let clear_flow = |mut resp: Response<Body>| {
        set_cookie(&mut resp, &format!("{FLOW_COOKIE}{}=; Path=/cdn-cgi/access/; Max-Age=0; Secure; HttpOnly; SameSite=Lax", tag(&state.s)));
        resp
    };
    if state.exp <= now || flow.exp <= now {
        return clear_flow(refused("This sign-in took too long."));
    }
    if let Some(error) = param(query, "error") {
        let word = crate::oauth::plain_word(&error).unwrap_or_else(|| "error".into());
        return clear_flow(page(403, "Not signed in · 未登录", &format!("<p>The identity provider did not sign you in ({}). · 身份提供方未完成登录。</p>", esc(&word))));
    }
    let Some(app) = signing_into(&snap, &state.app, &state.host) else {
        return clear_flow(refused("This sign-in is for a site that no longer asks for one."));
    };
    let Some(code) = param(query, "code").filter(|c| !c.is_empty() && c.len() <= 2048) else { return clear_flow(refused("The identity provider sent no code.")) };
    // one start-over at a time: its mark goes with whatever this callback comes to
    let again = cookies(headers, AGAIN_COOKIE).next().is_some();
    let clear_flow = |resp: Response<Body>| {
        let mut resp = clear_flow(resp);
        if again {
            set_cookie(&mut resp, &format!("{AGAIN_COOKIE}=; Path=/cdn-cgi/access/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"));
        }
        resp
    };
    let traded = traded(edge, &settings, &flow, &state.s, &code).await;
    let claims = match &*traded {
        Traded::In(claims) => claims,
        Traded::NoProvider => {
            return clear_flow(page(502, "Sign-in unavailable · 无法登录", "<p>The identity provider could not be reached. · 无法连接身份提供方。</p>"));
        }
        // The provider no longer takes the code: spent, most likely, by this
        // very callback asked a first time where this node does not know of
        // it. Back to the page the visitor wanted, which signs them in
        // afresh (at once, while the provider still knows them).
        Traded::Refused(why) if code_gone(why) && !again && local_path(&state.ret) => {
            let mut resp = redirect(&format!("https://{}{}", state.host, state.ret));
            set_cookie(&mut resp, &format!("{FLOW_COOKIE}{}=; Path=/cdn-cgi/access/; Max-Age=0; Secure; HttpOnly; SameSite=Lax", tag(&state.s)));
            set_cookie(&mut resp, &format!("{AGAIN_COOKIE}=1; Path=/cdn-cgi/access/; Max-Age={AGAIN_SECS}; Secure; HttpOnly; SameSite=Lax"));
            return resp;
        }
        Traded::Refused(why) => {
            // (the visitor gets only the kind of refusal; what exactly, the node's log)
            return clear_flow(page(
                502,
                "Sign-in failed · 登录失败",
                &format!("<p>The identity provider did not accept the sign-in. · 身份提供方拒绝了此次登录。</p><p>{}</p>", refusal_kind(why)),
            ));
        }
        Traded::Unchecked => {
            return clear_flow(page(403, "Sign-in failed · 登录失败", "<p>The identity the provider sent could not be checked. · 无法校验身份提供方返回的身份。</p>"));
        }
    };
    let owner = zone_owner(&snap, &state.host);
    // (an account's own site goes by groups, never by another thing the provider says of somebody)
    let groups_claim = if owner.is_some() { app::DEFAULT_GROUPS_CLAIM } else { &app.groups_claim };
    let mut id = oidc::identity(claims, groups_claim, settings.trust_email);
    if !app.admits(&id) {
        // (a callback is always a page load)
        return clear_flow(not_admitted(true, &id, "/cdn-cgi/access/logout"));
    }
    // the rules, asked now that everything about the sign-in is known: a page
    // that says what is missing, never another round to the provider
    let sign = sign_of(claims, &id, snap.auth_issuer.as_deref() == Some(settings.issuer.trim_end_matches('/')));
    let held = Held::new(&id, sign.as_ref(), now, &app.meta.id, from);
    match held.ruled(&snap, now) {
        Ruled::In => {}
        Ruled::Over => return clear_flow(refused("This sign-in was ended: sign in again.")),
        Ruled::No(d) => {
            edge.access_log.lock().unwrap().add(held.note("refused", Some(&d), headers));
            return clear_flow(ruled_out(true, &d, Some(&format!("https://{}{}", state.host, state.ret)).filter(|_| d.worth_asking()).map(String::as_str)));
        }
    }
    id.groups = cookie_groups(&id.groups, &[app]);
    let Some(jti) = keys::random(16) else { return clear_flow(page(503, "Sign-in unavailable · 无法登录", TRY_LATER)) };
    let grant = Grant { app: app.meta.id.clone(), host: state.host.clone(), ret: state.ret.clone(), id, sign, iat: now, exp: now + GRANT_SECS, jti };
    if owner.is_some() {
        let about = Agreed::about(&grant);
        let agreed = cookies(headers, &Agreed::cookie(&about)).filter_map(|c| ring.open::<Agreed>(AGREED, c, now)).any(|a| a.who == about && a.exp > now);
        if !agreed {
            return clear_flow(ask_consent(&ring, grant, now));
        }
    }
    clear_flow(grant_to(&ring, &grant))
}

/// Whose the zone of `host` is; `None`: the administrators'.
fn zone_owner(snap: &Snapshot, host: &str) -> Option<String> {
    snap.edge_zone(host).and_then(|z| z.zone.owner.clone())
}

/// On to the application's host with `grant`.
fn grant_to(ring: &Keyring, grant: &Grant) -> Response<Body> {
    match ring.seal(GRANT, grant) {
        Some(sealed) => redirect(&format!("https://{}/cdn-cgi/access/authorized?grant={}", grant.host, enc(&sealed))),
        None => page(503, "Sign-in unavailable · 无法登录", TRY_LATER),
    }
}

/// The site is an account's own: whoever runs it hears who visits it only
/// from those who say so, once for each application.
fn ask_consent(ring: &Keyring, grant: Grant, now: u64) -> Response<Body> {
    let (host, who) = (grant.host.clone(), if grant.id.email.is_empty() { grant.id.name.clone() } else { grant.id.email.clone() });
    let Some(sealed) = ring.seal(ASKED, &Waiting { grant, exp: now + FLOW_SECS }) else { return page(503, "Sign-in unavailable · 无法登录", TRY_LATER) };
    page(
        200,
        "Continue to this site? · 继续访问此站点？",
        &format!(
            "<p><b>{0}</b> will learn that you are <b>{1}</b>. · <b>{0}</b> 将得知你是 <b>{1}</b>。</p><p><a href=\"/cdn-cgi/access/consent?request={2}\">Continue · 继续</a></p><p><small>Close this page if you do not want that. · 如果不愿意，关闭此页面即可。</small></p>",
            esc(&host),
            esc(&who),
            enc(&sealed)
        ),
    )
}

/// `consent?request=`: the visitor said yes on the page before.
async fn consent(edge: &Arc<Edge>, host: &str, query: &str) -> Response<Body> {
    let snap = edge.store.snapshot();
    if let Err(r) = on_team_host(&snap, host) {
        return r;
    }
    let Some(ring) = keyring(edge).await else { return page(503, "Sign-in unavailable · 无法登录", TRY_LATER) };
    let now = unix_now();
    let Some(Waiting { mut grant, exp }) = param(query, "request").and_then(|r| ring.open::<Waiting>(ASKED, &r, now)) else {
        return refused("This sign-in link is not valid.");
    };
    if exp <= now {
        return refused("This sign-in took too long.");
    }
    if signing_into(&snap, &grant.app, &grant.host).is_none() {
        return refused("This sign-in is for a site that no longer asks for one.");
    }
    (grant.iat, grant.exp) = (now, now + GRANT_SECS);
    let about = Agreed::about(&grant);
    let mut resp = grant_to(&ring, &grant);
    if let Some(kept) = ring.seal(AGREED, &Agreed { who: about.clone(), exp: now + AGREED_SECS }) {
        set_cookie(&mut resp, &format!("{}={kept}; Path=/cdn-cgi/access/; Max-Age={AGREED_SECS}; Secure; HttpOnly; SameSite=Lax", Agreed::cookie(&about)));
    }
    resp
}

/// What came of trading a sign-in's code with the provider.
#[derive(Debug)]
enum Traded {
    /// The claims of whoever signed in.
    In(Value),
    /// The provider's discovery document could not be read.
    NoProvider,
    /// The token request failed (the code of [`crate::oauth::exchange_at`]).
    Refused(String),
    /// The provider answered, but who signed in could not be checked.
    Unchecked,
}

/// A trade this node started: under way, or what it came to.
struct Trade {
    rx: tokio::sync::watch::Receiver<Option<Arc<Traded>>>,
    started: u64,
    /// When it signed somebody in (a trade that failed is forgotten at once).
    done: Option<u64>,
}

/// The trades of this node, by sign-in and code (see [`traded`]).
static TRADES: LazyLock<Mutex<HashMap<[u8; 32], Trade>>> = LazyLock::new(Default::default);

/// What one callback is told apart from another by: the sign-in (the `s`
/// only the state and the flow cookie of one browser carry) and its code.
fn trade_key(s: &str, code: &str) -> [u8; 32] {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&(s.len() as u64).to_be_bytes());
    ctx.update(s.as_bytes());
    ctx.update(code.as_bytes());
    let mut key = [0u8; 32];
    key.copy_from_slice(ctx.finish().as_ref());
    key
}

/// Is this the refusal of a code the provider no longer takes (spent
/// already, expired, or never known), not of how this site asks?
fn code_gone(why: &str) -> bool {
    matches!(why, "token_exchange_rejected:invalid_grant" | "token_exchange_rejected:invalid_grant:expired" | "token_exchange_rejected:invalid_grant:used")
}

/// Trade the code of a sign-in for who signed in, once on this node however
/// often its callback is asked for.
///
/// A provider takes a code once. A browser may ask for the same callback
/// twice all the same: the visitor reloads a page that is slow to come, or
/// the browser sends the request again on a new connection. So the trade
/// runs apart from the request that started it (a visitor who goes away
/// does not stop it half way, the code spent and nobody signed in), a
/// callback for a trade under way waits for it, and one that comes within
/// [`TRADE_KEPT_SECS`] of a sign-in takes what the trade came to. The
/// caller has checked the state and the flow cookie: only the browser that
/// started the sign-in gets here, with the code the provider gave it.
async fn traded(edge: &Arc<Edge>, settings: &keys::Effective, flow: &Flow, s: &str, code: &str) -> Arc<Traded> {
    let key = trade_key(s, code);
    let now = unix_now();
    let mut rx = {
        let mut trades = TRADES.lock().unwrap();
        trades.retain(|_, t| match t.done {
            Some(at) => at + TRADE_KEPT_SECS > now,
            None => t.started + TRADE_LIMIT_SECS > now,
        });
        match trades.get(&key) {
            Some(t) => t.rx.clone(),
            None => {
                let (tx, rx) = tokio::sync::watch::channel(None);
                let kept = trades.len() < MAX_TRADES;
                if kept {
                    trades.insert(key, Trade { rx: rx.clone(), started: now, done: None });
                }
                let (edge, settings, flow, code) = (edge.clone(), settings.clone(), flow.clone(), code.to_string());
                tokio::spawn(async move {
                    let began = std::time::Instant::now();
                    let out = Arc::new(trade(&edge, &settings, &flow, &code, now).await);
                    let took = began.elapsed();
                    if took >= std::time::Duration::from_secs(2) {
                        tracing::warn!("access: trading a sign-in's code with the provider took {} ms", took.as_millis());
                    }
                    if kept {
                        let mut trades = TRADES.lock().unwrap();
                        match (&*out, trades.get_mut(&key)) {
                            (Traded::In(_), Some(t)) => t.done = Some(unix_now()),
                            // a failure is not kept: asked again, the provider is asked again
                            _ => {
                                trades.remove(&key);
                            }
                        }
                    }
                    let _ = tx.send(Some(out));
                });
                rx
            }
        }
    };
    let out = match rx.wait_for(Option::is_some).await {
        Ok(out) => out.clone(),
        Err(_) => None,
    };
    out.unwrap_or_else(|| {
        // (the trade's task ended without an answer: it is not waited for again)
        TRADES.lock().unwrap().remove(&key);
        Arc::new(Traded::Refused("token_exchange_failed:worker".into()))
    })
}

/// One trade: the provider's token endpoint asked, the ID token checked
/// (or `/userinfo` asked).
async fn trade(edge: &Arc<Edge>, settings: &keys::Effective, flow: &Flow, code: &str, now: u64) -> Traded {
    let disc = match oidc::discovery(edge, &settings.issuer).await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("access: the identity provider's discovery document: {e}");
            return Traded::NoProvider;
        }
    };
    let redirect_uri = settings.redirect_uri();
    let x = crate::oauth::Exchange {
        issuer: &settings.issuer,
        client_id: &settings.client_id,
        client_secret: &settings.client_secret,
        code,
        redirect_uri: &redirect_uri,
        code_verifier: &flow.v,
    };
    let tokens = match crate::oauth::exchange_at(edge, &disc.token_endpoint, &x, &CODE_RETRIES_MS).await {
        Ok(t) => t,
        Err(why) => {
            tracing::warn!("access: the code exchange failed: {why}");
            return Traded::Refused(why);
        }
    };
    match who_signed_in(edge, &disc, settings, &flow.n, &tokens, now).await {
        Ok(claims) => Traded::In(claims),
        Err(e) => {
            tracing::warn!("access: the sign-in's identity was refused: {e}");
            Traded::Unchecked
        }
    }
}

/// What a visitor is told of a failed code exchange (`code`, see
/// [`crate::oauth::exchange_at`]): only its kind, never a code, token,
/// secret, node or what the provider wrote.
fn refusal_kind(code: &str) -> &'static str {
    let mut parts = code.split(':');
    match (parts.next().unwrap_or(""), parts.next().unwrap_or(""), parts.next().unwrap_or("")) {
        ("token_exchange_rejected", _, "expired") => "The sign-in code was not valid or had expired. · 授权码无效或已过期。",
        ("token_exchange_rejected", _, "used") => "The sign-in code had been used already. · 授权码已被使用。",
        ("token_exchange_rejected", "invalid_client", _) | ("token_exchange_rejected", _, "client") => {
            "The identity provider does not accept this site's client ID or secret. · 身份提供方不认可此站点的客户端 ID 或密钥。"
        }
        ("token_exchange_rejected", _, "redirect_uri") => "The callback address did not match. · 回调地址不一致。",
        ("token_exchange_rejected", _, "pkce") => "The sign-in check (PKCE) failed. · 登录校验（PKCE）未通过。",
        ("token_exchange_rejected", _, "user") => "The account was not found at the identity provider. · 身份提供方找不到该账号。",
        ("token_exchange_rejected", _, _) => "The identity provider refused the sign-in code. · 身份提供方拒绝了授权码。",
        ("token_exchange_failed", "timeout", _) => "The identity provider did not answer in time. · 身份提供方响应超时。",
        ("token_exchange_failed", "worker", _) => "The identity provider failed on this server. · 身份提供方在此服务器上出错。",
        ("token_exchange_failed", _, _) => "The identity provider could not be reached. · 无法连接身份提供方。",
        _ => "The identity provider's answer could not be read. · 无法读取身份提供方的答复。",
    }
}

/// The claims of whoever signed in: the ID token's, checked against the
/// issuer's keys, or (without one) what `/userinfo` says for the access
/// token; `/userinfo` fills in an e-mail address the ID token left out.
async fn who_signed_in(edge: &Arc<Edge>, disc: &oidc::Discovery, s: &keys::Effective, nonce: &str, tokens: &Value, now: u64) -> Result<Value, String> {
    let access_token = tokens["access_token"].as_str().filter(|t| !t.is_empty());
    let mut claims = match tokens["id_token"].as_str() {
        Some(id_token) => {
            let x = oidc::Expect { issuer: &s.issuer, client_id: &s.client_id, nonce, now };
            oidc::verify_id_token(edge, disc, id_token, &x).await?
        }
        None => {
            let token = access_token.ok_or("the token answer has neither an ID token nor an access token")?;
            return oidc::userinfo(edge, disc, token).await;
        }
    };
    let unchecked = claims["email"].as_str().is_none_or(str::is_empty) || !crate::oauth::email_verified(&claims);
    if unchecked && disc.userinfo_endpoint.is_some() {
        if let Some(token) = access_token {
            match oidc::userinfo(edge, disc, token).await {
                Ok(info) if info["sub"] == claims["sub"] => {
                    if let (Some(o), Some(extra)) = (claims.as_object_mut(), info.as_object()) {
                        for (k, v) in extra.iter().filter(|(k, _)| k.as_str() != "email_verified") {
                            o.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                        // whether the address is verified holds only for the
                        // address it was said of
                        if o.get("email") == extra.get("email") {
                            if let Some(v) = extra.get("email_verified") {
                                o.insert("email_verified".into(), v.clone());
                            }
                        }
                    }
                }
                Ok(_) => return Err("userinfo names another subject than the ID token".into()),
                Err(e) => tracing::debug!("access: userinfo: {e}"),
            }
        }
    }
    Ok(claims)
}

/// The groups a cookie keeps: those the applications' rules name first,
/// then others while they fit.
fn cookie_groups(all: &[String], apps: &[&AccessApp]) -> Vec<String> {
    let named: Vec<&str> = apps.iter().flat_map(|a| a.named_groups()).collect();
    let mut kept: Vec<String> = all.iter().filter(|g| named.contains(&g.as_str())).cloned().collect();
    let mut size: usize = kept.iter().map(|g| g.len() + 3).sum();
    for g in all.iter().filter(|g| !named.contains(&g.as_str())) {
        if size + g.len() + 3 > GROUPS_BUDGET {
            break;
        }
        size += g.len() + 3;
        kept.push(g.clone());
    }
    kept
}

/// `authorized?grant=`: the session cookie on the application's host.
async fn authorized(edge: &Arc<Edge>, host: &str, query: &str, headers: &HeaderMap, from: From<'_>) -> Response<Body> {
    let Some(ring) = keyring(edge).await else { return page(503, "Sign-in unavailable · 无法登录", TRY_LATER) };
    let snap = edge.store.snapshot();
    let now = unix_now();
    let Some(grant) = param(query, "grant").and_then(|g| ring.open::<Grant>(GRANT, &g, now)) else {
        return refused("This sign-in is not valid.");
    };
    if grant.host != host {
        return refused("This sign-in is for another site.");
    }
    if grant.exp <= now || grant.iat + GRANT_SECS < now || grant.iat > now + 5 {
        return refused("This sign-in has expired.");
    }
    if !local_path(&grant.ret) {
        return refused("This sign-in names a page on another site.");
    }
    let Some(app) = signing_into(&snap, &grant.app, host) else { return refused("This sign-in is for a site that no longer asks for one.") };
    if !app.admits(&grant.id) {
        return not_admitted(true, &grant.id, "/cdn-cgi/access/logout");
    }
    let held = Held::new(&grant.id, grant.sign.as_ref(), grant.iat, &app.meta.id, from);
    match held.ruled(&snap, now) {
        Ruled::In => {}
        Ruled::Over => return refused("This sign-in was ended: sign in again."),
        Ruled::No(d) => {
            edge.access_log.lock().unwrap().add(held.note("refused", Some(&d), headers));
            return ruled_out(true, &d, Some(&grant.ret).filter(|_| d.worth_asking()).map(String::as_str));
        }
    }
    if !first_use(&grant.jti, grant.exp, now) {
        // Asked for again (a reload while the page was slow to come): the
        // first answer set the session, so the page the grant was for lets
        // the visitor in. Nothing is given here: whoever holds no session
        // is asked to sign in there.
        return redirect(&grant.ret);
    }
    let Some(settings) = &snap.access_settings else { return page(503, "Sign-in unavailable · 无法登录", "<p>Sign-in is not set up. · 登录尚未配置。</p>") };
    // the sessions this host's cookie holds for other applications of the same visitor stay, where
    // they stand on the same sign-in (the cookie names one, and with it they all end)
    let same_sign_in = |s: &Session| {
        let sid = |s: Option<&Sign>| s.map(|s| s.sid.clone()).unwrap_or_default();
        let over = Held::new(&s.identity, s.fucf.as_ref(), s.iat, "", From { ip: None, country: "" }).sign_in_over(&snap, now);
        !over && sid(s.fucf.as_ref()) == sid(grant.sign.as_ref())
    };
    let mut apps: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(old) = cookies(headers, COOKIE).find_map(|t| keys::read_session(&ring, t, host, now)).filter(|s| s.identity.sub == grant.id.sub && same_sign_in(s)) {
        for a in &old.aud {
            let end = old.ends(a);
            if *a != app.meta.id && end > now && signing_into(&snap, a, host).is_some() {
                apps.insert(a.clone(), end);
            }
        }
    }
    while apps.len() >= MAX_APPS_PER_COOKIE {
        let Some(first) = apps.iter().min_by_key(|(_, e)| **e).map(|(k, _)| k.clone()) else { break };
        apps.remove(&first);
    }
    // (not beyond the session of the auth service it stands on)
    let until = grant.sign.as_ref().map_or(0, |s| s.until);
    let last = if until > 0 { until } else { u64::MAX };
    let end = (now + app.session_secs()).min(last);
    apps.insert(app.meta.id.clone(), end);
    apps.values_mut().for_each(|e| *e = (*e).min(last));
    let exp = apps.values().copied().max().unwrap_or(end);
    let session = Session {
        iss: format!("https://{}", settings.team_host),
        aud: apps.keys().cloned().collect(),
        identity: grant.id.clone(),
        app: if snap.access_rules.is_some() { String::new() } else { app.meta.id.clone() },
        apps,
        host: host.to_string(),
        iat: now,
        exp,
        typ: SESSION_TYP.into(),
        fucf: grant.sign.clone(),
    };
    let Some(token) = serde_json::to_value(&session).ok().and_then(|claims| ring.sign_jws(&claims)) else {
        return page(503, "Sign-in unavailable · 无法登录", TRY_LATER);
    };
    if snap.access_rules.is_some() {
        edge.access_log.lock().unwrap().add(held.note("in", None, headers));
    }
    let mut resp = redirect(&grant.ret);
    set_cookie(&mut resp, &session_cookie(&token, exp - now));
    resp
}

/// `logout`: the cookie goes; a link to sign out at the provider too.
fn logout(edge: &Edge) -> Response<Body> {
    let snap = edge.store.snapshot();
    let provider = snap.access_settings.as_ref().and_then(|s| {
        let d = oidc::cached_discovery(&s.issuer)?;
        let end = d.end_session_endpoint.clone()?;
        let sep = if end.contains('?') { '&' } else { '?' };
        Some(format!("{end}{sep}client_id={}", enc(&s.client_id)))
    });
    // our own auth service: signing out there ends every site that was opened with it
    let ours = snap.access_settings.as_ref().map(|s| s.issuer.trim_end_matches('/')).filter(|i| snap.auth_issuer.as_deref() == Some(i));
    let more = match provider {
        None if ours.is_some() => format!("<p>Other sites stay signed in; signing out at the sign-in service ends them all. · 其他站点还登录着，在登录服务里退出会全部退出。</p><p><a href=\"{}/account\">Go to the sign-in service · 去登录服务</a></p>", esc(ours.unwrap_or_default())),
        Some(url) => format!("<p><a href=\"{}\">Also sign out at the identity provider · 同时退出身份提供方</a></p>", esc(&url)),
        None => String::new(),
    };
    let mut resp = page(200, "Signed out · 已退出登录", &format!("<p>You are signed out of this site. · 你已退出此站点。</p>{more}"));
    set_cookie(&mut resp, &format!("{COOKIE}=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"));
    resp
}

/// `get-identity`: who the visitor is signed in as on this host.
fn identity(edge: &Edge, host: &str, headers: &HeaderMap) -> Response<Body> {
    let snap = edge.store.snapshot();
    let now = unix_now();
    let session = cookies(headers, COOKIE).find_map(|t| keys::read_session(&snap.access_keys, t, host, now));
    let Some(s) = session else {
        return json_answer(401, &json!({ "success": false, "error": "access_required", "message": "not signed in on this site" }));
    };
    // (an account's own site hears what its origin does)
    let who = zone_owner(&snap, host).map_or_else(|| s.identity.clone(), |owner| for_an_account(&owner, &s.identity));
    let apps: Vec<&String> = s.aud.iter().filter(|a| s.ends(a) > now).collect();
    let mut v = json!({
        "sub": who.sub,
        "email": who.email,
        "name": who.name,
        "groups": who.groups,
        "apps": apps,
        "iss": s.iss,
        "iat": s.iat,
        "exp": s.exp,
    });
    if who.name.is_empty() {
        v.as_object_mut().map(|o| o.remove("name"));
    }
    json_answer(200, &v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refused_exchange_is_told_by_its_kind_only() {
        let cases = [
            ("token_exchange_rejected:invalid_grant:expired", "授权码无效或已过期"),
            ("token_exchange_rejected:invalid_grant:used", "授权码已被使用"),
            ("token_exchange_rejected:invalid_client", "客户端 ID 或密钥"),
            ("token_exchange_rejected:invalid_grant:client", "客户端 ID 或密钥"),
            ("token_exchange_rejected:invalid_grant:redirect_uri", "回调地址不一致"),
            ("token_exchange_rejected:invalid_grant:pkce", "PKCE"),
            ("token_exchange_rejected:invalid_grant:user", "找不到该账号"),
            ("token_exchange_rejected:http_500", "拒绝了授权码"),
            ("token_exchange_failed:timeout", "响应超时"),
            ("token_exchange_failed:worker", "此服务器上出错"),
            ("token_exchange_failed:connect", "无法连接"),
            ("invalid_token_response", "无法读取"),
        ];
        for (code, says) in cases {
            let told = refusal_kind(code);
            assert!(told.contains(says), "{code}: {told}");
            // nothing of the code itself, nor anything that looks like an error word
            assert!(!told.contains("token_exchange") && !told.contains("invalid_") && !told.contains(':'), "{code}: {told}");
        }
    }

    #[test]
    fn only_paths_of_the_same_host_are_returned_to() {
        for good in ["/", "/admin", "/a/b?x=1&y=%2F%2Fevil.example", "/x#frag"] {
            assert!(local_path(good), "{good}");
        }
        for bad in [
            "",
            "//evil.example/",
            "/\\evil.example",
            "\\\\evil.example",
            "https://evil.example/",
            "http:/evil.example",
            "evil.example",
            "/a\\b",
            "/\t/evil.example",
            "/a b",
            "/a\r\nSet-Cookie: x=1",
            &format!("/{}", "a".repeat(MAX_RETURN)),
        ] {
            assert!(!local_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_origin_never_sees_the_visitors_own_access_headers_or_cookies() {
        let mut h = HeaderMap::new();
        h.insert("cf-access-authenticated-user-email", HeaderValue::from_static("root@example.com"));
        h.insert("cf-access-jwt-assertion", HeaderValue::from_static("forged"));
        h.insert("cf-access-client-id", HeaderValue::from_static("x"));
        h.append(header::COOKIE, HeaderValue::from_static("a=1; fucf_access=tok; b=2"));
        h.append(header::COOKIE, HeaderValue::from_static("fucf_access_flow_abc=f"));
        h.insert("x-other", HeaderValue::from_static("kept"));
        to_origin(&mut h, None);
        assert!(h.keys().all(|k| !k.as_str().starts_with("cf-access-")));
        assert_eq!(h.get_all(header::COOKIE).iter().map(|v| v.to_str().unwrap()).collect::<Vec<_>>(), vec!["a=1; b=2"]);
        assert_eq!(h.get("x-other").unwrap(), "kept");

        let mut h = HeaderMap::new();
        h.insert("cf-access-authenticated-user-email", HeaderValue::from_static("root@example.com"));
        h.insert(header::COOKIE, HeaderValue::from_static("fucf_access=tok"));
        let alice = Identity { sub: "u".into(), email: "alice@example.com".into(), ..Default::default() };
        to_origin(&mut h, Some(&Signed { email: alice.email.clone(), token: "jws".into(), session: "cookie".into(), held: Held::new(&alice, None, 1, "a", From::default()) }));
        assert_eq!(h.get("cf-access-authenticated-user-email").unwrap(), "alice@example.com");
        assert_eq!(h.get("cf-access-jwt-assertion").unwrap(), "jws");
        assert!(h.get(header::COOKIE).is_none(), "nothing but our cookie: no Cookie header at all");
    }

    #[test]
    fn page_loads_are_told_from_api_calls() {
        let h = |pairs: &[(&'static str, &'static str)]| {
            let mut m = HeaderMap::new();
            for (k, v) in pairs {
                m.insert(*k, HeaderValue::from_static(v));
            }
            m
        };
        assert!(is_navigation(&Method::GET, &h(&[("accept", "text/html,application/xhtml+xml")])));
        assert!(is_navigation(&Method::HEAD, &h(&[("sec-fetch-mode", "navigate")])));
        assert!(!is_navigation(&Method::GET, &h(&[("accept", "application/json")])));
        assert!(!is_navigation(&Method::GET, &h(&[])));
        assert!(!is_navigation(&Method::POST, &h(&[("accept", "text/html")])));
        assert!(!is_navigation(&Method::GET, &h(&[("accept", "text/html"), ("upgrade", "websocket")])));
    }

    #[test]
    fn query_parameters_and_cookies_are_read_exactly() {
        assert_eq!(param("a=1&grant=x%2By&b", "grant").as_deref(), Some("x+y"));
        assert_eq!(param("agrant=1", "grant"), None);
        let mut h = HeaderMap::new();
        h.append(header::COOKIE, HeaderValue::from_static("xfucf_access=no; fucf_access=one"));
        h.append(header::COOKIE, HeaderValue::from_static("fucf_access = two"));
        assert_eq!(cookies(&h, COOKIE).collect::<Vec<_>>(), vec!["one", "two"]);
        // cookies of the site's that are not ASCII hide none of ours, and one of ours never is
        let mut h = HeaderMap::new();
        h.insert(header::COOKIE, HeaderValue::from_bytes(b"name=\xe5\xbc\xa0; fucf_access=one; old=\xd5\xc5; fucf_access=\xe5\xbc\xa0; fucf_access=two").unwrap());
        assert_eq!(cookies(&h, COOKIE).collect::<Vec<_>>(), vec!["one", "two"]);
    }

    #[test]
    fn a_cookie_keeps_the_groups_its_rules_name_first() {
        let mut a: AccessApp = serde_json::from_value(json!({ "id": "a", "name": "a", "domain": "app.example.com", "include": { "groups": ["needed"] } })).unwrap();
        a.unknown.clear();
        let all: Vec<String> = (0..500).map(|i| format!("group-{i:03}")).chain(["needed".to_string()]).collect();
        let kept = cookie_groups(&all, &[&a]);
        assert_eq!(kept[0], "needed");
        assert!(kept.iter().map(|g| g.len() + 3).sum::<usize>() <= GROUPS_BUDGET + 20);
    }
}
