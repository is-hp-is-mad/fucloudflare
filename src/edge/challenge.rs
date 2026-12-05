//! The edge's own human check, in the manner of Cloudflare's challenge
//! platform: a page that proves work, looks at the browser, and (for a
//! managed challenge, or when the browser looks doubtful) asks for one click.
//!
//! 1. The page carries a signed ticket: zone, visitor address, a digest of
//!    the User-Agent, when it was issued, the work to do, whether a click is
//!    required. It is signed with the fleet's secret (any node checks it,
//!    nothing is stored).
//! 2. In the browser, a script finds `n` such that
//!    `sha256(ticket ":" n)` starts with `bits` zero bits, and collects what
//!    automation tends to give away: `navigator.webdriver`, the globals that
//!    Selenium, Playwright, Puppeteer, PhantomJS and others leave, a debugger
//!    protocol client asking for the stack of what is logged, patched native
//!    functions, empty plugin and language lists, a window without an outer
//!    frame, software WebGL, notification permissions that contradict each
//!    other, a User-Agent that differs from the one sent. For a click: was it
//!    a real (trusted) event, how soon after the box appeared, did a mouse
//!    move before it.
//! 3. `POST /cdn-cgi/challenge-platform/verify` checks the ticket and the
//!    work, adds the request headers' story (client hints a Chromium browser
//!    sends, `Accept-Language`) and scores it all. A clean browser passes at
//!    once; a doubtful one is asked to click; an automated one fails. What
//!    real browsers show too (a virtual machine without a GPU, a remote
//!    desktop, privacy settings, DevTools open) only ever asks for a click:
//!    failing takes a sign of a driven or disguised browser. Passing sets the
//!    clearance cookie (HttpOnly, for this zone and address).

use super::waf::{Waf, CLEARANCE_COOKIE};
use super::{bi, escape, full, Body, EdgeError, Lang, LANG_SCRIPT, PAGE_CSS, PAGE_MARK};
use base64::Engine;
use http_body_util::BodyExt;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::{json, Value};
use std::net::IpAddr;

/// Where a page that is told to pass the check (a link in the JSON answer,
/// see [`for_script`]) can send the visitor: the check on its own, then back
/// to `?to=` (a path on the same site).
pub const PAGE_PATH: &str = "/cdn-cgi/challenge-platform/page";

/// A path on this site to send the visitor back to: one slash and no more
/// (`//host` and `/\host` are other sites to a browser), nothing a header
/// or a page could be split with.
pub fn same_site_path(to: &str) -> Option<&str> {
    let ok = to.starts_with('/')
        && !to.starts_with("//")
        && !to.starts_with("/\\")
        && to.len() <= 2048
        && !to.chars().any(|c| c.is_control() || c == '\\');
    ok.then_some(to)
}

/// The value of `name` in a query, percent-decoded.
pub fn query_value(query: Option<&str>, name: &str) -> Option<String> {
    let raw = query?.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))?;
    let raw = raw.replace('+', " ");
    percent_encoding::percent_decode_str(&raw).decode_utf8().ok().map(|v| v.into_owned())
}

/// The link to the check on its own page, coming back to `back`.
pub fn page_link(back: &str, click: bool) -> String {
    let back = same_site_path(back).unwrap_or("/");
    let to = percent_encoding::utf8_percent_encode(back, percent_encoding::NON_ALPHANUMERIC);
    format!("{PAGE_PATH}?to={to}{}", if click { "&c=1" } else { "" })
}

/// Where the page sends its answer.
pub const VERIFY_PATH: &str = "/cdn-cgi/challenge-platform/verify";
/// How long a ticket may be answered.
const TICKET_SECS: u64 = 600;

/// The zone's security level (Cloudflare's names): who is challenged at all
/// (by the threat score of their address, see super::reputation), how much
/// work the browser does, and how much doubt it may leave before it has to
/// click or fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Off,
    Low,
    Medium,
    High,
    UnderAttack,
}

impl Level {
    pub fn of(setting: &str) -> Level {
        match setting {
            "off" | "essentially_off" => Level::Off,
            "low" => Level::Low,
            "high" => Level::High,
            "under_attack" => Level::UnderAttack,
            _ => Level::Medium,
        }
    }

    /// One letter for the level, as tickets carry it.
    pub(super) fn code(self) -> char {
        match self {
            Level::Off => 'o',
            Level::Low => 'l',
            Level::Medium => 'm',
            Level::High => 'h',
            Level::UnderAttack => 'u',
        }
    }

    pub(super) fn from_code(c: &str) -> Option<Level> {
        Some(match c {
            "o" => Level::Off,
            "l" => Level::Low,
            "m" => Level::Medium,
            "h" => Level::High,
            "u" => Level::UnderAttack,
            _ => return None,
        })
    }

    /// Work for a browser: the page hashes about a million times a second on
    /// a desktop and a few hundred thousand on a phone (the ticket's own
    /// blocks are hashed once), so 2^19 is half a second to two seconds.
    pub fn bits(self) -> u8 {
        match self {
            Level::Off | Level::Low => 18,
            Level::Medium => 19,
            Level::High => 20,
            Level::UnderAttack => 21,
        }
    }

    /// Steps of the browser probe (see super::probe).
    pub fn probe_steps(self) -> usize {
        match self {
            Level::Off | Level::Low => 6,
            Level::Medium => 8,
            Level::High => 10,
            Level::UnderAttack => 12,
        }
    }

    /// One level stricter (for an address that keeps failing).
    pub fn up(self) -> Level {
        match self {
            Level::Off | Level::Low => Level::Medium,
            Level::Medium => Level::High,
            Level::High | Level::UnderAttack => Level::UnderAttack,
        }
    }

    /// Doubt at or above which a browser is taken for automation.
    fn fail_score(self) -> u32 {
        match self {
            Level::Off | Level::Low => 7,
            Level::Medium => 5,
            Level::High => 4,
            Level::UnderAttack => 3,
        }
    }

    /// Doubt above which a click is asked for.
    fn click_above(self) -> u32 {
        match self {
            Level::Off | Level::Low => 2,
            _ => 0,
        }
    }

    /// Is a visitor with this threat score challenged, and must they click?
    /// (`None`: let through.)
    pub fn challenge(self, threat: i64) -> Option<bool> {
        match self {
            Level::Off => None,
            Level::Low => (threat >= 80).then_some(false),
            Level::Medium => (threat >= 50).then_some(threat >= 80),
            Level::High => (threat >= 25).then_some(threat >= 50),
            Level::UnderAttack => Some(threat >= 50),
        }
    }
}
/// The answer is small; anything larger is not ours.
const MAX_ANSWER: usize = 32 * 1024;

/// The challenge page's script: what the page and the injected script share, then the page's own part.
const SCRIPT: &str = concat!(include_str!("challenge-core.js"), include_str!("challenge-page.js"));
/// What is put into a site's pages (`/cdn-cgi/challenge-platform/fcf.js`).
const INJECTED: &str = concat!(include_str!("challenge-core.js"), include_str!("challenge-inject.js"));

/// `/cdn-cgi/challenge-platform/fcf.js`.
pub fn injected_script() -> Response<Body> {
    let mut resp = Response::new(full(INJECTED));
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=600"));
    h.insert("x-content-type-options", HeaderValue::from_static("nosniff"));
    resp
}

/// `/cdn-cgi/challenge-platform/ticket`: a ticket for passing quietly (no click asked).
pub fn ticket_answer(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, level: Level) -> Response<Body> {
    answer(StatusCode::OK, config(waf, zone_id, ip, ua, false, level, None))
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// What a ticket keeps of the User-Agent it was issued to.
pub(super) fn ua_digest(ua: &str) -> String {
    crate::release::sha256_hex(ua.as_bytes())[..16].to_string()
}

/// What the page is asked to do, signed.
#[derive(Debug, Clone, PartialEq)]
pub struct Ticket {
    pub zone: String,
    pub ip: IpAddr,
    pub ua: String,
    pub issued: u64,
    pub bits: u8,
    pub click: bool,
    pub nonce: String,
    pub level: Level,
}

impl Ticket {
    #[cfg(test)]
    pub fn new(zone: &str, ip: IpAddr, ua: &str, click: bool) -> Ticket {
        Ticket::at(zone, ip, ua, click, Level::Medium)
    }

    #[cfg(test)]
    pub fn at(zone: &str, ip: IpAddr, ua: &str, click: bool, level: Level) -> Ticket {
        Ticket::once(zone, ip, ua, click, level, None)
    }

    /// A ticket that also answers for a rule that challenges every time
    /// (`once`: the rule's id, see [`once_cookie`]).
    pub fn once(zone: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> Ticket {
        let nonce = format!("{}{}", probe_nonce(), once.filter(|r| rule_id_ok(r)).map(|r| format!("-o{r}")).unwrap_or_default());
        Ticket { zone: zone.to_string(), ip, ua: ua_digest(ua), issued: now(), bits: level.bits(), click, nonce, level }
    }

    /// Does the page have to answer the browser probe? Tickets made by
    /// nodes from before the probe do not ask for it (their nonce is hex);
    /// the format is otherwise the same, so those nodes take these tickets.
    pub fn probing(&self) -> bool {
        self.nonce.starts_with('p')
    }

    /// The rule that challenges every time this ticket also answers for.
    pub fn once_rule(&self) -> Option<&str> {
        self.nonce.split_once("-o").map(|(_, r)| r).filter(|r| rule_id_ok(r))
    }

    fn payload(&self) -> String {
        format!("2|{}|{}|{}|{}|{}|{}|{}|{}", self.zone, self.ip, self.ua, self.issued, self.bits, self.click as u8, self.nonce, self.level.code())
    }

    pub fn seal(&self, waf: &Waf) -> String {
        let payload = self.payload();
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(payload.as_bytes());
        format!("{b64}.{}", waf.mac(&format!("challenge|{payload}")))
    }

    pub fn open(waf: &Waf, sealed: &str) -> Option<Ticket> {
        let (b64, mac) = sealed.split_once('.')?;
        let payload = String::from_utf8(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(b64).ok()?).ok()?;
        if !waf.mac_ok(&format!("challenge|{payload}"), mac) {
            return None;
        }
        let f: Vec<&str> = payload.split('|').collect();
        let level = match (f.len(), f.first().copied()) {
            (8, Some("1")) => Level::Medium,
            (9, Some("2")) => Level::from_code(f[8])?,
            _ => return None,
        };
        Some(Ticket {
            zone: f[1].to_string(),
            ip: f[2].parse().ok()?,
            ua: f[3].to_string(),
            issued: f[4].parse().ok()?,
            bits: f[5].parse().ok()?,
            click: f[6] == "1",
            nonce: f[7].to_string(),
            level,
        })
    }
}

/// Does `n` do the work the ticket asks for?
pub fn work_done(sealed: &str, n: u64, bits: u8) -> bool {
    let digest = ring::digest::digest(&ring::digest::SHA256, format!("{sealed}:{n}").as_bytes());
    let mut zeros = 0u32;
    for b in digest.as_ref() {
        zeros += b.leading_zeros();
        if *b != 0 {
            break;
        }
    }
    zeros >= bits as u32
}

/// A nonce that marks a ticket as asking for the probe: `p` and 11 hex digits.
pub(super) fn probe_nonce() -> String {
    format!("p{}", &uuid::Uuid::new_v4().simple().to_string()[..11])
}

/// A rule id as it may go into a nonce (no `|`, nothing long).
fn rule_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// The probe of a ticket (by its nonce and level), made from a MAC only the
/// fleet can compute: one list per key this node checks with, its own first.
pub(super) fn probes(waf: &Waf, nonce: &str, level: Level) -> Vec<Vec<super::probe::Op>> {
    waf.macs(&format!("fcf-probe|{nonce}")).iter().map(|mac| super::probe::ops(mac.as_bytes(), level.probe_steps())).collect()
}

/// Is `answer` the right one to the probe of a ticket? Logged when not.
pub(super) fn probe_passed(waf: &Waf, nonce: &str, level: Level, answer: &Value, ray: &str) -> bool {
    let tries = probes(waf, nonce, level);
    let mut first = None;
    for ops in &tries {
        match super::probe::check(ops, answer) {
            Ok(()) => return true,
            Err(e) => {
                first.get_or_insert(e);
            }
        }
    }
    match first.flatten() {
        Some(i) => tracing::info!(%ray, step = i, expected = ?tries.first().map(|o| o[i].value()), got = %answer[i], "browser probe answered wrong"),
        None => tracing::info!(%ray, "browser probe not answered"),
    }
    false
}

// ---- addresses that keep failing ----

/// Failures remembered per address (and IPv6 /64), for this long.
const STRIKE_SECS: u64 = 600;
/// Addresses remembered at most; the oldest entries go first when full.
const STRIKE_CAP: usize = 50_000;

fn strike_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => {
            let mut o = v6.octets();
            o[8..].fill(0);
            IpAddr::from(o)
        }
        v4 => v4,
    }
}

/// Failed answers from the address in the last [`STRIKE_SECS`] (on this node).
pub fn strikes(waf: &Waf, ip: IpAddr) -> u32 {
    let t = waf.strikes.lock().unwrap();
    t.get(&strike_key(ip)).filter(|(_, at)| now().saturating_sub(*at) < STRIKE_SECS).map_or(0, |(n, _)| *n)
}

/// Count a failed answer.
pub fn strike(waf: &Waf, ip: IpAddr) {
    let mut t = waf.strikes.lock().unwrap();
    let now = now();
    if t.len() >= STRIKE_CAP {
        t.retain(|_, (_, at)| now.saturating_sub(*at) < STRIKE_SECS);
        if t.len() >= STRIKE_CAP {
            let oldest = t.iter().min_by_key(|(_, (_, at))| *at).map(|(k, _)| *k);
            if let Some(k) = oldest {
                t.remove(&k);
            }
        }
    }
    let e = t.entry(strike_key(ip)).or_insert((0, now));
    if now.saturating_sub(e.1) >= STRIKE_SECS {
        e.0 = 0;
    }
    e.0 += 1;
    e.1 = now;
}

/// A pass forgives the address.
pub fn forgive(waf: &Waf, ip: IpAddr) {
    waf.strikes.lock().unwrap().remove(&strike_key(ip));
}

/// The check an address gets after `strikes` failures: from two on it has
/// to click, from four on the level is one stricter, from eight two.
pub fn escalate(level: Level, click: bool, strikes: u32) -> (Level, bool) {
    let level = match strikes {
        0..=3 => level,
        4..=7 => level.up(),
        _ => level.up().up(),
    };
    (level, click || strikes >= 2)
}

/// What the page (or the script injected into a site's pages) is told: the
/// sealed ticket, the work, whether to ask for a click, where to answer, and
/// the steps of the browser probe. An address that keeps failing is asked
/// for more (see [`escalate`]).
pub fn config(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, level: Level, once: Option<&str>) -> Value {
    let (level, click) = escalate(level, click, strikes(waf, ip));
    let ticket = Ticket::once(zone_id, ip, ua, click, level, once);
    let probe = probes(waf, &ticket.nonce, level).swap_remove(0);
    json!({ "t": ticket.seal(waf), "b": ticket.bits, "c": click, "v": VERIFY_PATH, "p": super::probe::json(&probe) })
}

/// The answer to a request that is not a page load (fetch, XHR, an API
/// client): JSON instead of a page, with `fcf-mitigated: challenge` and what
/// the injected script needs to settle it without leaving the page. `back`
/// is the refused request's path and query: `page` in the answer is the
/// check on its own page, coming back there, for a page without the fcf
/// script (see docs/challenge.md).
#[allow(clippy::too_many_arguments)]
pub fn for_script(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, level: Level, ray: &str, once: Option<&str>, back: &str) -> Response<Body> {
    let body = json!({
        "success": false,
        "errors": [{ "code": 1020, "message": "a human check is needed: load the page in a browser, or pass the challenge" }],
        "challenge": config(waf, zone_id, ip, ua, click, level, once),
        "page": page_link(back, click),
        "ray": ray,
    });
    let mut resp = answer(StatusCode::FORBIDDEN, body);
    resp.headers_mut().insert("fcf-mitigated", HeaderValue::from_static("challenge"));
    resp.headers_mut().insert("fcf-challenge", HeaderValue::from_static(VERIFY_PATH));
    resp
}

/// Is this request a page load (rather than fetch / XHR / an API client)?
pub fn is_navigation(headers: &HeaderMap) -> bool {
    let h = |n: &str| headers.get(n).and_then(|v| v.to_str().ok()).unwrap_or_default();
    if !h("x-requested-with").is_empty() {
        return false;
    }
    match h("sec-fetch-mode") {
        // older browsers and plain clients: by what they accept
        "" => h("accept").is_empty() || h("accept").contains("text/html"),
        mode => mode == "navigate",
    }
}

/// The challenge page for a visitor of `zone_id`.
#[cfg(test)]
pub fn page(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, ray: &str, lang: Lang, colo: &str) -> Response<Body> {
    page_at(waf, zone_id, ip, ua, click, ray, lang, colo, Level::Medium, None, None)
}

/// The challenge page, at a security level. With `to`, it is the check on
/// its own ([`PAGE_PATH`]): once passed, the page goes there instead of
/// loading itself again.
#[allow(clippy::too_many_arguments)]
pub fn page_at(waf: &Waf, zone_id: &str, ip: IpAddr, ua: &str, click: bool, ray: &str, lang: Lang, colo: &str, level: Level, once: Option<&str>, to: Option<&str>) -> Response<Body> {
    let mut config = config(waf, zone_id, ip, ua, click, level, once);
    if let Some(to) = to.and_then(same_site_path) {
        config["r"] = json!(to);
    }
    // the page asks for what the ticket asks for (an address that keeps failing is asked to click)
    let click = config["c"] == true;
    // in a <script> element: nothing in it may close the element
    let config = config.to_string().replace('<', "\\u003c");
    let (html_lang, lang) = match lang {
        Lang::En => ("en", "en"),
        Lang::Zh => ("zh-CN", "zh"),
    };
    let heading = if click { bi("请确认你是真人", "Verify you are human") } else { bi("正在检查你的浏览器", "Checking your browser") };
    let lead = if click {
        bi("在继续访问之前，请点一下下面的方框。", "Click the box below to continue.")
    } else {
        bi("这通常只需要一两秒，完成后会自动继续。", "This usually takes a second or two, and continues by itself.")
    };
    let html = format!(
        "<!doctype html><html lang=\"{html_lang}\" data-lang=\"{lang}\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"robots\" content=\"noindex,nofollow\">\
         <title>{title}</title><style>{PAGE_CSS}{CSS}</style></head><body><main>\
         <button type=\"button\" id=\"lang\" class=\"lang\" aria-label=\"Language / 语言\"><span data-l=\"zh\">English</span><span data-l=\"en\">中文</span></button>\
         {PAGE_MARK}<h1>{heading}</h1><p>{lead}</p>\
         <div class=\"fc\" id=\"box\" data-state=\"working\">\
           <label class=\"fc-cb\"><input type=\"checkbox\" id=\"cb\" disabled><i aria-hidden=\"true\"></i>\
             <span class=\"fc-text\"><span class=\"s-working\">{working}</span><span class=\"s-ready\">{ready}</span>\
             <span class=\"s-verifying\">{verifying}</span><span class=\"s-done\">{done}</span><span class=\"s-fail\">{fail}</span></span></label>\
           <span class=\"fc-brand\">fucf<small>{privacy}</small></span>\
         </div>\
         <p class=\"fc-msg\"><code id=\"msg\"></code></p>\
         <div class=\"acts fc-retry\"><button type=\"button\" id=\"retry\">{again}</button></div>\
         <noscript><p>{noscript}</p></noscript>\
         <footer><span>Ray ID <code>{ray}</code></span><span>{node} <code>{colo}</code></span><span>fucf</span></footer>\
         </main><script type=\"application/json\" id=\"fc\">{config}</script><script>{SCRIPT}</script>{LANG_SCRIPT}</body></html>",
        title = if click { "请稍候… · Just a moment..." } else { "请稍候… · Just a moment..." },
        working = bi("正在验证…", "Verifying…"),
        ready = bi("确认您是真人", "Verify you are human"),
        verifying = bi("正在验证…", "Verifying…"),
        done = bi("成功！", "Success!"),
        fail = bi("验证失败", "Verification failed"),
        privacy = bi("人机验证", "human check"),
        again = bi("重试", "Try again"),
        noscript = bi("请启用 JavaScript 后继续。", "Enable JavaScript to continue."),
        node = bi("节点", "Node"),
        colo = escape(colo),
        ray = escape(ray),
    );
    let mut resp = Response::new(full(html));
    *resp.status_mut() = StatusCode::FORBIDDEN;
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("private, no-store, max-age=0"));
    h.insert(header::VARY, HeaderValue::from_static("Accept-Language"));
    // what Cloudflare sends with a challenge: clients that cannot run it can tell
    h.insert("fcf-mitigated", HeaderValue::from_static("challenge"));
    resp
}

const CSS: &str = "\
.fc{display:flex;align-items:center;justify-content:space-between;gap:12px;margin:1.75rem 0 .5rem;padding:14px 16px;min-height:66px;\
border:1px solid var(--line);border-radius:.75rem;background:var(--chip);max-width:22rem}\
.fc-cb{display:flex;align-items:center;gap:12px;cursor:pointer;font-size:15px;color:var(--fg)}\
.fc-cb input{position:absolute;opacity:0;width:1px;height:1px}\
.fc-cb i{position:relative;flex:none;width:26px;height:26px;border:2px solid var(--sub);border-radius:6px;background:var(--bg);transition:border-color .15s}\
.fc-cb:hover i{border-color:var(--clay)}\
.fc-cb input:focus-visible+i{outline:2px solid #c46849;outline-offset:2px}\
.fc[data-state=working] .fc-cb i,.fc[data-state=verifying] .fc-cb i{border:2.5px solid var(--line);border-top-color:var(--clay);border-radius:50%;animation:r .9s linear infinite}\
.fc[data-state=done] .fc-cb i{border-color:#2f7a52;background:#2f7a52}\
.fc[data-state=done] .fc-cb i::after{content:'';position:absolute;left:7px;top:2px;width:7px;height:13px;border:solid #fff;border-width:0 3px 3px 0;transform:rotate(45deg)}\
.fc[data-state=fail] .fc-cb i{border-color:#b5462a}\
.fc-text>span{display:none}\
.fc[data-state=working] .s-working,.fc[data-state=ready] .s-ready,.fc[data-state=verifying] .s-verifying,.fc[data-state=done] .s-done,.fc[data-state=fail] .s-fail{display:inline}\
.fc[data-state=working] .fc-cb,.fc[data-state=verifying] .fc-cb,.fc[data-state=done] .fc-cb{cursor:default}\
.fc-brand{display:flex;flex-direction:column;align-items:flex-end;font:600 13px/1.2 ui-monospace,'SF Mono',Consolas,monospace;color:var(--clay)}\
.fc-brand small{font:11px/1.3 inherit;font-family:inherit;color:var(--faint);font-weight:400}\
.fc-msg{min-height:1.5em;font-size:13px}.fc-msg code{font:12.5px ui-monospace,'SF Mono',Consolas,monospace;color:var(--faint)}\
.fc-retry{display:none}.fc[data-state=fail]~.fc-retry{display:flex}";

/// How a browser's answer is judged.
#[derive(Debug, PartialEq)]
pub enum Outcome {
    Pass,
    /// Doubtful: one click (a trusted, human-paced one) settles it.
    NeedClick,
    Fail(&'static str),
}

/// Judge what a browser sent (`answer`: the page's report) together with the
/// headers of its request. `clicked`: the report comes with a click.
/// Returns the outcome, the doubt score and what added to it.
#[cfg(test)]
pub fn assess(answer: &Value, headers: &HeaderMap, ssl: bool, clicked: bool) -> (Outcome, u32, Vec<&'static str>) {
    assess_at(answer, headers, ssl, clicked, Level::Medium, None)
}

/// The TLS fingerprint (JA4) of the connection a request came on, when this
/// node made it: none behind a front or without TLS. Over HTTP/3 there is
/// one (crate::edge::quic_hello), but browsers offer other ciphers over QUIC
/// than the families below know, so it is left out of these checks.
pub(super) fn ja4_of(ext: &hyper::http::Extensions) -> Option<String> {
    if ext.get::<super::front::ViaFront>().is_some() {
        return None;
    }
    ext.get::<super::TlsInfo>().map(|t| t.ja4.clone()).filter(|j| j.starts_with('t'))
}

/// The browser family a JA4's cipher hash belongs to (the cipher suites a
/// browser offers have stayed the same for years; extensions are shuffled,
/// so only this part is compared): `v8` for Chromium-based browsers, `sm`
/// for Firefox, `jsc` for Safari and everything on iOS.
pub(super) fn tls_family(ja4: &str) -> Option<&'static str> {
    match ja4.split('_').nth(1)? {
        "8daaf6152771" => Some("v8"),
        "5b57614c22b0" => Some("sm"),
        "a09f3c656075" => Some("jsc"),
        _ => None,
    }
}

/// The JavaScript engine a User-Agent claims: `v8`, `sm` (Firefox) or `jsc` (Safari, and everything on iOS).
pub(super) fn claimed_engine(ua: &str) -> Option<&'static str> {
    if ua.contains("iPhone") || ua.contains("iPad") || ua.contains("iPod") {
        return Some("jsc");
    }
    if ua.contains("Firefox/") {
        Some("sm")
    } else if ua.contains("Chrome/") || ua.contains("Chromium/") || ua.contains("Edg/") {
        Some("v8")
    } else if ua.contains("Safari/") && ua.contains("Version/") {
        Some("jsc")
    } else {
        None
    }
}

/// The platform `navigator.platform` should name for a User-Agent, as a test.
fn platform_fits(ua: &str, platform: &str) -> bool {
    let p = platform.to_ascii_lowercase();
    if ua.contains("Windows") {
        p.starts_with("win")
    } else if ua.contains("iPhone") || ua.contains("iPad") {
        p.starts_with("iphone") || p.starts_with("ipad") || p.starts_with("macintel")
    } else if ua.contains("Macintosh") {
        p.starts_with("mac")
    } else if ua.contains("Android") || ua.contains("Linux") || ua.contains("CrOS") {
        p.contains("linux") || p.contains("android") || p.starts_with("arm") || p.contains("cros")
    } else {
        true
    }
}

/// `ja4`: the fingerprint of the TLS connection the answer came on, if known.
pub fn assess_at(answer: &Value, headers: &HeaderMap, ssl: bool, clicked: bool, level: Level, ja4: Option<&str>) -> (Outcome, u32, Vec<&'static str>) {
    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).unwrap_or_default();
    let ua = header("user-agent");
    let s = &answer["s"];
    let mut why: Vec<&'static str> = Vec::new();
    let fail = |code: &'static str, why: Vec<&'static str>| (Outcome::Fail(code), 0, why);

    if !s.is_object() {
        return fail("no_signals", why);
    }
    let lower = ua.to_ascii_lowercase();
    if ["headlesschrome", "phantomjs", "headless", "electron/", "puppeteer", "playwright", "selenium"].iter().any(|m| lower.contains(m)) {
        return fail("headless", why);
    }
    if s["wd"] == true {
        return fail("webdriver", why);
    }
    if s["auto"].as_array().is_some_and(|a| !a.is_empty()) {
        return fail("automation", why);
    }
    if s["ua"].as_str() != Some(ua) {
        return fail("user_agent_mismatch", why);
    }
    // what a page's frames and workers say must be what the page says (spoofing only the top is common)
    if s["ifr"].as_str().is_some_and(|f| f != ua) || s["wk"].as_str().is_some_and(|w| w != ua) {
        return fail("user_agent_spoofed", why);
    }
    if s["ifwd"] == true {
        return fail("webdriver", why);
    }
    // a worker that says another browser, or that it is driven
    let wk = &s["wk"];
    if wk["ua"].as_str().is_some_and(|w| w != ua) {
        return fail("user_agent_spoofed", why);
    }
    if wk["wd"] == true {
        return fail("webdriver", why);
    }
    // Chrome's headless mode names itself in its brands, even with a desktop User-Agent
    let brands_headless = s["uad"]["b"].as_array().is_some_and(|b| b.iter().any(|x| x.as_str().is_some_and(|x| x.to_ascii_lowercase().contains("headless"))));
    if brands_headless || header("sec-ch-ua").to_ascii_lowercase().contains("headless") {
        return fail("headless", why);
    }
    if clicked {
        let c = &answer["c"];
        if c["trusted"] != true {
            return fail("untrusted_click", why);
        }
        if c["dt"].as_u64().unwrap_or(0) < 150 {
            return fail("too_fast", why);
        }
    }

    // Two kinds of doubt. A sign of automation (`doubt`) is what a browser a person drives does not
    // show: a patched or driven browser, a page that says one browser and a TLS client, engine or
    // worker that says another. A quirk (`quirk`) is what real browsers show too, in a virtual
    // machine or behind a remote desktop (software WebGL, no GPU, no sound devices), with privacy
    // settings (Firefox's resistFingerprinting: noisy canvas, coarse timers, UTC, two CPUs), with
    // DevTools open, or with a click on a box that loaded under the pointer. Quirks may ask for a
    // click but never fail a browser on their own: they add at most 2 to the signs of automation.
    let (mut signs, mut quirks) = (0u32, 0u32);
    let mut note = |points: u32, sign: bool, reason: &'static str| {
        if sign {
            signs += points;
        } else {
            quirks += points;
        }
        why.push(reason);
    };
    macro_rules! doubt {
        ($p:expr, $r:expr) => {
            note($p, true, $r)
        };
    }
    macro_rules! quirk {
        ($p:expr, $r:expr) => {
            note($p, false, $r)
        };
    }
    let desktop_chromium = ua.contains("Chrome/") && !ua.contains("Mobile") && !ua.contains("Android");
    if desktop_chromium {
        if s["plug"].as_i64() == Some(0) {
            quirk!(2, "no_plugins");
        }
        if s["chrome"] == false {
            quirk!(1, "no_window_chrome");
        }
        // Chromium sends client hints on secure pages, and has navigator.userAgentData there
        if ssl && headers.get("sec-ch-ua").is_none() {
            doubt!(2, "no_client_hints");
        }
        if ssl && s["uad"].is_null() {
            doubt!(1, "no_user_agent_data");
        }
    }
    if s["langs"].as_i64() == Some(0) {
        doubt!(3, "no_languages");
    }
    if wk.is_object() && (wk["hc"] != s["hc"] || wk["plat"] != s["plat"] || wk["langs"] != s["langs"]) {
        doubt!(2, "worker_mismatch");
    }
    // the TLS client behind the page: browsers always offer HTTP/2 or 1.1 by ALPN, and a browser's
    // cipher suites give its family away (a script with a browser's User-Agent keeps its own)
    if let Some(ja4) = ja4.filter(|_| ssl) {
        let claimed = claimed_engine(ua);
        if claimed.is_some() && ja4.split('_').next().is_some_and(|a| a.ends_with("00")) {
            doubt!(3, "tls_without_alpn");
        }
        match (claimed, tls_family(ja4)) {
            (Some(c), Some(f)) if c != f => doubt!(3, "tls_mismatch"),
            (Some("v8") | Some("sm"), None) => quirk!(1, "tls_unusual"),
            _ => {}
        }
    }
    let win = |i: usize| s["win"].get(i).and_then(Value::as_i64);
    if win(2) == Some(0) || win(3) == Some(0) {
        doubt!(3, "no_outer_window");
    }
    if s["scr"].get(0).and_then(Value::as_i64) == Some(0) {
        doubt!(3, "no_screen");
    }
    // headless Chromium's own contradiction (Firefox and Safari word their permissions otherwise)
    if claimed_engine(ua) == Some("v8") && s["notif"] == "denied" && s["perm"] == "prompt" {
        doubt!(3, "permissions_contradict");
    }
    if s["nat"].as_i64().unwrap_or(0) > 0 {
        doubt!(3, "patched_natives");
    }
    if s["wdp"] == false {
        doubt!(3, "patched_webdriver");
    }
    if s["own"].as_i64().unwrap_or(0) > 0 {
        doubt!(2, "navigator_own_properties");
    }
    let gl = s["gl"].as_str().unwrap_or_default().to_ascii_lowercase();
    if ["swiftshader", "llvmpipe", "softpipe", "mesa offscreen"].iter().any(|m| gl.contains(m)) {
        quirk!(2, "software_webgl");
    }
    if s["cdp"] == true {
        quirk!(2, "debugger_attached");
    }
    if s["hc"].as_i64() == Some(0) {
        quirk!(1, "no_cpu_count");
    }
    if s["tz"].as_str() == Some("") {
        quirk!(1, "no_time_zone");
    }
    if header("accept-language").is_empty() {
        doubt!(2, "no_accept_language");
    }
    if clicked && answer["c"]["pt"] == "mouse" && answer["ev"]["moves"].as_u64() == Some(0) {
        quirk!(2, "click_without_moving");
    }
    // how the button was pressed (a click from the keyboard or a screen reader has no press, and is not judged)
    if clicked && answer["c"]["pt"] == "mouse" {
        if answer["c"]["hold"].as_i64().is_some_and(|h| (0..8).contains(&h)) {
            quirk!(1, "instant_press");
        }
        if answer["c"]["ctr"] == true {
            quirk!(1, "center_click");
        }
    }
    // the engine behind the page, from how it words errors and prints functions
    // (an engine the page could not tell, "", is no evidence: browsers reword their errors)
    if let (Some(claimed), Some(seen)) = (claimed_engine(ua), s["eng"].as_str().filter(|e| !e.is_empty())) {
        if claimed != seen {
            doubt!(4, "engine_mismatch");
        }
    }
    if let Some(len) = s["evl"].as_i64() {
        let expected = match claimed_engine(ua) {
            Some("sm") => Some(37),
            Some("v8") | Some("jsc") => Some(33),
            _ => None,
        };
        if expected.is_some_and(|e| e != len) {
            doubt!(2, "native_code_mismatch");
        }
    }
    if s["plat"].as_str().is_some_and(|p| !platform_fits(ua, p)) {
        doubt!(3, "platform_mismatch");
    }
    let mobile = ua.contains("Mobile") || ua.contains("Android") || ua.contains("iPhone");
    if mobile && s["touch"].as_i64() == Some(0) {
        doubt!(2, "mobile_without_touch");
    }
    if s["cnv"] == false {
        // the same drawing twice, two different pictures: canvas noise of an anti-detect browser
        quirk!(2, "canvas_noise");
    }
    if !mobile && desktop_chromium && win(0).is_some() && win(0) == win(2) && win(1) == win(3) && win(1).unwrap_or(0) > 0 {
        // a desktop browser window has toolbars: outer taller than inner
        quirk!(1, "window_without_toolbars");
    }
    if desktop_chromium && ssl && headers.get("sec-fetch-site").is_none() && headers.get("sec-fetch-mode").is_none() {
        doubt!(2, "no_fetch_metadata");
    }
    if s["dev"].as_i64() == Some(0) && desktop_chromium {
        quirk!(1, "no_media_devices");
    }
    if let (Some(n), Some(ms)) = (answer["n"].as_u64(), answer["ms"].as_u64()) {
        // a page's script does well under a few million hashes a second: faster work was done elsewhere
        // (with 100 ms to spare: Firefox's resistFingerprinting makes the page's clock that coarse)
        if n > 20_000 && (ms + 100) * 8_000 < n {
            doubt!(3, "work_off_page");
        }
    }
    if answer["ev"]["lin"] == true {
        doubt!(2, "linear_pointer");
    }
    let first_lang = header("accept-language").split([',', ';']).next().unwrap_or("").trim().to_ascii_lowercase();
    if let Some(l0) = s["l0"].as_str() {
        let l0 = l0.to_ascii_lowercase();
        if !first_lang.is_empty() && !l0.is_empty() && first_lang.split('-').next() != l0.split('-').next() {
            quirk!(1, "language_mismatch");
        }
    }

    let score = signs + quirks;
    let outcome = if signs + quirks.min(2) >= level.fail_score() {
        Outcome::Fail("automated")
    } else if score > level.click_above() && !clicked {
        Outcome::NeedClick
    } else {
        Outcome::Pass
    };
    (outcome, score, why)
}

fn answer(status: StatusCode, body: Value) -> Response<Body> {
    let mut resp = Response::new(full(body.to_string()));
    *resp.status_mut() = status;
    resp.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

/// `POST /cdn-cgi/challenge-platform/verify`: the page's answer.
pub fn verify(
    waf: std::sync::Arc<Waf>,
    ip: IpAddr,
    ssl: bool,
    req: Request<Body>,
    ray: String,
) -> impl std::future::Future<Output = Result<Response<Body>, EdgeError>> + Send + 'static {
    async move { Ok(answer_of(waf, ip, ssl, req, ray).await) }
}

async fn answer_of(waf: std::sync::Arc<Waf>, ip: IpAddr, ssl: bool, req: Request<Body>, ray: String) -> Response<Body> {
    if req.method() != Method::POST {
        return answer(StatusCode::METHOD_NOT_ALLOWED, json!({ "ok": false, "code": "post_only" }));
    }
    let (parts, mut body) = req.into_parts();
    // frame by frame (http_body_util::Limited trips a higher-ranked lifetime bug of rustc here)
    let mut bytes: Vec<u8> = Vec::new();
    while let Some(frame) = body.frame().await {
        let Ok(frame) = frame else { return answer(StatusCode::BAD_REQUEST, json!({ "ok": false, "code": "unreadable" })) };
        if let Some(data) = frame.data_ref() {
            bytes.extend_from_slice(data);
        }
        if bytes.len() > MAX_ANSWER {
            return answer(StatusCode::PAYLOAD_TOO_LARGE, json!({ "ok": false, "code": "too_large" }));
        }
    }
    let Ok(report) = serde_json::from_slice::<Value>(&bytes) else {
        return answer(StatusCode::BAD_REQUEST, json!({ "ok": false, "code": "unreadable" }));
    };
    let ja4 = ja4_of(&parts.extensions);
    judge(&waf, ip, ssl, &parts.headers, &report, &ray, ja4.as_deref())
}

/// Tickets answered already (on this node): a ticket is good for one verdict.
fn spent_tickets() -> &'static super::widget::Replay {
    static SPENT: std::sync::OnceLock<super::widget::Replay> = std::sync::OnceLock::new();
    SPENT.get_or_init(|| super::widget::Replay::new(500_000))
}

/// Spend a ticket; false when it was spent before (or no more can be told apart).
fn spend(ticket: &Ticket) -> bool {
    let key = format!("{}|{}|{}", ticket.zone, ticket.ip, ticket.nonce);
    spent_tickets().first_use(&key, ticket.issued + TICKET_SECS + 5, now()) == super::widget::Use::First
}

/// The verdict on a page's answer (no awaiting from here on).
fn judge(waf: &Waf, ip: IpAddr, ssl: bool, headers: &HeaderMap, report: &Value, ray: &str, ja4: Option<&str>) -> Response<Body> {
    let sealed = report["t"].as_str().unwrap_or_default();
    let ua = headers.get(header::USER_AGENT).and_then(|v| v.to_str().ok()).unwrap_or_default();
    fn refuse(code: &'static str) -> Response<Body> {
        answer(StatusCode::FORBIDDEN, json!({ "ok": false, "code": code }))
    }
    let Some(ticket) = Ticket::open(waf, sealed) else { return refuse("bad_ticket") };
    let age = now().saturating_sub(ticket.issued);
    if ticket.issued > now() + 5 || age > TICKET_SECS {
        return refuse("expired");
    }
    if ticket.ip != ip || ticket.ua != ua_digest(ua) {
        return refuse("other_visitor");
    }
    if spent_tickets().contains(&format!("{}|{}|{}", ticket.zone, ticket.ip, ticket.nonce)) {
        return refuse("ticket_used");
    }
    if !report["n"].as_u64().is_some_and(|n| work_done(sealed, n, ticket.bits)) {
        return refuse("bad_work");
    }
    let clicked = report["m"] == "click";
    if ticket.click && !clicked {
        return answer(StatusCode::OK, json!({ "ok": false, "need": "click" }));
    }
    // a failed answer spends the ticket and counts against the address
    let failed = |code: &'static str| {
        spend(&ticket);
        strike(waf, ip);
        refuse(code)
    };
    if ticket.probing() && !probe_passed(waf, &ticket.nonce, ticket.level, &report["pv"], ray) {
        tracing::info!(%ray, client = %ip, "challenge answer: browser probe");
        return failed(if report["pv"].is_array() { "probe_failed" } else { "probe_missing" });
    }
    let (outcome, score, why) = assess_at(report, headers, ssl, clicked, ticket.level, ja4);
    tracing::info!(%ray, client = %ip, score, clicked, signals = ?why, "challenge answer: {outcome:?}");
    match outcome {
        Outcome::Pass => {
            if !spend(&ticket) {
                return refuse("ticket_used");
            }
            forgive(waf, ip);
            let mut resp = answer(StatusCode::OK, json!({ "ok": true }));
            let secure = if ssl { "; Secure" } else { "" };
            // a pass with a click is the managed challenge's, good for the JS one too; one without, the JS challenge's
            let clearance = format!(
                "{CLEARANCE_COOKIE}={}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}",
                waf.clearance_for(&ticket.zone, ip, ua, clicked),
                super::waf::CLEARANCE_SECS,
            );
            let mut cookies = vec![clearance];
            if let Some(rule) = ticket.once_rule() {
                let (name, value) = waf.once_cookie(&ticket.zone, rule, ip, ua);
                cookies.push(format!("{name}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}", super::waf::ONCE_SECS));
            }
            for cookie in cookies {
                if let Ok(v) = HeaderValue::from_str(&cookie) {
                    resp.headers_mut().append(header::SET_COOKIE, v);
                }
            }
            resp
        }
        Outcome::NeedClick => answer(StatusCode::OK, json!({ "ok": false, "need": "click" })),
        Outcome::Fail(code) => failed(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn chrome_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(CHROME));
        h.insert("sec-ch-ua", HeaderValue::from_static("\"Chromium\";v=\"131\", \"Google Chrome\";v=\"131\""));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.8"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        h
    }

    /// What a desktop Chrome that a person uses reports.
    fn person() -> Value {
        json!({
            "m": "auto",
            "s": {
                "wd": false, "auto": [], "ua": CHROME, "uad": { "m": false, "p": "Windows", "b": ["Chromium", "Google Chrome"] },
                "langs": 3, "plug": 5, "hc": 8, "scr": [1920, 1080, 1920, 1040, 24], "win": [1536, 760, 1550, 870],
                "tz": "Asia/Shanghai", "touch": 0, "chrome": true, "own": 0, "wdp": true, "nat": 0,
                "gl": "Google Inc. (NVIDIA) / ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)",
                "cdp": false, "notif": "default", "perm": "prompt"
            },
            "ev": { "moves": 23, "dist": 640, "first": 300, "keys": 0, "touch": 0, "scroll": 0, "age": 900 }
        })
    }

    #[test]
    fn a_person_passes_at_once_and_automation_does_not() {
        let h = chrome_headers();
        assert_eq!(assess(&person(), &h, true, false).0, Outcome::Pass);

        let with = |path: &str, value: Value| {
            let mut a = person();
            a["s"][path] = value;
            a
        };
        assert_eq!(assess(&with("wd", json!(true)), &h, true, false).0, Outcome::Fail("webdriver"));
        assert_eq!(assess(&with("auto", json!(["__playwright__binding__"])), &h, true, false).0, Outcome::Fail("automation"));
        assert_eq!(assess(&with("ua", json!("Mozilla/5.0 something else")), &h, true, false).0, Outcome::Fail("user_agent_mismatch"));
        let mut headless = h.clone();
        headless.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0 Safari/537.36"));
        assert_eq!(assess(&person(), &headless, true, false).0, Outcome::Fail("headless"));

        // doubtful: asked to click
        let (outcome, score, why) = assess(&with("cdp", json!(true)), &h, true, false);
        assert_eq!((outcome, score, why), (Outcome::NeedClick, 2, vec!["debugger_attached"]));
        // what a headless browser in disguise looks like: no plugins, software WebGL, contradicting permissions
        let mut stealth = person();
        stealth["s"]["plug"] = json!(0);
        stealth["s"]["gl"] = json!("Google Inc. (Google) / ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)");
        stealth["s"]["notif"] = json!("denied");
        let (outcome, score, _) = assess(&stealth, &h, true, false);
        assert_eq!((outcome, score), (Outcome::Fail("automated"), 7));
        let mut no_hints = h.clone();
        no_hints.remove("sec-ch-ua");
        no_hints.remove(header::ACCEPT_LANGUAGE);
        assert_eq!(assess(&person(), &no_hints, true, false).1, 4, "no client hints, no Accept-Language");
        assert_eq!(assess(&with("plug", json!(0)), &no_hints, true, false).0, Outcome::Fail("automated"));
        assert_eq!(assess(&json!({}), &h, true, false).0, Outcome::Fail("no_signals"));
    }

    #[test]
    fn the_tls_client_the_worker_and_the_press_tell_on_a_script() {
        let h = chrome_headers();
        let chrome_tls = "t13d1516h2_8daaf6152771_02713d6af862";
        let ok = |ja4| assess_at(&person(), &h, true, false, Level::Medium, Some(ja4));
        assert_eq!(ok(chrome_tls).0, Outcome::Pass);
        // another browser's TLS, or a TLS library's, behind Chrome's User-Agent
        assert_eq!(ok("t13d1312h2_5b57614c22b0_3d5424432f57").2, vec!["tls_mismatch"]);
        assert_eq!(ok("t13d1810h2_e8a523a41297_7f5ac2cf3bad").2, vec!["tls_unusual"]);
        assert_eq!(ok("t13i181100_85036bcba153_d41ae481755e").2, vec!["tls_without_alpn", "tls_unusual"]);
        assert_eq!(assess_at(&person(), &h, false, false, Level::Medium, Some("t13i181100_85036bcba153_d41ae481755e")).2, Vec::<&str>::new(), "not judged without TLS");
        // Safari's own: not judged for what WebKit shares with others
        let mut safari = h.clone();
        safari.insert(header::USER_AGENT, HeaderValue::from_static("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"));
        let mut iphone = person();
        iphone["s"]["ua"] = json!(safari[header::USER_AGENT].to_str().unwrap());
        iphone["s"]["plat"] = json!("iPhone");
        iphone["s"]["eng"] = json!("jsc");
        iphone["s"]["touch"] = json!(5);
        assert!(!assess_at(&iphone, &safari, true, false, Level::Medium, Some("t13d2014h2_a09f3c656075_14788d8d241b")).2.iter().any(|w| w.starts_with("tls")));
        assert!(!assess_at(&iphone, &safari, true, false, Level::Medium, Some("t13d2014h2_e8a523a41297_14788d8d241b")).2.iter().any(|w| w.starts_with("tls")));

        // the worker's navigator
        let mut a = person();
        a["s"]["wk"] = json!({ "ua": CHROME, "hc": a["s"]["hc"], "plat": a["s"]["plat"], "langs": a["s"]["langs"], "wd": false });
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Pass);
        a["s"]["wk"]["wd"] = json!(true);
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Fail("webdriver"));
        a["s"]["wk"]["wd"] = json!(false);
        a["s"]["wk"]["hc"] = json!(2);
        assert_eq!(assess(&a, &h, true, false).2, vec!["worker_mismatch"]);
        a["s"]["wk"]["ua"] = json!("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131.0.0.0");
        assert_eq!(assess(&a, &h, true, false).0, Outcome::Fail("user_agent_spoofed"));
        // headless Chrome names itself in its brands
        let mut b = person();
        b["s"]["uad"] = json!({ "m": false, "p": "Windows", "b": ["HeadlessChrome", "Chromium"] });
        assert_eq!(assess(&b, &h, true, false).0, Outcome::Fail("headless"));
        let mut hh = h.clone();
        hh.insert("sec-ch-ua", HeaderValue::from_static("\"HeadlessChrome\";v=\"131\""));
        assert_eq!(assess(&person(), &hh, true, false).0, Outcome::Fail("headless"));

        // the press: a button let go at once, on the exact centre (a keyboard's click has no press)
        let mut c = person();
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 1, "ctr": true });
        let (_, score, why) = assess(&c, &h, true, true);
        assert_eq!((score, why), (2, vec!["instant_press", "center_click"]));
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 0, "pt": "", "hold": -1, "ctr": false });
        assert_eq!(assess(&c, &h, true, true).0, Outcome::Pass);
        c["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 95, "ctr": false });
        assert_eq!(assess(&c, &h, true, true).0, Outcome::Pass);
    }

    #[test]
    fn an_address_that_keeps_failing_is_asked_for_more() {
        assert_eq!(escalate(Level::Low, false, 0), (Level::Low, false));
        assert_eq!(escalate(Level::Low, false, 2), (Level::Low, true));
        assert_eq!(escalate(Level::Low, false, 4), (Level::Medium, true));
        assert_eq!(escalate(Level::Medium, false, 9), (Level::UnderAttack, true));
        let ip: IpAddr = "2001:db8:77::1".parse().unwrap();
        let neighbour: IpAddr = "2001:db8:77::ffff".parse().unwrap();
        let waf = Waf::new();
        for _ in 0..3 {
            strike(&waf, ip);
        }
        assert_eq!(strikes(&waf, neighbour), 3, "an IPv6 /64 is one address");
        let cfg = config(&waf, "z", neighbour, CHROME, false, Level::Medium, None);
        assert_eq!(cfg["c"], true);
        forgive(&waf, ip);
        assert_eq!(strikes(&waf, neighbour), 0);
        let cfg = config(&waf, "z", neighbour, CHROME, false, Level::Medium, None);
        assert_eq!((cfg["c"].clone(), cfg["b"].clone()), (json!(false), json!(19)));
        assert_eq!(cfg["p"].as_array().map(Vec::len), Some(Level::Medium.probe_steps()));
    }

    #[test]
    fn spoofed_browsers_give_themselves_away() {
        let h = chrome_headers();
        let with = |k: &str, v: Value| {
            let mut a = person();
            a["s"][k] = v;
            a
        };
        assert_eq!(assess(&with("eng", json!("v8")), &h, true, false).0, Outcome::Pass);
        assert_eq!(assess(&with("eng", json!("sm")), &h, true, false), (Outcome::NeedClick, 4, vec!["engine_mismatch"]));
        assert_eq!(assess(&with("plat", json!("Linux x86_64")), &h, true, false).2, vec!["platform_mismatch"]);
        assert_eq!(assess(&with("plat", json!("Win32")), &h, true, false).0, Outcome::Pass);
        assert_eq!(assess(&with("ifr", json!("Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131")), &h, true, false).0, Outcome::Fail("user_agent_spoofed"));
        assert_eq!(assess(&with("cnv", json!(false)), &h, true, false).2, vec!["canvas_noise"]);
        let mut fast = person();
        fast["n"] = json!(1_000_000);
        fast["ms"] = json!(3);
        assert_eq!(assess(&fast, &h, true, false).2, vec!["work_off_page"]);
        // the level decides how much doubt is too much
        let doubtful = with("eng", json!("sm"));
        assert_eq!(assess_at(&doubtful, &h, true, false, Level::High, None).0, Outcome::Fail("automated"));
        assert_eq!(assess_at(&with("plat", json!("Linux x86_64")), &h, true, false, Level::Low, None).0, Outcome::NeedClick);
        assert_eq!(assess_at(&with("cnv", json!(false)), &h, true, false, Level::Low, None).0, Outcome::Pass);
        assert_eq!(Level::Medium.challenge(30), None);
        assert_eq!(Level::High.challenge(30), Some(false));
        assert_eq!(Level::Medium.challenge(85), Some(true));
        assert_eq!(Level::UnderAttack.challenge(0), Some(false));
        assert_eq!(Level::Off.challenge(100), None);
        let waf = Waf::new();
        let t = Ticket::at("z", "198.51.100.7".parse().unwrap(), CHROME, false, Level::High);
        let opened = Ticket::open(&waf, &t.seal(&waf)).unwrap();
        assert_eq!((opened.level, opened.bits), (Level::High, 20));
        assert!(opened.probing() && opened.once_rule().is_none());
        let mut nav = HeaderMap::new();
        nav.insert("sec-fetch-mode", HeaderValue::from_static("navigate"));
        assert!(is_navigation(&nav));
        nav.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        assert!(!is_navigation(&nav));
        let mut old = HeaderMap::new();
        old.insert(header::ACCEPT, HeaderValue::from_static("application/json"));
        assert!(!is_navigation(&old));
        let r = for_script(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, true, Level::Medium, "ray", None, "/api/login?x=1");
        assert_eq!((r.status(), r.headers().get("fcf-mitigated").unwrap().to_str().unwrap()), (StatusCode::FORBIDDEN, "challenge"));
        assert_eq!(r.headers().get("fcf-challenge").unwrap(), VERIFY_PATH);
        let body: Value = serde_json::from_slice(&futures_body(r)).unwrap();
        assert_eq!(body["page"], "/cdn-cgi/challenge-platform/page?to=%2Fapi%2Flogin%3Fx%3D1&c=1");
        assert!(body["challenge"]["t"].is_string() && body["challenge"]["c"] == true);
    }

    fn futures_body(resp: Response<Body>) -> Vec<u8> {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(resp.into_body().collect()).unwrap().to_bytes().to_vec()
    }

    #[test]
    fn the_page_on_its_own_only_goes_back_to_this_site() {
        for bad in ["//evil.example/", "/\\evil.example", "https://evil.example/", "evil", "/a\nb", "/a\\b"] {
            assert_eq!(same_site_path(bad), None, "{bad}");
        }
        for good in ["/", "/api/login", "/a?b=c&d=%2F"] {
            assert_eq!(same_site_path(good), Some(good));
        }
        assert_eq!(query_value(Some("u=%2Fws%3Fa%3D1&ws=1"), "u").as_deref(), Some("/ws?a=1"));
        assert_eq!(query_value(Some("xu=1"), "u"), None);
        assert_eq!(page_link("//evil.example/", false), "/cdn-cgi/challenge-platform/page?to=%2F");
        let waf = Waf::new();
        let html = String::from_utf8(futures_body(page_at(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, false, "ray", Lang::En, "SIN", Level::Medium, None, Some("/back")))).unwrap();
        assert!(html.contains("\"r\":\"/back\""));
        let html = String::from_utf8(futures_body(page_at(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, false, "ray", Lang::En, "SIN", Level::Medium, None, Some("//evil")))).unwrap();
        assert!(!html.contains("\"r\""));
    }

    #[test]
    fn real_browsers_in_odd_places_pass_with_a_click_and_disguised_ones_still_fail() {
        // Firefox on Linux in a virtual machine, seen through noVNC: no GPU (llvmpipe), DevTools
        // open, resistFingerprinting on (noisy canvas, coarse clock, UTC, two CPUs), the box
        // loaded under the pointer, and the press timed by that coarse clock
        const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:153.0) Gecko/20100101 Firefox/153.0";
        let mut h = HeaderMap::new();
        h.insert(header::USER_AGENT, HeaderValue::from_static(FIREFOX));
        h.insert(header::ACCEPT_LANGUAGE, HeaderValue::from_static("zh-CN,zh;q=0.9,en;q=0.5"));
        h.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        h.insert("sec-fetch-mode", HeaderValue::from_static("cors"));
        let firefox_tls = Some("t13d1715h2_5b57614c22b0_5c2c66f702b0");
        let vm = json!({
            "m": "click", "n": 300_000, "ms": 0,
            "s": {
                "wd": false, "auto": [], "ua": FIREFOX, "uad": null, "langs": 1, "plug": 5, "hc": 2,
                "scr": [1920, 1080, 1920, 1080, 24], "win": [1920, 960, 1920, 960], "tz": "UTC", "touch": 0,
                "chrome": false, "own": 0, "wdp": true, "nat": 0, "gl": "Mesa / llvmpipe (LLVM 19.1.7, 256 bits)",
                "cdp": true, "notif": "denied", "perm": "prompt", "eng": "sm", "evl": 37, "plat": "Linux x86_64",
                "l0": "en-US", "cnv": false, "dev": 0,
                "wk": { "ua": FIREFOX, "hc": 2, "plat": "Linux x86_64", "langs": 1, "wd": false }
            },
            "c": { "trusted": true, "dt": 1400, "detail": 1, "pt": "mouse", "hold": 0, "ctr": false },
            "ev": { "moves": 0, "dist": 0, "first": 0, "keys": 0, "touch": 0, "scroll": 0, "age": 1500 }
        });
        for level in [Level::Low, Level::Medium, Level::High, Level::UnderAttack] {
            let (outcome, score, why) = assess_at(&vm, &h, true, true, level, firefox_tls);
            assert_eq!(outcome, Outcome::Pass, "{level:?}: {score} {why:?}");
            assert!(score >= 7, "every quirk is still noted (and asks for a click): {why:?}");
            let (outcome, _, _) = assess_at(&vm, &h, true, false, level, firefox_tls);
            assert_eq!(outcome, Outcome::NeedClick, "{level:?}: without a click it is asked for one");
        }
        // and with an engine the page could not tell (a browser that rewords its errors)
        let mut odd = vm.clone();
        odd["s"]["eng"] = json!("");
        assert_eq!(assess_at(&odd, &h, true, true, Level::UnderAttack, firefox_tls).0, Outcome::Pass);

        // what is driven or disguised still fails, whatever the machine
        let fails = |patch: &dyn Fn(&mut Value), level: Level| {
            let mut a = vm.clone();
            patch(&mut a);
            assess_at(&a, &h, true, true, level, firefox_tls).0
        };
        assert_eq!(fails(&|a| a["s"]["wd"] = json!(true), Level::Low), Outcome::Fail("webdriver"), "geckodriver / Marionette");
        assert_eq!(fails(&|a| a["s"]["eng"] = json!("v8"), Level::Medium), Outcome::Fail("automated"), "Chrome with a Firefox User-Agent");
        assert_eq!(fails(&|a| a["s"]["nat"] = json!(2), Level::Medium), Outcome::Fail("automated"), "patched functions");
        assert_eq!(fails(&|a| a["s"]["wk"]["plat"] = json!("Win32"), Level::High), Outcome::Fail("automated"), "a worker that tells another story");
        assert_eq!(fails(&|a| a["c"]["trusted"] = json!(false), Level::Low), Outcome::Fail("untrusted_click"));
        let mut not_firefox = h.clone();
        not_firefox.insert(header::USER_AGENT, HeaderValue::from_static(FIREFOX));
        assert_eq!(assess_at(&vm, &not_firefox, true, true, Level::Medium, Some("t13d1516h2_8daaf6152771_02713d6af862")).0, Outcome::Fail("automated"), "Chrome's TLS");
        // headless Chrome in disguise on the same kind of machine: its own contradiction, no client hints
        let mut ch = chrome_headers();
        ch.remove("sec-ch-ua");
        let mut stealth = person();
        stealth["s"]["gl"] = json!("Google Inc. (Google) / ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero)), SwiftShader driver)");
        stealth["s"]["notif"] = json!("denied");
        stealth["m"] = json!("click");
        stealth["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse", "hold": 0, "ctr": true });
        assert_eq!(assess_at(&stealth, &ch, true, true, Level::Medium, None).0, Outcome::Fail("automated"));
    }

    #[test]
    fn a_click_settles_doubt_when_it_is_a_real_one() {
        let h = chrome_headers();
        let mut a = person();
        a["m"] = json!("click");
        a["s"]["cdp"] = json!(true); // DevTools open
        a["c"] = json!({ "trusted": true, "dt": 900, "detail": 1, "pt": "mouse" });
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Pass);
        a["c"]["trusted"] = json!(false);
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Fail("untrusted_click"));
        a["c"] = json!({ "trusted": true, "dt": 40, "pt": "mouse" });
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Fail("too_fast"));
        // a keyboard or touch: no pointer movement needed
        a["c"] = json!({ "trusted": true, "dt": 900, "detail": 0, "pt": "" });
        a["ev"]["moves"] = json!(0);
        assert_eq!(assess(&a, &h, true, true).0, Outcome::Pass);
    }

    #[test]
    fn tickets_are_sealed_and_bound() {
        let waf = Waf::new();
        let ip: IpAddr = "198.51.100.7".parse().unwrap();
        let t = Ticket::new("zone1", ip, CHROME, true);
        let sealed = t.seal(&waf);
        assert_eq!(Ticket::open(&waf, &sealed), Some(t.clone()));
        let (b64, mac) = sealed.split_once('.').unwrap();
        let forged = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(t.payload().replace("|1|", "|0|"));
        assert_eq!(Ticket::open(&waf, &format!("{forged}.{mac}")), None, "a changed ticket");
        assert_eq!(Ticket::open(&Waf::new(), &sealed), None, "another fleet's secret");
        assert!(Ticket::open(&waf, b64).is_none());
        // the work: found by searching, checked in one hash
        let easy = 8;
        let n = (0u64..).find(|n| work_done(&sealed, *n, easy)).unwrap();
        assert!(work_done(&sealed, n, easy));
        assert!(!(0..n).any(|m| work_done(&sealed, m, easy)));
    }

    #[test]
    fn the_page_carries_its_ticket_and_script() {
        let waf = Waf::new();
        let r = page(&waf, "z", "198.51.100.7".parse().unwrap(), CHROME, true, "ray1", Lang::Zh, "SIN");
        assert_eq!(r.status(), StatusCode::FORBIDDEN);
        assert_eq!(r.headers().get("fcf-mitigated").unwrap(), "challenge");
    }
}
