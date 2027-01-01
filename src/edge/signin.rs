//! The human check in front of fucf's own sign-ins, on without a rule:
//!
//! ```text
//! the panel (and its MCP authorize page)   POST /client/v4/auth/login   e-mail and password
//! the built-in sign-in site                POST /login/password         name and password
//! (crate::workers::auth_service)           POST /register               a new account
//!                                          POST /login/qr/begin         a code to scan with a phone
//!                                          POST /login/qr/scan          a fixed code, read on the sign-in page
//!                                          POST /qr/k/ask               a fixed code asks to be let in
//! ```
//!
//! Each such request takes a check of its own, with a click, whatever the
//! visitor passed before. A passkey, single sign-on, an API token and the
//! second step (which only follows a first one) never meet it. What signs in
//! through this site (Access, the webmail, the apps registered there) is
//! covered by it.
//!
//! The switch is the fleet's: system setting `sign_in_check`, on by default.
//! A firewall rule of the zone that asks for a check with a click
//! (`managed_challenge`) before the request goes first and is then the only
//! one, as often as that rule asks (nobody passes two). One that asks for the
//! check without a click (`js_challenge`) is met by this check, which asks for
//! more, and does not ask a second time. On the sign-in site a `skip` rule that lets the request through lets it past this check too. A paused zone
//! has no checks. The panel under a name of no zone here has none either:
//! there is no zone whose passes could be given.

use super::waf::Event;
use crate::expr::ReqInfo;
use crate::store::{Snapshot, ZoneSnap};

/// The rule its events and passes go by.
pub const RULE: &str = "fucf_sign_in";
/// The source of its security events.
pub const SOURCE: &str = "sign_in";
pub const EXPLAIN: &str = "Sign-in to fucf: a human check every time";

/// The sign-in site's endpoints, as its script names them.
const SITE: [&str; 5] = ["/login/password", "/register", "/login/qr/begin", "/login/qr/scan", "/qr/k/ask"];

/// Is this request a sign-in at the built-in site, to be checked?
pub fn at_the_site(snap: &Snapshot, zone: &ZoneSnap, info: &ReqInfo) -> bool {
    // (a script sees the method in capitals, whatever the request had)
    if snap.deployment.sign_in_check_off || !info.method.eq_ignore_ascii_case("POST") {
        return false;
    }
    // (the script reads the path as the URL Standard has it: a `\` in it is a `/`)
    let path = percent_encoding::percent_decode_str(&info.rule_path()).decode_utf8_lossy().replace('\\', "/");
    SITE.contains(&&*path) && zone.worker_for(&info.host, &info.path) == Some(crate::workers::auth_service::SCRIPT_NAME)
}

/// The name sign-ins begun are counted under.
pub const BEGUN: &str = "fucf_sign_in_begun";
/// How many one address (an IPv6 /64) may begin in a minute.
pub const BEGUN_A_MINUTE: u32 = if cfg!(test) { 5 } else { 120 };

/// Does this request begin a sign-in at the built-in site? Anybody may, without a human
/// check, and the site keeps something in the fleet's storage for each (the app's
/// request, a passkey's challenge, the way back from a provider), so one address may
/// only begin so many. The steps after it, which answer one begun, are not counted.
pub fn begins(zone: &ZoneSnap, info: &ReqInfo) -> bool {
    let path = percent_encoding::percent_decode_str(&info.rule_path()).decode_utf8_lossy().replace('\\', "/");
    // (an empty `pending` is none)
    let goes_on = info.query.strip_prefix("pending=").is_some_and(|id| id.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    let begun = match info.method.to_ascii_uppercase().as_str() {
        "POST" => path == "/login/passkey/begin",
        "GET" => (path == "/authorize" && !goes_on) || path.strip_prefix("/login/oauth/").is_some_and(|rest| !rest.contains('/')),
        _ => false,
    };
    begun && zone.worker_for(&info.host, &info.path) == Some(crate::workers::auth_service::SCRIPT_NAME)
}

/// Has the request still to pass the check? Not once it brought its pass, nor
/// where a rule of the owner's `asked` for one with a click in its place.
pub fn waits(info: &ReqInfo, asked: bool) -> bool {
    info.sign_in && !asked && !info.passes.iter().any(|p| p == RULE)
}

/// As the security events tell of it.
pub fn event(zone: &ZoneSnap, info: &ReqInfo, ray: &str) -> Event {
    super::waf::Waf::event(zone, info, ray, SOURCE, (RULE, EXPLAIN), "managed_challenge")
}
