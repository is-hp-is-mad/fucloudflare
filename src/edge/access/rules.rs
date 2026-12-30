//! Sign-in rules: what somebody who signs in at the fleet's own auth
//! service (crate::workers::auth_service) in a given way has to pass besides,
//! app by app and account by account.
//!
//! One ordered list for the account ([`AccessRules`]). A rule says which apps
//! it is about, who, how they signed in and where they are, and what follows:
//! let in, a step more, or refused. The first enabled rule that fits decides;
//! where none fits, everything is as it is without rules (an app's own
//! settings, which always hold besides).
//!
//! [`decide`] is asked wherever somebody is let in, not only at the sign-in:
//!
//! - by the auth service's script (`decideRules` in workers/auth/worker.js,
//!   the same logic in its own language: [`tests`] holds the two against each
//!   other) when an app asks for a sign-in, when a code or a refresh token is
//!   traded, when an access token is shown, and before its own pages;
//! - here for every request with an Access session, for WebSockets that such
//!   a session opened (again whenever the rules change), and for every
//!   request of a panel session that came through single sign-on.
//!
//! So a new rule reaches whoever is signed in already with their next
//! request. What a rule asks about and nobody can tell (a session from before
//! there were rules says nothing of how it was opened; an address no
//! database knows has no country) makes the answer [`Effect::Unknown`], and
//! that lets nobody in.
//!
//! A build that does not know the rules would let everybody through. So they
//! are not saved while a node runs one, and while rules are on, the auth
//! service is stored as switched off, with the switch as it really is kept
//! here ([`AccessRules::auth_on`]): a node put back to such a build serves no
//! sign-ins until somebody turns the service on there by hand.

use super::app::parse_duration;
use crate::store::{Data, StoreError};
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

pub const MAX_RULES: usize = 100;
pub const MAX_GROUPS: usize = 50;
/// At most so many entries in each list of a rule or group.
pub const MAX_ENTRIES: usize = 200;
/// How long a passed step may count, at most: as long as the longest session.
pub const MAX_STEP_AGE: u64 = super::app::MAX_SESSION_SECS;
/// For how long an account without a step may be allowed to set one up.
pub const MAX_ENROLL_SECS: u64 = 7 * 86400;
/// "Everything opened before" is remembered for as long as anything opened then can last.
const ENDED_KEPT_SECS: u64 = 40 * 86400;

/// What the auth service's own pages (account, administration) are called among the apps.
pub const AUTH_PAGES: &str = "auth";
/// The variable the rules reach the auth service's script in.
pub const RULES_VAR: &str = "FUCF_ACCESS_RULES";
/// The header its answers tell the decision log in; the edge takes it off.
pub const NOTE_HEADER: &str = "x-fucf-access-note";

pub const ALLOW: &str = "allow";
pub const REQUIRE: &str = "require";
pub const BLOCK: &str = "block";

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero(n: &u64) -> bool {
    *n == 0
}
fn yes() -> bool {
    true
}

/// One rule. Every list is "any of these"; the lists are "and".
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `*` (everything, the auth service's own pages too), `auth` (those
    /// pages), `client:<id>` (an app registered at the auth service; all of
    /// Access for its own) or `access:<id>` (one Access application).
    #[serde(default)]
    pub apps: Vec<String>,
    /// `everyone`, `user:<id>`, `email:<address>`, `domain:<name>`,
    /// `role:<admin|user>`, `group:<id>`.
    #[serde(default)]
    pub who: Vec<String>,
    /// Who the rule is not about, though `who` names them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
    /// How they signed in (see [`method_ok`]); empty: in whatever way.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// `country:<CC>` and `ip:<network>`; empty: from anywhere.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub from: Vec<String>,
    /// From anywhere but `from`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub from_outside: bool,
    /// [`ALLOW`], [`REQUIRE`] or [`BLOCK`].
    #[serde(default)]
    pub action: String,
    /// With [`REQUIRE`]: `totp`, `passkey`, `password`, `oauth`, `oauth:<provider>`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// All of them, not one of them.
    #[serde(default, skip_serializing_if = "is_false")]
    pub steps_all: bool,
    /// For how many seconds a passed step counts; 0: as long as the sign-in.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub step_max_age: u64,
}

/// People under one name, to be used in rules.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    /// As a rule's `who`, without groups.
    #[serde(default)]
    pub members: Vec<String>,
}

/// The account's rules, newest wins as a whole.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessRules {
    /// Counts the changes: whoever saves says which one they changed.
    pub version: u64,
    pub rules: Vec<Rule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    /// By user id: whatever was opened up to then (unix seconds) is over.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub ended: BTreeMap<String, u64>,
    /// By user id: until then the account may set up a step a rule asks for
    /// and it does not have.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub enroll: BTreeMap<String, u64>,
    /// Whether the auth service is on, while its own setting says it is not
    /// (see the module notes).
    #[serde(skip_serializing_if = "is_false")]
    pub auth_on: bool,
    pub modified_on: String,
    pub modified_by: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// What is known of somebody who signed in at the auth service. The part a
/// session carries is [`Sign`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Facts {
    pub uid: String,
    pub sign: Sign,
    pub ip: Option<IpAddr>,
    /// Two letters; empty: not known.
    pub country: String,
}

/// What a session says of its sign-in at the auth service (its claim `fucf`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Sign {
    /// How it was opened (see [`method_ok`]); empty: not known.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub first: String,
    /// The steps passed since, with when.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub steps: BTreeMap<String, u64>,
    /// When it was opened; 0: not known.
    #[serde(skip_serializing_if = "is_zero")]
    pub at: u64,
    /// Empty: not known.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    /// The account's verified addresses, lower case.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emails: Vec<String>,
    /// There may be more of them.
    #[serde(skip_serializing_if = "is_false")]
    pub more: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    /// No rule is about this.
    None,
    Allow,
    /// The steps a rule asks for were passed.
    Passed,
    /// One is still to come.
    Step,
    Block,
    /// A rule may be about this, and nobody can tell: not let in.
    Unknown,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::None => "none",
            Effect::Allow => "allow",
            Effect::Passed => "passed",
            Effect::Step => "step",
            Effect::Block => "block",
            Effect::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decision {
    pub effect: Effect,
    /// The rule that decided.
    pub rule: String,
    /// With [`Effect::Step`]: the steps that would do (one of them, or all).
    pub missing: Vec<String>,
    /// With [`Effect::Unknown`]: `who`, `method` or `from`.
    pub lacking: &'static str,
}

impl Decision {
    fn of(effect: Effect, rule: &str) -> Decision {
        Decision { effect, rule: rule.to_string(), missing: Vec::new(), lacking: "" }
    }

    /// Is the visitor let in, as far as the rules go?
    pub fn ok(&self) -> bool {
        matches!(self.effect, Effect::None | Effect::Allow | Effect::Passed)
    }

    /// Would signing in again (or a step more) change the answer?
    pub fn worth_asking(&self) -> bool {
        self.effect == Effect::Step || (self.effect == Effect::Unknown && self.lacking != "from")
    }
}

// ---- yes, no, or not known ----

type Tri = Option<bool>;

fn any(list: impl IntoIterator<Item = Tri>) -> Tri {
    let mut out = Some(false);
    for t in list {
        match t {
            Some(true) => return Some(true),
            None => out = None,
            Some(false) => {}
        }
    }
    out
}

fn not(t: Tri) -> Tri {
    t.map(|b| !b)
}

/// Does `sel` name this person?
fn names(sel: &str, f: &Facts, groups: &[Group], within_group: bool) -> Tri {
    if sel == "everyone" {
        return Some(true);
    }
    let (kind, value) = sel.split_once(':')?;
    let mail = |found: bool| if found { Some(true) } else if f.sign.more { None } else { Some(false) };
    match kind {
        "user" => Some(f.uid == value),
        "email" => mail(f.sign.emails.iter().any(|e| e == value)),
        "domain" => mail(f.sign.emails.iter().any(|e| e.rsplit_once('@').is_some_and(|(_, d)| d == value))),
        "role" if f.sign.role.is_empty() => None,
        "role" => Some(f.sign.role == value),
        // (one that is gone names nobody anybody can tell)
        "group" if !within_group => any(groups.iter().find(|g| g.id == value)?.members.iter().map(|m| names(m, f, groups, true))),
        _ => None,
    }
}

/// Is a way of signing in the one a rule names? `password`, `passkey`,
/// `oauth:<provider>` (`oauth`: any), `qr:phone` (a code confirmed on a
/// signed-in phone), `qr:code` (a fixed code whose owner said yes), `qr:auto`
/// (a fixed code that lets in without asking); `qr`: any of the three.
fn method_ok(named: &str, first: &str) -> Tri {
    if first.is_empty() {
        return None;
    }
    let below = |a: &str, b: &str| a.strip_prefix(b).is_some_and(|rest| rest.starts_with(':'));
    if named == first || below(first, named) {
        return Some(true);
    }
    // a session that says "qr" without which
    if below(named, first) {
        return None;
    }
    Some(false)
}

fn in_net(ip: IpAddr, net: &str) -> Tri {
    let (base, bits) = crate::items::parse_net(net)?;
    let (a, b, width) = match (ip.to_canonical(), base) {
        (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) as u128, u32::from(b) as u128, 32u32),
        (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a), u128::from(b), 128),
        _ => return Some(false),
    };
    let shift = width.checked_sub(bits as u32)?;
    Some(shift >= 128 || a >> shift == b >> shift)
}

fn from_ok(sel: &str, f: &Facts) -> Tri {
    match sel.split_once(':')? {
        ("country", cc) => (!f.country.is_empty()).then(|| f.country == cc),
        ("ip", net) => in_net(f.ip?, net),
        _ => None,
    }
}

/// Is the rule about this app, asked for under `refs`?
fn about(rule: &Rule, refs: &[&str]) -> bool {
    rule.apps.iter().any(|a| a == "*" || refs.contains(&a.as_str()))
}

/// The parts of a rule against what is known: who, how, from where.
fn parts(rule: &Rule, f: &Facts, groups: &[Group]) -> [Tri; 3] {
    let who = any(rule.who.iter().map(|s| names(s, f, groups, false)));
    let except = any(rule.except.iter().map(|s| names(s, f, groups, false)));
    let who = match (who, not(except)) {
        (Some(false), _) | (_, Some(false)) => Some(false),
        (Some(true), Some(true)) => Some(true),
        _ => None,
    };
    let how = if rule.methods.is_empty() { Some(true) } else { any(rule.methods.iter().map(|m| method_ok(m, &f.sign.first))) };
    let from = if rule.from.is_empty() {
        Some(true)
    } else {
        let inside = any(rule.from.iter().map(|s| from_ok(s, f)));
        if rule.from_outside { not(inside) } else { inside }
    };
    [who, how, from]
}

/// When a step was passed, if it was. The way somebody signed in is no
/// second step; a passkey, which takes the device in the hand, is one.
fn passed(step: &str, s: &Sign, max_age: u64, now: u64) -> bool {
    let fresh = |at: u64| at > 0 && (max_age == 0 || now <= at.saturating_add(max_age));
    if step == "passkey" && s.first == "passkey" && fresh(s.at) {
        return true;
    }
    s.steps.iter().any(|(m, at)| {
        let is = m == step || (step == "oauth" && m.starts_with("oauth:"));
        is && (*m != s.first || m == "passkey") && fresh(*at)
    })
}

/// What the rules say of `f` asking for the app `refs` name.
pub fn decide(rules: &AccessRules, f: &Facts, refs: &[&str], now: u64) -> Decision {
    for rule in rules.rules.iter().filter(|r| r.enabled && about(r, refs)) {
        let [who, how, from] = parts(rule, f, &rules.groups);
        if [who, how, from].contains(&Some(false)) {
            continue;
        }
        if let Some(lacking) = [("who", who), ("method", how), ("from", from)].into_iter().find(|(_, t)| t.is_none()).map(|(n, _)| n) {
            return Decision { lacking, ..Decision::of(Effect::Unknown, &rule.id) };
        }
        return match rule.action.as_str() {
            ALLOW => Decision::of(Effect::Allow, &rule.id),
            REQUIRE => {
                let missing: Vec<String> = rule.steps.iter().filter(|s| !passed(s, &f.sign, rule.step_max_age, now)).cloned().collect();
                let done = if rule.steps_all { missing.is_empty() } else { missing.len() < rule.steps.len() };
                if done && !rule.steps.is_empty() {
                    Decision::of(Effect::Passed, &rule.id)
                } else {
                    Decision { missing, ..Decision::of(Effect::Step, &rule.id) }
                }
            }
            // (validation knows no fourth; whatever it is, it does not open)
            _ => Decision::of(Effect::Block, &rule.id),
        };
    }
    Decision::of(Effect::None, "")
}

/// Why each rule did or did not decide, for the tester.
pub fn explain(rules: &AccessRules, f: &Facts, refs: &[&str]) -> Vec<Value> {
    let mut decided = false;
    rules
        .rules
        .iter()
        .map(|r| {
            let app = about(r, refs);
            let [who, how, from] = parts(r, f, &rules.groups);
            let fits = r.enabled && app && ![who, how, from].contains(&Some(false));
            let first = fits && !decided;
            decided |= first;
            json!({ "id": r.id, "name": r.name, "enabled": r.enabled, "app": app, "who": who, "method": how, "from": from, "decides": first })
        })
        .collect()
}

impl AccessRules {
    /// Is any rule on?
    pub fn active(&self) -> bool {
        self.rules.iter().any(|r| r.enabled)
    }

    /// Is a session of `uid` opened at `at` (0: not known) over?
    pub fn over(&self, uid: &str, at: u64) -> bool {
        self.ended.get(uid).is_some_and(|t| at <= *t)
    }

    pub fn may_enroll(&self, uid: &str, now: u64) -> bool {
        self.enroll.get(uid).is_some_and(|t| now < *t)
    }

    /// Does anything here hold anybody back?
    pub fn idle(&self) -> bool {
        !self.active() && self.ended.is_empty()
    }

    pub fn rule(&self, id: &str) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// The apps any enabled rule names, and one that none does: what has to
    /// be asked to know what holds everywhere.
    pub fn scopes(&self) -> Vec<String> {
        let mut out: BTreeSet<String> = self.rules.iter().filter(|r| r.enabled).flat_map(|r| r.apps.iter()).filter(|a| *a != "*").cloned().collect();
        out.insert(AUTH_PAGES.into());
        out.into_iter().chain(["client:".to_string()]).collect()
    }

    /// The rules as the auth service's script reads them.
    /// `access_client`: the client id Access signs in with there.
    pub fn for_the_script(&self, access_client: &str) -> String {
        json!({
            "access_client": access_client,
            "rules": self.rules.iter().filter(|r| r.enabled).collect::<Vec<_>>(),
            "groups": self.groups, "ended": self.ended, "enroll": self.enroll,
        })
        .to_string()
    }

    /// Drop what no longer says anything.
    fn tidy(&mut self, now: u64) {
        self.ended.retain(|_, at| *at + ENDED_KEPT_SECS > now);
        self.enroll.retain(|_, until| *until > now);
    }
}

// ------------------------------------------------------- what is saved ----

fn invalid<T>(m: impl Into<String>) -> Result<T, String> {
    Err(m.into())
}

fn id_ok(s: &str) -> bool {
    (1..=80).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn provider_ok(s: &str) -> bool {
    s == "oauth" || s.strip_prefix("oauth:").is_some_and(|p| (1..=32).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'))
}

fn person(sel: &str, groups: Option<&[Group]>) -> Result<String, String> {
    let sel = sel.trim();
    if sel == "everyone" {
        return Ok(sel.into());
    }
    let (kind, value) = sel.split_once(':').map(|(k, v)| (k, v.trim())).unwrap_or((sel, ""));
    let out = match kind {
        "user" if id_ok(value) => value.to_string(),
        "email" => {
            let v = value.to_lowercase();
            let ok = v.len() <= 254 && v.split_once('@').is_some_and(|(a, b)| !a.is_empty() && !b.is_empty() && !b.contains('@')) && !v.chars().any(|c| c.is_whitespace() || c.is_control());
            if !ok {
                return invalid(format!("'{value}' is not an e-mail address"));
            }
            v
        }
        "domain" => {
            let d = crate::dns::wire::normalize_name(value.trim_start_matches('@')).map_err(|e| format!("domain '{value}': {e}"))?;
            if d.is_empty() || d.contains('*') {
                return invalid(format!("'{value}' is not a domain"));
            }
            d
        }
        "role" if value == "admin" || value == "user" => value.to_string(),
        "group" => match groups {
            None => return invalid("a group cannot hold another group"),
            Some(list) if list.iter().any(|g| g.id == value) => value.to_string(),
            Some(_) => return invalid(format!("there is no group '{value}'")),
        },
        _ => return invalid(format!("'{sel}' names nobody: everyone, user:, email:, domain:, role:admin, role:user or group:")),
    };
    Ok(format!("{kind}:{out}"))
}

fn place(sel: &str) -> Result<String, String> {
    match sel.trim().split_once(':').map(|(k, v)| (k, v.trim())) {
        Some(("country", cc)) if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()) => Ok(format!("country:{}", cc.to_ascii_uppercase())),
        Some(("ip", net)) => {
            let (ip, bits) = crate::items::parse_net(net).ok_or_else(|| format!("'{net}' is not an address or network"))?;
            let masked: IpAddr = match ip {
                IpAddr::V4(a) => IpAddr::V4((u32::from(a) & u32::MAX.checked_shl(32 - bits as u32).unwrap_or(0)).into()),
                IpAddr::V6(a) => IpAddr::V6((u128::from(a) & u128::MAX.checked_shl(128 - bits as u32).unwrap_or(0)).into()),
            };
            Ok(format!("ip:{masked}/{bits}"))
        }
        _ => invalid(format!("'{sel}' is no place: country:CN or ip:192.0.2.0/24")),
    }
}

fn list(what: &str, given: &[String], check: impl Fn(&str) -> Result<String, String>) -> Result<Vec<String>, String> {
    if given.len() > MAX_ENTRIES {
        return invalid(format!("{what}: at most {MAX_ENTRIES} entries"));
    }
    let mut out: Vec<String> = Vec::new();
    for g in given {
        let v = check(g).map_err(|e| format!("{what}: {e}"))?;
        if !out.contains(&v) {
            out.push(v);
        }
    }
    Ok(out)
}

fn name_of(what: &str, name: &str) -> Result<String, String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 || name.chars().any(char::is_control) {
        return invalid(format!("{what} needs a name of at most 64 characters"));
    }
    Ok(name.to_string())
}

const METHODS: [&str; 6] = ["password", "passkey", "qr", "qr:phone", "qr:code", "qr:auto"];
const STEPS: [&str; 3] = ["totp", "passkey", "password"];

/// Check rules and groups about to be saved, and put them in order. Ids they lack are made.
pub fn validate(rules: &mut [Rule], groups: &mut [Group]) -> Result<(), String> {
    if rules.len() > MAX_RULES {
        return invalid(format!("at most {MAX_RULES} rules"));
    }
    if groups.len() > MAX_GROUPS {
        return invalid(format!("at most {MAX_GROUPS} groups"));
    }
    let mut ids = BTreeSet::new();
    let mut id = |given: &mut String| -> Result<(), String> {
        if given.is_empty() {
            *given = uuid::Uuid::new_v4().simple().to_string()[..16].to_string();
        }
        if !id_ok(given) {
            return invalid(format!("'{given}' is not an id"));
        }
        if !ids.insert(given.clone()) {
            return invalid(format!("the id '{given}' is there twice"));
        }
        Ok(())
    };
    for g in groups.iter_mut() {
        id(&mut g.id)?;
        g.name = name_of("a group", &g.name)?;
        g.members = list(&format!("group '{}'", g.name), &g.members, |s| person(s, None))?;
        if g.members.is_empty() {
            return invalid(format!("group '{}' is empty", g.name));
        }
    }
    for r in rules.iter_mut() {
        id(&mut r.id)?;
        r.name = name_of("a rule", &r.name)?;
        let what = format!("rule '{}'", r.name);
        let at = |field: &str| format!("{what}, {field}");
        r.apps = list(&at("apps"), &r.apps, |a| {
            let a = a.trim();
            let known = a == "*" || a == AUTH_PAGES || a.strip_prefix("client:").or_else(|| a.strip_prefix("access:")).is_some_and(id_ok);
            if known { Ok(a.to_string()) } else { invalid(format!("'{a}' is no app: *, auth, client:<id> or access:<id>")) }
        })?;
        if r.apps.iter().any(|a| a == "*") {
            r.apps = vec!["*".into()];
        }
        if r.apps.is_empty() {
            return invalid(format!("{what} names no app"));
        }
        r.who = list(&at("who"), &r.who, |s| person(s, Some(groups)))?;
        if r.who.is_empty() {
            return invalid(format!("{what} names nobody"));
        }
        r.except = list(&at("except"), &r.except, |s| person(s, Some(groups)))?;
        if r.except.iter().any(|s| s == "everyone") {
            return invalid(format!("{what} is about nobody: everyone is excepted"));
        }
        r.methods = list(&at("methods"), &r.methods, |m| {
            let m = m.trim();
            if METHODS.contains(&m) || provider_ok(m) { Ok(m.to_string()) } else { invalid(format!("'{m}' is no way of signing in")) }
        })?;
        r.from = list(&at("from"), &r.from, place)?;
        r.from_outside &= !r.from.is_empty();
        r.action = r.action.trim().to_string();
        if ![ALLOW, REQUIRE, BLOCK].contains(&r.action.as_str()) {
            return invalid(format!("{what}: the action is allow, require or block"));
        }
        if r.action != REQUIRE {
            (r.steps, r.steps_all, r.step_max_age) = (Vec::new(), false, 0);
            continue;
        }
        r.steps = list(&at("steps"), &r.steps, |s| {
            let s = s.trim();
            if STEPS.contains(&s) || provider_ok(s) { Ok(s.to_string()) } else { invalid(format!("'{s}' is no step")) }
        })?;
        if r.steps.is_empty() {
            return invalid(format!("{what} asks for a step and names none"));
        }
        if r.step_max_age != 0 && !(60..=MAX_STEP_AGE).contains(&r.step_max_age) {
            return invalid(format!("{what}: a passed step counts for 60 seconds to {} days (0: as long as the sign-in)", MAX_STEP_AGE / 86400));
        }
        // the way they signed in is no second step: a rule that takes nothing else can never be met
        let stuck = |m: &String| {
            let same = |s: &String| s == m && s != "passkey" && s != "oauth";
            if r.steps_all { r.steps.iter().any(same) } else { r.steps.iter().all(same) }
        };
        if let Some(m) = r.methods.iter().find(|m| stuck(m)) {
            return invalid(format!("{what} can never be met: whoever signs in with '{m}' would have to pass '{m}' once more. Name another step, or refuse that way of signing in"));
        }
    }
    Ok(())
}

/// `3600`, or a duration such as `12h`.
pub fn seconds(v: &Value) -> Option<u64> {
    v.as_u64().or_else(|| parse_duration(v.as_str()?))
}

// -------------------------------------------------- the configuration ----

/// Change the rules in the configuration, in one write with what hangs on
/// them: the stored switch of the auth service (see the module notes).
pub fn change(d: &mut Data, clock: &crate::sync::clock::HlcClock, node: &str, by: &str, f: impl FnOnce(&mut AccessRules) -> Result<(), StoreError>) -> Result<AccessRules, StoreError> {
    let mut rules = d.access_rules.clone().unwrap_or_default();
    let auth_on = crate::workers::auth_service::is_on(d);
    f(&mut rules)?;
    rules.tidy(super::unix_now());
    rules.version += 1;
    rules.modified_on = crate::store::now();
    rules.modified_by = by.to_string();
    Ok(put(d, clock, node, rules, auth_on))
}

/// Write the rules and, with them, whether the auth service is on.
pub fn put(d: &mut Data, clock: &crate::sync::clock::HlcClock, node: &str, mut rules: AccessRules, auth_on: bool) -> AccessRules {
    let hidden = auth_on && rules.active();
    rules.auth_on = hidden;
    d.local_rev = d.local_rev.saturating_add(1);
    rules.sync = clock.stamp(node, false, d.local_rev);
    d.access_rules = Some(rules.clone());
    crate::workers::auth_service::store_switch(d, clock, node, auth_on && !hidden);
    rules
}

// ------------------------------------------------------ the decision log ----

/// One line of the log: who asked for what, and what came of it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Note {
    /// Unix milliseconds.
    pub at: u64,
    /// `in`, `step` (asked for one more), `passed` (it was), `refused`.
    pub what: String,
    pub uid: String,
    /// Their name or address.
    pub name: String,
    /// `client:<id>`, `access:<id>`, `auth`.
    pub app: String,
    pub first: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub steps: Vec<String>,
    /// The rule that decided; empty: none.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rule: String,
    /// Why, where there is more to say: `block`, `unknown:<what>`, `app` (the app's own settings), `none` (no such step on the account), `cut`.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub why: String,
    pub ip: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub country: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ua: String,
}

/// The most lines a node keeps, and an answer holds.
pub const LOG_KEPT: usize = 2000;
pub const LOG_ANSWER: usize = 500;
/// The same refusal of the same visitor is told once in this time.
const SAID_FOR_MS: u64 = 5 * 60_000;

/// What this node decided lately, newest last.
#[derive(Default)]
pub struct Log {
    lines: std::collections::VecDeque<Note>,
    dirty: bool,
}

impl Log {
    pub fn add(&mut self, mut n: Note) {
        n.at = if n.at == 0 { crate::sync::clock::unix_ms() } else { n.at };
        n.ua = n.ua.chars().take(200).collect();
        n.name = n.name.chars().take(100).collect();
        if n.what != "in" && n.what != "passed" {
            let same = |o: &Note| (&o.what, &o.uid, &o.app, &o.rule, &o.why, &o.ip, &o.first) == (&n.what, &n.uid, &n.app, &n.rule, &n.why, &n.ip, &n.first);
            if self.lines.iter().rev().take_while(|o| o.at + SAID_FOR_MS > n.at).any(same) {
                return;
            }
        }
        if self.lines.len() >= LOG_KEPT {
            self.lines.pop_front();
        }
        self.lines.push_back(n);
        self.dirty = true;
    }

    /// Newest first, of one person or everybody.
    pub fn latest(&self, uid: Option<&str>, limit: usize) -> Vec<Note> {
        self.lines.iter().rev().filter(|n| uid.is_none_or(|u| n.uid == u)).take(limit.min(LOG_ANSWER)).cloned().collect()
    }

    pub fn load(&mut self, path: &std::path::Path) {
        if let Some(lines) = std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok()) {
            self.lines = lines;
        }
    }

    /// What to write down, if anything is new.
    pub fn take_unsaved(&mut self) -> Option<Vec<u8>> {
        std::mem::take(&mut self.dirty).then(|| serde_json::to_vec(&self.lines).unwrap_or_default())
    }
}

#[cfg(test)]
mod tests;
