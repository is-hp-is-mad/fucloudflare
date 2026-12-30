//! The account's sign-in rules (crate::edge::access::rules) in the API:
//! reading and saving them, what a set of rules would do to whom before it is
//! saved, trying one sign-in out, the accounts and what each has open, and
//! the log of what was decided. The administrators' alone, like the rest of
//! `/access` (`permitted`).
//!
//! What must not happen is a rule that shuts out whoever could take it back.
//! So saving asks the auth service who there is and what each could sign in
//! with, goes through every way in of every administrator, and refuses where
//! none is left (`confirm` saves all the same). Whatever the rules say, the
//! panel's own sign-in (an e-mail address and a password kept by the panel,
//! not by the auth service) and the node's API token are never under them:
//! that is the way back in.

use super::*;
use crate::edge::access::rules::{self, AccessRules, Decision, Effect, Facts, Group, Rule, Sign, ALLOW, AUTH_PAGES, BLOCK, REQUIRE};
use std::collections::{BTreeMap, BTreeSet};

/// The app the panel signs in with at the auth service, unless its single
/// sign-on is set up with another ([`panel_ref`]).
pub(super) const PANEL_CLIENT: &str = "dashboard-fucloudflare";
/// Saving was refused for what it would do; `confirm` saves it all the same.
const NEEDS_CONFIRM: u32 = 1210;
/// The rules were changed by somebody else meanwhile.
const CHANGED: u32 = 1211;
/// At most so many people × apps are told of one by one.
const TOLD: usize = 400;

pub(super) fn routes() -> Router<Arc<ApiState>> {
    Router::new()
        .route("/access/rules", get(get_rules).put(put_rules))
        .route("/access/rules/check", post(check_rules))
        .route("/access/rules/test", post(test_rules))
        .route("/access/people", get(people))
        .route("/access/people/{id}/sessions", get(person_sessions))
        .route("/access/people/{id}/end", post(end_person))
        .route("/access/people/{id}/enroll", post(enroll_person))
        .route("/access/log", get(log))
}

/// An account of the auth service, with what it could show.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub(super) struct Person {
    id: String,
    email: String,
    username: String,
    role: String,
    password: bool,
    totp: bool,
    passkeys: u64,
    providers: Vec<String>,
    qr_codes: u64,
    qr_auto: u64,
    emails: Vec<String>,
}

impl Person {
    fn label(&self) -> &str {
        [&self.username, &self.email, &self.id].into_iter().find(|s| !s.is_empty()).map_or("", |s| s)
    }

    /// The ways this account can sign in now.
    fn methods(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.password {
            out.push("password".to_string());
        }
        if self.passkeys > 0 {
            out.push("passkey".into());
        }
        out.extend(self.providers.iter().map(|p| format!("oauth:{p}")));
        // (a code confirmed on a phone that got in one of those ways)
        if !out.is_empty() {
            out.push("qr:phone".into());
        }
        if self.qr_codes > self.qr_auto {
            out.push("qr:code".into());
        }
        if self.qr_auto > 0 {
            out.push("qr:auto".into());
        }
        out
    }

    /// The steps it could pass after signing in with `first`.
    fn steps(&self, first: &str) -> Vec<String> {
        let mut out = Vec::new();
        if self.totp {
            out.push("totp".to_string());
        }
        if self.passkeys > 0 {
            out.push("passkey".into());
        }
        if self.password && first != "password" {
            out.push("password".into());
        }
        out.extend(self.providers.iter().map(|p| format!("oauth:{p}")).filter(|p| p != first));
        out
    }

    fn facts(&self, first: &str, now: u64) -> Facts {
        let role = if self.role.is_empty() { "user" } else { &self.role };
        Facts {
            uid: self.id.clone(),
            sign: Sign { first: first.into(), at: now, role: role.into(), emails: self.emails.clone(), ..Default::default() },
            ip: None,
            country: String::new(),
        }
    }
}

/// What a way in comes to, as the panel shows it: `ok`, `step` (with those it
/// could pass), `lack` (a step it has not set up), `block`, `where` (it
/// depends on where from) or `unknown`.
fn outcome(rules: &AccessRules, p: &Person, d: &Decision) -> (&'static str, Vec<String>) {
    match d.effect {
        Effect::None | Effect::Allow | Effect::Passed => ("ok", Vec::new()),
        Effect::Block => ("block", Vec::new()),
        Effect::Unknown if d.lacking == "from" => ("where", Vec::new()),
        Effect::Unknown => ("unknown", Vec::new()),
        Effect::Step => {
            let have = |step: &String, first: &str| p.steps(first).iter().any(|h| h == step || (step == "oauth" && h.starts_with("oauth:")));
            // (the way in itself was taken off `missing` where it does not count)
            let all = rules.rule(&d.rule).is_some_and(|r| r.steps_all);
            let (ready, lack): (Vec<String>, Vec<String>) = d.missing.iter().cloned().partition(|s| have(s, ""));
            if if all { lack.is_empty() } else { !ready.is_empty() } { ("step", ready) } else { ("lack", if all { lack } else { d.missing.clone() }) }
        }
    }
}

/// [`outcome`] of signing in with `first` to the app under `refs`.
fn way_in(rules: &AccessRules, p: &Person, first: &str, refs: &[&str], now: u64) -> (&'static str, Vec<String>, String) {
    let d = rules::decide(rules, &p.facts(first, now), refs, now);
    let (mut what, mut steps) = outcome(rules, p, &d);
    if what == "step" {
        // a step that is the very way they came does not count
        let can = p.steps(first);
        let ok = |s: &String| can.iter().any(|h| h == s || (s == "oauth" && h.starts_with("oauth:")));
        let all = rules.rule(&d.rule).is_some_and(|r| r.steps_all);
        if if all { !steps.iter().all(ok) } else { !steps.iter().any(ok) } {
            (what, steps) = ("lack", d.missing.iter().filter(|s| !ok(s)).cloned().collect());
        } else {
            steps.retain(ok);
        }
    }
    (what, steps, d.rule)
}

/// The panel as the rules name it.
fn panel_ref(st: &ApiState) -> String {
    let c = st.accounts.oauth_config().client_id;
    format!("client:{}", if c.trim().is_empty() { PANEL_CLIENT } else { c.trim() })
}

/// The names an app goes by: an Access application is one of Access's client.
fn refs_of<'a>(app: &'a str, access: &'a str) -> Vec<&'a str> {
    if app.starts_with("access:") { vec![access, app] } else { vec![app] }
}

fn access_ref(st: &ApiState) -> String {
    format!("client:{}", st.store.access_settings().map(|s| s.client_id).filter(|c| !c.is_empty()).unwrap_or_else(|| ACCESS_CLIENT_ID.into()))
}

async fn all_people(st: &Arc<ApiState>) -> Result<(Vec<Person>, Value), ApiError> {
    let mut v = auth_service_call(st, json!({ "action": "rules-people" })).await?;
    let people = serde_json::from_value(v["people"].clone()).map_err(|e| bad(format!("the sign-in service's list of accounts: {e}")))?;
    v.as_object_mut().map(|o| o.remove("ok"));
    Ok((people, v))
}

/// The nodes that run a build from before there were rules, by name.
fn nodes_without(st: &ApiState) -> Vec<String> {
    let (me, version) = (st.node(), st.store.version());
    let knows = |name: &str| st.fleet.status(name, &version).is_some_and(|p| p["status"]["access_rules"].as_u64().unwrap_or(0) >= 1);
    st.store.list_nodes().iter().filter(|n| n.enabled && !n.name.eq_ignore_ascii_case(&me) && !knows(&n.name)).map(|n| n.name.clone()).collect()
}

/// What saving `next` would do, and to whom.
struct Checked {
    /// Reasons to ask before saving, as codes with their details.
    problems: Vec<Value>,
    affected: Vec<Value>,
    more: bool,
    people: usize,
}

impl Checked {
    fn view(&self) -> Value {
        json!({ "problems": self.problems, "affected": self.affected, "affected_more": self.more, "people": self.people })
    }
}

async fn check(st: &Arc<ApiState>, next: &AccessRules) -> Checked {
    let mut out = Checked { problems: Vec::new(), affected: Vec::new(), more: false, people: 0 };
    if !next.active() {
        return out;
    }
    let old = nodes_without(st);
    if !old.is_empty() {
        out.problems.push(json!({ "code": "nodes_without_rules", "nodes": old }));
    }
    let people = match all_people(st).await {
        // (one that ran out of room is not the list to go by; one without anybody to run
        // it says nothing of whether an administrator could still get in)
        Ok((p, v)) => {
            if v["more"] == true {
                out.problems.push(json!({ "code": "people_unknown" }));
            } else if !p.iter().any(|p| p.role == "admin") {
                out.problems.push(json!({ "code": "no_administrators" }));
            }
            p
        }
        Err(e) => {
            tracing::warn!("access rules: the sign-in service did not list its accounts: {}", e.2);
            out.problems.push(json!({ "code": "people_unknown" }));
            return out;
        }
    };
    out.people = people.len();
    let access = access_ref(st);
    let now = crate::edge::access::unix_now();
    let mut apps: BTreeSet<String> = next.scopes().into_iter().filter(|a| a != "client:").collect();
    let panel = panel_ref(st);
    apps.insert(panel.clone());
    for app in &apps {
        let refs = refs_of(app, &access);
        let (mut admins, mut admins_in) = (0, 0);
        for p in &people {
            let mut open = false;
            let mut ways = Vec::new();
            let mut touched = false;
            for m in p.methods() {
                let (what, steps, rule) = way_in(next, p, &m, &refs, now);
                // (confirming a code takes a session that meets every rule itself: no way in of its own)
                open |= matches!(what, "ok" | "step") && !matches!(m.as_str(), "qr:phone" | "qr:code");
                touched |= what != "ok";
                ways.push(json!({ "method": m, "what": what, "steps": steps, "rule": rule }));
            }
            if p.role == "admin" && !ways.is_empty() {
                admins += 1;
                admins_in += usize::from(open);
            }
            if touched {
                if out.affected.len() < TOLD {
                    out.affected.push(json!({ "id": p.id, "name": p.label(), "admin": p.role == "admin", "app": app, "ways": ways, "no_way_in": !open }));
                } else {
                    out.more = true;
                }
            }
        }
        // the panel's rules can be taken back only by who gets into the panel, or these pages
        if admins > 0 && admins_in == 0 && (app == AUTH_PAGES || *app == panel) {
            out.problems.push(json!({ "code": "no_admin", "app": app }));
        }
    }
    out
}

fn view(st: &ApiState) -> Value {
    let r = st.store.with_data(rules::of);
    let svc = st.store.auth_service();
    let on = svc.as_ref().is_some_and(|s| s.enabled);
    let issuer = st.store.snapshot().auth_issuer.clone();
    let same = |i: &str| issuer.as_deref().is_some_and(|x| x == i.trim().trim_end_matches('/'));
    let access = st.store.access_settings();
    let sso = st.accounts.oauth_config();
    json!({
        "version": r.version,
        "rules": r.rules,
        "groups": r.groups,
        "active": r.active(),
        "enroll": r.enroll,
        "ended": r.ended,
        "modified_on": r.modified_on,
        "modified_by": r.modified_by,
        "auth_service": { "on": on, "host": svc.map(|s| s.host).unwrap_or_default() },
        // whose sign-ins the rules can tell apart
        "access_uses_it": access.as_ref().is_some_and(|s| same(&s.issuer)),
        "access_client": access_ref(st),
        "panel_client": panel_ref(st),
        "panel_uses_it": sso.enabled && same(&sso.issuer_url),
        "nodes_without_rules": if r.active() { nodes_without(st) } else { Vec::new() },
    })
}

async fn get_rules(State(st): St) -> ApiResult {
    ok(view(&st))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RulesBody {
    #[serde(default)]
    version: Option<u64>,
    rules: Vec<Rule>,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    confirm: bool,
}

impl RulesBody {
    fn checked(bytes: &Bytes) -> Result<RulesBody, ApiError> {
        let mut b: RulesBody = body(bytes)?;
        rules::validate(&mut b.rules, &mut b.groups).map_err(bad)?;
        Ok(b)
    }

    fn over(&self, st: &ApiState) -> AccessRules {
        AccessRules { rules: self.rules.clone(), groups: self.groups.clone(), ..st.store.with_data(rules::of) }
    }
}

/// `PUT /access/rules`: the whole list, in order. `version`: the one it was
/// made from (left out: whatever is there is replaced). What would shut every
/// administrator out, or not hold on every node, is refused with 409 and what
/// was found, unless `confirm`.
async fn put_rules(State(st): St, Extension(who): Who, bytes: Bytes) -> Result<Response, ApiError> {
    let b = RulesBody::checked(&bytes)?;
    let checked = check(&st, &b.over(&st)).await;
    if !checked.problems.is_empty() && !b.confirm {
        let body = json!({
            "success": false,
            "errors": [{ "code": NEEDS_CONFIRM, "message": "these rules need a confirmation: see result.problems, and send confirm: true to save them all the same" }],
            "messages": [],
            "result": checked.view(),
        });
        return Ok((StatusCode::CONFLICT, Json(body)).into_response());
    }
    let by = if who.email.is_empty() { "API".to_string() } else { who.email.clone() };
    let version = b.version;
    st.store
        .change_access_rules(by, move |r| {
            if version.is_some_and(|v| v != r.version) {
                return Err(StoreError::Conflict("version".into()));
            }
            (r.rules, r.groups) = (b.rules, b.groups);
            Ok(())
        })
        .await
        .map_err(|e| match e {
            StoreError::Conflict(m) if m == "version" => ApiError(StatusCode::CONFLICT, CHANGED, "the rules were changed by somebody else meanwhile: load them again".into()),
            e => e.into(),
        })?;
    wake_push(&st);
    let mut v = view(&st);
    v["check"] = checked.view();
    Ok(ok(v)?.into_response())
}

/// `POST /access/rules/check`: what these rules would do; nothing is saved.
async fn check_rules(State(st): St, bytes: Bytes) -> ApiResult {
    let b = RulesBody::checked(&bytes)?;
    ok(check(&st, &b.over(&st)).await.view())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TestBody {
    user_id: String,
    /// As in a rule: `auth`, `client:<id>` or `access:<id>`.
    app: String,
    #[serde(default)]
    method: String,
    /// The steps passed already.
    #[serde(default)]
    steps: Vec<String>,
    #[serde(default)]
    ip: String,
    /// Empty: as the address says.
    #[serde(default)]
    country: String,
    /// Rules to try instead of the saved ones.
    #[serde(default)]
    rules: Option<Vec<Rule>>,
    #[serde(default)]
    groups: Option<Vec<Group>>,
}

/// `POST /access/rules/test`: this account, signed in this way, on the way to
/// this app: what happens, which rule decides, and what each rule says. Asks
/// the app's own settings too. Nobody is signed in and nothing is saved.
async fn test_rules(State(st): St, bytes: Bytes) -> ApiResult {
    let mut b: TestBody = body(&bytes)?;
    let mut r = st.store.with_data(rules::of);
    if let Some(list) = b.rules.take() {
        (r.rules, r.groups) = (list, b.groups.take().unwrap_or_default());
        rules::validate(&mut r.rules, &mut r.groups).map_err(bad)?;
    }
    let ip = match b.ip.trim() {
        "" => None,
        s => Some(s.parse::<std::net::IpAddr>().map_err(|_| bad(format!("'{s}' is not an address")))?),
    };
    let country = match b.country.trim() {
        "" => ip.map(|ip| st.edge.country_of(ip)).unwrap_or_default(),
        c => c.to_ascii_uppercase(),
    };
    let (people, _) = all_people(&st).await?;
    let p = people.into_iter().find(|p| p.id == b.user_id).ok_or_else(|| ApiError(StatusCode::NOT_FOUND, 1000, "there is no such account".into()))?;
    let access = access_ref(&st);
    let now = crate::edge::access::unix_now();
    let mut facts = p.facts(b.method.trim(), now);
    (facts.ip, facts.country) = (ip, country.clone());
    facts.sign.steps = b.steps.iter().map(|s| (s.clone(), now)).collect::<BTreeMap<_, _>>();
    let refs = refs_of(&b.app, &access);
    let d = rules::decide(&r, &facts, &refs, now);
    let have = p.steps(&facts.sign.first);
    let lack: Vec<&String> = d.missing.iter().filter(|s| !have.iter().any(|h| h == *s || (*s == "oauth" && h.starts_with("oauth:")))).collect();
    // what the app says for itself, asked before the rules
    let client = match b.app.strip_prefix("client:") {
        Some(c) => Some(c.to_string()),
        None if b.app.starts_with("access:") => access.strip_prefix("client:").map(str::to_string),
        None => None,
    };
    let own = match client {
        Some(c) => Some(auth_service_call(&st, json!({ "action": "rules-check", "user_id": p.id, "client_id": c, "first": facts.sign.first, "steps": b.steps })).await?),
        None => None,
    };
    let snap = st.store.snapshot();
    let application = b.app.strip_prefix("access:").map(|id| {
        let found = snap.zones.values().flat_map(|z| z.access.iter()).find(|a| a.meta.id == id);
        found.map_or(json!({ "found": false }), |a| {
            let admits = match a.decision.as_str() {
                "bypass" => true,
                "allow" => {
                    // (the groups an account comes with are what the provider's claims say: its role, unless set otherwise)
                    let groups = if a.groups_claim == "role" { vec![facts.sign.role.clone()] } else { Vec::new() };
                    let email = p.emails.iter().find(|e| **e == p.email.to_lowercase()).cloned().unwrap_or_default();
                    a.admits(&crate::edge::access::app::Identity { sub: p.id.clone(), email, name: String::new(), groups })
                }
                _ => false,
            };
            json!({ "found": true, "name": a.name, "decision": a.decision, "admits": admits })
        })
    });
    ok(json!({
        "effect": d.effect.as_str(), "rule": d.rule, "missing": d.missing, "lacking": d.lacking, "lack": lack, "steps_at_hand": have,
        "country": country, "may_enroll": r.may_enroll(&p.id, now),
        "rules": rules::explain(&r, &facts, &refs),
        "app": own, "application": application,
    }))
}

/// `GET /access/people`: the auth service's accounts, the ways each can sign
/// in and the steps it has, with what the rules keep of it.
async fn people(State(st): St) -> ApiResult {
    let (list, mut v) = all_people(&st).await?;
    let r = st.store.with_data(rules::of);
    let now = crate::edge::access::unix_now();
    if let Some(items) = v["people"].as_array_mut() {
        for (o, p) in items.iter_mut().zip(&list) {
            o["methods"] = json!(p.methods());
            o["enroll_until"] = json!(r.enroll.get(&p.id).filter(|t| **t > now));
            o["ended_at"] = json!(r.ended.get(&p.id));
        }
    }
    ok(v)
}

async fn person_sessions(State(st): St, Path(id): Path<String>) -> ApiResult {
    let v = auth_service_call(&st, json!({ "action": "person-sessions", "user_id": id })).await?;
    ok(v["sessions"].clone())
}

fn person_id(id: &str) -> Result<(), ApiError> {
    if id.is_empty() || id.len() > 80 || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)) {
        return Err(bad("not an account id"));
    }
    Ok(())
}

/// `POST /access/people/{id}/end`: everything this account opened up to now is
/// over: its sessions at the auth service, the tokens apps hold, its Access
/// sessions on every site and its panel sessions through single sign-on.
/// (An app's own session, kept by the app, is the app's to end.)
async fn end_person(State(st): St, Extension(who): Who, Path(id): Path<String>) -> ApiResult {
    person_id(&id)?;
    let now = crate::edge::access::unix_now();
    let key = id.clone();
    st.store.change_access_rules(who.email.clone(), move |r| {
        r.ended.insert(key, now);
        Ok(())
    }).await?;
    wake_push(&st);
    ok(json!({ "id": id, "ended_at": now }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EnrollBody {
    /// 0: no longer.
    seconds: Value,
}

/// `POST /access/people/{id}/enroll`: for so long the account may set up a
/// step that a rule asks for and it does not have.
async fn enroll_person(State(st): St, Extension(who): Who, Path(id): Path<String>, bytes: Bytes) -> ApiResult {
    person_id(&id)?;
    let b: EnrollBody = body(&bytes)?;
    let secs = rules::seconds(&b.seconds).filter(|s| *s <= rules::MAX_ENROLL_SECS).ok_or_else(|| bad(format!("'seconds' is at most {} (7 days); 0 ends it", rules::MAX_ENROLL_SECS)))?;
    let until = (secs > 0).then(|| crate::edge::access::unix_now() + secs);
    let key = id.clone();
    st.store.change_access_rules(who.email.clone(), move |r| {
        match until {
            Some(t) => r.enroll.insert(key, t),
            None => r.enroll.remove(&key),
        };
        Ok(())
    }).await?;
    wake_push(&st);
    ok(json!({ "id": id, "enroll_until": until }))
}

/// This node's side of the log (`uid`, `limit`), newest first.
pub(super) fn own_log(st: &ApiState, q: &HashMap<String, String>) -> Value {
    let limit = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(100);
    let uid = q.get("uid").map(String::as_str).filter(|u| !u.is_empty());
    json!({ "log": st.edge.access_log.lock().unwrap().latest(uid, limit) })
}

/// `GET /access/log`: what was decided lately. Every node keeps what it
/// decided itself (2000 lines) and tells no other; with `fleet=1` (or
/// `node=NAME`) they are asked now, and each line says its `node`.
async fn log(State(st): St, Query(mut q): Params) -> ApiResult {
    let (fleet, only) = (crate::fleetview::wants_fleet(&mut q).map_err(bad)?, crate::fleetview::wants_node(&mut q));
    q.retain(|k, _| k == "uid" || k == "limit");
    if let Some(uid) = q.get("uid").filter(|u| !u.is_empty()) {
        person_id(uid)?;
    }
    if !(fleet || only.is_some()) {
        return ok(own_log(&st, &q));
    }
    let limit: usize = q.get("limit").and_then(|l| l.parse().ok()).unwrap_or(100).min(rules::LOG_ANSWER);
    let mut params: Vec<(String, String)> = q.into_iter().collect();
    params.sort();
    let views = fleet_views(&st, crate::fleetview::Kind::AccessLog, &params, None, only.as_deref()).await?;
    let mut lines = Vec::new();
    let mut nodes = Vec::new();
    for (node, view) in &views {
        match view {
            Ok(v) => {
                nodes.push(json!({ "node": node }));
                for line in v["log"].as_array().into_iter().flatten() {
                    let mut line = line.clone();
                    line["node"] = json!(node);
                    lines.push(line);
                }
            }
            Err(miss) => nodes.push(json!({ "node": node, "missing": miss.as_str() })),
        }
    }
    lines.sort_by_key(|l| std::cmp::Reverse(l["at"].as_u64().unwrap_or(0)));
    lines.truncate(limit);
    ok(json!({ "log": lines, "nodes": nodes }))
}

/// Whether the rules stop a panel session that came through single sign-on at
/// the fleet's own auth service (`ip`: where it is used from now). A session
/// opened with the panel's own password, or at another provider, never.
pub(crate) fn stops(st: &ApiState, who: &Principal, ip: &str) -> bool {
    let snap = st.store.snapshot();
    let Some(r) = &snap.access_rules else { return false };
    let Some(s) = who.session_id.as_deref().and_then(|id| st.accounts.signed_on(id)) else { return false };
    let app = panel_ref(st);
    let now = crate::edge::access::unix_now();
    let (uid, sign) = match s.on {
        Some(on) => (on.sub, on.sign.unwrap_or_else(|| Sign { more: true, ..Default::default() })),
        // one from a build that kept nothing of it: if the panel signs in here,
        // whatever a rule asks cannot be told
        None => {
            let here = snap.auth_issuer.as_deref() == Some(st.accounts.oauth_config().issuer_url.trim().trim_end_matches('/'));
            let asked = r.rules.iter().any(|x| x.enabled && x.apps.iter().any(|a| a == "*" || *a == app));
            return here && (asked || r.ended.values().any(|t| s.created <= *t));
        }
    };
    if r.over(&uid, if sign.at > 0 { sign.at } else { s.created }) {
        return true;
    }
    let ip = ip.parse().ok();
    let country = ip.map(|ip| st.edge.country_of(ip)).unwrap_or_default();
    let facts = Facts { uid, sign, ip, country };
    let d = rules::decide(r, &facts, &[&app], now);
    if d.ok() {
        return false;
    }
    st.edge.access_log.lock().unwrap().add(rules::Note {
        what: if d.worth_asking() { "step" } else { "refused" }.into(),
        uid: facts.uid.clone(),
        name: who.email.clone(),
        app,
        first: facts.sign.first.clone(),
        steps: facts.sign.steps.keys().cloned().collect(),
        rule: d.rule.clone(),
        why: if d.effect == Effect::Unknown { format!("unknown:{}", d.lacking) } else { d.effect.as_str().into() },
        ip: facts.ip.map(|ip| ip.to_string()).unwrap_or_default(),
        country: facts.country.clone(),
        ..Default::default()
    });
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rules(v: Value) -> AccessRules {
        AccessRules { rules: serde_json::from_value(v).unwrap(), ..Default::default() }
    }

    #[test]
    fn a_way_in_is_told_by_what_the_account_has() {
        let p = Person { id: "u".into(), role: "admin".into(), password: true, totp: false, passkeys: 1, providers: vec!["github".into()], ..Default::default() };
        assert_eq!(p.methods(), ["password", "passkey", "oauth:github", "qr:phone"]);
        let say = |r: Value, m: &str| {
            let (what, steps, _) = way_in(&rules(json!([r])), &p, m, &["auth"], 100);
            (what, steps)
        };
        let need = |steps: Value, all: bool| json!({ "id": "r", "name": "r", "apps": ["*"], "who": ["everyone"], "action": REQUIRE, "steps": steps, "steps_all": all });
        assert_eq!(say(need(json!(["totp"]), false), "password"), ("lack", vec!["totp".to_string()]));
        assert_eq!(say(need(json!(["totp", "passkey"]), false), "password"), ("step", vec!["passkey".to_string()]));
        assert_eq!(say(need(json!(["totp", "passkey"]), true), "password"), ("lack", vec!["totp".to_string()]));
        assert_eq!(say(need(json!(["password"]), false), "password").0, "lack", "the way in is no step of its own");
        assert_eq!(say(need(json!(["oauth"]), false), "oauth:github").0, "lack");
        assert_eq!(say(need(json!(["oauth"]), false), "password"), ("step", vec!["oauth".to_string()]));
        assert_eq!(say(need(json!(["passkey"]), false), "passkey").0, "ok");
        assert_eq!(say(json!({ "id": "r", "name": "r", "apps": ["*"], "who": ["role:admin"], "action": BLOCK, "from": ["country:CN"] }), "password").0, "where");
        assert_eq!(say(json!({ "id": "r", "name": "r", "apps": ["*"], "who": ["role:admin"], "action": ALLOW }), "password").0, "ok");
    }

    use crate::api::tests::{call_raw, make_test_state};
    use http_body_util::BodyExt;

    /// The built-in auth service of a node, and a browser at it.
    /// One of these at a time: each runs the real service in a build without
    /// optimisation, which takes a processor for itself, and tests that
    /// measure time run beside them.
    static ONE: std::sync::LazyLock<Arc<tokio::sync::Mutex<()>>> = std::sync::LazyLock::new(Default::default);

    struct World {
        st: Arc<ApiState>,
        app: Router,
        dir: std::path::PathBuf,
        jar: BTreeMap<String, String>,
        _turn: tokio::sync::OwnedMutexGuard<()>,
    }

    const CSRF: &str = "csrf";
    const PANEL: &str = "client:dashboard-fucloudflare";

    impl World {
        async fn new(tag: &str) -> World {
            let turn = ONE.clone().lock_owned().await;
            let dir = std::env::temp_dir().join(format!("fucf-api-rules-{tag}-{}", uuid::Uuid::new_v4().simple()));
            let mut st = make_test_state(&dir, crate::sync::NodeRole::Peer);
            Arc::get_mut(&mut st).expect("no other handle yet").panel_host = Some("panel.example.com".into());
            st.store.create_zone("example.com").unwrap();
            let mut w = World { app: router(st.clone()), st, dir, jar: BTreeMap::new(), _turn: turn };
            w.api("PUT", "/auth_service", json!({ "enabled": true, "host": "auth.example.com" })).await.unwrap();
            w.api("PUT", "/oauth/config", json!({ "enabled": true, "issuer_url": "https://auth.example.com/", "client_id": PANEL_CLIENT, "auto_provision": true, "default_role": "admin" })).await.unwrap();
            w
        }

        /// The API as the node's own token; an error's code and result.
        async fn api(&mut self, method: &str, path: &str, body: Value) -> Result<Value, (u16, u64, Value)> {
            let body = if body.is_null() { vec![] } else { body.to_string().into_bytes() };
            let (sc, _, b) = call_raw(&mut self.app, method, &format!("/client/v4{path}"), vec![("authorization", "Bearer test-token"), ("content-type", "application/json")], body).await;
            let v: Value = serde_json::from_slice(&b).unwrap();
            if v["success"] == true { Ok(v["result"].clone()) } else { Err((sc.as_u16(), v["errors"][0]["code"].as_u64().unwrap(), v)) }
        }

        fn db(&self, sql: &str) {
            let db = self.st.store.auth_service().unwrap().d1_database_id;
            self.st.edge.d1.get().unwrap().batch(&db, vec![(sql.to_string(), vec![])]).unwrap();
        }

        /// A request to the auth service, with this browser's cookies: status, `Location` and body.
        async fn auth(&mut self, method: &str, at: &str, body: Value) -> (u16, String, String) {
            let snap = self.st.store.snapshot();
            let at = at.strip_prefix("https://auth.example.com").unwrap_or(at);
            let (path, query) = at.split_once('?').unwrap_or((at, ""));
            let cookie = self.jar.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
            let csrf = self.jar.get(CSRF).cloned().unwrap_or_default();
            let headers = [("cookie", cookie.as_str()), ("content-type", "application/json"), ("origin", "https://auth.example.com"), ("x-csrf-token", csrf.as_str()), ("user-agent", "test browser")];
            let info = crate::expr::ReqInfo {
                method: method.into(), host: "auth.example.com".into(), path: path.into(), query: query.into(), ssl: true,
                ip: Some("192.0.2.7".parse().unwrap()), country: "JP".into(),
                headers: headers.iter().filter(|(_, v)| !v.is_empty()).map(|(k, v)| (k.to_string(), v.to_string())).collect(),
                ..Default::default()
            };
            let script = snap.workers.get(crate::workers::auth_service::SCRIPT_NAME).expect("the service is on").clone();
            let body = if body.is_null() { Bytes::new() } else { Bytes::from(body.to_string()) };
            let resp = crate::workers::run(self.st.edge.clone(), snap, script, info, body).await.unwrap();
            assert!(!resp.headers().contains_key(rules::NOTE_HEADER) && !resp.headers().contains_key(rules::ENDED_HEADER), "the edge's own lines are taken off");
            for c in resp.headers().get_all("set-cookie") {
                let (k, v) = c.to_str().unwrap().split(';').next().unwrap().split_once('=').unwrap();
                self.jar.insert(k.into(), v.into());
            }
            let to = resp.headers().get("location").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
            let status = resp.status().as_u16();
            let text = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).into_owned();
            if let Some(at) = text.find("csrfToken = \"").map(|i| i + 13).or_else(|| text.find("csrf = \"").map(|i| i + 8)) {
                self.jar.insert(CSRF.into(), text[at..].split('"').next().unwrap().into());
            }
            (status, to, text)
        }

        /// To the panel through single sign-on: its session token, or where it got stuck.
        async fn to_the_panel(&mut self) -> Result<String, (u16, String, String)> {
            let (sc, h, _) = call_raw(&mut self.app, "GET", "/client/v4/auth/oauth/login", vec![], vec![]).await;
            assert_eq!(sc, StatusCode::FOUND);
            let state = h.get_all("set-cookie").iter().map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string()).find(|c| c.starts_with("fucf_oauth=")).unwrap();
            let mut at = self.auth("GET", h["location"].to_str().unwrap(), Value::Null).await;
            if let Some(i) = at.2.find("name=\"pending_id\" value=\"") {
                let pending = at.2[i + 25..].split('"').next().unwrap().to_string();
                at = self.auth("POST", "/authorize/consent", json!({ "pending_id": pending, "decision": "allow" })).await;
            }
            let Some(back) = at.1.strip_prefix("https://panel.example.com").map(str::to_string) else { return Err(at) };
            let (sc, h, _) = call_raw(&mut self.app, "GET", &back, vec![("cookie", &state)], vec![]).await;
            assert_eq!(sc, StatusCode::FOUND);
            let handoff = h.get_all("set-cookie").iter().map(|c| c.to_str().unwrap().split(';').next().unwrap().to_string()).find(|c| c.starts_with("fucf_handoff=") && c.len() > 20);
            let Some(handoff) = handoff else { return Err((0, h["location"].to_str().unwrap().into(), String::new())) };
            let (sc, _, b) = call_raw(&mut self.app, "POST", "/client/v4/auth/oauth/handoff", vec![("cookie", &handoff)], vec![]).await;
            assert_eq!(sc, StatusCode::OK, "{}", String::from_utf8_lossy(&b));
            Ok(serde_json::from_slice::<Value>(&b).unwrap()["result"]["token"].as_str().expect("a session").to_string())
        }

        /// What the panel's API says to a session, and why not.
        async fn panel(&mut self, token: &str) -> (u16, String) {
            let (sc, h, _) = call_raw(&mut self.app, "GET", "/client/v4/account", vec![("authorization", &format!("Bearer {token}")), ("x-forwarded-for", "192.0.2.7")], vec![]).await;
            (sc.as_u16(), h.get("fucf-session").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default())
        }

        async fn register(&mut self, name: &str) -> String {
            let (sc, _, b) = self.auth("POST", "/register", json!({ "email": format!("{name}@example.com"), "username": name, "password": "a long password here" })).await;
            assert_eq!(sc, 201, "{b}");
            self.db("UPDATE user_emails SET verified = 1");
            let v = self.api("GET", "/access/people", Value::Null).await.unwrap();
            v["people"].as_array().unwrap().iter().find(|p| p["username"] == name).unwrap()["id"].as_str().unwrap().to_string()
        }
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn rule(more: Value) -> Value {
        let mut r = json!({ "name": "r", "apps": [PANEL], "who": ["everyone"], "action": "require" });
        r.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
        r
    }

    /// The whole way with the real script: an account, a rule on how it signs
    /// in to the panel, the session opened before it, the authenticator, the
    /// session after it, a tighter rule, everything ended.
    #[tokio::test]
    async fn the_panels_single_sign_on_is_under_the_rules_at_every_request() {
        let mut w = World::new("panel").await;
        let uid = w.register("alice").await;
        w.db("UPDATE users SET role = 'admin'");
        let before = w.to_the_panel().await.expect("no rules: in");
        assert_eq!(w.panel(&before).await.0, 200);
        // the panel's own sign-in is under no rule: the way back in
        w.st.accounts.create_user("keeper@example.com", Role::Admin, Some("strong-pass-123"), "keeper@example.com", &Client::default()).unwrap();
        let Login::Session(own, _) = w.st.accounts.login("keeper@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("in") };

        // the only administrator lacks what the rule asks: refused until confirmed
        let r = rule(json!({ "who": [format!("user:{uid}")], "methods": ["password"], "steps": ["totp"] }));
        let (sc, code, v) = w.api("PUT", "/access/rules", json!({ "rules": [r.clone()] })).await.unwrap_err();
        assert_eq!((sc, code), (409, 1210));
        assert_eq!(v["result"]["problems"], json!([{ "code": "no_admin", "app": PANEL }]));
        assert_eq!(v["result"]["affected"][0]["ways"][0], json!({ "method": "password", "what": "lack", "steps": ["totp"], "rule": v["result"]["affected"][0]["ways"][0]["rule"] }));
        assert!(w.st.store.with_data(|d| d.access_rules.is_none()), "nothing was saved");
        let saved = w.api("PUT", "/access/rules", json!({ "rules": [r.clone()], "version": 0, "confirm": true })).await.unwrap();
        assert_eq!((saved["version"].clone(), saved["active"].clone(), saved["panel_uses_it"].clone()), (json!(1), json!(true), json!(true)));
        assert_eq!(w.api("PUT", "/access/rules", json!({ "rules": [], "version": 0 })).await.unwrap_err().1, 1211, "made from an older list");

        // the session from before does not say what the rule wants
        assert_eq!(w.panel(&before).await, (401, "rule".into()));
        assert_eq!(w.panel(&own).await.0, 200);
        let (sc, _, page) = w.to_the_panel().await.unwrap_err();
        assert!(sc == 403 && page.contains("开放设置时间"), "{sc} {page}");
        let tried = w.api("POST", "/access/rules/test", json!({ "user_id": uid, "app": PANEL, "method": "password" })).await.unwrap();
        assert_eq!((tried["effect"].clone(), tried["lack"].clone(), tried["rules"][0]["decides"].clone(), tried["app"]["listed"].clone()), (json!("step"), json!(["totp"]), json!(true), json!(true)));

        // an administrator opens the time for it, and the account sets it up
        assert_eq!(w.api("POST", &format!("/access/people/{uid}/enroll"), json!({ "seconds": 864000 })).await.unwrap_err().0, 400);
        w.api("POST", &format!("/access/people/{uid}/enroll"), json!({ "seconds": "1h" })).await.unwrap();
        let (sc, to, _) = w.to_the_panel().await.unwrap_err();
        assert!(sc == 302 && to.contains("/mfa?pending="), "{sc} {to}");
        w.auth("GET", &to, Value::Null).await;
        let (_, _, b) = w.auth("POST", "/account/totp/setup", json!({})).await;
        let secret = serde_json::from_str::<Value>(&b).unwrap()["secret"].as_str().expect(&b).to_string();
        let code = crate::auth::totp_now(&secret);
        let (sc, _, b) = w.auth("POST", "/account/totp/confirm", json!({ "code": code, "pending_id": to.split("pending=").nth(1).unwrap() })).await;
        assert_eq!(sc, 200, "{b}");
        w.api("POST", &format!("/access/people/{uid}/enroll"), json!({ "seconds": 0 })).await.unwrap();
        let after = w.to_the_panel().await.expect("in, with the step");
        assert_eq!(w.panel(&after).await.0, 200);
        assert!(w.api("POST", "/access/rules/check", json!({ "rules": [r.clone()] })).await.unwrap()["problems"].as_array().unwrap().is_empty());

        // tighter: the open session is stopped at its next request, by how, by where from, by whom
        let v = w.api("GET", "/access/rules", Value::Null).await.unwrap()["version"].clone();
        for (tight, ok) in [
            (rule(json!({ "steps": ["totp", "passkey"], "steps_all": true })), false),
            (rule(json!({ "action": "block", "from": ["ip:192.0.2.0/24"] })), false),
            (rule(json!({ "action": "block", "from": ["ip:198.51.100.0/24"] })), true),
            (rule(json!({ "action": "block", "from": ["country:CN"] })), false), // no country known here: no entry
            (rule(json!({ "action": "block", "who": ["email:alice@example.com"] })), false),
            (rule(json!({ "action": "block", "apps": ["client:other"] })), true),
        ] {
            w.api("PUT", "/access/rules", json!({ "rules": [tight.clone()], "confirm": true })).await.unwrap();
            assert_eq!(w.panel(&after).await.0, if ok { 200 } else { 401 }, "{tight}");
            assert_eq!(w.panel(&own).await.0, 200);
        }
        assert!(v.as_u64().unwrap() >= 1);

        // no rules at all, and everything it had open ended
        w.api("PUT", "/access/rules", json!({ "rules": [] })).await.unwrap();
        assert_eq!(w.panel(&after).await.0, 200);
        assert_eq!(w.api("GET", &format!("/access/people/{uid}/sessions"), Value::Null).await.unwrap().as_array().unwrap().len(), 1);
        w.api("POST", &format!("/access/people/{uid}/end"), Value::Null).await.unwrap();
        assert_eq!(w.panel(&after).await, (401, "rule".into()));
        assert_eq!(w.panel(&own).await.0, 200);
        assert_eq!(w.api("GET", &format!("/access/people/{uid}/sessions"), Value::Null).await.unwrap(), json!([]));
        assert_eq!(w.to_the_panel().await.unwrap_err().0, 200, "the sign-in page");

        // what was decided is in the log, the service's own lines among it
        let log = w.api("GET", "/access/log", Value::Null).await.unwrap()["log"].clone();
        let has = |what: &str, app: &str, why: &str| log.as_array().unwrap().iter().any(|l| l["what"] == what && l["app"] == app && l["why"].as_str().unwrap_or("") == why && l["name"] == "alice@example.com");
        assert!(has("refused", PANEL, "none") && has("in", PANEL, "") && has("step", PANEL, "step"), "{log}");
        assert_eq!(w.api("GET", "/access/log?fleet=1&limit=3", Value::Null).await.unwrap()["log"].as_array().unwrap().len(), 3);
    }

    /// A build from before there were rules reads the configuration a rule
    /// leaves: its auth service is off, so it lets nobody in past the rule.
    #[tokio::test]
    async fn an_older_build_finds_the_sign_in_service_off_while_a_rule_is_on() {
        let mut w = World::new("older").await;
        let raw = |w: &World| w.st.store.with_data(|d| d.auth_services[0].enabled);
        assert!(raw(&w));
        w.api("PUT", "/access/rules", json!({ "rules": [rule(json!({ "steps": ["totp"] }))], "confirm": true })).await.unwrap();
        assert!(!raw(&w));
        assert_eq!(w.api("GET", "/auth_service", Value::Null).await.unwrap()["enabled"], true, "this build says it as it is");
        // other settings change under it, and turning it off and on is still what it was
        w.api("PUT", "/auth_service", json!({ "vars": { "X": "1" } })).await.unwrap();
        assert!(!raw(&w) && w.st.store.auth_service().unwrap().enabled);
        w.api("PUT", "/auth_service", json!({ "enabled": false })).await.unwrap();
        assert!(!w.st.store.auth_service().unwrap().enabled);
        w.api("PUT", "/auth_service", json!({ "enabled": true })).await.unwrap();
        assert!(!raw(&w) && w.st.store.auth_service().unwrap().enabled);
        assert!(w.st.store.snapshot().workers.contains_key(crate::workers::auth_service::SCRIPT_NAME));
        assert_eq!(w.api("PUT", "/auth_service", json!({ "vars": { "FUCF_ACCESS_RULES": "{}" } })).await.unwrap_err().0, 400, "that name is fucf's own");
        w.api("PUT", "/access/rules", json!({ "rules": [] })).await.unwrap();
        assert!(raw(&w));

        // another enabled node that does not say it knows rules: asked about first
        w.api("POST", "/nodes", json!({ "name": "old", "ipv4": "192.0.2.9" })).await.unwrap();
        let (_, code, v) = w.api("PUT", "/access/rules", json!({ "rules": [rule(json!({ "steps": ["totp"] }))] })).await.unwrap_err();
        assert_eq!((code, v["result"]["problems"][0].clone()), (1210, json!({ "code": "nodes_without_rules", "nodes": ["old"] })));
        // and none of it is anybody's but the administrators'
        let editor = w.st.accounts.create_user("ed@example.com", Role::Editor, Some("strong-pass-123"), "ed@example.com", &Client::default());
        editor.unwrap();
        let Login::Session(t, _) = w.st.accounts.login("ed@example.com", "strong-pass-123", &Client::default()).unwrap() else { panic!("in") };
        for (m, p) in [("GET", "rules"), ("PUT", "rules"), ("POST", "rules/test"), ("GET", "people"), ("GET", "log"), ("POST", "people/x/end")] {
            let (sc, _, _) = call_raw(&mut w.app, m, &format!("/client/v4/access/{p}"), vec![("authorization", &format!("Bearer {t}"))], vec![]).await;
            assert_eq!(sc, StatusCode::FORBIDDEN, "{m} {p}");
        }
    }

    /// Signing out there is known here before the browser hears that it is
    /// signed out, whether or not there are rules.
    #[tokio::test]
    async fn the_real_service_tells_the_fleet_of_a_sign_out_and_of_a_session_revoked() {
        let mut w = World::new("signout").await;
        let uid = w.register("alice").await;
        let gone = |w: &World| w.st.store.with_data(|d| d.access_marks.iter().map(|m| (m.id.clone(), m.who.clone())).collect::<Vec<_>>());
        let sid = w.jar["fucf_auth_sid"].clone();
        let name = |sid: &str| format!("s{}", &sid[..14]);
        assert!(gone(&w).is_empty());
        w.auth("GET", "/account", Value::Null).await;
        let (sc, _, b) = w.auth("POST", "/logout", Value::Null).await;
        assert!(sc < 400, "{sc} {b}");
        assert_eq!(gone(&w), [(format!("gone:{}", name(&sid)), uid.clone())]);
        assert!(w.st.store.snapshot().access_gone.contains(&name(&sid)) && w.st.store.snapshot().access_rules.is_none());

        // one of two browsers revokes the other
        let sign_in = json!({ "identifier": "alice", "password": "a long password here" });
        w.jar.clear();
        w.auth("POST", "/login/password", sign_in.clone()).await;
        let first = w.jar["fucf_auth_sid"].clone();
        w.jar.clear();
        w.auth("POST", "/login/password", sign_in).await;
        w.auth("GET", "/account", Value::Null).await;
        let (sc, _, b) = w.auth("POST", "/account/session/revoke", json!({ "sid": first })).await;
        assert_eq!(sc, 200, "{b}");
        let snap = w.st.store.snapshot();
        assert!(snap.access_gone.contains(&name(&first)) && !snap.access_gone.contains(&name(&w.jar["fucf_auth_sid"])));
    }
}
