//! The built-in OAuth 2.0 / OpenID Connect provider: `workers/auth/worker.js`,
//! compiled into the binary and run on the fleet's own Workers runtime as a
//! system Worker. It behaves as the same file deployed as an ordinary Worker
//! would (same code, same KV and D1 layout, same JS tests), but it updates
//! with the binary and its settings are one account-level object.
//!
//! The settings (`AuthService`, at most one, replicated like the rest of the
//! configuration): whether it is on, its host name, its plain-text variables,
//! its secrets (write-only: the API names them, never shows them) and the ids
//! of the KV namespace and the D1 database reserved for it, both titled
//! [`STORAGE_TITLE`]. The reserved storage cannot be deleted through the
//! ordinary KV and D1 endpoints while these settings exist.
//!
//! At the edge the host is a Worker custom domain (crate::workers::domains)
//! whose script is [`SCRIPT_NAME`], a name no uploaded script can have: every
//! path of the host goes to the provider ahead of the zone's routes, and only
//! `/cdn-cgi/` stays the edge's. Binding it goes through the custom domain
//! code (proxied `AAAA 100::` record, a certificate pack when none covers the
//! name, the same refusals and the same `override_existing_dns_record`), and
//! the ordinary custom domain endpoints cannot move or remove it while the
//! service is on. The script's `env`: `ISSUER` (`https://<host>` unless a
//! variable says otherwise), `PANEL_ORIGIN` (the panel's address, when the
//! node that saved the settings has one), the variables, the secrets, and the
//! bindings `AUTH_KV` and `AUTH_DB` to the reserved storage
//! ([`AuthService::script`]).
//!
//! Migration from the provider deployed as an ordinary Worker ([`source`],
//! [`survey`], [`apply_migration`]): its `AUTH_KV` entries and its whole
//! `AUTH_DB` database are copied into the reserved storage (as ordinary
//! replicated writes), its variables into the settings, and, with
//! `move_host`, the host it serves is re-pointed to the built-in provider in
//! the same configuration change that turns it on. The old script and its
//! storage are left as they are: [`apply_rollback`] points the host back to
//! it.

use crate::edge::access::rules::RULES_VAR;
use crate::items::{WorkerRoute, WorkerScript};
use crate::store::{Data, StoreError};
use crate::sync::clock::HlcClock;
use crate::sync::SyncMeta;
use crate::workers::db::{D1Param, D1Store};
use crate::workers::domains::{self, Bind, WorkerDomain};
use crate::workers::kv::KvStore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;

/// The provider's source, as the repository has it.
pub const SOURCE: &str = include_str!("../../workers/auth/worker.js");

/// The script name the built-in provider runs under: not a name an uploaded
/// script can have (those are `a-z`, `0-9`, `-` and `_`).
pub const SCRIPT_NAME: &str = "builtin:auth";

/// The id of the one settings object.
pub const ID: &str = "auth";

/// The title of the reserved KV namespace and the name of the reserved D1
/// database, as the KV and D1 lists show them.
pub const STORAGE_TITLE: &str = "fucf-auth (built-in)";

/// The client Access signs in with, as fucf itself registers it.
pub const ACCESS_CLIENT: &str = "fucf-access";

/// The binding names the provider reads its storage from.
pub const KV_BINDING: &str = "AUTH_KV";
pub const D1_BINDING: &str = "AUTH_DB";

/// At most this many variables, and as many secrets.
pub const MAX_ENTRIES: usize = 64;

/// A variable's or a secret's value is at most this many bytes.
pub const MAX_VALUE_BYTES: usize = 4096;

/// The provider's table of OAuth clients, as `ensureSchema` in worker.js
/// makes it (word for word: a test checks that the script still has it).
pub const CLIENTS_DDL: &str = "CREATE TABLE IF NOT EXISTS oauth_clients (
      client_id TEXT PRIMARY KEY,
      client_secret_hash TEXT,
      name TEXT NOT NULL,
      redirect_uris TEXT NOT NULL,
      scopes TEXT NOT NULL DEFAULT 'openid profile email',
      require_pkce INTEGER NOT NULL DEFAULT 1,
      trusted INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL
    );";

/// The built-in provider's settings. Every field has a default, so a node
/// that knows fewer of them still reads the object.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct AuthService {
    /// Always [`ID`].
    pub id: String,
    pub enabled: bool,
    /// The switch as it was set. `enabled` is what is stored for a build
    /// that knows no sign-in rules: "off" while there are any ([`settle`]).
    /// `None`: last saved by such a build, whose `enabled` is the switch.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on: Option<bool>,
    /// Lower case, no trailing dot; in one of the fleet's zones.
    pub host: String,
    /// Plain-text variables, shown by the API.
    pub vars: BTreeMap<String, String>,
    /// Variables the API never shows (client secrets and the like).
    pub secrets: BTreeMap<String, String>,
    /// The reserved KV namespace, bound as `AUTH_KV`.
    pub kv_namespace_id: String,
    /// The reserved D1 database, bound as `AUTH_DB`.
    pub d1_database_id: String,
    /// `https://<panel host>` of the node that first saved the settings, if
    /// it had a panel host: the script's `PANEL_ORIGIN` unless a variable
    /// sets one.
    pub panel_origin: String,
    /// The script the last migration copied from, where a rollback points
    /// the host back to.
    pub migrated_from: String,
    pub created_on: String,
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl AuthService {
    /// The issuer the provider names itself by.
    pub fn issuer(&self) -> String {
        self.vars.get("ISSUER").cloned().unwrap_or_else(|| format!("https://{}", self.host))
    }

    /// The `env` variables of the script: the defaults, then the variables,
    /// then the secrets (each overriding what came before).
    pub fn env(&self) -> BTreeMap<String, String> {
        let mut env = BTreeMap::new();
        if !self.host.is_empty() {
            env.insert("ISSUER".to_string(), format!("https://{}", self.host));
        }
        if !self.panel_origin.is_empty() {
            env.insert("PANEL_ORIGIN".to_string(), self.panel_origin.clone());
        }
        env.extend(self.vars.clone());
        env.extend(self.secrets.clone());
        // set by fucf alone, for one run (crate::api::auth_service_call)
        env.remove(INTERNAL_VAR);
        // the sign-in rules come from the configuration alone (builtin_script)
        env.remove(RULES_VAR);
        env.remove(NODES_VAR);
        env
    }

    /// The script the edge runs for the host, while the service is on and
    /// has its storage.
    pub fn script(&self) -> Option<WorkerScript> {
        if !self.enabled || self.host.is_empty() || self.kv_namespace_id.is_empty() || self.d1_database_id.is_empty() {
            return None;
        }
        Some(WorkerScript {
            secret_vars: None,
            owner: None,
            name: SCRIPT_NAME.to_string(),
            script: SOURCE.to_string(),
            vars: self.env(),
            kv_bindings: BTreeMap::from([(KV_BINDING.to_string(), self.kv_namespace_id.clone())]),
            d1_bindings: BTreeMap::from([(D1_BINDING.to_string(), self.d1_database_id.clone())]),
            hyperdrive_bindings: BTreeMap::new(),
            analytics_engine_bindings: BTreeMap::new(),
            send_email_bindings: Default::default(),
            cache_options: None,
            crons: Vec::new(),
            workflow_bindings: BTreeMap::new(),
            created_on: self.created_on.clone(),
            modified_on: self.modified_on.clone(),
            sync: SyncMeta::default(),
        })
    }
}

/// The variable that carries the key of a call fucf makes to the
/// provider's administrators' API (crate::api::auth_service_call): set for
/// that one run and never otherwise, so no visitor can present the key.
pub const INTERNAL_VAR: &str = "FUCF_INTERNAL_KEY";

/// The settings, if they were ever saved, with the switch as it is: while
/// sign-in rules are on, it is kept with them and the settings say "off"
/// (crate::edge::access::rules).
pub fn current(d: &Data) -> Option<AuthService> {
    d.auth_services.iter().find(|a| a.id == ID).map(|a| AuthService { enabled: a.on.unwrap_or(a.enabled), on: None, ..a.clone() })
}

/// Make the stored switch what it has to be with the rules there are: worked
/// out from the two of them wherever they come together, so that it is the
/// same on every node in whatever order they were saved. Whether it changed.
pub fn settle(d: &mut Data) -> bool {
    let ruled = d.access_rules.as_ref().is_some_and(|r| r.active());
    let mut changed = false;
    for a in d.auth_services.iter_mut().filter(|a| a.id == ID) {
        // (an "off" from a build that knows no rules is taken as one)
        let on = a.on.unwrap_or(a.enabled);
        if a.on.is_none() && !(ruled && on) {
            continue;
        }
        let stored = on && !ruled;
        changed |= a.enabled != stored;
        (a.on, a.enabled) = (Some(on), stored);
    }
    changed
}

/// [`settle`] after the rules changed here, and told to the other nodes:
/// those with a build from before there were rules go by it.
pub fn switch(d: &mut Data, clock: &HlcClock, node: &str) {
    if settle(d) {
        d.local_rev = d.local_rev.saturating_add(1);
        let sync = clock.stamp(node, false, d.local_rev);
        for a in d.auth_services.iter_mut().filter(|a| a.id == ID) {
            a.sync = sync.clone();
        }
    }
}

/// The built-in provider's script for the snapshot (crate::store::Snapshot).
pub fn builtin_script(d: &Data) -> Option<WorkerScript> {
    let mut script = current(d).and_then(|s| s.script())?;
    // the page says that a check comes first (what asks for it is the edge: crate::edge::signin)
    if !d.deployment.as_ref().is_some_and(|dep| dep.sign_in_check_off) {
        script.vars.insert(CHECK_VAR.to_string(), "on".to_string());
    }
    let nodes = nodes_by_address(d);
    if !nodes.is_empty() {
        script.vars.insert(NODES_VAR.to_string(), json!(nodes).to_string());
    }
    let rules = crate::edge::access::rules::of(d);
    if !rules.idle() {
        script.vars.insert(RULES_VAR.to_string(), rules.for_the_script(d.access_settings.as_ref().map(|s| s.client_id.as_str()).unwrap_or_default()));
    }
    Some(script)
}

/// [`nodes_by_address`], as JSON: where a sign-in came from a node of the
/// fleet, the provider's pages say so beside the address.
pub const NODES_VAR: &str = "FUCF_NODES";

/// The fleet's own nodes by address, for whoever shows addresses to people:
/// a visitor who comes from one is a browser on that machine, or goes out
/// through a proxy there.
pub fn nodes_by_address(d: &Data) -> BTreeMap<String, String> {
    let mut by_address: BTreeMap<String, String> = BTreeMap::new();
    for n in &d.nodes {
        for ip in n.ipv4.map(|ip| ip.to_string()).into_iter().chain(n.ipv6.map(|ip| ip.to_string())) {
            // (two nodes with one address: it may be either)
            by_address.entry(ip).and_modify(|names| *names = format!("{names} / {}", n.name)).or_insert_with(|| n.name.clone());
        }
    }
    by_address
}

/// The variable that tells the provider's pages of the human check before a sign-in.
pub const CHECK_VAR: &str = "SIGN_IN_CHECK";

/// The built-in script is bound only to the service's own host, and only
/// by the service's own endpoints (which save the settings first).
pub fn check_bind(d: &Data, host: &str) -> Result<(), StoreError> {
    match current(d) {
        Some(s) if s.enabled && s.host == host => Ok(()),
        _ => Err(StoreError::Invalid(format!(
            "'{SCRIPT_NAME}' is the built-in auth service: its host is set through /auth_service"
        ))),
    }
}

/// While the service is on, its host stays its own: re-pointing it to
/// another Worker is a rollback or a disable.
pub fn check_take(d: &Data, existing: &WorkerDomain, service: &str) -> Result<(), StoreError> {
    if existing.service == SCRIPT_NAME && service != SCRIPT_NAME && current(d).is_some_and(|s| s.enabled) {
        return Err(StoreError::Conflict(format!(
            "'{}' is the host of the built-in auth service: roll it back (POST /auth_service/rollback) or disable it (PUT /auth_service) first",
            existing.hostname
        )));
    }
    Ok(())
}

/// The ordinary custom domain endpoints do not remove the service's domain.
pub fn check_unbind(d: &Data, domain_id: &str) -> Result<(), StoreError> {
    match d.worker_domains.iter().find(|w| w.meta.id == domain_id) {
        Some(w) if w.service == SCRIPT_NAME => Err(StoreError::Conflict(format!(
            "'{}' is the host of the built-in auth service: disable it (PUT /auth_service with enabled false) or roll it back instead",
            w.hostname
        ))),
        _ => Ok(()),
    }
}

/// Whether a KV namespace or D1 database id is the service's reserved
/// storage, which the ordinary endpoints do not delete.
pub fn is_reserved(d: &Data, id: &str) -> bool {
    current(d).is_some_and(|s| !id.is_empty() && (s.kv_namespace_id == id || s.d1_database_id == id))
}

/// Whether it holds the service's signing key: its reserved storage, and the
/// storage of the script it was moved from (the keys were copied, so those
/// there sign for the service still). No API token or agent touches it.
pub fn is_private(d: &Data, id: &str) -> bool {
    let moved_from = |s: &AuthService| {
        let old = d.workers.iter().find(|w| s.enabled && !s.migrated_from.is_empty() && w.name == s.migrated_from);
        old.is_some_and(|w| w.kv_bindings.get(KV_BINDING).is_some_and(|k| k == id) || w.d1_bindings.get(D1_BINDING).is_some_and(|k| k == id))
    };
    !id.is_empty() && (is_reserved(d, id) || current(d).is_some_and(|s| moved_from(&s)))
}

/// Whether the script `name` is bound to such storage: what runs there reads it.
pub fn reads_private(d: &Data, name: &str) -> bool {
    d.workers.iter().filter(|w| w.name == name).flat_map(|w| w.kv_bindings.values().chain(w.d1_bindings.values())).any(|id| is_private(d, id))
}

/// A variable or secret name, as an `env` property: a letter or `_`, then
/// letters, digits and `_`, at most 64 characters.
fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && chars.all(|c| c.is_ascii_alphanumeric() || c == '_') && name.len() <= 64
}

fn check_entry(kind: &str, name: &str, value: &str) -> Result<(), String> {
    if !valid_name(name) {
        return Err(format!("{kind} '{name}': a name is a letter or '_' followed by letters, digits and '_' (at most 64)"));
    }
    if name == KV_BINDING || name == D1_BINDING {
        return Err(format!("{kind} '{name}': that name is the binding to the reserved storage"));
    }
    if name == INTERNAL_VAR || name == RULES_VAR || name == NODES_VAR {
        return Err(format!("{kind} '{name}': that name is fucf's own"));
    }
    if value.len() > MAX_VALUE_BYTES {
        return Err(format!("{kind} '{name}': at most {MAX_VALUE_BYTES} bytes"));
    }
    if (name == "ISSUER" || name == "PANEL_ORIGIN") && !(value.starts_with("https://") || value.starts_with("http://")) {
        return Err(format!("{kind} '{name}': must be an http(s) URL"));
    }
    Ok(())
}

/// A change to the settings, as `PUT /auth_service` takes it: every field
/// may be left out (it then stays as it is), `vars` replaces all the
/// variables, and `secrets` sets each named secret to a string, or clears it
/// with `null`, leaving the others alone.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Update {
    pub enabled: Option<bool>,
    pub host: Option<String>,
    pub vars: Option<BTreeMap<String, String>>,
    pub secrets: BTreeMap<String, Option<String>>,
    /// Re-point a host that is another Worker's custom domain.
    pub override_existing_origin: bool,
    /// Replace the A, AAAA and CNAME records already at the host.
    pub override_existing_dns_record: bool,
}

fn flag(o: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("'{key}' must be true or false")),
    }
}

fn only_keys(o: &Map<String, Value>, known: &[&str]) -> Result<(), String> {
    match o.keys().find(|k| !known.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown field '{k}' (known: {})", known.join(", "))),
        None => Ok(()),
    }
}

/// Parse the body of `PUT /auth_service`.
pub fn parse_update(body: &Value) -> Result<Update, String> {
    let Value::Object(o) = body else { return Err("the body must be an object".into()) };
    only_keys(o, &["enabled", "host", "vars", "secrets", "override_existing_origin", "override_existing_dns_record"])?;
    let host = match o.get("host") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.trim().is_empty() => Some(String::new()),
        Some(Value::String(s)) => Some(domains::hostname(s)?),
        Some(_) => return Err("'host' must be a string".into()),
    };
    let vars = match o.get("vars") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => {
            if m.len() > MAX_ENTRIES {
                return Err(format!("at most {MAX_ENTRIES} variables"));
            }
            let mut out = BTreeMap::new();
            for (k, v) in m {
                let Value::String(v) = v else { return Err(format!("variable '{k}': the value must be a string")) };
                check_entry("variable", k, v)?;
                out.insert(k.clone(), v.clone());
            }
            Some(out)
        }
        Some(_) => return Err("'vars' must be an object of names to strings".into()),
    };
    let mut secrets = BTreeMap::new();
    match o.get("secrets") {
        None | Some(Value::Null) => {}
        Some(Value::Object(m)) => {
            if m.len() > MAX_ENTRIES {
                return Err(format!("at most {MAX_ENTRIES} secrets"));
            }
            for (k, v) in m {
                let value = match v {
                    Value::Null => None,
                    Value::String(s) => {
                        // (the message names the secret, never its value)
                        check_entry("secret", k, s)?;
                        Some(s.clone())
                    }
                    _ => return Err(format!("secret '{k}': the value must be a string, or null to clear it")),
                };
                if value.is_none() && !valid_name(k) {
                    return Err(format!("secret '{k}': not a valid name"));
                }
                secrets.insert(k.clone(), value);
            }
        }
        Some(_) => return Err("'secrets' must be an object of names to strings (or null to clear one)".into()),
    }
    Ok(Update {
        enabled: flag(o, "enabled")?,
        host,
        vars,
        secrets,
        override_existing_origin: flag(o, "override_existing_origin")?.unwrap_or(false),
        override_existing_dns_record: flag(o, "override_existing_dns_record")?.unwrap_or(false),
    })
}

/// Whether the settings `u` leads to are on (the service needs its storage
/// then).
pub fn turns_on(cur: Option<&AuthService>, u: &Update) -> bool {
    u.enabled.unwrap_or_else(|| cur.is_some_and(|s| s.enabled))
}

/// What a saved settings object must be: no name both a variable and a
/// secret, within the limits, and when on, a host and its storage.
fn check(s: &AuthService) -> Result<(), StoreError> {
    if let Some(name) = s.vars.keys().find(|k| s.secrets.contains_key(*k)) {
        return Err(StoreError::Invalid(format!("'{name}' is both a variable and a secret: clear one of them")));
    }
    if s.vars.len() > MAX_ENTRIES || s.secrets.len() > MAX_ENTRIES {
        return Err(StoreError::Invalid(format!("at most {MAX_ENTRIES} variables and {MAX_ENTRIES} secrets")));
    }
    if s.enabled && s.host.is_empty() {
        return Err(StoreError::Invalid("the built-in auth service needs a host before it is enabled".into()));
    }
    if s.enabled && (s.kv_namespace_id.is_empty() || s.d1_database_id.is_empty()) {
        return Err(StoreError::Invalid("the built-in auth service has no reserved storage".into()));
    }
    Ok(())
}

/// Save the settings with a fresh replication stamp.
fn save(d: &mut Data, clock: &HlcClock, node: &str, mut s: AuthService) -> AuthService {
    let ts = crate::store::now();
    s.id = ID.to_string();
    if s.created_on.is_empty() {
        s.created_on = ts.clone();
    }
    s.modified_on = ts;
    d.local_rev = d.local_rev.saturating_add(1);
    s.sync = clock.stamp(node, false, d.local_rev);
    d.tombstones.auth_services.remove(ID);
    let stored = AuthService { on: Some(s.enabled), ..s.clone() };
    match d.auth_services.iter_mut().find(|a| a.id == ID) {
        Some(slot) => *slot = stored,
        None => d.auth_services.push(stored),
    }
    settle(d);
    s
}

/// Make the custom domains of the built-in script what the settings say:
/// none while it is off, else its host alone.
fn reconcile_domain(d: &mut Data, clock: &HlcClock, node: &str, s: &AuthService, override_origin: bool, override_dns: bool) -> Result<(), StoreError> {
    let ours: Vec<(String, String)> = d.worker_domains.iter().filter(|w| w.service == SCRIPT_NAME).map(|w| (w.meta.id.clone(), w.hostname.clone())).collect();
    for (id, host) in &ours {
        if !s.enabled || *host != s.host {
            crate::store::apply_unbind_worker_domain(d, clock, node, id)?;
        }
    }
    if s.enabled && !ours.iter().any(|(_, h)| *h == s.host) {
        let bind = Bind {
            hostname: s.host.clone(),
            service: SCRIPT_NAME.to_string(),
            zone_id: None,
            zone_name: None,
            override_existing_origin: override_origin,
            override_existing_dns_record: override_dns,
        };
        crate::store::apply_bind_worker_domain(d, clock, node, &bind)?;
    }
    Ok(())
}

/// Apply `PUT /auth_service`, as one configuration change: the settings,
/// then the custom domain. `storage` is the reserved storage's ids when the
/// caller made sure of it (the service turns on); `panel_origin` the
/// panel's address on this node, kept if the settings have none yet.
pub fn apply_update(
    d: &mut Data,
    clock: &HlcClock,
    node: &str,
    u: Update,
    storage: Option<(String, String)>,
    panel_origin: Option<String>,
) -> Result<AuthService, StoreError> {
    let mut s = current(d).unwrap_or_default();
    if let Some(host) = u.host {
        s.host = host;
    }
    if let Some(vars) = u.vars {
        s.vars = vars;
    }
    for (name, value) in u.secrets {
        match value {
            Some(v) => s.secrets.insert(name, v),
            None => s.secrets.remove(&name),
        };
    }
    if let Some(on) = u.enabled {
        s.enabled = on;
    }
    if let Some((kv, db)) = storage {
        (s.kv_namespace_id, s.d1_database_id) = (kv, db);
    }
    if s.panel_origin.is_empty() {
        s.panel_origin = panel_origin.unwrap_or_default();
    }
    check(&s)?;
    let s = save(d, clock, node, s);
    reconcile_domain(d, clock, node, &s, u.override_existing_origin, u.override_existing_dns_record)?;
    Ok(s)
}

/// Try [`apply_update`] on a copy of the configuration, with stand-in ids
/// for storage that is not made yet: what would refuse the change (a host
/// outside the fleet's zones, records or another Worker in the way), found
/// before any storage is made for it.
pub fn trial_update(d: &Data, u: &Update) -> Result<(), StoreError> {
    let mut trial = d.clone();
    let storage = turns_on(current(d).as_ref(), u).then(|| ("reserved-kv".to_string(), "reserved-d1".to_string()));
    apply_update(&mut trial, &HlcClock::new(0, 0), "trial", u.clone(), storage, None).map(|_| ())
}

/// The reserved storage: the ids the settings name if both are still there,
/// else a namespace and a database titled [`STORAGE_TITLE`] that no script
/// is bound to (left from earlier settings), else new ones. Only the
/// administrators' storage is ever taken: a user may well call theirs
/// [`STORAGE_TITLE`], and must not have it become the service's.
pub fn ensure_storage(kv: &KvStore, d1: &D1Store, cur: Option<&AuthService>, workers: &[WorkerScript]) -> Result<(String, String), StoreError> {
    let bound = |id: &str| workers.iter().any(|w| w.kv_bindings.values().chain(w.d1_bindings.values()).any(|b| b == id));
    let kv_id = match cur.map(|s| s.kv_namespace_id.as_str()).filter(|id| !id.is_empty() && kv.get_namespace(id).is_some_and(|n| n.owner.is_none())) {
        Some(id) => id.to_string(),
        None => match kv.list_namespaces().into_iter().find(|n| n.title == STORAGE_TITLE && n.owner.is_none() && !bound(&n.id)) {
            Some(n) => n.id,
            None => kv.create_namespace(STORAGE_TITLE).map_err(StoreError::Conflict)?.id,
        },
    };
    let db_id = match cur.map(|s| s.d1_database_id.as_str()).filter(|id| !id.is_empty() && d1.get_database(id).is_some_and(|db| db.owner.is_none())) {
        Some(id) => id.to_string(),
        None => match d1.list_databases().into_iter().find(|db| db.name == STORAGE_TITLE && db.owner.is_none() && !bound(&db.id)) {
            Some(db) => db.id,
            None => d1.create_database(STORAGE_TITLE).map_err(StoreError::Conflict)?.id,
        },
    };
    Ok((kv_id, db_id))
}

/// The settings as the API shows them: secrets by name only.
pub fn view(d: &Data) -> Value {
    let s = current(d).unwrap_or_default();
    let domain = d.worker_domains.iter().find(|w| w.service == SCRIPT_NAME && w.hostname == s.host && !s.host.is_empty());
    let status = match (s.enabled, domain.is_some()) {
        (false, _) => "disabled",
        (true, true) => "active",
        // e.g. its zone was deleted
        (true, false) => "unbound",
    };
    json!({
        "enabled": s.enabled,
        "status": status,
        "host": s.host,
        "issuer": if s.host.is_empty() { Value::Null } else { s.issuer().into() },
        "admin_url": if s.host.is_empty() { Value::Null } else { format!("https://{}/admin", s.host).into() },
        "vars": s.vars,
        "secrets": s.secrets.keys().collect::<Vec<_>>(),
        "panel_origin": s.panel_origin,
        "kv_namespace_id": s.kv_namespace_id,
        "d1_database_id": s.d1_database_id,
        "script_name": SCRIPT_NAME,
        "migrated_from": s.migrated_from,
        "domain": domain.map(|w| domains::view(w, d)),
        "created_on": s.created_on,
        "modified_on": s.modified_on,
    })
}

// ------------------------------------------------------------ migration ----

/// `POST /auth_service/migrate`.
#[derive(Debug, Clone, PartialEq)]
pub struct Migrate {
    pub from_script: String,
    /// Only say what would happen (the default).
    pub dry_run: bool,
    /// Replace what the reserved storage already holds.
    pub overwrite: bool,
    /// Take the host the old script serves (the default).
    pub move_host: bool,
    /// Which of the old script's hosts, when it serves several.
    pub host: Option<String>,
    /// Replace the records at the host when it was served through a route.
    pub override_existing_dns_record: bool,
}

/// Parse the body of `POST /auth_service/migrate`.
pub fn parse_migrate(body: &Value) -> Result<Migrate, String> {
    let Value::Object(o) = body else { return Err("the body must be an object".into()) };
    only_keys(o, &["from_script", "dry_run", "overwrite", "move_host", "host", "override_existing_dns_record"])?;
    let from_script = match o.get("from_script") {
        Some(Value::String(s)) if !s.trim().is_empty() => s.trim().to_string(),
        _ => return Err("'from_script' (the name of the Worker the provider runs as now) is missing".into()),
    };
    let host = match o.get("host") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(domains::hostname(s)?),
        Some(_) => return Err("'host' must be a string".into()),
    };
    Ok(Migrate {
        from_script,
        dry_run: flag(o, "dry_run")?.unwrap_or(true),
        overwrite: flag(o, "overwrite")?.unwrap_or(false),
        move_host: flag(o, "move_host")?.unwrap_or(true),
        host,
        override_existing_dns_record: flag(o, "override_existing_dns_record")?.unwrap_or(false),
    })
}

/// How the old script serves its host.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    CustomDomain,
    Route,
}

/// What a migration takes from the configuration: the old script's storage
/// and variables, and the host it hands over.
#[derive(Debug, Clone, PartialEq)]
pub struct Source {
    pub script: String,
    pub kv_namespace_id: String,
    pub d1_database_id: String,
    pub vars: BTreeMap<String, String>,
    /// The host and how it is served now (None: `move_host` is off).
    pub host: Option<(String, Served)>,
    /// The old script's routes on that host, removed with the move:
    /// (zone id, route id, pattern).
    pub routes: Vec<(String, String, String)>,
}

/// Whether an old variable is a secret here (it was plain text in the old
/// script, which has no other kind).
pub fn looks_secret(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    ["SECRET", "PASSWORD", "TOKEN", "PRIVATE"].iter().any(|w| n.contains(w)) || n == "KEY" || n.ends_with("_KEY")
}

/// The host name a route pattern is for, if it is one name (no wildcard).
fn route_host(pattern: &str) -> Option<String> {
    let host = pattern.split('/').next()?.trim().trim_end_matches('.').to_ascii_lowercase();
    (!host.is_empty() && !host.contains('*')).then_some(host)
}

/// Read what a migration takes from the configuration, or say why it
/// cannot be done: the script must exist and have both bindings, and with
/// `move_host` it must serve exactly one host (or the one named).
pub fn source(d: &Data, m: &Migrate) -> Result<Source, StoreError> {
    let w = d
        .workers
        .iter()
        .find(|w| w.name == m.from_script)
        .ok_or_else(|| StoreError::Invalid(format!("there is no Worker script '{}'", m.from_script)))?;
    let mut missing = Vec::new();
    if !w.kv_bindings.contains_key(KV_BINDING) {
        missing.push(format!("{KV_BINDING} (a KV namespace binding)"));
    }
    if !w.d1_bindings.contains_key(D1_BINDING) {
        missing.push(format!("{D1_BINDING} (a D1 database binding)"));
    }
    if !missing.is_empty() {
        return Err(StoreError::Invalid(format!("the script '{}' lacks what the provider keeps its data in: {}", w.name, missing.join(" and "))));
    }
    let mut hosts: Vec<(String, Served)> = d.worker_domains.iter().filter(|x| x.service == w.name).map(|x| (x.hostname.clone(), Served::CustomDomain)).collect();
    for r in d.worker_routes.iter().filter(|r| r.script.as_deref() == Some(w.name.as_str())) {
        if let Some(h) = route_host(&r.pattern) {
            if !hosts.iter().any(|(x, _)| *x == h) {
                hosts.push((h, Served::Route));
            }
        }
    }
    let host = if !m.move_host {
        None
    } else if let Some(want) = &m.host {
        let found = hosts.iter().find(|(h, _)| h == want).cloned();
        Some(found.ok_or_else(|| {
            let names: Vec<&str> = hosts.iter().map(|(h, _)| h.as_str()).collect();
            StoreError::Invalid(format!("the script '{}' does not serve '{want}' (it serves: {})", w.name, if names.is_empty() { "nothing".into() } else { names.join(", ") }))
        })?)
    } else {
        match hosts.as_slice() {
            [one] => Some(one.clone()),
            [] => {
                return Err(StoreError::Invalid(format!(
                    "the script '{}' serves no host name of its own (no custom domain, no route to one name): migrate with move_host false, then enable the built-in service on a host",
                    w.name
                )))
            }
            many => {
                let names: Vec<&str> = many.iter().map(|(h, _)| h.as_str()).collect();
                return Err(StoreError::Invalid(format!("the script '{}' serves several host names ({}): name the one to move with 'host'", w.name, names.join(", "))));
            }
        }
    };
    let routes = match &host {
        Some((h, _)) => d
            .worker_routes
            .iter()
            .filter(|r| r.script.as_deref() == Some(w.name.as_str()) && route_host(&r.pattern).as_deref() == Some(h.as_str()))
            .map(|r| (r.meta.zone_id.clone(), r.meta.id.clone(), r.pattern.clone()))
            .collect(),
        None => Vec::new(),
    };
    Ok(Source {
        script: w.name.clone(),
        kv_namespace_id: w.kv_bindings[KV_BINDING].clone(),
        d1_database_id: w.d1_bindings[D1_BINDING].clone(),
        vars: w.vars.clone(),
        host,
        routes,
    })
}

/// What is in the old storage and in the reserved one.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Survey {
    /// Live entries of the old namespace.
    pub kv_keys: usize,
    /// The old database's tables with their rows.
    pub tables: Vec<(String, u64)>,
    /// What the reserved storage holds now (nothing if there is none yet).
    pub target_kv_keys: usize,
    pub target_rows: u64,
}

impl Survey {
    pub fn has_target_data(&self) -> bool {
        self.target_kv_keys > 0 || self.target_rows > 0
    }
}

/// Count what a migration copies and what it would replace. The old
/// storage must exist; the reserved one may not exist yet.
pub fn survey(kv: &KvStore, d1: &D1Store, src: &Source, cur: Option<&AuthService>) -> Result<Survey, StoreError> {
    let kv_keys = kv
        .live_count(&src.kv_namespace_id)
        .map_err(|_| StoreError::Invalid(format!("the script's {KV_BINDING} binding names a KV namespace that does not exist ({})", src.kv_namespace_id)))?;
    if d1.get_database(&src.d1_database_id).is_none() {
        return Err(StoreError::Invalid(format!("the script's {D1_BINDING} binding names a D1 database that does not exist ({})", src.d1_database_id)));
    }
    let tables = d1.table_counts(&src.d1_database_id).map_err(StoreError::Invalid)?;
    let (mut target_kv_keys, mut target_rows) = (0, 0);
    if let Some(s) = cur {
        if [&s.kv_namespace_id, &s.d1_database_id].iter().any(|id| *id == &src.kv_namespace_id || *id == &src.d1_database_id) {
            return Err(StoreError::Invalid(format!("the script '{}' is bound to the built-in service's own storage", src.script)));
        }
        if !s.kv_namespace_id.is_empty() {
            target_kv_keys = kv.live_count(&s.kv_namespace_id).unwrap_or(0);
        }
        if !s.d1_database_id.is_empty() && d1.get_database(&s.d1_database_id).is_some() {
            target_rows = d1.table_counts(&s.d1_database_id).map_err(StoreError::Invalid)?.iter().map(|(_, n)| n).sum();
        }
    }
    Ok(Survey { kv_keys, tables, target_kv_keys, target_rows })
}

/// The configuration change of a migration: the settings take the old
/// script's variables (those that look secret as secrets), its storage's
/// copy and, with the host, are turned on while the old script's routes on
/// the host go and its custom domain is re-pointed (or one is made), all in
/// this one change, so the host is never without a Worker.
pub fn apply_migration(
    d: &mut Data,
    clock: &HlcClock,
    node: &str,
    src: &Source,
    m: &Migrate,
    storage: (String, String),
    panel_origin: Option<String>,
) -> Result<AuthService, StoreError> {
    let mut s = current(d).unwrap_or_default();
    (s.kv_namespace_id, s.d1_database_id) = storage;
    for (name, value) in &src.vars {
        if name == KV_BINDING || name == D1_BINDING {
            continue;
        }
        if looks_secret(name) {
            s.vars.remove(name);
            s.secrets.insert(name.clone(), value.clone());
        } else {
            s.secrets.remove(name);
            s.vars.insert(name.clone(), value.clone());
        }
    }
    if s.panel_origin.is_empty() {
        s.panel_origin = panel_origin.unwrap_or_default();
    }
    s.migrated_from = src.script.clone();
    if let Some((host, _)) = &src.host {
        s.host = host.clone();
        s.enabled = true;
    }
    check(&s)?;
    let s = save(d, clock, node, s);
    if src.host.is_some() {
        for (zone_id, id, _) in &src.routes {
            crate::store::apply_delete_item::<WorkerRoute>(d, clock, node, zone_id, id)?;
        }
    }
    reconcile_domain(d, clock, node, &s, src.host.is_some(), m.override_existing_dns_record)?;
    Ok(s)
}

/// What a migration would do, as the API answers it. Secrets by name only.
pub fn migration_report(src: &Source, m: &Migrate, survey: &Survey, blocked_by: &[String], cur: Option<&AuthService>) -> Value {
    let (vars, secrets): (Vec<&String>, Vec<&String>) = src.vars.keys().filter(|k| *k != KV_BINDING && *k != D1_BINDING).partition(|k| !looks_secret(k));
    let tables: Vec<Value> = survey.tables.iter().map(|(name, rows)| json!({ "name": name, "rows": rows })).collect();
    json!({
        "dry_run": m.dry_run,
        "from_script": src.script,
        "bindings": { KV_BINDING: src.kv_namespace_id, D1_BINDING: src.d1_database_id },
        "kv": { "keys": survey.kv_keys },
        "d1": { "tables": tables, "rows": survey.tables.iter().map(|(_, n)| n).sum::<u64>() },
        "vars": vars,
        "secrets": secrets,
        "host": src.host.as_ref().map(|(h, how)| json!({
            "hostname": h,
            "served_by": match how { Served::CustomDomain => "custom_domain", Served::Route => "route" },
            "routes_removed": src.routes.iter().map(|(_, _, p)| p.clone()).collect::<Vec<_>>(),
        })),
        "target": {
            "kv_namespace_id": cur.map(|s| s.kv_namespace_id.clone()).filter(|x| !x.is_empty()),
            "d1_database_id": cur.map(|s| s.d1_database_id.clone()).filter(|x| !x.is_empty()),
            "kv_keys": survey.target_kv_keys,
            "d1_rows": survey.target_rows,
            "overwritten": survey.has_target_data() && m.overwrite,
        },
        "blocked_by": blocked_by,
    })
}

/// Why a migration cannot go ahead, found without changing anything: the
/// reserved storage holds data and `overwrite` is off, or the configuration
/// change itself fails (tried on a copy of the configuration).
pub fn blockers(d: &Data, src: &Source, m: &Migrate, survey: &Survey, cur: Option<&AuthService>) -> Vec<String> {
    let mut out = Vec::new();
    if survey.has_target_data() && !m.overwrite {
        out.push(format!(
            "the built-in storage already holds {} KV keys and {} D1 rows: set overwrite to replace them",
            survey.target_kv_keys, survey.target_rows
        ));
    }
    let mut trial = d.clone();
    let clock = HlcClock::new(0, 0);
    let storage = match cur {
        Some(s) if !s.kv_namespace_id.is_empty() && !s.d1_database_id.is_empty() => (s.kv_namespace_id.clone(), s.d1_database_id.clone()),
        // made by the migration itself; any ids do for the trial
        _ => ("reserved-kv".to_string(), "reserved-d1".to_string()),
    };
    if let Err(e) = apply_migration(&mut trial, &clock, "dry-run", src, m, storage, None) {
        out.push(store_message(e));
    }
    out
}

/// A store error as one line of text.
pub fn store_message(e: StoreError) -> String {
    match e {
        StoreError::Conflict(m) | StoreError::Invalid(m) | StoreError::Io(m) => m,
        StoreError::ZoneNotFound => "the zone does not exist".into(),
        StoreError::RecordNotFound | StoreError::NotFound => "not found".into(),
        StoreError::ReadOnly => "this node is in accelerate mode; migrate on a peer node".into(),
    }
}

/// `POST /auth_service/rollback`: the host goes back to `to` (a script
/// that must still exist) as its custom domain, and the service is turned
/// off, in one change. The reserved storage keeps what it has.
pub fn apply_rollback(d: &mut Data, clock: &HlcClock, node: &str, to: &str, override_dns: bool) -> Result<AuthService, StoreError> {
    let mut s = current(d).ok_or_else(|| StoreError::Invalid("the built-in auth service was never set up: nothing to roll back".into()))?;
    if s.host.is_empty() {
        return Err(StoreError::Invalid("the built-in auth service has no host: nothing to roll back".into()));
    }
    if to.is_empty() {
        return Err(StoreError::Invalid("no script to roll back to: name it with 'to_script'".into()));
    }
    if !d.workers.iter().any(|w| w.name == to) {
        return Err(StoreError::Invalid(format!("there is no Worker script '{to}' to roll back to")));
    }
    s.enabled = false;
    let s = save(d, clock, node, s);
    let bind = Bind {
        hostname: s.host.clone(),
        service: to.to_string(),
        zone_id: None,
        zone_name: None,
        override_existing_origin: true,
        override_existing_dns_record: override_dns,
    };
    crate::store::apply_bind_worker_domain(d, clock, node, &bind)?;
    // any other host of the built-in script goes (there is none normally)
    reconcile_domain(d, clock, node, &s, false, false)?;
    Ok(s)
}

/// Parse the body of `POST /auth_service/rollback`: `{to_script?, override_existing_dns_record?}`.
pub fn parse_rollback(body: &Value) -> Result<(Option<String>, bool), String> {
    let o = match body {
        Value::Null => return Ok((None, false)),
        Value::Object(o) => o,
        _ => return Err("the body must be an object".into()),
    };
    only_keys(o, &["to_script", "override_existing_dns_record"])?;
    let to = match o.get("to_script") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(_) => return Err("'to_script' must be a script name".into()),
    };
    Ok((to, flag(o, "override_existing_dns_record")?.unwrap_or(false)))
}

// -------------------------------------------------------------- clients ----

/// A redirect URI the provider accepts for a client (its `validUrl` with
/// local HTTP allowed): https, or http to the local host.
fn valid_redirect(uri: &str) -> bool {
    let Ok(u) = uri.parse::<hyper::Uri>() else { return false };
    let host = u.host().unwrap_or_default();
    match u.scheme_str() {
        Some("https") => !host.is_empty(),
        Some("http") => matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
        _ => false,
    }
}

/// Make sure the built-in provider has the confidential OAuth client
/// `client_id`, as its own admin page would make it: a row of
/// `oauth_clients` with `client_secret_hash` the lower-case hex SHA-256 of
/// the secret (what the provider's `/token` compares), PKCE not required
/// (it is a confidential client), `trusted` meaning no consent screen.
///
/// `Some(secret)` when the client was made now: the only time the secret
/// is known, so the caller keeps it. `None` when it was there already: its
/// secret is left alone and only the redirect URIs it lacks are added to it.
/// The writes are ordinary D1 writes and replicate to the peers. Access
/// registers its client `fucf-access` with it (`POST /access/settings/builtin`).
pub fn ensure_client(
    store: &crate::store::Store,
    d1: &D1Store,
    client_id: &str,
    name: &str,
    redirect_uris: &[String],
    scopes: &str,
    trusted: bool,
) -> Result<Option<String>, String> {
    let svc = store.auth_service().filter(|s| !s.d1_database_id.is_empty()).ok_or("the built-in auth service has no database yet: enable it first")?;
    let db = svc.d1_database_id.as_str();
    if client_id.is_empty() || client_id.len() > 64 || !client_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b)) {
        return Err("a client id is 1 to 64 letters, digits, '_', '.', ':' and '-'".into());
    }
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err("a client name is 1 to 80 characters".into());
    }
    if redirect_uris.is_empty() || redirect_uris.len() > 10 || !redirect_uris.iter().all(|u| valid_redirect(u)) {
        return Err("a client has 1 to 10 redirect URIs, each https (or http to localhost)".into());
    }
    let scope_ok = |s: &str| (1..=40).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b"_:.".contains(&b));
    let scopes: Vec<&str> = scopes.split_whitespace().collect();
    if scopes.is_empty() || !scopes.iter().all(|s| scope_ok(s)) {
        return Err("scopes are space-separated words of a-z, '_', ':' and '.'".into());
    }
    let table = d1.query(db, "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'oauth_clients'", Vec::new(), false, false, Some(""))?;
    if !table.is_null() {
        let row = d1.query(db, "SELECT redirect_uris FROM oauth_clients WHERE client_id = ?", vec![D1Param::Text(client_id.into())], false, false, Some(""))?;
        if let Some(stored) = row.get("redirect_uris").and_then(Value::as_str) {
            let mut uris: Vec<String> = serde_json::from_str(stored).unwrap_or_default();
            let before = uris.len();
            for u in redirect_uris {
                if !uris.contains(u) {
                    uris.push(u.clone());
                }
            }
            if uris.len() != before {
                let list = serde_json::to_string(&uris).map_err(|e| e.to_string())?;
                d1.batch(db, vec![("UPDATE oauth_clients SET redirect_uris = ? WHERE client_id = ?".into(), vec![D1Param::Text(list), D1Param::Text(client_id.into())])])?;
            }
            return Ok(None);
        }
    }
    let secret = new_client_secret()?;
    let now = (crate::sync::clock::unix_ms() / 1000) as i64;
    let mut stmts = Vec::new();
    if table.is_null() {
        stmts.push((CLIENTS_DDL.to_string(), Vec::new()));
    }
    stmts.push((
        "INSERT INTO oauth_clients (client_id, client_secret_hash, name, redirect_uris, scopes, require_pkce, trusted, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(client_id) DO NOTHING".into(),
        vec![
            D1Param::Text(client_id.into()),
            D1Param::Text(secret_hash(&secret)),
            D1Param::Text(name.into()),
            D1Param::Text(serde_json::to_string(redirect_uris).map_err(|e| e.to_string())?),
            D1Param::Text(scopes.join(" ")),
            D1Param::Integer(0),
            D1Param::Integer(trusted.into()),
            D1Param::Integer(now),
        ],
    ));
    let out = d1.batch(db, stmts)?;
    let inserted = out.as_array().and_then(|a| a.last()).and_then(|r| r["meta"]["changes"].as_u64()).unwrap_or(0) > 0;
    // (0: made meanwhile by another call, whose secret is the one)
    Ok(inserted.then_some(secret))
}

/// A client secret as the provider's admin page makes one: `sec_` and 32
/// random bytes in unpadded base64url.
fn new_client_secret() -> Result<String, String> {
    use base64::Engine;
    use ring::rand::SecureRandom;
    let mut buf = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut buf).map_err(|_| "no randomness available".to_string())?;
    Ok(format!("sec_{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(buf)))
}

/// What `client_secret_hash` holds: the lower-case hex SHA-256 of the
/// secret's UTF-8 bytes (`sha256Hex` in worker.js).
pub fn secret_hash(secret: &str) -> String {
    ring::digest::digest(&ring::digest::SHA256, secret.as_bytes()).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_clients_table_is_the_one_the_script_makes() {
        assert!(SOURCE.contains(CLIENTS_DDL), "worker.js changed its oauth_clients table: update CLIENTS_DDL");
        // and the hash /token compares is sha256Hex of the presented secret
        assert!(SOURCE.contains("sha256Hex(clientSecret).then((h) => timingSafeEqual(h, client.client_secret_hash))"));
        assert!(SOURCE.contains("hexEncode(await sha256(data))"));
        // RFC 6234 test vector for "abc"
        assert_eq!(secret_hash("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        let s = new_client_secret().unwrap();
        assert!(s.starts_with("sec_") && s.len() == 4 + 43, "{s}");
        assert_ne!(s, new_client_secret().unwrap());
    }

    #[test]
    fn the_script_is_told_which_addresses_are_nodes() {
        let node = |name: &str, v4: Option<&str>, v6: Option<&str>| serde_json::from_value(json!({ "name": name, "ipv4": v4, "ipv6": v6 })).unwrap();
        let mut d = Data::default();
        d.auth_services.push(AuthService { id: ID.into(), enabled: true, host: "auth.example.com".into(), kv_namespace_id: "k".into(), d1_database_id: "d".into(), ..Default::default() });
        d.auth_services[0].vars.insert(NODES_VAR.into(), "{}".into());
        assert!(!builtin_script(&d).unwrap().vars.contains_key(NODES_VAR), "fucf says it, no setting does");
        d.nodes = vec![node("us5", Some("192.0.2.80"), Some("2001:db8:5:0::41f1")), node("b", None, Some("2001:db8:5::41f1")), node("new", None, None)];
        let said: Value = serde_json::from_str(&builtin_script(&d).unwrap().vars[NODES_VAR]).unwrap();
        assert_eq!(said, json!({ "192.0.2.80": "us5", "2001:db8:5::41f1": "us5 / b" }));
        assert!(parse_update(&json!({ "vars": { NODES_VAR: "{}" } })).unwrap_err().contains("fucf's own"));
    }

    #[test]
    fn updates_are_checked_and_secrets_never_appear_in_errors() {
        let ok = parse_update(&json!({
            "enabled": true, "host": "Auth.Example.com.", "vars": { "LINUXDO_CLIENT_ID": "abc" },
            "secrets": { "LINUXDO_CLIENT_SECRET": "test-only-value", "OLD": null },
        }))
        .unwrap();
        assert_eq!(ok.host.as_deref(), Some("auth.example.com"));
        assert_eq!(ok.secrets["OLD"], None);
        assert_eq!(ok.secrets["LINUXDO_CLIENT_SECRET"].as_deref(), Some("test-only-value"));
        let long = "x".repeat(MAX_VALUE_BYTES + 1);
        let too_many: Map<String, Value> = (0..=MAX_ENTRIES).map(|i| (format!("V{i}"), json!("v"))).collect();
        for bad in [
            json!([]),
            json!({ "enabled": "yes" }),
            json!({ "host": "*.example.com" }),
            json!({ "host": 7 }),
            json!({ "vars": { "1BAD": "x" } }),
            json!({ "vars": { "AUTH_KV": "x" } }),
            json!({ "vars": { "A": 1 } }),
            json!({ "vars": too_many }),
            json!({ "vars": { "ISSUER": "auth.example.com" } }),
            json!({ "secrets": { "S": long.clone() } }),
            json!({ "secrets": { "S": 5 } }),
            json!({ "secrets": "x" }),
            json!({ "secret": { "S": "x" } }),
        ] {
            let e = parse_update(&bad).expect_err(&bad.to_string());
            assert!(!e.contains(&long), "an error never repeats a secret's value");
        }
    }

    #[test]
    fn the_script_gets_issuer_panel_origin_vars_secrets_and_its_bindings() {
        let mut s = AuthService {
            enabled: true,
            host: "auth.example.com".into(),
            kv_namespace_id: "k1".into(),
            d1_database_id: "d1".into(),
            panel_origin: "https://panel.example.com".into(),
            ..Default::default()
        };
        s.secrets.insert("GITHUB_CLIENT_SECRET".into(), "test-only-value".into());
        let w = s.script().unwrap();
        assert_eq!(w.name, SCRIPT_NAME);
        assert_eq!(w.vars["ISSUER"], "https://auth.example.com");
        assert_eq!(w.vars["PANEL_ORIGIN"], "https://panel.example.com");
        assert_eq!(w.vars["GITHUB_CLIENT_SECRET"], "test-only-value");
        assert_eq!((w.kv_bindings[KV_BINDING].as_str(), w.d1_bindings[D1_BINDING].as_str()), ("k1", "d1"));
        s.vars.insert("ISSUER".into(), "https://id.example.com".into());
        assert_eq!(s.script().unwrap().vars["ISSUER"], "https://id.example.com");
        assert_eq!(s.issuer(), "https://id.example.com");
        s.enabled = false;
        assert!(s.script().is_none());
        // the script parses as the runtime runs it
        crate::workers::check_syntax(SOURCE).unwrap();
    }

    #[test]
    fn old_variables_that_look_secret_become_secrets() {
        for name in ["GITHUB_CLIENT_SECRET", "SMTP_PASSWORD", "API_TOKEN", "SIGNING_KEY", "PRIVATE_JWK"] {
            assert!(looks_secret(name), "{name}");
        }
        for name in ["ISSUER", "PANEL_ORIGIN", "GITHUB_CLIENT_ID", "KEYCLOAK_URL"] {
            assert!(!looks_secret(name), "{name}");
        }
        assert_eq!(route_host("Auth.Example.com/*").as_deref(), Some("auth.example.com"));
        assert_eq!(route_host("*.example.com/*"), None);
    }

    #[test]
    fn migrate_and_rollback_bodies_are_checked() {
        let m = parse_migrate(&json!({ "from_script": "auth" })).unwrap();
        assert!(m.dry_run && m.move_host && !m.overwrite, "a dry run by default");
        for bad in [json!({}), json!({ "from_script": "" }), json!({ "from_script": "a", "dry_run": "no" }), json!({ "from_script": "a", "x": 1 }), json!("auth")] {
            assert!(parse_migrate(&bad).is_err(), "{bad}");
        }
        assert_eq!(parse_rollback(&Value::Null).unwrap(), (None, false));
        assert_eq!(parse_rollback(&json!({ "to_script": "auth" })).unwrap(), (Some("auth".into()), false));
        assert!(parse_rollback(&json!({ "to_script": 3 })).is_err());
    }
}
