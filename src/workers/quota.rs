//! What one account of a user who is not an administrator may have of the
//! Workers platform, and how much CPU an invocation may spend.
//!
//! Workers, KV namespaces, D1 databases and workflows belong to an account
//! (their `owner`, see crate::tenancy::Reach): `None` is the
//! administrators', `Some(user id)` that user's. The limits here hold for
//! every user's account; the administrators' have none but the platform's
//! own (a script of 1 MiB, 50 workflows, ...). Administrators change them
//! with `PATCH /workers/limits`; until they do, [`WorkerLimits::default`]
//! applies. They are kept in the replicated configuration
//! (`Data::worker_limits`), newest wins as a whole.
//!
//! The CPU limits (`cpu_ms`, `admin_cpu_ms`, `snippet_cpu_ms`) hold for
//! every invocation, the administrators' included; how they are enforced
//! is crate::workers::cpu.

use crate::store::{Data, StoreError};
use crate::sync::clock::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// The most CPU a limit may give, in milliseconds (the wall-clock limit of
/// an invocation is 30 seconds).
pub const MAX_CPU_MS: u64 = 30_000;

/// The account settings: CPU limits for everybody, quotas for users who are
/// not administrators. A count or size of 0 allows none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WorkerLimits {
    /// CPU milliseconds per invocation of a user's Worker.
    pub cpu_ms: u64,
    /// CPU milliseconds per invocation of an administrators' Worker (the
    /// built-in auth service included).
    pub admin_cpu_ms: u64,
    /// CPU milliseconds of one snippet (crate::workers::snippets), whoever
    /// owns its zone.
    pub snippet_cpu_ms: u64,
    /// Worker scripts of one account.
    pub scripts: u64,
    /// Bytes of one script.
    pub script_bytes: u64,
    /// Cron triggers of all the account's scripts together.
    pub crons: u64,
    /// Worker routes in the account's zones.
    pub routes: u64,
    /// Worker custom domains in the account's zones.
    pub custom_domains: u64,
    /// Workflows of one account.
    pub workflows: u64,
    /// KV namespaces of one account.
    pub kv_namespaces: u64,
    /// Keys in all the account's KV namespaces together.
    pub kv_keys: u64,
    /// Bytes of the values in all the account's KV namespaces together.
    pub kv_bytes: u64,
    /// D1 databases of one account.
    pub d1_databases: u64,
    /// Bytes of one D1 database (its file).
    pub d1_bytes: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Default for WorkerLimits {
    fn default() -> Self {
        WorkerLimits {
            cpu_ms: 50,
            admin_cpu_ms: MAX_CPU_MS,
            snippet_cpu_ms: 100,
            scripts: 10,
            script_bytes: 256 << 10,
            crons: 5,
            routes: 20,
            custom_domains: 5,
            workflows: 5,
            kv_namespaces: 10,
            kv_keys: 10_000,
            kv_bytes: 64 << 20,
            d1_databases: 5,
            d1_bytes: 64 << 20,
            modified_on: String::new(),
            sync: SyncMeta::default(),
        }
    }
}

/// Every setting by name, for the API's view and its partial changes.
const FIELDS: [&str; 14] = [
    "cpu_ms",
    "admin_cpu_ms",
    "snippet_cpu_ms",
    "scripts",
    "script_bytes",
    "crons",
    "routes",
    "custom_domains",
    "workflows",
    "kv_namespaces",
    "kv_keys",
    "kv_bytes",
    "d1_databases",
    "d1_bytes",
];

impl WorkerLimits {
    /// The CPU milliseconds of an invocation of a script with this owner.
    pub fn cpu_ms_for(&self, owner: Option<&str>) -> u64 {
        if owner.is_some() {
            self.cpu_ms
        } else {
            self.admin_cpu_ms
        }
    }

    /// The settings with the changes of a `PATCH` body (any of [`FIELDS`],
    /// each a whole number), checked.
    pub fn changed(&self, body: &Value) -> Result<WorkerLimits, String> {
        let Some(o) = body.as_object() else { return Err("the body must be an object of limits".into()) };
        let mut v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        for (k, val) in o {
            if !FIELDS.contains(&k.as_str()) {
                return Err(format!("'{k}' is not a limit: {}", FIELDS.join(", ")));
            }
            let Some(n) = val.as_u64() else { return Err(format!("'{k}' must be a whole number")) };
            v[k] = json!(n);
        }
        let out: WorkerLimits = serde_json::from_value(v).map_err(|e| e.to_string())?;
        for (k, ms) in [("cpu_ms", out.cpu_ms), ("admin_cpu_ms", out.admin_cpu_ms), ("snippet_cpu_ms", out.snippet_cpu_ms)] {
            if !(1..=MAX_CPU_MS).contains(&ms) {
                return Err(format!("'{k}' must be 1 to {MAX_CPU_MS} milliseconds"));
            }
        }
        if out.script_bytes > 1 << 20 {
            return Err("'script_bytes' is at most 1048576 (the largest script the platform keeps)".into());
        }
        Ok(out)
    }

    /// The settings as the API shows them.
    pub fn view(&self) -> Value {
        let mut v = json!({});
        let all = serde_json::to_value(self).unwrap_or_default();
        for k in FIELDS {
            v[k] = all[k].clone();
        }
        v
    }
}

/// The settings in effect.
pub fn current(d: &Data) -> WorkerLimits {
    d.worker_limits.clone().unwrap_or_default()
}

/// A quota that a change would break: a 400 with a code of its own and
/// words that say which, and who can raise it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Quota {
    Scripts,
    ScriptBytes,
    Crons,
    Routes,
    CustomDomains,
    Workflows,
    KvNamespaces,
    KvKeys,
    KvBytes,
    D1Databases,
    D1Bytes,
}

impl Quota {
    /// Cloudflare-style error codes: 100xx for Workers, 10057 for KV
    /// storage as Cloudflare's KV codes go, 75xx for D1.
    pub fn code(self) -> u32 {
        match self {
            Quota::Scripts => 10037,
            Quota::ScriptBytes => 10027,
            Quota::Crons => 10049,
            Quota::Routes => 10050,
            Quota::CustomDomains => 10051,
            Quota::Workflows => 10052,
            Quota::KvNamespaces => 10053,
            Quota::KvKeys | Quota::KvBytes => 10057,
            Quota::D1Databases => 7501,
            Quota::D1Bytes => 7502,
        }
    }

    fn what(self) -> &'static str {
        match self {
            Quota::Scripts => "Worker scripts",
            Quota::ScriptBytes => "bytes of script",
            Quota::Crons => "cron triggers",
            Quota::Routes => "Worker routes",
            Quota::CustomDomains => "Worker custom domains",
            Quota::Workflows => "workflows",
            Quota::KvNamespaces => "KV namespaces",
            Quota::KvKeys => "KV keys",
            Quota::KvBytes => "bytes of KV values",
            Quota::D1Databases => "D1 databases",
            Quota::D1Bytes => "bytes in one D1 database",
        }
    }

    /// The message of the error, which [`from_message`] reads back.
    pub fn message(self, limit: u64) -> String {
        format!("quota exceeded: an account may have at most {limit} {} (an administrator can raise it with PATCH /workers/limits)", self.what())
    }

    /// Check that `count` stays within `limit`.
    pub fn check(self, count: u64, limit: u64) -> Result<(), StoreError> {
        self.within(count, limit).map_err(StoreError::Invalid)
    }

    /// [`check`](Self::check), with the message as the error, for the
    /// stores whose errors are words.
    pub fn within(self, count: u64, limit: u64) -> Result<(), String> {
        if count > limit {
            return Err(self.message(limit));
        }
        Ok(())
    }

    /// The quota a message of [`message`] names, so the API answers it with
    /// that quota's code wherever the message comes from.
    pub fn from_message(msg: &str) -> Option<Quota> {
        let rest = msg.strip_prefix("quota exceeded: an account may have at most ")?;
        let what = rest.split_once(' ')?.1;
        [
            Quota::Scripts,
            Quota::ScriptBytes,
            Quota::Crons,
            Quota::Routes,
            Quota::CustomDomains,
            Quota::Workflows,
            Quota::KvNamespaces,
            Quota::KvKeys,
            Quota::KvBytes,
            Quota::D1Databases,
            Quota::D1Bytes,
        ]
        .into_iter()
        .find(|q| what.starts_with(q.what()) && what[q.what().len()..].starts_with(" ("))
    }
}

/// What an account has, the configuration's part (KV and D1 are counted by
/// their stores).
pub fn usage(d: &Data, owner: Option<&str>) -> Value {
    let zones: Vec<&str> = d.zones.iter().filter(|z| z.owner.as_deref() == owner).map(|z| z.id.as_str()).collect();
    let scripts: Vec<&crate::items::WorkerScript> = d.workers.iter().filter(|w| w.owner.as_deref() == owner).collect();
    json!({
        "scripts": scripts.len(),
        "crons": scripts.iter().map(|w| w.crons.len()).sum::<usize>(),
        "routes": d.worker_routes.iter().filter(|r| zones.contains(&r.meta.zone_id.as_str())).count(),
        "custom_domains": d.worker_domains.iter().filter(|w| zones.contains(&w.meta.zone_id.as_str())).count(),
        "workflows": d.workflows.iter().filter(|w| w.owner.as_deref() == owner).count(),
    })
}

/// Would the account of `owner` (a user: administrators have no quotas)
/// still be within its quotas for scripts and cron triggers, with `after`
/// in place of the script of that name?
pub fn check_script(d: &Data, owner: &str, after: &crate::items::WorkerScript) -> Result<(), StoreError> {
    let l = current(d);
    Quota::ScriptBytes.check(after.script.len() as u64, l.script_bytes)?;
    let others = d.workers.iter().filter(|w| w.owner.as_deref() == Some(owner) && w.name != after.name);
    let (count, crons) = others.fold((1u64, after.crons.len() as u64), |(n, c), w| (n + 1, c + w.crons.len() as u64));
    let existed = d.workers.iter().any(|w| w.name == after.name);
    if !existed {
        Quota::Scripts.check(count, l.scripts)?;
    }
    Quota::Crons.check(crons, l.crons)
}

/// Would the routes of a zone of `owner` be within the quota, with `added`
/// more than there are now?
pub fn check_routes(d: &Data, owner: &str, added: usize) -> Result<(), StoreError> {
    let l = current(d);
    let now = usage(d, Some(owner))["routes"].as_u64().unwrap_or(0);
    Quota::Routes.check(now + added as u64, l.routes)
}

/// The ids of the zones of `owner`.
fn zones_of<'a>(d: &'a Data, owner: &str) -> Vec<&'a str> {
    d.zones.iter().filter(|z| z.owner.as_deref() == Some(owner)).map(|z| z.id.as_str()).collect()
}

/// Would the routes in the zones of `owner` be within the quota once the
/// script `script` has `wanted` routes in place of those it has now?
pub fn check_script_routes(d: &Data, owner: &str, script: &str, wanted: usize) -> Result<(), StoreError> {
    let zones = zones_of(d, owner);
    let others = d.worker_routes.iter().filter(|r| zones.contains(&r.meta.zone_id.as_str()) && r.script.as_deref() != Some(script)).count();
    Quota::Routes.check((others + wanted) as u64, current(d).routes)
}

/// Would the custom domains in the zones of `owner` be within the quota
/// once `hostnames` are bound to `service`, and (with `scope`) the
/// service's other custom domains are gone?
pub fn check_domains(d: &Data, owner: &str, service: &str, hostnames: &[String], scope: bool) -> Result<(), StoreError> {
    let zones = zones_of(d, owner);
    let kept = d
        .worker_domains
        .iter()
        .filter(|w| zones.contains(&w.meta.zone_id.as_str()) && !hostnames.contains(&w.hostname) && !(scope && w.service == service))
        .count();
    Quota::CustomDomains.check((kept + hostnames.len()) as u64, current(d).custom_domains)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_quota_is_read_back_from_its_message() {
        for q in [Quota::Scripts, Quota::ScriptBytes, Quota::Crons, Quota::KvKeys, Quota::KvBytes, Quota::D1Bytes, Quota::D1Databases] {
            assert_eq!(Quota::from_message(&q.message(7)), Some(q), "{q:?}");
        }
        assert_eq!(Quota::from_message("script exceeds 1 MiB"), None);
    }

    #[test]
    fn limits_change_one_by_one_and_stay_sane() {
        let l = WorkerLimits::default();
        let changed = l.changed(&json!({ "scripts": 3, "cpu_ms": 10 })).unwrap();
        assert_eq!((changed.scripts, changed.cpu_ms, changed.kv_bytes), (3, 10, l.kv_bytes));
        for bad in [json!({ "cpu_ms": 0 }), json!({ "cpu_ms": 30_001 }), json!({ "scripts": -1 }), json!({ "scripts": "3" }), json!({ "nope": 1 }), json!([]), json!({ "script_bytes": 2 << 20 })] {
            assert!(l.changed(&bad).is_err(), "{bad}");
        }
        assert_eq!(l.view().as_object().unwrap().len(), FIELDS.len());
        assert_eq!((l.cpu_ms_for(Some("user-1")), l.cpu_ms_for(None)), (l.cpu_ms, l.admin_cpu_ms));
    }
}
