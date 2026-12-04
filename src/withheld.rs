//! What an accelerate node started with its credential (crate::fleetkey)
//! is not sent: the secrets of the configuration it does not need to serve
//! and cache. A peer takes them out of what it hands such a node
//! ([`config`]), field by field, leaving each object in place with an empty
//! value where its secret was, so that the node's copy is the peer's less
//! those values and nothing else (its configuration version is then the
//! one [`crate::store::Store::withheld_version_async`] computes).
//!
//! What still needs a withheld secret is done by a full node: the
//! accelerate node hands the visitor's request over, whole, before anything
//! of it runs here (`Edge::needs_full_node`, `Edge::hand_to_full_node`);
//! for request headers the zone's transform rules set on the way to the
//! origin, only the fetch from the origin goes through a full node, which
//! sets them (crate::edge::tierfetch).
//!
//! Kept, because serving needs them: certificate keys, the digests of
//! tunnel and widget secrets, ACME key authorizations, the scripts of
//! Workers and snippets, local proxy rules, log destinations. See
//! docs/api.md, "What accelerate nodes are not sent".

use crate::store::Data;

/// Whether a Worker variable's name says it holds a secret: what the
/// built-in auth service's migration takes for one, and names that speak
/// of credentials, authentication or keys besides. Only for a Worker whose
/// owner has not marked its secrets (`WorkerScript::secret_vars`), and to
/// mark them beforehand where they have not.
pub fn secret_name(name: &str) -> bool {
    let n = name.to_ascii_uppercase();
    crate::workers::auth_service::looks_secret(name) || n.contains("CREDENTIAL") || n.contains("AUTH") || n.ends_with("KEY")
}

/// Take out of `d` what an accelerate node with a credential is not sent.
/// Doing it twice changes nothing.
pub fn config(d: &mut Data) {
    for z in &mut d.zones {
        // DNS: an accelerate node answers only its own loopback, unsigned
        if let Some(dnssec) = &mut z.dnssec {
            dnssec.private_key_pkcs8_b64.clear();
        }
        // mail: an accelerate node with a credential runs no SMTP listener
        if let Some(dkim) = &mut z.email_dkim {
            dkim.private_key.clear();
        }
        // only the API of a peer signs with the zone's origin CA
        if let Some(ca) = &mut z.origin_ca {
            ca.private_key.clear();
        }
        // a signed URL is checked by a full node (see `needs_full_node`)
        if let Some(signed) = &mut z.signed_urls {
            for k in &mut signed.keys {
                k.secret.clear();
            }
        }
    }
    // headers set on the way to the origin often are its credentials: a
    // full node sets them (see `withheld_origin_headers`), except the names
    // the zone says are no secret
    let allowed: std::collections::HashMap<String, Vec<String>> =
        d.zones.iter().map(|z| (z.id.clone(), z.settings.non_secret_request_headers.clone())).collect();
    for t in &mut d.transform_rules {
        let allow = allowed.get(&t.meta.zone_id).map(Vec::as_slice).unwrap_or(&[]);
        for (name, v) in t.set_request_headers.iter_mut() {
            if header_withheld(name, allow) {
                v.clear();
            }
        }
    }
    // a Worker that needs a secret runs on a full node
    for w in &mut d.workers {
        let secret: Vec<String> = w.secret_var_names().into_iter().map(str::to_string).collect();
        for name in secret {
            if let Some(v) = w.vars.get_mut(&name) {
                v.clear();
            }
        }
    }
    for h in &mut d.hyperdrive_configs {
        h.origin.password.clear();
    }
    for a in &mut d.auth_services {
        for v in a.secrets.values_mut() {
            v.clear();
        }
    }
    // Access: sessions are checked with the public keys; sign-ins run on a full node
    if let Some(s) = &mut d.access_settings {
        s.client_secret.clear();
    }
    if let Some(keys) = &mut d.access_keys {
        for k in &mut keys.keys {
            crate::edge::access::keys::verify_only(k);
        }
    }
    // alerts go out from the panel's node only
    for c in &mut d.alert_channels {
        c.url.clear();
        c.bot_token.clear();
    }
    // workflows run on the peers only: what an instance was given and made stays there
    for i in &mut d.workflow_instances {
        i.params = serde_json::Value::Null;
        i.output = None;
        i.error = None;
        for s in &mut i.steps {
            s.result = None;
            s.error = None;
        }
    }
}

/// A Worker that runs on a full node only: the built-in auth service,
/// one bound to a database (Hyperdrive) or to a workflow, one with a
/// variable marked secret (or, until its owner marked any, whose name says
/// it is one).
pub fn worker_needs_full_node(w: &crate::items::WorkerScript) -> bool {
    w.name == crate::workers::auth_service::SCRIPT_NAME
        || !w.hyperdrive_bindings.is_empty()
        || !w.workflow_bindings.is_empty()
        || w.vars.keys().any(|n| w.is_secret_var(n))
}

/// Whether the value of the request header `name`, set by a transform
/// rule of a zone whose setting `non_secret_request_headers` is `allow`, is
/// kept from an accelerate node with a credential: unless the zone lists
/// the name (in any case).
pub fn header_withheld(name: &str, allow: &[String]) -> bool {
    !allow.iter().any(|a| a.eq_ignore_ascii_case(name))
}

/// Whether the zone's transform rules set request headers whose values an
/// accelerate node with a credential is not sent (`allow`: the zone's
/// `non_secret_request_headers`): the origin then hears from a full node,
/// which sets them (crate::edge, the tier fetch), or the request goes to
/// one whole.
pub fn withheld_origin_headers(transforms: &[(crate::items::TransformRule, crate::expr::Expr)], allow: &[String]) -> bool {
    transforms.iter().any(|(t, _)| t.set_request_headers.keys().any(|n| header_withheld(n, allow)))
}

/// The KV namespaces and D1 databases an accelerate node with a credential
/// is not sent: the built-in auth service's (its users, sessions and
/// clients), which only full nodes run.
pub fn storage(d: &Data) -> (Vec<String>, Vec<String>) {
    let mut kv = Vec::new();
    let mut d1 = Vec::new();
    for a in &d.auth_services {
        if !a.kv_namespace_id.is_empty() {
            kv.push(a.kv_namespace_id.clone());
        }
        if !a.d1_database_id.is_empty() {
            d1.push(a.d1_database_id.clone());
        }
    }
    (kv, d1)
}

/// `delta` (of the `kv` or `d1` domain) without what belongs to the
/// namespaces or databases in `ids`.
pub fn storage_delta(delta: &mut crate::sync::DomainDelta, ids: &[String]) {
    if ids.is_empty() {
        return;
    }
    let ours = |v: &serde_json::Value| v.as_str().is_some_and(|id| ids.iter().any(|i| i == id));
    let p = &mut delta.payload;
    let keep = |p: &mut serde_json::Value, list: &str, by: &dyn Fn(&serde_json::Value) -> bool| {
        if let Some(items) = p.get_mut(list).and_then(|l| l.as_array_mut()) {
            items.retain(|item| !by(item));
        }
    };
    match delta.domain.as_str() {
        "kv" => {
            keep(p, "namespaces", &|n| ours(&n["id"]));
            keep(p, "ns_tombstones", &|t| ours(&t[0]));
            keep(p, "entries", &|e| ours(&e["ns_id"]));
            keep(p, "entry_tombstones", &|t| ours(&t[0]));
            // where their primaries are (crate::sync::storage)
            keep(p, "placements", &|pl| ours(&pl[0]));
        }
        "d1" => {
            keep(p, "databases", &|db| ours(&db["id"]));
            keep(p, "db_tombstones", &|t| ours(&t[0]));
            keep(p, "ops", &|op| ours(&op["db_id"]));
            keep(p, "snapshots", &|s| ours(&s[0]));
            keep(p, "placements", &|pl| ours(&pl[0]));
            keep(p, "positions", &|pos| ours(&pos[0]));
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::clock::HlcClock;
    use crate::sync::SyncProvider;
    use std::sync::Arc;

    /// What an accelerate node gets of KV and D1 has nothing of the
    /// namespaces and databases withheld, whether made, written or deleted,
    /// and all of the others.
    #[test]
    fn the_auth_services_storage_is_left_out_of_what_an_accelerate_node_gets() {
        let dir = std::env::temp_dir().join(format!("fucf-withheld-{}", uuid::Uuid::new_v4().simple()));
        let kv = crate::workers::kv::KvStore::open(dir.join("kv"), Arc::new(HlcClock::default()), "au".into()).unwrap();
        let (secret, open, gone) = (kv.create_namespace("auth").unwrap(), kv.create_namespace("site").unwrap(), kv.create_namespace("old").unwrap());
        for ns in [&secret, &open, &gone] {
            kv.put(&ns.id, "k", b"test-only-secret-session", None, None, None).unwrap();
            kv.put(&ns.id, "gone", b"v", None, None, None).unwrap();
            kv.delete(&ns.id, "gone").unwrap();
        }
        kv.delete_namespace(&gone.id).unwrap();
        let mut delta = kv.export_since(0, None).unwrap();
        storage_delta(&mut delta, &[secret.id.clone(), gone.id.clone()]);
        let text = delta.payload.to_string();
        assert!(!text.contains(&secret.id) && !text.contains(&gone.id), "{text}");
        assert!(text.contains(&open.id) && text.contains("\"gone\""), "{text}");
        assert_eq!(delta.payload["entries"].as_array().unwrap().len(), 1);

        let d1 = crate::workers::db::D1Store::open(dir.join("d1"), Arc::new(HlcClock::default()), "au".into()).unwrap();
        let (secret, open) = (d1.create_database("auth").unwrap(), d1.create_database("site").unwrap());
        for db in [&secret, &open] {
            d1.exec(&db.id, "CREATE TABLE t (v TEXT); INSERT INTO t VALUES ('test-only-secret-row')").unwrap();
        }
        let mut delta = d1.export_since(0, None).unwrap();
        assert!(delta.payload.to_string().contains(&secret.id));
        storage_delta(&mut delta, std::slice::from_ref(&secret.id));
        let text = delta.payload.to_string();
        assert!(!text.contains(&secret.id), "{text}");
        assert!(text.contains(&open.id), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }
}
