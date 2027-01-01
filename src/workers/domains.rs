//! Worker custom domains, as Cloudflare's `/accounts/{id}/workers/domains`
//! has them: a whole host name of a zone answered by one Worker, with the
//! DNS record that brings its visitors to the edge made (and removed) along
//! with it.
//!
//! What binding does, as one change of the configuration (all of it or
//! nothing, `Store::worker_domains_async`):
//!
//! - finds the zone the host name is in (the one named by `zone_id` or
//!   `zone_name`, or else the closest one that holds it);
//! - with `override_existing_dns_record`, deletes the A, AAAA and CNAME
//!   records already at that name (without it they are a 409: they would
//!   take the visitors somewhere else, or share them);
//! - makes a proxied `AAAA 100::` record there, Cloudflare's way of saying
//!   "no origin": proxied, so the name resolves to the edge nodes, and the
//!   address (the discard prefix, RFC 6666) reaches nothing should anything
//!   ever try it;
//! - stores the binding with the id of that record.
//!
//! The record belongs to the binding: the ordinary record API refuses to
//! change or delete it (409, naming the binding), and refuses A, AAAA and
//! CNAME records next to it, until the binding is removed, which deletes
//! the record too. Binding the same host name again re-points it to the
//! given Worker and keeps its record (Cloudflare's PUT is an upsert).
//!
//! At the edge, a custom domain takes precedence over the zone's Worker
//! routes for its host name, as on Cloudflare: every path of the host
//! goes to its Worker, ordinary routes on that host (also those that
//! switch Workers off) are not looked at, and only the edge's own
//! `/cdn-cgi/` endpoints stay the edge's ([`ZoneSnap::worker_for`]).
//!
//! What `wrangler deploy` (4.155.0) sends for routes with
//! `custom_domain = true` (it keeps them apart from ordinary routes, which
//! go to `PUT .../routes`):
//!
//! 1. `POST /workers/scripts/{name}/domains/changeset?replace_state=true`
//!    with `[{hostname, zone_id?, zone_name?, enabled?, previews_enabled?}]`,
//!    a dry run answered with `{added, removed, updated, conflicting}`
//!    ([`changeset`]); an `updated` entry is `modified` when the host name
//!    is another Worker's, and `conflicting` lists host names with DNS
//!    records in the way.
//! 2. On a terminal only: `GET /workers/domains/records/{id}` for each
//!    modified one, to name the Worker it would take the host name from,
//!    and a question before going on.
//! 3. `PUT /workers/scripts/{name}/domains/records` with
//!    `{override_scope, override_existing_origin, override_existing_dns_record, origins}`
//!    ([`parse_records`]): with `override_scope` the script's custom
//!    domains become exactly `origins`. Without a terminal wrangler sets
//!    both overrides, as it does against Cloudflare.
//!
//! Previews (`previews_enabled: true`) and production-off domains
//! (`enabled: false`) are not had here and are refused.
//!
//! Certificates: when no certificate pack (and no uploaded certificate) of
//! the zone covers the host name, binding orders a pack for just that name
//! (validation `auto`) in the same change, and the custom domain keeps its
//! id ([`auto_pack`]); removing the custom domain removes that pack again,
//! and never one it did not order. Only a fully hosted zone gets one: there
//! `auto` is DNS-01, answered by our own name servers. In a partial zone it
//! would be TLS-ALPN, which only succeeds once the owner's DNS points the
//! name at the edge, which binding cannot do, so nothing is ordered there
//! and the answer says so (`cert_note`).

use crate::items::{in_zone, Certificate, CertificatePack, Item, Meta};
use crate::store::{Data, RecordInput, StoreError, Zone, ZoneSnap};
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};

/// The address of the record a custom domain makes: the IPv6 discard
/// prefix, which Cloudflare uses for proxied names that have no origin.
pub const NO_ORIGIN: &str = "100::";

/// What the made record carries as its comment, so that a list of records
/// says what it is.
pub const RECORD_COMMENT: &str = "Worker custom domain: remove the custom domain to remove this record";

/// The one environment a Worker here has.
pub const ENVIRONMENT: &str = "production";

/// At most this many custom domains in one zone.
pub const MAX_PER_ZONE: usize = 100;

/// At most this many host names in one wrangler call.
const MAX_ORIGINS: usize = 100;

/// Records that would compete with a custom domain for the visitors of its
/// name: anything else (TXT, MX, CAA, ...) may stay next to it.
fn competes(rtype: &str) -> bool {
    matches!(rtype, "A" | "AAAA" | "CNAME")
}

fn production() -> String {
    ENVIRONMENT.to_string()
}

/// A host name answered by a Worker. Stored with its zone (deleting the
/// zone deletes it), and kept in step across the fleet like the zone's
/// other objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerDomain {
    #[serde(flatten)]
    pub meta: Meta,
    /// Lower case, without a trailing dot; in the zone, no wildcard.
    pub hostname: String,
    /// The Worker script that answers it.
    pub service: String,
    #[serde(default = "production")]
    pub environment: String,
    /// The proxied record made for it ([`NO_ORIGIN`]).
    pub record_id: String,
    /// The certificate pack binding ordered for the host name, because none
    /// covered it ([`auto_pack`]); removed with the custom domain. Empty
    /// when it ordered none, so a pack the user made is never removed.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cert_pack_id: String,
}

impl Item for WorkerDomain {
    fn vec(d: &Data) -> &Vec<Self> {
        &d.worker_domains
    }
    fn vec_mut(d: &mut Data) -> &mut Vec<Self> {
        &mut d.worker_domains
    }
    fn tombstones(d: &Data) -> &BTreeMap<String, SyncMeta> {
        &d.tombstones.worker_domains
    }
    fn tombstones_mut(d: &mut Data) -> &mut BTreeMap<String, SyncMeta> {
        &mut d.tombstones.worker_domains
    }
    fn meta(&self) -> &Meta {
        &self.meta
    }
    fn meta_mut(&mut self) -> &mut Meta {
        &mut self.meta
    }
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        self.hostname = hostname(&self.hostname).map_err(StoreError::Invalid)?;
        check_zone(zone, &self.hostname)?;
        if self.environment != ENVIRONMENT {
            return Err(StoreError::Invalid(format!("a Worker here has only the environment '{ENVIRONMENT}'")));
        }
        if self.service == crate::workers::auth_service::SCRIPT_NAME {
            crate::workers::auth_service::check_bind(d, &self.hostname)?;
        } else if !d.workers.iter().any(|w| w.name == self.service) {
            return Err(StoreError::Invalid(format!("worker script '{}' does not exist", self.service)));
        }
        let others = || d.worker_domains.iter().filter(|o| o.meta.id != self.meta.id);
        if let Some(o) = others().find(|o| o.hostname == self.hostname) {
            return Err(StoreError::Conflict(format!("'{}' is already the custom domain of the Worker '{}'", o.hostname, o.service)));
        }
        if others().filter(|o| o.meta.zone_id == zone.id).count() >= MAX_PER_ZONE {
            return Err(StoreError::Invalid(format!("a zone has at most {MAX_PER_ZONE} Worker custom domains")));
        }
        let made = d.records.iter().any(|r| r.id == self.record_id && r.zone_id == zone.id && r.name == self.hostname && r.proxied);
        if !made {
            return Err(StoreError::Invalid("the custom domain's record is missing".into()));
        }
        Ok(())
    }
}

/// A host name as stored: lower case, no trailing dot, a valid DNS name of
/// letters, digits and hyphens (no wildcard: a custom domain is one name).
pub fn hostname(raw: &str) -> Result<String, String> {
    let n = crate::dns::wire::normalize_name(raw).map_err(|e| format!("hostname: {e}"))?;
    if n.contains(['*', '_']) {
        return Err(format!("hostname: '{n}' is not a host name (no wildcards or underscores)"));
    }
    Ok(n)
}

/// The zone may have the host name as a custom domain: the name is in it,
/// and the zone is served (a certificate-only zone is not).
fn check_zone(zone: &Zone, host: &str) -> Result<(), StoreError> {
    if !in_zone(zone, host) {
        return Err(StoreError::Invalid(format!("'{host}' is not in the zone {}", zone.name)));
    }
    if zone.kind == "cert" {
        return Err(StoreError::Invalid(format!("the zone {} is certificate-only: it serves no Workers", zone.name)));
    }
    Ok(())
}

/// One host name to bind, checked as far as it can be without the
/// configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bind {
    pub hostname: String,
    pub service: String,
    pub zone_id: Option<String>,
    pub zone_name: Option<String>,
    /// Re-point a host name that is another Worker's custom domain.
    pub override_existing_origin: bool,
    /// Delete the A, AAAA and CNAME records already at the host name.
    pub override_existing_dns_record: bool,
}

/// One step of `Store::worker_domains_async`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DomainOp {
    Bind(Bind),
    /// Remove the custom domain with this id, and its record.
    Unbind(String),
}

/// What a binding does, worked out against the configuration as it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub zone_id: String,
    /// The custom domain of the host name already there, re-pointed.
    pub existing: Option<String>,
    /// Its record, still there and kept.
    pub record: Option<String>,
    /// Records in the way, deleted (`override_existing_dns_record`).
    pub delete: Vec<String>,
}

fn text(o: &Map<String, Value>, key: &str, at: &str) -> Result<Option<String>, String> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.trim().is_empty() => Ok(Some(s.trim().to_string())),
        Some(_) => Err(format!("{at}'{key}' must be a non-empty string")),
    }
}

fn flag(o: &Map<String, Value>, key: &str, default: bool, at: &str) -> Result<bool, String> {
    match o.get(key) {
        None | Some(Value::Null) => Ok(default),
        Some(Value::Bool(b)) => Ok(*b),
        Some(_) => Err(format!("{at}'{key}' must be true or false")),
    }
}

fn zone_name(o: &Map<String, Value>, at: &str) -> Result<Option<String>, String> {
    Ok(text(o, "zone_name", at)?.map(|n| n.trim_end_matches('.').to_ascii_lowercase()))
}

/// The body of `PUT /workers/domains`: `{hostname, service, environment?,
/// zone_id?, zone_name?, override_existing_dns_record?}`. A host name that is
/// already a custom domain is re-pointed to `service`, as Cloudflare's
/// "attach" does, unless `override_existing_origin` is false.
pub fn parse_bind(body: &Value) -> Result<Bind, String> {
    let Value::Object(o) = body else { return Err("the body must be an object".into()) };
    let hostname = hostname(&text(o, "hostname", "")?.ok_or("'hostname' is missing")?)?;
    let service = text(o, "service", "")?.ok_or("'service' is missing")?;
    if let Some(env) = text(o, "environment", "")? {
        if env != ENVIRONMENT {
            return Err(format!("a Worker here has only the environment '{ENVIRONMENT}', not '{env}'"));
        }
    }
    Ok(Bind {
        hostname,
        service,
        zone_id: text(o, "zone_id", "")?,
        zone_name: zone_name(o, "")?,
        override_existing_origin: flag(o, "override_existing_origin", true, "")?,
        override_existing_dns_record: flag(o, "override_existing_dns_record", false, "")?,
    })
}

/// The host names of a wrangler call (`origins`, or the changeset body):
/// `[{hostname, zone_id?, zone_name?, enabled?, previews_enabled?}]`, each
/// as a [`Bind`] for `service` with the given overrides.
pub fn parse_origins(service: &str, items: &Value, override_origin: bool, override_dns: bool) -> Result<Vec<Bind>, String> {
    let Value::Array(items) = items else { return Err("the custom domains must be an array".into()) };
    if items.len() > MAX_ORIGINS {
        return Err(format!("at most {MAX_ORIGINS} custom domains at once"));
    }
    let mut out: Vec<Bind> = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let at = format!("[{i}]: ");
        let Value::Object(o) = item else { return Err(format!("{at}a custom domain must be an object")) };
        let host = text(o, "hostname", &at)?.ok_or_else(|| format!("{at}'hostname' is missing"))?;
        let host = hostname(&host).map_err(|e| format!("{at}{e}"))?;
        if !flag(o, "enabled", true, &at)? {
            return Err(format!("{at}a custom domain that does not serve production ('enabled': false) is not supported"));
        }
        if flag(o, "previews_enabled", false, &at)? {
            return Err(format!("{at}there are no preview URLs here: set previews_enabled = false"));
        }
        if out.iter().any(|b| b.hostname == host) {
            return Err(format!("{at}'{host}' is given twice"));
        }
        out.push(Bind {
            hostname: host,
            service: service.to_string(),
            zone_id: text(o, "zone_id", &at)?,
            zone_name: zone_name(o, &at)?,
            override_existing_origin: override_origin,
            override_existing_dns_record: override_dns,
        });
    }
    Ok(out)
}

/// The body of `PUT /workers/scripts/{name}/domains/records`: the host
/// names, and whether the script's other custom domains go
/// (`override_scope`).
pub fn parse_records(service: &str, body: &Value) -> Result<(Vec<Bind>, bool), String> {
    let Value::Object(o) = body else { return Err("the body must be an object".into()) };
    let scope = flag(o, "override_scope", false, "")?;
    let origin = flag(o, "override_existing_origin", false, "")?;
    let dns = flag(o, "override_existing_dns_record", false, "")?;
    let origins = o.get("origins").ok_or("'origins' is missing")?;
    Ok((parse_origins(service, origins, origin, dns)?, scope))
}

/// The zone a host name goes into: the one named by id or by name, or else
/// the closest zone that holds it (`a.b.example.com` into `b.example.com`
/// rather than `example.com`, as its requests go).
pub fn zone_for<'a>(b: &Bind, zones: &'a [Zone]) -> Result<&'a Zone, StoreError> {
    let host = b.hostname.as_str();
    let zone = if let Some(id) = &b.zone_id {
        let z = zones.iter().find(|z| &z.id == id).ok_or_else(|| StoreError::Invalid(format!("'{host}': there is no zone '{id}'")))?;
        if b.zone_name.as_ref().is_some_and(|n| n != &z.name) {
            return Err(StoreError::Invalid(format!("'{host}': the zone '{id}' is not called '{}'", b.zone_name.as_deref().unwrap_or_default())));
        }
        z
    } else if let Some(name) = &b.zone_name {
        zones.iter().find(|z| &z.name == name).ok_or_else(|| StoreError::Invalid(format!("'{host}': there is no zone '{name}'")))?
    } else {
        zones
            .iter()
            .filter(|z| in_zone(z, host))
            .max_by_key(|z| z.name.len())
            .ok_or_else(|| StoreError::Invalid(format!("no zone here holds '{host}'")))?
    };
    check_zone(zone, host)?;
    Ok(zone)
}

/// The records of the zone at `host` that a custom domain there would
/// compete with, apart from `except` (its own).
fn in_the_way<'a>(d: &'a Data, zone_id: &str, host: &str, except: Option<&str>) -> Vec<&'a crate::store::Record> {
    d.records
        .iter()
        .filter(|r| r.zone_id == zone_id && r.name == host && competes(&r.rtype) && Some(r.id.as_str()) != except)
        .collect()
}

/// Work out a binding, or why it cannot be had: the zone and the Worker
/// must exist, a host name that is already another Worker's needs
/// `override_existing_origin` (and stays in its zone), and records in the
/// way need `override_existing_dns_record`.
pub fn plan_bind(d: &Data, b: &Bind) -> Result<Plan, StoreError> {
    let zone = zone_for(b, &d.zones)?;
    if b.service == crate::workers::auth_service::SCRIPT_NAME {
        crate::workers::auth_service::check_bind(d, &b.hostname)?;
    } else if !d.workers.iter().any(|w| w.name == b.service) {
        return Err(StoreError::Invalid(format!("worker script '{}' does not exist", b.service)));
    }
    let existing = d.worker_domains.iter().find(|w| w.hostname == b.hostname);
    if let Some(e) = existing {
        if e.meta.zone_id != zone.id {
            return Err(StoreError::Conflict(format!("'{}' is a custom domain in another zone: remove it there first", b.hostname)));
        }
        // the built-in OAuth provider's host moves only through its own endpoints
        crate::workers::auth_service::check_take(d, e, &b.service)?;
        if e.service != b.service && !b.override_existing_origin {
            return Err(StoreError::Conflict(format!(
                "'{}' is already the custom domain of the Worker '{}' (set override_existing_origin to move it)",
                b.hostname, e.service
            )));
        }
    }
    let record = existing.map(|e| e.record_id.clone()).filter(|id| d.records.iter().any(|r| &r.id == id && r.zone_id == zone.id && r.name == b.hostname));
    let delete: Vec<String> = in_the_way(d, &zone.id, &b.hostname, record.as_deref()).iter().map(|r| r.id.clone()).collect();
    if !delete.is_empty() && !b.override_existing_dns_record {
        let mut types: Vec<&str> = in_the_way(d, &zone.id, &b.hostname, record.as_deref()).iter().map(|r| r.rtype.as_str()).collect();
        types.dedup();
        return Err(StoreError::Conflict(format!(
            "'{}' already has DNS records ({}): set override_existing_dns_record to replace them with the custom domain",
            b.hostname,
            types.join(", ")
        )));
    }
    Ok(Plan { zone_id: zone.id.clone(), existing: existing.map(|e| e.meta.id.clone()), record, delete })
}

/// The record a custom domain makes at `host`.
pub fn record_input(host: &str) -> RecordInput {
    RecordInput {
        name: host.to_string(),
        rtype: "AAAA".into(),
        content: NO_ORIGIN.into(),
        ttl: 1,
        priority: None,
        proxied: true,
        comment: Some(RECORD_COMMENT.into()),
        origin: None,
    }
}

/// A record that is a custom domain's may not be changed or deleted on its
/// own: that is done by removing the custom domain.
pub fn guard_record(d: &Data, record_id: &str) -> Result<(), StoreError> {
    match d.worker_domains.iter().find(|w| w.record_id == record_id) {
        Some(w) => Err(StoreError::Conflict(format!(
            "this record belongs to the Worker custom domain '{}' (Worker '{}'): remove the custom domain (DELETE /workers/domains/{}) instead",
            w.hostname, w.service, w.meta.id
        ))),
        None => Ok(()),
    }
}

/// No A, AAAA or CNAME record may be added next to a custom domain: it
/// would take some of its visitors elsewhere (an unproxied address) or
/// stand in for its record.
pub fn check_record(d: &Data, zone_id: &str, name: &str, rtype: &str) -> Result<(), StoreError> {
    if !competes(rtype) {
        return Ok(());
    }
    match d.worker_domains.iter().find(|w| w.meta.zone_id == zone_id && w.hostname == name) {
        Some(w) => Err(StoreError::Conflict(format!(
            "'{name}' is the custom domain of the Worker '{}': it takes no {rtype} record until the custom domain is removed",
            w.service
        ))),
        None => Ok(()),
    }
}

/// A zone's custom domains for its snapshot: host name to Worker.
pub fn by_host(all: &[WorkerDomain], zone_id: &str) -> HashMap<String, String> {
    all.iter().filter(|w| w.meta.zone_id == zone_id).map(|w| (w.hostname.clone(), w.service.clone())).collect()
}

impl ZoneSnap {
    /// The Worker for a request: the custom domain of its host if there is
    /// one (then the routes are not looked at, not even those that switch
    /// Workers off), else the most specific route.
    pub fn worker_for(&self, host: &str, path: &str) -> Option<&str> {
        if let Some(script) = self.worker_domains.get(host) {
            return Some(script);
        }
        let path = crate::expr::normal_path(path);
        self.routes.iter().find(|r| r.matches(host, &path)).and_then(|r| r.script.as_deref())
    }

    /// Whether the host is one of the zone's custom domains.
    pub fn is_worker_domain(&self, host: &str) -> bool {
        self.worker_domains.contains_key(host)
    }
}

/// The certificate pack of the zone that covers `host` (by name or by the
/// wildcard one level up), active ones first: the edge serves its
/// certificate for the host name. `None`: no pack covers it, and visitors
/// get the zone's self-signed fallback until one is ordered.
pub fn cert_for<'a>(packs: &'a [CertificatePack], zone_id: &str, host: &str) -> Option<&'a CertificatePack> {
    let wildcard = host.split_once('.').map(|(_, parent)| format!("*.{parent}"));
    let covers = |p: &&CertificatePack| p.meta.zone_id == zone_id && p.hosts.iter().any(|h| h == host || Some(h) == wildcard.as_ref());
    packs.iter().filter(covers).find(|p| p.status == "active").or_else(|| packs.iter().find(covers))
}

/// Whether an uploaded certificate of the zone covers `host`, the way
/// [`cert_for`] looks at packs.
fn uploaded_covers(certs: &[Certificate], zone_id: &str, host: &str) -> bool {
    let wildcard = host.split_once('.').map(|(_, parent)| format!("*.{parent}"));
    certs.iter().any(|c| c.meta.zone_id == zone_id && c.hosts.iter().any(|h| h == host || Some(h) == wildcard.as_ref()))
}

/// What binding a host name does about its certificate ([`auto_pack`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AutoPack {
    /// Keep the pack an earlier binding of the host name ordered.
    Keep(String),
    /// Order a pack for the host name ([`pack_order`]).
    Order,
    /// Nothing: a pack or an uploaded certificate covers the name, or the
    /// zone cannot prove it (it is not fully hosted here).
    Nothing,
}

/// Whether binding orders a certificate pack for `host`: `previous` is the
/// pack an earlier binding of it ordered, kept while it is there.
pub fn auto_pack(d: &Data, zone_id: &str, host: &str, previous: &str) -> AutoPack {
    if !previous.is_empty() && d.certificate_packs.iter().any(|p| p.meta.id == previous && p.meta.zone_id == zone_id) {
        return AutoPack::Keep(previous.to_string());
    }
    let full = d.zones.iter().any(|z| z.id == zone_id && z.kind == "full");
    if !full || cert_for(&d.certificate_packs, zone_id, host).is_some() || uploaded_covers(&d.certificates, zone_id, host) {
        return AutoPack::Nothing;
    }
    AutoPack::Order
}

/// The pack binding orders: the host name alone, proven the default way,
/// as `POST /zones/{id}/ssl/certificate_packs` would make it (and checked
/// the same way when it is saved).
pub fn pack_order(host: &str) -> Value {
    json!({ "hosts": [host], "validation_method": "auto" })
}

/// A custom domain as the API answers it. Beside Cloudflare's fields:
/// `cert_status` (the covering pack's status, `custom` for an uploaded
/// certificate, else `none`), `cert_auto` (that pack is the one binding
/// ordered) and, with no certificate, `cert_note` saying why and what to do.
pub fn view(w: &WorkerDomain, d: &Data) -> Value {
    let zone = d.zones.iter().find(|z| z.id == w.meta.zone_id);
    let pack = cert_for(&d.certificate_packs, &w.meta.zone_id, &w.hostname);
    let status = match pack {
        Some(p) => p.status.as_str(),
        None if uploaded_covers(&d.certificates, &w.meta.zone_id, &w.hostname) => "custom",
        None => "none",
    };
    let mut v = json!({
        "id": w.meta.id,
        "hostname": w.hostname,
        "service": w.service,
        "environment": w.environment,
        "zone_id": w.meta.zone_id,
        "zone_name": zone.map(|z| z.name.clone()),
        "cert_id": pack.map(|p| p.meta.id.clone()),
        "cert_status": status,
        "cert_auto": pack.is_some_and(|p| !w.cert_pack_id.is_empty() && p.meta.id == w.cert_pack_id),
        "enabled": true,
        "previews_enabled": false,
        "created_on": w.meta.created_on,
        "modified_on": w.meta.modified_on,
    });
    if status == "none" {
        let note = match zone.map(|z| z.kind.as_str()) {
            Some("full") => "no certificate covers this name: bind it again to order one, or order a certificate pack".to_string(),
            kind => format!(
                "no certificate is ordered automatically in a {} zone (the name can only be proven once it points at the edge): point it here, then order a certificate pack for it",
                kind.unwrap_or("missing")
            ),
        };
        v["cert_note"] = note.into();
    }
    v
}

/// Whether a custom domain passes the list filters (`hostname`, `service`,
/// `zone_id`, `zone_name`, `environment`), as `GET /workers/domains` takes.
pub fn filtered(w: &WorkerDomain, d: &Data, q: &HashMap<String, String>) -> bool {
    let zone_name = || d.zones.iter().find(|z| z.id == w.meta.zone_id).map(|z| z.name.as_str()).unwrap_or_default();
    q.get("hostname").is_none_or(|h| h.trim().trim_end_matches('.').eq_ignore_ascii_case(&w.hostname))
        && q.get("service").is_none_or(|s| s == &w.service)
        && q.get("zone_id").is_none_or(|z| z == &w.meta.zone_id)
        && q.get("zone_name").is_none_or(|n| n.trim_end_matches('.').eq_ignore_ascii_case(zone_name()))
        && q.get("environment").is_none_or(|e| e == &w.environment)
}

/// The dry run wrangler asks for first: what binding `binds` (with
/// `replace` set, as the script's only custom domains) would add, remove,
/// re-point (`modified`) or leave (`modified: false`), and which host names
/// have records in the way. Nothing is written.
pub fn changeset(d: &Data, service: &str, binds: &[Bind], replace: bool) -> Result<Value, StoreError> {
    let (mut added, mut updated, mut conflicting) = (Vec::new(), Vec::new(), Vec::new());
    for b in binds {
        let zone = zone_for(b, &d.zones)?;
        let entry = |extra: Value| {
            let mut v = json!({
                "hostname": b.hostname, "service": service, "environment": ENVIRONMENT,
                "zone_id": zone.id, "zone_name": zone.name, "enabled": true, "previews_enabled": false,
            });
            if let (Some(o), Value::Object(more)) = (v.as_object_mut(), extra) {
                o.extend(more);
            }
            v
        };
        match d.worker_domains.iter().find(|w| w.hostname == b.hostname) {
            Some(w) => updated.push(entry(json!({ "id": w.meta.id, "service": w.service, "modified": w.service != service }))),
            None if !in_the_way(d, &zone.id, &b.hostname, None).is_empty() => conflicting.push(entry(json!({}))),
            None => added.push(entry(json!({}))),
        }
    }
    let removed: Vec<Value> = if replace {
        d.worker_domains.iter().filter(|w| w.service == service && !binds.iter().any(|b| b.hostname == w.hostname)).map(|w| view(w, d)).collect()
    } else {
        Vec::new()
    };
    Ok(json!({ "added": added, "removed": removed, "updated": updated, "conflicting": conflicting }))
}

/// The steps of `PUT /workers/scripts/{name}/domains/records`: with
/// `scope`, the script's custom domains that are not among `binds` go,
/// then each of `binds` is bound.
pub fn records_ops(d: &Data, service: &str, binds: Vec<Bind>, scope: bool) -> Vec<DomainOp> {
    let mut ops: Vec<DomainOp> = Vec::new();
    if scope {
        ops.extend(
            d.worker_domains
                .iter()
                .filter(|w| w.service == service && !binds.iter().any(|b| b.hostname == w.hostname))
                .map(|w| DomainOp::Unbind(w.meta.id.clone())),
        );
    }
    ops.extend(binds.into_iter().map(DomainOp::Bind));
    ops
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::testutil::{rec, temp_store};
    use crate::store::Store;

    fn worker(store: &Store, name: &str) {
        store.put_worker(name, Some("export default { fetch() { return new Response('ok') } }".into()), None).unwrap();
    }

    /// A bind as the parsers make one: the host name normalized.
    fn bind(host: &str, service: &str) -> Bind {
        Bind {
            hostname: hostname(host).unwrap(),
            service: service.into(),
            zone_id: None,
            zone_name: None,
            override_existing_origin: true,
            override_existing_dns_record: false,
        }
    }

    async fn one(store: &Store, b: Bind) -> Result<WorkerDomain, StoreError> {
        store.worker_domains_async(move |_| Ok(vec![DomainOp::Bind(b)])).await.map(|mut v| v.remove(0))
    }

    async fn unbind(store: &Store, id: &str) -> Result<Vec<WorkerDomain>, StoreError> {
        let id = id.to_string();
        store.worker_domains_async(move |_| Ok(vec![DomainOp::Unbind(id)])).await
    }

    fn records_at(store: &Store, zone: &str, host: &str) -> Vec<crate::store::Record> {
        store.list_records(zone).unwrap().1.into_iter().filter(|r| r.name == host).collect()
    }

    #[test]
    fn host_names_are_stored_in_one_form_and_wildcards_are_refused() {
        assert_eq!(hostname(" Shop.Example.COM. ").unwrap(), "shop.example.com");
        for bad in ["*.example.com", "_dmarc.example.com", "", "a..example.com", "exa mple.com", &"a".repeat(64)] {
            assert!(hostname(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_account_body_is_checked_before_anything_is_looked_up() {
        let b = parse_bind(&json!({ "hostname": "Shop.Example.com", "service": "w", "environment": "production", "zone_id": "z1" })).unwrap();
        assert_eq!(b, Bind { hostname: "shop.example.com".into(), service: "w".into(), zone_id: Some("z1".into()), zone_name: None, override_existing_origin: true, override_existing_dns_record: false });
        let b = parse_bind(&json!({ "hostname": "a.example.com", "service": "w", "zone_name": "Example.com.", "override_existing_dns_record": true, "override_existing_origin": false })).unwrap();
        assert_eq!((b.zone_name.as_deref(), b.override_existing_dns_record, b.override_existing_origin), (Some("example.com"), true, false));
        for (body, needle) in [
            (json!([]), "object"),
            (json!({ "service": "w" }), "'hostname' is missing"),
            (json!({ "hostname": "a.example.com" }), "'service' is missing"),
            (json!({ "hostname": "", "service": "w" }), "non-empty"),
            (json!({ "hostname": 5, "service": "w" }), "non-empty"),
            (json!({ "hostname": "*.example.com", "service": "w" }), "wildcard"),
            (json!({ "hostname": "a.example.com", "service": "w", "environment": "staging" }), "only the environment"),
            (json!({ "hostname": "a.example.com", "service": "w", "override_existing_dns_record": "yes" }), "true or false"),
            (json!({ "hostname": "a.example.com", "service": "w", "zone_id": 7 }), "'zone_id'"),
        ] {
            let e = parse_bind(&body).unwrap_err();
            assert!(e.contains(needle), "{body}: {e}");
        }
    }

    #[test]
    fn wranglers_origins_are_checked_and_previews_refused() {
        let ok = parse_origins("w", &json!([{ "hostname": "a.example.com" }, { "hostname": "b.example.net", "zone_name": "example.net", "enabled": true, "previews_enabled": false }]), false, true).unwrap();
        assert_eq!(ok.len(), 2);
        assert!(!ok[0].override_existing_origin && ok[0].override_existing_dns_record && ok[0].service == "w");
        assert!(parse_origins("w", &json!([]), false, false).unwrap().is_empty());
        for (body, needle) in [
            (json!({ "hostname": "a.example.com" }), "array"),
            (json!(["a.example.com"]), "object"),
            (json!([{}]), "'hostname' is missing"),
            (json!([{ "hostname": "a.example.com", "previews_enabled": true }]), "preview"),
            (json!([{ "hostname": "a.example.com", "enabled": false }]), "production"),
            (json!([{ "hostname": "a.example.com" }, { "hostname": "A.example.com." }]), "twice"),
            (json!([{ "hostname": "a.example.com", "enabled": "no" }]), "true or false"),
        ] {
            let e = parse_origins("w", &body, false, false).unwrap_err();
            assert!(e.starts_with("[") || needle == "array", "{e}");
            assert!(e.contains(needle), "{body}: {e}");
        }
        let many: Vec<Value> = (0..=MAX_ORIGINS).map(|i| json!({ "hostname": format!("h{i}.example.com") })).collect();
        assert!(parse_origins("w", &Value::Array(many), false, false).unwrap_err().contains("at most"));
        let (binds, scope) = parse_records("w", &json!({ "override_scope": true, "override_existing_origin": false, "override_existing_dns_record": false, "origins": [{ "hostname": "a.example.com" }] })).unwrap();
        assert!(scope && binds.len() == 1);
        assert!(parse_records("w", &json!({ "override_scope": true })).unwrap_err().contains("'origins'"));
        assert!(parse_records("w", &json!([])).is_err());
    }

    #[tokio::test]
    async fn binding_makes_a_proxied_record_and_unbinding_removes_it() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let d = one(&store, bind("Shop.Example.com", "w")).await.unwrap();
        assert_eq!((d.hostname.as_str(), d.service.as_str(), d.meta.zone_id.as_str(), d.environment.as_str()), ("shop.example.com", "w", zone.as_str(), "production"));
        let recs = records_at(&store, &zone, "shop.example.com");
        assert_eq!(recs.len(), 1);
        let r = &recs[0];
        assert_eq!((r.rtype.as_str(), r.content.as_str(), r.proxied, r.id.as_str()), ("AAAA", NO_ORIGIN, true, d.record_id.as_str()));
        // the edge sends the whole host name to the Worker
        let snap = store.snapshot();
        let zs = snap.edge_zone("shop.example.com").expect("served at the edge");
        assert_eq!(zs.worker_for("shop.example.com", "/any/path"), Some("w"));
        assert_eq!(zs.worker_for("other.example.com", "/"), None);
        // unbinding takes the record with it
        let gone = unbind(&store, &d.meta.id).await.unwrap();
        assert!(gone.is_empty(), "an unbind answers no domain");
        assert!(records_at(&store, &zone, "shop.example.com").is_empty());
        assert!(store.snapshot().edge_zone("shop.example.com").is_none());
        assert!(matches!(unbind(&store, &d.meta.id).await, Err(StoreError::NotFound)));
    }

    #[tokio::test]
    async fn records_in_the_way_are_a_conflict_unless_overridden() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        store.create_record(&zone, rec("shop", "A", "192.0.2.10")).unwrap();
        store.create_record(&zone, rec("shop", "AAAA", "2001:db8::10")).unwrap();
        let txt = store.create_record(&zone, rec("shop", "TXT", "kept")).unwrap().1;
        match one(&store, bind("shop.example.com", "w")).await {
            Err(StoreError::Conflict(m)) => assert!(m.contains("A, AAAA") && m.contains("override_existing_dns_record"), "{m}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(records_at(&store, &zone, "shop.example.com").len(), 3, "nothing changed");
        assert!(store.all_items::<WorkerDomain>().is_empty());
        let d = one(&store, Bind { override_existing_dns_record: true, ..bind("shop.example.com", "w") }).await.unwrap();
        let left: Vec<(String, String)> = records_at(&store, &zone, "shop.example.com").into_iter().map(|r| (r.rtype, r.id)).collect();
        assert_eq!(left.len(), 2);
        assert!(left.contains(&("TXT".into(), txt.id.clone())), "other types stay");
        assert!(left.contains(&("AAAA".into(), d.record_id.clone())));
        // a CNAME is in the way too
        store.create_record(&zone, rec("cdn", "CNAME", "origin.example.net")).unwrap();
        assert!(matches!(one(&store, bind("cdn.example.com", "w")).await, Err(StoreError::Conflict(_))));
        // records below or beside the name are not
        store.create_record(&zone, rec("x.api", "A", "192.0.2.11")).unwrap();
        assert!(one(&store, bind("api.example.com", "w")).await.is_ok());
    }

    #[tokio::test]
    async fn the_record_of_a_custom_domain_is_not_changed_on_its_own() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let d = one(&store, bind("shop.example.com", "w")).await.unwrap();
        assert!(matches!(store.delete_record(&zone, &d.record_id), Err(StoreError::Conflict(m)) if m.contains("DELETE /workers/domains/")));
        assert!(matches!(store.update_record(&zone, &d.record_id, rec("shop", "AAAA", "2001:db8::1")), Err(StoreError::Conflict(_))));
        // nor does anything compete with it
        for (t, c) in [("A", "192.0.2.1"), ("AAAA", "2001:db8::2"), ("CNAME", "origin.example.net")] {
            assert!(matches!(store.create_record(&zone, rec("shop", t, c)), Err(StoreError::Conflict(_))), "{t}");
        }
        let other = store.create_record(&zone, rec("www", "A", "192.0.2.3")).unwrap().1;
        assert!(matches!(store.update_record(&zone, &other.id, rec("shop", "A", "192.0.2.3")), Err(StoreError::Conflict(_))), "moving one there");
        assert!(store.create_record(&zone, rec("shop", "TXT", "fine")).is_ok());
        // the Worker cannot go while the custom domain is there
        assert!(matches!(store.delete_worker("w"), Err(StoreError::Conflict(m)) if m.contains("custom domain")));
        unbind(&store, &d.meta.id).await.unwrap();
        assert!(store.delete_worker("w").is_ok());
    }

    #[tokio::test]
    async fn binding_again_re_points_and_keeps_the_record() {
        let store = temp_store();
        store.create_zone("example.com").unwrap();
        worker(&store, "a");
        worker(&store, "b");
        let first = one(&store, bind("shop.example.com", "a")).await.unwrap();
        let again = one(&store, bind("shop.example.com", "b")).await.unwrap();
        assert_eq!((again.meta.id.as_str(), again.record_id.as_str(), again.service.as_str()), (first.meta.id.as_str(), first.record_id.as_str(), "b"));
        assert_eq!(again.meta.created_on, first.meta.created_on);
        // wrangler without a terminal answer: another Worker's is a conflict
        let keep = Bind { override_existing_origin: false, ..bind("shop.example.com", "a") };
        assert!(matches!(one(&store, keep).await, Err(StoreError::Conflict(m)) if m.contains("'b'")));
        assert_eq!(store.all_items::<WorkerDomain>().len(), 1);
    }

    #[tokio::test]
    async fn zones_and_workers_that_are_not_there_or_do_not_hold_the_name_are_refused() {
        let store = temp_store();
        let com = store.create_zone("example.com").unwrap().id;
        let shop = store.create_zone("shop.example.com").unwrap().id;
        let net = store.create_zone("example.net").unwrap().id;
        let cert = store.create_zone_as("example.org", "cert").unwrap().id;
        worker(&store, "w");
        // the closest zone, or the one named
        assert_eq!(one(&store, bind("a.shop.example.com", "w")).await.unwrap().meta.zone_id, shop);
        assert_eq!(one(&store, Bind { zone_name: Some("example.com".into()), ..bind("b.shop.example.com", "w") }).await.unwrap().meta.zone_id, com);
        let fails = |b: Bind, needle: &'static str| {
            let store = &store;
            async move {
                match one(store, b).await {
                    Err(StoreError::Invalid(m)) => assert!(m.contains(needle), "{m}"),
                    other => panic!("{needle}: {other:?}"),
                }
            }
        };
        fails(bind("a.example.org.test", "w"), "no zone").await;
        fails(Bind { zone_id: Some(net.clone()), ..bind("c.example.com", "w") }, "not in the zone").await;
        fails(Bind { zone_id: Some("nope".into()), ..bind("c.example.com", "w") }, "no zone 'nope'").await;
        fails(Bind { zone_id: Some(com.clone()), zone_name: Some("example.net".into()), ..bind("c.example.com", "w") }, "is not called").await;
        fails(bind("www.example.org", "w"), "certificate-only").await;
        fails(Bind { zone_id: Some(cert), ..bind("www.example.org", "w") }, "certificate-only").await;
        fails(bind("c.example.com", "missing"), "does not exist").await;
        fails(bind("badexample.com", "w"), "no zone").await;
        // a name bound in one zone is not taken into another
        one(&store, bind("d.shop.example.com", "w")).await.unwrap();
        let elsewhere = Bind { zone_id: Some(com), ..bind("d.shop.example.com", "w") };
        assert!(matches!(one(&store, elsewhere).await, Err(StoreError::Conflict(m)) if m.contains("another zone")));
    }

    #[tokio::test]
    async fn one_failing_step_leaves_everything_as_it_was() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let a = one(&store, bind("a.example.com", "w")).await.unwrap();
        let ops = vec![DomainOp::Unbind(a.meta.id.clone()), DomainOp::Bind(bind("b.example.com", "w")), DomainOp::Bind(bind("c.example.com", "missing"))];
        assert!(store.worker_domains_async(move |_| Ok(ops)).await.is_err());
        let left: Vec<String> = store.all_items::<WorkerDomain>().into_iter().map(|w| w.hostname).collect();
        assert_eq!(left, vec!["a.example.com"]);
        assert_eq!(records_at(&store, &zone, "a.example.com").len(), 1);
        assert!(records_at(&store, &zone, "b.example.com").is_empty());
    }

    #[tokio::test]
    async fn a_custom_domain_wins_over_the_routes_of_its_host() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "domain");
        worker(&store, "routed");
        store.create_record(&zone, crate::store::RecordInput { proxied: true, ..rec("www", "A", "192.0.2.20") }).unwrap();
        store.save_item::<crate::items::WorkerRoute>(&zone, None, json!({ "pattern": "shop.example.com/api/*", "script": "routed" }), true).unwrap();
        store.save_item::<crate::items::WorkerRoute>(&zone, None, json!({ "pattern": "shop.example.com/off/*", "script": null }), true).unwrap();
        store.save_item::<crate::items::WorkerRoute>(&zone, None, json!({ "pattern": "www.example.com/*", "script": "routed" }), true).unwrap();
        one(&store, bind("shop.example.com", "domain")).await.unwrap();
        let snap = store.snapshot();
        let zs = snap.edge_zone("shop.example.com").unwrap();
        assert!(zs.is_worker_domain("shop.example.com") && !zs.is_worker_domain("www.example.com"));
        assert_eq!(zs.worker_for("shop.example.com", "/api/x"), Some("domain"));
        assert_eq!(zs.worker_for("shop.example.com", "/off/x"), Some("domain"), "a route that switches Workers off does not either");
        assert_eq!(zs.worker_for("www.example.com", "/"), Some("routed"), "other hosts keep their routes");
        assert_eq!(zs.worker_for("a.shop.example.com", "/"), None, "only the name itself");
    }

    #[tokio::test]
    async fn deleting_the_zone_takes_its_custom_domains() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        one(&store, bind("shop.example.com", "w")).await.unwrap();
        store.delete_zone(&zone).unwrap();
        assert!(store.all_items::<WorkerDomain>().is_empty());
        assert!(store.delete_worker("w").is_ok());
    }

    #[tokio::test]
    async fn the_changeset_says_what_would_change_and_writes_nothing() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        worker(&store, "other");
        one(&store, bind("mine.example.com", "w")).await.unwrap();
        one(&store, bind("theirs.example.com", "other")).await.unwrap();
        one(&store, bind("old.example.com", "w")).await.unwrap();
        store.create_record(&zone, rec("taken", "A", "192.0.2.30")).unwrap();
        let binds = parse_origins("w", &json!([{ "hostname": "mine.example.com" }, { "hostname": "theirs.example.com" }, { "hostname": "taken.example.com" }, { "hostname": "new.example.com" }]), false, false).unwrap();
        let before = store.all_items::<WorkerDomain>().len();
        let d = store.with_data(|d| d.clone());
        let c = changeset(&d, "w", &binds, true).unwrap();
        let hosts = |k: &str| c[k].as_array().unwrap().iter().map(|v| v["hostname"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(hosts("added"), vec!["new.example.com"]);
        assert_eq!(hosts("conflicting"), vec!["taken.example.com"]);
        assert_eq!(hosts("updated"), vec!["mine.example.com", "theirs.example.com"]);
        assert_eq!(c["updated"][0]["modified"], json!(false));
        assert_eq!(c["updated"][1]["modified"], json!(true));
        assert_eq!(c["updated"][1]["service"], json!("other"), "names whose it is now");
        assert_eq!(hosts("removed"), vec!["old.example.com"]);
        assert_eq!(c["added"][0]["zone_id"], json!(zone));
        assert_eq!(changeset(&d, "w", &binds, false).unwrap()["removed"], json!([]));
        assert_eq!(store.all_items::<WorkerDomain>().len(), before);
        // a name no zone holds is an error, as the binding would be
        let stray = parse_origins("w", &json!([{ "hostname": "example.org" }]), false, false).unwrap();
        assert!(changeset(&d, "w", &stray, true).is_err());
    }

    #[tokio::test]
    async fn wranglers_records_call_makes_the_scripts_domains_exactly_those_given() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        worker(&store, "other");
        one(&store, bind("old.example.com", "w")).await.unwrap();
        one(&store, bind("theirs.example.com", "other")).await.unwrap();
        store.create_record(&zone, rec("taken", "CNAME", "origin.example.net")).unwrap();
        let body = json!({ "override_scope": true, "override_existing_origin": false, "override_existing_dns_record": false,
            "origins": [{ "hostname": "new.example.com" }, { "hostname": "taken.example.com" }] });
        let (binds, scope) = parse_records("w", &body).unwrap();
        // the CNAME in the way stops all of it
        let ops = records_ops(&store.with_data(|d| d.clone()), "w", binds.clone(), scope);
        assert!(matches!(store.worker_domains_async(move |_| Ok(ops)).await, Err(StoreError::Conflict(_))));
        assert!(store.all_items::<WorkerDomain>().iter().any(|w| w.hostname == "old.example.com"));
        // with the overrides wrangler sets without a terminal it goes through
        let body = json!({ "override_scope": true, "override_existing_origin": true, "override_existing_dns_record": true,
            "origins": [{ "hostname": "new.example.com" }, { "hostname": "taken.example.com" }] });
        let (binds, scope) = parse_records("w", &body).unwrap();
        store.worker_domains_async(move |d| Ok(records_ops(d, "w", binds, scope))).await.unwrap();
        let mut now: Vec<(String, String)> = store.all_items::<WorkerDomain>().into_iter().map(|w| (w.hostname, w.service)).collect();
        now.sort();
        assert_eq!(now, vec![
            ("new.example.com".into(), "w".into()),
            ("taken.example.com".into(), "w".into()),
            ("theirs.example.com".into(), "other".into()),
        ]);
        assert!(records_at(&store, &zone, "old.example.com").is_empty(), "the dropped domain's record went with it");
        assert_eq!(records_at(&store, &zone, "taken.example.com").len(), 1);
        assert_eq!(records_at(&store, &zone, "taken.example.com")[0].rtype, "AAAA");
    }

    #[tokio::test]
    async fn a_custom_domain_whose_record_went_missing_gets_it_back_when_bound_again() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let d = one(&store, bind("shop.example.com", "w")).await.unwrap();
        // as an older node that knows nothing of custom domains might do
        store.drop_record_for_tests(&zone, &d.record_id);
        assert!(store.snapshot().edge_zone("shop.example.com").is_none());
        let again = one(&store, bind("shop.example.com", "w")).await.unwrap();
        assert_eq!(again.meta.id, d.meta.id);
        assert_ne!(again.record_id, d.record_id);
        assert!(store.snapshot().edge_zone("shop.example.com").is_some());
        // and unbinding one without a record still works
        store.drop_record_for_tests(&zone, &again.record_id);
        assert!(unbind(&store, &d.meta.id).await.is_ok());
    }

    #[tokio::test]
    async fn a_zone_holds_at_most_so_many_custom_domains() {
        let store = temp_store();
        store.create_zone("example.com").unwrap();
        worker(&store, "w");
        let binds: Vec<DomainOp> = (0..MAX_PER_ZONE).map(|i| DomainOp::Bind(bind(&format!("h{i}.example.com"), "w"))).collect();
        store.worker_domains_async(move |_| Ok(binds)).await.unwrap();
        assert!(matches!(one(&store, bind("one-more.example.com", "w")).await, Err(StoreError::Invalid(m)) if m.contains("at most")));
        // re-pointing one that is there still works
        assert!(one(&store, bind("h0.example.com", "w")).await.is_ok());
    }

    #[test]
    fn the_certificate_is_the_zones_pack_that_covers_the_name() {
        let pack = |id: &str, hosts: &[&str], status: &str| -> CertificatePack {
            serde_json::from_value(json!({
                "id": id, "zone_id": "z1", "created_on": "", "modified_on": "", "hosts": hosts, "validation_method": "dns",
                "status": status, "error": "", "certificate": "", "private_key": "", "issued_on": null, "expires_on": null,
                "attempts": 0, "next_attempt": null,
            }))
            .unwrap()
        };
        let packs = vec![pack("p1", &["example.com", "*.example.com"], "pending"), pack("p2", &["*.example.com"], "active"), pack("p3", &["deep.a.example.com"], "active")];
        assert_eq!(cert_for(&packs, "z1", "shop.example.com").unwrap().meta.id, "p2", "an active one first");
        assert_eq!(cert_for(&packs, "z1", "example.com").unwrap().meta.id, "p1");
        assert_eq!(cert_for(&packs, "z1", "deep.a.example.com").unwrap().meta.id, "p3");
        assert!(cert_for(&packs, "z1", "other.a.example.com").is_none(), "a wildcard covers one level only");
        assert!(cert_for(&packs, "z2", "shop.example.com").is_none(), "another zone's pack");
    }

    fn packs(store: &Store) -> Vec<CertificatePack> {
        store.all_packs()
    }

    #[tokio::test]
    async fn binding_a_name_nothing_covers_orders_a_pack_for_it_and_unbinding_removes_it() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let d = one(&store, bind("shop.example.com", "w")).await.unwrap();
        let all = packs(&store);
        assert_eq!(all.len(), 1);
        let p = &all[0];
        assert_eq!((p.meta.zone_id.as_str(), p.hosts.clone(), p.validation_method.as_str(), p.status.as_str()), (zone.as_str(), vec!["shop.example.com".to_string()], "auto", "pending"));
        assert_eq!(d.cert_pack_id, p.meta.id);
        let v = store.with_data(|data| view(&d, data));
        assert_eq!((v["cert_id"].clone(), v["cert_status"].clone(), v["cert_auto"].clone()), (json!(p.meta.id), json!("pending"), json!(true)));
        assert!(v.get("cert_note").is_none());
        // re-pointing keeps the pack, binding again orders no second one
        worker(&store, "w2");
        let again = one(&store, bind("shop.example.com", "w2")).await.unwrap();
        assert_eq!((again.cert_pack_id.as_str(), packs(&store).len()), (p.meta.id.as_str(), 1));
        // the pack goes with the custom domain
        unbind(&store, &d.meta.id).await.unwrap();
        assert!(packs(&store).is_empty());
    }

    #[tokio::test]
    async fn a_name_a_pack_or_an_uploaded_certificate_covers_orders_nothing() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let wildcard: CertificatePack = store.save_item(&zone, None, json!({ "hosts": ["*.example.com"] }), true).unwrap();
        let d = one(&store, bind("shop.example.com", "w")).await.unwrap();
        assert!(d.cert_pack_id.is_empty());
        assert_eq!(packs(&store).len(), 1);
        let v = store.with_data(|data| view(&d, data));
        assert_eq!((v["cert_id"].clone(), v["cert_status"].clone(), v["cert_auto"].clone()), (json!(wildcard.meta.id), json!("pending"), json!(false)));
        // an uploaded certificate counts too
        let own = rcgen::generate_simple_self_signed(vec!["deep.a.example.com".to_string()]).unwrap();
        let _: Certificate = store
            .save_item(&zone, None, json!({ "hosts": ["deep.a.example.com"], "certificate": own.cert.pem(), "private_key": own.signing_key.serialize_pem() }), true)
            .unwrap();
        let deep = one(&store, bind("deep.a.example.com", "w")).await.unwrap();
        assert!(deep.cert_pack_id.is_empty());
        assert_eq!(store.with_data(|data| view(&deep, data))["cert_status"], json!("custom"));
        assert_eq!(packs(&store).len(), 1);
        // unbinding leaves the user's pack alone
        unbind(&store, &d.meta.id).await.unwrap();
        unbind(&store, &deep.meta.id).await.unwrap();
        assert_eq!(packs(&store).iter().map(|p| p.meta.id.clone()).collect::<Vec<_>>(), vec![wildcard.meta.id]);
    }

    #[tokio::test]
    async fn unbinding_removes_only_the_pack_binding_ordered() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap().id;
        worker(&store, "w");
        let auto = one(&store, bind("a.example.com", "w")).await.unwrap();
        // a pack the user orders afterwards for the same name is theirs
        let theirs: CertificatePack = store.save_item(&zone, None, json!({ "hosts": ["a.example.com", "b.example.com"] }), true).unwrap();
        let b = one(&store, bind("b.example.com", "w")).await.unwrap();
        assert!(b.cert_pack_id.is_empty(), "the user's pack covers it");
        unbind(&store, &auto.meta.id).await.unwrap();
        unbind(&store, &b.meta.id).await.unwrap();
        assert_eq!(packs(&store).iter().map(|p| p.meta.id.clone()).collect::<Vec<_>>(), vec![theirs.meta.id.clone()]);
        // an auto pack the user deleted is not looked for; binding again orders a new one
        let c = one(&store, bind("c.example.com", "w")).await.unwrap();
        store.delete_item::<CertificatePack>(&zone, &c.cert_pack_id).unwrap();
        assert_eq!(store.with_data(|data| view(&c, data))["cert_status"], json!("none"));
        let c2 = one(&store, bind("c.example.com", "w")).await.unwrap();
        assert!(!c2.cert_pack_id.is_empty() && c2.cert_pack_id != c.cert_pack_id);
        unbind(&store, &c2.meta.id).await.unwrap();
        assert_eq!(packs(&store).len(), 1);
        // a failed binding orders nothing
        let ops = vec![DomainOp::Bind(bind("d.example.com", "w")), DomainOp::Bind(bind("e.example.com", "missing"))];
        assert!(store.worker_domains_async(move |_| Ok(ops)).await.is_err());
        assert_eq!(packs(&store).len(), 1);
    }

    #[tokio::test]
    async fn a_partial_zone_orders_no_certificate_and_says_why() {
        let store = temp_store();
        store.create_zone_as("example.net", "partial").unwrap();
        worker(&store, "w");
        let d = one(&store, bind("shop.example.net", "w")).await.unwrap();
        assert!(d.cert_pack_id.is_empty() && packs(&store).is_empty());
        let v = store.with_data(|data| view(&d, data));
        assert_eq!((v["cert_id"].clone(), v["cert_status"].clone(), v["cert_auto"].clone()), (Value::Null, json!("none"), json!(false)));
        assert!(v["cert_note"].as_str().unwrap().contains("partial zone"), "{v}");
    }
}
