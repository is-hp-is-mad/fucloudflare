//! Persistent control-plane state (zones + records) and the immutable
//! lookup snapshot the data plane reads from.
//!
//! Writes go through a mutex, are persisted atomically to a JSON file and
//! then published as a fresh `Arc<Snapshot>`; readers never block on writers.

use crate::dns::wire::{self, normalize_name};
use crate::expr::Expr;
use crate::items::{
    AcmeChallenge, CacheRule, Certificate, CertificatePack, EdgeNode, EmailRule, FirewallRule, Item, LocalProxyRule, Meta,
    NodeTelemetry, OriginRule, PurgeOp, RateLimit, RedirectRule, Settings, SpectrumApp, SteerRule, TransformRule,
    WorkerRoute, WorkerScript,
};
use crate::lists::{IpList, ListSets};
use crate::sync::{unix_ms, AcmeLease, DomainDelta, HlcClock, SyncMeta, SyncProvider};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

const DURABLE_TOMBSTONE_TTL_MS: u64 = 30 * 86_400_000;
const EPHEMERAL_TOMBSTONE_TTL_MS: u64 = 3_600_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Zone {
    pub id: String,
    pub name: String,
    pub status: String,
    pub paused: bool,
    pub name_servers: Vec<String>,
    pub serial: u32,
    /// `full`: the domain's NS records point at us. `partial`: the domain
    /// stays with another DNS provider and CNAMEs individual hosts to us.
    /// `cert`: only certificates are managed for it (DNS-01 through a CNAME
    /// delegation of `_acme-challenge`); it is not served -- no DNS answers,
    /// no CDN, not exported to the SNI split -- so its names can belong to
    /// other services or to proxy rules.
    #[serde(default = "Zone::default_kind", rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub settings: Settings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dnssec: Option<crate::dns::dnssec::DnssecConfig>,
    /// The key forwarded mail of this zone is signed with (crate::dkim);
    /// kept here rather than in `settings`, which the API shows as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email_dkim: Option<crate::dkim::DkimKey>,
    /// The zone's private CA for origin certificates (crate::origin_ca); its
    /// key, like the DKIM key, is never answered by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_ca: Option<crate::origin_ca::OriginCa>,
    /// The keys signed URLs of the zone are checked with, and the paths
    /// that need one (crate::edge::signedurl); like the DKIM key, the
    /// secrets are never answered by the API.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signed_urls: Option<crate::edge::signedurl::SignedUrls>,
    /// The id of the user the zone belongs to (crate::tenancy); none: the
    /// administrators' only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The owner is somebody who is not an administrator: the zone's
    /// origins may then be no loopback, private or reserved address and no
    /// node of the fleet (no `NODE` record, no `origin_node`), when its
    /// records and rules are written and again when a request is sent on.
    /// Kept up to date from the accounts (see [`Store::restrict_origins_async`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restricted_origins: bool,
    /// What is known of the domain's delegation (crate::zonecheck); none for
    /// a zone that never had to wait and never moved away.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation: Option<crate::zonecheck::Activation>,
    /// `always_use_https` is on because new zones start with it, not because
    /// somebody chose it: http is sent to https only where the edge has a
    /// certificate for the host (crate::edge). Saving the setting ends it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub https_when_ready: bool,
    pub created_on: String,
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Zone {
    fn default_kind() -> String {
        "full".into()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub zone_id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub rtype: String,
    pub content: String,
    /// 1 means "automatic" (served as 300), like Cloudflare.
    pub ttl: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u16>,
    pub proxied: bool,
    #[serde(default)]
    pub comment: Option<String>,
    /// Proxied records: how to talk to the origin, where the usual does not do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<RecordOrigin>,
    pub created_on: String,
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// How the edge reaches the origin behind a proxied record, where that
/// differs from the usual: the visitor's host name as Host header and TLS
/// server name, the scheme that goes with the zone's ssl mode, its default
/// port. The case this is for: an origin that itself sits behind another
/// CDN, reached at an address of that CDN under one name (the server name)
/// while being asked for another (the Host header).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RecordOrigin {
    /// TLS server name presented to the origin. Having one means HTTPS,
    /// unless the scheme says otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// Host header sent to the origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_header: Option<String>,
    /// Port of the origin.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    /// Route internally to this edge node (`127.0.0.1:<port>` if self, else
    /// `<node_ip>:<port>`). Kept for the records that have it: new ones take
    /// a `NODE` record instead.
    #[serde(default, alias = "origin_node", skip_serializing_if = "Option::is_none")]
    pub node: Option<String>,
    /// `NODE` records: the address the node connects to, on itself (127.0.0.1
    /// when not given; ::1, another address or a host name it resolves).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// http or https, whatever the zone's ssl mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    /// Share of the requests among the addresses of the name (1 to 100; 1 when not given).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub weight: Option<u32>,
    /// The tunnel (crate::tunnel) that reaches the origin, by id: always
    /// (`tunnel_mode` `only`) or when the origin cannot be reached
    /// (`fallback`, the default).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel: Option<String>,
    /// `only` or `fallback`; only with `tunnel`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_mode: Option<String>,
    /// Origin answers (502, 503, 504) that also send a `fallback` record's
    /// request through the tunnel; by default only failures to connect do.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tunnel_fallback_status: Vec<u16>,
}

impl RecordOrigin {
    pub fn is_empty(&self) -> bool {
        *self == RecordOrigin::default()
    }

    /// How the origin is reached, whatever its share of the requests: two
    /// addresses reached the same way can stand in for each other.
    pub fn way(origin: Option<&RecordOrigin>) -> Option<RecordOrigin> {
        origin.map(|o| RecordOrigin { weight: None, ..o.clone() }).filter(|o| !o.is_empty())
    }

    /// Normalized and checked; nothing if no option is set.
    fn validated(self) -> Result<Option<RecordOrigin>, StoreError> {
        let host = |what: &str, value: Option<String>| match value.map(|v| v.trim().to_string()).filter(|v| !v.is_empty()) {
            Some(v) => crate::items::check_host(what, &v).map(Some),
            None => Ok(None),
        };
        let origin = RecordOrigin {
            sni: host("origin.sni", self.sni)?,
            host_header: host("origin.host_header", self.host_header)?,
            port: self.port,
            node: self.node.map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty()),
            address: match self.address.map(|a| a.trim().trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase()).filter(|a| !a.is_empty()) {
                Some(a) => Some(match a.parse::<std::net::IpAddr>() {
                    Ok(ip) => ip.to_string(),
                    Err(_) => crate::items::check_host("origin.address", &a)?,
                }),
                None => None,
            },
            scheme: self.scheme.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty()),
            weight: self.weight,
            tunnel: self.tunnel.map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()),
            tunnel_mode: self.tunnel_mode.map(|m| m.trim().to_ascii_lowercase()).filter(|m| !m.is_empty()),
            tunnel_fallback_status: self.tunnel_fallback_status,
        };
        match (&origin.tunnel, origin.tunnel_mode.as_deref()) {
            (None, Some(_)) => return invalid("origin.tunnel_mode goes with origin.tunnel"),
            (None, None) if !origin.tunnel_fallback_status.is_empty() => return invalid("origin.tunnel_fallback_status goes with origin.tunnel"),
            (Some(_), None | Some("only" | "fallback")) => {}
            (Some(_), Some(other)) => return invalid(format!("origin.tunnel_mode must be only or fallback, not '{other}'")),
            (None, None) => {}
        }
        if origin.tunnel_fallback_status.iter().any(|s| !matches!(s, 500 | 502 | 503 | 504 | 520..=527 | 530)) || origin.tunnel_fallback_status.len() > 8 {
            return invalid("origin.tunnel_fallback_status takes at most 8 of 500, 502, 503, 504 and 520 to 527, 530");
        }
        if origin.tunnel_mode.as_deref() == Some("only") && !origin.tunnel_fallback_status.is_empty() {
            return invalid("origin.tunnel_fallback_status is for the fallback mode");
        }
        if origin.weight.is_some_and(|w| !(1..=100).contains(&w)) {
            return invalid("origin.weight must be between 1 and 100");
        }
        if origin.port == Some(0) {
            return invalid("origin.port must be between 1 and 65535");
        }
        match origin.scheme.as_deref() {
            None | Some("https") => {}
            Some("http") if origin.sni.is_some() => return invalid("origin.sni is a TLS server name: it cannot go with the scheme http"),
            Some("http") => {}
            Some(other) => return invalid(format!("origin.scheme must be http or https, not '{other}'")),
        }
        Ok(Some(origin).filter(|o| !o.is_empty()))
    }
}

/// Fully-specified record fields, as supplied by the API layer.
#[derive(Debug, Clone)]
pub struct RecordInput {
    pub name: String,
    pub rtype: String,
    pub content: String,
    pub ttl: u32,
    pub priority: Option<u16>,
    pub proxied: bool,
    pub comment: Option<String>,
    pub origin: Option<RecordOrigin>,
}

/// One change of [`Store::batch_records_async`].
pub enum RecordChange {
    Delete(String),
    /// The record of this id becomes what the function makes of it as it
    /// is at that point of the batch.
    Update(String, Box<dyn FnOnce(&Record) -> Result<RecordInput, StoreError> + Send>),
    Create(RecordInput),
}

#[derive(Debug)]
pub enum StoreError {
    ZoneNotFound,
    RecordNotFound,
    NotFound,
    /// This node only mirrors the primary's configuration.
    ReadOnly,
    Conflict(String),
    Invalid(String),
    Io(String),
}

/// Per-collection soft-delete tombstones replicated via LWW.
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Tombstones {
    pub zones: BTreeMap<String, SyncMeta>,
    pub records: BTreeMap<String, SyncMeta>,
    pub firewall_rules: BTreeMap<String, SyncMeta>,
    pub rate_limits: BTreeMap<String, SyncMeta>,
    pub origin_rules: BTreeMap<String, SyncMeta>,
    pub certificates: BTreeMap<String, SyncMeta>,
    pub certificate_packs: BTreeMap<String, SyncMeta>,
    pub spectrum_apps: BTreeMap<String, SyncMeta>,
    pub workers: BTreeMap<String, SyncMeta>,
    pub worker_routes: BTreeMap<String, SyncMeta>,
    pub redirect_rules: BTreeMap<String, SyncMeta>,
    pub transform_rules: BTreeMap<String, SyncMeta>,
    pub cache_rules: BTreeMap<String, SyncMeta>,
    pub email_rules: BTreeMap<String, SyncMeta>,
    pub log_jobs: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like `alert_channels`.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub waiting_rooms: BTreeMap<String, SyncMeta>,
    pub nodes: BTreeMap<String, SyncMeta>,
    pub steering: BTreeMap<String, SyncMeta>,
    pub local_proxy_rules: BTreeMap<String, SyncMeta>,
    pub purges: BTreeMap<String, SyncMeta>,
    pub acme_challenges: BTreeMap<String, SyncMeta>,
    pub node_telemetry: BTreeMap<String, SyncMeta>,
    pub ip_lists: BTreeMap<String, SyncMeta>,
    /// (Left out while empty: nodes that know no alert channels compute the same version.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub alert_channels: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub challenge_widgets: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub hyperdrive_configs: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub email_addresses: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub tunnels: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub custom_hostnames: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub api_operations: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub snippets: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub worker_domains: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub workflows: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub workflow_instances: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub auth_services: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub access_marks: BTreeMap<String, SyncMeta>,
    pub access_apps: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vuln_configs: BTreeMap<String, SyncMeta>,
    /// (Left out while empty, like alert channels.)
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vuln_rule_sets: BTreeMap<String, SyncMeta>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub zones: Vec<Zone>,
    pub records: Vec<Record>,
    pub firewall_rules: Vec<FirewallRule>,
    pub rate_limits: Vec<RateLimit>,
    pub origin_rules: Vec<OriginRule>,
    pub certificates: Vec<Certificate>,
    pub spectrum_apps: Vec<SpectrumApp>,
    pub workers: Vec<WorkerScript>,
    pub worker_routes: Vec<WorkerRoute>,
    pub redirect_rules: Vec<RedirectRule>,
    pub transform_rules: Vec<TransformRule>,
    pub cache_rules: Vec<CacheRule>,
    pub email_rules: Vec<EmailRule>,
    pub log_jobs: Vec<crate::edge::reqlog::LogJob>,
    /// Queues in front of the origin (crate::edge::waiting); left out while
    /// empty, so that the configuration version stays the one nodes without
    /// waiting rooms compute.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub waiting_rooms: Vec<crate::edge::waiting::WaitingRoom>,
    /// Other people's names served as one of the zones (crate::custom_hostnames);
    /// left out while empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_hostnames: Vec<crate::custom_hostnames::CustomHostname>,
    /// A zone's API inventory (crate::edge::apishield); left out while
    /// empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub api_operations: Vec<crate::edge::apishield::ApiOperation>,
    /// Zones' snippets (crate::workers::snippets); left out while empty,
    /// like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<crate::workers::snippets::Snippet>,
    /// Host names bound to Workers (crate::workers::domains); left out while
    /// empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub worker_domains: Vec<crate::workers::domains::WorkerDomain>,
    /// Workflow definitions (crate::workers::workflows); left out while
    /// empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<crate::workers::workflows::Workflow>,
    /// Workflow instances with their step results, kept by workflow and
    /// instance id (`Instance::key`); left out while empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflow_instances: Vec<crate::workers::workflows::Instance>,
    /// The built-in OAuth 2.0 / OIDC provider (crate::workers::auth_service):
    /// at most one, with the id `auth_service::ID`; left out while empty,
    /// like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub auth_services: Vec<crate::workers::auth_service::AuthService>,
    /// The account's settings of the vulnerability patches
    /// (crate::vulnpatch): at most one, with the id `vulnpatch::CONFIG_ID`;
    /// left out while empty, like waiting rooms (the defaults apply).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vuln_configs: Vec<crate::vulnpatch::VulnConfig>,
    /// The vulnerability patches' rule set, written by the node that fetches
    /// the feeds: at most one, with the id `vulnpatch::SET_ID`; left out
    /// while empty, like waiting rooms.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vuln_rule_sets: Vec<crate::vulnpatch::VulnRuleSet>,
    pub nodes: Vec<EdgeNode>,
    pub steering: Vec<SteerRule>,
    pub local_proxy_rules: Vec<LocalProxyRule>,
    pub purges: Vec<PurgeOp>,
    pub certificate_packs: Vec<CertificatePack>,
    pub acme_challenges: Vec<AcmeChallenge>,
    /// Address lists that rule expressions name as `$name` (crate::lists).
    pub ip_lists: Vec<IpList>,
    /// Legacy traffic-limit & GFW projections (synchronized from `node_telemetry`).
    pub limited_nodes: BTreeMap<String, crate::limits::State>,
    #[serde(default)]
    pub limited_offload: BTreeMap<String, u8>,
    #[serde(default)]
    pub gfw_status: BTreeMap<String, crate::gfw::GfwStatus>,
    /// Self-owned per-node telemetry replicated across peers.
    #[serde(default)]
    pub node_telemetry: BTreeMap<String, NodeTelemetry>,
    /// Distributed ACME leader lease across peer nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_lease: Option<AcmeLease>,
    /// Where alerts go (see crate::alerts); left out while empty, so that the
    /// configuration version stays the one nodes without alerts compute.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alert_channels: Vec<crate::alerts::AlertChannel>,
    /// The human checks sites embed (see crate::edge::widget); left out
    /// while empty, so that the configuration version stays the same.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub challenge_widgets: Vec<crate::edge::widget::ChallengeWidget>,
    /// The databases Workers are bound to (crate::workers::hyperdrive),
    /// passwords included; left out while empty, like the widgets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hyperdrive_configs: Vec<crate::workers::hyperdrive::HyperdriveConfig>,
    /// The mailboxes mail may be forwarded to (crate::mail_addresses);
    /// left out while empty, like the widgets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub email_addresses: Vec<crate::mail_addresses::EmailAddress>,
    /// Whether the forwarding destinations of the rules this node had when
    /// destinations began to need verifying were taken as verified (once,
    /// see [`adopt_email_destinations`]). This node's own, not replicated.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub email_destinations_adopted: bool,
    /// The hosts and paths of zones that need a sign-in (crate::edge::access);
    /// left out while empty, like the widgets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_apps: Vec<crate::edge::access::app::AccessApp>,
    /// The account's Access settings (identity provider, client), newest
    /// wins as a whole; left out while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_settings: Option<crate::edge::access::keys::AccessSettings>,
    /// The keys Access signs with (private keys included), newest wins as a
    /// whole; left out while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_keys: Option<crate::edge::access::keys::AccessKeys>,
    /// The account's sign-in rules (crate::edge::access::rules), newest wins
    /// as a whole; left out while there never were any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_rules: Option<crate::edge::access::rules::AccessRules>,
    /// What an administrator said of single accounts there (signed out
    /// everywhere, a time to set up a step); left out while empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_marks: Vec<crate::edge::access::rules::Mark>,
    /// What users' accounts may have of the Workers platform, and the CPU
    /// limits of invocations (crate::workers::quota), newest wins as a
    /// whole; left out while unset (the defaults apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub worker_limits: Option<crate::workers::quota::WorkerLimits>,
    /// The fleet's own security settings (crate::fleetkey): strict relays,
    /// revoked accelerate credentials. Newest wins as a whole; left out
    /// while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fleet_security: Option<crate::fleetkey::FleetSecurity>,
    /// Rolling updates from GitHub releases (crate::autoupdate). Newest wins
    /// as a whole; left out while unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<crate::autoupdate::AutoUpdate>,
    /// The deployment's own settings: its name, and the name servers zones
    /// are given (crate::deployment). Newest wins as a whole; left out while
    /// unset, when each node goes by what it was started with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment: Option<crate::deployment::Deployment>,
    /// Tunnels to private networks (crate::tunnel), with the digests of
    /// their secrets; left out while empty, like the widgets.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tunnels: Vec<crate::tunnel::Tunnel>,
    /// Replication epoch UUID (changes if state is re-initialized).
    #[serde(default)]
    pub epoch: String,
    /// Local monotonic revision counter for `?since=` incremental deltas.
    #[serde(default)]
    pub local_rev: u64,
    /// Highest `local_rev` of any pruned tombstone (forces `full_resync` if `?since < gc_floor_rev`).
    #[serde(default)]
    pub gc_floor_rev: u64,
    #[serde(default)]
    pub tombstones: Tombstones,
}

// ------------------------------------------------------------ snapshot ----

pub struct ZoneSnap {
    pub zone: Zone,
    /// Records keyed by owner name (FQDN, lowercase, no trailing dot).
    pub names: HashMap<String, Vec<Record>>,
    /// Every existing node: owners, empty non-terminals and the apex.
    pub nodes: HashSet<String>,
    /// Host names of Spectrum apps; they resolve to the edge.
    pub spectrum_names: HashSet<String>,
    /// Enabled rules with their compiled expressions, in evaluation order.
    pub firewall: Vec<(FirewallRule, Expr)>,
    pub rate_limits: Vec<(RateLimit, Expr)>,
    pub origin_rules: Vec<(OriginRule, Expr)>,
    pub redirects: Vec<(RedirectRule, Expr)>,
    pub transforms: Vec<(TransformRule, Expr)>,
    pub cache_rules: Vec<(CacheRule, Expr)>,
    /// Worker routes, most specific (longest) pattern first.
    pub routes: Vec<WorkerRoute>,
    /// Enabled e-mail routing rules.
    pub email_rules: Vec<EmailRule>,
    /// Enabled waiting rooms (crate::edge::waiting::pick chooses among them).
    pub waiting_rooms: Vec<crate::edge::waiting::WaitingRoom>,
    /// Compiled DNSSEC signer when DNSSEC is enabled on this zone.
    pub dnssec: Option<Arc<crate::dns::dnssec::DnssecSigner>>,
    /// The zone's active custom hostnames (outside the zone, see
    /// crate::custom_hostnames) and the host of the zone whose records
    /// serve each of them.
    pub custom_origins: HashMap<String, String>,
    /// The zone's API operations, ready to match requests against.
    pub api_shield: crate::edge::apishield::Inventory,
    /// Enabled snippets with their compiled expressions, in priority order.
    pub snippets: Vec<(Arc<crate::workers::snippets::Snippet>, Expr)>,
    /// The zone's Worker custom domains: host name to the script that
    /// answers all of it, ahead of the routes (see [`ZoneSnap::worker_for`]).
    pub worker_domains: HashMap<String, String>,
    /// The zone's enabled Access applications (crate::edge::access::app::pick
    /// chooses among them).
    pub access: Vec<Arc<crate::edge::access::app::AccessApp>>,
}

impl ZoneSnap {
    /// Records stored at `host`, or at the wildcard covering it (RFC 4592).
    /// For one of the zone's custom hostnames, those of the host it is
    /// served from: no name of the zone itself is ever one of them.
    pub fn records_for(&self, host: &str) -> &[Record] {
        let host = self.custom_origins.get(host).map_or(host, String::as_str);
        if self.nodes.contains(host) {
            return self.names.get(host).map(Vec::as_slice).unwrap_or(&[]);
        }
        let mut encloser = host;
        loop {
            encloser = encloser.split_once('.').map(|(_, p)| p).unwrap_or("");
            if encloser.is_empty() || self.nodes.contains(encloser) {
                break;
            }
        }
        self.names.get(&format!("*.{encloser}")).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Whether `host` is one of the zone's decoy names (see
    /// `Settings::decoy_subdomains`): below the apex, with nothing at it,
    /// no wildcard covering it, not a Spectrum app, not delegated away.
    pub fn is_decoy(&self, host: &str) -> bool {
        let zone = &self.zone.name;
        if !self.zone.settings.decoy_subdomains || host.len() <= zone.len() + 1 || !host.ends_with(zone.as_str()) || !host[..host.len() - zone.len()].ends_with('.') {
            return false;
        }
        if self.nodes.contains(host) || self.spectrum_names.contains(host) || !self.records_for(host).is_empty() || reserved(host) {
            return false;
        }
        let mut n = host;
        while n.len() > zone.len() {
            if self.names.get(n).is_some_and(|rs| rs.iter().any(|r| r.rtype == "NS")) {
                return false;
            }
            n = n.split_once('.').map(|(_, p)| p).unwrap_or("");
        }
        true
    }
}

/// Names this node answers for by itself (the CNAME base and everything
/// below it, the panel host): they are never decoy names, even when they
/// fall in a zone that has decoys and holds no records for them.
static RESERVED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

pub fn reserve_names(names: Vec<String>) {
    let _ = RESERVED.set(names.into_iter().map(|n| n.trim_end_matches('.').to_ascii_lowercase()).filter(|n| !n.is_empty()).collect());
}

/// Whether a zone named `name` would take in, or sit inside, a name in
/// `names` (what this node answers for itself).
fn overlaps_names(names: &[String], name: &str) -> bool {
    let under = |child: &str, parent: &str| child == parent || child.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'));
    names.iter().any(|n| under(n, name) || under(name, n))
}

pub(crate) fn reserved(host: &str) -> bool {
    RESERVED.get().is_some_and(|names| names.iter().any(|n| host == n || host.strip_suffix(n.as_str()).is_some_and(|rest| rest.ends_with('.'))))
}

#[derive(Default)]
pub struct Snapshot {
    /// The zones the fleet serves, by name.
    pub zones: HashMap<String, ZoneSnap>,
    /// Those that wait for their domain to be handed over (crate::zonecheck):
    /// only their DNS is answered ([`Snapshot::dns_zone`]), nothing else
    /// knows them.
    pub waiting: HashMap<String, ZoneSnap>,
    pub workers: HashMap<String, Arc<WorkerScript>>,
    pub spectrum_apps: Vec<SpectrumApp>,
    /// Uploaded and managed certificates by host pattern (`example.com`,
    /// `*.example.com`); an uploaded one wins.
    pub certs: HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    /// Pending ACME challenges: TXT values by validated name, challenge
    /// certificates by server name, key authorizations by token.
    pub acme_dns: HashMap<String, Vec<String>>,
    pub acme_tls: HashMap<String, Arc<rustls::sign::CertifiedKey>>,
    pub acme_http: HashMap<String, String>,
    /// Nodes over a threshold of their traffic allowance.
    pub limited: HashMap<String, crate::limits::State>,
    /// Per-node DNS offload probability (0-100).
    pub limited_offload: HashMap<String, u8>,
    /// Per-node mainland-China (GFW) reachability status.
    pub gfw_status: HashMap<String, crate::gfw::GfwStatus>,
    /// Enabled edge nodes.
    pub nodes: Vec<EdgeNode>,
    /// Enabled steering rules, in priority order.
    pub steering: Vec<SteerRule>,
    /// Enabled local reverse-proxy rules, ordered by `(priority, !exact_path, Reverse(path_prefix.len()))`.
    pub local_proxy_rules: Vec<LocalProxyRule>,
    pub purges: Vec<PurgeOp>,
    /// Custom hostnames by name: which zone serves the active ones, which
    /// ones wait for their first visitor (crate::custom_hostnames).
    pub custom_hostnames: crate::custom_hostnames::Index,
    /// The Access settings in effect (crate::edge::access::keys::effective);
    /// none: no sign-in can run.
    pub access_settings: Option<crate::edge::access::keys::Effective>,
    /// The Access signing keys, parsed.
    pub access_keys: Arc<crate::edge::access::keys::Keyring>,
    /// The sign-in rules; `None` when nothing in them holds anybody back.
    pub access_rules: Option<Arc<crate::edge::access::rules::AccessRules>>,
    /// The issuer of the built-in auth service, while it is on: the only one
    /// whose word on how somebody signed in the rules take.
    pub auth_issuer: Option<String>,
    /// Sessions of the auth service that ended before their time.
    pub access_gone: Arc<std::collections::HashSet<String>>,
    /// Tunnels by id (crate::tunnel).
    pub tunnels: HashMap<String, crate::tunnel::Tunnel>,
    /// The vulnerability patches, compiled (crate::vulnpatch::matcher);
    /// `None` when they are off for the account or there are no rules.
    pub vuln_patches: Option<Arc<crate::vulnpatch::matcher::Compiled>>,
    /// The Workers limits in effect (crate::workers::quota).
    pub worker_limits: crate::workers::quota::WorkerLimits,
    /// The fleet's security settings in effect (crate::fleetkey).
    pub fleet_security: crate::fleetkey::FleetSecurity,
    /// The deployment's settings, as the resolver goes by them (crate::deployment).
    pub deployment: crate::deployment::Compiled,
}

/// Enabled rules of one zone, compiled, sorted by `key`. `$name` in an
/// expression is resolved against `lists` here, once per snapshot.
fn compile<T: Item, K: Ord>(
    all: &[T],
    zone_id: &str,
    lists: &ListSets,
    enabled: impl Fn(&T) -> bool,
    expr: impl Fn(&T) -> &str,
    key: impl Fn(&T) -> K,
) -> Vec<(T, Expr)> {
    let mut out: Vec<(T, Expr)> = all
        .iter()
        .filter(|r| r.meta().zone_id == zone_id && enabled(r))
        .filter_map(|r| Some((r.clone(), Expr::parse_with(expr(r), lists).ok()?)))
        .collect();
    out.sort_by_key(|(r, _)| key(r));
    out
}

impl Snapshot {
    fn build(data: &Data) -> Self {
        let lists = crate::lists::sets(&data.ip_lists);
        let mut by_id: HashMap<&str, ZoneSnap> = data
            .zones
            .iter()
            // certificate-only zones are not served (their packs still count, see `certs` below)
            .filter(|z| z.kind != "cert")
            .map(|z| {
                let id = z.id.as_str();
                let mut routes: Vec<WorkerRoute> =
                    data.worker_routes.iter().filter(|r| r.meta.zone_id == id).cloned().collect();
                routes.sort_by_key(|r| std::cmp::Reverse(r.pattern.len()));
                let snap = ZoneSnap {
                    zone: z.clone(),
                    names: HashMap::new(),
                    nodes: HashSet::from([z.name.clone()]),
                    spectrum_names: HashSet::new(),
                    firewall: compile(&data.firewall_rules, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority),
                    rate_limits: compile(&data.rate_limits, id, &lists, |r| r.enabled, |r| &r.expression, |_| 0),
                    origin_rules: compile(&data.origin_rules, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority),
                    redirects: compile(&data.redirect_rules, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority),
                    transforms: compile(&data.transform_rules, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority),
                    cache_rules: compile(&data.cache_rules, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority),
                    routes,
                    email_rules: data.email_rules.iter().filter(|r| r.enabled && r.meta.zone_id == z.id).cloned().collect(),
                    waiting_rooms: data.waiting_rooms.iter().filter(|r| r.enabled && r.meta.zone_id == z.id).cloned().collect(),
                    dnssec: z.dnssec.as_ref().and_then(|cfg| crate::dns::dnssec::DnssecSigner::from_config(&z.name, cfg)),
                    custom_origins: HashMap::new(),
                    api_shield: Default::default(),
                    snippets: compile(&data.snippets, id, &lists, |r| r.enabled, |r| &r.expression, |r| r.priority).into_iter().map(|(s, e)| (Arc::new(s), e)).collect(),
                    worker_domains: crate::workers::domains::by_host(&data.worker_domains, id),
                    access: data.access_apps.iter().filter(|a| a.enabled && a.meta.zone_id == id).cloned().map(Arc::new).collect(),
                };
                (id, snap)
            })
            .collect();
        fn add_node(zs: &mut ZoneSnap, name: &str) {
            let mut n = name;
            while n.len() > zs.zone.name.len() && zs.nodes.insert(n.to_string()) {
                n = n.split_once('.').map(|(_, rest)| rest).unwrap_or("");
            }
        }
        for r in &data.records {
            let Some(zs) = by_id.get_mut(r.zone_id.as_str()) else { continue };
            add_node(zs, &r.name);
            zs.names.entry(r.name.clone()).or_default().push(r.clone());
        }
        for app in &data.spectrum_apps {
            let Some(zs) = by_id.get_mut(app.meta.zone_id.as_str()) else { continue };
            add_node(zs, &app.dns.name);
            zs.spectrum_names.insert(app.dns.name.clone());
        }
        let unproven: HashSet<&str> = data.zones.iter().filter(|z| z.waiting()).map(|z| z.id.as_str()).collect();
        let waiting: HashMap<String, ZoneSnap> = unproven.iter().filter_map(|id| by_id.remove(id)).map(|zs| (zs.zone.name.clone(), zs)).collect();
        let mut certs = HashMap::new();
        // (an administrator's zone keeps its certificates while it waits: other rules may use them)
        let unproven_users: HashSet<&str> = data.zones.iter().filter(|z| z.waiting() && z.restricted_origins).map(|z| z.id.as_str()).collect();
        for c in data.certificates.iter().filter(|c| !unproven_users.contains(c.meta.zone_id.as_str())) {
            if let Ok(key) = crate::edge::tls::parse_cert(&c.certificate, &c.private_key) {
                for h in &c.hosts {
                    certs.insert(h.clone(), key.clone());
                }
            }
        }
        for p in data.certificate_packs.iter().filter(|p| !p.certificate.is_empty() && !unproven_users.contains(p.meta.zone_id.as_str())) {
            if let Ok(key) = crate::edge::tls::parse_cert(&p.certificate, &p.private_key) {
                for h in &p.hosts {
                    certs.entry(h.clone()).or_insert_with(|| key.clone());
                }
            }
        }
        let custom_hostnames = crate::custom_hostnames::index(data, &mut by_id, &mut certs);
        crate::edge::apishield::attach(&data.api_operations, &mut by_id);
        let (mut acme_dns, mut acme_tls, mut acme_http) = (HashMap::<String, Vec<String>>::new(), HashMap::new(), HashMap::new());
        for c in &data.acme_challenges {
            match c.kind.as_str() {
                "dns-01" => acme_dns.entry(c.host.clone()).or_default().push(crate::acme::b64(&c.digest())),
                "tls-alpn-01" => {
                    if let Some(cert) = crate::edge::tls::acme_challenge_cert(&c.host, &c.digest()) {
                        acme_tls.insert(c.host.clone(), cert);
                    }
                }
                _ => {
                    acme_http.insert(c.token.clone(), c.key_authorization.clone());
                }
            }
        }
        let mut limited: HashMap<String, crate::limits::State> =
            data.limited_nodes.iter().map(|(name, state)| (name.clone(), *state)).collect();
        let mut limited_offload: HashMap<String, u8> =
            data.limited_offload.iter().map(|(name, pct)| (name.clone(), *pct)).collect();
        let mut gfw_status: HashMap<String, crate::gfw::GfwStatus> =
            data.gfw_status.iter().map(|(name, st)| (name.clone(), st.clone())).collect();
        for (name, t) in &data.node_telemetry {
            if t.limit_state == crate::limits::State::Ok {
                limited.remove(name);
            } else {
                limited.insert(name.clone(), t.limit_state);
            }
            if t.offload_pct == 0 {
                limited_offload.remove(name);
            } else {
                limited_offload.insert(name.clone(), t.offload_pct);
            }
            if let Some(g) = &t.gfw {
                if !g.is_empty() {
                    gfw_status.insert(name.clone(), g.clone());
                }
            }
        }
        Snapshot {
            acme_dns,
            acme_tls,
            acme_http,
            limited,
            limited_offload,
            gfw_status,
            zones: by_id.into_values().map(|zs| (zs.zone.name.clone(), zs)).collect(),
            waiting,
            workers: data
                .workers
                .iter()
                .map(|w| (w.name.clone(), Arc::new(w.clone())))
                // the built-in OAuth provider runs as a script of its own (crate::workers::auth_service)
                .chain(crate::workers::auth_service::builtin_script(data).map(|w| (w.name.clone(), Arc::new(w))))
                .collect(),
            spectrum_apps: data.spectrum_apps.iter().filter(|a| !unproven.contains(a.meta.zone_id.as_str())).cloned().collect(),
            certs,
            nodes: data.nodes.iter().filter(|n| n.enabled).cloned().collect(),
            steering: {
                let mut rules: Vec<SteerRule> = data.steering.iter().filter(|r| r.enabled).cloned().collect();
                rules.sort_by_key(|r| r.priority);
                rules
            },
            local_proxy_rules: {
                let mut rules: Vec<LocalProxyRule> =
                    data.local_proxy_rules.iter().filter(|r| r.enabled).cloned().collect();
                // at the same priority and prefix, a rule with conditions comes before one without
                rules.sort_by_key(|r| {
                    (r.priority, !r.exact_path, std::cmp::Reverse(r.path_prefix.len()), r.matcher.is_empty(), r.id.clone())
                });
                rules
            },
            purges: data.purges.clone(),
            custom_hostnames,
            access_settings: crate::edge::access::keys::effective(data.access_settings.as_ref()),
            access_keys: Arc::new(crate::edge::access::keys::Keyring::build(data.access_keys.as_ref())),
            access_rules: Some(crate::edge::access::rules::of(data)).filter(|r| !r.idle()).map(Arc::new),
            access_gone: Arc::new(crate::edge::access::rules::gone(data)),
            auth_issuer: crate::workers::auth_service::current(data).filter(|s| s.enabled && !s.host.is_empty()).map(|s| s.issuer().trim().trim_end_matches('/').to_string()),
            tunnels: data.tunnels.iter().map(|t| (t.id.clone(), t.clone())).collect(),
            vuln_patches: crate::vulnpatch::matcher::compiled(
                data.vuln_configs.iter().find(|c| c.id == crate::vulnpatch::CONFIG_ID),
                data.vuln_rule_sets.iter().find(|v| v.id == crate::vulnpatch::SET_ID),
            ),
            worker_limits: crate::workers::quota::current(data),
            fleet_security: data.fleet_security.clone().unwrap_or_default(),
            deployment: crate::deployment::compile(data),
        }
    }

    /// Longest-suffix match of `name` against the hosted zones.
    pub fn find_zone(&self, name: &str) -> Option<&ZoneSnap> {
        let mut n = name;
        loop {
            if let Some(z) = self.zones.get(n) {
                return Some(z);
            }
            n = n.split_once('.')?.1;
        }
    }

    /// The zone whose records answer a DNS query for `name`: a served one,
    /// else one that waits for its domain and may answer meanwhile.
    pub fn dns_zone(&self, name: &str) -> Option<&ZoneSnap> {
        let served = self.find_zone(name);
        // (a domain below one that is served here by CNAME only may be handed over on its own)
        if served.is_some_and(|z| z.zone.kind == "full") {
            return served;
        }
        let longer = |w: &&ZoneSnap| served.is_none_or(|z| w.zone.name.len() > z.zone.name.len());
        self.waiting_zone(name).filter(longer).filter(|w| w.zone.answers_while_waiting(crate::acme::unix_now())).or(served)
    }

    /// The waiting zone `name` belongs to (longest match).
    pub fn waiting_zone(&self, name: &str) -> Option<&ZoneSnap> {
        if self.waiting.is_empty() {
            return None;
        }
        let mut n = name;
        loop {
            if let Some(z) = self.waiting.get(n) {
                return Some(z);
            }
            n = n.split_once('.')?.1;
        }
    }
}

// --------------------------------------------------------------- store ----

pub struct Store {
    path: Option<PathBuf>,
    default_ns: Vec<String>,
    data: Mutex<Data>,
    write_gate: tokio::sync::Mutex<()>,
    sync_lock: Mutex<()>,
    snap: RwLock<Arc<Snapshot>>,
    changed: tokio::sync::watch::Sender<()>,
    read_only: AtomicBool,
    /// Hash of the current configuration.
    version: RwLock<String>,
    /// The version an accelerate node with a credential computes of its copy
    /// (crate::withheld), by the version it goes with: worked out once a change.
    withheld_version: Mutex<Option<(String, String)>>,
    clock: Arc<HlcClock>,
    sync_node_id: RwLock<String>,
    sign_outs: SignOuts,
}

/// Ends of sign-ins on their way into the configuration: each write of it goes
/// to every node whole, so those of one second go together.
#[derive(Default)]
struct SignOuts {
    waiting: Mutex<Vec<(String, String, u64)>>,
    /// Whose turn it is to write, and when that was done last.
    turn: tokio::sync::Mutex<Option<std::time::Instant>>,
}

/// How long between two writes of them.
const SIGN_OUTS_APART: std::time::Duration = std::time::Duration::from_secs(1);

/// Overlay a JSON body on the existing global object `id` (or on nothing).
fn merge_global<T: Serialize + serde::de::DeserializeOwned>(
    list: &[T],
    id: Option<&str>,
    body: serde_json::Value,
    get_id: fn(&T) -> &String,
    _created: fn(&T) -> &String,
) -> Result<T, StoreError> {
    use serde_json::Value;
    let Value::Object(body) = body else { return invalid("request body must be a JSON object") };
    let mut merged = match id {
        Some(id) => match serde_json::to_value(list.iter().find(|x| get_id(x) == id).ok_or(StoreError::NotFound)?) {
            Ok(Value::Object(o)) => o,
            _ => Default::default(),
        },
        None => Default::default(),
    };
    merged.extend(body);
    serde_json::from_value(Value::Object(merged)).map_err(|e| StoreError::Invalid(e.to_string()))
}

/// `(id, created_on, modified_on)` for a global object being saved.
fn stamp<T>(list: &[T], id: Option<&str>, get_id: fn(&T) -> &String, created: fn(&T) -> &String) -> (String, String, String) {
    let ts = now();
    match id.and_then(|id| list.iter().find(|x| get_id(x) == id)) {
        Some(old) => (get_id(old).clone(), created(old).clone(), ts),
        None => (new_id(), ts.clone(), ts),
    }
}

fn upsert<T>(list: &mut Vec<T>, item: T, get_id: fn(&T) -> &String) {
    match list.iter().position(|x| get_id(x) == get_id(&item)) {
        Some(i) => list[i] = item,
        None => list.push(item),
    }
}

fn fingerprint(data: &Data) -> String {
    // hashed as the configuration with its node-local fields reset would be
    // written (crate::store::normalized), without copying it first: the bytes
    // are those of every earlier build, which nodes compare across versions
    let normalized = normalized::Normalized(data);
    // hashed as it is written: the whole configuration is never held as one
    // buffer (a megabyte or more, grown by copying) just to be hashed
    struct Hasher(ring::digest::Context);
    impl std::io::Write for Hasher {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.update(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut out = std::io::BufWriter::with_capacity(64 * 1024, Hasher(ring::digest::Context::new(&ring::digest::SHA256)));
    if serde_json::to_writer(&mut out, &normalized).is_err() {
        // as before: what could not be written hashes as nothing
        out = std::io::BufWriter::with_capacity(64 * 1024, Hasher(ring::digest::Context::new(&ring::digest::SHA256)));
    }
    let ctx = match out.into_inner() {
        Ok(Hasher(ctx)) => ctx,
        Err(_) => unreachable!("writing to a hash cannot fail"),
    };
    ctx.finish().as_ref()[..12].iter().map(|b| format!("{b:02x}")).collect()
}

/// The configuration as [`fingerprint`] hashes it: the node-local fields
/// (`epoch`, `local_rev`, `gc_floor_rev`, `email_destinations_adopted`)
/// written as their reset values, everything else as it is. Byte for byte
/// what serialising a copy with those fields reset gives, without the copy.
mod normalized {
    use serde::ser::{Error, Impossible, Serialize, SerializeStruct, Serializer};

    pub struct Normalized<'a>(pub &'a super::Data);

    impl Serialize for Normalized<'_> {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            self.0.serialize(Top(s))
        }
    }

    /// The serializer of the top-level struct, which rewrites its node-local fields.
    struct Top<S>(S);

    struct Fields<T>(T);

    impl<T: SerializeStruct> SerializeStruct for Fields<T> {
        type Ok = T::Ok;
        type Error = T::Error;
        fn serialize_field<V: ?Sized + Serialize>(&mut self, key: &'static str, value: &V) -> Result<(), T::Error> {
            match key {
                "epoch" => self.0.serialize_field(key, ""),
                "local_rev" | "gc_floor_rev" => self.0.serialize_field(key, &0u64),
                // false, which is not written at all
                "email_destinations_adopted" => self.0.skip_field(key),
                _ => self.0.serialize_field(key, value),
            }
        }
        fn skip_field(&mut self, key: &'static str) -> Result<(), T::Error> {
            self.0.skip_field(key)
        }
        fn end(self) -> Result<T::Ok, T::Error> {
            self.0.end()
        }
    }

    fn not_a_struct<T, E: Error>() -> Result<T, E> {
        Err(E::custom("the configuration is a struct"))
    }

    impl<S: Serializer> Serializer for Top<S> {
        type Ok = S::Ok;
        type Error = S::Error;
        type SerializeSeq = Impossible<S::Ok, S::Error>;
        type SerializeTuple = Impossible<S::Ok, S::Error>;
        type SerializeTupleStruct = Impossible<S::Ok, S::Error>;
        type SerializeTupleVariant = Impossible<S::Ok, S::Error>;
        type SerializeMap = Impossible<S::Ok, S::Error>;
        type SerializeStruct = Fields<S::SerializeStruct>;
        type SerializeStructVariant = Impossible<S::Ok, S::Error>;

        fn serialize_struct(self, name: &'static str, len: usize) -> Result<Self::SerializeStruct, S::Error> {
            self.0.serialize_struct(name, len).map(Fields)
        }
        fn serialize_bool(self, _: bool) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_i8(self, _: i8) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_i16(self, _: i16) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_i32(self, _: i32) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_i64(self, _: i64) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_u8(self, _: u8) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_u16(self, _: u16) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_u32(self, _: u32) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_u64(self, _: u64) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_f32(self, _: f32) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_f64(self, _: f64) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_char(self, _: char) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_str(self, _: &str) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_bytes(self, _: &[u8]) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_none(self) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_some<T: ?Sized + Serialize>(self, _: &T) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_unit(self) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_unit_struct(self, _: &'static str) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_unit_variant(self, _: &'static str, _: u32, _: &'static str) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_newtype_struct<T: ?Sized + Serialize>(self, _: &'static str, _: &T) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_newtype_variant<T: ?Sized + Serialize>(self, _: &'static str, _: u32, _: &'static str, _: &T) -> Result<S::Ok, S::Error> {
            not_a_struct()
        }
        fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, S::Error> {
            not_a_struct()
        }
        fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, S::Error> {
            not_a_struct()
        }
        fn serialize_tuple_struct(self, _: &'static str, _: usize) -> Result<Self::SerializeTupleStruct, S::Error> {
            not_a_struct()
        }
        fn serialize_tuple_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeTupleVariant, S::Error> {
            not_a_struct()
        }
        fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, S::Error> {
            not_a_struct()
        }
        fn serialize_struct_variant(self, _: &'static str, _: u32, _: &'static str, _: usize) -> Result<Self::SerializeStructVariant, S::Error> {
            not_a_struct()
        }
    }
}

pub fn now() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true)
}

/// Unix seconds as an RFC 3339 timestamp.
pub fn rfc3339(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
        .unwrap_or_default()
}

/// One step of [`Store::batch_items_async`].
pub enum ItemOp {
    /// Create (`id` None) or update an item, as [`Store::save_item_async`]
    /// does. `at` names where the body came from (`rules[2]`), so that a
    /// rejected value says which one it was.
    Save { id: Option<String>, body: serde_json::Value, replace: bool, at: String },
    Delete(String),
}

fn new_id() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

fn persist_to(path: Option<&Path>, data: &Data) -> Result<(), StoreError> {
    let Some(path) = path else { return Ok(()) };
    let io = |e: std::io::Error| StoreError::Io(e.to_string());
    let tmp = path.with_extension("json.tmp");
    // written as it is made, not built whole in memory first (a megabyte or more)
    let mut out = std::io::BufWriter::with_capacity(256 * 1024, crate::auth::create_private(&tmp).map_err(io)?);
    // compact: a third of the size of the indented form, which every build reads as well
    serde_json::to_writer(&mut out, data).map_err(|e| StoreError::Io(e.to_string()))?;
    std::io::Write::flush(&mut out).map_err(io)?;
    // on the disk before it takes the old file's place: a power cut must not
    // leave an empty state.json (the node would not start again)
    out.into_inner().map_err(|e| io(e.into_error()))?.sync_all().map_err(io)?;
    std::fs::rename(&tmp, path).map_err(io)?;
    crate::auth::sync_dir(path);
    Ok(())
}

/// What follows every change: the snapshot the edge reads, the version, and the
/// file on disk. The three only read the new configuration, so they are made
/// side by side (together they were about two thirds of a change's time).
fn settle(path: Option<&Path>, d: &Data) -> Result<(Snapshot, String), StoreError> {
    std::thread::scope(|s| {
        let snap = s.spawn(|| Snapshot::build(d));
        let saved = path.map(|path| s.spawn(move || persist_to(Some(path), d)));
        let ver = fingerprint(d);
        let snap = snap.join().unwrap_or_else(|e| std::panic::resume_unwind(e));
        if let Some(saved) = saved {
            saved.join().unwrap_or_else(|e| std::panic::resume_unwind(e))?;
        }
        Ok((snap, ver))
    })
}

fn stamp_next(d: &mut Data, clock: &HlcClock, node: &str, deleted: bool) -> SyncMeta {
    d.local_rev = d.local_rev.saturating_add(1);
    clock.stamp(node, deleted, d.local_rev)
}

fn sync_telemetry_projections(d: &mut Data) {
    for (name, t) in &d.node_telemetry {
        if t.limit_state == crate::limits::State::Ok {
            d.limited_nodes.remove(name);
        } else {
            d.limited_nodes.insert(name.clone(), t.limit_state);
        }
        if t.offload_pct == 0 {
            d.limited_offload.remove(name);
        } else {
            d.limited_offload.insert(name.clone(), t.offload_pct);
        }
        match &t.gfw {
            Some(g) if !g.is_empty() => {
                d.gfw_status.insert(name.clone(), g.clone());
            }
            _ => {
                d.gfw_status.remove(name);
            }
        }
    }
    // An entry of the projections stands for a node's telemetry: one whose
    // telemetry was deleted (a node taken out of the fleet), or of a node that
    // is neither configured nor tells any, is left over. Nodes that took the
    // deletion by sync kept such entries for good while the node that deleted
    // it (and those that joined after) had none, so the configuration version
    // differed between them though everything else was the same.
    let stale: Vec<String> = d
        .limited_nodes
        .keys()
        .chain(d.limited_offload.keys())
        .chain(d.gfw_status.keys())
        .filter(|name| {
            !d.node_telemetry.contains_key(*name)
                && (d.tombstones.node_telemetry.contains_key(*name) || !d.nodes.iter().any(|n| n.name == **name))
        })
        .cloned()
        .collect();
    for name in stale {
        d.limited_nodes.remove(&name);
        d.limited_offload.remove(&name);
        d.gfw_status.remove(&name);
    }
}

fn normalize_loaded_data(d: &mut Data, clock: &HlcClock) {
    if d.epoch.is_empty() {
        d.epoch = new_id();
    }
    let had_rev = d.local_rev > 0;
    let mut max_ver = (0u64, 0u64);
    let mut bump = |m: &mut SyncMeta| {
        if m.is_unset() {
            m.updated_ms = 1;
            m.node = "legacy".into();
        }
        if (m.updated_ms, m.seq) > max_ver {
            max_ver = (m.updated_ms, m.seq);
        }
        if m.local_rev == 0 {
            if !had_rev {
                d.local_rev = d.local_rev.saturating_add(1);
            }
            m.local_rev = d.local_rev;
        } else if m.local_rev > d.local_rev {
            d.local_rev = m.local_rev;
        }
    };
    for z in &mut d.zones {
        bump(&mut z.sync);
    }
    for r in &mut d.records {
        bump(&mut r.sync);
    }
    for w in &mut d.workers {
        bump(&mut w.sync);
    }
    for n in &mut d.nodes {
        bump(&mut n.sync);
    }
    for s in &mut d.steering {
        bump(&mut s.sync);
    }
    for r in &mut d.local_proxy_rules {
        bump(&mut r.sync);
    }
    for p in &mut d.purges {
        bump(&mut p.sync);
    }
    for c in &mut d.acme_challenges {
        bump(&mut c.sync);
    }
    for l in &mut d.ip_lists {
        bump(&mut l.sync);
    }
    for t in d.node_telemetry.values_mut() {
        bump(&mut t.sync);
    }
    for c in &mut d.alert_channels {
        bump(&mut c.sync);
    }
    for w in &mut d.challenge_widgets {
        bump(&mut w.sync);
    }
    for c in &mut d.hyperdrive_configs {
        bump(&mut c.sync);
    }
    for a in &mut d.email_addresses {
        bump(&mut a.sync);
    }
    for t in &mut d.tunnels {
        bump(&mut t.sync);
    }
    for w in &mut d.workflows {
        bump(&mut w.sync);
    }
    for i in &mut d.workflow_instances {
        bump(&mut i.sync);
    }
    for a in &mut d.auth_services {
        bump(&mut a.sync);
    }
    for c in &mut d.vuln_configs {
        bump(&mut c.sync);
    }
    for v in &mut d.vuln_rule_sets {
        bump(&mut v.sync);
    }
    if let Some(l) = &mut d.acme_lease {
        bump(&mut l.sync);
    }
    if let Some(s) = &mut d.access_settings {
        bump(&mut s.sync);
    }
    if let Some(k) = &mut d.access_keys {
        bump(&mut k.sync);
    }
    if let Some(r) = &mut d.access_rules {
        bump(&mut r.sync);
    }
    for m in &mut d.access_marks {
        bump(&mut m.sync);
    }
    if let Some(l) = &mut d.worker_limits {
        bump(&mut l.sync);
    }
    if let Some(f) = &mut d.fleet_security {
        bump(&mut f.sync);
    }
    if let Some(a) = &mut d.auto_update {
        bump(&mut a.sync);
    }
    if let Some(a) = &mut d.deployment {
        bump(&mut a.sync);
    }
    macro_rules! bump_items {
        ($($field:ident),* $(,)?) => {
            $(for x in &mut d.$field { bump(&mut x.meta.sync); })*
        };
    }
    bump_items!(
        firewall_rules,
        rate_limits,
        origin_rules,
        certificates,
        certificate_packs,
        spectrum_apps,
        worker_routes,
        redirect_rules,
        transform_rules,
        cache_rules,
        email_rules,
        log_jobs,
        waiting_rooms,
        custom_hostnames,
        api_operations,
        snippets,
        worker_domains,
        access_apps,
    );
    macro_rules! bump_tombs {
        ($($field:ident),* $(,)?) => {
            $(for m in d.tombstones.$field.values_mut() {
                m.deleted = true;
                bump(m);
            })*
        };
    }
    bump_tombs!(
        zones,
        records,
        firewall_rules,
        rate_limits,
        origin_rules,
        certificates,
        certificate_packs,
        spectrum_apps,
        workers,
        worker_routes,
        redirect_rules,
        transform_rules,
        cache_rules,
        email_rules,
        log_jobs,
        waiting_rooms,
        nodes,
        steering,
        local_proxy_rules,
        purges,
        acme_challenges,
        node_telemetry,
        ip_lists,
        alert_channels,
        challenge_widgets,
        hyperdrive_configs,
        email_addresses,
        tunnels,
        custom_hostnames,
        api_operations,
        snippets,
        worker_domains,
        workflows,
        workflow_instances,
        auth_services,
        access_marks,
        access_apps,
        vuln_configs,
        vuln_rule_sets,
    );
    sync_telemetry_projections(d);
    clock.advance_floor(max_ver.0, max_ver.1);
    adopt_email_destinations(d, clock, "adopted");
}

fn gc_tombstones(d: &mut Data, now_ms: u64, durable_ttl_ms: u64, ephemeral_ttl_ms: u64) {
    let mut prune = |map: &mut BTreeMap<String, SyncMeta>, ttl: u64| {
        map.retain(|_, m| {
            let keep = now_ms.saturating_sub(m.updated_ms) <= ttl;
            if !keep {
                d.gc_floor_rev = d.gc_floor_rev.max(m.local_rev);
            }
            keep
        });
    };
    prune(&mut d.tombstones.zones, durable_ttl_ms);
    prune(&mut d.tombstones.records, durable_ttl_ms);
    prune(&mut d.tombstones.firewall_rules, durable_ttl_ms);
    prune(&mut d.tombstones.rate_limits, durable_ttl_ms);
    prune(&mut d.tombstones.origin_rules, durable_ttl_ms);
    prune(&mut d.tombstones.certificates, durable_ttl_ms);
    prune(&mut d.tombstones.certificate_packs, durable_ttl_ms);
    prune(&mut d.tombstones.spectrum_apps, durable_ttl_ms);
    prune(&mut d.tombstones.workers, durable_ttl_ms);
    prune(&mut d.tombstones.worker_routes, durable_ttl_ms);
    prune(&mut d.tombstones.redirect_rules, durable_ttl_ms);
    prune(&mut d.tombstones.transform_rules, durable_ttl_ms);
    prune(&mut d.tombstones.cache_rules, durable_ttl_ms);
    prune(&mut d.tombstones.email_rules, durable_ttl_ms);
    prune(&mut d.tombstones.log_jobs, durable_ttl_ms);
    prune(&mut d.tombstones.waiting_rooms, durable_ttl_ms);
    prune(&mut d.tombstones.custom_hostnames, durable_ttl_ms);
    prune(&mut d.tombstones.api_operations, durable_ttl_ms);
    prune(&mut d.tombstones.snippets, durable_ttl_ms);
    prune(&mut d.tombstones.worker_domains, durable_ttl_ms);
    prune(&mut d.tombstones.access_apps, durable_ttl_ms);
    prune(&mut d.tombstones.nodes, durable_ttl_ms);
    prune(&mut d.tombstones.steering, durable_ttl_ms);
    prune(&mut d.tombstones.local_proxy_rules, durable_ttl_ms);
    prune(&mut d.tombstones.node_telemetry, durable_ttl_ms);
    prune(&mut d.tombstones.ip_lists, durable_ttl_ms);
    prune(&mut d.tombstones.alert_channels, durable_ttl_ms);
    prune(&mut d.tombstones.challenge_widgets, durable_ttl_ms);
    prune(&mut d.tombstones.hyperdrive_configs, durable_ttl_ms);
    prune(&mut d.tombstones.email_addresses, durable_ttl_ms);
    prune(&mut d.tombstones.tunnels, durable_ttl_ms);
    prune(&mut d.tombstones.workflows, durable_ttl_ms);
    prune(&mut d.tombstones.workflow_instances, durable_ttl_ms);
    prune(&mut d.tombstones.auth_services, durable_ttl_ms);
    prune(&mut d.tombstones.vuln_configs, durable_ttl_ms);
    prune(&mut d.tombstones.vuln_rule_sets, durable_ttl_ms);
    prune(&mut d.tombstones.purges, ephemeral_ttl_ms);
    prune(&mut d.tombstones.acme_challenges, ephemeral_ttl_ms);
    // (every sign-out leaves one in the end, and one that came back would end
    // nothing: it was of a session whose cookies are long over)
    let (mut gone, mut said): (BTreeMap<_, _>, BTreeMap<_, _>) = std::mem::take(&mut d.tombstones.access_marks).into_iter().partition(|(id, _)| id.starts_with("gone:"));
    prune(&mut gone, ephemeral_ttl_ms);
    prune(&mut said, durable_ttl_ms);
    said.append(&mut gone);
    d.tombstones.access_marks = said;
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
struct ConfigDeltaPayload {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    zones: Vec<Zone>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    records: Vec<Record>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    firewall_rules: Vec<FirewallRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rate_limits: Vec<RateLimit>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    origin_rules: Vec<OriginRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    certificates: Vec<Certificate>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    certificate_packs: Vec<CertificatePack>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    spectrum_apps: Vec<SpectrumApp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    workers: Vec<WorkerScript>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    worker_routes: Vec<WorkerRoute>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    redirect_rules: Vec<RedirectRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    transform_rules: Vec<TransformRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    cache_rules: Vec<CacheRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    email_rules: Vec<EmailRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    log_jobs: Vec<crate::edge::reqlog::LogJob>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    waiting_rooms: Vec<crate::edge::waiting::WaitingRoom>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    custom_hostnames: Vec<crate::custom_hostnames::CustomHostname>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    api_operations: Vec<crate::edge::apishield::ApiOperation>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    snippets: Vec<crate::workers::snippets::Snippet>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    worker_domains: Vec<crate::workers::domains::WorkerDomain>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    nodes: Vec<EdgeNode>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    steering: Vec<SteerRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    local_proxy_rules: Vec<LocalProxyRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    purges: Vec<PurgeOp>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    acme_challenges: Vec<AcmeChallenge>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    ip_lists: Vec<IpList>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    node_telemetry: BTreeMap<String, NodeTelemetry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acme_lease: Option<AcmeLease>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    alert_channels: Vec<crate::alerts::AlertChannel>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    challenge_widgets: Vec<crate::edge::widget::ChallengeWidget>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hyperdrive_configs: Vec<crate::workers::hyperdrive::HyperdriveConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    email_addresses: Vec<crate::mail_addresses::EmailAddress>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tunnels: Vec<crate::tunnel::Tunnel>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    workflows: Vec<crate::workers::workflows::Workflow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    workflow_instances: Vec<crate::workers::workflows::Instance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    auth_services: Vec<crate::workers::auth_service::AuthService>,
    access_apps: Vec<crate::edge::access::app::AccessApp>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_settings: Option<crate::edge::access::keys::AccessSettings>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_keys: Option<crate::edge::access::keys::AccessKeys>,
    #[serde(skip_serializing_if = "Option::is_none")]
    access_rules: Option<crate::edge::access::rules::AccessRules>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    access_marks: Vec<crate::edge::access::rules::Mark>,
    #[serde(skip_serializing_if = "Option::is_none")]
    worker_limits: Option<crate::workers::quota::WorkerLimits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fleet_security: Option<crate::fleetkey::FleetSecurity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    auto_update: Option<crate::autoupdate::AutoUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deployment: Option<crate::deployment::Deployment>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vuln_configs: Vec<crate::vulnpatch::VulnConfig>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    vuln_rule_sets: Vec<crate::vulnpatch::VulnRuleSet>,
    /// In a full snapshot, the collections it covers (all those named in
    /// [`SNAPSHOT_COLLECTIONS`] that the sender knows): an empty collection
    /// is not written out, so without this a collection the sender has none
    /// of could not be told from one it has never heard of.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    collections: Vec<String>,
    tombstones: Tombstones,
}

/// The collections a full snapshot covers, as named in the payload. On an
/// accelerate node (which writes nothing of its own) a full snapshot is the
/// whole truth for each of them: what is not in it was deleted, possibly so
/// long ago that the sender no longer keeps the tombstone. Telemetry and the
/// ACME lease are not among them: each is newest-wins by itself.
const SNAPSHOT_COLLECTIONS: [&str; 38] = [
    "zones",
    "records",
    "firewall_rules",
    "rate_limits",
    "origin_rules",
    "certificates",
    "certificate_packs",
    "spectrum_apps",
    "workers",
    "worker_routes",
    "redirect_rules",
    "transform_rules",
    "cache_rules",
    "email_rules",
    "log_jobs",
    "waiting_rooms",
    "custom_hostnames",
    "api_operations",
    "snippets",
    "worker_domains",
    "nodes",
    "steering",
    "local_proxy_rules",
    "purges",
    "acme_challenges",
    "ip_lists",
    "alert_channels",
    "challenge_widgets",
    "hyperdrive_configs",
    "email_addresses",
    "tunnels",
    "workflows",
    "workflow_instances",
    "auth_services",
    "access_marks",
    "access_apps",
    "vuln_configs",
    "vuln_rule_sets",
];

/// What a full snapshot from a sender that does not list its collections
/// (one from before [`ConfigDeltaPayload::collections`]) is taken to cover
/// even when they are empty: the ones such senders were always reconciled
/// by. Any other collection counts as covered only if it holds something,
/// so an older sender that has never heard of, say, IP lists does not wipe
/// them.
const LEGACY_SNAPSHOT_COLLECTIONS: [&str; 6] = ["zones", "records", "workers", "nodes", "steering", "acme_challenges"];

/// Keep in `active` only what a full snapshot that covers it sent (by
/// `key`); a collection it does not cover is left as it is. Whether
/// anything was dropped.
fn keep_sent<T>(covered: bool, active: &mut Vec<T>, sent: &[T], key: impl Fn(&T) -> String) -> bool {
    if !covered {
        return false;
    }
    let keys: HashSet<String> = sent.iter().map(&key).collect();
    let before = active.len();
    active.retain(|x| keys.contains(&key(x)));
    active.len() != before
}

/// On an accelerate node, drop from every collection a full snapshot
/// covers what the snapshot does not hold. Whether anything was dropped.
fn reconcile_full_snapshot(d: &mut Data, p: &ConfigDeltaPayload) -> bool {
    let covers = |name: &str, sent_any: bool| {
        if p.collections.is_empty() {
            sent_any || LEGACY_SNAPSHOT_COLLECTIONS.contains(&name)
        } else {
            p.collections.iter().any(|c| c == name)
        }
    };
    let mut changed = false;
    macro_rules! keep {
        ($field:ident, $key:expr) => {
            changed |= keep_sent(covers(stringify!($field), !p.$field.is_empty()), &mut d.$field, &p.$field, $key);
        };
    }
    keep!(zones, |z| z.id.clone());
    keep!(records, |r| r.id.clone());
    keep!(firewall_rules, |x| x.meta.id.clone());
    keep!(rate_limits, |x| x.meta.id.clone());
    keep!(origin_rules, |x| x.meta.id.clone());
    keep!(certificates, |x| x.meta.id.clone());
    keep!(certificate_packs, |x| x.meta.id.clone());
    keep!(spectrum_apps, |x| x.meta.id.clone());
    keep!(workers, |w| w.name.clone());
    keep!(worker_routes, |x| x.meta.id.clone());
    keep!(redirect_rules, |x| x.meta.id.clone());
    keep!(transform_rules, |x| x.meta.id.clone());
    keep!(cache_rules, |x| x.meta.id.clone());
    keep!(email_rules, |x| x.meta.id.clone());
    keep!(log_jobs, |x| x.meta.id.clone());
    keep!(waiting_rooms, |x| x.meta.id.clone());
    keep!(custom_hostnames, |x| x.meta.id.clone());
    keep!(api_operations, |x| x.meta.id.clone());
    keep!(snippets, |x| x.meta.id.clone());
    keep!(worker_domains, |x| x.meta.id.clone());
    keep!(nodes, |n| n.id.clone());
    keep!(steering, |s| s.id.clone());
    keep!(local_proxy_rules, |r| r.id.clone());
    keep!(purges, |x| x.id.clone());
    keep!(acme_challenges, AcmeChallenge::sync_key);
    keep!(ip_lists, |l| l.id.clone());
    keep!(alert_channels, |c| c.id.clone());
    keep!(challenge_widgets, |w| w.id.clone());
    keep!(hyperdrive_configs, |c| c.id.clone());
    keep!(email_addresses, |a| a.id.clone());
    keep!(tunnels, |t| t.id.clone());
    keep!(workflows, |w| w.name.clone());
    keep!(workflow_instances, crate::workers::workflows::Instance::key);
    keep!(auth_services, |a| a.id.clone());
    keep!(access_marks, |m| m.id.clone());
    keep!(access_apps, |x| x.meta.id.clone());
    keep!(vuln_configs, |c| c.id.clone());
    keep!(vuln_rule_sets, |v| v.id.clone());
    changed
}

impl Store {
    pub fn open(path: &Path, default_ns: Vec<String>) -> anyhow::Result<Self> {
        let clock = Arc::new(HlcClock::default());
        let mut data: Data = match std::fs::read(path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map_err(|e| anyhow::anyhow!("corrupt state file {}: {e}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Data::default(),
            Err(e) => return Err(e.into()),
        };
        normalize_loaded_data(&mut data, &clock);
        let snap = RwLock::new(Arc::new(Snapshot::build(&data)));
        let changed = tokio::sync::watch::channel(()).0;
        let version = RwLock::new(fingerprint(&data));
        let sync_node_id = crate::sync::resolve_sync_node_id(path.parent(), "local");
        Ok(Store {
            path: Some(path.to_path_buf()),
            default_ns,
            data: Mutex::new(data),
            write_gate: tokio::sync::Mutex::new(()),
            sync_lock: Mutex::new(()),
            snap,
            changed,
            read_only: AtomicBool::new(false),
            version,
            clock,
            sync_node_id: RwLock::new(sync_node_id),
            sign_outs: SignOuts::default(),
            withheld_version: Mutex::new(None),
        })
    }

    /// Open a purely in-memory ephemeral store (`--role accelerate`). Never
    /// reads or writes `state.json`.
    pub fn open_ephemeral(default_ns: Vec<String>) -> Self {
        let clock = Arc::new(HlcClock::default());
        let mut data = Data::default();
        normalize_loaded_data(&mut data, &clock);
        let snap = RwLock::new(Arc::new(Snapshot::build(&data)));
        let changed = tokio::sync::watch::channel(()).0;
        let version = RwLock::new(fingerprint(&data));
        let sync_node_id = crate::sync::resolve_sync_node_id(None, "local");
        Store {
            path: None,
            default_ns,
            data: Mutex::new(data),
            write_gate: tokio::sync::Mutex::new(()),
            sync_lock: Mutex::new(()),
            snap,
            changed,
            read_only: AtomicBool::new(true),
            version,
            clock,
            sync_node_id: RwLock::new(sync_node_id),
            sign_outs: SignOuts::default(),
            withheld_version: Mutex::new(None),
        }
    }

    pub fn clock(&self) -> Arc<HlcClock> {
        self.clock.clone()
    }

    pub fn sync_node_id(&self) -> String {
        self.sync_node_id.read().unwrap().clone()
    }

    pub fn set_sync_node_id(&self, id: String) {
        *self.sync_node_id.write().unwrap() = id;
    }

    pub fn current_rev(&self) -> u64 {
        self.data.lock().unwrap().local_rev
    }

    pub fn epoch(&self) -> String {
        self.data.lock().unwrap().epoch.clone()
    }

    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snap.read().unwrap().clone()
    }

    /// Notified after every successful mutation.
    pub fn subscribe(&self) -> tokio::sync::watch::Receiver<()> {
        self.changed.subscribe()
    }

    /// Wait until there is a configuration (nodes, zones or proxy rules):
    /// an accelerate node, which keeps none, gets it whole from a peer
    /// after its start. False when there is none `within` that time.
    pub async fn filled(&self, within: std::time::Duration) -> bool {
        let mut changes = self.subscribe();
        let there = || {
            let snap = self.snapshot();
            !(snap.nodes.is_empty() && snap.zones.is_empty() && snap.local_proxy_rules.is_empty())
        };
        let wait = async {
            while !there() {
                if changes.changed().await.is_err() {
                    std::future::pending::<()>().await;
                }
            }
        };
        tokio::time::timeout(within, wait).await.is_ok()
    }

    /// Synchronous mutation for unit tests and non-async contexts. Never holds
    /// `data: Mutex<Data>` during `Snapshot::build`, `fingerprint`, or disk I/O.
    fn mutate<T>(&self, f: impl FnOnce(&mut Data, &HlcClock, &str) -> Result<T, StoreError>) -> Result<T, StoreError> {
        if self.read_only.load(Ordering::Relaxed) {
            return Err(StoreError::ReadOnly);
        }
        let _sync = self.sync_lock.lock().unwrap();
        let mut candidate = self.data.lock().unwrap().clone();
        let node = self.sync_node_id();
        let out = f(&mut candidate, &self.clock, &node)?;
        gc_tombstones(&mut candidate, unix_ms(), DURABLE_TOMBSTONE_TTL_MS, EPHEMERAL_TOMBSTONE_TTL_MS);
        let (snap, ver) = settle(self.path.as_deref(), &candidate)?;
        *self.data.lock().unwrap() = candidate;
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.version.write().unwrap() = ver;
        self.changed.send_replace(());
        Ok(out)
    }

    /// Non-blocking async mutation: clones under short lock, executes CPU &
    /// disk persistence inside `tokio::task::spawn_blocking`, then swaps
    /// in-memory state under short locks.
    async fn mutate_async<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Data, &HlcClock, &str) -> Result<T, StoreError> + Send + 'static,
    {
        if self.read_only.load(Ordering::Relaxed) {
            return Err(StoreError::ReadOnly);
        }
        let _gate = self.write_gate.lock().await;
        let mut candidate = self.data.lock().unwrap().clone();
        let path = self.path.clone();
        let clock = self.clock.clone();
        let node = self.sync_node_id();
        let (candidate, snap, ver, out) = tokio::task::spawn_blocking(move || {
            let out = f(&mut candidate, &clock, &node)?;
            gc_tombstones(&mut candidate, unix_ms(), DURABLE_TOMBSTONE_TTL_MS, EPHEMERAL_TOMBSTONE_TTL_MS);
            let (snap, ver) = settle(path.as_deref(), &candidate)?;
            Ok::<_, StoreError>((candidate, snap, ver, out))
        })
        .await
        .map_err(|e| StoreError::Io(e.to_string()))??;
        *self.data.lock().unwrap() = candidate;
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.version.write().unwrap() = ver;
        self.changed.send_replace(());
        Ok(out)
    }

    // ---- replication ----

    #[allow(dead_code)]
    pub fn set_read_only(&self, ro: bool) {
        self.read_only.store(ro, Ordering::Relaxed);
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn is_replica(&self) -> bool {
        self.is_read_only()
    }

    pub fn version(&self) -> String {
        self.version.read().unwrap().clone()
    }

    /// The whole configuration, for legacy `/replication/state` callers.
    pub fn export(&self) -> serde_json::Value {
        let cloned = self.data.lock().unwrap().clone();
        serde_json::to_value(&cloned).unwrap_or_default()
    }

    #[allow(dead_code)]
    pub async fn export_async(&self) -> serde_json::Value {
        let cloned = self.data.lock().unwrap().clone();
        tokio::task::spawn_blocking(move || serde_json::to_value(&cloned).unwrap_or_default())
            .await
            .unwrap_or_default()
    }

    /// Adopt a configuration exported by a legacy `/replication/state` endpoint.
    #[allow(dead_code)]
    pub fn replace(&self, exported: serde_json::Value, version: &str) -> Result<(), StoreError> {
        let mut new: Data = serde_json::from_value(exported).map_err(|e| StoreError::Invalid(e.to_string()))?;
        normalize_loaded_data(&mut new, &self.clock);
        let snap = Snapshot::build(&new);
        persist_to(self.path.as_deref(), &new)?;
        *self.data.lock().unwrap() = new;
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.version.write().unwrap() = version.to_string();
        self.changed.send_replace(());
        Ok(())
    }

    #[allow(dead_code)]
    pub async fn replace_async(&self, exported: serde_json::Value, version: &str) -> Result<(), StoreError> {
        let _gate = self.write_gate.lock().await;
        let path = self.path.clone();
        let clock = self.clock.clone();
        let ver = version.to_string();
        let (new, snap) = tokio::task::spawn_blocking(move || {
            let mut new: Data = serde_json::from_value(exported).map_err(|e| StoreError::Invalid(e.to_string()))?;
            normalize_loaded_data(&mut new, &clock);
            let snap = Snapshot::build(&new);
            persist_to(path.as_deref(), &new)?;
            Ok::<_, StoreError>((new, snap))
        })
        .await
        .map_err(|e| StoreError::Io(e.to_string()))??;
        *self.data.lock().unwrap() = new;
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.version.write().unwrap() = ver;
        self.changed.send_replace(());
        Ok(())
    }

    /// As [`Store::export_since_async`], less what an accelerate node started
    /// with its credential is not sent (crate::withheld).
    pub async fn export_withheld_since_async(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        let mut d = self.data.lock().unwrap().clone();
        let peer_epoch = peer_epoch.map(str::to_string);
        tokio::task::spawn_blocking(move || {
            crate::withheld::config(&mut d);
            export_since_data(&d, since_rev, peer_epoch.as_deref())
        })
        .await
        .map_err(|e| e.to_string())?
    }

    /// The KV namespaces and D1 databases an accelerate node with a
    /// credential is not sent (crate::withheld::storage).
    pub fn withheld_storage(&self) -> (Vec<String>, Vec<String>) {
        crate::withheld::storage(&self.data.lock().unwrap())
    }

    /// The configuration version of an accelerate node with a credential
    /// that holds what this node holds (crate::withheld), and the version it
    /// goes with: an accelerate node that reports the first is as far as
    /// one that reports the second.
    pub async fn withheld_version_async(&self) -> (String, String) {
        let current = self.version();
        if let Some(known) = self.withheld_version.lock().unwrap().clone().filter(|(full, _)| *full == current) {
            return known;
        }
        let mut d = self.data.lock().unwrap().clone();
        let withheld = tokio::task::spawn_blocking(move || {
            crate::withheld::config(&mut d);
            fingerprint(&d)
        })
        .await
        .unwrap_or_default();
        let pair = (current, withheld);
        *self.withheld_version.lock().unwrap() = Some(pair.clone());
        pair
    }

    /// What a push to a peer sends: as [`Store::export_since_async`], but
    /// past a full resync only what `me` wrote (see export_since_data_of).
    pub async fn export_own_since_async(&self, since_rev: u64, peer_epoch: Option<&str>, me: &str) -> Result<DomainDelta, String> {
        {
            let d = self.data.lock().unwrap();
            if !(since_rev == 0 || peer_epoch != Some(d.epoch.as_str()) || since_rev < d.gc_floor_rev) {
                return export_since_data_of(&d, since_rev, peer_epoch, Some(me));
            }
        }
        self.export_since_async(since_rev, peer_epoch).await
    }

    pub async fn export_since_async(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        let d = {
            let d = self.data.lock().unwrap();
            // what changed since a revision the peer has: those few items, without a
            // copy of the whole configuration (a full one is still made apart)
            if !(since_rev == 0 || peer_epoch != Some(d.epoch.as_str()) || since_rev < d.gc_floor_rev) {
                return export_since_data(&d, since_rev, peer_epoch);
            }
            d.clone()
        };
        let peer_epoch = peer_epoch.map(str::to_string);
        tokio::task::spawn_blocking(move || export_since_data(&d, since_rev, peer_epoch.as_deref()))
            .await
            .map_err(|e| e.to_string())?
    }

    pub async fn merge_delta_async(&self, delta: &DomainDelta) -> Result<bool, StoreError> {
        let _gate = self.write_gate.lock().await;
        let mut candidate = self.data.lock().unwrap().clone();
        let path = self.path.clone();
        let clock = self.clock.clone();
        let node = self.sync_node_id();
        // read into its own types here, rather than the whole delta copied for the blocking task
        let (payload, full_resync) = (read_config_payload(delta).map_err(StoreError::Invalid)?, delta.full_resync);
        let accel = self.read_only.load(Ordering::Relaxed);
        let (candidate, snap, ver, changed) = tokio::task::spawn_blocking(move || {
            let changed = merge_payload_data(&mut candidate, payload, full_resync, &clock, &node, accel)
                .map_err(StoreError::Invalid)?;
            if !changed {
                return Ok::<_, StoreError>((candidate, None, None, false));
            }
            gc_tombstones(&mut candidate, unix_ms(), DURABLE_TOMBSTONE_TTL_MS, EPHEMERAL_TOMBSTONE_TTL_MS);
            let (snap, ver) = settle(path.as_deref(), &candidate)?;
            Ok((candidate, Some(snap), Some(ver), true))
        })
        .await
        .map_err(|e| StoreError::Io(e.to_string()))??;
        if changed {
            *self.data.lock().unwrap() = candidate;
            if let Some(snap) = snap {
                *self.snap.write().unwrap() = Arc::new(snap);
            }
            if let Some(ver) = ver {
                *self.version.write().unwrap() = ver;
            }
            self.changed.send_replace(());
        }
        Ok(changed)
    }

    pub fn acme_lease(&self) -> Option<AcmeLease> {
        self.data.lock().unwrap().acme_lease.clone()
    }

    pub async fn set_acme_lease_async(&self, lease: AcmeLease) -> Result<(), StoreError> {
        self.mutate_async(move |d, clock, node| {
            let mut l = lease;
            l.sync = stamp_next(d, clock, node, false);
            d.acme_lease = Some(l);
            Ok(())
        })
        .await
    }

    /// The Workers limits in effect (crate::workers::quota).
    pub fn worker_limits(&self) -> crate::workers::quota::WorkerLimits {
        crate::workers::quota::current(&self.data.lock().unwrap())
    }

    /// Replace the Workers limits with what `update` makes of those in effect.
    pub async fn set_worker_limits_async<F>(&self, update: F) -> Result<crate::workers::quota::WorkerLimits, StoreError>
    where
        F: FnOnce(&crate::workers::quota::WorkerLimits) -> Result<crate::workers::quota::WorkerLimits, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| {
            let mut l = update(&crate::workers::quota::stored(d))?;
            l.modified_on = now();
            l.sync = stamp_next(d, clock, node, false);
            d.worker_limits = Some(l.clone());
            Ok(l)
        })
        .await
    }

    /// The fleet's security settings in effect (crate::fleetkey).
    pub fn fleet_security(&self) -> crate::fleetkey::FleetSecurity {
        self.data.lock().unwrap().fleet_security.clone().unwrap_or_default()
    }

    /// Replace the fleet's security settings with what `update` makes of those in effect.
    pub async fn set_fleet_security_async<F>(&self, update: F) -> Result<crate::fleetkey::FleetSecurity, StoreError>
    where
        F: FnOnce(&crate::fleetkey::FleetSecurity) -> Result<crate::fleetkey::FleetSecurity, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| {
            let mut f = update(&d.fleet_security.clone().unwrap_or_default())?;
            f.modified_on = now();
            f.sync = stamp_next(d, clock, node, false);
            d.fleet_security = Some(f.clone());
            Ok(f)
        })
        .await
    }

    /// The deployment's settings as stored (crate::deployment).
    pub fn deployment(&self) -> crate::deployment::Deployment {
        self.data.lock().unwrap().deployment.clone().unwrap_or_default()
    }

    /// The name servers new zones get: those of the settings, else those
    /// this node was started with.
    pub fn name_servers(&self) -> Vec<String> {
        crate::deployment::hosts(&self.data.lock().unwrap()).unwrap_or_else(|| self.default_ns.clone())
    }

    /// The name servers this node was started with.
    pub fn launch_name_servers(&self) -> Vec<String> {
        self.default_ns.clone()
    }

    /// Replace the deployment's settings with what `update` makes of them
    /// (it sees the whole configuration, to check them against it); with
    /// `apply`, every zone is given the name servers then in effect, in the
    /// same write. The settings, and how many zones changed.
    pub async fn set_deployment_async<F>(&self, update: F, apply: bool) -> Result<(crate::deployment::Deployment, usize), StoreError>
    where
        F: FnOnce(&Data, crate::deployment::Deployment) -> Result<crate::deployment::Deployment, StoreError> + Send + 'static,
    {
        let default_ns = self.default_ns.clone();
        self.mutate_async(move |d, clock, node| {
            let current = d.deployment.clone().unwrap_or_default();
            let mut dep = update(&*d, current)?;
            let before = d.deployment.clone().unwrap_or_default();
            // unchanged, nothing is written: an unset configuration stays unset, so
            // the version older nodes work out stays the same
            if before.brand != dep.brand || before.name_servers != dep.name_servers || before.sign_in_check_off != dep.sign_in_check_off {
                dep.modified_on = now();
                dep.sync = stamp_next(d, clock, node, false);
                d.deployment = Some(dep.clone());
            }
            // a zone that holds a name server whose answer moved is another
            // zone now: a new serial, so that its secondaries transfer it again
            let pointed = |dep: &crate::deployment::Deployment| -> Vec<(String, String, String)> {
                dep.name_servers.iter().flatten().filter(|n| !n.node.is_empty()).map(|n| (n.host.clone(), n.node.clone(), n.family.clone())).collect()
            };
            let (old, new) = (pointed(&before), pointed(&dep));
            let moved: Vec<String> = old.iter().filter(|o| !new.contains(o)).chain(new.iter().filter(|n| !old.contains(n))).map(|x| x.0.clone()).collect();
            let holding: Vec<String> = d
                .zones
                .iter()
                .filter(|z| moved.iter().any(|h| h == &z.name || h.ends_with(&format!(".{}", z.name))))
                .map(|z| z.id.clone())
                .collect();
            for id in holding {
                let sync = stamp_next(d, clock, node, false);
                touch_zone(d, &id, sync)?;
            }
            let changed = if apply {
                let hosts = crate::deployment::hosts(d).unwrap_or(default_ns);
                crate::deployment::apply_to_zones(d, &hosts, |d| stamp_next(d, clock, node, false))
            } else {
                0
            };
            Ok((dep, changed))
        })
        .await
    }

    /// The settings of rolling updates from GitHub releases (crate::autoupdate).
    pub fn auto_update(&self) -> crate::autoupdate::AutoUpdate {
        self.data.lock().unwrap().auto_update.clone().unwrap_or_default()
    }

    /// Replace them with what `update` makes of those in effect.
    pub async fn set_auto_update_async<F>(&self, update: F) -> Result<crate::autoupdate::AutoUpdate, StoreError>
    where
        F: FnOnce(&crate::autoupdate::AutoUpdate) -> Result<crate::autoupdate::AutoUpdate, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| {
            let mut a = update(&d.auto_update.clone().unwrap_or_default())?;
            a.modified_on = now();
            a.sync = stamp_next(d, clock, node, false);
            d.auto_update = Some(a.clone());
            Ok(a)
        })
        .await
    }

    /// The account's Access settings as stored (crate::edge::access::keys),
    /// client secret included.
    pub fn access_settings(&self) -> Option<crate::edge::access::keys::AccessSettings> {
        self.data.lock().unwrap().access_settings.clone()
    }

    /// Replace the account's Access settings with what `update` makes of the
    /// stored ones (it keeps a secret the caller did not send). The first
    /// signing key is made along, so that sign-ins do not have to.
    pub async fn set_access_settings_async<F>(&self, update: F) -> Result<crate::edge::access::keys::AccessSettings, StoreError>
    where
        F: FnOnce(Option<&crate::edge::access::keys::AccessSettings>) -> Result<crate::edge::access::keys::AccessSettings, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| {
            let mut s = update(d.access_settings.as_ref())?;
            s.modified_on = now();
            s.sync = stamp_next(d, clock, node, false);
            d.access_settings = Some(s.clone());
            if d.access_keys.as_ref().is_none_or(|k| !k.keys.iter().any(|k| k.retires_at == 0)) {
                let key = crate::edge::access::keys::new_key(now()).ok_or_else(|| StoreError::Io("no randomness for a signing key".into()))?;
                let sync = stamp_next(d, clock, node, false);
                d.access_keys = Some(crate::edge::access::keys::AccessKeys { keys: vec![key], sync });
            }
            Ok(s)
        })
        .await
    }

    /// Change the sign-in rules (crate::edge::access::rules::change), in the
    /// name of `by`.
    pub async fn change_access_rules<F>(&self, by: String, update: F) -> Result<crate::edge::access::rules::AccessRules, StoreError>
    where
        F: FnOnce(&mut crate::edge::access::rules::AccessRules) -> Result<(), StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| crate::edge::access::rules::change(d, clock, node, &by, update)).await
    }

    /// Sessions of the auth service are over (crate::edge::access::rules::sign_ins_over).
    /// Written once this answers: at once, or with the others of the same second.
    pub async fn sign_ins_over(&self, list: Vec<(String, String, u64)>) -> Result<(), StoreError> {
        if list.is_empty() {
            return Ok(());
        }
        self.sign_outs.waiting.lock().unwrap().extend(list);
        let mut last = self.sign_outs.turn.lock().await;
        if self.sign_outs.waiting.lock().unwrap().is_empty() {
            return Ok(()); // (whoever had the turn before wrote these too)
        }
        if let Some(rest) = last.and_then(|at| SIGN_OUTS_APART.checked_sub(at.elapsed())) {
            tokio::time::sleep(rest).await;
        }
        let all = std::mem::take(&mut *self.sign_outs.waiting.lock().unwrap());
        let written = self
            .mutate_async(move |d, clock, node| {
                crate::edge::access::rules::sign_ins_over(d, clock, node, all);
                Ok(())
            })
            .await;
        *last = Some(std::time::Instant::now());
        written
    }

    /// The Access signing keys as stored, private keys included.
    pub fn access_keys(&self) -> Option<crate::edge::access::keys::AccessKeys> {
        self.data.lock().unwrap().access_keys.clone()
    }

    /// Make the first Access signing key, unless there is a current one
    /// already (made here or replicated meanwhile). Whether one was made.
    pub async fn ensure_access_keys_async(&self) -> Result<bool, StoreError> {
        self.mutate_async(|d, clock, node| {
            if d.access_keys.as_ref().is_some_and(|k| k.keys.iter().any(|k| k.retires_at == 0)) {
                return Ok(false);
            }
            let key = crate::edge::access::keys::new_key(now()).ok_or_else(|| StoreError::Io("no randomness for a signing key".into()))?;
            let sync = stamp_next(d, clock, node, false);
            d.access_keys = Some(crate::edge::access::keys::AccessKeys { keys: vec![key], sync });
            Ok(true)
        })
        .await
    }

    /// Put a new Access signing key in place; the one it replaces keeps
    /// checking out for `grace` seconds.
    pub async fn rotate_access_keys_async(&self, grace: u64) -> Result<crate::edge::access::keys::AccessKeys, StoreError> {
        self.mutate_async(move |d, clock, node| {
            let now_secs = crate::edge::access::unix_now();
            let current = d.access_keys.clone().unwrap_or_default();
            let mut keys = crate::edge::access::keys::rotate(&current, now_secs, grace, now()).ok_or_else(|| StoreError::Io("no randomness for a signing key".into()))?;
            keys.sync = stamp_next(d, clock, node, false);
            d.access_keys = Some(keys.clone());
            Ok(keys)
        })
        .await
    }

    /// Record this node's own traffic-limit & GFW telemetry when changed.
    pub async fn set_self_telemetry_async(
        &self,
        node_name: String,
        limit_state: crate::limits::State,
        offload_pct: u8,
        gfw: Option<crate::gfw::GfwStatus>,
    ) -> Result<bool, StoreError> {
        let gfw = gfw.filter(|g| !g.is_empty());
        let unchanged = {
            let d = self.data.lock().unwrap();
            d.node_telemetry.get(&node_name).is_some_and(|t| {
                t.limit_state == limit_state && t.offload_pct == offload_pct && t.gfw == gfw
            })
        };
        if unchanged {
            return Ok(false);
        }
        self.mutate_async(move |d, clock, sync_node| {
            let sync = stamp_next(d, clock, sync_node, false);
            d.tombstones.node_telemetry.remove(&node_name);
            d.node_telemetry.insert(
                node_name.clone(),
                NodeTelemetry { node: node_name, limit_state, offload_pct, gfw, sync },
            );
            sync_telemetry_projections(d);
            Ok(true)
        })
        .await
    }

    /// Record another node's telemetry (received from an `accelerate` node over sync/report).
    pub async fn record_peer_telemetry_async(
        &self,
        node_name: String,
        limit_state: crate::limits::State,
        offload_pct: u8,
        gfw: Option<crate::gfw::GfwStatus>,
    ) -> Result<(), StoreError> {
        let gfw = gfw.filter(|g| !g.is_empty());
        let unchanged = {
            let d = self.data.lock().unwrap();
            d.node_telemetry.get(&node_name).is_some_and(|t| {
                t.limit_state == limit_state && t.offload_pct == offload_pct && t.gfw == gfw
            })
        };
        if unchanged || self.read_only.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.mutate_async(move |d, clock, sync_node| {
            let sync = stamp_next(d, clock, sync_node, false);
            d.tombstones.node_telemetry.remove(&node_name);
            d.node_telemetry.insert(
                node_name.clone(),
                NodeTelemetry { node: node_name, limit_state, offload_pct, gfw, sync },
            );
            sync_telemetry_projections(d);
            Ok(())
        })
        .await
    }

    /// Copies of `record` (ids, names and zone changed) put in one mutation:
    /// how the benchmarks (crate::perf) give a store a fleet's size.
    #[cfg(test)]
    pub fn add_records_for_test(&self, records: Vec<Record>) {
        self.mutate(move |d, clock, node| {
            for mut r in records {
                r.sync = stamp_next(d, clock, node, false);
                d.records.push(r);
            }
            Ok(())
        })
        .unwrap();
    }

    /// What one change costs, step by step, on the configuration as it is
    /// (crate::perf): copying it, building the edge's snapshot, its
    /// fingerprint, writing it out, and the delta a peer one change behind
    /// is sent.
    #[cfg(test)]
    pub fn mutation_steps_for_test(&self) -> Vec<(&'static str, std::time::Duration, usize)> {
        let t = std::time::Instant::now;
        let mut out = Vec::new();
        let start = t();
        let d = self.data.lock().unwrap().clone();
        out.push(("clone Data", start.elapsed(), 0));
        let start = t();
        let snap = Snapshot::build(&d);
        out.push(("Snapshot::build", start.elapsed(), snap.zones.len()));
        let start = t();
        let _ = fingerprint(&d);
        out.push(("fingerprint", start.elapsed(), 0));
        let start = t();
        let bytes = serde_json::to_vec_pretty(&d).unwrap();
        out.push(("serialize for disk", start.elapsed(), bytes.len()));
        let dir = std::env::temp_dir().join(format!("fucf-settle-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("store.json");
        let start = t();
        let _ = Snapshot::build(&d);
        let _ = fingerprint(&d);
        persist_to(Some(&file), &d).unwrap();
        out.push(("all three, one by one", start.elapsed(), 0));
        let start = t();
        let _ = settle(Some(&file), &d).unwrap();
        out.push(("all three, side by side", start.elapsed(), 0));
        let _ = std::fs::remove_dir_all(dir);
        let start = t();
        let delta = export_since_data(&d, d.local_rev.saturating_sub(1), Some(&d.epoch)).unwrap();
        out.push(("export_since(rev-1)", start.elapsed(), serde_json::to_vec(&delta).unwrap().len()));
        let start = t();
        let full = export_since_data(&d, 0, None).unwrap();
        out.push(("export_since(0)", start.elapsed(), serde_json::to_vec(&full).unwrap().len()));
        out
    }

    #[cfg(test)]
    pub fn force_tombstone_gc_for_test(&self, age_ms: u64) {
        let mut d = self.data.lock().unwrap();
        let cutoff = unix_ms().saturating_add(age_ms);
        gc_tombstones(&mut d, cutoff, DURABLE_TOMBSTONE_TTL_MS, EPHEMERAL_TOMBSTONE_TTL_MS);
    }

    // ---- edge nodes ----

    pub fn list_nodes(&self) -> Vec<EdgeNode> {
        self.data.lock().unwrap().nodes.clone()
    }

    /// Create (`id` = None) or update a node from a JSON object (updates merge).
    pub fn save_node(&self, id: Option<&str>, body: serde_json::Value) -> Result<EdgeNode, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate(move |d, clock, sync_node| apply_save_node(d, clock, sync_node, id_owned.as_deref(), body))
    }

    pub async fn save_node_async(&self, id: Option<&str>, body: serde_json::Value) -> Result<EdgeNode, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_node(d, clock, sync_node, id_owned.as_deref(), body))
            .await
    }

    pub fn delete_node(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate(move |d, clock, sync_node| apply_delete_node(d, clock, sync_node, &id_owned))
    }

    pub async fn delete_node_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_node(d, clock, sync_node, &id_owned))
            .await
    }

    pub fn limited_nodes(&self) -> BTreeMap<String, crate::limits::State> {
        self.data.lock().unwrap().limited_nodes.clone()
    }

    #[allow(dead_code)]
    pub fn limited_offload(&self) -> BTreeMap<String, u8> {
        self.data.lock().unwrap().limited_offload.clone()
    }

    #[allow(dead_code)]
    pub fn gfw_status(&self) -> BTreeMap<String, crate::gfw::GfwStatus> {
        self.data.lock().unwrap().gfw_status.clone()
    }

    /// Record per-node mainland-China reachability status.
    pub fn set_gfw_status(&self, gfw: BTreeMap<String, crate::gfw::GfwStatus>) -> Result<(), StoreError> {
        self.mutate(move |d, clock, sync_node| {
            apply_set_gfw_status(d, clock, sync_node, gfw);
            Ok(())
        })
    }

    /// Record which nodes are over a threshold of their traffic allowance.
    #[cfg(test)]
    pub fn set_limited_nodes(&self, limited: BTreeMap<String, crate::limits::State>) -> Result<(), StoreError> {
        self.mutate(move |d, clock, sync_node| {
            let offload = d.limited_offload.clone();
            apply_set_limited_state(d, clock, sync_node, limited, offload);
            Ok(())
        })
    }

    /// Record both traffic-limit states and DNS offload probabilities atomically.
    pub fn set_limited_state(
        &self,
        limited: BTreeMap<String, crate::limits::State>,
        offload: BTreeMap<String, u8>,
    ) -> Result<(), StoreError> {
        self.mutate(move |d, clock, sync_node| {
            apply_set_limited_state(d, clock, sync_node, limited, offload);
            Ok(())
        })
    }

    // ---- steering rules ----

    pub fn list_steering(&self) -> Vec<SteerRule> {
        self.data.lock().unwrap().steering.clone()
    }

    pub fn save_steering(&self, id: Option<&str>, body: serde_json::Value) -> Result<SteerRule, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate(move |d, clock, sync_node| apply_save_steering(d, clock, sync_node, id_owned.as_deref(), body))
    }

    pub async fn save_steering_async(&self, id: Option<&str>, body: serde_json::Value) -> Result<SteerRule, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_steering(d, clock, sync_node, id_owned.as_deref(), body))
            .await
    }

    pub fn delete_steering(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate(move |d, clock, sync_node| apply_delete_steering(d, clock, sync_node, &id_owned))
    }

    pub async fn delete_steering_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_steering(d, clock, sync_node, &id_owned))
            .await
    }

    // ---- IP lists (crate::lists) ----

    /// Look at the configuration as it is, without copying all of it. `f`
    /// runs under the store's lock, so it must be quick and must not wait.
    pub fn inspect<T>(&self, f: impl FnOnce(&Data) -> T) -> T {
        f(&self.data.lock().unwrap())
    }

    /// Add, change or remove one IP list in one write. `change` sees the
    /// whole configuration (other lists' names, the rules that use the list)
    /// and the list `id` names as it is now (`None` when adding); it answers
    /// the list as it should be, or `None` to remove it. Ids, timestamps
    /// and the checks belong to crate::lists; replication belongs here.
    pub async fn change_ip_list_async<F>(&self, id: Option<String>, change: F) -> Result<Option<IpList>, StoreError>
    where
        F: FnOnce(&Data, Option<&IpList>) -> Result<Option<IpList>, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, sync_node| {
            let current = match &id {
                Some(id) => Some(d.ip_lists.iter().find(|l| &l.id == id).cloned().ok_or(StoreError::NotFound)?),
                None => None,
            };
            match (change(d, current.as_ref())?, current) {
                (Some(mut list), current) => {
                    if let Some(c) = current {
                        list.id = c.id;
                    }
                    list.sync = stamp_next(d, clock, sync_node, false);
                    d.tombstones.ip_lists.remove(&list.id);
                    upsert(&mut d.ip_lists, list.clone(), |l| &l.id);
                    Ok(Some(list))
                }
                (None, Some(old)) => {
                    d.ip_lists.retain(|l| l.id != old.id);
                    let tomb = stamp_next(d, clock, sync_node, true);
                    d.tombstones.ip_lists.insert(old.id, tomb);
                    Ok(None)
                }
                (None, None) => Ok(None),
            }
        })
        .await
    }

    // ---- alert channels (see crate::alerts) ----

    pub fn list_alert_channels(&self) -> Vec<crate::alerts::AlertChannel> {
        self.data.lock().unwrap().alert_channels.clone()
    }

    pub fn get_alert_channel(&self, id: &str) -> Option<crate::alerts::AlertChannel> {
        self.data.lock().unwrap().alert_channels.iter().find(|c| c.id == id).cloned()
    }

    pub async fn save_alert_channel_async(&self, id: Option<&str>, body: serde_json::Value) -> Result<crate::alerts::AlertChannel, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_alert_channel(d, clock, sync_node, id_owned.as_deref(), body)).await
    }

    pub async fn delete_alert_channel_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_alert_channel(d, clock, sync_node, &id_owned)).await
    }

    // ---- challenge widgets (see crate::edge::widget) ----

    pub fn list_challenge_widgets(&self) -> Vec<crate::edge::widget::ChallengeWidget> {
        self.data.lock().unwrap().challenge_widgets.clone()
    }

    pub fn get_challenge_widget(&self, id: &str) -> Option<crate::edge::widget::ChallengeWidget> {
        self.data.lock().unwrap().challenge_widgets.iter().find(|w| w.id == id).cloned()
    }

    /// Create (`id` none) or change a widget. `secret_sha256`: the digest of
    /// a new secret, for a creation or a rotation; otherwise the stored one stays.
    pub async fn save_challenge_widget_async(
        &self,
        id: Option<&str>,
        body: serde_json::Value,
        secret_sha256: Option<String>,
    ) -> Result<crate::edge::widget::ChallengeWidget, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_challenge_widget(d, clock, sync_node, id_owned.as_deref(), body, secret_sha256)).await
    }

    pub async fn delete_challenge_widget_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_challenge_widget(d, clock, sync_node, &id_owned)).await
    }

    // ---- forwarding destinations (see crate::mail_addresses) ----

    pub fn list_email_addresses(&self) -> Vec<crate::mail_addresses::EmailAddress> {
        self.data.lock().unwrap().email_addresses.clone()
    }

    pub fn get_email_address(&self, id: &str) -> Option<crate::mail_addresses::EmailAddress> {
        self.data.lock().unwrap().email_addresses.iter().find(|a| a.id == id).cloned()
    }

    /// May a zone of `owner` forward to `email`: is it one of that owner's
    /// verified addresses?
    pub fn is_verified_destination(&self, owner: Option<&str>, email: &str) -> bool {
        self.data.lock().unwrap().email_addresses.iter().any(|a| a.owner.as_deref() == owner && a.email.eq_ignore_ascii_case(email) && a.is_verified())
    }

    /// Add an address of `owner` (or find it again): verified at once when
    /// `verified` (an administrator says so), otherwise pending with a new
    /// link secret, which is returned, unless a link went out less than
    /// [`crate::mail_addresses::RESEND_AFTER_SECS`] ago.
    pub async fn request_email_address_async(
        &self,
        owner: Option<String>,
        email: String,
        verified: bool,
        now: i64,
    ) -> Result<(crate::mail_addresses::EmailAddress, Option<String>), StoreError> {
        self.mutate_async(move |d, clock, sync_node| apply_request_email_address(d, clock, sync_node, owner, &email, verified, now)).await
    }

    /// Tests: an address of `owner` that is verified already.
    #[cfg(test)]
    pub fn add_verified_email_address(&self, owner: Option<&str>, email: &str) -> crate::mail_addresses::EmailAddress {
        let owner = owner.map(str::to_string);
        self.mutate(move |d, clock, sync_node| apply_request_email_address(d, clock, sync_node, owner, email, true, 0)).unwrap().0
    }

    /// Tests: the zone is `owner`'s from now on.
    #[cfg(test)]
    pub fn give_zone(&self, id: &str, owner: &str) {
        let (id, owner) = (id.to_string(), owner.to_string());
        self.mutate(move |d, clock, sync_node| {
            let sync = stamp_next(d, clock, sync_node, false);
            let z = d.zones.iter_mut().find(|z| z.id == id).ok_or(StoreError::NotFound)?;
            (z.owner, z.sync) = (Some(owner), sync);
            Ok(())
        })
        .unwrap()
    }

    /// A link that was made but could not be sent: forget it, so that
    /// asking again sends one at once.
    pub async fn forget_email_link_async(&self, id: &str) -> Result<(), StoreError> {
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let Some(i) = d.email_addresses.iter().position(|a| a.id == id && a.verified.is_none()) else { return Ok(()) };
            let sync = stamp_next(d, clock, sync_node, false);
            let a = &mut d.email_addresses[i];
            (a.token_sha256, a.sent_at, a.modified, a.sync) = (None, None, now(), sync);
            Ok(())
        })
        .await
    }

    /// Follow a link: the address is verified if the secret opens it.
    pub async fn verify_email_address_async(&self, id: &str, token: &str, now_secs: i64) -> Result<crate::mail_addresses::EmailAddress, StoreError> {
        let (id, token) = (id.to_string(), token.to_string());
        self.mutate_async(move |d, clock, sync_node| {
            let i = d.email_addresses.iter().position(|a| a.id == id).ok_or(StoreError::NotFound)?;
            if d.email_addresses[i].is_verified() {
                return Ok(d.email_addresses[i].clone());
            }
            if !d.email_addresses[i].opens(&token, now_secs) {
                return invalid("this link does not verify the address (it may be too old: ask for a new one)");
            }
            let sync = stamp_next(d, clock, sync_node, false);
            let a = &mut d.email_addresses[i];
            let ts = now();
            (a.verified, a.token_sha256, a.sent_at, a.modified, a.sync) = (Some(ts.clone()), None, None, ts, sync);
            Ok(a.clone())
        })
        .await
    }

    /// An administrator says an address is verified, or no longer is.
    pub async fn set_email_address_verified_async(&self, id: &str, verified: bool) -> Result<crate::mail_addresses::EmailAddress, StoreError> {
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let i = d.email_addresses.iter().position(|a| a.id == id).ok_or(StoreError::NotFound)?;
            if d.email_addresses[i].is_verified() == verified {
                return Ok(d.email_addresses[i].clone());
            }
            let sync = stamp_next(d, clock, sync_node, false);
            let a = &mut d.email_addresses[i];
            let ts = now();
            a.verified = verified.then(|| ts.clone());
            (a.token_sha256, a.sent_at, a.modified, a.sync) = (None, None, ts, sync);
            Ok(a.clone())
        })
        .await
    }

    pub async fn delete_email_address_async(&self, id: &str) -> Result<(), StoreError> {
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            if !d.email_addresses.iter().any(|a| a.id == id) {
                return Err(StoreError::NotFound);
            }
            d.email_addresses.retain(|a| a.id != id);
            let tomb = stamp_next(d, clock, sync_node, true);
            d.tombstones.email_addresses.insert(id, tomb);
            Ok(())
        })
        .await
    }

    // ---- Hyperdrive configs (see crate::workers::hyperdrive) ----

    pub fn list_hyperdrive_configs(&self) -> Vec<crate::workers::hyperdrive::HyperdriveConfig> {
        self.data.lock().unwrap().hyperdrive_configs.clone()
    }

    pub fn get_hyperdrive_config(&self, id: &str) -> Option<crate::workers::hyperdrive::HyperdriveConfig> {
        self.data.lock().unwrap().hyperdrive_configs.iter().find(|c| c.id == id).cloned()
    }

    /// Create (`id` none) or change a config; `replace` for PUT, otherwise
    /// a PATCH. `allow_private`: may the origin be a loopback or private
    /// address (this node's `--hyperdrive-private-origins`).
    pub async fn save_hyperdrive_config_async(
        &self,
        id: Option<&str>,
        body: serde_json::Value,
        replace: bool,
        allow_private: bool,
    ) -> Result<crate::workers::hyperdrive::HyperdriveConfig, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_hyperdrive_config(d, clock, sync_node, id_owned.as_deref(), body, replace, allow_private)).await
    }

    pub async fn delete_hyperdrive_config_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_hyperdrive_config(d, clock, sync_node, &id_owned)).await
    }

    // ---- tunnels (see crate::tunnel) ----

    pub fn list_tunnels(&self) -> Vec<crate::tunnel::Tunnel> {
        self.data.lock().unwrap().tunnels.clone()
    }

    pub fn get_tunnel(&self, id: &str) -> Option<crate::tunnel::Tunnel> {
        self.data.lock().unwrap().tunnels.iter().find(|t| t.id == id).cloned()
    }

    /// Create (`id` none, for `owner`) or change a tunnel. `secret_sha256`:
    /// the digest of a new secret, for a creation or a rotation; otherwise
    /// the stored one stays. Every host name of its ingress rules must be
    /// in a zone of its owner (any zone, for the administrators' tunnels).
    pub async fn save_tunnel_async(
        &self,
        id: Option<&str>,
        owner: Option<String>,
        body: serde_json::Value,
        secret_sha256: Option<String>,
    ) -> Result<crate::tunnel::Tunnel, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_tunnel(d, clock, sync_node, id_owned.as_deref(), owner, body, secret_sha256)).await
    }

    /// Delete a tunnel no record uses any more.
    pub async fn delete_tunnel_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_tunnel(d, clock, sync_node, &id_owned)).await
    }

    // ---- local proxy rules ----

    pub fn list_proxy_rules(&self) -> Vec<LocalProxyRule> {
        self.data.lock().unwrap().local_proxy_rules.clone()
    }

    pub fn get_proxy_rule(&self, id: &str) -> Option<LocalProxyRule> {
        self.data.lock().unwrap().local_proxy_rules.iter().find(|r| r.id == id).cloned()
    }

    #[allow(dead_code)]
    pub fn save_proxy_rule(&self, id: Option<&str>, body: serde_json::Value) -> Result<LocalProxyRule, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate(move |d, clock, sync_node| apply_save_proxy_rule(d, clock, sync_node, id_owned.as_deref(), body))
    }

    pub async fn save_proxy_rule_async(&self, id: Option<&str>, body: serde_json::Value) -> Result<LocalProxyRule, StoreError> {
        let id_owned = id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| apply_save_proxy_rule(d, clock, sync_node, id_owned.as_deref(), body))
            .await
    }

    pub async fn delete_proxy_rule_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_proxy_rule(d, clock, sync_node, &id_owned))
            .await
    }

    /// Record a cache purge so that every node applies it.
    #[allow(dead_code)]
    pub fn add_purge(&self, zone_id: &str, everything: bool, files: Vec<String>, prefixes: Vec<String>) -> Result<String, StoreError> {
        let z = zone_id.to_string();
        self.mutate(move |d, clock, sync_node| apply_add_purge(d, clock, sync_node, &z, everything, files, prefixes, Vec::new()))
    }

    pub async fn add_purge_async(&self, zone_id: &str, everything: bool, files: Vec<String>, prefixes: Vec<String>, tags: Vec<String>) -> Result<String, StoreError> {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_add_purge(d, clock, sync_node, &z, everything, files, prefixes, tags))
            .await
    }

    // ---- managed certificates ----

    /// The certificate packs of every zone.
    pub fn all_packs(&self) -> Vec<CertificatePack> {
        self.data.lock().unwrap().certificate_packs.clone()
    }

    pub fn update_pack(&self, id: &str, change: impl FnOnce(&mut CertificatePack)) -> Result<CertificatePack, StoreError> {
        self.mutate(move |d, clock, sync_node| {
            let idx = d.certificate_packs.iter().position(|p| p.meta.id == id).ok_or(StoreError::NotFound)?;
            change(&mut d.certificate_packs[idx]);
            let meta = stamp_next(d, clock, sync_node, false);
            d.certificate_packs[idx].meta.modified_on = now();
            d.certificate_packs[idx].meta.sync = meta;
            Ok(d.certificate_packs[idx].clone())
        })
    }

    pub async fn update_pack_async<F>(&self, id: &str, change: F) -> Result<CertificatePack, StoreError>
    where
        F: FnOnce(&mut CertificatePack) + Send + 'static,
    {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let idx = d.certificate_packs.iter().position(|p| p.meta.id == id_owned).ok_or(StoreError::NotFound)?;
            change(&mut d.certificate_packs[idx]);
            let meta = stamp_next(d, clock, sync_node, false);
            d.certificate_packs[idx].meta.modified_on = now();
            d.certificate_packs[idx].meta.sync = meta;
            Ok(d.certificate_packs[idx].clone())
        })
        .await
    }

    pub fn pending_challenges(&self) -> usize {
        self.data.lock().unwrap().acme_challenges.len()
    }

    /// Publish the ACME challenges of one pack, replacing its earlier ones
    /// (`None`: drop the challenges of every pack).
    pub fn set_challenges(&self, pack_id: Option<&str>, challenges: Vec<AcmeChallenge>) -> Result<(), StoreError> {
        let pack_owned = pack_id.map(str::to_string);
        self.mutate(move |d, clock, sync_node| {
            apply_set_challenges(d, clock, sync_node, pack_owned.as_deref(), challenges);
            Ok(())
        })
    }

    pub async fn set_challenges_async(&self, pack_id: Option<&str>, challenges: Vec<AcmeChallenge>) -> Result<(), StoreError> {
        let pack_owned = pack_id.map(str::to_string);
        self.mutate_async(move |d, clock, sync_node| {
            apply_set_challenges(d, clock, sync_node, pack_owned.as_deref(), challenges);
            Ok(())
        })
        .await
    }

    // ---- generic zone-scoped items ----

    pub fn items<T: Item>(&self, zone_id: &str) -> Result<Vec<T>, StoreError> {
        let data = self.data.lock().unwrap();
        if !data.zones.iter().any(|z| z.id == zone_id) {
            return Err(StoreError::ZoneNotFound);
        }
        Ok(T::vec(&data).iter().filter(|i| i.meta().zone_id == zone_id).cloned().collect())
    }

    /// Every zone's items of one kind, for work that runs across zones
    /// (the push loop of the request log).
    pub fn all_items<T: Item>(&self) -> Vec<T> {
        T::vec(&self.data.lock().unwrap()).clone()
    }

    /// One item: found under the lock, and only it is copied.
    pub fn item<T: Item>(&self, zone_id: &str, id: &str) -> Result<T, StoreError> {
        let data = self.data.lock().unwrap();
        if !data.zones.iter().any(|z| z.id == zone_id) {
            return Err(StoreError::ZoneNotFound);
        }
        T::vec(&data).iter().find(|i| i.meta().zone_id == zone_id && i.meta().id == id).cloned().ok_or(StoreError::NotFound)
    }

    /// Create (`id` = None) or update an item from a JSON object. Updates
    /// overlay `body` on the existing item unless `replace` is set.
    pub fn save_item<T: Item>(
        &self,
        zone_id: &str,
        id: Option<&str>,
        body: serde_json::Value,
        replace: bool,
    ) -> Result<T, StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.map(str::to_string));
        self.mutate(move |d, clock, sync_node| apply_save_item::<T>(d, clock, sync_node, &z, id_owned.as_deref(), body, replace))
    }

    pub async fn save_item_async<T: Item>(
        &self,
        zone_id: &str,
        id: Option<&str>,
        body: serde_json::Value,
        replace: bool,
    ) -> Result<T, StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.map(str::to_string));
        self.mutate_async(move |d, clock, sync_node| apply_save_item::<T>(d, clock, sync_node, &z, id_owned.as_deref(), body, replace))
            .await
    }

    /// A new item, made only if `check` passes on the configuration as it is
    /// at the moment of the write (a quota, a cap), so that requests at the
    /// same time cannot all pass it.
    pub async fn create_item_checked_async<T, C>(&self, zone_id: &str, body: serde_json::Value, check: C) -> Result<T, StoreError>
    where
        T: Item,
        C: FnOnce(&Data) -> Result<(), StoreError> + Send + 'static,
    {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            if !d.zones.iter().any(|zone| zone.id == z) {
                return Err(StoreError::ZoneNotFound);
            }
            check(d)?;
            apply_save_item::<T>(d, clock, sync_node, &z, None, body, true)
        })
        .await
    }

    /// Change one item where it stands, as the server's own bookkeeping (not
    /// a user's edit, so no validation): `change` sees the item as it is at
    /// that moment and says whether it changed it. Nothing is written when it
    /// did not (`Err(Conflict)`), so a change that is no longer wanted does
    /// not stamp a newer version over what another node wrote.
    pub async fn update_item_async<T, F>(&self, zone_id: &str, id: &str, change: F) -> Result<T, StoreError>
    where
        T: Item,
        F: FnOnce(&mut T) -> bool + Send + 'static,
    {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate_async(move |d, clock, sync_node| {
            let idx = T::vec(d).iter().position(|i| i.meta().id == id_owned && i.meta().zone_id == z).ok_or(StoreError::NotFound)?;
            if !change(&mut T::vec_mut(d)[idx]) {
                return Err(StoreError::Conflict("unchanged".into()));
            }
            let meta = stamp_next(d, clock, sync_node, false);
            let item = &mut T::vec_mut(d)[idx];
            item.meta_mut().modified_on = now();
            item.meta_mut().sync = meta;
            Ok(item.clone())
        })
        .await
    }

    pub fn delete_item<T: Item>(&self, zone_id: &str, id: &str) -> Result<(), StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate(move |d, clock, sync_node| apply_delete_item::<T>(d, clock, sync_node, &z, &id_owned))
    }

    pub async fn delete_item_async<T: Item>(&self, zone_id: &str, id: &str) -> Result<(), StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate_async(move |d, clock, sync_node| apply_delete_item::<T>(d, clock, sync_node, &z, &id_owned))
            .await
    }

    /// Save and delete several items of one kind as one change: `plan` sees
    /// the zone's items as they are at that moment and says what to do, and
    /// either every step lands or, if one fails, none does. The Rulesets API
    /// (crate::rulesets) replaces a whole phase this way, so a bad rule in
    /// the middle of a list never leaves the phase half rewritten.
    pub async fn batch_items_async<T, F>(&self, zone_id: &str, plan: F) -> Result<(), StoreError>
    where
        T: Item,
        F: FnOnce(Vec<T>) -> Result<Vec<ItemOp>, StoreError> + Send + 'static,
    {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            if !d.zones.iter().any(|zone| zone.id == z) {
                return Err(StoreError::ZoneNotFound);
            }
            let current: Vec<T> = T::vec(d).iter().filter(|i| i.meta().zone_id == z).cloned().collect();
            for op in plan(current)? {
                match op {
                    ItemOp::Save { id, body, replace, at } => {
                        apply_save_item::<T>(d, clock, sync_node, &z, id.as_deref(), body, replace).map_err(|e| match e {
                            StoreError::Invalid(m) if !at.is_empty() => StoreError::Invalid(format!("{at}: {m}")),
                            other => other,
                        })?;
                    }
                    ItemOp::Delete(id) => apply_delete_item::<T>(d, clock, sync_node, &z, &id)?,
                }
            }
            Ok(())
        })
        .await
    }

    /// Bindings as an older version may have left them, unchecked.
    #[cfg(test)]
    pub async fn set_worker_settings_for_test(&self, name: &str, kv: BTreeMap<String, String>, d1: BTreeMap<String, String>) {
        self.change_worker_async(None, name, WorkerChange { kv_bindings: Some(kv), d1_bindings: Some(d1), ..Default::default() }).await.unwrap();
    }

    // ---- zone settings ----

    /// Set one setting. Accepts Cloudflare-style `"on"`/`"off"` for booleans.
    pub fn update_setting(&self, zone_id: &str, name: &str, value: serde_json::Value) -> Result<Zone, StoreError> {
        let (z, n) = (zone_id.to_string(), name.to_string());
        self.mutate(move |d, clock, sync_node| apply_update_setting(d, clock, sync_node, &z, &n, value))
    }

    pub async fn update_setting_async(&self, zone_id: &str, name: &str, value: serde_json::Value) -> Result<Zone, StoreError> {
        let (z, n) = (zone_id.to_string(), name.to_string());
        self.mutate_async(move |d, clock, sync_node| apply_update_setting(d, clock, sync_node, &z, &n, value))
            .await
    }

    /// Settings worked out from the zone's settings as they are at the
    /// moment of the write (a PATCH of some fields of a setting), so two
    /// such changes at once do not undo each other. No changes, no write.
    pub async fn update_settings_with_async<F>(&self, zone_id: &str, make: F) -> Result<Zone, StoreError>
    where
        F: FnOnce(&Settings) -> Result<Vec<(String, serde_json::Value)>, StoreError> + Send + 'static,
    {
        let z = zone_id.to_string();
        let unchanged = Arc::new(Mutex::new(None));
        let found = unchanged.clone();
        let out = self
            .mutate_async(move |d, clock, sync_node| {
                let zone = d.zones.iter().find(|zone| zone.id == z).ok_or(StoreError::ZoneNotFound)?;
                let changes = make(&zone.settings)?;
                if changes.is_empty() {
                    *found.lock().unwrap() = Some(zone.clone());
                    return Err(StoreError::Conflict(String::new()));
                }
                apply_update_settings(d, clock, sync_node, &z, changes)
            })
            .await;
        let unchanged = unchanged.lock().unwrap().take();
        match (out, unchanged) {
            (Err(_), Some(zone)) => Ok(zone),
            (out, _) => out,
        }
    }

    /// Several settings in one write: all of them, or (one value wrong or
    /// unknown) none. For endpoints that set related settings together,
    /// such as crate::edge::aibots's bot management.
    #[allow(dead_code)]
    pub async fn update_settings_async(&self, zone_id: &str, changes: Vec<(String, serde_json::Value)>) -> Result<Zone, StoreError> {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_update_settings(d, clock, sync_node, &z, changes)).await
    }

    // ---- worker scripts ----

    pub fn list_workers(&self) -> Vec<WorkerScript> {
        self.data.lock().unwrap().workers.clone()
    }

    pub fn get_worker(&self, name: &str) -> Result<WorkerScript, StoreError> {
        self.list_workers().into_iter().find(|w| w.name == name).ok_or(StoreError::NotFound)
    }

    /// Create or update a script; `None` leaves that part unchanged.
    pub fn put_worker(&self, name: &str, script: Option<String>, vars: Option<BTreeMap<String, String>>) -> Result<WorkerScript, StoreError> {
        let name_owned = name.to_string();
        self.mutate(move |d, clock, sync_node| apply_put_worker(d, clock, sync_node, None, &name_owned, WorkerChange { script, vars, ..Default::default() }))
    }

    pub async fn put_worker_async(&self, name: &str, script: Option<String>, vars: Option<BTreeMap<String, String>>) -> Result<WorkerScript, StoreError> {
        self.change_worker_async(None, name, WorkerChange { script, vars, ..Default::default() }).await
    }

    pub async fn patch_worker_bindings_async(
        &self,
        name: &str,
        vars: Option<BTreeMap<String, String>>,
        kv_bindings: Option<BTreeMap<String, String>>,
        d1_bindings: Option<BTreeMap<String, String>>,
        hyperdrive_bindings: Option<BTreeMap<String, String>>,
        analytics_engine_bindings: Option<BTreeMap<String, String>>,
        crons: Option<Vec<String>>,
    ) -> Result<WorkerScript, StoreError> {
        self.change_worker_async(None, name, WorkerChange { script: None, vars, kv_bindings, d1_bindings, hyperdrive_bindings, analytics_engine_bindings, crons, ..Default::default() }).await
    }

    /// Create or change a script as `actor` (see `apply_put_worker`: `None`
    /// for an administrator, `Some(user id)` for a user).
    pub async fn change_worker_async(&self, actor: Option<String>, name: &str, change: WorkerChange) -> Result<WorkerScript, StoreError> {
        let name_owned = name.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_put_worker(d, clock, sync_node, actor.as_deref(), &name_owned, change)).await
    }

    pub fn delete_worker(&self, name: &str) -> Result<(), StoreError> {
        let name_owned = name.to_string();
        self.mutate(move |d, clock, sync_node| apply_delete_worker(d, clock, sync_node, None, &name_owned))
    }

    pub async fn delete_worker_async(&self, name: &str) -> Result<(), StoreError> {
        self.delete_worker_as_async(None, name).await
    }

    /// Delete a script as `actor`: a user's own only.
    pub async fn delete_worker_as_async(&self, actor: Option<String>, name: &str) -> Result<(), StoreError> {
        let name_owned = name.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_worker(d, clock, sync_node, actor.as_deref(), &name_owned)).await
    }

    // ---- zones ----

    pub fn list_zones(&self) -> Vec<Zone> {
        self.data.lock().unwrap().zones.clone()
    }

    pub fn get_zone(&self, id: &str) -> Result<Zone, StoreError> {
        let data = self.data.lock().unwrap();
        data.zones.iter().find(|z| z.id == id).cloned().ok_or(StoreError::ZoneNotFound)
    }

    #[cfg(test)]
    pub fn create_zone(&self, name: &str) -> Result<Zone, StoreError> {
        self.create_zone_as(name, "full")
    }

    pub fn create_zone_as(&self, name: &str, kind: &str) -> Result<Zone, StoreError> {
        let (name_owned, kind_owned, ns) = (name.to_string(), kind.to_string(), self.default_ns.clone());
        self.mutate(move |d, clock, sync_node| apply_create_zone(d, clock, sync_node, &name_owned, &kind_owned, ns))
    }

    pub async fn create_zone_as_async(&self, name: &str, kind: &str) -> Result<Zone, StoreError> {
        self.create_zone_owned_async(name, kind, None, false).await
    }

    /// A zone that belongs to `owner` (crate::tenancy). `guarded`: made by
    /// somebody who is not an administrator, so it may not overlap a zone
    /// of anybody else (checked inside the write).
    pub async fn create_zone_owned_async(&self, name: &str, kind: &str, owner: Option<String>, guarded: bool) -> Result<Zone, StoreError> {
        let (name_owned, kind_owned, ns) = (name.to_string(), kind.to_string(), self.default_ns.clone());
        self.mutate_async(move |d, clock, sync_node| create_owned(d, clock, sync_node, &name_owned, &kind_owned, ns, owner, guarded))
            .await
    }

    #[cfg(test)]
    pub fn create_zone_owned(&self, name: &str, kind: &str, owner: Option<String>, guarded: bool) -> Result<Zone, StoreError> {
        let (name_owned, kind_owned, ns) = (name.to_string(), kind.to_string(), self.default_ns.clone());
        self.mutate(move |d, clock, sync_node| create_owned(d, clock, sync_node, &name_owned, &kind_owned, ns, owner, guarded))
    }

    /// Give a zone to another user, or (none) to the administrators only;
    /// `restricted`: that user is no administrator (see `Zone::restricted_origins`).
    pub async fn set_zone_owner_async(&self, id: &str, owner: Option<String>, restricted: bool) -> Result<Zone, StoreError> {
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            (z.owner, z.restricted_origins, z.modified_on, z.sync) = (owner.clone(), owner.is_some() && restricted, now(), sync);
            Ok(z.clone())
        })
        .await
    }

    /// Bring every zone's `restricted_origins` in line with who its owner
    /// is: `admins` are the ids of the users who are administrators. A zone
    /// of nobody (the administrators') is not restricted; one of a user who
    /// is not in `admins`, or no longer exists, is. The number of zones changed.
    pub async fn restrict_origins_async(&self, admins: std::collections::HashSet<String>) -> Result<usize, StoreError> {
        let want = move |z: &Zone| z.owner.as_ref().is_some_and(|o| !admins.contains(o));
        if self.data.lock().unwrap().zones.iter().all(|z| z.restricted_origins == want(z)) {
            return Ok(0);
        }
        self.mutate_async(move |d, clock, sync_node| {
            let ids: Vec<String> = d.zones.iter().filter(|z| z.restricted_origins != want(z)).map(|z| z.id.clone()).collect();
            for id in &ids {
                let sync = stamp_next(d, clock, sync_node, false);
                if let Some(z) = d.zones.iter_mut().find(|z| &z.id == id) {
                    (z.restricted_origins, z.modified_on, z.sync) = (!z.restricted_origins, now(), sync);
                }
            }
            Ok(ids.len())
        })
        .await
    }

    pub fn get_dnssec(&self, zone_id: &str) -> Result<serde_json::Value, StoreError> {
        let d = self.data.lock().unwrap();
        let z = d.zones.iter().find(|z| z.id == zone_id).ok_or(StoreError::NotFound)?;
        Ok(match &z.dnssec {
            Some(cfg) => cfg.api_view(),
            None => serde_json::json!({ "status": "disabled" }),
        })
    }

    #[allow(dead_code)]
    pub fn set_dnssec(&self, zone_id: &str, enable: bool) -> Result<serde_json::Value, StoreError> {
        let z = zone_id.to_string();
        self.mutate(move |d, clock, sync_node| apply_set_dnssec(d, clock, sync_node, &z, enable))
    }

    pub async fn set_dnssec_async(&self, zone_id: &str, enable: bool) -> Result<serde_json::Value, StoreError> {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_set_dnssec(d, clock, sync_node, &z, enable))
            .await
    }

    /// Set or remove a zone's DKIM key (crate::dkim::patch). `update` gets
    /// the zone as it is inside the write, so that a key it keeps from
    /// before is the one stored at that moment, not one read earlier.
    pub async fn set_email_dkim_async<F>(&self, zone_id: &str, update: F) -> Result<Zone, StoreError>
    where
        F: FnOnce(&Zone) -> Result<Option<crate::dkim::DkimKey>, StoreError> + Send + 'static,
    {
        let zone_id = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
            let key = update(&d.zones[pos])?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            (z.email_dkim, z.modified_on, z.sync) = (key, now(), sync);
            Ok(z.clone())
        })
        .await
    }

    /// Make or remove a zone's origin CA (crate::origin_ca). As with the DKIM
    /// key, `update` sees the zone inside the write, so two requests at once
    /// cannot both find it without a CA.
    pub async fn set_origin_ca_async<F>(&self, zone_id: &str, update: F) -> Result<Zone, StoreError>
    where
        F: FnOnce(&Zone) -> Result<Option<crate::origin_ca::OriginCa>, StoreError> + Send + 'static,
    {
        let zone_id = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
            let ca = update(&d.zones[pos])?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            (z.origin_ca, z.modified_on, z.sync) = (ca, now(), sync);
            Ok(z.clone())
        })
        .await
    }

    /// Change a zone's signed-URL keys and paths (crate::edge::signedurl).
    /// As with the DKIM key, `update` sees the zone inside the write, so two
    /// requests at once cannot both find room for one more key.
    pub async fn set_signed_urls_async<F>(&self, zone_id: &str, update: F) -> Result<Zone, StoreError>
    where
        F: FnOnce(&Zone) -> Result<Option<crate::edge::signedurl::SignedUrls>, StoreError> + Send + 'static,
    {
        let zone_id = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
            let signed = update(&d.zones[pos])?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            (z.signed_urls, z.modified_on, z.sync) = (signed, now(), sync);
            Ok(z.clone())
        })
        .await
    }

    #[allow(dead_code)]
    pub fn set_zone_kind(&self, id: &str, kind: &str) -> Result<Zone, StoreError> {
        let (id_owned, kind_owned) = (id.to_string(), kind.to_string());
        self.mutate(move |d, clock, sync_node| apply_set_zone_kind(d, clock, sync_node, &id_owned, &kind_owned))
    }

    pub async fn set_zone_kind_async(&self, id: &str, kind: &str) -> Result<Zone, StoreError> {
        let (id_owned, kind_owned) = (id.to_string(), kind.to_string());
        self.mutate_async(move |d, clock, sync_node| apply_set_zone_kind(d, clock, sync_node, &id_owned, &kind_owned))
            .await
    }

    #[allow(dead_code)]
    pub fn set_zone_paused(&self, id: &str, paused: bool) -> Result<Zone, StoreError> {
        let id_owned = id.to_string();
        self.mutate(move |d, clock, sync_node| apply_set_zone_paused(d, clock, sync_node, &id_owned, paused))
    }

    pub async fn set_zone_paused_async(&self, id: &str, paused: bool) -> Result<Zone, StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_set_zone_paused(d, clock, sync_node, &id_owned, paused))
            .await
    }

    /// Act on what the parent of a zone's domain says (crate::zonecheck::judge);
    /// `names` are the fleet's name servers it was asked about. Nothing is
    /// written when nothing changes. True: the zone's status changed.
    pub async fn zone_seen_async(&self, id: &str, names: Vec<String>, seen: crate::zonecheck::parent::Seen, at: i64) -> Result<bool, StoreError> {
        {
            let d = self.data.lock().unwrap();
            let z = d.zones.iter().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
            if crate::zonecheck::judge(&d, z, &names, &seen, at).is_none() {
                return Ok(false);
            }
        }
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_zone_seen(d, clock, sync_node, &id, &names, &seen, at)).await
    }

    /// Serve a zone without its domain having been seen handed over: an
    /// administrator says it is all right.
    pub async fn skip_zone_check_async(&self, id: &str) -> Result<Zone, StoreError> {
        let id = id.to_string();
        self.mutate_async(move |d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            let waited = z.waiting();
            crate::zonecheck::skip(z, crate::acme::unix_now());
            (z.modified_on, z.sync) = (now(), sync);
            let zone = z.clone();
            // (not for a domain that leads elsewhere, or that only this network knows: no CA would find it)
            if waited && zone.kind == "full" && zone.activation.as_ref().is_some_and(|a| !a.ours.is_empty() || !a.above.is_empty()) {
                order_first_certificate(d, clock, sync_node, &id)?;
            }
            Ok(zone)
        })
        .await
    }

    /// For tests: the zone has waited (or been there) for `secs` longer.
    #[cfg(test)]
    pub fn age_zone(&self, id: &str, secs: i64) {
        self.mutate(|d, clock, sync_node| {
            let pos = d.zones.iter().position(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
            let sync = stamp_next(d, clock, sync_node, false);
            let z = &mut d.zones[pos];
            let earlier = rfc3339(crate::acme::unix_now() - secs);
            if let Some(a) = &mut z.activation {
                a.since = earlier.clone();
            }
            (z.created_on, z.sync) = (earlier, sync);
            Ok(())
        })
        .unwrap();
    }

    pub fn delete_zone(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate(move |d, clock, sync_node| apply_delete_zone(d, clock, sync_node, &id_owned))
    }

    pub async fn delete_zone_async(&self, id: &str) -> Result<(), StoreError> {
        let id_owned = id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_delete_zone(d, clock, sync_node, &id_owned))
            .await
    }

    // ---- records ----

    pub fn list_records(&self, zone_id: &str) -> Result<(Zone, Vec<Record>), StoreError> {
        let data = self.data.lock().unwrap();
        let zone = data.zones.iter().find(|z| z.id == zone_id).cloned().ok_or(StoreError::ZoneNotFound)?;
        Ok((zone, data.records.iter().filter(|r| r.zone_id == zone_id).cloned().collect()))
    }

    /// One record and its zone: found under the lock, and only they are copied.
    pub fn get_record(&self, zone_id: &str, id: &str) -> Result<(Zone, Record), StoreError> {
        let data = self.data.lock().unwrap();
        let zone = data.zones.iter().find(|z| z.id == zone_id).cloned().ok_or(StoreError::ZoneNotFound)?;
        let rec = data.records.iter().find(|r| r.zone_id == zone_id && r.id == id).cloned().ok_or(StoreError::RecordNotFound)?;
        Ok((zone, rec))
    }

    pub fn create_record(&self, zone_id: &str, input: RecordInput) -> Result<(Zone, Record), StoreError> {
        let z = zone_id.to_string();
        self.mutate(move |d, clock, sync_node| apply_create_record(d, clock, sync_node, &z, input))
    }

    pub async fn create_record_async(&self, zone_id: &str, input: RecordInput) -> Result<(Zone, Record), StoreError> {
        let z = zone_id.to_string();
        self.mutate_async(move |d, clock, sync_node| apply_create_record(d, clock, sync_node, &z, input))
            .await
    }

    pub fn update_record(&self, zone_id: &str, id: &str, input: RecordInput) -> Result<(Zone, Record), StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate(move |d, clock, sync_node| apply_update_record(d, clock, sync_node, &z, &id_owned, input))
    }

    pub fn delete_record(&self, zone_id: &str, id: &str) -> Result<(), StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate(move |d, clock, sync_node| apply_delete_record(d, clock, sync_node, &z, &id_owned))
    }

    pub async fn delete_record_async(&self, zone_id: &str, id: &str) -> Result<(), StoreError> {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate_async(move |d, clock, sync_node| apply_delete_record(d, clock, sync_node, &z, &id_owned))
            .await
    }

    /// Change a record from what it is at the moment of the write: `make`
    /// sees the record as it stands under the write lock, so two changes
    /// of different fields (two PATCHes) do not undo each other.
    pub async fn update_record_with_async<F>(&self, zone_id: &str, id: &str, make: F) -> Result<(Zone, Record), StoreError>
    where
        F: FnOnce(&Record) -> Result<RecordInput, StoreError> + Send + 'static,
    {
        let (z, id_owned) = (zone_id.to_string(), id.to_string());
        self.mutate_async(move |d, clock, sync_node| {
            let existing = d.records.iter().find(|r| r.zone_id == z && r.id == id_owned).ok_or(StoreError::RecordNotFound)?;
            let input = make(existing)?;
            apply_update_record(d, clock, sync_node, &z, &id_owned, input)
        })
        .await
    }

    /// Several record changes of one zone as one write, in the order given:
    /// all of them, or (one fails) none, as Cloudflare's batch does. The
    /// records as each change left them (a deleted one as it was); on a
    /// failure, the place of the change that failed and why.
    pub async fn batch_records_async(&self, zone_id: &str, changes: Vec<RecordChange>) -> Result<Vec<(Zone, Record)>, (Option<usize>, StoreError)> {
        let z = zone_id.to_string();
        let failed_at = Arc::new(std::sync::atomic::AtomicUsize::new(usize::MAX));
        let at = failed_at.clone();
        self.mutate_async(move |d, clock, sync_node| {
            let mut done = Vec::with_capacity(changes.len());
            for (i, change) in changes.into_iter().enumerate() {
                let one = match change {
                    RecordChange::Delete(id) => d
                        .records
                        .iter()
                        .find(|r| r.zone_id == z && r.id == id)
                        .cloned()
                        .ok_or(StoreError::RecordNotFound)
                        .and_then(|rec| {
                            apply_delete_record(d, clock, sync_node, &z, &id)?;
                            let zone = d.zones.iter().find(|zone| zone.id == z).cloned().ok_or(StoreError::ZoneNotFound)?;
                            Ok((zone, rec))
                        }),
                    RecordChange::Update(id, make) => d
                        .records
                        .iter()
                        .find(|r| r.zone_id == z && r.id == id)
                        .ok_or(StoreError::RecordNotFound)
                        .and_then(|existing| make(existing))
                        .and_then(|input| apply_update_record(d, clock, sync_node, &z, &id, input)),
                    RecordChange::Create(input) => apply_create_record(d, clock, sync_node, &z, input),
                };
                match one {
                    Ok(v) => done.push(v),
                    Err(e) => {
                        at.store(i, Ordering::Relaxed);
                        return Err(e);
                    }
                }
            }
            Ok(done)
        })
        .await
        .map_err(|e| {
            let i = failed_at.load(Ordering::Relaxed);
            ((i != usize::MAX).then_some(i), e)
        })
    }

    /// New records as one write: those that can be made are, and each one
    /// that cannot says why (by its place in `inputs`). Nothing is written
    /// when none can be made.
    pub async fn create_records_async(&self, zone_id: &str, inputs: Vec<RecordInput>) -> Result<(usize, Vec<(usize, StoreError)>), StoreError> {
        if inputs.is_empty() {
            self.get_zone(zone_id)?;
            return Ok((0, Vec::new()));
        }
        let z = zone_id.to_string();
        let refused = Arc::new(Mutex::new(Vec::new()));
        let kept = refused.clone();
        let out = self
            .mutate_async(move |d, clock, sync_node| {
                if !d.zones.iter().any(|zone| zone.id == z) {
                    return Err(StoreError::ZoneNotFound);
                }
                let (mut added, mut errors) = (0, Vec::new());
                for (i, input) in inputs.into_iter().enumerate() {
                    // a record that is refused is refused before anything is changed
                    match apply_create_record(d, clock, sync_node, &z, input) {
                        Ok(_) => added += 1,
                        Err(e) => errors.push((i, e)),
                    }
                }
                if added == 0 {
                    // nothing to write: the errors go back the other way
                    *kept.lock().unwrap() = errors;
                    return Err(StoreError::Conflict(String::new()));
                }
                Ok((added, errors))
            })
            .await;
        match out {
            Ok(v) => Ok(v),
            Err(e) => {
                let errors = std::mem::take(&mut *refused.lock().unwrap());
                if errors.is_empty() {
                    Err(e)
                } else {
                    Ok((0, errors))
                }
            }
        }
    }

    // ---- Worker custom domains (crate::workers::domains) ----

    /// Look at the configuration as it is, under the lock, without changing
    /// it: for answers worked out from several collections at once (a
    /// custom domain's zone name and certificate, wrangler's dry run).
    pub fn with_data<T>(&self, f: impl FnOnce(&Data) -> T) -> T {
        f(&self.data.lock().unwrap())
    }

    /// Bind and remove Worker custom domains as one change: `plan` sees the
    /// configuration as it is at that moment and says what to do, and either
    /// every step lands (with the records they make and delete) or, if one
    /// fails, none does. The custom domains bound, in the order of the steps.
    pub async fn worker_domains_async<F>(&self, plan: F) -> Result<Vec<crate::workers::domains::WorkerDomain>, StoreError>
    where
        F: FnOnce(&Data) -> Result<Vec<crate::workers::domains::DomainOp>, StoreError> + Send + 'static,
    {
        use crate::workers::domains::DomainOp;
        self.mutate_async(move |d, clock, sync_node| {
            let mut bound = Vec::new();
            for op in plan(d)? {
                match op {
                    DomainOp::Bind(b) => bound.push(apply_bind_worker_domain(d, clock, sync_node, &b)?),
                    DomainOp::Unbind(id) => {
                        // the built-in auth service's host goes only through its own endpoints
                        crate::workers::auth_service::check_unbind(d, &id)?;
                        apply_unbind_worker_domain(d, clock, sync_node, &id)?
                    }
                }
            }
            Ok(bound)
        })
        .await
    }

    /// The built-in OAuth provider's settings (crate::workers::auth_service), if
    /// it was ever set up.
    pub fn auth_service(&self) -> Option<crate::workers::auth_service::AuthService> {
        crate::workers::auth_service::current(&self.data.lock().unwrap())
    }

    /// The account's settings of the vulnerability patches (the defaults
    /// until somebody changes them).
    pub fn vuln_config(&self) -> crate::vulnpatch::VulnConfig {
        self.data.lock().unwrap().vuln_configs.iter().find(|c| c.id == crate::vulnpatch::CONFIG_ID).cloned().unwrap_or_default()
    }

    /// The vulnerability patches' rule set (empty before the first fetch).
    pub fn vuln_rule_set(&self) -> crate::vulnpatch::VulnRuleSet {
        self.data.lock().unwrap().vuln_rule_sets.iter().find(|v| v.id == crate::vulnpatch::SET_ID).cloned().unwrap_or_default()
    }

    /// Change the settings of the vulnerability patches: `f` gets them as
    /// they are and either returns them changed (checked again here) or
    /// refuses; the result is stored with a fresh replication stamp.
    pub async fn update_vuln_config_async<T, F>(&self, f: F) -> Result<(crate::vulnpatch::VulnConfig, T), StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut crate::vulnpatch::VulnConfig) -> Result<T, StoreError> + Send + 'static,
    {
        self.mutate_async(move |d, clock, node| {
            let mut cfg = d.vuln_configs.iter().find(|c| c.id == crate::vulnpatch::CONFIG_ID).cloned().unwrap_or_default();
            let out = f(&mut cfg)?;
            cfg.validate()?;
            cfg.id = crate::vulnpatch::CONFIG_ID.into();
            cfg.modified_on = now();
            d.local_rev = d.local_rev.saturating_add(1);
            cfg.sync = clock.stamp(node, false, d.local_rev);
            d.tombstones.vuln_configs.remove(crate::vulnpatch::CONFIG_ID);
            d.vuln_configs.retain(|c| c.id != crate::vulnpatch::CONFIG_ID);
            d.vuln_configs.push(cfg.clone());
            Ok((cfg, out))
        })
        .await
    }

    /// Store the rule set a fetch made (see crate::vulnpatch::feed).
    pub async fn put_vuln_rule_set_async(&self, mut set: crate::vulnpatch::VulnRuleSet) -> Result<(), StoreError> {
        self.mutate_async(move |d, clock, node| {
            set.id = crate::vulnpatch::SET_ID.into();
            d.local_rev = d.local_rev.saturating_add(1);
            set.sync = clock.stamp(node, false, d.local_rev);
            d.tombstones.vuln_rule_sets.remove(crate::vulnpatch::SET_ID);
            d.vuln_rule_sets.retain(|v| v.id != crate::vulnpatch::SET_ID);
            d.vuln_rule_sets.push(set);
            Ok(())
        })
        .await
    }

    /// Change the built-in OAuth provider's settings, its custom domain and
    /// what goes with it (crate::workers::auth_service, which holds every
    /// rule about them) as one write: either all of `f`'s changes land or,
    /// if it fails, none does.
    pub async fn auth_service_async<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Data, &HlcClock, &str) -> Result<T, StoreError> + Send + 'static,
    {
        self.mutate_async(f).await
    }

    /// Change workflow definitions, instances or Worker workflow bindings
    /// (crate::workers::workflows, which holds every rule about them) as one
    /// write: `f` sees the configuration as it is and either all its changes
    /// land or, if it fails, none does.
    pub async fn workflows_async<T, F>(&self, f: F) -> Result<T, StoreError>
    where
        T: Send + 'static,
        F: FnOnce(&mut Data, &HlcClock, &str) -> Result<T, StoreError> + Send + 'static,
    {
        self.mutate_async(f).await
    }

    /// Remove a record behind every check's back, as a node that knows
    /// nothing of custom domains could.
    #[cfg(test)]
    pub fn drop_record_for_tests(&self, zone_id: &str, id: &str) {
        let (z, id) = (zone_id.to_string(), id.to_string());
        self.mutate(move |d, _, _| {
            d.records.retain(|r| !(r.zone_id == z && r.id == id));
            Ok(())
        })
        .unwrap();
    }
}

/// Bind one host name to a Worker (crate::workers::domains::plan_bind says
/// what that takes): the records in the way go, the custom domain's own
/// record is made unless it is there already, and the custom domain is
/// saved (re-pointed, keeping its id, if the host name had one).
pub(crate) fn apply_bind_worker_domain(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    b: &crate::workers::domains::Bind,
) -> Result<crate::workers::domains::WorkerDomain, StoreError> {
    use crate::workers::domains::{self, WorkerDomain};
    let plan = domains::plan_bind(d, b)?;
    for id in &plan.delete {
        apply_delete_record(d, clock, sync_node, &plan.zone_id, id)?;
    }
    // a custom domain whose record went missing is set aside while its new
    // record is made, which it would otherwise stand in the way of
    let existing = plan.existing.as_ref().and_then(|id| d.worker_domains.iter().position(|w| &w.meta.id == id)).map(|i| d.worker_domains.remove(i));
    let record_id = match &plan.record {
        Some(id) => id.clone(),
        None => apply_create_record(d, clock, sync_node, &plan.zone_id, domains::record_input(&b.hostname))?.1.id,
    };
    let id = existing.as_ref().map(|e| e.meta.id.clone());
    let previous = existing.as_ref().map(|e| e.cert_pack_id.clone()).unwrap_or_default();
    if let Some(e) = existing {
        d.worker_domains.push(e);
    }
    // a certificate for the name when nothing covers it, ordered in this same change
    let cert_pack_id = match domains::auto_pack(d, &plan.zone_id, &b.hostname, &previous) {
        domains::AutoPack::Keep(pack) => pack,
        domains::AutoPack::Order => apply_save_item::<CertificatePack>(d, clock, sync_node, &plan.zone_id, None, domains::pack_order(&b.hostname), true)?.meta.id,
        domains::AutoPack::Nothing => String::new(),
    };
    let body = serde_json::json!({
        "hostname": b.hostname,
        "service": b.service,
        "environment": domains::ENVIRONMENT,
        "record_id": record_id,
        "cert_pack_id": cert_pack_id,
    });
    apply_save_item::<WorkerDomain>(d, clock, sync_node, &plan.zone_id, id.as_deref(), body, true)
}

/// Remove a custom domain, then its record and the certificate pack binding
/// ordered for it (each if it is still there; never a pack it did not order).
pub(crate) fn apply_unbind_worker_domain(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    use crate::workers::domains::WorkerDomain;
    let w = d.worker_domains.iter().find(|w| w.meta.id == id).cloned().ok_or(StoreError::NotFound)?;
    apply_delete_item::<WorkerDomain>(d, clock, sync_node, &w.meta.zone_id, id)?;
    if d.records.iter().any(|r| r.id == w.record_id && r.zone_id == w.meta.zone_id) {
        apply_delete_record(d, clock, sync_node, &w.meta.zone_id, &w.record_id)?;
    }
    if !w.cert_pack_id.is_empty() && d.certificate_packs.iter().any(|p| p.meta.id == w.cert_pack_id && p.meta.zone_id == w.meta.zone_id) {
        apply_delete_item::<CertificatePack>(d, clock, sync_node, &w.meta.zone_id, &w.cert_pack_id)?;
    }
    Ok(())
}

impl SyncProvider for Store {
    fn domain(&self) -> &'static str {
        "config"
    }

    fn current_rev(&self) -> u64 {
        self.data.lock().unwrap().local_rev
    }

    fn epoch(&self) -> String {
        self.data.lock().unwrap().epoch.clone()
    }

    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        let d = {
            let d = self.data.lock().unwrap();
            // a few changed items are copied under the lock; a full export
            // works from a copy, so writers do not wait on it
            if !(since_rev == 0 || peer_epoch != Some(d.epoch.as_str()) || since_rev < d.gc_floor_rev) {
                return export_since_data(&d, since_rev, peer_epoch);
            }
            d.clone()
        };
        export_since_data(&d, since_rev, peer_epoch)
    }

    fn merge_delta(&self, delta: &DomainDelta, clock: &HlcClock) -> Result<bool, String> {
        let _sync = self.sync_lock.lock().unwrap();
        let mut candidate = self.data.lock().unwrap().clone();
        let node = self.sync_node_id();
        let accel = self.read_only.load(Ordering::Relaxed);
        let changed = merge_delta_data(&mut candidate, delta, clock, &node, accel)?;
        if !changed {
            return Ok(false);
        }
        gc_tombstones(&mut candidate, unix_ms(), DURABLE_TOMBSTONE_TTL_MS, EPHEMERAL_TOMBSTONE_TTL_MS);
        let (snap, ver) = settle(self.path.as_deref(), &candidate).map_err(|e| format!("{e:?}"))?;
        *self.data.lock().unwrap() = candidate;
        *self.snap.write().unwrap() = Arc::new(snap);
        *self.version.write().unwrap() = ver;
        self.changed.send_replace(());
        Ok(true)
    }
}

fn apply_save_node(d: &mut Data, clock: &HlcClock, sync_node: &str, id: Option<&str>, body: serde_json::Value) -> Result<EdgeNode, StoreError> {
    let mut node: EdgeNode = merge_global(&d.nodes, id, body, |n| &n.id, |n| &n.created_on)?;
    (node.id, node.created_on, node.modified_on) = stamp(&d.nodes, id, |n| &n.id, |n| &n.created_on);
    node.validate(&d.nodes)?;
    // when the provider's figure was set: stamped here only when it changes
    // (a form that sends it back unchanged must not move the count back to it)
    let before = id.and_then(|id| d.nodes.iter().find(|n| n.id == id));
    // a node a name server resolves to keeps its name and an address the name server goes by
    if let Some(b) = before {
        let named = d.deployment.as_ref().and_then(|dep| dep.name_servers.as_ref()).into_iter().flatten().filter(|n| n.node == b.name);
        for ns in named {
            if node.name != b.name {
                return invalid(format!("node '{}' answers for the name server '{}': name another node for it in the system settings first", b.name, ns.host));
            }
            if crate::deployment::addrs_of(std::slice::from_ref(&node), &node.name, &ns.family).is_none() {
                return invalid(format!("node '{}' answers for the name server '{}' and needs an address for it ({})", b.name, ns.host, ns.family));
            }
        }
    }
    match (before, node.traffic_used_gb) {
        (_, None) => node.traffic_used_set_at.clear(),
        (Some(b), Some(gb)) if b.traffic_used_gb == Some(gb) => node.traffic_used_set_at = b.traffic_used_set_at.clone(),
        _ => node.traffic_used_set_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
    }
    node.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.nodes.remove(&node.id);
    upsert(&mut d.nodes, node.clone(), |n| &n.id);
    Ok(node)
}

fn apply_delete_node(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let Some(node) = d.nodes.iter().find(|n| n.id == id) else { return Err(StoreError::NotFound) };
    if d.steering.iter().any(|r| r.nodes.contains(&node.name)) {
        return Err(StoreError::Conflict("node is still used by a steering rule".into()));
    }
    if let Some(host) = crate::deployment::serves(d, &node.name).first() {
        return Err(StoreError::Conflict(format!("node '{}' answers for the name server '{host}': name another node for it in the system settings first", node.name)));
    }
    let name = node.name.clone();
    d.limited_nodes.remove(&name);
    d.limited_offload.remove(&name);
    d.gfw_status.remove(&name);
    if d.node_telemetry.remove(&name).is_some() {
        let t = stamp_next(d, clock, sync_node, true);
        d.tombstones.node_telemetry.insert(name, t);
    }
    d.nodes.retain(|n| n.id != id);
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.nodes.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_set_gfw_status(d: &mut Data, clock: &HlcClock, sync_node: &str, gfw: BTreeMap<String, crate::gfw::GfwStatus>) {
    d.gfw_status = gfw.clone();
    let mut names: HashSet<String> = d.node_telemetry.keys().cloned().collect();
    names.extend(gfw.keys().cloned());
    for name in names {
        let next_gfw = gfw.get(&name).cloned();
        let needs = d.node_telemetry.get(&name).is_none_or(|e| e.gfw != next_gfw);
        if needs {
            let meta = stamp_next(d, clock, sync_node, false);
            let entry = d.node_telemetry.entry(name.clone()).or_insert_with(|| NodeTelemetry {
                node: name,
                ..Default::default()
            });
            entry.gfw = next_gfw;
            entry.sync = meta;
        }
    }
}

fn apply_set_limited_state(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    limited: BTreeMap<String, crate::limits::State>,
    offload: BTreeMap<String, u8>,
) {
    d.limited_nodes = limited.clone();
    d.limited_offload = offload.clone();
    let mut names: HashSet<String> = d.node_telemetry.keys().cloned().collect();
    names.extend(limited.keys().cloned());
    names.extend(offload.keys().cloned());
    for name in names {
        let next_state = limited.get(&name).copied().unwrap_or(crate::limits::State::Ok);
        let next_off = offload.get(&name).copied().unwrap_or(0);
        let needs = d
            .node_telemetry
            .get(&name)
            .is_none_or(|e| e.limit_state != next_state || e.offload_pct != next_off);
        if needs {
            let meta = stamp_next(d, clock, sync_node, false);
            let entry = d.node_telemetry.entry(name.clone()).or_insert_with(|| NodeTelemetry {
                node: name,
                ..Default::default()
            });
            entry.limit_state = next_state;
            entry.offload_pct = next_off;
            entry.sync = meta;
        }
    }
}

fn apply_save_steering(d: &mut Data, clock: &HlcClock, sync_node: &str, id: Option<&str>, body: serde_json::Value) -> Result<SteerRule, StoreError> {
    let mut rule: SteerRule = merge_global(&d.steering, id, body, |r| &r.id, |r| &r.created_on)?;
    (rule.id, rule.created_on, rule.modified_on) = stamp(&d.steering, id, |r| &r.id, |r| &r.created_on);
    rule.validate(&d.nodes)?;
    rule.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.steering.remove(&rule.id);
    upsert(&mut d.steering, rule.clone(), |r| &r.id);
    Ok(rule)
}

fn apply_delete_steering(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let before = d.steering.len();
    d.steering.retain(|r| r.id != id);
    if d.steering.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.steering.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_save_alert_channel(d: &mut Data, clock: &HlcClock, sync_node: &str, id: Option<&str>, body: serde_json::Value) -> Result<crate::alerts::AlertChannel, StoreError> {
    if id.is_none() && d.alert_channels.len() >= crate::alerts::MAX_CHANNELS {
        return invalid(format!("at most {} alert channels", crate::alerts::MAX_CHANNELS));
    }
    let old = id.and_then(|id| d.alert_channels.iter().find(|c| c.id == id)).cloned();
    let mut channel: crate::alerts::AlertChannel = merge_global(&d.alert_channels, id, body, |c| &c.id, |c| &c.created_on)?;
    (channel.id, channel.created_on, channel.modified_on) = stamp(&d.alert_channels, id, |c| &c.id, |c| &c.created_on);
    channel.validate(old.as_ref())?;
    channel.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.alert_channels.remove(&channel.id);
    upsert(&mut d.alert_channels, channel.clone(), |c| &c.id);
    Ok(channel)
}

fn apply_delete_alert_channel(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let before = d.alert_channels.len();
    d.alert_channels.retain(|c| c.id != id);
    if d.alert_channels.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.alert_channels.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_save_challenge_widget(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    id: Option<&str>,
    body: serde_json::Value,
    secret_sha256: Option<String>,
) -> Result<crate::edge::widget::ChallengeWidget, StoreError> {
    let old = match id {
        Some(id) => Some(d.challenge_widgets.iter().find(|w| w.id == id).cloned().ok_or(StoreError::NotFound)?),
        None => None,
    };
    let mut widget = crate::edge::widget::ChallengeWidget::build(old.as_ref(), body, secret_sha256, d.challenge_widgets.len())?;
    (widget.id, widget.created_on, widget.modified_on) = stamp(&d.challenge_widgets, id, |w| &w.id, |w| &w.created_on);
    widget.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.challenge_widgets.remove(&widget.id);
    upsert(&mut d.challenge_widgets, widget.clone(), |w| &w.id);
    Ok(widget)
}

fn apply_delete_challenge_widget(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let before = d.challenge_widgets.len();
    d.challenge_widgets.retain(|w| w.id != id);
    if d.challenge_widgets.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.challenge_widgets.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_save_hyperdrive_config(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    id: Option<&str>,
    body: serde_json::Value,
    replace: bool,
    allow_private: bool,
) -> Result<crate::workers::hyperdrive::HyperdriveConfig, StoreError> {
    let old = match id {
        Some(id) => Some(d.hyperdrive_configs.iter().find(|c| c.id == id).cloned().ok_or(StoreError::NotFound)?),
        None => None,
    };
    let mut config = crate::workers::hyperdrive::HyperdriveConfig::build(old.as_ref(), body, replace, d.hyperdrive_configs.len(), allow_private)?;
    if d.hyperdrive_configs.iter().any(|c| c.name == config.name && Some(c.id.as_str()) != id) {
        return Err(StoreError::Conflict(format!("a Hyperdrive config named '{}' already exists", config.name)));
    }
    (config.id, config.created_on, config.modified_on) = stamp(&d.hyperdrive_configs, id, |c| &c.id, |c| &c.created_on);
    config.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.hyperdrive_configs.remove(&config.id);
    upsert(&mut d.hyperdrive_configs, config.clone(), |c| &c.id);
    Ok(config)
}

fn apply_save_tunnel(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    id: Option<&str>,
    owner: Option<String>,
    body: serde_json::Value,
    secret_sha256: Option<String>,
) -> Result<crate::tunnel::Tunnel, StoreError> {
    let old = match id {
        Some(id) => Some(d.tunnels.iter().find(|t| t.id == id).cloned().ok_or(StoreError::NotFound)?),
        None => None,
    };
    let mut tunnel = crate::tunnel::Tunnel::build(old.as_ref(), body, secret_sha256, d.tunnels.len())?;
    if old.is_none() {
        tunnel.owner = owner;
    }
    if d.tunnels.iter().any(|t| t.name == tunnel.name && t.owner == tunnel.owner && Some(t.id.as_str()) != id) {
        return Err(StoreError::Conflict(format!("a tunnel named '{}' already exists", tunnel.name)));
    }
    // a user's tunnel answers only for names in that user's zones
    if let Some(owner) = tunnel.owner.as_deref() {
        let theirs = |host: &str| {
            let host = host.strip_prefix("*.").unwrap_or(host);
            d.zones.iter().any(|z| z.owner.as_deref() == Some(owner) && (host == z.name || host.strip_suffix(z.name.as_str()).is_some_and(|rest| rest.ends_with('.'))))
        };
        if let Some(r) = tunnel.ingress.iter().find(|r| !r.hostname.is_empty() && !theirs(&r.hostname)) {
            return invalid(format!("ingress hostname '{}' is not in one of your zones", r.hostname));
        }
    }
    (tunnel.id, tunnel.created_on, tunnel.modified_on) = stamp(&d.tunnels, id, |t| &t.id, |t| &t.created_on);
    tunnel.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.tunnels.remove(&tunnel.id);
    upsert(&mut d.tunnels, tunnel.clone(), |t| &t.id);
    Ok(tunnel)
}

/// A tunnel a record routes to stays until the record no longer does.
fn apply_delete_tunnel(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    if !d.tunnels.iter().any(|t| t.id == id) {
        return Err(StoreError::NotFound);
    }
    if let Some(r) = d.records.iter().find(|r| r.origin.as_ref().and_then(|o| o.tunnel.as_deref()) == Some(id)) {
        return Err(StoreError::Conflict(format!("the record '{}' ({}) still routes to this tunnel", r.name, r.rtype)));
    }
    d.tunnels.retain(|t| t.id != id);
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.tunnels.insert(id.to_string(), tomb);
    Ok(())
}

/// A config a Worker is bound to stays until the binding is gone, as a
/// script stays while a route uses it.
fn apply_delete_hyperdrive_config(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    if !d.hyperdrive_configs.iter().any(|c| c.id == id) {
        return Err(StoreError::NotFound);
    }
    if let Some((w, name)) = d.workers.iter().find_map(|w| w.hyperdrive_bindings.iter().find(|(_, v)| v.as_str() == id).map(|(k, _)| (w, k))) {
        return Err(StoreError::Conflict(format!("the Worker '{}' is still bound to this config (binding {name})", w.name)));
    }
    d.hyperdrive_configs.retain(|c| c.id != id);
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.hyperdrive_configs.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_request_email_address(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    owner: Option<String>,
    email: &str,
    verified: bool,
    now_secs: i64,
) -> Result<(crate::mail_addresses::EmailAddress, Option<String>), StoreError> {
    use crate::mail_addresses as ma;
    let email = crate::items::check_mailbox("email", email)?;
    let domain = email.rsplit_once('@').map(|(_, d)| d.to_string()).unwrap_or_default();
    // (forwarding into a zone routed here would only go in circles)
    if d.zones.iter().any(|z| z.settings.email_routing && !z.waiting() && (domain == z.name || domain.ends_with(&format!(".{}", z.name)))) {
        return invalid(format!("email: {email} is an address of a zone whose mail is routed here"));
    }
    let id = ma::id_of(owner.as_deref(), &email);
    let ts = now();
    let i = match d.email_addresses.iter().position(|a| a.id == id) {
        Some(i) => i,
        None => {
            if d.email_addresses.iter().filter(|a| a.owner == owner).count() >= ma::MAX_PER_ACCOUNT {
                return invalid(format!("an account has at most {} destination addresses", ma::MAX_PER_ACCOUNT));
            }
            d.tombstones.email_addresses.remove(&id);
            d.email_addresses.push(ma::EmailAddress { id: id.clone(), owner, email, created: ts.clone(), modified: ts.clone(), ..Default::default() });
            d.email_addresses.len() - 1
        }
    };
    let a = &d.email_addresses[i];
    if a.is_verified() {
        return Ok((a.clone(), None));
    }
    let token = if verified {
        None
    } else if a.sent_at.is_some_and(|at| now_secs - at < ma::RESEND_AFTER_SECS) {
        return Ok((a.clone(), None));
    } else {
        Some(ma::new_token())
    };
    let sync = stamp_next(d, clock, sync_node, false);
    let a = &mut d.email_addresses[i];
    match &token {
        Some((_, kept)) => (a.token_sha256, a.sent_at) = (Some(kept.clone()), Some(now_secs)),
        None => (a.verified, a.token_sha256, a.sent_at) = (Some(ts.clone()), None, None),
    }
    (a.modified, a.sync) = (ts, sync);
    Ok((a.clone(), token.map(|(t, _)| t)))
}

/// Once per node, when it first runs a version that forwards only to
/// verified addresses: the destinations of the forwarding rules it has are
/// taken as verified, each for the owner of its rule's zone, so that what
/// was forwarded before goes on being forwarded. (A rule a node of an older
/// version adds later is not adopted: its destinations need verifying.)
fn adopt_email_destinations(d: &mut Data, clock: &HlcClock, node: &str) {
    if d.email_destinations_adopted {
        return;
    }
    d.email_destinations_adopted = true;
    let mut wanted: Vec<(Option<String>, String)> = Vec::new();
    for r in d.email_rules.iter().filter(|r| r.action == "forward") {
        let Some(zone) = d.zones.iter().find(|z| z.id == r.meta.zone_id) else { continue };
        for to in &r.destinations {
            if !wanted.iter().any(|(o, e)| *o == zone.owner && e.eq_ignore_ascii_case(to)) {
                wanted.push((zone.owner.clone(), to.clone()));
            }
        }
    }
    let ts = now();
    for (owner, email) in wanted {
        let id = crate::mail_addresses::id_of(owner.as_deref(), &email);
        if d.email_addresses.iter().any(|a| a.id == id) {
            continue;
        }
        let sync = stamp_next(d, clock, node, false);
        d.email_addresses.push(crate::mail_addresses::EmailAddress {
            id,
            owner,
            email,
            verified: Some(ts.clone()),
            created: ts.clone(),
            modified: ts.clone(),
            sync,
            ..Default::default()
        });
    }
}

fn apply_save_proxy_rule(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    id: Option<&str>,
    body: serde_json::Value,
) -> Result<LocalProxyRule, StoreError> {
    let mut rule: LocalProxyRule = merge_global(&d.local_proxy_rules, id, body, |r| &r.id, |r| &r.created_on)?;
    (rule.id, rule.created_on, rule.modified_on) = stamp(&d.local_proxy_rules, id, |r| &r.id, |r| &r.created_on);
    rule.validate()?;
    rule.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.local_proxy_rules.remove(&rule.id);
    upsert(&mut d.local_proxy_rules, rule.clone(), |r| &r.id);
    Ok(rule)
}

fn apply_delete_proxy_rule(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let before = d.local_proxy_rules.len();
    d.local_proxy_rules.retain(|r| r.id != id);
    if d.local_proxy_rules.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.local_proxy_rules.insert(id.to_string(), tomb);
    Ok(())
}

fn apply_add_purge(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    everything: bool,
    files: Vec<String>,
    prefixes: Vec<String>,
    tags: Vec<String>,
) -> Result<String, StoreError> {
    let sync = stamp_next(d, clock, sync_node, false);
    let op = PurgeOp { id: new_id(), zone_id: zone_id.to_string(), everything, files, prefixes, tags, sync };
    d.purges.push(op.clone());
    let excess = d.purges.len().saturating_sub(50);
    d.purges.drain(..excess);
    Ok(op.id)
}

fn apply_set_challenges(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    pack_id: Option<&str>,
    challenges: Vec<AcmeChallenge>,
) {
    let incoming_keys: HashSet<String> = challenges.iter().map(AcmeChallenge::sync_key).collect();
    let mut removed_keys = Vec::new();
    d.acme_challenges.retain(|c| {
        let keep = pack_id.is_some_and(|id| c.owner() != id);
        if !keep {
            let k = c.sync_key();
            if !incoming_keys.contains(&k) {
                removed_keys.push(k);
            }
        }
        keep
    });
    for key in removed_keys {
        let tomb = stamp_next(d, clock, sync_node, true);
        d.tombstones.acme_challenges.insert(key, tomb);
    }
    for mut c in challenges {
        let k = c.sync_key();
        d.tombstones.acme_challenges.remove(&k);
        c.sync = stamp_next(d, clock, sync_node, false);
        d.acme_challenges.push(c);
    }
}

fn apply_save_item<T: Item>(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    id: Option<&str>,
    body: serde_json::Value,
    replace: bool,
) -> Result<T, StoreError> {
    use serde_json::Value;
    let zone = d.zones.iter().find(|z| z.id == zone_id).cloned().ok_or(StoreError::ZoneNotFound)?;
    let Value::Object(body) = body else { return invalid("request body must be a JSON object") };
    let existing = match id {
        Some(id) => Some(
            T::vec(d)
                .iter()
                .find(|i| i.meta().id == id && i.meta().zone_id == zone_id)
                .cloned()
                .ok_or(StoreError::NotFound)?,
        ),
        None => None,
    };
    let mut merged = match (&existing, replace) {
        (Some(e), false) => match serde_json::to_value(e) {
            Ok(Value::Object(o)) => o,
            _ => Default::default(),
        },
        _ => Default::default(),
    };
    merged.extend(body);
    let mut item: T = serde_json::from_value(Value::Object(merged)).map_err(|e| StoreError::Invalid(e.to_string()))?;
    let ts = now();
    *item.meta_mut() = Meta {
        id: existing.as_ref().map(|e| e.meta().id.clone()).unwrap_or_else(new_id),
        zone_id: zone_id.to_string(),
        created_on: existing.as_ref().map(|e| e.meta().created_on.clone()).unwrap_or_else(|| ts.clone()),
        modified_on: ts,
        sync: SyncMeta::default(),
    };
    item.validate(&zone, d)?;
    let id = item.meta().id.clone();
    item.meta_mut().sync = stamp_next(d, clock, sync_node, false);
    T::tombstones_mut(d).remove(&id);
    let list = T::vec_mut(d);
    match list.iter_mut().find(|i| i.meta().id == id) {
        Some(slot) => *slot = item.clone(),
        None => list.push(item.clone()),
    }
    Ok(item)
}

pub(crate) fn apply_delete_item<T: Item>(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    id: &str,
) -> Result<(), StoreError> {
    if !d.zones.iter().any(|z| z.id == zone_id) {
        return Err(StoreError::ZoneNotFound);
    }
    let list = T::vec_mut(d);
    let before = list.len();
    list.retain(|i| !(i.meta().id == id && i.meta().zone_id == zone_id));
    if list.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    T::tombstones_mut(d).insert(id.to_string(), tomb);
    Ok(())
}

fn apply_update_setting(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    name: &str,
    value: serde_json::Value,
) -> Result<Zone, StoreError> {
    apply_update_settings(d, clock, sync_node, zone_id, vec![(name.to_string(), value)])
}

fn apply_update_settings(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    changes: Vec<(String, serde_json::Value)>,
) -> Result<Zone, StoreError> {
    use serde_json::Value;
    let chosen;
    let (settings, ts) = {
        let z = d.zones.iter_mut().find(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
        let Ok(Value::Object(mut obj)) = serde_json::to_value(&z.settings) else {
            return invalid("settings unavailable");
        };
        let names: Vec<String> = changes.iter().map(|(name, _)| name.clone()).collect();
        chosen = names.iter().any(|n| n == "always_use_https");
        for (name, value) in changes {
            let Some(slot) = obj.get_mut(&name) else { return invalid(format!("unknown setting '{name}'")) };
            *slot = match (slot.is_boolean(), value.as_str()) {
                (true, Some("on")) => Value::Bool(true),
                (true, Some("off")) => Value::Bool(false),
                _ => value,
            };
        }
        let settings: Settings = serde_json::from_value(Value::Object(obj))
            .map_err(|e| StoreError::Invalid(format!("invalid value for '{}': {e}", names.join("', '"))))?;
        settings.validate()?;
        (settings, now())
    };
    let sync = stamp_next(d, clock, sync_node, false);
    let z = d.zones.iter_mut().find(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
    let unwithheld = z.settings.non_secret_request_headers != settings.non_secret_request_headers;
    z.settings = settings;
    z.https_when_ready &= !chosen;
    z.modified_on = ts;
    z.sync = sync.clone();
    let zone = z.clone();
    if unwithheld {
        // what accelerate nodes with a credential hold of the zone's transform rules changes
        // with it (crate::withheld): they are sent again, as the peers now take them out
        for t in d.transform_rules.iter_mut().filter(|t| t.meta.zone_id == zone_id) {
            t.meta.sync = sync.clone();
        }
    }
    Ok(zone)
}

/// What a write changes of a script: each part that is `Some` replaces
/// the script's own, the rest stays as it is.
#[derive(Default)]
pub struct WorkerChange {
    pub script: Option<String>,
    pub vars: Option<BTreeMap<String, String>>,
    /// Which vars hold secrets; once given, a var's name no longer decides.
    pub secret_vars: Option<std::collections::BTreeSet<String>>,
    pub kv_bindings: Option<BTreeMap<String, String>>,
    pub d1_bindings: Option<BTreeMap<String, String>>,
    pub hyperdrive_bindings: Option<BTreeMap<String, String>>,
    pub analytics_engine_bindings: Option<BTreeMap<String, String>>,
    pub send_email_bindings: Option<BTreeMap<String, crate::items::SendEmailBinding>>,
    pub cache_options: Option<crate::items::WorkerCache>,
    pub crons: Option<Vec<String>>,
}

/// Create or change a script. `actor`: `None` for an administrator, who
/// changes anybody's script and whose new ones are the administrators';
/// `Some(user id)` for a user, who changes only their own (another
/// account's is not there for them, except that its name is taken), whose
/// new ones are theirs, and whose account stays within its quotas
/// (crate::workers::quota).
fn apply_put_worker(d: &mut Data, clock: &HlcClock, sync_node: &str, actor: Option<&str>, name: &str, c: WorkerChange) -> Result<WorkerScript, StoreError> {
    let valid_name = !name.is_empty()
        && name.len() <= 63
        && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
    if !valid_name {
        return invalid("script names may contain a-z, 0-9, '-' and '_' (max 63 characters)");
    }
    if c.script.as_ref().is_some_and(|s| s.len() > 1024 * 1024) {
        return invalid("script exceeds 1 MiB");
    }
    let ts = now();
    let pos = d.workers.iter().position(|w| w.name == name);
    let mut w = match pos {
        Some(pos) => {
            let w = &d.workers[pos];
            if actor.is_some() && w.owner.as_deref() != actor {
                // the name is taken all the same: an upload says so, anything else does not find it
                return match c.script {
                    Some(_) => Err(StoreError::Conflict(format!("the script name '{name}' is taken: choose another"))),
                    None => Err(StoreError::NotFound),
                };
            }
            w.clone()
        }
        None => WorkerScript {
            owner: actor.map(str::to_string),
            name: name.to_string(),
            script: c.script.clone().ok_or(StoreError::NotFound)?,
            created_on: ts.clone(),
            ..Default::default()
        },
    };
    if let Some(s) = c.script {
        w.script = s;
    }
    if let Some(v) = c.vars {
        // vars kept their marks; new ones are marked as their names say,
        // until the owner marks them (see WorkerScript::is_secret_var)
        if let Some(marked) = &mut w.secret_vars {
            for name in v.keys().filter(|n| !w.vars.contains_key(*n)) {
                if crate::withheld::secret_name(name) {
                    marked.insert(name.clone());
                }
            }
        }
        w.vars = v;
    }
    if let Some(s) = c.secret_vars {
        if let Some(stray) = s.iter().find(|n| !w.vars.contains_key(*n)) {
            return invalid(format!("secret_vars names '{stray}', which is not one of the script's vars"));
        }
        w.secret_vars = Some(s);
    }
    if let Some(marked) = &mut w.secret_vars {
        marked.retain(|n| w.vars.contains_key(n));
    }
    if let Some(kv) = c.kv_bindings {
        w.kv_bindings = kv;
    }
    if let Some(d1) = c.d1_bindings {
        w.d1_bindings = d1;
    }
    if let Some(hd) = c.hyperdrive_bindings {
        w.hyperdrive_bindings = hd;
    }
    if let Some(ae) = c.analytics_engine_bindings {
        w.analytics_engine_bindings = ae;
    }
    if let Some(se) = c.send_email_bindings {
        w.send_email_bindings = se;
    }
    if let Some(cache) = c.cache_options {
        // (both off is how a script starts: nothing to say)
        w.cache_options = Some(cache).filter(|c| *c != Default::default());
    }
    if let Some(crons) = c.crons {
        w.crons = crons;
    }
    if let Some(me) = actor {
        crate::workers::quota::check_script(d, me, &w)?;
    }
    w.modified_on = ts;
    w.sync = stamp_next(d, clock, sync_node, false);
    d.tombstones.workers.remove(name);
    match pos {
        Some(pos) => d.workers[pos] = w.clone(),
        None => d.workers.push(w.clone()),
    }
    Ok(w)
}

fn apply_delete_worker(d: &mut Data, clock: &HlcClock, sync_node: &str, actor: Option<&str>, name: &str) -> Result<(), StoreError> {
    if actor.is_some() && d.workers.iter().any(|w| w.name == name && w.owner.as_deref() != actor) {
        return Err(StoreError::NotFound);
    }
    if d.worker_routes.iter().any(|r| r.script.as_deref() == Some(name)) {
        return Err(StoreError::Conflict("script is still referenced by a route".into()));
    }
    if let Some(w) = d.worker_domains.iter().find(|w| w.service == name) {
        return Err(StoreError::Conflict(format!("script is still the Worker of the custom domain '{}'", w.hostname)));
    }
    if let Some(w) = d.workflows.iter().find(|w| w.script_name == name) {
        return Err(StoreError::Conflict(format!("script still runs the workflow '{}'", w.name)));
    }
    // (else whoever takes the name next gets that zone's mail; a rule of a zone it does not serve is none of its)
    let of = d.workers.iter().find(|w| w.name == name).and_then(|w| w.owner.clone());
    let serves = |zone: &str| d.zones.iter().any(|z| z.id == zone && crate::tenancy::may_reference(z.owner.as_deref(), of.as_deref()));
    if let Some(r) = d.email_rules.iter().find(|r| r.action == "worker" && r.worker.as_deref() == Some(name) && serves(&r.meta.zone_id)) {
        return Err(StoreError::Conflict(format!("script still takes the mail of the e-mail rule for '{}'", r.address)));
    }
    let before = d.workers.len();
    d.workers.retain(|w| w.name != name);
    if d.workers.len() == before {
        return Err(StoreError::NotFound);
    }
    let tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.workers.insert(name.to_string(), tomb);
    Ok(())
}

/// May a user's zone take the name `name`? Not when it is, or lies above or
/// below, a zone of anybody else, a name the fleet answers for itself, or a
/// custom hostname another user serves. `for_zone`: asked for a zone that is
/// there already and is about to be served; then another user's zone that
/// only waits for its domain does not count. (When a zone is added, one that
/// waited too long does not either: see crate::zonecheck.)
pub(crate) fn name_free(d: &Data, name: &str, owner: Option<&str>, for_zone: Option<&str>) -> Result<(), String> {
    let now = crate::acme::unix_now();
    let counts = |z: &&Zone| match for_zone {
        Some(id) => z.id != id && !z.waiting(),
        None => !z.yields(now) || z.owner.as_deref() == owner,
    };
    crate::tenancy::may_create(d.zones.iter().filter(counts), name, owner)?;
    // the panel and the CNAME base are the fleet's: a user's zone of
    // that name (or above it) would answer for them
    if RESERVED.get().is_some_and(|names| overlaps_names(names, name)) {
        return Err(format!("'{name}' holds names the fleet itself answers for: ask an administrator"));
    }
    // a custom hostname another user serves: a zone at, above or below
    // it would take its traffic (and its certificate) away from them
    let under = |child: &str, parent: &str| child == parent || child.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'));
    let owner_of = |zone_id: &str| d.zones.iter().find(|z| z.id == zone_id).and_then(|z| z.owner.as_deref());
    if let Some(h) = d.custom_hostnames.iter().find(|h| {
        let host = h.hostname.trim_end_matches('.').to_ascii_lowercase();
        // (one that never proved itself does not hold up a domain that did)
        (for_zone.is_none() || h.status == crate::custom_hostnames::ACTIVE) && (under(&host, name) || under(name, &host)) && owner_of(&h.meta.zone_id) != owner
    }) {
        return Err(format!("'{name}' overlaps the custom hostname '{}' of another user: ask an administrator", h.hostname));
    }
    Ok(())
}

/// How a zone is made through the API: for `owner`, with the settings new
/// zones start with, and waiting for its domain (crate::zonecheck) unless
/// there is nothing to wait for.
#[allow(clippy::too_many_arguments)]
fn create_owned(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    name: &str,
    kind: &str,
    default_ns: Vec<String>,
    owner: Option<String>,
    guarded: bool,
) -> Result<Zone, StoreError> {
    let normalized = normalize_name(name).map_err(StoreError::Invalid)?;
    if guarded {
        name_free(d, &normalized, owner.as_deref(), None).map_err(StoreError::Conflict)?;
    }
    // somebody else's, never verified in all this time: it makes room
    let now = crate::acme::unix_now();
    if let Some(stale) = d.zones.iter().find(|z| z.name == normalized && z.owner != owner && z.yields(now)).map(|z| z.id.clone()) {
        tracing::info!("the zone {normalized} waited too long for its domain and makes room for another of that name");
        apply_delete_zone(d, clock, sync_node, &stale)?;
    }
    let mut zone = apply_create_zone(d, clock, sync_node, &normalized, kind, default_ns)?;
    zone.owner = owner;
    // made by somebody who is not an administrator (crate::tenancy)
    zone.restricted_origins = guarded;
    zone.settings = Settings::for_new_zone();
    zone.https_when_ready = zone.settings.always_use_https;
    let names = crate::zonecheck::public_names(zone.name_servers.clone());
    crate::zonecheck::begin(d, &mut zone, &names);
    let certify = zone.kind == "full" && zone.served() && !names.is_empty();
    let id = zone.id.clone();
    let slot = d.zones.iter_mut().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
    *slot = zone.clone();
    if certify {
        order_first_certificate(d, clock, sync_node, &id)?;
    }
    Ok(zone)
}

/// A full zone is served from now on: order the certificate for its apex and
/// everything one level below, when it has none of its own.
fn order_first_certificate(d: &mut Data, clock: &HlcClock, sync_node: &str, zone_id: &str) -> Result<(), StoreError> {
    let name = d.zones.iter().find(|z| z.id == zone_id).map(|z| z.name.clone()).ok_or(StoreError::ZoneNotFound)?;
    let hosts: HashSet<&str> = d.certificate_packs.iter().filter(|p| p.meta.zone_id == zone_id).flat_map(|p| &p.hosts)
        .chain(d.certificates.iter().filter(|c| c.meta.zone_id == zone_id).flat_map(|c| &c.hosts)).map(String::as_str).collect();
    if hosts.contains(name.as_str()) && hosts.contains(format!("*.{name}").as_str()) {
        return Ok(());
    }
    // two nodes may see the domain handed over at the same moment: what each orders is one pack
    let id = crate::acme::sha256(format!("first certificate of {zone_id}").as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect::<String>();
    if d.certificate_packs.iter().any(|p| p.meta.id == id) {
        return Ok(());
    }
    let pack: CertificatePack = apply_save_item(d, clock, sync_node, zone_id, None, serde_json::json!({}), true)?;
    if let Some(p) = d.certificate_packs.iter_mut().find(|p| p.meta.id == pack.meta.id) {
        p.meta.id = id;
    }
    Ok(())
}

fn apply_create_zone(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    name: &str,
    kind: &str,
    default_ns: Vec<String>,
) -> Result<Zone, StoreError> {
    if !matches!(kind, "full" | "partial" | "cert") {
        return invalid("zone type must be 'full', 'partial' or 'cert'");
    }
    let name = normalize_name(name).map_err(StoreError::Invalid)?;
    if !name.contains('.') || name.contains(['*', '_']) {
        return invalid(format!("'{name}' is not a valid registrable domain"));
    }
    if d.zones.iter().any(|z| z.name == name) {
        return Err(StoreError::Conflict(format!("zone '{name}' already exists")));
    }
    let ts = now();
    let sync = stamp_next(d, clock, sync_node, false);
    // the name servers the settings give zones, else those this node was started with
    let name_servers = crate::deployment::hosts(d).unwrap_or(default_ns);
    let zone = Zone {
        id: new_id(),
        name,
        status: crate::zonecheck::ACTIVE.into(),
        paused: false,
        name_servers,
        serial: chrono::Utc::now().timestamp() as u32,
        kind: kind.to_string(),
        settings: Settings::default(),
        dnssec: None,
        email_dkim: None,
        origin_ca: None,
        signed_urls: None,
        owner: None,
        restricted_origins: false,
        activation: None,
        https_when_ready: false,
        created_on: ts.clone(),
        modified_on: ts,
        sync,
    };
    d.tombstones.zones.remove(&zone.id);
    d.zones.push(zone.clone());
    Ok(zone)
}

fn apply_set_dnssec(d: &mut Data, clock: &HlcClock, sync_node: &str, zone_id: &str, enable: bool) -> Result<serde_json::Value, StoreError> {
    let Some(pos) = d.zones.iter().position(|z| z.id == zone_id) else {
        return Err(StoreError::NotFound);
    };
    if enable && d.zones[pos].dnssec.is_none() {
        let cfg = crate::dns::dnssec::DnssecConfig::generate(&d.zones[pos].name).map_err(StoreError::Invalid)?;
        d.zones[pos].dnssec = Some(cfg);
    } else if enable {
        if let Some(cfg) = &mut d.zones[pos].dnssec {
            cfg.enabled = true;
        }
    } else if let Some(cfg) = &mut d.zones[pos].dnssec {
        cfg.enabled = false;
    }
    let sync = stamp_next(d, clock, sync_node, false);
    let z = &mut d.zones[pos];
    z.serial = z.serial.wrapping_add(1);
    z.modified_on = now();
    z.sync = sync;
    Ok(match &z.dnssec {
        Some(cfg) => cfg.api_view(),
        None => serde_json::json!({ "status": "disabled" }),
    })
}

fn apply_set_zone_kind(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str, kind: &str) -> Result<Zone, StoreError> {
    if !matches!(kind, "full" | "partial" | "cert") {
        return invalid("zone type must be 'full', 'partial' or 'cert'");
    }
    let mut z = d.zones.iter().find(|z| z.id == id).cloned().ok_or(StoreError::ZoneNotFound)?;
    let (was, waited) = (z.kind.clone(), z.waiting());
    z.kind = kind.to_string();
    let names = crate::zonecheck::public_names(crate::deployment::hosts(d).unwrap_or_default().into_iter().chain(z.name_servers.iter().cloned()));
    crate::zonecheck::kind_changed(d, &mut z, &was, waited, &names);
    z.modified_on = now();
    z.sync = stamp_next(d, clock, sync_node, false);
    let slot = d.zones.iter_mut().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
    *slot = z.clone();
    Ok(z)
}

fn apply_zone_seen(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str, names: &[String], seen: &crate::zonecheck::parent::Seen, at: i64) -> Result<bool, StoreError> {
    let z = d.zones.iter().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
    let was = z.status.clone();
    let Some(mut next) = crate::zonecheck::judge(d, z, names, seen, at) else { return Ok(false) };
    let changed = next.status != was;
    if changed {
        tracing::info!("the zone {} is {} now (it was {was})", next.name, next.status);
        next.modified_on = now();
    }
    next.sync = stamp_next(d, clock, sync_node, false);
    let certify = was == crate::zonecheck::PENDING && next.kind == "full" && next.served();
    let slot = d.zones.iter_mut().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
    *slot = next;
    if certify {
        order_first_certificate(d, clock, sync_node, id)?;
    }
    Ok(changed)
}

fn apply_set_zone_paused(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str, paused: bool) -> Result<Zone, StoreError> {
    if !d.zones.iter().any(|z| z.id == id) {
        return Err(StoreError::ZoneNotFound);
    }
    let sync = stamp_next(d, clock, sync_node, false);
    let z = d.zones.iter_mut().find(|z| z.id == id).ok_or(StoreError::ZoneNotFound)?;
    z.paused = paused;
    z.modified_on = now();
    z.sync = sync;
    Ok(z.clone())
}

fn apply_delete_zone(d: &mut Data, clock: &HlcClock, sync_node: &str, id: &str) -> Result<(), StoreError> {
    let before = d.zones.len();
    d.zones.retain(|z| z.id != id);
    if d.zones.len() == before {
        return Err(StoreError::ZoneNotFound);
    }
    let z_tomb = stamp_next(d, clock, sync_node, true);
    d.tombstones.zones.insert(id.to_string(), z_tomb);

    let mut rm_rec = Vec::new();
    d.records.retain(|r| {
        if r.zone_id == id {
            rm_rec.push(r.id.clone());
            false
        } else {
            true
        }
    });
    for rid in rm_rec {
        let t = stamp_next(d, clock, sync_node, true);
        d.tombstones.records.insert(rid, t);
    }

    macro_rules! cascade_items {
        ($field:ident) => {
            let mut removed = Vec::new();
            d.$field.retain(|x| {
                if x.meta.zone_id == id {
                    removed.push(x.meta.id.clone());
                    false
                } else {
                    true
                }
            });
            for item_id in removed {
                let t = stamp_next(d, clock, sync_node, true);
                d.tombstones.$field.insert(item_id, t);
            }
        };
    }
    cascade_items!(firewall_rules);
    cascade_items!(rate_limits);
    cascade_items!(origin_rules);
    cascade_items!(certificates);
    cascade_items!(spectrum_apps);
    cascade_items!(worker_routes);
    cascade_items!(redirect_rules);
    cascade_items!(transform_rules);
    cascade_items!(cache_rules);
    cascade_items!(email_rules);
    cascade_items!(log_jobs);
    cascade_items!(waiting_rooms);
    cascade_items!(certificate_packs);
    cascade_items!(custom_hostnames);
    cascade_items!(api_operations);
    cascade_items!(snippets);
    cascade_items!(worker_domains);
    cascade_items!(access_apps);

    // challenges belong to a pack or to a custom hostname (by its id)
    let packs: HashSet<String> = d.certificate_packs.iter().map(|p| p.meta.id.clone()).chain(d.custom_hostnames.iter().map(|h| h.meta.id.clone())).collect();
    let mut rm_chal = Vec::new();
    d.acme_challenges.retain(|c| {
        if packs.contains(c.owner()) {
            true
        } else {
            rm_chal.push(c.sync_key());
            false
        }
    });
    for key in rm_chal {
        let t = stamp_next(d, clock, sync_node, true);
        d.tombstones.acme_challenges.insert(key, t);
    }
    Ok(())
}

fn apply_create_record(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    input: RecordInput,
) -> Result<(Zone, Record), StoreError> {
    let zone = d.zones.iter().find(|z| z.id == zone_id).cloned().ok_or(StoreError::ZoneNotFound)?;
    let input = validate(d, &zone, input, None)?;
    let z_sync = stamp_next(d, clock, sync_node, false);
    let r_sync = stamp_next(d, clock, sync_node, false);
    let zone = touch_zone(d, zone_id, z_sync)?;
    let ts = now();
    let rec = Record {
        id: new_id(),
        zone_id: zone_id.to_string(),
        name: input.name,
        rtype: input.rtype,
        content: input.content,
        ttl: input.ttl,
        priority: input.priority,
        proxied: input.proxied,
        comment: input.comment,
        origin: input.origin,
        created_on: ts.clone(),
        modified_on: ts,
        sync: r_sync,
    };
    d.tombstones.records.remove(&rec.id);
    d.records.push(rec.clone());
    Ok((zone, rec))
}

fn apply_update_record(
    d: &mut Data,
    clock: &HlcClock,
    sync_node: &str,
    zone_id: &str,
    id: &str,
    input: RecordInput,
) -> Result<(Zone, Record), StoreError> {
    let zone = d.zones.iter().find(|z| z.id == zone_id).cloned().ok_or(StoreError::ZoneNotFound)?;
    if !d.records.iter().any(|r| r.zone_id == zone_id && r.id == id) {
        return Err(StoreError::RecordNotFound);
    }
    crate::workers::domains::guard_record(d, id)?;
    let input = validate(d, &zone, input, Some(id))?;
    let z_sync = stamp_next(d, clock, sync_node, false);
    let r_sync = stamp_next(d, clock, sync_node, false);
    let zone = touch_zone(d, zone_id, z_sync)?;
    let rec = d
        .records
        .iter_mut()
        .find(|r| r.zone_id == zone_id && r.id == id)
        .ok_or(StoreError::RecordNotFound)?;
    rec.name = input.name;
    rec.rtype = input.rtype;
    rec.content = input.content;
    rec.ttl = input.ttl;
    rec.priority = input.priority;
    rec.proxied = input.proxied;
    rec.comment = input.comment;
    rec.origin = input.origin;
    rec.modified_on = now();
    rec.sync = r_sync;
    Ok((zone, rec.clone()))
}

fn apply_delete_record(d: &mut Data, clock: &HlcClock, sync_node: &str, zone_id: &str, id: &str) -> Result<(), StoreError> {
    if !d.zones.iter().any(|z| z.id == zone_id) {
        return Err(StoreError::ZoneNotFound);
    }
    if !d.records.iter().any(|r| r.zone_id == zone_id && r.id == id) {
        return Err(StoreError::RecordNotFound);
    }
    crate::workers::domains::guard_record(d, id)?;
    let z_sync = stamp_next(d, clock, sync_node, false);
    let r_tomb = stamp_next(d, clock, sync_node, true);
    touch_zone(d, zone_id, z_sync)?;
    d.records.retain(|r| !(r.zone_id == zone_id && r.id == id));
    d.tombstones.records.insert(id.to_string(), r_tomb);
    Ok(())
}

/// Bump the SOA serial of a zone that is about to change.
fn touch_zone(d: &mut Data, zone_id: &str, sync: SyncMeta) -> Result<Zone, StoreError> {
    let z = d.zones.iter_mut().find(|z| z.id == zone_id).ok_or(StoreError::ZoneNotFound)?;
    z.serial = z.serial.wrapping_add(1);
    z.modified_on = now();
    z.sync = sync;
    Ok(z.clone())
}

fn export_since_data(d: &Data, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
    export_since_data_of(d, since_rev, peer_epoch, None)
}

/// As [`export_since_data`]; with `own`, a delta that is not a full resync
/// holds only what that node wrote itself (and what carries no writer):
/// what a push sends (crate::sync's push_peer_now). What came from other
/// nodes reaches the peer from them, or by the peer's pulls, which stay whole.
fn export_since_data_of(d: &Data, since_rev: u64, peer_epoch: Option<&str>, own: Option<&str>) -> Result<DomainDelta, String> {
    let full_resync = since_rev == 0 || peer_epoch != Some(d.epoch.as_str()) || since_rev < d.gc_floor_rev;
    let since = if full_resync { 0 } else { since_rev };
    let own = own.filter(|_| !full_resync);
    let fresh = |m: &SyncMeta| full_resync || (m.local_rev > since && crate::sync::written_by(m, own));
    let filter_tombs = |map: &BTreeMap<String, SyncMeta>, since: u64| -> BTreeMap<String, SyncMeta> {
        map.iter().filter(|(_, m)| m.local_rev > since && crate::sync::written_by(m, own)).map(|(k, v)| (k.clone(), v.clone())).collect()
    };
    let payload = ConfigDeltaPayload {
        zones: d.zones.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        records: d.records.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        firewall_rules: d.firewall_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        rate_limits: d.rate_limits.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        origin_rules: d.origin_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        certificates: d.certificates.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        certificate_packs: d.certificate_packs.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        spectrum_apps: d.spectrum_apps.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        workers: d.workers.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        worker_routes: d.worker_routes.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        redirect_rules: d.redirect_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        transform_rules: d.transform_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        cache_rules: d.cache_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        email_rules: d.email_rules.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        log_jobs: d.log_jobs.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        waiting_rooms: d.waiting_rooms.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        custom_hostnames: d.custom_hostnames.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        api_operations: d.api_operations.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        snippets: d.snippets.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        worker_domains: d.worker_domains.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        nodes: d.nodes.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        steering: d.steering.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        local_proxy_rules: d.local_proxy_rules.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        purges: d.purges.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        acme_challenges: d.acme_challenges.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        ip_lists: d.ip_lists.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        node_telemetry: d
            .node_telemetry
            .iter()
            .filter(|(_, x)| fresh(&x.sync))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        acme_lease: d.acme_lease.as_ref().filter(|l| fresh(&l.sync)).cloned(),
        alert_channels: d.alert_channels.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        challenge_widgets: d.challenge_widgets.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        hyperdrive_configs: d.hyperdrive_configs.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        email_addresses: d.email_addresses.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        tunnels: d.tunnels.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        workflows: d.workflows.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        workflow_instances: d.workflow_instances.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        auth_services: d.auth_services.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        access_apps: d.access_apps.iter().filter(|x| fresh(&x.meta.sync)).cloned().collect(),
        access_settings: d.access_settings.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        access_keys: d.access_keys.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        access_rules: d.access_rules.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        access_marks: d.access_marks.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        worker_limits: d.worker_limits.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        fleet_security: d.fleet_security.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        auto_update: d.auto_update.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        deployment: d.deployment.as_ref().filter(|x| fresh(&x.sync)).cloned(),
        vuln_configs: d.vuln_configs.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        vuln_rule_sets: d.vuln_rule_sets.iter().filter(|x| fresh(&x.sync)).cloned().collect(),
        collections: if full_resync { SNAPSHOT_COLLECTIONS.iter().map(|c| c.to_string()).collect() } else { Vec::new() },
        tombstones: Tombstones {
            zones: filter_tombs(&d.tombstones.zones, since),
            records: filter_tombs(&d.tombstones.records, since),
            firewall_rules: filter_tombs(&d.tombstones.firewall_rules, since),
            rate_limits: filter_tombs(&d.tombstones.rate_limits, since),
            origin_rules: filter_tombs(&d.tombstones.origin_rules, since),
            certificates: filter_tombs(&d.tombstones.certificates, since),
            certificate_packs: filter_tombs(&d.tombstones.certificate_packs, since),
            spectrum_apps: filter_tombs(&d.tombstones.spectrum_apps, since),
            workers: filter_tombs(&d.tombstones.workers, since),
            worker_routes: filter_tombs(&d.tombstones.worker_routes, since),
            redirect_rules: filter_tombs(&d.tombstones.redirect_rules, since),
            transform_rules: filter_tombs(&d.tombstones.transform_rules, since),
            cache_rules: filter_tombs(&d.tombstones.cache_rules, since),
            email_rules: filter_tombs(&d.tombstones.email_rules, since),
            log_jobs: filter_tombs(&d.tombstones.log_jobs, since),
            waiting_rooms: filter_tombs(&d.tombstones.waiting_rooms, since),
            custom_hostnames: filter_tombs(&d.tombstones.custom_hostnames, since),
            api_operations: filter_tombs(&d.tombstones.api_operations, since),
            snippets: filter_tombs(&d.tombstones.snippets, since),
            worker_domains: filter_tombs(&d.tombstones.worker_domains, since),
            nodes: filter_tombs(&d.tombstones.nodes, since),
            steering: filter_tombs(&d.tombstones.steering, since),
            local_proxy_rules: filter_tombs(&d.tombstones.local_proxy_rules, since),
            purges: filter_tombs(&d.tombstones.purges, since),
            acme_challenges: filter_tombs(&d.tombstones.acme_challenges, since),
            node_telemetry: filter_tombs(&d.tombstones.node_telemetry, since),
            ip_lists: filter_tombs(&d.tombstones.ip_lists, since),
            alert_channels: filter_tombs(&d.tombstones.alert_channels, since),
            challenge_widgets: filter_tombs(&d.tombstones.challenge_widgets, since),
            hyperdrive_configs: filter_tombs(&d.tombstones.hyperdrive_configs, since),
            email_addresses: filter_tombs(&d.tombstones.email_addresses, since),
            tunnels: filter_tombs(&d.tombstones.tunnels, since),
            workflows: filter_tombs(&d.tombstones.workflows, since),
            workflow_instances: filter_tombs(&d.tombstones.workflow_instances, since),
            auth_services: filter_tombs(&d.tombstones.auth_services, since),
            access_marks: filter_tombs(&d.tombstones.access_marks, since),
            access_apps: filter_tombs(&d.tombstones.access_apps, since),
            vuln_configs: filter_tombs(&d.tombstones.vuln_configs, since),
            vuln_rule_sets: filter_tombs(&d.tombstones.vuln_rule_sets, since),
        },
    };
    Ok(DomainDelta {
        domain: "config".into(),
        epoch: d.epoch.clone(),
        from_rev: since,
        to_rev: d.local_rev,
        full_resync,
        payload: serde_json::to_value(&payload).map_err(|e| e.to_string())?,
    })
}

fn observe_meta(clock: &HlcClock, m: &mut SyncMeta, now_ms: u64) {
    if m.updated_ms > 0 {
        m.clamp_skew(now_ms);
        clock.observe(m.updated_ms, m.seq);
    }
}

/// Two copies of one item stamped alike that still differ (one was read by
/// a build that did not know some of its fields, and lost them): the same
/// one is kept everywhere, the longer (the one with more in it), then the
/// greater, so that the copies come to agree instead of each node keeping
/// its own for good.
fn same_stamp_beats<T: Serialize>(incoming: &T, current: &T) -> bool {
    let (Ok(a), Ok(b)) = (serde_json::to_vec(incoming), serde_json::to_vec(current)) else { return false };
    (a.len(), &a) > (b.len(), &b)
}

fn merge_collection<T: Serialize>(
    d_local_rev: &mut u64,
    clock: &HlcClock,
    active: &mut Vec<T>,
    tombs: &mut BTreeMap<String, SyncMeta>,
    incoming: Vec<T>,
    in_tombs: BTreeMap<String, SyncMeta>,
    key_of: impl Fn(&T) -> String,
    sync_of: impl Fn(&T) -> &SyncMeta,
    sync_mut: impl Fn(&mut T) -> &mut SyncMeta,
) -> bool {
    let now_ms = crate::sync::clock::unix_ms();
    let mut changed = false;
    for mut item in incoming {
        observe_meta(clock, sync_mut(&mut item), now_ms);
        let k = key_of(&item);
        let in_meta = sync_of(&item);
        let cur_best = active
            .iter()
            .find(|x| key_of(x) == k)
            .map(&sync_of)
            .into_iter()
            .chain(tombs.get(&k))
            .max_by(|a, b| a.version_key().cmp(&b.version_key()));
        let wins = match cur_best {
            None => true,
            Some(b) if in_meta.wins_over(b) => true,
            Some(b) if in_meta.version_key() == b.version_key() && !tombs.get(&k).is_some_and(|t| t.version_key() == b.version_key()) => {
                active.iter().find(|x| key_of(x) == k).is_some_and(|cur| same_stamp_beats(&item, cur))
            }
            Some(_) => false,
        };
        if wins {
            *d_local_rev = d_local_rev.saturating_add(1);
            sync_mut(&mut item).local_rev = *d_local_rev;
            sync_mut(&mut item).deleted = false;
            tombs.remove(&k);
            if let Some(pos) = active.iter().position(|x| key_of(x) == k) {
                active[pos] = item;
            } else {
                active.push(item);
            }
            changed = true;
        }
    }
    for (k, mut tomb) in in_tombs {
        tomb.deleted = true;
        observe_meta(clock, &mut tomb, now_ms);
        let cur_best = active
            .iter()
            .find(|x| key_of(x) == k)
            .map(&sync_of)
            .into_iter()
            .chain(tombs.get(&k))
            .max_by(|a, b| a.version_key().cmp(&b.version_key()));
        if cur_best.is_none_or(|b| tomb.wins_over(b)) {
            *d_local_rev = d_local_rev.saturating_add(1);
            tomb.local_rev = *d_local_rev;
            active.retain(|x| key_of(x) != k);
            tombs.insert(k, tomb);
            changed = true;
        }
    }
    changed
}

fn resolve_natural_key_collisions<T, NK>(
    d_local_rev: &mut u64,
    active: &mut Vec<T>,
    tombs: &mut BTreeMap<String, SyncMeta>,
    id_of: impl Fn(&T) -> String,
    nat_of: impl Fn(&T) -> NK,
    sync_of: impl Fn(&T) -> &SyncMeta,
) -> bool
where
    NK: Ord,
{
    if active.len() < 2 {
        return false;
    }
    // Sort so highest (sync.updated_ms, sync.seq, sync.node, id) comes first.
    active.sort_by(|a, b| {
        (sync_of(b).updated_ms, sync_of(b).seq, sync_of(b).node.as_str(), id_of(b))
            .cmp(&(sync_of(a).updated_ms, sync_of(a).seq, sync_of(a).node.as_str(), id_of(a)))
    });
    let mut seen = BTreeMap::<NK, usize>::new();
    let mut keep = vec![true; active.len()];
    let mut removed = false;
    for (i, item) in active.iter().enumerate() {
        let nk = nat_of(item);
        if seen.contains_key(&nk) {
            keep[i] = false;
            removed = true;
        } else {
            seen.insert(nk, i);
        }
    }
    if !removed {
        return false;
    }
    let mut next = Vec::with_capacity(seen.len());
    for (i, item) in active.drain(..).enumerate() {
        if keep[i] {
            next.push(item);
        } else {
            let mut tomb = sync_of(&item).clone();
            tomb.deleted = true;
            *d_local_rev = d_local_rev.saturating_add(1);
            tomb.local_rev = *d_local_rev;
            tombs.insert(id_of(&item), tomb);
        }
    }
    *active = next;
    true
}

fn merge_delta_data(
    d: &mut Data,
    delta: &DomainDelta,
    clock: &HlcClock,
    sync_node: &str,
    is_accelerate: bool,
) -> Result<bool, String> {
    merge_payload_data(d, read_config_payload(delta)?, delta.full_resync, clock, sync_node, is_accelerate)
}

/// A configuration delta's payload, read from the delta as it is (not from a copy of it).
fn read_config_payload(delta: &DomainDelta) -> Result<ConfigDeltaPayload, String> {
    ConfigDeltaPayload::deserialize(&delta.payload).map_err(|e| e.to_string())
}

fn merge_payload_data(
    d: &mut Data,
    payload: ConfigDeltaPayload,
    full_resync: bool,
    clock: &HlcClock,
    _sync_node: &str,
    is_accelerate: bool,
) -> Result<bool, String> {
    let mut changed = false;

    // On full_resync in `accelerate` mode, reconcile deleted items whose tombstones
    // may already have expired on the peer by removing items absent from the full
    // snapshot, in every collection the snapshot covers.
    if full_resync && is_accelerate {
        changed |= reconcile_full_snapshot(d, &payload);
    }

    let mut rev = d.local_rev;
    let zones_before: HashMap<String, SyncMeta> = d.zones.iter().map(|z| (z.id.clone(), z.sync.clone())).collect();
    let recs_before: usize = d.records.len();

    changed |= merge_collection(&mut rev, clock, &mut d.zones, &mut d.tombstones.zones, payload.zones, payload.tombstones.zones, |z| z.id.clone(), |z| &z.sync, |z| &mut z.sync);
    let recs_changed = merge_collection(&mut rev, clock, &mut d.records, &mut d.tombstones.records, payload.records, payload.tombstones.records, |r| r.id.clone(), |r| &r.sync, |r| &mut r.sync);
    changed |= recs_changed;

    macro_rules! merge_items {
        ($field:ident) => {
            changed |= merge_collection(
                &mut rev,
                clock,
                &mut d.$field,
                &mut d.tombstones.$field,
                payload.$field,
                payload.tombstones.$field,
                |x| x.meta.id.clone(),
                |x| &x.meta.sync,
                |x| &mut x.meta.sync,
            );
        };
    }
    merge_items!(firewall_rules);
    merge_items!(rate_limits);
    merge_items!(origin_rules);
    merge_items!(certificates);
    merge_items!(certificate_packs);
    merge_items!(spectrum_apps);
    merge_items!(worker_routes);
    merge_items!(redirect_rules);
    merge_items!(transform_rules);
    merge_items!(cache_rules);
    merge_items!(email_rules);
    merge_items!(log_jobs);
    merge_items!(waiting_rooms);
    merge_items!(custom_hostnames);
    merge_items!(api_operations);
    merge_items!(snippets);
    merge_items!(worker_domains);
    merge_items!(access_apps);

    changed |= merge_collection(&mut rev, clock, &mut d.workers, &mut d.tombstones.workers, payload.workers, payload.tombstones.workers, |w| w.name.clone(), |w| &w.sync, |w| &mut w.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.nodes, &mut d.tombstones.nodes, payload.nodes, payload.tombstones.nodes, |n| n.id.clone(), |n| &n.sync, |n| &mut n.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.steering, &mut d.tombstones.steering, payload.steering, payload.tombstones.steering, |s| s.id.clone(), |s| &s.sync, |s| &mut s.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.ip_lists, &mut d.tombstones.ip_lists, payload.ip_lists, payload.tombstones.ip_lists, |l| l.id.clone(), |l| &l.sync, |l| &mut l.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.local_proxy_rules, &mut d.tombstones.local_proxy_rules, payload.local_proxy_rules, payload.tombstones.local_proxy_rules, |r| r.id.clone(), |r| &r.sync, |r| &mut r.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.purges, &mut d.tombstones.purges, payload.purges, payload.tombstones.purges, |p| p.id.clone(), |p| &p.sync, |p| &mut p.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.acme_challenges, &mut d.tombstones.acme_challenges, payload.acme_challenges, payload.tombstones.acme_challenges, AcmeChallenge::sync_key, |c| &c.sync, |c| &mut c.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.alert_channels, &mut d.tombstones.alert_channels, payload.alert_channels, payload.tombstones.alert_channels, |c| c.id.clone(), |c| &c.sync, |c| &mut c.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.challenge_widgets, &mut d.tombstones.challenge_widgets, payload.challenge_widgets, payload.tombstones.challenge_widgets, |w| w.id.clone(), |w| &w.sync, |w| &mut w.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.hyperdrive_configs, &mut d.tombstones.hyperdrive_configs, payload.hyperdrive_configs, payload.tombstones.hyperdrive_configs, |c| c.id.clone(), |c| &c.sync, |c| &mut c.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.email_addresses, &mut d.tombstones.email_addresses, payload.email_addresses, payload.tombstones.email_addresses, |a| a.id.clone(), |a| &a.sync, |a| &mut a.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.tunnels, &mut d.tombstones.tunnels, payload.tunnels, payload.tombstones.tunnels, |t| t.id.clone(), |t| &t.sync, |t| &mut t.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.workflows, &mut d.tombstones.workflows, payload.workflows, payload.tombstones.workflows, |w| w.name.clone(), |w| &w.sync, |w| &mut w.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.workflow_instances, &mut d.tombstones.workflow_instances, payload.workflow_instances, payload.tombstones.workflow_instances, crate::workers::workflows::Instance::key, |i| &i.sync, |i| &mut i.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.auth_services, &mut d.tombstones.auth_services, payload.auth_services, payload.tombstones.auth_services, |a| a.id.clone(), |a| &a.sync, |a| &mut a.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.access_marks, &mut d.tombstones.access_marks, payload.access_marks, payload.tombstones.access_marks, |a| a.id.clone(), |a| &a.sync, |a| &mut a.sync);
    crate::edge::access::rules::in_order(d);
    changed |= merge_collection(&mut rev, clock, &mut d.vuln_configs, &mut d.tombstones.vuln_configs, payload.vuln_configs, payload.tombstones.vuln_configs, |c| c.id.clone(), |c| &c.sync, |c| &mut c.sync);
    changed |= merge_collection(&mut rev, clock, &mut d.vuln_rule_sets, &mut d.tombstones.vuln_rule_sets, payload.vuln_rule_sets, payload.tombstones.vuln_rule_sets, |v| v.id.clone(), |v| &v.sync, |v| &mut v.sync);

    // Keep purge ring bounded by newest `updated_ms`.
    if d.purges.len() > 50 {
        d.purges.sort_by_key(|p| p.sync.updated_ms);
        let excess = d.purges.len() - 50;
        d.purges.drain(..excess);
    }

    // Merge per-node telemetry.
    let now_ms = crate::sync::clock::unix_ms();
    for (k, mut t) in payload.node_telemetry {
        observe_meta(clock, &mut t.sync, now_ms);
        let cur_best = d
            .node_telemetry
            .get(&k)
            .map(|x| &x.sync)
            .into_iter()
            .chain(d.tombstones.node_telemetry.get(&k))
            .max_by(|a, b| a.version_key().cmp(&b.version_key()));
        if cur_best.is_none_or(|b| t.sync.wins_over(b)) {
            rev = rev.saturating_add(1);
            t.sync.local_rev = rev;
            t.sync.deleted = false;
            d.tombstones.node_telemetry.remove(&k);
            d.node_telemetry.insert(k, t);
            changed = true;
        }
    }
    for (k, mut tomb) in payload.tombstones.node_telemetry {
        tomb.deleted = true;
        observe_meta(clock, &mut tomb, now_ms);
        let cur_best = d
            .node_telemetry
            .get(&k)
            .map(|x| &x.sync)
            .into_iter()
            .chain(d.tombstones.node_telemetry.get(&k))
            .max_by(|a, b| a.version_key().cmp(&b.version_key()));
        if cur_best.is_none_or(|b| tomb.wins_over(b)) {
            rev = rev.saturating_add(1);
            tomb.local_rev = rev;
            d.node_telemetry.remove(&k);
            d.tombstones.node_telemetry.insert(k, tomb);
            changed = true;
        }
    }
    sync_telemetry_projections(d);

    // Merge AcmeLease via LWW.
    if let Some(mut lease) = payload.acme_lease {
        observe_meta(clock, &mut lease.sync, now_ms);
        let wins = d.acme_lease.as_ref().is_none_or(|cur| lease.sync.wins_over(&cur.sync));
        if wins {
            rev = rev.saturating_add(1);
            lease.sync.local_rev = rev;
            d.acme_lease = Some(lease);
            changed = true;
        }
    }

    // The account's Access settings and keys, each newest-wins as a whole.
    if let Some(mut s) = payload.access_settings {
        observe_meta(clock, &mut s.sync, now_ms);
        if d.access_settings.as_ref().is_none_or(|cur| s.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            s.sync.local_rev = rev;
            d.access_settings = Some(s);
            changed = true;
        }
    }
    if let Some(mut r) = payload.access_rules {
        observe_meta(clock, &mut r.sync, now_ms);
        if d.access_rules.as_ref().is_none_or(|cur| r.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            r.sync.local_rev = rev;
            d.access_rules = Some(r);
            changed = true;
        }
    }
    // (the auth service came before them, above)
    changed |= crate::workers::auth_service::settle(d);
    if let Some(mut k) = payload.access_keys {
        observe_meta(clock, &mut k.sync, now_ms);
        if d.access_keys.as_ref().is_none_or(|cur| k.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            k.sync.local_rev = rev;
            d.access_keys = Some(k);
            changed = true;
        }
    }
    // The Workers limits, newest-wins as a whole.
    if let Some(mut l) = payload.worker_limits {
        observe_meta(clock, &mut l.sync, now_ms);
        if d.worker_limits.as_ref().is_none_or(|cur| l.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            l.sync.local_rev = rev;
            d.worker_limits = Some(l);
            changed = true;
        }
    }
    if let Some(mut f) = payload.fleet_security {
        observe_meta(clock, &mut f.sync, now_ms);
        if d.fleet_security.as_ref().is_none_or(|cur| f.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            f.sync.local_rev = rev;
            d.fleet_security = Some(f);
            changed = true;
        }
    }
    if let Some(mut a) = payload.auto_update {
        observe_meta(clock, &mut a.sync, now_ms);
        if d.auto_update.as_ref().is_none_or(|cur| a.sync.wins_over(&cur.sync)) {
            rev = rev.saturating_add(1);
            a.sync.local_rev = rev;
            d.auto_update = Some(a);
            changed = true;
        }
    }
    // The deployment's settings, newest-wins as a whole.
    if let Some(mut a) = payload.deployment {
        observe_meta(clock, &mut a.sync, now_ms);
        // (stamped alike, the one that lost a field at a node of an older build gives way, as in merge_collection)
        if d.deployment.as_ref().is_none_or(|cur| a.sync.wins_over(&cur.sync) || (a.sync.version_key() == cur.sync.version_key() && same_stamp_beats(&a, cur))) {
            rev = rev.saturating_add(1);
            a.sync.local_rev = rev;
            d.deployment = Some(a);
            changed = true;
        }
    }

    // Natural-key collision resolution (deterministic LWW across all peers).
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.zones, &mut d.tombstones.zones, |z| z.id.clone(), |z| z.name.clone(), |z| &z.sync);
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.nodes, &mut d.tombstones.nodes, |n| n.id.clone(), |n| n.name.clone(), |n| &n.sync);
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.worker_routes, &mut d.tombstones.worker_routes, |r| r.meta.id.clone(), |r| r.pattern.clone(), |r| &r.meta.sync);
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.worker_domains, &mut d.tombstones.worker_domains, |w| w.meta.id.clone(), |w| w.hostname.clone(), |w| &w.meta.sync);
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.email_rules, &mut d.tombstones.email_rules, |r| r.meta.id.clone(), |r| (r.meta.zone_id.clone(), r.address.clone()), |r| &r.meta.sync);
    changed |= resolve_natural_key_collisions(&mut rev, &mut d.spectrum_apps, &mut d.tombstones.spectrum_apps, |a| a.meta.id.clone(), |a| a.protocol.clone(), |a| &a.meta.sync);

    // Cascade zone deletion tombstones to children older than the zone tombstone.
    if !d.tombstones.zones.is_empty() {
        let mut rm_recs = Vec::new();
        d.records.retain(|r| {
            if let Some(zt) = d.tombstones.zones.get(&r.zone_id) {
                if !r.sync.wins_over(zt) {
                    rm_recs.push((r.id.clone(), zt.clone()));
                    return false;
                }
            }
            true
        });
        for (id, mut t) in rm_recs {
            rev = rev.saturating_add(1);
            t.deleted = true;
            t.local_rev = rev;
            d.tombstones.records.insert(id, t);
            changed = true;
        }
        macro_rules! cascade_tomb {
            ($field:ident) => {
                let mut rm = Vec::new();
                d.$field.retain(|x| {
                    if let Some(zt) = d.tombstones.zones.get(&x.meta.zone_id) {
                        if !x.meta.sync.wins_over(zt) {
                            rm.push((x.meta.id.clone(), zt.clone()));
                            return false;
                        }
                    }
                    true
                });
                for (id, mut t) in rm {
                    rev = rev.saturating_add(1);
                    t.deleted = true;
                    t.local_rev = rev;
                    d.tombstones.$field.insert(id, t);
                    changed = true;
                }
            };
        }
        cascade_tomb!(firewall_rules);
        cascade_tomb!(rate_limits);
        cascade_tomb!(origin_rules);
        cascade_tomb!(certificates);
        cascade_tomb!(spectrum_apps);
        cascade_tomb!(worker_routes);
        cascade_tomb!(redirect_rules);
        cascade_tomb!(transform_rules);
        cascade_tomb!(cache_rules);
        cascade_tomb!(email_rules);
        cascade_tomb!(log_jobs);
        cascade_tomb!(waiting_rooms);
        cascade_tomb!(certificate_packs);
        cascade_tomb!(custom_hostnames);
        cascade_tomb!(api_operations);
        cascade_tomb!(snippets);
        cascade_tomb!(worker_domains);
        cascade_tomb!(access_apps);
    }

    // Bump SOA serial locally when records changed without the zone itself changing.
    if recs_changed || d.records.len() != recs_before {
        let mut rec_zones = HashSet::new();
        for r in &d.records {
            rec_zones.insert(r.zone_id.as_str());
        }
        for z in &mut d.zones {
            if rec_zones.contains(z.id.as_str()) && zones_before.get(&z.id) == Some(&z.sync) {
                z.serial = z.serial.wrapping_add(1);
            }
        }
    }

    d.local_rev = rev;
    Ok(changed)
}

pub fn proxiable(rtype: &str) -> bool {
    matches!(rtype, "A" | "AAAA" | "CNAME" | "NODE")
}

/// The record type of an origin inside the fleet: the content names a node,
/// which connects to an address of its own (`origin.address`, 127.0.0.1 by
/// default). Always proxied; answered in DNS with the edge's addresses like
/// any proxied record; only for zones of the administrators.
pub const NODE: &str = "NODE";

/// Why a zone whose owner is not an administrator may not have an origin.
const RESTRICTED: &str = "this zone belongs to a user who is not an administrator";

/// Is `content` (an IP address) one no public host has: loopback, private,
/// reserved (see crate::edge::upstream::is_private_or_reserved_ip)?
pub fn is_internal_address(content: &str) -> bool {
    content.parse::<std::net::IpAddr>().is_ok_and(crate::edge::upstream::is_private_or_reserved_ip)
}

/// Normalize and validate a record against the zone and its sibling records.
fn validate(d: &Data, zone: &Zone, mut r: RecordInput, exclude: Option<&str>) -> Result<RecordInput, StoreError> {
    r.rtype = r.rtype.trim().to_ascii_uppercase();
    let node = r.rtype == NODE;
    if !node && !wire::SUPPORTED_TYPES.contains(&r.rtype.as_str()) {
        return invalid(format!("unsupported record type '{}'", r.rtype));
    }
    if node && zone.restricted_origins {
        return invalid(format!("{RESTRICTED}: NODE records (origins inside the fleet) are for zones of administrators"));
    }

    let raw = r.name.trim().trim_end_matches('.').to_ascii_lowercase();
    let suffix = format!(".{}", zone.name);
    let fqdn = if raw == "@" || raw == zone.name {
        zone.name.clone()
    } else if raw.ends_with(&suffix) {
        raw
    } else {
        format!("{raw}{suffix}")
    };
    r.name = normalize_name(&fqdn).map_err(StoreError::Invalid)?;
    if r.name.split('.').skip(1).any(|l| l == "*") {
        return invalid("a wildcard '*' is only allowed as the leftmost label");
    }
    let at_apex = r.name == zone.name;

    if !matches!(r.rtype.as_str(), "MX" | "SRV") {
        r.priority = None;
    }
    if node {
        // the name of a node of the fleet
        let name = r.content.trim().to_ascii_lowercase();
        match d.nodes.iter().find(|n| n.name.eq_ignore_ascii_case(&name)) {
            Some(n) => r.content = n.name.to_ascii_lowercase(),
            None if name.is_empty() => return invalid("a NODE record's content is the name of a node of the fleet"),
            None => return invalid(format!("there is no node '{name}' (a NODE record's content is the name of a node of the fleet)")),
        }
        r.proxied = true;
    } else {
        r.content = wire::normalize_content(&r.rtype, &r.content, r.priority).map_err(StoreError::Invalid)?;
    }

    if r.ttl != 1 && !(30..=86400).contains(&r.ttl) {
        return invalid("ttl must be 1 (automatic) or between 30 and 86400");
    }
    if r.proxied && !proxiable(&r.rtype) {
        return invalid(format!("{} records cannot be proxied", r.rtype));
    }
    r.origin = match r.origin.take() {
        Some(origin) => origin.validated()?,
        None => None,
    };
    if r.origin.is_some() && !proxiable(&r.rtype) {
        return invalid(format!("origin options are for records that can be proxied (A, AAAA, CNAME, NODE), not {}", r.rtype));
    }
    if let Some(o) = &r.origin {
        if node && (o.tunnel.is_some() || o.node.is_some()) {
            return invalid("a NODE record already names the node it goes to: origin.tunnel and origin.node are for the other records");
        }
        if !node && o.address.is_some() {
            return invalid("origin.address is for NODE records");
        }
        // origin.node is now a record type of its own; a record that had it
        // keeps it while it is not changed
        let before = exclude.and_then(|id| d.records.iter().find(|o| o.id == id)).and_then(|o| o.origin.as_ref()).and_then(|o| o.node.as_ref());
        if o.node.is_some() && (zone.restricted_origins || o.node.as_ref() != before) {
            return invalid("origin.node is replaced by NODE records: make one, with the node as its content, for this name");
        }
    }
    if zone.restricted_origins && r.proxied && matches!(r.rtype.as_str(), "A" | "AAAA") && is_internal_address(&r.content) {
        return invalid(format!("{RESTRICTED}: a proxied record cannot point at a loopback, private or reserved address ({})", r.content));
    }
    if let Some(id) = r.origin.as_ref().and_then(|o| o.tunnel.as_deref()) {
        if !r.proxied {
            return invalid("origin.tunnel is for proxied records");
        }
        // a tunnel and the zone it serves have the same owner, both ways
        // (crate::tenancy): nobody routes a name to another user's network
        // or another user's name to their own
        match d.tunnels.iter().find(|t| t.id == id) {
            Some(t) if t.owner == zone.owner => {}
            _ => return invalid(format!("origin.tunnel: there is no tunnel '{id}' of this zone's owner")),
        }
    }
    if at_apex && r.rtype == "NS" {
        return invalid("apex NS records are managed by the platform");
    }
    if let Some(c) = &r.comment {
        if c.len() > 500 {
            return invalid("comment exceeds 500 characters");
        }
    }

    let siblings = d
        .records
        .iter()
        .filter(|o| o.zone_id == zone.id && o.name == r.name && Some(o.id.as_str()) != exclude);
    for o in siblings {
        let either_cname = o.rtype == "CNAME" || r.rtype == "CNAME";
        // At the apex a CNAME is flattened into addresses when answering, so
        // it only excludes other sources of addresses (and a second CNAME).
        let both_addresses = [&o.rtype, &r.rtype].iter().all(|t| matches!(t.as_str(), "CNAME" | "A" | "AAAA"));
        // a name goes to nodes of the fleet or to origins elsewhere, not both
        let mixed = [&o.rtype, &r.rtype].iter().all(|t| matches!(t.as_str(), "CNAME" | "A" | "AAAA" | NODE)) && (o.rtype == NODE) != (r.rtype == NODE);
        if mixed {
            return Err(StoreError::Conflict(format!("NODE records cannot coexist with A, AAAA or CNAME records at '{}'", r.name)));
        }
        if either_cname && at_apex && both_addresses {
            return Err(StoreError::Conflict("a CNAME at the zone apex cannot coexist with address records or another CNAME".into()));
        }
        if either_cname && !at_apex {
            return Err(StoreError::Conflict(format!(
                "a CNAME record cannot coexist with other records at '{}'",
                r.name
            )));
        }
        if o.rtype == r.rtype && o.content == r.content && o.priority == r.priority {
            return Err(StoreError::Conflict("an identical record already exists".into()));
        }
    }
    crate::workers::domains::check_record(d, &zone.id, &r.name, &r.rtype)?;
    Ok(r)
}

#[cfg(test)]
pub mod testutil {
    use super::*;

    pub fn temp_store() -> Store {
        let path = std::env::temp_dir().join(format!("fucf-test-{}.json", new_id()));
        Store::open(&path, vec!["ns1.fucf.test".into(), "ns2.fucf.test".into()]).unwrap()
    }

    pub fn rec(name: &str, rtype: &str, content: &str) -> RecordInput {
        RecordInput {
            name: name.into(),
            rtype: rtype.into(),
            content: content.into(),
            ttl: 1,
            priority: if rtype == "MX" { Some(10) } else { None },
            proxied: false,
            comment: None,
            origin: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    #[test]
    fn the_providers_figure_for_a_node_is_stamped_only_when_it_changes() {
        let store = temp_store();
        let node = store.save_node(None, serde_json::json!({ "name": "au", "ipv4": "203.0.113.1" })).unwrap();
        assert!(node.traffic_used_set_at.is_empty());
        let set = store.save_node(Some(&node.id), serde_json::json!({ "traffic_used_gb": 1250, "traffic_used_set_at": "2020-01-01T00:00:00Z" })).unwrap();
        assert!(set.traffic_used_set_at.as_str() > "2026-01-01", "stamped by the store, not by whoever sends it");
        // a form that sends the same figure back, with anything else, keeps the stamp
        let again = store.save_node(Some(&node.id), serde_json::json!({ "traffic_used_gb": 1250, "traffic_used_set_at": "", "rate_limit_mbps": 100 })).unwrap();
        assert_eq!(again.traffic_used_set_at, set.traffic_used_set_at);
        let cleared = store.save_node(Some(&node.id), serde_json::json!({ "traffic_used_gb": null })).unwrap();
        assert!(cleared.traffic_used_set_at.is_empty());
        assert!(store.save_node(Some(&node.id), serde_json::json!({ "traffic_used_gb": -1 })).is_err());
    }

    #[test]
    fn validation_and_persistence() {
        let s = temp_store();
        let z = s.create_zone("Example.COM.").unwrap();
        assert_eq!(z.name, "example.com");
        assert!(matches!(s.create_zone("example.com"), Err(StoreError::Conflict(_))));

        let (_, r) = s.create_record(&z.id, rec("www", "A", "1.2.3.4")).unwrap();
        assert_eq!(r.name, "www.example.com");
        assert!(matches!(s.create_record(&z.id, rec("www", "A", "1.2.3.4")), Err(StoreError::Conflict(_))));
        assert!(matches!(s.create_record(&z.id, rec("www", "CNAME", "x.example.com")), Err(StoreError::Conflict(_))));
        // at the apex a CNAME is allowed (it is flattened), next to anything but addresses
        let (_, apex) = s.create_record(&z.id, rec("@", "CNAME", "x.example.org")).unwrap();
        let (_, mx) = s.create_record(&z.id, rec("@", "MX", "mail.example.com")).unwrap();
        assert!(matches!(s.create_record(&z.id, rec("@", "A", "1.2.3.4")), Err(StoreError::Conflict(_))));
        assert!(matches!(s.create_record(&z.id, rec("@", "CNAME", "y.example.org")), Err(StoreError::Conflict(_))));
        s.delete_record(&z.id, &apex.id).unwrap();
        s.create_record(&z.id, rec("@", "A", "1.2.3.4")).unwrap();
        assert!(matches!(s.create_record(&z.id, rec("@", "CNAME", "x.example.org")), Err(StoreError::Conflict(_))));
        s.delete_record(&z.id, &mx.id).unwrap();
        assert!(matches!(s.create_record(&z.id, rec("a.*.b", "A", "1.1.1.1")), Err(StoreError::Invalid(_))));
        let mut p = rec("mail", "MX", "mx.example.com");
        p.proxied = true;
        assert!(matches!(s.create_record(&z.id, p), Err(StoreError::Invalid(_))));
        // a failed mutation must not bump the serial
        assert_eq!(s.get_zone(&z.id).unwrap().serial, z.serial.wrapping_add(6));

        // updating a record to its own values is not a self-conflict
        s.update_record(&z.id, &r.id, rec("www.example.com", "A", "1.2.3.4")).unwrap();

        // origin options of a proxied record: checked, normalized, and gone when emptied
        let with = |origin: serde_json::Value| {
            let mut input = rec("www", "A", "1.2.3.4");
            (input.proxied, input.origin) = (true, Some(serde_json::from_value(origin).unwrap()));
            s.update_record(&z.id, &r.id, input)
        };
        let saved = with(serde_json::json!({ "sni": " Edge.CDN.example. ", "host_header": "App.Origin.example", "port": 8443 })).unwrap().1.origin.unwrap();
        assert_eq!((saved.sni.as_deref(), saved.host_header.as_deref(), saved.port, saved.scheme.as_deref()), (Some("edge.cdn.example"), Some("app.origin.example"), Some(8443), None));
        assert_eq!(serde_json::to_value(&saved).unwrap(), serde_json::json!({ "sni": "edge.cdn.example", "host_header": "app.origin.example", "port": 8443 }));
        assert_eq!(with(serde_json::json!({ "scheme": "HTTPS" })).unwrap().1.origin.unwrap().scheme.as_deref(), Some("https"));
        for bad in [
            serde_json::json!({ "sni": "not a host" }),
            serde_json::json!({ "host_header": "*.example.com" }),
            serde_json::json!({ "port": 0 }),
            serde_json::json!({ "scheme": "ftp" }),
            serde_json::json!({ "scheme": "http", "sni": "edge.cdn.example" }),
        ] {
            assert!(matches!(with(bad.clone()), Err(StoreError::Invalid(_))), "{bad}");
        }
        assert!(with(serde_json::json!({ "sni": "", "host_header": " ", "scheme": "" })).unwrap().1.origin.is_none(), "nothing set is no options");
        assert!(!serde_json::to_string(&s.get_record(&z.id, &r.id).unwrap().1).unwrap().contains("origin"), "records without options look as they always did");
        let mut txt = rec("note", "TXT", "hello");
        txt.origin = Some(RecordOrigin { sni: Some("edge.cdn.example".into()), ..Default::default() });
        assert!(matches!(s.create_record(&z.id, txt), Err(StoreError::Invalid(_))));
        with(serde_json::json!({ "sni": "edge.cdn.example", "host_header": "app.origin.example" })).unwrap();

        let path = s.path.as_deref().unwrap();
        let reopened = Store::open(path, vec![]).unwrap();
        assert_eq!(reopened.list_records(&z.id).unwrap().1.len(), 2);
        assert_eq!(reopened.get_record(&z.id, &r.id).unwrap().1.origin.unwrap().sni.as_deref(), Some("edge.cdn.example"));
        assert!(reopened.snapshot().find_zone("a.b.example.com").is_some());
        assert!(reopened.snapshot().find_zone("example.org").is_none());
        std::fs::remove_file(path).ok();
    }

    #[tokio::test]
    async fn a_push_carries_only_what_the_node_wrote_itself() {
        let a = temp_store();
        a.set_sync_node_id("sgp".into());
        let b = temp_store();
        b.set_sync_node_id("us2".into());
        let mine = a.create_zone("mine.test").unwrap();
        let ep = a.epoch();
        let before = a.current_rev();
        // b's zone, and b's delete of a zone a had: taken by a, never passed on by a's pushes
        let theirs = b.create_zone("theirs.test").unwrap();
        let gone = b.create_zone("gone.test").unwrap();
        assert!(a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap());
        b.delete_zone(&gone.id).unwrap();
        let since_b = a.current_rev();
        assert!(a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap());
        assert!(a.current_rev() > since_b);

        let only_taken = a.export_own_since_async(before, Some(&ep), "sgp").await.unwrap();
        assert!(!only_taken.full_resync);
        assert!(crate::sync::nothing_in_for_test(&only_taken.payload), "{}", only_taken.payload);
        // what a pull hands out is still everything
        let pulled = a.export_since_async(before, Some(&ep)).await.unwrap();
        let ids: Vec<&str> = pulled.payload["zones"].as_array().unwrap().iter().map(|z| z["id"].as_str().unwrap()).collect();
        assert!(ids.contains(&theirs.id.as_str()));
        assert!(pulled.payload["tombstones"]["zones"].get(&gone.id).is_some());

        // a's own change goes out, and nothing else
        a.delete_zone(&mine.id).unwrap();
        let z = a.create_zone("again.test").unwrap();
        let pushed = a.export_own_since_async(before, Some(&ep), "sgp").await.unwrap();
        let ids: Vec<&str> = pushed.payload["zones"].as_array().unwrap().iter().map(|z| z["id"].as_str().unwrap()).collect();
        assert_eq!(ids, vec![z.id.as_str()]);
        assert!(pushed.payload["tombstones"]["zones"].get(&mine.id).is_some());
        assert!(pushed.payload["tombstones"]["zones"].get(&gone.id).is_none());
        // a peer that is pushed to whole is sent everything
        let whole = a.export_own_since_async(0, None, "sgp").await.unwrap();
        assert!(whole.full_resync);
        assert!(whole.payload["zones"].as_array().unwrap().iter().any(|z| z["id"] == theirs.id.as_str()));
    }

    #[test]
    fn copies_stamped_alike_that_differ_come_to_agree() {
        let a = temp_store();
        a.set_sync_node_id("sgp".into());
        let b = temp_store();
        b.set_sync_node_id("us2".into());
        let z = a.create_zone("alike.test").unwrap();
        let mut input = rec("www", "A", "1.1.1.1");
        input.comment = Some("kept".into());
        let (_, r) = a.create_record(&z.id, input).unwrap();
        assert!(b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock()).unwrap());
        assert!(!a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap());
        assert_eq!(a.version(), b.version());

        // whole pulls both ways until neither takes anything more (a few rounds at most)
        let settle = |a: &Store, b: &Store| {
            for _ in 0..4 {
                let took_b = b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock()).unwrap();
                let took_a = a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap();
                if !took_a && !took_b {
                    return;
                }
            }
            panic!("still taking each other's copies");
        };
        let comment = |s: &Store| s.get_record(&z.id, &r.id).unwrap().1.comment;
        let stamp = |s: &Store| s.get_record(&z.id, &r.id).unwrap().1.sync.version_key().0;

        // b read it with a build that did not know a field: same stamp, less in it
        b.data.lock().unwrap().records.iter_mut().find(|x| x.id == r.id).unwrap().comment = None;
        // the copy with less in it is not taken over the fuller one
        a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap();
        assert_eq!(comment(&a).as_deref(), Some("kept"));
        // the fuller one is taken over it, stamp and all, and the two come to agree
        settle(&a, &b);
        assert_eq!(comment(&b).as_deref(), Some("kept"));
        assert_eq!(stamp(&a), stamp(&b));
        assert_eq!(a.version(), b.version());

        // two copies of one length: the same one is kept on both sides
        let set = |s: &Store, c: &str| s.data.lock().unwrap().records.iter_mut().find(|x| x.id == r.id).unwrap().comment = Some(c.into());
        set(&a, "aaaa");
        set(&b, "bbbb");
        settle(&a, &b);
        assert_eq!(comment(&a).as_deref(), Some("bbbb"));
        assert_eq!(comment(&b).as_deref(), Some("bbbb"));
        assert_eq!(a.version(), b.version());
    }

    #[test]
    fn two_peer_bidirectional_convergence() {
        let a = temp_store();
        a.set_sync_node_id("au".into());
        let b = temp_store();
        b.set_sync_node_id("eu".into());

        let z = a.create_zone("sync.test").unwrap();
        let (_, r1) = a.create_record(&z.id, rec("www", "A", "1.1.1.1")).unwrap();

        // Sync A -> B
        let d_a = a.export_since(0, None).unwrap();
        assert!(b.merge_delta(&d_a, &b.clock()).unwrap());

        // Concurrently B adds R2 and updates R1, while A adds R3
        let (_, r2) = b.create_record(&z.id, rec("api", "A", "2.2.2.2")).unwrap();
        b.update_record(&z.id, &r1.id, rec("www", "A", "1.1.1.9")).unwrap();
        let (_, r3) = a.create_record(&z.id, rec("cdn", "A", "3.3.3.3")).unwrap();

        // Bidirectional sync A <-> B
        let d_b = b.export_since(0, None).unwrap();
        let d_a2 = a.export_since(0, None).unwrap();
        a.merge_delta(&d_b, &a.clock()).unwrap();
        b.merge_delta(&d_a2, &b.clock()).unwrap();

        let (_, recs_a) = a.list_records(&z.id).unwrap();
        let (_, recs_b) = b.list_records(&z.id).unwrap();
        assert_eq!(recs_a.len(), 3);
        assert_eq!(recs_b.len(), 3);
        assert_eq!(a.get_record(&z.id, &r1.id).unwrap().1.content, "1.1.1.9");
        assert_eq!(b.get_record(&z.id, &r1.id).unwrap().1.content, "1.1.1.9");
        assert!(recs_a.iter().any(|r| r.id == r2.id) && recs_b.iter().any(|r| r.id == r3.id));
    }

    #[test]
    fn natural_key_lww_conflict_resolution() {
        let a = temp_store();
        a.set_sync_node_id("au".into());
        let b = temp_store();
        b.set_sync_node_id("eu".into());

        let za = a.create_zone("dup.test").unwrap();
        std::thread::sleep(std::time::Duration::from_millis(5));
        let zb = b.create_zone("dup.test").unwrap();
        assert_ne!(za.id, zb.id);

        let d_a = a.export_since(0, None).unwrap();
        let d_b = b.export_since(0, None).unwrap();
        a.merge_delta(&d_b, &a.clock()).unwrap();
        b.merge_delta(&d_a, &b.clock()).unwrap();

        assert_eq!(a.list_zones().len(), 1);
        assert_eq!(b.list_zones().len(), 1);
        assert_eq!(a.list_zones()[0].id, zb.id);
        assert_eq!(b.list_zones()[0].id, zb.id);
        assert!(a.snapshot().zones.contains_key("dup.test"));
    }

    #[test]
    fn tombstone_delete_and_gc_resync() {
        let a = temp_store();
        a.set_sync_node_id("au".into());
        let b = temp_store();
        b.set_sync_node_id("eu".into());

        let z = a.create_zone("del.test").unwrap();
        let (_, r) = a.create_record(&z.id, rec("gone", "A", "9.9.9.9")).unwrap();
        a.put_worker("w1", Some("export default { fetch() { return new Response('ok'); } }".into()), None).unwrap();

        let d0 = a.export_since(0, None).unwrap();
        b.merge_delta(&d0, &b.clock()).unwrap();
        let cursor_b = d0.to_rev;
        let epoch_a = d0.epoch;
        assert_eq!(b.list_records(&z.id).unwrap().1.len(), 1);

        // Delete record & worker on A
        a.delete_record(&z.id, &r.id).unwrap();
        a.delete_worker("w1").unwrap();

        // Sync incremental tombstones to B
        let d1 = a.export_since(cursor_b, Some(&epoch_a)).unwrap();
        assert!(!d1.full_resync);
        b.merge_delta(&d1, &b.clock()).unwrap();
        assert!(b.list_records(&z.id).unwrap().1.is_empty());
        assert!(b.list_workers().is_empty());

        // Advance tombstone GC on A past cursor_b -> old cursor triggers full_resync
        a.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        let d_gc = a.export_since(cursor_b, Some(&epoch_a)).unwrap();
        assert!(d_gc.full_resync);
    }

    #[test]
    fn restart_persistence_of_sync_state() {
        let s = temp_store();
        s.set_sync_node_id("au".into());
        let z = s.create_zone("persist.test").unwrap();
        let (_, r) = s.create_record(&z.id, rec("a", "A", "1.2.3.4")).unwrap();
        s.delete_record(&z.id, &r.id).unwrap();
        let rev_before = s.current_rev();
        let epoch_before = s.epoch();
        let path = s.path.clone().unwrap();
        drop(s);

        let reopened = Store::open(&path, vec![]).unwrap();
        assert_eq!(reopened.current_rev(), rev_before);
        assert_eq!(reopened.epoch(), epoch_before);
        assert!(reopened.data.lock().unwrap().tombstones.records.contains_key(&r.id));
        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn incremental_cursor_delta_size() {
        let s = temp_store();
        s.set_sync_node_id("au".into());
        let mut last_z = String::new();
        for i in 0..50 {
            last_z = s.create_zone(&format!("z{i}.test")).unwrap().id;
        }
        let prev_rev = s.current_rev();
        s.create_record(&last_z, rec("www", "A", "1.2.3.4")).unwrap();
        let delta = s.export_since(prev_rev, Some(&s.epoch())).unwrap();
        assert!(!delta.full_resync);
        let payload: ConfigDeltaPayload = serde_json::from_value(delta.payload).unwrap();
        assert_eq!(payload.zones.len(), 1, "only touched zone emitted");
        assert_eq!(payload.records.len(), 1, "only new record emitted");
    }

    #[tokio::test]
    async fn an_ephemeral_store_says_when_it_has_a_configuration() {
        let wait = std::time::Duration::from_millis(50);
        let peer = temp_store();
        peer.create_zone("example.com").unwrap();
        let delta = peer.export_since(0, None).unwrap();
        let store = Store::open_ephemeral(vec![]);
        assert!(!store.filled(wait).await, "nothing yet");
        let (waiting, _) = tokio::join!(store.filled(std::time::Duration::from_secs(10)), async {
            tokio::time::sleep(wait).await;
            store.merge_delta_async(&delta).await.unwrap();
        });
        assert!(waiting && store.filled(wait).await);
    }

    #[test]
    fn ephemeral_store_rejects_writes_and_writes_no_files() {
        let peer = temp_store();
        peer.set_sync_node_id("au".into());
        let z = peer.create_zone("accel.test").unwrap();
        peer.create_record(&z.id, rec("www", "A", "1.2.3.4")).unwrap();

        let accel = Store::open_ephemeral(vec![]);
        assert!(accel.is_read_only());
        assert!(matches!(accel.create_zone("nope.test"), Err(StoreError::ReadOnly)));
        let delta = peer.export_since(0, None).unwrap();
        assert!(accel.merge_delta(&delta, &accel.clock()).unwrap());
        assert!(accel.snapshot().find_zone("www.accel.test").is_some());
    }

    /// A peer with a zone, two firewall rules, a Worker with a route and an
    /// IP list, and an accelerate node that has taken all of it.
    /// A Worker that still takes a zone's mail stays: whoever made one of its
    /// name afterwards would get that mail.
    #[tokio::test]
    async fn a_worker_that_an_email_rule_names_is_not_deleted() {
        use crate::items::EmailRule;
        let path = std::env::temp_dir().join(format!("fucf-mailworker-{}.json", uuid::Uuid::new_v4().simple()));
        let store = Store::open(&path, Vec::new()).unwrap();
        let zone = store.create_zone("mail.example").unwrap();
        store.change_worker_async(None, "inbox", WorkerChange { script: Some("export default {}".into()), ..Default::default() }).await.unwrap();
        let rule = store.save_item::<EmailRule>(&zone.id, None, serde_json::json!({ "address": "a", "action": "worker", "worker": "inbox" }), true).unwrap();
        assert!(matches!(store.delete_worker_async("inbox").await, Err(StoreError::Conflict(m)) if m.contains("e-mail rule")));
        store.delete_item::<EmailRule>(&zone.id, &rule.meta.id).unwrap();
        assert!(store.delete_worker_async("inbox").await.is_ok());
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn forwarding_destinations_are_adopted_once_then_need_their_link() {
        use crate::items::EmailRule;
        let path = std::env::temp_dir().join(format!("fucf-test-{}.json", new_id()));
        let store = Store::open(&path, vec![]).unwrap();
        let admins = store.create_zone("example.com").unwrap();
        let theirs = store.create_zone("example.org").unwrap();
        store.set_zone_owner_async(&theirs.id, Some("u1".into()), false).await.unwrap();
        store.save_item::<EmailRule>(&admins.id, None, serde_json::json!({ "address": "a", "destinations": ["Boss@Mail.example", "x@y.example"] }), true).unwrap();
        store.save_item::<EmailRule>(&theirs.id, None, serde_json::json!({ "address": "b", "destinations": ["x@y.example"] }), true).unwrap();
        assert!(store.list_email_addresses().is_empty() && !store.is_verified_destination(None, "x@y.example"), "a new node adopts nothing");
        drop(store);
        // as written by a version before destinations were verified
        let mut old: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("email_destinations_adopted");
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let store = Store::open(&path, vec![]).unwrap();
        assert!(store.is_verified_destination(None, "boss@mail.example") && store.is_verified_destination(None, "X@y.example"));
        assert!(store.is_verified_destination(Some("u1"), "x@y.example") && !store.is_verified_destination(Some("u1"), "boss@mail.example"), "each for its zone's owner");
        assert_eq!(store.list_email_addresses().len(), 3);
        let once = store.list_email_addresses();
        store.delete_email_address_async(&crate::mail_addresses::id_of(Some("u1"), "x@y.example")).await.unwrap();
        drop(store);
        let store = Store::open(&path, vec![]).unwrap();
        assert!(!store.is_verified_destination(Some("u1"), "x@y.example"), "only once");
        assert_eq!(store.list_email_addresses().len(), 2);
        assert!(once.iter().all(|a| a.id == crate::mail_addresses::id_of(a.owner.as_deref(), &a.email)), "the same ids on every node");

        // a new one waits for its link; asking again soon sends none
        let (a, token) = store.request_email_address_async(Some("u1".into()), "new@y.example".into(), false, 1000).await.unwrap();
        let token = token.unwrap();
        assert!(!a.is_verified() && !store.is_verified_destination(Some("u1"), "new@y.example"));
        assert!(store.request_email_address_async(Some("u1".into()), "NEW@y.example".into(), false, 1100).await.unwrap().1.is_none());
        assert!(store.verify_email_address_async(&a.id, "wrong", 1200).await.is_err());
        assert!(store.verify_email_address_async(&a.id, &token, 1000 + crate::mail_addresses::LINK_VALID_SECS + 1).await.is_err(), "too old");
        // a peer gets it, and the link works on whichever node it is followed
        let peer = temp_store();
        assert!(peer.merge_delta(&store.export_since(0, None).unwrap(), &peer.clock()).unwrap());
        assert!(peer.verify_email_address_async(&a.id, &token, 1300).await.unwrap().is_verified());
        assert!(store.merge_delta(&peer.export_since(0, None).unwrap(), &store.clock()).unwrap());
        assert!(store.is_verified_destination(Some("u1"), "new@y.example"));
        assert!(store.verify_email_address_async(&a.id, &token, 1400).await.unwrap().is_verified(), "a second click changes nothing");
        assert!(store.get_email_address(&a.id).unwrap().token_sha256.is_none(), "the link is spent");
        // what cannot be a destination
        assert!(store.request_email_address_async(None, "not an address".into(), false, 0).await.is_err());
        store.update_setting(&admins.id, "email_routing", serde_json::json!(true)).unwrap();
        assert!(store.request_email_address_async(None, "me@sub.example.com".into(), false, 0).await.is_err(), "mail routed here would go in circles");
        // an administrator's word
        let b = store.request_email_address_async(None, "trusted@y.example".into(), true, 0).await.unwrap();
        assert!(b.0.is_verified() && b.1.is_none());
        assert!(!store.set_email_address_verified_async(&b.0.id, false).await.unwrap().is_verified());
    }

    async fn peer_and_accelerate_node() -> (Store, Store, String) {
        let peer = temp_store();
        peer.set_sync_node_id("au".into());
        let z = peer.create_zone("accel.test").unwrap();
        for e in ["ip.src eq 192.0.2.1", "ip.src eq 192.0.2.2"] {
            peer.save_item::<FirewallRule>(&z.id, None, serde_json::json!({ "expression": e, "action": "block" }), true).unwrap();
        }
        peer.put_worker("w1", Some("export default { fetch() { return new Response('ok'); } }".into()), None).unwrap();
        peer.save_item::<WorkerRoute>(&z.id, None, serde_json::json!({ "pattern": "accel.test/*", "script": "w1" }), true).unwrap();
        crate::lists::create(&peer, serde_json::json!({ "name": "office", "kind": "ip" })).await.unwrap();
        let accel = Store::open_ephemeral(vec![]);
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        let d = accel.data.lock().unwrap().clone();
        assert_eq!((d.firewall_rules.len(), d.worker_routes.len(), d.ip_lists.len(), d.workers.len()), (2, 1, 1, 1));
        (peer, accel, z.id)
    }

    #[tokio::test]
    async fn a_full_resync_drops_on_an_accelerate_node_what_was_deleted_in_every_collection() {
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        let gone = peer.items::<FirewallRule>(&zone).unwrap()[1].meta.id.clone();
        peer.delete_item::<FirewallRule>(&zone, &gone).unwrap();
        let route = peer.items::<WorkerRoute>(&zone).unwrap()[0].meta.id.clone();
        peer.delete_item::<WorkerRoute>(&zone, &route).unwrap();
        // the tombstones are gone too: only the full snapshot can tell
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        let full = peer.export_since(0, None).unwrap();
        assert!(full.full_resync && full.payload["tombstones"]["firewall_rules"].as_object().is_none_or(|t| t.is_empty()));
        assert!(accel.merge_delta(&full, &accel.clock()).unwrap());
        let d = accel.data.lock().unwrap().clone();
        assert_eq!(d.firewall_rules.len(), 1);
        assert_ne!(d.firewall_rules[0].meta.id, gone);
        assert!(d.worker_routes.is_empty(), "the deleted route is gone");
        // what is still there stays, the empty collection included in the snapshot's list
        assert_eq!((d.zones.len(), d.workers.len(), d.ip_lists.len()), (1, 1, 1));
        // the same snapshot again changes nothing
        assert!(!accel.merge_delta(&full, &accel.clock()).unwrap());
    }

    #[tokio::test]
    async fn snippets_replicate_and_a_full_resync_drops_one_whose_tombstone_is_gone() {
        use crate::workers::snippets::Snippet;
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        for name in ["keep", "drop"] {
            peer.save_item::<Snippet>(&zone, None, serde_json::json!({ "name": name, "script": "export default {};" }), true).unwrap();
        }
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        assert_eq!(accel.snapshot().zones["accel.test"].snippets.len(), 2, "served on the accelerate node");
        let gone = peer.items::<Snippet>(&zone).unwrap().into_iter().find(|s| s.name == "drop").unwrap().meta.id;
        peer.delete_item::<Snippet>(&zone, &gone).unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        let left: Vec<String> = accel.items::<Snippet>(&zone).unwrap().into_iter().map(|s| s.name).collect();
        assert_eq!(left, ["keep"]);
        // and deleting the zone takes its snippets with it
        peer.delete_zone(&zone).unwrap();
        assert!(peer.data.lock().unwrap().snippets.is_empty());
    }

    /// Every kind of secret crate::withheld takes out, planted in a peer's
    /// configuration with a value that says what it is.
    async fn plant_secrets(peer: &Store, zone: &str) {
        use crate::edge::access::keys::AccessSettings;
        let settings = AccessSettings { issuer: "https://idp.example.com".into(), client_id: "fucf".into(), client_secret: "test-only-secret-access".into(), ..Default::default() };
        peer.set_access_settings_async(move |_| Ok(settings)).await.unwrap();
        peer.save_item::<TransformRule>(zone, None, serde_json::json!({ "expression": "", "set_request_headers": { "x-origin-auth": "test-only-secret-header" } }), true).unwrap();
        let vars = BTreeMap::from([("API_TOKEN".to_string(), "test-only-secret-var".to_string()), ("GREETING".to_string(), "hello".to_string())]);
        peer.put_worker("w2", Some("export default {};".into()), Some(vars)).unwrap();
        let zone = zone.to_string();
        peer.mutate_async(move |d, clock, node| {
            let sync = stamp_next(d, clock, node, false);
            let z = d.zones.iter_mut().find(|z| z.id == zone).unwrap();
            z.dnssec = Some(crate::dns::dnssec::DnssecConfig { enabled: true, algorithm: 13, flags: 257, key_tag: 1, public_key_b64: String::new(), private_key_pkcs8_b64: "test-only-secret-dnssec".into(), digest: String::new(), ds_record: String::new() });
            z.email_dkim = Some(crate::dkim::DkimKey { selector: "s1".into(), private_key: "test-only-secret-dkim".into() });
            z.origin_ca = Some(crate::origin_ca::OriginCa { certificate: "c".into(), private_key: "test-only-secret-ca".into(), common_name: "ca".into(), created_on: now() });
            let key = crate::edge::signedurl::SigningKey { id: "k1".into(), secret: "test-only-secret-url".into(), state: "active".into(), created_on: now(), modified_on: now() };
            z.signed_urls = Some(crate::edge::signedurl::SignedUrls { keys: vec![key], paths: vec!["/private/*".into()] });
            z.sync = sync.clone();
            let mut hyperdrive = crate::workers::hyperdrive::HyperdriveConfig { id: "h1".into(), name: "db".into(), ..Default::default() };
            hyperdrive.origin.password = "test-only-secret-hyperdrive".into();
            hyperdrive.sync = sync.clone();
            d.hyperdrive_configs.push(hyperdrive);
            let mut service = crate::workers::auth_service::AuthService { id: crate::workers::auth_service::ID.into(), host: "auth.accel.test".into(), ..Default::default() };
            service.secrets.insert("GITHUB_CLIENT_SECRET".into(), "test-only-secret-auth".into());
            service.sync = sync.clone();
            d.auth_services.push(service);
            let channel = serde_json::json!({ "id": "c1", "name": "ops", "kind": "telegram", "url": "https://hooks.example.com/test-only-secret-hook", "bot_token": "test-only-secret-bot", "chat_id": "1", "created_on": now(), "modified_on": now() });
            let mut channel: crate::alerts::AlertChannel = serde_json::from_value(channel).unwrap();
            channel.sync = sync.clone();
            d.alert_channels.push(channel);
            let instance = serde_json::json!({ "workflow": "wf", "id": "i1", "status": "complete", "params": { "card": "test-only-secret-params" }, "steps": [], "output": "test-only-secret-output", "error": null, "source": "api", "failures": 0, "executions": 1, "wake_ms": 0, "lease_node": "", "lease_until_ms": 0, "created_ms": 1, "started_ms": 1, "ended_ms": 1, "modified_ms": 1 });
            let mut instance: crate::workers::workflows::Instance = serde_json::from_value(instance).unwrap();
            instance.sync = sync;
            d.workflow_instances.push(instance);
            Ok(())
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn an_accelerate_node_with_a_credential_is_sent_no_secret_and_its_version_counts_as_in_step() {
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        assert_eq!(accel.version(), peer.version(), "before: the whole configuration, the same version");
        plant_secrets(&peer, &zone).await;
        let full = serde_json::to_string(&peer.export_since(0, None).unwrap()).unwrap();
        assert_eq!(full.matches("test-only-secret").count(), 13, "the whole configuration holds them all: {full}");

        // what such a node gets: none of them, and everything else
        let delta = peer.export_withheld_since_async(0, None).await.unwrap();
        let sent = serde_json::to_string(&delta).unwrap();
        assert!(!sent.contains("test-only-secret"), "{sent}");
        assert!(accel.merge_delta(&delta, &accel.clock()).unwrap());
        let copy = serde_json::to_string(&*accel.data.lock().unwrap()).unwrap();
        assert!(!copy.contains("test-only-secret"));
        let snap = accel.snapshot();
        assert_eq!(snap.workers["w2"].vars["GREETING"], "hello", "a variable that is no secret is kept");
        assert!(snap.workers["w2"].vars["API_TOKEN"].is_empty());
        assert!(crate::withheld::worker_needs_full_node(&snap.workers["w2"]) && !crate::withheld::worker_needs_full_node(&snap.workers["w1"]));
        assert!(crate::withheld::withheld_origin_headers(&snap.zones["accel.test"].transforms, &[]));
        // Access: the accelerate node checks what a full node signed, and signs nothing
        let claims = serde_json::json!({ "sub": "someone" });
        let token = peer.snapshot().access_keys.sign_jws(&claims).unwrap();
        assert_eq!(snap.access_keys.verify_jws(&token, crate::edge::access::unix_now()), Some(claims));
        assert!(snap.access_keys.current().is_none() && snap.access_keys.sign_jws(&serde_json::json!({})).is_none());
        assert!(snap.access_keys.seal("purpose", &1).is_none());

        // its version is the one the peer works out for such a copy, which stands for the peer's
        let (current, withheld) = peer.withheld_version_async().await;
        assert_eq!((current.as_str(), accel.version()), (peer.version().as_str(), withheld.clone()));
        assert_ne!(withheld, current);
        // and the same again changes nothing: it does not sync over and over
        assert!(!accel.merge_delta(&peer.export_withheld_since_async(0, None).await.unwrap(), &accel.clock()).unwrap());
        assert_eq!(accel.version(), withheld);
        let mut d = accel.data.lock().unwrap().clone();
        crate::withheld::config(&mut d);
        assert_eq!(fingerprint(&d), withheld, "taking out twice changes nothing");
    }

    /// A zone's `non_secret_request_headers`: such a node holds those values,
    /// gets them when a name is listed and loses them when it is taken off,
    /// and its version stays the one the peer works out.
    #[tokio::test]
    async fn the_request_headers_a_zone_says_are_no_secret_reach_an_accelerate_node_and_go_again() {
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        let headers = serde_json::json!({ "x-origin-auth": "test-only-secret-header", "x-tenant": "acme" });
        peer.save_item::<TransformRule>(&zone, None, serde_json::json!({ "expression": "", "set_request_headers": headers }), true).unwrap();
        async fn sync(peer: &Store, accel: &Store, since: u64) {
            let delta = peer.export_withheld_since_async(since, Some(&peer.epoch())).await.unwrap();
            accel.merge_delta(&delta, &accel.clock()).unwrap();
        }
        let held = |accel: &Store, name: &str| accel.data.lock().unwrap().transform_rules[0].set_request_headers[name].clone();
        sync(&peer, &accel, 0).await;
        assert_eq!((held(&accel, "x-origin-auth"), held(&accel, "x-tenant")), (String::new(), String::new()));
        for (listed, tenant) in [(serde_json::json!(["X-Tenant"]), "acme"), (serde_json::json!([]), "")] {
            let since = peer.current_rev();
            peer.update_setting(&zone, "non_secret_request_headers", listed).unwrap();
            sync(&peer, &accel, since).await;
            assert_eq!((held(&accel, "x-origin-auth"), held(&accel, "x-tenant")), (String::new(), tenant.to_string()));
            let (_, withheld) = peer.withheld_version_async().await;
            assert_eq!(accel.version(), withheld);
            let mut d = accel.data.lock().unwrap().clone();
            crate::withheld::config(&mut d);
            assert_eq!(fingerprint(&d), withheld, "taking out twice changes nothing");
        }
    }

    #[tokio::test]
    async fn access_apps_settings_and_keys_replicate_and_the_newest_settings_win() {
        use crate::edge::access::app::AccessApp;
        use crate::edge::access::keys::AccessSettings;
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        for (name, path) in [("keep", "/admin"), ("drop", "/old")] {
            peer.save_item::<AccessApp>(&zone, None, serde_json::json!({ "name": name, "domain": "accel.test", "paths": [path], "include": { "everyone": true } }), true).unwrap();
        }
        let settings = AccessSettings { issuer: "https://idp.example.com".into(), client_id: "fucf".into(), client_secret: "test-only-secret".into(), ..Default::default() };
        peer.set_access_settings_async(move |_| Ok(settings)).await.unwrap();
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        assert_eq!(accel.snapshot().zones["accel.test"].access.len(), 2, "enforced on the accelerate node");
        assert_eq!(accel.access_settings().unwrap().client_secret, "test-only-secret");
        assert_eq!(accel.access_keys(), peer.access_keys(), "one signing key for the fleet");
        assert!(!accel.snapshot().access_keys.keys.is_empty());

        // a newer change wins, an older one does not come back
        peer.set_access_settings_async(|s| Ok(AccessSettings { client_id: "newer".into(), ..s.cloned().unwrap() })).await.unwrap();
        let rotated = peer.rotate_access_keys_async(600).await.unwrap();
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        assert_eq!(accel.access_settings().unwrap().client_id, "newer");
        assert_eq!(accel.access_keys().unwrap().keys, rotated.keys);
        assert!(!accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap(), "nothing new the second time");

        // deletions travel, and a full resync drops what lost its tombstone
        let gone = peer.items::<AccessApp>(&zone).unwrap().into_iter().find(|a| a.name == "drop").unwrap().meta.id;
        peer.delete_item::<AccessApp>(&zone, &gone).unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        let left: Vec<String> = accel.items::<AccessApp>(&zone).unwrap().into_iter().map(|a| a.name).collect();
        assert_eq!(left, ["keep"]);
        peer.delete_zone(&zone).unwrap();
        assert!(peer.data.lock().unwrap().access_apps.is_empty());
    }

    #[tokio::test]
    async fn the_deployment_settings_replicate_and_leave_an_unset_configuration_as_it_was() {
        use crate::deployment::{Deployment, NameServer};
        let a = temp_store();
        a.set_sync_node_id("au".into());
        let b = temp_store();
        b.set_sync_node_id("us".into());
        // unset, nothing of them is written: the version an older node works out stays the same
        assert!(serde_json::to_value(&*a.data.lock().unwrap()).unwrap().get("deployment").is_none());
        assert!(!a.export_since(0, None).unwrap().payload.to_string().contains("deployment"));

        // a save that changes nothing leaves it unset
        let version = a.version();
        a.set_deployment_async(|_, dep| Ok(dep), false).await.unwrap();
        assert!(a.data.lock().unwrap().deployment.is_none());
        assert_eq!(a.version(), version);

        a.save_node(None, serde_json::json!({ "name": "au", "ipv4": "192.0.2.1" })).unwrap();
        let ns = NameServer { host: "ns1.example.com".into(), node: "au".into(), family: "both".into() };
        a.set_deployment_async(move |_, dep| Ok(Deployment { brand: "My Edge".into(), name_servers: Some(vec![ns]), ..dep }), false).await.unwrap();
        assert!(b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock()).unwrap());
        assert_eq!(b.deployment().brand(), "My Edge");
        assert_eq!(b.name_servers(), ["ns1.example.com"]);
        assert_eq!(b.snapshot().deployment.ns_addrs["ns1.example.com"].v4, ["192.0.2.1".parse::<std::net::Ipv4Addr>().unwrap()]);
        assert_eq!(a.version(), b.version());
        assert!(!b.merge_delta(&a.export_since(0, None).unwrap(), &b.clock()).unwrap(), "nothing new the second time");

        // the newer change wins both ways; saving the same again stamps nothing
        b.set_deployment_async(|_, dep| Ok(Deployment { brand: String::new(), ..dep }), false).await.unwrap();
        let rev = b.data.lock().unwrap().deployment.as_ref().unwrap().sync.clone();
        b.set_deployment_async(|_, dep| Ok(dep), false).await.unwrap();
        assert_eq!(b.data.lock().unwrap().deployment.as_ref().unwrap().sync, rev);
        assert!(a.merge_delta(&b.export_since(0, None).unwrap(), &a.clock()).unwrap());
        assert_eq!(a.deployment().brand(), crate::deployment::DEFAULT_BRAND);
        assert_eq!(a.name_servers(), ["ns1.example.com"]);
        assert_eq!(a.version(), b.version());
    }

    #[tokio::test]
    async fn hyperdrive_configs_replicate_with_their_password_and_a_bound_one_is_not_deleted() {
        let (peer, accel, _) = peer_and_accelerate_node().await;
        let origin = |host: &str| serde_json::json!({ "scheme": "postgres", "host": host, "port": 5432, "database": "shop", "user": "app", "password": "test-only-password" });
        let keep = peer.save_hyperdrive_config_async(None, serde_json::json!({ "name": "keep", "origin": origin("db.example.com") }), false, false).await.unwrap();
        let drop = peer.save_hyperdrive_config_async(None, serde_json::json!({ "name": "drop", "origin": origin("db.example.net") }), false, false).await.unwrap();
        assert!(matches!(
            peer.save_hyperdrive_config_async(None, serde_json::json!({ "name": "keep", "origin": origin("db.example.org") }), false, false).await,
            Err(StoreError::Conflict(_))
        ));
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        // the nodes that pool connections need the password itself
        assert_eq!(accel.get_hyperdrive_config(&keep.id).unwrap().origin.password, "test-only-password");
        assert_eq!(accel.list_hyperdrive_configs().len(), 2);

        // bound to a Worker, a config stays until the binding goes
        peer.put_worker_async("hd", Some("export default {};".into()), None).await.unwrap();
        let bound = BTreeMap::from([("DB".to_string(), keep.id.clone())]);
        peer.patch_worker_bindings_async("hd", None, None, None, Some(bound), None, None).await.unwrap();
        assert!(matches!(peer.delete_hyperdrive_config_async(&keep.id).await, Err(StoreError::Conflict(_))));

        // a deletion travels as a tombstone, and a full resync after its GC drops it too
        peer.delete_hyperdrive_config_async(&drop.id).await.unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        let left: Vec<String> = accel.list_hyperdrive_configs().into_iter().map(|c| c.name).collect();
        assert_eq!(left, ["keep"]);
        assert_eq!(accel.get_worker("hd").unwrap().hyperdrive_bindings["DB"], keep.id);
    }

    #[tokio::test]
    async fn tunnels_replicate_with_their_digest_and_a_deletion_travels() {
        let (peer, accel, _) = peer_and_accelerate_node().await;
        let (_, digest) = crate::tunnel::new_secret();
        let body = |name: &str| serde_json::json!({ "name": name, "connect_host": "edge.example.com", "ingress": [{ "hostname": "app.accel.test", "service": "http://127.0.0.1:8080" }] });
        let keep = peer.save_tunnel_async(None, None, body("keep"), Some(digest.clone())).await.unwrap();
        let drop = peer.save_tunnel_async(None, None, body("drop"), Some(digest.clone())).await.unwrap();
        assert!(matches!(peer.save_tunnel_async(None, None, body("keep"), Some(digest.clone())).await, Err(StoreError::Conflict(_))));
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        // every node checks a client's secret against the digest, and routes by the rules
        let there = accel.get_tunnel(&keep.id).unwrap();
        assert_eq!((there.secret_sha256.as_str(), there.ingress.len()), (digest.as_str(), 1));
        assert_eq!(accel.snapshot().tunnels.len(), 2);
        peer.delete_tunnel_async(&drop.id).await.unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        let left: Vec<String> = accel.list_tunnels().into_iter().map(|t| t.name).collect();
        assert_eq!(left, ["keep"]);
    }

    #[tokio::test]
    async fn the_vulnerability_patches_replicate_and_old_state_without_them_still_loads() {
        let (peer, accel, _) = peer_and_accelerate_node().await;
        peer.update_vuln_config_async(|c| c.set_override("CVE-2021-41773", &serde_json::json!({ "enabled": false })).map(|_| ())).await.unwrap();
        let rule = crate::vulnpatch::VulnRule {
            id: "CVE-2021-41773".into(),
            cve: "CVE-2021-41773".into(),
            description: "Apache 2.4.49 - Path Traversal".into(),
            severity: "high".into(),
            cvss: Some(7.5),
            cvss_vector: String::new(),
            kev: true,
            kev_date: "2021-11-03".into(),
            confidence: "high".into(),
            template: "CVE-2021-41773".into(),
            source: "https://templates.example.com/x.yaml".into(),
            added: 1,
            fetched: 1,
            signatures: vec![crate::vulnpatch::Signature { method: "GET".into(), path: vec!["/icons/../etc/passwd".into()], tokens: vec![] }],
        };
        peer.put_vuln_rule_set_async(crate::vulnpatch::VulnRuleSet { version: 3, rules: vec![rule], ..Default::default() }).await.unwrap();
        assert!(peer.snapshot().vuln_patches.is_some());
        assert!(accel.merge_delta(&peer.export_since(0, None).unwrap(), &accel.clock()).unwrap());
        assert_eq!(accel.vuln_rule_set().version, 3);
        assert!(accel.vuln_config().overrides.contains_key("CVE-2021-41773"));
        assert!(accel.snapshot().vuln_patches.is_some(), "the accelerate node evaluates them too");
        // state written before they existed has neither collection nor zone setting
        let mut old = serde_json::to_value(&*peer.data.lock().unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("vuln_configs");
        old.as_object_mut().unwrap().remove("vuln_rule_sets");
        old["zones"][0]["settings"].as_object_mut().unwrap().remove("vuln_patches");
        let back: Data = serde_json::from_value(old).unwrap();
        assert!(back.vuln_rule_sets.is_empty() && back.vuln_configs.is_empty());
        assert_eq!(back.zones[0].settings.vuln_patches, "default");
        // and a node that has none writes none (the configuration version stays the old one)
        let fresh = serde_json::to_value(Data::default()).unwrap();
        assert!(fresh.get("vuln_configs").is_none() && fresh.get("vuln_rule_sets").is_none());
    }

    #[tokio::test]
    async fn a_full_snapshot_lists_every_collection_it_covers() {
        let (peer, _, _) = peer_and_accelerate_node().await;
        let full = peer.export_since(0, None).unwrap();
        let payload: ConfigDeltaPayload = serde_json::from_value(full.payload.clone()).unwrap();
        assert_eq!(payload.collections, SNAPSHOT_COLLECTIONS.map(String::from).to_vec());
        // every name is a field of the payload (unknown keys are ignored, so a
        // misspelt one would take any value; a field refuses a number)
        for name in SNAPSHOT_COLLECTIONS {
            let mut one = serde_json::Map::new();
            one.insert(name.to_string(), serde_json::json!(7));
            assert!(serde_json::from_value::<ConfigDeltaPayload>(serde_json::Value::Object(one)).is_err(), "'{name}' is not a field of the payload");
        }
        assert!(serde_json::from_value::<ConfigDeltaPayload>(serde_json::json!({ "no_such_collection": 7 })).is_ok());
        // an incremental delta lists none: it is not the whole truth of anything
        let since = peer.export_since(peer.current_rev(), Some(&peer.epoch())).unwrap();
        assert!(!since.full_resync && since.payload.get("collections").is_none());
    }

    #[tokio::test]
    async fn an_older_sender_does_not_wipe_a_collection_it_does_not_know() {
        let (peer, accel, zone) = peer_and_accelerate_node().await;
        // as a sender from before the list of collections, that has never heard of IP lists
        // or Workers routes, and whose firewall rules are one fewer
        let gone = peer.items::<FirewallRule>(&zone).unwrap()[1].meta.id.clone();
        peer.delete_item::<FirewallRule>(&zone, &gone).unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        let mut full = peer.export_since(0, None).unwrap();
        let o = full.payload.as_object_mut().unwrap();
        for key in ["collections", "ip_lists", "worker_routes"] {
            o.remove(key);
        }
        assert!(accel.merge_delta(&full, &accel.clock()).unwrap());
        let d = accel.data.lock().unwrap().clone();
        assert_eq!(d.ip_lists.len(), 1, "not wiped");
        assert_eq!(d.worker_routes.len(), 1, "not wiped");
        assert_eq!(d.firewall_rules.len(), 1, "what it did send is reconciled");
        assert_eq!(d.zones.len(), 1);

        // but the collections such senders always covered are reconciled even when empty
        let mut empty = full.clone();
        let o = empty.payload.as_object_mut().unwrap();
        o.remove("workers");
        assert!(accel.merge_delta(&empty, &accel.clock()).unwrap());
        assert!(accel.list_workers().is_empty());
    }

    #[tokio::test]
    async fn a_new_sender_that_does_not_list_a_collection_leaves_it_alone() {
        let (peer, accel, _) = peer_and_accelerate_node().await;
        // a newer kind of sender that lists its collections, IP lists not among them
        let mut full = peer.export_since(0, None).unwrap();
        let o = full.payload.as_object_mut().unwrap();
        o.remove("ip_lists");
        let listed: Vec<&str> = SNAPSHOT_COLLECTIONS.iter().copied().filter(|c| *c != "ip_lists").collect();
        o.insert("collections".into(), serde_json::json!(listed));
        accel.merge_delta(&full, &accel.clock()).unwrap();
        assert_eq!(accel.data.lock().unwrap().ip_lists.len(), 1);
        // and one that lists IP lists but sends none has deleted them all
        full.payload.as_object_mut().unwrap().insert("collections".into(), serde_json::json!(SNAPSHOT_COLLECTIONS.as_slice()));
        assert!(accel.merge_delta(&full, &accel.clock()).unwrap());
        assert!(accel.data.lock().unwrap().ip_lists.is_empty());
    }

    #[tokio::test]
    async fn a_peer_does_not_drop_what_a_full_snapshot_lacks() {
        // a peer writes its own changes: what it has and the sender has not is news for the sender
        let (peer, _, zone) = peer_and_accelerate_node().await;
        let other = temp_store();
        other.set_sync_node_id("eu".into());
        assert!(other.merge_delta(&peer.export_since(0, None).unwrap(), &other.clock()).unwrap());
        let gone = peer.items::<FirewallRule>(&zone).unwrap()[1].meta.id.clone();
        peer.delete_item::<FirewallRule>(&zone, &gone).unwrap();
        peer.force_tombstone_gc_for_test(DURABLE_TOMBSTONE_TTL_MS + 10_000);
        other.merge_delta(&peer.export_since(0, None).unwrap(), &other.clock()).unwrap();
        assert_eq!(other.items::<FirewallRule>(&zone).unwrap().len(), 2);
    }

    #[test]
    fn a_users_zone_never_takes_in_the_names_of_the_fleet() {
        let names = vec!["cdn.example.com".to_string(), "panel.example.com".to_string()];
        for name in ["example.com", "cdn.example.com", "x.cdn.example.com", "panel.example.com", "com"] {
            assert!(overlaps_names(&names, name), "{name}");
        }
        for name in ["example.org", "shop.example.com", "notcdn.example.com", "xample.com"] {
            assert!(!overlaps_names(&names, name), "{name}");
        }
    }


    /// The fingerprint as every earlier build made it: a copy with the
    /// node-local fields reset, written out whole.
    fn fingerprint_of_a_copy(data: &Data) -> String {
        let mut normalized = data.clone();
        normalized.epoch.clear();
        normalized.local_rev = 0;
        normalized.gc_floor_rev = 0;
        normalized.email_destinations_adopted = false;
        let bytes = serde_json::to_vec(&normalized).unwrap();
        ring::digest::digest(&ring::digest::SHA256, &bytes).as_ref()[..12].iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn leftover_projections_of_a_deleted_node_do_not_set_the_version_apart() {
        let gfw = crate::gfw::GfwStatus { v4_tcp: Some(true), checked_at: "2026-12-20T00:00:00Z".into(), ..Default::default() };
        let store = temp_store();
        let kept = store.save_node(None, serde_json::json!({ "name": "kept", "ipv4": "192.0.2.1" })).unwrap();
        let mut d = store.data.lock().unwrap().clone();
        d.node_telemetry.insert("au".into(), NodeTelemetry { node: "au".into(), gfw: Some(gfw.clone()), ..Default::default() });
        sync_telemetry_projections(&mut d);
        let clean = fingerprint(&d);
        // what a node that took the deletions by sync was left with: entries
        // of a node whose telemetry was deleted, and of one not configured at all
        let mut left = d.clone();
        left.gfw_status.insert("my".into(), gfw.clone());
        left.tombstones.node_telemetry.insert("my".into(), SyncMeta { updated_ms: 1, node: "au".into(), deleted: true, ..Default::default() });
        left.gfw_status.insert("us2".into(), gfw.clone());
        left.limited_nodes.insert("us2".into(), crate::limits::State::DnsLimited);
        left.limited_offload.insert("us2".into(), 40);
        sync_telemetry_projections(&mut left);
        left.tombstones = d.tombstones.clone();
        assert_eq!(fingerprint(&left), clean);
        assert_eq!(left.gfw_status.keys().collect::<Vec<_>>(), ["au"]);
        // a configured node's entry (from before telemetry) stays
        let mut legacy = d.clone();
        legacy.gfw_status.insert(kept.name.clone(), gfw.clone());
        sync_telemetry_projections(&mut legacy);
        assert!(legacy.gfw_status.contains_key("kept"));
        // a node that tells no GFW status any more has none
        legacy.node_telemetry.get_mut("au").unwrap().gfw = None;
        sync_telemetry_projections(&mut legacy);
        assert!(!legacy.gfw_status.contains_key("au"));
    }

    #[test]
    fn the_fingerprint_is_the_same_as_before_without_copying_the_configuration() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap();
        store.create_record(&zone.id, rec("www.example.com", "A", "192.0.2.1")).unwrap();
        store.create_record(&zone.id, rec("example.com", "MX", "mail.example.com")).unwrap();
        let mut d = store.data.lock().unwrap().clone();
        assert!(!d.epoch.is_empty() && d.local_rev > 0);
        for adopted in [false, true] {
            d.email_destinations_adopted = adopted;
            d.gc_floor_rev = 7;
            let expected = fingerprint_of_a_copy(&d);
            assert_eq!(fingerprint(&d), expected);
            // and the bytes themselves, not just their hash
            let mut copy = d.clone();
            (copy.epoch, copy.local_rev, copy.gc_floor_rev, copy.email_destinations_adopted) = (String::new(), 0, 0, false);
            assert_eq!(serde_json::to_vec(&normalized::Normalized(&d)).unwrap(), serde_json::to_vec(&copy).unwrap());
        }
        // the node-local fields do not count; the rest does
        let mut other = d.clone();
        (other.epoch, other.local_rev) = ("another".into(), 99);
        assert_eq!(fingerprint(&other), fingerprint(&d));
        other.records[0].content = "192.0.2.2".into();
        assert_ne!(fingerprint(&other), fingerprint(&d));
        assert_eq!(fingerprint(&Data::default()), fingerprint_of_a_copy(&Data::default()));
    }

    #[test]
    fn the_state_file_is_written_compact_and_read_back() {
        let path = std::env::temp_dir().join(format!("fucf-test-{}.json", new_id()));
        let store = Store::open(&path, vec![]).unwrap();
        let zone = store.create_zone("example.com").unwrap();
        store.create_record(&zone.id, rec("www.example.com", "A", "192.0.2.1")).unwrap();
        let version = store.version();
        drop(store);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains('\n'), "one line, not indented");
        let reopened = Store::open(&path, vec![]).unwrap();
        assert_eq!(reopened.version(), version);
        assert_eq!(reopened.get_record(&zone.id, &reopened.list_records(&zone.id).unwrap().1[0].id).unwrap().1.content, "192.0.2.1");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn one_record_or_item_is_found_in_its_zone_only() {
        let store = temp_store();
        let a = store.create_zone("example.com").unwrap();
        let b = store.create_zone("example.net").unwrap();
        let (_, r) = store.create_record(&a.id, rec("www.example.com", "A", "192.0.2.1")).unwrap();
        assert_eq!(store.get_record(&a.id, &r.id).unwrap().1.id, r.id);
        assert!(matches!(store.get_record(&b.id, &r.id), Err(StoreError::RecordNotFound)));
        assert!(matches!(store.get_record("nope", &r.id), Err(StoreError::ZoneNotFound)));
        let pack: CertificatePack = store.save_item(&a.id, None, serde_json::json!({}), true).unwrap();
        assert_eq!(store.item::<CertificatePack>(&a.id, &pack.meta.id).unwrap().meta.id, pack.meta.id);
        assert!(matches!(store.item::<CertificatePack>(&b.id, &pack.meta.id), Err(StoreError::NotFound)));
        assert!(matches!(store.item::<CertificatePack>("nope", &pack.meta.id), Err(StoreError::ZoneNotFound)));
    }

    #[tokio::test]
    async fn a_batch_of_record_changes_is_one_write_all_or_nothing() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap();
        let (_, gone) = store.create_record(&zone.id, rec("old.example.com", "A", "192.0.2.1")).unwrap();
        let (_, kept) = store.create_record(&zone.id, rec("www.example.com", "A", "192.0.2.2")).unwrap();
        let before = (store.version(), store.list_records(&zone.id).unwrap().1.len());
        let to = |content: &'static str| -> Box<dyn FnOnce(&Record) -> Result<RecordInput, StoreError> + Send> {
            Box::new(move |r: &Record| Ok(RecordInput { content: content.into(), ..rec(&r.name, &r.rtype, &r.content) }))
        };
        // the last change fails (a CNAME beside the A of the same name): none is made
        let changes = vec![
            RecordChange::Delete(gone.id.clone()),
            RecordChange::Update(kept.id.clone(), to("192.0.2.3")),
            RecordChange::Create(rec("new.example.com", "A", "192.0.2.4")),
            RecordChange::Create(rec("www.example.com", "CNAME", "elsewhere.example.net")),
        ];
        let (at, _) = store.batch_records_async(&zone.id, changes).await.unwrap_err();
        assert_eq!(at, Some(3));
        assert_eq!((store.version(), store.list_records(&zone.id).unwrap().1.len()), before, "nothing changed");
        assert_eq!(store.get_record(&zone.id, &kept.id).unwrap().1.content, "192.0.2.2");
        assert!(store.get_record(&zone.id, &gone.id).is_ok());
        // a change of a record the batch deleted before it fails too
        let changes = vec![RecordChange::Delete(gone.id.clone()), RecordChange::Update(gone.id.clone(), to("192.0.2.9"))];
        let (at, e) = store.batch_records_async(&zone.id, changes).await.unwrap_err();
        assert!(at == Some(1) && matches!(e, StoreError::RecordNotFound));
        assert!(store.get_record(&zone.id, &gone.id).is_ok());
        // all good: every change, as one change of the version, in order
        let mut seen = store.subscribe();
        seen.borrow_and_update();
        let changes = vec![
            RecordChange::Delete(gone.id.clone()),
            RecordChange::Update(kept.id.clone(), to("192.0.2.3")),
            RecordChange::Create(rec("new.example.com", "A", "192.0.2.4")),
        ];
        let done = store.batch_records_async(&zone.id, changes).await.unwrap();
        assert_eq!(done.iter().map(|(_, r)| r.content.as_str()).collect::<Vec<_>>(), ["192.0.2.1", "192.0.2.3", "192.0.2.4"]);
        assert!(seen.has_changed().unwrap());
        let (_, records) = store.list_records(&zone.id).unwrap();
        assert_eq!(records.len(), 2);
        assert!(store.get_record(&zone.id, &gone.id).is_err() && store.data.lock().unwrap().tombstones.records.contains_key(&gone.id));
        assert_eq!(store.get_record(&zone.id, &kept.id).unwrap().1.content, "192.0.2.3");
    }

    #[tokio::test]
    async fn records_made_together_are_made_where_they_can_be_and_the_rest_say_why() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap();
        store.create_record(&zone.id, rec("www.example.com", "A", "192.0.2.1")).unwrap();
        let version = store.version();
        // none can be made: nothing is written
        let (added, refused) = store.create_records_async(&zone.id, vec![rec("www.example.com", "CNAME", "x.example.net")]).await.unwrap();
        assert!(added == 0 && refused.len() == 1 && refused[0].0 == 0);
        assert_eq!(store.version(), version);
        let inputs = vec![
            rec("a.example.com", "A", "192.0.2.2"),
            rec("www.example.com", "CNAME", "x.example.net"),
            rec("b.example.com", "A", "192.0.2.3"),
            rec("c.example.com", "BOGUS", "x"),
        ];
        let (added, refused) = store.create_records_async(&zone.id, inputs).await.unwrap();
        assert_eq!((added, refused.iter().map(|(i, _)| *i).collect::<Vec<_>>()), (2, vec![1, 3]));
        assert_eq!(store.list_records(&zone.id).unwrap().1.len(), 3);
        assert!(matches!(store.create_records_async("nope", vec![rec("a.example.com", "A", "192.0.2.2")]).await, Err(StoreError::ZoneNotFound)));
        assert!(matches!(store.create_records_async("nope", vec![]).await, Err(StoreError::ZoneNotFound)));
    }

    #[tokio::test]
    async fn a_setting_is_changed_from_what_it_is_at_the_write_and_nothing_to_change_writes_nothing() {
        let store = temp_store();
        let zone = store.create_zone("example.com").unwrap();
        let version = store.version();
        let same = store.update_settings_with_async(&zone.id, |_| Ok(Vec::new())).await.unwrap();
        assert_eq!((same.id, store.version()), (zone.id.clone(), version));
        let z = store.update_settings_with_async(&zone.id, |s| Ok(vec![("always_use_https".into(), serde_json::json!(!s.always_use_https))])).await.unwrap();
        assert_ne!(z.settings.always_use_https, zone.settings.always_use_https);
        assert!(store.update_settings_with_async(&zone.id, |_| Ok(vec![("no_such_setting".into(), serde_json::json!(1))])).await.is_err());
        assert!(matches!(store.update_settings_with_async("nope", |_| Ok(Vec::new())).await, Err(StoreError::ZoneNotFound)));
    }
}
