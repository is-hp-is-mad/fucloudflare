//! Zone-scoped configuration objects managed through the generic CRUD layer:
//! firewall rules, rate limits, origin rules, certificates, Spectrum apps
//! and worker routes. Each type only supplies its fields and validation.

use crate::dns::wire::normalize_name;
use crate::expr::Expr;
use crate::store::{Data, StoreError, Zone};
use crate::sync::SyncMeta;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Meta {
    pub id: String,
    pub zone_id: String,
    pub created_on: String,
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

pub trait Item: Clone + Serialize + DeserializeOwned + Send + Sync + 'static {
    fn vec(d: &Data) -> &Vec<Self>;
    fn vec_mut(d: &mut Data) -> &mut Vec<Self>;
    #[allow(dead_code)]
    fn tombstones(d: &Data) -> &BTreeMap<String, SyncMeta>;
    fn tombstones_mut(d: &mut Data) -> &mut BTreeMap<String, SyncMeta>;
    fn meta(&self) -> &Meta;
    fn meta_mut(&mut self) -> &mut Meta;
    /// Normalize and validate; `d` still holds the previous version (if any).
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError>;
    /// JSON representation returned by the API.
    fn public(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.remove("sync");
        }
        v
    }
}

macro_rules! item_boilerplate {
    ($field:ident) => {
        fn vec(d: &Data) -> &Vec<Self> {
            &d.$field
        }
        fn vec_mut(d: &mut Data) -> &mut Vec<Self> {
            &mut d.$field
        }
        fn tombstones(d: &Data) -> &BTreeMap<String, SyncMeta> {
            &d.tombstones.$field
        }
        fn tombstones_mut(d: &mut Data) -> &mut BTreeMap<String, SyncMeta> {
            &mut d.tombstones.$field
        }
        fn meta(&self) -> &Meta {
            &self.meta
        }
        fn meta_mut(&mut self) -> &mut Meta {
            &mut self.meta
        }
    };
}

fn yes() -> bool {
    true
}

fn none_asked(n: &u32) -> bool {
    *n == 0
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

/// The expression of the rule `id` of `zone` parses, every IP list it names
/// (`$name`) exists, and its regexes fit.
pub(crate) fn check_expr(src: &str, zone: &Zone, id: &str, d: &Data) -> Result<(), StoreError> {
    let e = Expr::parse(src).map_err(|e| StoreError::Invalid(format!("invalid expression: {e}")))?;
    crate::lists::check_refs(&e, d).map_err(|e| StoreError::Invalid(format!("invalid expression: {e}")))?;
    check_regexes(&e, zone, id, d)
}

/// Most regexes in one rule, and what all regexes in the rules of one user's
/// zones may take compiled: every node keeps them in memory, and compiles
/// them again at each change of anybody's configuration. (The
/// administrators' are bound by what the nodes bear.)
const MAX_RULE_REGEXES: usize = 32;
const MAX_REGEX_BYTES: usize = 8 << 20;

fn check_regexes(e: &Expr, zone: &Zone, id: &str, d: &Data) -> Result<(), StoreError> {
    let (count, cost) = e.regexes();
    let Some(owner) = zone.owner.as_deref().filter(|_| count > 0) else { return Ok(()) };
    let zones: std::collections::HashSet<&str> = d.zones.iter().filter(|z| z.owner.as_deref() == Some(owner)).map(|z| z.id.as_str()).collect();
    fn of<T: Item>(all: &[T], expr: impl Fn(&T) -> &str) -> impl Iterator<Item = (&Meta, &str)> {
        all.iter().map(move |r| (r.meta(), expr(r)))
    }
    let (mut others, mut before) = (0, (0, 0));
    let rules = of(&d.firewall_rules, |r| &r.expression)
        .chain(of(&d.rate_limits, |r| &r.expression))
        .chain(of(&d.origin_rules, |r| &r.expression))
        .chain(of(&d.redirect_rules, |r| &r.expression))
        .chain(of(&d.transform_rules, |r| &r.expression))
        .chain(of(&d.cache_rules, |r| &r.expression))
        .chain(of(&d.snippets, |r| &r.expression));
    for (meta, src) in rules.filter(|(m, src)| zones.contains(m.zone_id.as_str()) && (src.contains("matches") || src.contains('~'))) {
        let taken = Expr::parse(src).map(|e| e.regexes()).unwrap_or_default();
        if meta.id == id {
            before = taken;
        } else {
            others += taken.1;
        }
    }
    // (a rule from before these limits may still be changed, only not grow)
    if count > MAX_RULE_REGEXES && count > before.0 {
        return invalid(format!("invalid expression: at most {MAX_RULE_REGEXES} regexes (matches) in a rule"));
    }
    if others + cost > MAX_REGEX_BYTES && cost > before.1 {
        return invalid(format!(
            "invalid expression: its regexes take {} KiB compiled, and those of all your rules together may take {} KiB: {} KiB are left",
            cost >> 10,
            MAX_REGEX_BYTES >> 10,
            MAX_REGEX_BYTES.saturating_sub(others) >> 10
        ));
    }
    Ok(())
}

fn one_of(what: &str, value: &str, allowed: &[&str]) -> Result<(), StoreError> {
    if allowed.contains(&value) {
        Ok(())
    } else {
        invalid(format!("{what} must be one of: {}", allowed.join(", ")))
    }
}

/// Is `name` the zone apex or below it?
pub fn in_zone(zone: &Zone, name: &str) -> bool {
    name == zone.name || name.ends_with(&format!(".{}", zone.name))
}

/// A host name or an IP literal.
pub(crate) fn check_host(what: &str, h: &str) -> Result<String, StoreError> {
    if h.parse::<std::net::IpAddr>().is_ok() {
        return Ok(h.to_string());
    }
    let n = normalize_name(h).map_err(|e| StoreError::Invalid(format!("{what}: {e}")))?;
    if n.contains(['*', '_']) {
        return invalid(format!("{what}: '{n}' is not a valid host"));
    }
    Ok(n)
}

// ----------------------------------------------------------- settings ----

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// How the edge talks to the origin: `flexible` (HTTP), `full` (HTTPS,
    /// certificate not verified) or `strict` (HTTPS, verified).
    pub ssl: String,
    pub always_use_https: bool,
    /// Managed WAF ruleset: `off`, `log` or `block`.
    pub waf: String,
    /// The score the managed ruleset acts at (crate::edge::wafscore):
    /// `high` (5), `medium` (10) or `low` (20).
    pub waf_sensitivity: String,
    /// Count the JSON or text body of a request with credentials that look
    /// real a quarter (off by default; see crate::edge::wafscore).
    pub waf_relax_authenticated: bool,
    /// Managed rules left out for some hosts, paths and parts of the request.
    pub waf_exceptions: Vec<crate::edge::wafscore::Exception>,
    /// Bypass the edge cache.
    pub development_mode: bool,
    /// Names of the edge nodes that serve this zone; empty means all nodes,
    /// chosen by visitor location.
    pub edge_nodes: Vec<String>,
    /// Offer HTTP/2 to visitors of this zone (off: HTTP/1.1 only over TCP).
    pub http2: bool,
    /// Offer HTTP/3 (QUIC): advertised through Alt-Svc and HTTPS DNS records.
    pub http3: bool,
    /// Who has to pass the human check before anything else happens
    /// (firewall `skip` rules exempt), by the threat score of their address
    /// (crate::edge::reputation): `off`, `low` (80 and up), `medium` (50 and
    /// up), `high` (25 and up: data centres too), `under_attack` (everybody).
    /// Higher levels also ask for more work and tolerate less doubt.
    pub security_level: String,
    /// Put the fucf script into the site's HTML pages (when the zone can
    /// challenge at all): it passes the check quietly in the background, and
    /// settles challenges of fetch / XHR requests without reloading the page.
    pub challenge_script: bool,
    /// Seconds browsers may keep what the edge caches; raises a shorter
    /// lifetime given by the origin. 0 leaves the origin's headers alone.
    pub browser_cache_ttl: u32,
    /// `max-age` of the `Strict-Transport-Security` header sent with HTTPS
    /// responses; 0 sends none.
    pub hsts_max_age: u32,
    pub hsts_include_subdomains: bool,
    /// Proxy gRPC: requests with a gRPC content type that arrive over
    /// HTTP/2 or HTTP/3 are passed to the origin over HTTP/2.
    pub grpc: bool,
    /// Take mail for addresses of this zone and pass it on as its e-mail
    /// routing rules say (see crate::mail).
    pub email_routing: bool,
    /// Decoy subdomains: every name under the zone that has no records
    /// resolves anyway (to the edge nodes with the most traffic to spare,
    /// never accelerate nodes), and the edge refuses it -- the TLS handshake
    /// fails, plain HTTP is hung up on. Enumerating the zone's names by
    /// resolving them tells nothing then.
    pub decoy_subdomains: bool,
    /// The automatic firewall (crate::edge::autofw): addresses with
    /// `auto_firewall_threshold` attacks within `auto_firewall_window`
    /// seconds are banned for `auto_firewall_ban` seconds, by a firewall rule
    /// with `auto_firewall_action` (block or managed_challenge).
    pub auto_firewall: bool,
    pub auto_firewall_threshold: u32,
    pub auto_firewall_window: u32,
    pub auto_firewall_ban: u32,
    pub auto_firewall_action: String,
    /// Also challenge whole networks (ASNs) from which at least
    /// `auto_firewall_network_ips` data centre / VPN / listed addresses attacked.
    pub auto_firewall_networks: bool,
    pub auto_firewall_network_ips: u32,
    /// So many different attackers within the window put the zone into
    /// under attack mode for an hour (0: never).
    pub auto_firewall_surge: u32,
    /// Kept by the automatic firewall while it holds the zone in under attack
    /// mode: the level to go back to, and until when (unix seconds).
    pub auto_level_restore: String,
    pub auto_level_until: u64,
    /// The zone's own HTML for the pages the edge writes by itself, by kind
    /// (`5xx`, `block`, `ratelimit`, `1xxx`; see crate::edge::errpages).
    pub error_pages: crate::edge::errpages::ErrorPages,
    /// Path every node asks of each origin address of the zone's proxied names
    /// (see crate::edge::origins); empty: no health checks.
    pub origin_check_path: String,
    /// Seconds between two checks of an address.
    pub origin_check_interval: u32,
    /// A visitor keeps going to the same origin address of a name with several.
    pub session_affinity: bool,
    /// Secondary name servers (addresses, or networks as `address/prefix`) that may
    /// transfer the zone (AXFR); the single addresses are sent a NOTIFY when it changes.
    pub dns_transfer_to: Vec<String>,
    /// Tiered cache: the node the others fetch cacheable requests through (empty: every
    /// node asks the origin itself).
    pub cache_tier_node: String,
    /// Names of request headers the zone's transform rules set whose values
    /// are no secret (any case): accelerate nodes started with their
    /// credential are sent them (crate::withheld), and need no full node for
    /// them. At most [`MAX_NON_SECRET_HEADERS`].
    pub non_secret_request_headers: Vec<String>,
    /// Objects of at least this many bytes are kept in the edge cache in
    /// chunks of crate::edge::chunked::CHUNK bytes (0: never): a range
    /// request then reads only the chunks it covers, and a chunk the cache
    /// let go is fetched again by itself. 0, or from one chunk to
    /// crate::edge::cache::MAX_OBJECT.
    pub cache_chunking: u64,
    /// Cache Reserve (crate::edge::reserve), `on` / `off` as Cloudflare's:
    /// what the disk tier lets go of this zone is kept in the reserve of
    /// the nodes that have one (`--cache-reserve-dir`).
    pub cache_reserve: String,
    /// Cache Deception Armor, `on` / `off` as Cloudflare's: what is cached
    /// for its path's file extension alone (no `public` or `s-maxage` from
    /// the origin, no cache rule) is kept only when the origin's answer is no
    /// page or API answer (HTML, JSON) and the path names a file as the origin
    /// may read it too (see crate::edge::cache::static_path).
    pub cache_deception_armor: String,
    /// Leave tracking query parameters (`utm_*`, `fbclid`, `gclid` and the
    /// like) out of the cache key: one copy whatever campaign a link came
    /// with. Off by default: the origin still gets them, and a page that
    /// shows them would be served to everybody as the first visitor's.
    pub cache_ignore_tracking_params: bool,
    /// Names of request headers (any case) an answer may name in its `Vary`
    /// and still be kept, one copy per value (crate::edge::vary); `origin`
    /// for files that other sites load. None by default: such answers are
    /// not kept.
    pub cache_vary_headers: Vec<String>,
    /// Pass a large file the cache does not have on to the visitor while it
    /// is read from the origin and stored (crate::edge::filling), rather than
    /// once it is there whole. Off by default: an origin that breaks off in
    /// the middle is then seen as a broken download, not as an error page.
    pub cache_stream_miss: bool,
    /// Connect to the origin as soon as a visitor's TLS handshake begins
    /// (crate::edge::dial), where no connection to it is open. Off by default:
    /// an origin that serves one connection at a time is kept waiting by one
    /// whose request never comes.
    pub origin_preconnect: bool,
    /// Visitors' client certificates (crate::edge::mtls): `on` refuses (403)
    /// every request that did not come with a certificate `--mtls-ca` verified.
    pub mtls: String,
    /// `Link` headers (preload / preconnect hints) added to the zone's HTML
    /// pages, in the narrow form crate::edge::earlyhints takes. They stand in
    /// for Early Hints: no `103` is sent.
    pub early_hints_links: Vec<String>,
    /// Answer `/cdn-cgi/image/<options>/<path>` with the zone's own image at
    /// `<path>`, resized (crate::edge::images).
    pub image_resizing: bool,
    /// What the edge does with a request whose body breaks its API
    /// operation's schema (crate::edge::apishield): `none`, `log` or `block`.
    pub api_shield_schema_action: String,
    /// The same for a request to a host with API operations that matches
    /// none of them.
    pub api_shield_fallthrough_action: String,
    /// Page Shield (crate::edge::pageshield): a CSP on the zone's HTML
    /// answers, its reports gathered into the list of scripts its pages load.
    pub page_shield: crate::edge::pageshield::PageShieldSettings,
    /// Leaked credential checks (crate::edge::credcheck): which requests are
    /// logins, whose passwords the rule field
    /// `cf.waf.credential_check.password_leaked` looks up.
    pub leaked_credential_checks: crate::edge::credcheck::CredentialCheckSettings,
    /// The Managed Transforms that are on, by Cloudflare's ids
    /// (crate::edge::managedheaders); the others are off.
    pub managed_headers: Vec<String>,
    /// Scrape Shield (crate::edge::scrape), `on` / `off` as Cloudflare's:
    /// the zone's images refused (403) to other sites' pages; host names
    /// whose pages may show them all the same (fcf's own); e-mail addresses
    /// in the zone's HTML hidden from collectors; `<!--sse-->` blocks left
    /// out for suspicious visitors.
    pub hotlink_protection: String,
    pub hotlink_allowlist: Vec<String>,
    pub email_obfuscation: String,
    pub server_side_exclude: String,
    /// AI crawler control (crate::edge::aibots), named as Cloudflare's bot
    /// management fields: `disabled` / `block` the crawlers of
    /// crate::edge::aibots::AI_CRAWLERS; `all` of them or only the
    /// `training` ones (fcf's own); answer `/robots.txt` with entries for
    /// them below the origin's file.
    pub ai_bots_protection: String,
    pub ai_bots_scope: String,
    pub is_robots_txt_managed: bool,
    /// Web Analytics (crate::edge::webanalytics), `on` / `off`: the edge's
    /// own beacon script in the zone's HTML pages, its views counted per day.
    pub web_analytics: String,
    /// The vulnerability patches (crate::vulnpatch) for this zone:
    /// `default` follows the account's setting, `off` opts the zone out.
    pub vuln_patches: String,
    /// Bot fight mode (crate::edge::botfight): a JS challenge for requests
    /// that look automated, without a rule: `off`, `low` (clients that
    /// pretend to be a browser), `medium` (and scripts' GETs), `high`.
    pub bot_fight_mode: String,
    /// The scraping limit (crate::edge::scrapelimit): who reads far more
    /// pages than the site's visitors is held back for a while, by limits
    /// that follow its traffic: `off`, `log`, `on`.
    pub scrape_limit: String,
    /// The pentest guard (crate::edge::pentestguard), `on` / `off`: a notice
    /// in the zone's pages, unseen by people, that nobody is authorized to
    /// test the site for holes; and a dialog risky visitors have to confirm.
    pub pentest_guard: String,
    /// What it is for single host names, whatever `pentest_guard` says:
    /// `on` or `off` by name, `*.name` for the names below one.
    pub pentest_guard_hosts: BTreeMap<String, String>,
    /// The notice is a line people see, too.
    pub pentest_guard_visible: bool,
    /// Risky visitors get the dialog.
    pub pentest_guard_confirm: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            ssl: "flexible".into(),
            always_use_https: false,
            waf: "block".into(),
            waf_sensitivity: "medium".into(),
            waf_relax_authenticated: false,
            waf_exceptions: Vec::new(),
            development_mode: false,
            edge_nodes: Vec::new(),
            http2: true,
            http3: true,
            security_level: "medium".into(),
            challenge_script: true,
            browser_cache_ttl: 0,
            hsts_max_age: 0,
            hsts_include_subdomains: false,
            grpc: true,
            email_routing: false,
            decoy_subdomains: false,
            auto_firewall: false,
            auto_firewall_threshold: 10,
            auto_firewall_window: 600,
            auto_firewall_ban: 86400,
            auto_firewall_action: "block".into(),
            auto_firewall_networks: true,
            auto_firewall_network_ips: 10,
            auto_firewall_surge: 50,
            auto_level_restore: String::new(),
            auto_level_until: 0,
            error_pages: Default::default(),
            origin_check_path: String::new(),
            origin_check_interval: 30,
            session_affinity: false,
            dns_transfer_to: Vec::new(),
            cache_tier_node: String::new(),
            non_secret_request_headers: Vec::new(),
            cache_chunking: 0,
            cache_reserve: "off".into(),
            cache_deception_armor: "on".into(),
            cache_ignore_tracking_params: false,
            cache_vary_headers: Vec::new(),
            cache_stream_miss: false,
            origin_preconnect: false,
            mtls: "off".into(),
            early_hints_links: Vec::new(),
            image_resizing: false,
            api_shield_schema_action: "none".into(),
            api_shield_fallthrough_action: "none".into(),
            page_shield: Default::default(),
            leaked_credential_checks: Default::default(),
            managed_headers: Vec::new(),
            hotlink_protection: "off".into(),
            hotlink_allowlist: Vec::new(),
            email_obfuscation: "off".into(),
            server_side_exclude: "off".into(),
            ai_bots_protection: "disabled".into(),
            ai_bots_scope: "all".into(),
            is_robots_txt_managed: false,
            web_analytics: "off".into(),
            vuln_patches: "default".into(),
            bot_fight_mode: "low".into(),
            scrape_limit: "off".into(),
            // on for zones that were there before it, too
            pentest_guard: "on".into(),
            pentest_guard_hosts: BTreeMap::new(),
            pentest_guard_visible: false,
            pentest_guard_confirm: true,
        }
    }
}

impl Settings {
    /// What a zone added from now on starts with, where that is not what a
    /// setting missing from an older configuration means ([`Default`], which
    /// must stay: zones that are there keep how they work).
    pub fn for_new_zone() -> Settings {
        Settings { ssl: "full".into(), always_use_https: true, ..Settings::default() }
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        one_of("ssl", &self.ssl, &["flexible", "full", "strict"])?;
        one_of("waf", &self.waf, &["off", "log", "block"])?;
        one_of("waf_sensitivity", &self.waf_sensitivity, &crate::edge::wafscore::SENSITIVITIES)?;
        crate::edge::wafscore::validate(&self.waf_exceptions)?;
        one_of("security_level", &self.security_level, &["off", "essentially_off", "low", "medium", "high", "under_attack"])?;
        one_of("bot_fight_mode", &self.bot_fight_mode, &crate::edge::botfight::MODES)?;
        one_of("scrape_limit", &self.scrape_limit, &crate::edge::scrapelimit::MODES)?;
        one_of("pentest_guard", &self.pentest_guard, &crate::edge::pentestguard::VALUES)?;
        crate::edge::pentestguard::validate_hosts(&self.pentest_guard_hosts).map_err(StoreError::Invalid)?;
        one_of("auto_firewall_action", &self.auto_firewall_action, &["block", "managed_challenge", "js_challenge"])?;
        one_of("mtls", &self.mtls, &["off", crate::edge::mtls::ON])?;
        one_of("api_shield_schema_action", &self.api_shield_schema_action, &crate::edge::apishield::ACTIONS)?;
        one_of("api_shield_fallthrough_action", &self.api_shield_fallthrough_action, &crate::edge::apishield::ACTIONS)?;
        if !(1..=100_000).contains(&self.auto_firewall_threshold)
            || !(60..=86_400).contains(&self.auto_firewall_window)
            || !(60..=30 * 86_400).contains(&self.auto_firewall_ban)
        {
            return invalid("auto_firewall_threshold is 1 to 100000, auto_firewall_window 60 to 86400 and auto_firewall_ban 60 to 2592000 seconds");
        }
        if !(2..=100_000).contains(&self.auto_firewall_network_ips) || (self.auto_firewall_surge != 0 && !(5..=1_000_000).contains(&self.auto_firewall_surge)) {
            return invalid("auto_firewall_network_ips is 2 to 100000, auto_firewall_surge 0 (off) or 5 to 1000000");
        }
        if !self.auto_level_restore.is_empty() {
            one_of("auto_level_restore", &self.auto_level_restore, &["off", "essentially_off", "low", "medium", "high", "under_attack"])?;
        }
        let path = &self.origin_check_path;
        if !path.is_empty() && (!path.starts_with('/') || path.len() > 256 || path.bytes().any(|b| b <= b' ' || b == 0x7f)) {
            return invalid("origin_check_path is a path like /healthz (at most 256 bytes), or empty for no checks");
        }
        if self.dns_transfer_to.len() > 16 || self.dns_transfer_to.iter().any(|e| !crate::dns::transfer::valid(e)) {
            return invalid("dns_transfer_to holds at most 16 addresses or networks (address/prefix)");
        }
        if self.cache_tier_node.len() > 64 {
            return invalid("cache_tier_node is the name of a node, or empty");
        }
        validate_header_names(&self.non_secret_request_headers)?;
        if self.cache_chunking != 0 && !(crate::edge::chunked::CHUNK..=crate::edge::cache::MAX_OBJECT).contains(&self.cache_chunking) {
            return invalid("cache_chunking is 0 (off), or 524288 to 33554432 bytes");
        }
        one_of("cache_reserve", &self.cache_reserve, &crate::edge::reserve::VALUES)?;
        one_of("cache_deception_armor", &self.cache_deception_armor, &["off", "on"])?;
        crate::edge::vary::check(&self.cache_vary_headers).map_err(StoreError::Invalid)?;
        if !(10..=3600).contains(&self.origin_check_interval) {
            return invalid("origin_check_interval is 10 to 3600 seconds");
        }
        if self.browser_cache_ttl > 31_536_000 || self.hsts_max_age > 63_072_000 {
            return invalid("browser_cache_ttl is at most 31536000 and hsts_max_age at most 63072000 seconds");
        }
        self.error_pages.validate()?;
        crate::edge::earlyhints::validate(&self.early_hints_links).map_err(StoreError::Invalid)?;
        self.page_shield.validate()?;
        self.leaked_credential_checks.validate()?;
        crate::edge::managedheaders::validate(&self.managed_headers)?;
        one_of("hotlink_protection", &self.hotlink_protection, &crate::edge::scrape::VALUES)?;
        one_of("email_obfuscation", &self.email_obfuscation, &crate::edge::scrape::VALUES)?;
        one_of("server_side_exclude", &self.server_side_exclude, &crate::edge::scrape::VALUES)?;
        crate::edge::scrape::validate_allowlist(&self.hotlink_allowlist).map_err(StoreError::Invalid)?;
        one_of("ai_bots_protection", &self.ai_bots_protection, &crate::edge::aibots::PROTECTION)?;
        one_of("ai_bots_scope", &self.ai_bots_scope, &crate::edge::aibots::SCOPES)?;
        one_of("web_analytics", &self.web_analytics, &crate::edge::webanalytics::VALUES)?;
        one_of("vuln_patches", &self.vuln_patches, &crate::vulnpatch::ZONE_VALUES)?;
        Ok(())
    }
}

/// At most this many names in the zone setting `non_secret_request_headers`.
pub const MAX_NON_SECRET_HEADERS: usize = 64;

/// `non_secret_request_headers`: HTTP header names (tokens, RFC 9110), each
/// once whatever its case.
fn validate_header_names(names: &[String]) -> Result<(), StoreError> {
    if names.len() > MAX_NON_SECRET_HEADERS {
        return invalid(format!("non_secret_request_headers holds at most {MAX_NON_SECRET_HEADERS} header names"));
    }
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    for (i, name) in names.iter().enumerate() {
        if name.is_empty() || name.len() > 128 || !name.bytes().all(tchar) {
            return invalid(format!("non_secret_request_headers[{i}]: '{name}' is not a header name"));
        }
        if names[..i].iter().any(|n| n.eq_ignore_ascii_case(name)) {
            return invalid(format!("non_secret_request_headers[{i}]: '{name}' is listed twice"));
        }
    }
    Ok(())
}

// ----------------------------------------------------- firewall rules ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    #[serde(flatten)]
    pub meta: Meta,
    pub expression: String,
    /// `block`, `js_challenge` (the human check, which asks for a click only
    /// when the browser looks doubtful), `managed_challenge` (always one
    /// click), `log` or `skip` (allow, bypassing the WAF).
    pub action: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Lower runs first.
    #[serde(default)]
    pub priority: i32,
    /// `auto_firewall` for the rule the automatic firewall keeps (see
    /// crate::edge::autofw); empty for rules people write.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub managed_by: String,
    /// The automatic rule's addresses and until when (unix seconds) each is banned.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub auto_bans: BTreeMap<String, u64>,
    /// For the two challenge actions: every request the rule matches asks for
    /// the check again, whatever the visitor passed before (a clearance earned
    /// elsewhere on the site does not count); for a login or a form post.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub challenge_every_time: bool,
    /// With it: for so many seconds after a WebSocket that was let in breaks
    /// (0: not at all), its browser may open it again without a new check
    /// (see crate::edge::reopen).
    #[serde(default, skip_serializing_if = "none_asked")]
    pub reconnect_seconds: u32,
}

impl Item for FirewallRule {
    item_boilerplate!(firewall_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        one_of("action", &self.action, &["block", "js_challenge", "managed_challenge", "log", "skip"])?;
        if self.reconnect_seconds > crate::edge::reopen::MAX_RECONNECT {
            return invalid(format!("reconnect_seconds must be 0 to {}", crate::edge::reopen::MAX_RECONNECT));
        }
        Ok(())
    }
}

// -------------------------------------------------------- rate limits ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimit {
    #[serde(flatten)]
    pub meta: Meta,
    /// Which requests are counted; empty counts everything.
    #[serde(default)]
    pub expression: String,
    /// Requests allowed per client IP per `period` seconds.
    pub threshold: u32,
    pub period: u32,
    /// Seconds a client stays blocked once over the threshold.
    #[serde(default)]
    pub mitigation_timeout: u32,
    /// What tells one client from another: `ip` (alone when nothing is given), `asn`,
    /// `country`, `host`, `path`, `header:NAME`, `cookie:NAME`; several make one key.
    #[serde(default)]
    pub characteristics: Vec<String>,
    /// Count only the requests answered with one of these statuses (counted once
    /// the answer is there: failed sign-ins, say); empty counts every matching request.
    #[serde(default, deserialize_with = "lenient_codes")]
    pub status_codes: Vec<u16>,
    #[serde(default = "RateLimit::default_action")]
    pub action: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

impl RateLimit {
    fn default_action() -> String {
        "block".into()
    }

    /// What the requests of one client are counted under.
    pub fn key(&self, info: &crate::expr::ReqInfo, ip: std::net::IpAddr) -> String {
        // (an IPv6 visitor has a whole /64 to choose addresses from: it is one client, as for every
        // other count of this edge)
        let client = || crate::edge::ddos::Key::source(ip).to_string();
        if self.characteristics.is_empty() {
            return client();
        }
        let cookie = |name: &str| info.header("cookie").split(';').filter_map(|kv| kv.trim().split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v.to_string()).unwrap_or_default();
        let part = |c: &String| match c.split_once(':') {
            Some(("header", name)) => info.header(name).to_string(),
            Some(("cookie", name)) => cookie(name),
            _ => match c.as_str() {
                "asn" => info.asn.to_string(),
                "country" => info.country.clone(),
                "host" => info.host.clone(),
                "path" => info.rule_path().into_owned(),
                _ => client(),
            },
        };
        self.characteristics.iter().map(part).collect::<Vec<_>>().join("\u{1f}")
    }
}

/// Status codes given as numbers or as their digits (as a form sends them).
fn lenient_codes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<u16>, D::Error> {
    let raw: Vec<Value> = Deserialize::deserialize(d)?;
    raw.iter()
        .map(|v| v.as_u64().or_else(|| v.as_str()?.trim().parse().ok()).and_then(|n| u16::try_from(n).ok()).ok_or_else(|| serde::de::Error::custom(format!("{v} is not a status code"))))
        .collect()
}

impl Item for RateLimit {
    item_boilerplate!(rate_limits);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        one_of("action", &self.action, &["block", "log"])?;
        if self.threshold == 0 || !(1..=86400).contains(&self.period) || self.mitigation_timeout > 86400 {
            return invalid("threshold must be >= 1, period 1-86400 and mitigation_timeout 0-86400");
        }
        for c in &mut self.characteristics {
            let given = c.trim();
            // cookie names keep their case, the rest is lower case
            *c = match given.split_once(':') {
                Some((kind, name)) if kind.eq_ignore_ascii_case("cookie") => format!("cookie:{}", name.trim()),
                _ => given.to_ascii_lowercase(),
            };
            let named = c.split_once(':').is_some_and(|(kind, name)| {
                matches!(kind, "header" | "cookie") && !name.is_empty() && name.len() <= 64 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            });
            if !named && !matches!(c.as_str(), "ip" | "asn" | "country" | "host" | "path") {
                return invalid(format!("characteristic '{c}' is not ip, asn, country, host, path, header:NAME or cookie:NAME"));
            }
        }
        if self.characteristics.len() > 4 || self.status_codes.len() > 20 || self.status_codes.iter().any(|s| !(100..=599).contains(s)) {
            return invalid("at most 4 characteristics, and at most 20 status_codes between 100 and 599");
        }
        Ok(())
    }
}

// ------------------------------------------------------- origin rules ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OriginRule {
    #[serde(flatten)]
    pub meta: Meta,
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// Override the `Host` header sent to the origin.
    #[serde(default)]
    pub host_header: Option<String>,
    /// Override the TLS server name presented to the origin.
    #[serde(default)]
    pub sni: Option<String>,
    /// Send matching requests to this host/IP instead of the DNS record's.
    #[serde(default)]
    pub origin_host: Option<String>,
    /// Route matching requests internally to this edge node (`127.0.0.1:<port>`
    /// if self, else `<node_ip>:<port>`).
    #[serde(default)]
    pub origin_node: Option<String>,
    #[serde(default)]
    pub origin_port: Option<u16>,
    /// `http` or `https`, overriding the zone's ssl setting.
    #[serde(default)]
    pub origin_scheme: Option<String>,
}

impl Item for OriginRule {
    item_boilerplate!(origin_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        for (what, field) in
            [("host_header", &mut self.host_header), ("sni", &mut self.sni), ("origin_host", &mut self.origin_host)]
        {
            if let Some(h) = field {
                *h = check_host(what, h)?;
            }
        }
        if let Some(n) = &mut self.origin_node {
            let trimmed = n.trim().to_ascii_lowercase();
            if trimmed.is_empty() {
                self.origin_node = None;
            } else {
                *n = trimmed;
            }
        }
        if let Some(s) = &self.origin_scheme {
            one_of("origin_scheme", s, &["http", "https"])?;
        }
        if self.origin_port == Some(0) {
            return invalid("origin_port must be between 1 and 65535");
        }
        // origins inside the fleet and on private networks are the administrators' (crate::tenancy)
        if zone.restricted_origins && self.origin_node.is_some() {
            return invalid("this zone belongs to a user who is not an administrator: origin_node (an origin inside the fleet) is for zones of administrators");
        }
        if zone.restricted_origins && self.origin_host.as_deref().is_some_and(crate::store::is_internal_address) {
            return invalid("this zone belongs to a user who is not an administrator: origin_host cannot be a loopback, private or reserved address");
        }
        let any = self.host_header.is_some()
            || self.sni.is_some()
            || self.origin_host.is_some()
            || self.origin_node.is_some()
            || self.origin_port.is_some()
            || self.origin_scheme.is_some();
        if !any {
            return invalid(
                "an origin rule needs at least one of host_header, sni, origin_host, origin_node, origin_port, origin_scheme",
            );
        }
        Ok(())
    }
}

// ------------------------------------------------------- certificates ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Certificate {
    #[serde(flatten)]
    pub meta: Meta,
    /// Host names served with this certificate (`*.example.com` allowed).
    /// Defaults to the apex and its wildcard.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// PEM certificate chain, leaf first.
    pub certificate: String,
    /// PEM private key. Never returned by the API.
    pub private_key: String,
}

impl Item for Certificate {
    item_boilerplate!(certificates);
    fn validate(&mut self, zone: &Zone, _: &Data) -> Result<(), StoreError> {
        crate::edge::tls::parse_cert(&self.certificate, &self.private_key).map_err(StoreError::Invalid)?;
        if self.hosts.is_empty() {
            self.hosts = vec![zone.name.clone(), format!("*.{}", zone.name)];
        }
        for h in &mut self.hosts {
            *h = normalize_name(h).map_err(StoreError::Invalid)?;
            if !in_zone(zone, h.trim_start_matches("*.")) {
                return invalid(format!("host '{h}' is not part of zone {}", zone.name));
            }
        }
        Ok(())
    }
    fn public(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.remove("private_key");
            if let Some((_, until)) = crate::edge::tls::pem_validity(&self.certificate) {
                o.insert("expires_on".into(), crate::store::rfc3339(until).into());
            }
        }
        v
    }
}

// -------------------------------------------- managed certificates ----

/// A certificate obtained from an ACME certificate authority and renewed
/// automatically (Cloudflare calls these certificate packs).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CertificatePack {
    #[serde(flatten)]
    pub meta: Meta,
    /// Names on the certificate (`*.example.com` allowed). Defaults to the
    /// apex and its wildcard.
    pub hosts: Vec<String>,
    /// How control of the names is proven: `dns`, `tls-alpn`, `http`, or
    /// `auto` (DNS for wildcards and fully hosted zones, else TLS-ALPN).
    pub validation_method: String,
    /// `pending` (no certificate yet), `active` or `failed`.
    pub status: String,
    /// Why the last attempt failed; empty after a success.
    pub error: String,
    /// PEM certificate chain, leaf first.
    pub certificate: String,
    /// PEM private key. Never returned by the API.
    pub private_key: String,
    pub issued_on: Option<String>,
    pub expires_on: Option<String>,
    /// Failed attempts in a row, and when the next one is due.
    pub attempts: u32,
    pub next_attempt: Option<String>,
}

impl Item for CertificatePack {
    item_boilerplate!(certificate_packs);
    fn validate(&mut self, zone: &Zone, _: &Data) -> Result<(), StoreError> {
        if self.hosts.is_empty() {
            self.hosts = vec![zone.name.clone(), format!("*.{}", zone.name)];
        }
        if self.hosts.len() > 100 {
            return invalid("a certificate covers at most 100 names");
        }
        for h in &mut self.hosts {
            *h = normalize_name(h).map_err(StoreError::Invalid)?;
            let base = h.strip_prefix("*.").unwrap_or(h);
            if base.contains(['*', '_']) {
                return invalid(format!("'{h}' cannot be put on a certificate"));
            }
            if !in_zone(zone, base) {
                return invalid(format!("host '{h}' is not part of zone {}", zone.name));
            }
        }
        let mut seen = std::collections::HashSet::new();
        self.hosts.retain(|h| seen.insert(h.clone()));
        if self.validation_method.is_empty() {
            self.validation_method = "auto".into();
        }
        one_of("validation_method", &self.validation_method, &["auto", "dns", "tls-alpn", "http"])?;
        if matches!(self.validation_method.as_str(), "tls-alpn" | "http") && self.hosts.iter().any(|h| h.starts_with("*.")) {
            return invalid("wildcard names can only be validated through DNS");
        }
        if self.status.is_empty() {
            self.status = "pending".into();
        }
        Ok(())
    }
    fn public(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(o) = v.as_object_mut() {
            o.remove("private_key");
        }
        v
    }
}

/// A pending ACME challenge. It is part of the replicated configuration so
/// that whichever node the CA's validators reach can answer it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AcmeChallenge {
    pub pack_id: String,
    /// The name being validated (without `*.`).
    pub host: String,
    /// `dns-01`, `tls-alpn-01` or `http-01`.
    pub kind: String,
    pub token: String,
    pub key_authorization: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl AcmeChallenge {
    /// SHA-256 of the key authorization: what DNS and TLS answers carry.
    pub fn digest(&self) -> [u8; 32] {
        crate::acme::sha256(self.key_authorization.as_bytes())
    }

    /// Between the owner's id and a number in the `pack_id` of a second
    /// challenge for the same name and kind. (In the id, and not in
    /// [`Self::sync_key`]: nodes of older builds work the key out as they
    /// always have, and must come to the same.)
    pub const TWIN: char = '#';

    /// The id of the pack or custom hostname the challenge is for.
    pub fn owner(&self) -> &str {
        self.pack_id.split(Self::TWIN).next().unwrap_or_default()
    }

    pub fn sync_key(&self) -> String {
        format!("{}:{}:{}", self.pack_id, self.host, self.kind)
    }
}

// ------------------------------------------------------ spectrum apps ----

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SpectrumDns {
    #[serde(default, rename = "type")]
    pub rtype: String,
    pub name: String,
}

/// A raw TCP/UDP port forwarded from the edge to an origin.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpectrumApp {
    #[serde(flatten)]
    pub meta: Meta,
    /// Edge listener, e.g. `tcp/2222` or `udp/5000`.
    pub protocol: String,
    /// Host name that resolves to the edge for this app.
    pub dns: SpectrumDns,
    /// Origins, e.g. `["tcp://192.0.2.1:22"]`; one is picked per connection.
    pub origin_direct: Vec<String>,
    /// `off` or `v1` (TCP only): prepend a PROXY protocol header.
    #[serde(default = "SpectrumApp::default_pp")]
    pub proxy_protocol: String,
}

impl SpectrumApp {
    fn default_pp() -> String {
        "off".into()
    }

    /// `(is_udp, port)` of the edge listener.
    pub fn listener(&self) -> Option<(bool, u16)> {
        let (proto, port) = self.protocol.split_once('/')?;
        let port: u16 = port.parse().ok().filter(|p| *p != 0)?;
        match proto {
            "tcp" => Some((false, port)),
            "udp" => Some((true, port)),
            _ => None,
        }
    }

    /// Origins as `host:port`.
    pub fn origins(&self) -> Vec<String> {
        self.origin_direct.iter().filter_map(|o| o.split_once("://").map(|(_, a)| a.to_string())).collect()
    }
}

impl Item for SpectrumApp {
    item_boilerplate!(spectrum_apps);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        self.protocol = self.protocol.trim().to_ascii_lowercase();
        let Some((udp, _)) = self.listener() else {
            return invalid("protocol must look like 'tcp/2222' or 'udp/5000'");
        };
        if d.spectrum_apps.iter().any(|a| a.protocol == self.protocol && a.meta.id != self.meta.id) {
            return Err(StoreError::Conflict(format!("{} is already used by another app", self.protocol)));
        }

        self.dns.rtype = "CNAME".into();
        let raw = self.dns.name.trim().trim_end_matches('.').to_ascii_lowercase();
        let fqdn = if in_zone(zone, &raw) { raw } else { format!("{raw}.{}", zone.name) };
        self.dns.name = normalize_name(&fqdn).map_err(StoreError::Invalid)?;
        if self.dns.name.contains('*') {
            return invalid("dns.name must not be a wildcard");
        }

        let scheme = if udp { "udp" } else { "tcp" };
        if self.origin_direct.is_empty() {
            return invalid("origin_direct needs at least one origin");
        }
        for o in &self.origin_direct {
            let addr = o.strip_prefix(scheme).and_then(|r| r.strip_prefix("://"));
            let parts = addr.and_then(|a| a.rsplit_once(':'));
            let ok = parts.is_some_and(|(host, port)| {
                let host = host.trim_start_matches('[').trim_end_matches(']');
                check_host("origin", host).is_ok() && port.parse::<u16>().is_ok_and(|p| p != 0)
            });
            if !ok {
                return invalid(format!("origin '{o}' must look like '{scheme}://host:port'"));
            }
            let host = parts.map(|(h, _)| h.trim_start_matches('[').trim_end_matches(']')).unwrap_or_default();
            if zone.restricted_origins && crate::store::is_internal_address(host) {
                return invalid(format!("this zone belongs to a user who is not an administrator: origin '{o}' cannot be a loopback, private or reserved address"));
            }
        }
        one_of("proxy_protocol", &self.proxy_protocol, &["off", "v1"])?;
        if udp && self.proxy_protocol != "off" {
            return invalid("proxy_protocol is only supported for TCP apps");
        }
        Ok(())
    }
}

// ------------------------------------------------------------ workers ----

/// A script (its name is unique across the fleet, like Cloudflare's
/// account-level scripts).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WorkerScript {
    pub name: String,
    pub script: String,
    /// Whose script it is (crate::tenancy::Reach): `None`, the
    /// administrators' (every script from before owners existed);
    /// `Some(user id)`, that user's. Left out while `None`, so the
    /// configuration version stays the one older nodes compute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Plain-text bindings exposed to the script as `env`.
    #[serde(default)]
    pub vars: BTreeMap<String, String>,
    /// Which of `vars` hold secrets (crate::withheld: not sent to
    /// accelerate nodes with a credential, the Worker runs on a full node).
    /// `None` until the owner says which: then the names decide
    /// ([`crate::withheld::secret_name`]). Left out while `None`, so the
    /// configuration version stays the one older nodes compute.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret_vars: Option<std::collections::BTreeSet<String>>,
    /// KV namespace bindings: binding name -> kv_namespace_id.
    #[serde(default)]
    pub kv_bindings: BTreeMap<String, String>,
    /// D1 database bindings: binding name -> d1_database_id.
    #[serde(default)]
    pub d1_bindings: BTreeMap<String, String>,
    /// Hyperdrive bindings: binding name -> Hyperdrive config id
    /// (crate::workers::hyperdrive). Left out while empty, so the
    /// configuration version stays the one older nodes compute.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hyperdrive_bindings: BTreeMap<String, String>,
    /// Analytics Engine bindings: binding name -> dataset name
    /// (crate::workers::analytics_engine). Left out while empty, like the
    /// Hyperdrive ones.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub analytics_engine_bindings: BTreeMap<String, String>,
    /// 5-field UTC cron expressions for `scheduled(controller, env, ctx)`.
    #[serde(default)]
    pub crons: Vec<String>,
    /// Workflow bindings: binding name -> workflow name
    /// (crate::workers::workflows). Left out while empty, so that the
    /// configuration version stays the one nodes without workflows compute.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub workflow_bindings: BTreeMap<String, String>,
    /// Send-email bindings (Cloudflare's `send_email`): binding name -> what
    /// it may send (crate::mail_out::worker_mail). Left out while empty,
    /// like the Hyperdrive ones.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub send_email_bindings: BTreeMap<String, SendEmailBinding>,
    /// The edge cache in front of the script (crate::edge::workercache).
    /// Left out while never set, like the Hyperdrive bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_options: Option<WorkerCache>,
    pub created_on: String,
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl WorkerScript {
    /// Whether the variable `name` holds a secret: as the owner marked it,
    /// or, until they did, as its name says.
    pub fn is_secret_var(&self, name: &str) -> bool {
        match &self.secret_vars {
            Some(marked) => marked.contains(name),
            None => crate::withheld::secret_name(name),
        }
    }

    /// The names of the variables that hold secrets ([`Self::is_secret_var`]).
    pub fn secret_var_names(&self) -> Vec<&str> {
        self.vars.keys().map(String::as_str).filter(|n| self.is_secret_var(n)).collect()
    }
}

/// A Worker's `cache_options`, as Cloudflare's API writes them.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct WorkerCache {
    /// Keep what the script's answers mark as public, and answer from it.
    #[serde(default)]
    pub enabled: bool,
    /// A new version of the script goes on with what the last one had kept.
    #[serde(default)]
    pub cross_version_cache: bool,
}

/// A Worker's `send_email` binding, as Cloudflare's `wrangler.toml` writes
/// it. Empty lists mean no limit beyond the fleet's own: the sender is an
/// address of a zone of the Worker's owner, with a DKIM key, and a user's
/// Worker sends only to that user's verified destination addresses.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SendEmailBinding {
    /// Every message goes to this address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_address: Option<String>,
    /// Messages go only to these addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_destination_addresses: Vec<String>,
    /// Messages come only from these addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_sender_addresses: Vec<String>,
}

impl SendEmailBinding {
    /// The binding with its addresses checked and lower-cased.
    pub fn checked(mut self) -> Result<SendEmailBinding, StoreError> {
        let one = |what: &str, a: &str| check_mailbox(what, a).map(|a| a.to_ascii_lowercase());
        if let Some(d) = &self.destination_address {
            self.destination_address = Some(one("destination_address", d)?);
        }
        for (what, list) in [("allowed_destination_addresses", &mut self.allowed_destination_addresses), ("allowed_sender_addresses", &mut self.allowed_sender_addresses)] {
            if list.len() > 100 {
                return invalid(format!("{what}: at most 100 addresses"));
            }
            let mut out = Vec::new();
            for a in list.iter() {
                let a = one(what, a)?;
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            *list = out;
        }
        Ok(self)
    }

    /// May a message go from `from` to `to` through this binding?
    pub fn allows(&self, from: &str, to: &str) -> Result<(), String> {
        let (from, to) = (from.to_ascii_lowercase(), to.to_ascii_lowercase());
        if !self.allowed_sender_addresses.is_empty() && !self.allowed_sender_addresses.contains(&from) {
            return Err(format!("the binding does not send from {from}"));
        }
        if self.destination_address.as_ref().is_some_and(|d| *d != to) {
            return Err(format!("the binding sends only to its destination_address, not {to}"));
        }
        if !self.allowed_destination_addresses.is_empty() && !self.allowed_destination_addresses.contains(&to) {
            return Err(format!("{to} is not one of the binding's allowed_destination_addresses"));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRoute {
    #[serde(flatten)]
    pub meta: Meta,
    /// `host/path` glob, e.g. `example.com/api/*` or `*.example.com/*`.
    pub pattern: String,
    /// Script to run; `null` disables workers for matching requests.
    #[serde(default)]
    pub script: Option<String>,
}

impl WorkerRoute {
    pub fn matches(&self, host: &str, path: &str) -> bool {
        glob(self.pattern.as_bytes(), format!("{host}{path}").as_bytes())
    }
}

/// `*` matches any run of characters (including none).
fn glob(pat: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t, mut star, mut mark) = (0, 0, None, 0);
    while t < text.len() {
        if p < pat.len() && pat[p] == b'*' {
            star = Some(p);
            mark = t;
            p += 1;
        } else if p < pat.len() && pat[p] == text[t] {
            p += 1;
            t += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            t = mark;
        } else {
            return false;
        }
    }
    pat[p..].iter().all(|c| *c == b'*')
}

impl Item for WorkerRoute {
    item_boilerplate!(worker_routes);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        let p = self.pattern.trim().to_string();
        let p = p.strip_prefix("https://").or(p.strip_prefix("http://")).unwrap_or(&p).to_string();
        let (host, path) = match p.find('/') {
            Some(i) => (p[..i].to_ascii_lowercase(), p[i..].to_string()),
            None => (p.to_ascii_lowercase(), "/".to_string()),
        };
        if !in_zone(zone, host.trim_start_matches("*.").trim_start_matches('*')) {
            return invalid(format!("route pattern host must belong to zone {}", zone.name));
        }
        self.pattern = format!("{host}{path}");
        if d.worker_routes.iter().any(|r| r.pattern == self.pattern && r.meta.id != self.meta.id) {
            return Err(StoreError::Conflict("a route with this pattern already exists".into()));
        }
        if let Some(s) = &self.script {
            if !d.workers.iter().any(|w| &w.name == s) {
                return invalid(format!("worker script '{s}' does not exist"));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::glob;

    #[test]
    fn route_globs() {
        let m = |p: &str, t: &str| glob(p.as_bytes(), t.as_bytes());
        assert!(m("example.com/api/*", "example.com/api/v1/users"));
        assert!(m("example.com/api/*", "example.com/api/"));
        assert!(!m("example.com/api/*", "example.com/other"));
        assert!(m("*.example.com/*", "a.b.example.com/x"));
        assert!(!m("*.example.com/*", "example.com/x"));
        assert!(m("*example.com/*.jpg", "www.example.com/img/a.jpg"));
        assert!(m("example.com/", "example.com/"));
        assert!(!m("example.com/", "example.com/x"));
    }
}

// -------------------------------------------------------- e-mail rules ----

/// What happens to mail for an address of the zone.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EmailRule {
    #[serde(flatten)]
    pub meta: Meta,
    /// The address this rule is for: its part before the @ (or the whole
    /// address, which must be in the zone or below it), or "*" for every
    /// address no other rule is for.
    pub address: String,
    /// forward: pass the mail on to the destinations. drop: take it and
    /// throw it away. worker: hand the message to a Worker script's `email()` handler.
    #[serde(default = "EmailRule::forward")]
    pub action: String,
    /// Mailboxes elsewhere that get the mail (when `action == "forward"`).
    #[serde(default)]
    pub destinations: Vec<String>,
    /// Worker script name (when `action == "worker"`).
    #[serde(default)]
    pub worker: Option<String>,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
}

/// A mailbox: local@domain, lower-cased domain. Not the full grammar of
/// RFC 5321, just what a sane address looks like.
pub fn check_mailbox(what: &str, address: &str) -> Result<String, StoreError> {
    const SPECIALS: &[u8] = b"!#$%&'*+-/=?^_`{|}~.";
    let address = address.trim();
    let Some((local, domain)) = address.rsplit_once('@') else { return invalid(format!("{what}: '{address}' is not an e-mail address")) };
    let local_ok = !local.is_empty() && local.len() <= 64 && local.bytes().all(|b| b.is_ascii_alphanumeric() || SPECIALS.contains(&b));
    if !local_ok || local.starts_with('.') || local.ends_with('.') || local.contains("..") {
        return invalid(format!("{what}: '{address}' is not an e-mail address"));
    }
    let domain = check_host(what, domain)?;
    if !domain.contains('.') || domain.parse::<std::net::IpAddr>().is_ok() {
        return invalid(format!("{what}: '{address}' is not an e-mail address"));
    }
    Ok(format!("{local}@{domain}"))
}

impl EmailRule {
    fn forward() -> String {
        "forward".into()
    }
}

impl Item for EmailRule {
    item_boilerplate!(email_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        one_of("action", &self.action, &["forward", "drop", "worker"])?;
        let address = self.address.trim().to_ascii_lowercase();
        self.address = if address == "*" {
            address
        } else {
            // a bare local part means "at the zone's own name"
            let full = if address.contains('@') { address } else { format!("{address}@{}", zone.name) };
            let full = check_mailbox("address", &full)?;
            let domain = full.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
            if domain != zone.name && !domain.ends_with(&format!(".{}", zone.name)) {
                return invalid(format!("address: '{full}' is not an address of {}", zone.name));
            }
            full
        };
        let taken = d.email_rules.iter().any(|r| r.meta.zone_id == zone.id && r.meta.id != self.meta.id && r.address == self.address);
        if taken {
            return Err(StoreError::Conflict(format!("there is a rule for {} already", self.address)));
        }
        if self.action == "drop" {
            self.destinations.clear();
            self.worker = None;
        } else if self.action == "worker" {
            self.destinations.clear();
            let name = self.worker.as_deref().map(str::trim).filter(|s| !s.is_empty()).ok_or_else(|| {
                StoreError::Invalid("a worker email rule requires a worker script name".into())
            })?;
            if !d.workers.iter().any(|w| w.name == name) {
                return invalid(format!("worker script '{name}' does not exist"));
            }
            self.worker = Some(name.to_string());
        } else {
            self.worker = None;
            let mut destinations = Vec::new();
            for destination in &self.destinations {
                let mailbox = check_mailbox("destinations", destination)?;
                let domain = mailbox.rsplit_once('@').map(|(_, d)| d).unwrap_or_default();
                // (forwarding into a zone we route ourselves would only go in circles)
                let ours = |z: &Zone| domain == z.name || domain.ends_with(&format!(".{}", z.name));
                if ours(zone) || d.zones.iter().any(|z| z.settings.email_routing && !z.waiting() && ours(z)) {
                    return invalid(format!("destinations: {mailbox} is an address of a zone whose mail is routed here"));
                }
                if !destinations.contains(&mailbox) {
                    destinations.push(mailbox);
                }
            }
            if destinations.is_empty() || destinations.len() > 10 {
                return invalid("a forwarding rule has between 1 and 10 destinations");
            }
            self.destinations = destinations;
        }
        if self.description.len() > 200 {
            return invalid("description exceeds 200 characters");
        }
        Ok(())
    }
}

// ----------------------------------------------------- redirect rules ----

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedirectRule {
    #[serde(flatten)]
    pub meta: Meta,
    #[serde(default)]
    pub expression: String,
    /// Absolute URL or a path starting with `/`.
    pub target_url: String,
    #[serde(default = "RedirectRule::default_status")]
    pub status_code: u16,
    /// Append the request's query string to the target.
    #[serde(default)]
    pub preserve_query_string: bool,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
}

impl RedirectRule {
    fn default_status() -> u16 {
        302
    }
}

impl Item for RedirectRule {
    item_boilerplate!(redirect_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        let t = &self.target_url;
        let well_formed = (t.starts_with("https://") || t.starts_with("http://") || t.starts_with('/'))
            && t.bytes().all(|b| b.is_ascii_graphic());
        if !well_formed {
            return invalid("target_url must be an http(s) URL or a path starting with '/'");
        }
        if ![301, 302, 303, 307, 308].contains(&self.status_code) {
            return invalid("status_code must be 301, 302, 303, 307 or 308");
        }
        Ok(())
    }
}

// ---------------------------------------------------- transform rules ----

/// Headers the edge frames requests and responses with: neither transform
/// rules nor snippets (crate::workers::snippets) may set or remove them.
pub const PROTECTED_HEADERS: [&str; 5] = ["host", "content-length", "transfer-encoding", "connection", "upgrade"];

/// Rewrites the request before it reaches workers/origin and the response
/// before it reaches the client. All matching rules apply, in priority order.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransformRule {
    #[serde(flatten)]
    pub meta: Meta,
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// Replace the request path (the query string is kept).
    #[serde(default)]
    pub rewrite_path: Option<String>,
    #[serde(default)]
    pub set_request_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_request_headers: Vec<String>,
    #[serde(default)]
    pub set_response_headers: BTreeMap<String, String>,
    #[serde(default)]
    pub remove_response_headers: Vec<String>,
}

impl Item for TransformRule {
    item_boilerplate!(transform_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        let check_name = |n: &str| {
            let name = n.to_ascii_lowercase();
            if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() || PROTECTED_HEADERS.contains(&name.as_str()) {
                return invalid(format!("header '{n}' cannot be modified"));
            }
            Ok(name)
        };
        for map in [&mut self.set_request_headers, &mut self.set_response_headers] {
            let mut normalized = BTreeMap::new();
            for (k, v) in map.iter() {
                if hyper::header::HeaderValue::from_str(v).is_err() {
                    return invalid(format!("invalid value for header '{k}'"));
                }
                normalized.insert(check_name(k)?, v.clone());
            }
            *map = normalized;
        }
        for list in [&mut self.remove_request_headers, &mut self.remove_response_headers] {
            *list = list.iter().map(|n| check_name(n)).collect::<Result<_, _>>()?;
        }
        if let Some(p) = &self.rewrite_path {
            if !p.starts_with('/') || p.contains(['?', '#']) || !p.bytes().all(|b| b.is_ascii_graphic()) {
                return invalid("rewrite_path must be a path starting with '/' without query or fragment");
            }
        }
        let empty = self.rewrite_path.is_none()
            && self.set_request_headers.is_empty()
            && self.remove_request_headers.is_empty()
            && self.set_response_headers.is_empty()
            && self.remove_response_headers.is_empty();
        if empty {
            return invalid("a transform rule needs at least one action");
        }
        Ok(())
    }
}

// -------------------------------------------------------- cache rules ----

/// Overrides the default cache eligibility; the first matching rule wins.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheRule {
    #[serde(flatten)]
    pub meta: Meta,
    #[serde(default)]
    pub expression: String,
    #[serde(default)]
    pub description: String,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    /// `true`: cache matching responses whatever their file type
    /// ("cache everything"); `false`: never cache them.
    pub cache: bool,
    /// Seconds to keep matching responses, ignoring the origin's
    /// `Cache-Control`.
    #[serde(default)]
    pub edge_ttl: Option<u32>,
    /// One copy whatever the query string: the key is the path alone.
    #[serde(default)]
    pub ignore_query: bool,
    /// Request headers whose values are part of the key: one copy per
    /// value (crate::edge::cachekey). Stored in lower case.
    #[serde(default)]
    pub cache_key_headers: Vec<String>,
    /// Cookies whose values are part of the key; names keep their case.
    #[serde(default)]
    pub cache_key_cookies: Vec<String>,
    /// Keep only what the origin gives a lifetime itself (`max-age`,
    /// `s-maxage`, `Expires`): a page that says nothing is not kept, however
    /// wide the expression. Not with `edge_ttl`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bypass_by_default: bool,
    /// Take `Set-Cookie` off the answers this rule has kept, instead of not
    /// keeping them for it. Nobody gets the cookie then, the first visitor
    /// included; an answer to a visitor who already has a cookie of that
    /// name may be made for them and is left as it is, not kept.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub strip_set_cookie: bool,
    /// For how many seconds past its expiry a copy is still served while a
    /// new one is fetched, in place of the origin's `stale-while-revalidate`
    /// (0: never). At most crate::edge::cache::STALE_MAX.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_while_revalidate: Option<u32>,
    /// The same while the origin is down or fails, in place of its
    /// `stale-if-error` (or the 24 hours without one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_if_error: Option<u32>,
    /// Seconds browsers may keep the answer, in place of the origin's
    /// `Cache-Control` and the zone's `browser_cache_ttl` (0: they ask again
    /// each time).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_ttl: Option<u32>,
    /// Lifetimes by the answer's status, before `edge_ttl`: the first that
    /// covers it counts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub status_code_ttl: Vec<StatusTtl>,
}

/// How long answers of some statuses are kept, as Cloudflare writes it: one
/// `status_code`, or a `status_code_range` (either end may be left out).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusTtl {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_code_range: Option<StatusRange>,
    /// Seconds; 0 and -1 do not keep them.
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StatusRange {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to: Option<u16>,
}

/// At most this many entries in a rule's `status_code_ttl`.
const MAX_STATUS_TTLS: usize = 16;
/// The longest a server error is kept: long enough to spare an origin that
/// is failing, short enough that a site that is back is seen to be.
const MAX_ERROR_TTL: i64 = 60;
/// Answers to one visitor, or that make no sense out of a cache: their
/// status never gets a lifetime of its own.
const NEVER_KEPT: [u16; 6] = [206, 304, 401, 403, 407, 429];

impl StatusTtl {
    /// First and last status it covers.
    fn span(&self) -> (u16, u16) {
        match (&self.status_code, &self.status_code_range) {
            (Some(code), _) => (*code, *code),
            (None, Some(r)) => (r.from.unwrap_or(100), r.to.unwrap_or(599)),
            (None, None) => (0, 0),
        }
    }

    pub fn covers(&self, status: u16) -> bool {
        let (from, to) = self.span();
        // (a range with a lifetime passes over what is never kept)
        (from..=to).contains(&status) && !(self.value > 0 && NEVER_KEPT.contains(&status))
    }

    fn validate(&self) -> Result<(), String> {
        let (from, to) = self.span();
        if self.status_code.is_some() == self.status_code_range.is_some() {
            return Err("each entry has a status_code or a status_code_range".into());
        }
        if self.status_code_range.as_ref().is_some_and(|r| r.from.is_none() && r.to.is_none()) {
            return Err("a status_code_range has a from, a to, or both".into());
        }
        if from < 100 || to > 599 || from > to {
            return Err("status codes are 100 to 599, a range's from not after its to".into());
        }
        if !(-1..=31_536_000).contains(&self.value) {
            return Err("a value is -1 or 0 (not kept) to 31536000 seconds".into());
        }
        if self.value > 0 && (from < 200 || (from == to && NEVER_KEPT.contains(&from))) {
            return Err(format!("answers with status {from} are never kept"));
        }
        if to >= 500 && self.value > MAX_ERROR_TTL {
            return Err(format!("server errors (500 and up) are kept at most {MAX_ERROR_TTL} seconds"));
        }
        Ok(())
    }
}

impl Item for CacheRule {
    item_boilerplate!(cache_rules);
    fn validate(&mut self, zone: &Zone, d: &Data) -> Result<(), StoreError> {
        check_expr(&self.expression, zone, &self.meta.id, d)?;
        if self.edge_ttl.is_some_and(|t| t == 0 || t > 31_536_000) {
            return invalid("edge_ttl must be between 1 and 31536000 seconds");
        }
        crate::edge::cachekey::check_headers(&mut self.cache_key_headers).map_err(StoreError::Invalid)?;
        crate::edge::cachekey::check_cookies(&self.cache_key_cookies).map_err(StoreError::Invalid)?;
        if self.bypass_by_default && self.edge_ttl.is_some() {
            return invalid("bypass_by_default keeps the origin's lifetimes, edge_ttl replaces them: only one of the two");
        }
        for (name, secs) in [("stale_while_revalidate", self.stale_while_revalidate), ("stale_if_error", self.stale_if_error)] {
            if secs.is_some_and(|s| u64::from(s) > crate::edge::cache::STALE_MAX) {
                return invalid(format!("{name} must be at most {} seconds (7 days)", crate::edge::cache::STALE_MAX));
            }
        }
        if self.browser_ttl.is_some_and(|t| t > 31_536_000) {
            return invalid("browser_ttl must be at most 31536000 seconds");
        }
        if self.status_code_ttl.len() > MAX_STATUS_TTLS {
            return invalid(format!("status_code_ttl holds at most {MAX_STATUS_TTLS} entries"));
        }
        for (i, t) in self.status_code_ttl.iter().enumerate() {
            t.validate().map_err(|e| StoreError::Invalid(format!("status_code_ttl[{i}]: {e}")))?;
        }
        Ok(())
    }
}

// --------------------------------------------------------- edge nodes ----

/// One edge server of the fleet and the part of the world it serves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeNode {
    #[serde(default)]
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub ipv4: Option<std::net::Ipv4Addr>,
    #[serde(default)]
    pub ipv6: Option<std::net::Ipv6Addr>,
    /// Continents (AF AN AS EU NA OC SA) whose visitors are sent here.
    #[serde(default)]
    pub continents: Vec<String>,
    /// Disabled nodes are left out of DNS answers.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Traffic the node may serve per period, in GB (10^9 bytes of response
    /// bodies). Past `traffic_dns_gb` it is left out of DNS answers; past
    /// `traffic_throttle_gb` its speed limit sets in; past
    /// `traffic_limit_gb` it answers every request with a notice.
    #[serde(default)]
    pub traffic_dns_gb: Option<f64>,
    #[serde(default)]
    pub traffic_throttle_gb: Option<f64>,
    #[serde(default)]
    pub traffic_limit_gb: Option<f64>,
    /// What the node's provider includes per month, in GB, in and out
    /// together (Lightsail's data transfer allowance). Without it a
    /// Lightsail instance's own is used (see crate::limits); 0 says the node
    /// has none. With one, the node counts all its network interfaces carry
    /// and stops serving at 80% of it.
    #[serde(default)]
    pub traffic_allowance_gb: Option<f64>,
    /// What the provider shows the node used in the current period, in GB
    /// (in and out together), for a count that could not see the whole
    /// period (see crate::limits): from `traffic_used_set_at`, which the
    /// store sets whenever this changes, the count goes on from it. A
    /// figure set in an earlier period is not used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic_used_gb: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub traffic_used_set_at: String,
    /// `month` or `day` (UTC).
    #[serde(default = "EdgeNode::monthly")]
    pub traffic_period: String,
    /// Day of the month (1-28) on which a monthly allowance starts over.
    #[serde(default = "EdgeNode::first")]
    pub traffic_reset_day: u32,
    /// Upper bound on the speed at which the node sends responses, in
    /// Mbit/s: always, or from `traffic_throttle_gb` on if that is set.
    #[serde(default)]
    pub rate_limit_mbps: Option<f64>,
    /// How DNS treats this node past `traffic_dns_gb`: `drop` (100% removed
    /// immediately) or `linear` (probabilistically offloaded from 0% at
    /// `traffic_dns_gb` to 100% at `traffic_limit_gb`).
    #[serde(default = "EdgeNode::drop_mode")]
    pub dns_offload_mode: String,
    /// When true and the node is past `traffic_dns_gb`, its public DNS
    /// listener (port 53) stops replying so recursive resolvers move to
    /// other name servers. Loopback queries still answer for health checks.
    #[serde(default)]
    pub dns_silent_on_limit: bool,
    /// Optional data-center index reported as `dc=<n>` in `/cdn-cgi/fucf-trace`
    /// (defaults to trailing digits in `name`, or 1 when omitted).
    #[serde(default)]
    pub dc: Option<u32>,
    /// Location code shown as `colo=` in the trace and on the edge's error
    /// pages: the IATA code of the nearest airport, like Cloudflare's (`NRT`,
    /// `CMH`). Several machines at one place share it and differ in `dc`
    /// (and so in `fl`). Defaults to the node name without trailing digits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colo: Option<String>,
    /// Node role (`"peer"` or `"accelerate"`, empty defaults to `"peer"`).
    #[serde(default)]
    pub role: String,
    /// This node sends the fleet's mail out (crate::mail_out): its network
    /// lets port 25 out. Where any node has this, only such nodes talk to
    /// the world's mail exchangers and the others hand them their mail;
    /// with none, every node sends from where it is.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mail_send: bool,
    /// The name this node greets other mail servers with when it sends:
    /// the one the reverse DNS (PTR) of its address gives, which resolves
    /// back to that address. Unset: the first `--mail-host`, else the panel's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_hostname: Option<String>,
    /// Recipients a sending node sends to per hour, at most (null: 2000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mail_send_per_hour: Option<u32>,
    /// The node's network lets port 25 out (set by hand; a sending node,
    /// `mail_send`, always has it).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub port25_out: bool,
    /// Look now and then whether port 25 really gets out from here
    /// (crate::mail_out::Outbound::spawn_probe): only on a node with
    /// `port25_out`, and off unless set, since knocking on the big mail
    /// providers' port 25 from a network that blocks it can get the
    /// address flagged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub port25_probe: bool,
    /// The provider does not limit the node's traffic: no thresholds, no
    /// allowance (not even a detected Lightsail plan) apply to it. The
    /// count still runs, for the panel.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub traffic_unlimited: bool,
    /// The speed of the node's network, in Mbit/s, set by hand. Where any
    /// of the nodes DNS could hand out has one, a node is picked for each
    /// answer with odds by its speed (crate::dns::resolver), the others
    /// counting as [`EdgeNode::DEFAULT_BANDWIDTH_MBPS`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bandwidth_mbps: Option<f64>,
    /// Per-subdomain allowlist when this node runs in `accelerate` mode
    /// (exact or `*.domain` wildcard; empty = never returned in DNS / 403 on edge).
    #[serde(default)]
    pub accel_hosts: Vec<String>,
    /// The node added itself to the fleet (`--auto-register`, see
    /// crate::detect): its empty addresses may be filled from what it detects.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_registered: bool,
    /// Not handed out in DNS answers until the health probes of a node have
    /// seen it up; set on a node that added itself, cleared by the first
    /// node whose probes see it up.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub awaiting_probe: bool,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl EdgeNode {
    /// What DNS takes as the speed of a node with none set, when others have one.
    pub const DEFAULT_BANDWIDTH_MBPS: f64 = 1000.0;

    /// The node's weight among others for DNS: its speed, or the default.
    pub fn dns_weight(&self) -> f64 {
        self.bandwidth_mbps.filter(|b| *b > 0.0 && b.is_finite()).unwrap_or(Self::DEFAULT_BANDWIDTH_MBPS)
    }

    fn monthly() -> String {
        "month".into()
    }

    fn first() -> u32 {
        1
    }

    fn drop_mode() -> String {
        "drop".into()
    }

    pub fn validate(&mut self, others: &[EdgeNode]) -> Result<(), StoreError> {
        self.colo = self.colo.as_deref().map(|c| c.trim().to_ascii_uppercase()).filter(|c| !c.is_empty());
        if self.colo.as_deref().is_some_and(|c| c.len() != 3 || !c.bytes().all(|b| b.is_ascii_uppercase())) {
            return invalid("colo must be a three-letter airport code (e.g. NRT), or null");
        }
        if self.dc.is_some_and(|n| n == 0 || n > 999) {
            return invalid("dc must be between 1 and 999");
        }
        let amounts = [
            ("traffic_dns_gb", self.traffic_dns_gb),
            ("traffic_throttle_gb", self.traffic_throttle_gb),
            ("traffic_limit_gb", self.traffic_limit_gb),
            ("rate_limit_mbps", self.rate_limit_mbps),
        ];
        for (what, value) in amounts {
            if value.is_some_and(|v| !(v > 0.0 && v.is_finite())) {
                return invalid(format!("{what} must be a positive number (null for none)"));
            }
        }
        if self.traffic_used_gb.is_some_and(|v| !(v >= 0.0 && v.is_finite() && v < 1e9)) {
            return invalid("traffic_used_gb must be a number of GB (null: none)");
        }
        if self.traffic_allowance_gb.is_some_and(|v| !(v >= 0.0 && v.is_finite())) {
            return invalid("traffic_allowance_gb must be a number of GB, 0 for none (null: the Lightsail plan's)");
        }
        // the thresholds come in this order: leave DNS, slow down, stop serving
        let steps: Vec<f64> = [self.traffic_dns_gb, self.traffic_throttle_gb, self.traffic_limit_gb].into_iter().flatten().collect();
        if steps.windows(2).any(|pair| pair[0] > pair[1]) {
            return invalid("the traffic thresholds must not decrease: traffic_dns_gb <= traffic_throttle_gb <= traffic_limit_gb");
        }
        if self.bandwidth_mbps.is_some_and(|v| !(v > 0.0 && v.is_finite() && v <= 1e6)) {
            return invalid("bandwidth_mbps must be a positive number of Mbit/s (null: none)");
        }
        // unlimited traffic: the thresholds are gone, and the speed they slowed down to
        if self.traffic_unlimited {
            if self.traffic_throttle_gb.take().is_some() {
                self.rate_limit_mbps = None;
            }
            (self.traffic_dns_gb, self.traffic_limit_gb) = (None, None);
        }
        if self.traffic_throttle_gb.is_some() && self.rate_limit_mbps.is_none() {
            return invalid("traffic_throttle_gb needs rate_limit_mbps: the speed to slow down to");
        }
        if self.mail_send && self.role == "accelerate" {
            return invalid("an accelerate node does not send mail: mail_send needs a full node");
        }
        self.mail_hostname = match self.mail_hostname.as_deref().map(|h| h.trim().trim_end_matches('.')).filter(|h| !h.is_empty()) {
            None => None,
            Some(h) => {
                let h = check_host("mail_hostname", h)?;
                if !h.contains('.') || h.contains('*') || h.parse::<std::net::IpAddr>().is_ok() {
                    return invalid("mail_hostname must be a host name such as mail.example.com (null: none)");
                }
                Some(h)
            }
        };
        // a node that sends the fleet's mail out has port 25 out
        self.port25_out |= self.mail_send;
        if self.port25_probe && !self.port25_out {
            return invalid("port25_probe needs port25_out: the check runs only where port 25 is said to get out");
        }
        if self.mail_send_per_hour.is_some_and(|n| n == 0 || n > 1_000_000) {
            return invalid("mail_send_per_hour must be between 1 and 1000000 (null: 2000)");
        }
        one_of("dns_offload_mode", &self.dns_offload_mode, &["drop", "linear"])?;
        if self.dns_offload_mode == "linear" && self.traffic_dns_gb.is_some() && self.traffic_limit_gb.is_none() {
            return invalid("dns_offload_mode 'linear' needs traffic_limit_gb as the 100% upper bound");
        }
        one_of("traffic_period", &self.traffic_period, &["month", "day"])?;
        if !(1..=28).contains(&self.traffic_reset_day) {
            return invalid("traffic_reset_day must be between 1 and 28");
        }
        if self.dc == Some(0) {
            return invalid("dc must be >= 1");
        }
        self.name = self.name.trim().to_ascii_lowercase();
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 32
            && self.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            return invalid("node names may contain a-z, 0-9 and '-' (max 32 characters)");
        }
        if others.iter().any(|n| n.name == self.name && n.id != self.id) {
            return Err(StoreError::Conflict(format!("a node named '{}' already exists", self.name)));
        }
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return invalid("a node needs an IPv4 or IPv6 address");
        }
        for c in &mut self.continents {
            *c = c.trim().to_ascii_uppercase();
            if !crate::geo::CONTINENTS.contains(&c.as_str()) {
                return invalid(format!("unknown continent '{c}' (use AF, AN, AS, EU, NA, OC, SA)"));
            }
        }
        self.continents.sort();
        self.continents.dedup();
        self.role = self.role.trim().to_ascii_lowercase();
        if !self.role.is_empty() {
            one_of("role", &self.role, &["peer", "accelerate"])?;
        }
        let mut normalized_accel = Vec::with_capacity(self.accel_hosts.len());
        for h in &self.accel_hosts {
            let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            if h != "*" {
                let check = h.strip_prefix("*.").unwrap_or(&h);
                check_host("accel_hosts", check)?;
            }
            if !normalized_accel.contains(&h) {
                normalized_accel.push(h);
            }
        }
        self.accel_hosts = normalized_accel;
        Ok(())
    }
}

/// Where a node is, as visitors are told (trace, error pages): `(COLO, dc)`.
/// Without a configured colo, the name without its trailing digits; without
/// a configured dc, those digits (1 when there are none): `us2` -> `("US", 2)`.
pub fn colo_and_dc(node: &str, configured_colo: Option<&str>, configured_dc: Option<u32>) -> (String, u32) {
    let trimmed = node.trim_end_matches(|c: char| c.is_ascii_digit());
    let digits = &node[trimmed.len()..];
    let colo = configured_colo.unwrap_or(if trimmed.is_empty() { node } else { trimmed }).to_ascii_uppercase();
    let dc = configured_dc.unwrap_or_else(|| digits.parse::<u32>().ok().filter(|&n| n >= 1).unwrap_or(1));
    (colo, dc)
}

/// Returns true if `host` matches any entry in `allowlist` (exact, `*.domain`, or `*`).
/// Empty `allowlist` always returns `false`.
pub fn accel_host_matches(allowlist: &[String], host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || allowlist.is_empty() {
        return false;
    }
    allowlist.iter().any(|pat| {
        if pat == "*" {
            true
        } else if let Some(suffix) = pat.strip_prefix("*.") {
            h.ends_with(&format!(".{suffix}")) && h.len() > suffix.len() + 1
        } else {
            h == *pat
        }
    })
}

/// A cache purge, replicated so every node drops the same objects.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PurgeOp {
    pub id: String,
    pub zone_id: String,
    #[serde(default)]
    pub everything: bool,
    #[serde(default)]
    pub files: Vec<String>,
    #[serde(default)]
    pub prefixes: Vec<String>,
    /// What the origin tagged with one of these (`Cache-Tag`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// Self-owned per-node traffic-limit and mainland-China reachability telemetry
/// replicated across peers via LWW without primary-only overwrites.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NodeTelemetry {
    pub node: String,
    pub limit_state: crate::limits::State,
    pub offload_pct: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gfw: Option<crate::gfw::GfwStatus>,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

/// Steers a class of visitors (by country, continent and/or network
/// operator) to an ordered list of edge nodes: the first healthy one is
/// answered. Rules are tried in priority order before the per-continent
/// assignment of the nodes themselves.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SteerRule {
    #[serde(default)]
    pub id: String,
    pub name: String,
    /// ISO country codes; empty matches any country.
    #[serde(default)]
    pub countries: Vec<String>,
    /// ISO 3166-2 subdivision codes (provinces/states, e.g. `JS`, `ZJ`, `SH`, `SD`, `AH`); empty matches any region.
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub continents: Vec<String>,
    /// Autonomous system numbers of the visitor's network.
    #[serde(default)]
    pub asns: Vec<u32>,
    /// Substrings of the operator name (case-insensitive), as an alternative to `asns`.
    #[serde(default)]
    pub as_orgs: Vec<String>,
    /// `route` (default): answer the first healthy node of `nodes`.
    /// `block`: refuse to resolve for these visitors (DNS-level blocking).
    #[serde(default = "SteerRule::route")]
    pub action: String,
    /// Node names in order of preference.
    #[serde(default)]
    pub nodes: Vec<String>,
    #[serde(default)]
    pub priority: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub created_on: String,
    #[serde(default)]
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl SteerRule {
    fn route() -> String {
        "route".into()
    }

    pub fn matches(&self, loc: &crate::geo::Location) -> bool {
        let in_list = |list: &[String], value: &Option<String>| list.is_empty() || value.as_ref().is_some_and(|v| list.contains(v));
        let network = (self.asns.is_empty() && self.as_orgs.is_empty())
            || loc.asn.is_some_and(|a| self.asns.contains(&a))
            || loc.as_org.as_ref().is_some_and(|org| self.as_orgs.iter().any(|k| org.contains(k.as_str())));
        in_list(&self.countries, &loc.country)
            && in_list(&self.regions, &loc.region)
            && in_list(&self.continents, &loc.continent)
            && network
    }

    pub fn validate(&mut self, nodes: &[EdgeNode]) -> Result<(), StoreError> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.len() > 64 {
            return invalid("a steering rule needs a name (max 64 characters)");
        }
        for c in &mut self.countries {
            *c = c.trim().to_ascii_uppercase();
            if c.len() != 2 || !c.bytes().all(|b| b.is_ascii_uppercase()) {
                return invalid(format!("'{c}' is not a two-letter country code"));
            }
        }
        for r in &mut self.regions {
            *r = r.trim().to_ascii_uppercase();
            if r.is_empty() || r.len() > 8 || !r.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                return invalid(format!("'{r}' is not a valid region/subdivision code"));
            }
        }
        self.regions.sort();
        self.regions.dedup();
        for c in &mut self.continents {
            *c = c.trim().to_ascii_uppercase();
            if !crate::geo::CONTINENTS.contains(&c.as_str()) {
                return invalid(format!("unknown continent '{c}'"));
            }
        }
        self.as_orgs = self.as_orgs.iter().map(|o| o.trim().to_ascii_lowercase()).filter(|o| !o.is_empty()).collect();
        one_of("action", &self.action, &["route", "fastest", "block"])?;
        if self.action == "block" {
            self.nodes.clear();
        } else if self.nodes.is_empty() && self.action == "route" {
            return invalid("a routing rule needs at least one node");
        }
        for n in &self.nodes {
            if !nodes.iter().any(|e| &e.name == n) {
                return invalid(format!("node '{n}' does not exist"));
            }
        }
        Ok(())
    }
}

// --------------------------------------------------- local proxy rules ----

/// One backend endpoint in a `LocalProxyRule`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyUpstream {
    /// Upstream URL: `http://`, `https://`, `h2c://`, `ws://`, or `wss://`.
    pub url: String,
    /// Relative weight for weighted load balancing (default 1, must be >= 1).
    #[serde(default = "ProxyUpstream::default_weight")]
    pub weight: u32,
    /// Skip TLS certificate verification when connecting to `https://` or `wss://`.
    #[serde(default)]
    pub tls_insecure: bool,
}

impl ProxyUpstream {
    fn default_weight() -> u32 {
        1
    }
}

impl Default for ProxyUpstream {
    fn default() -> Self {
        ProxyUpstream {
            url: String::new(),
            weight: 1,
            tls_insecure: false,
        }
    }
}

/// A fixed answer for a `LocalProxyRule` (Caddy's `respond`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticResponse {
    /// HTTP status (100-599, default 200).
    pub status: u16,
    pub body: String,
    /// `Content-Type` of the body (default `text/plain; charset=utf-8`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
}

impl Default for StaticResponse {
    fn default() -> Self {
        StaticResponse { status: 200, body: String::new(), content_type: None }
    }
}

/// Further conditions on a request (Caddy's request matchers), besides the
/// rule's hosts and path. Every condition given must hold; the values of one
/// condition are alternatives (`methods: ["GET", "HEAD"]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ProxyMatch {
    /// HTTP methods, upper case.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
    /// Path patterns with `*` wildcards (`/api/*`, `*.php`, `/u/*/edit`),
    /// compared case-insensitively with the decoded path, as Caddy's `path`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
    /// A regular expression the decoded path must match; its groups are
    /// `{re.1}`, `{re.name}` in placeholders.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path_regex: Option<String>,
    /// Header name -> accepted values (`*` wildcards). No values: the header
    /// must be there. A name starting with `!`: the header must be absent.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, Vec<String>>,
    /// Header name -> a regular expression one of its values must match.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub header_regex: BTreeMap<String, String>,
    /// Query parameter -> accepted values (`*` wildcards; `*` alone: any value,
    /// even empty). No values: the parameter must be there.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub query: BTreeMap<String, Vec<String>>,
    /// Visitor addresses or networks (`203.0.113.0/24`, `2001:db8::/32`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub remote_ip: Vec<String>,
    /// Each of these must NOT match (Caddy's `not`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub not: Vec<ProxyMatch>,
    /// Caddy's `vars` matcher: a placeholder (`{http.request.tls.server_name}`)
    /// or a variable of the rule's `vars` -> accepted values (`*` wildcards).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, Vec<String>>,
    /// Caddy's `vars_regexp`: a placeholder or variable -> a regular
    /// expression its value must match (groups: `{re.<name>.1}`).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vars_regex: BTreeMap<String, String>,
    /// Caddy's `expression` matcher (a part of CEL, see `crate::celexpr`),
    /// e.g. `{http.request.tls.server_name} in ['a.example', 'b.example']`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expression: Option<String>,
}

impl ProxyMatch {
    pub fn is_empty(&self) -> bool {
        *self == ProxyMatch::default()
    }

    fn validate(&mut self, depth: usize) -> Result<(), StoreError> {
        if depth > 4 {
            return invalid("match.not is nested too deeply");
        }
        for m in &mut self.methods {
            *m = m.trim().to_ascii_uppercase();
            if m.is_empty() || m.len() > 32 || !m.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
                return invalid(format!("match.methods: '{m}' is not a method"));
            }
        }
        self.methods.retain(|m| !m.is_empty());
        self.methods.dedup();
        for p in &mut self.paths {
            *p = p.trim().to_string();
            if p.is_empty() || p.len() > 512 || p.contains(['?', '#']) || !(p.starts_with('/') || p.starts_with('*')) {
                return invalid(format!("match.paths: '{p}' must start with '/' or '*' and must not contain '?' or '#'"));
            }
        }
        if let Some(re) = &mut self.path_regex {
            *re = re.trim().to_string();
            if re.is_empty() {
                self.path_regex = None;
            } else {
                check_regex("match.path_regex", re)?;
            }
        }
        let mut headers = BTreeMap::new();
        for (k, v) in std::mem::take(&mut self.headers) {
            let (bang, name) = match k.trim().strip_prefix('!') {
                Some(n) => ("!", n.trim().to_ascii_lowercase()),
                None => ("", k.trim().to_ascii_lowercase()),
            };
            if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return invalid(format!("match.headers: '{k}' is not a header name"));
            }
            if !bang.is_empty() && !v.is_empty() {
                return invalid(format!("match.headers: '{k}' means absent and takes no values"));
            }
            headers.insert(format!("{bang}{name}"), v);
        }
        self.headers = headers;
        let mut header_regex = BTreeMap::new();
        for (k, v) in std::mem::take(&mut self.header_regex) {
            let name = k.trim().to_ascii_lowercase();
            if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                return invalid(format!("match.header_regex: '{k}' is not a header name"));
            }
            check_regex("match.header_regex", &v)?;
            header_regex.insert(name, v);
        }
        self.header_regex = header_regex;
        for (k, values) in &mut self.vars {
            check_var_key("match.vars", k)?;
            for v in values.iter_mut() {
                if v.len() > 1024 {
                    return invalid("match.vars: values are limited to 1024 characters");
                }
            }
        }
        for (k, v) in &self.vars_regex {
            check_var_key("match.vars_regex", k)?;
            check_regex("match.vars_regex", v)?;
        }
        if let Some(e) = &mut self.expression {
            *e = e.trim().to_string();
            if e.is_empty() {
                self.expression = None;
            } else if let Err(err) = crate::celexpr::parse(e) {
                return invalid(format!("match.expression: {err}"));
            }
        }
        if self.query.keys().any(|k| k.is_empty() || k.len() > 256) {
            return invalid("match.query: parameter names are 1-256 characters");
        }
        for net in &mut self.remote_ip {
            *net = net.trim().to_string();
            if parse_net(net).is_none() {
                return invalid(format!("match.remote_ip: '{net}' is not an address or network"));
            }
        }
        for inner in &mut self.not {
            inner.validate(depth + 1)?;
            if inner.is_empty() {
                return invalid("match.not: an empty condition would never let anything through");
            }
        }
        Ok(())
    }
}

/// A `vars` key: a placeholder (`{host}`) or a variable name.
fn check_var_key(what: &str, k: &str) -> Result<(), StoreError> {
    let name = match k.strip_prefix('{').and_then(|x| x.strip_suffix('}')) {
        Some(inner) => inner,
        None => k,
    };
    if name.is_empty() || name.len() > 128 || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':')) {
        return invalid(format!("{what}: '{k}' is not a placeholder or variable name"));
    }
    Ok(())
}

/// `203.0.113.7`, `203.0.113.0/24`, `2001:db8::/32`: the network and its prefix length.
pub fn parse_net(text: &str) -> Option<(std::net::IpAddr, u8)> {
    let (ip, len) = match text.split_once('/') {
        Some((ip, len)) => (ip.trim().parse::<std::net::IpAddr>().ok()?, Some(len.trim().parse::<u8>().ok()?)),
        None => (text.trim().parse::<std::net::IpAddr>().ok()?, None),
    };
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(max);
    (len <= max).then_some((ip, len))
}

fn check_regex(what: &str, re: &str) -> Result<(), StoreError> {
    if re.len() > 1024 {
        return invalid(format!("{what} is limited to 1024 characters"));
    }
    regex::RegexBuilder::new(re)
        .size_limit(1 << 20)
        .build()
        .map(|_| ())
        .map_err(|e| StoreError::Invalid(format!("{what}: {e}")))
}

/// Ask for a user name and password (Caddy's `basicauth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct BasicAuth {
    /// Shown by the browser's prompt (default `restricted`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub realm: Option<String>,
    /// User name -> bcrypt hash (`$2a$`/`$2b$`/`$2y$`, as `fucf hash-password`,
    /// `caddy hash-password` or `htpasswd -B` print them; Caddy's base64 form
    /// too). A value that is not a hash is taken as the password and hashed
    /// when the rule is saved.
    pub users: BTreeMap<String, String>,
}

/// Ask another service whether the request may go on (Caddy's `forward_auth`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ForwardAuth {
    /// The service (`http://`, `https://` or `h2c://`; a path in it is kept).
    pub url: String,
    /// Path (and query) asked of it, placeholders allowed (default: the request's own).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uri: Option<String>,
    /// Headers of its 2xx answer copied into the request (`Remote-User`, or
    /// `Remote-User>X-User` to rename); the visitor's own are dropped first.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub copy_headers: Vec<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub tls_insecure: bool,
}

/// Native reverse-proxy rule (Caddy replacement) + Hysteria 2 masquerade fallback.
///
/// What a matching request gets, in this order: `redirect_url`, `respond`,
/// files from `file_root`, or the `upstreams`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalProxyRule {
    pub id: String,
    pub name: String,
    /// Edge node names this rule applies to; empty means all nodes.
    pub nodes: Vec<String>,
    /// Optional listener port scope (e.g. `3443` or `18480`); `None` matches any port.
    pub listen_port: Option<u16>,
    /// Hostnames matched by this rule (exact or `*.domain` or `*`). Empty matches any
    /// host on `listen_port`/proxy listeners or in `is_fallback` mode.
    pub hosts: Vec<String>,
    /// Path prefix (or exact path when `exact_path == true`), e.g. `/` or `/api`.
    pub path_prefix: String,
    pub exact_path: bool,
    /// Optional replacement path (or prefix when `strip_prefix` is true) before forwarding.
    pub rewrite_path: Option<String>,
    /// Strip `path_prefix` from the request path before forwarding (prepending `rewrite_path` if set).
    pub strip_prefix: bool,
    /// Immediate HTTP redirect target (e.g. `"/admin"` or `"https://example.com"`), bypassing upstreams.
    pub redirect_url: Option<String>,
    /// HTTP status for `redirect_url` (300-399, default 302).
    pub redirect_status: Option<u16>,
    /// Mask upstream >= 400 responses as `404 Not Found` (`"not found"`).
    pub mask_upstream_errors: bool,
    /// Only an upstream that cannot be reached is answered with that bare 404;
    /// its own 4xx/5xx pass (what a catch-all Caddy site's `handle_errors`
    /// does to the other sites of its listener).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub mask_unreachable: bool,
    pub upstreams: Vec<ProxyUpstream>,
    /// Answer with this instead of forwarding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub respond: Option<StaticResponse>,
    /// Serve files from this directory instead of forwarding (only below the
    /// directories a node allows with `--file-root-allow`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_root: Option<String>,
    /// What is tried for a directory under `file_root` (default `index.html`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub index_files: Vec<String>,
    /// On the nodes the rule names explicitly, obtain a certificate for its
    /// concrete hosts (no wildcards) when no other one covers them, like
    /// Caddy's automatic HTTPS. The node proves the names itself.
    #[serde(default = "yes")]
    pub auto_https: bool,
    /// Answer plain-HTTP requests with a permanent redirect to `https://`.
    pub https_redirect: bool,
    /// Keep the visitor's `Host` header when forwarding to the upstream.
    #[serde(default = "yes")]
    pub preserve_host: bool,
    pub strip_response_headers: Vec<String>,
    pub set_response_headers: BTreeMap<String, String>,
    pub set_request_headers: BTreeMap<String, String>,
    /// Request headers removed before forwarding (Caddy's `header_up -Name`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub strip_request_headers: Vec<String>,
    /// Further conditions on the request (method, headers, query, visitor
    /// address, path patterns, `not`).
    #[serde(rename = "match", skip_serializing_if = "ProxyMatch::is_empty")]
    pub matcher: ProxyMatch,
    /// With `file_root`: the first of these that exists below it is served
    /// (Caddy's `try_files`, e.g. `["{path}", "{path}/", "/index.html"]` for a
    /// single-page app); `=404` (any status) answers with that status.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub try_files: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basic_auth: Option<BasicAuth>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub forward_auth: Option<ForwardAuth>,
    /// Write an access log line per request to `<name>.log` in the node's
    /// `--proxy-log-dir` (nodes without it write nothing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_log: Option<String>,
    /// Variables set for each request the rule takes (Caddy's `vars`):
    /// name -> value (placeholders allowed), read back as `{vars.<name>}`
    /// and by the `vars` / `vars_regex` / `expression` conditions.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub vars: BTreeMap<String, String>,
    /// Catch-all fallback rule (used on Hysteria 2 masquerade front or unmatched proxy hosts).
    pub is_fallback: bool,
    /// Lower runs first.
    pub priority: i32,
    #[serde(default = "yes")]
    pub enabled: bool,
    pub created_on: String,
    pub modified_on: String,
    #[serde(default, skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Default for LocalProxyRule {
    fn default() -> Self {
        LocalProxyRule {
            id: String::new(),
            name: String::new(),
            nodes: Vec::new(),
            listen_port: None,
            hosts: Vec::new(),
            path_prefix: "/".into(),
            exact_path: false,
            rewrite_path: None,
            strip_prefix: false,
            redirect_url: None,
            redirect_status: None,
            mask_upstream_errors: false,
            mask_unreachable: false,
            upstreams: Vec::new(),
            respond: None,
            file_root: None,
            index_files: Vec::new(),
            auto_https: true,
            https_redirect: false,
            preserve_host: true,
            strip_response_headers: Vec::new(),
            set_response_headers: BTreeMap::new(),
            set_request_headers: BTreeMap::new(),
            strip_request_headers: Vec::new(),
            matcher: ProxyMatch::default(),
            try_files: Vec::new(),
            basic_auth: None,
            forward_auth: None,
            access_log: None,
            vars: BTreeMap::new(),
            is_fallback: false,
            priority: 0,
            enabled: true,
            created_on: String::new(),
            modified_on: String::new(),
            sync: SyncMeta::default(),
        }
    }
}

impl LocalProxyRule {
    pub fn validate(&mut self) -> Result<(), StoreError> {
        self.name = self.name.trim().to_string();
        if self.name.is_empty() || self.name.len() > 128 {
            return invalid("a proxy rule needs a name (1-128 characters)");
        }
        if self.listen_port == Some(0) {
            return invalid("listen_port must be between 1 and 65535");
        }
        for n in &mut self.nodes {
            *n = n.trim().to_ascii_lowercase();
        }
        self.nodes.retain(|n| !n.is_empty());
        self.nodes.sort();
        self.nodes.dedup();

        let mut normalized_hosts = Vec::with_capacity(self.hosts.len());
        for h in &self.hosts {
            let h = h.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.').to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            // IP addresses in canonical form, as requests are matched
            let h = h.parse::<std::net::IpAddr>().map(|ip| ip.to_string()).unwrap_or(h);
            if h != "*" {
                let check = h.strip_prefix("*.").unwrap_or(&h);
                check_host("hosts", check)?;
            }
            if !normalized_hosts.contains(&h) {
                normalized_hosts.push(h);
            }
        }
        self.hosts = normalized_hosts;

        self.path_prefix = self.path_prefix.trim().to_string();
        if self.path_prefix.is_empty() {
            self.path_prefix = "/".into();
        }
        if !self.path_prefix.starts_with('/') || self.path_prefix.contains(['?', '#']) {
            return invalid("path_prefix must start with '/' and must not contain '?' or '#'");
        }

        if let Some(rp) = &mut self.rewrite_path {
            let t = rp.trim().to_string();
            if t.is_empty() {
                self.rewrite_path = None;
            } else if !t.starts_with('/') || t.contains('#') || (self.strip_prefix && t.contains('?')) {
                return invalid("rewrite_path must start with '/' and must not contain '#' (nor '?' with strip_prefix)");
            } else {
                *rp = t;
            }
        }
        if let Some(ru) = &mut self.redirect_url {
            let t = ru.trim().to_string();
            if t.is_empty() {
                self.redirect_url = None;
            } else {
                *ru = t;
            }
        }
        if let Some(rs) = self.redirect_status {
            if !(300..=399).contains(&rs) {
                return invalid("redirect_status must be between 300 and 399");
            }
        }

        if let Some(r) = &mut self.respond {
            if !(100..=599).contains(&r.status) {
                return invalid("respond.status must be between 100 and 599");
            }
            if r.body.len() > 64 * 1024 {
                return invalid("respond.body is limited to 64 KiB");
            }
            if let Some(ct) = &mut r.content_type {
                *ct = ct.trim().to_string();
                if ct.is_empty() {
                    r.content_type = None;
                } else if hyper::header::HeaderValue::from_str(ct).is_err() {
                    return invalid("respond.content_type is not a valid header value");
                }
            }
        }
        if let Some(root) = &mut self.file_root {
            let t = root.trim().trim_end_matches('/').to_string();
            if t.is_empty() && root.trim() != "/" {
                self.file_root = None;
            } else if !t.starts_with('/') || t.split('/').any(|seg| seg == "..") {
                return invalid("file_root must be an absolute path without '..'");
            } else {
                *root = t;
            }
        }
        for name in &mut self.index_files {
            *name = name.trim().to_string();
            if name.is_empty() || name.contains(['/', '\\']) || name.starts_with('.') {
                return invalid("index_files are plain file names (index.html, index.htm, ...)");
            }
        }
        if self.upstreams.is_empty() && self.redirect_url.is_none() && self.respond.is_none() && self.file_root.is_none() {
            return invalid("a proxy rule needs at least one upstream (or redirect_url, respond or file_root)");
        }
        for u in &mut self.upstreams {
            u.url = u.url.trim().to_string();
            let uri: hyper::Uri = u.url.parse().map_err(|e| StoreError::Invalid(format!("invalid upstream URL '{}': {e}", u.url)))?;
            let scheme = uri.scheme_str().unwrap_or_default().to_ascii_lowercase();
            if !matches!(scheme.as_str(), "http" | "https" | "h2c" | "ws" | "wss") {
                return invalid(format!("upstream '{}' must use http://, https://, h2c://, ws://, or wss://", u.url));
            }
            if uri.authority().is_none_or(|a| a.host().is_empty()) {
                return invalid(format!("upstream '{}' must include a host", u.url));
            }
            if u.weight == 0 {
                return invalid("upstream weight must be >= 1");
            }
        }

        for list in [&mut self.strip_response_headers, &mut self.strip_request_headers] {
            for h in list.iter_mut() {
                let name = h.trim().to_ascii_lowercase();
                if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return invalid(format!("invalid header name '{h}'"));
                }
                *h = name;
            }
        }
        for map in [&mut self.set_request_headers, &mut self.set_response_headers] {
            let mut normalized = BTreeMap::new();
            for (k, v) in map.iter() {
                let name = k.trim().to_ascii_lowercase();
                if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                    return invalid(format!("invalid header name '{k}'"));
                }
                if hyper::header::HeaderValue::from_str(v).is_err() {
                    return invalid(format!("invalid value for header '{k}'"));
                }
                normalized.insert(name, v.clone());
            }
            *map = normalized;
        }
        self.matcher.validate(0)?;
        if self.vars.len() > 32 {
            return invalid("vars: at most 32 variables");
        }
        for (k, v) in &self.vars {
            if k.is_empty() || k.len() > 64 || !k.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.')) {
                return invalid(format!("vars: '{k}' is not a variable name (letters, digits, '_', '-', '.')"));
            }
            if v.len() > 1024 {
                return invalid("vars: values are limited to 1024 characters");
            }
        }
        for t in &mut self.try_files {
            *t = t.trim().to_string();
            let ok = match t.strip_prefix('=') {
                Some(code) => code.parse::<u16>().is_ok_and(|c| (100..=599).contains(&c)),
                None => !t.is_empty() && t.len() <= 512 && (t.starts_with('/') || t.starts_with('{')) && !t.contains('#'),
            };
            if !ok {
                return invalid(format!("try_files: '{t}' is neither a path (starting with '/' or a placeholder) nor '=<status>'"));
            }
        }
        if !self.try_files.is_empty() && self.file_root.is_none() {
            return invalid("try_files needs a file_root to look in");
        }
        if let Some(ba) = &mut self.basic_auth {
            if let Some(realm) = &mut ba.realm {
                *realm = realm.trim().to_string();
                if realm.is_empty() {
                    ba.realm = None;
                } else if realm.len() > 128 || realm.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
                    return invalid("basic_auth.realm: up to 128 characters, no quotes or backslashes");
                }
            }
            if ba.users.is_empty() {
                return invalid("basic_auth needs at least one user");
            }
            let mut users = BTreeMap::new();
            for (name, secret) in std::mem::take(&mut ba.users) {
                let name = name.trim().to_string();
                if name.is_empty() || name.len() > 128 || name.contains(':') || name.chars().any(char::is_control) {
                    return invalid(format!("basic_auth: '{name}' is not a user name (1-128 characters, no ':')"));
                }
                users.insert(name, normalize_password_hash(&secret)?);
            }
            ba.users = users;
        }
        if let Some(fa) = &mut self.forward_auth {
            fa.url = fa.url.trim().to_string();
            let uri: hyper::Uri = fa.url.parse().map_err(|e| StoreError::Invalid(format!("forward_auth.url '{}': {e}", fa.url)))?;
            if !matches!(uri.scheme_str().map(str::to_ascii_lowercase).as_deref(), Some("http" | "https" | "h2c")) || uri.authority().is_none() {
                return invalid("forward_auth.url must be an http://, https:// or h2c:// URL with a host");
            }
            if let Some(u) = &mut fa.uri {
                *u = u.trim().to_string();
                if u.is_empty() {
                    fa.uri = None;
                } else if !(u.starts_with('/') || u.starts_with('{')) || u.contains('#') {
                    return invalid("forward_auth.uri must start with '/' (or a placeholder) and must not contain '#'");
                }
            }
            for h in &mut fa.copy_headers {
                *h = h.trim().to_string();
                let (from, to) = h.split_once('>').unwrap_or((h.as_str(), h.as_str()));
                for name in [from.trim(), to.trim()] {
                    if hyper::header::HeaderName::from_bytes(name.as_bytes()).is_err() {
                        return invalid(format!("forward_auth.copy_headers: '{h}' is not a header name (or From>To)"));
                    }
                }
            }
        }
        if let Some(name) = &mut self.access_log {
            *name = name.trim().trim_end_matches(".log").to_string();
            if name.is_empty() {
                self.access_log = None;
            } else if name.len() > 64 || name.starts_with('.') || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')) {
                return invalid("access_log is a file name (letters, digits, '.', '-', '_'), written in the node's --proxy-log-dir");
            }
        }
        Ok(())
    }
}

/// A password hash as kept in `basic_auth.users`: bcrypt as given, Caddy's
/// base64-wrapped bcrypt unwrapped, anything else taken as the password itself.
fn normalize_password_hash(secret: &str) -> Result<String, StoreError> {
    use base64::Engine;
    let secret = secret.trim();
    if secret.is_empty() {
        return invalid("basic_auth: a user needs a password (or its bcrypt hash)");
    }
    let unwrapped = base64::engine::general_purpose::STANDARD
        .decode(secret)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|s| s.starts_with("$2"));
    let candidate = unwrapped.as_deref().unwrap_or(secret);
    if candidate.starts_with("$2") {
        if crate::bcrypt::is_hash(candidate) {
            return Ok(candidate.to_string());
        }
        return invalid(format!(
            "basic_auth: '{}…' is not a bcrypt hash this edge checks ($2a$/$2b$/$2y$, cost {}-{})",
            &candidate[..candidate.len().min(7)],
            crate::bcrypt::MIN_COST,
            crate::bcrypt::MAX_COST
        ));
    }
    crate::bcrypt::hash(secret.as_bytes(), 10).map_err(StoreError::Invalid)
}

#[cfg(test)]
mod regex_tests {
    use super::*;
    use serde_json::json;

    /// Regexes stay compiled in every node's memory: one user's are bounded
    /// together, over all rules of all their zones, and what is there already
    /// may still be changed.
    #[tokio::test]
    async fn a_users_regexes_fit_in_a_budget() {
        let path = std::env::temp_dir().join(format!("fucf-regexes-{}.json", uuid::Uuid::new_v4().simple()));
        let store = crate::store::Store::open(&path, Vec::new()).unwrap();
        let (mine, other, admins) = (store.create_zone("mine.example").unwrap(), store.create_zone("other.example").unwrap(), store.create_zone("admins.example").unwrap());
        store.set_zone_owner_async(&mine.id, Some("alice".into()), true).await.unwrap();
        store.set_zone_owner_async(&other.id, Some("alice".into()), true).await.unwrap();
        // (a large one: near the most a single regex may take)
        let big = |n: usize| format!("http.request.uri.path matches \"^/{n}[a-z0-9]{{10000}}$\"");
        let save = |zone: &str, n: usize| store.save_item::<FirewallRule>(zone, None, json!({ "expression": big(n), "action": "block" }), true);
        let mut kept = Vec::new();
        let refused = loop {
            match save(if kept.len() % 2 == 0 { &mine.id } else { &other.id }, kept.len()) {
                Ok(r) => kept.push(r),
                Err(e) => break e,
            }
            assert!(kept.len() < 64, "never refused");
        };
        assert!(matches!(&refused, StoreError::Invalid(m) if m.contains("KiB are left")), "{refused:?}");
        assert!(kept.len() >= 8, "{}", kept.len());
        let zone = &kept[0].meta.zone_id;
        assert!(store.save_item::<FirewallRule>(zone, Some(&kept[0].meta.id), json!({ "enabled": false }), false).is_ok(), "what is there may be changed");
        assert!(store.save_item::<RedirectRule>(zone, None, json!({ "expression": "http.request.uri.path eq \"/a\"", "target_url": "/b" }), true).is_ok(), "and rules without one added");
        assert!(save(&admins.id, 1000).is_ok(), "the administrators' are not in it");
        let many = vec!["http.host matches \"^a$\""; MAX_RULE_REGEXES + 1].join(" or ");
        store.delete_item::<FirewallRule>(zone, &kept[0].meta.id).unwrap();
        let r = store.save_item::<FirewallRule>(&mine.id, None, json!({ "expression": many, "action": "block" }), true);
        assert!(matches!(&r, Err(StoreError::Invalid(m)) if m.contains("at most")), "{r:?}");
        let _ = std::fs::remove_file(path);
    }
}
