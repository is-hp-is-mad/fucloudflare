//! Virtual patches for published vulnerabilities ("漏洞虚拟补丁"): WAF
//! signatures that keep themselves up to date from public disclosures.
//!
//! One node at a time (the deterministic leader among the online peers, as
//! for Workers cron triggers) checks, every `interval_minutes` (15 by
//! default; a feed that did not change costs a conditional request of a few
//! hundred bytes, see [`feed::HttpFetcher`]):
//!
//! - the CISA Known Exploited Vulnerabilities catalogue ([`feed::parse_kev`]):
//!   which CVEs are exploited in the wild, and since when CISA lists them;
//! - ProjectDiscovery's nuclei templates for those CVEs (an index, then one
//!   YAML file per CVE), each turned into signatures of the exploit
//!   *request* by [`nuclei::convert`]: method, path pattern and a few
//!   characteristic fragments of the query, body or headers. Templates that
//!   cannot be turned into such a signature with confidence are skipped.
//!
//! The result is one replicated, versioned rule set ([`VulnRuleSet`]),
//! stored once for the whole fleet, next to the account's settings for it
//! ([`VulnConfig`]: on/off, default actions, feed URLs, per-rule
//! overrides). The edge evaluates it in the managed-rules step of the WAF
//! ([`matcher`]) for every zone whose `vuln_patches` setting does not opt
//! out. A rule new to the set only logs for `probation_hours` before its
//! default action applies, so a bad signature shows in the security events
//! before it blocks anybody.

pub mod feed;
pub mod matcher;
pub mod nuclei;
pub mod yaml;

use crate::store::StoreError;
use crate::sync::SyncMeta;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The id of the one [`VulnConfig`].
pub const CONFIG_ID: &str = "account";
/// The id of the one [`VulnRuleSet`].
pub const SET_ID: &str = "current";
/// The actions a rule can have.
pub const ACTIONS: [&str; 2] = ["block", "log"];
/// The values of the zone setting `vuln_patches`.
pub const ZONE_VALUES: [&str; 2] = ["default", "off"];
/// The CISA catalogue, and the copy CISA keeps on GitHub (tried in order).
pub const DEFAULT_KEV_URLS: [&str; 2] = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
];
/// The index of nuclei's CVE templates (one JSON object per line).
pub const DEFAULT_INDEX_URL: &str = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/cves.json";
/// Where the templates the index names are fetched from (their `file_path` is appended).
pub const DEFAULT_TEMPLATES_URL: &str = "https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/";
/// At most this many rules can be asked for.
pub const MAX_RULES_LIMIT: u32 = 10_000;
/// At most this many per-rule overrides are kept.
pub const MAX_OVERRIDES: usize = 20_000;
/// Minutes between two checks of the feeds unless set otherwise. A check
/// whose feeds did not change sends conditional requests only (a few
/// hundred bytes each) and writes nothing to the replicated store.
pub const DEFAULT_INTERVAL_MINUTES: u32 = 15;
/// The shortest and longest interval that can be set (the feeds on GitHub
/// are cached for five minutes anyway).
pub const MIN_INTERVAL_MINUTES: u32 = 5;
pub const MAX_INTERVAL_MINUTES: u32 = 168 * 60;
/// The interval the settings used to have by default, in hours: a stored
/// `interval_hours` of this value was never chosen by anybody (it was
/// written with every change of the settings), so it means the default.
const OLD_DEFAULT_HOURS: u32 = 6;

fn yes() -> bool {
    true
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, StoreError> {
    Err(StoreError::Invalid(msg.into()))
}

/// What an administrator changed about one rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleOverride {
    /// `false`: the rule is not evaluated at all.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// `block` or `log` instead of the rule's default action (which then
    /// applies at once, probation or not); empty: the default.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub action: String,
}

/// The account's settings for the vulnerability patches; one of them, kept
/// by [`CONFIG_ID`] and replicated like the other account-level objects.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VulnConfig {
    pub id: String,
    /// Fetch the feeds and apply the rules (to the zones that do not opt out).
    pub enabled: bool,
    /// The default action of the rules for CVEs in the KEV catalogue whose
    /// signatures are of high confidence.
    pub kev_action: String,
    /// The default action of every other rule.
    pub other_action: String,
    /// Where the KEV catalogue is fetched from; the first that answers wins.
    pub kev_urls: Vec<String>,
    /// The index of the nuclei templates (`cves.json`).
    pub index_url: String,
    /// The base URL the templates' paths are appended to.
    pub templates_url: String,
    /// Minutes between two checks of the feeds; 0: the default
    /// ([`DEFAULT_INTERVAL_MINUTES`]), which follows later releases. See
    /// [`VulnConfig::interval_minutes`].
    #[serde(skip_serializing_if = "is_zero")]
    pub interval_minutes: u32,
    /// What older releases kept (hours between two fetches); read, never
    /// written again once the interval is changed. 0 or the old default
    /// (6): the default.
    #[serde(skip_serializing_if = "is_zero")]
    pub interval_hours: u32,
    /// Hours a rule new to the set only logs (0: its default action at once).
    pub probation_hours: u32,
    /// Also make rules of CVEs that are not in the KEV catalogue (their
    /// default action is `other_action`).
    pub include_non_kev: bool,
    /// At most this many rules (KEV first, then by severity).
    pub max_rules: u32,
    /// Per-rule changes, by rule id.
    pub overrides: BTreeMap<String, RuleOverride>,
    /// When somebody last asked for a fetch now (unix seconds); the node that
    /// fetches picks it up.
    pub refresh_requested: u64,
    pub modified_on: String,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Default for VulnConfig {
    fn default() -> Self {
        VulnConfig {
            id: CONFIG_ID.into(),
            enabled: true,
            kev_action: "block".into(),
            other_action: "log".into(),
            kev_urls: DEFAULT_KEV_URLS.iter().map(|u| u.to_string()).collect(),
            index_url: DEFAULT_INDEX_URL.into(),
            templates_url: DEFAULT_TEMPLATES_URL.into(),
            interval_minutes: 0,
            interval_hours: 0,
            probation_hours: 24,
            include_non_kev: false,
            max_rules: 2000,
            overrides: BTreeMap::new(),
            refresh_requested: 0,
            modified_on: String::new(),
            sync: SyncMeta::default(),
        }
    }
}

/// A feed URL: `https://`, a host, no user name or password, at most 512 bytes.
pub fn check_url(what: &str, url: &str) -> Result<(), StoreError> {
    let bad = || invalid(format!("{what} must be an https:// URL without user name or password, at most 512 bytes"));
    if url.len() > 512 || !url.starts_with("https://") || url.bytes().any(|b| b <= b' ' || b == 0x7f) {
        return bad();
    }
    let Ok(uri) = url.parse::<hyper::Uri>() else { return bad() };
    match uri.authority() {
        Some(a) if !a.as_str().contains('@') && !a.host().is_empty() => Ok(()),
        _ => bad(),
    }
}

/// A CVSS base score from a feed, as a number or as text (`9.8`, `"10"`):
/// 0 to 10, rounded to one decimal; anything else is no score.
pub fn parse_cvss(v: &Value) -> Option<f64> {
    let n = match v {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) if s.trim().len() <= 8 => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    (n.is_finite() && (0.0..=10.0).contains(&n)).then(|| (n * 10.0).round() / 10.0)
}

/// A CVSS vector from a feed (`CVSS:3.1/AV:N/AC:L/...`): kept only when it
/// looks like one, at most 160 bytes of letters, digits and `:/.`.
pub fn clean_cvss_vector(s: &str) -> String {
    let s = s.trim();
    let ok = s.len() <= 160 && s.starts_with("CVSS:") && s.bytes().all(|b| b.is_ascii_alphanumeric() || b":/.".contains(&b));
    if ok { s.to_string() } else { String::new() }
}

/// A rule id as the feed makes them: `CVE-2021-41773`, letters, digits, `_.-`, 1 to 64 bytes.
pub fn valid_rule_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl VulnConfig {
    /// Apply the fields of a PATCH body; unknown fields are refused, so a
    /// misspelt one does not pass silently.
    pub fn patch(&mut self, body: &Value) -> Result<(), StoreError> {
        let Value::Object(fields) = body else { return invalid("request body must be a JSON object") };
        for (k, v) in fields {
            let bool_of = |v: &Value| v.as_bool().ok_or_else(|| StoreError::Invalid(format!("{k} must be true or false")));
            let u32_of = |v: &Value| v.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or_else(|| StoreError::Invalid(format!("{k} must be a whole number")));
            let str_of = |v: &Value| v.as_str().map(str::to_string).ok_or_else(|| StoreError::Invalid(format!("{k} must be a string")));
            match k.as_str() {
                "enabled" => self.enabled = bool_of(v)?,
                "kev_action" => self.kev_action = str_of(v)?,
                "other_action" => self.other_action = str_of(v)?,
                "kev_urls" => {
                    let urls = v.as_array().ok_or_else(|| StoreError::Invalid("kev_urls must be a list of URLs".into()))?;
                    self.kev_urls = urls.iter().map(str_of).collect::<Result<_, _>>()?;
                }
                "index_url" => self.index_url = str_of(v)?,
                "templates_url" => self.templates_url = str_of(v)?,
                "interval_minutes" => self.set_interval(u32_of(v)?),
                // what older clients send: whole hours
                "interval_hours" => {
                    let h = u32_of(v)?;
                    if !(1..=168).contains(&h) {
                        return invalid("interval_hours is 1 to 168");
                    }
                    self.set_interval(h * 60);
                }
                "probation_hours" => self.probation_hours = u32_of(v)?,
                "include_non_kev" => self.include_non_kev = bool_of(v)?,
                "max_rules" => self.max_rules = u32_of(v)?,
                // shown by the API, not changed through it
                "id" | "modified_on" | "refresh_requested" | "overrides" => {}
                other => return invalid(format!("unknown setting '{other}'")),
            }
        }
        self.validate()
    }

    pub fn validate(&self) -> Result<(), StoreError> {
        if !ACTIONS.contains(&self.kev_action.as_str()) || !ACTIONS.contains(&self.other_action.as_str()) {
            return invalid("kev_action and other_action are block or log");
        }
        if self.kev_urls.is_empty() || self.kev_urls.len() > 4 {
            return invalid("kev_urls holds 1 to 4 URLs");
        }
        for url in &self.kev_urls {
            check_url("kev_urls", url)?;
        }
        check_url("index_url", &self.index_url)?;
        check_url("templates_url", &self.templates_url)?;
        if !self.templates_url.ends_with('/') {
            return invalid("templates_url must end with '/' (the templates' paths are appended to it)");
        }
        if self.interval_minutes != 0 && !(MIN_INTERVAL_MINUTES..=MAX_INTERVAL_MINUTES).contains(&self.interval_minutes) {
            return invalid(format!("interval_minutes is {MIN_INTERVAL_MINUTES} to {MAX_INTERVAL_MINUTES} (0: the default, {DEFAULT_INTERVAL_MINUTES})"));
        }
        if self.interval_hours > 168 {
            return invalid("interval_hours is 1 to 168");
        }
        if self.probation_hours > 720 {
            return invalid("probation_hours is 0 to 720");
        }
        if !(1..=MAX_RULES_LIMIT).contains(&self.max_rules) {
            return invalid(format!("max_rules is 1 to {MAX_RULES_LIMIT}"));
        }
        if self.overrides.len() > MAX_OVERRIDES {
            return invalid(format!("at most {MAX_OVERRIDES} rule overrides"));
        }
        for (id, o) in &self.overrides {
            if !valid_rule_id(id) || !(o.action.is_empty() || ACTIONS.contains(&o.action.as_str())) {
                return invalid("an override is for a rule id and has the action block, log or none");
            }
        }
        Ok(())
    }

    /// Change the override of one rule from a body `{"enabled", "action"}`
    /// (`"action": "default"` or `""` drops a changed action). An override
    /// that changes nothing is removed.
    pub fn set_override(&mut self, rule_id: &str, body: &Value) -> Result<RuleOverride, StoreError> {
        if !valid_rule_id(rule_id) {
            return invalid("not a rule id");
        }
        let Value::Object(fields) = body else { return invalid("request body must be a JSON object") };
        let mut o = self.overrides.get(rule_id).cloned().unwrap_or(RuleOverride { enabled: true, action: String::new() });
        for (k, v) in fields {
            match k.as_str() {
                "enabled" => o.enabled = v.as_bool().ok_or_else(|| StoreError::Invalid("enabled must be true or false".into()))?,
                "action" => {
                    let a = v.as_str().ok_or_else(|| StoreError::Invalid("action must be a string".into()))?;
                    o.action = match a {
                        "" | "default" => String::new(),
                        a if ACTIONS.contains(&a) => a.to_string(),
                        _ => return invalid("action is block, log or default"),
                    };
                }
                other => return invalid(format!("unknown field '{other}'")),
            }
        }
        if o.enabled && o.action.is_empty() {
            self.overrides.remove(rule_id);
        } else {
            if !self.overrides.contains_key(rule_id) && self.overrides.len() >= MAX_OVERRIDES {
                return invalid(format!("at most {MAX_OVERRIDES} rule overrides"));
            }
            self.overrides.insert(rule_id.to_string(), o.clone());
        }
        Ok(o)
    }

    /// Minutes between two checks of the feeds: the one set, or the default.
    pub fn interval_minutes(&self) -> u32 {
        if self.interval_minutes > 0 {
            self.interval_minutes
        } else if self.interval_hours > 0 && self.interval_hours != OLD_DEFAULT_HOURS {
            self.interval_hours.saturating_mul(60)
        } else {
            DEFAULT_INTERVAL_MINUTES
        }
    }

    /// Whether the interval is the default (nobody chose one).
    pub fn interval_is_default(&self) -> bool {
        self.interval_minutes == 0 && (self.interval_hours == 0 || self.interval_hours == OLD_DEFAULT_HOURS)
    }

    /// Set the interval (0: back to the default). A form that sends every
    /// field back as it was does not turn the default into a choice: the
    /// value the default has now stays the default.
    fn set_interval(&mut self, minutes: u32) {
        if minutes == 0 || (self.interval_is_default() && minutes == self.interval_minutes()) {
            self.interval_minutes = 0;
        } else {
            self.interval_minutes = minutes;
        }
        self.interval_hours = 0;
    }

    /// What the API shows.
    pub fn public(&self) -> Value {
        let minutes = self.interval_minutes();
        json!({
            "enabled": self.enabled,
            "kev_action": self.kev_action,
            "other_action": self.other_action,
            "kev_urls": self.kev_urls,
            "index_url": self.index_url,
            "templates_url": self.templates_url,
            "interval_minutes": minutes,
            "interval_default": self.interval_is_default(),
            // for older clients; a fraction when the interval is not whole hours
            "interval_hours": if minutes % 60 == 0 { json!(minutes / 60) } else { json!(f64::from(minutes) / 60.0) },
            "probation_hours": self.probation_hours,
            "include_non_kev": self.include_non_kev,
            "max_rules": self.max_rules,
            "overrides": self.overrides.len(),
            "refresh_requested": (self.refresh_requested > 0).then(|| crate::store::rfc3339(self.refresh_requested as i64)),
            "modified_on": self.modified_on,
        })
    }
}

/// Where in a request a fragment of a signature has to be.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Token {
    /// `query`, `body` or `header:<lowercase name>`.
    pub part: String,
    /// What it must contain, normalized as [`normalize`] does it (decoded,
    /// lowercase, without white space).
    pub value: String,
}

/// One way the exploit request looks: every part has to match.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct Signature {
    /// Upper case; the request's method must be this one.
    pub method: String,
    /// The path, decoded and lowercase, as literal pieces with a variable
    /// part between two of them (anything but `/`); empty: any path.
    pub path: Vec<String>,
    /// Fragments the request must hold, all of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tokens: Vec<Token>,
}

impl Signature {
    /// The path for people: the pieces joined by `*`, or `*` for any path.
    pub fn path_text(&self) -> String {
        if self.path.is_empty() { "*".into() } else { self.path.join("*") }
    }
}

/// One rule of the set: a CVE and the signatures of its exploit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VulnRule {
    /// Stable: the template's id (the CVE id for CVE templates).
    pub id: String,
    pub cve: String,
    /// The template's own name of the vulnerability.
    pub description: String,
    /// `critical`, `high`, `medium`, `low`, `info` or empty.
    #[serde(default)]
    pub severity: String,
    /// The CVSS base score (0.0 to 10.0, one decimal) the template, or else
    /// the template index, gives; `None` when neither gives one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cvss: Option<f64>,
    /// The CVSS vector the template gives (`CVSS:3.1/AV:N/...`), if any.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub cvss_vector: String,
    /// The CVE is in the KEV catalogue, since `kev_date`.
    pub kev: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kev_date: String,
    /// `high` or `medium` (see [`nuclei`]).
    pub confidence: String,
    /// The template the signatures come from, and where it was fetched.
    pub template: String,
    pub source: String,
    /// When the rule first came into the set (unix seconds): its probation
    /// counts from here.
    pub added: u64,
    /// When its template was last read (unix seconds).
    #[serde(default)]
    pub fetched: u64,
    pub signatures: Vec<Signature>,
}

impl VulnRule {
    /// The action the rule has by default, after probation.
    pub fn default_action<'a>(&self, cfg: &'a VulnConfig) -> &'a str {
        if self.kev && self.confidence == "high" { &cfg.kev_action } else { &cfg.other_action }
    }
}

/// What the rule does now: `None` when an override disabled it; otherwise
/// the action and whether it is on probation (a default action of `block`
/// that only logs yet).
pub fn effective<'a>(rule: &VulnRule, cfg: &'a VulnConfig, now: u64) -> Option<(&'a str, bool)> {
    match cfg.overrides.get(&rule.id) {
        Some(o) if !o.enabled => None,
        Some(o) if !o.action.is_empty() => Some((if o.action == "block" { "block" } else { "log" }, false)),
        _ => {
            let action = rule.default_action(cfg);
            let probation = now < rule.added.saturating_add(u64::from(cfg.probation_hours) * 3600);
            if action == "block" && probation {
                Some(("log", true))
            } else {
                Some((if action == "block" { "block" } else { "log" }, false))
            }
        }
    }
}

/// How the last fetches went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct FeedStatus {
    /// Unix seconds of the last attempt and of the last one that worked.
    pub last_attempt: u64,
    pub last_success: u64,
    /// The node that made them.
    pub node: String,
    /// CVEs in the KEV catalogue.
    pub kev_entries: u32,
    /// Templates in the index, those wanted, fetched this time, and turned into rules.
    pub index_entries: u32,
    pub templates_wanted: u32,
    pub templates_fetched: u32,
    pub templates_converted: u32,
    /// Templates that could not be turned into a signature with confidence,
    /// with the reasons of the first few.
    pub templates_skipped: u32,
    pub skipped: Vec<String>,
    /// What went wrong (at most 20 lines).
    pub errors: Vec<String>,
}

/// The rule set: one, kept by [`SET_ID`], written only by the node that
/// fetches the feeds.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct VulnRuleSet {
    pub id: String,
    /// Goes up by one whenever the rules change.
    pub version: u64,
    /// When the rules last changed.
    pub updated_on: String,
    pub rules: Vec<VulnRule>,
    pub status: FeedStatus,
    /// Templates that could not be turned into a signature, with when they
    /// were read: not read again before [`feed::REFETCH_SECS`].
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_templates: BTreeMap<String, u64>,
    /// Why each template of `skipped_templates` was skipped (those skipped
    /// before the reasons were kept have none until they are read again).
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub skipped_reasons: BTreeMap<String, String>,
    /// The [`nuclei::CONVERTER`] the skips were decided with: a newer
    /// converter reads the skipped templates again at once.
    #[serde(skip_serializing_if = "is_zero")]
    pub converter: u32,
    #[serde(skip_serializing_if = "SyncMeta::is_unset")]
    pub sync: SyncMeta,
}

impl Default for VulnRuleSet {
    fn default() -> Self {
        VulnRuleSet {
            id: SET_ID.into(),
            version: 0,
            updated_on: String::new(),
            rules: Vec::new(),
            status: FeedStatus::default(),
            skipped_templates: BTreeMap::new(),
            skipped_reasons: BTreeMap::new(),
            converter: 0,
            sync: SyncMeta::default(),
        }
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn secs_text(at: u64) -> Option<String> {
    (at > 0).then(|| crate::store::rfc3339(at as i64))
}

impl FeedStatus {
    /// What the API shows.
    pub fn public(&self, set: &VulnRuleSet) -> Value {
        json!({
            "version": set.version,
            "rules": set.rules.len(),
            "kev_rules": set.rules.iter().filter(|r| r.kev).count(),
            "updated_on": (!set.updated_on.is_empty()).then_some(&set.updated_on),
            "last_attempt": secs_text(self.last_attempt),
            "last_success": secs_text(self.last_success),
            "node": self.node,
            "kev_entries": self.kev_entries,
            "index_entries": self.index_entries,
            "templates_wanted": self.templates_wanted,
            "templates_fetched": self.templates_fetched,
            "templates_converted": self.templates_converted,
            "templates_skipped": self.templates_skipped,
            // every rule comes from a template
            "template_rules": set.rules.len(),
            "skipped": self.skipped,
            "skipped_templates": set.skipped_templates.keys().take(1000).map(|id| json!({
                "id": id,
                "reason": set.skipped_reasons.get(id),
            })).collect::<Vec<_>>(),
            "errors": self.errors,
        })
    }
}

/// A rule as the API shows it: what it matches, where it comes from, what
/// it does now, and how often it hit (`hits`: in the security events the
/// answering node keeps).
pub fn rule_json(rule: &VulnRule, cfg: &VulnConfig, now: u64, hits: Option<&(u64, String)>) -> Value {
    let eff = effective(rule, cfg, now);
    let o = cfg.overrides.get(&rule.id);
    json!({
        "id": rule.id,
        "cve": rule.cve,
        "description": rule.description,
        "severity": rule.severity,
        "cvss": rule.cvss,
        "cvss_vector": (!rule.cvss_vector.is_empty()).then_some(&rule.cvss_vector),
        "kev": rule.kev,
        "kev_date": (!rule.kev_date.is_empty()).then_some(&rule.kev_date),
        "confidence": rule.confidence,
        "template": rule.template,
        "source": rule.source,
        "added": crate::store::rfc3339(rule.added as i64),
        "probation_until": crate::store::rfc3339(rule.added.saturating_add(u64::from(cfg.probation_hours) * 3600) as i64),
        "default_action": rule.default_action(cfg),
        "enabled": eff.is_some(),
        "action": eff.map(|(a, _)| a),
        "on_probation": eff.is_some_and(|(_, p)| p),
        "override": o.map(|o| json!({ "enabled": o.enabled, "action": (!o.action.is_empty()).then_some(&o.action) })),
        "signatures": rule.signatures.iter().map(|s| json!({
            "method": s.method,
            "path": s.path_text(),
            "fragments": s.tokens.iter().map(|t| json!({ "part": t.part, "value": t.value })).collect::<Vec<_>>(),
        })).collect::<Vec<_>>(),
        "hits": hits.map_or(0, |h| h.0),
        "last_hit": hits.map(|h| h.1.clone()),
    })
}

/// Decode (percent and `+`), lowercase and drop white space: how fragments
/// and what they are looked for in are compared, so that `%2e%2E`, `..`
/// and `. .` all read the same.
pub fn normalize(s: &str) -> String {
    let decoded = crate::expr::url_decode(s);
    decoded.chars().filter(|c| !c.is_whitespace()).flat_map(char::to_lowercase).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(kev: bool, confidence: &str, added: u64) -> VulnRule {
        VulnRule {
            id: "CVE-2021-41773".into(),
            cve: "CVE-2021-41773".into(),
            description: "Apache 2.4.49 - Path Traversal".into(),
            severity: "high".into(),
            cvss: Some(7.5),
            cvss_vector: String::new(),
            kev,
            kev_date: "2021-11-03".into(),
            confidence: confidence.into(),
            template: "CVE-2021-41773".into(),
            source: "https://example.com/t.yaml".into(),
            added,
            fetched: added,
            signatures: vec![],
        }
    }

    #[test]
    fn a_new_rule_logs_during_its_probation_then_takes_its_default_action() {
        let cfg = VulnConfig::default();
        let added = 1_000_000;
        let r = rule(true, "high", added);
        assert_eq!(effective(&r, &cfg, added + 3600), Some(("log", true)));
        assert_eq!(effective(&r, &cfg, added + 24 * 3600 - 1), Some(("log", true)));
        assert_eq!(effective(&r, &cfg, added + 24 * 3600), Some(("block", false)));
        // probation 0: at once
        let now_cfg = VulnConfig { probation_hours: 0, ..VulnConfig::default() };
        assert_eq!(effective(&r, &now_cfg, added), Some(("block", false)));
        // only KEV rules of high confidence block by default; the others log, no probation needed
        assert_eq!(effective(&rule(false, "high", 0), &cfg, added), Some(("log", false)));
        assert_eq!(effective(&rule(true, "medium", 0), &cfg, added), Some(("log", false)));
        let strict = VulnConfig { other_action: "block".into(), ..VulnConfig::default() };
        assert_eq!(effective(&rule(false, "medium", 0), &strict, added), Some(("block", false)));
    }

    #[test]
    fn overrides_disable_a_rule_or_change_its_action_at_once() {
        let mut cfg = VulnConfig::default();
        let r = rule(true, "high", 1_000_000);
        cfg.set_override(&r.id, &json!({ "enabled": false })).unwrap();
        assert_eq!(effective(&r, &cfg, 1_000_001), None);
        cfg.set_override(&r.id, &json!({ "enabled": true, "action": "block" })).unwrap();
        assert_eq!(effective(&r, &cfg, 1_000_001), Some(("block", false)), "an explicit action needs no probation");
        cfg.set_override(&r.id, &json!({ "action": "log" })).unwrap();
        assert_eq!(effective(&r, &cfg, 1_000_000 + 30 * 86400), Some(("log", false)));
        // back to the defaults: the override is gone
        cfg.set_override(&r.id, &json!({ "action": "default" })).unwrap();
        assert!(cfg.overrides.is_empty());
        // bad input
        assert!(cfg.set_override(&r.id, &json!({ "action": "allow" })).is_err());
        assert!(cfg.set_override(&r.id, &json!({ "enabled": "no" })).is_err());
        assert!(cfg.set_override(&r.id, &json!({ "colour": "red" })).is_err());
        assert!(cfg.set_override("../../etc", &json!({ "enabled": false })).is_err());
        assert!(cfg.set_override(&"A".repeat(65), &json!({ "enabled": false })).is_err());
        assert!(cfg.set_override(&r.id, &json!([1])).is_err());
    }

    #[test]
    fn settings_are_checked() {
        let mut cfg = VulnConfig::default();
        assert!(cfg.validate().is_ok());
        cfg.patch(&json!({ "enabled": false, "kev_action": "log", "probation_hours": 0, "interval_hours": 12 })).unwrap();
        assert_eq!((cfg.enabled, cfg.kev_action.as_str(), cfg.probation_hours, cfg.interval_minutes()), (false, "log", 0, 720));
        assert_eq!(cfg.public()["interval_hours"], json!(12));
        for bad in [
            json!({ "kev_action": "drop" }),
            json!({ "interval_hours": 0 }),
            json!({ "interval_hours": 1000 }),
            json!({ "interval_minutes": 4 }),
            json!({ "interval_minutes": 168 * 60 + 1 }),
            json!({ "probation_hours": 10_000 }),
            json!({ "max_rules": 0 }),
            json!({ "max_rules": 1_000_000 }),
            json!({ "kev_urls": [] }),
            json!({ "kev_urls": ["http://example.com/kev.json"] }),
            json!({ "kev_urls": ["https://user:pw@example.com/kev.json"] }),
            json!({ "index_url": "file:///etc/passwd" }),
            json!({ "index_url": format!("https://example.com/{}", "a".repeat(600)) }),
            json!({ "templates_url": "https://example.com/no-slash" }),
            json!({ "enabled": "yes" }),
            json!({ "no_such": 1 }),
        ] {
            let mut c = VulnConfig::default();
            assert!(c.patch(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_interval_is_the_default_until_somebody_chooses_one() {
        let fresh = VulnConfig::default();
        assert_eq!((fresh.interval_minutes(), fresh.interval_is_default()), (DEFAULT_INTERVAL_MINUTES, true));
        assert!(serde_json::to_value(&fresh).unwrap().get("interval_minutes").is_none(), "the default is not written down");

        // settings stored by an older release always held interval_hours 6,
        // the old default: that is the default, and follows the new one
        let old: VulnConfig = serde_json::from_value(json!({ "id": "account", "enabled": true, "interval_hours": 6, "other_action": "block" })).unwrap();
        assert_eq!((old.interval_minutes(), old.interval_is_default(), old.other_action.as_str()), (DEFAULT_INTERVAL_MINUTES, true, "block"));
        // any other value was chosen, and stays
        let chosen: VulnConfig = serde_json::from_value(json!({ "id": "account", "interval_hours": 12 })).unwrap();
        assert_eq!((chosen.interval_minutes(), chosen.interval_is_default()), (720, false));
        assert_eq!(chosen.public()["interval_hours"], json!(12));

        // a form that sends every field back as it was keeps the default
        let mut c = old.clone();
        c.patch(&json!({ "interval_minutes": DEFAULT_INTERVAL_MINUTES, "probation_hours": 12 })).unwrap();
        assert!(c.interval_is_default());
        // a real choice sticks; 0 goes back to the default
        c.patch(&json!({ "interval_minutes": 30 })).unwrap();
        assert_eq!((c.interval_minutes(), c.interval_is_default(), c.interval_hours), (30, false, 0));
        assert_eq!(c.public()["interval_hours"], json!(0.5));
        c.patch(&json!({ "interval_minutes": 30 })).unwrap();
        assert_eq!(c.interval_minutes(), 30, "sent back as it is: still chosen");
        c.patch(&json!({ "interval_minutes": 0 })).unwrap();
        assert!(c.interval_is_default());
        // older clients send hours
        c.patch(&json!({ "interval_hours": 2 })).unwrap();
        assert_eq!((c.interval_minutes(), c.interval_is_default()), (120, false));
        let back: VulnConfig = serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(back.interval_minutes(), 120);
    }

    #[test]
    fn cvss_scores_from_the_feeds_are_read_defensively() {
        assert_eq!(parse_cvss(&json!(9.8)), Some(9.8));
        assert_eq!(parse_cvss(&json!("10")), Some(10.0));
        assert_eq!(parse_cvss(&json!(" 7.5 ")), Some(7.5));
        assert_eq!(parse_cvss(&json!(0)), Some(0.0));
        assert_eq!(parse_cvss(&json!("6.45")), Some(6.5), "one decimal");
        for bad in [json!(10.1), json!(-1), json!("NaN"), json!("inf"), json!(""), json!("high"), json!(null), json!([9.8]), json!({ "score": 9.8 }), json!("1".repeat(20))] {
            assert_eq!(parse_cvss(&bad), None, "{bad}");
        }
        assert_eq!(clean_cvss_vector(" CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H "), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H");
        assert_eq!(clean_cvss_vector("AV:N/AC:L"), "");
        assert_eq!(clean_cvss_vector("CVSS:3.1/<script>"), "");
        assert_eq!(clean_cvss_vector(&format!("CVSS:3.1/{}", "A".repeat(200))), "");
        // shown by the API, and left out of it when unknown
        let r = rule(true, "high", 1);
        let cfg = VulnConfig::default();
        assert_eq!(rule_json(&r, &cfg, 2, None)["cvss"], json!(7.5));
        let none = VulnRule { cvss: None, ..r };
        assert!(rule_json(&none, &cfg, 2, None)["cvss"].is_null());
        assert!(rule_json(&none, &cfg, 2, None)["cvss_vector"].is_null());
        // a rule set stored before scores existed still reads
        let old: VulnRule = serde_json::from_value(json!({
            "id": "CVE-2021-41773", "cve": "CVE-2021-41773", "description": "d", "kev": true, "confidence": "high",
            "template": "CVE-2021-41773", "source": "https://example.com/t.yaml", "added": 1, "signatures": []
        })).unwrap();
        assert_eq!((old.cvss, old.cvss_vector.as_str()), (None, ""));
    }

    #[test]
    fn normalizing_reads_encodings_and_case_the_same() {
        assert_eq!(normalize("/icons/.%2e/%2E%2e/Etc/passwd"), "/icons/../../etc/passwd");
        assert_eq!(normalize("a b\tC"), "abc");
        assert_eq!(normalize("x+y"), "xy");
    }
}
