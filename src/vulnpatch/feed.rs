//! Fetching the feeds and turning them into a [`VulnRuleSet`].
//!
//! Both feeds are untrusted input. Every download is capped in size and
//! time, goes only to `https://` URLs on public addresses (checked after
//! DNS resolution) and follows no redirect; the KEV catalogue and the
//! index are read with serde into fixed shapes, the templates with the
//! bounded reader of [`super::yaml`]; the number of rules, signatures and
//! fragments, and their lengths, are capped ([`super::nuclei`]). When a
//! fetch fails, the last good rules are kept: a failing feed never empties
//! the set.
//!
//! Templates are not fetched again on every run: a rule is kept as it is
//! for [`REFETCH_SECS`] after its template was read, and a template that
//! could not be turned into a signature is not looked at again for as
//! long. So a run after the first one fetches the catalogue, the index and
//! the few templates that are new.
//!
//! Traffic: the fetcher asks for gzip and keeps what it read with its
//! `ETag` / `Last-Modified`, so a check of a feed that did not change is a
//! conditional request answered `304 Not Modified` (a few hundred bytes);
//! a feed that changed costs its compressed size (the KEV catalogue about
//! 0.2 MB, the index about 0.55 MB). A run that changed nothing is not
//! written to the replicated store, except every [`HEARTBEAT_SECS`] so that
//! the status shows the checks go on: the fleet does not replicate the rule
//! set every few minutes.

use super::{nuclei, valid_rule_id, FeedStatus, VulnConfig, VulnRule, VulnRuleSet};
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

/// The largest KEV catalogue read (the real one is about 1.5 MiB).
pub const MAX_KEV_BYTES: usize = 16 << 20;
/// The largest template index read (the real one is a few MiB).
pub const MAX_INDEX_BYTES: usize = 32 << 20;
/// The largest template read.
pub const MAX_TEMPLATE_BYTES: usize = super::yaml::MAX_BYTES;
/// Entries of the catalogue or the index beyond this are ignored.
const MAX_ENTRIES: usize = 200_000;
/// How long one download may take.
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a whole run may take; past it, the last good set is kept.
pub const RUN_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Templates downloaded at the same time.
const PARALLEL: usize = 8;
/// Templates downloaded in one run at most (the rest wait for the next).
pub const MAX_FETCHES_PER_RUN: usize = 1500;
/// A template read this long ago is read again (it may have been improved).
pub const REFETCH_SECS: u64 = 7 * 86400;
/// Reasons of skipped templates and errors kept in the status.
const MAX_REASONS: usize = 50;
const MAX_ERRORS: usize = 20;
/// Longest reason kept for a skipped template.
const MAX_REASON_LEN: usize = 200;
/// After a failed run, the next one comes this soon (or at the interval, if sooner).
const RETRY_SECS: u64 = 3600;
/// A run that changed nothing is still stored this long after the last
/// stored one, so that the status shows when the feeds were last read.
pub const HEARTBEAT_SECS: u64 = 6 * 3600;
/// A server that answers a conditional request with the whole unchanged
/// body (or gives no `ETag` / `Last-Modified`) is asked again only this
/// long after the last download; in between its last body is used.
pub const NO_CONDITIONAL_SECS: u64 = 6 * 3600;
/// What the fetcher keeps of earlier downloads, at most.
const CACHE_MAX_BYTES: usize = 64 << 20;
const CACHE_MAX_ENTRIES: usize = 5000;

/// What the KEV catalogue says of one CVE.
#[derive(Debug, Clone, PartialEq)]
pub struct KevEntry {
    /// `YYYY-MM-DD`: when CISA listed it.
    pub date_added: String,
}

#[derive(Deserialize)]
struct KevFile {
    #[serde(default)]
    vulnerabilities: Vec<KevItem>,
}

#[derive(Deserialize)]
struct KevItem {
    #[serde(default, rename = "cveID")]
    cve_id: String,
    #[serde(default, rename = "dateAdded")]
    date_added: String,
}

/// A plain date `YYYY-MM-DD` (anything else is dropped).
fn plain_date(s: &str) -> String {
    let b = s.as_bytes();
    let ok = b.len() == 10 && b.iter().enumerate().all(|(i, c)| if i == 4 || i == 7 { *c == b'-' } else { c.is_ascii_digit() });
    if ok {
        s.to_string()
    } else {
        String::new()
    }
}

/// The CVEs of CISA's Known Exploited Vulnerabilities catalogue (JSON).
pub fn parse_kev(bytes: &[u8]) -> Result<BTreeMap<String, KevEntry>, String> {
    if bytes.len() > MAX_KEV_BYTES {
        return Err(format!("the KEV catalogue is larger than {MAX_KEV_BYTES} bytes"));
    }
    let file: KevFile = serde_json::from_slice(bytes).map_err(|e| format!("the KEV catalogue is not the expected JSON: {e}"))?;
    let mut out = BTreeMap::new();
    for item in file.vulnerabilities.into_iter().take(MAX_ENTRIES) {
        let cve = item.cve_id.trim().to_ascii_uppercase();
        if nuclei::is_cve(&cve) {
            out.insert(cve, KevEntry { date_added: plain_date(item.date_added.trim()) });
        }
    }
    if out.is_empty() {
        return Err("the KEV catalogue lists no CVE".into());
    }
    Ok(out)
}

/// One template the index lists.
#[derive(Debug, Clone, PartialEq)]
pub struct IndexEntry {
    pub id: String,
    /// Relative to the templates' base URL: `http/cves/2021/CVE-2021-41773.yaml`.
    pub file_path: String,
    /// Lowercase, as the index has it.
    pub severity: String,
    /// `Info.Classification.CVSSScore` (see [`super::parse_cvss`]).
    pub cvss: Option<f64>,
}

#[derive(Deserialize)]
struct IndexLine {
    #[serde(default, rename = "ID")]
    id: String,
    #[serde(default, rename = "Info")]
    info: IndexInfo,
    #[serde(default)]
    file_path: String,
}

#[derive(Deserialize, Default)]
struct IndexInfo {
    #[serde(default, rename = "Severity")]
    severity: String,
    /// Read loosely: a line whose classification is odd keeps its template.
    #[serde(default, rename = "Classification")]
    classification: serde_json::Value,
}

/// A template path the index may name: relative, plain characters, under
/// `http/`, a `.yaml` file, no `..`.
pub fn valid_template_path(p: &str) -> bool {
    p.len() <= 200
        && p.starts_with("http/")
        && p.ends_with(".yaml")
        && !p.contains("..")
        && !p.contains("//")
        && p.bytes().all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))
}

/// The index of nuclei's CVE templates: one JSON object per line. Lines
/// that are not what is expected (or name an odd path) are skipped.
pub fn parse_index(bytes: &[u8]) -> Result<Vec<IndexEntry>, String> {
    if bytes.len() > MAX_INDEX_BYTES {
        return Err(format!("the template index is larger than {MAX_INDEX_BYTES} bytes"));
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "the template index is not UTF-8".to_string())?;
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()).take(MAX_ENTRIES) {
        let Ok(l) = serde_json::from_str::<IndexLine>(line) else { continue };
        let id = l.id.trim().to_string();
        if !valid_rule_id(&id) || !valid_template_path(&l.file_path) || !seen.insert(id.clone()) {
            continue;
        }
        let severity = l.info.severity.trim().to_ascii_lowercase().chars().take(16).collect();
        let cvss = super::parse_cvss(&l.info.classification["CVSSScore"]);
        out.push(IndexEntry { id, file_path: l.file_path, severity, cvss });
    }
    if out.is_empty() {
        return Err("the template index lists no usable template".into());
    }
    Ok(out)
}

/// Downloads a URL, at most `max` bytes. Behind a trait so that the tests
/// can hand out fixtures instead of the network.
pub trait Fetcher: Send + Sync {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>>;
}

/// What the fetcher keeps of one URL it downloaded.
#[derive(Debug, Clone)]
struct Cached {
    etag: Option<String>,
    last_modified: Option<String>,
    body: Arc<Vec<u8>>,
    /// Unix seconds of the last download of the whole body.
    downloaded: u64,
    /// The server does not answer conditional requests (or gives nothing
    /// to make one with): asked again only after [`NO_CONDITIONAL_SECS`].
    unconditional: bool,
}

/// What to do for one download.
#[derive(Debug, PartialEq)]
pub enum Plan {
    /// Use the body kept from the last download, without asking.
    Kept(Arc<Vec<u8>>),
    /// Ask, with these conditional headers (none for a URL not kept).
    Ask { if_none_match: Option<String>, if_modified_since: Option<String> },
}

/// The bodies of earlier downloads with their validators, so that a feed
/// that did not change is not downloaded again. Only the node that fetches
/// fills it; it is lost on a restart (the first run after downloads again).
#[derive(Default)]
pub struct ConditionalCache {
    entries: std::sync::Mutex<HashMap<String, Cached>>,
}

impl ConditionalCache {
    pub fn plan(&self, url: &str, now: u64) -> Plan {
        let entries = self.entries.lock().unwrap();
        match entries.get(url) {
            Some(c) if c.unconditional && now.saturating_sub(c.downloaded) < NO_CONDITIONAL_SECS && now >= c.downloaded => Plan::Kept(c.body.clone()),
            // Last-Modified first: CISA's server compares it, but not its
            // ETag once the body is gzipped; GitHub gives only an ETag
            Some(c) if c.last_modified.is_some() => Plan::Ask { if_none_match: None, if_modified_since: c.last_modified.clone() },
            Some(c) if c.etag.is_some() => Plan::Ask { if_none_match: c.etag.clone(), if_modified_since: None },
            _ => Plan::Ask { if_none_match: None, if_modified_since: None },
        }
    }

    /// The answer was 304: the kept body, if there is one.
    pub fn not_modified(&self, url: &str) -> Option<Arc<Vec<u8>>> {
        self.entries.lock().unwrap().get(url).map(|c| c.body.clone())
    }

    /// A whole body was downloaded (`conditional`: the request was a
    /// conditional one). Keeps it with its validators.
    pub fn downloaded(&self, url: &str, body: &[u8], etag: Option<String>, last_modified: Option<String>, conditional: bool, now: u64) {
        let mut entries = self.entries.lock().unwrap();
        let same_as_kept = entries.get(url).is_some_and(|c| c.body.as_slice() == body);
        // asked conditionally and got the same body again, or nothing to ask with
        let unconditional = (conditional && same_as_kept) || (etag.is_none() && last_modified.is_none());
        let entry = Cached { etag, last_modified, body: Arc::new(body.to_vec()), downloaded: now, unconditional };
        entries.remove(url);
        let held: usize = entries.values().map(|c| c.body.len()).sum();
        if entries.len() < CACHE_MAX_ENTRIES && held + body.len() <= CACHE_MAX_BYTES {
            entries.insert(url.to_string(), entry);
        }
    }
}

/// The body of an answer, decoded: `gzip` (which the fetcher asks for) or
/// none; at most `max` bytes once decoded.
pub fn decode_body(encoding: Option<&str>, raw: Vec<u8>, max: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    match encoding.map(|e| e.trim().to_ascii_lowercase()) {
        None => Ok(raw),
        Some(e) if e.is_empty() || e == "identity" => Ok(raw),
        Some(e) if e == "gzip" || e == "x-gzip" => {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&raw[..]).take(max as u64 + 1).read_to_end(&mut out).map_err(|e| format!("bad gzip: {e}"))?;
            if out.len() > max {
                return Err(format!("larger than {max} bytes"));
            }
            Ok(out)
        }
        Some(e) => Err(format!("unexpected content-encoding {e}")),
    }
}

/// Downloads through the edge's own upstream client: `https://` only,
/// never to a private, loopback or link-local address (checked after the
/// name is resolved), no redirects, [`FETCH_TIMEOUT`] per download. Asks
/// for gzip and, for what it read before, asks conditionally
/// ([`ConditionalCache`]).
pub struct HttpFetcher {
    pub edge: Arc<crate::edge::Edge>,
    cache: ConditionalCache,
}

impl HttpFetcher {
    pub fn new(edge: Arc<crate::edge::Edge>) -> HttpFetcher {
        HttpFetcher { edge, cache: ConditionalCache::default() }
    }
}

impl Fetcher for HttpFetcher {
    fn get<'a>(&'a self, url: &'a str, max: usize) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
        Box::pin(async move {
            use http_body_util::BodyExt;
            super::check_url("feed URL", url).map_err(|e| format!("{e:?}"))?;
            let now = crate::edge::stats::now_secs();
            let (if_none_match, if_modified_since) = match self.cache.plan(url, now) {
                Plan::Kept(body) => return Ok(body.to_vec()),
                Plan::Ask { if_none_match, if_modified_since } => (if_none_match, if_modified_since),
            };
            let conditional = if_none_match.is_some() || if_modified_since.is_some();
            let mut target = crate::edge::upstream::Target::from_url(url)?;
            target.block_private_ips = true;
            let uri: hyper::Uri = url.parse().map_err(|_| "invalid URL".to_string())?;
            let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
            let mut req = hyper::Request::builder()
                .method(hyper::Method::GET)
                .uri(path)
                .header("user-agent", concat!("fucf/", env!("CARGO_PKG_VERSION"), " (vulnerability patches)"))
                .header("accept", "application/json, text/plain, */*")
                .header("accept-encoding", "gzip");
            if let Some(v) = &if_none_match {
                req = req.header("if-none-match", v.as_str());
            }
            if let Some(v) = &if_modified_since {
                req = req.header("if-modified-since", v.as_str());
            }
            let req = req.body(crate::edge::full(bytes::Bytes::new())).map_err(|e| e.to_string())?;
            let exchange = async {
                let resp = self.edge.upstream.send(&target, req).await.map_err(|e| format!("{e:?}"))?;
                let status = resp.status();
                if status == hyper::StatusCode::NOT_MODIFIED && conditional {
                    return self.cache.not_modified(url).map(|b| b.to_vec()).ok_or_else(|| "HTTP 304 for a body not kept".to_string());
                }
                if status != hyper::StatusCode::OK {
                    return Err(format!("HTTP {status}"));
                }
                let header = |name: hyper::header::HeaderName| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
                let (etag, last_modified, encoding) = (header(hyper::header::ETAG), header(hyper::header::LAST_MODIFIED), header(hyper::header::CONTENT_ENCODING));
                let declared = resp.headers().get(hyper::header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
                if declared.is_some_and(|n| n > max as u64) {
                    return Err(format!("larger than {max} bytes"));
                }
                let raw = http_body_util::Limited::new(resp.into_body(), max).collect().await.map_err(|_| format!("larger than {max} bytes, or cut off"))?;
                let body = decode_body(encoding.as_deref(), raw.to_bytes().to_vec(), max)?;
                self.cache.downloaded(url, &body, etag, last_modified, conditional, now);
                Ok(body)
            };
            tokio::time::timeout(FETCH_TIMEOUT, exchange).await.map_err(|_| "timed out".to_string())?
        })
    }
}

fn push_capped(list: &mut Vec<String>, cap: usize, line: String) {
    if list.len() < cap {
        list.push(line.chars().take(300).collect());
    }
}

/// Fetch the first catalogue that answers.
async fn fetch_kev(cfg: &VulnConfig, fetcher: &dyn Fetcher, errors: &mut Vec<String>) -> Option<BTreeMap<String, KevEntry>> {
    for url in &cfg.kev_urls {
        match fetcher.get(url, MAX_KEV_BYTES).await.and_then(|b| parse_kev(&b)) {
            Ok(kev) => return Some(kev),
            Err(e) => push_capped(errors, MAX_ERRORS, format!("KEV catalogue {url}: {e}")),
        }
    }
    None
}

fn severity_rank(s: &str) -> u8 {
    match s {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    }
}

/// What a rule set is made of, for telling whether a run changed it.
type RuleKey<'a> = (&'a str, bool, &'a str, &'a str, &'a str, Option<f64>, &'a [super::Signature]);
fn rules_key(rules: &[VulnRule]) -> Vec<RuleKey<'_>> {
    rules.iter().map(|r| (r.id.as_str(), r.kev, r.kev_date.as_str(), r.confidence.as_str(), r.description.as_str(), r.cvss, r.signatures.as_slice())).collect()
}

/// One run: the set that follows `old`, with the status of the run. On a
/// failure of the catalogue or the index, the old rules stay as they are
/// (only the status changes).
pub async fn refresh(cfg: &VulnConfig, old: &VulnRuleSet, fetcher: Arc<dyn Fetcher>, now: u64, node: &str) -> VulnRuleSet {
    let run = refresh_inner(cfg, old, fetcher.clone(), now, node);
    match tokio::time::timeout(RUN_TIMEOUT, run).await {
        Ok(set) => set,
        Err(_) => {
            let mut set = old.clone();
            set.status.last_attempt = now;
            set.status.node = node.to_string();
            set.status.errors = vec![format!("the run took longer than {} minutes; the last good rules are kept", RUN_TIMEOUT.as_secs() / 60)];
            set
        }
    }
}

async fn refresh_inner(cfg: &VulnConfig, old: &VulnRuleSet, fetcher: Arc<dyn Fetcher>, now: u64, node: &str) -> VulnRuleSet {
    let mut status = FeedStatus { last_attempt: now, last_success: old.status.last_success, node: node.to_string(), ..Default::default() };
    let keep_old = |mut status: FeedStatus| {
        let mut set = old.clone();
        status.index_entries = status.index_entries.max(old.status.index_entries);
        set.status = status;
        set
    };

    let Some(kev) = fetch_kev(cfg, fetcher.as_ref(), &mut status.errors).await else {
        push_capped(&mut status.errors, MAX_ERRORS, "no KEV catalogue could be read; the last good rules are kept".into());
        return keep_old(status);
    };
    status.kev_entries = kev.len() as u32;
    let index = match fetcher.get(&cfg.index_url, MAX_INDEX_BYTES).await.and_then(|b| parse_index(&b)) {
        Ok(index) => index,
        Err(e) => {
            push_capped(&mut status.errors, MAX_ERRORS, format!("template index {}: {e}; the last good rules are kept", cfg.index_url));
            return keep_old(status);
        }
    };
    // an index that shrank to less than half is more likely broken than real
    if old.status.index_entries >= 100 && (index.len() as u32) < old.status.index_entries / 2 {
        push_capped(
            &mut status.errors,
            MAX_ERRORS,
            format!("the template index lists {} templates, last time {}: the last good rules are kept", index.len(), old.status.index_entries),
        );
        return keep_old(status);
    }
    status.index_entries = index.len() as u32;

    // the templates wanted: those of KEV CVEs first (newest listing first), then by severity
    let mut wanted: Vec<&IndexEntry> = index.iter().filter(|e| cfg.include_non_kev || kev.contains_key(&e.id.to_ascii_uppercase())).collect();
    let kev_date = |e: &IndexEntry| kev.get(&e.id.to_ascii_uppercase()).map(|k| k.date_added.clone());
    wanted.sort_by(|a, b| {
        let (ka, kb) = (kev_date(a), kev_date(b));
        (ka.is_none(), std::cmp::Reverse(ka), severity_rank(&a.severity), &a.id).cmp(&(kb.is_none(), std::cmp::Reverse(kb), severity_rank(&b.severity), &b.id))
    });
    wanted.truncate(cfg.max_rules as usize);
    status.templates_wanted = wanted.len() as u32;

    let old_rules: HashMap<&str, &VulnRule> = old.rules.iter().map(|r| (r.template.as_str(), r)).collect();
    // skips decided by an older converter do not count: it may do better now
    let same_converter = old.converter == nuclei::CONVERTER;
    let mut skipped_cache: BTreeMap<String, u64> = old
        .skipped_templates
        .iter()
        .filter(|(_, at)| same_converter && now.saturating_sub(**at) < REFETCH_SECS)
        .map(|(k, v)| (k.clone(), *v))
        .collect();
    let mut skipped_reasons: BTreeMap<String, String> = old.skipped_reasons.clone();
    let fresh = |at: u64| now.saturating_sub(at) < REFETCH_SECS;
    let mut to_fetch: Vec<&IndexEntry> = Vec::new();
    for e in &wanted {
        let cached = old_rules.get(e.id.as_str()).is_some_and(|r| fresh(r.fetched));
        if !cached && !skipped_cache.contains_key(&e.id) {
            to_fetch.push(e);
        }
    }
    to_fetch.truncate(MAX_FETCHES_PER_RUN);

    // download the templates, a few at a time; each is converted at once, so
    // that no more than those few are held whole
    let mut fetched: HashMap<String, Result<Result<nuclei::Converted, String>, String>> = HashMap::new();
    for chunk in to_fetch.chunks(PARALLEL) {
        let mut tasks = tokio::task::JoinSet::new();
        for e in chunk {
            let (f, url, id) = (fetcher.clone(), format!("{}{}", cfg.templates_url, e.file_path), e.id.clone());
            tasks.spawn(async move {
                let got = f.get(&url, MAX_TEMPLATE_BYTES).await.and_then(|b| String::from_utf8(b).map_err(|_| "not UTF-8".to_string()));
                (id, got)
            });
        }
        while let Some(done) = tasks.join_next().await {
            if let Ok((id, got)) = done {
                fetched.insert(id, got.map(|text| nuclei::convert(&text)));
            }
        }
    }

    let mut rules = Vec::new();
    for e in &wanted {
        let kev_entry = kev.get(&e.id.to_ascii_uppercase());
        let source = format!("{}{}", cfg.templates_url, e.file_path);
        let previous = old_rules.get(e.id.as_str()).copied();
        let rule = match fetched.remove(&e.id) {
            Some(Ok(converted)) => {
                status.templates_fetched += 1;
                match converted {
                    Ok(c) if c.id == e.id => {
                        status.templates_converted += 1;
                        skipped_cache.remove(&e.id);
                        Some(VulnRule {
                            id: c.id.clone(),
                            cve: c.cve,
                            description: c.name,
                            severity: if c.severity.is_empty() { e.severity.clone() } else { c.severity },
                            cvss: c.cvss.or(e.cvss),
                            cvss_vector: c.cvss_vector,
                            kev: false,
                            kev_date: String::new(),
                            confidence: c.confidence,
                            template: c.id,
                            source,
                            // a rule that was there keeps its probation start
                            added: previous.map_or(now, |p| p.added),
                            fetched: now,
                            signatures: c.signatures,
                        })
                    }
                    Ok(c) => {
                        let why = format!("the template's id is {}", c.id);
                        push_capped(&mut status.skipped, MAX_REASONS, format!("{}: {why}", e.id));
                        skipped_cache.insert(e.id.clone(), now);
                        skipped_reasons.insert(e.id.clone(), why.chars().take(MAX_REASON_LEN).collect());
                        None
                    }
                    Err(why) => {
                        push_capped(&mut status.skipped, MAX_REASONS, format!("{}: {why}", e.id));
                        skipped_cache.insert(e.id.clone(), now);
                        skipped_reasons.insert(e.id.clone(), why.chars().take(MAX_REASON_LEN).collect());
                        None
                    }
                }
            }
            Some(Err(why)) => {
                push_capped(&mut status.errors, MAX_ERRORS, format!("template {}: {why}", e.id));
                // a template that cannot be fetched now keeps its last rule
                previous.cloned()
            }
            None => previous.cloned(),
        };
        if let Some(mut rule) = rule {
            // the index is read on every run: a rule kept from an earlier run
            // (or made before scores were kept) takes the score it lists now
            if rule.fetched != now {
                rule.cvss = e.cvss.or(rule.cvss);
            }
            rule.kev = kev_entry.is_some();
            rule.kev_date = kev_entry.map(|k| k.date_added.clone()).unwrap_or_default();
            rules.push(rule);
        }
    }
    // skipped: this time or in an earlier run, and not looked at again yet
    status.templates_skipped = wanted.iter().filter(|e| skipped_cache.contains_key(&e.id)).count() as u32;
    status.last_success = now;
    // keep the skip cache bounded
    while skipped_cache.len() > 20_000 {
        let oldest = skipped_cache.iter().min_by_key(|(_, at)| **at).map(|(k, _)| k.clone());
        match oldest {
            Some(k) => skipped_cache.remove(&k),
            None => break,
        };
    }

    // only the skips of templates still wanted are kept (one that is wanted
    // again later is simply read again), with their reasons
    let wanted_ids: std::collections::HashSet<&str> = wanted.iter().map(|e| e.id.as_str()).collect();
    skipped_cache.retain(|k, _| wanted_ids.contains(k.as_str()));
    skipped_reasons.retain(|k, _| skipped_cache.contains_key(k));

    let changed = rules_key(&rules) != rules_key(&old.rules);
    VulnRuleSet {
        id: super::SET_ID.into(),
        version: if changed { old.version + 1 } else { old.version },
        updated_on: if changed || old.updated_on.is_empty() { crate::store::rfc3339(now as i64) } else { old.updated_on.clone() },
        rules,
        status,
        skipped_templates: skipped_cache,
        skipped_reasons,
        converter: nuclei::CONVERTER,
        sync: old.sync.clone(),
    }
}

/// Whether a run is due: the patches are on, and the interval passed since
/// the last attempt (an hour after a failed one), or somebody asked for one.
/// `checked_here`: the last run of this node, which may not have been
/// stored (see [`worth_storing`]).
pub fn due(cfg: &VulnConfig, set: &VulnRuleSet, now: u64, checked_here: u64) -> bool {
    if !cfg.enabled {
        return false;
    }
    let last = set.status.last_attempt.max(checked_here);
    if last == 0 || cfg.refresh_requested > last {
        return true;
    }
    let mut every = u64::from(cfg.interval_minutes()) * 60;
    if set.status.last_success < last {
        every = every.min(RETRY_SECS);
    }
    now >= last.saturating_add(every) || now + 300 < last
}

/// Whether a run's set is written to the (replicated) store: when anything
/// but the times of the run changed, when somebody asked for the run, and
/// otherwise every [`HEARTBEAT_SECS`].
pub fn worth_storing(cfg: &VulnConfig, old: &VulnRuleSet, new: &VulnRuleSet) -> bool {
    if old.status.last_attempt == 0 || cfg.refresh_requested > old.status.last_attempt {
        return true;
    }
    if new.status.last_attempt.saturating_sub(old.status.last_attempt) >= HEARTBEAT_SECS {
        return true;
    }
    let mut same = new.clone();
    same.status.last_attempt = old.status.last_attempt;
    same.status.last_success = old.status.last_success;
    same != *old
}

/// Whether this node fetches: a peer that writes (not a replica or an
/// accelerate node), and the deterministic leader among the online peers
/// (the same choice as for the ACME lease and the Workers cron triggers).
pub fn fetches_here(me: &str, online_peers: &[String], read_only: bool) -> bool {
    !read_only && !me.is_empty() && crate::sync::acme_lease::preferred_leader(me, online_peers) == me
}

/// The background job: every minute, the leader checks whether a run is
/// due, runs it and stores the result (replicated to every node).
pub fn spawn(store: Arc<crate::store::Store>, fleet: Arc<crate::fleet::Fleet>, fetcher: Arc<dyn Fetcher>, me: String) {
    tokio::spawn(async move {
        // the last run here (not every run is stored)
        let mut checked_here = 0u64;
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            if !fetches_here(&me, &fleet.online_peers(), store.is_read_only()) || !fleet.leads(&me, &store) {
                // another node fetches now; should this one take over again
                // later, it goes by what that node stored
                checked_here = 0;
                continue;
            }
            let (cfg, set) = (store.vuln_config(), store.vuln_rule_set());
            let now = crate::edge::stats::now_secs();
            if !due(&cfg, &set, now, checked_here) {
                continue;
            }
            let new = refresh(&cfg, &set, fetcher.clone(), now, &me).await;
            checked_here = now;
            if !worth_storing(&cfg, &set, &new) {
                tracing::debug!("vulnerability patches: checked, nothing changed");
                continue;
            }
            let (version, rules, errors) = (new.version, new.rules.len(), new.status.errors.len());
            match store.put_vuln_rule_set_async(new).await {
                Ok(()) => tracing::info!("vulnerability patches: version {version}, {rules} rules, {errors} errors"),
                Err(e) => tracing::warn!("vulnerability patches: could not store the rule set: {e:?}"),
            }
        }
    });
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Real templates of ProjectDiscovery's nuclei-templates (MIT licence,
    /// see fixtures/NOTICE), and a few written for the tests in the same
    /// shape (the ones that must be skipped).
    pub const FIXTURE_TEMPLATES: [&str; 17] = [
        "CVE-2014-6271.yaml",
        "CVE-2017-5638.yaml",
        "CVE-2017-9841.yaml",
        "CVE-2018-13379.yaml",
        "CVE-2018-7600.yaml",
        "CVE-2019-11510.yaml",
        "CVE-2019-9082.yaml",
        "CVE-2020-25213.yaml",
        "CVE-2020-5902.yaml",
        "CVE-2021-21972.yaml",
        "CVE-2021-41773.yaml",
        "CVE-2021-44228.yaml",
        "CVE-2022-1388.yaml",
        "CVE-2022-22965.yaml",
        "CVE-2023-22515.yaml",
        "CVE-2023-23752.yaml",
        "CVE-2024-21887.yaml",
    ];

    pub fn fixture(name: &str) -> &'static str {
        match name {
            "CVE-2014-6271.yaml" => include_str!("fixtures/CVE-2014-6271.yaml"),
            "CVE-2017-5638.yaml" => include_str!("fixtures/CVE-2017-5638.yaml"),
            "CVE-2017-9841.yaml" => include_str!("fixtures/CVE-2017-9841.yaml"),
            "CVE-2018-13379.yaml" => include_str!("fixtures/CVE-2018-13379.yaml"),
            "CVE-2018-7600.yaml" => include_str!("fixtures/CVE-2018-7600.yaml"),
            "CVE-2019-11510.yaml" => include_str!("fixtures/CVE-2019-11510.yaml"),
            "CVE-2019-9082.yaml" => include_str!("fixtures/CVE-2019-9082.yaml"),
            "CVE-2020-25213.yaml" => include_str!("fixtures/CVE-2020-25213.yaml"),
            "CVE-2020-5902.yaml" => include_str!("fixtures/CVE-2020-5902.yaml"),
            "CVE-2021-21972.yaml" => include_str!("fixtures/CVE-2021-21972.yaml"),
            "CVE-2021-41773.yaml" => include_str!("fixtures/CVE-2021-41773.yaml"),
            "CVE-2021-44228.yaml" => include_str!("fixtures/CVE-2021-44228.yaml"),
            "CVE-2022-1388.yaml" => include_str!("fixtures/CVE-2022-1388.yaml"),
            "CVE-2022-22965.yaml" => include_str!("fixtures/CVE-2022-22965.yaml"),
            "CVE-2023-22515.yaml" => include_str!("fixtures/CVE-2023-22515.yaml"),
            "CVE-2023-23752.yaml" => include_str!("fixtures/CVE-2023-23752.yaml"),
            "CVE-2024-21887.yaml" => include_str!("fixtures/CVE-2024-21887.yaml"),
            "version-check.yaml" => include_str!("fixtures/version-check.yaml"),
            "generic-login.yaml" => include_str!("fixtures/generic-login.yaml"),
            "root-response-only.yaml" => include_str!("fixtures/root-response-only.yaml"),
            "kev.json" => include_str!("fixtures/kev.json"),
            "cves.json" => include_str!("fixtures/cves.json"),
            other => panic!("no fixture {other}"),
        }
    }

    const KEV_URL: &str = "https://kev.example.com/kev.json";
    const INDEX_URL: &str = "https://templates.example.com/cves.json";
    const BASE: &str = "https://templates.example.com/";

    /// Answers from a map of URL to body (or error); counts what was asked.
    #[derive(Default)]
    pub struct FakeFetcher {
        pub answers: Mutex<HashMap<String, Result<Vec<u8>, String>>>,
        pub asked: Mutex<Vec<String>>,
    }

    impl FakeFetcher {
        fn with_fixtures() -> FakeFetcher {
            let f = FakeFetcher::default();
            f.set(KEV_URL, Ok(fixture("kev.json").as_bytes().to_vec()));
            f.set(INDEX_URL, Ok(fixture("cves.json").as_bytes().to_vec()));
            for name in FIXTURE_TEMPLATES {
                let year = &name[4..8];
                f.set(&format!("{BASE}http/cves/{year}/{name}"), Ok(fixture(name).as_bytes().to_vec()));
            }
            f
        }

        fn set(&self, url: &str, answer: Result<Vec<u8>, String>) {
            self.answers.lock().unwrap().insert(url.to_string(), answer);
        }

        fn asked_for(&self, part: &str) -> usize {
            self.asked.lock().unwrap().iter().filter(|u| u.contains(part)).count()
        }
    }

    impl Fetcher for FakeFetcher {
        fn get<'a>(&'a self, url: &'a str, max: usize) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, String>> + Send + 'a>> {
            Box::pin(async move {
                self.asked.lock().unwrap().push(url.to_string());
                let answer = self.answers.lock().unwrap().get(url).cloned().unwrap_or_else(|| Err("HTTP 404 Not Found".into()))?;
                if answer.len() > max {
                    return Err(format!("larger than {max} bytes"));
                }
                Ok(answer)
            })
        }
    }

    fn cfg() -> VulnConfig {
        VulnConfig { kev_urls: vec![KEV_URL.into()], index_url: INDEX_URL.into(), templates_url: BASE.into(), ..Default::default() }
    }

    #[test]
    fn the_kev_catalogue_is_read_defensively() {
        let kev = parse_kev(fixture("kev.json").as_bytes()).unwrap();
        assert_eq!(kev["CVE-2021-41773"].date_added, "2021-11-03");
        assert!(kev.len() >= 15, "{}", kev.len());
        assert!(parse_kev(b"not json").is_err());
        assert!(parse_kev(br#"{"vulnerabilities": []}"#).is_err());
        assert!(parse_kev(br#"{"vulnerabilities": [{"cveID": "<script>", "dateAdded": "x"}]}"#).is_err());
        let odd = parse_kev(br#"{"vulnerabilities": [{"cveID": " cve-2020-1234 ", "dateAdded": "2020-01-01T00:00:00Z"}, {"cveID": 5}]}"#);
        assert!(odd.is_err(), "a field of the wrong type fails the whole catalogue: {odd:?}");
        let k = parse_kev(br#"{"vulnerabilities": [{"cveID": " cve-2020-1234 ", "dateAdded": "2020-01-01T00:00:00Z"}]}"#).unwrap();
        assert_eq!(k["CVE-2020-1234"].date_added, "", "an odd date is dropped");
        assert!(parse_kev(&vec![b' '; MAX_KEV_BYTES + 1]).unwrap_err().contains("larger"));
        // deeply nested JSON is refused by serde's own limit, not by the stack
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        assert!(parse_kev(deep.as_bytes()).is_err());
    }

    #[test]
    fn the_index_keeps_only_plain_template_paths() {
        let index = parse_index(fixture("cves.json").as_bytes()).unwrap();
        assert_eq!(index.len(), 17);
        assert!(index.iter().any(|e| e.id == "CVE-2021-41773" && e.file_path == "http/cves/2021/CVE-2021-41773.yaml" && e.severity == "high"));
        let evil = [
            r#"{"ID":"CVE-2020-0001","file_path":"../../etc/passwd.yaml"}"#,
            r#"{"ID":"CVE-2020-0002","file_path":"/http/cves/x.yaml"}"#,
            r#"{"ID":"CVE-2020-0003","file_path":"http/cves/x.yaml?token=1"}"#,
            r#"{"ID":"CVE-2020-0004","file_path":"http/cves/x.php"}"#,
            r#"{"ID":"../x","file_path":"http/cves/x.yaml"}"#,
            r#"{"ID":"CVE-2020-0005","file_path":"https://evil.example/x.yaml"}"#,
            r#"not json"#,
            r#"{"ID":"CVE-2020-0006","file_path":"http/cves/2020/CVE-2020-0006.yaml"}"#,
        ]
        .join("\n");
        let index = parse_index(evil.as_bytes()).unwrap();
        assert_eq!(index.iter().map(|e| e.id.as_str()).collect::<Vec<_>>(), ["CVE-2020-0006"]);
        // CVSS scores: text or numbers; "N/A" (which the real index has) or odd shapes are no score, and keep the line
        let scores = [
            r#"{"ID":"CVE-2020-0011","Info":{"Classification":{"CVSSScore":"9.8"}},"file_path":"http/cves/2020/a.yaml"}"#,
            r#"{"ID":"CVE-2020-0012","Info":{"Classification":{"CVSSScore":"N/A"}},"file_path":"http/cves/2020/b.yaml"}"#,
            r#"{"ID":"CVE-2020-0013","Info":{"Classification":"odd"},"file_path":"http/cves/2020/c.yaml"}"#,
            r#"{"ID":"CVE-2020-0014","Info":{"Classification":{"CVSSScore":5}},"file_path":"http/cves/2020/d.yaml"}"#,
            r#"{"ID":"CVE-2020-0015","Info":{"Classification":{"CVSSScore":"99"}},"file_path":"http/cves/2020/e.yaml"}"#,
            r#"{"ID":"CVE-2020-0016","file_path":"http/cves/2020/f.yaml"}"#,
        ]
        .join("\n");
        let index = parse_index(scores.as_bytes()).unwrap();
        assert_eq!(index.iter().map(|e| e.cvss).collect::<Vec<_>>(), [Some(9.8), None, None, Some(5.0), None, None]);
        assert!(parse_index(b"").is_err());
        assert!(parse_index(&[0xff, 0xfe]).is_err());
    }

    #[tokio::test]
    async fn a_run_turns_the_feeds_into_rules_with_their_provenance() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        let set = refresh(&cfg(), &VulnRuleSet::default(), f.clone(), 1_700_000_000, "node-a").await;
        assert!(set.status.errors.is_empty(), "{:?}", set.status.errors);
        assert_eq!(set.version, 1);
        assert!(set.rules.len() >= 12, "{} rules, skipped {:?}", set.rules.len(), set.status.skipped);
        let r = set.rules.iter().find(|r| r.id == "CVE-2021-41773").unwrap();
        assert_eq!((r.cve.as_str(), r.kev, r.kev_date.as_str(), r.confidence.as_str()), ("CVE-2021-41773", true, "2021-11-03", "high"));
        assert_eq!(r.source, format!("{BASE}http/cves/2021/CVE-2021-41773.yaml"));
        assert_eq!((r.added, r.fetched), (1_700_000_000, 1_700_000_000));
        assert_eq!(set.status.kev_entries as usize, parse_kev(fixture("kev.json").as_bytes()).unwrap().len());
        assert_eq!((set.status.node.as_str(), set.status.last_success), ("node-a", 1_700_000_000));
        assert_eq!(set.status.templates_fetched, 17);
        assert_eq!(set.status.templates_converted as usize + set.status.templates_skipped as usize, 17);
        // KEV first, newest listing first
        assert!(set.rules.iter().all(|r| r.kev));
        // the template's CVSS score and vector
        assert_eq!((r.cvss, r.cvss_vector.as_str()), (Some(7.5), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"));
        assert!(set.rules.iter().all(|r| r.cvss.is_some()), "every fixture has a score");

        // the next run: the same rules, the same version, nothing fetched again but the feeds
        let later = refresh(&cfg(), &set, f.clone(), 1_700_000_000 + 6 * 3600, "node-a").await;
        assert_eq!((later.version, later.rules.len()), (1, set.rules.len()));
        assert_eq!(f.asked_for("/http/cves/"), 17, "templates are not fetched again within a week");
        assert_eq!(later.rules.iter().find(|r| r.id == "CVE-2021-41773").unwrap().added, 1_700_000_000);
        // a week later they are, and the rules keep their probation start
        let week = refresh(&cfg(), &later, f.clone(), 1_700_000_000 + REFETCH_SECS + 1, "node-a").await;
        assert_eq!(f.asked_for("/http/cves/"), 34);
        assert_eq!(week.rules.iter().find(|r| r.id == "CVE-2021-41773").unwrap().added, 1_700_000_000);
        assert_eq!(week.version, 1);

        // rules kept from before scores were kept take the index's score on the next run, without fetching their templates
        let mut before = week.clone();
        before.rules.iter_mut().for_each(|r| (r.cvss, r.cvss_vector) = (None, String::new()));
        let fetches = f.asked_for("/http/cves/");
        let next = refresh(&cfg(), &before, f.clone(), 1_700_000_000 + REFETCH_SECS + 7200, "node-a").await;
        assert_eq!(f.asked_for("/http/cves/"), fetches);
        assert!(next.rules.iter().all(|r| r.cvss.is_some()));
        assert_eq!(next.rules.iter().find(|r| r.id == "CVE-2021-41773").unwrap().cvss, Some(7.5));
        assert_eq!(next.version, before.version + 1, "a new score is a change of the set");
    }

    #[tokio::test]
    async fn a_failed_fetch_keeps_the_last_good_rules() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        let good = refresh(&cfg(), &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        let n = good.rules.len();
        // the catalogue is gone
        f.set(KEV_URL, Err("HTTP 503".into()));
        let after = refresh(&cfg(), &good, f.clone(), 1_100_000, "a").await;
        assert_eq!((after.rules.len(), after.version, after.status.last_attempt, after.status.last_success), (n, good.version, 1_100_000, 1_000_000));
        assert!(after.status.errors.iter().any(|e| e.contains("KEV")), "{:?}", after.status.errors);
        // a second catalogue URL is tried
        let two = VulnConfig { kev_urls: vec![KEV_URL.into(), "https://mirror.example.com/kev.json".into()], ..cfg() };
        f.set("https://mirror.example.com/kev.json", Ok(fixture("kev.json").as_bytes().to_vec()));
        assert_eq!(refresh(&two, &good, f.clone(), 1_100_000, "a").await.status.last_success, 1_100_000);
        // garbage instead of the catalogue, or of the index
        f.set(KEV_URL, Ok(b"<html>maintenance</html>".to_vec()));
        assert_eq!(refresh(&cfg(), &good, f.clone(), 1_100_000, "a").await.rules.len(), n);
        f.set(KEV_URL, Ok(fixture("kev.json").as_bytes().to_vec()));
        f.set(INDEX_URL, Err("timed out".into()));
        let after = refresh(&cfg(), &good, f.clone(), 1_100_000, "a").await;
        assert_eq!(after.rules, good.rules);
        assert!(after.status.errors.iter().any(|e| e.contains("index")));
        // a template that fails now keeps its last rule
        f.set(INDEX_URL, Ok(fixture("cves.json").as_bytes().to_vec()));
        f.set(&format!("{BASE}http/cves/2021/CVE-2021-41773.yaml"), Err("HTTP 500".into()));
        let after = refresh(&cfg(), &good, f.clone(), 1_000_000 + REFETCH_SECS + 1, "a").await;
        assert!(after.rules.iter().any(|r| r.id == "CVE-2021-41773"));
        assert!(after.status.errors.iter().any(|e| e.contains("CVE-2021-41773")));
    }

    #[tokio::test]
    async fn skipped_templates_keep_their_reason_and_a_new_converter_reads_them_again() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        let url = format!("{BASE}http/cves/2021/CVE-2021-41773.yaml");
        let login = "id: CVE-2021-41773\ninfo:\n  name: t\nhttp:\n  - method: POST\n    path:\n      - \"{{BaseURL}}/login\"\n    body: \"user=admin&password=admin123\"\n";
        f.set(&url, Ok(login.as_bytes().to_vec()));
        let set = refresh(&cfg(), &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        assert!(!set.rules.iter().any(|r| r.id == "CVE-2021-41773"));
        assert_eq!(set.converter, nuclei::CONVERTER);
        assert!(set.skipped_reasons["CVE-2021-41773"].starts_with("generic path '/login'"), "{:?}", set.skipped_reasons);
        let public = set.status.public(&set);
        assert_eq!(public["template_rules"], set.rules.len());
        let listed = public["skipped_templates"].as_array().unwrap();
        assert_eq!(listed.len() as u32, set.status.templates_skipped);
        assert!(listed.iter().any(|x| x["id"] == "CVE-2021-41773" && x["reason"].as_str().unwrap().contains("/login")));

        // the next run, same converter: not read again, the reason stays
        let fetches = f.asked_for("CVE-2021-41773");
        let later = refresh(&cfg(), &set, f.clone(), 1_000_000 + 3600, "a").await;
        assert_eq!(f.asked_for("CVE-2021-41773"), fetches);
        assert_eq!((later.status.templates_skipped, later.skipped_reasons.len()), (set.status.templates_skipped, set.skipped_reasons.len()));

        // skips made by an older converter (and without reasons) are read again at once
        let mut older = later.clone();
        older.converter = 0;
        older.skipped_reasons.clear();
        f.set(&url, Ok(fixture("CVE-2021-41773.yaml").as_bytes().to_vec()));
        let now = refresh(&cfg(), &older, f.clone(), 1_000_000 + 7200, "a").await;
        assert_eq!(f.asked_for("CVE-2021-41773"), fetches + 1);
        assert!(now.rules.iter().any(|r| r.id == "CVE-2021-41773"));
        assert!(!now.skipped_templates.contains_key("CVE-2021-41773") && !now.skipped_reasons.contains_key("CVE-2021-41773"));
        assert_eq!(now.version, older.version + 1);
    }

    #[tokio::test]
    async fn a_shrunken_index_is_not_trusted() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        let mut good = refresh(&cfg(), &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        good.status.index_entries = 5000;
        let after = refresh(&cfg(), &good, f.clone(), 1_100_000, "a").await;
        assert_eq!(after.rules, good.rules);
        assert!(after.status.errors[0].contains("last time 5000"), "{:?}", after.status.errors);
    }

    #[tokio::test]
    async fn malicious_feeds_are_capped() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        // a huge template, and thousands of index entries
        f.set(&format!("{BASE}http/cves/2021/CVE-2021-41773.yaml"), Ok(vec![b'a'; MAX_TEMPLATE_BYTES + 1]));
        let mut index = String::new();
        let mut kev = String::from(r#"{"vulnerabilities":["#);
        for i in 0..5000 {
            index.push_str(&format!("{{\"ID\":\"CVE-2020-{i:05}\",\"Info\":{{\"Severity\":\"high\"}},\"file_path\":\"http/cves/2020/CVE-2020-{i:05}.yaml\"}}\n"));
            kev.push_str(&format!("{}{{\"cveID\":\"CVE-2020-{i:05}\",\"dateAdded\":\"2020-01-01\"}}", if i > 0 { "," } else { "" }));
            // a regex bomb in each matcher: never compiled
            f.set(
                &format!("{BASE}http/cves/2020/CVE-2020-{i:05}.yaml"),
                Ok(format!("id: CVE-2020-{i:05}\ninfo:\n  name: n\n  severity: high\nhttp:\n  - method: GET\n    path:\n      - \"{{{{BaseURL}}}}/app{i}/x/../../etc/passwd\"\n    matchers:\n      - type: regex\n        regex:\n          - \"(a+)+$\"\n").into_bytes()),
            );
        }
        kev.push_str("]}");
        f.set(KEV_URL, Ok(kev.into_bytes()));
        f.set(INDEX_URL, Ok(index.into_bytes()));
        let small = VulnConfig { max_rules: 300, ..cfg() };
        let set = refresh(&small, &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        assert_eq!(set.rules.len(), 300, "capped by max_rules");
        assert_eq!(f.asked_for("/http/cves/"), 300);
        // compiling a few thousand of them stays quick and bounded
        let big = VulnConfig { max_rules: 5000, ..cfg() };
        let set = refresh(&big, &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        assert_eq!(set.rules.len(), MAX_FETCHES_PER_RUN, "the rest waits for the next run");
        let started = std::time::Instant::now();
        let c = super::super::matcher::Compiled::build(&set, &big);
        assert_eq!(c.len(), MAX_FETCHES_PER_RUN);
        assert!(started.elapsed() < Duration::from_secs(20), "{:?}", started.elapsed());
    }

    #[test]
    fn runs_are_due_at_the_interval_on_request_and_sooner_after_a_failure() {
        let c = cfg();
        let every = u64::from(crate::vulnpatch::DEFAULT_INTERVAL_MINUTES) * 60;
        let mut set = VulnRuleSet::default();
        assert!(due(&c, &set, 1000, 0), "never fetched");
        set.status.last_attempt = 1000;
        set.status.last_success = 1000;
        assert!(!due(&c, &set, 1000 + every - 1, 0));
        assert!(due(&c, &set, 1000 + every, 0));
        // a run here that was not stored counts too
        assert!(!due(&c, &set, 1000 + every, 1000 + 60));
        assert!(due(&c, &set, 1000 + 60 + every, 1000 + 60));
        let hours = VulnConfig { interval_hours: 12, ..c.clone() };
        assert!(!due(&hours, &set, 1000 + 6 * 3600, 0), "an interval somebody chose is kept");
        assert!(due(&hours, &set, 1000 + 12 * 3600, 0));
        assert!(due(&VulnConfig { refresh_requested: 1001, ..c.clone() }, &set, 1002, 0), "asked for");
        assert!(!due(&VulnConfig { refresh_requested: 1001, ..c.clone() }, &set, 1002, 1002), "asked for and done here");
        assert!(!due(&VulnConfig { refresh_requested: 999, ..c.clone() }, &set, 1002, 0));
        set.status.last_success = 0;
        assert!(due(&hours, &set, 1000 + 3600, 0), "a failed run is tried again within the hour");
        assert!(!due(&VulnConfig { enabled: false, ..c.clone() }, &VulnRuleSet::default(), 1000, 0), "switched off: nothing is fetched");
    }

    #[tokio::test]
    async fn a_run_that_changed_nothing_is_not_replicated_every_time() {
        let f = Arc::new(FakeFetcher::with_fixtures());
        let c = cfg();
        let first = refresh(&c, &VulnRuleSet::default(), f.clone(), 1_000_000, "a").await;
        assert!(worth_storing(&c, &VulnRuleSet::default(), &first), "the first run");
        let second = refresh(&c, &first, f.clone(), 1_000_900, "a").await;
        // what the first run fetched shows in its status; the second fetched no template
        assert!(worth_storing(&c, &first, &second));
        let third = refresh(&c, &second, f.clone(), 1_001_800, "a").await;
        assert!(!worth_storing(&c, &second, &third), "nothing but the times changed");
        assert!(worth_storing(&VulnConfig { refresh_requested: 1_001_000, ..c.clone() }, &second, &third), "somebody asked for it: they see it");
        let later = refresh(&c, &second, f.clone(), 1_000_900 + HEARTBEAT_SECS, "a").await;
        assert!(worth_storing(&c, &second, &later), "stored now and then all the same");
        // a failure shows at once
        f.set(INDEX_URL, Err("HTTP 503".into()));
        let failed = refresh(&c, &second, f.clone(), 1_002_700, "a").await;
        assert!(worth_storing(&c, &second, &failed));
        assert_eq!(failed.rules, second.rules);
    }

    #[test]
    fn unchanged_feeds_are_asked_for_conditionally() {
        let cache = ConditionalCache::default();
        let url = "https://example.com/cves.json";
        let ask = |inm: Option<&str>, ims: Option<&str>| Plan::Ask { if_none_match: inm.map(str::to_string), if_modified_since: ims.map(str::to_string) };
        assert_eq!(cache.plan(url, 100), ask(None, None), "nothing kept yet");
        assert_eq!(cache.not_modified(url), None, "a 304 for nothing kept is no body");
        cache.downloaded(url, b"v1", Some("W/\"abc\"".into()), None, false, 100);
        assert_eq!(cache.plan(url, 200), ask(Some("W/\"abc\""), None));
        assert_eq!(cache.not_modified(url).as_deref().map(|b| b.as_slice()), Some(&b"v1"[..]));
        // Last-Modified goes first when there is one
        cache.downloaded(url, b"v2", Some("\"e\"".into()), Some("Fri, 18 Dec 2026 19:46:52 GMT".into()), true, 300);
        assert_eq!(cache.plan(url, 400), ask(None, Some("Fri, 18 Dec 2026 19:46:52 GMT")));
        // a server that sends the same body back to a conditional request is
        // asked again only every few hours, its last body used in between
        cache.downloaded(url, b"v2", Some("\"e\"".into()), Some("Fri, 18 Dec 2026 19:46:52 GMT".into()), true, 500);
        assert_eq!(cache.plan(url, 600), Plan::Kept(Arc::new(b"v2".to_vec())));
        assert_eq!(cache.plan(url, 500 + NO_CONDITIONAL_SECS), ask(None, Some("Fri, 18 Dec 2026 19:46:52 GMT")));
        // so is one that gives nothing to ask with
        let bare = "https://example.com/kev.json";
        cache.downloaded(bare, b"k", None, None, false, 100);
        assert_eq!(cache.plan(bare, 200), Plan::Kept(Arc::new(b"k".to_vec())));
        assert_eq!(cache.plan(bare, 100 + NO_CONDITIONAL_SECS), ask(None, None));
        // a body that changed under a conditional request is the normal case
        let other = "https://example.com/t.yaml";
        cache.downloaded(other, b"a", Some("\"1\"".into()), None, false, 100);
        cache.downloaded(other, b"b", Some("\"2\"".into()), None, true, 200);
        assert_eq!(cache.plan(other, 300), ask(Some("\"2\""), None));
        // too big for the cache: not kept, asked for whole next time
        let huge = "https://example.com/huge.json";
        cache.downloaded(huge, &vec![0u8; CACHE_MAX_BYTES + 1], Some("\"h\"".into()), None, false, 100);
        assert_eq!(cache.plan(huge, 200), ask(None, None));
    }

    #[test]
    fn gzipped_bodies_are_decoded_within_the_cap() {
        use std::io::Write;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        gz.write_all(&vec![b'a'; 10_000]).unwrap();
        let packed = gz.finish().unwrap();
        assert_eq!(decode_body(Some("gzip"), packed.clone(), 10_000).unwrap().len(), 10_000);
        assert!(decode_body(Some("gzip"), packed.clone(), 9_999).is_err(), "a gzip bomb stops at the cap");
        assert_eq!(decode_body(None, b"plain".to_vec(), 10).unwrap(), b"plain");
        assert_eq!(decode_body(Some("identity"), b"plain".to_vec(), 10).unwrap(), b"plain");
        assert!(decode_body(Some("br"), b"x".to_vec(), 10).is_err());
        assert!(decode_body(Some("gzip"), b"not gzip".to_vec(), 10).is_err());
    }

    #[test]
    fn only_the_leader_among_the_online_peers_fetches() {
        let online = vec!["b-node".to_string(), "c-node".to_string()];
        assert!(!fetches_here("c-node", &online, false));
        assert!(fetches_here("a-node", &online, false));
        assert!(fetches_here("b-node", &["c-node".to_string()], false), "b takes over when a is gone");
        assert!(!fetches_here("a-node", &online, true), "a replica never fetches");
        assert!(!fetches_here("", &online, false));
    }
}
