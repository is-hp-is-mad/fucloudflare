//! What each node keeps for itself and no other node holds: the DNS queries
//! it counted since it started, what its own health checks say of the
//! origins, the mail that went through it, what it was started with, the
//! data points its Workers wrote. None of it travels with sync: a count that
//! followed every query from node to node would cost traffic all day for a
//! page somebody opens now and then.
//!
//! Instead the node that answers the panel (or the API) asks the others when
//! somebody looks (`GET /replication/view?kind=...` on each, see crate::api),
//! all at once, each under its own time limit and with a cap on how much it
//! may answer, and puts the answers together here. A node that does not
//! answer is named with why ([`NodeMiss`]); the rest is shown all the same.
//! What was gathered is kept for a few seconds ([`MEMO_FOR`]), so a page
//! that is reloaded, or looked at by several people, asks the fleet once.
//!
//! What it costs: nothing while nobody looks. One look is one small request
//! to each other node (a few hundred bytes of headers, and an answer that is
//! mostly under 2 KiB, never over [`REPLY_MAX`]); the bytes are counted as
//! their own kind of the fleet's traffic (crate::limits::FleetKind::View).

pub use crate::edge::reqlog::NodeMiss;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long one node may take to answer, connecting included.
pub const NODE_TIMEOUT: Duration = crate::edge::reqlog::NODE_TIMEOUT;
/// The most one node's answer may weigh: more is not read (and the node is
/// named as answering too much).
pub const REPLY_MAX: usize = 256 << 10;
/// For the answer to an Analytics Engine query, which is rows.
pub const REPLY_MAX_ROWS: usize = 1 << 20;
/// For how long what was gathered answers the same question again.
pub const MEMO_FOR: Duration = Duration::from_secs(5);
/// The most questions remembered at once.
const MEMO_MAX: usize = 64;
/// The most times a node asks the fleet within [`GATHER_WINDOW`], whoever
/// looks and at whatever: past it a look is refused for a moment, so that
/// no script or page can turn looking into traffic on every node.
pub const GATHERS_MAX: usize = 40;
pub const GATHER_WINDOW: Duration = Duration::from_secs(10);
/// The most mail a look at the fleet's mail shows, and what it shows unasked.
pub const MAIL_MAX: usize = 200;
pub const MAIL_DEFAULT: usize = 50;

/// What a node may be asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The DNS queries it answered for a zone since it started.
    DnsAnalytics,
    /// What its health checks say of a zone's origins.
    OriginHealth,
    /// Its leaked password table.
    LeakedPasswords,
    /// Its Analytics Engine: whether it keeps points, how many, the counters.
    AnalyticsEngine,
    /// An Analytics Engine query, answered with its own points.
    AnalyticsEngineSql,
    /// Its side of mail: the listener, how it sends, what came through lately.
    Mail,
    /// What it was started with (launch parameters and the data loaded then).
    Launch,
    /// What its request log says of a zone's caching (crate::edge::cacheanalysis).
    CacheAnalysis,
    /// What it goes by in a zone's scraping limit now, and whom it holds back (crate::edge::scrapelimit).
    Scraping,
    /// Fetching URLs of a zone into its cache (crate::edge::prefetch): not a
    /// look, but asked of every node the same way.
    CachePrefetch,
    /// What the sign-in rules decided there lately (crate::edge::access::rules).
    AccessLog,
}

impl Kind {
    pub const ALL: [Kind; 11] = [Kind::DnsAnalytics, Kind::OriginHealth, Kind::LeakedPasswords, Kind::AnalyticsEngine, Kind::AnalyticsEngineSql, Kind::Mail, Kind::Launch, Kind::CacheAnalysis, Kind::Scraping, Kind::CachePrefetch, Kind::AccessLog];

    pub fn as_str(self) -> &'static str {
        match self {
            Kind::DnsAnalytics => "dns_analytics",
            Kind::OriginHealth => "origin_health",
            Kind::LeakedPasswords => "leaked_passwords",
            Kind::AnalyticsEngine => "analytics_engine",
            Kind::AnalyticsEngineSql => "analytics_engine_sql",
            Kind::Mail => "mail",
            Kind::Launch => "launch",
            Kind::CacheAnalysis => "cache_analysis",
            Kind::Scraping => "scraping",
            Kind::CachePrefetch => "cache_prefetch",
            Kind::AccessLog => "access_log",
        }
    }

    pub fn parse(s: &str) -> Option<Kind> {
        Kind::ALL.into_iter().find(|k| k.as_str() == s)
    }

    /// Whether the view is of one zone (`zone=` goes with the question).
    pub fn of_a_zone(self) -> bool {
        matches!(self, Kind::DnsAnalytics | Kind::OriginHealth | Kind::CacheAnalysis | Kind::Scraping | Kind::CachePrefetch)
    }

    /// Whether the question goes in a body (and is then never remembered).
    pub fn with_body(self) -> bool {
        matches!(self, Kind::AnalyticsEngineSql | Kind::CachePrefetch)
    }

    /// The most a node's answer may weigh.
    pub fn reply_max(self) -> usize {
        match self {
            Kind::AnalyticsEngineSql => REPLY_MAX_ROWS,
            _ => REPLY_MAX,
        }
    }

    /// How long a node may take: a query may run for its own time on top.
    pub fn timeout(self) -> Duration {
        match self {
            Kind::AnalyticsEngineSql => NODE_TIMEOUT + crate::workers::analytics_engine::QUERY_TIME,
            Kind::CachePrefetch => NODE_TIMEOUT + crate::edge::prefetch::ALL_WITHIN,
            _ => NODE_TIMEOUT,
        }
    }
}

/// One node's view, or why there is none.
pub type NodeView = Result<Value, NodeMiss>;
/// The nodes asked, each with its view.
pub type Views = Vec<(String, NodeView)>;

/// `fleet=1` (or `0`) of a query, taken out of it.
pub fn wants_fleet(q: &mut HashMap<String, String>) -> Result<bool, String> {
    match q.remove("fleet").as_deref().map(str::trim) {
        None | Some("0" | "false") => Ok(false),
        Some("1" | "true") => Ok(true),
        Some(_) => Err("'fleet' must be 1 or 0".into()),
    }
}

/// `node=NAME` of a query, taken out of it (lower case; empty: none).
pub fn wants_node(q: &mut HashMap<String, String>) -> Option<String> {
    q.remove("node").map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty())
}

/// The nodes asked, by name: which answered, which did not and why.
pub fn nodes(views: &Views, me: &str) -> Value {
    let mut list: Vec<Value> = views
        .iter()
        .map(|(name, view)| match view {
            Ok(_) => json!({ "name": name, "ok": true, "self": name.eq_ignore_ascii_case(me) }),
            Err(miss) => json!({ "name": name, "ok": false, "error": miss.as_str(), "self": false }),
        })
        .collect();
    list.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Value::Array(list)
}

/// Every node's view as it gave it, with its name in it, by name.
pub fn by_node(views: &Views) -> Vec<Value> {
    let mut list: Vec<(&String, Value)> = views
        .iter()
        .filter_map(|(name, view)| {
            let mut v = match view.as_ref().ok()? {
                Value::Object(m) => Value::Object(m.clone()),
                other => json!({ "view": other }),
            };
            v["node"] = json!(name);
            Some((name, v))
        })
        .collect();
    list.sort_by(|a, b| a.0.cmp(b.0));
    list.into_iter().map(|(_, v)| v).collect()
}

/// What every fleet answer says besides its own fields.
fn fleet_answer(mut fields: Map<String, Value>, views: &Views, me: &str) -> Value {
    fields.insert("fleet".into(), json!(true));
    fields.insert("node".into(), json!(me));
    fields.insert("nodes".into(), nodes(views, me));
    Value::Object(fields)
}

fn fields(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// The DNS queries of a zone, every node's counts added up: `total`,
/// `by_type` and `by_rcode` as one node gives them, and `by_node` (each
/// node's total and since when it counts).
pub fn dns_analytics(views: &Views, me: &str) -> Value {
    let mut total = 0u64;
    let (mut by_type, mut by_rcode): (BTreeMap<String, u64>, BTreeMap<String, u64>) = Default::default();
    let mut each = Vec::new();
    for (name, view) in views {
        let Ok(v) = view else { continue };
        let n = v["total"].as_u64().unwrap_or(0);
        total = total.saturating_add(n);
        for (key, sum) in [("by_type", &mut by_type), ("by_rcode", &mut by_rcode)] {
            for (k, n) in v[key].as_object().into_iter().flatten() {
                let slot = sum.entry(k.clone()).or_default();
                *slot = slot.saturating_add(n.as_u64().unwrap_or(0));
            }
        }
        each.push(json!({ "node": name, "total": n, "since": v["since"] }));
    }
    each.sort_by(|a, b| a["node"].as_str().cmp(&b["node"].as_str()));
    fleet_answer(fields(json!({ "total": total, "by_type": by_type, "by_rcode": by_rcode, "by_node": each })), views, me)
}

/// A zone's origins as every node's checks see them: one entry per host
/// name and address, `healthy` when no node that checked it finds it down,
/// `down_on` (the nodes that do) and `checks` (each node's own result).
pub fn origin_health(views: &Views, me: &str) -> Value {
    let mut origins: BTreeMap<(String, String), Vec<Value>> = BTreeMap::new();
    for (name, view) in views {
        let Ok(Value::Array(list)) = view else { continue };
        for o in list {
            let key = (o["name"].as_str().unwrap_or_default().to_string(), o["address"].as_str().unwrap_or_default().to_string());
            origins.entry(key).or_default().push(json!({
                "node": name, "healthy": o["healthy"], "failures": o["failures"], "checked_at": o["checked_at"], "detail": o["detail"],
            }));
        }
    }
    let list: Vec<Value> = origins
        .into_iter()
        .map(|((name, address), mut checks)| {
            checks.sort_by(|a, b| a["node"].as_str().cmp(&b["node"].as_str()));
            let down: Vec<Value> = checks.iter().filter(|c| c["healthy"] == false).map(|c| c["node"].clone()).collect();
            json!({ "name": name, "address": address, "healthy": down.is_empty(), "down_on": down, "checks": checks })
        })
        .collect();
    fleet_answer(fields(json!({ "origins": list })), views, me)
}

/// The fleet's mail: `by_node` (each node's listener and how it sends) and
/// `activity`, what came through the nodes lately, the newest first, each
/// entry with its node; the newest `limit` are kept.
pub fn mail(views: &Views, me: &str, limit: usize) -> Value {
    let mut activity: Vec<Value> = Vec::new();
    let mut each = Vec::new();
    for (name, view) in views {
        let Ok(v) = view else { continue };
        for entry in v["activity"].as_array().into_iter().flatten() {
            let mut entry = entry.clone();
            entry["node"] = json!(name);
            activity.push(entry);
        }
        each.push(json!({ "node": name, "listening": v["listening"], "hosts": v["hosts"], "relay": v["relay"], "outbound": v["outbound"] }));
    }
    // RFC 3339 in UTC, as every node writes it: the text sorts by time
    activity.sort_by(|a, b| b["at"].as_str().cmp(&a["at"].as_str()).then_with(|| a["node"].as_str().cmp(&b["node"].as_str())));
    let more = activity.len() > limit;
    activity.truncate(limit);
    each.sort_by(|a, b| a["node"].as_str().cmp(&b["node"].as_str()));
    fleet_answer(fields(json!({ "by_node": each, "activity": activity, "more": more })), views, me)
}

/// One node's mail lately, cut to what was asked: the newest `limit`, of
/// `domain` alone when one is named (the sender's or a recipient's).
pub fn mail_activity(all: Vec<Value>, domain: Option<&str>, limit: usize) -> Vec<Value> {
    let at_domain = |v: &Value, d: &str| {
        v.as_str().is_some_and(|list| {
            list.split([',', ' ', '<', '>']).any(|addr| addr.rsplit_once('@').is_some_and(|(_, host)| host.eq_ignore_ascii_case(d)))
        })
    };
    all.into_iter().filter(|e| domain.is_none_or(|d| at_domain(&e["from"], d) || at_domain(&e["to"], d))).take(limit).collect()
}

/// `limit=` of a look at the mail.
pub fn mail_limit(q: &HashMap<String, String>) -> Result<usize, String> {
    match q.get("limit").map(|l| l.trim()) {
        None | Some("") => Ok(MAIL_DEFAULT),
        Some(l) => l.parse::<usize>().ok().filter(|n| (1..=MAIL_MAX).contains(n)).ok_or_else(|| format!("'limit' must be between 1 and {MAIL_MAX}")),
    }
}

/// `domain=` of a look at the mail: a host name, lower case.
pub fn mail_domain(q: &HashMap<String, String>) -> Result<Option<String>, String> {
    let Some(d) = q.get("domain").map(|d| d.trim().trim_end_matches('.').to_ascii_lowercase()).filter(|d| !d.is_empty()) else { return Ok(None) };
    let ok = d.len() <= 253 && d.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'));
    if ok {
        Ok(Some(d))
    } else {
        Err("'domain' must be a host name".into())
    }
}

/// The key under which what was gathered for a question is remembered.
pub fn memo_key(kind: Kind, params: &[(String, String)], only: Option<&str>) -> String {
    let mut params: Vec<&(String, String)> = params.iter().collect();
    params.sort();
    let mut key = format!("{}\n{}", kind.as_str(), only.unwrap_or_default());
    for (k, v) in params {
        key.push('\n');
        key.push_str(k);
        key.push('=');
        key.push_str(v);
    }
    key
}

/// What was gathered lately, by question (see [`MEMO_FOR`]).
#[derive(Default)]
pub struct Memo {
    held: Mutex<HashMap<String, (Instant, Views)>>,
    /// When the fleet was asked lately (see [`GATHERS_MAX`]).
    asked: Mutex<VecDeque<Instant>>,
}

impl Memo {
    pub fn get(&self, key: &str) -> Option<Views> {
        self.get_at(key, Instant::now())
    }

    fn get_at(&self, key: &str, now: Instant) -> Option<Views> {
        let held = self.held.lock().unwrap();
        held.get(key).filter(|(at, _)| now.saturating_duration_since(*at) < MEMO_FOR).map(|(_, views)| views.clone())
    }

    pub fn put(&self, key: String, views: &Views) {
        self.put_at(key, views, Instant::now())
    }

    /// May the fleet be asked once more now? Counts the asking when it may.
    pub fn admit(&self) -> bool {
        self.admit_at(Instant::now())
    }

    fn admit_at(&self, now: Instant) -> bool {
        let mut asked = self.asked.lock().unwrap();
        while asked.front().is_some_and(|at| now.saturating_duration_since(*at) >= GATHER_WINDOW) {
            asked.pop_front();
        }
        if asked.len() >= GATHERS_MAX {
            return false;
        }
        asked.push_back(now);
        true
    }

    fn put_at(&self, key: String, views: &Views, now: Instant) {
        let mut held = self.held.lock().unwrap();
        held.retain(|_, (at, _)| now.saturating_duration_since(*at) < MEMO_FOR);
        if held.len() >= MEMO_MAX {
            // more questions than are worth remembering: the oldest goes
            if let Some(oldest) = held.iter().min_by_key(|(_, (at, _))| *at).map(|(k, _)| k.clone()) {
                held.remove(&oldest);
            }
        }
        held.insert(key, (now, views.clone()));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn views(list: Vec<(&str, NodeView)>) -> Views {
        list.into_iter().map(|(n, v)| (n.to_string(), v)).collect()
    }

    #[test]
    fn the_kinds_have_names_that_read_back_and_limits_of_their_own() {
        for kind in Kind::ALL {
            assert_eq!(Kind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(Kind::parse("everything"), None);
        assert!(Kind::DnsAnalytics.of_a_zone() && Kind::OriginHealth.of_a_zone() && !Kind::Mail.of_a_zone());
        assert_eq!((Kind::Mail.reply_max(), Kind::AnalyticsEngineSql.reply_max()), (REPLY_MAX, REPLY_MAX_ROWS));
        assert!(Kind::AnalyticsEngineSql.timeout() > Kind::Launch.timeout());
    }

    #[test]
    fn fleet_and_node_are_read_out_of_the_query() {
        let q = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<HashMap<_, _>>();
        let mut asked = q(&[("fleet", "1"), ("node", " SGP "), ("limit", "3")]);
        assert_eq!(wants_fleet(&mut asked), Ok(true));
        assert_eq!(wants_node(&mut asked).as_deref(), Some("sgp"));
        assert_eq!(asked.len(), 1, "what is left is the question itself");
        assert_eq!(wants_fleet(&mut q(&[])), Ok(false));
        assert_eq!(wants_fleet(&mut q(&[("fleet", "0")])), Ok(false));
        assert!(wants_fleet(&mut q(&[("fleet", "yes")])).is_err());
        assert_eq!(wants_node(&mut q(&[("node", "  ")])), None);
    }

    #[test]
    fn dns_counts_add_up_and_a_silent_node_is_named_not_counted() {
        let v = views(vec![
            ("au", Ok(json!({ "total": 5, "by_type": { "A": 3, "AAAA": 2 }, "by_rcode": { "NOERROR": 5 }, "since": "2026-01-01T00:00:00Z" }))),
            ("sgp", Ok(json!({ "total": 7, "by_type": { "A": 6, "MX": 1 }, "by_rcode": { "NOERROR": 4, "NXDOMAIN": 3 } }))),
            ("eu", Err(NodeMiss::Timeout)),
        ]);
        let r = dns_analytics(&v, "au");
        assert_eq!(r["total"], 12);
        assert_eq!(r["by_type"], json!({ "A": 9, "AAAA": 2, "MX": 1 }));
        assert_eq!(r["by_rcode"], json!({ "NOERROR": 9, "NXDOMAIN": 3 }));
        assert_eq!(r["by_node"], json!([{ "node": "au", "total": 5, "since": "2026-01-01T00:00:00Z" }, { "node": "sgp", "total": 7, "since": null }]));
        assert_eq!((r["fleet"].clone(), r["node"].clone()), (json!(true), json!("au")));
        assert_eq!(
            r["nodes"],
            json!([{ "name": "au", "ok": true, "self": true }, { "name": "eu", "ok": false, "error": "timeout", "self": false }, { "name": "sgp", "ok": true, "self": false }])
        );
        // nobody answered: nothing counted, everybody named
        let none = dns_analytics(&views(vec![("eu", Err(NodeMiss::Offline))]), "au");
        assert_eq!((none["total"].clone(), none["by_node"].clone()), (json!(0), json!([])));
        assert_eq!(none["nodes"][0]["error"], "offline");
    }

    #[test]
    fn an_origin_is_healthy_when_no_node_that_checked_it_finds_it_down() {
        let check = |healthy: bool, fails: u32| json!({ "name": "www.example.com", "address": "192.0.2.1", "healthy": healthy, "failures": fails, "checked_at": "t", "detail": "200" });
        let other = json!({ "name": "api.example.com", "address": "192.0.2.2", "healthy": true, "failures": 0, "checked_at": "t", "detail": "200" });
        let v = views(vec![("sgp", Ok(json!([check(false, 4)]))), ("au", Ok(json!([check(true, 0), other]))), ("eu", Err(NodeMiss::Unreachable))]);
        let r = origin_health(&v, "au");
        let origins = r["origins"].as_array().unwrap();
        assert_eq!(origins.len(), 2);
        assert_eq!((origins[0]["name"].clone(), origins[0]["healthy"].clone(), origins[0]["down_on"].clone()), (json!("api.example.com"), json!(true), json!([])));
        assert_eq!((origins[1]["healthy"].clone(), origins[1]["down_on"].clone()), (json!(false), json!(["sgp"])));
        assert_eq!(origins[1]["checks"].as_array().unwrap().iter().map(|c| c["node"].clone()).collect::<Vec<_>>(), vec![json!("au"), json!("sgp")]);
        assert_eq!(origins[1]["checks"][1]["failures"], 4);
        assert_eq!(r["nodes"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn the_fleets_mail_is_merged_newest_first_and_cut_to_the_limit() {
        let entry = |at: &str, to: &str| json!({ "at": at, "from": "a@example.org", "to": to, "result": "forwarded", "detail": "" });
        let v = views(vec![
            ("au", Ok(json!({ "listening": "0.0.0.0:25", "hosts": ["mx.example.com"], "relay": null, "outbound": { "way": "senders" }, "activity": [entry("2026-01-01T00:00:03Z", "x@example.com"), entry("2026-01-01T00:00:01Z", "y@example.com")] }))),
            ("us5", Ok(json!({ "listening": null, "hosts": [], "relay": null, "outbound": { "way": "direct" }, "activity": [entry("2026-01-01T00:00:02Z", "z@example.com")] }))),
            ("jp", Err(NodeMiss::NotHere)),
        ]);
        let r = mail(&v, "au", 2);
        let got: Vec<(Value, Value)> = r["activity"].as_array().unwrap().iter().map(|e| (e["node"].clone(), e["to"].clone())).collect();
        assert_eq!(got, vec![(json!("au"), json!("x@example.com")), (json!("us5"), json!("z@example.com"))]);
        assert_eq!(r["more"], true);
        assert_eq!(r["by_node"].as_array().unwrap().iter().map(|n| (n["node"].clone(), n["outbound"]["way"].clone())).collect::<Vec<_>>(), vec![(json!("au"), json!("senders")), (json!("us5"), json!("direct"))]);
        assert_eq!(mail(&v, "au", 50)["more"], false);

        // one node's own list: of a domain alone, the newest first as it keeps them
        let all = vec![entry("3", "x@example.com, other@example.net"), entry("2", "y@EXAMPLE.net"), entry("1", "<z@example.com>")];
        assert_eq!(mail_activity(all.clone(), Some("example.net"), 10).len(), 2);
        assert_eq!(mail_activity(all.clone(), Some("example.org"), 10).len(), 3, "the sender's domain counts too");
        assert_eq!(mail_activity(all.clone(), Some("ample.com"), 10).len(), 0, "the whole domain, not its end");
        assert_eq!(mail_activity(all, None, 2).len(), 2);
    }

    #[test]
    fn the_limits_of_a_look_at_the_mail_are_checked() {
        let q = |k: &str, v: &str| HashMap::from([(k.to_string(), v.to_string())]);
        assert_eq!(mail_limit(&HashMap::new()), Ok(MAIL_DEFAULT));
        assert_eq!(mail_limit(&q("limit", "200")), Ok(200));
        assert!(mail_limit(&q("limit", "0")).is_err() && mail_limit(&q("limit", "201")).is_err() && mail_limit(&q("limit", "many")).is_err());
        assert_eq!(mail_domain(&q("domain", " Example.COM. ")), Ok(Some("example.com".into())));
        assert_eq!(mail_domain(&HashMap::new()), Ok(None));
        assert!(mail_domain(&q("domain", "exa mple.com")).is_err() && mail_domain(&q("domain", "a..b")).is_err());
    }

    #[test]
    fn every_nodes_view_carries_its_name() {
        let v = views(vec![("sgp", Ok(json!({ "table_entries": 9 }))), ("au", Ok(json!([1, 2]))), ("eu", Err(NodeMiss::Refused))]);
        assert_eq!(by_node(&v), vec![json!({ "node": "au", "view": [1, 2] }), json!({ "node": "sgp", "table_entries": 9 })]);
    }

    #[test]
    fn what_was_gathered_answers_the_same_question_for_a_few_seconds_only() {
        let memo = Memo::default();
        let params = |zone: &str| vec![("zone".to_string(), zone.to_string())];
        let key = memo_key(Kind::DnsAnalytics, &params("z1"), None);
        assert_ne!(key, memo_key(Kind::DnsAnalytics, &params("z2"), None), "another zone is another question");
        assert_ne!(key, memo_key(Kind::OriginHealth, &params("z1"), None), "and so is another view");
        assert_ne!(key, memo_key(Kind::DnsAnalytics, &params("z1"), Some("sgp")), "and one node alone");
        let two = vec![("b".to_string(), "2".to_string()), ("a".to_string(), "1".to_string())];
        let swapped: Vec<(String, String)> = two.iter().rev().cloned().collect();
        assert_eq!(memo_key(Kind::Mail, &two, None), memo_key(Kind::Mail, &swapped, None), "in whatever order it is asked");

        let now = Instant::now();
        let v = views(vec![("au", Ok(json!({ "total": 1 }))), ("eu", Err(NodeMiss::Timeout))]);
        assert!(memo.get_at(&key, now).is_none());
        memo.put_at(key.clone(), &v, now);
        let again = memo.get_at(&key, now + Duration::from_secs(4)).expect("still fresh");
        assert_eq!((again.len(), again[1].1.clone()), (2, Err(NodeMiss::Timeout)), "a node that did not answer is not asked again at once either");
        assert!(memo.get_at(&key, now + MEMO_FOR).is_none(), "and then the fleet is asked again");
        // never more than a handful of questions
        for i in 0..(MEMO_MAX + 10) {
            memo.put_at(format!("k{i}"), &v, now + Duration::from_millis(i as u64));
        }
        assert!(memo.held.lock().unwrap().len() <= MEMO_MAX);
        assert!(memo.get_at(&format!("k{}", MEMO_MAX + 9), now + Duration::from_secs(1)).is_some());
    }

    #[test]
    fn the_fleet_is_asked_only_so_often_whoever_looks() {
        let memo = Memo::default();
        let now = Instant::now();
        for i in 0..GATHERS_MAX {
            assert!(memo.admit_at(now + Duration::from_millis(i as u64)), "look {i}");
        }
        assert!(!memo.admit_at(now + Duration::from_secs(1)), "one too many within the window");
        assert!(!memo.admit_at(now + Duration::from_secs(9)));
        // the window moves on: the earliest looks no longer count
        assert!(memo.admit_at(now + GATHER_WINDOW));
        assert!(memo.admit_at(now + GATHER_WINDOW + Duration::from_secs(30)));
    }
}
