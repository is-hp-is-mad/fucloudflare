//! What the cache does for a zone, and why not more: read out of the request
//! log (crate::edge::reqlog) when somebody asks, nothing is counted besides.
//!
//! One node's [`view`] says how many of the requests it still remembers were
//! answered from its cache, why the others were not ([`Why`]'s codes), and
//! which paths cost the most trips to the origin. The API adds the nodes'
//! views up ([`merge`]) when the whole fleet's is asked for.
//!
//! [`Why`]: super::cache::Why

use super::reqlog::{Entry, RequestLog};
use super::stats::served_from_cache;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// Paths one node answers with, and paths shown for the fleet.
const PATHS_PER_NODE: usize = 150;
pub const PATHS_SHOWN: usize = 50;

/// The reason counted for a request the log has none for: the cache took part
/// and had no copy to give (`miss`). `None` for what the edge answered by
/// itself (a block, a redirect rule, an error page), which no cache could help.
fn reason(e: &Entry) -> Option<&'static str> {
    match (e.cache_reason, e.cache.as_str()) {
        ("", "" | "NONE") => None,
        ("", _) => Some("miss"),
        (why, _) => Some(why),
    }
}

#[derive(Default)]
struct Path {
    count: u64,
    bytes: u64,
    ms: u64,
    status: u64,
    method: String,
}

/// This node's part: the zone's requests its log still holds.
pub fn view(log: &RequestLog, zone_id: &str) -> Value {
    let (mut labels, mut reasons): (BTreeMap<String, u64>, BTreeMap<&str, u64>) = Default::default();
    let mut paths: BTreeMap<(String, String, &str), Path> = BTreeMap::new();
    let (mut asked, mut hits, mut since) = (0u64, 0u64, None);
    log.each(|e| {
        if e.zone_id != zone_id {
            return;
        }
        since = Some(since.map_or(e.time_ms, |s: i64| s.min(e.time_ms)));
        let from_cache = served_from_cache(&e.cache);
        let Some(why) = reason(e) else { return };
        asked += 1;
        *labels.entry(e.cache.clone()).or_default() += 1;
        if from_cache {
            hits += 1;
            return;
        }
        *reasons.entry(why).or_default() += 1;
        let p = paths.entry((e.host.clone(), e.path.clone(), why)).or_default();
        p.count += 1;
        p.bytes += e.bytes.unwrap_or(0);
        p.ms += e.duration_ms;
        p.status = u64::from(e.status);
        p.method.clone_from(&e.method);
    });
    let mut paths: Vec<Value> = paths
        .into_iter()
        .map(|((host, path, why), p)| json!({ "host": host, "path": path, "reason": why, "count": p.count, "bytes": p.bytes, "total_ms": p.ms, "status": p.status, "method": p.method }))
        .collect();
    sort(&mut paths);
    paths.truncate(PATHS_PER_NODE);
    json!({ "since": since, "requests": asked, "hits": hits, "by_label": labels, "by_reason": reasons, "paths": paths })
}

/// The ones asked for most come first (by name among equals, so that an answer does not depend on chance).
fn sort(paths: &mut [Value]) {
    paths.sort_by(|a, b| {
        let name = |v: &Value| format!("{}{} {}", v["host"].as_str().unwrap_or(""), v["path"].as_str().unwrap_or(""), v["reason"].as_str().unwrap_or(""));
        b["count"].as_u64().cmp(&a["count"].as_u64()).then_with(|| name(a).cmp(&name(b)))
    });
}

/// Several nodes' views as one: counts added up, `since` the earliest.
pub fn merge<'a>(views: impl Iterator<Item = &'a Value>) -> Value {
    let add = |sums: &mut BTreeMap<String, u64>, v: &Value| {
        for (k, n) in v.as_object().into_iter().flatten() {
            *sums.entry(k.clone()).or_default() += n.as_u64().unwrap_or(0);
        }
    };
    let (mut labels, mut reasons): (BTreeMap<String, u64>, BTreeMap<String, u64>) = Default::default();
    let (mut asked, mut hits, mut since) = (0u64, 0u64, None);
    let mut paths: BTreeMap<(String, String, String), Value> = BTreeMap::new();
    for v in views {
        asked += v["requests"].as_u64().unwrap_or(0);
        hits += v["hits"].as_u64().unwrap_or(0);
        since = [since, v["since"].as_i64()].into_iter().flatten().min();
        add(&mut labels, &v["by_label"]);
        add(&mut reasons, &v["by_reason"]);
        for p in v["paths"].as_array().into_iter().flatten() {
            let text = |k: &str| p[k].as_str().unwrap_or_default().to_string();
            match paths.entry((text("host"), text("path"), text("reason"))) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(p.clone());
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let all = slot.get_mut();
                    for k in ["count", "bytes", "total_ms"] {
                        all[k] = json!(all[k].as_u64().unwrap_or(0).saturating_add(p[k].as_u64().unwrap_or(0)));
                    }
                }
            }
        }
    }
    let mut paths: Vec<Value> = paths.into_values().collect();
    sort(&mut paths);
    let more = paths.len() > PATHS_SHOWN;
    paths.truncate(PATHS_SHOWN);
    for p in &mut paths {
        let (ms, n) = (p["total_ms"].as_u64().unwrap_or(0), p["count"].as_u64().unwrap_or(0).max(1));
        if let Some(o) = p.as_object_mut() {
            o.remove("total_ms");
            o.insert("avg_ms".into(), json!(ms / n));
        }
    }
    let since = since.and_then(chrono::DateTime::from_timestamp_millis).map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    let ratio = (asked > 0).then(|| (hits as f64 / asked as f64 * 1000.0).round() / 1000.0);
    json!({ "since": since, "requests": asked, "hits": hits, "hit_ratio": ratio, "by_label": labels, "by_reason": reasons, "paths": paths, "more": more })
}

#[cfg(test)]
mod tests {
    use super::super::reqlog::sample;
    use super::*;

    fn entry(path: &str, cache: &str, why: &'static str) -> Entry {
        Entry { cache: cache.into(), cache_reason: why, ..sample("z", 200, path) }
    }

    #[test]
    fn requests_are_counted_by_what_the_cache_did_and_the_nodes_added_up() {
        let (a, b) = (RequestLog::default(), RequestLog::default());
        for e in [entry("/a.css", "MISS", ""), entry("/a.css", "HIT", ""), entry("/", "DYNAMIC", "not_static"), entry("/", "DYNAMIC", "not_static"), entry("/blocked", "NONE", ""), entry("/w", "NONE", "worker")] {
            a.push(e);
        }
        a.push(sample("other", 200, "/not-mine"));
        b.push(entry("/", "DYNAMIC", "not_static"));
        b.push(Entry { time_ms: 1_700_000_000_000, ..entry("/a.css", "UPDATING", "") });
        let (va, vb) = (view(&a, "z"), view(&b, "z"));
        assert_eq!((va["requests"].clone(), va["hits"].clone()), (json!(5), json!(1)), "what the edge answered by itself is left out");
        let all = merge([&va, &vb].into_iter());
        assert_eq!((all["requests"].clone(), all["hits"].clone(), all["hit_ratio"].clone()), (json!(7), json!(2), json!(0.286)));
        assert_eq!(all["by_reason"], json!({ "miss": 1, "not_static": 3, "worker": 1 }));
        assert_eq!(all["by_label"]["HIT"], 1);
        let first = &all["paths"][0];
        assert_eq!((first["path"].clone(), first["count"].clone(), first["avg_ms"].clone(), first["bytes"].clone()), (json!("/"), json!(3), json!(3), json!(126)));
        assert_eq!(all["paths"].as_array().unwrap().len(), 3);
        assert_eq!(all["since"], "2023-11-14T22:13:20Z");
        assert_eq!(merge(std::iter::empty())["hit_ratio"], Value::Null);
    }

    #[test]
    fn a_node_answers_with_a_bounded_list() {
        let log = RequestLog::default();
        for i in 0..2000 {
            log.push(entry(&format!("/{}{i}", "p".repeat(500)), "DYNAMIC", "not_static"));
        }
        let v = view(&log, "z");
        assert_eq!(v["requests"], 2000);
        assert_eq!(v["paths"].as_array().unwrap().len(), PATHS_PER_NODE);
        assert!(v.to_string().len() < crate::fleetview::REPLY_MAX, "a node's answer fits what is read of it");
        let all = merge([&v].into_iter());
        assert_eq!((all["paths"].as_array().unwrap().len(), all["more"].clone()), (PATHS_SHOWN, json!(true)));
    }
}
