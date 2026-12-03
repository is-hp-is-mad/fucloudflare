//! A node adding itself to the fleet (`--auto-register`), and filling in
//! what its own record lacks.
//!
//! - A node that no record matches (by `--node-name`, by `--edge-ip`, or by
//!   the public addresses it detected) adds one, but only when the fleet has
//!   other nodes already: the first node is always added by hand. The new
//!   record is marked `awaiting_probe`, so DNS hands it out only once the
//!   health probes of a node have seen it up (see crate::geo::Health).
//! - A node that has a record only fills what is empty there: `colo` when it
//!   is null (and the name does not already spell an airport code), and, on
//!   a record the node added itself, an empty `ipv4` or `ipv6`. Nothing an
//!   administrator set is ever overwritten; the panel offers the rest
//!   (`POST /fleet/{node}/detect/apply`).
//!
//! A peer writes its configuration itself. An accelerate node keeps none: it
//! writes through one of its peers with the fleet token, as an administrator
//! would through the API (`POST /nodes`, `PATCH /nodes/{id}`).

use super::{airports, Config, Detection};
use crate::items::{colo_and_dc, EdgeNode};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use std::net::IpAddr;

/// The `dc` a node gets at `colo`: the trailing digits of its name when it
/// has some, else the lowest number no other node at that colo uses (so a
/// second node at IAD gets 2). `own_id` is the node's own record, if any,
/// which does not count as another node.
pub fn dc_for(nodes: &[EdgeNode], name: Option<&str>, colo: &str, own_id: Option<&str>) -> u32 {
    if let Some(name) = name {
        let digits = &name[name.trim_end_matches(|c: char| c.is_ascii_digit()).len()..];
        if let Some(n) = digits.parse::<u32>().ok().filter(|n| (1..=999).contains(n)) {
            return n;
        }
    }
    let used = used_dcs(nodes, colo, own_id);
    (1..=999).find(|d| !used.contains(d)).unwrap_or(1)
}

/// The `dc` numbers the other nodes at `colo` have, configured or implied
/// by their names.
fn used_dcs(nodes: &[EdgeNode], colo: &str, own_id: Option<&str>) -> HashSet<u32> {
    nodes
        .iter()
        .filter(|n| Some(n.id.as_str()) != own_id)
        .map(|n| colo_and_dc(&n.name, n.colo.as_deref(), n.dc))
        .filter(|(c, _)| c.eq_ignore_ascii_case(colo))
        .map(|(_, dc)| dc)
        .collect()
}

/// The record that stands for this node: the one named `--node-name`, else
/// one with an address given by `--edge-ip`, else one with an address the
/// node detected.
pub fn find_own<'a>(nodes: &'a [EdgeNode], name: Option<&str>, edge_ips: &[IpAddr], detected: &[IpAddr]) -> Option<&'a EdgeNode> {
    let owns = |n: &EdgeNode, ips: &[IpAddr]| {
        n.ipv4.is_some_and(|a| ips.contains(&IpAddr::V4(a))) || n.ipv6.is_some_and(|a| ips.contains(&IpAddr::V6(a)))
    };
    let name = name.map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty());
    name.and_then(|name| nodes.iter().find(|n| n.name == name))
        .or_else(|| nodes.iter().find(|n| owns(n, edge_ips)))
        .or_else(|| nodes.iter().find(|n| owns(n, detected)))
}

/// What to do about this node's record.
#[derive(Debug, Clone, PartialEq)]
pub enum Plan {
    /// Add a record (the body of `POST /nodes`).
    Create { name: String, body: Value },
    /// Fill empty fields of the node's record (the body of `PATCH /nodes/{id}`).
    Fill { id: String, name: String, body: Value },
    /// Nothing; why, for the log.
    Nothing(String),
}

/// Decide, from the fleet's records and the node's detection, whether the
/// node adds a record, fills in its own, or leaves things be.
pub fn plan(nodes: &[EdgeNode], cfg: &Config, det: &Detection) -> Plan {
    let detected = det.ips();
    if let Some(own) = find_own(nodes, cfg.node_name.as_deref(), &cfg.edge_ips, &detected) {
        return fill(own, det);
    }
    if nodes.is_empty() {
        return Plan::Nothing("the fleet has no node yet: the first node is added by hand".into());
    }
    if det.ipv4.is_none() && det.ipv6.is_none() {
        return Plan::Nothing("no public address found: this node cannot add itself".into());
    }
    let colo = det.colo.as_deref().filter(|c| airports::by_code(c).is_some());
    let given = cfg.node_name.as_deref().map(|n| n.trim().to_ascii_lowercase()).filter(|n| !n.is_empty());
    let (name, dc) = match (&given, colo) {
        (Some(name), _) => {
            let place = colo.map(str::to_string).unwrap_or_else(|| colo_and_dc(name, None, None).0);
            (name.clone(), dc_for(nodes, Some(name), &place, None))
        }
        (None, Some(colo)) => {
            // `<colo><dc>`, made unique
            let used = used_dcs(nodes, colo, None);
            let taken = |dc: u32| used.contains(&dc) || nodes.iter().any(|n| n.name == format!("{}{dc}", colo.to_ascii_lowercase()));
            let Some(dc) = (1..=999).find(|dc| !taken(*dc)) else {
                return Plan::Nothing(format!("every name {}1 to {}999 is taken", colo.to_ascii_lowercase(), colo.to_ascii_lowercase()));
            };
            (format!("{}{dc}", colo.to_ascii_lowercase()), dc)
        }
        (None, None) => return Plan::Nothing("neither --node-name nor a location: this node cannot name itself".into()),
    };
    let mut body = json!({
        "name": name,
        "dc": dc,
        "enabled": true,
        "auto_registered": true,
        "awaiting_probe": true,
    });
    if let Some(a) = det.ipv4 {
        body["ipv4"] = json!(a);
    }
    if let Some(a) = det.ipv6 {
        body["ipv6"] = json!(a);
    }
    if let Some(colo) = colo {
        body["colo"] = json!(colo);
    }
    if let Some(c) = det.continent.as_deref().filter(|c| crate::geo::CONTINENTS.contains(c)) {
        body["continents"] = json!([c]);
    }
    if cfg.role.is_accelerate() {
        body["role"] = json!("accelerate");
    }
    Plan::Create { name, body }
}

/// What may be filled in on a node's own record.
fn fill(own: &EdgeNode, det: &Detection) -> Plan {
    let mut body = Map::new();
    // a colo implied by the name (`nrt2`) is the administrator's choice as much as one written down
    let by_name = own.name.trim_end_matches(|c: char| c.is_ascii_digit());
    let named_after_airport = by_name.len() == 3 && airports::by_code(by_name).is_some();
    if own.colo.is_none() && !named_after_airport && det.colo_trusted() {
        if let Some(colo) = det.colo.as_deref().filter(|c| airports::by_code(c).is_some()) {
            body.insert("colo".into(), json!(colo));
        }
    }
    // the addresses only of a record the node made itself: an administrator may leave a family out on purpose
    if own.auto_registered {
        if let (None, Some(a)) = (own.ipv4, det.ipv4) {
            body.insert("ipv4".into(), json!(a));
        }
        if let (None, Some(a)) = (own.ipv6, det.ipv6) {
            body.insert("ipv6".into(), json!(a));
        }
    }
    if body.is_empty() {
        return Plan::Nothing(format!("{} is in the fleet and has nothing empty to fill", own.name));
    }
    Plan::Fill { id: own.id.clone(), name: own.name.clone(), body: Value::Object(body) }
}

/// Where the node writes: its own configuration, or (an accelerate node,
/// which keeps none) the configuration of one of its peers.
async fn write(store: &crate::store::Store, sync: &crate::sync::PeerSync, method: hyper::Method, path: &str, id: Option<&str>, body: Value) -> Result<(), String> {
    if sync.role.is_accelerate() || store.is_read_only() {
        return sync.call_peers(method, path, body).await.map(drop);
    }
    store.save_node_async(id, body).await.map_err(|e| format!("{e:?}"))?;
    sync.wake_push();
    Ok(())
}

/// Add this node to the fleet, or fill in its own record, as [`plan`] says.
/// Returns what was done, if anything.
pub async fn run_once(cfg: &Config, store: &crate::store::Store, sync: &crate::sync::PeerSync, det: &Detection) -> Option<String> {
    match plan(&store.list_nodes(), cfg, det) {
        Plan::Nothing(why) => {
            tracing::debug!("auto-register: {why}");
            None
        }
        Plan::Create { name, body } => match write(store, sync, hyper::Method::POST, "/nodes", None, body.clone()).await {
            Ok(()) => {
                let said = format!("added this node to the fleet as {name}: {body}; DNS hands it out once the health probes have seen it up");
                tracing::warn!("auto-register: {said}");
                if cfg.node_name.is_none() && cfg.edge_ips.is_empty() {
                    tracing::warn!("auto-register: start this node with --node-name {name} so that every part of it goes by that name at once");
                }
                Some(said)
            }
            Err(e) => {
                tracing::warn!("auto-register: cannot add {name} to the fleet (trying again later): {e}");
                None
            }
        },
        Plan::Fill { id, name, body } => match write(store, sync, hyper::Method::PATCH, &format!("/nodes/{id}"), Some(&id), body.clone()).await {
            Ok(()) => {
                let said = format!("filled in the empty fields of {name}: {body}");
                tracing::info!("auto-register: {said}");
                Some(said)
            }
            Err(e) => {
                tracing::warn!("auto-register: cannot fill in {name} (trying again later): {e}");
                None
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::NodeRole;

    fn node(name: &str, colo: Option<&str>, dc: Option<u32>, ipv4: &str) -> EdgeNode {
        let mut n: EdgeNode = serde_json::from_value(json!({ "name": name, "ipv4": ipv4 })).unwrap();
        (n.id, n.colo, n.dc) = (format!("id-{name}"), colo.map(String::from), dc);
        n
    }

    fn cfg(name: Option<&str>, edge_ips: &[&str], role: NodeRole) -> Config {
        Config {
            edge_ips: edge_ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            node_name: name.map(String::from),
            role,
            auto_register: true,
            metadata: super::super::cloud::METADATA_ADDR,
        }
    }

    fn det(ipv4: Option<&str>, colo: Option<&str>, confidence: &str) -> Detection {
        Detection {
            ipv4: ipv4.map(|a| a.parse().unwrap()),
            ipv4_source: ipv4.map(|_| "metadata:aws".into()),
            colo: colo.map(String::from),
            colo_source: colo.map(|_| "metadata".into()),
            confidence: colo.map(|_| confidence.to_string()),
            country: Some("US".into()),
            continent: Some("NA".into()),
            ..Default::default()
        }
    }

    #[test]
    fn numbers_the_nodes_of_one_place() {
        let nodes = vec![node("us", Some("IAD"), None, "198.51.100.1"), node("eu", Some("FRA"), None, "198.51.100.2"), node("iad3", None, None, "198.51.100.3")];
        // the trailing digits of the name win
        assert_eq!(dc_for(&nodes, Some("us7"), "IAD", None), 7);
        // else the lowest number nobody at that place has: 1 (us) and 3 (iad3) are taken
        assert_eq!(dc_for(&nodes, Some("edge"), "IAD", None), 2);
        assert_eq!(dc_for(&nodes, None, "iad", None), 2, "codes compare in any case");
        assert_eq!(dc_for(&nodes, None, "NRT", None), 1);
        // a node's own record does not count against it
        assert_eq!(dc_for(&nodes, None, "IAD", Some("id-us")), 1);
        // a configured dc counts as taken
        let nodes = vec![node("a", Some("SIN"), Some(1), "198.51.100.4"), node("b", Some("SIN"), Some(2), "198.51.100.5")];
        assert_eq!(dc_for(&nodes, None, "SIN", None), 3);
        assert_eq!(dc_for(&nodes, Some("x0"), "SIN", None), 3, "0 is not a dc");
    }

    #[test]
    fn adds_itself_only_when_missing_and_never_alone() {
        let nodes = vec![node("us", Some("IAD"), None, "198.51.100.1")];
        let d = det(Some("203.0.113.7"), Some("IAD"), "high");
        // nobody else in the fleet: no
        assert!(matches!(plan(&[], &cfg(None, &[], NodeRole::Peer), &d), Plan::Nothing(why) if why.contains("by hand")));
        // a new node at IAD: iad2 (us is dc 1 there), marked to wait for the probes
        let Plan::Create { name, body } = plan(&nodes, &cfg(None, &[], NodeRole::Peer), &d) else { panic!() };
        assert_eq!(name, "iad2");
        assert_eq!(
            body,
            json!({ "name": "iad2", "dc": 2, "enabled": true, "auto_registered": true, "awaiting_probe": true, "ipv4": "203.0.113.7", "colo": "IAD", "continents": ["NA"] })
        );
        // the record is valid as the store checks it
        let mut created: EdgeNode = serde_json::from_value(body).unwrap();
        created.validate(&nodes).unwrap();
        // named on the command line
        let Plan::Create { name, body } = plan(&nodes, &cfg(Some("US-East"), &[], NodeRole::Peer), &d) else { panic!() };
        assert_eq!((name.as_str(), &body["dc"]), ("us-east", &json!(2)));
        // matched by name, by --edge-ip, by the detected address: no new record
        for (c, why) in [
            (cfg(Some("us"), &[], NodeRole::Peer), "by name"),
            (cfg(None, &["198.51.100.1"], NodeRole::Peer), "by --edge-ip"),
        ] {
            assert!(matches!(plan(&nodes, &c, &d), Plan::Nothing(_)), "{why}");
        }
        let mine = det(Some("198.51.100.1"), Some("IAD"), "high");
        assert!(matches!(plan(&nodes, &cfg(None, &[], NodeRole::Peer), &mine), Plan::Nothing(_)), "by the detected address");
        // without any public address, or without a name or place
        assert!(matches!(plan(&nodes, &cfg(None, &[], NodeRole::Peer), &det(None, Some("IAD"), "high")), Plan::Nothing(why) if why.contains("public address")));
        assert!(matches!(plan(&nodes, &cfg(None, &[], NodeRole::Peer), &det(Some("203.0.113.7"), None, "high")), Plan::Nothing(why) if why.contains("name itself")));
        // a colo that is not an airport of the table is not believed
        assert!(matches!(plan(&nodes, &cfg(None, &[], NodeRole::Peer), &det(Some("203.0.113.7"), Some("ZZZ"), "high")), Plan::Nothing(_)));
        // the name is unique even where the numbers are odd
        let crowded = vec![node("iad1", Some("FRA"), Some(9), "198.51.100.8"), node("us", Some("IAD"), None, "198.51.100.1")];
        let Plan::Create { name, .. } = plan(&crowded, &cfg(None, &[], NodeRole::Peer), &d) else { panic!() };
        assert_eq!(name, "iad2", "dc 1 is us's, the name iad1 is another node's");
        // an accelerate node says so
        let Plan::Create { body, .. } = plan(&nodes, &cfg(None, &[], NodeRole::Accelerate), &d) else { panic!() };
        assert_eq!(body["role"], "accelerate");
    }

    #[test]
    fn never_overwrites_what_an_administrator_set() {
        let d = Detection { ipv6: Some("2001:db8::7".parse().unwrap()), ..det(Some("203.0.113.7"), Some("IAD"), "high") };
        // colo set: nothing
        let set = vec![node("us2", Some("CMH"), None, "198.51.100.1")];
        assert!(matches!(plan(&set, &cfg(Some("us2"), &[], NodeRole::Peer), &d), Plan::Nothing(_)));
        // colo empty: filled; the empty IPv6 of a record made by hand is left alone
        let empty = vec![node("us2", None, None, "198.51.100.1")];
        assert_eq!(
            plan(&empty, &cfg(Some("us2"), &[], NodeRole::Peer), &d),
            Plan::Fill { id: "id-us2".into(), name: "us2".into(), body: json!({ "colo": "IAD" }) }
        );
        // but not from a guess
        assert!(matches!(plan(&empty, &cfg(Some("us2"), &[], NodeRole::Peer), &det(Some("203.0.113.7"), Some("IAD"), "low")), Plan::Nothing(_)));
        // a name that spells an airport is a colo already
        let named = vec![node("nrt2", None, None, "198.51.100.1")];
        assert!(matches!(plan(&named, &cfg(Some("nrt2"), &[], NodeRole::Peer), &d), Plan::Nothing(_)));
        // a record the node made itself: its empty address families are filled, the others kept
        let mut own = node("iad2", Some("IAD"), Some(2), "198.51.100.1");
        own.auto_registered = true;
        assert_eq!(
            plan(&[own.clone()], &cfg(None, &["198.51.100.1"], NodeRole::Peer), &d),
            Plan::Fill { id: "id-iad2".into(), name: "iad2".into(), body: json!({ "ipv6": "2001:db8::7" }) }
        );
        own.ipv6 = Some("2001:db8::1".parse().unwrap());
        assert!(matches!(plan(&[own], &cfg(None, &["198.51.100.1"], NodeRole::Peer), &d), Plan::Nothing(_)));
    }

    #[test]
    fn finds_its_own_record() {
        let nodes = vec![node("us", None, None, "198.51.100.1"), node("eu", None, None, "198.51.100.2")];
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        assert_eq!(find_own(&nodes, Some(" EU "), &[], &[]).map(|n| n.name.as_str()), Some("eu"));
        assert_eq!(find_own(&nodes, Some("nope"), &[ip("198.51.100.1")], &[]).map(|n| n.name.as_str()), Some("us"));
        assert_eq!(find_own(&nodes, None, &[], &[ip("198.51.100.2")]).map(|n| n.name.as_str()), Some("eu"));
        assert!(find_own(&nodes, None, &[ip("198.51.100.9")], &[ip("198.51.100.10")]).is_none());
    }
}
