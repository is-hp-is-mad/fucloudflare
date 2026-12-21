//! What every node says about itself (the traffic it served, its security
//! events, where it stands), kept by every peer. A report reaches the peers
//! it was sent to, and they pass it on (the `reports` sync domain), so the
//! panel shows the whole fleet on whichever node answers it, and a peer that
//! was away takes on its return what the others kept meanwhile. A report
//! counts once, whichever ways it comes (see [`Fleet::mark_report`]).

use crate::edge::stats::{now_secs, Series, Stats};
use crate::edge::waf::{Event, Waf};
use crate::fleet::Fleet;
use crate::limits::Usage;
use crate::sync::{DomainDelta, HlcClock, SyncProvider};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::path::Path;
use std::time::Duration;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// For how long reports are kept for the peers, and how much of them at most.
const KEPT_SECS: u64 = 6 * 3600;
const KEPT_BYTES: usize = 16 << 20;
/// How much of them one answer to a peer carries.
const BATCH_BYTES: usize = 2 << 20;
/// A report older than this says nothing about whether its node is there now.
const LIVE_SECS: u64 = 60;
/// For how long a report just kept is not passed on to a peer that says
/// what it holds: its node sends it to every peer itself, and it is passed
/// on only to the one it did not reach.
const FRESH_SECS: u64 = 30;

/// At most this many reports of accelerate nodes wait to be passed on
/// (see [`Reports::relays`]), and at most this many are taken from one push.
pub const RELAYS_MAX: usize = 32;

/// What a peer says it holds of the reports: of the latest run of each
/// node, the highest report and which of the 64 before it (see
/// crate::fleet::Fleet::mark_report).
pub type Held = HashMap<String, (String, u64, u64)>;

/// Does `held` say that `report` is taken there already?
fn holds(held: &Held, report: &Report) -> bool {
    let Some((boot, max, before)) = held.get(&report.node) else { return false };
    if *boot != report.boot || report.seq > *max {
        return false;
    }
    let back = max - report.seq;
    back == 0 || back > 64 || before & (1 << (back - 1)) != 0
}

/// One report of a node.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub node: String,
    pub role: String,
    /// The configuration version and the build the node ran then.
    pub version: String,
    pub build: String,
    /// One run of the node's process, and the number of the report in it.
    pub boot: String,
    pub seq: u64,
    /// When the node made it (unix seconds); 0 from a build that does not say.
    pub at: u64,
    pub stats: HashMap<String, Series>,
    pub events: Vec<Event>,
    pub usage: Option<Usage>,
    pub status: Value,
    /// What it measured of its visitors' round trips since its report before (see crate::rtt).
    pub rtt: HashMap<String, crate::rtt::Measure>,
    /// The clients it put over a rate limit since its report before.
    pub blocks: Vec<crate::edge::waf::Block>,
    /// Its hottest rate limit counts, for the others to weigh in (see
    /// crate::edge::fleetrate). A node of an earlier build leaves it out
    /// and ignores it (a report takes whatever fields it does not know);
    /// one it cannot read is left out without failing the report.
    #[serde(default, deserialize_with = "crate::edge::fleetrate::lenient")]
    pub rate: Vec<crate::edge::fleetrate::RateCount>,
    /// The scripts its visitors' pages reported since its report before
    /// (see crate::edge::pageshield), taken as leniently as `rate`; left out
    /// when there are none.
    #[serde(default, deserialize_with = "crate::edge::pageshield::lenient", skip_serializing_if = "Vec::is_empty")]
    pub scripts: Vec<crate::edge::pageshield::ScriptSeen>,
    /// The page views of the zones it counted since its report before (see
    /// crate::edge::webanalytics), taken and left out as `scripts` are.
    #[serde(default, deserialize_with = "crate::edge::webanalytics::lenient", skip_serializing_if = "Vec::is_empty")]
    pub web_analytics: Vec<crate::edge::webanalytics::DayReport>,
}

struct Kept {
    rev: u64,
    since: u64,
    size: usize,
    report: Report,
}

#[derive(Default)]
struct Log {
    /// Number of the last report kept (they are numbered as they come).
    rev: u64,
    bytes: usize,
    kept: VecDeque<Kept>,
}

pub struct Reports {
    stats: Arc<Stats>,
    waf: Arc<Waf>,
    fleet: Arc<Fleet>,
    rtt: Arc<crate::rtt::Rtt>,
    page_shield: Arc<crate::edge::pageshield::PageShield>,
    /// Where the page views the peers tell go (see [`Reports::with_web_analytics`]).
    web_analytics: Arc<crate::edge::webanalytics::WebAnalytics>,
    /// The name of this node: its own reports come back from the peers.
    me: Box<dyn Fn() -> String + Send + Sync>,
    /// One run of this process: a peer that knew another one starts over.
    epoch: String,
    /// Reports made before this are left alone: without marks from before
    /// (see [`Reports::load`]) they may already be in the saved analytics.
    floor: AtomicU64,
    log: Mutex<Log>,
    /// The reports accelerate nodes sent this node itself, to pass on to its
    /// peers with its next push (see [`Reports::relays`]).
    relays: Mutex<VecDeque<Report>>,
}

impl Reports {
    pub fn new(
        stats: Arc<Stats>,
        waf: Arc<Waf>,
        fleet: Arc<Fleet>,
        rtt: Arc<crate::rtt::Rtt>,
        page_shield: Arc<crate::edge::pageshield::PageShield>,
        me: impl Fn() -> String + Send + Sync + 'static,
    ) -> Reports {
        Reports {
            stats,
            waf,
            fleet,
            rtt,
            page_shield,
            web_analytics: Arc::default(),
            me: Box::new(me),
            epoch: uuid::Uuid::new_v4().simple().to_string(),
            floor: AtomicU64::new(now_secs()),
            log: Mutex::default(),
            relays: Mutex::default(),
        }
    }

    /// Add the page views the peers tell to `web_analytics` (by default they
    /// go to a table nobody reads).
    pub fn with_web_analytics(mut self, web_analytics: Arc<crate::edge::webanalytics::WebAnalytics>) -> Reports {
        self.web_analytics = web_analytics;
        self
    }

    /// Bring back the marks written by [`Reports::save`]: with them, what the
    /// peers kept while this node was away is taken on its return; without
    /// them (a first start), only what is reported from now on.
    pub fn load(&self, path: &Path) {
        let Ok(bytes) = std::fs::read(path) else { return };
        match serde_json::from_slice::<Value>(&bytes) {
            Ok(mut saved) => {
                self.fleet.restore_report_marks(saved["marks"].take());
                self.floor.store(0, Ordering::Relaxed);
            }
            Err(e) => tracing::warn!("ignoring the unreadable report marks in {}: {e}", path.display()),
        }
    }

    /// Write down which reports were taken (with the analytics they went into).
    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        let bytes = serde_json::to_vec(&json!({ "marks": self.fleet.report_marks() })).map_err(std::io::Error::other)?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, bytes).and_then(|_| std::fs::rename(&tmp, path))
    }

    /// A report of this node itself: kept for the peers (what it tells is
    /// counted here already).
    pub fn own(&self, report: Report) -> bool {
        if report.node.is_empty() {
            return false;
        }
        self.keep(report);
        true
    }

    /// A report of another node, from the node itself (`direct`: made just
    /// now, whatever its clock says) or by way of a peer: taken (once), and
    /// kept for the peers. False when it was taken before.
    pub fn take(&self, mut report: Report, direct: bool) -> bool {
        let now = now_secs();
        if direct || report.at == 0 {
            report.at = now;
        }
        if report.node.is_empty() || report.node == (self.me)() {
            return false;
        }
        // older than the peers keep reports for: whatever it told is told
        // already, and it is not passed on again
        if now.saturating_sub(report.at) > KEPT_SECS {
            return false;
        }
        let Some(latest) = self.fleet.mark_report(&report.node, &report.boot, report.seq, report.at) else { return false };
        if report.at < self.floor.load(Ordering::Relaxed) {
            return false;
        }
        self.stats.absorb(&report.node, &report.stats);
        self.waf.absorb(&report.node, report.events.clone());
        self.rtt.merge(&report.node, &report.rtt);
        self.waf.absorb_blocks(&report.blocks);
        self.waf.absorb_rate(&(self.me)(), &report.node, &report.rate);
        self.page_shield.absorb(&report.scripts);
        self.web_analytics.absorb(&report.web_analytics);
        let live = now.saturating_sub(report.at) < LIVE_SECS;
        if latest && live {
            self.fleet.heard(&report.node, &report.version, &report.build, &report.role, Duration::from_secs(now.saturating_sub(report.at)));
            if let Some(usage) = report.usage.clone() {
                self.fleet.set_usage(&report.node, usage);
            }
        }
        // a report says how the node is only when that changed (crate::sync): the one that
        // does may come after a later one that does not, and is taken all the same
        if live && !report.status.is_null() {
            self.fleet.set_status_made(&report.node, report.status.clone(), report.at);
        }
        // an accelerate node syncs with whichever node its peer name leads it to, which
        // the others may not pull: this node passes its reports on itself, once
        if direct && report.role == "accelerate" {
            let mut relays = self.relays.lock().unwrap();
            relays.push_back(report.clone());
            while relays.len() > RELAYS_MAX {
                relays.pop_front();
            }
        }
        self.keep(report);
        true
    }

    /// The reports of accelerate nodes taken from them directly since last
    /// asked, for this node's next push to its peers. Those passed on so are
    /// never passed on again (they are taken there as by way of a peer); a
    /// peer that misses them still has them from the pull.
    pub fn relays(&self) -> Vec<Report> {
        self.relays.lock().unwrap().drain(..).collect()
    }

    /// Put back what [`Reports::relays`] gave when no peer took it.
    pub fn unsent_relays(&self, reports: Vec<Report>) {
        let mut relays = self.relays.lock().unwrap();
        for report in reports.into_iter().rev() {
            relays.push_front(report);
        }
        while relays.len() > RELAYS_MAX {
            relays.pop_front();
        }
    }

    /// The reports kept after number `since_rev` for peer `to`, a batch at a
    /// time. A peer that says what it `held` is sent none of those, none of its
    /// own, and none kept less than [`FRESH_SECS`] ago (their nodes send them
    /// to it themselves): a report crosses the fleet about once, not once
    /// for every peer that kept it. One that says nothing is sent them all.
    pub fn export_for(&self, since_rev: u64, peer_epoch: Option<&str>, to: Option<&str>, held: Option<&Held>) -> Result<DomainDelta, String> {
        let known = peer_epoch == Some(self.epoch.as_str());
        let since = if known { since_rev } else { 0 };
        let now = now_secs();
        let log = self.log.lock().unwrap();
        let (mut reports, mut size, mut to_rev, mut waiting) = (Vec::new(), 0, since, false);
        for kept in log.kept.iter().filter(|k| k.rev > since) {
            // too old for the peer to take (see Reports::take)
            if now.saturating_sub(kept.report.at) > KEPT_SECS {
                to_rev = kept.rev;
                continue;
            }
            if let Some(held) = held {
                if to.is_some_and(|to| to == kept.report.node) || holds(held, &kept.report) {
                    to_rev = kept.rev;
                    continue;
                }
                // those after it came later still: all wait for the next pull
                if now.saturating_sub(kept.since) < FRESH_SECS {
                    waiting = true;
                    break;
                }
            }
            if size > 0 && size + kept.size > BATCH_BYTES {
                waiting = true;
                break;
            }
            reports.push(serde_json::to_value(&kept.report).map_err(|e| e.to_string())?);
            (size, to_rev) = (size + kept.size, kept.rev);
        }
        if !waiting {
            // nothing newer is kept: the peer stands where this node does
            to_rev = log.rev;
        }
        Ok(DomainDelta { domain: "reports".into(), epoch: self.epoch.clone(), from_rev: since, to_rev, full_resync: !known, payload: json!({ "reports": reports }) })
    }

    fn keep(&self, report: Report) {
        let now = now_secs();
        let size = serde_json::to_vec(&report).map(|b| b.len()).unwrap_or(0);
        let mut log = self.log.lock().unwrap();
        log.rev += 1;
        log.bytes += size;
        let rev = log.rev;
        log.kept.push_back(Kept { rev, since: now, size, report });
        while log.kept.front().is_some_and(|k| log.bytes > KEPT_BYTES || now.saturating_sub(k.since) > KEPT_SECS) {
            let gone = log.kept.pop_front().map_or(0, |k| k.size);
            log.bytes -= gone;
        }
    }
}

impl SyncProvider for Reports {
    fn domain(&self) -> &'static str {
        "reports"
    }

    fn current_rev(&self) -> u64 {
        self.log.lock().unwrap().rev
    }

    fn epoch(&self) -> String {
        self.epoch.clone()
    }

    fn passive(&self) -> bool {
        true
    }

    /// The reports kept after number `since_rev` (all of them for a peer that
    /// knew another run of this process), a batch at a time.
    fn export_since(&self, since_rev: u64, peer_epoch: Option<&str>) -> Result<DomainDelta, String> {
        self.export_for(since_rev, peer_epoch, None, None)
    }

    fn merge_delta(&self, delta: &DomainDelta, _: &HlcClock) -> Result<bool, String> {
        let reports = Vec::<Report>::deserialize(&delta.payload["reports"]).map_err(|e| e.to_string())?;
        Ok(reports.into_iter().fold(false, |any, report| self.take(report, false) | any))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::edge::stats::Sample;

    struct Node {
        stats: Arc<Stats>,
        fleet: Arc<Fleet>,
        waf: Arc<Waf>,
        page_shield: Arc<crate::edge::pageshield::PageShield>,
        web_analytics: Arc<crate::edge::webanalytics::WebAnalytics>,
        reports: Reports,
    }

    fn node(name: &'static str) -> Node {
        let (stats, fleet, waf) = (Arc::new(Stats::default()), Arc::new(Fleet::default()), Arc::new(Waf::new()));
        let page_shield = Arc::new(crate::edge::pageshield::PageShield::default());
        let web_analytics = Arc::new(crate::edge::webanalytics::WebAnalytics::default());
        let reports = Reports::new(stats.clone(), waf.clone(), fleet.clone(), Arc::default(), page_shield.clone(), move || name.to_string())
            .with_web_analytics(web_analytics.clone());
        reports.floor.store(0, Ordering::Relaxed);
        Node { stats, fleet, waf, page_shield, web_analytics, reports }
    }

    /// A report of `node` made `ago` seconds ago: `n` requests for zone "z".
    fn report(node: &str, boot: &str, seq: u64, n: usize, ago: u64) -> Report {
        let made = Stats::new_ephemeral_reporting();
        for _ in 0..n {
            made.record(Sample { zone_id: "z", version: hyper::Version::HTTP_11, status: 200, cache: None, threat: false, bytes: 0, country: "", host: "h", path: "/" });
        }
        Report { node: node.into(), role: "accelerate".into(), version: "v1".into(), boot: boot.into(), seq, at: now_secs() - ago, stats: made.take_outbox(), ..Default::default() }
    }

    #[test]
    fn an_accelerate_nodes_report_is_passed_on_once_by_the_node_it_reached() {
        let (jp2, au) = (node("jp2"), node("au"));
        assert!(jp2.reports.take(report("jp", "run", 0, 3, 0), true));
        // a full node's report, or one that came by way of a peer, is not passed on so
        assert!(jp2.reports.take(Report { role: "peer".into(), ..report("sgp", "run", 0, 1, 0) }, true));
        assert!(jp2.reports.take(report("osa", "run", 0, 1, 0), false));
        let relays = jp2.reports.relays();
        assert_eq!(relays.iter().map(|r| r.node.as_str()).collect::<Vec<_>>(), ["jp"]);
        assert!(jp2.reports.relays().is_empty(), "given once");
        // au takes it as by way of a peer: counted, jp online, and not passed on again
        for r in relays {
            assert!(au.reports.take(r, false));
        }
        assert_eq!(requests(&au), 3);
        assert_eq!(au.fleet.status("jp", "v1").unwrap()["online"], true);
        assert!(au.reports.relays().is_empty());
        // the same report by the pull counts no more
        assert!(!au.reports.take(report("jp", "run", 0, 3, 0), false));
        assert_eq!(requests(&au), 3);
        // put back when no peer took them, in order, and no more than RELAYS_MAX
        for seq in 1..=(RELAYS_MAX as u64 + 5) {
            jp2.reports.take(report("jp", "run", seq, 0, 0), true);
        }
        let all = jp2.reports.relays();
        assert_eq!(all.len(), RELAYS_MAX);
        jp2.reports.unsent_relays(all.clone());
        assert_eq!(jp2.reports.relays().iter().map(|r| r.seq).collect::<Vec<_>>(), all.iter().map(|r| r.seq).collect::<Vec<_>>());
    }

    fn requests(node: &Node) -> u64 {
        node.stats.summary(60).get("z").map_or(0, |c| c.requests)
    }

    /// `to` fetches from `from` as the sync does: from where it stood with it.
    fn fetch(to: &Node, from: &Node, cursor: &mut (String, u64)) -> bool {
        let delta = from.reports.export_since(cursor.1, Some(&cursor.0)).unwrap();
        *cursor = (delta.epoch.clone(), delta.to_rev);
        to.reports.merge_delta(&delta, &HlcClock::default()).unwrap()
    }

    #[test]
    fn a_report_counts_once_whichever_ways_it_comes() {
        let (a, b, c) = (node("a"), node("b"), node("c"));
        let (mut b_from_a, mut c_from_b, mut a_from_c, mut b_from_c) = <((String, u64), (String, u64), (String, u64), (String, u64))>::default();
        // x reports to a; b has it from a, c from b: every peer counts its 3 requests
        assert!(a.reports.take(report("x", "run", 0, 3, 0), false));
        assert!(fetch(&b, &a, &mut b_from_a) && fetch(&c, &b, &mut c_from_b));
        assert_eq!((requests(&a), requests(&b), requests(&c)), (3, 3, 3));
        // it comes back to a, and x sends it again: taken already
        assert!(!fetch(&a, &c, &mut a_from_c) && !a.reports.take(report("x", "run", 0, 3, 0), false));
        assert_eq!(requests(&a), 3);
        // the next two overtake each other on the way to c: each counts once
        assert!(c.reports.take(report("x", "run", 2, 10, 0), false) && c.reports.take(report("x", "run", 1, 100, 0), false));
        assert!(fetch(&b, &c, &mut b_from_c) && !fetch(&b, &a, &mut b_from_a));
        assert_eq!((requests(&b), requests(&c)), (113, 113));
        // b stands where c does: nothing more to fetch
        assert_eq!(c.reports.export_since(b_from_c.1, Some(&b_from_c.0)).unwrap().payload["reports"], json!([]));
        // c starts again (another run): b fetches all it keeps, and counts nothing twice
        let again = node("c");
        again.reports.take(report("x", "run", 2, 10, 0), false);
        assert!(!fetch(&b, &again, &mut b_from_c));
        assert_eq!((requests(&b), b_from_c.1), (113, 1));
    }

    /// Each report kept at `node` is taken as kept `ago` seconds ago.
    fn kept_ago(node: &Node, ago: u64) {
        for kept in node.reports.log.lock().unwrap().kept.iter_mut() {
            kept.since = now_secs() - ago;
        }
    }

    fn sent(delta: &DomainDelta) -> Vec<(String, u64)> {
        Vec::<Report>::deserialize(&delta.payload["reports"]).unwrap().into_iter().map(|r| (r.node, r.seq)).collect()
    }

    #[test]
    fn a_peer_that_says_what_it_holds_is_sent_only_what_it_lacks() {
        let (a, _b) = (node("a"), node("b"));
        // a keeps b's own report, two of x's and one of y's
        for (n, s) in [("b", 0), ("x", 0), ("x", 1), ("y", 0)] {
            assert!(a.reports.take(report(n, "run", s, 1, 0), false));
        }
        // just kept: their nodes send them to b themselves, so all wait
        let mut held = Held::new();
        let delta = a.reports.export_for(0, Some(&a.reports.epoch), Some("b"), Some(&held)).unwrap();
        assert_eq!(sent(&delta), vec![]);
        assert_eq!(delta.to_rev, 1, "past b's own report only");
        // a while later: b holds x's 1 already, and still lacks x's 0 and y's
        kept_ago(&a, FRESH_SECS + 1);
        held.insert("x".into(), ("run".into(), 1, 0));
        let delta = a.reports.export_for(0, Some(&a.reports.epoch), Some("b"), Some(&held)).unwrap();
        assert_eq!(sent(&delta), vec![("x".into(), 0), ("y".into(), 0)]);
        assert_eq!(delta.to_rev, a.reports.log.lock().unwrap().rev);
        // b holds them all: nothing crosses, and it stands where a does
        held.insert("x".into(), ("run".into(), 1, 1));
        held.insert("y".into(), ("run".into(), 0, 0));
        let delta = a.reports.export_for(0, Some(&a.reports.epoch), Some("b"), Some(&held)).unwrap();
        assert_eq!((sent(&delta), delta.to_rev), (vec![], a.reports.log.lock().unwrap().rev));
        // a held report of another run is no report of this one
        held.insert("y".into(), ("before".into(), 5, 0));
        assert_eq!(sent(&a.reports.export_for(0, Some(&a.reports.epoch), Some("b"), Some(&held)).unwrap()), vec![("y".into(), 0)]);
        // a peer that says nothing (an older build) is sent them all, its own too
        assert_eq!(sent(&a.reports.export_since(0, Some(&a.reports.epoch)).unwrap()).len(), 4);
    }

    #[test]
    fn a_report_that_missed_a_peer_still_reaches_it_by_another() {
        let (a, b, c) = (node("a"), node("b"), node("c"));
        // x reached a and b, not c; c pulls from b, then from a
        assert!(a.reports.take(report("x", "run", 0, 3, 0), false) && b.reports.take(report("x", "run", 0, 3, 0), false));
        kept_ago(&a, FRESH_SECS + 1);
        kept_ago(&b, FRESH_SECS + 1);
        let delta = b.reports.export_for(0, Some(&b.reports.epoch), Some("c"), Some(&c.fleet.reports_held())).unwrap();
        assert!(c.reports.merge_delta(&delta, &HlcClock::default()).unwrap());
        let delta = a.reports.export_for(0, Some(&a.reports.epoch), Some("c"), Some(&c.fleet.reports_held())).unwrap();
        assert_eq!(sent(&delta), vec![], "held at c by now");
        assert_eq!(requests(&c), 3);
    }

    /// A count of `n` for rule "r" and key "k", in a window that ends in a minute.
    fn rate(n: u32) -> Vec<crate::edge::fleetrate::RateCount> {
        vec![crate::edge::fleetrate::RateCount { rule: "r".into(), key: "k".into(), count: n, until: now_secs() + 60 }]
    }

    #[test]
    fn rate_counts_reach_every_peer_once_and_a_node_never_takes_back_its_own() {
        let (a, b, c) = (node("a"), node("b"), node("c"));
        let (mut b_from_a, mut c_from_b, mut a_from_c) = <((String, u64), (String, u64), (String, u64))>::default();
        assert!(a.reports.own(Report { node: "a".into(), rate: rate(6), ..report("", "run", 0, 1, 0) }));
        assert!(fetch(&b, &a, &mut b_from_a) && fetch(&c, &b, &mut c_from_b));
        assert_eq!((b.waf.remote_rate("r", "k"), c.waf.remote_rate("r", "k")), (6, 6));
        assert!(!fetch(&a, &c, &mut a_from_c), "its own report, back from c");
        assert_eq!(a.waf.remote_rate("r", "k"), 0);
        // the next report of a, with the count grown in the same window: replaced, not added
        assert!(b.reports.take(Report { node: "a".into(), rate: rate(9), ..report("", "run", 1, 1, 0) }, true));
        assert_eq!(b.waf.remote_rate("r", "k"), 9);
        // x's count comes by two ways: it counts once
        assert!(b.reports.take(Report { rate: rate(4), ..report("x", "run", 0, 1, 0) }, false));
        assert!(c.reports.take(Report { rate: rate(4), ..report("x", "run", 0, 1, 0) }, false));
        let mut b_from_c = Default::default();
        fetch(&b, &c, &mut b_from_c);
        assert_eq!(b.waf.remote_rate("r", "k"), 13);
    }

    #[test]
    fn a_batch_from_an_older_or_a_newer_build_is_read_whatever_rate_says() {
        let a = node("a");
        let made = report("x", "run", 0, 2, 0);
        let mut old = serde_json::to_value(&made).unwrap();
        old.as_object_mut().unwrap().remove("rate");
        let mut newer = serde_json::to_value(Report { seq: 1, ..made.clone() }).unwrap();
        newer["rate"] = json!({ "kind": "a later shape" });
        newer["future"] = json!([{ "something": "else" }]);
        let mut mixed = serde_json::to_value(Report { seq: 2, ..made.clone() }).unwrap();
        mixed["rate"] = json!([{ "rule": "r", "key": "k", "count": 5, "until": now_secs() + 60 }, { "rule": "r", "count": "many" }, 7]);
        let delta = DomainDelta { domain: "reports".into(), epoch: "e".into(), from_rev: 0, to_rev: 3, full_resync: true, payload: json!({ "reports": [old, newer, mixed] }) };
        assert!(a.reports.merge_delta(&delta, &HlcClock::default()).unwrap());
        assert_eq!(requests(&a), 6, "all three are counted");
        assert_eq!(a.waf.remote_rate("r", "k"), 5, "what could be read of rate is taken");
        // what this build sends, a build that does not know rate reads as before
        #[derive(Deserialize)]
        struct Earlier {
            node: String,
            seq: u64,
        }
        let earlier: Earlier = serde_json::from_value(serde_json::to_value(Report { rate: rate(3), ..made }).unwrap()).unwrap();
        assert_eq!((earlier.node.as_str(), earlier.seq), ("x", 0));
    }

    #[test]
    fn the_scripts_a_node_saw_reach_every_peer_once_and_an_empty_list_is_not_sent() {
        use crate::edge::pageshield::ScriptSeen;
        let (a, b, c) = (node("a"), node("b"), node("c"));
        let (mut b_from_a, mut c_from_b, mut a_from_c) = <((String, u64), (String, u64), (String, u64))>::default();
        let at = now_secs();
        let seen = ScriptSeen { zone: "z".into(), url: "https://cdn.example.net/a.js".into(), first: at - 10, last: at, count: 4 };
        a.page_shield.record_at("z", "https://cdn.example.net/a.js", at);
        assert!(a.reports.own(Report { node: "a".into(), scripts: vec![seen.clone()], ..report("", "run", 0, 1, 0) }));
        assert!(fetch(&b, &a, &mut b_from_a) && fetch(&c, &b, &mut c_from_b));
        let count = |n: &Node| n.page_shield.scripts("z").first().map_or(0, |(_, s)| s.count);
        assert_eq!((count(&a), count(&b), count(&c)), (1, 4, 4), "a counted its own as it saw them, the peers once each");
        assert!(!fetch(&a, &c, &mut a_from_c), "its own report, back from c");
        assert_eq!(count(&a), 1);
        // x's report comes by two ways: counted once
        assert!(b.reports.take(Report { scripts: vec![seen.clone()], ..report("x", "run", 0, 1, 0) }, false));
        assert!(c.reports.take(Report { scripts: vec![seen.clone()], ..report("x", "run", 0, 1, 0) }, false));
        let mut b_from_c = Default::default();
        fetch(&b, &c, &mut b_from_c);
        assert_eq!(count(&b), 8);
        assert!(serde_json::to_value(report("x", "run", 9, 1, 0)).unwrap().get("scripts").is_none(), "no scripts, no field");
        // a list of another shape does not fail the report
        let mut odd = serde_json::to_value(report("y", "run", 0, 2, 0)).unwrap();
        odd["scripts"] = json!({ "z": "a later shape" });
        let delta = DomainDelta { domain: "reports".into(), epoch: "e".into(), from_rev: 0, to_rev: 1, full_resync: true, payload: json!({ "reports": [odd] }) };
        assert!(c.reports.merge_delta(&delta, &HlcClock::default()).unwrap());
    }

    #[test]
    fn the_page_views_a_node_counted_reach_every_peer_once_and_an_empty_list_is_not_sent() {
        use crate::edge::webanalytics::{day_of, Beacon, DayReport};
        let (a, b, c) = (node("a"), node("b"), node("c"));
        let (mut b_from_a, mut c_from_b, mut a_from_c) = <((String, u64), (String, u64), (String, u64))>::default();
        let at = now_secs();
        a.web_analytics.set_reporting();
        a.web_analytics.record_at("z", &Beacon { path: "/".into(), referrer: String::new(), load_ms: Some(120) }, "desktop", "JP", at);
        let told = a.web_analytics.take_outbox();
        assert_eq!(told.len(), 1);
        assert!(a.reports.own(Report { node: "a".into(), web_analytics: told.clone(), ..report("", "run", 0, 1, 0) }));
        assert!(fetch(&b, &a, &mut b_from_a) && fetch(&c, &b, &mut c_from_b));
        let views = |n: &Node| n.web_analytics.days("z", 0, u32::MAX).first().map_or(0, |(_, d)| d.views);
        assert_eq!((views(&a), views(&b), views(&c)), (1, 1, 1), "a counted its own as they came, the peers once each");
        assert!(!fetch(&a, &c, &mut a_from_c), "its own report, back from c");
        assert_eq!(views(&a), 1);
        // x's report comes by two ways: counted once
        let x = vec![DayReport { zone: "z".into(), day: day_of(at), data: told[0].data.clone() }];
        assert!(b.reports.take(Report { web_analytics: x.clone(), ..report("x", "run", 0, 1, 0) }, false));
        assert!(c.reports.take(Report { web_analytics: x, ..report("x", "run", 0, 1, 0) }, false));
        let mut b_from_c = Default::default();
        fetch(&b, &c, &mut b_from_c);
        assert_eq!(views(&b), 2);
        assert!(serde_json::to_value(report("x", "run", 9, 1, 0)).unwrap().get("web_analytics").is_none(), "no views, no field");
        // a list of another shape does not fail the report
        let mut odd = serde_json::to_value(report("y", "run", 0, 2, 0)).unwrap();
        odd["web_analytics"] = json!({ "z": "a later shape" });
        let delta = DomainDelta { domain: "reports".into(), epoch: "e".into(), from_rev: 0, to_rev: 1, full_resync: true, payload: json!({ "reports": [odd] }) };
        assert!(c.reports.merge_delta(&delta, &HlcClock::default()).unwrap());
    }

    #[test]
    fn its_own_reports_are_kept_for_the_peers_and_not_taken_back() {
        let (a, b) = (node("a"), node("b"));
        let (mut b_from_a, mut a_from_b) = <((String, u64), (String, u64))>::default();
        assert!(a.reports.own(Report { node: "a".into(), ..report("", "run", 0, 5, 0) }));
        assert!(fetch(&b, &a, &mut b_from_a));
        assert!(!fetch(&a, &b, &mut a_from_b), "its own report, back from b");
        assert_eq!((requests(&a), requests(&b)), (0, 5), "a counted its requests as it served them, not here");
    }

    #[test]
    fn an_old_report_says_what_was_served_but_not_that_the_node_is_there() {
        let a = node("a");
        assert!(a.reports.take(report("x", "run", 0, 2, 3600), false));
        assert_eq!((requests(&a), a.fleet.status("x", "v1")), (2, None));
        assert!(a.reports.take(report("x", "run", 5, 1, 0), false));
        let status = a.fleet.status("x", "v1").unwrap();
        assert_eq!((status["online"].as_bool(), status["in_sync"].as_bool(), status["role"].as_str()), (Some(true), Some(true), Some("accelerate")));
        // a late one of before counts, and does not put the node's state back
        assert!(a.reports.take(Report { version: "v0".into(), ..report("x", "run", 3, 1, 0) }, false));
        assert_eq!((requests(&a), a.fleet.status("x", "v1").unwrap()["in_sync"].as_bool()), (4, Some(true)));
        // from the node itself a report is of now, whatever its clock says
        assert!(a.reports.take(report("y", "run", 0, 0, 3600), true));
        assert_eq!(a.fleet.status("y", "v1").unwrap()["online"].as_bool(), Some(true));
    }

    #[test]
    fn without_marks_from_before_only_what_is_reported_from_now_on_is_taken() {
        let dir = std::env::temp_dir().join(format!("fucf-reports-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("reports.json");
        let first = node("a");
        first.reports.floor.store(now_secs(), Ordering::Relaxed);
        first.reports.load(&path);
        assert!(!first.reports.take(report("x", "run", 0, 4, 30), false), "made before this node kept marks: it may be counted already");
        assert!(first.reports.take(report("x", "run", 1, 1, 0), false));
        assert_eq!(requests(&first), 1);
        first.reports.save(&path).unwrap();
        // started again with its marks: what the peers kept meanwhile is taken, what it had is not
        let second = node("a");
        second.reports.floor.store(now_secs(), Ordering::Relaxed);
        second.reports.load(&path);
        assert!(!second.reports.take(report("x", "run", 1, 1, 0), false));
        assert!(second.reports.take(report("x", "run", 2, 7, 30), false));
        assert_eq!(requests(&second), 7);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_run_let_go_does_not_come_back_as_the_latest_and_go_round() {
        let (a, b) = (node("a"), node("b"));
        // x restarted more often than a tells runs apart: its oldest run is let go at a
        for run in 0..=crate::fleet::RUNS_KEPT as u64 {
            assert!(a.reports.take(report("x", &format!("run{run}"), 0, 1, 3600 - run * 60), false));
            assert!(b.reports.take(report("x", &format!("run{run}"), 0, 1, 3600 - run * 60), false));
        }
        let latest = format!("run{}", crate::fleet::RUNS_KEPT);
        assert_eq!(a.fleet.reports_held()["x"].0, latest);
        // the oldest run's report comes back to a by way of b: not taken, not kept again
        let rev = a.reports.current_rev();
        assert!(!a.reports.take(report("x", "run0", 0, 1, 3600), false));
        assert!(!a.reports.take(report("x", "run0", 1, 1, 3590), false), "nor a later one of that run");
        assert_eq!(a.reports.current_rev(), rev);
        assert_eq!(a.fleet.reports_held()["x"].0, latest, "the latest run stays the latest");
        // a run between those known goes in at its place, taken once, never the latest
        let (c, d) = (node("c"), node("d"));
        assert!(c.reports.take(report("x", "new", 0, 1, 10), false) && c.reports.take(report("x", "old", 0, 1, 600), false));
        assert_eq!(c.fleet.reports_held()["x"].0, "new");
        assert!(!c.reports.take(report("x", "old", 0, 1, 600), false));
        assert!(d.reports.take(report("x", "old", 0, 1, 600), false));
    }

    #[test]
    fn a_report_older_than_kept_is_not_taken_nor_passed_on() {
        let (a, b) = (node("a"), node("b"));
        assert!(!a.reports.take(report("x", "run", 0, 1, KEPT_SECS + 60), false));
        assert_eq!(a.reports.current_rev(), 0);
        // one kept while still young, gone stale since: not sent
        assert!(b.reports.take(report("x", "run", 1, 1, 60), false));
        b.reports.log.lock().unwrap().kept[0].report.at = now_secs() - KEPT_SECS - 1;
        let delta = b.reports.export_since(0, Some(&b.reports.epoch)).unwrap();
        assert_eq!((sent(&delta), delta.to_rev), (vec![], 1));
        // one straight from its node is made now, whatever its clock says
        assert!(a.reports.take(report("y", "run", 0, 1, KEPT_SECS + 60), true));
    }
}
