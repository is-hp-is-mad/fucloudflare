//! A zone added to the fleet is served only once its domain is seen to be
//! handed to the fleet's name servers.
//!
//! **What is asked.** The parent of the domain (the registry), from the root
//! down (crate::zonecheck::parent): never the fleet's own name servers, which
//! answer for every zone anybody adds, nor a recursive resolver, which may
//! still hold the delegation from before. Two of the fleet's name servers are
//! enough ([`NEED`]): some registrars take no more than a few. Others beside
//! them (a secondary elsewhere) do no harm.
//!
//! **Waiting** ([`Zone::waiting`]). A full zone starts `pending`. Its records
//! and rules can be set up and its DNS is answered already (a registry may
//! ask before it takes the change, and visitors come as soon as it did), but
//! it is no zone of the fleet for anything else: not proxied, no certificate
//! ordered, no mail taken or sent for it, not followed when another zone's
//! record points at it ([`crate::store::Snapshot::waiting`]).
//!
//! **When.** Every full node looks at once when one of its name servers is
//! asked about a waiting zone, so a domain is served seconds after its first
//! visitor comes; the fleet's leader looks at every waiting zone too, often in
//! the first hour and less often later ([`every`]), and anybody who may
//! change the zone can ask for a look now.
//!
//! **A zone that is active** is looked at a few times a day. Only an answer
//! that names none of the fleet's servers counts against it, never a lookup
//! that failed, and it is only said ([`Activation::away_since`]): the zone
//! may be behind name servers of another name, or the hidden primary of
//! others. One kind stops being served (`moved`) when that has been so for
//! [`MOVED_AFTER`]: a user's zone that a look made active, as somebody else
//! may have the domain now. Zones from before zones waited never do.
//!
//! **Zones of users who are not administrators** (`restricted_origins`). The
//! fleet has the same name servers for everybody, so a delegation to them
//! does not say who asked for it. Such a zone becomes active only when its
//! domain is changed to exactly the two name servers it is told
//! ([`Activation::proof`]; another pair than a domain that leads here already
//! names), or when an administrator says so. While it waits only its SOA and
//! NS are answered, and nothing at all when the domain led here before. A
//! zone nobody verified within [`YIELD_AFTER`] is deleted when somebody else
//! adds the domain.
//!
//! **Not asked.** A zone below an active one of the same owner here is active
//! at once (the fleet answers for it already); so is every zone where the
//! fleet's name servers have no public names. A certificate-only zone is not
//! served. A CNAME zone (`partial`) stays with its own DNS: an administrator's
//! is active at once, a user's shows the domain is theirs with a TXT record
//! ([`TXT_LABEL`]).

pub mod parent;

use crate::store::{Data, Store, Zone};
use parent::{Parent, Seen};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub const PENDING: &str = "pending";
pub const ACTIVE: &str = "active";
pub const MOVED: &str = "moved";

/// So many of the fleet's name servers have to be named by the parent (all
/// of them, where the fleet has fewer).
pub const NEED: usize = 2;
const DAY: i64 = 86_400;
/// A zone of a user that waited so long keeps nobody else from adding the domain.
pub const YIELD_AFTER: i64 = 7 * DAY;
/// A zone of a user is no longer looked at by itself after so long, and its
/// DNS is not answered; a look asked for by hand starts over.
pub const GIVE_UP_AFTER: i64 = 28 * DAY;
/// A user's zone that was verified once, and whose parent names none of the
/// fleet's name servers for so long, is `moved`: not served any more.
pub const MOVED_AFTER: i64 = 7 * DAY;
/// What is found is written down again only so many seconds later, when nothing else comes of it.
const FOUND_KEPT: i64 = 60;
/// Where a CNAME zone of a user shows that the domain is theirs.
pub const TXT_LABEL: &str = "_fucf-verify";

/// A look younger than this is answered again rather than made again.
const MEMO: Duration = Duration::from_secs(15);
/// The same for looks that a DNS query sets off.
const MEMO_ASKED: Duration = Duration::from_secs(30);
/// Looks that DNS queries set off, per minute and node.
const ASKED_PER_MINUTE: usize = 30;
/// Looks one account may ask for in ten minutes, on each node.
const BY_HAND: usize = 60;
const BY_HAND_WITHIN: Duration = Duration::from_secs(600);
/// Zones the leader looks at in one round, and the time between rounds.
const PER_ROUND: usize = 8;
const ROUND: Duration = Duration::from_secs(20);
/// A node that hears from none of its peers for so long goes by what it has.
const PULL_WITHIN: Duration = Duration::from_secs(90);

/// What is known of a zone's delegation, kept with the zone. Written only
/// when it changes, so that looking costs the fleet no configuration change.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Activation {
    /// When the zone began to wait.
    pub since: String,
    /// The name servers the parent named at the first look.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub first: Option<Vec<String>>,
    /// The first look already led to the fleet (see the module, on users' zones).
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub first_ours: bool,
    /// The name servers the parent names now.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub found: Option<Vec<String>>,
    /// Those of them that are the fleet's.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ours: Vec<String>,
    /// Since when it is so.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub found_on: String,
    /// The domain above whose delegation leads to the fleet (then the parent of the zone is the fleet itself).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub above: String,
    /// The name servers, and no others, the domain has to be changed to.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub proof: Vec<String>,
    /// What keeps the zone waiting besides its name servers: `proof`,
    /// `admin` (only an administrator can tell whose it is) or `conflict`
    /// (another user's zone stands in the way by now).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub hold: String,
    /// The value of the TXT record of a user's CNAME zone.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub txt: String,
    /// Since when the parent of an active zone names none of the fleet's servers.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub away_since: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub activated_on: String,
    /// An administrator made it active without a look; it is not looked at any more.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub skipped: bool,
}

fn secs(at: &str) -> Option<i64> {
    chrono::DateTime::parse_from_rfc3339(at).ok().map(|t| t.timestamp())
}

impl Zone {
    /// Waits for its domain to be seen handed to the fleet: not served.
    /// Anything but the two states written here counts as active.
    pub fn waiting(&self) -> bool {
        self.kind != "cert" && (self.status == PENDING || self.status == MOVED)
    }

    /// Whether the fleet serves the zone (a certificate-only one never is).
    pub fn served(&self) -> bool {
        self.kind != "cert" && !self.waiting()
    }

    fn waited(&self, now: i64) -> i64 {
        let since = self.activation.as_ref().map(|a| a.since.as_str()).filter(|s| !s.is_empty()).unwrap_or(&self.created_on);
        secs(since).map_or(0, |t| now - t)
    }

    /// Waiting for so long that it stands in nobody's way any more. (An
    /// administrator's always does.)
    pub fn yields(&self, now: i64) -> bool {
        self.waiting() && self.restricted_origins && self.waited(now) > YIELD_AFTER
    }

    /// Whether the DNS of this waiting zone is answered: a full zone, and one
    /// of a user only when the domain did not lead to the fleet before it was
    /// added, and not for ever.
    pub fn answers_while_waiting(&self, now: i64) -> bool {
        self.waiting()
            && self.kind == "full"
            && (!self.restricted_origins
                || self.activation.as_ref().is_some_and(|a| a.first.is_some() && !a.first_ours && a.hold.is_empty()) && self.waited(now) <= GIVE_UP_AFTER)
    }
}

/// The fleet's name servers with public names: those a parent can name.
pub fn public_names(names: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = names.into_iter().map(|n| n.trim_end_matches('.').to_ascii_lowercase()).filter(|n| crate::site_acme::eligible(n) && n.parse::<std::net::IpAddr>().is_err()).collect();
    out.sort();
    out.dedup();
    out
}

/// How many of `names` the parent has to name.
pub fn need(names: &[String]) -> usize {
    NEED.min(names.len()).max(1)
}

/// The served full zone of the same owner (or the administrators') that
/// `name` lies in: the fleet answers for the name already.
fn inside<'a>(d: &'a Data, name: &str, owner: Option<&str>, guarded: bool) -> Option<&'a Zone> {
    d.zones
        .iter()
        .filter(|z| z.served() && name.strip_suffix(z.name.as_str()).is_some_and(|rest| rest.ends_with('.')))
        .max_by_key(|z| z.name.len())
        .filter(|z| z.kind == "full" && (!guarded || z.owner.as_deref() == owner))
}

/// How a zone just added starts (its kind, owner and `restricted_origins` set).
pub fn begin(d: &Data, z: &mut Zone, names: &[String]) {
    let guarded = z.restricted_origins;
    let at_once = match z.kind.as_str() {
        "cert" => true,
        "partial" => !guarded,
        _ => names.is_empty() || inside(d, &z.name, z.owner.as_deref(), guarded).is_some(),
    };
    if at_once {
        (z.status, z.activation) = (ACTIVE.into(), None);
        return;
    }
    z.status = PENDING.into();
    let txt = if z.kind == "partial" { format!("fucf-verify={}", uuid::Uuid::new_v4().simple()) } else { String::new() };
    let proof = if z.kind == "full" && guarded { proof_for(&z.id, names, &[]) } else { Vec::new() };
    z.activation = Some(Activation { since: crate::store::now(), txt, proof, ..Default::default() });
}

/// The zone was given another kind. One that is served goes on being served:
/// a site must not go down because its owner is about to move its name
/// servers. One that was not (certificate-only, or waiting) is looked at anew.
pub fn kind_changed(d: &Data, z: &mut Zone, was: &str, waited: bool, names: &[String]) {
    if z.kind == was {
        return;
    }
    if z.kind == "cert" {
        (z.status, z.activation) = (ACTIVE.into(), None);
    } else if was == "cert" || waited {
        begin(d, z, names);
    } else {
        z.status = ACTIVE.into();
    }
}

fn same(a: &[String], b: &[String]) -> bool {
    a.len() == b.len() && a.iter().all(|x| b.contains(x))
}

/// Two of the fleet's name servers for a user's zone: another set than the
/// parent names now, picked by the zone's id so that two zones of one name
/// are mostly not told the same.
fn proof_for(id: &str, names: &[String], found: &[String]) -> Vec<String> {
    let mut pairs: Vec<Vec<String>> = Vec::new();
    for (i, a) in names.iter().enumerate() {
        pairs.extend(names[i + 1..].iter().map(|b| vec![a.clone(), b.clone()]));
    }
    pairs.retain(|p| !same(p, found));
    if pairs.is_empty() {
        return Vec::new();
    }
    let n = id.bytes().fold(0usize, |n, b| n.wrapping_mul(31).wrapping_add(b as usize));
    pairs.swap_remove(n % pairs.len())
}

/// What a look makes of a zone: the zone as it is now, or `None` when
/// nothing about it changes. Nothing here is decided by a look that failed
/// (there is no [`Seen`] then).
pub fn judge(d: &Data, z: &Zone, names: &[String], seen: &Seen, now: i64) -> Option<Zone> {
    let mut next = z.clone();
    let stamp = crate::store::rfc3339(now);
    let guarded = z.restricted_origins;
    let mut a = z.activation.clone().unwrap_or_default();
    if a.skipped || z.kind == "cert" {
        return None;
    }
    match seen {
        Seen::Txt(values) => {
            if z.kind != "partial" || !z.waiting() || a.txt.is_empty() || !values.iter().any(|v| v.trim() == a.txt) {
                return None;
            }
            activate(d, &mut next, &mut a, &stamp);
        }
        Seen::Names { .. } if z.kind != "full" => return None,
        Seen::Names { names: found, ours, above, unsure, .. } => {
            let any = !ours.is_empty() || above.is_some();
            if z.waiting() {
                if a.since.is_empty() {
                    a.since = if z.created_on.is_empty() { stamp.clone() } else { z.created_on.clone() };
                }
                if a.found.as_ref() != Some(found) || a.ours != *ours || a.above != above.clone().unwrap_or_default() {
                    (a.found, a.ours, a.above, a.found_on) = (Some(found.clone()), ours.clone(), above.clone().unwrap_or_default(), stamp.clone());
                }
                if inside(d, &z.name, z.owner.as_deref(), guarded).is_some() {
                    activate(d, &mut next, &mut a, &stamp);
                } else if !guarded {
                    if a.first.is_none() {
                        (a.first, a.first_ours) = (Some(found.clone()), any);
                    }
                    if above.is_some() || ours.len() >= need(names) {
                        activate(d, &mut next, &mut a, &stamp);
                    }
                } else {
                    if z.waited(now) > GIVE_UP_AFTER {
                        // nobody looked for weeks: whoever has the domain now may have handed it here themselves
                        (a.since, a.first, a.proof) = (stamp.clone(), None, Vec::new());
                        a.hold.clear();
                    }
                    if a.first.is_none() {
                        (a.first, a.first_ours) = (Some(found.clone()), any);
                        if any {
                            // it leads here already: what it names says nothing, another pair is told
                            a.proof.clear();
                        }
                    }
                    if !a.proof.is_empty() && same(&a.proof, found) && same(ours, found) {
                        activate(d, &mut next, &mut a, &stamp);
                    } else {
                        if a.proof.is_empty() || a.proof.iter().any(|p| !names.contains(p)) {
                            a.proof = if above.is_some() { Vec::new() } else { proof_for(&z.id, names, found) };
                        }
                        a.hold = if a.proof.is_empty() { "admin" } else if a.first_ours { "proof" } else { "" }.into();
                    }
                }
            } else if any || inside(d, &z.name, z.owner.as_deref(), guarded).is_some() {
                if z.activation.is_some() && (a.found.as_ref() != Some(found) || a.ours != *ours) {
                    (a.found, a.ours, a.above, a.found_on) = (Some(found.clone()), ours.clone(), above.clone().unwrap_or_default(), stamp.clone());
                }
                a.away_since.clear();
            } else if *unsure {
                // (one of the names may be the fleet's under another name)
                return None;
            } else {
                (a.found, a.ours, a.above) = (Some(found.clone()), Vec::new(), String::new());
                if a.away_since.is_empty() {
                    (a.away_since, a.found_on) = (stamp.clone(), stamp.clone());
                } else if guarded && !a.activated_on.is_empty() && secs(&a.away_since).is_some_and(|t| now - t >= MOVED_AFTER) {
                    // from here on it waits like a new one, for the same owner to come back
                    next.status = MOVED.into();
                    (a.since, a.first, a.first_ours, a.proof) = (stamp.clone(), Some(found.clone()), false, proof_for(&z.id, names, found));
                    a.hold.clear();
                }
            }
        }
    }
    if z.activation.is_none() && a == Activation::default() {
        return (next.status != z.status).then_some(next);
    }
    if let Some(old) = z.activation.as_ref().filter(|_| next.status == z.status) {
        // a domain whose name servers are others at every look is not worth a write each time
        let same_but_found = Activation { found: a.found.clone(), ours: a.ours.clone(), above: a.above.clone(), found_on: a.found_on.clone(), ..old.clone() } == a;
        if same_but_found && secs(&old.found_on).is_some_and(|t| (0..FOUND_KEPT).contains(&(now - t))) {
            return None;
        }
    }
    next.activation = Some(a);
    (next.status != z.status || next.activation != z.activation).then_some(next)
}

/// The zone's domain is seen to be the fleet's. A user's zone is held back
/// where another user's stands in its way by now (as when it was added).
fn activate(d: &Data, z: &mut Zone, a: &mut Activation, stamp: &str) {
    if z.restricted_origins && crate::store::name_free(d, &z.name, z.owner.as_deref(), Some(&z.id)).is_err() {
        a.hold = "conflict".into();
        return;
    }
    z.status = ACTIVE.into();
    a.hold.clear();
    a.proof.clear();
    a.away_since.clear();
    a.activated_on = stamp.into();
}

/// An administrator's word in place of a look.
pub fn skip(z: &mut Zone, now: i64) {
    let mut a = z.activation.clone().unwrap_or_default();
    (a.skipped, a.activated_on) = (true, crate::store::rfc3339(now));
    a.hold.clear();
    a.proof.clear();
    a.away_since.clear();
    (z.status, z.activation) = (ACTIVE.into(), Some(a));
}

/// Seconds between two looks of the leader at a zone; `None`: it is not
/// looked at (again) by itself.
fn every(z: &Zone, now: i64) -> Option<i64> {
    let a = z.activation.as_ref();
    if z.kind == "cert" || a.is_some_and(|a| a.skipped) {
        return None;
    }
    if z.waiting() {
        let waited = z.waited(now);
        return match waited {
            _ if waited < 3600 => Some(120),
            _ if waited < DAY => Some(600),
            _ if waited <= GIVE_UP_AFTER => Some(3600),
            _ if z.restricted_origins => None,
            _ => Some(6 * 3600),
        };
    }
    if z.kind != "full" {
        return None;
    }
    Some(if a.is_some_and(|a| !a.away_since.is_empty()) { 3600 } else { 6 * 3600 })
}

/// What the API shows of a zone's activation; `null` for an active zone
/// there is nothing to say about.
pub fn view(z: &Zone, names: &[String]) -> Value {
    let a = z.activation.clone().unwrap_or_default();
    if z.activation.is_none() && z.status == ACTIVE {
        return Value::Null;
    }
    let text = |s: &str| if s.is_empty() { Value::Null } else { json!(s) };
    let full = z.kind == "full";
    json!({
        "served": z.served(),
        "since": text(&a.since),
        "name_servers": if full { json!(names) } else { Value::Null },
        "needed": if full { json!(need(names)) } else { Value::Null },
        "found": a.found,
        "found_ours": a.ours,
        "found_on": text(&a.found_on),
        "found_above": text(&a.above),
        "exact_name_servers": if a.proof.is_empty() { Value::Null } else { json!(a.proof) },
        "hold": text(&a.hold),
        "txt_record": if a.txt.is_empty() || !z.waiting() { Value::Null } else { json!({ "name": format!("{TXT_LABEL}.{}", z.name), "content": a.txt }) },
        "yields_on": if z.waiting() && z.restricted_origins { secs(&a.since).map_or(Value::Null, |t| json!(crate::store::rfc3339(t + YIELD_AFTER))) } else { Value::Null },
        "away_since": text(&a.away_since),
        "stops_on": if !z.waiting() && z.restricted_origins && !a.activated_on.is_empty() { secs(&a.away_since).map_or(Value::Null, |t| json!(crate::store::rfc3339(t + MOVED_AFTER))) } else { Value::Null },
        "activated_on": text(&a.activated_on),
        "skipped": a.skipped,
    })
}

// ---------------------------------------------------------- the checker ----

static ASKED: OnceLock<tokio::sync::mpsc::Sender<String>> = OnceLock::new();

/// One of this node's name servers was asked about a waiting zone: its
/// domain may have been handed over just now. (Never waits; dropped when busy.)
pub fn asked(zone_id: &str) {
    if let Some(tx) = ASKED.get() {
        let _ = tx.try_send(zone_id.to_string());
    }
}

/// How a look ended.
#[derive(Debug, Clone)]
pub struct Look {
    pub at: i64,
    pub result: Result<Seen, String>,
}

type Slot = Arc<tokio::sync::Mutex<Option<(Instant, Look)>>>;

pub struct ZoneCheck {
    store: Arc<Store>,
    parent: Arc<dyn Parent>,
    slots: Mutex<HashMap<String, Slot>>,
    /// Looks under way at once.
    gate: tokio::sync::Semaphore,
    by_hand: Mutex<HashMap<String, VecDeque<Instant>>>,
    /// Off while this node may still hold its configuration from before it
    /// was last stopped: what it made of a zone would take the place of what
    /// was done to it since.
    ready: std::sync::atomic::AtomicBool,
}

impl ZoneCheck {
    pub fn new(store: Arc<Store>, parent: Arc<dyn Parent>) -> Self {
        ZoneCheck { store, parent, slots: Mutex::default(), gate: tokio::sync::Semaphore::new(4), by_hand: Mutex::default(), ready: true.into() }
    }

    /// The names a parent may name for this zone: the fleet's, and those the
    /// zone was given when they were others.
    fn names(&self, z: &Zone) -> Vec<String> {
        public_names(self.store.name_servers().into_iter().chain(z.name_servers.iter().cloned()))
    }

    /// Whether `who` may ask for one more look now (counted when so).
    pub fn may_ask(&self, who: &str) -> bool {
        let mut by_hand = self.by_hand.lock().unwrap();
        if by_hand.len() > 1024 {
            by_hand.retain(|_, q| q.back().is_some_and(|t| t.elapsed() < BY_HAND_WITHIN));
        }
        let q = by_hand.entry(who.to_string()).or_default();
        while q.front().is_some_and(|t| t.elapsed() >= BY_HAND_WITHIN) {
            q.pop_front();
        }
        if q.len() >= BY_HAND {
            return false;
        }
        q.push_back(Instant::now());
        true
    }

    /// Look at a zone's delegation and act on it. One look per zone at a
    /// time; one younger than `memo` stands for this one. `None`: there is
    /// nothing to look at (no such zone, or none that is checked).
    pub async fn look(&self, zone_id: &str, memo: Duration) -> Option<Look> {
        let slot = {
            let mut slots = self.slots.lock().unwrap();
            if slots.len() > 4096 {
                slots.retain(|_, s| Arc::strong_count(s) > 1);
            }
            slots.entry(zone_id.to_string()).or_default().clone()
        };
        if !self.ready.load(std::sync::atomic::Ordering::Relaxed) {
            return Some(Look { at: chrono::Utc::now().timestamp(), result: Err("this node has just started: try again in a minute".into()) });
        }
        let mut last = slot.lock().await;
        if let Some((at, look)) = last.as_ref().filter(|(at, _)| at.elapsed() < memo) {
            let _ = at;
            return Some(look.clone());
        }
        let z = self.store.get_zone(zone_id).ok()?;
        let names = self.names(&z);
        if z.activation.as_ref().is_some_and(|a| a.skipped) {
            return None;
        }
        let _turn = self.gate.acquire().await.ok()?;
        let result = match z.kind.as_str() {
            "full" if !names.is_empty() => self.parent.names(&z.name, &names).await,
            "partial" if z.waiting() => self.parent.txt(&format!("{TXT_LABEL}.{}", z.name)).await,
            _ => return None,
        };
        let look = Look { at: chrono::Utc::now().timestamp(), result };
        if let Ok(seen) = &look.result {
            if let Err(e) = self.store.zone_seen_async(zone_id, names, seen.clone(), look.at).await {
                tracing::warn!("name servers of {}: cannot note what was found: {e:?}", z.name);
            }
        }
        *last = Some((Instant::now(), look.clone()));
        Some(look)
    }

    /// A look somebody asked for.
    pub async fn look_now(&self, zone_id: &str) -> Option<Look> {
        self.look(zone_id, MEMO).await
    }

    /// Hold back every look until `pulled` (this node has its peers' newest
    /// configuration), or until it is plain that none of them answers.
    pub fn wait_for(self: &Arc<Self>, pulled: Arc<std::sync::atomic::AtomicBool>) {
        use std::sync::atomic::Ordering::Relaxed;
        self.ready.store(false, Relaxed);
        let this = self.clone();
        tokio::spawn(async move {
            let started = Instant::now();
            while !pulled.load(Relaxed) && started.elapsed() < PULL_WITHIN {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            // (the other peers' answers to the first pull)
            tokio::time::sleep(Duration::from_secs(5)).await;
            this.ready.store(true, Relaxed);
        });
    }

    /// Look at what DNS queries point to, and as the fleet's leader at every
    /// zone in its turn.
    pub async fn run(self: Arc<Self>, leads: impl Fn() -> bool + Send + 'static) {
        let ready = || self.ready.load(std::sync::atomic::Ordering::Relaxed);
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        if ASKED.set(tx).is_err() {
            return;
        }
        let mut recent: VecDeque<Instant> = VecDeque::new();
        let mut seen_at: HashMap<String, Instant> = HashMap::new();
        let mut last: HashMap<String, i64> = HashMap::new();
        let mut round = tokio::time::interval(ROUND);
        round.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                id = rx.recv() => {
                    let Some(id) = id else { return };
                    recent.retain(|t| t.elapsed() < Duration::from_secs(60));
                    seen_at.retain(|_, t| t.elapsed() < MEMO_ASKED);
                    if recent.len() >= ASKED_PER_MINUTE || seen_at.contains_key(&id) || self.store.is_read_only() || !ready() {
                        continue;
                    }
                    // (a user's zone given up on is looked at only when its owner asks)
                    let now = chrono::Utc::now().timestamp();
                    if !self.store.get_zone(&id).is_ok_and(|z| z.waiting() && every(&z, now).is_some()) {
                        continue;
                    }
                    recent.push_back(Instant::now());
                    seen_at.insert(id.clone(), Instant::now());
                    let this = self.clone();
                    tokio::spawn(async move { this.look(&id, MEMO).await });
                }
                _ = round.tick() => {
                    // (slow parents: those of the last round are still being asked)
                    if self.store.is_read_only() || !ready() || !leads() || self.gate.available_permits() == 0 {
                        continue;
                    }
                    for id in due(&self.store.list_zones(), &mut last, chrono::Utc::now().timestamp()) {
                        let this = self.clone();
                        tokio::spawn(async move { this.look(&id, MEMO).await });
                    }
                }
            }
        }
    }
}

/// The zones whose turn it is, the waiting ones first; `last` is when each
/// was looked at (those a node has not looked at since it leads come first
/// of all, a few at a time).
fn due(zones: &[Zone], last: &mut HashMap<String, i64>, now: i64) -> Vec<String> {
    last.retain(|id, _| zones.iter().any(|z| &z.id == id));
    let mut turn: Vec<(bool, i64, &Zone)> = zones
        .iter()
        .filter_map(|z| {
            let every = every(z, now)?;
            let at = last.get(&z.id).copied().unwrap_or(0);
            (now - at >= every).then_some((!z.waiting(), at, z))
        })
        .collect();
    turn.sort_by(|a, b| (a.0, a.1, &a.2.name).cmp(&(b.0, b.1, &b.2.name)));
    let ids: Vec<String> = turn.into_iter().take(PER_ROUND).map(|(_, _, z)| z.id.clone()).collect();
    last.extend(ids.iter().map(|id| (id.clone(), now)));
    ids
}

#[cfg(test)]
pub(crate) mod tests;
