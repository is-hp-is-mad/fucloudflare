//! A WebSocket that breaks may come back. A rule that challenges every time
//! asks at each new connection, and a remote desktop loses its connection for
//! reasons that are not the visitor's: a node on the way installs a release,
//! the Wi-Fi drops. With `reconnect_seconds` on the rule, the browser whose
//! WebSocket was let in after a check may open it again for that long after
//! it broke, without another check.
//!
//! - The answer that accepts the WebSocket brings the browser a cookie
//!   ([`cookie_name`]), signed over the site, the rule, the browser and how
//!   long it may go on ([`CHAIN`] since the last check, however often it
//!   comes back). It says which node keeps the record, never where the visitor is.
//! - The record: the visitor's addresses (one of each family, the second
//!   filled by the first to bring it, as in crate::edge::passes, and handed on when it comes back; of an IPv6
//!   address the network alone, since a device changes the rest by itself),
//!   and whether the WebSocket is open or since when it is not. Whoever asks
//!   elsewhere, the node that keeps it is asked ([`REOPEN_HEADER`]).
//! - A WebSocket the visitor closed (its Close frame came first: "disconnect",
//!   the tab closed, the page loaded anew) is over: the next one is a new
//!   connection, with a check. (Unless another of the same browser broke just
//!   now: which of its tabs comes back cannot be told.)
//! - One that counts as open may be opened again too: a connection that broke
//!   on the visitor's side is noticed there first, here after up to a minute
//!   and a half.
//! - The records outlive the process: they are written to a file at each
//!   change, every [`BEAT`] and before a release takes over. What the file
//!   has as open ended when it was written last. (An accelerate node writes
//!   no file: what it knew is gone with a restart, and a check is due.)
//!
//! What a copied cookie is good for: the same as in the browser it was taken
//! from, that is with the same User-Agent and from the visitor's own network
//! (or, where they never came over the other address family, from the first
//! address of it that brings the cookie), while that WebSocket is open and
//! `reconnect_seconds` after, a day at most. Everything else (Access, the
//! other rules) asks as ever.

use super::passes::{Made, Said};
use super::waf::{unix_now, Waf};
use super::{Body, Edge};
use crate::expr::ReqInfo;
use crate::store::ZoneSnap;
use hyper::header::HeaderValue;
use hyper::{Request, Response};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use uuid::Uuid;

/// On what one node asks another: `<unix secs> <may or did> <record>
/// <visitor address> <reconnect_seconds> <signature>`.
pub(super) const REOPEN_HEADER: &str = "fucf-edge-reopen";
/// The longest `reconnect_seconds` of a rule.
pub const MAX_RECONNECT: u32 = 3600;
/// How long a check carries, however often the WebSocket comes back.
const CHAIN: u64 = 24 * 3600;
/// How far ahead the clock of the node that made the cookie may be.
const SKEW: u64 = 5;
/// The records are written down this often while there are any.
const BEAT: Duration = Duration::from_secs(30);
/// The most records: past it, a WebSocket that breaks needs a check.
const MAX_OPEN: usize = 50_000;
/// The most broken ones of one place once half of that is taken: the oldest go first.
const MAX_BROKEN: usize = 256;
/// How many WebSockets of a rule (one a tab) one browser's cookie names.
const MOST_BACKS: usize = 3;
/// Changes are written down together, this long after the first.
const SOON: Duration = Duration::from_secs(1);
/// A page whose WebSocket was refused waits this long for a node that does not say (it may be restarting).
const PATIENCE: Duration = Duration::from_secs(8);

/// The cookie that lets a rule's WebSocket come back.
pub fn cookie_name(rule_id: &str) -> String {
    super::waf::once_cookie_name(rule_id).replacen("fucf_once_", "fucf_back_", 1)
}

/// The part of an address that stays while its device keeps its place in
/// the network: the /64 of an IPv6 address.
fn place(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::from([s[0], s[1], s[2], s[3], 0, 0, 0, 0])
        }
        v4 => v4,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Record {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    v4: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    v6: Option<IpAddr>,
    /// Nobody comes back after this, whatever happened.
    until: u64,
    /// The rule's `reconnect_seconds` when it was let in.
    within: u32,
    /// Since when it is not open.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ended: Option<u64>,
}

impl Record {
    fn over(&self, now: u64) -> bool {
        self.until <= now || self.ended.is_some_and(|at| at + u64::from(self.within) <= now)
    }
}

#[derive(Default, Serialize, Deserialize)]
struct Written {
    /// Unix seconds.
    at: u64,
    open: HashMap<String, Record>,
}

/// What this node knows of the WebSockets it let in.
#[derive(Default)]
pub struct Reopen {
    open: Mutex<HashMap<Uuid, Record>>,
    path: OnceLock<PathBuf>,
    changed: tokio::sync::Notify,
    /// One write at a time.
    writing: Mutex<()>,
}

impl Reopen {
    /// Read what the process before wrote down, and write to the same file from now on.
    pub fn keep_in(&self, path: PathBuf) {
        let now = unix_now();
        let read = std::fs::read(&path).ok().and_then(|b| serde_json::from_slice::<Written>(&b).ok()).unwrap_or_default();
        let mut open = self.open.lock().unwrap();
        for (id, mut record) in read.open {
            // (a clock set back since: as if it had ended just now)
            record.ended = Some(record.ended.unwrap_or(read.at).min(now));
            if let Some(id) = Uuid::try_parse(&id).ok().filter(|_| !record.over(now)) {
                open.insert(id, record);
            }
        }
        let _ = self.path.set(path);
    }

    /// Write the records down.
    pub fn save(&self) {
        let Some(path) = self.path.get() else { return };
        let _one = self.writing.lock().unwrap();
        let written = {
            let (mut open, at) = (self.open.lock().unwrap(), unix_now());
            open.retain(|_, r| !r.over(at));
            if open.is_empty() && !path.exists() {
                return;
            }
            Written { at, open: open.iter().map(|(id, r)| (id.simple().to_string(), r.clone())).collect() }
        };
        let result = if written.open.is_empty() {
            std::fs::remove_file(path)
        } else {
            crate::auth::replace_private(path, &path.with_extension("json.tmp"), &serde_json::to_vec(&written).unwrap_or_default())
        };
        if let Err(e) = result {
            tracing::warn!("cannot save the open WebSockets to {}: {e}", path.display());
        }
    }

    /// Keep the file as things are.
    pub async fn keep_saving(self: Arc<Self>) {
        loop {
            let any = !self.open.lock().unwrap().is_empty();
            tokio::select! {
                _ = self.changed.notified() => tokio::time::sleep(SOON).await,
                _ = tokio::time::sleep(BEAT), if any => {}
            }
            let me = self.clone();
            let _ = tokio::task::spawn_blocking(move || me.save()).await;
        }
    }

    /// A WebSocket of the visitor at `ip` is let in.
    /// (`other`: their place in the other family, where the one before knew it.)
    fn begin(&self, ip: IpAddr, other: Option<IpAddr>, until: u64, within: u32) -> Option<Uuid> {
        let (id, now) = (Uuid::new_v4(), unix_now());
        let mut record = Record { v4: None, v6: None, until, within, ended: None };
        for ip in [other, Some(ip)].into_iter().flatten().map(place) {
            *if ip.is_ipv6() { &mut record.v6 } else { &mut record.v4 } = Some(ip);
        }
        let mut open = self.open.lock().unwrap();
        let ip = place(ip);
        if open.len() >= MAX_OPEN / 2 {
            let mut broken: Vec<(u64, Uuid)> = open.iter().filter(|(_, r)| [r.v4, r.v6].contains(&Some(ip))).filter_map(|(id, r)| Some((r.ended?, *id))).collect();
            broken.sort_unstable();
            for (_, id) in broken.iter().rev().skip(MAX_BROKEN) {
                open.remove(id);
            }
        }
        if open.len() >= MAX_OPEN {
            open.retain(|_, r| !r.over(now));
        }
        if open.len() >= MAX_OPEN {
            return None;
        }
        open.insert(id, record);
        drop(open);
        self.changed.notify_one();
        Some(id)
    }

    /// It ended: by the visitor's own doing, or not.
    fn end(&self, id: Uuid, on_purpose: bool) {
        let mut open = self.open.lock().unwrap();
        if on_purpose {
            open.remove(&id);
        } else if let Some(record) = open.get_mut(&id) {
            record.ended.get_or_insert_with(unix_now);
        }
        drop(open);
        self.changed.notify_one();
    }

    #[cfg(test)]
    pub fn forget(&self, id: Uuid) {
        self.end(id, true);
    }

    /// May the visitor at `ip` open it again, `within` seconds after it broke? With
    /// a yes, their place in the other family.
    fn may(&self, id: Uuid, ip: IpAddr, within: u32) -> (Said, Option<IpAddr>) {
        let (mut open, now, ip) = (self.open.lock().unwrap(), unix_now(), place(ip));
        let Some(record) = open.get_mut(&id).filter(|r| !r.over(now)) else { return (Said::Unknown, None) };
        if record.ended.is_some_and(|at| at + u64::from(within) <= now) {
            return (Said::No, None);
        }
        let (slot, other) = if ip.is_ipv6() { (&mut record.v6, record.v4) } else { (&mut record.v4, record.v6) };
        if *slot.get_or_insert(ip) == ip { (if record.ended.is_some() { Said::Yes } else { Said::Open }, other) } else { (Said::No, None) }
    }

    /// Another took its place: a broken one is done with. (One that counts
    /// as open may be another tab's: its browser holds the newer cookie of the two.)
    fn did(&self, id: Uuid) {
        let mut open = self.open.lock().unwrap();
        if open.get(&id).is_some_and(|r| r.ended.is_some()) {
            open.remove(&id);
            drop(open);
            self.changed.notify_one();
        }
    }
}

/// A WebSocket's record while it is open: however it ends, that is written down.
pub(super) struct Open {
    waf: Arc<Waf>,
    ids: Vec<Uuid>,
    on_purpose: bool,
}

impl Open {
    pub(super) fn ended(mut self, on_purpose: bool) {
        self.on_purpose = on_purpose;
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        for id in &self.ids {
            self.waf.reopen.end(*id, self.on_purpose);
        }
    }
}

/// A cookie of a request, its signature checked.
#[derive(Debug, Clone, PartialEq)]
pub struct Back {
    pub rule: String,
    pub made: Made,
    /// How long the check that began it carries.
    pub until: u64,
    /// The visitor's place in the other family, as the node that keeps the record says.
    pub other: Option<IpAddr>,
    /// This request comes back to it (else it is another tab's).
    pub used: bool,
    /// It still counts as open: it may be another tab's all the same.
    pub open: bool,
}

impl Waf {
    fn back_data(zone_id: &str, rule_id: &str, ua: &str, until: u64, says: &str) -> String {
        format!("fcf-back|{zone_id}|{rule_id}|{}|{until}|{says}", super::challenge::ua_digest(ua))
    }

    fn back_token(&self, zone_id: &str, rule_id: &str, ua: &str, until: u64, made: &Made) -> String {
        let says = made.text();
        format!("{until}.{says}.{}", self.mac(&Self::back_data(zone_id, rule_id, ua, until, &says)))
    }

    /// The cookies of the rule that the request carries, signed and in time.
    fn backs(&self, zone_id: &str, rule_id: &str, info: &ReqInfo) -> Vec<Back> {
        let (name, now, ua) = (cookie_name(rule_id), unix_now(), info.header("user-agent"));
        info.header("cookie")
            .split(';')
            .filter_map(|c| c.trim().strip_prefix(name.as_str())?.strip_prefix('='))
            .flat_map(|value| value.split('~'))
            .take(super::waf::MOST_TOKENS)
            .filter_map(|token| {
                let mut parts = token.splitn(3, '.');
                let (until, says, mac) = (parts.next()?, parts.next()?, parts.next()?);
                let until = until.parse::<u64>().ok().filter(|u| *u > now && *u <= now + CHAIN + SKEW)?;
                if !self.mac_ok(&Self::back_data(zone_id, rule_id, ua, until, says), mac) {
                    return None;
                }
                Some(Back { rule: rule_id.to_string(), made: Made::read(says)?, until, other: None, used: false, open: false })
            })
            .collect()
    }
}

impl Edge {
    /// The rule stopped a WebSocket for want of a check. Does the browser
    /// come back to one that broke? Nothing is used up by asking.
    /// `patient`: wait for the node that knows, if it does not say at once.
    pub(super) async fn comes_back(&self, zone: &ZoneSnap, rule: &str, info: &ReqInfo, patient: bool) -> Option<Back> {
        let within = zone.firewall.iter().find(|(r, _)| r.meta.id == rule).map_or(0, |(r, _)| r.reconnect_seconds);
        if within == 0 || !info.header("upgrade").eq_ignore_ascii_case("websocket") {
            return None;
        }
        let ip = info.ip?;
        let give_up = tokio::time::Instant::now() + PATIENCE;
        // one that broke, before one that may be another tab's
        let mut open = None;
        for mut back in self.waf.backs(&zone.zone.id, rule, info) {
            loop {
                let said = self.ask_keeper(zone, &back.made, ip, within, patient).await;
                if let Some((yes @ (Said::Yes | Said::Open), other)) = said {
                    (back.used, back.open, back.other) = (true, yes == Said::Open, other);
                    if !back.open {
                        return Some(back);
                    }
                    open.get_or_insert(back);
                    break;
                }
                // (it said no, or knows nothing of it: a check it is)
                if said.is_some() || !patient || tokio::time::Instant::now() >= give_up {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
        open
    }

    /// Such a rule lets the request in: note what [`Edge::let_in`] needs, as
    /// the browser sent it (the zone's rules may change its headers yet).
    pub(super) fn note_tabs(&self, zone: &ZoneSnap, rule: &str, info: &mut ReqInfo) {
        if !zone.firewall.iter().any(|(r, _)| r.meta.id == rule && r.reconnect_seconds > 0) {
            return;
        }
        for back in self.waf.backs(&zone.zone.id, rule, info) {
            if !info.backs.iter().any(|b| b.made == back.made) {
                info.backs.push(back);
            }
        }
        info.sent_ua = info.header("user-agent").to_string();
    }

    /// A WebSocket was accepted that such a rule had let in: the record of
    /// it, and the cookies its browser may come back with.
    pub(super) fn let_in(&self, zone: &ZoneSnap, info: &ReqInfo) -> Option<(Open, Vec<HeaderValue>)> {
        let ip = info.ip?;
        let (mut open, mut cookies) = (Open { waf: self.waf.clone(), ids: Vec::new(), on_purpose: false }, Vec::new());
        for (rule, _) in zone.firewall.iter().filter(|(r, _)| r.reconnect_seconds > 0 && info.passes.contains(&r.meta.id)) {
            let back = info.backs.iter().find(|b| b.used && b.rule == rule.meta.id);
            let until = back.map_or(unix_now() + CHAIN, |b| b.until);
            let Some(id) = self.waf.reopen.begin(ip, back.and_then(|b| b.other).or(info.other_ip), until, rule.reconnect_seconds) else { continue };
            open.ids.push(id);
            let made = Made { id, node: self.waf.node_mark(&self.me()), v6: ip.is_ipv6() };
            let mut value = self.waf.back_token(&zone.zone.id, &rule.meta.id, &info.sent_ua, until, &made);
            // (another tab may have one open: its place in the cookie stays)
            for other in info.backs.iter().filter(|b| b.rule == rule.meta.id && (!b.used || b.open)).take(MOST_BACKS - 1) {
                value.push('~');
                value.push_str(&self.waf.back_token(&zone.zone.id, &rule.meta.id, &info.sent_ua, other.until, &other.made));
            }
            let secure = if info.ssl { "; Secure" } else { "" };
            let cookie = format!("{}={value}; Path=/; Max-Age={}; HttpOnly; SameSite=Lax{secure}", cookie_name(&rule.meta.id), until.saturating_sub(unix_now()));
            cookies.extend(HeaderValue::from_str(&cookie));
        }
        (!open.ids.is_empty()).then_some((open, cookies))
    }

    /// The WebSockets that broke, and that the one just accepted takes the place of, are done with.
    pub(super) fn came_back(self: &Arc<Self>, zone: &ZoneSnap, ip: Option<IpAddr>, backs: Vec<Back>) {
        let Some(ip) = ip else { return };
        for back in backs.into_iter().filter(|b| b.used && !b.open) {
            if self.waf.is_node(&back.made.node, &self.me()) {
                self.waf.reopen.did(back.made.id);
                continue;
            }
            let (edge, name) = (self.clone(), zone.zone.name.clone());
            tokio::spawn(async move { edge.ask_keeper_at(&name, &back.made, "did", ip, 0).await });
        }
    }

    /// [`Reopen::may`] of the node that keeps the record; `None`: it did not
    /// say (nor is asked again for a while, unless `patient`).
    async fn ask_keeper(&self, zone: &ZoneSnap, made: &Made, ip: IpAddr, within: u32, patient: bool) -> Option<(Said, Option<IpAddr>)> {
        if self.waf.is_node(&made.node, &self.me()) {
            return Some(self.waf.reopen.may(made.id, ip, within));
        }
        // (a node that is no more)
        let Some((node, _)) = self.maker_of(made) else { return Some((Said::Unknown, None)) };
        if !patient && self.waf.passes.missed_lately(&node) {
            return None;
        }
        let said = self.ask_keeper_at(&zone.zone.name, made, "may", ip, within).await;
        match said {
            None => self.waf.passes.miss(&node),
            Some(_) => self.waf.passes.answers(&node),
        }
        said
    }

    /// `None`: it did not say.
    async fn ask_keeper_at(&self, zone_name: &str, made: &Made, what: &str, ip: IpAddr, within: u32) -> Option<(Said, Option<IpAddr>)> {
        let (_, addr) = self.maker_of(made)?;
        let f = [super::tunnel::unix().to_string(), what.to_string(), made.id.simple().to_string(), ip.to_string(), within.to_string()];
        let signature = super::tunnel::sign(self.tunnels.key2.get()?, &["edge-reopen", &f[0], &f[1], &f[2], &f[3], &f[4]]);
        self.ask_node(addr, zone_name, REOPEN_HEADER, format!("{} {signature}", f.join(" "))).await
    }

    /// Another node asks about a WebSocket this one let in ([`REOPEN_HEADER`]):
    /// as [`Edge::pass_asked`].
    pub(super) fn reopen_asked(&self, from: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        let value = req.headers_mut().remove(REOPEN_HEADER)?;
        let f: Vec<&str> = value.to_str().ok()?.split(' ').collect();
        let [at, what, id, ip, within, signature] = f.as_slice() else { return None };
        if !self.asked_by_node(from, at, &["edge-reopen", at, what, id, ip, within], signature) {
            tracing::warn!(client = %from, "a question about a WebSocket that does not verify: ignored");
            return None;
        }
        let (id, ip) = (Uuid::try_parse(id).ok()?, ip.parse().ok()?);
        let (said, other) = match *what {
            "may" => self.waf.reopen.may(id, ip, within.parse().ok()?),
            "did" => {
                self.waf.reopen.did(id);
                (Said::Yes, None)
            }
            _ => return None,
        };
        Some(said.answer(other))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn may(r: &Reopen, id: Uuid, ip: IpAddr, within: u32) -> Said {
        match r.may(id, ip, within).0 {
            Said::Open => Said::Yes,
            said => said,
        }
    }

    #[test]
    fn who_may_open_it_again() {
        let (r, later) = (Reopen::default(), unix_now() + 1000);
        let id = r.begin(ip("2001:db8:1:2::7"), None, later, 700).unwrap();
        // open as far as this node knows: its visitor may have lost it already
        assert_eq!(may(&r, id, ip("2001:db8:1:2::7"), 600), Said::Yes);
        assert_eq!(may(&r, id, ip("2001:db8:1:2:aaaa::9"), 600), Said::Yes, "the device took another address in its network");
        assert_eq!(may(&r, id, ip("2001:db8:1:3::7"), 600), Said::No, "another network");
        // the other family: whoever comes first
        assert_eq!((may(&r, id, ip("198.51.100.7"), 600), may(&r, id, ip("198.51.100.8"), 600)), (Said::Yes, Said::No));
        // (and the next one knows it from the start)
        assert_eq!(r.may(id, ip("2001:db8:1:2::7"), 600), (Said::Open, Some(ip("198.51.100.7"))));
        let after = r.begin(ip("2001:db8:1:2::7"), Some(ip("198.51.100.7")), later, 700).unwrap();
        assert_eq!((may(&r, after, ip("198.51.100.8"), 600), may(&r, after, ip("198.51.100.7"), 600)), (Said::No, Said::Yes));
        // broken: for so long
        r.end(id, false);
        assert_eq!((may(&r, id, ip("198.51.100.7"), 600), may(&r, id, ip("198.51.100.8"), 600)), (Said::Yes, Said::No));
        r.open.lock().unwrap().get_mut(&id).unwrap().ended = Some(unix_now() - 600);
        assert_eq!((may(&r, id, ip("198.51.100.7"), 600), may(&r, id, ip("198.51.100.7"), 700)), (Said::No, Said::Yes));
        // another took its place
        r.did(id);
        assert_eq!(may(&r, id, ip("198.51.100.7"), 700), Said::Unknown);
        // closed by the visitor
        let id = r.begin(ip("198.51.100.7"), None, later, 700).unwrap();
        r.did(id);
        assert_eq!(may(&r, id, ip("198.51.100.7"), 600), Said::Yes, "still open: not done with");
        r.end(id, true);
        assert_eq!(may(&r, id, ip("198.51.100.7"), 600), Said::Unknown);
        // the check it began with is too long ago
        let id = r.begin(ip("198.51.100.7"), None, unix_now(), 700).unwrap();
        assert_eq!(may(&r, id, ip("198.51.100.7"), 600), Said::Unknown);
    }

    #[test]
    fn what_was_open_is_known_to_the_next_process() {
        let dir = std::env::temp_dir().join(format!("fucf-reopen-{}", Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("websockets.json");
        let (r, at) = (Reopen::default(), ip("198.51.100.7"));
        r.keep_in(path.clone());
        r.save();
        assert!(!path.exists(), "nothing to write down");
        let (open, broken, closed) = (r.begin(at, None, unix_now() + 1000, 700).unwrap(), r.begin(at, None, unix_now() + 1000, 700).unwrap(), r.begin(at, None, unix_now() + 1000, 700).unwrap());
        r.end(broken, false);
        r.end(closed, true);
        r.save();
        let next = Reopen::default();
        next.keep_in(path.clone());
        assert_eq!([open, broken, closed].map(|id| may(&next, id, at, 600)), [Said::Yes, Said::Yes, Said::Unknown]);
        // killed, and started again after a while: open ones ended when it last wrote
        let mut old: Written = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        old.at -= 650;
        std::fs::write(&path, serde_json::to_vec(&old).unwrap()).unwrap();
        let next = Reopen::default();
        next.keep_in(path.clone());
        assert_eq!((may(&next, open, at, 600), may(&next, open, at, 900), may(&next, broken, at, 600)), (Said::No, Said::Yes, Said::Yes));
        // nobody left: no file; and one that cannot be read is as none
        next.open.lock().unwrap().clear();
        next.save();
        assert!(!path.exists());
        std::fs::write(&path, b"{\"at\":").unwrap();
        Reopen::default().keep_in(path);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn one_place_does_not_fill_it() {
        let (r, later) = (Reopen::default(), unix_now() + 1000);
        let (mine, other) = (ip("198.51.100.7"), ip("198.51.100.8"));
        let (open, theirs) = (r.begin(mine, None, later, 700).unwrap(), r.begin(other, None, later, 700).unwrap());
        r.end(theirs, false);
        let mut broken = Vec::new();
        for _ in 0..MAX_BROKEN + 50 {
            broken.push(r.begin(mine, None, later, 700).unwrap());
            r.end(broken[broken.len() - 1], false);
        }
        assert!(broken.iter().all(|id| may(&r, *id, mine, 600) == Said::Yes), "an office behind one address");
        let one = r.open.lock().unwrap()[&broken[0]].clone();
        r.open.lock().unwrap().extend((0..MAX_OPEN / 2).map(|_| (Uuid::new_v4(), one.clone())));
        r.begin(mine, None, later, 700).unwrap();
        assert_eq!(r.open.lock().unwrap().len(), MAX_BROKEN + 3);
        assert_eq!((may(&r, open, mine, 600), may(&r, theirs, other, 600)), (Said::Yes, Said::Yes));
    }
}
