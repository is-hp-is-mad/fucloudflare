//! One pass, two addresses. A visitor on a network with IPv4 and IPv6 comes
//! by both: the pages of a site over HTTP/3 on one, its WebSocket over TCP on
//! the other, to another node even. What a human check gives them
//! (crate::edge::waf: the clearance, and the pass for one request of a rule
//! that challenges every time) is tied to an address, so it has two places,
//! one for each family. The address the check was passed from fills its own;
//! the first request that brings the pass over the other family fills the
//! other. From then on both are fixed.
//!
//! - Who holds the places: the node that made the pass, in memory. The pass
//!   names it by eight digits of a MAC of its name, so it tells a visitor
//!   nothing about the node. The address the check was passed from is in the
//!   signature of the pass: any node checks that one alone.
//! - A request from the other family: the node it reached asks the one that
//!   made the pass ([`Edge::pass_asked`]), which fills the place or says no.
//!   Whichever node asks first wins. A lasting pass is asked about once: a
//!   place never changes, so the answer is kept.
//! - A pass for one request is used up there too: a request from its first
//!   address that reaches another node is asked about as well, or the same
//!   pass would do once on every node. (The page's own request mostly goes
//!   down the connection the check was passed on, to the very node that made
//!   the pass, and waits for nobody.)
//! - When that node does not say (gone, restarted since, too slow, of an
//!   older build), the other family is refused and the visitor gets a new
//!   check; the first address is taken as it was before there were two
//!   places: once on each node.
//! - A page on the first address, whose WebSocket was turned away on the
//!   other, asks what is in the way, and nothing is, from where it asks: the
//!   node that made the pass then says whether it turned the other address
//!   away, or does not know the pass any more ([`LOOK`]), and the page gets
//!   a new check.
//! - The ask: a `POST` over TLS pinned to the relay identity (crate::edge::tls),
//!   with [`ASK_HEADER`] signed with the edge secret's key, which full and
//!   accelerate nodes hold alike. It is answered before anything else of the
//!   edge sees it, an accelerate node's list of host names included.
//!
//! A check begun on one family may be answered from the other (the browser
//! went from HTTP/3 to TCP in between): both places are filled then.

use super::tunnel::{sign, unix, verify, SIGNED_FOR};
use super::upstream::{Target, Tls};
use super::waf::{unix_now, Verdict};
use super::{full, Body, Edge};
use crate::expr::ReqInfo;
use crate::store::ZoneSnap;
use bytes::Bytes;
use hyper::header::HeaderValue;
use hyper::{Method, Request, Response};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use uuid::Uuid;

/// On what one node asks another about a pass: `<unix secs> <pass> <visitor
/// address, or [`LOOK`]> <signature>`.
pub(super) const ASK_HEADER: &str = "fucf-edge-pass";
/// On its answer: `yes`, `no` or `unknown`.
pub(super) const ANSWER_HEADER: &str = "fucf-edge-pass-answer";
/// Where it is asked: a node of an older build has nothing there.
/// With a yes: the visitor's address in the other family, where it is known.
pub(super) const OTHER_HEADER: &str = "fucf-edge-pass-other";
const ASK_PATH: &str = "/cdn-cgi/challenge-platform/pass";
/// Asked in place of an address: is all well with the pass? Uses nothing up.
const LOOK: &str = "-";
/// How long the answer to that is kept: a page asks at each socket it loses.
const LOOKED_FOR: Duration = Duration::from_secs(3);
/// How long the other node may take, a new connection to it included.
const ASK_WITHIN: Duration = Duration::from_secs(2);
/// A node that did not say is not asked again for this long, nor any about a pass it did not know.
const MISSED_FOR: Duration = Duration::from_secs(10);
/// The most passes remembered: past it, new ones have only their first address.
const MAX_PASSES: usize = 200_000;
/// After this many addresses that were not the one, a pass is not asked about any more.
const MAX_NOES: u8 = 5;
/// How long a request waits for another one that asks about the same pass, at most.
const TURN_WITHIN: Duration = Duration::from_millis(500);
const TURNS: usize = 256;

/// What the node that made a pass says of an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said {
    Yes,
    No,
    /// Of a WebSocket that may come back (crate::edge::reopen): yes, and it still counts as open.
    Open,
    /// It knows no such pass, or did not say.
    Unknown,
}

impl Said {
    /// What the node that was asked sends back ([`ANSWER_HEADER`]); `other` goes along with a yes.
    pub(super) fn answer(self, other: Option<IpAddr>) -> Response<Body> {
        let said = match self {
            Said::Yes => "yes",
            Said::No => "no",
            Said::Open => "open",
            Said::Unknown => "unknown",
        };
        let mut resp = Response::new(full(Bytes::new()));
        resp.headers_mut().insert(ANSWER_HEADER, HeaderValue::from_static(said));
        if let Some(v) = other.filter(|_| matches!(self, Said::Yes | Said::Open)).and_then(|ip| HeaderValue::from_str(&ip.to_string()).ok()) {
            resp.headers_mut().insert(OTHER_HEADER, v);
        }
        resp
    }
}

/// A pass this node made.
struct Issued {
    until: u64,
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
    /// Good for one request (and used).
    once: bool,
    used: bool,
    /// An address of the other family came after the one that has the place.
    turned_away: bool,
}

/// What was heard of a pass of another node (or this one's, a lasting one):
/// who holds its other place, who was told no, and when nobody knew it.
struct Heard {
    until: u64,
    ip: Option<IpAddr>,
    noes: u8,
    refused: Option<IpAddr>,
    unknown: Option<Instant>,
    /// The last answer to [`LOOK`].
    looked: Option<(Instant, Said)>,
}

pub struct Passes {
    issued: Mutex<HashMap<Uuid, Issued>>,
    heard: Mutex<HashMap<Uuid, Heard>>,
    /// The nodes that lately did not say.
    missed: Mutex<HashMap<String, Instant>>,
    /// One at a time asks about a pass: a page's requests come together.
    turns: Vec<tokio::sync::Mutex<()>>,
    /// How often another node was asked.
    #[cfg(test)]
    pub asked: std::sync::atomic::AtomicUsize,
}

impl Default for Passes {
    fn default() -> Self {
        Passes {
            issued: Mutex::default(),
            heard: Mutex::default(),
            missed: Mutex::default(),
            turns: (0..TURNS).map(|_| tokio::sync::Mutex::default()).collect(),
            #[cfg(test)]
            asked: Default::default(),
        }
    }
}

/// Room for one more, if there is any once what is over is gone.
fn room<T>(map: &mut HashMap<Uuid, T>, over: impl Fn(&T) -> bool) -> bool {
    if map.len() >= MAX_PASSES {
        map.retain(|_, v| !over(v));
    }
    map.len() < MAX_PASSES
}

impl Passes {
    /// Remember a pass made for the visitor at `ip`; `also`: their address
    /// in the other family, where the check showed it.
    pub fn issue(&self, ip: IpAddr, also: Option<IpAddr>, until: u64, once: bool) -> Uuid {
        let id = Uuid::new_v4();
        let mut pass = Issued { until, v4: None, v6: None, once, used: false, turned_away: false };
        for ip in [Some(ip), also].into_iter().flatten() {
            *if ip.is_ipv6() { &mut pass.v6 } else { &mut pass.v4 } = Some(ip);
        }
        let (mut issued, now) = (self.issued.lock().unwrap(), unix_now());
        if room(&mut issued, |p| p.until <= now) {
            issued.insert(id, pass);
        }
        id
    }

    /// The visitor at `ip` brings the pass: fills its place if that is empty,
    /// and uses the pass up if it is good for one request.
    pub fn claim(&self, id: Uuid, ip: IpAddr) -> Said {
        let mut issued = self.issued.lock().unwrap();
        let Some(pass) = issued.get_mut(&id).filter(|p| p.until > unix_now()) else { return Said::Unknown };
        if pass.used {
            return Said::No;
        }
        let place = if ip.is_ipv6() { &mut pass.v6 } else { &mut pass.v4 };
        if *place.get_or_insert(ip) != ip {
            pass.turned_away = true;
            return Said::No;
        }
        pass.used = pass.once;
        Said::Yes
    }

    /// The place of the pass that `ip`'s family does not fill.
    fn beside(&self, id: Uuid, ip: IpAddr) -> Option<IpAddr> {
        self.issued.lock().unwrap().get(&id).and_then(|p| if ip.is_ipv6() { p.v4 } else { p.v6 })
    }

    /// Is all well with the pass: known here, and nobody turned away ([`LOOK`])?
    pub fn look(&self, id: Uuid) -> Said {
        match self.issued.lock().unwrap().get(&id).filter(|p| p.until > unix_now()) {
            Some(pass) if pass.turned_away || pass.used => Said::No,
            Some(_) => Said::Yes,
            None => Said::Unknown,
        }
    }

    /// Whether `ip` holds the other place of the pass, as far as that was
    /// heard. (Where somebody else is known to hold it, the node that made
    /// the pass is still told of a new address, a few times: see [`LOOK`].)
    pub fn heard(&self, id: Uuid, ip: IpAddr) -> Option<bool> {
        let heard = self.heard.lock().unwrap();
        let h = heard.get(&id)?;
        let not_known = || h.unknown.is_some_and(|at| at.elapsed() < MISSED_FOR);
        if h.ip == Some(ip) {
            return Some(true);
        }
        (h.noes >= MAX_NOES || h.refused == Some(ip) || not_known()).then_some(false)
    }

    /// Whether the node that made the pass said no to `ip` before.
    fn refused(&self, id: Uuid, ip: IpAddr) -> bool {
        self.heard.lock().unwrap().get(&id).is_some_and(|h| h.refused == Some(ip))
    }

    fn hear(&self, id: Uuid, ip: IpAddr, said: Said, until: u64) {
        let (mut heard, now) = (self.heard.lock().unwrap(), unix_now());
        if !heard.contains_key(&id) && !room(&mut heard, |h| h.until <= now) {
            return;
        }
        let h = heard.entry(id).or_insert(Heard { until, ip: None, noes: 0, refused: None, unknown: None, looked: None });
        match said {
            Said::Yes | Said::Open => (h.ip, h.unknown) = (Some(ip), None),
            Said::No => (h.noes, h.refused) = (h.noes.saturating_add(1), Some(ip)),
            Said::Unknown => h.unknown = Some(Instant::now()),
        }
    }

    /// The answer to [`LOOK`] of a moment ago.
    fn looked(&self, id: Uuid) -> Option<Said> {
        let (at, said) = self.heard.lock().unwrap().get(&id)?.looked?;
        (at.elapsed() < LOOKED_FOR).then_some(said)
    }

    fn look_heard(&self, id: Uuid, said: Said, until: u64) {
        let (mut heard, now) = (self.heard.lock().unwrap(), unix_now());
        if heard.contains_key(&id) || room(&mut heard, |h| h.until <= now) {
            heard.entry(id).or_insert(Heard { until, ip: None, noes: 0, refused: None, unknown: None, looked: None }).looked = Some((Instant::now(), said));
        }
    }

    pub(super) fn missed_lately(&self, node: &str) -> bool {
        self.missed.lock().unwrap().get(node).is_some_and(|at| at.elapsed() < MISSED_FOR)
    }

    pub(super) fn miss(&self, node: &str) {
        self.missed.lock().unwrap().insert(node.to_string(), Instant::now());
    }

    /// It answers again.
    pub(super) fn answers(&self, node: &str) {
        self.missed.lock().unwrap().remove(node);
    }

    #[cfg(test)]
    pub fn forget_misses(&self) {
        self.missed.lock().unwrap().clear();
        self.heard.lock().unwrap().values_mut().for_each(|h| (h.unknown, h.looked) = (None, None));
    }
}

impl Edge {
    /// The rules stopped the request for want of a pass. Does it carry one
    /// that takes more than a look at its signature? The rules are then to be
    /// run again: they find it (`info.passes`, or what was heard of it).
    pub(super) async fn has_pass(&self, zone: &ZoneSnap, info: &mut ReqInfo, stopped: &Verdict) -> bool {
        match stopped {
            Verdict::Challenge { once: Some(rule), .. } if !info.passes.contains(rule) => {
                if let Some(other) = self.once_pass(zone, rule, info).await {
                    info.other_ip = info.other_ip.or(other);
                } else if let Some(back) = self.comes_back(zone, rule, info, false).await {
                    // (a WebSocket that broke, see crate::edge::reopen)
                    info.backs.push(back);
                } else {
                    return false;
                }
                info.passes.push(rule.clone());
                self.note_tabs(zone, rule, info);
                true
            }
            Verdict::Challenge { click, once: None } => self.other_address(zone, info, *click).await,
            Verdict::Block { rule_id } if rule_id == "bot_fight" => self.other_address(zone, info, false).await,
            _ => false,
        }
    }

    /// Does the request carry an unused pass of a rule that challenges every
    /// time? It is used up with this. (`Some`: yes, and the visitor's
    /// address in the other family, where the pass knows it.)
    async fn once_pass(&self, zone: &ZoneSnap, rule: &str, info: &ReqInfo) -> Option<Option<IpAddr>> {
        let ip = info.ip?;
        let passes = &self.waf.passes;
        for pass in self.waf.once_passes(&zone.zone.id, rule, info) {
            if self.waf.once_spent.contains(&pass.key) {
                continue;
            }
            let (said, other) = match &pass.made {
                // (its browser sends it on for two minutes after it was used: not asked about each time)
                Some(made) if passes.refused(made.id, ip) || !pass.first_address && passes.heard(made.id, ip) == Some(false) => (Said::No, None),
                Some(made) => {
                    let (said, other) = self.bring(zone, made, Some(ip)).await;
                    if said != Said::Yes {
                        passes.hear(made.id, ip, said, pass.until);
                    }
                    (said, other)
                }
                None => (Said::Unknown, None),
            };
            let good = said == Said::Yes || said == Said::Unknown && pass.first_address;
            if good && self.waf.once_spent.first_use(&pass.key, pass.until, unix_now()) == super::widget::Use::First {
                return Some(other);
            }
        }
        None
    }

    /// Does the request carry a clearance of this grade (`click`: the one
    /// with a click) earned over the other family, by the same visitor?
    pub(super) async fn other_address(&self, zone: &ZoneSnap, info: &ReqInfo, click: bool) -> bool {
        let Some(ip) = info.ip else { return false };
        let passes = &self.waf.passes;
        for (made, until) in self.waf.pairs(&zone.zone.id, info, click) {
            // (another request may be asking just now; who waited long enough asks as well)
            let _turn = match passes.heard(made.id, ip) {
                None => tokio::time::timeout(TURN_WITHIN, passes.turns[made.id.as_bytes()[0] as usize % TURNS].lock()).await,
                Some(true) => return true,
                Some(false) => continue,
            };
            let said = match passes.heard(made.id, ip) {
                None => self.claim(zone, &made, ip).await,
                Some(true) => return true,
                Some(false) => continue,
            };
            passes.hear(made.id, ip, said, until);
            if said == Said::Yes {
                return true;
            }
        }
        false
    }

    /// A page asks why its request was refused, and as far as its own address
    /// goes nothing is in the way: did its clearance (of the grade it takes)
    /// fail the visitor's other address? Then a new check is due.
    pub(super) async fn pair_failed(&self, zone: &ZoneSnap, info: &ReqInfo, click: bool) -> bool {
        let passes = &self.waf.passes;
        for (made, until) in self.waf.pair_tokens(&zone.zone.id, info, click) {
            let said = match passes.looked(made.id) {
                Some(said) => said,
                None => {
                    let (said, _) = self.bring(zone, &made, None).await;
                    passes.look_heard(made.id, said, until);
                    said
                }
            };
            if said == Said::Yes {
                return false;
            }
        }
        true
    }

    /// This request's passes for one request were used up here, and another
    /// node now gets it whole and looks for them: new ones in their place.
    /// (`headers`: as the visitor sent them.)
    pub(super) fn renew_passes(&self, zone_id: &str, info: &ReqInfo, headers: &mut hyper::HeaderMap) {
        let (Some(ip), false) = (info.ip, info.passes.is_empty()) else { return };
        // (bytes: a site's own cookies may hold anything)
        let sent = |name: hyper::header::HeaderName| headers.get(name).map(|v| v.as_bytes().to_vec()).unwrap_or_default();
        let (me, ua) = (self.me(), sent(hyper::header::USER_AGENT));
        let mut cookies: Vec<Vec<u8>> = sent(hyper::header::COOKIE).split(|b| *b == b';').map(|c| c.trim_ascii().to_vec()).filter(|c| !c.is_empty()).collect();
        for rule in &info.passes {
            let (name, value) = self.waf.once_cookie(zone_id, rule, ip, None, &String::from_utf8_lossy(&ua), &me);
            cookies.retain(|c| c.strip_prefix(name.as_bytes()).is_none_or(|rest| !rest.starts_with(b"=")));
            cookies.push(format!("{name}={value}").into_bytes());
        }
        if let Ok(v) = HeaderValue::from_bytes(&cookies.join(&b"; "[..])) {
            headers.insert(hyper::header::COOKIE, v);
        }
    }

    /// Bring a pass before the node that made it: this one, or the one asked.
    async fn claim(&self, zone: &ZoneSnap, made: &Made, ip: IpAddr) -> Said {
        self.bring(zone, made, Some(ip)).await.0
    }

    /// The same, with the visitor's address in the other family where it is
    /// known; without an address, only [`LOOK`].
    async fn bring(&self, zone: &ZoneSnap, made: &Made, ip: Option<IpAddr>) -> (Said, Option<IpAddr>) {
        if self.waf.is_node(&made.node, &self.me()) {
            let passes = &self.waf.passes;
            return ip.map_or_else(|| (passes.look(made.id), None), |ip| (passes.claim(made.id, ip), passes.beside(made.id, ip)));
        }
        let Some((node, addr)) = self.maker_of(made) else { return (Said::Unknown, None) };
        if self.waf.passes.missed_lately(&node) || self.tunnels.health.get().is_some_and(|h| !h.is_up(&node)) {
            return (Said::Unknown, None);
        }
        match self.ask_maker(addr, &zone.zone.name, made.id, ip).await {
            Some(said) => said,
            None => {
                tracing::info!(node, "a node did not say whether a pass of its is good");
                self.waf.passes.miss(&node);
                (Said::Unknown, None)
            }
        }
    }

    /// The node of the fleet that a pass names, and where it is reached.
    pub(super) fn maker_of(&self, made: &Made) -> Option<(String, SocketAddr)> {
        let node = self.store.snapshot().nodes.iter().map(|n| n.name.to_ascii_lowercase()).find(|n| self.waf.is_node(&made.node, n))?;
        let addr = self.node_addr(&node)?;
        Some((node, addr))
    }

    async fn ask_maker(&self, addr: SocketAddr, name: &str, id: Uuid, ip: Option<IpAddr>) -> Option<(Said, Option<IpAddr>)> {
        #[cfg(test)]
        self.waf.passes.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (now, id, ip) = (unix().to_string(), id.simple().to_string(), ip.map_or(LOOK.to_string(), |ip| ip.to_string()));
        let signature = sign(self.tunnels.key2.get()?, &["edge-pass", &now, &id, &ip]);
        self.ask_node(addr, name, ASK_HEADER, format!("{now} {id} {ip} {signature}")).await
    }

    /// Ask another node something it answers with [`ANSWER_HEADER`] (and [`OTHER_HEADER`]); `None`: it did not say.
    /// `name`: the zone's, for the handshake. (Not the name the visitor asked
    /// for: some that a wildcard record takes no handshake can carry, and
    /// this node would then pass for one that does not say.)
    pub(super) async fn ask_node(&self, addr: SocketAddr, name: &str, header: &'static str, value: String) -> Option<(Said, Option<IpAddr>)> {
        let target = Target {
            host: addr.ip().to_string(),
            alternates: Vec::new(),
            twin: None,
            port: addr.port(),
            // only to a node that shows the fleet's relay identity
            tls: Tls::Pinned,
            sni: name.to_string(),
            host_header: name.to_string(),
            h2: false,
            h2_offer: true,
            block_private_ips: false,
            block_fleet: false,
            relay: vec![(header, value)],
            upper_tier: false,
        };
        let req = Request::builder().method(Method::POST).uri(ASK_PATH).body(full(Bytes::new())).ok()?;
        let sent = tokio::time::timeout(ASK_WITHIN, self.upstream.send(&target, req)).await.ok()?;
        let resp = sent.map_err(|e| tracing::debug!("asking about a pass: {e:?}")).ok()?;
        let said = match resp.headers().get(ANSWER_HEADER)?.as_bytes() {
            b"yes" => Said::Yes,
            b"no" => Said::No,
            b"open" => Said::Open,
            b"unknown" => Said::Unknown,
            _ => return None,
        };
        Some((said, resp.headers().get(OTHER_HEADER).and_then(|v| v.to_str().ok()?.parse().ok())))
    }

    /// Another node asks about a pass this one made ([`ASK_HEADER`]): the
    /// answer, once the header checks out (from a node of the fleet, fresh,
    /// signed). `None` otherwise: the header is gone and the request goes on
    /// as any other.
    pub(super) fn pass_asked(&self, from: IpAddr, req: &mut Request<Body>) -> Option<Response<Body>> {
        let value = req.headers_mut().remove(ASK_HEADER)?;
        let f: Vec<&str> = value.to_str().ok()?.split(' ').collect();
        let [at, id, ip, signature] = f.as_slice() else { return None };
        if !self.asked_by_node(from, at, &["edge-pass", at, id, ip], signature) {
            tracing::warn!(client = %from, "a question about a pass that does not verify: ignored");
            return None;
        }
        let id = Uuid::try_parse(id).ok()?;
        let (said, other) = match *ip {
            LOOK => (self.waf.passes.look(id), None),
            ip => {
                let ip = ip.parse().ok()?;
                (self.waf.passes.claim(id, ip), self.waf.passes.beside(id, ip))
            }
        };
        Some(said.answer(other))
    }

    /// Does the question come from a node of the fleet, fresh and signed?
    pub(super) fn asked_by_node(&self, from: IpAddr, at: &str, signed: &[&str], signature: &str) -> bool {
        let fresh = at.parse::<i64>().is_ok_and(|t| (unix() - t).abs() <= SIGNED_FOR);
        fresh && super::cgi::is_fucf_node(from, &self.store.snapshot().nodes) && self.tunnels.key2.get().is_some_and(|key| verify(key, signed, signature))
    }
}

/// What a pass says of itself: its number, the node that made it (as
/// `Waf::node_mark` names it) and the family it was earned over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Made {
    pub id: Uuid,
    pub node: String,
    pub v6: bool,
}

impl Made {
    /// `<number>-<node>-<4 or 6>`, as it goes into a cookie.
    pub fn text(&self) -> String {
        format!("{}-{}-{}", self.id.simple(), self.node, if self.v6 { '6' } else { '4' })
    }

    pub fn read(text: &str) -> Option<Made> {
        let mut parts = text.splitn(3, '-');
        let (id, node, family) = (parts.next()?, parts.next()?, parts.next()?);
        let v6 = match family {
            "4" => false,
            "6" => true,
            _ => return None,
        };
        Some(Made { id: Uuid::try_parse(id).ok()?, node: node.to_string(), v6 })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_to_bring_a_pass_over_the_other_family_has_it() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let (p, later) = (Passes::default(), unix_now() + 60);
        let id = p.issue(ip("198.51.100.7"), None, later, false);
        assert_eq!(p.claim(id, ip("198.51.100.8")), Said::No, "its first place was filled when it was made");
        assert_eq!(p.claim(id, ip("2001:db8::7")), Said::Yes);
        assert_eq!(p.claim(id, ip("2001:db8::8")), Said::No);
        assert_eq!((p.claim(id, ip("2001:db8::7")), p.claim(id, ip("198.51.100.7"))), (Said::Yes, Said::Yes), "a lasting one is not used up");
        // good for one request: whoever comes first, over whichever family
        let once = p.issue(ip("198.51.100.7"), None, later, true);
        assert_eq!(p.claim(once, ip("198.51.100.8")), Said::No, "a wrong address uses nothing up");
        assert_eq!((p.claim(once, ip("2001:db8::7")), p.claim(once, ip("2001:db8::7")), p.claim(once, ip("198.51.100.7"))), (Said::Yes, Said::No, Said::No));
        // both places filled by the check itself
        let both = p.issue(ip("2001:db8::7"), Some(ip("198.51.100.7")), later, false);
        assert_eq!((p.claim(both, ip("198.51.100.8")), p.claim(both, ip("198.51.100.7"))), (Said::No, Said::Yes));
        // over, or never heard of
        let over = p.issue(ip("198.51.100.7"), None, unix_now(), false);
        assert_eq!((p.claim(over, ip("198.51.100.7")), p.claim(Uuid::new_v4(), ip("198.51.100.7"))), (Said::Unknown, Said::Unknown));
    }

    #[test]
    fn a_pass_brought_by_many_addresses_is_not_asked_about_for_ever() {
        let p = Passes::default();
        let (id, until) = (Uuid::new_v4(), unix_now() + 60);
        let ip = |n: u16| IpAddr::from([0x2001, 0xdb8, 0, 0, 0, 0, 0, n]);
        for n in 1..=5 {
            assert_eq!(p.heard(id, ip(n)), None);
            p.hear(id, ip(n), Said::No, until);
            assert_eq!(p.heard(id, ip(n)), Some(false), "told once");
        }
        assert_eq!(p.heard(id, ip(6)), Some(false));
        let id = Uuid::new_v4();
        p.hear(id, ip(1), Said::Unknown, until);
        assert_eq!(p.heard(id, ip(1)), Some(false), "not asked again at once");
        p.hear(id, ip(1), Said::Yes, until);
        assert_eq!((p.heard(id, ip(1)), p.heard(id, ip(2))), (Some(true), None));
    }

    #[test]
    fn what_a_pass_says_of_itself() {
        let made = Made { id: Uuid::new_v4(), node: "0a1b2c3d".into(), v6: true };
        assert_eq!(Made::read(&made.text()), Some(made.clone()));
        for wrong in ["", "x-y-4", &format!("{}-n-5", made.id.simple()), &made.id.simple().to_string()] {
            assert_eq!(Made::read(wrong), None, "{wrong}");
        }
    }
}
