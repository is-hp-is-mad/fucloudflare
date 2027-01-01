//! L3/4 protection: floods this process can see for itself, before any zone
//! is known. Per source (an IPv4 address, an IPv6 /64: what one subscriber
//! gets) and per prefix (IPv4 /24, IPv6 /48) it counts, in windows of
//! [`WINDOW_SECS`]:
//!
//! - new TCP connections on every listener the process accepts on (HTTP,
//!   HTTPS, the native proxy listeners, Spectrum TCP);
//! - half-open connections, as far as this process can tell: a TLS handshake
//!   that fails or never completes, and a connection that says nothing until
//!   the server gives up on its first request;
//! - UDP datagrams on the QUIC (HTTP/3) sockets and Spectrum UDP;
//! - invalid QUIC Initial packets ([`Invalid`]).
//!
//! A source or prefix over a threshold is banned for a while: refused at once
//! by this process, and written with the automatic firewall's bans to the
//! nftables script of `--ban-export` (crate::edge::banset) for the kernel to
//! drop. Each new ban of the same source lasts twice as long as the one
//! before, up to a cap; a source is forgotten a cap's time after its last ban
//! ran out. Nothing here touches kernel parameters or needs a privilege: it
//! is only what the process sees on the sockets it already has.
//!
//! UDP source addresses can be forged, TCP ones cannot (the handshake proves
//! them). So the two UDP measures only ever ban for UDP: someone who forges a
//! victim's address can at worst cost that victim HTTP/3, which browsers fall
//! back from to TCP. Those bans go into nftables sets of their own
//! (`udpbanned4`, ...), which a host only uses if it adds rules for them.
//!
//! Besides, one source may hold only so many connections open at the same
//! time ([`hold`]): quiet ones cost it nothing and would otherwise take every
//! place a listener has. That is no flood and bans nobody; the connection over
//! the limit is closed.
//!
//! Never banned (nor held to that limit): the fleet's own nodes (and `--edge-ip`), the networks and IP
//! lists given in `--ddos-allow`, and addresses that are not public
//! (loopback, private, link-local, CGNAT, ULA): behind a load balancer
//! without PROXY protocol every visitor comes from one private address. A
//! prefix that holds any spared address is not banned either.
//!
//! Memory is fixed: the counters are a set-associative table ([`SETS`] sets
//! of [`WAYS`] slots, 32768 slots of 64 bytes, 2 MiB) and at most
//! [`MAX_BANS`] bans are kept. A full set gives up its quietest slot, and a
//! newcomer starts from zero instead of inheriting the count it replaced: a
//! flood of forged sources can at worst make the table forget a counter
//! (miss a ban), never make an innocent source look busy (ban it). Counting
//! takes one short lock of one set per key and allocates nothing.

use crate::store::Store;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::fmt;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

/// Counters are kept per window of this many seconds; rates per second are
/// compared over the whole window, so a short burst does not count as a flood.
pub const WINDOW_SECS: u64 = 10;
/// Sets of the counter table (each one lock).
const SETS: usize = 4096;
/// Slots per set.
const WAYS: usize = 8;
/// Most bans (and ran-out bans remembered for escalation) kept at once.
pub const MAX_BANS: usize = 8192;
/// Most ban decisions written to the log per minute; the rest are counted.
const LOG_PER_MINUTE: u32 = 10;
/// Most bans listed in the node's status.
const SHOWN_BANS: usize = 50;

/// What is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Metric {
    Connections,
    HalfOpen,
    Datagrams,
    QuicInvalid,
}

impl Metric {
    pub const ALL: [Metric; 4] = [Metric::Connections, Metric::HalfOpen, Metric::Datagrams, Metric::QuicInvalid];

    fn index(self) -> usize {
        self as usize
    }

    pub fn name(self) -> &'static str {
        match self {
            Metric::Connections => "connections",
            Metric::HalfOpen => "half_open",
            Metric::Datagrams => "udp_datagrams",
            Metric::QuicInvalid => "quic_invalid",
        }
    }

    /// Counted from UDP, whose source addresses can be forged: such a ban
    /// keeps the source off UDP only.
    fn udp_only(self) -> bool {
        matches!(self, Metric::Datagrams | Metric::QuicInvalid)
    }
}

/// Why a QUIC Initial packet is invalid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Invalid {
    /// It says it is an Initial but cannot be decrypted or parsed, from a
    /// client this node has no session with.
    Undecodable,
    /// Its ClientHello is whole and names no server, or is no ClientHello.
    NoSni,
    /// It brought more than a ClientHello can be (too much CRYPTO data, or
    /// too many packets) before naming a server.
    Oversized,
    /// The datagram is smaller than the 1200 bytes a client must pad an
    /// Initial to (RFC 9000, section 14.1).
    Undersized,
}

impl Invalid {
    const ALL: [Invalid; 4] = [Invalid::Undecodable, Invalid::NoSni, Invalid::Oversized, Invalid::Undersized];

    pub fn name(self) -> &'static str {
        match self {
            Invalid::Undecodable => "undecodable",
            Invalid::NoSni => "no_sni",
            Invalid::Oversized => "oversized",
            Invalid::Undersized => "undersized",
        }
    }
}

/// The thresholds (`--ddos-*`). A threshold of 0 switches that measure off.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    /// New TCP connections per second from one source, over a window.
    pub connections_per_sec: u32,
    /// Half-open connections from one source per window.
    pub half_open: u32,
    /// UDP datagrams per second from one source, over a window.
    pub datagrams_per_sec: u32,
    /// Invalid QUIC Initials from one source per window.
    pub quic_invalid: u32,
    /// A prefix (/24, /48) may do this many times what one source may (0:
    /// prefixes are not counted).
    pub prefix_factor: u32,
    /// The first ban of a source lasts this long; each further one twice as long.
    pub ban_secs: u64,
    /// No ban lasts longer.
    pub ban_max_secs: u64,
}

impl Default for Config {
    /// Conservative: a carrier-grade NAT address or a big office shares one
    /// address among thousands of people. 500 new connections a second for
    /// ten seconds is far beyond what browsers open (a handful per site, one
    /// for HTTP/2) even for that many; 500 handshakes in ten seconds that
    /// fail or stay silent is beyond what a broken middlebox produces;
    /// 50000 datagrams a second is an upload of some 500 Mbit/s over HTTP/3
    /// from one address. A /24 or /48 holds many such addresses (a carrier's
    /// NAT pool), so it gets ten times as much.
    fn default() -> Config {
        Config {
            enabled: true,
            connections_per_sec: 500,
            half_open: 500,
            datagrams_per_sec: 50_000,
            quic_invalid: 1000,
            prefix_factor: 10,
            ban_secs: 600,
            ban_max_secs: 86_400,
        }
    }
}

impl Config {
    /// The count per window at which a source (or a prefix) is banned; 0: never.
    fn limit(&self, metric: Metric, prefix: bool) -> u64 {
        let per_window = match metric {
            Metric::Connections => u64::from(self.connections_per_sec) * WINDOW_SECS,
            Metric::HalfOpen => u64::from(self.half_open),
            Metric::Datagrams => u64::from(self.datagrams_per_sec) * WINDOW_SECS,
            Metric::QuicInvalid => u64::from(self.quic_invalid),
        };
        if prefix {
            per_window.saturating_mul(u64::from(self.prefix_factor))
        } else {
            per_window
        }
    }

    fn cap(&self) -> u64 {
        self.ban_max_secs.max(self.ban_secs.max(1))
    }

    /// How long the `offences`-th ban of a source lasts.
    fn ttl(&self, offences: u32) -> u64 {
        let doubled = 1u64 << offences.saturating_sub(1).min(32);
        self.ban_secs.max(1).saturating_mul(doubled).min(self.cap())
    }
}

/// A source or prefix: the address with its host bits cleared, and its length.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Key {
    bits: u128,
    len: u8,
    v6: bool,
}

impl Key {
    fn new(bits: u128, len: u8, v6: bool) -> Key {
        let width: u8 = if v6 { 128 } else { 32 };
        let len = len.min(width);
        let (low, _) = span(bits, len, width);
        Key { bits: low, len, v6 }
    }

    /// `ip` (canonical: an IPv4-mapped address is IPv4) as a network of
    /// `len4` or `len6` bits.
    fn of(ip: IpAddr, len4: u8, len6: u8) -> Key {
        match ip {
            IpAddr::V4(a) => Key::new(u128::from(u32::from(a)), len4, false),
            IpAddr::V6(a) => Key::new(u128::from(a), len6, true),
        }
    }

    /// One visitor: an IPv4 address, an IPv6 /64.
    pub fn source(ip: IpAddr) -> Key {
        Key::of(ip.to_canonical(), 32, 64)
    }

    /// The network around it: an IPv4 /24, an IPv6 /48.
    pub fn prefix(ip: IpAddr) -> Key {
        Key::of(ip.to_canonical(), 24, 48)
    }

    /// The first address of the network.
    pub fn ip(&self) -> IpAddr {
        if self.v6 {
            IpAddr::V6(Ipv6Addr::from(self.bits))
        } else {
            IpAddr::V4(Ipv4Addr::from(self.bits as u32))
        }
    }

    pub fn prefix_len(&self) -> u8 {
        self.len
    }

    fn range(&self) -> (u128, u128) {
        span(self.bits, self.len, if self.v6 { 128 } else { 32 })
    }
}

/// The closed range of addresses (as bits) a network of `len` covers.
fn span(bits: u128, len: u8, width: u8) -> (u128, u128) {
    let host = u32::from(width - len.min(width));
    let mask = if host >= 128 { u128::MAX } else { (1u128 << host) - 1 };
    (bits & !mask, (bits & !mask) | mask)
}

impl fmt::Display for Key {
    /// `203.0.113.7`, `203.0.113.0/24`, `2001:db8:1:2::/64`: what the
    /// automatic firewall writes too.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.v6 && self.len == 32 {
            write!(f, "{}", self.ip())
        } else {
            write!(f, "{}/{}", self.ip(), self.len)
        }
    }
}

/// Could this (canonical) address be a visitor of its own? Not loopback,
/// private, link-local, CGNAT, unique local, multicast, unspecified or
/// reserved: such an address stands for many (a load balancer, a NAT) or
/// for this host.
pub(crate) fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            let cgnat = o[0] == 100 && (o[1] & 0xc0) == 64;
            !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast() || o[0] == 0 || o[0] >= 240 || cgnat)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfe80)
        }
    }
}

// ------------------------------------------------------------ counters ----

#[derive(Debug, Clone, Copy)]
struct Slot {
    key: Key,
    window: u64,
    counts: [u32; 4],
    used: bool,
}

const EMPTY: Slot = Slot { key: Key { bits: 0, len: 0, v6: false }, window: 0, counts: [0; 4], used: false };

/// The counters: a fixed number of sets of [`WAYS`] slots; a key always
/// lands in the same set (by a hash keyed at random per process, so that
/// nobody can aim at one set from outside).
struct Table {
    sets: Box<[Mutex<[Slot; WAYS]>]>,
    hasher: RandomState,
}

impl Table {
    fn new(sets: usize) -> Table {
        Table { sets: (0..sets.max(1)).map(|_| Mutex::new([EMPTY; WAYS])).collect(), hasher: RandomState::new() }
    }

    fn capacity(&self) -> usize {
        self.sets.len() * WAYS
    }

    /// Add `n` to `metric` of `key` in `window`: the count before and after.
    fn add(&self, key: Key, metric: Metric, n: u32, window: u64) -> (u32, u32) {
        let set = (self.hasher.hash_one(key) % self.sets.len() as u64) as usize;
        let mut ways = self.sets[set].lock().unwrap_or_else(PoisonError::into_inner);
        let i = match ways.iter().position(|s| s.used && s.key == key) {
            Some(i) => i,
            None => {
                // a free slot, else one of an earlier window, else the quietest
                let weight = |s: &Slot| if !s.used { 0 } else if s.window != window { 1 } else { 2 + s.counts.iter().map(|c| u64::from(*c)).sum::<u64>() };
                let victim = (0..WAYS).min_by_key(|i| weight(&ways[*i])).unwrap_or(0);
                ways[victim] = Slot { key, window, counts: [0; 4], used: true };
                victim
            }
        };
        let slot = &mut ways[i];
        if slot.window != window {
            slot.window = window;
            slot.counts = [0; 4];
        }
        let before = slot.counts[metric.index()];
        slot.counts[metric.index()] = before.saturating_add(n);
        (before, slot.counts[metric.index()])
    }

    /// How many slots count something in `window`.
    fn tracked(&self, window: u64) -> usize {
        self.sets.iter().map(|set| set.lock().unwrap_or_else(PoisonError::into_inner).iter().filter(|s| s.used && s.window == window).count()).sum()
    }
}

// --------------------------------------------------------------- bans ----

#[derive(Debug, Clone, Copy)]
struct Ban {
    /// Unix seconds; past it the ban is only remembered (for the next one).
    until: u64,
    udp_only: bool,
    metric: Metric,
    offences: u32,
}

/// The addresses and networks never to ban.
#[derive(Debug, Clone, Default)]
pub struct Spared {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

impl Spared {
    /// Spare the network `ip`/`len` (a length past the address's is the address).
    pub fn add(&mut self, ip: IpAddr, len: u8) {
        let key = Key::of(ip.to_canonical(), len, len);
        let list = if key.v6 { &mut self.v6 } else { &mut self.v4 };
        list.push(key.range());
    }

    /// Does the network `key` hold a spared address (or lie in a spared network)?
    fn covers(&self, key: &Key) -> bool {
        let (low, high) = key.range();
        let list = if key.v6 { &self.v6 } else { &self.v4 };
        list.iter().any(|(a, b)| *a <= high && low <= *b)
    }

    pub fn ranges(&self) -> usize {
        self.v4.len() + self.v6.len()
    }
}

#[derive(Debug, Default)]
struct LogBudget {
    minute: u64,
    used: u32,
    held: u32,
}

/// The counters and bans of this process.
pub struct Guard {
    config: Config,
    table: Table,
    max_bans: usize,
    bans: RwLock<HashMap<Key, Ban>>,
    /// The latest end of any ban: before it nothing has to be looked up.
    banned_until: AtomicU64,
    spared: RwLock<Spared>,
    counted: [AtomicU64; 4],
    invalid: [AtomicU64; 4],
    refused_tcp: AtomicU64,
    refused_udp: AtomicU64,
    bans_total: AtomicU64,
    log: Mutex<LogBudget>,
}

impl Guard {
    /// A guard with `sets` counter sets (see [`SETS`]) and room for `max_bans`.
    fn with_capacity(config: Config, sets: usize, max_bans: usize) -> Guard {
        Guard {
            config,
            table: Table::new(sets),
            max_bans: max_bans.max(8),
            bans: RwLock::default(),
            banned_until: AtomicU64::new(0),
            spared: RwLock::default(),
            counted: Default::default(),
            invalid: Default::default(),
            refused_tcp: AtomicU64::new(0),
            refused_udp: AtomicU64::new(0),
            bans_total: AtomicU64::new(0),
            log: Mutex::default(),
        }
    }

    pub fn new(config: Config) -> Guard {
        Guard::with_capacity(config, SETS, MAX_BANS)
    }

    /// Is `ip` banned, for TCP (`tcp`) or for UDP?
    fn banned(&self, ip: IpAddr, now: u64, tcp: bool) -> bool {
        if now >= self.banned_until.load(Ordering::Relaxed) {
            return false;
        }
        let ip = ip.to_canonical();
        if !public(ip) {
            return false;
        }
        let bans = self.bans.read().unwrap_or_else(PoisonError::into_inner);
        [Key::source(ip), Key::prefix(ip)].iter().any(|k| bans.get(k).is_some_and(|b| b.until > now && !(tcp && b.udp_only)))
    }

    /// Count `n` of `metric` from `ip`: whether that banned it.
    fn record(&self, ip: IpAddr, metric: Metric, n: u32, now: u64) -> bool {
        if !self.config.enabled || n == 0 {
            return false;
        }
        let ip = ip.to_canonical();
        if !public(ip) {
            return false;
        }
        self.counted[metric.index()].fetch_add(u64::from(n), Ordering::Relaxed);
        let window = now / WINDOW_SECS;
        let mut banned = false;
        for (key, prefix) in [(Key::source(ip), false), (Key::prefix(ip), true)] {
            let limit = self.config.limit(metric, prefix);
            if limit == 0 {
                continue;
            }
            let (before, after) = self.table.add(key, metric, n, window);
            // once per window: the moment the count reaches the limit
            if u64::from(before) < limit && u64::from(after) >= limit {
                banned |= self.ban(key, metric, after, now);
            }
        }
        banned
    }

    /// Ban `key` for what `metric` counted. False when it is spared, or
    /// already banned at least as widely.
    fn ban(&self, key: Key, metric: Metric, count: u32, now: u64) -> bool {
        if !public(key.ip()) || self.spared.read().unwrap_or_else(PoisonError::into_inner).covers(&key) {
            return false;
        }
        let udp_only = metric.udp_only();
        let ban = {
            let mut bans = self.bans.write().unwrap_or_else(PoisonError::into_inner);
            let known = bans.get(&key).copied();
            let ban = match known {
                // banned already: only a proven address widens a UDP ban to TCP
                Some(b) if b.until > now => {
                    if !b.udp_only || udp_only {
                        return false;
                    }
                    Ban { until: b.until.max(now + self.config.ttl(b.offences)), udp_only: false, metric, offences: b.offences }
                }
                Some(b) => {
                    let offences = b.offences.saturating_add(1);
                    Ban { until: now + self.config.ttl(offences), udp_only, metric, offences }
                }
                None => Ban { until: now + self.config.ttl(1), udp_only, metric, offences: 1 },
            };
            if known.is_none() && bans.len() >= self.max_bans {
                make_room(&mut bans, now, self.max_bans);
            }
            bans.insert(key, ban);
            ban
        };
        self.banned_until.fetch_max(ban.until, Ordering::Relaxed);
        self.bans_total.fetch_add(1, Ordering::Relaxed);
        self.log_ban(key, ban, count, now);
        true
    }

    fn log_ban(&self, key: Key, ban: Ban, count: u32, now: u64) {
        let held = {
            let mut budget = self.log.lock().unwrap_or_else(PoisonError::into_inner);
            let mut held = 0;
            if budget.minute != now / 60 {
                held = budget.held;
                *budget = LogBudget { minute: now / 60, used: 0, held: 0 };
            }
            if budget.used >= LOG_PER_MINUTE {
                budget.held += 1;
                return;
            }
            budget.used += 1;
            held
        };
        if held > 0 {
            tracing::warn!("L3/4 protection: {held} more bans in the minute before were not logged");
        }
        tracing::warn!(
            source = %key,
            reason = ban.metric.name(),
            count,
            seconds = ban.until.saturating_sub(now),
            offences = ban.offences,
            udp_only = ban.udp_only,
            "L3/4 protection: banned"
        );
    }

    /// A new TCP connection from `ip`: may it be served?
    pub fn admit_tcp(&self, ip: IpAddr, now: u64) -> bool {
        if self.banned(ip, now, true) {
            self.refused_tcp.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        !self.record(ip, Metric::Connections, 1, now)
    }

    /// `datagrams` UDP datagrams from `ip`: may they be handled?
    pub fn admit_udp(&self, ip: IpAddr, datagrams: u32, now: u64) -> bool {
        if self.banned(ip, now, false) {
            self.refused_udp.fetch_add(u64::from(datagrams), Ordering::Relaxed);
            return false;
        }
        !self.record(ip, Metric::Datagrams, datagrams, now)
    }

    /// A TCP connection from `ip` that never got to a request.
    pub fn half_open(&self, ip: IpAddr, now: u64) {
        self.record(ip, Metric::HalfOpen, 1, now);
    }

    /// An invalid QUIC Initial from `ip`.
    pub fn quic_invalid(&self, ip: IpAddr, why: Invalid, now: u64) {
        if self.config.enabled && public(ip.to_canonical()) {
            self.invalid[why as usize].fetch_add(1, Ordering::Relaxed);
        }
        self.record(ip, Metric::QuicInvalid, 1, now);
    }

    /// From now on spare these, and lift the bans they cover.
    pub fn set_spared(&self, spared: Spared) {
        let lifted: Vec<Key> = {
            let mut bans = self.bans.write().unwrap_or_else(PoisonError::into_inner);
            let lifted: Vec<Key> = bans.keys().filter(|k| spared.covers(k)).copied().collect();
            for k in &lifted {
                bans.remove(k);
            }
            *self.spared.write().unwrap_or_else(PoisonError::into_inner) = spared;
            lifted
        };
        if !lifted.is_empty() {
            let shown: Vec<String> = lifted.iter().map(Key::to_string).collect();
            tracing::info!(lifted = ?shown, "L3/4 protection: bans lifted, the addresses are spared now");
        }
    }

    /// Forget the sources whose last ban ran out longer than the cap ago.
    pub fn sweep(&self, now: u64) {
        let cap = self.config.cap();
        let mut bans = self.bans.write().unwrap_or_else(PoisonError::into_inner);
        bans.retain(|_, b| b.until.saturating_add(cap) > now);
    }

    /// The bans in force: the key, whether it is for UDP only, and the seconds left.
    pub fn exported(&self, now: u64) -> Vec<(Key, bool, u64)> {
        let bans = self.bans.read().unwrap_or_else(PoisonError::into_inner);
        let mut out: Vec<(Key, bool, u64)> = bans.iter().filter(|(_, b)| b.until > now).map(|(k, b)| (*k, b.udp_only, b.until - now)).collect();
        out.sort();
        out
    }

    /// What the node's status says about it.
    pub fn status(&self, now: u64) -> Value {
        let c = &self.config;
        let (active, total) = {
            let bans = self.bans.read().unwrap_or_else(PoisonError::into_inner);
            let mut active: Vec<(Key, Ban)> = bans.iter().filter(|(_, b)| b.until > now).map(|(k, b)| (*k, *b)).collect();
            active.sort_by(|a, b| b.1.until.cmp(&a.1.until).then(a.0.cmp(&b.0)));
            (active, bans.len())
        };
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        json!({
            "enabled": c.enabled,
            "window_seconds": WINDOW_SECS,
            "thresholds": {
                "connections_per_second": c.connections_per_sec,
                "half_open_per_window": c.half_open,
                "udp_datagrams_per_second": c.datagrams_per_sec,
                "quic_invalid_per_window": c.quic_invalid,
                "prefix_factor": c.prefix_factor,
                "ban_seconds": c.ban_secs,
                "ban_max_seconds": c.cap(),
            },
            "counted": Metric::ALL.iter().map(|m| (m.name().to_string(), json!(load(&self.counted[m.index()])))).collect::<serde_json::Map<_, _>>(),
            "quic_invalid": Invalid::ALL.iter().map(|w| (w.name().to_string(), json!(load(&self.invalid[*w as usize])))).collect::<serde_json::Map<_, _>>(),
            "refused": { "tcp_connections": load(&self.refused_tcp), "udp_datagrams": load(&self.refused_udp) },
            "tracked": self.table.tracked(now / WINDOW_SECS),
            "capacity": self.table.capacity(),
            "spared_ranges": self.spared.read().unwrap_or_else(PoisonError::into_inner).ranges(),
            "bans_total": load(&self.bans_total),
            "remembered": total,
            "active_bans": active.len(),
            "bans": active.iter().take(SHOWN_BANS).map(|(k, b)| json!({
                "source": k.to_string(),
                "reason": b.metric.name(),
                "udp_only": b.udp_only,
                "until": crate::store::rfc3339(b.until as i64),
                "offences": b.offences,
            })).collect::<Vec<_>>(),
        })
    }
}

/// The ban table is full: drop what is only remembered, then (a flood of
/// sources bigger than the table) the eighth of the bans that end soonest.
fn make_room(bans: &mut HashMap<Key, Ban>, now: u64, max: usize) {
    bans.retain(|_, b| b.until > now);
    if bans.len() < max {
        return;
    }
    let mut ends: Vec<u64> = bans.values().map(|b| b.until).collect();
    ends.sort_unstable();
    let cut = ends[(max / 8).clamp(1, ends.len()) - 1];
    bans.retain(|_, b| b.until > cut);
}

// ------------------------------------------------------- this process ----

// -------------------------------------------------- open connections ----

/// The most connections a listener keeps open for one source: far more than
/// the browsers behind one carrier's NAT address hold at a time.
const OPEN_PER_SOURCE: usize = 2048;
/// The same once half of the listener's places are taken.
const OPEN_PER_SOURCE_BUSY: usize = 256;
/// A prefix may hold this many times what one source may.
const OPEN_PREFIX_FACTOR: usize = 4;

/// The connections a listener has open, by source and by prefix.
#[derive(Default)]
pub struct Open {
    by: Mutex<HashMap<Key, usize>>,
    refused: AtomicU64,
}

/// A connection counted in [`Open`], until it is dropped.
pub struct Held {
    open: Arc<Open>,
    keys: [Key; 2],
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut by = self.open.by.lock().unwrap_or_else(PoisonError::into_inner);
        for key in self.keys {
            if let Some(n) = by.get_mut(&key) {
                *n -= 1;
                if *n == 0 {
                    by.remove(&key);
                }
            }
        }
    }
}

impl Open {
    /// Count a connection of `ip` in, if it may have one more: `Err` if not,
    /// `Ok(None)` for an address that is not counted. `busy`: half of the
    /// listener's places are taken. `share`: what part of the limits is this
    /// listener's (HTTP/3 has fewer places than TCP).
    fn hold(self: &Arc<Self>, guard: &Guard, ip: IpAddr, busy: bool, share: usize) -> Result<Option<Held>, ()> {
        let keys = [Key::source(ip), Key::prefix(ip)];
        let spared = || guard.spared.read().unwrap_or_else(PoisonError::into_inner).covers(&keys[0]);
        if !guard.config.enabled || !public(keys[0].ip()) || spared() {
            return Ok(None);
        }
        let most = if busy { OPEN_PER_SOURCE_BUSY } else { OPEN_PER_SOURCE } / share.max(1);
        let mut by = self.by.lock().unwrap_or_else(PoisonError::into_inner);
        let have = |key: &Key| by.get(key).copied().unwrap_or(0);
        if have(&keys[0]) >= most || have(&keys[1]) >= most * OPEN_PREFIX_FACTOR {
            drop(by);
            let n = self.refused.fetch_add(1, Ordering::Relaxed);
            if n.is_power_of_two() || n == 0 {
                tracing::warn!(source = %keys[0], refused = n + 1, "a source holds as many connections open as one may: more are closed");
            }
            return Err(());
        }
        for key in keys {
            *by.entry(key).or_default() += 1;
        }
        Ok(Some(Held { open: self.clone(), keys }))
    }
}

/// See [`Open::hold`], with the process's own [`Guard`].
pub fn hold(open: &Arc<Open>, ip: IpAddr, busy: bool, share: usize) -> Result<Option<Held>, ()> {
    open.hold(guard(), ip, busy, share)
}

static GUARD: OnceLock<Guard> = OnceLock::new();

/// Set the thresholds, before the first listener counts anything. False
/// when it is too late (something counted with the defaults already).
pub fn configure(config: Config) -> bool {
    let mut set = false;
    GUARD.get_or_init(|| {
        set = true;
        Guard::new(config)
    });
    set
}

/// The guard of this process (with the default thresholds if none were set).
pub fn guard() -> &'static Guard {
    GUARD.get_or_init(|| Guard::new(Config::default()))
}

fn now() -> u64 {
    super::stats::now_secs()
}

/// A new TCP connection from `ip`: serve it, or drop it at once?
pub fn admit_tcp(ip: IpAddr) -> bool {
    guard().admit_tcp(ip, now())
}

/// UDP datagrams from `ip`: handle them, or drop them?
pub fn admit_udp(ip: IpAddr, datagrams: u32) -> bool {
    guard().admit_udp(ip, datagrams, now())
}

pub fn half_open(ip: IpAddr) {
    guard().half_open(ip, now())
}

pub fn quic_invalid(ip: IpAddr, why: Invalid) {
    guard().quic_invalid(ip, why, now())
}

// ---------------------------------------------------------- allowlist ----

/// An entry of `--ddos-allow`: a network, or `$name`, an IP list (read anew
/// whenever the configuration changes, so adding an address to the list
/// spares it, and lifts its ban, without a restart).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allow {
    Net(IpAddr, u8),
    List(String),
}

/// `203.0.113.0/24`, `2001:db8::1`, `$office`.
pub fn parse_allow(s: &str) -> Result<Allow, String> {
    let s = s.trim();
    if let Some(name) = s.strip_prefix('$') {
        return if crate::lists::valid_name(name) { Ok(Allow::List(name.to_string())) } else { Err(format!("'{s}' is not the name of an IP list")) };
    }
    parse_net(s).map(|(ip, len)| Allow::Net(ip, len)).ok_or_else(|| format!("'{s}' is neither an IP address, a CIDR network nor $list"))
}

/// An address or CIDR network, canonical (an IPv4-mapped one is IPv4).
pub fn parse_net(s: &str) -> Option<(IpAddr, u8)> {
    let (addr, len) = match s.split_once('/') {
        Some((a, l)) => {
            if l.is_empty() || l.len() > 3 || !l.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (a, Some(l.parse::<u8>().ok()?))
        }
        None => (s, None),
    };
    let mut ip: IpAddr = addr.parse().ok()?;
    let mut len = len;
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            ip = IpAddr::V4(v4);
            len = match len {
                Some(l) => Some(l.checked_sub(96)?),
                None => None,
            };
        }
    }
    let width = if ip.is_ipv4() { 32 } else { 128 };
    let len = len.unwrap_or(width);
    (len <= width).then_some((ip, len))
}

/// What to spare: the nodes of the fleet, `--edge-ip`, and `--ddos-allow`.
/// Also the names of IP lists it gives that do not exist.
pub fn spared_from(store: &Store, edge_ips: &[IpAddr], allow: &[Allow]) -> (Spared, Vec<String>) {
    let mut spared = Spared::default();
    for node in store.list_nodes() {
        node.ipv4.into_iter().for_each(|a| spared.add(IpAddr::V4(a), 128));
        node.ipv6.into_iter().for_each(|a| spared.add(IpAddr::V6(a), 128));
    }
    for ip in edge_ips {
        spared.add(*ip, 128);
    }
    let mut missing = Vec::new();
    store.inspect(|d| {
        for entry in allow {
            match entry {
                Allow::Net(ip, len) => spared.add(*ip, *len),
                Allow::List(name) => {
                    let lists: Vec<_> = d.ip_lists.iter().filter(|l| l.name == *name).collect();
                    if lists.is_empty() {
                        missing.push(name.clone());
                    }
                    for (ip, len) in lists.iter().flat_map(|l| l.items.iter()).filter_map(|i| parse_net(&i.ip)) {
                        spared.add(ip, len);
                    }
                }
            }
        }
    });
    (spared, missing)
}

/// Keep what is spared up to date with the configuration (the node list and
/// IP lists change), and forget old bans. Spares once before returning, so
/// that the fleet is never banned in the first moments.
pub fn spawn_refresh(store: Arc<Store>, edge_ips: Vec<IpAddr>, allow: Vec<Allow>) {
    guard().set_spared(spared_from(&store, &edge_ips, &allow).0);
    tokio::spawn(async move {
        let mut changes = store.subscribe();
        let mut warned: Vec<String> = Vec::new();
        loop {
            let (spared, missing) = spared_from(&store, &edge_ips, &allow);
            if missing != warned && !missing.is_empty() {
                tracing::warn!("--ddos-allow names IP lists that do not exist: {}", missing.join(", "));
            }
            warned = missing;
            guard().set_spared(spared);
            guard().sweep(now());
            // at most every few seconds, however often the configuration changes
            tokio::time::sleep(Duration::from_secs(2)).await;
            tokio::select! {
                r = changes.changed() => if r.is_err() { return },
                _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            }
        }
    });
}

// ----------------------------------------------------------- QUIC/UDP ----

/// Keep, at the front of a batch `quinn` received, the datagrams `admit`
/// lets through (moving buffers, not bytes); returns how many there are.
/// `quinn` reads the batch by pairing `meta` and `bufs` after the call, so
/// both are moved alike.
pub fn screen_batch(bufs: &mut [IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta], n: usize, mut admit: impl FnMut(&quinn::udp::RecvMeta, &[u8]) -> bool) -> usize {
    let n = n.min(bufs.len()).min(meta.len());
    let mut kept = 0;
    for i in 0..n {
        let keep = {
            let len = meta[i].len.min(bufs[i].len());
            admit(&meta[i], &bufs[i][..len])
        };
        if keep {
            if kept != i {
                bufs.swap(kept, i);
                meta.swap(kept, i);
            }
            kept += 1;
        }
    }
    kept
}

/// One received entry (`meta.len` bytes; several datagrams of `stride`
/// bytes each when the kernel coalesced them): counted, and whether to keep it.
fn screen_datagrams(guard: &Guard, meta: &quinn::udp::RecvMeta, data: &[u8], now: u64) -> bool {
    let stride = if meta.stride == 0 { data.len().max(1) } else { meta.stride };
    let ip = meta.addr.ip();
    let datagrams = data.len().div_ceil(stride).max(1) as u32;
    if !guard.admit_udp(ip, datagrams, now) {
        return false;
    }
    for datagram in data.chunks(stride) {
        if super::quic_mux::undersized_initial(datagram) {
            guard.quic_invalid(ip, Invalid::Undersized, now);
        }
        super::quic_hello::observe(meta.addr, datagram);
    }
    true
}

/// The UDP socket of an HTTP/3 endpoint, with every datagram counted and
/// those of banned sources dropped before `quinn` spends anything on them.
#[derive(Debug)]
pub struct GuardedSocket(pub Arc<dyn quinn::AsyncUdpSocket>);

impl quinn::AsyncUdpSocket for GuardedSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn quinn::UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(&self, cx: &mut Context, bufs: &mut [IoSliceMut<'_>], meta: &mut [quinn::udp::RecvMeta]) -> Poll<io::Result<usize>> {
        // a batch that was all dropped: read on, but not forever in one go
        for _ in 0..16 {
            let n = match self.0.poll_recv(cx, bufs, meta) {
                Poll::Ready(Ok(n)) => n,
                other => return other,
            };
            let (g, now) = (guard(), now());
            let kept = screen_batch(bufs, meta, n, |m, data| screen_datagrams(g, m, data, now));
            if kept > 0 || n == 0 {
                return Poll::Ready(Ok(kept));
            }
        }
        cx.waker().wake_by_ref();
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.0.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.0.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Thresholds small enough to reach in a test: per window 20
    /// connections, 5 half-open, 30 datagrams, 4 invalid Initials; a prefix
    /// three times that.
    fn small() -> Config {
        Config { enabled: true, connections_per_sec: 2, half_open: 5, datagrams_per_sec: 3, quic_invalid: 4, prefix_factor: 3, ban_secs: 60, ban_max_secs: 240 }
    }

    #[test]
    fn the_counter_table_is_as_big_as_documented_and_no_bigger() {
        assert!(std::mem::size_of::<Slot>() <= 64, "{}", std::mem::size_of::<Slot>());
        assert_eq!(SETS * WAYS, 32_768);
        let g = Guard::new(Config::default());
        assert_eq!(g.table.capacity(), 32_768);
        assert_eq!(g.status(T)["capacity"], 32_768);
    }

    const T: u64 = 1_800_000_000; // the start of a window

    #[test]
    fn each_measure_bans_a_source_exactly_at_its_threshold() {
        // connections: 20 per window
        let g = Guard::new(small());
        for i in 0..19 {
            assert!(g.admit_tcp(ip("203.0.113.7"), T + i % 10), "connection {i}");
        }
        assert!(!g.banned(ip("203.0.113.7"), T + 9, true), "19 is not yet 20");
        assert!(!g.admit_tcp(ip("203.0.113.7"), T + 9), "the twentieth bans, and is itself refused");
        assert!(g.banned(ip("203.0.113.7"), T + 9, true) && g.banned(ip("203.0.113.7"), T + 9, false), "a proven address is banned for TCP and UDP");
        assert!(!g.admit_tcp(ip("203.0.113.7"), T + 30));
        assert_eq!(g.refused_tcp.load(Ordering::Relaxed), 1, "the one that banned is refused without being counted as refused");
        assert!(g.admit_tcp(ip("203.0.113.8"), T + 9), "its neighbour is not");

        // half-open: 5 per window
        let g = Guard::new(small());
        (0..4).for_each(|_| g.half_open(ip("198.51.100.4"), T));
        assert!(!g.banned(ip("198.51.100.4"), T, true));
        g.half_open(ip("198.51.100.4"), T);
        assert!(g.banned(ip("198.51.100.4"), T, true));

        // datagrams: 30 per window, counted in batches; for UDP only
        let g = Guard::new(small());
        assert!(g.admit_udp(ip("192.0.2.9"), 29, T));
        assert!(!g.admit_udp(ip("192.0.2.9"), 5, T), "the batch that crosses the threshold is dropped");
        assert!(g.banned(ip("192.0.2.9"), T, false) && !g.banned(ip("192.0.2.9"), T, true), "a forgeable address loses UDP only");
        assert!(g.admit_tcp(ip("192.0.2.9"), T));
        assert!(!g.admit_udp(ip("192.0.2.9"), 1, T + 1));
        assert_eq!(g.refused_udp.load(Ordering::Relaxed), 1);

        // invalid Initials: 4 per window, for UDP only, counted by reason
        let g = Guard::new(small());
        for why in [Invalid::Undecodable, Invalid::NoSni, Invalid::Oversized] {
            g.quic_invalid(ip("2001:db8:7::1"), why, T);
        }
        assert!(!g.banned(ip("2001:db8:7::1"), T, false));
        g.quic_invalid(ip("2001:db8:7::1"), Invalid::Undersized, T);
        assert!(g.banned(ip("2001:db8:7::1"), T, false) && !g.banned(ip("2001:db8:7::1"), T, true));
        let status = g.status(T);
        assert_eq!(status["quic_invalid"], json!({ "undecodable": 1, "no_sni": 1, "oversized": 1, "undersized": 1 }));
        assert_eq!(status["counted"]["quic_invalid"], 4);
        assert_eq!(status["bans"][0]["source"], "2001:db8:7::/64");
        assert_eq!(status["bans"][0]["udp_only"], true);
        assert_eq!(status["bans"][0]["reason"], "quic_invalid");
    }

    #[test]
    fn one_source_cannot_take_all_the_places_of_a_listener() {
        let guard = Guard::new(Config::default());
        let open = Arc::new(Open::default());
        let take = |ip_: &str, busy| open.hold(&guard, ip(ip_), busy, 1);
        let held: Vec<_> = (0..OPEN_PER_SOURCE).map(|_| take("198.51.100.7", false).expect("within its limit")).collect();
        assert!(take("198.51.100.7", false).is_err(), "one more is refused");
        assert!(take("198.51.100.8", false).is_ok(), "its neighbour has its own");
        drop(held);
        assert!(open.by.lock().unwrap().is_empty(), "closed connections are not counted");
        // a listener that fills up gives each less, and an IPv6 /64 is one source
        let held: Vec<_> = (0..OPEN_PER_SOURCE_BUSY).map(|i| take(&format!("2001:470:1:2::{i:x}"), true).expect("within its limit")).collect();
        assert!(take("2001:470:1:2:ffff::1", true).is_err());
        assert!(take("2001:470:1:3::1", true).is_ok());
        drop(held);
        // a /48 is no way round it
        let held: Vec<_> = (0..OPEN_PER_SOURCE_BUSY * OPEN_PREFIX_FACTOR).map(|i| take(&format!("2001:470:1:{i:x}::1"), true).expect("within its limit")).collect();
        assert!(take("2001:470:1:ffff::1", true).is_err());
        drop(held);
        // an address that stands for many (a load balancer) or that is spared has no limit
        let mut spared = Spared::default();
        spared.add(ip("198.51.100.9"), 128);
        guard.set_spared(spared);
        for address in ["10.0.0.1", "127.0.0.1", "198.51.100.9"] {
            assert!((0..OPEN_PER_SOURCE * 2).all(|_| matches!(take(address, true), Ok(None))), "{address}");
        }
    }

    #[test]
    fn counts_start_over_in_each_window() {
        let g = Guard::new(small());
        for w in 0..5 {
            for _ in 0..19 {
                assert!(g.admit_tcp(ip("203.0.113.7"), T + w * WINDOW_SECS));
            }
        }
        assert!(g.exported(T + 50).is_empty(), "19 a window, for five windows, is never 20 in one");
    }

    #[test]
    fn a_measure_set_to_zero_or_a_guard_switched_off_bans_nobody() {
        let g = Guard::new(Config { connections_per_sec: 0, ..small() });
        (0..1000).for_each(|_| assert!(g.admit_tcp(ip("203.0.113.7"), T)));
        assert!(g.exported(T).is_empty());
        // the other measures still work
        (0..5).for_each(|_| g.half_open(ip("203.0.113.7"), T));
        assert_eq!(g.exported(T).len(), 1);

        let off = Guard::new(Config { enabled: false, ..small() });
        (0..1000).for_each(|_| {
            assert!(off.admit_tcp(ip("203.0.113.7"), T) && off.admit_udp(ip("203.0.113.7"), 100, T));
            off.half_open(ip("203.0.113.7"), T);
            off.quic_invalid(ip("203.0.113.7"), Invalid::NoSni, T);
        });
        assert!(off.exported(T).is_empty());
        assert_eq!(off.status(T)["counted"]["connections"], 0);
        assert_eq!(off.status(T)["quic_invalid"]["no_sni"], 0);
    }

    #[test]
    fn a_prefix_is_banned_when_its_addresses_together_go_over_its_threshold() {
        let g = Guard::new(small());
        // 59 connections from four addresses of a /24, each under 20: nothing
        for i in 0..59 {
            assert!(g.admit_tcp(ip(&format!("198.51.100.{}", 10 + i % 4)), T), "{i}");
        }
        assert!(g.exported(T).is_empty());
        // 60 (three times one source's) bans the /24
        assert!(!g.admit_tcp(ip("198.51.100.77"), T));
        assert_eq!(g.exported(T).iter().map(|(k, _, _)| k.to_string()).collect::<Vec<_>>(), vec!["198.51.100.0/24"]);
        assert!(!g.admit_tcp(ip("198.51.100.200"), T + 1), "every address of it is refused");
        assert!(g.admit_tcp(ip("198.51.101.1"), T + 1), "the next /24 is not");

        // IPv6: one source is a /64, the prefix a /48
        let g = Guard::new(small());
        for i in 0..20u32 {
            g.admit_tcp(ip(&format!("2001:db8:1:2::{:x}", i + 1)), T);
        }
        assert_eq!(g.exported(T).iter().map(|(k, _, _)| k.to_string()).collect::<Vec<_>>(), vec!["2001:db8:1:2::/64"], "twenty addresses of one /64 are one source");
        let g = Guard::new(small());
        for i in 0..60u32 {
            assert!(g.admit_tcp(ip(&format!("2001:db8:1:{:x}::1", i % 6)), T) || i == 59);
        }
        assert_eq!(g.exported(T).iter().map(|(k, _, _)| k.to_string()).collect::<Vec<_>>(), vec!["2001:db8:1::/48"]);
        // an IPv4-mapped address counts as the IPv4 one
        assert_eq!(Key::source(ip("::ffff:203.0.113.9")), Key::source(ip("203.0.113.9")));
        assert_eq!(Key::prefix(ip("::ffff:203.0.113.9")).to_string(), "203.0.113.0/24");
    }

    #[test]
    fn bans_run_out_and_each_new_one_lasts_twice_as_long_up_to_the_cap() {
        let g = Guard::new(small());
        let src = ip("203.0.113.7");
        let ban_at = |at: u64| (0..5).for_each(|_| g.half_open(src, at));
        let left = |at: u64| g.exported(at).iter().find(|(k, _, _)| *k == Key::source(src)).map(|(_, _, left)| *left);

        ban_at(T);
        assert_eq!(left(T), Some(60));
        assert!(g.banned(src, T + 59, true));
        assert!(!g.banned(src, T + 60, true) && left(T + 60).is_none(), "the first ban ran out");
        assert!(g.admit_tcp(src, T + 61), "and the source is served again");
        ban_at(T + 100);
        assert_eq!(left(T + 100), Some(120), "the second lasts twice as long");
        ban_at(T + 300);
        assert_eq!(left(T + 300), Some(240));
        ban_at(T + 600);
        assert_eq!(left(T + 600), Some(240), "no longer than the cap");
        assert_eq!(g.status(T + 600)["bans"][0]["offences"], 4);

        // a cap's time after the last ban ran out, the source is forgotten: a fresh start
        g.sweep(T + 840 + 240);
        assert_eq!(g.status(T + 1080)["remembered"], 0);
        ban_at(T + 1100);
        assert_eq!(left(T + 1100), Some(60));
        // but not earlier
        let g2 = Guard::new(small());
        (0..5).for_each(|_| g2.half_open(src, T));
        g2.sweep(T + 60 + 239);
        (0..5).for_each(|_| g2.half_open(src, T + 300));
        assert_eq!(g2.exported(T + 300)[0].2, 120);
        assert_eq!(Config::default().ttl(40), 86_400, "a big number of offences does not overflow");
    }

    #[test]
    fn a_tcp_measure_widens_a_udp_ban_but_not_the_other_way() {
        let g = Guard::new(small());
        let src = ip("192.0.2.9");
        assert!(!g.admit_udp(src, 30, T));
        assert!(g.exported(T)[0].1, "for UDP only");
        (0..5).for_each(|_| g.half_open(src, T + 1));
        assert!(!g.exported(T + 1)[0].1, "now for TCP too");
        assert!(g.banned(src, T + 1, true));
        // an active ban for both is not narrowed by a UDP measure
        let g = Guard::new(small());
        (0..5).for_each(|_| g.half_open(src, T));
        (0..4).for_each(|_| g.quic_invalid(src, Invalid::NoSni, T));
        assert!(!g.exported(T)[0].1);
        assert_eq!(g.status(T)["bans_total"], 1);
    }

    #[test]
    fn the_fleet_allowlisted_networks_and_addresses_that_are_not_public_are_never_banned() {
        let g = Guard::new(small());
        let mut spared = Spared::default();
        spared.add(ip("203.0.113.50"), 128); // a node of the fleet
        spared.add(ip("2001:db8:aa::"), 48); // an allowed network
        g.set_spared(spared);
        for _ in 0..100 {
            assert!(g.admit_tcp(ip("203.0.113.50"), T));
            assert!(g.admit_tcp(ip("2001:db8:aa:1::1"), T));
            for local in ["127.0.0.1", "10.1.2.3", "192.168.0.1", "172.16.0.1", "100.64.0.1", "169.254.1.1", "::1", "fd00::1", "fe80::1", "::ffff:10.0.0.1", "0.0.0.0"] {
                assert!(g.admit_tcp(ip(local), T), "{local}");
            }
        }
        // the node's neighbours are counted and banned, its /24 is not banned as a whole
        for i in 0..60 {
            g.admit_tcp(ip(&format!("203.0.113.{}", 1 + i % 3)), T);
        }
        let banned: Vec<String> = g.exported(T).iter().map(|(k, _, _)| k.to_string()).collect();
        assert_eq!(banned, vec!["203.0.113.1", "203.0.113.2", "203.0.113.3"], "sources yes, the prefix holding the node no");
        assert!(g.admit_tcp(ip("203.0.113.50"), T));
        assert_eq!(g.status(T)["counted"]["connections"], 261, "what is not public is not even counted");
    }

    #[test]
    fn sparing_an_address_lifts_its_ban() {
        let g = Guard::new(small());
        (0..5).for_each(|_| g.half_open(ip("198.51.100.4"), T));
        (0..5).for_each(|_| g.half_open(ip("198.51.100.5"), T));
        assert_eq!(g.exported(T).len(), 2);
        let mut spared = Spared::default();
        spared.add(ip("198.51.100.4"), 32);
        g.set_spared(spared);
        assert_eq!(g.exported(T).iter().map(|(k, _, _)| k.to_string()).collect::<Vec<_>>(), vec!["198.51.100.5"]);
        assert!(g.admit_tcp(ip("198.51.100.4"), T));
    }

    #[test]
    fn the_counters_stay_within_their_table_and_a_flood_of_sources_does_not_push_out_a_busy_one() {
        // one set of eight slots; sources only (a prefix of the flood would add up and be banned)
        let g = Guard::with_capacity(Config { prefix_factor: 0, ..small() }, 1, 16);
        assert_eq!(g.table.capacity(), WAYS);
        // a busy source, then a flood of others with a datagram each
        assert!(g.admit_udp(ip("203.0.113.7"), 25, T));
        for i in 0..10_000u32 {
            let a = Ipv4Addr::from(0xc633_0000 + i); // 198.51.0.0 and on
            g.admit_udp(IpAddr::V4(a), 1, T);
        }
        assert_eq!(g.table.tracked(T / WINDOW_SECS), WAYS, "never more than the table holds");
        // the busy one kept its count: five more ban it
        assert!(!g.admit_udp(ip("203.0.113.7"), 5, T));
        assert!(g.banned(ip("203.0.113.7"), T, false));
        // nobody of the flood was banned on counts it did not make
        assert_eq!(g.exported(T).len(), 1);
    }

    #[test]
    fn the_ban_table_has_a_cap_and_gives_up_the_bans_that_end_soonest() {
        let g = Guard::with_capacity(small(), 64, 16);
        for i in 0..40u32 {
            let a = IpAddr::V4(Ipv4Addr::from(0xcb00_7100 + i)); // 203.0.113.x
            (0..5).for_each(|_| g.half_open(a, T + u64::from(i)));
        }
        let bans = g.exported(T + 40);
        assert!(bans.len() <= 16, "{}", bans.len());
        // the newest bans are kept
        assert!(bans.iter().any(|(k, _, _)| k.to_string() == "203.0.113.39"));
        assert!(g.bans.read().unwrap().len() <= 16);
        let mut table: HashMap<Key, Ban> = HashMap::new();
        for i in 0..8u64 {
            table.insert(Key::source(IpAddr::V4(Ipv4Addr::from(i as u32 + 1))), Ban { until: T + i, udp_only: false, metric: Metric::HalfOpen, offences: 1 });
        }
        make_room(&mut table, T + 2, 8);
        assert_eq!(table.len(), 5, "the ran-out ones go first (until T+2 or earlier)");
    }

    #[test]
    fn allow_entries_are_networks_or_ip_lists_and_nothing_else() {
        assert_eq!(parse_allow("203.0.113.0/24"), Ok(Allow::Net(ip("203.0.113.0"), 24)));
        assert_eq!(parse_allow(" 2001:db8::1 "), Ok(Allow::Net(ip("2001:db8::1"), 128)));
        assert_eq!(parse_allow("::ffff:192.0.2.1"), Ok(Allow::Net(ip("192.0.2.1"), 32)));
        assert_eq!(parse_allow("::ffff:192.0.2.0/120"), Ok(Allow::Net(ip("192.0.2.0"), 24)));
        assert_eq!(parse_allow("$office"), Ok(Allow::List("office".into())));
        for bad in ["", "$", "$Office", "$no-dash", "203.0.113.0/33", "2001:db8::/129", "203.0.113.0/", "203.0.113.0/+8", "::ffff:192.0.2.0/64", "example.com", "203.0.113.0/24/1", "203.0.113"] {
            assert!(parse_allow(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn the_nodes_edge_addresses_and_ip_lists_given_are_spared() {
        let store = crate::store::testutil::temp_store();
        store.save_node(None, json!({ "name": "us", "ipv4": "203.0.113.1" })).unwrap();
        store.save_node(None, json!({ "name": "eu", "ipv6": "2001:db8::2", "enabled": false })).unwrap();
        let list = crate::lists::create(&store, json!({ "name": "office" })).await.unwrap();
        crate::lists::append_items(&store, list["id"].as_str().unwrap(), json!([{ "ip": "198.51.100.0/28" }])).await.unwrap();
        let allow = vec![Allow::List("office".into()), Allow::List("missing".into()), Allow::Net(ip("192.0.2.128"), 25)];
        let (spared, missing) = spared_from(&store, &[ip("203.0.113.9")], &allow);
        assert_eq!(missing, vec!["missing".to_string()]);
        for (key, yes) in [
            (Key::source(ip("203.0.113.1")), true),
            (Key::source(ip("2001:db8::7")), true), // the /64 of a disabled node
            (Key::source(ip("203.0.113.9")), true),
            (Key::source(ip("198.51.100.15")), true),
            (Key::source(ip("198.51.100.16")), false),
            (Key::prefix(ip("198.51.100.200")), true), // the /24 holds the office
            (Key::source(ip("192.0.2.200")), true),
            (Key::source(ip("192.0.2.100")), false),
            (Key::prefix(ip("203.0.112.1")), false),
        ] {
            assert_eq!(spared.covers(&key), yes, "{key}");
        }
    }

    #[test]
    fn a_batch_keeps_its_admitted_datagrams_in_front_paired_with_their_metadata() {
        use quinn::udp::RecvMeta;
        let mut storage = [[0u8; 4]; 4];
        for (i, b) in storage.iter_mut().enumerate() {
            *b = [i as u8; 4];
        }
        let mut bufs: Vec<IoSliceMut> = storage.iter_mut().map(|b| IoSliceMut::new(&mut b[..])).collect();
        let mut meta: Vec<RecvMeta> = (0..4)
            .map(|i| RecvMeta { addr: format!("192.0.2.{}:443", i + 1).parse().unwrap(), len: 4, stride: 4, ecn: None, dst_ip: None })
            .collect();
        // keep the second and the fourth (by their source)
        let kept = screen_batch(&mut bufs, &mut meta, 4, |m, _| m.addr.port() == 443 && matches!(m.addr.ip().to_string().as_str(), "192.0.2.2" | "192.0.2.4"));
        assert_eq!(kept, 2);
        assert_eq!((meta[0].addr.ip().to_string(), bufs[0][0]), ("192.0.2.2".to_string(), 1));
        assert_eq!((meta[1].addr.ip().to_string(), bufs[1][0]), ("192.0.2.4".to_string(), 3));
        // only the first n are looked at
        assert_eq!(screen_batch(&mut bufs, &mut meta, 1, |_, _| true), 1);
        assert_eq!(screen_batch(&mut bufs, &mut meta, 0, |_, _| true), 0);
    }

    #[test]
    fn coalesced_datagrams_are_counted_one_by_one_and_small_initials_are_invalid() {
        let g = Guard::new(small());
        let meta = quinn::udp::RecvMeta { addr: "203.0.113.7:5000".parse().unwrap(), len: 3000, stride: 1000, ecn: None, dst_ip: None };
        // three Initial-looking datagrams of 1000 bytes: too small, each
        let mut data = vec![0u8; 3000];
        for d in data.chunks_mut(1000) {
            d[..5].copy_from_slice(&[0xc0, 0, 0, 0, 1]);
        }
        assert!(screen_datagrams(&g, &meta, &data, T));
        let status = g.status(T);
        assert_eq!(status["counted"]["udp_datagrams"], 3);
        assert_eq!(status["quic_invalid"]["undersized"], 3);
        // a short-header datagram is not an Initial
        let short = vec![0x40u8; 1000];
        assert!(screen_datagrams(&g, &quinn::udp::RecvMeta { len: 1000, stride: 1000, ..meta }, &short, T));
        assert_eq!(g.status(T)["quic_invalid"]["undersized"], 3);
        // over the threshold: dropped
        assert!(!screen_datagrams(&g, &quinn::udp::RecvMeta { len: 27_000, stride: 1000, ..meta }, &vec![0x40u8; 27_000], T));
    }

    #[test]
    fn keys_are_written_as_the_automatic_firewall_writes_them() {
        assert_eq!(Key::source(ip("203.0.113.7")).to_string(), "203.0.113.7");
        assert_eq!(Key::prefix(ip("203.0.113.7")).to_string(), "203.0.113.0/24");
        assert_eq!(Key::source(ip("2001:db8:1:2:3:4:5:6")).to_string(), "2001:db8:1:2::/64");
        assert_eq!(Key::prefix(ip("2001:db8:1:2:3:4:5:6")).to_string(), "2001:db8:1::/48");
        assert_eq!(Key::prefix(ip("2001:db8:1:2::")).prefix_len(), 48);
    }

    #[test]
    fn only_ten_bans_a_minute_are_logged() {
        let g = Guard::new(Config { prefix_factor: 0, ..small() });
        for i in 0..30u32 {
            (0..5).for_each(|_| g.half_open(IpAddr::V4(Ipv4Addr::from(0xcb00_7100 + i)), T));
        }
        let b = g.log.lock().unwrap();
        assert_eq!((b.used, b.held), (10, 20));
    }
}
