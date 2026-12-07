//! Which edge nodes the tunnel client holds its connections to (see
//! [`super::client`]).
//!
//! Every [`PROBE_EVERY`] the client measures each node it knows of: the
//! time a TCP connection to it takes, and, from nodes that answer
//! [`super::PROBE_PATH`], their load and what they run. A node whose probe
//! fails [`DOWN_AFTER`] times in a row is down. The nodes are ranked by
//! their round-trip time (the median of the last few), made worse by load;
//! a connection goes to the best node no other connection holds, and the
//! rest of the ranking is the list to fall back on.
//!
//! A connection moves only when it must or when it clearly pays:
//!
//! - its node is down: at once, to the best node that is up (the new
//!   connection is up before the old one is let go);
//! - another free node has been better by a third and by [`BETTER_MS`] in
//!   [`BETTER_ROUNDS`] probe rounds in a row, and the connection has lasted
//!   [`SETTLE`]: so that two nodes about as good never trade places.

use super::ProbeAnswer;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How often every known node is measured.
pub const PROBE_EVERY: Duration = Duration::from_secs(30);
/// Probe failures in a row after which a node is down.
pub const DOWN_AFTER: u32 = 2;
/// Round-trip times kept per node (the median counts).
const RTT_KEPT: usize = 5;
/// A free node must take at most this share of the time of the node a
/// connection holds...
const BETTER_SHARE: f64 = 0.7;
/// ...and be faster by at least this many milliseconds...
pub const BETTER_MS: f64 = 20.0;
/// ...in this many probe rounds in a row...
pub const BETTER_ROUNDS: u32 = 3;
/// ...and the connection must have lasted this long, before it moves.
pub const SETTLE: Duration = Duration::from_secs(120);

/// What the client knows of one node.
#[derive(Clone, Debug, Default)]
pub struct NodeStats {
    /// Its name, from the edge or its probe.
    pub name: Option<String>,
    rtts: VecDeque<u32>,
    /// Failed probes in a row.
    pub fails: u32,
    pub last_ok: Option<Instant>,
    /// What it answered last (nodes before the probe answer nothing).
    pub answer: Option<ProbeAnswer>,
}

impl NodeStats {
    /// The median of the last round-trip times, in milliseconds.
    pub fn rtt_ms(&self) -> Option<u32> {
        let mut sorted: Vec<u32> = self.rtts.iter().copied().collect();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied()
    }

    pub fn up(&self) -> bool {
        self.fails < DOWN_AFTER
    }

    pub fn load(&self) -> Option<f64> {
        self.answer.as_ref().and_then(|a| a.load)
    }

    /// Lower is better; `None`: not measured yet, or down.
    pub fn score(&self) -> Option<f64> {
        if !self.up() {
            return None;
        }
        let rtt = f64::from(self.rtt_ms()?);
        // a node busier than 70 % of its CPUs counts as further away; one probe that failed, too
        let load = self.load().map_or(0.0, |l| ((l - 0.7) * 2.0).clamp(0.0, 3.0));
        Some(rtt * (1.0 + load) + 30.0 * f64::from(self.fails))
    }
}

/// The nodes as measured, and which connection is thinking of moving where.
#[derive(Default)]
pub struct Selector {
    stats: HashMap<SocketAddr, NodeStats>,
    /// Per connection slot: the node that beat its own, and in how many rounds in a row.
    better: HashMap<usize, (SocketAddr, u32)>,
}

/// Where a connection should go after a probe round, if anywhere.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Move {
    /// Its node is down.
    Failover(SocketAddr),
    /// Another node has been clearly better for a while.
    Better(SocketAddr),
}

impl Move {
    pub fn to(self) -> SocketAddr {
        match self {
            Move::Failover(a) | Move::Better(a) => a,
        }
    }
}

impl Selector {
    pub fn stats(&self, addr: &SocketAddr) -> Option<&NodeStats> {
        self.stats.get(addr)
    }

    /// Name a node (as the edge named it).
    pub fn name(&mut self, addr: SocketAddr, name: &str) {
        if !name.is_empty() {
            self.stats.entry(addr).or_default().name = Some(name.to_string());
        }
    }

    /// A probe of `addr`: its round-trip time and answer, or a failure.
    pub fn observe(&mut self, addr: SocketAddr, result: Result<(u32, Option<ProbeAnswer>), ()>, now: Instant) {
        let s = self.stats.entry(addr).or_default();
        match result {
            Ok((rtt, answer)) => {
                s.rtts.push_back(rtt);
                while s.rtts.len() > RTT_KEPT {
                    s.rtts.pop_front();
                }
                s.fails = 0;
                s.last_ok = Some(now);
                if let Some(a) = answer {
                    if !a.node.is_empty() {
                        s.name = Some(a.node.clone());
                    }
                    s.answer = Some(a);
                }
            }
            Err(()) => s.fails = s.fails.saturating_add(1),
        }
    }

    /// A connection to `addr` failed or was lost: it counts as a failed probe.
    pub fn failed(&mut self, addr: SocketAddr) {
        let s = self.stats.entry(addr).or_default();
        s.fails = s.fails.saturating_add(1);
    }

    /// `candidates` best first: the measured nodes that are up by their
    /// score, then those not measured yet (in the order given), then those
    /// that are down (the one up last first).
    pub fn ranking(&self, candidates: &[SocketAddr]) -> Vec<SocketAddr> {
        let mut seen = HashSet::new();
        let mut keyed: Vec<(u8, f64, i64, usize, SocketAddr)> = Vec::new();
        for (i, a) in candidates.iter().enumerate() {
            if !seen.insert(*a) {
                continue;
            }
            let s = self.stats.get(a);
            let (class, score, age) = match s {
                Some(s) if !s.up() => (2, 0.0, s.last_ok.map_or(i64::MAX, |t| t.elapsed().as_millis() as i64)),
                Some(s) => match s.score() {
                    Some(score) => (0, score, 0),
                    None => (1, 0.0, 0),
                },
                None => (1, 0.0, 0),
            };
            keyed.push((class, score, age, i, *a));
        }
        keyed.sort_by(|x, y| x.0.cmp(&y.0).then(x.1.total_cmp(&y.1)).then(x.2.cmp(&y.2)).then(x.3.cmp(&y.3)));
        keyed.into_iter().map(|k| k.4).collect()
    }

    /// The node a new connection goes to: the best that no connection holds
    /// and that did not just fail (`shunned`); else the best free one at all.
    pub fn pick(&self, candidates: &[SocketAddr], busy: &HashSet<SocketAddr>, shunned: impl Fn(&SocketAddr) -> bool) -> Option<SocketAddr> {
        let ranked: Vec<SocketAddr> = self.ranking(candidates).into_iter().filter(|a| !busy.contains(a)).collect();
        ranked.iter().find(|a| !shunned(a)).or(ranked.first()).copied()
    }

    /// After a probe round: should the connection of `slot`, to `current`
    /// for `lasted`, move, and where? `busy`: the nodes held (by it too).
    pub fn move_for(&mut self, slot: usize, current: SocketAddr, lasted: Duration, candidates: &[SocketAddr], busy: &HashSet<SocketAddr>) -> Option<Move> {
        let best_free = self.ranking(candidates).into_iter().find(|a| !busy.contains(a) && *a != current && self.stats.get(a).is_some_and(|s| s.score().is_some()));
        let cur = self.stats.get(&current);
        if cur.is_some_and(|s| !s.up()) {
            self.better.remove(&slot);
            return best_free.map(Move::Failover);
        }
        let (Some(best), Some(cur_score)) = (best_free, cur.and_then(NodeStats::score)) else {
            self.better.remove(&slot);
            return None;
        };
        let best_score = self.stats.get(&best).and_then(NodeStats::score).unwrap_or(f64::MAX);
        if !(best_score <= cur_score * BETTER_SHARE && cur_score - best_score >= BETTER_MS) {
            self.better.remove(&slot);
            return None;
        }
        let rounds = match self.better.get(&slot) {
            Some((to, n)) if *to == best => n + 1,
            _ => 1,
        };
        self.better.insert(slot, (best, rounds));
        if rounds >= BETTER_ROUNDS && lasted >= SETTLE {
            self.better.remove(&slot);
            return Some(Move::Better(best));
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 443))
    }

    fn ok(rtt: u32, load: Option<f64>) -> Result<(u32, Option<ProbeAnswer>), ()> {
        Ok((rtt, Some(ProbeAnswer { node: String::new(), load, ..Default::default() })))
    }

    #[test]
    fn nodes_rank_by_round_trip_and_load_and_down_ones_go_last() {
        let mut s = Selector::default();
        let now = Instant::now();
        let all = [a(1), a(2), a(3), a(4), a(5)];
        for _ in 0..3 {
            s.observe(a(1), ok(80, Some(0.1)), now);
            s.observe(a(2), ok(30, Some(0.2)), now);
            s.observe(a(3), ok(25, Some(1.5)), now); // fast but overloaded
            s.observe(a(4), ok(10, None), now);
        }
        s.observe(a(4), Err(()), now);
        s.observe(a(4), Err(()), now);
        // a(5) never measured: after the measured ones, before the down one
        assert_eq!(s.ranking(&all), vec![a(2), a(3), a(1), a(5), a(4)]);
        // one slow outlier does not move the median
        s.observe(a(2), ok(900, Some(0.2)), now);
        assert_eq!(s.stats(&a(2)).unwrap().rtt_ms(), Some(30));
        // the best free one, and one that just failed after the others
        let busy: HashSet<_> = [a(2)].into();
        assert_eq!(s.pick(&all, &busy, |_| false), Some(a(3)));
        assert_eq!(s.pick(&all, &busy, |x| *x == a(3)), Some(a(1)));
        assert_eq!(s.pick(&[a(2)], &busy, |_| false), None);
        // a node back up counts again
        s.observe(a(4), ok(10, None), now);
        assert_eq!(s.ranking(&all)[0], a(4));
    }

    #[test]
    fn a_connection_fails_over_at_once_and_moves_for_better_only_when_it_clearly_pays() {
        let mut s = Selector::default();
        let now = Instant::now();
        let all = [a(1), a(2), a(3)];
        for _ in 0..3 {
            s.observe(a(1), ok(50, None), now);
            s.observe(a(2), ok(45, None), now); // about as good: never worth a move
            s.observe(a(3), ok(200, None), now);
        }
        let busy: HashSet<_> = [a(1)].into();
        let long = SETTLE + Duration::from_secs(1);
        for _ in 0..10 {
            assert_eq!(s.move_for(0, a(1), long, &all, &busy), None, "no flapping between equals");
        }
        // a(2) becomes clearly better: it takes three rounds in a row, and a settled connection
        for _ in 0..3 {
            s.observe(a(2), ok(10, None), now);
        }
        assert_eq!(s.move_for(0, a(1), long, &all, &busy), None);
        assert_eq!(s.move_for(0, a(1), Duration::from_secs(5), &all, &busy), None, "too young to move");
        assert_eq!(s.move_for(0, a(1), long, &all, &busy), Some(Move::Better(a(2))));
        // a round where it is not better starts the count over
        assert_eq!(s.move_for(0, a(1), long, &all, &busy), None);
        s.observe(a(2), ok(48, None), now);
        s.observe(a(2), ok(48, None), now);
        s.observe(a(2), ok(48, None), now);
        assert_eq!(s.move_for(0, a(1), long, &all, &busy), None);
        // the node of the connection goes down: at once, to the best one up, however young
        s.observe(a(1), Err(()), now);
        assert_eq!(s.move_for(0, a(1), Duration::ZERO, &all, &busy), None, "one failed probe is not down");
        s.observe(a(1), Err(()), now);
        assert_eq!(s.move_for(0, a(1), Duration::ZERO, &all, &busy), Some(Move::Failover(a(2))));
        // a node another connection holds is not taken
        let both: HashSet<_> = [a(1), a(2)].into();
        assert_eq!(s.move_for(0, a(1), Duration::ZERO, &all, &both), Some(Move::Failover(a(3))));
        // nothing else up: it stays
        assert_eq!(s.move_for(0, a(1), Duration::ZERO, &[a(1)], &busy), None);
    }
}
