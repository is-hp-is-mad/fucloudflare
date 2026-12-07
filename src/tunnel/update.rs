//! When the tunnel client takes a new binary (see [`super::client`]).
//!
//! The client follows the fleet, not GitHub: it may sit where GitHub is
//! slow or out of reach, the nodes never are. From the probes of the nodes
//! ([`super::PROBE_PATH`]) it learns what each runs, whether that is trusted
//! there (not a release still on trial) and its signature. It takes a
//! binary only when all of this holds:
//!
//! - its tunnel follows the fleet's releases (the panel's switch) and the
//!   client has the release key (`FUCF_RELEASE_KEY`);
//! - at least two thirds of the nodes that are up run it, trusted, and its
//!   signature holds against the client's own key: one node, or a node
//!   that lies, cannot hand anything to clients;
//! - it was signed after the binary the client runs (never back to older
//!   ones), and did not fail here before;
//! - it has been that for [`SOAK`] in a row, so a roll-out that stops
//!   halfway does not reach the clients.
//!
//! The client then fetches it from a node that runs it, checks its digest
//! and signature again, and turns into it on trial (see
//! [`crate::release::Updater`]): if no connection gets its configuration
//! in the trial, it goes back to what it ran before, for good.

use super::ProbeAnswer;
use crate::release::{signed_at, verify};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// How long a release must have been the fleet's before clients take it.
pub const SOAK: Duration = Duration::from_secs(600);
/// How long a new binary has to prove itself (a connection that got its configuration).
pub const TRIAL: Duration = Duration::from_secs(120);
/// The largest binary taken.
pub const MAX_BINARY: usize = 256 << 20;

/// What the fleet runs, as far as the client may take it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Offer {
    pub exe: String,
    pub signature: String,
    pub signed_at: u64,
    pub tag: Option<String>,
    /// The nodes that run it (to fetch it from).
    pub holders: Vec<SocketAddr>,
    /// Of how many up.
    pub of: usize,
}

/// The binary that at least two thirds of the nodes that are up (`up`,
/// with what each answered: nothing from nodes before the probe) run,
/// trusted, signed with `key`.
pub fn consensus(key: &str, up: &[(SocketAddr, Option<&ProbeAnswer>)]) -> Option<Offer> {
    let mut by_exe: HashMap<&str, Offer> = HashMap::new();
    for (addr, answer) in up {
        let Some(a) = answer else { continue };
        let Some(sig) = a.signature.as_deref().map(str::trim) else { continue };
        if a.exe.is_empty() || !a.trusted || verify(key, &a.exe, sig).is_err() {
            continue;
        }
        let at = signed_at(sig).unwrap_or(0);
        let offer = by_exe.entry(&a.exe).or_insert_with(|| Offer { exe: a.exe.clone(), signature: sig.to_string(), signed_at: at, tag: None, holders: Vec::new(), of: up.len() });
        if at > offer.signed_at {
            (offer.signature, offer.signed_at) = (sig.to_string(), at);
        }
        if offer.tag.is_none() {
            offer.tag = a.tag.clone().filter(|t| !t.is_empty());
        }
        offer.holders.push(*addr);
    }
    by_exe.into_values().filter(|o| o.holders.len() * 3 >= up.len() * 2).max_by_key(|o| o.holders.len())
}

/// When the binary the client runs was signed: as one of its own signatures
/// says, else as a node that runs it too says, else (a binary put there by
/// hand) when its file was written, which is after.
pub fn own_signed(key: &str, own: &str, kept: Option<&str>, answers: &[&ProbeAnswer], written: Option<u64>) -> Option<u64> {
    let checked = |sig: &str| verify(key, own, sig.trim()).ok().and_then(|_| signed_at(sig.trim()));
    kept.and_then(checked)
        .or_else(|| answers.iter().filter(|a| a.exe == own).filter_map(|a| a.signature.as_deref()).find_map(checked))
        .or(written)
}

/// What to do about updates now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Updates are off: why.
    Off(&'static str),
    /// Nothing the fleet agrees on.
    NoConsensus,
    /// This client runs what the fleet runs.
    Current,
    /// The fleet's binary is not for this client: why.
    Refused { exe: String, why: &'static str },
    /// Taken once it has been the fleet's for this much longer.
    Soaking { exe: String, left: Duration },
    Take(Offer),
}

impl Decision {
    /// For the status the edge asks for: a word, and the release in question.
    pub fn summary(&self) -> (&'static str, Option<&str>) {
        match self {
            Decision::Off(_) => ("off", None),
            Decision::NoConsensus => ("waiting", None),
            Decision::Current => ("current", None),
            Decision::Refused { exe, .. } => ("refused", Some(exe)),
            Decision::Soaking { exe, .. } => ("soaking", Some(exe)),
            Decision::Take(o) => ("updating", Some(&o.exe)),
        }
    }
}

/// The state of the decision between probe rounds.
#[derive(Default)]
pub struct Tracker {
    /// The fleet's binary, and since when it is.
    since: Option<(String, Instant)>,
}

/// What the client knows when it decides.
pub struct Facts<'a> {
    /// The panel's switch (the edge sends it with the configuration).
    pub enabled: bool,
    pub key: Option<&'a str>,
    pub own: &'a str,
    pub own_signed: Option<u64>,
    /// Binaries that failed their trial here.
    pub rejected: &'a [String],
    pub up: &'a [(SocketAddr, Option<&'a ProbeAnswer>)],
    pub soak: Duration,
}

impl Tracker {
    pub fn decide(&mut self, f: &Facts, now: Instant) -> Decision {
        let Some(key) = f.key else {
            self.since = None;
            return Decision::Off("no release key (FUCF_RELEASE_KEY)");
        };
        if !f.enabled {
            self.since = None;
            return Decision::Off("turned off for this tunnel in the panel");
        }
        let Some(offer) = consensus(key, f.up) else {
            self.since = None;
            return Decision::NoConsensus;
        };
        if offer.exe == f.own {
            self.since = None;
            return Decision::Current;
        }
        if f.rejected.iter().any(|r| *r == offer.exe) {
            return Decision::Refused { exe: offer.exe, why: "it failed its trial here before" };
        }
        if f.own_signed.is_some_and(|own| offer.signed_at <= own) {
            return Decision::Refused { exe: offer.exe, why: "it is not newer than the binary this client runs" };
        }
        let since = match &self.since {
            Some((exe, at)) if *exe == offer.exe => *at,
            _ => {
                self.since = Some((offer.exe.clone(), now));
                now
            }
        };
        let soaked = now.saturating_duration_since(since);
        if soaked < f.soak {
            return Decision::Soaking { exe: offer.exe, left: f.soak - soaked };
        }
        Decision::Take(offer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release::{keygen, sha256_hex, sign_at};

    fn a(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 443))
    }

    struct Keys {
        private: String,
        public: String,
    }

    fn keys() -> Keys {
        let (private, public) = keygen().unwrap();
        Keys { private, public }
    }

    fn answer(k: &Keys, exe: &str, at: u64, trusted: bool) -> ProbeAnswer {
        ProbeAnswer { node: "n".into(), exe: exe.into(), trusted, signature: Some(sign_at(&k.private, exe, at).unwrap()), ..Default::default() }
    }

    #[test]
    fn the_fleet_agrees_on_a_signed_trusted_binary_held_by_two_thirds() {
        let k = keys();
        let (old, new) = (sha256_hex(b"old"), sha256_hex(b"new"));
        let n_old = answer(&k, &old, 100, true);
        let n_new = answer(&k, &new, 200, true);
        let on_trial = answer(&k, &new, 200, false);
        let other = keys();
        let forged = answer(&other, &new, 300, true);
        // 2 of 3: enough; nodes before the probe count among those up
        let up = [(a(1), Some(&n_new)), (a(2), Some(&n_new)), (a(3), None)];
        let o = consensus(&k.public, &up).unwrap();
        assert_eq!((o.exe.as_str(), o.signed_at, o.holders.clone(), o.of), (new.as_str(), 200, vec![a(1), a(2)], 3));
        // 2 of 4: not
        let up = [(a(1), Some(&n_new)), (a(2), Some(&n_new)), (a(3), Some(&n_old)), (a(4), None)];
        assert_eq!(consensus(&k.public, &up), None);
        // on trial, or signed with another key: does not count
        let up = [(a(1), Some(&n_new)), (a(2), Some(&on_trial)), (a(3), Some(&forged))];
        assert_eq!(consensus(&k.public, &up), None);
        let up = [(a(1), Some(&n_new)), (a(2), Some(&n_new)), (a(3), Some(&forged))];
        assert_eq!(consensus(&k.public, &up).unwrap().holders, vec![a(1), a(2)]);
        // a signature that is not for that digest does not count
        let mut swapped = n_new.clone();
        swapped.signature = n_old.signature.clone();
        assert_eq!(consensus(&k.public, &[(a(1), Some(&swapped))]), None);
        assert_eq!(consensus(&k.public, &[]), None);
    }

    #[test]
    fn a_client_takes_the_fleets_binary_only_when_on_newer_and_soaked() {
        let k = keys();
        let (old, new) = (sha256_hex(b"old"), sha256_hex(b"new"));
        let n_new = answer(&k, &new, 200, true);
        let up = [(a(1), Some(&n_new)), (a(2), Some(&n_new))];
        let soak = Duration::from_secs(600);
        let facts = |enabled, key, own_signed, rejected: &'static [String]| Facts { enabled, key, own: &old, own_signed, rejected, up: &up, soak };
        let mut t = Tracker::default();
        let t0 = Instant::now();
        assert!(matches!(t.decide(&facts(true, None, Some(100), &[]), t0), Decision::Off(_)));
        assert!(matches!(t.decide(&facts(false, Some(&k.public), Some(100), &[]), t0), Decision::Off(_)));
        // soaking first, then taken
        assert_eq!(t.decide(&facts(true, Some(&k.public), Some(100), &[]), t0), Decision::Soaking { exe: new.clone(), left: soak });
        let later = t0 + Duration::from_secs(300);
        assert_eq!(t.decide(&facts(true, Some(&k.public), Some(100), &[]), later), Decision::Soaking { exe: new.clone(), left: Duration::from_secs(300) });
        let Decision::Take(o) = t.decide(&facts(true, Some(&k.public), Some(100), &[]), t0 + soak) else { panic!("not taken") };
        assert_eq!(o.exe, new);
        // a round without agreement starts the soak over
        let mut t2 = Tracker::default();
        t2.decide(&facts(true, Some(&k.public), Some(100), &[]), t0);
        let none: [(SocketAddr, Option<&ProbeAnswer>); 1] = [(a(1), None)];
        assert_eq!(t2.decide(&Facts { up: &none, ..facts(true, Some(&k.public), Some(100), &[]) }, t0 + Duration::from_secs(500)), Decision::NoConsensus);
        assert!(matches!(t2.decide(&facts(true, Some(&k.public), Some(100), &[]), t0 + soak), Decision::Soaking { .. }));
        // older or as old as this one, or failed here: never
        let mut t3 = Tracker::default();
        assert!(matches!(t3.decide(&facts(true, Some(&k.public), Some(200), &[]), t0 + soak * 2), Decision::Refused { .. }));
        let bad: &'static [String] = Box::leak(Box::new([new.clone()]));
        assert!(matches!(t3.decide(&facts(true, Some(&k.public), Some(100), bad), t0 + soak * 2), Decision::Refused { .. }));
        // already running it
        let mut t4 = Tracker::default();
        assert_eq!(t4.decide(&Facts { own: &new, ..facts(true, Some(&k.public), Some(200), &[]) }, t0), Decision::Current);
    }

    #[test]
    fn the_signing_time_of_the_own_binary_comes_from_a_signature_before_the_file() {
        let k = keys();
        let own = sha256_hex(b"own");
        let kept = sign_at(&k.private, &own, 150).unwrap();
        let peer = answer(&k, &own, 160, true);
        let stranger = answer(&k, &sha256_hex(b"other"), 170, true);
        assert_eq!(own_signed(&k.public, &own, Some(&kept), &[&peer], Some(999)), Some(150));
        assert_eq!(own_signed(&k.public, &own, None, &[&stranger, &peer], Some(999)), Some(160));
        assert_eq!(own_signed(&k.public, &own, Some("2.1.bogus"), &[&stranger], Some(999)), Some(999));
        assert_eq!(own_signed(&k.public, &own, None, &[], None), None);
    }
}
