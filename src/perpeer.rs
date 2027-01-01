//! How many of something (connections, sessions) each address has open at a
//! time, so that nobody takes all there are.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

/// What each address has open; an IPv6 address counts with its /64, which
/// one visitor usually holds whole.
#[derive(Clone, Default)]
pub struct PerPeer(Arc<Mutex<HashMap<IpAddr, u32>>>);

/// One counted, until dropped.
pub struct Counted(PerPeer, IpAddr);

impl PerPeer {
    /// Count one more of `ip`; `None` when it has `most` already. A front on
    /// this host, which everybody then comes from, is not bounded.
    pub fn one(&self, ip: IpAddr, most: u32) -> Option<Counted> {
        let here = ip.to_canonical().is_loopback();
        let ip = crate::mail::peer_key(ip);
        let mut held = self.0.lock().unwrap();
        let n = held.entry(ip).or_insert(0);
        if *n >= most && !here {
            return None;
        }
        *n += 1;
        Some(Counted(self.clone(), ip))
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        let mut held = self.0 .0.lock().unwrap();
        if let Some(n) = held.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                held.remove(&self.1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_address_does_not_hold_them_all() {
        let open = PerPeer::default();
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let held: Vec<Counted> = (0..64).map(|n| open.one(ip(&format!("2001:db8::{n:x}")), 64).unwrap()).collect();
        assert!(open.one(ip("2001:db8::ffff"), 64).is_none(), "the /64 counts as one");
        assert!(open.one(ip("2001:db8:0:1::1"), 64).is_some() && open.one(ip("192.0.2.1"), 64).is_some());
        let front: Vec<_> = ["127.0.0.1", "::1", "::ffff:127.0.0.1"].iter().flat_map(|a| (0..65).map(|_| open.one(ip(a), 64)).collect::<Vec<_>>()).collect();
        assert!(front.iter().all(Option::is_some));
        drop((held, front));
        assert!(open.0.lock().unwrap().is_empty() && open.one(ip("2001:db8::1"), 64).is_some());
    }
}
