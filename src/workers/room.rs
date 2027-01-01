//! How a node's Workers share its places and its memory.
//!
//! A node runs so many invocations at a time, and its process has so much
//! memory. Both are everybody's: what one account's Workers, or one Worker,
//! may have of them is a share, so that the others, and the sign-in service
//! above all, go on working beside one that waits long or holds much.
//!
//! [`Places`] are the invocations at a time. [`Purse`] is the memory of all
//! Workers together: what each script holds ([`super::mem`]) and the bodies
//! that are kept for it outside of it ([`hold`]).

use super::auth_service;
use bytes::Bytes;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Whom a script is of, as far as shares go.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Whose {
    /// The sign-in service: it has places of its own, and is never the one
    /// that gives way.
    SignIn,
    /// The administrators' scripts.
    Administrators,
    Account(String),
}

impl Whose {
    pub fn of(script: &str, owner: Option<&str>) -> Whose {
        match owner {
            _ if script == auth_service::SCRIPT_NAME => Whose::SignIn,
            Some(owner) => Whose::Account(owner.into()),
            None => Whose::Administrators,
        }
    }
}

/// Places for invocations, and the shares of them.
pub struct Places {
    all: Arc<Semaphore>,
    /// Kept apart for the sign-in service.
    sign_in: Arc<Semaphore>,
    /// What one account may take, and one script of the administrators'.
    account: usize,
    script: usize,
    shares: Mutex<HashMap<(Whose, String), Weak<Semaphore>>>,
}

/// One of them, given back when dropped.
pub struct Place {
    _all: OwnedSemaphorePermit,
    _share: Option<(OwnedSemaphorePermit, Arc<Semaphore>)>,
}

impl Places {
    pub fn new(all: usize) -> Places {
        Places {
            all: Arc::new(Semaphore::new(all)),
            sign_in: Arc::new(Semaphore::new((all / 4).max(4))),
            // (a chain of an account's Workers that call one another takes one for each)
            account: (all / 4).max(usize::from(super::MAX_WORKER_DEPTH) + 2).min(all),
            script: (all * 3 / 4).max(1),
            shares: Mutex::default(),
        }
    }

    /// The share `script` takes from; `None`: it has places of its own.
    fn share(&self, whose: &Whose, script: &str) -> Option<Arc<Semaphore>> {
        let (key, most) = match whose {
            Whose::SignIn => return None,
            Whose::Administrators => ((whose.clone(), script.to_string()), self.script),
            Whose::Account(_) => ((whose.clone(), String::new()), self.account),
        };
        let mut shares = self.shares.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(share) = shares.get(&key).and_then(Weak::upgrade) {
            return Some(share);
        }
        shares.retain(|_, s| s.strong_count() > 0);
        let share = Arc::new(Semaphore::new(most));
        shares.insert(key, Arc::downgrade(&share));
        Some(share)
    }

    /// A place, once there is one. (The share first: who waits for room in
    /// their own keeps nobody else waiting.)
    pub async fn take(&self, whose: &Whose, script: &str) -> Place {
        const OPEN: &str = "never closed";
        let Some(share) = self.share(whose, script) else {
            let all = tokio::select! {
                biased;
                place = self.all.clone().acquire_owned() => place,
                place = self.sign_in.clone().acquire_owned() => place,
            };
            return Place { _all: all.expect(OPEN), _share: None };
        };
        let mine = share.clone().acquire_owned().await.expect(OPEN);
        let all = self.all.clone().acquire_owned().await.expect(OPEN);
        Place { _all: all, _share: Some((mine, share)) }
    }

    /// A place, if there is one now.
    pub fn take_now(&self, whose: &Whose, script: &str) -> Option<Place> {
        let Some(share) = self.share(whose, script) else {
            let all = self.all.clone().try_acquire_owned().or_else(|_| self.sign_in.clone().try_acquire_owned());
            return Some(Place { _all: all.ok()?, _share: None });
        };
        let mine = share.clone().try_acquire_owned().ok()?;
        Some(Place { _all: self.all.clone().try_acquire_owned().ok()?, _share: Some((mine, share)) })
    }
}

/// The memory of all Workers of the node together.
pub struct Purse {
    /// What they may hold, and one account's.
    most: i64,
    held: Arc<AtomicI64>,
    accounts: Mutex<HashMap<String, Weak<AtomicI64>>>,
}

/// A body this small is kept whatever else is: a sign-in is one.
const SMALL: usize = 64 << 10;
/// A script that holds no more than this is not the one to stop.
const LITTLE: i64 = 16 << 20;
/// How long a body waits for room.
const PATIENCE: Duration = Duration::from_secs(5);

/// The purse of this process: 60 % of what it may use.
pub fn purse() -> &'static Purse {
    static PURSE: LazyLock<Purse> = LazyLock::new(|| {
        let memory = crate::memlimit::own_limit().or_else(|| crate::memlimit::installed().map(|n| n / 4 * 3)).unwrap_or(4 << 30);
        Purse::new(i64::try_from(memory / 5 * 3).unwrap_or(i64::MAX))
    });
    &PURSE
}

impl Purse {
    pub fn new(most: i64) -> Purse {
        Purse { most, held: Arc::default(), accounts: Mutex::default() }
    }

    /// An account to take from it in, with nothing in it.
    pub fn open(&self, whose: &Whose) -> Taken {
        let account = match whose {
            Whose::Account(id) => {
                let mut accounts = self.accounts.lock().unwrap_or_else(|e| e.into_inner());
                let known = accounts.get(id).and_then(Weak::upgrade);
                Some(known.unwrap_or_else(|| {
                    accounts.retain(|_, a| a.strong_count() > 0);
                    let new = Arc::default();
                    accounts.insert(id.clone(), Arc::downgrade(&new));
                    new
                }))
            }
            _ => None,
        };
        Taken { bytes: AtomicI64::new(0), most: self.most, gives_way: *whose != Whose::SignIn, all: self.held.clone(), account }
    }
}

/// What one script, or one body, has taken; given back when dropped.
#[derive(Debug)]
pub struct Taken {
    bytes: AtomicI64,
    most: i64,
    gives_way: bool,
    all: Arc<AtomicI64>,
    account: Option<Arc<AtomicI64>>,
}

impl Taken {
    /// It is `bytes` from now on.
    pub fn set(&self, bytes: i64) {
        let more = bytes - self.bytes.swap(bytes, Ordering::Relaxed);
        self.all.fetch_add(more, Ordering::Relaxed);
        if let Some(account) = &self.account {
            account.fetch_add(more, Ordering::Relaxed);
        }
    }

    pub fn bytes(&self) -> i64 {
        self.bytes.load(Ordering::Relaxed)
    }

    /// Whether there would be room for `more`, for `of` parts in eight of it all.
    fn room(&self, more: i64, of: i64) -> bool {
        let fits = |held: &AtomicI64, most: i64| held.load(Ordering::Relaxed) + more <= most / 8 * of;
        !self.gives_way || fits(&self.all, self.most) && self.account.as_ref().is_none_or(|a| fits(a, self.most / 2))
    }

    /// Whether all hold too much and this one, a script, is one to stop for
    /// it: one that holds more than a little.
    pub fn is_too_much(&self) -> bool {
        self.bytes() > LITTLE && !self.room(0, 8)
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        self.set(0);
    }
}

/// Bytes that are counted for as long as anybody has them.
struct Held {
    data: Bytes,
    _taken: Taken,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// A body that is being read into memory for a Worker: [`Reading::more`]
/// before each piece is kept, [`Reading::done`] with all of it.
pub struct Reading(Taken);

/// What a body is refused with for which there is no room.
pub const NO_ROOM: &str = "the node has no memory left for this body";

impl Reading {
    pub fn new(whose: &Whose) -> Reading {
        Reading::of(purse(), whose)
    }

    fn of(purse: &Purse, whose: &Whose) -> Reading {
        Reading(purse.open(whose))
    }

    /// Room for `n` bytes more, if there is some now. (Bodies have half of
    /// the memory at most: the rest is for the scripts that read them.)
    pub fn more_now(&self, n: usize) -> bool {
        let all = self.0.bytes() + n as i64;
        let fits = all <= SMALL as i64 || self.0.room(n as i64, 4);
        if fits {
            self.0.set(all);
        }
        fits
    }

    /// Room for `n` bytes more, waited for a moment.
    pub async fn more(&self, n: usize) -> Result<(), String> {
        let until = tokio::time::Instant::now() + PATIENCE;
        while !self.more_now(n) {
            if tokio::time::Instant::now() >= until {
                return Err(NO_ROOM.into());
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Ok(())
    }

    /// The body, counted until the last of it is dropped.
    pub fn done(self, data: Bytes) -> Bytes {
        if data.is_empty() {
            return data;
        }
        self.0.set(data.len() as i64);
        Bytes::from_owner(Held { data, _taken: self.0 })
    }
}

/// `data`, which is there already, counted for as long as anybody has it;
/// `None`: there is no room for it.
pub fn hold(whose: &Whose, data: Bytes) -> Option<Bytes> {
    let reading = Reading::new(whose);
    reading.more_now(data.len()).then(|| reading.done(data))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account(id: &str) -> Whose {
        Whose::Account(id.into())
    }

    #[test]
    fn whom_a_script_is_of() {
        assert_eq!(Whose::of("shop", None), Whose::Administrators);
        assert_eq!(Whose::of("shop", Some("u1")), account("u1"));
        assert_eq!(Whose::of(auth_service::SCRIPT_NAME, None), Whose::SignIn);
    }

    #[tokio::test]
    async fn no_account_and_no_script_takes_every_place() {
        let places = Places::new(32);
        let all_of = |whose: Whose, script: &'static str| std::iter::from_fn(|| places.take_now(&whose, script)).collect::<Vec<_>>();
        let first = all_of(account("u1"), "a");
        assert_eq!(first.len(), 8);
        assert!(places.take_now(&account("u1"), "b").is_none(), "another script of the same account");
        let busy = all_of(Whose::Administrators, "busy");
        assert_eq!(busy.len(), 24);
        // now every place is taken: the sign-in service has some of its own
        assert!(places.take_now(&account("u2"), "a").is_none());
        let sign_in = all_of(Whose::SignIn, auth_service::SCRIPT_NAME);
        assert_eq!(sign_in.len(), 8);
        // who waits gets one as soon as one is given back
        let second = account("u2");
        let waits = places.take(&second, "a");
        tokio::pin!(waits);
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut waits).await.is_err());
        drop(busy);
        tokio::time::timeout(Duration::from_secs(5), waits).await.expect("a place");
        drop((first, sign_in));
        assert_eq!(all_of(account("u1"), "b").len(), 8, "given back");
        assert!(places.shares.lock().unwrap().len() <= 3, "and who has none is forgotten");
        // the smallest node: a chain of Workers that call one another still fits
        assert_eq!(std::iter::from_fn(|| Places::new(16).take_now(&account("u1"), "a")).take(3).count(), 3);
        assert!(Places::new(16).account > usize::from(super::super::MAX_WORKER_DEPTH) + 1);
    }

    #[test]
    fn who_holds_much_is_stopped_when_all_hold_too_much() {
        const M: i64 = 1 << 20;
        let purse = Purse::new(400 * M);
        let (big, other, little, auth) = (purse.open(&Whose::Administrators), purse.open(&Whose::Administrators), purse.open(&Whose::Administrators), purse.open(&Whose::SignIn));
        big.set(200 * M);
        other.set(150 * M);
        (little.set(10 * M), auth.set(30 * M));
        assert!(!big.is_too_much());
        other.set(200 * M);
        assert!(other.is_too_much() && big.is_too_much() && !little.is_too_much() && !auth.is_too_much());
        drop(other);
        assert!(!big.is_too_much());
        drop(big);
        // one account has half
        let (a, b) = (purse.open(&account("u1")), purse.open(&account("u1")));
        (a.set(100 * M), b.set(90 * M));
        assert!(!a.is_too_much());
        b.set(110 * M);
        assert!(a.is_too_much() && b.is_too_much());
        let next = purse.open(&account("u2"));
        next.set(20 * M);
        assert!(!next.is_too_much());
        drop((a, b, little, auth, next));
        assert_eq!(purse.held.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn bodies_are_counted_until_the_last_of_them_is_gone() {
        let purse = Purse::new(64 << 20);
        let read = |whose: Whose, n: usize| {
            let r = Reading::of(&purse, &whose);
            r.more_now(n).then(|| r.done(Bytes::from(vec![1; n])))
        };
        let first = read(account("u1"), 10 << 20).unwrap();
        assert!(read(account("u1"), 10 << 20).is_none(), "an account's share is a quarter");
        let second = read(Whose::Administrators, 20 << 20).unwrap();
        assert!(read(Whose::Administrators, 10 << 20).is_none());
        assert!(read(Whose::Administrators, 1000).is_some(), "a small one always fits");
        let part = first.slice(5..10);
        drop((first, second));
        assert_eq!(purse.held.load(Ordering::Relaxed), 10 << 20);
        drop(part);
        assert_eq!(purse.held.load(Ordering::Relaxed), 0);
    }
}
