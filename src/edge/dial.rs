//! How a connection to an origin comes about: which of its addresses is
//! taken, and connections made before a request needs them.
//!
//! An origin with IPv4 and IPv6 addresses is tried at both, as browsers do
//! (RFC 8305, "Happy Eyeballs"): the first address gets [`HEAD_START`], then
//! the next one is tried beside it, and the first connection that stands is
//! the one used. Before, an address that swallowed packets (a family the
//! origin's network does not route) held a visitor for the whole connect
//! timeout, and got them an error though the other address was fine. One that
//! lost lately is tried last for a while ([`Slow`]).
//!
//! With the zone setting `origin_preconnect` a visitor's ClientHello has the
//! connection to the origin made while the handshake with the visitor still
//! goes on ([`Early`]): the request, one round trip later, finds it there.

use super::upstream::Stream;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinSet;

/// How long an address is tried alone before the next one is tried beside it.
pub const HEAD_START: Duration = Duration::from_millis(250);
/// How long an address that lost to a later one is tried last.
const SLOW_FOR: Duration = Duration::from_secs(300);
/// Addresses noted at most.
const MAX_SLOW: usize = 1024;

/// The addresses that lately did not answer in time, or refused, while
/// another one of the same origin took the connection.
#[derive(Default)]
pub struct Slow(Mutex<HashMap<SocketAddr, Instant>>);

impl Slow {
    fn lately(&self, addr: &SocketAddr) -> bool {
        self.0.lock().unwrap().get(addr).is_some_and(|at| at.elapsed() < SLOW_FOR)
    }

    fn won(&self, addr: &SocketAddr, lost: &[SocketAddr]) {
        let mut slow = self.0.lock().unwrap();
        slow.remove(addr);
        if slow.len() + lost.len() > MAX_SLOW {
            slow.retain(|_, at| at.elapsed() < SLOW_FOR);
        }
        for addr in lost {
            // (no room: it is tried in its turn again, no more)
            if slow.len() < MAX_SLOW {
                slow.insert(*addr, Instant::now());
            }
        }
    }
}

/// The order the addresses are tried in: as given, but the two families in
/// turn, each address once, and those slow lately last.
fn in_order(addrs: &[SocketAddr], slow: &Slow) -> Vec<SocketAddr> {
    let Some(first) = addrs.first() else { return Vec::new() };
    let (mut ours, mut others): (VecDeque<&SocketAddr>, VecDeque<&SocketAddr>) = addrs.iter().partition(|a| a.is_ipv4() == first.is_ipv4());
    let mut order: Vec<SocketAddr> = Vec::with_capacity(addrs.len());
    while !ours.is_empty() || !others.is_empty() {
        for addr in [ours.pop_front(), others.pop_front()].into_iter().flatten() {
            if !order.contains(addr) {
                order.push(*addr);
            }
        }
    }
    order.sort_by_cached_key(|a| slow.lately(a));
    order
}

/// Connect to one of an origin's addresses: the first that takes the
/// connection, each tried [`HEAD_START`] after the one before it, or at once
/// when that one failed. There is no limit on how long it takes in all.
///
/// `twin` is one more address, of the other family, that stands in for
/// `addrs` where these are silent or cannot be reached from here. Where they
/// refuse, that is the answer, at once: whoever asked has other addresses to
/// go on to, this one among them, and may prefer another. Its own failure is
/// never what is told.
pub async fn connect(addrs: &[SocketAddr], twin: Option<SocketAddr>, slow: &Slow) -> io::Result<TcpStream> {
    let twin = twin.filter(|t| !addrs.contains(t));
    let order = in_order(&addrs.iter().copied().chain(twin).collect::<Vec<_>>(), slow);
    let reach = |addr: SocketAddr| async move {
        TcpStream::connect(addr).await.map_err(|e| match e.raw_os_error() {
            // no such address family here: as unreachable as can be
            Some(libc::EAFNOSUPPORT) => io::Error::new(io::ErrorKind::NetworkUnreachable, e),
            _ => e,
        })
    };
    if let [one] = order.as_slice() {
        return reach(*one).await;
    }
    let mut left = order.iter().copied().enumerate();
    // (dropped with the attempts still under way, which end then)
    let mut trying = JoinSet::new();
    let mut failed = Vec::new();
    let mut error = None;
    let mut next = left.next();
    let mut due = tokio::time::Instant::now();
    loop {
        tokio::select! {
            biased;
            Some(done) = trying.join_next(), if !trying.is_empty() => {
                let Ok((i, addr, outcome)) = done else { continue };
                match outcome {
                    Ok(tcp) => {
                        // those tried before it had more time and are not there yet
                        let lost: Vec<SocketAddr> = order.iter().enumerate().filter(|(n, a)| *n < i || failed.contains(*a)).map(|(_, a)| *a).collect();
                        slow.won(&addr, &lost);
                        return Ok(tcp);
                    }
                    Err(e) => {
                        failed.push(addr);
                        if twin != Some(addr) {
                            let refused = |e: &io::Error| matches!(e.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset);
                            let all = twin.is_some() && addrs.iter().all(|a| failed.contains(a));
                            // (a refusal says more than an address nothing leads to)
                            if !error.as_ref().is_some_and(refused) {
                                error = Some(e);
                            }
                            if let Some(e) = error.take_if(|e| all && refused(e)) {
                                return Err(e);
                            }
                        }
                        due = tokio::time::Instant::now();
                    }
                }
            }
            _ = tokio::time::sleep_until(due), if next.is_some() => {
                if let Some((i, addr)) = next.take() {
                    trying.spawn(async move { (i, addr, reach(addr).await) });
                }
                next = left.next();
                due = tokio::time::Instant::now() + HEAD_START;
            }
            else => return Err(error.unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no address to connect to"))),
        }
    }
}

/// How long a connection made early waits for its request: the visitor's
/// handshake has a round trip to go, and an origin may close one that says
/// nothing for long (or have nothing else to serve others with meanwhile).
pub const EARLY_FOR: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 5 });
/// Connections made early and not taken yet, at most, to all origins together.
const MAX_EARLY: usize = 128;
/// The same, to one address of an origin: visitors choose the names they
/// shake hands for, and each name may be a way of connecting of its own.
const MAX_EARLY_THERE: usize = 4;
/// Origins remembered at most.
const MAX_SPOTS: usize = 2048;

/// Held by a connection for as long as it is open (see [`Early`]).
pub type Open = Arc<()>;

type Handed = io::Result<Stream>;

struct Spot {
    /// Shared with every connection open to this origin.
    open: Open,
    /// When a request last went there.
    used: Instant,
    /// When a connection was last made early.
    made: Option<Instant>,
    /// The one waiting (or still being made), and its number.
    waiting: Option<(u64, oneshot::Receiver<Handed>)>,
}

/// Connections to origins made before a request needs them, one at a time
/// for each origin and way of connecting (`K`) and few to one address, and
/// only where none is open that the request could use.
pub struct Early<K> {
    spots: Mutex<HashMap<K, Spot>>,
    /// How long an open connection stays usable after its last request.
    idle: Duration,
    count: std::sync::atomic::AtomicU64,
}

impl<K: std::hash::Hash + Eq + Clone + Send + 'static> Early<K> {
    pub fn new(idle: Duration) -> Self {
        Early { spots: Mutex::default(), idle, count: Default::default() }
    }

    /// A request goes to `at`: what is open there is usable for a while
    /// longer. (Nothing is kept about places no connection was made early to.)
    pub fn used(&self, at: &K) {
        if let Some(spot) = self.spots.lock().unwrap().get_mut(at) {
            spot.used = Instant::now();
        }
    }

    /// What a new connection to `at` holds while it is open.
    pub fn opened(&self, at: &K) -> Option<Open> {
        self.spots.lock().unwrap().get(at).map(|spot| spot.open.clone())
    }

    /// Make a connection to `at` with `dial`, unless one is open or on its way
    /// there, or too many are to the same address (`there`).
    pub fn make<F>(self: &Arc<Self>, at: K, there: impl Fn(&K) -> bool, dial: F)
    where
        F: Future<Output = Handed> + Send + 'static,
    {
        let number = self.count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let give = {
            let mut spots = self.spots.lock().unwrap();
            let idle = self.idle;
            let open = |s: &Spot| Arc::strong_count(&s.open) > 1;
            if spots.len() >= MAX_SPOTS {
                spots.retain(|_, s| s.waiting.is_some() || open(s) || s.used.elapsed() < idle);
            }
            let known = spots.contains_key(&at);
            let (mut waiting, mut near) = (0, 0);
            for (k, _) in spots.iter().filter(|(_, s)| s.waiting.is_some()) {
                waiting += 1;
                near += usize::from(there(k));
            }
            if (!known && spots.len() >= MAX_SPOTS) || waiting >= MAX_EARLY || near >= MAX_EARLY_THERE {
                return;
            }
            let spot = spots.entry(at.clone()).or_insert_with(|| Spot { open: Open::default(), used: Instant::now(), made: None, waiting: None });
            // the last one found no taker (or was refused): not again for every handshake
            let lately = spot.made.is_some_and(|at| at.elapsed() < EARLY_FOR * 2);
            if spot.waiting.is_some() || lately || (open(spot) && spot.used.elapsed() < idle) {
                return;
            }
            let (give, take) = oneshot::channel();
            spot.waiting = Some((number, take));
            spot.made = Some(Instant::now());
            give
        };
        let early = self.clone();
        tokio::spawn(async move {
            let made = dial.await;
            let stands = made.is_ok();
            let _ = give.send(made);
            if stands {
                tokio::time::sleep(EARLY_FOR).await;
            }
            // nobody came for it: closed
            if let Some(spot) = early.spots.lock().unwrap().get_mut(&at) {
                if spot.waiting.as_ref().is_some_and(|(n, _)| *n == number) {
                    spot.waiting = None;
                }
            }
        });
    }

    /// The connection made early to `at`, if there is one that is still good
    /// (waited for, if it is still being made). `Some(Err)` when making it
    /// took as long as a request may wait for one.
    pub async fn take(&self, at: &K) -> Option<Handed> {
        let (_, waiting) = {
            let mut spots = self.spots.lock().unwrap();
            let spot = spots.get_mut(at)?;
            let waiting = spot.waiting.take()?;
            // it was wanted: the next one may be made as soon as none is open
            spot.made = None;
            waiting
        };
        match waiting.await.ok()? {
            Ok(mut stream) => quiet(&mut stream).then_some(Ok(stream)),
            Err(e) if e.kind() == io::ErrorKind::TimedOut => Some(Err(e)),
            // (refused, say: the request finds out for itself how it is now)
            Err(_) => None,
        }
    }
}

/// Is a connection on which nothing was asked yet still open, and silent as
/// it should be? (TLS tickets that came meanwhile are read here.)
fn quiet(stream: &mut Stream) -> bool {
    let mut byte = [0u8; 1];
    let mut buf = tokio::io::ReadBuf::new(&mut byte);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    tokio::io::AsyncRead::poll_read(std::pin::Pin::new(stream), &mut cx, &mut buf).is_pending()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn families_take_turns_and_the_slow_go_last() {
        let slow = Slow::default();
        let (a, b, c) = (at("192.0.2.1:80"), at("192.0.2.2:80"), at("[2001:db8::1]:80"));
        assert_eq!(in_order(&[a, b, c, a], &slow), [a, c, b]);
        assert_eq!(in_order(&[c, a, b], &slow), [c, a, b]);
        assert!(in_order(&[], &slow).is_empty());
        slow.won(&c, &[a]);
        assert_eq!(in_order(&[a, b, c], &slow), [c, b, a]);
        slow.won(&a, &[]);
        assert_eq!(in_order(&[a, b, c], &slow), [a, c, b]);
    }

    /// An address that takes no connection and does not refuse one: a
    /// listener whose queue is full.
    async fn mute() -> (std::net::TcpListener, Vec<TcpStream>, SocketAddr) {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind(at("127.0.0.1:0")).unwrap();
        let listener = socket.listen(1).unwrap().into_std().unwrap();
        let addr = listener.local_addr().unwrap();
        let mut filled = Vec::new();
        while let Ok(Ok(s)) = tokio::time::timeout(Duration::from_millis(100), TcpStream::connect(addr)).await {
            filled.push(s);
        }
        (listener, filled, addr)
    }

    #[tokio::test]
    async fn an_address_that_does_not_answer_holds_nobody_up() {
        let (_listener, _filled, silent) = mute().await;
        let good = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let good = (good.local_addr().unwrap(), good);
        let slow = Slow::default();
        let started = Instant::now();
        let s = connect(&[silent, good.0], None, &slow).await.unwrap();
        assert_eq!(s.peer_addr().unwrap(), good.0);
        assert!(started.elapsed() >= HEAD_START && started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
        // it is tried last from then on
        let started = Instant::now();
        assert_eq!(connect(&[silent, good.0], None, &slow).await.unwrap().peer_addr().unwrap(), good.0);
        assert!(started.elapsed() < HEAD_START, "{:?}", started.elapsed());
        // a refusal is not waited out, and alone it is what one hears
        let closed = { std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap() };
        let started = Instant::now();
        assert_eq!(connect(&[closed, good.0], None, &Slow::default()).await.unwrap().peer_addr().unwrap(), good.0);
        assert!(started.elapsed() < HEAD_START);
        for addrs in [vec![closed], vec![closed, closed]] {
            assert_eq!(connect(&addrs, None, &slow).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        }
        assert!(connect(&[], None, &slow).await.is_err());

        // a stand-in: for an address that is silent, not for one that refuses, which is told at once
        let started = Instant::now();
        assert_eq!(connect(&[silent], Some(good.0), &Slow::default()).await.unwrap().peer_addr().unwrap(), good.0);
        assert_eq!(connect(&[closed], Some(silent), &Slow::default()).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        assert!(started.elapsed() < HEAD_START * 4, "{:?}", started.elapsed());
        // tried first (the other was slow lately) and refusing, it is no word on the other
        let slow = Slow::default();
        slow.won(&closed, &[good.0]);
        assert_eq!(connect(&[good.0], Some(closed), &slow).await.unwrap().peer_addr().unwrap(), good.0);
        // an address nothing leads to from here is no refusal
        let nowhere = at("[2001:db8::1]:9");
        if TcpStream::connect(nowhere).await.is_err_and(|e| e.kind() != io::ErrorKind::ConnectionRefused) {
            assert_eq!(connect(&[nowhere], Some(good.0), &Slow::default()).await.unwrap().peer_addr().unwrap(), good.0);
            assert_eq!(connect(&[nowhere, closed], None, &Slow::default()).await.unwrap_err().kind(), io::ErrorKind::ConnectionRefused);
        }
    }

    #[tokio::test]
    async fn few_connections_are_made_early_to_one_address_whatever_the_names() {
        let early: Arc<Early<(u16, &str)>> = Arc::new(Early::new(Duration::from_secs(60)));
        let made = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        for name in 0..40u16 {
            for place in ["one", "other"] {
                let made = made.clone();
                early.make((name, place), |k| k.1 == place, async move {
                    made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    std::future::pending().await
                });
            }
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(made.load(std::sync::atomic::Ordering::SeqCst), 2 * MAX_EARLY_THERE);
    }

    #[tokio::test]
    async fn a_connection_made_early_is_taken_once_while_it_is_good() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let early: Arc<Early<&str>> = Arc::new(Early::new(Duration::from_secs(60)));
        let dial = |open: Option<Open>| async move { TcpStream::connect(addr).await.map(|s| Stream::Plain(s, open)) };
        assert!(early.take(&"a").await.is_none() && early.opened(&"a").is_none(), "nothing is kept of places nobody asked for");
        early.make("a", |_| true, dial(None));
        early.make("a", |_| true, async { panic!("one is on its way") });
        let taken = early.take(&"a").await.unwrap().unwrap();
        assert!(early.take(&"a").await.is_none(), "one connection, one taker");
        // while one is open and was used lately, none is made
        drop(taken);
        let open = early.opened(&"a").unwrap();
        early.used(&"a");
        early.make("a", |_| true, async { panic!("one is open") });
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(early.take(&"a").await.is_none());
        drop(open);
        // one the origin closed is not given out
        early.make("a", |_| true, dial(None));
        let _first = listener.accept().await.unwrap();
        drop(listener.accept().await.unwrap());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(early.take(&"a").await.is_none());
        // one nobody comes for is let go, and not made again at once
        early.make("a", |_| true, dial(None));
        let (mut unused, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1];
        let n = tokio::time::timeout(EARLY_FOR * 3, tokio::io::AsyncReadExt::read(&mut unused, &mut buf)).await.unwrap().unwrap();
        assert_eq!(n, 0, "closed");
        early.make("a", |_| true, async { panic!("not again so soon") });
        assert!(early.take(&"a").await.is_none());
        // how a failure ends: at once told where it took all the time there is, else found out again
        for (kind, told) in [(io::ErrorKind::TimedOut, true), (io::ErrorKind::ConnectionRefused, false)] {
            let early: Arc<Early<&str>> = Arc::new(Early::new(Duration::from_secs(60)));
            early.make("b", |_| true, async move { Err(io::Error::new(kind, "no")) });
            assert_eq!(early.take(&"b").await.is_some(), told);
        }
    }
}
