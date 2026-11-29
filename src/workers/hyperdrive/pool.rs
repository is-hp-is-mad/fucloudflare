//! The connection pools of one node: one pool per Hyperdrive config, made
//! on first use, bounded in size, with idle connections reused (newest
//! first), health-checked when they have rested a while, closed when they
//! rested too long or lived too long, and every query bounded in time,
//! rows and bytes.
//!
//! A pool belongs to a config's current origin: when the config changes
//! (another host, user, password, ...) the next query starts a new pool,
//! and the old one's connections close as they come back. Nothing is
//! shared between configs, and nothing crosses nodes: each node keeps its
//! own pools, so the database sees up to `nodes x size` connections.

use super::conn::{self, Conn, Error, QueryResult, Target};
use super::HyperdriveConfig;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

/// How often the idle connections of every pool are looked at.
const SWEEP_EVERY: Duration = Duration::from_secs(15);

/// The bounds every pool and query of a node keeps.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Rows one query may return.
    pub max_rows: usize,
    /// Bytes of rows (and column names) one query may return.
    pub max_bytes: usize,
    /// Bytes of SQL text and parameters one query may send.
    pub max_request_bytes: usize,
    pub query_timeout: Duration,
    pub connect_timeout: Duration,
    /// How long a query waits for a connection of a full pool.
    pub acquire_timeout: Duration,
    /// An idle connection unused for this long is closed.
    pub idle_timeout: Duration,
    /// An idle connection unused for this long is checked before use.
    pub health_after: Duration,
    /// A connection this old is closed instead of reused.
    pub max_lifetime: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_rows: 10_000,
            max_bytes: 8 << 20,
            max_request_bytes: 1 << 20,
            query_timeout: Duration::from_secs(15),
            connect_timeout: Duration::from_secs(5),
            acquire_timeout: Duration::from_secs(5),
            idle_timeout: Duration::from_secs(60),
            health_after: Duration::from_secs(10),
            max_lifetime: Duration::from_secs(30 * 60),
        }
    }
}

/// One config's connections on this node.
struct Pool {
    /// What the pool was made for (see [`HyperdriveConfig::fingerprint`]).
    fingerprint: String,
    target: Target,
    size: usize,
    /// One permit per connection the pool may have open; a query holds one
    /// from before it takes a connection until after it gives it back.
    permits: Arc<Semaphore>,
    /// Connections at rest, the most recently used last.
    idle: Mutex<Vec<Conn>>,
}

impl Pool {
    /// Is this idle connection past its time?
    fn expired(c: &Conn, limits: &Limits) -> bool {
        c.last_used.elapsed() > limits.idle_timeout || c.created.elapsed() > limits.max_lifetime
    }

    /// A connection to run a query on: a rested one (checked first if it
    /// rested a while), or a new one.
    async fn checkout(&self, limits: &Limits) -> Result<Conn, Error> {
        loop {
            let rested = self.idle.lock().unwrap().pop();
            let Some(mut c) = rested else { break };
            if Pool::expired(&c, limits) {
                tokio::spawn(c.close());
                continue;
            }
            if c.last_used.elapsed() > limits.health_after {
                match tokio::time::timeout(limits.connect_timeout, c.ping()).await {
                    Ok(Ok(())) if c.reusable() => return Ok(c),
                    _ => continue,
                }
            }
            return Ok(c);
        }
        Conn::connect(&self.target, limits.max_bytes + (64 << 10)).await
    }

    /// Give a connection back: to rest if it can serve again, else closed.
    fn checkin(&self, c: Conn, limits: &Limits) {
        if c.reusable() && c.created.elapsed() < limits.max_lifetime {
            self.idle.lock().unwrap().push(c);
        } else {
            tokio::spawn(c.close());
        }
    }
}

/// All pools of this node, by config id.
pub struct Pools {
    pools: Mutex<HashMap<String, Arc<Pool>>>,
    limits: Limits,
    allow_private: AtomicBool,
    sweeping: AtomicBool,
}

impl Default for Pools {
    fn default() -> Self {
        Pools::with_limits(Limits::default())
    }
}

impl Pools {
    pub fn with_limits(limits: Limits) -> Self {
        Pools { pools: Mutex::new(HashMap::new()), limits, allow_private: AtomicBool::new(false), sweeping: AtomicBool::new(false) }
    }

    /// Let this node's connections reach loopback and private addresses
    /// (`--hyperdrive-private-origins`); metadata addresses stay refused.
    pub fn set_allow_private(&self, allow: bool) {
        self.allow_private.store(allow, Ordering::Relaxed);
    }

    pub fn allow_private(&self) -> bool {
        self.allow_private.load(Ordering::Relaxed)
    }

    /// The pool for `cfg` as it is now; a pool made for an older version of
    /// the config is replaced.
    fn pool_for(&self, cfg: &HyperdriveConfig) -> Arc<Pool> {
        let allow_private = self.allow_private();
        let fingerprint = format!("{}|{allow_private}", cfg.fingerprint());
        let mut pools = self.pools.lock().unwrap();
        if let Some(p) = pools.get(&cfg.id).filter(|p| p.fingerprint == fingerprint) {
            return p.clone();
        }
        let size = cfg.connection_limit() as usize;
        let pool = Arc::new(Pool {
            fingerprint,
            target: cfg.target(allow_private, self.limits.connect_timeout),
            size,
            permits: Arc::new(Semaphore::new(size)),
            idle: Mutex::new(Vec::new()),
        });
        pools.insert(cfg.id.clone(), pool.clone());
        pool
    }

    /// Run one statement of `cfg`'s database with text parameters.
    pub async fn query(self: &Arc<Self>, cfg: &HyperdriveConfig, sql: &str, params: &[Option<String>]) -> Result<QueryResult, Error> {
        let limits = self.limits.clone();
        let sent = sql.len() + params.iter().map(|p| p.as_ref().map_or(0, String::len)).sum::<usize>();
        if sent > limits.max_request_bytes {
            return Err(Error::Invalid(format!("the query and its parameters are larger than {} bytes", limits.max_request_bytes)));
        }
        self.ensure_sweeper();
        let pool = self.pool_for(cfg);
        let _permit = match tokio::time::timeout(limits.acquire_timeout, pool.permits.clone().acquire_owned()).await {
            Ok(Ok(p)) => p,
            _ => return Err(Error::Busy),
        };
        let mut c = pool.checkout(&limits).await?;
        match tokio::time::timeout(limits.query_timeout, c.query(sql, params, limits.max_rows, limits.max_bytes)).await {
            Ok(result) => {
                pool.checkin(c, &limits);
                result
            }
            Err(_) => {
                // the statement may still run on the server: ask it to stop,
                // and never use this connection again
                let (pid, key) = c.cancel_key();
                let target = pool.target.clone();
                drop(c);
                tokio::spawn(async move { conn::cancel(&target, pid, key).await });
                Err(Error::Timeout("the query"))
            }
        }
    }

    /// Take out every idle connection past its time, and forget pools
    /// with nothing open; what to close is returned (closing waits on the
    /// network, which must not happen under the lock).
    fn sweep(&self) -> Vec<Conn> {
        let mut out = Vec::new();
        let mut pools = self.pools.lock().unwrap();
        pools.retain(|_, p| {
            let mut idle = p.idle.lock().unwrap();
            let (old, keep): (Vec<Conn>, Vec<Conn>) = std::mem::take(&mut *idle).into_iter().partition(|c| Pool::expired(c, &self.limits));
            *idle = keep;
            out.extend(old);
            !idle.is_empty() || p.permits.available_permits() < p.size
        });
        out
    }

    /// Start the task that closes idle connections, once per node. It ends
    /// when the pools are dropped.
    fn ensure_sweeper(self: &Arc<Self>) {
        if self.sweeping.swap(true, Ordering::SeqCst) {
            return;
        }
        let weak = Arc::downgrade(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(SWEEP_EVERY);
            tick.tick().await;
            loop {
                tick.tick().await;
                let Some(pools) = weak.upgrade() else { break };
                let old = pools.sweep();
                drop(pools);
                for c in old {
                    c.close().await;
                }
            }
        });
    }

    /// Open and idle connections per config id, for the API.
    pub fn usage(&self, id: &str) -> Option<(usize, usize, usize)> {
        let pools = self.pools.lock().unwrap();
        let p = pools.get(id)?;
        let idle = p.idle.lock().unwrap().len();
        let busy = p.size - p.permits.available_permits();
        Some((p.size, busy, idle))
    }
}

#[cfg(test)]
mod tests {
    use super::super::conn::tests::{auth_ok, msg, ready};
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// What the fake server does with each query it gets.
    #[derive(Clone, Copy, PartialEq)]
    enum Behaviour {
        /// One row `1`.
        Answer,
        /// Never answer.
        Hang,
    }

    /// A PostgreSQL server on a local socket that logs everybody in, answers
    /// health checks, and serves queries as `behaviour` says. It counts the
    /// connections it accepted and the cancel requests it got.
    struct Fake {
        port: u16,
        accepted: Arc<AtomicUsize>,
        cancels: Arc<AtomicUsize>,
    }

    async fn read_frontend(s: &mut TcpStream) -> Option<(u8, Vec<u8>)> {
        super::super::wire::read_message(s, 1 << 20).await.ok()
    }

    async fn serve(mut s: TcpStream, behaviour: Behaviour, cancels: Arc<AtomicUsize>) {
        let mut len = [0u8; 4];
        if s.read_exact(&mut len).await.is_err() {
            return;
        }
        let mut body = vec![0u8; i32::from_be_bytes(len) as usize - 4];
        if s.read_exact(&mut body).await.is_err() {
            return;
        }
        if body.len() == 12 && body[..4] == super::super::wire::CANCEL_REQUEST.to_be_bytes() {
            cancels.fetch_add(1, Ordering::SeqCst);
            return;
        }
        let mut out = auth_ok();
        out.extend(msg(b'K', &[0, 0, 0, 1, 0, 0, 0, 2]));
        out.extend(ready());
        if s.write_all(&out).await.is_err() {
            return;
        }
        let mut parsed = false;
        while let Some((tag, _)) = read_frontend(&mut s).await {
            match tag {
                b'P' => parsed = true,
                // a Sync alone is a health check
                b'S' if !parsed => {
                    if s.write_all(&ready()).await.is_err() {
                        return;
                    }
                }
                b'S' => {
                    parsed = false;
                    if behaviour == Behaviour::Hang {
                        std::future::pending::<()>().await;
                    }
                    let mut out = Vec::new();
                    out.extend(msg(b'1', b""));
                    out.extend(msg(b'2', b""));
                    let mut t = vec![0, 1];
                    t.extend_from_slice(b"one\0");
                    t.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 23, 0, 4, 0xff, 0xff, 0xff, 0xff, 0, 0]);
                    out.extend(msg(b'T', &t));
                    out.extend(msg(b'D', b"\0\x01\0\0\0\x011"));
                    out.extend(msg(b'C', b"SELECT 1\0"));
                    out.extend(ready());
                    if s.write_all(&out).await.is_err() {
                        return;
                    }
                }
                b'X' => return,
                _ => {}
            }
        }
    }

    async fn fake(behaviour: Behaviour) -> Fake {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let cancels = Arc::new(AtomicUsize::new(0));
        let (a, c) = (accepted.clone(), cancels.clone());
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                a.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(serve(s, behaviour, c.clone()));
            }
        });
        Fake { port, accepted, cancels }
    }

    fn config(port: u16, limit: u32) -> HyperdriveConfig {
        let mut c = HyperdriveConfig::default();
        c.id = "0123456789abcdef0123456789abcdef".into();
        c.name = "test".into();
        c.origin.host = "127.0.0.1".into();
        c.origin.port = port;
        c.origin.user = "app".into();
        c.origin.database = "shop".into();
        c.origin.password = "test-password".into();
        c.sslmode = "disable".into();
        c.origin_connection_limit = Some(limit);
        c
    }

    fn pools(limits: Limits) -> Arc<Pools> {
        let p = Arc::new(Pools::with_limits(limits));
        p.set_allow_private(true);
        p
    }

    fn quick() -> Limits {
        Limits { query_timeout: Duration::from_millis(300), acquire_timeout: Duration::from_millis(200), connect_timeout: Duration::from_secs(2), ..Limits::default() }
    }

    #[tokio::test]
    async fn queries_reuse_one_connection_and_a_changed_config_gets_a_new_pool() {
        let f = fake(Behaviour::Answer).await;
        let p = pools(quick());
        let cfg = config(f.port, 3);
        for _ in 0..5 {
            let r = p.query(&cfg, "SELECT 1", &[]).await.unwrap();
            assert_eq!(r.rows, vec![vec![Some("1".to_string())]]);
        }
        assert_eq!(f.accepted.load(Ordering::SeqCst), 1);
        assert_eq!(p.usage(&cfg.id), Some((3, 0, 1)));
        let mut changed = cfg.clone();
        changed.origin.password = "another-test-password".into();
        p.query(&changed, "SELECT 1", &[]).await.unwrap();
        assert_eq!(f.accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_full_pool_makes_the_next_query_wait_and_then_give_up() {
        let f = fake(Behaviour::Hang).await;
        let p = pools(Limits { query_timeout: Duration::from_secs(2), ..quick() });
        let cfg = config(f.port, 1);
        let (p2, cfg2) = (p.clone(), cfg.clone());
        let first = tokio::spawn(async move { p2.query(&cfg2, "SELECT pg_sleep(60)", &[]).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(p.query(&cfg, "SELECT 1", &[]).await, Err(Error::Busy));
        assert_eq!(f.accepted.load(Ordering::SeqCst), 1);
        first.abort();
    }

    #[tokio::test]
    async fn a_query_that_runs_too_long_is_cancelled_and_its_connection_dropped() {
        let f = fake(Behaviour::Hang).await;
        let p = pools(quick());
        let cfg = config(f.port, 2);
        assert_eq!(p.query(&cfg, "SELECT pg_sleep(60)", &[]).await, Err(Error::Timeout("the query")));
        // the cancel goes out on a connection of its own
        for _ in 0..50 {
            if f.cancels.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(f.cancels.load(Ordering::SeqCst), 1);
        assert_eq!(p.usage(&cfg.id), Some((2, 0, 0)), "the timed-out connection is not kept");
    }

    #[tokio::test]
    async fn rested_connections_are_checked_and_old_ones_closed() {
        let f = fake(Behaviour::Answer).await;
        let p = pools(Limits { health_after: Duration::ZERO, idle_timeout: Duration::from_millis(50), ..quick() });
        let cfg = config(f.port, 2);
        p.query(&cfg, "SELECT 1", &[]).await.unwrap();
        // checked with a ping, still the same connection
        p.query(&cfg, "SELECT 1", &[]).await.unwrap();
        assert_eq!(f.accepted.load(Ordering::SeqCst), 1);
        tokio::time::sleep(Duration::from_millis(80)).await;
        // past the idle timeout: the sweep takes it, and the empty pool is forgotten
        let old = p.sweep();
        assert_eq!(old.len(), 1);
        for c in old {
            c.close().await;
        }
        assert_eq!(p.usage(&cfg.id), None);
        p.query(&cfg, "SELECT 1", &[]).await.unwrap();
        assert_eq!(f.accepted.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn an_oversized_request_and_a_private_origin_without_the_flag_are_refused() {
        let p = pools(Limits { max_request_bytes: 16, ..quick() });
        let cfg = config(1, 1);
        assert!(matches!(p.query(&cfg, "SELECT $1", &[Some("x".repeat(20))]).await, Err(Error::Invalid(_))));
        let strict = Arc::new(Pools::with_limits(quick()));
        let f = fake(Behaviour::Answer).await;
        assert!(matches!(strict.query(&config(f.port, 1), "SELECT 1", &[]).await, Err(Error::Refused(_))));
        assert_eq!(f.accepted.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn a_database_that_is_down_gives_an_error_not_a_hang() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let p = pools(quick());
        assert!(matches!(p.query(&config(port, 1), "SELECT 1", &[]).await, Err(Error::Io(_))));
    }
}
