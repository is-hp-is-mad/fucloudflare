//! Several nodes in one process: each with its KV and D1 stores, reaching
//! the others through `storage::serve` (as `POST /replication/storage`
//! would), and syncing by hand (as crate::sync does).

use super::*;
use crate::sync::storage::{self, Forward, Fwd};
use crate::workers::kv::KvStore;
use std::time::Duration;

struct Net {
    nodes: Mutex<BTreeMap<String, (Arc<KvStore>, Arc<D1Store>, Arc<HlcClock>)>>,
    down: Mutex<HashSet<String>>,
    /// The one node a write is copied to before it is answered (the write
    /// barrier, crate::sync::Durability, at its least: one other copy).
    witness: Mutex<Option<String>>,
    /// What each node last took from each other: (epoch, rev).
    seen: Mutex<HashMap<(String, String, &'static str), (String, u64)>>,
    /// The KV reads sent to a primary, as (from, to, key).
    reads: Mutex<Vec<(String, String, String)>>,
}

struct Fake {
    me: String,
    net: Arc<Net>,
}

impl Forward for Fake {
    fn me(&self) -> String {
        self.me.clone()
    }

    fn leader(&self) -> String {
        let down = self.net.down.lock().unwrap().clone();
        self.net.nodes.lock().unwrap().keys().find(|n| !down.contains(*n)).cloned().unwrap_or_default()
    }

    fn call(&self, node: &str, req: Value) -> Result<Value, Fwd> {
        if req["store"] == "kv" && req["op"] == "get" {
            self.net.reads.lock().unwrap().push((self.me.clone(), node.to_string(), req["key"].as_str().unwrap_or_default().to_string()));
        }
        {
            let down = self.net.down.lock().unwrap();
            if down.contains(node) || down.contains(&self.me) {
                return Err(Fwd::Unreachable(format!("{node} is down")));
            }
        }
        let Some((kv, d1, _)) = self.net.nodes.lock().unwrap().get(node).cloned() else {
            return Err(Fwd::Unreachable(format!("no node {node}")));
        };
        storage::read_answer(&storage::serve(&kv, &d1, &req))
    }

    fn replicated(&self) -> Result<(), String> {
        let witness = self.net.witness.lock().unwrap().clone();
        match witness {
            Some(w) if w != self.me && !self.net.down.lock().unwrap().contains(&w) => {
                push(&self.net, &self.me, &w);
                Ok(())
            }
            Some(_) => Err("no other node took it".into()),
            None => Ok(()),
        }
    }

    fn silent_for(&self, node: &str) -> Option<Duration> {
        Some(if self.net.down.lock().unwrap().contains(node) { Duration::from_secs(3600) } else { Duration::ZERO })
    }

    fn quorum(&self) -> bool {
        let down = self.net.down.lock().unwrap().len();
        let all = self.net.nodes.lock().unwrap().len();
        (all - down) * 2 > all
    }

    fn online(&self) -> Vec<String> {
        let down = self.net.down.lock().unwrap().clone();
        self.net.nodes.lock().unwrap().keys().filter(|n| !down.contains(*n) && **n != self.me).cloned().collect()
    }

    fn uptime(&self) -> Duration {
        Duration::from_secs(3600)
    }

    fn failover_after(&self) -> Duration {
        Duration::from_secs(600)
    }
}

/// `to` takes what `from` has (one direction, as one push does).
fn push(net: &Arc<Net>, from: &str, to: &str) {
    let nodes = net.nodes.lock().unwrap().clone();
    let ((fkv, fd1, _), (tkv, td1, clock)) = (&nodes[from], &nodes[to]);
    let providers: [(&'static str, &dyn SyncProvider, &dyn SyncProvider); 2] = [("kv", fkv.as_ref(), tkv.as_ref()), ("d1", fd1.as_ref(), td1.as_ref())];
    for (domain, src, dst) in providers {
        let key = (from.to_string(), to.to_string(), domain);
        let (epoch, since) = net.seen.lock().unwrap().get(&key).cloned().unwrap_or_default();
        let delta = src.export_since(since, Some(&epoch)).unwrap();
        dst.merge_delta(&delta, clock).unwrap();
        net.seen.lock().unwrap().insert(key, (delta.epoch.clone(), delta.to_rev));
    }
}

fn fleet(names: &[&str]) -> Arc<Net> {
    let net = Arc::new(Net { nodes: Mutex::default(), down: Mutex::default(), witness: Mutex::default(), seen: Mutex::default(), reads: Mutex::default() });
    for name in names {
        add_node(&net, name, None);
    }
    net
}

fn add_node(net: &Arc<Net>, name: &str, dir: Option<PathBuf>) -> PathBuf {
    let dir = dir.unwrap_or_else(|| std::env::temp_dir().join(format!("fucf-repl-{name}-{}", uuid::Uuid::new_v4().simple())));
    let clock = Arc::new(HlcClock::default());
    let kv = KvStore::open(dir.join("kv"), clock.clone(), name.to_string()).unwrap();
    let d1 = D1Store::open(dir.join("d1"), clock.clone(), name.to_string()).unwrap();
    let fwd: Arc<dyn Forward> = Arc::new(Fake { me: name.to_string(), net: net.clone() });
    kv.set_forward(fwd.clone());
    d1.set_forward(fwd);
    net.nodes.lock().unwrap().insert(name.to_string(), (kv, d1, clock));
    dir
}

fn d1(net: &Net, name: &str) -> Arc<D1Store> {
    net.nodes.lock().unwrap()[name].1.clone()
}

fn kv(net: &Net, name: &str) -> Arc<KvStore> {
    net.nodes.lock().unwrap()[name].0.clone()
}

/// Every node that is up takes what every other one has (incremental
/// after the first time), then copies are fetched as the background job does.
fn gossip(net: &Arc<Net>) {
    for _ in 0..2 {
        let nodes = net.nodes.lock().unwrap().clone();
        let down = net.down.lock().unwrap().clone();
        for (from, (fkv, fd1, _)) in &nodes {
            for (to, (tkv, td1, clock)) in &nodes {
                if from == to || down.contains(from) || down.contains(to) {
                    continue;
                }
                let providers: [(&'static str, &dyn SyncProvider, &dyn SyncProvider); 2] =
                    [("kv", fkv.as_ref(), tkv.as_ref()), ("d1", fd1.as_ref(), td1.as_ref())];
                for (domain, src, dst) in providers {
                    let key = (from.clone(), to.clone(), domain);
                    let (epoch, since) = net.seen.lock().unwrap().get(&key).cloned().unwrap_or_default();
                    let delta = src.export_since(since, Some(&epoch)).unwrap();
                    dst.merge_delta(&delta, clock).unwrap();
                    net.seen.lock().unwrap().insert(key, (delta.epoch.clone(), delta.to_rev));
                }
            }
        }
        fetch_copies(net);
    }
}

/// What `storage::spawn` does on each node: take the copies it needs.
fn fetch_copies(net: &Arc<Net>) {
    let nodes = net.nodes.lock().unwrap().clone();
    let down = net.down.lock().unwrap().clone();
    for (name, (_, d, _)) in &nodes {
        if down.contains(name) {
            continue;
        }
        d.asked.lock().unwrap().clear();
        let fwd = Fake { me: name.clone(), net: net.clone() };
        for (db, primary) in d.wanted_snapshots() {
            match d.take_copy(&fwd, &primary, &db) {
                Err(e) if !e.contains("is down") && !e.contains("no node") => panic!("{e}"),
                _ => {}
            }
        }
    }
}

fn q(d: &D1Store, db: &str, sql: &str) -> Value {
    d.query(db, sql, vec![], false, false, None).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

fn rows(d: &D1Store, db: &str, sql: &str) -> Value {
    d.query(db, sql, vec![], true, false, None).unwrap_or_else(|e| panic!("{sql}: {e}"))
}

#[test]
fn a_write_made_anywhere_runs_on_the_primary_and_every_copy_gets_its_rows() {
    let net = fleet(&["a", "b", "c"]);
    let db = d1(&net, "b").create_database("app").unwrap();
    // made by the leader, with the node that asked as its primary
    assert_eq!(d1(&net, "a").placement(&db.id).unwrap().node, "b");
    assert_eq!(d1(&net, "b").placement(&db.id).unwrap().node, "b");
    gossip(&net);

    let c = d1(&net, "c");
    c.exec(&db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, r INTEGER, at TEXT)").unwrap();
    let (_, served) = c
        .query_in(&db.id, "INSERT INTO t (r, at) VALUES (random(), CURRENT_TIMESTAMP)", vec![], false, false, None, &Session::default())
        .unwrap();
    assert!(served.primary && served.node == "b", "{served:?}");
    // the node that sent the write reads it at once
    let here = rows(&c, &db.id, "SELECT id, r, at FROM t");
    assert_eq!(here.as_array().unwrap().len(), 1);
    assert_eq!(here, rows(&d1(&net, "b"), &db.id, "SELECT id, r, at FROM t"));

    // two nodes writing at once: both writes are kept, one after the other
    let a = d1(&net, "a");
    a.query(&db.id, "INSERT INTO t (r) VALUES (1)", vec![], false, false, None).unwrap();
    c.query(&db.id, "INSERT INTO t (r) VALUES (2)", vec![], false, false, None).unwrap();
    gossip(&net);
    let want = rows(&d1(&net, "b"), &db.id, "SELECT id, r, at FROM t ORDER BY id");
    assert_eq!(want.as_array().unwrap().len(), 3);
    for n in ["a", "c"] {
        assert_eq!(rows(&d1(&net, n), &db.id, "SELECT id, r, at FROM t ORDER BY id"), want, "on {n}");
        assert_eq!(d1(&net, n).position(&db.id), d1(&net, "b").position(&db.id));
    }
    // a read stays where it is asked
    let (_, served) = a.query_in(&db.id, "SELECT count(*) FROM t", vec![], false, false, None, &Session::default()).unwrap();
    assert!(!served.primary && served.node == "a");
}

#[test]
fn triggers_and_cascades_run_once_and_sql_errors_come_back_as_they_are() {
    let net = fleet(&["a", "b"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let b = d1(&net, "b");
    b.exec(
        &db.id,
        "CREATE TABLE p (id INTEGER PRIMARY KEY, name TEXT UNIQUE);
         CREATE TABLE c (id INTEGER PRIMARY KEY AUTOINCREMENT, p INTEGER REFERENCES p(id) ON DELETE CASCADE);
         CREATE TABLE log (n INTEGER);
         CREATE TRIGGER t_c AFTER INSERT ON c BEGIN INSERT INTO log VALUES (new.id); END;",
    )
    .unwrap();
    b.batch(
        &db.id,
        vec![
            ("INSERT INTO p (id, name) VALUES (1, 'x'), (2, 'y')".into(), vec![]),
            ("INSERT INTO c (p) VALUES (1), (1), (2)".into(), vec![]),
        ],
    )
    .unwrap();
    q(&b, &db.id, "DELETE FROM p WHERE id = 1");
    // names swapped in one statement: the unique index holds on the copies
    q(&b, &db.id, "UPDATE p SET name = CASE name WHEN 'y' THEN 'x' ELSE 'y' END");
    q(&b, &db.id, "INSERT INTO p (id, name) VALUES (3, 'z') ON CONFLICT DO NOTHING");
    let err = b.query(&db.id, "INSERT INTO p (id, name) VALUES (4, 'z')", vec![], false, false, None).unwrap_err();
    assert!(err.contains("UNIQUE"), "{err}");
    gossip(&net);
    let a = d1(&net, "a");
    for sql in ["SELECT * FROM p ORDER BY id", "SELECT * FROM c ORDER BY id", "SELECT * FROM log ORDER BY n", "SELECT * FROM sqlite_sequence"] {
        assert_eq!(rows(&a, &db.id, sql), rows(&b, &db.id, sql), "{sql}");
    }
    assert_eq!(rows(&a, &db.id, "SELECT count(*) FROM log"), json!([[3]]));
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM c"), json!([[1]]));
    // the triggers are still there for the primary's own writes
    q(&a, &db.id, "INSERT INTO c (p) VALUES (2)");
    gossip(&net);
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM log"), json!([[4]]));
}

#[test]
fn writes_whose_rows_cannot_be_seen_are_copied_instead() {
    let net = fleet(&["a", "b"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    q(&b, &db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)");
    q(&b, &db.id, "INSERT INTO t (v) VALUES ('1'), ('2'), ('3')");
    gossip(&net);
    // the rowid moves: SQLite reports the new one only
    q(&b, &db.id, "UPDATE t SET id = id + 10 WHERE id = 1");
    gossip(&net);
    assert_eq!(rows(&b, &db.id, "SELECT id FROM t ORDER BY id"), json!([[2], [3], [11]]));
    // DELETE without WHERE on a table without triggers: no rows reported
    q(&b, &db.id, "DELETE FROM t");
    gossip(&net);
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM t"), json!([[0]]));
    assert_eq!(rows(&a, &db.id, "SELECT count(*) FROM t"), json!([[0]]));

    // a database with a WITHOUT ROWID table goes statement by statement
    q(&b, &db.id, "CREATE TABLE w (k TEXT PRIMARY KEY, v INTEGER) WITHOUT ROWID");
    q(&b, &db.id, "INSERT INTO w VALUES ('a', 1), ('b', 2)");
    q(&b, &db.id, "UPDATE w SET v = v * 10");
    gossip(&net);
    assert_eq!(rows(&b, &db.id, "SELECT * FROM w ORDER BY k"), json!([["a", 10], ["b", 20]]));
    assert_eq!(rows(&a, &db.id, "SELECT * FROM w ORDER BY k"), json!([["a", 10], ["b", 20]]));
    assert!(!a.index.lock().unwrap().repl[&db.id].stale);
}

#[test]
fn a_write_that_comes_early_waits_for_the_ones_before_it() {
    let net = fleet(&["a", "b"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let a = d1(&net, "a");
    q(&a, &db.id, "CREATE TABLE t (n INTEGER)");
    q(&a, &db.id, "INSERT INTO t VALUES (1)");
    q(&a, &db.id, "INSERT INTO t VALUES (2)");
    let ops: Vec<D1Op> = a.index.lock().unwrap().oplog.iter().filter(|o| o.db_id == db.id).cloned().collect();
    assert_eq!(ops.iter().map(|o| o.seq).collect::<Vec<_>>(), vec![1, 2, 3]);
    let b = d1(&net, "b");
    b.receive_ops(&db.id, vec![ops[0].clone(), ops[2].clone()]).unwrap();
    assert_eq!(b.position(&db.id), (1, 1));
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM t"), json!([[0]]));
    b.receive_ops(&db.id, vec![ops[1].clone()]).unwrap();
    assert_eq!(b.position(&db.id), (1, 3));
    assert_eq!(rows(&b, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2]]));
    // again: nothing is applied twice
    b.receive_ops(&db.id, ops.clone()).unwrap();
    assert_eq!(rows(&b, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2]]));

    // a write that never comes: after a while, a copy
    q(&a, &db.id, "INSERT INTO t VALUES (3)");
    q(&a, &db.id, "INSERT INTO t VALUES (4)");
    let last = a.index.lock().unwrap().oplog.last().cloned().unwrap();
    b.receive_ops(&db.id, vec![last]).unwrap();
    assert!(b.wanted_snapshots().is_empty(), "not yet");
    b.pending.lock().unwrap().get_mut(&db.id).unwrap().since -= GAP_PATIENCE * 2;
    b.asked.lock().unwrap().clear();
    assert_eq!(b.wanted_snapshots(), vec![(db.id.clone(), "a".to_string())]);
    fetch_copies(&net);
    assert_eq!(b.position(&db.id), (1, 5));
    assert_eq!(rows(&b, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2], [3], [4]]));
}

#[test]
fn a_restarted_node_carries_on_where_it_was() {
    let net = fleet(&["a"]);
    let dir = add_node(&net, "b", None);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let a = d1(&net, "a");
    q(&a, &db.id, "CREATE TABLE t (n INTEGER)");
    q(&a, &db.id, "INSERT INTO t VALUES (1)");
    gossip(&net);
    let before = d1(&net, "b").position(&db.id);
    // b starts again from its files; the ops come again
    add_node(&net, "b", Some(dir));
    let b = d1(&net, "b");
    assert_eq!(b.position(&db.id), before);
    let ops: Vec<D1Op> = a.index.lock().unwrap().oplog.clone();
    b.receive_ops(&db.id, ops).unwrap();
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM t"), json!([[1]]));
}

/// A database as an older build made it: no primary.
fn unplaced_db(d: &D1Store, name: &str, id: &str) {
    let _w = d.write_lock.lock().unwrap();
    let mut idx = d.index.lock().unwrap().clone();
    let sync = d.stamp(&mut idx, false);
    idx.databases.insert(id.into(), D1Database { id: id.into(), name: name.into(), owner: None, created_on: now_iso(), modified_on: now_iso(), sync });
    d.save_index(&idx).unwrap();
    *d.index.lock().unwrap() = idx;
}

#[test]
fn a_database_from_before_primaries_gets_one_and_every_copy_becomes_its() {
    let net = fleet(&["a", "b"]);
    let id = new_id();
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    unplaced_db(&a, "old", &id);
    gossip(&net);
    assert!(b.placement(&id).is_none());
    // written on both, the old way: the copies differ
    q(&a, &id, "CREATE TABLE t (n INTEGER)");
    gossip(&net);
    q(&a, &id, "INSERT INTO t VALUES (random())");
    q(&b, &id, "INSERT INTO t VALUES (random())");
    gossip(&net);
    assert_ne!(rows(&a, &id, "SELECT n FROM t ORDER BY n"), rows(&b, &id, "SELECT n FROM t ORDER BY n"));
    // the leader gives it a primary: itself
    assert_eq!(a.unplaced(), vec![id.clone()]);
    a.place(&id, "a");
    gossip(&net);
    assert_eq!(b.placement(&id).unwrap().node, "a");
    assert_eq!(rows(&a, &id, "SELECT n FROM t ORDER BY n"), rows(&b, &id, "SELECT n FROM t ORDER BY n"));
    q(&b, &id, "INSERT INTO t VALUES (random())");
    gossip(&net);
    assert_eq!(rows(&a, &id, "SELECT n FROM t ORDER BY n"), rows(&b, &id, "SELECT n FROM t ORDER BY n"));
    assert_eq!(rows(&a, &id, "SELECT count(*) FROM t").as_array().unwrap()[0][0], 3);
}

#[test]
fn a_write_from_an_older_build_is_run_once_by_the_primary() {
    let net = fleet(&["a", "b"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    q(&a, &db.id, "CREATE TABLE t (n INTEGER)");
    gossip(&net);
    let clock = HlcClock::default();
    let old = D1Op {
        db_id: db.id.clone(),
        is_exec: false,
        statements: vec![D1StmtSpec { sql: "INSERT INTO t VALUES (?)".into(), params: vec![D1Param::Integer(7)] }],
        sync: clock.stamp("old", false, 1),
        term: 0,
        seq: 0,
        changes: None,
        snapshot: false,
    };
    let payload = D1DeltaPayload { ops: vec![old.clone()], ..Default::default() };
    // the replica leaves it to the primary
    b.merge_payload(payload.clone(), &clock).unwrap();
    assert_eq!(rows(&b, &db.id, "SELECT count(*) FROM t"), json!([[0]]));
    a.merge_payload(payload.clone(), &clock).unwrap();
    a.merge_payload(payload, &clock).unwrap();
    assert_eq!(rows(&a, &db.id, "SELECT n FROM t"), json!([[7]]));
    let mine = a.index.lock().unwrap().oplog.last().cloned().unwrap();
    assert_eq!((mine.sync.node.as_str(), mine.sync.updated_ms, mine.seq), ("old", old.sync.updated_ms, 2), "numbered, under its own name");
    gossip(&net);
    assert_eq!(rows(&b, &db.id, "SELECT n FROM t"), json!([[7]]));
}

#[test]
fn the_primary_moves_with_nothing_lost_or_is_replaced_when_gone() {
    let net = fleet(&["a", "b", "c"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let (a, b, c) = (d1(&net, "a"), d1(&net, "b"), d1(&net, "c"));
    q(&a, &db.id, "CREATE TABLE t (n INTEGER)");
    q(&a, &db.id, "INSERT INTO t VALUES (1)");
    // b has not heard of the last write; it catches up as it takes over
    let p = c.move_primary(&db.id, "b", false).unwrap();
    assert_eq!((p.node.as_str(), p.term, p.from_seq, p.resync), ("b", 2, 2, false));
    assert_eq!(rows(&b, &db.id, "SELECT n FROM t"), json!([[1]]));
    q(&a, &db.id, "INSERT INTO t VALUES (2)");
    gossip(&net);
    assert_eq!(a.placement(&db.id).unwrap().node, "b");
    for n in [&a, &b, &c] {
        assert_eq!(rows(n, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2]]));
        assert_eq!(n.position(&db.id), (2, 3));
    }

    // b is gone: writes wait for it, reads go on
    net.down.lock().unwrap().insert("b".into());
    let err = c.query(&db.id, "INSERT INTO t VALUES (3)", vec![], false, false, None).unwrap_err();
    assert!(err.contains("can't be reached"), "{err}");
    assert_eq!(rows(&c, &db.id, "SELECT count(*) FROM t"), json!([[2]]));
    // c takes over as it is
    let p = a.move_primary(&db.id, "c", true).unwrap();
    assert_eq!((p.node.as_str(), p.term, p.resync), ("c", 3, true));
    q(&a, &db.id, "INSERT INTO t VALUES (3)");
    gossip(&net);
    net.down.lock().unwrap().clear();
    gossip(&net);
    for n in [&a, &b, &c] {
        assert_eq!(rows(n, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2], [3]]), "on {}", n.me());
        assert_eq!(n.placement(&db.id).unwrap().node, "c");
    }
}

#[test]
fn a_session_reads_at_least_what_it_has_seen() {
    let net = fleet(&["a", "b"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    gossip(&net);
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    q(&a, &db.id, "CREATE TABLE t (n INTEGER)");
    gossip(&net);
    // "first-primary": the first query goes to the primary
    let s = Session::new(Some("first-primary"), None);
    let (_, served) = b.query_in(&db.id, "SELECT count(*) FROM t", vec![], false, false, None, &s).unwrap();
    assert!(served.primary);
    assert_eq!(parse_bookmark(&served.bookmark), Some((1, 1)));
    // a write b has not seen yet: a bookmark after it is answered by the primary
    q(&a, &db.id, "INSERT INTO t VALUES (1)");
    let bm = bookmark(1, 2);
    let s = Session::new(Some("first-unconstrained"), Some(&bm));
    let (v, served) = b.query_in(&db.id, "SELECT count(*) AS n FROM t", vec![], false, false, Some("n"), &s).unwrap();
    assert_eq!((v, served.primary), (json!(1), true));
    gossip(&net);
    let (v, served) = b.query_in(&db.id, "SELECT count(*) AS n FROM t", vec![], false, false, Some("n"), &s).unwrap();
    assert_eq!((v, served.primary, served.bookmark), (json!(1), false, bm));
    // bookmarks sort as they should
    assert!(bookmark(1, 0x10) > bookmark(1, 0x9) && bookmark(2, 0) > bookmark(1, 99));
    assert_eq!(Session::new(None, Some("junk")), Session::default());
}

#[test]
fn transactions_go_through_batch_and_an_exec_keeps_what_ran() {
    let net = fleet(&["a"]);
    let db = d1(&net, "a").create_database("app").unwrap();
    let a = d1(&net, "a");
    let err = a.query(&db.id, "BEGIN", vec![], false, false, None).unwrap_err();
    assert!(err.contains("batch()"), "{err}");
    a.exec(&db.id, "BEGIN TRANSACTION; CREATE TABLE t (n INTEGER); INSERT INTO t VALUES (1); COMMIT;").unwrap();
    let err = a.exec(&db.id, "INSERT INTO t VALUES (2); INSERT INTO nope VALUES (3); INSERT INTO t VALUES (4);").unwrap_err();
    assert!(err.contains("nope"), "{err}");
    assert_eq!(rows(&a, &db.id, "SELECT n FROM t ORDER BY n"), json!([[1], [2]]));
}

#[test]
fn kv_writes_go_to_one_node_so_two_at_once_do_not_split() {
    let net = fleet(&["a", "b", "c"]);
    let ns = kv(&net, "c").create_namespace("cache").unwrap();
    // one title, made once
    assert!(kv(&net, "b").create_namespace("cache").is_err());
    gossip(&net);
    assert_eq!(kv(&net, "a").placement(&ns.id).unwrap().node, "c");
    let (a, b) = (kv(&net, "a"), kv(&net, "b"));
    a.put(&ns.id, "k", b"from a", None, None, None).unwrap();
    b.put(&ns.id, "k", b"from b", None, None, None).unwrap();
    // read back where it was written
    assert_eq!(b.get_with_metadata(&ns.id, "k").unwrap().unwrap().0.as_ref(), b"from b");
    gossip(&net);
    for n in ["a", "b", "c"] {
        assert_eq!(kv(&net, n).get_with_metadata(&ns.id, "k").unwrap().unwrap().0.as_ref(), b"from b", "on {n}");
    }
    // the primary is gone: the write is made here, and the copies agree later
    net.down.lock().unwrap().insert("c".into());
    a.put(&ns.id, "k2", b"anyway", None, None, None).unwrap();
    net.down.lock().unwrap().clear();
    gossip(&net);
    assert_eq!(kv(&net, "c").get_with_metadata(&ns.id, "k2").unwrap().unwrap().0.as_ref(), b"anyway");
    // moving it
    let p = a.set_primary(&ns.id, "b").unwrap();
    assert_eq!((p.node.as_str(), p.term), ("b", 2));
    gossip(&net);
    assert_eq!(kv(&net, "c").placement(&ns.id).unwrap().node, "b");
}

/// A user's namespace or database made on a node that does not lead is made
/// by the leader for that account, within its quota there; a write sent to
/// the primary is held to the account's quotas there; and a put another node
/// sends is checked by the primary as a local one is.
#[test]
fn owners_and_quotas_hold_where_the_leader_and_the_primary_make_the_change() {
    let net = fleet(&["a", "b"]);
    let limits = || crate::workers::quota::WorkerLimits { kv_namespaces: 1, kv_keys: 1, d1_databases: 1, ..Default::default() };
    for n in ["a", "b"] {
        kv(&net, n).set_limits(limits);
        d1(&net, n).set_limits(limits);
    }
    // "b" asks; "a" leads and makes it, for the user
    let ns = kv(&net, "b").create_namespace_for("mine", Some("u1".into())).unwrap();
    assert_eq!(ns.owner.as_deref(), Some("u1"));
    assert_eq!(kv(&net, "a").get_namespace(&ns.id).unwrap().owner.as_deref(), Some("u1"), "made by the leader");
    assert_eq!(kv(&net, "b").placement(&ns.id).unwrap().node, "b");
    let err = kv(&net, "b").create_namespace_for("second", Some("u1".into())).unwrap_err();
    assert!(err.contains("quota") || err.contains("limit"), "{err}");
    // the same title is another account's to have
    assert!(kv(&net, "b").create_namespace_for("mine", Some("u2".into())).is_ok());
    // a write sent from "a" to the primary "b" is held to the quota of keys
    gossip(&net);
    kv(&net, "a").put(&ns.id, "k1", b"v", None, None, None).unwrap();
    let err = kv(&net, "a").put(&ns.id, "k2", b"v", None, None, None).unwrap_err();
    assert!(err.contains("quota") || err.contains("limit"), "{err}");
    // a put another node sends is checked by the primary
    let req = json!({ "store": "kv", "op": "put", "ns_id": ns.id, "key": "", "value_b64": "" });
    assert!(matches!(storage::read_answer(&storage::serve(&kv(&net, "b"), &d1(&net, "b"), &req)), Err(Fwd::Refused(_))));

    let db = d1(&net, "b").create_database_for("app", Some("u1".into())).unwrap();
    assert_eq!(d1(&net, "a").get_database(&db.id).unwrap().owner.as_deref(), Some("u1"));
    assert!(d1(&net, "b").create_database_for("app2", Some("u1".into())).is_err(), "one database for u1");
    // a query that never ends is stopped on the primary, whoever sent it
    gossip(&net);
    d1(&net, "a").exec(&db.id, "CREATE TABLE t (x INTEGER)").unwrap();
    let err = d1(&net, "a")
        .query(&db.id, "INSERT INTO t WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT x FROM c", vec![], false, false, None)
        .unwrap_err();
    assert!(err.contains("ran longer"), "{err}");
    let n = d1(&net, "b").query(&db.id, "SELECT count(*) AS n FROM t", vec![], false, false, None).unwrap();
    assert_eq!(n["results"][0]["n"], json!(0), "nothing of it kept: {n}");
}

/// The drill: the primary of a KV namespace and of a D1 database goes away
/// for good right after its writes were answered. Each write was answered
/// only once one other node (b) held it, and the node that was furthest
/// behind (a) leads; the leader moves both primaries, and every answered
/// write is still there, on every node left, and writes go on.
#[test]
fn a_primary_lost_for_good_loses_no_answered_write() {
    let net = fleet(&["a", "b", "c"]);
    let db = d1(&net, "c").create_database("app").unwrap();
    let ns = kv(&net, "c").create_namespace("cache").unwrap();
    assert_eq!(d1(&net, "a").placement(&db.id).unwrap().node, "c");
    assert_eq!(kv(&net, "a").placement(&ns.id).unwrap().node, "c");
    gossip(&net);
    let c = d1(&net, "c");
    q(&c, &db.id, "CREATE TABLE t (n INTEGER)");
    gossip(&net);
    // from here on nothing is gossiped: only the barrier copies, to b
    *net.witness.lock().unwrap() = Some("b".into());
    for n in 1..=20 {
        q(&c, &db.id, &format!("INSERT INTO t VALUES ({n})"));
        kv(&net, "c").put(&ns.id, &format!("k{n}"), format!("v{n}").as_bytes(), None, None, None).unwrap();
    }
    // a write sent on to the primary by another node is held as well
    q(&d1(&net, "b"), &db.id, "INSERT INTO t VALUES (21)");
    kv(&net, "b").put(&ns.id, "k21", b"v21", None, None, None).unwrap();
    kv(&net, "c").delete(&ns.id, "k1").unwrap();
    assert_eq!(rows(&d1(&net, "a"), &db.id, "SELECT count(*) FROM t"), json!([[0]]), "a got none of it");

    // c is gone for good; a, the leader, moves the primaries
    net.down.lock().unwrap().insert("c".into());
    let fake = Fake { me: "a".into(), net: net.clone() };
    storage::fail_over(&kv(&net, "a"), &d1(&net, "a"), &fake);
    let p = d1(&net, "a").placement(&db.id).unwrap();
    assert_eq!(p.node, "b", "the copy furthest along");
    assert!(!p.resync, "copies as far along carry on");
    assert_eq!(kv(&net, "a").placement(&ns.id).unwrap().node, "a");

    gossip(&net);
    for n in ["a", "b"] {
        let d = d1(&net, n);
        assert_eq!(rows(&d, &db.id, "SELECT count(*), sum(n) FROM t"), json!([[21, 231]]), "rows on {n}");
        assert_eq!(d.placement(&db.id).unwrap().node, "b");
        let k = kv(&net, n);
        assert_eq!(k.live_count(&ns.id).unwrap(), 20, "keys on {n}");
        assert!(k.get_with_metadata(&ns.id, "k1").unwrap().is_none(), "the delete too, on {n}");
        assert_eq!(&k.get_with_metadata(&ns.id, "k21").unwrap().unwrap().0[..], b"v21");
    }
    // writes go on, from either node (each now held by the other)
    *net.witness.lock().unwrap() = Some("a".into());
    q(&d1(&net, "a"), &db.id, "INSERT INTO t VALUES (22)");
    *net.witness.lock().unwrap() = Some("b".into());
    kv(&net, "b").put(&ns.id, "k22", b"v22", None, None, None).unwrap();
    gossip(&net);
    for n in ["a", "b"] {
        assert_eq!(rows(&d1(&net, n), &db.id, "SELECT count(*) FROM t"), json!([[22]]));
        assert_eq!(kv(&net, n).live_count(&ns.id).unwrap(), 21);
    }
}

/// A node cut off from most of the fleet does not take over from the
/// others it no longer hears.
#[test]
fn a_node_cut_off_takes_nothing_over() {
    let net = fleet(&["a", "b", "c"]);
    let db = d1(&net, "c").create_database("app").unwrap();
    gossip(&net);
    net.down.lock().unwrap().extend(["b".to_string(), "c".to_string()]);
    let fake = Fake { me: "a".into(), net: net.clone() };
    storage::fail_over(&kv(&net, "a"), &d1(&net, "a"), &fake);
    assert_eq!(d1(&net, "a").placement(&db.id).unwrap().node, "c");
}

#[test]
fn a_kv_key_not_here_yet_is_read_from_the_primary_and_only_then() {
    let net = fleet(&["a", "b", "c"]);
    let ns = kv(&net, "c").create_namespace("auth").unwrap();
    gossip(&net);
    let (a, c) = (kv(&net, "a"), kv(&net, "c"));
    let reads = || net.reads.lock().unwrap().clone();

    // written on the primary moments ago, nothing gossiped yet: a reads it all the same
    c.put(&ns.id, "code:1", b"alice", None, Some(300), Some(json!({ "n": 1 }))).unwrap();
    let (value, meta) = a.get_with_metadata(&ns.id, "code:1").unwrap().expect("read from the primary");
    assert_eq!((value.as_ref(), meta), (&b"alice"[..], Some(json!({ "n": 1 }))));
    assert_eq!(reads(), vec![("a".to_string(), "c".to_string(), "code:1".to_string())]);
    // and keeps it: the next read is a hit here, with the primary gone too
    net.down.lock().unwrap().insert("c".into());
    assert_eq!(a.get_with_metadata(&ns.id, "code:1").unwrap().unwrap().0.as_ref(), b"alice");
    assert_eq!(reads().len(), 1, "a hit asks nobody");
    net.down.lock().unwrap().clear();

    // the primary itself, and a key held here, never ask
    c.put(&ns.id, "k", b"v", None, None, None).unwrap();
    assert!(c.get_with_metadata(&ns.id, "nothing").unwrap().is_none());
    gossip(&net);
    assert!(a.get_with_metadata(&ns.id, "k").unwrap().is_some());
    assert_eq!(reads().len(), 1);

    // a key nobody has: asked once, then a plain miss for a while
    assert!(a.get_with_metadata(&ns.id, "nothing").unwrap().is_none());
    assert!(a.get_with_metadata(&ns.id, "nothing").unwrap().is_none());
    assert_eq!(reads().iter().filter(|r| r.2 == "nothing").count(), 1);

    // an expired key on the primary is no answer either
    c.put(&ns.id, "old", b"x", Some(crate::sync::clock::unix_ms() / 1000 - 5), None, None).unwrap();
    assert!(a.get_with_metadata(&ns.id, "old").unwrap().is_none());

    // a key deleted here is not asked for
    a.delete(&ns.id, "k").unwrap();
    assert!(a.get_with_metadata(&ns.id, "k").unwrap().is_none());
    assert!(!reads().iter().any(|r| r.2 == "k"));

    // the primary does not answer: the read is the miss it was, and the primary
    // is not asked again for a while, even for other keys
    net.down.lock().unwrap().insert("c".into());
    let b = kv(&net, "b");
    let before = reads().len();
    assert!(b.get_with_metadata(&ns.id, "gone:1").unwrap().is_none());
    assert!(b.get_with_metadata(&ns.id, "gone:2").unwrap().is_none());
    assert_eq!(reads().len(), before + 1);
}

/// A database larger than one part comes in several, and as it was at one
/// moment, whatever is written meanwhile; a build that knows no parts gets
/// and gives it whole.
#[test]
fn a_large_copy_comes_in_parts_and_older_builds_still_get_one() {
    let net = fleet(&["a", "b"]);
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    let db = a.create_database("big").unwrap();
    gossip(&net);
    q(&a, &db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, x BLOB)");
    for _ in 0..5 {
        q(&a, &db.id, "INSERT INTO t (x) VALUES (randomblob(2000000))");
    }
    let first = a.serve_copy(&db.id, &json!({ "parts": true, "at": 0 })).unwrap();
    assert!(first["size"].as_u64().unwrap() > 9_000_000 && first["b64"].as_str().unwrap().len() < 6_000_000);
    q(&a, &db.id, "INSERT INTO t (x) VALUES ('later')");
    let second = a.serve_copy(&db.id, &json!({ "parts": true, "copy": first["copy"], "at": 4 << 20 })).unwrap();
    assert_eq!((&second["size"], &second["seq"]), (&first["size"], &first["seq"]));
    assert!(a.serve_copy(&db.id, &json!({ "parts": true, "copy": "gone", "at": 0 })).is_err());

    let fwd = Fake { me: "b".into(), net: net.clone() };
    b.index.lock().unwrap().repl.entry(db.id.clone()).or_default().stale = true;
    b.take_copy(&fwd, "a", &db.id).unwrap();
    let sum = "SELECT count(*), sum(length(x)) FROM t";
    assert_eq!(rows(&b, &db.id, sum), rows(&a, &db.id, sum));
    assert!(b.position(&db.id) == a.position(&db.id) && std::fs::read_dir(b.dir.as_ref().unwrap().join("copies")).unwrap().next().is_none());

    // what an older build asks for, and what it answers
    let whole = a.serve_copy(&db.id, &json!({ "op": "snapshot" })).unwrap();
    assert!(whole["size"].is_null());
    b.index.lock().unwrap().repl.entry(db.id.clone()).or_default().stale = true;
    b.install_snapshot(&db.id, &whole).unwrap();
    assert_eq!(rows(&b, &db.id, sum), rows(&a, &db.id, sum));
}

/// A node without a disk keeps no database that is too much for its memory:
/// the primary answers for it.
#[test]
fn a_node_without_a_disk_leaves_large_databases_to_their_primary() {
    let net = fleet(&["a"]);
    let a = d1(&net, "a");
    let (small, big) = (a.create_database("small").unwrap(), a.create_database("big").unwrap());
    for id in [&small.id, &big.id] {
        q(&a, id, "CREATE TABLE t (x BLOB)");
        q(&a, id, "INSERT INTO t VALUES ('one')");
    }
    for _ in 0..(copies::IN_MEMORY / 8_000_000 + 1) {
        q(&a, &big.id, "INSERT INTO t VALUES (randomblob(8000000))");
    }
    let jp = D1Store::open_ephemeral(Arc::new(HlcClock::default()), "jp".into());
    let fwd = Arc::new(Fake { me: "jp".into(), net: net.clone() });
    jp.set_forward(fwd.clone());
    jp.merge_delta(&a.export_since(0, None).unwrap(), &HlcClock::default()).unwrap();
    for id in [&small.id, &big.id] {
        jp.take_copy(fwd.as_ref(), "a", id).ok();
    }
    assert!(jp.mem_sizes.lock().unwrap().contains_key(&small.id) && !jp.mem_conns.lock().unwrap().contains_key(&big.id));
    for (id, by_primary) in [(&small.id, false), (&big.id, true)] {
        let (v, served) = jp.query_in(id, "SELECT x FROM t WHERE x = 'one'", vec![], false, false, Some("x"), &Session::default()).unwrap();
        assert_eq!((v, served.primary), (json!("one"), by_primary));
    }
    assert!(jp.wanted_snapshots().iter().all(|(id, _)| *id != big.id), "not asked for again");
}

/// What one account writes does not fill the memory of every node: neither
/// the log of its writes, nor an answer, nor one value.
#[test]
fn the_log_the_answers_and_the_values_have_a_size() {
    let net = fleet(&["a", "b"]);
    let (a, b) = (d1(&net, "a"), d1(&net, "b"));
    let db = a.create_database("log").unwrap();
    gossip(&net);
    q(&a, &db.id, "CREATE TABLE t (id INTEGER PRIMARY KEY, x TEXT)");
    for i in 0..40 {
        a.query(&db.id, "INSERT INTO t (x) VALUES (?)", vec![D1Param::Text(i.to_string().repeat(1_000_000))], false, false, None).unwrap();
        q(&a, &db.id, "DELETE FROM t WHERE id > 20");
    }
    let held = |d: &D1Store| d.index.lock().unwrap().oplog.iter().map(D1Op::bytes).sum::<usize>();
    assert!(held(&a) <= MAX_OPLOG_BYTES, "{}", held(&a));
    // who missed some of it gets a copy
    gossip(&net);
    d1(&net, "b").pending.lock().unwrap().clear();
    b.index.lock().unwrap().repl.entry(db.id.clone()).or_default().stale = true;
    gossip(&net);
    let sum = "SELECT count(*), sum(length(x)) FROM t";
    assert_eq!(rows(&b, &db.id, sum), rows(&a, &db.id, sum));
    assert!(held(&b) <= MAX_OPLOG_BYTES);

    // a list that grew before there was a bound is read without the old end of it
    let dir = std::env::temp_dir().join(format!("fucf-log-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut idx = a.index.lock().unwrap().clone();
    let last = idx.oplog.last().unwrap().clone();
    while idx.oplog.len() < 200 {
        idx.oplog.push(last.clone());
    }
    std::fs::write(dir.join("index.json"), serde_json::to_vec(&idx).unwrap()).unwrap();
    let again = D1Store::open(dir.clone(), Arc::new(HlcClock::default()), "a".into()).unwrap();
    assert!(held(&again) <= MAX_OPLOG_BYTES && !again.index.lock().unwrap().oplog.is_empty());
    let _ = std::fs::remove_dir_all(dir);

    for sql in [
        "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c WHERE n < 20) SELECT zeroblob(10000000) FROM c",
        "SELECT zeroblob(40000000)",
        "WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM c) SELECT n FROM c",
    ] {
        let e = a.query(&db.id, sql, vec![], false, false, None).unwrap_err();
        assert!(e.contains("larger than") || e.contains("TOOBIG"), "{sql}: {e}");
    }
    let e = a.query(&db.id, "INSERT INTO t (x) VALUES (?)", vec![D1Param::Text("x".repeat(5 << 20))], false, false, None).unwrap_err();
    assert!(e.contains("TOOBIG"), "{e}");
    assert_eq!(q(&a, &db.id, "SELECT 1 AS one")["results"][0]["one"], 1, "and it goes on");
}

/// Values are sent a bounded amount at a time, and a node without a disk
/// keeps as many as it has room for and reads the others from the primary.
#[test]
fn values_come_in_portions_and_a_node_without_a_disk_keeps_what_fits() {
    let net = fleet(&["a"]);
    let a = kv(&net, "a");
    let ns = a.create_namespace("files").unwrap();
    for i in 0..30 {
        a.put(&ns.id, &format!("k{i}"), &vec![i as u8; 5 << 20], None, None, None).unwrap();
    }
    a.put(&ns.id, "huge", &vec![7; 20 << 20], None, None, None).unwrap();
    a.delete(&ns.id, "k3").unwrap();
    let jp = KvStore::open_ephemeral(Arc::new(HlcClock::default()), "jp".into());
    jp.set_forward(Arc::new(Fake { me: "jp".into(), net: net.clone() }));
    let (mut rev, mut epoch, mut trips) = (0, String::new(), 0);
    while rev < a.current_rev() {
        let d = a.export_since(rev, Some(&epoch)).unwrap();
        assert!(d.to_rev > rev && d.payload.to_string().len() < (21 << 20) / 3 * 4 + 100_000);
        jp.merge_delta(&d, &HlcClock::default()).unwrap();
        (rev, epoch, trips) = (d.to_rev, d.epoch, trips + 1);
    }
    assert!(trips > 5, "{trips}");
    for i in 0..30 {
        let got = jp.get_with_metadata(&ns.id, &format!("k{i}")).unwrap().map(|(v, _)| (v.len(), v[0]));
        assert_eq!(got, (i != 3).then_some((5 << 20, i as u8)), "k{i}");
    }
    assert_eq!(jp.get_with_metadata(&ns.id, "huge").unwrap().unwrap().0.len(), 20 << 20);
    assert!(!net.reads.lock().unwrap().is_empty(), "some came from the primary");
}
