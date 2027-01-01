use super::*;

fn facts(v: &Value) -> Facts {
    let mut sign = v.clone();
    let o = sign.as_object_mut().unwrap();
    for k in ["uid", "ip", "country"] {
        o.remove(k);
    }
    Facts {
        uid: v["uid"].as_str().unwrap_or("u1").into(),
        sign: serde_json::from_value(sign).unwrap(),
        ip: v["ip"].as_str().and_then(|s| s.parse().ok()),
        country: v["country"].as_str().unwrap_or_default().into(),
    }
}

fn rules_of(case: &Value) -> AccessRules {
    AccessRules {
        rules: serde_json::from_value(case["rules"].clone()).unwrap(),
        groups: serde_json::from_value(if case["groups"].is_array() { case["groups"].clone() } else { json!([]) }).unwrap(),
        ..Default::default()
    }
}

fn said(d: &Decision) -> Value {
    json!({ "effect": d.effect.as_str(), "rule": d.rule, "missing": d.missing, "lacking": d.lacking })
}

#[test]
fn the_shared_cases_come_out_as_written() {
    let v: Value = serde_json::from_str(include_str!("../../../../workers/auth/rules-vectors.json")).unwrap();
    for case in v["cases"].as_array().unwrap() {
        let refs: Vec<&str> = case["refs"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        let got = decide(&rules_of(case), &facts(&case["facts"]), &refs, 1000);
        let mut want = json!({ "effect": "", "rule": "", "missing": [], "lacking": "" });
        want.as_object_mut().unwrap().extend(case["want"].as_object().unwrap().clone());
        assert_eq!(said(&got), want, "{}", case["name"]);
    }
}

/// A small generator of the same numbers every time.
struct Dice(u64);
impl Dice {
    fn roll(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
    fn some<'a>(&mut self, of: &[&'a str], most: usize) -> Vec<&'a str> {
        let n = self.roll(most + 1);
        (0..n).map(|_| of[self.roll(of.len())]).collect()
    }
}

/// The script's `decideRules` and [`decide`] say the same of whatever comes.
#[test]
fn the_script_and_the_edge_decide_alike() {
    use boa_engine::{Context, Source};
    let src = crate::workers::auth_service::SOURCE;
    let from = src.find("// ==== sign-in rules, the decision").expect("the decision's part of the script");
    let to = src[from..].find("// ==== end of the decision").unwrap() + from;
    let mut dice = Dice(0x5eed_1234_5678_9abc);
    let who = ["everyone", "user:u1", "user:u2", "email:a@example.com", "email:b@example.org", "domain:example.com", "role:admin", "role:user", "group:g1", "group:g2", "group:gone", "nonsense"];
    let methods = ["password", "passkey", "qr", "qr:phone", "qr:code", "qr:auto", "oauth", "oauth:github", "oauth:git"];
    let firsts = ["", "password", "passkey", "qr", "qr:phone", "qr:auto", "oauth:github", "oauth:google"];
    let steps = ["totp", "passkey", "password", "oauth", "oauth:github", "oauth:google"];
    let places = ["country:CN", "country:US", "ip:192.0.2.0/24", "ip:192.0.2.128/25", "ip:0.0.0.0/0", "ip:203.0.113.7/32", "ip:2001:db8::/32", "ip:2001:db8:0:1::/64", "ip:::/0"];
    let ips = ["", "192.0.2.1", "192.0.2.200", "203.0.113.7", "2001:db8::1", "2001:db8:0:1::5", "::ffff:192.0.2.1", "2001:db8:0:0:1:2:3:4", "::1"];
    let refs = ["auth", "client:x", "client:fucf-access", "access:a1"];
    let mut cases = Vec::new();
    for _ in 0..4000 {
        let rules: Vec<Value> = (0..1 + dice.roll(4))
            .map(|i| {
                json!({
                    "id": format!("r{i}"), "enabled": dice.roll(6) > 0,
                    "apps": if dice.roll(2) == 0 { vec!["*"] } else { dice.some(&refs, 2) },
                    "who": dice.some(&who, 3), "except": if dice.roll(3) == 0 { dice.some(&who, 2) } else { vec![] },
                    "methods": if dice.roll(2) == 0 { dice.some(&methods, 2) } else { vec![] },
                    "from": if dice.roll(3) == 0 { dice.some(&places, 2) } else { vec![] }, "from_outside": dice.roll(2) == 0,
                    "action": (["allow", "require", "require", "block", "?"][dice.roll(5)]),
                    "steps": dice.some(&steps, 3), "steps_all": dice.roll(2) == 0, "step_max_age": ([0, 0, 100][dice.roll(3)]),
                })
            })
            .collect();
        let passed: serde_json::Map<String, Value> = dice.some(&["totp", "passkey", "password", "oauth:github", "oauth:google"], 3).into_iter().map(|s| (s.to_string(), json!(([0, 850, 950][dice.roll(3)])))).collect();
        cases.push(json!({
            "rules": rules,
            "groups": [{ "id": "g1", "name": "g", "members": dice.some(&who, 2) }, { "id": "g2", "name": "h", "members": dice.some(&who, 3) }],
            "facts": {
                "uid": (["u1", "u2"][dice.roll(2)]), "first": firsts[dice.roll(firsts.len())], "steps": passed, "at": ([0, 850, 950][dice.roll(3)]),
                "role": (["", "user", "admin"][dice.roll(3)]), "emails": dice.some(&["a@example.com", "b@example.org", "c@example.com.evil.net"], 2), "more": dice.roll(3) == 0,
                "ip": ips[dice.roll(ips.len())], "country": (["", "CN", "US"][dice.roll(3)]),
            },
            "refs": if dice.roll(3) == 0 { vec![refs[2], refs[3]] } else { vec![refs[dice.roll(4)]] },
        }));
    }
    let mut js = Context::default();
    js.set_instructions_remaining(usize::MAX);
    js.eval(Source::from_bytes(&src[from..to])).expect("the decision runs on its own");
    let run = format!("JSON.stringify(JSON.parse({}).map((c) => decideRules(c, c.facts, c.refs, 1000)))", Value::String(Value::Array(cases.clone()).to_string()));
    let out = js.eval(Source::from_bytes(&run)).unwrap().to_string(&mut js).unwrap().to_std_string_escaped();
    let out: Vec<Value> = serde_json::from_str(&out).unwrap();
    let mut seen = BTreeMap::new();
    for (case, script) in cases.iter().zip(&out) {
        let refs: Vec<&str> = case["refs"].as_array().unwrap().iter().filter_map(Value::as_str).collect();
        let here = decide(&rules_of(case), &facts(&case["facts"]), &refs, 1000);
        assert_eq!(&said(&here), script, "{case}");
        *seen.entry(here.effect.as_str()).or_insert(0) += 1;
    }
    assert!(seen.len() == 6 && seen.values().all(|n| *n > 50), "every answer came up often enough: {seen:?}");
}

#[test]
fn what_is_saved_is_checked_and_put_in_order() {
    let rule = |v: Value| -> Rule {
        let mut base = json!({ "name": "r", "apps": ["*"], "who": ["everyone"], "action": "block" });
        base.as_object_mut().unwrap().extend(v.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    };
    let ok = |v: Value| {
        let mut r = [rule(v)];
        validate(&mut r, &mut []).map(|()| r[0].clone())
    };
    let r = ok(json!({ "who": ["email: A@Example.com ", "domain:@Example.COM", "email:a@example.com"], "from": ["country:cn", "ip:192.0.2.9/24", "ip:2001:db8::1/32"], "steps": ["totp"], "from_outside": true })).unwrap();
    assert_eq!(r.who, ["email:a@example.com", "domain:example.com"]);
    assert_eq!(r.from, ["country:CN", "ip:192.0.2.0/24", "ip:2001:db8::/32"]);
    assert!(r.steps.is_empty() && !r.id.is_empty() && r.enabled && r.from_outside);
    assert_eq!(ok(json!({ "from": ["ip:10.0.0.1/0"] })).unwrap().from, ["ip:0.0.0.0/0"]);
    assert!(!ok(json!({ "from_outside": true })).unwrap().from_outside, "outside of nothing");
    assert_eq!(ok(json!({ "apps": ["client:a", "*"] })).unwrap().apps, ["*"]);
    for bad in [
        json!({ "name": "" }),
        json!({ "apps": [] }),
        json!({ "apps": ["x"] }),
        json!({ "who": [] }),
        json!({ "who": ["bob"] }),
        json!({ "who": ["group:none"] }),
        json!({ "who": ["email:nobody"] }),
        json!({ "except": ["everyone"] }),
        json!({ "methods": ["magic"] }),
        json!({ "from": ["mars"] }),
        json!({ "from": ["ip:1.2.3.4/40"] }),
        json!({ "action": "maybe" }),
        json!({ "action": "require" }),
        json!({ "action": "require", "steps": ["prayer"] }),
        json!({ "action": "require", "steps": ["totp"], "step_max_age": 5 }),
        // nobody could ever meet these
        json!({ "action": "require", "methods": ["password"], "steps": ["password"] }),
        json!({ "action": "require", "methods": ["password", "passkey"], "steps": ["password", "totp"], "steps_all": true }),
        json!({ "action": "require", "methods": ["oauth:github"], "steps": ["oauth:github"] }),
    ] {
        assert!(ok(bad.clone()).is_err(), "{bad}");
    }
    assert!(ok(json!({ "action": "require", "methods": ["password"], "steps": ["password", "totp"] })).is_ok(), "the authenticator will do");
    assert!(ok(json!({ "action": "require", "methods": ["passkey"], "steps": ["passkey"], "step_max_age": 600 })).is_ok());
    assert!(serde_json::from_value::<Rule>(json!({ "name": "r", "blok": true })).is_err(), "a field nobody knows is not passed over");
    let twice = rule(json!({ "id": "a" }));
    assert!(validate(&mut [twice.clone(), twice], &mut []).is_err());
    let mut g = [Group { id: "g".into(), name: "g".into(), members: vec!["group:g".into()] }];
    assert!(validate(&mut [], &mut g).is_err(), "no groups in groups");
}

#[test]
fn a_change_moves_the_switch_of_the_auth_service_where_an_older_build_finds_it_off() {
    use crate::workers::auth_service::{current, AuthService, ID};
    let clock = crate::sync::clock::HlcClock::new(0, 0);
    let mut d = Data::default();
    d.auth_services.push(AuthService { id: ID.into(), enabled: true, host: "auth.example.com".into(), kv_namespace_id: "k".into(), d1_database_id: "d".into(), ..Default::default() });
    let block = |on: bool| Rule { id: "r".into(), name: "r".into(), enabled: on, apps: vec!["*".into()], who: vec!["user:u".into()], action: BLOCK.into(), ..Default::default() };
    let was = d.auth_services[0].sync.clone();
    change(&mut d, &clock, "n", "me", |r| { r.rules = vec![block(false)]; Ok(()) }).unwrap();
    assert!(d.auth_services[0].enabled && d.auth_services[0].sync == was, "a rule that is off changes nothing");
    let r = change(&mut d, &clock, "n", "me", |r| { r.rules = vec![block(true)]; Ok(()) }).unwrap();
    assert_eq!((r.version, r.modified_by.as_str()), (2, "me"));
    assert!(!d.auth_services[0].enabled && d.auth_services[0].sync.wins_over(&was));
    assert!(current(&d).unwrap().enabled);
    let env = crate::workers::auth_service::builtin_script(&d).unwrap().vars;
    assert!(env[RULES_VAR].contains("user:u"));
    // ended sessions are kept without any rule, and the switch goes back with the last one
    change(&mut d, &clock, "n", "me", |r| { r.rules.clear(); r.ended.insert("u".into(), super::super::unix_now()); r.ended.insert("old".into(), 5); Ok(()) }).unwrap();
    assert!(d.auth_services[0].enabled);
    assert_eq!(of(&d).ended.len(), 1, "one so old that nothing from before it can be open is dropped");
    assert!(crate::workers::auth_service::builtin_script(&d).unwrap().vars.contains_key(RULES_VAR));
}

#[test]
fn the_log_keeps_the_newest_and_says_a_refusal_once() {
    let mut log = Log::default();
    let no = |at: u64| Note { at, what: "refused".into(), uid: "u".into(), app: "auth".into(), ..Default::default() };
    log.add(no(1_000));
    log.add(no(2_000));
    log.add(no(1_000 + SAID_FOR_MS + 5_000));
    log.add(Note { at: 2_000_000, what: "in".into(), uid: "v".into(), ..Default::default() });
    log.add(Note { at: 2_000_001, what: "in".into(), uid: "v".into(), ..Default::default() });
    log.add(Note { at: 2_070_000, what: "in".into(), uid: "v".into(), ..Default::default() });
    assert_eq!(log.latest(None, 10).iter().map(|n| n.at).collect::<Vec<_>>(), [2_070_000, 2_000_000, 306_000, 1_000]);
    assert_eq!(log.latest(Some("u"), 10).len(), 2);
    assert!(log.take_unsaved().is_some() && log.take_unsaved().is_none());
    for i in 0..LOG_KEPT as u64 + 10 {
        log.add(Note { at: 3_000_000 + i, what: "in".into(), uid: i.to_string(), ..Default::default() });
    }
    assert_eq!(log.lines.len(), LOG_KEPT);
}

/// Two nodes that save at the same time, in every order the two hear of each
/// other: both keep both, and the switch is what was set last.
#[tokio::test]
async fn what_two_nodes_save_at_once_both_stay() {
    use crate::store::Store;
    use crate::workers::auth_service::{apply_update, Update};
    let dir = std::env::temp_dir().join(format!("fucf-rules-two-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    fn block() -> Rule {
        Rule { id: "r".into(), name: "r".into(), enabled: true, apps: vec!["*".into()], who: vec!["user:u".into()], action: BLOCK.into(), ..Default::default() }
    }
    let service = async |s: &Store, u: Update| {
        s.auth_service_async(move |d, clock, node| apply_update(d, clock, node, u, Some(("k".into(), "d".into())), None)).await.unwrap();
    };
    let rules = async |s: &Store, on: bool| {
        s.change_access_rules("me".into(), move |r| { r.rules = if on { vec![block()] } else { vec![] }; Ok(()) }).await.unwrap();
    };
    let meet = async |a: &Store, b: &Store| {
        for (from, to) in [(a, b), (b, a), (a, b)] {
            to.merge_delta_async(&from.export_since_async(0, None).await.unwrap()).await.unwrap();
        }
    };
    // (what is stored for an older build, what is so, is a rule on)
    let state = |s: &Store| s.with_data(|d| (d.auth_services[0].enabled, crate::workers::auth_service::current(d).unwrap().enabled, of(d).active()));
    let now = super::super::unix_now();
    let mut n = 0;
    for a_first in [true, false] {
        let open = |name: &str| Store::open(&dir.join(format!("{n}-{name}.json")), vec![]).unwrap();
        let (a, b) = (open("a"), open("b"));
        n += 1;
        a.create_zone("example.com").unwrap();
        service(&a, Update { enabled: Some(true), host: Some("auth.example.com".into()), ..Default::default() }).await;
        meet(&a, &b).await;
        assert_eq!((state(&a), state(&b)), ((true, true, false), (true, true, false)));
        let vars = || Update { vars: Some([("X".to_string(), "1".to_string())].into()), ..Default::default() };

        // the first rule here, any other setting of the service there
        if a_first { rules(&a, true).await; service(&b, vars()).await } else { service(&b, vars()).await; rules(&a, true).await }
        meet(&a, &b).await;
        assert_eq!((state(&a), state(&b)), ((false, true, true), (false, true, true)));
        // (the service's record is one: of two saves at the same moment the later one's settings stay)
        assert_eq!(b.auth_service().unwrap().vars.len(), usize::from(a_first));

        // a rule here; somebody signed out, and somebody given time, there
        let more = async |s: &Store| {
            s.change_access_rules("me".into(), move |r| { r.ended.insert("v".into(), now); r.enroll.insert("w".into(), now + 900); Ok(()) }).await.unwrap();
        };
        let second = async |s: &Store| {
            s.change_access_rules("me".into(), |r| { r.rules.push(Rule { id: "s".into(), ..block() }); Ok(()) }).await.unwrap();
        };
        if a_first { second(&a).await; more(&b).await } else { more(&b).await; second(&a).await }
        meet(&a, &b).await;
        for s in [&a, &b] {
            let r = s.with_data(of);
            assert_eq!((r.rules.len(), r.ended.get("v"), r.enroll.get("w")), (2, Some(&now), Some(&(now + 900))));
        }
        // the time taken back there stays taken back
        b.change_access_rules("me".into(), |r| { r.enroll.clear(); Ok(()) }).await.unwrap();
        meet(&a, &b).await;
        assert!(a.with_data(of).enroll.is_empty());

        // the last rule goes here, a setting changes there: the service is on
        if a_first { rules(&a, false).await; service(&b, Update::default()).await } else { service(&b, Update::default()).await; rules(&a, false).await }
        meet(&a, &b).await;
        assert_eq!((state(&a), state(&b)), ((true, true, false), (true, true, false)));

        // a rule here, the service switched off there: off, also once the rule goes
        if a_first { rules(&a, true).await; service(&b, Update { enabled: Some(false), ..Default::default() }).await } else { service(&b, Update { enabled: Some(false), ..Default::default() }).await; meet(&a, &b).await; rules(&a, true).await }
        meet(&a, &b).await;
        assert_eq!((state(&a), state(&b)), ((false, false, true), (false, false, true)));
        rules(&b, false).await;
        meet(&a, &b).await;
        assert_eq!((state(&a), state(&b)), ((false, false, false), (false, false, false)));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn ended_sessions_are_known_on_every_node_and_the_list_stays_short() {
    use crate::store::Store;
    let dir = std::env::temp_dir().join(format!("fucf-gone-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let open = |name: &str| Store::open(&dir.join(format!("{name}.json")), vec![]).unwrap();
    let (a, b) = (open("a"), open("b"));
    let meet = async || {
        for (from, to) in [(&a, &b), (&b, &a), (&a, &b)] {
            to.merge_delta_async(&from.export_since_async(0, None).await.unwrap()).await.unwrap();
        }
    };
    let now = super::super::unix_now();
    let one = |i: usize, uid: &str, until: u64| (format!("s{i}"), uid.to_string(), until);
    // one here, one there, at the same time
    a.sign_ins_over(vec![one(1, "u", now + 86_400)]).await.unwrap();
    b.sign_ins_over(vec![one(2, "u", now + 86_400), ("no such \u{1F600} name".into(), "u".into(), now + 9)]).await.unwrap();
    meet().await;
    assert_eq!(a.version(), b.version(), "the same, in whatever order they heard of them");
    for s in [&a, &b] {
        assert_eq!(s.snapshot().access_gone.len(), 2);
        assert!(s.snapshot().access_rules.is_none(), "not a rule: old and new sessions stay readable to both builds");
    }
    // kept over a restart, and for as long as a cookie could last, not longer
    drop(open("a"));
    let kept = a.with_data(|d| d.access_marks.iter().find(|m| m.id == "gone:s1").unwrap().at);
    assert_eq!(kept, now + 87_000);
    a.sign_ins_over(vec![one(3, "u", u64::MAX)]).await.unwrap();
    // an ended one named again with less time left stays as long as it was
    a.sign_ins_over(vec![one(1, "u", now + 60)]).await.unwrap();
    assert_eq!(a.with_data(|d| d.access_marks.iter().find(|m| m.id == "gone:s1").unwrap().at), kept);
    assert!(a.with_data(|d| d.access_marks.iter().all(|m| m.at <= super::super::unix_now() + MAX_STEP_AGE + 600)));

    // one that says nothing any more goes with the next that is written, on every node
    a.auth_service_async(move |d, _, _| { d.access_marks.iter_mut().find(|m| m.id == "gone:s1").unwrap().at = now - 1; Ok(()) }).await.unwrap();
    a.sign_ins_over(vec![one(4, "v", now + 60)]).await.unwrap();
    meet().await;
    for s in [&a, &b] {
        let ids = s.with_data(|d| { let mut v: Vec<String> = d.access_marks.iter().map(|m| m.id.clone()).collect(); v.sort(); v });
        assert_eq!(ids, ["gone:s2", "gone:s3", "gone:s4"]);
        assert!(s.with_data(|d| d.tombstones.access_marks.contains_key("gone:s1")));
    }

    // somebody who signs in and out all day: all of theirs is over, in one line
    a.sign_ins_over((10..10 + 2 * GONE_KEPT).map(|i| one(i, "u", now + 86_400)).collect()).await.unwrap();
    meet().await;
    for s in [&a, &b] {
        assert!(s.with_data(|d| d.access_marks.len()) <= GONE_KEPT + 2);
        let r = s.with_data(of);
        assert!(r.over("u", now - 5) && !r.over("v", now - 5));
        assert!(s.snapshot().access_rules.is_some());
    }
    assert_eq!(a.version(), b.version());
    let _ = std::fs::remove_dir_all(&dir);
}

/// However many sign out at once, the configuration is written once a second.
#[tokio::test]
async fn sign_outs_of_one_second_are_written_together() {
    let dir = std::env::temp_dir().join(format!("fucf-gone-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let store = std::sync::Arc::new(crate::store::Store::open(&dir.join("a.json"), vec![]).unwrap());
    let (now, mut changed) = (super::super::unix_now(), store.subscribe());
    let writes = tokio::spawn(async move {
        let mut n = 0;
        while let Ok(Ok(())) = tokio::time::timeout(std::time::Duration::from_secs(3), changed.changed()).await {
            n += 1;
        }
        n
    });
    let all: Vec<_> = (0..40)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store.sign_ins_over(vec![(format!("s{i}"), format!("u{i}"), now + 86_400)]).await.unwrap();
                assert!(store.with_data(|d| d.access_marks.iter().any(|m| m.counts(now))), "written by the time it answers");
            })
        })
        .collect();
    for one in all {
        one.await.unwrap();
    }
    assert_eq!(store.with_data(|d| d.access_marks.len()), 40);
    assert!(writes.await.unwrap() <= 3);
    let _ = std::fs::remove_dir_all(dir);
}
