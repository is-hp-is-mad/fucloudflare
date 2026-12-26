use super::parent::{parse, query, Boxed, Data as Rdata, Msg, Net, Parent, Rr, Seen, Walk};
use super::*;
use crate::dns::wire::rtype;
use crate::items::{CertificatePack, Settings};
use crate::store::testutil::rec;
use crate::sync::SyncProvider as _;
use std::net::{IpAddr, SocketAddr};

/// A parent that says what the test told it to, by name.
#[derive(Default)]
pub(crate) struct Told {
    pub names: Mutex<HashMap<String, Result<Seen, String>>>,
    pub asked: std::sync::atomic::AtomicUsize,
}

impl Told {
    pub fn say(&self, domain: &str, names: &[&str], ours: &[&str]) {
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        self.names.lock().unwrap().insert(domain.into(), Ok(Seen::Names { names: v(names), ours: v(ours), above: None, missing: false, unsure: false }));
    }
    fn answer(&self, name: &str) -> Result<Seen, String> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.names.lock().unwrap().get(name).cloned().unwrap_or(Err("nobody answers".into()))
    }
}

impl Parent for Told {
    fn names<'a>(&'a self, domain: &'a str, _: &'a [String]) -> Boxed<'a, Result<Seen, String>> {
        Box::pin(async move { self.answer(domain) })
    }
    fn txt<'a>(&'a self, name: &'a str) -> Boxed<'a, Result<Seen, String>> {
        Box::pin(async move { self.answer(name) })
    }
}

const OURS: [&str; 4] = ["ns1.fleet-dns.net", "ns2.fleet-dns.net", "ns3.fleet-dns.net", "ns4.fleet-dns.net"];
const OTHERS: [&str; 2] = ["a.registrar-dns.com", "b.registrar-dns.com"];

pub(crate) fn fleet_store() -> Arc<Store> {
    let dir = std::env::temp_dir().join(format!("fucf-zonecheck-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    Arc::new(Store::open(&dir.join("store.json"), OURS.iter().map(|s| s.to_string()).collect()).unwrap())
}

fn names() -> Vec<String> {
    OURS.iter().map(|s| s.to_string()).collect()
}

fn seen(found: &[&str]) -> Seen {
    let found: Vec<String> = found.iter().map(|s| s.to_string()).collect();
    let ours = found.iter().filter(|f| OURS.contains(&f.as_str())).cloned().collect();
    Seen::Names { names: found, ours, above: None, missing: false, unsure: false }
}

fn proxied(name: &str, to: &str) -> crate::store::RecordInput {
    crate::store::RecordInput { proxied: true, ..rec(name, "A", to) }
}

fn t0() -> i64 {
    chrono::Utc::now().timestamp()
}

async fn add(store: &Store, name: &str, kind: &str, user: Option<&str>) -> Zone {
    store.create_zone_owned_async(name, kind, user.map(str::to_string), user.is_some()).await.unwrap()
}

/// The two name servers a user's zone is told to set.
fn pair(store: &Store, z: &Zone) -> Vec<&'static str> {
    let proof = store.get_zone(&z.id).unwrap().activation.unwrap().proof;
    OURS.iter().filter(|n| proof.iter().any(|p| p == *n)).copied().collect()
}

async fn look(store: &Store, z: &Zone, found: &[&str], at: i64) -> Zone {
    store.zone_seen_async(&z.id, names(), seen(found), at).await.unwrap();
    store.get_zone(&z.id).unwrap()
}

#[tokio::test]
async fn a_new_zone_waits_and_two_of_our_name_servers_are_enough() {
    let store = fleet_store();
    let z = add(&store, "new-site.com", "full", None).await;
    assert_eq!((z.status.as_str(), z.waiting(), z.served()), ("pending", true, false));
    assert_eq!((z.settings.ssl.as_str(), z.settings.always_use_https, z.https_when_ready), ("full", true, true));
    store.create_record(&z.id, proxied("www", "192.0.2.10")).unwrap();
    let snap = store.snapshot();
    assert!(snap.find_zone("www.new-site.com").is_none() && snap.edge_zone("www.new-site.com").is_none(), "no zone of the fleet yet");
    assert!(snap.dns_zone("www.new-site.com").is_some(), "but its DNS is answered: the registry may ask first");

    let z = look(&store, &z, &OTHERS, t0()).await;
    let a = z.activation.clone().unwrap();
    assert_eq!((z.status.as_str(), a.first.unwrap().len(), a.first_ours), ("pending", 2, false));
    // one is not enough, two are, with others beside them or not
    assert!(look(&store, &z, &["ns3.fleet-dns.net", OTHERS[0]], t0()).await.waiting());
    let z = look(&store, &z, &["ns2.fleet-dns.net", "ns4.fleet-dns.net", OTHERS[0]], t0()).await;
    assert_eq!((z.status.as_str(), z.served()), ("active", true));
    assert!(!z.activation.as_ref().unwrap().activated_on.is_empty());
    let snap = store.snapshot();
    assert!(snap.edge_zone("www.new-site.com").is_some() && snap.waiting.is_empty());
    let packs = store.items::<CertificatePack>(&z.id).unwrap();
    assert_eq!((packs.len(), packs[0].hosts.join(" ")), (1, "new-site.com *.new-site.com".to_string()), "its certificate is ordered with it");
    // seen again: nothing to write, no second certificate
    let version = store.version();
    look(&store, &z, &["ns2.fleet-dns.net", "ns4.fleet-dns.net", OTHERS[0]], t0() + 5).await;
    assert_eq!(store.version(), version);
}

#[tokio::test]
async fn an_active_zone_is_never_taken_down_by_what_a_look_finds_or_does_not() {
    let store = fleet_store();
    // as every zone there was before zones waited
    let old = store.create_zone("live-site.com").unwrap();
    assert_eq!((old.status.as_str(), old.settings.ssl.as_str(), old.settings.always_use_https), ("active", "flexible", false));
    let raw = serde_json::to_value(&old).unwrap();
    assert!(raw.get("activation").is_none() && raw.get("https_when_ready").is_none(), "nothing new in what other builds are sent");
    let version = store.version();
    let z = look(&store, &old, &["ns1.fleet-dns.net", "ns2.fleet-dns.net", "ns3.fleet-dns.net", "ns4.fleet-dns.net"], t0()).await;
    assert_eq!((store.version(), z.activation), (version, None), "all is well: nothing is written");
    // one name server left is one too few for a new zone, but takes nothing from an old one
    assert!(look(&store, &old, &["ns1.fleet-dns.net"], t0()).await.activation.is_none());

    let z = look(&store, &old, &OTHERS, t0()).await;
    assert_eq!((z.status.as_str(), z.activation.as_ref().unwrap().away_since.is_empty()), ("active", false));
    let z = look(&store, &z, &OTHERS, t0() + MOVED_AFTER - 60).await;
    assert_eq!(z.status, "active");
    let z = look(&store, &z, &[], t0() + MOVED_AFTER + 60).await;
    assert_eq!((z.status.as_str(), z.served()), ("active", true), "said, but served all the same");
    assert!(!z.activation.as_ref().unwrap().away_since.is_empty() && view(&z, &names())["stops_on"].is_null());
    assert!(store.snapshot().find_zone("live-site.com").is_some());
    let z = look(&store, &z, &["ns1.fleet-dns.net", OTHERS[0]], t0() + MOVED_AFTER + 120).await;
    assert_eq!((z.status.as_str(), z.activation.as_ref().unwrap().away_since.as_str()), ("active", ""));
    assert!(store.items::<CertificatePack>(&z.id).unwrap().is_empty(), "coming back orders nothing");
    // away and back in between starts the count anew
    let z = look(&store, &z, &OTHERS, t0() + MOVED_AFTER + 200).await;
    let z = look(&store, &z, &["ns1.fleet-dns.net"], t0() + MOVED_AFTER + 300).await;
    let z = look(&store, &z, &OTHERS, t0() + 2 * MOVED_AFTER + 400).await;
    assert_eq!(z.status, "active");
}

#[tokio::test]
async fn a_users_zone_stops_being_served_when_its_domain_is_gone_for_a_week() {
    let store = fleet_store();
    let z = add(&store, "users-site.com", "full", Some("alice")).await;
    look(&store, &z, &OTHERS, t0()).await;
    // (exactly the two it is told: name servers everybody here has do not say who set them)
    assert!(look(&store, &z, &OURS, t0() + 30).await.waiting());
    let z = look(&store, &z, &pair(&store, &z), t0() + 60).await;
    assert!(z.served());
    let gone = t0() + 100;
    let z = look(&store, &z, &OTHERS, gone).await;
    assert!(z.served() && view(&z, &names())["stops_on"].is_string());
    let z = look(&store, &z, &OTHERS, gone + MOVED_AFTER + 1).await;
    assert_eq!((z.status.as_str(), z.served(), z.waiting()), ("moved", false, true));
    assert!(z.answers_while_waiting(gone + MOVED_AFTER + 2));
    // the same owner comes back
    let z = look(&store, &z, &pair(&store, &z), gone + MOVED_AFTER + DAY).await;
    assert_eq!((z.status.as_str(), z.served()), ("active", true));
    assert_eq!(store.items::<CertificatePack>(&z.id).unwrap().len(), 1);

    // one from before zones waited goes on whatever its name servers are, also when it changes hands
    let old = store.create_zone("old-user-site.com").unwrap();
    store.set_zone_owner_async(&old.id, Some("bob".into()), true).await.unwrap();
    look(&store, &old, &OTHERS, t0()).await;
    let old = look(&store, &old, &OTHERS, t0() + 5 * MOVED_AFTER).await;
    assert!(old.served() && old.restricted_origins && view(&old, &names())["stops_on"].is_null());
}

#[tokio::test]
async fn a_domain_that_led_here_before_a_user_added_it_needs_the_exact_pair() {
    let store = fleet_store();
    let z = add(&store, "left-over.com", "full", Some("mallory")).await;
    assert!(!z.answers_while_waiting(t0()), "nothing is known yet: no DNS");
    let z = look(&store, &z, &OURS, t0()).await;
    let a = z.activation.clone().unwrap();
    assert_eq!((z.status.as_str(), a.hold.as_str(), a.proof.len(), a.first_ours), ("pending", "proof", 2, true));
    assert!(!z.answers_while_waiting(t0()) && store.snapshot().dns_zone("left-over.com").is_none(), "nor for a domain that may be somebody else's");
    // any other change of it is not the claimant's doing for sure
    let other = OURS.iter().filter(|n| !a.proof.contains(&n.to_string())).copied().collect::<Vec<_>>();
    assert!(look(&store, &z, &other, t0() + 60).await.waiting());
    assert!(look(&store, &z, &OTHERS, t0() + 90).await.waiting());
    assert!(look(&store, &z, &OURS, t0() + 120).await.waiting());
    let pair: Vec<&str> = a.proof.iter().map(String::as_str).collect();
    assert!(look(&store, &z, &[pair[0], pair[1], OTHERS[0]], t0() + 150).await.waiting(), "those two and no others");
    assert_eq!(look(&store, &z, &[pair[1], pair[0]], t0() + 180).await.status, "active");

    // an administrator's is active at once: nobody else is theirs to ask
    let own = add(&store, "own-left-over.com", "full", None).await;
    assert_eq!(look(&store, &own, &OURS, t0()).await.status, "active");
}

#[test]
fn the_pair_is_never_what_the_parent_names_already() {
    let two = vec!["ns1.a.net".to_string(), "ns2.a.net".to_string()];
    assert!(proof_for("z1", &two, &two).is_empty(), "no pair to tell: only an administrator can say");
    assert_eq!(proof_for("z1", &two, &two[..1]).len(), 2);
    for id in 0..40 {
        let found = vec![OURS[0].to_string(), OURS[1].to_string()];
        let p = proof_for(&format!("zone{id}"), &names(), &found);
        assert!(p.len() == 2 && !same(&p, &found), "{p:?}");
    }
}

#[tokio::test]
async fn a_name_nobody_verified_makes_room_after_a_week_and_not_before() {
    let store = fleet_store();
    let squat = add(&store, "wanted.com", "full", Some("mallory")).await;
    look(&store, &squat, &OTHERS, t0()).await;
    let refused = store.create_zone_owned_async("wanted.com", "full", Some("alice".into()), true).await;
    assert!(matches!(refused, Err(crate::store::StoreError::Conflict(_))), "{refused:?}");
    assert!(matches!(store.create_zone_owned_async("shop.wanted.com", "full", Some("alice".into()), true).await, Err(crate::store::StoreError::Conflict(_))));
    let age = |id: String, days: i64| {
        let store = store.clone();
        async move { store.age_zone(&id, days * DAY) }
    };
    age(squat.id.clone(), 8).await;
    let hers = add(&store, "wanted.com", "full", Some("alice")).await;
    assert!(store.get_zone(&squat.id).is_err(), "gone with everything in it");
    assert_eq!(hers.owner.as_deref(), Some("alice"));
    // her own old one is not replaced by adding it again
    age(hers.id.clone(), 9).await;
    assert!(store.create_zone_owned_async("wanted.com", "full", Some("alice".into()), true).await.is_err());
    // verified, it stays whatever its age
    look(&store, &hers, &OTHERS, t0()).await;
    assert!(look(&store, &hers, &pair(&store, &hers), t0()).await.served());
    assert!(store.create_zone_owned_async("wanted.com", "full", Some("mallory".into()), true).await.is_err());
    // an administrator's never makes room
    let ours = add(&store, "admins.com", "full", None).await;
    age(ours.id.clone(), 90).await;
    assert!(store.create_zone_owned_async("admins.com", "full", Some("alice".into()), true).await.is_err());
}

#[tokio::test]
async fn a_claim_given_up_on_starts_over_and_does_not_wait_for_the_next_owner() {
    let store = fleet_store();
    let z = add(&store, "slow.com", "full", Some("mallory")).await;
    look(&store, &z, &OTHERS, t0()).await;
    store.age_zone(&z.id, 30 * DAY);
    let z = store.get_zone(&z.id).unwrap();
    assert!(!z.answers_while_waiting(t0()) && every(&z, t0()).is_none(), "not answered, not looked at any more");
    let z = look(&store, &z, &OURS[..2], t0()).await;
    assert_eq!((z.waiting(), z.activation.unwrap().hold.as_str()), (true, "proof"), "who handed it over by now is not known");
}

#[tokio::test]
async fn a_zone_below_one_of_the_same_owner_is_active_at_once() {
    let store = fleet_store();
    let up = store.create_zone("family.com").unwrap();
    assert_eq!(add(&store, "shop.family.com", "full", None).await.status, "active");
    // below a zone that still waits, or whose DNS is elsewhere, it waits too
    add(&store, "waiting.com", "full", None).await;
    let sub = add(&store, "shop.waiting.com", "full", None).await;
    assert!(sub.waiting());
    add(&store, "elsewhere.com", "partial", None).await;
    assert!(add(&store, "shop.elsewhere.com", "full", None).await.waiting());
    // the parent names no servers for a zone inside ours: no reason to call it moved
    let kid = store.list_zones().into_iter().find(|z| z.name == "shop.family.com").unwrap();
    let kid = look(&store, &kid, &[], t0()).await;
    assert!(kid.activation.is_none() && kid.status == "active");
    let _ = up;
    // asking further would mean asking ourselves: good for an administrator, not for a user
    let above = Seen::Names { names: vec![], ours: vec![], above: Some("dangling.com".into()), missing: false, unsure: false };
    let theirs = add(&store, "a.dangling.com", "full", Some("mallory")).await;
    store.zone_seen_async(&theirs.id, names(), above.clone(), t0()).await.unwrap();
    let theirs = store.get_zone(&theirs.id).unwrap();
    assert_eq!((theirs.waiting(), theirs.activation.unwrap().hold.as_str()), (true, "admin"));
    let mine = add(&store, "b.dangling.org", "full", None).await;
    store.zone_seen_async(&mine.id, names(), above, t0()).await.unwrap();
    assert!(store.get_zone(&mine.id).unwrap().served());
}

#[tokio::test]
async fn changing_the_kind_neither_takes_a_site_down_nor_goes_round_the_check() {
    let store = fleet_store();
    let kind = |id: &str, k: &str| store.set_zone_kind(id, k).unwrap();
    // served by CNAME, about to move its name servers: stays up
    let z = add(&store, "cname-site.com", "partial", None).await;
    assert_eq!(z.status, "active");
    let z = kind(&z.id, "full");
    assert_eq!((z.status.as_str(), z.served()), ("active", true));
    // certificate-only was never served: becoming a full zone it waits
    let c = add(&store, "certs.com", "cert", None).await;
    assert_eq!((c.status.as_str(), c.waiting()), ("active", false));
    assert!(kind(&c.id, "full").waiting());
    assert!(!kind(&c.id, "cert").waiting());

    // a user's CNAME zone shows a TXT record first, whatever way it became one
    let u = add(&store, "users-cname.com", "partial", Some("alice")).await;
    let txt = u.activation.clone().unwrap().txt;
    assert!(u.waiting() && txt.starts_with("fucf-verify=") && !u.answers_while_waiting(t0()));
    let say = |values: Vec<String>| store.zone_seen_async(&u.id, names(), Seen::Txt(values), t0());
    say(vec!["v=spf1 -all".into(), "fucf-verify=another".into()]).await.unwrap();
    assert!(store.get_zone(&u.id).unwrap().waiting());
    say(vec!["v=spf1 -all".into(), txt]).await.unwrap();
    assert!(store.get_zone(&u.id).unwrap().served());
    let u2 = add(&store, "users-certs.com", "cert", Some("alice")).await;
    assert!(kind(&u2.id, "partial").waiting() && kind(&u2.id, "full").waiting() && kind(&u2.id, "partial").waiting());
}

#[tokio::test]
async fn a_zone_that_waits_is_nothing_to_anybody_else() {
    let store = fleet_store();
    let z = add(&store, "mail-giant.com", "full", Some("mallory")).await;
    look(&store, &z, &OTHERS, t0()).await;
    store.update_setting(&z.id, "email_routing", json!(true)).unwrap();
    store.create_record(&z.id, proxied("@", "192.0.2.66")).unwrap();
    let snap = store.snapshot();
    // no mail is taken or sent for it, no record followed into it, no certificate served
    assert!(matches!(crate::mail::route(&snap, b"k", "someone@mail-giant.com", 0), crate::mail::Route::Reject(r) if r.starts_with("451")), "told to come back, not turned away for good");
    assert!(snap.find_zone("mail-giant.com").is_none() && snap.host_zone("mail-giant.com").is_none() && snap.edge_zone("mail-giant.com").is_none());
    // others may still have their mail sent there
    let good = store.create_zone("good.com").unwrap();
    store.update_setting(&good.id, "email_routing", json!(true)).unwrap();
    store.save_item::<crate::items::EmailRule>(&good.id, None, json!({ "address": "me@good.com", "action": "forward", "destinations": ["someone@mail-giant.com"] }), true).unwrap();
    // and a custom hostname under it be served, which then stands in the way of a user's zone when its domain comes over
    let h = store.save_item::<crate::custom_hostnames::CustomHostname>(&good.id, None, json!({ "hostname": "shop.mail-giant.com" }), true).unwrap();
    let status = |to: &'static str| {
        let (store, zone, id) = (store.clone(), good.id.clone(), h.meta.id.clone());
        async move {
            store.update_item_async::<crate::custom_hostnames::CustomHostname, _>(&zone, &id, |x| {
                x.status = to.into();
                true
            })
            .await
            .unwrap();
        }
    };
    status(crate::custom_hostnames::ACTIVE).await;
    let told = pair(&store, &z);
    let z = look(&store, &z, &told, t0()).await;
    assert_eq!((z.waiting(), z.activation.as_ref().unwrap().hold.as_str()), (true, "conflict"));
    // but not one that never proved to be its owner's
    status("pending").await;
    assert!(look(&store, &z, &told, t0() + 61).await.served());
}

/// Two nodes see the domain handed over at the same moment, and each acts on its own copy: one certificate.
#[tokio::test]
async fn two_nodes_that_see_it_at_once_order_one_certificate() {
    let (a, b) = (fleet_store(), fleet_store());
    let z = add(&a, "both.com", "full", None).await;
    b.merge_delta_async(&a.export_since(0, None).unwrap()).await.unwrap();
    for store in [&a, &b] {
        assert!(look(store, &z, &OURS[..2], t0()).await.served());
    }
    a.merge_delta_async(&b.export_since(0, None).unwrap()).await.unwrap();
    b.merge_delta_async(&a.export_since(0, None).unwrap()).await.unwrap();
    let packs = |s: &Store| s.items::<CertificatePack>(&z.id).unwrap().into_iter().map(|p| (p.meta.id, p.hosts)).collect::<Vec<_>>();
    assert_eq!((packs(&a).len(), packs(&a)), (1, packs(&b)));
}

#[tokio::test]
async fn the_first_certificate_is_ordered_unless_what_is_there_covers_it() {
    let store = fleet_store();
    for (name, hosts, want) in [
        ("one-host.com", vec![vec!["www.one-host.com"]], 2),
        ("deep.com", vec![vec!["*.a.deep.com"]], 2),
        // apex and wildcard on their own, as ordered by hand
        ("covered.com", vec![vec!["covered.com"], vec!["*.covered.com"]], 2),
    ] {
        let z = add(&store, name, "full", None).await;
        for h in hosts {
            store.save_item::<CertificatePack>(&z.id, None, json!({ "hosts": h }), true).unwrap();
        }
        look(&store, &z, &OURS[..2], t0()).await;
        assert_eq!(store.items::<CertificatePack>(&z.id).unwrap().len(), want, "{name}");
    }
}

#[tokio::test]
async fn a_node_that_just_started_looks_at_nothing_until_it_has_what_the_others_have() {
    let store = fleet_store();
    let told = Arc::new(Told::default());
    told.say("early.com", &OURS[..2], &OURS[..2]);
    let check = Arc::new(ZoneCheck::new(store.clone(), told.clone()));
    let z = add(&store, "early.com", "full", None).await;
    check.wait_for(Arc::default());
    assert!(check.look_now(&z.id).await.unwrap().result.is_err());
    assert!(store.get_zone(&z.id).unwrap().waiting() && told.asked.load(std::sync::atomic::Ordering::SeqCst) == 0);
}

#[tokio::test]
async fn what_is_found_is_not_written_at_every_look() {
    let store = fleet_store();
    let z = add(&store, "restless.com", "full", None).await;
    look(&store, &z, &["a.evil-dns.com"], t0()).await;
    let version = store.version();
    look(&store, &z, &["b.evil-dns.com"], t0() + 10).await;
    assert_eq!(store.version(), version);
    look(&store, &z, &["c.evil-dns.com"], t0() + 70).await;
    assert_ne!(store.version(), version);
    // but what matters is acted on at once
    assert!(look(&store, &z, &OURS[..2], t0() + 75).await.served());
    // an address that could not be looked up counts against nobody
    let unsure = Seen::Names { names: vec!["ns.vanity.com".into()], ours: vec![], above: None, missing: false, unsure: true };
    let version = store.version();
    assert!(!store.zone_seen_async(&z.id, names(), unsure, t0() + 100).await.unwrap() && store.version() == version);
}

#[tokio::test]
async fn an_administrators_word_is_enough_and_ends_the_looking() {
    let store = fleet_store();
    let z = add(&store, "only-inside.com", "full", None).await;
    let z = store.skip_zone_check_async(&z.id).await.unwrap();
    assert!(z.served() && every(&z, t0()).is_none());
    assert!(store.items::<CertificatePack>(&z.id).unwrap().is_empty(), "no CA would find a domain that leads nowhere");
    let left = add(&store, "leads-here.com", "full", Some("alice")).await;
    look(&store, &left, &OURS, t0()).await;
    store.skip_zone_check_async(&left.id).await.unwrap();
    assert_eq!(store.items::<CertificatePack>(&left.id).unwrap().len(), 1);
    assert_eq!(look(&store, &z, &OTHERS, t0() + 30 * DAY).await.status, "active");
}

#[test]
fn a_fleet_without_public_name_servers_has_nothing_to_check() {
    assert!(public_names(["ns1.fucf.local".to_string(), "ns2.fucf.test".to_string(), "192.0.2.1".to_string()]).is_empty());
    assert_eq!(public_names(["NS1.Fleet-DNS.net.".to_string()]), ["ns1.fleet-dns.net"]);
    assert_eq!((need(&names()), need(&names()[..1])), (2, 1));
}

#[tokio::test]
async fn looks_are_shared_failures_change_nothing_and_turns_are_spread() {
    let store = fleet_store();
    let told = Arc::new(Told::default());
    let check = ZoneCheck::new(store.clone(), told.clone());
    let z = add(&store, "looked-at.com", "full", None).await;
    let version = store.version();
    let l = check.look_now(&z.id).await.unwrap();
    assert!(l.result.is_err() && store.version() == version && store.get_zone(&z.id).unwrap().waiting());
    told.say("looked-at.com", &OURS[..2], &OURS[..2]);
    assert!(check.look_now(&z.id).await.unwrap().result.is_err(), "a few seconds old: the same look");
    assert_eq!(told.asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert!(check.look(&z.id, Duration::ZERO).await.unwrap().result.is_ok());
    assert!(store.get_zone(&z.id).unwrap().served());
    assert!(check.look_now("no-such-zone").await.is_none());
    for _ in 0..BY_HAND {
        assert!(check.may_ask("u1"));
    }
    assert!(!check.may_ask("u1") && check.may_ask("u2"));

    let old = store.create_zone("old.com").unwrap();
    let new = add(&store, "newer.com", "full", None).await;
    let mut last = HashMap::new();
    let turn = due(&store.list_zones(), &mut last, t0());
    assert_eq!(turn[0], new.id, "those that wait come first");
    assert!(turn.contains(&old.id));
    assert!(due(&store.list_zones(), &mut last, t0() + 60).is_empty());
    assert_eq!(due(&store.list_zones(), &mut last, t0() + 121), [new.id.clone()]);
}

#[test]
fn http_goes_to_https_on_a_new_zone_only_where_there_is_a_certificate() {
    let s = Settings::for_new_zone();
    assert_eq!((s.ssl.as_str(), s.always_use_https), ("full", true));
    // what an older configuration leaves out keeps meaning what it did
    let old: Settings = serde_json::from_value(json!({})).unwrap();
    assert_eq!((old.ssl.as_str(), old.always_use_https), ("flexible", false));
}

// ------------------------------------------------------------- the walk ----

/// A DNS tree: what each server answers, by server address and name.
#[derive(Default)]
struct Tree {
    says: HashMap<(String, String), Msg>,
    hosts: HashMap<String, Vec<IpAddr>>,
    asked: Mutex<Vec<String>>,
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn ns(owner: &str, list: &[&str]) -> Vec<Rr> {
    list.iter().map(|n| Rr { name: owner.into(), data: Rdata::Ns(n.to_string()) }).collect()
}

fn referral(owner: &str, list: &[&str], glue: &[(&str, &str)]) -> Msg {
    Msg { authority: ns(owner, list), additional: glue.iter().map(|(n, a)| Rr { name: n.to_string(), data: Rdata::Addr(ip(a)) }).collect(), ..Default::default() }
}

impl Tree {
    fn at(mut self, server: &str, name: &str, msg: Msg) -> Self {
        self.says.insert((server.into(), name.into()), msg);
        self
    }
}

impl Net for Tree {
    fn ask<'a>(&'a self, server: SocketAddr, name: &'a str, _: u16) -> Boxed<'a, Option<Msg>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push(server.ip().to_string());
            self.says.get(&(server.ip().to_string(), name.to_string())).cloned()
        })
    }
    fn addrs<'a>(&'a self, host: &'a str) -> Boxed<'a, Vec<IpAddr>> {
        Box::pin(async move { self.hosts.get(host).cloned().unwrap_or_default() })
    }
}

fn walk(tree: Tree) -> (Arc<Tree>, Walk) {
    let tree = Arc::new(tree);
    let fleet = || [ip("203.0.113.1"), ip("203.0.113.2")].into_iter().collect();
    (tree.clone(), Walk::new(tree, vec!["10.0.0.1:53".parse().unwrap()], fleet))
}

#[tokio::test]
async fn the_registry_is_asked_not_us() {
    let root = |name: &str| (name.to_string(), referral("com", &["a.gtld.net"], &[("a.gtld.net", "10.0.0.2")]));
    let mut tree = Tree::default();
    for d in ["one.com", "gone.com", "bare.com", "deep.two.com", "vanity.com", "x.mixed.com"] {
        let (n, m) = root(d);
        tree = tree.at("10.0.0.1", &n, m);
    }
    tree.hosts.insert("ns1.vanity.com".into(), vec![ip("203.0.113.1")]);
    tree.hosts.insert("ns2.vanity.com".into(), vec![ip("203.0.113.2")]);
    tree.hosts.insert("dns.other.org".into(), vec![ip("10.0.0.9")]);
    let no = |rcode| Msg { rcode, authoritative: true, ..Default::default() };
    let tree = tree
        .at("10.0.0.2", "one.com", referral("one.com", &["ns1.fleet-dns.net", "ns2.fleet-dns.net"], &[]))
        .at("10.0.0.2", "gone.com", no(3))
        .at("10.0.0.2", "bare.com", no(0))
        .at("10.0.0.2", "deep.two.com", referral("two.com", &["ns1.fleet-dns.net", "ns3.fleet-dns.net"], &[("ns1.fleet-dns.net", "203.0.113.1")]))
        .at("10.0.0.2", "vanity.com", referral("vanity.com", &["ns1.vanity.com", "ns2.vanity.com"], &[]))
        .at("10.0.0.2", "x.mixed.com", referral("mixed.com", &["dns.other.org", "ns1.fleet-dns.net"], &[]))
        .at("10.0.0.9", "x.mixed.com", referral("x.mixed.com", &["dns.other.org"], &[]))
        // would answer for anything, were it asked
        .at("203.0.113.1", "deep.two.com", Msg { authoritative: true, answers: ns("deep.two.com", &OURS), ..Default::default() });
    let (tree, w) = walk(tree);
    let ours = names();
    let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let is = |names: &[&str], ours: &[&str], above: Option<&str>, missing| Ok(Seen::Names { names: v(names), ours: v(ours), above: above.map(str::to_string), missing, unsure: false });
    assert_eq!(w.names("one.com", &ours).await, is(&OURS[..2], &OURS[..2], None, false));
    assert_eq!(w.names("gone.com", &ours).await, is(&[], &[], None, true));
    assert_eq!(w.names("bare.com", &ours).await, is(&[], &[], None, false));
    assert_eq!(w.names("deep.two.com", &ours).await, is(&[], &[], Some("two.com"), false));
    assert_eq!(w.names("vanity.com", &ours).await, is(&["ns1.vanity.com", "ns2.vanity.com"], &["ns1.vanity.com", "ns2.vanity.com"], None, false), "ours by address");
    assert_eq!(w.names("x.mixed.com", &ours).await, is(&["dns.other.org"], &[], None, false));
    assert!(w.names("nobody.org", &ours).await.is_err(), "no answer says nothing");
    assert!(!tree.asked.lock().unwrap().iter().any(|a| a.starts_with("203.0.113.")), "never a node of the fleet");
}

#[tokio::test]
async fn lame_and_misleading_answers_say_nothing() {
    let com = referral("com", &["a.gtld.net", "b.gtld.net"], &[("a.gtld.net", "10.0.0.2"), ("b.gtld.net", "10.0.0.3")]);
    let tree = Tree::default()
        .at("10.0.0.1", "one.com", com.clone())
        .at("10.0.0.1", "two.com", com.clone())
        .at("10.0.0.1", "loop.com", com)
        // refused by the first, answered by the second
        .at("10.0.0.2", "one.com", Msg { rcode: 5, ..Default::default() })
        .at("10.0.0.3", "one.com", referral("one.com", &OTHERS, &[]))
        // not responsible for the name: an empty answer without the authoritative bit, a referral up or sideways
        .at("10.0.0.2", "two.com", Msg::default())
        .at("10.0.0.3", "two.com", referral("com", &["a.gtld.net"], &[]))
        .at("10.0.0.2", "loop.com", referral("other.com", &OURS, &[]));
    let (_, w) = walk(tree);
    assert!(matches!(w.names("one.com", &names()).await, Ok(Seen::Names { names, ours, .. }) if names.len() == 2 && ours.is_empty()));
    assert!(w.names("two.com", &names()).await.is_err());
    assert!(w.names("loop.com", &names()).await.is_err());
}

#[tokio::test]
async fn a_txt_record_is_read_from_the_domains_own_servers() {
    let name = "_fucf-verify.cname.com";
    let txt = |t: &str| Msg { authoritative: true, answers: vec![Rr { name: name.into(), data: Rdata::Txt(t.into()) }], ..Default::default() };
    let tree = Tree::default()
        .at("10.0.0.1", name, referral("com", &["a.gtld.net"], &[("a.gtld.net", "10.0.0.2")]))
        .at("10.0.0.2", name, referral("cname.com", &["ns.cname.com"], &[("ns.cname.com", "10.0.0.5")]))
        .at("10.0.0.5", name, txt("fucf-verify=abc"));
    let (_, w) = walk(tree);
    assert_eq!(w.txt(name).await, Ok(Seen::Txt(vec!["fucf-verify=abc".into()])));
    // the domain leads here: our own answer would prove nothing
    let tree = Tree::default()
        .at("10.0.0.1", name, referral("cname.com", &["ns1.fleet-dns.net"], &[("ns1.fleet-dns.net", "203.0.113.1")]))
        .at("203.0.113.1", name, txt("fucf-verify=abc"));
    let (_, w) = walk(tree);
    assert_eq!(w.txt(name).await, Ok(Seen::Txt(vec![])));
}

#[test]
fn messages_are_read_with_care() {
    let q = query(7, "One.com.", rtype::NS).unwrap();
    assert!(parse(&q, 7, "one.com", rtype::NS).is_none(), "a query is no answer");
    // a referral: one.com NS -> ns1.one.com (compressed), and its address
    let mut m = q[..q.len() - 11].to_vec();
    m[2] = 0x80;
    (m[9], m[11]) = (1, 1);
    m.extend_from_slice(&[0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 9, 0, 6, 3, b'n', b's', b'1', 0xc0, 12]);
    let at = (m.len() - 6) as u8;
    m.extend_from_slice(&[0xc0, at, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 192, 0, 2, 1]);
    let got = parse(&m, 7, "one.com", rtype::NS).unwrap();
    assert_eq!(got.authority, ns("one.com", &["ns1.one.com"]));
    assert_eq!(got.additional, [Rr { name: "ns1.one.com".into(), data: Rdata::Addr(ip("192.0.2.1")) }]);
    assert!(parse(&m, 8, "one.com", rtype::NS).is_none() && parse(&m, 7, "two.com", rtype::NS).is_none() && parse(&m, 7, "one.com", rtype::TXT).is_none());
    for cut in 0..m.len() {
        assert!(parse(&m[..cut], 7, "one.com", rtype::NS).is_none(), "cut at {cut}");
    }
    // a name that points at itself, and a label with a dot in it
    let mut looped = m.clone();
    let end = looped.len() - 16;
    (looped[end], looped[end + 1]) = (0xc0, end as u8);
    assert!(parse(&looped, 7, "one.com", rtype::NS).is_none());
    let dot = m.iter().position(|b| *b == b's').unwrap();
    let mut dotted = m.clone();
    dotted[dot] = b'.';
    assert_eq!(parse(&dotted, 7, "one.com", rtype::NS).unwrap().authority, ns("one.com", &["n\\.1.one.com"]));
}
