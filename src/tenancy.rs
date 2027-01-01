//! Zones belong to the user who made them (`Zone.owner`): somebody who is
//! not an administrator sees and changes only their own zones, and only
//! administrators change account-level objects (nodes, steering, lists,
//! ...), except tunnels (a tunnel serves only names of its owner's zones,
//! see crate::store) and the Workers platform's objects: scripts, KV
//! namespaces, D1 databases and workflows have an owner too ([`Reach`]),
//! and a user's may be bound only to what is that user's, routed only in
//! that user's zones ([`may_reference`]) and kept within the account's
//! quotas (crate::workers::quota). Zones and those objects without an
//! owner, those from before owners existed and those administrators or
//! the fleet's own API token made, are the administrators'.
//!
//! The check is in one place, the API's `auth` middleware, and covers
//! every `/zones/{zone_id}/...` path whatever the handler behind it does;
//! the few answers that list zones (`GET /zones`, `GET /analytics`) filter
//! with [`may_see`]. A token of a user can never reach further than its
//! user: the token's own grant is checked first, and this on top.

use crate::auth::{Principal, Role};
use crate::store::Store;
use crate::tokens::Need;

/// Why a request was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum Denied {
    /// A zone of somebody else: answered as if it did not exist, so ids of
    /// other users' zones cannot be told from wrong ones.
    Zone,
    /// A change to an account-level object by somebody not an administrator.
    Account,
}

/// May `who` see a zone owned by `owner`? Administrators see every zone;
/// everybody else only those whose owner is their own user id.
pub fn may_see(who: &Principal, owner: Option<&str>) -> bool {
    who.role == Role::Admin || who.user_id.as_deref().is_some_and(|me| owner == Some(me))
}

/// Whose account-level Workers objects (scripts, KV namespaces, D1
/// databases, workflows: each with an `owner` as zones have) a caller
/// reaches. Administrators reach every account's, and what they make is
/// the administrators' (`owner: None`); a user reaches their own, and what
/// they make is theirs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reach {
    All,
    Own(String),
    /// Somebody who is not an administrator and is no user (no user id):
    /// they own nothing and may make nothing.
    Nothing,
}

impl Reach {
    pub fn of(who: &Principal) -> Reach {
        match (&who.role, &who.user_id) {
            (Role::Admin, _) => Reach::All,
            (_, Some(id)) => Reach::Own(id.clone()),
            (_, None) => Reach::Nothing,
        }
    }

    /// Does an object with this owner count as there for the caller?
    /// Others' are answered as not there, as other users' zones are.
    pub fn sees(&self, owner: Option<&str>) -> bool {
        match self {
            Reach::All => true,
            Reach::Own(me) => owner == Some(me.as_str()),
            Reach::Nothing => false,
        }
    }

    /// The owner of what the caller makes: `Ok(None)` for administrators,
    /// `Ok(Some(user id))` for a user, whose quotas then apply.
    pub fn maker(&self) -> Result<Option<String>, crate::store::StoreError> {
        match self {
            Reach::All => Ok(None),
            Reach::Own(me) => Ok(Some(me.clone())),
            Reach::Nothing => Err(crate::store::StoreError::Invalid("only a user can make Workers, KV namespaces, D1 databases or workflows".into())),
        }
    }
}

/// May something of the account `from` use something of the account `to`:
/// a script a KV namespace, D1 database or workflow it is bound to, a
/// workflow the script it runs, a script the zone it runs in (its routes,
/// custom domains and e-mail rules)? What is the administrators' may use
/// anybody's, as administrators set it up; a user's only that user's own.
pub fn may_reference(from: Option<&str>, to: Option<&str>) -> bool {
    from.is_none() || from == to
}

/// The zone id a path is about, for `/zones/{zone_id}` and everything
/// under it, percent-decoded as the router decodes it for the handler
/// (so `/zones/%61bc` is about the zone `abc`, not a zone that is not
/// there). `Err`: an id that does not decode, which no zone has.
pub fn zone_of(path: &str) -> Option<Result<String, ()>> {
    let mut segs = path.trim_start_matches('/').split('/');
    match (segs.next(), segs.next()) {
        (Some("zones"), Some(id)) if !id.is_empty() => Some(percent_encoding::percent_decode_str(id).decode_utf8().map(|s| s.into_owned()).map_err(|_| ())),
        _ => None,
    }
}

/// The check the `auth` middleware makes once it knows who is asking. A
/// zone id that does not exist passes, so the handler answers it as it
/// always has (not found); one that exists but is somebody else's is
/// refused the same way.
pub fn check(who: &Principal, reads: bool, path: &str, store: &Store) -> Result<(), Denied> {
    if who.role == Role::Admin {
        return Ok(());
    }
    if let Some(zone_id) = zone_of(path) {
        let Ok(zone_id) = zone_id else { return Err(Denied::Zone) };
        if store.get_zone(&zone_id).is_ok_and(|z| !may_see(who, z.owner.as_deref())) {
            return Err(Denied::Zone);
        }
        if admins_only(reads, path) {
            return Err(Denied::Account);
        }
        return Ok(());
    }
    if admins_only(reads, path) {
        return Err(Denied::Account);
    }
    Ok(())
}

/// Is this a change only administrators may make: one to an account-level
/// object? Tunnels, Workers, workflows, KV and D1 are their makers' (the
/// handlers answer others' as not there, see [`Reach`]); in a zone, the
/// owner changes everything, and what a route or an e-mail rule names
/// is checked by [`workers_named`].
pub fn admins_only(reads: bool, path: &str) -> bool {
    use crate::tokens::Area;
    if reads || zone_of(path).is_some() {
        return false;
    }
    matches!(crate::tokens::need(path), Need::Account(area) if !matches!(area, Area::Tunnels | Area::WorkersScripts | Area::WorkersKv | Area::D1 | Area::EmailAddresses))
}

/// Is this a write to a zone's e-mail rules or Worker routes, whose body
/// names a Worker ([`workers_named`]) that must be the caller's?
pub fn names_worker(path: &str) -> bool {
    let segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    matches!(segs.as_slice(), ["zones", _, "email", "rules", ..] | ["zones", _, "workers", "routes", ..])
}

/// The Workers a route or e-mail rule body names: a route's `script`, an
/// e-mail rule's `worker`, and both where both are there, since each handler
/// reads its own and passes over the other (`""` for `"action": "worker"` with no
/// name, which the handler refuses anyway). A body that is not JSON is
/// not looked at: the handler refuses it too.
pub fn workers_named(body: &[u8]) -> Vec<String> {
    let Ok(serde_json::Value::Object(o)) = serde_json::from_slice::<serde_json::Value>(body) else { return Vec::new() };
    let named = |k: &str| match o.get(k) {
        Some(serde_json::Value::String(s)) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Some(serde_json::Value::Null) | Some(serde_json::Value::String(_)) | None => None,
        // not a name: no Worker of anybody's, which the handler refuses
        Some(_) => Some(String::new()),
    };
    let to_worker = o.get("action").and_then(|a| a.as_str()).is_some_and(|a| a.trim().eq_ignore_ascii_case("worker"));
    let mut names: Vec<String> = ["script", "worker"].into_iter().filter_map(named).collect();
    if names.is_empty() && to_worker {
        names.push(String::new());
    }
    names
}

/// May a zone called `name` be made for `owner` by somebody who is not an
/// administrator? Not at or below a zone of anybody else, which would take
/// over hosts of that zone, and not above one, which would take its parent
/// name: an error saying which zone stands in the way.
pub fn may_create<'a>(zones: impl IntoIterator<Item = &'a crate::store::Zone>, name: &str, owner: Option<&str>) -> Result<(), String> {
    let under = |child: &str, parent: &str| child.strip_suffix(parent).is_some_and(|rest| rest.ends_with('.'));
    match zones.into_iter().find(|z| (z.name == name || under(name, &z.name) || under(&z.name, name)) && z.owner.as_deref() != owner) {
        Some(z) if z.name == name => Err(format!("zone '{name}' already exists")),
        Some(z) => Err(format!("'{name}' overlaps the zone '{}' of another user: ask an administrator", z.name)),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Via;

    fn user(id: Option<&str>, role: Role) -> Principal {
        Principal {
            user_id: id.map(str::to_string),
            email: "someone@example.com".into(),
            role,
            session_id: None,
            must_change_password: false,
            via: Via::Session,
            grant: None,
        }
    }

    fn store() -> Store {
        let dir = std::env::temp_dir().join(format!("fucf-tenancy-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        Store::open(&dir.join("store.json"), vec![]).unwrap()
    }

    #[test]
    fn only_the_owner_and_administrators_see_a_zone() {
        let (alice, bob, admin) = (user(Some("alice"), Role::Editor), user(Some("bob"), Role::Viewer), user(Some("root"), Role::Admin));
        assert!(may_see(&alice, Some("alice")));
        assert!(!may_see(&alice, Some("bob")));
        assert!(!may_see(&bob, Some("alice")));
        assert!(!may_see(&alice, None), "an unowned zone is the administrators'");
        assert!(may_see(&admin, Some("alice")) && may_see(&admin, None));
        assert!(!may_see(&user(None, Role::Editor), None), "no user id owns nothing, not even unowned zones");
        assert!(may_see(&Principal::system(), Some("alice")), "the fleet's own token is an administrator");
    }

    #[test]
    fn zone_paths_are_found_whatever_follows_the_id() {
        let id = |s: &str| Some(Ok(s.to_string()));
        assert_eq!(zone_of("/zones/z1"), id("z1"));
        assert_eq!(zone_of("/zones/z1/dns_records/r1"), id("z1"));
        assert_eq!(zone_of("zones/z1/rulesets"), id("z1"));
        assert_eq!(zone_of("/zones/%7a%31/settings"), id("z1"), "decoded as the handler sees it");
        assert_eq!(zone_of("/zones/%ff"), Some(Err(())));
        assert_eq!(zone_of("/zones"), None);
        assert_eq!(zone_of("/zones/"), None);
        assert_eq!(zone_of("/workers/scripts/zones"), None);
        assert_eq!(zone_of("/zonesx/z1"), None);
    }

    #[test]
    fn other_users_zones_are_hidden_and_account_writes_but_their_own_objects_are_the_administrators() {
        let store = store();
        let mine = store.create_zone_owned("mine.example.com", "full", Some("alice".into()), false).unwrap();
        let theirs = store.create_zone_owned("theirs.example.com", "full", Some("bob".into()), false).unwrap();
        let old = store.create_zone("old.example.com").unwrap();
        let alice = user(Some("alice"), Role::Editor);
        assert_eq!(check(&alice, false, &format!("/zones/{}/dns_records", mine.id), &store), Ok(()));
        for path in [format!("/zones/{}", theirs.id), format!("/zones/{}/dns_records/x", theirs.id), format!("/zones/{}/settings", old.id)] {
            assert_eq!(check(&alice, true, &path, &store), Err(Denied::Zone), "{path}");
            assert_eq!(check(&alice, false, &path, &store), Err(Denied::Zone), "{path}");
        }
        assert_eq!(check(&alice, true, "/zones/0123456789abcdef0123456789abcdef", &store), Ok(()), "an unknown id is the handler's 404");
        let encoded: String = theirs.id.bytes().map(|b| format!("%{b:02x}")).collect();
        assert_eq!(check(&alice, true, &format!("/zones/{encoded}/dns_records"), &store), Err(Denied::Zone), "an encoded id is still theirs");
        assert_eq!(check(&alice, true, "/zones/%ff/dns_records", &store), Err(Denied::Zone));
        assert_eq!(check(&alice, false, "/zones", &store), Ok(()), "anybody who may write may add a zone");
        for path in ["/steering", "/rules/lists", "/nodes", "/warp/purge_cache"] {
            assert_eq!(check(&alice, false, path, &store), Err(Denied::Account), "{path}");
            assert_eq!(check(&alice, true, path, &store), Ok(()), "{path}");
        }
        for path in ["/workers/scripts/w", "/workflows/wf", "/kv/namespaces", "/d1/database", "/tunnels"] {
            assert_eq!(check(&alice, false, path, &store), Ok(()), "{path} is theirs to make; the handler keeps to their own");
        }
        assert_eq!(check(&alice, false, "/user/tokens", &store), Ok(()), "their own tokens");
        assert_eq!(check(&alice, false, &format!("/zones/{}/workers/routes", mine.id), &store), Ok(()), "routes in their own zone (to their own Workers)");
        assert_eq!(check(&alice, false, &format!("/zones/{}/workers/routes", theirs.id), &store), Err(Denied::Zone), "not even told it is a Worker path");
        assert_eq!(check(&alice, false, &format!("/zones/{}/snippets", mine.id), &store), Ok(()), "snippets have no bindings: the owner writes them");
        assert_eq!(check(&alice, false, &format!("/zones/{}/snippets", theirs.id), &store), Err(Denied::Zone));
        let admin = user(Some("root"), Role::Admin);
        assert_eq!(check(&admin, false, &format!("/zones/{}", theirs.id), &store), Ok(()));
        assert_eq!(check(&admin, false, "/workers/scripts/w", &store), Ok(()));
    }

    #[test]
    fn the_worker_a_route_or_an_e_mail_rule_names_is_found() {
        for path in ["/zones/z1/email/rules", "/zones/z1/email/rules/r1", "/zones/z1/workers/routes", "/zones/z1/workers/routes/r1"] {
            assert!(names_worker(path), "{path}");
        }
        for path in ["/zones/z1/email", "/zones/z1/dns_records", "/workers/scripts/w", "/zones/z1/workers/domains"] {
            assert!(!names_worker(path), "{path}");
        }
        let named = |body: &str| workers_named(body.as_bytes());
        assert_eq!(named(r#"{"action":"worker","worker":"w"}"#), ["w"]);
        assert_eq!(named(r#"{"pattern":"example.com/*","script":" w "}"#), ["w"]);
        assert_eq!(named(r#"{"action":"forward","worker":"w"}"#), ["w"], "a name is a name whatever the action");
        assert_eq!(named(r#"{"action":"worker","worker":"theirs","script":"mine"}"#), ["mine", "theirs"], "one name does not stand in for the other");
        assert_eq!(named(r#"{"action":" Worker "}"#), [""], "to a Worker with no name: nobody's");
        assert_eq!(named(r#"{"worker":{"name":"w"}}"#), [""], "not a name: nobody's");
        for body in [r#"{"action":"forward","destinations":["a@example.net"]}"#, r#"{"worker":null}"#, r#"{"worker":""}"#, r#"{"pattern":"example.com/*","script":null}"#, r#"{"description":"worker"}"#, "not json", "[]", ""] {
            assert!(named(body).is_empty(), "{body}");
        }
    }

    #[test]
    fn a_users_object_reaches_only_that_users_objects() {
        assert!(may_reference(None, None) && may_reference(None, Some("alice")), "the administrators' reach everything");
        assert!(may_reference(Some("alice"), Some("alice")));
        assert!(!may_reference(Some("alice"), Some("bob")));
        assert!(!may_reference(Some("alice"), None), "not the administrators' either");
        let (alice, viewer, admin, nobody) = (user(Some("alice"), Role::Editor), user(Some("vic"), Role::Viewer), user(None, Role::Admin), user(None, Role::Editor));
        assert!(Reach::of(&admin).sees(None) && Reach::of(&admin).sees(Some("alice")));
        assert!(Reach::of(&alice).sees(Some("alice")) && !Reach::of(&alice).sees(Some("bob")) && !Reach::of(&alice).sees(None));
        assert!(Reach::of(&viewer).sees(Some("vic")));
        assert!(!Reach::of(&nobody).sees(None) && Reach::of(&nobody).maker().is_err(), "no user id owns nothing and makes nothing");
        assert_eq!(Reach::of(&alice).maker().unwrap(), Some("alice".into()));
        assert_eq!(Reach::of(&admin).maker().unwrap(), None, "what administrators make is the administrators'");
    }

    #[test]
    fn a_new_zone_may_not_overlap_a_zone_of_somebody_else() {
        let store = store();
        store.create_zone_owned("example.com", "full", Some("bob".into()), false).unwrap();
        store.create_zone_owned("mine.example.net", "full", Some("alice".into()), false).unwrap();
        store.create_zone("old.example.org").unwrap();
        let zones = store.list_zones();
        let alice = Some("alice");
        assert!(may_create(&zones, "shop.example.com", alice).unwrap_err().contains("example.com"));
        assert!(may_create(&zones, "a.b.example.com", alice).is_err());
        assert!(may_create(&zones, "example.net", alice).is_ok(), "above a zone of their own");
        assert!(may_create(&zones, "sub.mine.example.net", alice).is_ok(), "below a zone of their own");
        assert!(may_create(&zones, "example.org", alice).is_err(), "above an unowned zone");
        assert!(may_create(&zones, "x.old.example.org", alice).is_err(), "below an unowned zone");
        assert!(may_create(&zones, "notexample.com", alice).is_ok(), "a longer name is not below");
        assert!(may_create(&zones, "example.com", alice).unwrap_err().contains("already exists"));
        // through the store, refused before anything is written
        let refused = store.create_zone_owned("shop.example.com", "full", Some("alice".into()), true);
        assert!(matches!(refused, Err(crate::store::StoreError::Conflict(_))), "{refused:?}");
        assert!(store.create_zone_owned("shop.example.com", "full", Some("root".into()), false).is_ok(), "administrators may");
    }

    #[test]
    fn a_new_zone_may_not_take_a_custom_hostname_of_somebody_else() {
        let store = store();
        let saas = store.create_zone_owned("saas.example.com", "full", Some("bob".into()), false).unwrap();
        let host = store.save_item::<crate::custom_hostnames::CustomHostname>(&saas.id, None, serde_json::json!({ "hostname": "shop.customer.net" }), false);
        assert!(host.is_ok(), "{host:?}");
        for name in ["shop.customer.net", "customer.net", "a.shop.customer.net"] {
            let refused = store.create_zone_owned(name, "full", Some("alice".into()), true);
            assert!(matches!(&refused, Err(crate::store::StoreError::Conflict(m)) if m.contains("custom hostname")), "{name}: {refused:?}");
        }
        assert!(store.create_zone_owned("other-customer.net", "full", Some("alice".into()), true).is_ok());
        assert!(store.create_zone_owned("customer.net", "full", Some("bob".into()), true).is_ok(), "the owner of the custom hostname may");
    }
}
