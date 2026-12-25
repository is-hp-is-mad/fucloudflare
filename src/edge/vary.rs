//! Copies by request header, as an origin's `Vary` asks for them (the zone
//! setting `cache_vary_headers`: the header names it may name; none by
//! default). A font or a script that other sites load comes with
//! `Vary: Origin` and an `Access-Control-Allow-Origin` that names the asking
//! site: without this it is never kept, as one copy would serve them all.
//!
//! The first answer that varies leaves a note under the URL's key (see
//! [`note_key`]) with the names it varies on; from then on the values those
//! headers have in a request are part of its key (a request with none of
//! them keeps the URL's own). An answer that names no such header is kept as
//! ever, one copy for everybody.
//!
//! Some servers (S3 and what speaks like it) add their cross-origin headers
//! and `Vary` only to requests that carry an `Origin`, or one they know: the
//! copy an ordinary visitor (or a stranger's page) left would then keep
//! other sites' pages from using the file. So where `origin` is among the
//! zone's names, a request that carries one never gets a copy made without,
//! nor leaves one to others, unless it is for everybody by its own word
//! (`Access-Control-Allow-Origin: *`).
//!
//! What a visitor writes in these headers makes copies, so a URL has at most
//! [`MAX_VARIANTS`] of them, the oldest going first, and headers that hold
//! who the visitor is are refused (see [`check`]).

use super::cache::{self, Cache, Entry, Moment};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How many header names a zone may list.
pub const MAX_NAMES: usize = 8;
/// How many copies of one URL are kept for different values of them.
pub const MAX_VARIANTS: usize = 16;
/// How long the note that a URL varies is kept after the last new copy.
const NOTE_KEPT: Duration = Duration::from_secs(7 * 86400);

/// Headers that say who the visitor is, or that nearly every visitor sends
/// differently: copies by them would be private ones, or never found again.
const REFUSED: [&str; 12] = [
    "cookie",
    "authorization",
    "proxy-authorization",
    "user-agent",
    "referer",
    "host",
    "range",
    "if-none-match",
    "if-modified-since",
    "if-range",
    "accept-encoding",
    "forwarded",
];

/// The two headers of a preflight, which servers name beside `Origin` in the
/// answers to other requests too, though these do not have them.
const PREFLIGHT: [&str; 2] = ["access-control-request-method", "access-control-request-headers"];

/// Check the zone setting `cache_vary_headers`.
pub fn check(names: &[String]) -> Result<(), String> {
    if names.len() > MAX_NAMES {
        return Err(format!("cache_vary_headers takes at most {MAX_NAMES} header names"));
    }
    for (i, name) in names.iter().enumerate() {
        let lower = name.to_ascii_lowercase();
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(format!("cache_vary_headers: '{name}' is not a header name (letters, digits, '-' and '_', at most 64)"));
        }
        // (what the edge itself tells the origin about the visitor)
        let ours = ["cf-", "fcf-", "fucf-", "x-forwarded-", "x-real-", "true-client-"].iter().any(|p| lower.starts_with(p));
        if REFUSED.contains(&lower.as_str()) || ours {
            return Err(format!("cache_vary_headers: '{name}' tells visitors apart one by one (or is handled already): no copies are kept by it"));
        }
        if names[..i].iter().any(|n| n.eq_ignore_ascii_case(name)) {
            return Err(format!("cache_vary_headers: '{name}' is listed twice"));
        }
    }
    Ok(())
}

/// May an answer vary on `name` in a zone that lists `allowed`? `origin`
/// brings [`PREFLIGHT`] along.
pub fn allows(allowed: &[String], name: &str) -> bool {
    let listed = |name: &str| allowed.iter().any(|a| a.eq_ignore_ascii_case(name));
    listed(name) || (listed("origin") && PREFLIGHT.iter().any(|n| name.eq_ignore_ascii_case(n)))
}

/// The names in an answer's `Vary` (lower case, in order, each once) but
/// `Accept-Encoding` and those a cache rule made part of the key (`keyed`).
pub fn names_of(headers: &HeaderMap, keyed: &[String]) -> Vec<String> {
    let mut names: Vec<String> = headers
        .get_all(header::VARY)
        .iter()
        .flat_map(|v| String::from_utf8_lossy(v.as_bytes()).split(',').map(|v| v.trim().to_ascii_lowercase()).collect::<Vec<_>>())
        .filter(|v| !v.is_empty() && v != "accept-encoding" && !keyed.iter().any(|k| k.eq_ignore_ascii_case(v)))
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The headers of a request that answers of the zone may vary on, as the
/// visitor sent them (the edge changes some before the origin gets them).
#[derive(Clone)]
pub struct Asked(HeaderMap);

impl Asked {
    pub fn of(allowed: &[String], headers: &HeaderMap) -> Asked {
        let mut kept = HeaderMap::new();
        for (name, value) in headers {
            if allows(allowed, name.as_str()) {
                kept.append(name.clone(), value.clone());
            }
        }
        Asked(kept)
    }

    /// Does it say which site's page it is from (in a zone that lists `origin`)?
    fn cross_origin(&self) -> bool {
        self.0.contains_key(header::ORIGIN)
    }

    /// What tells this request's copy from others by the values of `names`:
    /// a digest, so that no value makes a key long or reads as part of one.
    /// `None` when it has none of them.
    fn variant(&self, names: &[String]) -> Option<String> {
        if !names.iter().any(|name| self.0.contains_key(name.as_str())) {
            return None;
        }
        let mut said = Vec::new();
        for name in names {
            // (each piece with its length: no two sets of values spell the same)
            let values: Vec<&HeaderValue> = self.0.get_all(name.as_str()).iter().collect();
            said.extend(format!("{}:{name}={};", name.len(), values.len()).bytes());
            for v in values {
                said.extend(format!("{}:", v.len()).bytes());
                said.extend(v.as_bytes());
            }
        }
        Some(crate::acme::b64(&crate::acme::sha256(&said))[..22].to_string())
    }
}

/// The note under a URL's key: its body, as JSON.
#[derive(Serialize, Deserialize, Default)]
struct Note {
    /// What the answers vary on (lower case, in order).
    names: Vec<String>,
    /// The copies kept (see [`Asked::variant`]), the oldest first.
    #[serde(default)]
    variants: Vec<String>,
}

/// Where the note on the answers under `key` is: a key no request has
/// (those end in their compression part), only read by [`Cache::lookup_exact`].
fn note_key(key: &str) -> String {
    format!("{}|vary", Cache::shared_key(key))
}

fn read(entry: &Entry, zone_id: &str) -> Option<Note> {
    (entry.zone_id == zone_id).then(|| serde_json::from_slice(&entry.body).ok()).flatten()
}

/// What the answers under `key` are known to vary on, in a zone that lists
/// `allowed` (nothing: no such answer was kept).
pub async fn known(cache: &Cache, key: &str, zone_id: &str, allowed: &[String]) -> Vec<String> {
    let note = cache.lookup_exact(&note_key(key)).await.and_then(|e| read(&e, zone_id));
    // (not where the zone took a name off its list since)
    note.map(|n| n.names).filter(|names| names.iter().all(|n| allows(allowed, n))).unwrap_or_default()
}

/// Is an answer with these headers for the pages of every site?
fn for_every_site(headers: &HeaderMap) -> bool {
    headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_some_and(|v| v.as_bytes().trim_ascii() == b"*")
}

/// May the copy found for a request go to it, under a key made of what is
/// `known` to count (see [`known`])? Not when its own `Vary` says that
/// another header the request has counts too (the note may be gone) or names
/// what the zone no longer keeps copies by; and where nothing is known of the
/// `Origin` yet, not to a page of another site unless it is for every site.
pub fn serves(copy: &HeaderMap, keyed: &[String], allowed: &[String], known: &[String], asked: &Asked) -> bool {
    let counts = |name: &String| known.contains(name);
    names_of(copy, keyed).iter().all(|name| allows(allowed, name) && (counts(name) || PREFLIGHT.contains(&name.as_str()) || !asked.0.contains_key(name.as_str())))
        && (!asked.cross_origin() || known.iter().any(|name| name == "origin") || for_every_site(copy))
}

/// What an answer to `asked` is kept by: what its `Vary` names, what
/// answers under its key were `known` to vary on (one that names less says
/// nothing of the others), and the `Origin` it was asked with.
pub fn varies_on(answer: &HeaderMap, keyed: &[String], known: &[String], asked: &Asked) -> Vec<String> {
    let mut names = names_of(answer, keyed);
    names.retain(|name| !PREFLIGHT.contains(&name.as_str()) || asked.0.contains_key(name.as_str()));
    names.extend(known.iter().cloned());
    if asked.cross_origin() && !for_every_site(answer) {
        names.push("origin".into());
    }
    names.sort_unstable();
    names.dedup();
    names
}

/// `key` for the copy of a request with the values `asked` has of `names`:
/// `key` itself for one that has none of these headers.
pub fn key_for(key: &str, names: &[String], asked: &Asked) -> String {
    match asked.variant(names) {
        Some(variant) => with_variant(key, &variant),
        None => key.to_string(),
    }
}

fn with_variant(key: &str, variant: &str) -> String {
    // before the compression part, as what a cache rule adds (see super::cachekey, whose marks are `h` and `c`)
    match key.rsplit_once("|ae=") {
        Some((head, codings)) => format!("{head}\u{1f}v{variant}|ae={codings}"),
        None => format!("{key}\u{1f}v{variant}"),
    }
}

/// An answer to `asked` that varies on `names` was kept: note it under
/// `key`, and let the oldest copy of a URL that has too many go.
pub async fn learned(cache: &Cache, key: &str, names: &[String], asked: &Asked, zone_id: &str, url: &str, moment: Moment) {
    let at = note_key(key);
    // (it may be on disk alone)
    let found = cache.lookup_exact(&at).await;
    // one at a time: two answers for one URL would each forget the other's copy
    static NOTING: Mutex<()> = Mutex::new(());
    let _one = NOTING.lock().unwrap();
    let before = cache.memory_get(&at).or(found);
    let known = before.as_ref().and_then(|e| Some((read(e, zone_id)?, e.stored.elapsed()))).filter(|(n, _)| n.names == names);
    let variant = asked.variant(names);
    let mut note = match known {
        // nothing new to say, and said lately
        Some((note, age)) if age < NOTE_KEPT / 2 && variant.as_ref().is_none_or(|v| note.variants.contains(v)) => return,
        Some((note, _)) => note,
        None => Note { names: names.to_vec(), variants: Vec::new() },
    };
    if let Some(variant) = variant.filter(|v| !note.variants.contains(v)) {
        note.variants.push(variant);
    }
    let over = note.variants.len().saturating_sub(MAX_VARIANTS);
    let gone: Vec<String> = note.variants.drain(..over).collect();
    let entry = Entry {
        status: StatusCode::OK,
        headers: HeaderMap::new(),
        body: serde_json::to_vec(&note).unwrap_or_default().into(),
        stored: Instant::now(),
        ttl: NOTE_KEPT,
        zone_id: zone_id.to_string(),
        url: url.to_string(),
        piece: None,
    };
    cache.put_exact_since(at, entry, moment);
    for variant in gone {
        cache.remove_copies(&cache::every_coding(&with_variant(key, &variant)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut out = HeaderMap::new();
        for (n, v) in pairs {
            out.append(*n, HeaderValue::from_static(v));
        }
        out
    }

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn the_names_a_zone_may_list() {
        assert!(check(&[]).is_ok());
        assert!(check(&names(&["origin", "Accept", "accept-language", "RSC"])).is_ok());
        for bad in ["", "*", "cookie", "Cookie", "authorization", "user-agent", "CF-Connecting-IP", "x-forwarded-for", "fcf-ipcountry", "accept-encoding", "a b", "x:y"] {
            assert!(check(&names(&[bad])).is_err(), "{bad}");
        }
        assert!(check(&names(&["origin", "Origin"])).is_err(), "twice");
        assert!(check(&(0..9).map(|i| format!("x-{i}")).collect::<Vec<_>>()).is_err(), "too many");
    }

    #[test]
    fn what_an_answer_varies_on() {
        assert_eq!(names_of(&h(&[("vary", "Origin, Accept-Encoding"), ("vary", "origin,Accept")]), &[]), ["accept", "origin"]);
        assert_eq!(names_of(&h(&[("vary", "Accept-Encoding")]), &[]), [""; 0]);
        let odd = HeaderMap::from_iter([(header::VARY, HeaderValue::from_str("Cookie, é").unwrap())]);
        assert_eq!(names_of(&odd, &[]), ["cookie", "é"], "what is not ASCII hides nothing");
        assert_eq!(names_of(&h(&[("vary", "Origin, X-Lang")]), &names(&["x-lang"])), ["origin"], "one a rule put in the key");
        let origin = names(&["Origin"]);
        assert!(allows(&origin, "origin") && allows(&origin, "access-control-request-headers") && allows(&origin, "Access-Control-Request-Method"));
        assert!(!allows(&origin, "cookie") && !allows(&origin, "*") && !allows(&[], "origin"));
    }

    #[test]
    fn a_request_has_one_copy_by_its_values_and_no_two_values_share_one() {
        let allowed = names(&["origin", "accept"]);
        let by = names(&["accept", "origin"]);
        let of = |pairs: &[(&'static str, &'static str)]| Asked::of(&allowed, &h(pairs)).variant(&by);
        assert_eq!(of(&[("origin", "https://a.example"), ("cookie", "id=1")]), of(&[("origin", "https://a.example"), ("cookie", "id=2")]), "headers that are not named play no part");
        let all = [
            of(&[]),
            of(&[("origin", "")]),
            of(&[("origin", "https://a.example")]),
            of(&[("origin", "https://b.example")]),
            of(&[("accept", "https://a.example")]),
            of(&[("origin", "a"), ("origin", "b")]),
            of(&[("origin", "a,b")]),
            of(&[("origin", "ab")]),
        ];
        for (i, a) in all.iter().enumerate() {
            assert!(!all[..i].contains(a), "{i}");
        }
        assert_eq!(with_variant("https|h/a.js|ae=br,gzip", "X"), "https|h/a.js\u{1f}vX|ae=br,gzip");
    }

    #[test]
    fn a_request_from_another_sites_page_shares_only_what_is_for_everybody() {
        let allowed = names(&["origin"]);
        let page = Asked::of(&allowed, &h(&[("origin", "https://a.example")]));
        let plain = Asked::of(&allowed, &h(&[]));
        let none: [&str; 0] = [];
        // what S3 says to a request without an Origin, or with one it does not know
        assert_eq!(varies_on(&h(&[]), &[], &[], &plain), none);
        assert_eq!(varies_on(&h(&[]), &[], &[], &page), ["origin"], "it may say more to another");
        assert_eq!(varies_on(&h(&[("access-control-allow-origin", "https://a.example")]), &[], &[], &page), ["origin"]);
        assert_eq!(varies_on(&h(&[("access-control-allow-origin", "*")]), &[], &[], &page), none);
        assert_eq!(varies_on(&h(&[]), &[], &names(&["origin"]), &plain), ["origin"], "known to vary still");
        let may = |copy: &[(&'static str, &'static str)], asked: &Asked| serves(&h(copy), &[], &allowed, &[], asked);
        assert!(may(&[], &plain) && !may(&[], &page));
        assert!(may(&[("access-control-allow-origin", "*")], &page));
        assert!(may(&[("vary", "origin")], &plain) && !may(&[("vary", "origin"), ("access-control-allow-origin", "https://b.example")], &page));
        assert!(!may(&[("vary", "accept")], &plain), "the zone took it off its list since");
        assert_eq!(varies_on(&h(&[("vary", "origin, access-control-request-method")]), &[], &[], &page), ["origin"]);
        // a zone that does not list it goes on as before
        let as_before = Asked::of(&[], &h(&[("origin", "https://a.example")]));
        assert!(serves(&h(&[]), &[], &[], &[], &as_before) && !serves(&h(&[("vary", "origin")]), &[], &[], &[], &as_before));
        // a copy by another header is no word on other sites either
        let two = names(&["accept", "origin"]);
        let page = Asked::of(&two, &h(&[("origin", "https://a.example"), ("accept", "x")]));
        assert!(!serves(&h(&[("vary", "accept")]), &[], &two, &names(&["accept"]), &page));
        assert!(serves(&h(&[("vary", "accept, origin")]), &[], &two, &two, &page));
        assert_eq!(varies_on(&h(&[]), &[], &[], &as_before), none);
        assert_eq!(key_for("https|h/a|ae=", &names(&["origin"]), &plain), "https|h/a|ae=", "without the header: the URL's own copy");
    }

    #[tokio::test]
    async fn a_url_keeps_so_many_copies_and_the_oldest_goes_first() {
        let cache = Cache::new(1 << 20);
        let allowed = names(&["origin"]);
        let base = "https|h/a.js|ae=gzip".to_string();
        assert_eq!(known(&cache, &base, "z", &allowed).await, [""; 0]);
        let by = names(&["origin"]);
        let ask = |i: usize| {
            let mut m = HeaderMap::new();
            m.insert("origin", HeaderValue::from_str(&format!("https://{i}.example")).unwrap());
            Asked::of(&allowed, &m)
        };
        let entry = |body: String| Entry {
            status: StatusCode::OK,
            headers: HeaderMap::new(),
            body: body.into(),
            stored: Instant::now(),
            ttl: Duration::from_secs(60),
            zone_id: "z".into(),
            url: "h/a.js".into(),
            piece: None,
        };
        for i in 0..MAX_VARIANTS + 3 {
            cache.put(key_for(&base, &by, &ask(i)), entry(i.to_string()));
            learned(&cache, &base, &by, &ask(i), "z", "h/a.js", cache.moment()).await;
        }
        assert_eq!(known(&cache, &base, "z", &allowed).await, by);
        assert_eq!(known(&cache, &base, "another", &allowed).await, [""; 0], "never another zone's");
        assert_eq!(known(&cache, &base, "z", &names(&["accept"])).await, [""; 0], "off the zone's list");
        for i in 0..MAX_VARIANTS + 3 {
            let copy = cache.get(&key_for(&base, &by, &ask(i)));
            assert_eq!(copy.map(|e| e.body.clone()), (i >= 3).then(|| i.to_string().into()), "{i}");
        }
        // a purge of the URL takes the copies and the note
        cache.purge_urls("z", &["h/a.js".into()], false);
        assert_eq!(known(&cache, &base, "z", &allowed).await, [""; 0]);
        assert!(cache.get(&key_for(&base, &by, &ask(9))).is_none());
    }
}
