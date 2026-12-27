//! What a browser of a version has: facts.tsv says since when Chrome,
//! Firefox and Safari know each of some two hundred features (from MDN's
//! browser-compat-data; made by scripts/ui/browser-facts.mjs). A check asks
//! for a few of them in a blank frame, and the edge compares the answer with
//! the browser its User-Agent names: a program that borrows a User-Agent,
//! or a page made up without a browser, has the features of something else.

use crate::edge::probe::Rng;
use std::sync::OnceLock;

struct Table {
    /// The newest versions the table knows of.
    newest: [u32; 3],
    rows: Vec<(&'static str, [u32; 3])>,
}

fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        let mut t = Table { newest: [0; 3], rows: Vec::new() };
        for line in include_str!("facts.tsv").lines().filter(|l| !l.starts_with('#')) {
            let f: Vec<&str> = line.split('\t').collect();
            let [name, c, x, s] = f.as_slice() else { continue };
            let versions = [c, x, s].map(|v| v.parse().unwrap_or(0));
            if *name == "=" { t.newest = versions } else { t.rows.push((name, versions)) }
        }
        t
    })
}

/// The number after `mark` in a User-Agent, as facts.tsv writes versions (17.4: 1704).
fn version_after(ua: &str, mark: &str) -> Option<u32> {
    let rest = &ua[ua.find(mark)? + mark.len()..];
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    let major: u32 = parts.next()?.parse().ok()?;
    let minor = if rest[major.to_string().len()..].starts_with(['.', '_']) { parts.next().and_then(|m| m.parse().ok()).unwrap_or(0) } else { 0 };
    Some(major.min(9999) * 100 + minor.min(99))
}

/// The engine a User-Agent names and its version: 0 Chromium, 1 Firefox, 2 Safari (on iOS every browser is one).
pub fn browser(ua: &str) -> Option<(usize, u32)> {
    if ["iPhone", "iPad", "iPod"].iter().any(|d| ua.contains(d)) {
        return version_after(ua, " OS ").map(|v| (2, v));
    }
    if ua.contains("Firefox/") {
        return version_after(ua, "Firefox/").map(|v| (1, v / 100 * 100));
    }
    if ua.contains("Chrome/") {
        return version_after(ua, "Chrome/").map(|v| (0, v / 100 * 100));
    }
    if ua.contains("Safari/") {
        return version_after(ua, "Version/").map(|v| (2, v));
    }
    None
}

/// Is it one of the browsers the table is about, and not one built from
/// them (which may be behind, or leave things out), nor one in an app?
fn plain(ua: &str) -> bool {
    const OTHERS: [&str; 26] = [
        "OPR/", "Opera", "SamsungBrowser", "; wv)", "YaBrowser", "Vivaldi", "UCBrowser", "UBrowser", "MicroMessenger", "MQQBrowser", "QQBrowser", "QQ/", "HuaweiBrowser", "MiuiBrowser",
        "VivoBrowser", "HeyTapBrowser", "Quark", "Baidu", "baidu", "360", "Maxthon", "Whale", "DuckDuckGo", "Focus/", "GSA/", "Electron",
    ];
    !OTHERS.iter().any(|o| ua.contains(o))
}

/// `n` features to ask for.
pub(in crate::edge) fn ask(rng: &mut Rng, n: usize) -> Vec<usize> {
    let mut left: Vec<usize> = (0..table().rows.len()).collect();
    (0..n.min(left.len())).map(|_| left.swap_remove((rng.next() % left.len() as u64) as usize)).collect()
}

/// Their names, for the script: `A.b` on what `A` makes, `A:b` on `A` itself, `a` in the window.
pub fn names(asked: &[usize]) -> impl Iterator<Item = &'static str> + '_ {
    asked.iter().filter_map(|i| table().rows.get(*i)).map(|(n, _)| *n)
}

/// Of the features asked for, how many can be told of this browser and how many are not as it should have them.
/// `answer`: one bit each, the first asked for in the lowest.
pub fn judge(asked: &[usize], answer: Option<u64>, ua: &str) -> (usize, usize) {
    let Some((b, version)) = browser(ua).filter(|_| plain(ua)) else { return (0, 0) };
    let t = table();
    let (mut known, mut wrong) = (0, 0);
    for (bit, i) in asked.iter().enumerate() {
        let Some((_, since)) = t.rows.get(*i) else { continue };
        // not there yet when the table was made: a newer browser may have it by now
        if since[b] == 0 && version > t.newest[b] {
            continue;
        }
        known += 1;
        let has = answer.is_some_and(|a| a >> bit & 1 == 1);
        wrong += usize::from(answer.is_none() || has != (since[b] > 0 && version >= since[b]));
    }
    (known, wrong)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";

    #[test]
    fn versions_are_read_from_user_agents() {
        assert_eq!(browser(CHROME), Some((0, 14000)));
        assert_eq!(browser("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0"), Some((1, 14000)));
        assert_eq!(browser("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Safari/605.1.15"), Some((2, 1704)));
        assert_eq!(browser("Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/140.0 Mobile/15E148 Safari/604.1"), Some((2, 1801)));
        assert_eq!(browser("curl/8.5"), None);
    }

    #[test]
    fn a_browser_has_what_its_version_has() {
        let t = table();
        assert!(t.rows.len() > 150 && t.newest.iter().all(|v| *v > 0));
        let asked = ask(&mut Rng::new(3), 40);
        let of = |b: usize, v: u32| asked.iter().enumerate().filter(|(_, i)| (1..=v).contains(&t.rows[**i].1[b])).fold(0u64, |a, (bit, _)| a | 1 << bit);
        assert_eq!(judge(&asked, Some(of(0, 14000)), CHROME), (40, 0));
        // an older engine under a newer name, and nothing at all
        assert!(judge(&asked, Some(of(0, 11000)), CHROME).1 >= 5);
        assert!(judge(&asked, None, CHROME).1 == 40);
        // one built from Chrome is not judged by Chrome's versions
        assert_eq!(judge(&asked, None, &format!("{CHROME} OPR/120.0")), (0, 0));
        // newer than the table: what was not there yet says nothing
        let newer = CHROME.replace("140", "999");
        let (known, wrong) = judge(&asked, Some(u64::MAX), &newer);
        assert!(known <= 40 && wrong == 0);
    }
}
