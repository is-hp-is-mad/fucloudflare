//! Scrape Shield: three zone settings named and valued as Cloudflare's
//! (`"on"` / `"off"`), and one of fucf's own.
//!
//! - `hotlink_protection`: an image of the zone asked for by a page of
//!   another site gets `403`. An image is a path whose last segment ends in
//!   one of [`IMAGE_EXTENSIONS`] (decided before the cache, so an image the
//!   cache holds is refused all the same and nothing is fetched for a
//!   refused request), or any answer whose `Content-Type` is one of
//!   [`IMAGE_TYPES`] (decided once the answer is there, from the cache or
//!   the origin: this catches `/photo?id=1` and encoded paths). The
//!   `Referer` passes when it is missing or empty (a visitor typing the URL,
//!   a privacy setting, an app), names the zone's own name or a name below
//!   it, the host asked for, or a host of `hotlink_allowlist`; anything else
//!   (another site, a Referer that cannot be read) is refused. Paths with a
//!   `hotlink-ok` directory pass whatever the Referer, as on Cloudflare.
//! - `hotlink_allowlist` (fcf's own): host names other sites' pages may
//!   show the images from, written in lower case; `*.example.net` covers
//!   the names below `example.net` but not `example.net` itself.
//! - `email_obfuscation`: addresses in the zone's HTML pages are written
//!   so that only a browser running [`DECODER_PATH`] puts them back: text
//!   becomes `<span class="__cf_email__" data-cfemail="HEX">[email protected]</span>`
//!   and `href="mailto:..."` of an `<a>` becomes
//!   `href="/cdn-cgi/l/email-protection#HEX"` (the page at
//!   [`PROTECTED_PATH`] tells a visitor without scripts why). Nothing
//!   between `<!--email_off-->` and `<!--/email_off-->` is touched, nor the
//!   content of `script`, `style`, `textarea`, `title` and the other raw
//!   text elements, nor `svg`, `math`, `select`, `datalist` and `template`
//!   (where a span would show as text or never reach the script), nor any
//!   attribute but `href` of `a`: a span cannot go into an attribute, so an
//!   address in `title="..."` stays as it is.
//! - `server_side_exclude`: what a page has between `<!--sse-->` and
//!   `<!--/sse-->` is left out for a visitor the zone's security level
//!   takes for suspicious (a threat score of 80 and up at `low`, 25 and up
//!   at `high`, 50 and up otherwise).
//!
//! Pages are rewritten as they leave the edge, after the cache: the cache
//! keeps the origin's page, so turning a setting off takes effect at once,
//! and a page the cache shares between visitors is still cut for each one
//! by their own score. Pages larger than [`MAX_PAGE`] once decoded, and
//! bodies the edge cannot decode, go out as they came.

use super::{full, Body, EdgeError};
use crate::expr::ReqInfo;
use crate::items::Settings;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Response, StatusCode};

/// The value that turns a setting on (anything else allowed is `"off"`).
pub const ON: &str = "on";
/// What the three settings may be.
pub const VALUES: [&str; 2] = ["off", ON];
/// Images by the end of the path (compared without regard to case).
pub const IMAGE_EXTENSIONS: &[&str] = &["gif", "ico", "jpg", "jpeg", "png", "webp", "avif"];
/// Images by the answer's media type.
pub const IMAGE_TYPES: &[&str] = &[
    "image/gif",
    "image/x-icon",
    "image/vnd.microsoft.icon",
    "image/jpeg",
    "image/jpg",
    "image/pjpeg",
    "image/png",
    "image/webp",
    "image/avif",
];
/// A directory of this name makes every path below it pass.
const HOTLINK_OK: &str = "hotlink-ok";
/// At most this many hosts in `hotlink_allowlist`.
pub const MAX_ALLOWLIST: usize = 32;
/// Pages larger than this (decoded) are not rewritten.
pub const MAX_PAGE: usize = 2 << 20;
/// The script that puts the addresses back.
pub const DECODER_PATH: &str = "/cdn-cgi/scripts/email-decode.js";
/// Where a hidden `mailto:` link leads a browser without scripts.
pub const PROTECTED_PATH: &str = "/cdn-cgi/l/email-protection";
const DECODER: &str = include_str!("email-decode.js");
const DECODER_TAG: &str = "<script src=\"/cdn-cgi/scripts/email-decode.js\" defer></script>";
const HIDDEN: &str = "[email&#160;protected]";

// --------------------------------------------------------- settings ----

/// `hotlink_allowlist`: lower-case host names, each at most once, optionally
/// `*.` and a name of at least two labels.
pub fn validate_allowlist(list: &[String]) -> Result<(), String> {
    if list.len() > MAX_ALLOWLIST {
        return Err(format!("hotlink_allowlist holds at most {MAX_ALLOWLIST} host names"));
    }
    for (i, entry) in list.iter().enumerate() {
        let (wild, name) = match entry.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, entry.as_str()),
        };
        let labels: Vec<&str> = name.split('.').collect();
        let label_ok = |l: &&str| {
            (1..=63).contains(&l.len()) && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        let ip = name.parse::<std::net::IpAddr>().is_ok() || labels.last().is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()));
        if name.is_empty() || name.len() > 253 || !labels.iter().all(label_ok) || ip || (wild && labels.len() < 2) {
            return Err(format!(
                "hotlink_allowlist[{i}]: '{entry}' is not a host name in lower case (example.net), or *. and a name of two labels or more (*.example.net)"
            ));
        }
        if list[..i].contains(entry) {
            return Err(format!("hotlink_allowlist[{i}]: '{entry}' is listed twice"));
        }
    }
    Ok(())
}

fn on(value: &str) -> bool {
    value == ON
}

// ----------------------------------------------------------- hotlinks ----

/// Does the last segment of the path end in an image extension?
fn image_path(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    last.rsplit_once('.').is_some_and(|(_, ext)| IMAGE_EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(ext)))
}

/// Is the answer an image by its media type?
fn image_type(headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()) else { return false };
    let media = value.split(';').next().unwrap_or("").trim();
    IMAGE_TYPES.iter().any(|t| t.eq_ignore_ascii_case(media))
}

/// A `hotlink-ok` directory somewhere in the path (not the file itself).
fn hotlink_ok(path: &str) -> bool {
    let mut segments: Vec<&str> = path.split('/').collect();
    segments.pop();
    segments.contains(&HOTLINK_OK)
}

/// The host a `Referer` names, lower case, without port and final dot;
/// nothing when it does not read as `scheme://host...`.
fn referer_host(referer: &str) -> Option<String> {
    let (scheme, rest) = referer.split_once("://")?;
    let scheme_ok = scheme.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
        && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
    if !scheme_ok {
        return None;
    }
    // a backslash ends the authority as a slash does (browsers read it so)
    let authority = rest.split(['/', '\\', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => {
            let (addr, after) = v6.split_once(']')?;
            if !(after.is_empty() || after.strip_prefix(':').is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()))) {
                return None;
            }
            return addr.parse::<std::net::Ipv6Addr>().ok().map(|a| a.to_string());
        }
        None => match host_port.rsplit_once(':') {
            Some((h, port)) if port.bytes().all(|b| b.is_ascii_digit()) => h,
            Some(_) => return None,
            None => host_port,
        },
    };
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    let label_ok = |l: &str| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    host.split('.').all(label_ok).then_some(host)
}

fn listed(entry: &str, host: &str) -> bool {
    match entry.strip_prefix("*.") {
        Some(base) => host.strip_suffix(base).is_some_and(|below| below.len() > 1 && below.ends_with('.')),
        None => host == entry,
    }
}

/// May a page at `referer` show the images of `zone` (asked for as `host`)?
pub fn referer_allowed(referer: &str, zone: &str, host: &str, allowlist: &[String]) -> bool {
    let referer = referer.trim();
    if referer.is_empty() {
        return true;
    }
    let Some(from) = referer_host(referer) else { return false };
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    let below_zone = from.strip_suffix(zone.as_str()).is_some_and(|below| below.len() > 1 && below.ends_with('.'));
    from == zone || below_zone || from.eq_ignore_ascii_case(host) || allowlist.iter().any(|e| listed(e, &from))
}

fn refused() -> EdgeError {
    EdgeError::new(403, "Access denied", "The images of this site may only be shown on its own pages (hotlink protection).")
}

/// Hotlink protection, before the cache: `Err` (403) for an image path
/// asked for by another site's page; `Ok(true)` when the Referer is another
/// site's but the path is no image by its name, so the answer's type has to
/// be looked at ([`hotlink_answer`]); `Ok(false)` otherwise.
pub fn hotlink(settings: &Settings, zone: &str, info: &ReqInfo) -> Result<bool, EdgeError> {
    if !on(&settings.hotlink_protection) || hotlink_ok(&info.path) || referer_allowed(info.header("referer"), zone, &info.host, &settings.hotlink_allowlist) {
        return Ok(false);
    }
    if image_path(&info.path) {
        return Err(refused());
    }
    Ok(true)
}

/// Hotlink protection once the answer is there: an image by its type,
/// asked for by another site's page (`watch` from [`hotlink`]), is refused.
pub fn hotlink_answer(watch: bool, headers: &HeaderMap) -> Result<(), EdgeError> {
    if watch && image_type(headers) {
        return Err(refused());
    }
    Ok(())
}

// -------------------------------------------------------------- pages ----

/// What is done to the zone's HTML pages for one request.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Pages {
    /// Hide the e-mail addresses.
    pub obfuscate: bool,
    /// Leave out the `<!--sse-->` blocks.
    pub exclude: bool,
}

/// The threat score from which a visitor is suspicious, by security level.
fn suspicious_from(level: &str) -> i64 {
    match super::challenge::Level::of(level) {
        super::challenge::Level::Low => 80,
        super::challenge::Level::High => 25,
        _ => 50,
    }
}

impl Pages {
    /// For a visitor with this threat score, on a zone with these settings.
    pub fn of(settings: &Settings, paused: bool, threat: i64) -> Pages {
        if paused {
            return Pages::default();
        }
        Pages {
            obfuscate: on(&settings.email_obfuscation),
            exclude: on(&settings.server_side_exclude) && threat >= suspicious_from(&settings.security_level),
        }
    }

    /// Is there anything to do for an answer of this status? Partial
    /// answers and answers without a body are left alone.
    pub fn takes(self, status: StatusCode) -> bool {
        (self.obfuscate || self.exclude) && (status == StatusCode::OK || status.is_client_error() || status.is_server_error())
    }

    /// The page rewritten, with keys of the system's randomness; nothing
    /// when there was nothing to change or the page is too large. The edge
    /// itself always goes through [`Pages::rewrite_with`]; this is the
    /// tests' short form.
    #[cfg(test)]
    pub fn rewrite(self, page: &[u8]) -> Option<Vec<u8>> {
        self.rewrite_with(page, &[])
    }

    /// The page rewritten, with keys of the system's randomness and the
    /// script tags `extra` put where the decoder would go (see
    /// [`rewrite_with`]) whether or not anything else changed: the Web
    /// Analytics beacon (crate::edge::webanalytics) is placed by the same
    /// reading of the page. Nothing when there was nothing to change and no
    /// tag to put in, or the page is too large.
    pub fn rewrite_with(self, page: &[u8], extra: &[&str]) -> Option<Vec<u8>> {
        use ring::rand::SecureRandom;
        let mut pool = [0u8; 64];
        // without randomness the keys are still keys (this is no secret, only a chore for collectors)
        let _ = ring::rand::SystemRandom::new().fill(&mut pool);
        let mut n = 0usize;
        let mut key = move || {
            let k = pool[n % pool.len()] ^ (n / pool.len()) as u8;
            n += 1;
            if k == 0 { 0x5a } else { k }
        };
        rewrite_with(page, self, extra, &mut key)
    }
}

/// Elements whose content is not markup: it runs to their end tag.
const RAW_TEXT: &[&str] = &["script", "style", "textarea", "title", "xmp", "iframe", "noembed", "noframes", "noscript", "plaintext"];
/// Elements whose markup is left as it is (a span would show as text, or
/// never reach the decoder).
const OPAQUE: &[&str] = &["svg", "math", "select", "datalist", "template"];

fn is_space(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// A tag as the HTML tokenizer reads it.
struct Tag {
    /// Just after its `>`.
    end: usize,
    /// Lower case.
    name: String,
    closing: bool,
    self_closing: bool,
    /// Name and value of each attribute: positions in the page; a value
    /// without its quotes, with its quote (0 when unquoted).
    attrs: Vec<((usize, usize), Option<(usize, usize, u8)>)>,
}

/// Read the tag that starts at `at` (a `<` followed by a letter, or `</`
/// and a letter); nothing when the page ends before its `>`.
fn scan_tag(page: &[u8], at: usize) -> Option<Tag> {
    let closing = page.get(at + 1) == Some(&b'/');
    let mut i = at + if closing { 2 } else { 1 };
    let start = i;
    while i < page.len() && !is_space(page[i]) && page[i] != b'/' && page[i] != b'>' {
        i += 1;
    }
    let name = String::from_utf8_lossy(&page[start..i]).to_ascii_lowercase();
    let mut tag = Tag { end: 0, name, closing, self_closing: false, attrs: Vec::new() };
    loop {
        while i < page.len() && is_space(page[i]) {
            i += 1;
        }
        match page.get(i)? {
            b'>' => {
                tag.end = i + 1;
                return Some(tag);
            }
            b'/' => {
                if page.get(i + 1) == Some(&b'>') {
                    tag.self_closing = true;
                    tag.end = i + 2;
                    return Some(tag);
                }
                i += 1;
                continue;
            }
            _ => {}
        }
        // an attribute's name: its first character may be anything (even `=`)
        let name_start = i;
        i += 1;
        while i < page.len() && !is_space(page[i]) && !matches!(page[i], b'/' | b'>' | b'=') {
            i += 1;
        }
        let name = (name_start, i);
        let mut j = i;
        while j < page.len() && is_space(page[j]) {
            j += 1;
        }
        if page.get(j) != Some(&b'=') {
            tag.attrs.push((name, None));
            continue;
        }
        j += 1;
        while j < page.len() && is_space(page[j]) {
            j += 1;
        }
        let value = match *page.get(j)? {
            quote @ (b'"' | b'\'') => {
                let close = page[j + 1..].iter().position(|&b| b == quote)? + j + 1;
                i = close + 1;
                (j + 1, close, quote)
            }
            b'>' => {
                i = j;
                (j, j, 0)
            }
            _ => {
                let mut k = j;
                while k < page.len() && !is_space(page[k]) && page[k] != b'>' {
                    k += 1;
                }
                i = k;
                (j, k, 0)
            }
        };
        tag.attrs.push((name, Some(value)));
    }
}

/// Is `</name` followed by what ends a tag name at `at`?
fn end_tag_at(page: &[u8], at: usize, name: &str) -> bool {
    let n = name.len();
    page.len() >= at + 2 + n
        && page[at] == b'<'
        && page[at + 1] == b'/'
        && page[at + 2..at + 2 + n].eq_ignore_ascii_case(name.as_bytes())
        && page.get(at + 2 + n).is_none_or(|&b| is_space(b) || b == b'/' || b == b'>')
}

fn start_tag_at(page: &[u8], at: usize, name: &str) -> bool {
    let n = name.len();
    page.len() >= at + 1 + n
        && page[at] == b'<'
        && page[at + 1..at + 1 + n].eq_ignore_ascii_case(name.as_bytes())
        && page.get(at + 1 + n).is_none_or(|&b| is_space(b) || b == b'/' || b == b'>')
}

/// Where the content of a raw text element that starts at `from` ends (the
/// `<` of its end tag), or nothing when it runs to the end of the page.
/// Scripts follow the tokenizer's escaped states, so that
/// `<!--<script></script>-->` inside a script does not end it.
fn raw_end(page: &[u8], from: usize, name: &str) -> Option<usize> {
    if name == "plaintext" {
        return None;
    }
    if name != "script" {
        return (from..page.len()).find(|&i| end_tag_at(page, i, name));
    }
    enum State {
        Data,
        Escaped,
        DoubleEscaped,
    }
    let mut state = State::Data;
    let mut i = from;
    while i < page.len() {
        match state {
            State::Data if page[i..].starts_with(b"<!--") => {
                state = State::Escaped;
                i += 4;
                continue;
            }
            State::Data | State::Escaped if end_tag_at(page, i, "script") => return Some(i),
            State::Escaped | State::DoubleEscaped if page[i..].starts_with(b"-->") => {
                state = State::Data;
                i += 3;
                continue;
            }
            State::Escaped if start_tag_at(page, i, "script") => {
                state = State::DoubleEscaped;
            }
            State::DoubleEscaped if end_tag_at(page, i, "script") => {
                state = State::Escaped;
                i += 8;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// Where the head of the page ends: at its `</head>`, or where the body
/// begins without one. Nothing when there is no head to be found in the
/// first [`HEAD_WITHIN`] bytes.
pub(super) fn head_end(page: &[u8]) -> Option<usize> {
    let page = &page[..page.len().min(HEAD_WITHIN)];
    let (mut i, mut open) = (0, false);
    while i < page.len() {
        if page[i] != b'<' {
            i += 1;
            continue;
        }
        if page[i..].starts_with(b"<!--") {
            i += 4 + page[i + 4..].windows(3).position(|w| w == b"-->")? + 3;
            continue;
        }
        let closing = page.get(i + 1) == Some(&b'/');
        if !page.get(i + 1 + usize::from(closing)).is_some_and(u8::is_ascii_alphabetic) {
            i += 1;
            continue;
        }
        let tag = scan_tag(page, i)?;
        match (tag.name.as_str(), closing) {
            ("head", false) => open = true,
            ("head", true) => return Some(i),
            ("body", false) => return open.then_some(i),
            (name, false) if RAW_TEXT.contains(&name) => {
                i = raw_end(page, tag.end, name)?;
                continue;
            }
            _ => {}
        }
        i = tag.end;
    }
    None
}

/// How far into a page its head is looked for.
const HEAD_WITHIN: usize = 512 * 1024;

/// Local part characters of an address as text holds it.
fn local_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'%' | b'+' | b'-')
}

/// The domain of an address that starts at the front of `text`: its
/// length, or nothing when it is no domain (two labels or more, a
/// top-level label of letters).
fn domain_len(text: &[u8]) -> Option<usize> {
    let run = text.iter().take_while(|&&b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-').count();
    let mut end = run;
    // No domain is longer than 253 bytes: drop whole labels from the right
    // until what is left could be one, each label looked at once (a long
    // run of `1.1.1...` was split again for every label it lost, quadratic
    // in a page an attacker can make 2 MB long).
    loop {
        while end > 0 && matches!(text[end - 1], b'.' | b'-') {
            end -= 1;
        }
        if end <= 253 {
            break;
        }
        end = text[..end].iter().rposition(|&b| b == b'.')?;
    }
    loop {
        while end > 0 && matches!(text[end - 1], b'.' | b'-') {
            end -= 1;
        }
        let domain = &text[..end];
        if domain.is_empty() || !domain.contains(&b'.') {
            return None;
        }
        let labels: Vec<&[u8]> = domain.split(|&b| b == b'.').collect();
        let tld = labels[labels.len() - 1];
        let labels_ok = labels.iter().all(|l| (1..=63).contains(&l.len()) && l[0] != b'-' && l[l.len() - 1] != b'-');
        if labels_ok && tld.len() >= 2 && tld.iter().all(u8::is_ascii_alphabetic) && domain.len() <= 253 {
            return Some(end);
        }
        // `a@example.com.2` is `a@example.com` and a `.2` after it
        end = domain.iter().rposition(|&b| b == b'.')?;
    }
}

/// The addresses in a run of text, as `(start, end)`.
fn addresses(text: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut from = 0;
    while let Some(at) = text[from..].iter().position(|&b| b == b'@').map(|p| p + from) {
        let mut start = at;
        while start > from && local_char(text[start - 1]) {
            start -= 1;
        }
        while start < at && text[start] == b'.' {
            start += 1;
        }
        let local = &text[start..at];
        let local_ok = !local.is_empty() && local.len() <= 64 && local[local.len() - 1] != b'.';
        match domain_len(&text[at + 1..]).filter(|_| local_ok) {
            Some(len) => {
                found.push((start, at + 1 + len));
                from = at + 1 + len;
            }
            None => from = at + 1,
        }
    }
    found
}

/// An address as the decoder reads it: the key byte, then each byte XOR the key, in hex.
fn encode(address: &[u8], key: u8) -> String {
    let mut out = format!("{key:02x}");
    for b in address {
        out.push_str(&format!("{:02x}", b ^ key));
    }
    out
}

/// An attribute value with its character references resolved, when it is
/// plain ASCII and uses only the few references read here (others leave
/// the link as it is: better an address shown than a link broken).
fn attribute_text(raw: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut i = 0;
    while i < raw.len() {
        let b = raw[i];
        if !b.is_ascii() || b.is_ascii_control() {
            return None;
        }
        if b != b'&' || !raw.get(i + 1).is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'#') {
            out.push(b as char);
            i += 1;
            continue;
        }
        let semi = raw[i..].iter().take(12).position(|&c| c == b';')? + i;
        let name = std::str::from_utf8(&raw[i + 1..semi]).ok()?;
        let c = match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            "commat" => '@',
            "period" => '.',
            _ => {
                let code = match name.strip_prefix("#x").or_else(|| name.strip_prefix("#X")) {
                    Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                    None => name.strip_prefix('#')?.parse::<u32>().ok()?,
                };
                char::from_u32(code).filter(|c| c.is_ascii() && !c.is_ascii_control())?
            }
        };
        out.push(c);
        i = semi + 1;
    }
    Some(out)
}

/// The hidden form of an `<a>`'s `href`, if it is a `mailto:` with an address.
fn hidden_href(raw: &[u8], key: u8) -> Option<String> {
    let text = attribute_text(raw)?;
    let text = text.trim_matches(' ');
    let to = text.get(..7).filter(|p| p.eq_ignore_ascii_case("mailto:")).map(|_| &text[7..])?;
    if !to.contains('@') || to.bytes().any(|b| b == b' ') {
        return None;
    }
    Some(format!("{PROTECTED_PATH}#{}", encode(to.as_bytes(), key)))
}

/// [`rewrite_with`] without tags of its own, for the tests.
#[cfg(test)]
pub fn rewrite(page: &[u8], pages: Pages, key: &mut dyn FnMut() -> u8) -> Option<Vec<u8>> {
    rewrite_with(page, pages, &[], key)
}

/// The page as [`Pages`] says, `key` giving the key of each address, with
/// the tags `extra` put in after the decoder (if any), at the place the
/// decoder takes: before the last `</body>` of the markup (not
/// one in a comment, a script or an opaque element), else before a token
/// that runs to the end of the page or an opaque element never closed, else
/// at the end. Nothing when the page is over [`MAX_PAGE`], or when there was
/// nothing to change and no tag to put in.
pub fn rewrite_with(page: &[u8], pages: Pages, extra: &[&str], key: &mut dyn FnMut() -> u8) -> Option<Vec<u8>> {
    if page.len() > MAX_PAGE || !(pages.obfuscate || pages.exclude || !extra.is_empty()) {
        return None;
    }
    let mut w = Writer { out: Vec::with_capacity(page.len() + 1024), dropping: false, hidden: false, cut: false };
    let mut email_off = false;
    let mut opaque: Vec<String> = Vec::new();
    // how many of each name in `opaque` are open
    let mut open = [0usize; OPAQUE.len()];
    let mut body_end = None;
    // where the output was when a token that runs to the end of the page
    // began, or when the outermost opaque element opened: the decoder has
    // to go before that, or it would end up inside it
    let mut tail = None;
    let mut opaque_from = 0;
    let mut i = 0;
    let mut text = 0;
    // text runs from `text` to `i`; markup is copied as it is
    while i < page.len() {
        if page[i] != b'<' {
            i += 1;
            continue;
        }
        let next = page.get(i + 1).copied().unwrap_or(0);
        let after_slash = page.get(i + 2).copied().unwrap_or(0);
        let markup = next.is_ascii_alphabetic() || next == b'!' || next == b'?' || next == b'/';
        if !markup {
            i += 1;
            continue;
        }
        w.text(&page[text..i], pages.obfuscate && !email_off && opaque.is_empty(), key);
        let token_out = w.out.len();
        if page[i..].starts_with(b"<!--") {
            // a comment; `<!-->` and `<!--->` end at once
            let body = i + 4;
            let (content, end) = if page[body..].starts_with(b">") {
                ((body, body), body + 1)
            } else if page[body..].starts_with(b"->") {
                ((body, body), body + 2)
            } else {
                match page[body..].windows(3).position(|w| w == b"-->") {
                    Some(p) => ((body, body + p), body + p + 3),
                    None => {
                        tail = tail.or(Some(token_out));
                        ((body, page.len()), page.len())
                    }
                }
            };
            let marker = String::from_utf8_lossy(&page[content.0..content.1]).trim().to_ascii_lowercase();
            match marker.as_str() {
                "email_off" => email_off = true,
                "/email_off" => email_off = false,
                "/sse" if pages.exclude => w.dropping = false,
                _ => {}
            }
            w.markup(&page[i..end]);
            if marker == "sse" && pages.exclude {
                (w.dropping, w.cut) = (true, true);
            }
            (i, text) = (end, end);
            continue;
        }
        if next == b'!' || next == b'?' || (next == b'/' && !after_slash.is_ascii_alphabetic()) {
            // CDATA (foreign content), a doctype or a bogus comment, to its end
            let end = if page[i..].starts_with(b"<![CDATA[") {
                page[i..].windows(3).position(|w| w == b"]]>").map(|p| i + p + 3)
            } else {
                page[i..].iter().position(|&b| b == b'>').map(|p| i + p + 1)
            };
            let end = end.unwrap_or_else(|| {
                tail = tail.or(Some(token_out));
                page.len()
            });
            w.markup(&page[i..end]);
            (i, text) = (end, end);
            continue;
        }
        let Some(tag) = scan_tag(page, i) else {
            // the page ends inside a tag: the rest as it is
            tail = tail.or(Some(token_out));
            w.markup(&page[i..]);
            text = page.len();
            break;
        };
        if tag.closing {
            if tag.name == "body" && !w.dropping && opaque.is_empty() {
                body_end = Some(w.out.len());
            }
            // only a name that is open can close anything (and is looked for):
            // a page of `<svg>` and `</p>` no longer costs a scan per tag
            if OPAQUE.iter().position(|n| *n == tag.name).is_some_and(|k| open[k] > 0) {
                if let Some(at) = opaque.iter().rposition(|n| *n == tag.name) {
                    for gone in opaque.drain(at..) {
                        if let Some(g) = OPAQUE.iter().position(|n| *n == gone) {
                            open[g] -= 1;
                        }
                    }
                }
            }
            w.markup(&page[i..tag.end]);
            (i, text) = (tag.end, tag.end);
            continue;
        }
        let links = pages.obfuscate && !email_off && opaque.is_empty() && tag.name == "a";
        w.tag(page, i, &tag, links, key);
        (i, text) = (tag.end, tag.end);
        if OPAQUE.contains(&tag.name.as_str()) && !tag.self_closing {
            if opaque.is_empty() {
                opaque_from = token_out;
            }
            if let Some(k) = OPAQUE.iter().position(|n| *n == tag.name) {
                open[k] += 1;
            }
            opaque.push(tag.name.clone());
        }
        if RAW_TEXT.contains(&tag.name.as_str()) {
            let end = raw_end(page, tag.end, &tag.name).unwrap_or_else(|| {
                tail = tail.or(Some(token_out));
                page.len()
            });
            w.markup(&page[tag.end..end]);
            (i, text) = (end, end);
        }
    }
    w.text(&page[text..], pages.obfuscate && !email_off && opaque.is_empty(), key);
    if w.hidden || !extra.is_empty() {
        let open = (!opaque.is_empty()).then_some(opaque_from);
        let at = [body_end, tail, open].into_iter().flatten().min().unwrap_or(w.out.len());
        let tags: Vec<u8> = w.hidden.then_some(DECODER_TAG).into_iter().chain(extra.iter().copied()).flat_map(str::bytes).collect();
        w.out.splice(at..at, tags);
    }
    (w.hidden || w.cut || !extra.is_empty()).then_some(w.out)
}

struct Writer {
    out: Vec<u8>,
    /// Inside an `<!--sse-->` block of a suspicious visitor's page.
    dropping: bool,
    /// An address was hidden (the page needs the decoder).
    hidden: bool,
    /// A block was left out.
    cut: bool,
}

impl Writer {
    fn markup(&mut self, bytes: &[u8]) {
        if !self.dropping {
            self.out.extend_from_slice(bytes);
        }
    }

    fn text(&mut self, text: &[u8], hide: bool, key: &mut dyn FnMut() -> u8) {
        if self.dropping {
            return;
        }
        let found = if hide { addresses(text) } else { Vec::new() };
        let mut from = 0;
        for (start, end) in found {
            self.out.extend_from_slice(&text[from..start]);
            let hex = encode(&text[start..end], key());
            self.out.extend_from_slice(format!("<span class=\"__cf_email__\" data-cfemail=\"{hex}\">{HIDDEN}</span>").as_bytes());
            from = end;
            self.hidden = true;
        }
        self.out.extend_from_slice(&text[from..]);
    }

    /// A start tag; with `links`, its `href="mailto:..."` hidden.
    fn tag(&mut self, page: &[u8], at: usize, tag: &Tag, links: bool, key: &mut dyn FnMut() -> u8) {
        if self.dropping {
            return;
        }
        let mut from = at;
        if links {
            for &((name_start, name_end), value) in &tag.attrs {
                let Some((start, end, _)) = value else { continue };
                if !page[name_start..name_end].eq_ignore_ascii_case(b"href") {
                    continue;
                }
                if let Some(hidden) = hidden_href(&page[start..end], key()) {
                    self.out.extend_from_slice(&page[from..start]);
                    self.out.extend_from_slice(hidden.as_bytes());
                    from = end;
                    self.hidden = true;
                }
            }
        }
        self.out.extend_from_slice(&page[from..tag.end]);
    }
}

// ------------------------------------------------------- /cdn-cgi/ ----

/// A path of ours as `/cdn-cgi/` endpoints are named (what follows it).
fn endpoint_of(path: &str) -> &str {
    path.strip_prefix("/cdn-cgi/").unwrap_or(path)
}

/// Is `endpoint` (the path after `/cdn-cgi/`) one of these?
pub fn handles(endpoint: &str) -> bool {
    endpoint == endpoint_of(DECODER_PATH) || endpoint == endpoint_of(PROTECTED_PATH)
}

/// The decoder, or the page a hidden link leads to without scripts.
pub fn serve(endpoint: &str) -> Response<Body> {
    let (body, kind) = if endpoint == endpoint_of(DECODER_PATH) {
        (DECODER.to_string(), "application/javascript; charset=utf-8")
    } else {
        let page = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width\">\
            <title>Email protection</title></head><body style=\"font:16px/1.5 system-ui,sans-serif;max-width:36em;margin:3em auto;padding:0 1em\">\
            <h1>Email protection</h1><p>The address behind this link is hidden from programs that collect addresses. \
            Turn on JavaScript and load the page you came from again to see it.</p></body></html>";
        (page.to_string(), "text/html; charset=utf-8")
    };
    let mut resp = Response::new(full(body));
    let headers = resp.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex"));
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(list: &[&str]) -> Vec<String> {
        list.iter().map(|e| e.to_string()).collect()
    }

    fn info(path: &str, referer: Option<&str>) -> ReqInfo {
        let mut headers = vec![("user-agent".to_string(), "test".to_string())];
        if let Some(r) = referer {
            headers.push(("referer".to_string(), r.to_string()));
        }
        ReqInfo { host: "www.example.com".into(), path: path.into(), headers, ..Default::default() }
    }

    fn protected() -> Settings {
        Settings { hotlink_protection: ON.into(), hotlink_allowlist: s(&["partner.example.net", "*.cdn.example.org"]), ..Default::default() }
    }

    /// Rewrites with a fixed key, so the hex is known.
    fn obfuscated(page: &str) -> Option<String> {
        rewrite(page.as_bytes(), Pages { obfuscate: true, exclude: false }, &mut || 0x21).map(|p| String::from_utf8(p).unwrap())
    }

    fn decode(hex: &str) -> String {
        let bytes: Vec<u8> = (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect();
        bytes[1..].iter().map(|b| (b ^ bytes[0]) as char).collect()
    }

    /// The addresses a rewritten page holds, decoded as the script does.
    fn hidden_in(page: &str) -> Vec<String> {
        let mut out = Vec::new();
        for marker in ["data-cfemail=\"", "email-protection#"] {
            let mut rest = page;
            while let Some(p) = rest.find(marker) {
                rest = &rest[p + marker.len()..];
                let hex: String = rest.chars().take_while(|c| c.is_ascii_hexdigit()).collect();
                out.push(decode(&hex));
            }
        }
        out
    }

    #[test]
    fn a_referer_of_the_zone_or_below_it_or_the_host_itself_passes() {
        let allow = s(&[]);
        for referer in [
            "https://example.com/",
            "https://www.example.com/page",
            "http://a.b.example.com:8080/x?y#z",
            "https://EXAMPLE.COM./",
            "https://user:pw@shop.example.com/",
        ] {
            assert!(referer_allowed(referer, "example.com", "www.example.com", &allow), "{referer}");
        }
        // a host that is not under the zone name (a custom hostname) passes for its own pages
        assert!(referer_allowed("https://shop.example.net/", "example.com", "shop.example.net", &allow));
    }

    #[test]
    fn an_empty_or_missing_referer_passes() {
        assert!(referer_allowed("", "example.com", "example.com", &[]));
        assert!(referer_allowed("   ", "example.com", "example.com", &[]));
        let settings = protected();
        assert_eq!(hotlink(&settings, "example.com", &info("/a.png", None)).ok(), Some(false));
        assert_eq!(hotlink(&settings, "example.com", &info("/a.png", Some(""))).ok(), Some(false));
    }

    #[test]
    fn another_site_is_refused_even_when_its_name_ends_like_the_zone() {
        for referer in [
            "https://example.net/",
            "https://notexample.com/",
            "https://example.com.example.net/",
            "https://evil.test/?ref=https://example.com/",
            "https://example.com@evil.test/",
            "https://evil.test\\@example.com/",
            "https://evil.test#@example.com",
            "https://[2001:db8::1]/",
            "https://192.0.2.1/",
        ] {
            assert!(!referer_allowed(referer, "example.com", "www.example.com", &[]), "{referer}");
        }
    }

    #[test]
    fn a_referer_that_cannot_be_read_is_refused() {
        for referer in [
            "example.com",
            "//example.com/",
            "://example.com/",
            "1http://example.com/",
            "https://",
            "https:///path",
            "https://exa mple.com/",
            "https://example..com/",
            "https://.example.com/",
            "https://example.com:80x/",
            "https://[2001:db8::1/",
            "https://[not-v6]/",
            "https://exa\u{e9}mple.com/",
        ] {
            assert!(!referer_allowed(referer, "example.com", "www.example.com", &[]), "{referer:?}");
        }
    }

    #[test]
    fn the_allowlist_takes_exact_names_and_wildcards_for_the_names_below() {
        let allow = s(&["partner.example.net", "*.cdn.example.org"]);
        let ok = |r: &str| referer_allowed(r, "example.com", "example.com", &allow);
        assert!(ok("https://partner.example.net/blog"));
        assert!(ok("https://PARTNER.example.net:443/"));
        assert!(!ok("https://www.partner.example.net/"), "an exact name covers no other");
        assert!(ok("https://a.cdn.example.org/"));
        assert!(ok("https://x.y.cdn.example.org/"));
        assert!(!ok("https://cdn.example.org/"), "a wildcard does not cover the name itself");
        assert!(!ok("https://evilcdn.example.org/"));
        // an IPv6 referer only passes when it is the host asked for
        assert!(referer_allowed("http://[2001:db8::1]:8080/", "example.com", "2001:db8::1", &[]));
    }

    #[test]
    fn the_allowlist_is_validated() {
        assert!(validate_allowlist(&s(&[])).is_ok());
        assert!(validate_allowlist(&s(&["example.net", "*.example.org", "a-b.example.net", "localhost"])).is_ok());
        for bad in ["", "Example.net", "example.net/", "example.net:443", "https://example.net", "*.net", "*", "*.*.example.net",
            "a.*.example.net", "192.0.2.1", "2001:db8::1", "-a.example.net", "a-.example.net", "exa_mple.net", "example..net", "example.123"]
        {
            assert!(validate_allowlist(&s(&[bad])).is_err(), "{bad:?}");
        }
        assert!(validate_allowlist(&s(&["example.net", "example.net"])).unwrap_err().contains("twice"));
        let many: Vec<String> = (0..=MAX_ALLOWLIST).map(|i| format!("h{i}.example.net")).collect();
        assert!(validate_allowlist(&many).is_err());
        assert!(validate_allowlist(&many[..MAX_ALLOWLIST]).is_ok());
        assert!(validate_allowlist(&[format!("{}.example.net", "a".repeat(64))]).is_err());
    }

    #[test]
    fn images_are_refused_by_their_name_before_the_cache_and_others_are_watched() {
        let settings = protected();
        let foreign = Some("https://other.example.net/gallery");
        for path in ["/a.png", "/img/b.JPG", "/c.jpeg", "/d.gif", "/e.webp", "/f.avif", "/favicon.ico", "/.png"] {
            assert!(hotlink(&settings, "example.com", &info(path, foreign)).is_err(), "{path}");
        }
        for path in ["/photo", "/a.png/", "/a.png.html", "/png", "/a.svg", "/"] {
            assert_eq!(hotlink(&settings, "example.com", &info(path, foreign)).ok(), Some(true), "{path}");
        }
        let refused = hotlink(&settings, "example.com", &info("/a.png", foreign)).unwrap_err();
        assert_eq!(refused.status, 403);
        // what the zone's own pages and its partners ask for passes
        for referer in ["https://example.com/", "https://partner.example.net/", "https://img.cdn.example.org/"] {
            assert_eq!(hotlink(&settings, "example.com", &info("/a.png", Some(referer))).ok(), Some(false), "{referer}");
        }
        // off: nothing is looked at
        let off = Settings { hotlink_protection: "off".into(), ..protected() };
        assert_eq!(hotlink(&off, "example.com", &info("/a.png", foreign)).ok(), Some(false));
    }

    #[test]
    fn a_hotlink_ok_directory_lets_every_path_below_it_pass() {
        let settings = protected();
        let foreign = Some("https://other.example.net/");
        for path in ["/hotlink-ok/a.png", "/img/hotlink-ok/b/c.jpg"] {
            assert_eq!(hotlink(&settings, "example.com", &info(path, foreign)).ok(), Some(false), "{path}");
        }
        for path in ["/hotlink-ok.png", "/img/hotlink-okay/a.png", "/HOTLINK-OK/a.png"] {
            assert!(hotlink(&settings, "example.com", &info(path, foreign)).is_err(), "{path}");
        }
        // the directory's name as the last segment is a file of that name
        assert_eq!(hotlink(&settings, "example.com", &info("/a/hotlink-ok", foreign)).ok(), Some(true));
    }

    #[test]
    fn a_watched_answer_is_refused_when_its_type_is_an_image() {
        let mut headers = HeaderMap::new();
        assert!(hotlink_answer(true, &headers).is_ok(), "no type is no image");
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("Image/PNG; charset=binary"));
        assert!(hotlink_answer(true, &headers).is_err());
        assert!(hotlink_answer(false, &headers).is_ok(), "not watched: the referer was fine");
        for (kind, refused) in [("image/jpeg", true), ("image/x-icon", true), ("image/svg+xml", false), ("text/html", false), ("video/mp4", false), ("image", false)] {
            headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
            assert_eq!(hotlink_answer(true, &headers).is_err(), refused, "{kind}");
        }
    }

    #[test]
    fn text_addresses_become_spans_that_decode_back() {
        let page = "<p>Write to info@example.com or to sales.team+cdn@mail.example.net.</p>";
        let out = obfuscated(page).unwrap();
        assert!(!out.contains("info@example.com") && !out.contains("@mail.example.net"), "{out}");
        assert_eq!(hidden_in(&out), ["info@example.com", "sales.team+cdn@mail.example.net"]);
        assert!(out.starts_with("<p>Write to <span class=\"__cf_email__\" data-cfemail=\"21"), "{out}");
        assert!(out.contains("</span>.</p>"), "the full stop after an address stays outside it: {out}");
        assert!(out.ends_with(DECODER_TAG), "no </body>: the decoder goes at the end: {out}");
        // the decoder goes before the last </body> of the markup
        let out = obfuscated("<html><body><p>a@example.com</p></body></html>").unwrap();
        assert!(out.ends_with(&format!("{DECODER_TAG}</body></html>")), "{out}");
    }

    #[test]
    fn what_is_no_address_is_left_alone_and_nothing_changed_gives_nothing() {
        for page in ["<p>no address here</p>", "<p>user@localhost and a@b.c and x@1.2.3.4</p>", "<p>@example.com and a.@example.com</p>", "<p>a&#64;example.com</p>", ""] {
            assert_eq!(obfuscated(page), None, "{page}");
        }
        // a numeric last label is cut off, the rest is an address
        let out = obfuscated("<p>a@example.com.2</p>").unwrap();
        assert_eq!(hidden_in(&out), ["a@example.com"]);
        assert!(out.contains("</span>.2</p>"), "{out}");
    }

    #[test]
    fn mailto_links_are_hidden_and_other_attributes_are_not_touched() {
        let page = r#"<a class="x" HREF="mailto:info@example.com?subject=Hi&amp;body=1" title="info@example.com">info@example.com</a>"#;
        let out = obfuscated(page).unwrap();
        assert!(out.starts_with(r#"<a class="x" HREF="/cdn-cgi/l/email-protection#21"#), "{out}");
        assert!(out.contains(r#"" title="info@example.com"><span class="__cf_email__""#), "attributes keep their place: {out}");
        assert_eq!(hidden_in(&out), ["info@example.com", "info@example.com?subject=Hi&body=1"]);
        // single quotes and no quotes keep their form
        let out = obfuscated("<a href='mailto:a@example.com'>x</a><a href=mailto:b@example.com>y</a>").unwrap();
        assert!(out.contains("<a href='/cdn-cgi/l/email-protection#") && out.contains("<a href=/cdn-cgi/l/email-protection#"), "{out}");
        assert_eq!(hidden_in(&out), ["a@example.com", "b@example.com"]);
        // not on other elements, not other schemes, not unknown references
        for page in [
            r#"<link href="mailto:a@example.com">"#,
            r#"<a href="https://example.com/a@example.com">x</a>"#,
            r#"<img alt="a@example.com" src="/a.png">"#,
            r#"<a href="mailto:a&nosuch;@example.com">x</a>"#,
            r#"<meta content="a@example.com">"#,
            r#"<input value='a@example.com'>"#,
        ] {
            assert_eq!(obfuscated(page), None, "{page}");
        }
    }

    #[test]
    fn tags_are_never_broken_by_quotes_or_angle_brackets_in_attributes() {
        let page = r#"<div data-x="a > b@example.com" data-y='<p>c@example.com</p>' z=d@example.com>e@example.com</div><br/><img src=x.png/>"#;
        let out = obfuscated(page).unwrap();
        assert_eq!(hidden_in(&out), ["e@example.com"], "{out}");
        assert!(out.starts_with(r#"<div data-x="a > b@example.com" data-y='<p>c@example.com</p>' z=d@example.com><span"#), "{out}");
        assert!(out.contains("</span></div><br/><img src=x.png/>"), "{out}");
        // text around and between tags, and markup that is no tag
        let out = obfuscated("a@example.com<b>b@example.com</b> 1 < 2 c@example.com <3 </ d@example.com").unwrap();
        assert_eq!(hidden_in(&out).len(), 3, "{out}");
        assert!(out.contains(" 1 < 2 ") && out.ends_with(&format!(" <3 {DECODER_TAG}</ d@example.com")), "`</ ` opens a bogus comment, as browsers read it: {out}");
        // a page that ends inside a tag or an attribute keeps the rest as it is, the decoder before it
        let out = obfuscated(r#"<p>a@example.com</p><a href="mailto:b@example.com"#).unwrap();
        assert!(out.ends_with(&format!(r#"</span></p>{DECODER_TAG}<a href="mailto:b@example.com"#)) && hidden_in(&out) == ["a@example.com"], "{out}");
        // the same for a comment or a script that never ends, and an svg that is never closed
        for rest in ["<!-- x", "<script>var a", "<svg><p>x</p>", "<!doctype"] {
            let out = obfuscated(&format!("<p>a@example.com</p>{rest}")).unwrap();
            assert!(out.ends_with(&format!("</p>{DECODER_TAG}{rest}")), "{out}");
        }
        assert_eq!(obfuscated("<p title='x@example.com"), None);
    }

    #[test]
    fn email_off_blocks_comments_and_doctypes_are_left_as_they_are() {
        let page = "<!doctype html><p>a@example.com</p><!--email_off--><p>b@example.com</p><a href=\"mailto:c@example.com\">c</a><!--/email_off--><p>d@example.com</p><!-- e@example.com -->";
        let out = obfuscated(page).unwrap();
        assert_eq!(hidden_in(&out), ["a@example.com", "d@example.com"], "{out}");
        assert!(out.contains("<!--email_off--><p>b@example.com</p><a href=\"mailto:c@example.com\">c</a><!--/email_off-->"), "{out}");
        assert!(out.contains("<!-- e@example.com -->"), "comments are markup: {out}");
        // an email_off that is never closed lasts to the end
        assert_eq!(obfuscated("<!-- email_off --><p>a@example.com</p>"), None);
        // `<!-->` is a whole comment, and a comment with no end runs to the end of the page
        assert_eq!(hidden_in(&obfuscated("<!-->a@example.com").unwrap()), ["a@example.com"]);
        assert_eq!(obfuscated("<!-- a@example.com"), None);
        assert_eq!(obfuscated("<![CDATA[ a@example.com ]]><? b@example.com ?>"), None);
    }

    #[test]
    fn scripts_styles_and_other_raw_text_are_untouched() {
        for page in [
            "<script>var a = \"a@example.com\"; if (x < y) {}</script>",
            "<SCRIPT type=module>a@example.com</SCRIPT >",
            "<style>/* a@example.com */ p > a { }</style>",
            "<textarea>a@example.com</textarea>",
            "<title>a@example.com</title>",
            "<noscript><p>a@example.com</p></noscript>",
            "<svg><text>a@example.com</text><a href=\"mailto:b@example.com\"/></svg>",
            "<select><option>a@example.com</option></select>",
            "<template><p>a@example.com</p></template>",
            "<plaintext>a@example.com</plaintext> b@example.com",
            "<script>a@example.com",
        ] {
            assert_eq!(obfuscated(page), None, "{page}");
        }
        // text after the end tag is text again
        let out = obfuscated("<script>if (a</script) {}</script><p>b@example.com</p><svg/><p>c@example.com</p>").unwrap();
        assert_eq!(hidden_in(&out), ["b@example.com", "c@example.com"], "{out}");
        assert!(out.starts_with("<script>if (a</script) {}</script><p><span"), "{out}");
        // a script's escaped `<script>` does not end it
        let page = "<script><!-- document.write('<script>x</script>'); var e = 'a@example.com'; --></script><p>b@example.com</p>";
        let out = obfuscated(page).unwrap();
        assert!(out.contains("var e = 'a@example.com'") && hidden_in(&out) == ["b@example.com"], "{out}");
        // nested opaque elements close in order
        let out = obfuscated("<svg><svg></svg>a@example.com</svg>b@example.com").unwrap();
        assert_eq!(hidden_in(&out), ["b@example.com"], "{out}");
    }

    /// What an attacker can put in a page (a long run after an `@`, or many
    /// opaque elements and closing tags) costs time in proportion to its
    /// size; both once took minutes for a 2 MB page.
    #[test]
    fn hostile_pages_rewrite_in_linear_time() {
        let started = std::time::Instant::now();
        let dots = format!("<p>x@{}</p><p>a@example.com</p>", "1.".repeat(MAX_PAGE / 2 - 64));
        assert_eq!(hidden_in(&obfuscated(&dots).unwrap()), ["a@example.com"]);
        let tags = format!("{}{}<p>a@example.com</p>", "<svg>".repeat(MAX_PAGE / 20), "</p>".repeat(MAX_PAGE / 20));
        let _ = obfuscated(&tags);
        assert!(started.elapsed() < std::time::Duration::from_secs(10), "took {:?}", started.elapsed());
        // a domain that is too long is no address, a short one before junk still is
        assert_eq!(domain_len(format!("{}.com", "a".repeat(260)).as_bytes()), None);
        assert_eq!(domain_len(format!("example.com.{}", "1.".repeat(500)).as_bytes()), Some(11));
        assert_eq!(domain_len(b"example.com.-"), Some(11));
    }

    #[test]
    fn pages_over_the_cap_are_left_as_they_are() {
        let mut page = "<p>a@example.com</p>".to_string();
        page.push_str(&" ".repeat(MAX_PAGE - page.len()));
        assert!(obfuscated(&page).is_some(), "at the cap");
        page.push(' ');
        assert_eq!(obfuscated(&page), None, "over the cap");
    }

    #[test]
    fn server_side_excludes_are_cut_for_suspicious_visitors_only() {
        let page = "<p>a</p><!--sse--><p>secret b@example.com</p><!--/sse--><p>c</p>";
        let cut = rewrite(page.as_bytes(), Pages { obfuscate: false, exclude: true }, &mut || 1).map(|p| String::from_utf8(p).unwrap());
        assert_eq!(cut.as_deref(), Some("<p>a</p><!--sse--><!--/sse--><p>c</p>"));
        assert_eq!(rewrite(b"<p>no blocks</p>", Pages { obfuscate: false, exclude: true }, &mut || 1), None);
        // both: what is left is obfuscated
        let both = rewrite(format!("{page}<p>d@example.com</p>").as_bytes(), Pages { obfuscate: true, exclude: true }, &mut || 1).unwrap();
        assert_eq!(hidden_in(&String::from_utf8(both).unwrap()), ["d@example.com"]);
        // who is suspicious follows the security level
        let settings = |level: &str| Settings { server_side_exclude: ON.into(), security_level: level.into(), ..Default::default() };
        assert!(!Pages::of(&settings("medium"), false, 49).exclude && Pages::of(&settings("medium"), false, 50).exclude);
        assert!(!Pages::of(&settings("low"), false, 79).exclude && Pages::of(&settings("low"), false, 80).exclude);
        assert!(!Pages::of(&settings("high"), false, 24).exclude && Pages::of(&settings("high"), false, 25).exclude);
        assert!(Pages::of(&settings("off"), false, 50).exclude && Pages::of(&settings("under_attack"), false, 50).exclude);
        assert_eq!(Pages::of(&settings("medium"), true, 99), Pages::default(), "a paused zone is left alone");
        let off = Settings { server_side_exclude: "off".into(), ..Default::default() };
        assert!(!Pages::of(&off, false, 99).exclude);
    }

    #[test]
    fn only_whole_answers_with_a_body_are_taken() {
        let p = Pages { obfuscate: true, exclude: false };
        for (status, taken) in [(200, true), (404, true), (503, true), (206, false), (204, false), (304, false), (301, false)] {
            assert_eq!(p.takes(StatusCode::from_u16(status).unwrap()), taken, "{status}");
        }
        assert!(!Pages::default().takes(StatusCode::OK));
    }

    #[test]
    fn random_keys_still_decode() {
        let out = Pages { obfuscate: true, exclude: false }.rewrite(b"<p>a@example.com b@example.com</p>").unwrap();
        assert_eq!(hidden_in(&String::from_utf8(out).unwrap()), ["a@example.com", "b@example.com"]);
    }

    #[test]
    fn the_decoder_and_the_notice_are_served() {
        assert!(handles("scripts/email-decode.js") && handles("l/email-protection") && !handles("scripts/other.js"));
        let r = serve("scripts/email-decode.js");
        assert_eq!(r.headers()[header::CONTENT_TYPE], "application/javascript; charset=utf-8");
        assert!(DECODER.contains("__cf_email__") && DECODER.contains(PROTECTED_PATH) && DECODER_TAG.contains(DECODER_PATH));
        let r = serve("l/email-protection");
        assert_eq!(r.headers()[header::CONTENT_TYPE], "text/html; charset=utf-8");
    }
}
