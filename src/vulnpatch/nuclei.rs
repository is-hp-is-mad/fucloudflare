//! Turning a nuclei template (ProjectDiscovery's nuclei-templates, MIT) into
//! signatures of the exploit *request*.
//!
//! A template sends one or more requests and decides from the responses
//! whether the target is vulnerable; only the requests are looked at here,
//! never the matchers. Each request becomes, if it can be done with
//! confidence, a [`Signature`]: its method, its path (template variables
//! become a part that may be anything but `/`) and up to three fragments of
//! its query, body or headers.
//!
//! Which fragments: a literal stretch of the request that holds an exploit
//! marker (`../`, `${jndi:`, `<?php`, an OGNL expression, a shell command,
//! ...) gives a short window around the marker; other literal stretches
//! only count when nothing better is there. Then, by the path:
//!
//! - a specific path (not one every site has) with a marker in it or in a
//!   fragment: high confidence, with the marker fragments only;
//! - a specific path without markers: medium confidence, with up to two
//!   plain fragments, or the path alone when it is long and not a static
//!   file (a template fetching `readme.txt` to read a version is no exploit);
//! - a generic path (`/`, `/login`, `/wp-admin/admin-ajax.php`, ...) or one
//!   that is all variables: only with marker fragments, then high confidence
//!   (`/` and all-variable paths then stand for any path).
//!
//! Everything else is skipped, with the reason. Templates are untrusted:
//! the YAML reader is bounded ([`super::yaml`]), no regular expression of a
//! template is ever compiled, and every output is capped in count and length.

use super::{normalize, valid_rule_id, Signature, Token};
use serde_json::Value;

/// Goes up whenever the conversion changes so that a template skipped
/// before may now give a rule: the skipped ones are then read again at once
/// instead of after [`super::feed::REFETCH_SECS`].
pub const CONVERTER: u32 = 2;

/// Signatures kept per rule (a template may try a dozen install paths).
pub const MAX_SIGNATURES: usize = 16;
/// Fragments kept per signature.
pub const MAX_TOKENS: usize = 3;
/// Longest fragment kept.
pub const MAX_TOKEN_LEN: usize = 64;
/// Longest path pattern kept (bytes, the pieces together).
pub const MAX_PATH_LEN: usize = 512;
/// Pieces a path may have between its variables.
pub const MAX_PIECES: usize = 32;
/// Longest request kept once a payload is written into it.
const MAX_REQUEST_LEN: usize = super::yaml::MAX_BYTES;
/// Requests looked at per template.
const MAX_REQUESTS: usize = 64;

/// Stands for a template variable in a string being taken apart.
const VAR: char = '\u{1}';
/// Stands for `{{BaseURL}}` / `{{RootURL}}`, which only start a path.
const BASE: char = '\u{2}';

/// What a template gives.
#[derive(Debug, Clone, PartialEq)]
pub struct Converted {
    pub id: String,
    pub cve: String,
    pub name: String,
    pub severity: String,
    /// `info.classification.cvss-score`, `cvss-metrics` (see [`super::parse_cvss`]).
    pub cvss: Option<f64>,
    pub cvss_vector: String,
    /// `high` or `medium`.
    pub confidence: String,
    pub signatures: Vec<Signature>,
}

/// Exploit markers, as [`normalize`] leaves them (lowercase, no white
/// space), the most telling first.
const MARKERS: &[&str] = &[
    "${jndi:",
    "(){",
    "class.module.classloader",
    "#context[",
    "@ognl.",
    "_memberaccess",
    "ognlutil",
    "%{(#",
    "${(#",
    "<?php",
    "<?=",
    "base64_decode(",
    "call_user_func",
    "invokefunction",
    "shell_exec",
    "passthru",
    "system(",
    "exec(",
    "eval(",
    "assert(",
    "phpinfo(",
    "runtime.getruntime",
    "getruntime().exec",
    "processbuilder",
    "java.lang.",
    "/bin/sh",
    "/bin/bash",
    "cmd.exe",
    "powershell",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/hosts",
    "win.ini",
    "boot.ini",
    "/proc/self/",
    "web-inf/web.xml",
    "../",
    "..\\",
    "..;/",
    // traversal that a server decodes once more, or with `::` for `/`
    "%2e%2e",
    "..%2f",
    "..%5c",
    "..::",
    // HFS template macros (CVE-2014-6287, CVE-2024-23692)
    "{.exec|",
    "{.cookie|",
    "{.save|",
    // a byte range that overflows (CVE-2015-1635, HTTP.sys)
    "18446744073709551615",
    // Exchange ProxyLogon's back-end cookie (CVE-2021-26855)
    "x-anonresource-backend",
    "x-beresource",
    "unionselect",
    "unionallselect",
    "information_schema",
    "extractvalue(",
    "updatexml(",
    "pg_sleep(",
    "sleep(",
    "benchmark(",
    "waitfordelay",
    "xp_cmdshell",
    "<script",
    "javascript:",
    "onerror=",
    "onload=",
    "alert(",
    "$(",
    ";id",
    "|id",
    ";cat",
    "|cat",
    ";wget",
    "|wget",
    ";curl",
    "|curl",
    "file://",
    "php://",
    "phar://",
    "expect://",
    "gopher://",
    "dict://",
    "ldap://",
    "rmi://",
    "<!entity",
    "[#",
    "__proto__",
    "constructor.prototype",
    "${",
    "%{",
    "#{",
];

/// Paths that most sites have: a signature on one of them needs a marker.
const GENERIC_PATHS: &[&str] = &[
    "/",
    "/index",
    "/index.php",
    "/index.html",
    "/index.htm",
    "/index.jsp",
    "/index.asp",
    "/index.aspx",
    "/index.action",
    "/index.do",
    "/default.aspx",
    "/default.asp",
    "/home",
    "/main",
    "/portal",
    "/dashboard",
    "/login",
    "/login.php",
    "/login.jsp",
    "/login.html",
    "/login.htm",
    "/login.action",
    "/login.do",
    "/login.aspx",
    "/signin",
    "/signup",
    "/register",
    "/logout",
    "/search",
    "/upload",
    "/upload.php",
    "/admin",
    "/admin/",
    "/admin.php",
    "/admin/index.php",
    "/admin/login",
    "/admin/login.php",
    "/administrator/",
    "/administrator/index.php",
    "/user/login",
    "/user/register",
    "/user/password",
    "/users/sign_in",
    "/users/sign_up",
    "/api",
    "/api/",
    "/api/v1",
    "/api/v2",
    "/api/login",
    "/api/v1/login",
    "/api/auth/login",
    "/auth/login",
    "/auth",
    "/oauth/token",
    "/session",
    "/graphql",
    "/rest/",
    "/console",
    "/cgi-bin/",
    "/remote/login",
    "/wp-login.php",
    "/wp-admin/",
    "/wp-admin/admin-ajax.php",
    "/wp-admin/admin-post.php",
    "/wp-admin/options.php",
    "/wp-admin/post.php",
    "/wp-admin/upload.php",
    "/wp-json/",
    "/xmlrpc.php",
];

/// Files a template fetches to read a version: no exploit in that.
const STATIC: &[&str] = &[
    ".txt", ".md", ".json", ".xml", ".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".yml",
    ".yaml", ".lock", ".html", ".htm", "/readme", "/license", "/changelog", "/version",
];

/// Headers whose values are fragments only when they hold a marker.
const COMMON_HEADERS: &[&str] = &[
    "accept",
    "accept-language",
    "accept-encoding",
    "authorization",
    "cache-control",
    "connection",
    "content-type",
    "content-length",
    "cookie",
    "dnt",
    "host",
    "origin",
    "pragma",
    "referer",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "te",
    "upgrade",
    "upgrade-insecure-requests",
    "user-agent",
    "x-requested-with",
    "x-forwarded-for",
];

/// The first (most telling) marker in a normalized text, with its position.
pub fn find_marker(normalized: &str) -> Option<(usize, &'static str)> {
    MARKERS.iter().find_map(|m| normalized.find(m).map(|p| (p, *m)))
}

fn floor_char(s: &str, mut i: usize) -> usize {
    i = i.min(s.len());
    while !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

/// A fragment candidate.
struct Cand {
    part: String,
    value: String,
    marker: bool,
}

/// The fragments that literal stretches (`chunks`) of `part` give. A
/// marker of 7 characters or more stands alone; a shorter one (`../`,
/// `<?php`, `%{(#`) takes up to 16 characters after it along when the
/// request has no path to tell it by (`any_path`) or the marker is a mere
/// 3 characters. What follows a marker is mostly the scanner's own probe
/// (`echo md5(...)`), which an attacker would not send: the shorter the
/// fragment, the more of the real exploits it catches.
fn candidates(part: &str, chunks: impl IntoIterator<Item = String>, any_path: bool, out: &mut Vec<Cand>) {
    for chunk in chunks {
        let n = normalize(&chunk);
        if n.len() < 3 {
            continue;
        }
        if let Some((pos, m)) = find_marker(&n) {
            let after = if m.len() >= 7 || (!any_path && m.len() > 3) { 0 } else { 16 };
            let end = floor_char(&n, (pos + m.len() + after).min(pos + MAX_TOKEN_LEN));
            out.push(Cand { part: part.to_string(), value: n[pos..end].to_string(), marker: true });
        } else if n.len() >= 8 {
            let end = floor_char(&n, 48);
            out.push(Cand { part: part.to_string(), value: n[..end].to_string(), marker: false });
        }
    }
}

/// The literal stretches of `s` between variables.
fn literal_chunks(s: &str) -> impl Iterator<Item = String> + '_ {
    s.split([VAR, BASE]).filter(|c| !c.is_empty()).map(str::to_string)
}

/// One request of a template, its variables marked.
#[derive(Debug, Default)]
struct Request {
    method: String,
    /// What follows the method: `{{BaseURL}}/path?query` and the like.
    target: String,
    headers: Vec<(String, String)>,
    body: String,
}

/// Replace every `{{...}}` with a variable marker, except `payload` (a
/// name and one of its values), which is written out. The template's own
/// `variables` are markers too: their values are the scanner's probes
/// (`echo <random> | rev`), not what an attacker sends.
fn substitute(s: &str, payload: Option<(&str, &str)>) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(open) = rest.find("{{") {
        out.push_str(&rest[..open]);
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            out.push_str(&rest[open..]);
            return out;
        };
        let name = after[..close].trim();
        match (name, payload) {
            ("BaseURL" | "RootURL", _) => out.push(BASE),
            (n, Some((p, value))) if n == p => out.push_str(value),
            _ => out.push(VAR),
        }
        rest = &after[close + 2..];
    }
    out.push_str(rest);
    out
}

/// The names `{{...}}` uses in `s`.
fn used_names(s: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = s;
    while let Some(open) = rest.find("{{") {
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else { break };
        names.push(after[..close].trim());
        rest = &after[close + 2..];
    }
    names
}

/// `s` with its variables marked, once per value of the one payload list
/// it uses (a short list of plain values: the paths to try, say); a string
/// using none or several is marked once.
fn variants(s: &str, payloads: &[(String, Vec<String>)]) -> Vec<String> {
    let names = used_names(s);
    let used: Vec<&(String, Vec<String>)> = payloads.iter().filter(|(n, _)| names.contains(&n.as_str())).collect();
    match used.as_slice() {
        // (a short name written many times makes a long text of a payload)
        [(name, values)] => values.iter().map(|v| substitute(s, Some((name, v)))).filter(|t| t.len() <= MAX_REQUEST_LEN).take(MAX_REQUESTS + 1).collect(),
        _ => vec![substitute(s, None)],
    }
}

fn text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// A raw request (`GET /x HTTP/1.1`, headers, blank line, body).
fn parse_raw(raw: &str) -> Option<Request> {
    let mut lines = raw.split('\n').map(|l| l.trim_end_matches('\r'));
    // `@timeout: 10s` and the like come before the request line
    let first = lines.by_ref().find(|l| !l.trim().is_empty() && !l.trim_start().starts_with('@'))?;
    let mut words = first.split_whitespace();
    let method = words.next()?.to_string();
    let target = words.next()?.to_string();
    let mut req = Request { method, target, ..Default::default() };
    let mut body_lines = Vec::new();
    let mut in_body = false;
    for line in lines {
        if in_body {
            body_lines.push(line);
        } else if line.trim().is_empty() {
            in_body = true;
        } else if let Some((name, value)) = line.split_once(':') {
            req.headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    req.body = body_lines.join("\n").trim_end().to_string();
    Some(req)
}

/// The requests of one entry of `http:`, added to `out`; one more than
/// [`MAX_REQUESTS`] at most, which is then too many.
fn requests_of(block: &Value, out: &mut Vec<Request>) {
    // short lists of plain payload values are tried one by one
    let payloads: Vec<(String, Vec<String>)> = block
        .get("payloads")
        .and_then(Value::as_object)
        .map(|m| {
            m.iter()
                .filter_map(|(k, v)| {
                    let values: Vec<String> = v.as_array()?.iter().filter_map(text).filter(|t| t.len() <= 256 && !t.contains("{{")).collect();
                    (!values.is_empty() && values.len() <= 16).then(|| (k.clone(), values))
                })
                .collect()
        })
        .unwrap_or_default();
    if let Some(raws) = block.get("raw").and_then(Value::as_array) {
        for raw in raws.iter().filter_map(text) {
            for variant in variants(&raw, &payloads) {
                if out.len() > MAX_REQUESTS {
                    return;
                }
                if let Some(mut r) = parse_raw(&variant) {
                    r.method = r.method.to_ascii_uppercase();
                    out.push(r);
                }
            }
        }
        return;
    }
    let method = block.get("method").and_then(text).unwrap_or_else(|| "GET".into()).to_ascii_uppercase();
    let headers: Vec<(String, String)> = block
        .get("headers")
        .and_then(Value::as_object)
        .map(|h| h.iter().filter_map(|(k, v)| Some((k.to_ascii_lowercase(), substitute(&text(v)?, None)))).collect())
        .unwrap_or_default();
    let body = block.get("body").and_then(text).map(|b| substitute(&b, None)).unwrap_or_default();
    let paths: Vec<String> = match block.get("path") {
        Some(Value::Array(a)) => a.iter().filter_map(text).collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    };
    for p in paths {
        for target in variants(&p, &payloads) {
            if out.len() > MAX_REQUESTS {
                return;
            }
            out.push(Request { method: method.clone(), target, headers: headers.clone(), body: body.clone() });
        }
    }
}

const NO_MARKER_ANY_PATH: &str = "no specific path and no exploit marker in the request";

/// How specific a path is.
#[derive(Debug, PartialEq)]
enum PathKind {
    /// `/`, nothing, or all variables: stands for any path.
    Any,
    Generic,
    Specific,
}

/// Words that make the last part of a path a page every application of its
/// kind has (`/dologin.action`, `/welcome.action`): normal traffic goes there.
const GENERIC_WORDS: &[&str] = &["login", "logon", "signin", "signup", "logout", "register", "session", "welcome", "index", "default", "dashboard"];

fn generic_page(path: &str) -> bool {
    let last = path.trim_end_matches('/').rsplit('/').next().unwrap_or_default();
    let stem = last.split('.').next().unwrap_or_default();
    GENERIC_WORDS.iter().any(|w| stem.contains(w))
}

/// Extensions of scripts: a static-looking name after one (`x.php/a.css`)
/// is path info that tricks a cache or a filter, not a file.
const SCRIPTS: &[&str] = &[".php", ".jsp", ".jspa", ".asp", ".aspx", ".ashx", ".cgi", ".pl", ".do", ".action"];

fn is_static(path: &str) -> bool {
    let mut segments = path.split('/').filter(|s| !s.is_empty()).collect::<Vec<_>>();
    let last = segments.pop().unwrap_or_default();
    if segments.iter().any(|s| SCRIPTS.iter().any(|x| s.ends_with(x))) {
        return false;
    }
    STATIC.iter().any(|s| if let Some(stem) = s.strip_prefix('/') { last.starts_with(stem) } else { last.ends_with(s) })
}

/// The signature of one request, with its confidence (`true`: high), or why there is none.
fn signature(req: &Request, versions_only: bool) -> Result<(Signature, bool), String> {
    let method = req.method.clone();
    if method.is_empty() || method.len() > 10 || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(format!("unusual method '{}'", method.chars().take(16).collect::<String>()));
    }
    let mut target = req.target.trim().to_string();
    // a full URL in a raw request: keep the path
    for scheme in ["http://", "https://"] {
        if let Some(rest) = target.strip_prefix(scheme) {
            target = rest.find('/').map(|i| rest[i..].to_string()).unwrap_or_else(|| "/".into());
        }
    }
    let target = target.strip_prefix(BASE).unwrap_or(&target).to_string();
    let (path, query) = target.split_once('?').map(|(p, q)| (p.to_string(), q.to_string())).unwrap_or((target.clone(), String::new()));
    if path.contains(BASE) {
        return Err("the base URL in the middle of a path".into());
    }

    // the path, as pieces between variables
    let path = if path.is_empty() || path.starts_with(VAR) || path.starts_with('/') { path } else { format!("/{path}") };
    let pieces: Vec<String> = path.split(VAR).map(normalize).collect();
    let literal: String = pieces.concat();
    let kind = if pieces.iter().all(|p| p.is_empty() || p == "/") || literal.is_empty() || path.starts_with(VAR) {
        PathKind::Any
    } else if GENERIC_PATHS.contains(&literal.as_str())
        || literal.len() < 6
        || (literal.trim_matches('/').split('/').count() == 1 && literal.len() < 10)
        || generic_page(&literal)
    {
        PathKind::Generic
    } else {
        PathKind::Specific
    };
    // an encoded `?` in the path cuts it short behind a rewrite or a filter
    // (CVE-2024-38475): no ordinary link has one
    let path_marker = kind != PathKind::Any && (find_marker(&literal).is_some() || literal.contains('?'));
    if literal.len() > MAX_PATH_LEN {
        return Err("path too long".into());
    }
    if pieces.len() > MAX_PIECES {
        return Err("too many variables in the path".into());
    }

    // fragments: query parameters, body lines, unusual headers
    let mut cands = Vec::new();
    for param in query.split('&') {
        candidates("query", literal_chunks(param), kind == PathKind::Any, &mut cands);
    }
    let body = req.body.as_str();
    let form = !body.contains('\n') && body.contains('=') && body.contains('&');
    let body_lines = body.split('\n').flat_map(|l| if form { l.split('&').collect::<Vec<_>>() } else { vec![l] });
    for line in body_lines {
        let t = line.trim().to_ascii_lowercase();
        // multipart boundaries and part types say nothing
        if t.starts_with("--") || t.starts_with("content-type:") {
            continue;
        }
        candidates("body", literal_chunks(line), kind == PathKind::Any, &mut cands);
    }
    for (name, value) in &req.headers {
        if name.is_empty() || name.len() > 64 || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            continue;
        }
        let mut found = Vec::new();
        candidates(&format!("header:{name}"), literal_chunks(value), kind == PathKind::Any, &mut found);
        let common = COMMON_HEADERS.contains(&name.as_str());
        cands.extend(found.into_iter().filter(|c| c.marker || !common));
    }
    let mut marked: Vec<Token> = Vec::new();
    let mut plain: Vec<Token> = Vec::new();
    for c in cands {
        let list = if c.marker { &mut marked } else { &mut plain };
        let t = Token { part: c.part, value: c.value };
        if !list.contains(&t) {
            list.push(t);
        }
    }
    plain.sort_by_key(|t| (t.part != "query", t.part != "body", std::cmp::Reverse(t.value.len())));
    marked.truncate(MAX_TOKENS);
    plain.truncate(2);

    let segments = literal.trim_matches('/').split('/').filter(|s| !s.is_empty()).count();
    let (path_pieces, tokens, high) = match kind {
        PathKind::Any if !marked.is_empty() => (Vec::new(), marked, true),
        PathKind::Any => return Err(NO_MARKER_ANY_PATH.into()),
        PathKind::Generic if !marked.is_empty() || path_marker => (pieces, marked, true),
        PathKind::Generic => return Err(format!("generic path '{literal}' without an exploit marker")),
        PathKind::Specific if path_marker || !marked.is_empty() => (pieces, marked, true),
        PathKind::Specific if versions_only => return Err("a version check, not an exploit".into()),
        PathKind::Specific if !plain.is_empty() => (pieces, plain, false),
        PathKind::Specific if is_static(&literal) => return Err(format!("fetches the file '{literal}' (a version check, not an exploit)")),
        PathKind::Specific if segments >= 2 && literal.len() >= 12 => (pieces, Vec::new(), false),
        PathKind::Specific => return Err(format!("path '{literal}' alone is too short to tell an exploit")),
    };
    // a trailing empty piece is a variable at the end of the path
    Ok((Signature { method, path: path_pieces, tokens }, high))
}

/// The CVE a template is about: `info.classification.cve-id`, else its id.
fn cve_of(v: &Value, id: &str) -> Option<String> {
    let class = &v["info"]["classification"]["cve-id"];
    let listed = match class {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a.iter().filter_map(text).collect(),
        _ => Vec::new(),
    };
    listed.into_iter().chain(std::iter::once(id.to_string())).map(|c| c.trim().to_ascii_uppercase()).find(|c| is_cve(c))
}

/// `CVE-YYYY-NNNN...`.
pub fn is_cve(s: &str) -> bool {
    let mut parts = s.split('-');
    matches!((parts.next(), parts.next(), parts.next(), parts.next()),
        (Some("CVE"), Some(y), Some(n), None) if y.len() == 4 && y.bytes().all(|b| b.is_ascii_digit()) && (4..=7).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Text from a template made safe to show: no control characters, at most `max` characters.
fn clean(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect::<String>().trim().to_string()
}

/// Turn a template into a rule's signatures, or say why it cannot be.
pub fn convert(template: &str) -> Result<Converted, String> {
    let template = template.replace([VAR, BASE], "");
    let v = super::yaml::parse(&template)?;
    let id = v.get("id").and_then(text).map(|s| s.trim().to_string()).unwrap_or_default();
    if !valid_rule_id(&id) {
        return Err("template has no usable id".into());
    }
    let cve = cve_of(&v, &id).ok_or("template names no CVE")?;
    let name = clean(v["info"]["name"].as_str().unwrap_or_default(), 200);
    let severity = clean(&v["info"]["severity"].as_str().unwrap_or_default().to_ascii_lowercase(), 16);
    let class = &v["info"]["classification"];
    let cvss = super::parse_cvss(&class["cvss-score"]);
    let cvss_vector = super::clean_cvss_vector(class["cvss-metrics"].as_str().unwrap_or_default());

    let blocks = match v.get("http").or_else(|| v.get("requests")) {
        Some(Value::Array(blocks)) => blocks,
        _ => return Err("no HTTP requests (not an HTTP template)".into()),
    };
    let mut reqs = Vec::new();
    for block in blocks {
        requests_of(block, &mut reqs);
        if reqs.len() > MAX_REQUESTS {
            return Err("too many requests in the template".into());
        }
    }
    if reqs.is_empty() {
        return Err("no HTTP requests".into());
    }
    // a template whose matchers compare versions only fingerprints the target
    let versions_only = template.contains("compare_versions(");
    // in a template of several steps, a bare path is often an ordinary page
    // the scanner visits on the way (a setup or landing page): only a
    // single request stands for the exploit by its path alone
    let single = reqs.len() == 1;
    // why none could be used: told by the step that looks most like the
    // exploit, not by a first request that only fetches the home page to
    // see what runs there
    let (mut high, mut medium, mut why, mut why_probe) = (Vec::new(), Vec::new(), None, None);
    for req in &reqs {
        match signature(req, versions_only) {
            Ok((sig, true)) => high.push(sig),
            Ok((sig, false)) if !sig.tokens.is_empty() || single => medium.push(sig),
            Ok(_) => {
                why.get_or_insert_with(|| "a bare path in a template of several requests".to_string());
            }
            Err(e) if e.starts_with(NO_MARKER_ANY_PATH) => {
                why_probe.get_or_insert(e);
            }
            Err(e) => {
                why.get_or_insert(e);
            }
        }
    }
    let why = why.or(why_probe);
    let (mut signatures, confidence) = if high.is_empty() { (medium, "medium") } else { (high, "high") };
    if signatures.is_empty() {
        return Err(why.unwrap_or_else(|| "no usable request".into()));
    }
    let mut seen = std::collections::HashSet::new();
    signatures.retain(|s| seen.insert(s.clone()));
    signatures.truncate(MAX_SIGNATURES);
    Ok(Converted { id, cve, name, severity, cvss, cvss_vector, confidence: confidence.into(), signatures })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    pub(crate) fn fixture(name: &str) -> &'static str {
        super::super::feed::tests::fixture(name)
    }

    fn sig(c: &Converted) -> Vec<(String, String, Vec<(String, String)>)> {
        c.signatures.iter().map(|s| (s.method.clone(), s.path_text(), s.tokens.iter().map(|t| (t.part.clone(), t.value.clone())).collect())).collect()
    }

    #[test]
    fn a_path_traversal_template_becomes_its_paths() {
        let c = convert(fixture("CVE-2021-41773.yaml")).unwrap();
        assert_eq!((c.id.as_str(), c.cve.as_str(), c.confidence.as_str(), c.severity.as_str()), ("CVE-2021-41773", "CVE-2021-41773", "high", "high"));
        assert!(c.name.starts_with("Apache 2.4.49"));
        assert_eq!((c.cvss, c.cvss_vector.as_str()), (Some(7.5), "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"));
        let s = sig(&c);
        assert_eq!(s[0], ("GET".into(), "/icons/../../../../../../etc/passwd".into(), vec![]));
        assert_eq!(s[1].1, "/cgi-bin/../../../../etc/passwd");
        // the POST carries its body's command as a fragment: the variable came from `variables`
        assert_eq!(s[2].0, "POST");
        assert_eq!(s[2].1, "/cgi-bin/../../../../../../bin/sh");
    }

    #[test]
    fn a_header_exploit_on_the_root_path_stands_for_any_path() {
        let c = convert(fixture("CVE-2017-5638.yaml")).unwrap();
        assert_eq!(c.confidence, "high");
        let s = &c.signatures[0];
        assert!(s.path.is_empty(), "`/` stands for any path");
        assert!(s.tokens.iter().any(|t| t.part == "header:content-type" && t.value.contains("#context[")), "{:?}", s.tokens);
    }

    #[test]
    fn jndi_and_spring_exploits_are_found_by_their_markers() {
        let log4j = convert(fixture("CVE-2021-44228.yaml")).unwrap();
        assert!(log4j.signatures.iter().all(|s| s.path.is_empty()));
        assert!(log4j.signatures[0].tokens.iter().any(|t| t.part == "query" && t.value.contains("${jndi:")));
        let spring = convert(fixture("CVE-2022-22965.yaml")).unwrap();
        assert!(spring.signatures.iter().any(|s| s.method == "POST" && s.tokens.iter().any(|t| t.part == "body" && t.value.contains("class.module.classloader"))));
        assert!(spring.signatures.iter().any(|s| s.method == "GET" && s.tokens.iter().any(|t| t.part == "query")));
    }

    #[test]
    fn a_specific_path_with_variables_gets_a_variable_part() {
        let c = convert(fixture("CVE-2024-21887.yaml")).unwrap();
        assert_eq!(c.signatures[0].path, vec!["/api/v1/totp/user-backup-code/../../license/keys-status/;curl".to_string(), String::new()]);
        let phpunit = convert(fixture("CVE-2017-9841.yaml")).unwrap();
        assert_eq!(phpunit.confidence, "high");
        assert!(phpunit.signatures.len() == MAX_SIGNATURES, "capped");
        assert!(phpunit.signatures[0].tokens.iter().all(|t| t.part == "body" && t.value.contains("<?php")));
    }

    #[test]
    fn version_checks_and_generic_requests_are_skipped() {
        let err = convert(fixture("version-check.yaml")).unwrap_err();
        assert!(err.contains("version check"), "{err}");
        let err = convert(fixture("generic-login.yaml")).unwrap_err();
        assert!(err.contains("generic path"), "{err}");
        let err = convert(fixture("root-response-only.yaml")).unwrap_err();
        assert!(err.contains("no specific path"), "{err}");
        assert!(convert("id: x\ninfo:\n  name: n\n").unwrap_err().contains("CVE"));
        assert!(convert("id: CVE-2020-0001\ninfo:\n  name: n\ntcp:\n  - inputs: []\n").unwrap_err().contains("HTTP"));
        assert!(convert("id: '../../x'\n").is_err());
        assert!(convert(": : :").is_err());
    }

    #[test]
    fn a_malicious_template_is_bounded() {
        // huge, deeply nested, absurd paths and regex bombs in the matchers: refused or capped, never compiled
        assert!(convert(&format!("id: CVE-2020-0001\nhttp:\n  - path:\n      - \"{{{{BaseURL}}}}/{}\"\n", "a/".repeat(400))).unwrap_err().contains("too long"));
        let bomb = "id: CVE-2020-0002\ninfo:\n  name: bomb\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/cgi-bin/x/../../etc/passwd\"\n    matchers:\n      - type: regex\n        regex:\n          - \"(a+)+$\"\n          - \"((((((((((x*)*)*)*)*)*)*)*)*)*)*y\"\n";
        let c = convert(bomb).unwrap();
        assert_eq!(c.signatures.len(), 1);
        let many: String = (0..100).map(|i| format!("      - \"{{{{BaseURL}}}}/x{i}/../../etc/passwd\"\n")).collect();
        let err = convert(&format!("id: CVE-2020-0003\nhttp:\n  - path:\n{many}")).unwrap_err();
        assert!(err.contains("too many requests"), "{err}");
        let fine: String = (0..20).map(|i| format!("      - \"{{{{BaseURL}}}}/x{i}/../../etc/passwd\"\n")).collect();
        assert_eq!(convert(&format!("id: CVE-2020-0004\nhttp:\n  - path:\n{fine}")).unwrap().signatures.len(), MAX_SIGNATURES);
        let long_marker = format!("id: CVE-2020-0005\nhttp:\n  - method: POST\n    path:\n      - \"{{{{BaseURL}}}}/\"\n    body: \"x={}<?php{}\"\n", "a".repeat(5000), "b".repeat(5000));
        let c = convert(&long_marker).unwrap();
        assert!(c.signatures[0].tokens.iter().all(|t| t.value.len() <= MAX_TOKEN_LEN));
        // a path of hardly anything but variables
        let vars = convert(&format!("id: CVE-2020-0006\nhttp:\n  - path:\n      - \"{{{{BaseURL}}}}/vendor/module/{}\"\n", "{{a}}".repeat(1000)));
        assert!(vars.unwrap_err().contains("too many variables"));
        // many paths, tried with many payloads, each with the same large body: no more are made than are looked at
        let block = json!({
            "path": (0..5000).map(|i| format!("{{{{BaseURL}}}}/x{i}/{{{{p}}}}")).collect::<Vec<_>>(),
            "payloads": { "p": (0..16).map(|i| format!("v{i}")).collect::<Vec<_>>() },
            "body": "b".repeat(100_000),
        });
        let mut made = Vec::new();
        requests_of(&block, &mut made);
        assert_eq!(made.len(), MAX_REQUESTS + 1);
        // and one whose payload would make it much longer is left out
        let grows = json!({ "raw": [format!("GET /{} HTTP/1.1", "{{p}}".repeat(50_000))], "payloads": { "p": ["z".repeat(256), "z"] } });
        let mut made = Vec::new();
        requests_of(&grows, &mut made);
        assert_eq!(made.len(), 1);
    }

    fn one(path: &str, extra: &str) -> Result<Converted, String> {
        convert(&format!("id: CVE-2020-0100\ninfo:\n  name: t\nhttp:\n  - method: GET\n    path:\n      - \"{path}\"\n{extra}"))
    }

    #[test]
    fn encoded_and_odd_traversals_count_as_exploits() {
        // a traversal the server decodes twice (CVE-2025-0108), or with `::` for `/` (CVE-2026-21589)
        let c = one("{{BaseURL}}/unauth/%252e%252e/php/ztp_gate.php/PAN_help/x.css", "").unwrap();
        assert_eq!((c.confidence.as_str(), c.signatures[0].path_text()), ("high", "/unauth/%2e%2e/php/ztp_gate.php/pan_help/x.css".to_string()));
        let c = one("{{BaseURL}}/download/resources/x:y/images/..::..::..::WEB-INF::web.xml", "").unwrap();
        assert_eq!(c.confidence, "high");
        // an encoded `?` cutting a path short behind a rewrite (CVE-2024-38475)
        let c = one("{{BaseURL}}/tmp/temp.db%3f.1.1.1.1a-1.css", "").unwrap();
        assert_eq!((c.confidence.as_str(), c.signatures[0].path_text()), ("high", "/tmp/temp.db?.1.1.1.1a-1.css".to_string()));
        // a stylesheet name after a script is path info, not a file read for a version
        let c = one("{{BaseURL}}/php/ztp_gate.php/.js.map", "").unwrap();
        assert_eq!(c.confidence, "medium");
        assert!(one("{{BaseURL}}/assets/app/theme/style.css", "").unwrap_err().contains("fetches the file"));
    }

    #[test]
    fn product_specific_markers_make_root_requests_usable() {
        // HFS macros in the query (CVE-2024-23692, CVE-2014-6287)
        let c = one("{{BaseURL}}/?n=%0A&cmd=x&search=%25xxx%25url%25:%password%}{.exec|{.?cmd.}|timeout=15.}", "").unwrap();
        assert!(c.signatures[0].path.is_empty());
        assert_eq!(c.signatures[0].tokens[0].value, "{.exec|");
        assert!(one("{{BaseURL}}/?search==%00{.cookie|{{str1}}|value%3d{{str2}}.}", "").is_ok());
        // HTTP.sys's overflowing range (CVE-2015-1635)
        let c = one("{{BaseURL}}", "    headers:\n      Range: \"bytes=0-18446744073709551615\"\n").unwrap();
        assert_eq!((c.signatures[0].tokens[0].part.as_str(), c.signatures[0].tokens[0].value.as_str()), ("header:range", "18446744073709551615"));
        // an ordinary range is no marker
        assert!(one("{{BaseURL}}", "    headers:\n      Range: \"bytes=0-1023\"\n").is_err());
    }

    #[test]
    fn the_reason_comes_from_the_exploit_step_not_the_home_page_probe() {
        let t = "id: CVE-2020-0101\ninfo:\n  name: t\nhttp:\n  - raw:\n      - |\n        GET / HTTP/1.1\n        Host: {{Hostname}}\n\n  - raw:\n      - |\n        POST /index.php?option=com_x HTTP/1.1\n        Host: {{Hostname}}\n\n        a={{payload}}\n";
        let err = convert(t).unwrap_err();
        assert!(err.starts_with("generic path '/index.php'"), "{err}");
        // with nothing else, the probe's reason is all there is
        let err = one("{{BaseURL}}/", "").unwrap_err();
        assert_eq!(err, NO_MARKER_ANY_PATH);
    }

    #[test]
    fn cve_ids_are_recognised() {
        assert!(is_cve("CVE-2021-41773") && is_cve("CVE-2026-1251600"));
        assert!(!is_cve("CVE-21-1") && !is_cve("cve-2021-41773x") && !is_cve("CVE-2021-41773-1") && !is_cve("XSS-2021-1234"));
    }
}

