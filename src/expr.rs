//! Rule expression language (a subset of Cloudflare's wirefilter syntax),
//! shared by firewall rules, rate limits and origin rules.
//!
//! ```text
//! (http.request.uri.path contains "/admin" and not ip.src in {10.0.0.0/8 192.0.2.1})
//!   or lower(http.user_agent) matches "curl|wget"
//! ip.src in $office
//! http.request.uri.path wildcard "/api/rpc2/*"
//! ```
//!
//! `eq` compares the whole value as it is written: a `*` in it is an
//! asterisk. `wildcard` (any case) and `strict wildcard` take `*` for any
//! run of characters, as Cloudflare's do, and match the whole value; `\*`
//! is an asterisk and `\\` a backslash. [`Expr::literal_stars`] finds the
//! rules that say `eq "/api/*"` and mean the other.
//!
//! `http.request.uri.path` (and the path in `http.request.uri` and
//! `http.request.full_uri`) is the path in its one normal form, see
//! [`normal_path`], as Cloudflare's rules see it: `/%61dmin` and `//admin`
//! are `/admin`. `raw.http.request.uri.path`, `raw.http.request.uri` and
//! `raw.http.request.full_uri` are what the visitor sent.
//!
//! `$office` names an IP list (crate::lists). The name is looked up when the
//! expression is compiled for a snapshot ([`Expr::parse_with`]), so a rule
//! follows its list as the list changes; a name with no list behind it
//! matches no address.

use crate::lists::{IpSet, ListSets};
use regex::Regex;
use std::borrow::Cow;
use std::net::IpAddr;
use std::sync::Arc;

/// Request attributes an expression is evaluated against.
#[derive(Debug, Clone, Default)]
pub struct ReqInfo {
    pub ip: Option<IpAddr>,
    pub ssl: bool,
    pub method: String,
    pub host: String,
    pub path: String,
    pub query: String,
    /// Header names are lowercase.
    pub headers: Vec<(String, String)>,
    /// Visitor location and network (empty / 0 when unknown).
    pub country: String,
    pub continent: String,
    /// First-level subdivision (state, province) code, as crate::geo::Location::region.
    pub region: String,
    pub asn: i64,
    pub as_org: String,
    /// How bad the visitor's address looks, 0 (clean) to 100 (see crate::edge::reputation).
    pub threat: i64,
    /// The lists that say so (their labels in crate::edge::reputation).
    pub threat_reasons: Vec<String>,
    /// The JA4 fingerprint of the visitor's TLS ClientHello (see crate::edge::ja4); empty when not known.
    pub ja4: String,
    /// How human the request looks, 1 (a bot) to 99 (a human); 0 where it
    /// was not scored, on requests the edge makes itself (see crate::edge::botscore).
    pub bot_score: i64,
    /// What the connection gave to the bot score, to explain it with.
    pub bot_transport: crate::edge::botscore::Transport,
    /// The visitor presented a client certificate the edge verified (see crate::edge::mtls).
    pub client_cert_verified: bool,
    /// What API Shield found (see crate::edge::apishield); all false where
    /// the host has no API operations.
    pub api_gateway: crate::edge::apishield::Outcome,
    /// The password of this login request is in the leaked password table
    /// (see crate::edge::credcheck). Only this answer is kept, never the
    /// password or its hash.
    pub password_leaked: bool,
    /// What the request's `verify` parameter proves (see crate::edge::signedurl).
    pub signed_url: crate::edge::signedurl::Outcome,
    /// The AI crawler the User-Agent names, never a verified search engine
    /// (see crate::edge::aibots); `None` for everything else.
    pub ai_crawler: Option<&'static crate::edge::aibots::AiCrawler>,
    /// A search engine crawler from its own network (crate::edge::reputation).
    pub verified_crawler: bool,
    /// The rules that challenge every time (their ids) whose pass this
    /// request brought and used up (see crate::edge::passes).
    pub passes: Vec<String>,
    /// The WebSockets those rules let in before that the browser's cookies name: the ones this
    /// request comes back to, and other tabs' (see crate::edge::reopen).
    pub backs: Vec<crate::edge::reopen::Back>,
    /// With those: the User-Agent as the browser sent it, whatever the zone's rules made of it.
    pub sent_ua: String,
    /// The visitor's address in the other family, where a pass knew it.
    pub other_ip: Option<IpAddr>,
    /// A sign-in to fucf itself, with the human check in front of it (see crate::edge::signin).
    pub sign_in: bool,
    /// The request's id, for its Worker (`cf-ray`); empty where there is none.
    pub ray: String,
    /// The protocol of the visitor's connection (`HTTP/2`), for its Worker.
    pub protocol: &'static str,
    /// Made by a Worker of another account (crate::edge): how many Workers ran before this request.
    pub workers_before: u8,
    /// The Access session the request came in with, for the gate alone when its Worker fetches
    /// what the same visitor may open (crate::edge::access); no script sees it.
    pub access: Arc<str>,
}

impl ReqInfo {
    pub fn header(&self, name: &str) -> &str {
        self.headers.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str()).unwrap_or("")
    }
    pub fn uri(&self) -> String {
        with_query(&self.path, &self.query)
    }
    /// The path as rules, rate limits and Worker routes compare it, see [`normal_path`].
    pub fn rule_path(&self) -> Cow<'_, str> {
        normal_path(&self.path)
    }
}

fn with_query(path: &str, query: &str) -> String {
    if query.is_empty() { path.to_string() } else { format!("{path}?{query}") }
}

/// The one form in which a request's path is held against rules, rate limits
/// and Worker routes: escapes of letters, digits and `-._~` decoded, other
/// escapes in capitals, `\\` as `/`, `//` merged, dot segments resolved. An
/// origin or a Worker reads all of these spellings as the same page, so a
/// rule has to as well. What is passed on stays as the visitor wrote it.
pub fn normal_path(path: &str) -> Cow<'_, str> {
    let plain = (path.starts_with('/') || path.is_empty()) && !path.contains(['%', '\\']) && !path.contains("//") && !path.contains("/.");
    if plain {
        return Cow::Borrowed(path);
    }
    Cow::Owned(crate::edge::access::app::normalize(&path.replace('\\', "/")))
}

/// The escapes in a text a rule compares a path with, in capitals, as
/// [`normal_path`] writes them (`%e4%bd%a0` is `%E4%BD%A0`).
fn capital_escapes(s: &str) -> String {
    let mut out = s.as_bytes().to_vec();
    for i in 0..out.len().saturating_sub(2) {
        if out[i] == b'%' && out[i + 1].is_ascii_hexdigit() && out[i + 2].is_ascii_hexdigit() {
            out[i + 1..i + 3].make_ascii_uppercase();
        }
    }
    // (only ASCII letters changed)
    String::from_utf8(out).unwrap_or_else(|_| s.to_string())
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Ty {
    Str,
    Int,
    Ip,
    Bool,
}

#[derive(Debug, Clone)]
enum Val {
    Host,
    Uri,
    FullUri,
    Path,
    RawUri,
    RawFullUri,
    RawPath,
    Query,
    Method,
    Header(String),
    IpSrc,
    Ssl,
    Country,
    Continent,
    Asn,
    AsOrg,
    Ja4,
    Threat,
    BotScore,
    CertVerified,
    ApiSchemaViolation,
    ApiFallthrough,
    PasswordLeaked,
    SignedUrlValid,
    SignedUrlExpired,
    AiCrawler,
    AiPurpose,
    Lower(Box<Val>),
    Upper(Box<Val>),
    UrlDecode(Box<Val>),
    Len(Box<Val>),
    StartsWith(Box<Val>, String),
    EndsWith(Box<Val>, String),
}

#[derive(Debug, Clone)]
enum Lit {
    Str(String),
    Int(i64),
    Net(IpAddr, u8),
}

impl Lit {
    fn text(self, f: impl Fn(String) -> String) -> Lit {
        match self {
            Lit::Str(s) => Lit::Str(f(s)),
            other => other,
        }
    }
}

/// A `wildcard` pattern: the pieces between its asterisks.
#[derive(Debug, Clone)]
struct Wild {
    pieces: Vec<String>,
    /// `strict wildcard`: upper and lower case differ.
    strict: bool,
}

impl Wild {
    fn parse(pattern: &str, strict: bool) -> Result<Wild, String> {
        let mut pieces = vec![String::new()];
        let mut chars = pattern.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '*' if chars.peek() == Some(&'*') => return Err("a wildcard pattern cannot have ** in it: one * already stands for anything, / included".into()),
                '*' => pieces.push(String::new()),
                '\\' => match chars.next() {
                    Some(c @ ('*' | '\\')) => pieces.last_mut().unwrap().push(c),
                    _ => return Err("in a wildcard pattern a backslash goes before * or another backslash only".into()),
                },
                c => pieces.last_mut().unwrap().push(c),
            }
        }
        if !strict {
            pieces.iter_mut().for_each(|p| p.make_ascii_lowercase());
        }
        Ok(Wild { pieces, strict })
    }

    /// Does the whole of `value` fit? The first piece starts it, the last
    /// one ends it, and each of the others is taken where it comes first.
    fn is_match(&self, value: &str) -> bool {
        let lower;
        let mut rest = if self.strict {
            value
        } else {
            lower = value.to_ascii_lowercase();
            &lower
        };
        let (first, more) = self.pieces.split_first().unwrap();
        let Some((last, middle)) = more.split_last() else { return rest == first };
        let Some(after) = rest.strip_prefix(first.as_str()) else { return false };
        let Some(between) = after.strip_suffix(last.as_str()) else { return false };
        rest = between;
        for piece in middle {
            let Some(at) = rest.find(piece.as_str()) else { return false };
            rest = &rest[at + piece.len()..];
        }
        true
    }
}

#[derive(Debug, Clone)]
enum Op {
    Eq(Lit),
    Ne(Lit),
    Contains(String),
    Matches(Regex),
    Wildcard(Wild),
    In(Vec<Lit>),
    /// `ip.src in $name`: the list's addresses as they were when the
    /// expression was compiled; `None` when no list had that name.
    InList(String, Option<Arc<IpSet>>),
    Lt(i64),
    Le(i64),
    Gt(i64),
    Ge(i64),
}

#[derive(Debug, Clone)]
enum Node {
    And(Box<Node>, Box<Node>),
    Or(Box<Node>, Box<Node>),
    Not(Box<Node>),
    Cmp(Val, Op),
    Truthy(Val),
}

/// A compiled expression. The empty expression matches every request.
#[derive(Debug, Clone)]
pub struct Expr(Option<Node>);

// ------------------------------------------------------------- lexing ----

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Str(String),
    Sym(&'static str),
    /// `$name`, a reference to an IP list.
    List(String),
}

fn lex(src: &str) -> Result<Vec<Tok>, String> {
    const SYMS: &[&str] = &["==", "!=", "<=", ">=", "&&", "||", "(", ")", "{", "}", "[", "]", ",", "~", "<", ">", "!"];
    let b = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    'outer: while i < b.len() {
        let c = b[i];
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'"' {
            let mut s = Vec::new();
            i += 1;
            loop {
                match b.get(i) {
                    None => return Err("unterminated string".into()),
                    Some(b'"') => break,
                    Some(b'\\') if i + 1 < b.len() => {
                        if !matches!(b[i + 1], b'"' | b'\\') {
                            s.push(b'\\'); // keep regex escapes like \d intact
                        }
                        s.push(b[i + 1]);
                        i += 2;
                    }
                    Some(&ch) => {
                        s.push(ch);
                        i += 1;
                    }
                }
            }
            i += 1;
            out.push(Tok::Str(String::from_utf8(s).map_err(|_| "invalid utf-8 in string")?));
            continue;
        }
        if c == b'$' {
            // the name is checked here, so that `$Office` is an error rather
            // than a reference that can never match
            let start = i + 1;
            i = start;
            while i < b.len() && (b[i].is_ascii_alphanumeric() || b[i] == b'_') {
                i += 1;
            }
            let name = &src[start..i];
            if !crate::lists::valid_name(name) {
                return Err(format!(
                    "'${name}' is not a list name: lowercase letters, digits and underscores, at most {} characters",
                    crate::lists::MAX_NAME
                ));
            }
            out.push(Tok::List(name.to_string()));
            continue;
        }
        for s in SYMS {
            if src[i..].starts_with(s) {
                out.push(Tok::Sym(s));
                i += s.len();
                continue 'outer;
            }
        }
        let start = i;
        while i < b.len() && (b[i].is_ascii_alphanumeric() || matches!(b[i], b'_' | b'.' | b':' | b'/' | b'-')) {
            i += 1;
        }
        if start == i {
            return Err(format!("unexpected character '{}'", &src[i..].chars().next().unwrap()));
        }
        out.push(Tok::Word(src[start..i].to_string()));
    }
    Ok(out)
}

// ------------------------------------------------------------ parsing ----

struct Parser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    /// What `$name` stands for.
    lists: &'a ListSets,
    /// How many `(` and `not` deep the parser is: bounded, since each level
    /// is a frame of recursion here and in evaluating, and a rule is parsed
    /// on every node whenever the snapshot is built, where a stack overflow
    /// would abort the process.
    depth: usize,
}

/// The deepest nesting of brackets and `not` an expression may have.
const MAX_DEPTH: usize = 64;
/// Most memory one compiled regex may take.
const MAX_REGEX: usize = 1 << 20;

/// What `pattern` takes compiled, in bytes, to the next power of two: the
/// smallest limit it compiles within. (Kept by pattern: an account's rules
/// are all asked about each time one is saved.)
fn regex_cost(pattern: &str) -> usize {
    static KNOWN: std::sync::Mutex<std::collections::BTreeMap<String, usize>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
    let known = || KNOWN.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(cost) = known().get(pattern) {
        return *cost;
    }
    let cost = measure_regex(pattern);
    let mut known = known();
    if known.len() >= 4096 {
        known.clear();
    }
    known.insert(pattern.to_string(), cost);
    cost
}

fn measure_regex(pattern: &str) -> usize {
    let mut limit = 1 << 13;
    while limit < MAX_REGEX && regex::RegexBuilder::new(pattern).size_limit(limit).build().is_err() {
        limit *= 2;
    }
    limit
}

fn parse_net(s: &str) -> Option<Lit> {
    let (addr, prefix) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p.parse::<u8>().ok()?)),
        None => (s, None),
    };
    let ip: IpAddr = addr.parse().ok()?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let prefix = prefix.unwrap_or(max);
    (prefix <= max).then_some(Lit::Net(ip, prefix))
}

impl Val {
    fn ty(&self) -> Ty {
        match self {
            Val::IpSrc => Ty::Ip,
            Val::Ssl | Val::CertVerified | Val::ApiSchemaViolation | Val::ApiFallthrough | Val::PasswordLeaked | Val::SignedUrlValid | Val::SignedUrlExpired | Val::AiCrawler => Ty::Bool,
            Val::StartsWith(..) | Val::EndsWith(..) => Ty::Bool,
            Val::Len(_) | Val::Asn | Val::Threat | Val::BotScore => Ty::Int,
            _ => Ty::Str,
        }
    }
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }
    fn next(&mut self) -> Option<Tok> {
        self.pos += 1;
        self.toks.get(self.pos - 1).cloned()
    }
    fn eat_sym(&mut self, s: &str) -> bool {
        let hit = matches!(self.peek(), Some(Tok::Sym(x)) if *x == s);
        self.pos += hit as usize;
        hit
    }
    fn eat_word(&mut self, w: &str) -> bool {
        let hit = matches!(self.peek(), Some(Tok::Word(x)) if x == w);
        self.pos += hit as usize;
        hit
    }
    fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.eat_sym(s) { Ok(()) } else { Err(format!("expected '{s}'")) }
    }
    fn string(&mut self) -> Result<String, String> {
        match self.next() {
            Some(Tok::Str(s)) => Ok(s),
            _ => Err("expected a quoted string".into()),
        }
    }

    fn nested(&mut self, inner: fn(&mut Self) -> Result<Node, String>) -> Result<Node, String> {
        if self.depth >= MAX_DEPTH {
            return Err(format!("expression nested more than {MAX_DEPTH} deep"));
        }
        self.depth += 1;
        let node = inner(self);
        self.depth -= 1;
        node
    }

    fn or(&mut self) -> Result<Node, String> {
        let mut left = self.and()?;
        while self.eat_word("or") || self.eat_sym("||") {
            left = Node::Or(Box::new(left), Box::new(self.and()?));
        }
        Ok(left)
    }

    fn and(&mut self) -> Result<Node, String> {
        let mut left = self.unary()?;
        while self.eat_word("and") || self.eat_sym("&&") {
            left = Node::And(Box::new(left), Box::new(self.unary()?));
        }
        Ok(left)
    }

    fn unary(&mut self) -> Result<Node, String> {
        if self.eat_word("not") || self.eat_sym("!") {
            let inner = self.nested(Self::unary)?;
            return Ok(Node::Not(Box::new(inner)));
        }
        if self.eat_sym("(") {
            let e = self.nested(Self::or)?;
            self.expect(")")?;
            return Ok(e);
        }
        let val = self.value()?;
        let ty = val.ty();
        // (what a path is compared with has its escapes in capitals, as the path has)
        let text = |s: String| if matches!(val, Val::Path) { capital_escapes(&s) } else { s };
        let op = match self.peek() {
            Some(Tok::Word(w)) => match w.as_str() {
                "eq" | "ne" | "contains" | "matches" | "wildcard" | "in" | "lt" | "le" | "gt" | "ge" => w.clone(),
                "strict" if matches!(self.toks.get(self.pos + 1), Some(Tok::Word(next)) if next == "wildcard") => {
                    self.pos += 1;
                    "strict wildcard".into()
                }
                _ => String::new(),
            },
            Some(Tok::Sym(s @ ("==" | "!=" | "~" | "<" | "<=" | ">" | ">="))) => s.to_string(),
            _ => String::new(),
        };
        if op.is_empty() {
            return if ty == Ty::Bool { Ok(Node::Truthy(val)) } else { Err("expected a comparison operator".into()) };
        }
        self.pos += 1;
        let op = match op.as_str() {
            "eq" | "==" => Op::Eq(self.literal(ty)?.text(text)),
            "ne" | "!=" => Op::Ne(self.literal(ty)?.text(text)),
            "contains" if ty == Ty::Str => Op::Contains(text(self.string()?)),
            "matches" | "~" if ty == Ty::Str => {
                let pattern = self.string()?;
                // (the smaller cache changes nothing it matches, only what it may hold in memory while it does)
                let re = regex::RegexBuilder::new(&pattern).size_limit(MAX_REGEX).dfa_size_limit(1 << 18).build();
                Op::Matches(re.map_err(|e| format!("invalid regex: {e}"))?)
            }
            "wildcard" | "strict wildcard" if ty == Ty::Str => Op::Wildcard(Wild::parse(&text(self.string()?), op != "wildcard")?),
            "in" if matches!(self.peek(), Some(Tok::List(_))) => {
                let Some(Tok::List(name)) = self.next() else { unreachable!() };
                if ty != Ty::Ip {
                    return Err(format!("${name} is an IP list: it can only follow ip.src in"));
                }
                let set = self.lists.get(&name).cloned();
                Op::InList(name, set)
            }
            "in" => {
                self.expect("{")?;
                let mut items = Vec::new();
                while !self.eat_sym("}") {
                    items.push(self.literal(ty)?.text(text));
                    self.eat_sym(",");
                }
                Op::In(items)
            }
            "lt" | "<" | "le" | "<=" | "gt" | ">" | "ge" | ">=" if ty == Ty::Int => {
                let Lit::Int(n) = self.literal(Ty::Int)? else { unreachable!() };
                match op.as_str() {
                    "lt" | "<" => Op::Lt(n),
                    "le" | "<=" => Op::Le(n),
                    "gt" | ">" => Op::Gt(n),
                    _ => Op::Ge(n),
                }
            }
            other => return Err(format!("operator '{other}' cannot be applied to this field")),
        };
        Ok(Node::Cmp(val, op))
    }

    fn literal(&mut self, ty: Ty) -> Result<Lit, String> {
        match (ty, self.next()) {
            (Ty::Str, Some(Tok::Str(s))) => Ok(Lit::Str(s)),
            (Ty::Int, Some(Tok::Word(w))) => w.parse().map(Lit::Int).map_err(|_| format!("'{w}' is not an integer")),
            (Ty::Ip, Some(Tok::Word(w))) => parse_net(&w).ok_or(format!("'{w}' is not an IP address or CIDR")),
            (Ty::Bool, _) => Err("boolean fields cannot be compared; use them directly".into()),
            (Ty::Str, _) => Err("expected a quoted string".into()),
            _ => Err("expected a value".into()),
        }
    }

    fn value(&mut self) -> Result<Val, String> {
        let word = match self.next() {
            Some(Tok::Word(w)) => w,
            other => return Err(format!("expected a field name, found {other:?}")),
        };
        if self.eat_sym("(") {
            let arg = Box::new(self.value()?);
            let need_str = |v: &Val| if v.ty() == Ty::Str { Ok(()) } else { Err(format!("{word}() needs a string")) };
            need_str(&arg)?;
            let v = match word.as_str() {
                "lower" => Val::Lower(arg),
                "upper" => Val::Upper(arg),
                "url_decode" => Val::UrlDecode(arg),
                "len" => Val::Len(arg),
                "starts_with" | "ends_with" => {
                    self.expect(",")?;
                    let s = self.string()?;
                    let s = if matches!(*arg, Val::Path) { capital_escapes(&s) } else { s };
                    if word == "starts_with" { Val::StartsWith(arg, s) } else { Val::EndsWith(arg, s) }
                }
                _ => return Err(format!("unknown function '{word}'")),
            };
            self.expect(")")?;
            return Ok(v);
        }
        Ok(match word.as_str() {
            "http.host" => Val::Host,
            "http.request.uri" => Val::Uri,
            "http.request.full_uri" => Val::FullUri,
            "http.request.uri.path" => Val::Path,
            "raw.http.request.uri" => Val::RawUri,
            "raw.http.request.full_uri" => Val::RawFullUri,
            "raw.http.request.uri.path" => Val::RawPath,
            "http.request.uri.query" => Val::Query,
            "http.request.method" => Val::Method,
            "http.user_agent" => Val::Header("user-agent".into()),
            "http.referer" => Val::Header("referer".into()),
            "http.cookie" => Val::Header("cookie".into()),
            "http.x_forwarded_for" => Val::Header("x-forwarded-for".into()),
            "http.request.headers" => {
                self.expect("[")?;
                let name = self.string()?.to_ascii_lowercase();
                self.expect("]")?;
                Val::Header(name)
            }
            "ip.src" => Val::IpSrc,
            "ip.geoip.country" | "ip.src.country" => Val::Country,
            "ip.geoip.continent" | "ip.src.continent" => Val::Continent,
            "ip.geoip.asnum" | "ip.src.asnum" => Val::Asn,
            "ip.geoip.as_org" => Val::AsOrg,
            "fcf.ja4" | "cf.bot_management.ja4" => Val::Ja4,
            "fcf.threat_score" | "cf.threat_score" | "ip.threat_score" => Val::Threat,
            "fcf.bot_score" | "cf.bot_management.score" => Val::BotScore,
            "ssl" => Val::Ssl,
            "cf.tls_client_auth.cert_verified" | "fcf.client_cert_verified" => Val::CertVerified,
            "cf.api_gateway.request_violates_schema" => Val::ApiSchemaViolation,
            "cf.api_gateway.fallthrough_detected" => Val::ApiFallthrough,
            "cf.waf.credential_check.password_leaked" => Val::PasswordLeaked,
            "fcf.signed_url.valid" => Val::SignedUrlValid,
            "fcf.signed_url.expired" => Val::SignedUrlExpired,
            "fcf.bot.ai_crawler" => Val::AiCrawler,
            "fcf.bot.ai_crawler.purpose" => Val::AiPurpose,
            _ => return Err(format!("unknown field '{word}'")),
        })
    }
}

// --------------------------------------------------------- evaluation ----

enum V<'a> {
    S(Cow<'a, str>),
    I(i64),
    Ip(Option<IpAddr>),
    B(bool),
}

pub fn url_decode(s: &str) -> String {
    let plus = s.replace('+', " ");
    percent_encoding::percent_decode_str(&plus).decode_utf8_lossy().into_owned()
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    fn bits(ip: IpAddr) -> (u128, bool) {
        match ip {
            IpAddr::V4(a) => (u32::from(a) as u128, true),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                Some(m) => (u32::from(m) as u128, true),
                None => (u128::from(a), false),
            },
        }
    }
    let ((a, a4), (b, b4)) = (bits(ip), bits(net));
    if a4 != b4 {
        return false;
    }
    let width: u32 = if a4 { 32 } else { 128 };
    let shift = width - (prefix as u32).min(width);
    if shift >= 128 { true } else { (a >> shift) == (b >> shift) }
}

fn lit_eq(v: &V, lit: &Lit) -> bool {
    match (v, lit) {
        (V::S(s), Lit::Str(l)) => s == l,
        (V::I(i), Lit::Int(l)) => i == l,
        (V::Ip(Some(ip)), Lit::Net(net, prefix)) => in_net(*ip, *net, *prefix),
        _ => false,
    }
}

impl Val {
    fn eval<'a>(&self, r: &'a ReqInfo) -> V<'a> {
        let s = |v: &Val| match v.eval(r) {
            V::S(s) => s,
            _ => Cow::Borrowed(""),
        };
        match self {
            Val::Host => V::S(Cow::Borrowed(&r.host)),
            Val::Path => V::S(r.rule_path()),
            Val::RawPath => V::S(Cow::Borrowed(&r.path)),
            Val::Query => V::S(Cow::Borrowed(&r.query)),
            Val::Method => V::S(Cow::Borrowed(&r.method)),
            Val::Uri => V::S(Cow::Owned(with_query(&r.rule_path(), &r.query))),
            Val::RawUri => V::S(Cow::Owned(r.uri())),
            Val::FullUri | Val::RawFullUri => {
                let scheme = if r.ssl { "https" } else { "http" };
                let uri = if matches!(self, Val::FullUri) { with_query(&r.rule_path(), &r.query) } else { r.uri() };
                V::S(Cow::Owned(format!("{scheme}://{}{uri}", r.host)))
            }
            Val::Header(name) => {
                let mut it = r.headers.iter().filter(|(n, _)| n == name).map(|(_, v)| v.as_str());
                match (it.next(), it.next()) {
                    (None, _) => V::S(Cow::Borrowed("")),
                    (Some(a), None) => V::S(Cow::Borrowed(a)),
                    (Some(a), Some(b)) => V::S(Cow::Owned(
                        [a, b].into_iter().chain(it).collect::<Vec<_>>().join(", "),
                    )),
                }
            }
            Val::IpSrc => V::Ip(r.ip),
            Val::Country => V::S(Cow::Borrowed(&r.country)),
            Val::Continent => V::S(Cow::Borrowed(&r.continent)),
            Val::Asn => V::I(r.asn),
            Val::Threat => V::I(r.threat),
            Val::BotScore => V::I(r.bot_score),
            Val::AsOrg => V::S(Cow::Borrowed(&r.as_org)),
            Val::Ja4 => V::S(Cow::Borrowed(&r.ja4)),
            Val::Ssl => V::B(r.ssl),
            Val::CertVerified => V::B(r.client_cert_verified),
            Val::ApiSchemaViolation => V::B(r.api_gateway.violates_schema),
            Val::ApiFallthrough => V::B(r.api_gateway.fallthrough),
            Val::PasswordLeaked => V::B(r.password_leaked),
            Val::SignedUrlValid => V::B(r.signed_url.valid),
            Val::SignedUrlExpired => V::B(r.signed_url.expired),
            Val::AiCrawler => V::B(r.ai_crawler.is_some()),
            Val::AiPurpose => V::S(Cow::Borrowed(r.ai_crawler.map(|c| c.purpose.name()).unwrap_or(""))),
            Val::Lower(v) => V::S(Cow::Owned(s(v).to_lowercase())),
            Val::Upper(v) => V::S(Cow::Owned(s(v).to_uppercase())),
            Val::UrlDecode(v) => V::S(Cow::Owned(url_decode(&s(v)))),
            Val::Len(v) => V::I(s(v).len() as i64),
            Val::StartsWith(v, p) => V::B(s(v).starts_with(p.as_str())),
            Val::EndsWith(v, p) => V::B(s(v).ends_with(p.as_str())),
        }
    }
}

impl Node {
    fn eval(&self, r: &ReqInfo) -> bool {
        match self {
            Node::And(a, b) => a.eval(r) && b.eval(r),
            Node::Or(a, b) => a.eval(r) || b.eval(r),
            Node::Not(a) => !a.eval(r),
            Node::Truthy(v) => matches!(v.eval(r), V::B(true)),
            Node::Cmp(v, op) => {
                let v = v.eval(r);
                match (op, &v) {
                    (Op::Eq(l), _) => lit_eq(&v, l),
                    (Op::Ne(l), _) => !lit_eq(&v, l),
                    (Op::In(ls), _) => ls.iter().any(|l| lit_eq(&v, l)),
                    (Op::InList(_, set), V::Ip(Some(ip))) => set.as_ref().is_some_and(|s| s.contains(*ip)),
                    (Op::Contains(n), V::S(s)) => s.contains(n.as_str()),
                    (Op::Matches(re), V::S(s)) => re.is_match(s),
                    (Op::Wildcard(w), V::S(s)) => w.is_match(s),
                    (Op::Lt(n), V::I(i)) => i < n,
                    (Op::Le(n), V::I(i)) => i <= n,
                    (Op::Gt(n), V::I(i)) => i > n,
                    (Op::Ge(n), V::I(i)) => i >= n,
                    _ => false,
                }
            }
        }
    }
}

impl Node {
    /// The IP lists this node names, in order, possibly more than once.
    fn lists<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Node::And(a, b) | Node::Or(a, b) => {
                a.lists(out);
                b.lists(out);
            }
            Node::Not(a) => a.lists(out),
            Node::Cmp(_, Op::InList(name, _)) => out.push(name),
            Node::Cmp(..) | Node::Truthy(_) => {}
        }
    }

    /// See [`Expr::regexes`].
    fn regexes<'a>(&'a self, out: &mut Vec<&'a str>) {
        match self {
            Node::And(a, b) | Node::Or(a, b) => {
                a.regexes(out);
                b.regexes(out);
            }
            Node::Not(a) => a.regexes(out),
            Node::Cmp(_, Op::Matches(re)) => out.push(re.as_str()),
            Node::Cmp(..) | Node::Truthy(_) => {}
        }
    }

    /// See [`Expr::literal_stars`].
    fn stars<'a>(&'a self, out: &mut Vec<&'a str>) {
        fn note<'a>(s: &'a str, out: &mut Vec<&'a str>) {
            if s.contains('*') && !out.contains(&s) {
                out.push(s);
            }
        }
        match self {
            Node::And(a, b) | Node::Or(a, b) => {
                a.stars(out);
                b.stars(out);
            }
            Node::Not(a) => a.stars(out),
            Node::Cmp(_, Op::Eq(Lit::Str(s)) | Op::Ne(Lit::Str(s)) | Op::Contains(s)) => note(s, out),
            Node::Cmp(_, Op::In(items)) => items.iter().for_each(|l| if let Lit::Str(s) = l { note(s, out) }),
            Node::Truthy(Val::StartsWith(_, s) | Val::EndsWith(_, s)) => note(s, out),
            Node::Cmp(..) | Node::Truthy(_) => {}
        }
    }
}

impl Expr {
    /// Parse without IP lists: every `$name` is taken as naming no list, so
    /// it matches no address. Good for checking what was written; the edge
    /// compiles with [`Expr::parse_with`].
    pub fn parse(src: &str) -> Result<Expr, String> {
        Expr::parse_with(src, &ListSets::new())
    }

    /// Parse, resolving `$name` against `lists` as they are now. A list that
    /// changes later is not seen by this expression: the snapshot is built,
    /// and its rules compiled, again then.
    pub fn parse_with(src: &str, lists: &ListSets) -> Result<Expr, String> {
        if src.len() > 4096 {
            return Err("expression exceeds 4096 characters".into());
        }
        let toks = lex(src)?;
        if toks.is_empty() {
            return Ok(Expr(None));
        }
        let mut p = Parser { toks, pos: 0, lists, depth: 0 };
        let node = p.or()?;
        if p.pos != p.toks.len() {
            return Err(format!("unexpected token {:?}", p.toks[p.pos]));
        }
        Ok(Expr(Some(node)))
    }

    pub fn matches(&self, r: &ReqInfo) -> bool {
        self.0.as_ref().is_none_or(|n| n.eval(r))
    }

    /// The texts with a `*` that are compared as they are written (`eq`,
    /// `ne`, `in`, `contains`, `starts_with`, `ends_with`), where it stands
    /// for itself: more often than not a rule that matches nothing.
    pub fn literal_stars(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(n) = &self.0 {
            n.stars(&mut out);
        }
        out
    }

    /// How many regexes (`matches`) the expression holds, and what they take
    /// compiled, in bytes (see [`regex_cost`]). Every node holds them
    /// compiled for as long as the rule is there, and compiles them again at
    /// each change of the configuration.
    pub fn regexes(&self) -> (usize, usize) {
        let mut out = Vec::new();
        if let Some(n) = &self.0 {
            n.regexes(&mut out);
        }
        (out.len(), out.into_iter().map(regex_cost).sum())
    }

    /// The names of the IP lists the expression uses, sorted, each once.
    pub fn lists(&self) -> Vec<&str> {
        let mut out = Vec::new();
        if let Some(n) = &self.0 {
            n.lists(&mut out);
        }
        out.sort_unstable();
        out.dedup();
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_wildcard_matches_the_whole_value_and_eq_takes_an_asterisk_for_itself() {
        let at = |src: &str, path: &str| Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}")).matches(&ReqInfo { path: path.into(), ..Default::default() });
        // the rule this is for: written with eq, it never matched anything
        assert!(!at(r#"http.request.uri.path eq "/api/rpc2/*""#, "/api/rpc2/x"));
        assert!(at(r#"http.request.uri.path eq "/api/rpc2/*""#, "/api/rpc2/*"));
        let rpc = r#"http.request.uri.path wildcard "/api/rpc2/*""#;
        for (path, hit) in [("/api/rpc2/", true), ("/api/rpc2/a/b", true), ("/API/Rpc2/a", true), ("/api/rpc2", false), ("/x/api/rpc2/a", false)] {
            assert_eq!(at(rpc, path), hit, "{path}");
        }
        assert!(!at(r#"http.request.uri.path strict wildcard "/api/*""#, "/API/x") && at(r#"http.request.uri.path strict wildcard "/api/*""#, "/api/x"));
        for (pattern, path, hit) in [
            ("*", "", true),
            ("*", "/a", true),
            ("/a", "/a", true),
            ("/a", "/ab", false),
            ("", "", true),
            ("", "/", false),
            ("/a*a", "/a", false),
            ("/a*a", "/aa", true),
            ("/*/x/*.js", "/a/x/b.js", true),
            ("/*/x/*.js", "/a/y/b.js", false),
            ("*ab*ab*", "/abab", true),
            ("*ab*ab*", "/aba", false),
            ("/*.php", "/a.php/b.php", true),
            (r"/a\\*b", "/a*b", true),
            (r"/a\\*b", "/axb", false),
            (r"/a\*b", "/a*b", true),
            (r"/a\\\\*", r"/a\x", true),
            ("/搜*/页", "/搜索/页", true),
        ] {
            assert_eq!(at(&format!("raw.http.request.uri.path wildcard \"{pattern}\""), path), hit, "{pattern} on {path}");
        }
        assert!(at(r#"not http.request.uri.path wildcard "/a/*" and http.request.uri.path strict wildcard "/b/*""#, "/b/c"));
        for bad in [
            r#"http.request.uri.path wildcard "/a/**""#,
            r#"http.request.uri.path wildcard "/a\d""#,
            r#"http.request.uri.path wildcard"#,
            r#"http.request.uri.path strict "/a""#,
            r#"http.request.uri.path strict eq "/a""#,
            r#"ip.src wildcard "10.*""#,
            r#"fcf.bot_score wildcard "1*""#,
        ] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
        // a long value and a pattern that backtracking would choke on
        let long = format!("/{}", "a".repeat(20_000));
        assert!(!at(&format!("http.request.uri.path wildcard \"{}b\"", "*a".repeat(200)), &long));
    }

    #[test]
    fn asterisks_that_stand_for_themselves_are_found() {
        let stars = |src: &str| Expr::parse(src).unwrap().literal_stars().into_iter().map(String::from).collect::<Vec<_>>();
        assert_eq!(stars(r#"http.host eq "a.example" and http.request.uri.path eq "/api/rpc2/*""#), ["/api/rpc2/*"]);
        assert_eq!(stars(r#"http.request.uri.path in {"/a/*" "/b"} or not starts_with(http.request.uri.path, "/c/*") or http.host contains "*.x" or http.host ne "/a/*""#), ["/a/*", "/c/*", "*.x"]);
        assert!(stars(r#"http.request.uri.path wildcard "/a/*" or http.request.uri.path matches "^/a.*" or http.host eq "x" or ssl"#).is_empty());
        assert!(stars("").is_empty());
    }

    #[test]
    fn deep_nesting_is_refused_not_a_stack_overflow() {
        // run on the 2 MiB stack of the blocking threads that validate rules
        let worker = std::thread::Builder::new().stack_size(2 << 20).spawn(|| {
            let deep = format!("{}ssl{}", "(".repeat(2000), ")".repeat(2000));
            assert!(Expr::parse(&deep).unwrap_err().contains("nested"));
            assert!(Expr::parse(&format!("{}ssl", "not ".repeat(1000))).unwrap_err().contains("nested"));
            assert!(Expr::parse(&format!("{}ssl", "!".repeat(4000))).unwrap_err().contains("nested"));
            // ordinary depth is fine, and a long flat chain is not nesting
            assert!(Expr::parse(&format!("{}ssl{}", "(".repeat(MAX_DEPTH - 1), ")".repeat(MAX_DEPTH - 1))).is_ok());
            assert!(Expr::parse(&vec!["ssl"; 400].join(" and ")).is_ok());
        });
        worker.unwrap().join().unwrap();
    }

    fn req() -> ReqInfo {
        ReqInfo {
            ip: Some("10.1.2.3".parse().unwrap()),
            ssl: true,
            method: "POST".into(),
            host: "www.example.com".into(),
            path: "/Admin/login.php".into(),
            query: "q=a%20b&x=1".into(),
            headers: vec![("user-agent".into(), "curl/8.0".into()), ("x-api-key".into(), "secret".into())],
            country: "CN".into(),
            continent: "AS".into(),
            asn: 4134,
            as_org: "chinanet".into(),
            ..Default::default()
        }
    }

    fn m(src: &str) -> bool {
        Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}")).matches(&req())
    }

    #[test]
    fn evaluates() {
        assert!(m(""));
        assert!(m(r#"http.host eq "www.example.com""#));
        assert!(m(r#"(http.request.uri.path contains "/Admin" and http.request.method == "POST")"#));
        assert!(!m(r#"http.request.uri.path contains "/admin""#));
        assert!(m(r#"lower(http.request.uri.path) contains "/admin""#));
        assert!(m(r#"ip.src in {192.0.2.1 10.0.0.0/8}"#));
        assert!(m(r#"ip.src eq 10.1.2.3 and ip.src ne 10.1.2.4"#));
        assert!(!m(r#"ip.src in {2001:db8::/32, 192.168.0.0/16}"#));
        assert!(m(r#"http.user_agent matches "^curl/\d+" or http.host eq "x""#));
        assert!(m(r#"not http.request.method in {"GET" "HEAD"}"#));
        assert!(m(r#"ssl && ends_with(http.request.uri.path, ".php")"#));
        assert!(m(r#"!starts_with(http.host, "api.")"#));
        assert!(m(r#"http.request.headers["X-Api-Key"] eq "secret""#));
        assert!(m(r#"url_decode(http.request.uri.query) contains "a b""#));
        assert!(m(r#"len(http.request.uri.query) gt 5 and len(http.referer) == 0"#));
        assert!(m(r#"http.request.full_uri eq "https://www.example.com/Admin/login.php?q=a%20b&x=1""#));
        assert!(m(r#"ip.geoip.country in {"CN" "HK"} and ip.geoip.asnum eq 4134 and ip.geoip.as_org contains "chinanet""#));
        assert!(!m(r#"ip.geoip.continent ne "AS" or ip.geoip.asnum in {9808 4837}"#));
        // precedence: and binds tighter than or
        assert!(m(r#"http.host eq "nope" and ssl or http.request.method eq "POST""#));
    }

    #[test]
    fn a_path_is_compared_in_its_normal_form() {
        let at = |src: &str, path: &str| Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}")).matches(&ReqInfo { path: path.into(), host: "a.test".into(), query: "q=1".into(), ..Default::default() });
        for path in ["/admin/x", "/%61dmin/x", "/%61%64min/%78", "//admin/x", "/admin//x", "/\\admin\\x", "///%61dmin/x"] {
            assert!(at(r#"starts_with(http.request.uri.path, "/admin/")"#, path), "{path}");
            assert!(at(r#"http.request.uri.path eq "/admin/x""#, path), "{path}");
            assert!(at(r#"http.request.uri.path in {"/admin/x"}"#, path), "{path}");
            assert!(at(r#"http.request.uri.path wildcard "/admin/*""#, path), "{path}");
            assert!(at(r#"http.request.uri.path matches "^/admin/x$""#, path), "{path}");
            assert!(at(r#"http.request.uri eq "/admin/x?q=1""#, path), "{path}");
            assert!(at(r#"http.request.full_uri eq "http://a.test/admin/x?q=1""#, path), "{path}");
            assert!(!at(r#"not http.request.uri.path eq "/admin/x""#, path), "{path}");
        }
        // a slash or a percent sign that stands in a name is no other spelling of a path
        assert!(!at(r#"http.request.uri.path eq "/a/b""#, "/a%2Fb"));
        assert!(at(r#"http.request.uri.path contains "%""#, "/a%2fb"));
        assert!(!at(r#"http.request.uri.path eq "/admin""#, "/Admin"), "case is kept");
        // escapes are the same in either case, in the rule and in the request
        for path in ["/%e4%bd%a0", "/%E4%BD%A0"] {
            assert!(at(r#"http.request.uri.path eq "/%e4%bd%a0""#, path) && at(r#"starts_with(http.request.uri.path, "/%E4%bd")"#, path));
        }
        // what the visitor sent is there too
        assert!(at(r#"raw.http.request.uri.path contains "//""#, "//admin") && !at(r#"http.request.uri.path contains "//""#, "//admin"));
        assert!(at(r#"raw.http.request.uri eq "/%61?q=1" and raw.http.request.full_uri eq "http://a.test/%61?q=1""#, "/%61"));
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            "http.host",
            "http.host eq 5",
            "ip.src eq \"1.2.3.4\"",
            "ip.src contains \"1\"",
            "ip.geoip.city eq \"x\"",
            "http.host matches \"(\"",
            "(ssl",
            "ssl eq true",
            "http.host eq \"a\" garbage",
            "len(http.host) contains \"a\"",
        ] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_bot_score_is_a_number_under_either_name() {
        let at = |src: &str, score: i64| {
            let e = Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            e.matches(&ReqInfo { bot_score: score, ..req() })
        };
        assert!(at("fcf.bot_score lt 30", 12));
        assert!(!at("fcf.bot_score lt 30", 30));
        assert!(at("cf.bot_management.score lt 30", 1));
        assert!(!at("cf.bot_management.score lt 30", 99));
        assert!(at("fcf.bot_score ge 30 and fcf.bot_score le 70", 50));
        assert!(at("cf.bot_management.score in {1 2 3}", 2));
        assert!(at(r#"fcf.bot_score lt 30 and not http.request.uri.path contains "/robots.txt""#, 5));
        for bad in ["fcf.bot_score eq \"1\"", "fcf.bot_score contains \"1\"", "fcf.bot_score", "cf.bot_management.scores lt 30", "fcf.bot_score lt"] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_verified_client_certificate_is_a_boolean_under_either_name() {
        let at = |src: &str, verified: bool| {
            let e = Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            e.matches(&ReqInfo { client_cert_verified: verified, ..req() })
        };
        assert!(at("cf.tls_client_auth.cert_verified", true));
        assert!(!at("cf.tls_client_auth.cert_verified", false));
        assert!(at("not fcf.client_cert_verified", false));
        assert!(at(r#"not cf.tls_client_auth.cert_verified and http.request.uri.path contains "/Admin""#, false));
        assert!(!req().client_cert_verified, "unknown means not verified");
        for bad in ["cf.tls_client_auth.cert_verified eq true", "cf.tls_client_auth.cert_verified eq \"1\"", "cf.tls_client_auth.cert_verified contains \"x\"", "cf.tls_client_auth.verified"] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_api_gateway_fields_are_booleans_of_what_api_shield_found() {
        use crate::edge::apishield::Outcome;
        let at = |src: &str, violates_schema: bool, fallthrough: bool| {
            let e = Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            e.matches(&ReqInfo { api_gateway: Outcome { violates_schema, fallthrough, ..Default::default() }, ..req() })
        };
        assert!(at("cf.api_gateway.request_violates_schema", true, false));
        assert!(!at("cf.api_gateway.request_violates_schema", false, true));
        assert!(at("cf.api_gateway.fallthrough_detected", false, true));
        assert!(at(r#"cf.api_gateway.fallthrough_detected and http.request.uri.path contains "/Admin""#, false, true));
        assert!(at("not cf.api_gateway.request_violates_schema and not cf.api_gateway.fallthrough_detected", false, false));
        assert_eq!(req().api_gateway, Outcome::default(), "a request API Shield did not look at is neither");
        for bad in ["cf.api_gateway.request_violates_schema eq true", "cf.api_gateway.fallthrough_detected contains \"x\"", "cf.api_gateway.violates_schema", "cf.api_gateway"] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_leaked_password_field_is_a_boolean_and_its_neighbours_are_unknown() {
        let at = |src: &str, password_leaked: bool| {
            let e = Expr::parse(src).unwrap_or_else(|e| panic!("{src}: {e}"));
            e.matches(&ReqInfo { password_leaked, ..req() })
        };
        assert!(at("cf.waf.credential_check.password_leaked", true));
        assert!(!at("cf.waf.credential_check.password_leaked", false));
        assert!(at("not cf.waf.credential_check.password_leaked", false));
        assert!(at(r#"cf.waf.credential_check.password_leaked and http.request.uri.path contains "/Admin""#, true));
        assert!(!req().password_leaked, "a request nobody checked is not leaked");
        // fields fucf cannot compute are refused rather than always false
        for bad in [
            "cf.waf.credential_check.password_leaked eq true",
            "cf.waf.credential_check.password_leaked contains \"x\"",
            "cf.waf.credential_check.username_and_password_leaked",
            "cf.waf.credential_check.username_leaked",
            "cf.waf.credential_check.username_password_similar",
            "cf.waf.credential_check",
        ] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_signed_url_fields_are_booleans_of_what_the_signature_proved() {
        use crate::edge::signedurl::Outcome;
        let at = |src: &str, valid: bool, expired: bool| {
            let e = Expr::parse(src).unwrap_or_else(|err| panic!("{src}: {err}"));
            e.matches(&ReqInfo { signed_url: Outcome { valid, expired }, ..req() })
        };
        assert!(at("fcf.signed_url.valid", true, false));
        assert!(!at("fcf.signed_url.valid", false, true));
        assert!(at("fcf.signed_url.expired", false, true));
        assert!(!at("fcf.signed_url.expired", false, false));
        assert!(at(r#"not fcf.signed_url.valid and starts_with(http.request.uri.path, "/Admin")"#, false, false));
        assert!(!at(r#"not fcf.signed_url.valid and starts_with(http.request.uri.path, "/Admin")"#, true, false));
        assert_eq!(req().signed_url, Outcome::default(), "a request nobody checked is not signed");
        for bad in ["fcf.signed_url.valid eq true", "fcf.signed_url.expired contains \"x\"", "fcf.signed_url", "fcf.signed_url.key"] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    #[test]
    fn the_ai_crawler_fields_say_whether_and_why_an_ai_crawler_asked() {
        let at = |src: &str, ua: &str| {
            let e = Expr::parse(src).unwrap_or_else(|err| panic!("{src}: {err}"));
            e.matches(&ReqInfo { ai_crawler: crate::edge::aibots::detect(ua, 0, false), ..req() })
        };
        assert!(at("fcf.bot.ai_crawler", "Mozilla/5.0 (compatible; GPTBot/1.2)"));
        assert!(!at("fcf.bot.ai_crawler", "Mozilla/5.0 (compatible; Googlebot/2.1)"));
        assert!(at("not fcf.bot.ai_crawler", "Mozilla/5.0"));
        assert!(at(r#"fcf.bot.ai_crawler.purpose eq "training""#, "CCBot/2.0"));
        assert!(at(r#"fcf.bot.ai_crawler.purpose eq "assistant""#, "ChatGPT-User/1.0"));
        assert!(at(r#"fcf.bot.ai_crawler.purpose in {"search" "assistant"}"#, "PerplexityBot/1.0"));
        assert!(at(r#"fcf.bot.ai_crawler.purpose eq """#, "Mozilla/5.0"));
        assert!(at(r#"fcf.bot.ai_crawler and not starts_with(http.request.uri.path, "/blog/")"#, "ClaudeBot/1.0"));
        assert!(req().ai_crawler.is_none(), "a request nobody looked at is no crawler");
        for bad in ["fcf.bot.ai_crawler eq true", "fcf.bot.ai_crawler contains \"x\"", "fcf.bot", "fcf.bot.ai_crawlers", "fcf.bot.ai_crawler.purpose", "fcf.bot.ai_crawler.purpose lt 3"] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
    }

    /// Lists by name, each holding the given (normalized) items.
    fn lists(of: &[(&str, &[&str])]) -> ListSets {
        let list = |(name, items): &(&str, &[&str])| crate::lists::IpList {
            id: name.to_string(),
            name: name.to_string(),
            description: String::new(),
            items: items
                .iter()
                .map(|ip| crate::lists::ListItem { id: ip.to_string(), ip: ip.to_string(), comment: String::new(), created_on: String::new(), modified_on: String::new() })
                .collect(),
            created_on: String::new(),
            modified_on: String::new(),
            sync: Default::default(),
        };
        crate::lists::sets(&of.iter().map(list).collect::<Vec<_>>())
    }

    #[test]
    fn ip_lists_are_named_with_a_dollar_and_resolved_when_compiled() {
        let sets = lists(&[("office", &["203.0.113.0/24", "2001:db8::/48"]), ("empty", &[]), ("one", &["192.0.2.1"])]);
        let at = |src: &str, ip: &str| {
            let e = Expr::parse_with(src, &sets).unwrap_or_else(|e| panic!("{src}: {e}"));
            e.matches(&ReqInfo { ip: Some(ip.parse().unwrap()), ..req() })
        };
        assert!(at("ip.src in $office", "203.0.113.23"));
        assert!(at("ip.src in $office", "2001:db8::ffff:1"));
        assert!(at("ip.src in $office", "::ffff:203.0.113.99"));
        assert!(!at("ip.src in $office", "192.0.2.1"));
        assert!(!at("ip.src in $office", "2001:db8:1::1"));
        assert!(at("ip.src in $one", "192.0.2.1") && !at("ip.src in $one", "192.0.2.2"));
        assert!(!at("ip.src in $empty", "192.0.2.1"));
        assert!(!at("ip.src in $nowhere", "192.0.2.1"), "a name with no list matches no address");
        assert!(at("not ip.src in $nowhere", "192.0.2.1"));
        assert!(at(r#"(ip.src in $one or ip.src in $office) and http.host eq "www.example.com""#, "203.0.113.1"));
        assert!(at("!(ip.src in $office)", "198.51.100.1"));
        assert!(at("ip.src in $office && ip.src in {203.0.113.0/25}", "203.0.113.9"), "sets written out still work beside lists");
        let no_ip = ReqInfo { ip: None, ..req() };
        assert!(!Expr::parse_with("ip.src in $office", &sets).unwrap().matches(&no_ip), "no address, no match");

        // parsed without lists, the same expression names the list and matches nothing
        let bare = Expr::parse("ip.src in $office or ip.src in $one and ip.src in $office").unwrap();
        assert_eq!(bare.lists(), ["office", "one"]);
        assert!(!bare.matches(&ReqInfo { ip: Some("203.0.113.23".parse().unwrap()), ..req() }));
        assert!(Expr::parse(r#"http.request.uri.path contains "$office""#).unwrap().lists().is_empty(), "a string is not a list");
        assert!(Expr::parse("").unwrap().lists().is_empty());
    }

    #[test]
    fn ip_lists_go_with_ip_src_in_only() {
        for bad in [
            "ip.src in $Office",
            "ip.src in $",
            "ip.src in $office-2",
            "ip.src in $office.x",
            "ip.src in {$office}",
            "ip.src eq $office",
            "ip.src ne $office",
            r#"http.host in $office"#,
            "ip.geoip.asnum in $office",
            "$office",
            "ip.src in $office $one",
            &format!("ip.src in ${}", "x".repeat(crate::lists::MAX_NAME + 1)),
        ] {
            assert!(Expr::parse(bad).is_err(), "{bad} should fail");
        }
        let e = Expr::parse("ip.src in $Office").unwrap_err();
        assert!(e.contains("lowercase"), "{e}");
        let e = Expr::parse("http.host in $office").unwrap_err();
        assert!(e.contains("ip.src"), "{e}");
        assert!(Expr::parse(&format!("ip.src in ${}", "x".repeat(crate::lists::MAX_NAME))).is_ok());
    }

    /// The panel's visual editor (the rule builder in src/panel.html) writes
    /// every field with every operator it offers as in this file, which its
    /// own test (scripts/ui/rule-builder.test.mjs) keeps up to date; each line
    /// must be a rule the edge takes, and mean what the editor says it means.
    #[test]
    fn the_panels_editor_writes_what_the_edge_parses() {
        let samples = include_str!("../scripts/ui/rule-builder-samples.txt");
        let lines: Vec<&str> = samples.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        assert!(lines.len() > 200, "{}", lines.len());
        for l in &lines {
            Expr::parse(l).unwrap_or_else(|e| panic!("the editor wrote {l}: {e}"));
        }
        // its negations and functions, on the request of these tests (path /Admin/login.php, curl, CN, 4134)
        assert!(m(r#"starts_with(lower(http.request.uri.path), "/admin")"#));
        assert!(!m(r#"not starts_with(lower(http.request.uri.path), "/admin")"#));
        assert!(m(r#"not ends_with(http.request.uri.path, ".asp") and ends_with(http.request.uri.path, ".php")"#));
        assert!(m(r#"not http.request.uri.path contains "/admin" and http.request.uri.path contains "/Admin""#));
        assert!(m(r#"not ip.geoip.country in {"HK" "US"} and ip.geoip.asnum in {4134 9808}"#));
        assert!(m(r#"(http.host eq "nope" and ssl) or not ssl or http.request.headers["x-api-key"] eq "secret""#));
        assert!(m(r#"http.referer eq "" and http.request.headers["x-none"] eq """#), "a header that is not there is empty");
        assert!(m(r#"fcf.threat_score le 5 and not fcf.bot.ai_crawler"#));
        assert!(m(r#"not http.user_agent matches "^Mozilla" and http.user_agent contains "say \"hi\" \\ bye" or ip.src eq 10.1.2.0/24"#));
    }
}
