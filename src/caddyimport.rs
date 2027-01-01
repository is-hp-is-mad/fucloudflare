//! A Caddyfile as proxy rules (`fucf caddy-import`, and the panel's
//! import): sites, matchers, `handle`/`handle_path`/`route`,
//! `reverse_proxy`, `file_server`, `respond`, `redir`, `rewrite`,
//! `try_files`, headers, `basicauth`, `forward_auth` and `log`, in the
//! order Caddy would apply them (each rule gets its own priority). What has
//! no counterpart is named in the warnings, never silently dropped.

use crate::items::ProxyMatch;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Options {
    /// Nodes the rules are for (empty: every node).
    pub nodes: Vec<String>,
    /// The first rule's priority; the others follow one by one.
    pub priority: i32,
    /// Where `import <file>` is read from (`None`: file imports are refused).
    pub base_dir: Option<PathBuf>,
    /// Whether `{$VAR}` is read from this process's environment (else only
    /// its default, `{$VAR:default}`, is used).
    pub env: bool,
}

pub struct Imported {
    pub rules: Vec<Value>,
    pub warnings: Vec<String>,
}

// ------------------------------------------------------------ tokens ----

#[derive(Clone, Debug)]
struct Tok {
    text: String,
    line: usize,
    end: usize,
    quoted: bool,
    /// The quote it was written in (`"` or a backtick), or a space.
    raw_quote: char,
}

fn substitute_env(src: &str, opts: &Options, warnings: &mut Vec<String>) -> String {
    let re = regex::Regex::new(r"\{\$([A-Za-z0-9_]+)(?::([^}]*))?\}").expect("valid");
    re.replace_all(src, |c: &regex::Captures| {
        let name = &c[1];
        let default = c.get(2).map(|m| m.as_str().to_string());
        let value = if opts.env { std::env::var(name).ok() } else { None };
        match value.or(default) {
            Some(v) => v,
            None => {
                warnings.push(format!("{{${name}}} has no value here: left empty"));
                String::new()
            }
        }
    })
    .into_owned()
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let (mut i, mut line) = (0usize, 1usize);
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        if c == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let start = line;
        let mut text = String::new();
        if c == '"' || c == '`' {
            let q = c;
            i += 1;
            loop {
                let Some(&ch) = chars.get(i) else { return Err(format!("line {start}: a quote is never closed")) };
                i += 1;
                if ch == q {
                    break;
                }
                if ch == '\n' {
                    line += 1;
                }
                if q == '"' && ch == '\\' && matches!(chars.get(i), Some('"') | Some('\\')) {
                    text.push(chars[i]);
                    i += 1;
                    continue;
                }
                text.push(ch);
            }
            out.push(Tok { text, line: start, end: line, quoted: true, raw_quote: q });
            continue;
        }
        if c == '<' && chars.get(i + 1) == Some(&'<') {
            return Err(format!("line {line}: heredocs (<<) are not supported; write the text in quotes"));
        }
        while i < chars.len() && !chars[i].is_whitespace() {
            text.push(chars[i]);
            i += 1;
        }
        out.push(Tok { text, line: start, end: line, quoted: false, raw_quote: ' ' });
    }
    Ok(out)
}

// ------------------------------------------------------------- lines ----

#[derive(Clone, Debug)]
struct Line {
    args: Vec<String>,
    block: Option<Vec<Line>>,
    line: usize,
    /// Which of the arguments were written in double quotes (an
    /// expression keeps them as string literals); may be shorter than args.
    quoted: Vec<bool>,
}

fn is(t: &Tok, s: &str) -> bool {
    !t.quoted && t.text == s
}

/// How deep blocks may nest, as they are written (each is a call deeper here).
const MAX_NESTING: usize = 32;
/// Bytes that imports may add in all, so that snippets that import each
/// other many times do not grow without end.
const MAX_IMPORTED: usize = 8 << 20;
/// Rules one Caddyfile may become.
const MAX_RULES: usize = 5_000;

fn parse_lines(toks: &[Tok], i: &mut usize, depth: usize) -> Result<Vec<Line>, String> {
    let nested = depth > 0;
    let mut out = Vec::new();
    loop {
        let Some(t) = toks.get(*i) else {
            return if nested { Err("a block is never closed (missing })".into()) } else { Ok(out) };
        };
        if is(t, "}") {
            if !nested {
                return Err(format!("line {}: unexpected }}", t.line));
            }
            *i += 1;
            return Ok(out);
        }
        let line_no = t.line;
        let mut args = Vec::new();
        let mut quoted = Vec::new();
        let mut last_end = t.line;
        let mut block = None;
        while let Some(t) = toks.get(*i) {
            if !args.is_empty() && t.line > last_end {
                break;
            }
            if is(t, "}") {
                break;
            }
            if is(t, "{") {
                if depth >= MAX_NESTING {
                    return Err(format!("line {}: blocks nest more than {MAX_NESTING} deep", t.line));
                }
                *i += 1;
                block = Some(parse_lines(toks, i, depth + 1)?);
                break;
            }
            args.push(t.text.clone());
            quoted.push(t.quoted && t.raw_quote == '"');
            last_end = t.end;
            *i += 1;
        }
        out.push(Line { args, block, line: line_no, quoted });
    }
}

// ------------------------------------------------------ the converter ----

/// A condition: the rule's path prefix and further conditions.
#[derive(Clone, Debug, Default, PartialEq)]
struct Cond {
    prefix: String,
    exact: bool,
    strip: bool,
    m: ProxyMatch,
    hosts: Option<Vec<String>>,
}

impl Cond {
    fn all() -> Cond {
        Cond { prefix: "/".into(), ..Default::default() }
    }

    fn is_all(&self) -> bool {
        self.prefix == "/" && !self.exact && self.m.is_empty() && self.hosts.is_none()
    }

    fn from_path(p: &str) -> Cond {
        if p == "*" || p == "/*" {
            return Cond::all();
        }
        if let Some(base) = p.strip_suffix('*') {
            if !base.contains('*') && base.ends_with('/') {
                return Cond { prefix: base.to_string(), ..Cond::all() };
            }
        }
        if !p.contains('*') && p.starts_with('/') {
            return Cond { prefix: p.to_string(), exact: true, ..Cond::all() };
        }
        let mut c = Cond::all();
        c.m.paths.push(p.to_string());
        c
    }

    /// The path part as a glob (to AND it with another path condition).
    fn prefix_glob(&self) -> Option<String> {
        if self.prefix == "/" && !self.exact {
            None
        } else if self.exact {
            Some(self.prefix.clone())
        } else {
            Some(format!("{}*", self.prefix))
        }
    }

    /// No request can meet both (two path prefixes apart).
    fn disjoint(&self, other: &Cond) -> bool {
        if self.prefix_glob().is_none() || other.prefix_glob().is_none() {
            return false;
        }
        let inside = |a: &Cond, b: &Cond| if b.exact { a.exact && a.prefix == b.prefix } else { a.prefix.starts_with(&b.prefix) };
        !inside(self, other) && !inside(other, self)
    }

    /// Both conditions.
    fn and(&self, other: &Cond, warnings: &mut Vec<String>) -> Cond {
        let mut out = self.clone();
        let mut extra = other.m.clone();
        match (self.prefix_glob(), other.prefix_glob()) {
            (_, None) => {}
            (None, Some(_)) => {
                out.prefix = other.prefix.clone();
                out.exact = other.exact;
            }
            (Some(_), Some(g)) => {
                if !self.exact && other.prefix.starts_with(&self.prefix) {
                    out.prefix = other.prefix.clone();
                    out.exact = other.exact;
                } else if !other.exact && self.prefix.starts_with(&other.prefix) {
                    // already inside the other's prefix
                } else {
                    extra.paths.push(g);
                }
            }
        }
        out.strip |= other.strip;
        out.m = and_match(&out.m, &extra);
        match (&self.hosts, &other.hosts) {
            (Some(a), Some(b)) => {
                let both: Vec<String> = a.iter().filter(|h| b.contains(h)).cloned().collect();
                if both.is_empty() {
                    warnings.push("two host matchers with no host in common: the inner one is used".into());
                    out.hosts = Some(b.clone());
                } else {
                    out.hosts = Some(both);
                }
            }
            (None, Some(b)) => out.hosts = Some(b.clone()),
            _ => {}
        }
        out
    }
}

/// `a` and `b` (as `not: [{not: [b]}]` when they would collide).
fn and_match(a: &ProxyMatch, b: &ProxyMatch) -> ProxyMatch {
    if b.is_empty() {
        return a.clone();
    }
    if a.is_empty() {
        return b.clone();
    }
    let mut out = a.clone();
    out.not.push(ProxyMatch { not: vec![b.clone()], ..Default::default() });
    out
}

/// What a rule does besides its answer.
#[derive(Clone, Debug, Default)]
struct Mods {
    set_req: BTreeMap<String, String>,
    strip_req: Vec<String>,
    set_resp: BTreeMap<String, String>,
    strip_resp: Vec<String>,
    basic_auth: Option<Value>,
    forward_auth: Option<Value>,
    access_log: Option<String>,
    root: Option<String>,
    try_files: Vec<String>,
    rewrite: Option<String>,
    strip_path: Option<String>,
    preserve_host: Option<bool>,
    /// `handle_errors` answering with an error, or `reverse_proxy`'s
    /// `handle_response` for 4xx/5xx doing so: `mask_upstream_errors`.
    mask_errors: Option<bool>,
    /// `vars`: variables of the rule.
    vars: BTreeMap<String, String>,
}

impl Mods {
    fn merge(&mut self, o: &Mods) {
        self.set_req.extend(o.set_req.clone());
        self.strip_req.extend(o.strip_req.iter().cloned());
        self.set_resp.extend(o.set_resp.clone());
        self.strip_resp.extend(o.strip_resp.iter().cloned());
        self.vars.extend(o.vars.clone());
        macro_rules! take {
            ($f:ident) => {
                if o.$f.is_some() {
                    self.$f = o.$f.clone();
                }
            };
        }
        take!(basic_auth);
        take!(forward_auth);
        take!(access_log);
        take!(root);
        take!(rewrite);
        take!(strip_path);
        take!(preserve_host);
        take!(mask_errors);
        if !o.try_files.is_empty() {
            self.try_files = o.try_files.clone();
        }
    }
}

#[derive(Clone, Debug)]
enum Action {
    Proxy { upstreams: Vec<Value> },
    Files { root: Option<String>, index: Vec<String> },
    Respond { status: u16, body: String },
    Redirect { to: String, code: u16 },
}

#[derive(Clone, Debug)]
struct Route {
    cond: Cond,
    action: Action,
    mods: Mods,
    what: String,
}

struct Site {
    hosts: Vec<String>,
    port: Option<u16>,
    http_only: bool,
    cond: Cond,
    label: String,
}

struct Ctx<'a> {
    warnings: Vec<String>,
    snippets: BTreeMap<String, Vec<Line>>,
    opts: &'a Options,
    docker_hint: bool,
    files_hint: bool,
    auto_https_off: bool,
    /// What imports may still add (see [`MAX_IMPORTED`]).
    room: usize,
}

impl Ctx<'_> {
    fn warn(&mut self, line: usize, text: impl std::fmt::Display) {
        self.warnings.push(format!("line {line}: {text}"));
    }
}

pub fn import(text: &str, opts: &Options) -> Result<Imported, String> {
    let mut warnings = Vec::new();
    let text = substitute_env(text, opts, &mut warnings);
    let toks = tokenize(&text)?;
    let mut i = 0;
    let lines = parse_lines(&toks, &mut i, 0)?;
    let mut ctx = Ctx { warnings, snippets: BTreeMap::new(), opts, docker_hint: false, files_hint: false, auto_https_off: false, room: MAX_IMPORTED };

    // snippets first: `import` may come before their definition
    let mut top = Vec::new();
    for l in lines {
        match (l.args.as_slice(), &l.block) {
            ([name], Some(block)) if name.starts_with('(') && name.ends_with(')') => {
                ctx.snippets.insert(name[1..name.len() - 1].to_string(), block.clone());
            }
            _ => top.push(l),
        }
    }
    let top = expand_imports(&mut ctx, top, 0)?;

    let mut sites: Vec<(Vec<String>, Vec<Line>, usize)> = Vec::new();
    let mut loose = Vec::new();
    for (n, l) in top.into_iter().enumerate() {
        match &l.block {
            Some(block) if l.args.is_empty() => {
                if n == 0 {
                    global_options(&mut ctx, block);
                } else {
                    ctx.warn(l.line, "a block without a site address: skipped");
                }
            }
            Some(block) => sites.push((l.args.clone(), block.clone(), l.line)),
            None => loose.push(l),
        }
    }
    // a Caddyfile of one site may leave out the braces: its first line is the address
    if sites.is_empty() && !loose.is_empty() {
        let first = loose.remove(0);
        sites.push((first.args.clone(), loose, first.line));
    } else {
        for l in loose {
            ctx.warn(l.line, format!("'{}' outside of any site: skipped", l.args.join(" ")));
        }
    }

    let (mut built, mut total) = (Vec::new(), 0);
    // Caddy keeps the error routes of a listener together: the `handle_errors`
    // of a site without a host answers the errors of every site on its port
    // that has none of its own.
    let mut catchall_errors = std::collections::BTreeSet::new();
    for (addrs, block, line) in sites {
        let mut block = expand_imports(&mut ctx, block, 0)?;
        rename_captures(&mut block);
        let hides_errors = block.iter().any(|l| {
            l.args.first().map(String::as_str) == Some("handle_errors") && l.block.as_deref().and_then(answer_status).is_some_and(|c| c >= 400)
        });
        for site in site_addresses(&mut ctx, &addrs, line) {
            let mut routes = Vec::new();
            let matchers = BTreeMap::new();
            scope(&mut ctx, &block, &site.cond, &Mods::default(), &matchers, &mut routes);
            if routes.is_empty() {
                ctx.warn(line, format!("site {}: nothing answers its requests (no reverse_proxy, file_server, respond or redir): no rule", site.label));
            }
            if site.hosts.is_empty() && hides_errors {
                catchall_errors.insert(site_port(&site));
            }
            total += routes.len();
            if total > MAX_RULES {
                return Err(format!("more than {MAX_RULES} rules would come of it: import it in parts"));
            }
            built.push((site, routes, hides_errors, line));
        }
    }
    let mut rules = Vec::new();
    let mut priority = opts.priority;
    for (site, routes, hides_errors, line) in built {
        let inherits = !site.hosts.is_empty() && !hides_errors && catchall_errors.contains(&site_port(&site));
        if inherits && routes.iter().any(|r| matches!(r.action, Action::Proxy { .. })) {
            ctx.warn(line, format!("site {}: an upstream that cannot be reached gets the bare 404 of the :{} site's handle_errors; its own 4xx/5xx pass (mask_unreachable)", site.label, site_port(&site)));
        }
        for r in routes {
            if let Some(mut v) = emit(&mut ctx, &site, &r, priority) {
                if inherits && matches!(r.action, Action::Proxy { .. }) && r.mods.mask_errors != Some(true) {
                    v["mask_unreachable"] = json!(true);
                }
                rules.push(v);
                priority += 1;
            }
        }
    }
    if ctx.docker_hint {
        ctx.warnings.push("upstreams named by one word (Docker service names) need --docker-socket on the node, or a name DNS resolves".into());
    }
    if ctx.files_hint {
        ctx.warnings.push("file_server rules serve files only from directories the node allows with --file-root-allow".into());
    }
    Ok(Imported { rules, warnings: ctx.warnings })
}

/// Caddy names the groups of `header_regexp` and `vars_regexp` after their
/// matcher (`{re.<matcher>.1}`); a rule keeps them by header or variable
/// (`{re.user-agent.1}`). Placeholders are renamed so.
fn rename_captures(block: &mut [Line]) {
    fn collect(lines: &[Line], names: &mut BTreeMap<String, String>) {
        for l in lines {
            if let Some(name) = l.args.first().and_then(|a| a.strip_prefix('@')) {
                let defs: Vec<Vec<String>> = match &l.block {
                    Some(b) => b.iter().map(|x| x.args.clone()).collect(),
                    None => vec![l.args[1..].to_vec()],
                };
                for d in defs {
                    let key = match d.as_slice() {
                        [k, f, _] if k == "header_regexp" => Some((None, f.to_ascii_lowercase())),
                        [k, cap, f, _] if k == "header_regexp" => Some((Some(cap.clone()), f.to_ascii_lowercase())),
                        [k, v, _] if k == "vars_regexp" => Some((None, v.trim_start_matches('{').trim_end_matches('}').to_string())),
                        [k, cap, v, _] if k == "vars_regexp" => Some((Some(cap.clone()), v.trim_start_matches('{').trim_end_matches('}').to_string())),
                        _ => None,
                    };
                    if let Some((cap, key)) = key {
                        names.insert(name.to_string(), key.clone());
                        if let Some(c) = cap {
                            names.insert(c, key);
                        }
                    }
                }
            }
            if let Some(b) = &l.block {
                collect(b, names);
            }
        }
    }
    fn rewrite(lines: &mut [Line], re: &regex::Regex, names: &BTreeMap<String, String>) {
        for l in lines {
            for a in &mut l.args {
                if a.contains("{re.") || a.contains("{http.regexp.") {
                    *a = re
                        .replace_all(a, |c: &regex::Captures| match names.get(&c[2]) {
                            Some(k) => format!("{{re.{k}.{}}}", &c[3]),
                            None => c[0].to_string(),
                        })
                        .into_owned();
                }
            }
            if let Some(b) = &mut l.block {
                rewrite(b, re, names);
            }
        }
    }
    let mut names = BTreeMap::new();
    collect(block, &mut names);
    if names.is_empty() {
        return;
    }
    let re = regex::Regex::new(r"\{(re|http\.regexp)\.([^.{}]+)\.([^{}]+)\}").expect("valid");
    rewrite(block, &re, &names);
}

fn expand_imports(ctx: &mut Ctx, lines: Vec<Line>, depth: usize) -> Result<Vec<Line>, String> {
    if depth > 10 {
        return Err("imports nest too deeply (a loop?)".into());
    }
    let mut out = Vec::new();
    for mut l in lines {
        if l.args.first().map(String::as_str) == Some("import") && l.block.is_none() {
            let Some(name) = l.args.get(1).cloned() else {
                ctx.warn(l.line, "import names nothing");
                continue;
            };
            let params: Vec<String> = l.args[2..].to_vec();
            let body = if let Some(s) = ctx.snippets.get(&name) {
                s.clone()
            } else {
                match read_import(ctx, &name, l.line)? {
                    Some(b) => b,
                    None => continue,
                }
            };
            let longest = params.join(" ").len();
            let size = body.iter().fold(0usize, |n, l| n.saturating_add(size_with(l, longest)));
            ctx.room = ctx.room.checked_sub(size).ok_or_else(|| format!("line {}: what is imported grows too large", l.line))?;
            let body = body.into_iter().map(|x| with_args(x, &params)).collect();
            out.extend(expand_imports(ctx, body, depth + 1)?);
            continue;
        }
        if let Some(b) = l.block.take() {
            l.block = Some(expand_imports(ctx, b, depth + 1)?);
        }
        out.push(l);
    }
    Ok(out)
}

fn read_import(ctx: &mut Ctx, name: &str, line: usize) -> Result<Option<Vec<Line>>, String> {
    let Some(dir) = ctx.opts.base_dir.clone() else {
        ctx.warn(line, format!("import {name}: files cannot be read here (paste their contents instead)"));
        return Ok(None);
    };
    if name.contains('*') {
        ctx.warn(line, format!("import {name}: patterns are not supported; import each file"));
        return Ok(None);
    }
    let path = dir.join(name);
    let Ok(text) = std::fs::read_to_string(&path) else {
        ctx.warn(line, format!("import {name}: cannot read {}", path.display()));
        return Ok(None);
    };
    let mut w = Vec::new();
    let text = substitute_env(&text, ctx.opts, &mut w);
    ctx.warnings.extend(w);
    let toks = tokenize(&text).map_err(|e| format!("{name}: {e}"))?;
    let mut i = 0;
    Ok(Some(parse_lines(&toks, &mut i, 0).map_err(|e| format!("{name}: {e}"))?))
}

/// The most memory `l` may take once parameters of `longest` bytes together
/// are written into it.
fn size_with(l: &Line, longest: usize) -> usize {
    let args = l.args.iter().fold(64usize, |n, a| n.saturating_add(32 + a.len()).saturating_add(a.matches("{args").count().saturating_mul(longest)));
    l.block.iter().flatten().fold(args, |n, b| n.saturating_add(size_with(b, longest)))
}

fn with_args(mut l: Line, params: &[String]) -> Line {
    // (in one go: what a parameter says is not looked at for more of them)
    let sub = |s: &str| -> String {
        let (mut out, mut rest) = (String::new(), s);
        while let Some(at) = rest.find("{args") {
            out.push_str(&rest[..at]);
            rest = &rest[at..];
            let found = rest.find('}').and_then(|end| {
                let which = &rest["{args".len()..end];
                let value = if which == "[:]" {
                    params.join(" ")
                } else {
                    let n = which.strip_prefix('[').and_then(|n| n.strip_suffix(']')).or_else(|| which.strip_prefix('.'))?;
                    params.get(n.parse::<usize>().ok()?)?.clone()
                };
                Some((value, end + 1))
            });
            let (value, taken) = found.unwrap_or_else(|| ("{args".to_string(), "{args".len()));
            out.push_str(&value);
            rest = &rest[taken..];
        }
        out + rest
    };
    l.args = l.args.iter().map(|a| sub(a)).collect();
    l.block = l.block.map(|b| b.into_iter().map(|x| with_args(x, params)).collect());
    l
}

fn global_options(ctx: &mut Ctx, block: &[Line]) {
    for l in block {
        match l.args.first().map(String::as_str) {
            Some("auto_https") if l.args.get(1).map(String::as_str) == Some("off") => ctx.auto_https_off = true,
            Some("auto_https") if l.args.get(1).map(String::as_str) == Some("disable_redirects") => ctx.auto_https_off = true,
            Some("email" | "acme_ca" | "acme_dns" | "admin" | "debug" | "grace_period" | "log" | "storage" | "order" | "persist_config" | "http_port" | "https_port") | None => {}
            Some(other) => ctx.warn(l.line, format!("global option '{other}' has no counterpart: ignored")),
        }
    }
}

/// The port of the listener a site is served on.
fn site_port(site: &Site) -> u16 {
    site.port.unwrap_or(if site.http_only { 80 } else { 443 })
}

fn site_addresses(ctx: &mut Ctx, args: &[String], line: usize) -> Vec<Site> {
    // `a.example, b.example` or `a.example b.example`
    let addrs: Vec<String> = args.iter().flat_map(|a| a.split(',')).map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect();
    let mut groups: Vec<Site> = Vec::new();
    for a in addrs {
        let (http_only, rest) = if let Some(r) = a.strip_prefix("http://") {
            (true, r)
        } else if let Some(r) = a.strip_prefix("https://") {
            (false, r)
        } else {
            (false, a.as_str())
        };
        let (hostport, path) = match rest.find('/') {
            Some(i) => (&rest[..i], Some(&rest[i..])),
            None => (rest, None),
        };
        let (host, port) = match hostport.rsplit_once(':') {
            Some((h, _)) if !h.ends_with(']') && h.contains(':') => (hostport, None),
            Some((h, p)) => match p.parse::<u16>() {
                Ok(p) => (h, Some(p)),
                Err(_) => {
                    ctx.warn(line, format!("site address '{a}': bad port"));
                    continue;
                }
            },
            None => (hostport, None),
        };
        let host = host.trim_start_matches('[').trim_end_matches(']').to_ascii_lowercase();
        let http_only = http_only || port == Some(80);
        // hosts match on any port; a port of its own (or no host) needs its listener
        let port = match (host.is_empty() || host == "*", port) {
            (true, None) => Some(if http_only { 80 } else { 443 }),
            (_, Some(p)) if p == 80 || p == 443 => (host.is_empty() || host == "*").then_some(p),
            (_, p) => p,
        };
        let cond = match path {
            Some(p) => Cond::from_path(p),
            None => Cond::all(),
        };
        let key_path = path.map(str::to_string);
        if let Some(g) = groups.iter_mut().find(|g| g.port == port && g.http_only == http_only && g.cond.prefix_glob() == cond.prefix_glob() && key_path.is_none()) {
            if !host.is_empty() && host != "*" {
                g.hosts.push(host.clone());
                g.label = format!("{}, {host}", g.label);
            }
            continue;
        }
        let label = if host.is_empty() || host == "*" { format!(":{}", port.unwrap_or(443)) } else { host.clone() };
        groups.push(Site { hosts: if host.is_empty() || host == "*" { vec![] } else { vec![host] }, port, http_only, cond, label });
    }
    groups
}

/// Is this argument a matcher token (`*`, `/path`, `@name`)?
fn is_matcher(a: &str) -> bool {
    a == "*" || a.starts_with('/') || a.starts_with('@')
}

fn matcher_cond(ctx: &mut Ctx, tok: &str, named: &BTreeMap<String, Option<Cond>>, line: usize) -> Option<Cond> {
    if let Some(name) = tok.strip_prefix('@') {
        return match named.get(name) {
            Some(Some(c)) => Some(c.clone()),
            Some(None) => None, // already warned about
            None => {
                ctx.warn(line, format!("matcher @{name} is not defined"));
                None
            }
        };
    }
    Some(Cond::from_path(tok))
}

/// A `vars` matcher's key as the rule keeps it: `{placeholder}` or a variable name.
fn var_key(k: &str) -> String {
    k.to_string()
}

const MATCHER_KINDS: &[&str] = &[
    "path", "path_regexp", "method", "header", "header_regexp", "query", "remote_ip", "client_ip", "host", "not", "expression", "protocol", "vars", "vars_regexp", "file",
];

/// `@name <...>` on one line: a matcher, or (Caddy's shorthand) an expression.
fn inline_matcher(l: &Line) -> Vec<Line> {
    let args = &l.args[1..];
    let quoted = l.quoted.get(1..).unwrap_or(&[]).to_vec();
    match args {
        [one] if !MATCHER_KINDS.contains(&one.as_str()) && (one.contains(char::is_whitespace) || one.contains('(') || one.contains("==")) => {
            vec![Line { args: vec!["expression".into(), one.clone()], block: None, line: l.line, quoted: vec![] }]
        }
        _ => vec![Line { args: args.to_vec(), block: None, line: l.line, quoted }],
    }
}

/// The text of an `expression` matcher: one argument as it is, or the
/// arguments with the double-quoted ones as string literals.
fn expression_text(l: &Line) -> String {
    let vals = &l.args[1..];
    if let [one] = vals {
        return one.clone();
    }
    vals.iter()
        .enumerate()
        .map(|(i, v)| {
            if l.quoted.get(i + 1).copied().unwrap_or(false) {
                format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\""))
            } else {
                v.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn define_matcher(ctx: &mut Ctx, lines: &[Line], line: usize) -> Option<Cond> {
    let mut c = Cond::all();
    let mut paths = Vec::new();
    for l in lines {
        let Some(kind) = l.args.first() else { continue };
        let vals = &l.args[1..];
        match kind.as_str() {
            "path" => paths.extend(vals.iter().cloned()),
            "path_regexp" => {
                let re = vals.last().cloned().unwrap_or_default();
                if c.m.path_regex.is_some() {
                    ctx.warn(l.line, "only one path_regexp per matcher: the first is kept");
                } else {
                    c.m.path_regex = Some(re);
                }
            }
            "method" => c.m.methods.extend(vals.iter().map(|m| m.to_ascii_uppercase())),
            "header" => match vals.split_first() {
                Some((name, values)) => {
                    c.m.headers.entry(name.clone()).or_default().extend(values.iter().cloned());
                }
                None => ctx.warn(l.line, "header matcher without a field"),
            },
            "header_regexp" => {
                let (name, re) = match vals {
                    [_, f, re] => (f, re),
                    [f, re] => (f, re),
                    _ => {
                        ctx.warn(l.line, "header_regexp needs a field and a pattern");
                        continue;
                    }
                };
                c.m.header_regex.insert(name.clone(), re.clone());
            }
            "query" => {
                for kv in vals {
                    let (k, v) = kv.split_once('=').unwrap_or((kv, "*"));
                    c.m.query.entry(k.to_string()).or_default().push(v.to_string());
                }
            }
            "remote_ip" | "client_ip" => {
                for v in vals {
                    match v.as_str() {
                        "forwarded" => ctx.warn(l.line, "remote_ip forwarded: the edge's own idea of the visitor's address is used"),
                        "private_ranges" => c.m.remote_ip.extend(
                            ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "fc00::/7", "::1/128"].map(str::to_string),
                        ),
                        _ => c.m.remote_ip.push(v.clone()),
                    }
                }
            }
            "host" => c.hosts = Some(vals.iter().map(|h| h.to_ascii_lowercase()).collect()),
            "expression" => {
                let src = expression_text(l);
                if let Err(e) = crate::celexpr::parse(&src) {
                    ctx.warn(l.line, format!("expression {src}: {e}; the directives that use it are skipped"));
                    return None;
                }
                c.m.expression = Some(match c.m.expression.take() {
                    Some(prev) => format!("({prev}) && ({src})"),
                    None => src,
                });
            }
            "protocol" => {
                let p = vals.first().cloned().unwrap_or_default().to_ascii_lowercase();
                let e = match p.as_str() {
                    "https" | "http" | "grpc" => format!("protocol('{p}')"),
                    _ => {
                        ctx.warn(l.line, format!("protocol {p}: only http, https and grpc are told apart; the directives that use it are skipped"));
                        return None;
                    }
                };
                c.m.expression = Some(match c.m.expression.take() {
                    Some(prev) => format!("({prev}) && {e}"),
                    None => e,
                });
            }
            "vars" => match vals.split_first() {
                Some((key, values)) if !values.is_empty() => {
                    c.m.vars.entry(var_key(key)).or_default().extend(values.iter().cloned());
                }
                _ => ctx.warn(l.line, "vars matcher needs a variable and a value"),
            },
            "vars_regexp" => {
                let (key, re) = match vals {
                    [_, k, re] => (k, re),
                    [k, re] => (k, re),
                    _ => {
                        ctx.warn(l.line, "vars_regexp needs a variable and a pattern");
                        continue;
                    }
                };
                c.m.vars_regex.insert(var_key(key), re.clone());
            }
            "not" => {
                let inner = match &l.block {
                    Some(b) => define_matcher(ctx, b, l.line),
                    None => define_matcher(ctx, &[Line { args: vals.to_vec(), block: None, line: l.line, quoted: l.quoted.get(1..).unwrap_or(&[]).to_vec() }], l.line),
                };
                let Some(inner) = inner else { return None };
                let mut m = inner.m.clone();
                if let Some(g) = inner.prefix_glob() {
                    m.paths.push(g);
                }
                if inner.hosts.is_some() {
                    ctx.warn(l.line, "not host: not supported, the condition is left out");
                }
                if !m.is_empty() {
                    c.m.not.push(m);
                }
            }
            other => {
                ctx.warn(l.line, format!("matcher '{other}' has no counterpart: the directives that use it are skipped"));
                return None;
            }
        }
    }
    let _ = line;
    match paths.len() {
        0 => {}
        1 => {
            let p = Cond::from_path(&paths[0]);
            c.prefix = p.prefix;
            c.exact = p.exact;
            c.m.paths.extend(p.m.paths);
        }
        _ => c.m.paths.extend(paths),
    }
    Some(c)
}

/// Caddy's order for the handlers that answer: `redir`, the blocks
/// (`handle`, `route`), `respond`, `reverse_proxy`, `file_server`.
fn class(directive: &str) -> Option<u8> {
    Some(match directive {
        "redir" => 0,
        "handle" | "handle_path" | "route" => 1,
        "respond" | "error" | "abort" => 2,
        "reverse_proxy" => 3,
        "file_server" => 4,
        _ => return None,
    })
}

/// How specific a directive's matcher is, the way Caddy sorts directives of
/// one kind: a single path, longest first (exact before wildcard), then
/// named matchers in written order, then none.
fn specificity(args: &[String]) -> (u8, std::cmp::Reverse<usize>, u8) {
    match args.get(1).filter(|a| is_matcher(a)) {
        Some(a) if a.starts_with('/') => (0, std::cmp::Reverse(a.trim_end_matches('*').len()), u8::from(a.ends_with('*'))),
        Some(a) if a.starts_with('@') => (1, std::cmp::Reverse(0), 0),
        _ => (2, std::cmp::Reverse(0), 0),
    }
}

fn scope(ctx: &mut Ctx, lines: &[Line], base: &Cond, inherited: &Mods, outer: &BTreeMap<String, Option<Cond>>, out: &mut Vec<Route>) {
    // named matchers of this scope
    let mut named = outer.clone();
    for l in lines {
        if let Some(name) = l.args.first().and_then(|a| a.strip_prefix('@')) {
            let def = match &l.block {
                Some(b) => b.clone(),
                None => inline_matcher(l),
            };
            let c = define_matcher(ctx, &def, l.line);
            named.insert(name.to_string(), c);
        }
    }
    // what applies to every answer here, and what only to some (scoped)
    let mut mods = inherited.clone();
    let mut scoped: Vec<(Cond, Mods, String)> = Vec::new();
    let mut handlers: Vec<&Line> = Vec::new();
    for l in lines {
        let Some(d) = l.args.first().map(String::as_str) else { continue };
        if d.starts_with('@') {
            continue;
        }
        if class(d).is_some() {
            handlers.push(l);
            continue;
        }
        let (cond, rest) = split_matcher(ctx, d, &l.args[1..], &named, l.line);
        let Some(cond) = cond else { continue };
        let Some(delta) = modifier(ctx, d, rest, l) else { continue };
        if cond.is_all() {
            mods.merge(&delta);
        } else if let Some((_, same, names)) = scoped.iter_mut().find(|(c, _, _)| *c == cond) {
            // the same matcher again (`header /p A 1` then `header /p B 2`): one set, as in Caddy
            same.merge(&delta);
            if !names.split(", ").any(|n| n == d) {
                names.push_str(", ");
                names.push_str(d);
            }
        } else {
            scoped.push((cond, delta, d.to_string()));
        }
    }
    // handlers in Caddy's order
    handlers.sort_by_key(|l| (class(&l.args[0]).unwrap_or(9), specificity(&l.args)));
    let mut mine = Vec::new();
    for l in handlers {
        handler(ctx, l, base, &mods, &named, &mut mine);
    }
    // modifiers that apply to part of the requests: a copy of each catch-all
    // answer for that part, before it
    // (each such modifier gets its own copy: a request that two of them
    // match gets the first one's only)
    if scoped.len() > 1 {
        let names: Vec<&str> = scoped.iter().map(|(_, _, d)| d.as_str()).collect();
        ctx.warnings.push(format!("{} with matchers of their own: a request that several of them match gets only the first", names.join(", ")));
    }
    for r in mine {
        for (cond, delta, d) in &scoped {
            if r.cond.disjoint(cond) {
                continue;
            }
            let mut v = r.clone();
            v.cond = r.cond.and(cond, &mut ctx.warnings);
            v.mods.merge(delta);
            v.what = format!("{} ({d})", r.what);
            out.push(v);
        }
        out.push(r);
    }
}

fn split_matcher<'a>(ctx: &mut Ctx, directive: &str, args: &'a [String], named: &BTreeMap<String, Option<Cond>>, line: usize) -> (Option<Cond>, &'a [String]) {
    // these take a matcher only when more arguments follow (else the path is the argument)
    let needs_more = matches!(directive, "root" | "rewrite" | "redir");
    match args.first() {
        Some(a) if is_matcher(a) && (!needs_more || args.len() >= 2) && !(directive == "try_files" && a.starts_with('/')) => {
            (matcher_cond(ctx, a, named, line), &args[1..])
        }
        _ => (Some(Cond::all()), args),
    }
}

fn header_edit(ctx: &mut Ctx, args: &[String], line: usize, set: &mut BTreeMap<String, String>, strip: &mut Vec<String>, request: bool, preserve: &mut Option<bool>) {
    let Some(field) = args.first() else { return };
    if field == "defer" {
        return;
    }
    let (op, name) = match field.chars().next() {
        Some(c @ ('-' | '+' | '?' | '>')) => (c, field[1..].to_string()),
        _ => (' ', field.clone()),
    };
    if args.len() > 2 {
        ctx.warn(line, format!("header {name}: replacing part of a value has no counterpart: skipped"));
        return;
    }
    if op == '-' {
        if name.contains('*') {
            ctx.warn(line, format!("-{name}: removing headers by pattern is not supported: skipped"));
        } else {
            strip.push(name);
        }
        return;
    }
    let value = args.get(1).cloned().unwrap_or_default();
    if request && name.eq_ignore_ascii_case("host") {
        match value.as_str() {
            "{upstream_hostport}" | "{http.reverse_proxy.upstream.hostport}" => *preserve = Some(false),
            "{host}" | "{http.request.host}" | "{hostport}" | "{http.request.hostport}" => *preserve = Some(true),
            _ => {
                set.insert("Host".into(), value);
            }
        }
        return;
    }
    if op == '?' {
        ctx.warn(line, format!("?{name}: set always (not only when missing)"));
    }
    set.insert(name, value);
}

/// A directive that changes requests or answers (but does not answer).
fn modifier(ctx: &mut Ctx, d: &str, args: &[String], l: &Line) -> Option<Mods> {
    let mut m = Mods::default();
    let line = l.line;
    match d {
        "header" | "request_header" => {
            let request = d == "request_header";
            let mut edits: Vec<(Vec<String>, usize)> = Vec::new();
            if !args.is_empty() {
                edits.push((args.to_vec(), line));
            }
            for b in l.block.iter().flatten() {
                edits.push((b.args.clone(), b.line));
            }
            let mut preserve = None;
            for (e, ln) in edits {
                if request {
                    header_edit(ctx, &e, ln, &mut m.set_req, &mut m.strip_req, true, &mut preserve);
                } else {
                    header_edit(ctx, &e, ln, &mut m.set_resp, &mut m.strip_resp, false, &mut preserve);
                }
            }
            m.preserve_host = preserve;
        }
        "basicauth" | "basic_auth" => {
            if let Some(alg) = args.first() {
                if alg != "bcrypt" {
                    ctx.warn(line, format!("{d}: only bcrypt hashes are understood (not {alg}): skipped"));
                    return None;
                }
            }
            let realm = args.get(1).cloned();
            let mut users = Map::new();
            for u in l.block.iter().flatten() {
                match u.args.as_slice() {
                    [user, hash, ..] => {
                        users.insert(user.clone(), Value::String(hash.clone()));
                    }
                    _ => ctx.warn(u.line, format!("{d}: a user line needs a name and a hash")),
                }
            }
            if users.is_empty() {
                ctx.warn(line, format!("{d} without users: skipped"));
                return None;
            }
            let mut v = json!({ "users": users });
            if let Some(r) = realm {
                v["realm"] = Value::String(r);
            }
            m.basic_auth = Some(v);
        }
        "forward_auth" => {
            let Some(first) = args.first() else {
                ctx.warn(line, "forward_auth names no service: skipped");
                return None;
            };
            if args.len() > 1 {
                ctx.warn(line, "forward_auth: only the first service is asked");
            }
            let mut insecure = false;
            let mut uri = None;
            let mut copy = Vec::new();
            for b in l.block.iter().flatten() {
                match b.args.first().map(String::as_str) {
                    Some("uri") => uri = b.args.get(1).cloned(),
                    Some("copy_headers") => {
                        copy.extend(b.args[1..].iter().cloned());
                        for c in b.block.iter().flatten() {
                            copy.extend(c.args.iter().cloned());
                        }
                    }
                    Some("transport") => {
                        if block_has(b, "tls_insecure_skip_verify") {
                            insecure = true;
                        }
                    }
                    Some("header_up") => ctx.warn(b.line, "forward_auth header_up: not supported, the request's headers are sent as they are"),
                    Some(other) => ctx.warn(b.line, format!("forward_auth {other}: not supported")),
                    None => {}
                }
            }
            let url = match upstream_urls(ctx, first, false, false, line) {
                Some(mut u) if !u.is_empty() => u.remove(0),
                _ => return None,
            };
            let mut v = json!({ "url": url, "copy_headers": copy });
            if let Some(u) = uri {
                v["uri"] = Value::String(u);
            }
            if insecure {
                v["tls_insecure"] = Value::Bool(true);
            }
            m.forward_auth = Some(v);
        }
        "log" => {
            let mut name = args.first().cloned();
            for b in l.block.iter().flatten() {
                if b.args.first().map(String::as_str) == Some("output") {
                    match b.args.get(1).map(String::as_str) {
                        Some("file") => {
                            if let Some(p) = b.args.get(2) {
                                name = Path::new(p).file_stem().map(|s| s.to_string_lossy().into_owned());
                            }
                        }
                        Some(other) => ctx.warn(b.line, format!("log output {other}: logs go to files under --proxy-log-dir")),
                        None => {}
                    }
                }
            }
            m.access_log = Some(name.unwrap_or_default());
        }
        "vars" => {
            let mut pairs: Vec<(Vec<String>, usize)> = Vec::new();
            if !args.is_empty() {
                pairs.push((args.to_vec(), line));
            }
            for b in l.block.iter().flatten() {
                pairs.push((b.args.clone(), b.line));
            }
            for (p, ln) in pairs {
                match p.as_slice() {
                    [k, v] => {
                        m.vars.insert(k.clone(), v.clone());
                    }
                    [k] => {
                        m.vars.insert(k.clone(), String::new());
                    }
                    _ => ctx.warn(ln, format!("vars {}: a name and one value", p.join(" "))),
                }
            }
            if m.vars.is_empty() {
                return None;
            }
        }
        "root" => m.root = args.first().cloned(),
        "try_files" => m.try_files = args.to_vec(),
        "rewrite" => match args.first() {
            Some(to) => m.rewrite = Some(to.clone()),
            None => return None,
        },
        "uri" => match args {
            [op, target] if op == "strip_prefix" => m.strip_path = Some(target.clone()),
            _ => {
                ctx.warn(line, format!("uri {}: only strip_prefix is supported: skipped", args.join(" ")));
                return None;
            }
        },
        "encode" | "tls" | "import" => {
            if d == "tls" && args.first().map(String::as_str) == Some("internal") {
                ctx.warn(line, "tls internal: certificates come from the node (ACME, --tls-cert-dir); a self-signed one is used until there is one");
            } else if d == "tls" && args.len() >= 2 && !args[0].contains('@') {
                ctx.warn(line, "tls <cert> <key>: put the files in a --tls-cert-dir directory instead");
            }
            return None;
        }
        "bind" => {
            ctx.warn(line, format!("bind {}: the node's own listen addresses are used", args.join(" ")));
            return None;
        }
        "php_fastcgi" => {
            ctx.warn(line, "php_fastcgi: FastCGI is not supported; run PHP behind an HTTP server and reverse_proxy to it");
            return None;
        }
        "handle_errors" => match l.block.as_deref().and_then(answer_status) {
            Some(code) if code >= 400 => {
                if code != 404 {
                    ctx.warn(line, format!("handle_errors: answered with a bare 404 'not found' (not {code})"));
                }
                ctx.warn(line, "handle_errors: an upstream that cannot be reached, and an upstream's own 4xx/5xx, both get a bare 404 'not found' (mask_upstream_errors)");
                if !only_no_store(l.block.as_deref().unwrap_or_default()) {
                    ctx.warn(line, "handle_errors: headers set only on the error answer are not kept (set them for the whole site instead)");
                }
                m.mask_errors = Some(true);
            }
            _ => {
                ctx.warn(line, "handle_errors: only an error answer (respond ... 4xx/5xx) has a counterpart: skipped");
                return None;
            }
        },
        other => {
            ctx.warn(line, format!("'{other}' has no counterpart: skipped"));
            return None;
        }
    }
    Some(m)
}

/// The status a block answers with, when it is a `respond`/`error` (Caddy's
/// way of hiding an error behind an answer of its own).
fn answer_status(block: &[Line]) -> Option<u16> {
    block.iter().find_map(|b| match b.args.first().map(String::as_str) {
        Some("respond") => {
            let a = &b.args[1..];
            let code = a.iter().find(|t| t.len() == 3 && t.parse::<u16>().is_ok()).and_then(|t| t.parse().ok());
            Some(code.unwrap_or(200))
        }
        Some("error") => Some(b.args.iter().skip(1).find_map(|t| t.parse::<u16>().ok()).unwrap_or(500)),
        _ => None,
    })
}

/// Whether the error answer of a block sets no header beyond what the masked
/// 404 already carries (`Cache-Control: private, no-store`).
fn only_no_store(block: &[Line]) -> bool {
    block.iter().filter(|x| x.args.first().is_some_and(|d| d == "header")).all(|x| match &x.args[1..] {
        [name, value] => name.eq_ignore_ascii_case("cache-control") && value.contains("no-store"),
        _ => false,
    })
}

/// Whether a `status` matcher's codes (`4xx`, `5xx`, `404`...) are all errors.
fn error_codes(codes: &[String]) -> bool {
    !codes.is_empty()
        && codes.iter().all(|c| match c.as_bytes() {
            [d, b'x', b'x'] => matches!(d, b'4' | b'5'),
            _ => c.parse::<u16>().is_ok_and(|n| n >= 400),
        })
}

fn block_has(l: &Line, word: &str) -> bool {
    l.block.iter().flatten().any(|b| b.args.first().map(String::as_str) == Some(word) || block_has(b, word))
}

fn upstream_urls(ctx: &mut Ctx, tok: &str, tls: bool, h2c: bool, line: usize) -> Option<Vec<String>> {
    if tok.starts_with("unix/") || tok.starts_with("unix+h2c/") {
        ctx.warn(line, format!("upstream {tok}: unix sockets are not supported: skipped"));
        return None;
    }
    if tok.contains('{') {
        ctx.warn(line, format!("upstream {tok}: placeholders in upstreams are not supported: skipped"));
        return None;
    }
    let (scheme, rest) = match tok.split_once("://") {
        Some((s, r)) => (Some(s.to_ascii_lowercase()), r),
        None => (None, tok),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) if !(h.contains(':') && !h.ends_with(']')) => (h.to_string(), Some(p.to_string())),
        _ => (rest.to_string(), None),
    };
    let host = if host.is_empty() { "127.0.0.1".to_string() } else { host };
    let ports: Vec<Option<u16>> = match &port {
        None => vec![None],
        Some(p) => match p.split_once('-') {
            Some((a, b)) => match (a.parse::<u16>(), b.parse::<u16>()) {
                (Ok(a), Ok(b)) if a <= b && b - a < 64 => (a..=b).map(Some).collect(),
                _ => {
                    ctx.warn(line, format!("upstream {tok}: bad port range: skipped"));
                    return None;
                }
            },
            None => match p.parse::<u16>() {
                Ok(p) => vec![Some(p)],
                Err(_) => {
                    ctx.warn(line, format!("upstream {tok}: bad port: skipped"));
                    return None;
                }
            },
        },
    };
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if !bare.contains('.') && !bare.contains(':') && bare != "localhost" {
        ctx.docker_hint = true;
    }
    Some(
        ports
            .into_iter()
            .map(|p| {
                let scheme = match scheme.as_deref() {
                    Some(s) => s.to_string(),
                    None if h2c => "h2c".into(),
                    None if tls || p == Some(443) => "https".into(),
                    None => "http".into(),
                };
                match p {
                    Some(p) => format!("{scheme}://{host}:{p}"),
                    None => format!("{scheme}://{host}"),
                }
            })
            .collect(),
    )
}

fn handler(ctx: &mut Ctx, l: &Line, base: &Cond, mods: &Mods, named: &BTreeMap<String, Option<Cond>>, out: &mut Vec<Route>) {
    let d = l.args[0].as_str();
    let line = l.line;
    // `respond /health 200` and `file_server /static/*` take a path matcher
    let (cond, args) = split_matcher(ctx, d, &l.args[1..], named, line);
    let Some(cond) = cond else {
        ctx.warn(line, format!("{d}: skipped (its matcher could not be converted)"));
        return;
    };
    let cond = base.and(&cond, &mut ctx.warnings);
    let what = format!("{d} {}", args.join(" ")).trim().to_string();
    let push = |out: &mut Vec<Route>, action: Action, cond: Cond, mods: Mods| out.push(Route { cond, action, mods, what: what.clone() });
    match d {
        "handle" | "handle_path" | "route" => {
            let mut inner = cond.clone();
            if d == "handle_path" {
                if inner.exact || inner.prefix == "/" || !inner.m.paths.is_empty() {
                    ctx.warn(line, "handle_path needs one path prefix (/x/*): the prefix is not stripped");
                } else {
                    inner.strip = true;
                }
            }
            scope(ctx, l.block.as_deref().unwrap_or(&[]), &inner, mods, named, out);
        }
        "redir" => {
            let Some(to) = args.first() else { return };
            let code = match args.get(1).map(String::as_str) {
                None | Some("temporary") => 302,
                Some("permanent") => 301,
                Some("html") => {
                    ctx.warn(line, "redir html: sent as a 302");
                    302
                }
                Some(c) => c.parse().unwrap_or(302),
            };
            push(out, Action::Redirect { to: to.clone(), code }, cond, mods.clone());
        }
        "respond" | "error" => {
            let mut status = if d == "error" { 500 } else { 200 };
            let mut body = String::new();
            match args {
                [one] if one.len() == 3 && one.parse::<u16>().is_ok() => status = one.parse().unwrap(),
                [one] => body = one.clone(),
                [b, s, ..] => {
                    body = b.clone();
                    status = s.parse().unwrap_or(status);
                }
                [] => {}
            }
            for b in l.block.iter().flatten() {
                match b.args.first().map(String::as_str) {
                    Some("body") => body = b.args.get(1).cloned().unwrap_or_default(),
                    Some("close") => ctx.warn(b.line, "respond close: the connection is kept"),
                    _ => {}
                }
            }
            push(out, Action::Respond { status, body }, cond, mods.clone());
        }
        "abort" => {
            ctx.warn(line, "abort: answered with 403 instead of closing the connection");
            push(out, Action::Respond { status: 403, body: String::new() }, cond, mods.clone());
        }
        "reverse_proxy" => {
            let mut m = mods.clone();
            let mut tls = false;
            let mut h2c = false;
            let mut insecure = false;
            let mut tos: Vec<String> = args.to_vec();
            // `@name status 4xx 5xx`, for `handle_response @name`
            let mut status_matchers: BTreeMap<String, bool> = BTreeMap::new();
            for b in l.block.iter().flatten() {
                if let Some(name) = b.args.first().and_then(|a| a.strip_prefix('@')) {
                    let errors = match (b.args.get(1).map(String::as_str), &b.block) {
                        (Some("status"), None) => error_codes(&b.args[2..]),
                        (None, Some(inner)) => {
                            let mut lines = inner.iter().filter(|x| !x.args.is_empty());
                            match (lines.next(), lines.next()) {
                                (Some(x), None) if x.args[0] == "status" => error_codes(&x.args[1..]),
                                _ => false,
                            }
                        }
                        _ => false,
                    };
                    status_matchers.insert(name.to_string(), errors);
                }
            }
            for b in l.block.iter().flatten() {
                let a = &b.args;
                match a.first().map(String::as_str) {
                    Some(n) if n.starts_with('@') => {
                        if !status_matchers.get(&n[1..]).copied().unwrap_or(false) {
                            ctx.warn(b.line, format!("reverse_proxy {n}: only a status matcher of error codes is supported"));
                        }
                    }
                    Some("handle_response") => {
                        let errors = a.get(1).and_then(|n| n.strip_prefix('@')).is_some_and(|n| status_matchers.get(n).copied().unwrap_or(false));
                        match (errors, b.block.as_deref().and_then(answer_status)) {
                            (true, Some(code)) if code >= 400 => {
                                if code != 404 {
                                    ctx.warn(b.line, format!("handle_response: answered with a bare 404 'not found' (not {code})"));
                                }
                                if !only_no_store(b.block.as_deref().unwrap_or_default()) {
                                    ctx.warn(b.line, "handle_response: headers set only on the error answer are not kept (set them for the whole site instead)");
                                }
                                m.mask_errors = Some(true);
                            }
                            _ => ctx.warn(b.line, "reverse_proxy handle_response: only answering an error status with an error of its own is supported (mask_upstream_errors)"),
                        }
                    }
                    Some("to") => tos.extend(a[1..].iter().cloned()),
                    Some("header_up") => {
                        let mut preserve = None;
                        header_edit(ctx, &a[1..], b.line, &mut m.set_req, &mut m.strip_req, true, &mut preserve);
                        if preserve.is_some() {
                            m.preserve_host = preserve;
                        }
                    }
                    Some("header_down") => {
                        let mut ignore = None;
                        header_edit(ctx, &a[1..], b.line, &mut m.set_resp, &mut m.strip_resp, false, &mut ignore);
                    }
                    Some("transport") => {
                        if a.get(1).map(String::as_str) != Some("http") {
                            ctx.warn(b.line, format!("transport {}: only http is supported", a.get(1).cloned().unwrap_or_default()));
                        }
                        for t in b.block.iter().flatten() {
                            match t.args.first().map(String::as_str) {
                                Some("tls") => tls = true,
                                Some("tls_insecure_skip_verify") => {
                                    tls = true;
                                    insecure = true;
                                }
                                Some("versions") if t.args.iter().any(|v| v == "h2c") => h2c = true,
                                Some("versions" | "keepalive" | "keepalive_idle_conns" | "dial_timeout" | "read_timeout" | "write_timeout" | "response_header_timeout") => {}
                                Some(other) => ctx.warn(t.line, format!("transport http {other}: not supported")),
                                None => {}
                            }
                        }
                    }
                    Some("lb_policy" | "lb_try_duration" | "lb_try_interval" | "lb_retries") => {
                        ctx.warn(b.line, "load balancing: upstreams are tried in weighted turns, with failover; the policy is not kept")
                    }
                    Some(h) if h.starts_with("health_") => ctx.warn(b.line, format!("{h}: upstreams are watched passively (a failed one rests for a while)")),
                    Some("flush_interval" | "buffer_requests" | "buffer_responses" | "max_buffer_size" | "trusted_proxies" | "stream_timeout" | "stream_close_delay") => {}
                    Some(other) => ctx.warn(b.line, format!("reverse_proxy {other}: not supported")),
                    None => {}
                }
            }
            let mut ups = Vec::new();
            for t in &tos {
                // a variable with a fixed value, written into the upstream
                let mut t = t.clone();
                for (k, v) in m.vars.iter().filter(|(_, v)| !v.contains('{')) {
                    t = t.replace(&format!("{{vars.{k}}}"), v).replace(&format!("{{http.vars.{k}}}"), v);
                }
                if let Some(urls) = upstream_urls(ctx, &t, tls, h2c, line) {
                    ups.extend(urls.into_iter().map(|u| json!({ "url": u, "tls_insecure": insecure })));
                }
            }
            if ups.is_empty() {
                ctx.warn(line, "reverse_proxy without a usable upstream: skipped");
                return;
            }
            push(out, Action::Proxy { upstreams: ups }, cond, m);
        }
        "file_server" => {
            let mut root = None;
            let mut index = Vec::new();
            if args.first().map(String::as_str) == Some("browse") {
                ctx.warn(line, "file_server browse: directory listings are not served");
            }
            for b in l.block.iter().flatten() {
                match b.args.first().map(String::as_str) {
                    Some("root") => root = b.args.get(1).cloned(),
                    Some("index") => index = b.args[1..].to_vec(),
                    Some("browse") => ctx.warn(b.line, "file_server browse: directory listings are not served"),
                    Some("hide") => ctx.warn(b.line, "file_server hide: dot files are always hidden; other names are served"),
                    Some("precompressed" | "disable_canonical_uris" | "pass_thru" | "status" | "fs") | None => {}
                    Some(other) => ctx.warn(b.line, format!("file_server {other}: not supported")),
                }
            }
            ctx.files_hint = true;
            push(out, Action::Files { root, index }, cond, mods.clone());
        }
        _ => {}
    }
}

fn emit(ctx: &mut Ctx, site: &Site, r: &Route, priority: i32) -> Option<Value> {
    let mut v = Map::new();
    let mut name = format!("caddy {} {}{}", site.label, r.cond.prefix, if r.cond.exact { "" } else { "*" });
    if !r.cond.m.is_empty() {
        name.push_str(" (match)");
    }
    name.push_str(&format!(": {}", r.what));
    if name.len() > 120 {
        let mut cut = 117;
        while !name.is_char_boundary(cut) {
            cut -= 1;
        }
        name.truncate(cut);
        name.push_str("...");
    }
    v.insert("name".into(), name.into());
    let hosts = r.cond.hosts.clone().unwrap_or_else(|| site.hosts.clone());
    v.insert("hosts".into(), json!(hosts));
    if let Some(p) = site.port {
        v.insert("listen_port".into(), json!(p));
    }
    v.insert("path_prefix".into(), json!(r.cond.prefix));
    if r.cond.exact {
        v.insert("exact_path".into(), json!(true));
    }
    if !r.cond.m.is_empty() {
        v.insert("match".into(), serde_json::to_value(&r.cond.m).unwrap_or(Value::Null));
    }
    let mut strip = r.cond.strip;
    if let Some(sp) = &r.mods.strip_path {
        if sp.trim_end_matches('/') == r.cond.prefix.trim_end_matches('/') && !r.cond.exact {
            strip = true;
        } else {
            ctx.warnings.push(format!("{}: uri strip_prefix {sp} is not this rule's path prefix ({}): not applied", r.what, r.cond.prefix));
        }
    }
    if strip {
        v.insert("strip_prefix".into(), json!(true));
    }
    if let Some(rw) = &r.mods.rewrite {
        if strip {
            ctx.warnings.push(format!("{}: rewrite together with a stripped prefix is not supported: the rewrite is left out", r.what));
        } else {
            v.insert("rewrite_path".into(), json!(rw));
        }
    }
    v.insert("priority".into(), json!(priority));
    if !ctx.opts.nodes.is_empty() {
        v.insert("nodes".into(), json!(ctx.opts.nodes));
    }
    let https_site = !site.http_only && !ctx.auto_https_off;
    v.insert("auto_https".into(), json!(https_site));
    v.insert("https_redirect".into(), json!(https_site && !hosts.is_empty()));
    match &r.action {
        Action::Proxy { upstreams } => {
            if r.mods.mask_errors == Some(true) {
                v.insert("mask_upstream_errors".into(), json!(true));
            }
            v.insert("upstreams".into(), json!(upstreams));
            v.insert("preserve_host".into(), json!(r.mods.preserve_host.unwrap_or(true)));
        }
        Action::Files { root, index } => {
            let Some(root) = root.clone().or_else(|| r.mods.root.clone()) else {
                ctx.warnings.push(format!("site {}: file_server without root: skipped", site.label));
                return None;
            };
            v.insert("file_root".into(), json!(root));
            if !index.is_empty() {
                v.insert("index_files".into(), json!(index));
            }
            if !r.mods.try_files.is_empty() {
                v.insert("try_files".into(), json!(r.mods.try_files));
            }
        }
        Action::Respond { status, body } => {
            v.insert("respond".into(), json!({ "status": status, "body": body }));
        }
        Action::Redirect { to, code } => {
            v.insert("redirect_url".into(), json!(to));
            v.insert("redirect_status".into(), json!(code));
        }
    }
    if !r.mods.try_files.is_empty() && !matches!(r.action, Action::Files { .. }) {
        ctx.warnings.push(format!("{}: try_files only works with file_server here: not applied", r.what));
    }
    let set = |v: &mut Map<String, Value>, k: &str, m: &BTreeMap<String, String>| {
        if !m.is_empty() {
            v.insert(k.into(), json!(m));
        }
    };
    set(&mut v, "set_request_headers", &r.mods.set_req);
    set(&mut v, "set_response_headers", &r.mods.set_resp);
    if !r.mods.strip_req.is_empty() {
        v.insert("strip_request_headers".into(), json!(r.mods.strip_req));
    }
    if !r.mods.strip_resp.is_empty() {
        v.insert("strip_response_headers".into(), json!(r.mods.strip_resp));
    }
    if let Some(b) = &r.mods.basic_auth {
        v.insert("basic_auth".into(), b.clone());
    }
    if let Some(f) = &r.mods.forward_auth {
        v.insert("forward_auth".into(), f.clone());
    }
    if !r.mods.vars.is_empty() {
        v.insert("vars".into(), json!(r.mods.vars));
    }
    if let Some(name) = &r.mods.access_log {
        let base = if name.is_empty() { site.hosts.first().cloned().unwrap_or_else(|| "site".into()) } else { name.clone() };
        let clean: String = base.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') { c } else { '_' }).take(64).collect();
        v.insert("access_log".into(), json!(clean.trim_end_matches(".log")));
    }
    Some(Value::Object(v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::items::LocalProxyRule;

    fn run(text: &str) -> Imported {
        import(text, &Options { nodes: vec![], priority: 100, base_dir: None, env: false }).unwrap()
    }

    /// What is pasted is bounded before it is taken apart.
    #[test]
    fn a_caddyfile_that_grows_or_nests_without_end_is_refused() {
        let opts = Options { nodes: vec![], priority: 100, base_dir: None, env: false };
        let refused = |text: &str| import(text, &opts).map(|_| ()).unwrap_err();
        assert!(refused(&"{ ".repeat(500_000)).contains("nest"), "one block in another");
        assert!(refused(&format!("a.example {}", "route {\n".repeat(200_000))).contains("nest"));
        // snippets that each import the next ten times
        let mut text = String::from("(s0) {\n header X 1\n}\n");
        for n in 1..8 {
            text += &format!("(s{n}) {{\n{}}}\n", format!(" import s{}\n", n - 1).repeat(10));
        }
        assert!(refused(&format!("{text}a.example {{\n import s7\n}}\n")).contains("too large"));
        // and a parameter that is written a hundred times at each step
        let mut text = String::from("(p0) {\n header X {args[0]}\n}\n");
        for n in 1..9 {
            text += &format!("(p{n}) {{\n import p{} {}\n}}\n", n - 1, "{args[0]}".repeat(100));
        }
        assert!(refused(&format!("{text}a.example {{\n import p8 xyz\n}}\n")).contains("too large"));
        let sites = |n: usize| (0..n).map(|n| format!("h{n}.example {{\n respond /x 200\n}}\n")).collect::<String>();
        assert!(refused(&sites(MAX_RULES + 1)).contains("rules would come of it"));
        assert_eq!(run(&sites(50)).rules.len(), 50);
        // what parameters are for works as before
        let params: Vec<String> = ["one", "{args[0]}"].map(String::from).into();
        let line = Line { args: vec!["{args[0]}-{args.1}-{args[:]}-{args[7]}-{args".into()], block: None, line: 1, quoted: vec![false] };
        assert_eq!(with_args(line, &params).args, ["one-{args[0]}-one {args[0]}-{args[7]}-{args"]);
    }

    fn valid(v: &Value) -> LocalProxyRule {
        let mut r: LocalProxyRule = serde_json::from_value(v.clone()).unwrap();
        r.validate().unwrap_or_else(|e| panic!("{v}: {e:?}"));
        r
    }

    #[test]
    fn hidden_errors_become_masked_upstream_errors() {
        let out = run(r#"
{
    admin off
    auto_https off
}
:3443 {
    bind 127.0.0.1
    header -Server
    header -Alt-Svc
    header -Via
    header -X-Powered-By
    reverse_proxy 127.0.0.1:2443 {
        flush_interval -1
        @hidden_error status 4xx 5xx
        handle_response @hidden_error {
            header Cache-Control "private, no-store"
            respond "not found" 404
        }
    }
    handle_errors {
        respond "not found" 404
    }
}
"#);
        assert_eq!(out.rules.len(), 1, "{:?}", out.warnings);
        let r = valid(&out.rules[0]);
        assert!(r.mask_upstream_errors);
        for h in ["server", "alt-svc", "via", "x-powered-by"] {
            assert!(r.strip_response_headers.iter().any(|x| x.eq_ignore_ascii_case(h)), "{h}: {:?}", r.strip_response_headers);
        }
        assert!(!out.warnings.iter().any(|w| w.contains("not supported")), "{:?}", out.warnings);

        // a handle_response that does something else is not taken for hiding errors
        let out = run(r#"
:3443 {
    reverse_proxy 127.0.0.1:2443 {
        @ok status 2xx
        handle_response @ok {
            respond "fine" 200
        }
    }
}
"#);
        assert!(!valid(&out.rules[0]).mask_upstream_errors);
        assert!(out.warnings.iter().any(|w| w.contains("handle_response")), "{:?}", out.warnings);

        // handle_errors alone hides errors too
        let out = run(":8443 {\n reverse_proxy 127.0.0.1:10002\n handle_errors {\n respond \"\" 404\n }\n}\n");
        assert!(valid(&out.rules[0]).mask_upstream_errors);
    }

    #[test]
    fn catchall_handle_errors_covers_other_sites_of_its_port() {
        // Caddy answers the errors of a.example with the :3443 site's
        // handle_errors (one listener, one list of error routes), but lets the
        // upstream's own 4xx/5xx through
        let out = run(r#"
https://a.example:3443 {
    reverse_proxy 127.0.0.1:28080
}
https://b.example:4443 {
    reverse_proxy 127.0.0.1:28081
}
:3443 {
    reverse_proxy 127.0.0.1:2443
    handle_errors {
        respond "not found" 404
    }
}
"#);
        let by = |h: &str| out.rules.iter().map(valid).find(|r| r.hosts == vec![h.to_string()]).unwrap();
        let a = by("a.example");
        assert!(a.mask_unreachable && !a.mask_upstream_errors);
        let b = by("b.example");
        assert!(!b.mask_unreachable && !b.mask_upstream_errors);
        let any = out.rules.iter().map(valid).find(|r| r.hosts.is_empty()).unwrap();
        assert!(any.mask_upstream_errors && !any.mask_unreachable);
        assert!(out.warnings.iter().any(|w| w.contains("mask_unreachable")), "{:?}", out.warnings);
    }

    #[test]
    fn a_typical_caddyfile() {
        let out = run(r#"
# globals
{
    email admin@example.com
}

(common) {
    header -Server
    encode zstd gzip
}

example.com, www.example.com {
    import common
    @api {
        path /api/*
        method GET POST
    }
    basicauth /admin/* {
        alice JDJhJDEwJEVCNmdaNEg2Ti5iejRMYkF3MFZhZ3VtV3E1SzBWZEZ5Q3RWc0pzOFJWNXZGZjl2L3BGdHV5
    }
    reverse_proxy @api app:8080 {
        header_up Host {upstream_hostport}
        header_up X-Real-IP {remote_host}
    }
    handle_path /static/* {
        root * /srv/static
        file_server
    }
    redir /old /new permanent
    reverse_proxy localhost:3000
    log {
        output file /var/log/caddy/example.log
    }
}

http://plain.example {
    respond "hello {host}" 200
}

:8080 {
    reverse_proxy 127.0.0.1:9000-9001
}
"#);
        let rules: Vec<LocalProxyRule> = out.rules.iter().map(valid).collect();
        let names: Vec<&str> = rules.iter().map(|r| r.name.as_str()).collect();
        // Caddy's order: redir, handle_path, reverse_proxy (matched first), then the admin copy before the catch-all
        assert!(rules[0].redirect_url.as_deref() == Some("/new") && rules[0].redirect_status == Some(301) && rules[0].exact_path, "{names:?}");
        assert_eq!(rules[1].path_prefix, "/static/");
        assert!(rules[1].strip_prefix && rules[1].file_root.as_deref() == Some("/srv/static"));
        let api = &rules[2];
        assert_eq!((api.path_prefix.as_str(), api.matcher.methods.clone()), ("/api/", vec!["GET".to_string(), "POST".to_string()]));
        assert_eq!(api.upstreams[0].url, "http://app:8080");
        assert!(!api.preserve_host);
        assert_eq!(api.set_request_headers.get("x-real-ip").map(String::as_str), Some("{remote_host}"));
        let admin = &rules[3];
        assert_eq!(admin.path_prefix, "/admin/");
        assert!(admin.basic_auth.as_ref().unwrap().users["alice"].starts_with("$2a$10$"));
        let all = &rules[4];
        assert!(all.path_prefix == "/" && all.basic_auth.is_none() && all.upstreams[0].url == "http://localhost:3000");
        assert_eq!(all.hosts, vec!["example.com", "www.example.com"]);
        assert!(all.https_redirect && all.strip_response_headers == vec!["server"]);
        assert_eq!(all.access_log.as_deref(), Some("example"));
        // priorities follow one another
        assert!(rules.windows(2).all(|w| w[0].priority < w[1].priority));
        let plain = rules.iter().find(|r| r.hosts == ["plain.example"]).unwrap();
        assert!(!plain.https_redirect && !plain.auto_https && plain.respond.as_ref().unwrap().body == "hello {host}");
        let port = rules.iter().find(|r| r.listen_port == Some(8080)).unwrap();
        assert!(port.hosts.is_empty() && port.upstreams.len() == 2);
        assert!(out.warnings.iter().any(|w| w.contains("--docker-socket")), "{:?}", out.warnings);
    }

    #[test]
    fn matchers_not_regex_and_warnings() {
        let out = run(r#"
site.example {
    @bots {
        header User-Agent *bot*
        not remote_ip 10.0.0.0/8
    }
    respond @bots "no bots" 403
    @old path_regexp old ^/v1/(.*)$
    rewrite @old /v2/{re.old.1}
    php_fastcgi localhost:9000
    reverse_proxy unix//run/app.sock
    reverse_proxy https://backend.internal {
        transport http {
            tls_insecure_skip_verify
        }
    }
}
"#);
        let rules: Vec<LocalProxyRule> = out.rules.iter().map(valid).collect();
        let bots = &rules[0];
        assert_eq!(bots.respond.as_ref().unwrap().status, 403);
        assert_eq!(bots.matcher.headers["user-agent"], vec!["*bot*"]);
        assert_eq!(bots.matcher.not[0].remote_ip, vec!["10.0.0.0/8"]);
        let up = rules.iter().find(|r| r.rewrite_path.is_none() && r.upstreams.first().is_some_and(|u| u.url == "https://backend.internal")).unwrap();
        assert!(up.upstreams[0].tls_insecure);
        // the rewrite applies to the old paths only: a copy of the catch-all for them, before it
        let rw = rules.iter().find(|r| r.rewrite_path.is_some() && !r.upstreams.is_empty()).unwrap();
        assert_eq!(rw.matcher.path_regex.as_deref(), Some("^/v1/(.*)$"));
        assert!(rw.priority < up.priority);
        let w = out.warnings.join("\n");
        assert!(w.contains("php_fastcgi") && w.contains("unix sockets"), "{w}");
    }

    #[test]
    fn single_site_without_braces_and_env() {
        std::env::set_var("FUCF_TEST_CADDY_UP", "10.0.0.5:81");
        let opts = Options { nodes: vec!["my".into()], priority: 5, base_dir: None, env: true };
        let out = import("api.example\nreverse_proxy {$FUCF_TEST_CADDY_UP} {$NOPE:127.0.0.1:82}\n", &opts).unwrap();
        let r = valid(&out.rules[0]);
        assert_eq!(r.nodes, vec!["my"]);
        assert_eq!(r.priority, 5);
        assert_eq!(r.upstreams.iter().map(|u| u.url.as_str()).collect::<Vec<_>>(), vec!["http://10.0.0.5:81", "http://127.0.0.1:82"]);
        // from the panel, the server's environment is not read
        let opts = Options { env: false, ..opts };
        let out = import("api.example\nreverse_proxy {$FUCF_TEST_CADDY_UP:1.2.3.4:80}\n", &opts).unwrap();
        assert_eq!(valid(&out.rules[0]).upstreams[0].url, "http://1.2.3.4:80");
    }

    #[test]
    fn expressions_vars_and_header_groups() {
        let out = run(r#"
:443 {
    vars upstream_port 9090
    @ab expression `{http.request.tls.server_name} in ["a.example", "b.example"]`
    @c {
        expression {http.request.tls.server_name} == "c.example"
        protocol https
    }
    @d `{host}.endsWith(".d.example")`
    @sni vars {http.request.tls.server_name} e.example f.example
    @ua header_regexp ua User-Agent ^Mozilla/(\d+)
    @tag vars_regexp tag {http.request.tls.server_name} ^(\w+)\.g\.example$
    header @ua X-Ver {re.ua.1}
    respond @tag "tag {re.tag.1}" 200
    reverse_proxy @ab 127.0.0.1:8080
    reverse_proxy @c 127.0.0.1:8081
    reverse_proxy @d 127.0.0.1:8082
    reverse_proxy @sni 127.0.0.1:{vars.upstream_port}
    reverse_proxy 127.0.0.1:8083
}
"#);
        let rules: Vec<LocalProxyRule> = out.rules.iter().map(valid).collect();
        let by_up = |port: &str| rules.iter().find(|r| r.upstreams.first().is_some_and(|u| u.url.ends_with(port))).unwrap_or_else(|| panic!("{port}: {:#?}", out.rules));
        assert_eq!(by_up(":8080").matcher.expression.as_deref(), Some(r#"{http.request.tls.server_name} in ["a.example", "b.example"]"#));
        assert_eq!(by_up(":8081").matcher.expression.as_deref(), Some(r#"({http.request.tls.server_name} == "c.example") && protocol('https')"#));
        assert_eq!(by_up(":8082").matcher.expression.as_deref(), Some(r#"{host}.endsWith(".d.example")"#));
        assert_eq!(by_up(":8082").vars.get("upstream_port").map(String::as_str), Some("9090"));
        // a variable with a fixed value in an upstream is written into it
        assert!(by_up(":9090").matcher.vars.contains_key("{http.request.tls.server_name}"));
        let tag = rules.iter().find(|r| r.respond.is_some()).unwrap();
        assert_eq!(tag.respond.as_ref().unwrap().body, "tag {re.http.request.tls.server_name.1}");
        assert_eq!(tag.matcher.vars_regex.get("{http.request.tls.server_name}").map(String::as_str), Some(r"^(\w+)\.g\.example$"));
        let ua = rules.iter().find(|r| !r.matcher.header_regex.is_empty()).unwrap_or_else(|| panic!("{rules:#?}"));
        assert_eq!(ua.set_response_headers.get("x-ver").map(String::as_str), Some("{re.user-agent.1}"));
        assert_eq!(ua.matcher.header_regex.get("user-agent").map(String::as_str), Some(r"^Mozilla/(\d+)"));
        assert!(!out.warnings.iter().any(|w| w.contains("no counterpart")), "{:?}", out.warnings);
    }

    #[test]
    fn header_lines_with_one_matcher_are_one_set() {
        // a Matrix server's well-known answers: both headers, on every answer under the path
        let out = run(r#"
chat.example {
    header /.well-known/matrix/* Access-Control-Allow-Origin "*"
    header /.well-known/matrix/* Content-Type application/json
    respond /.well-known/matrix/server `{"m.server": "chat.example:443"}` 200
    reverse_proxy conduit:6167
}
"#);
        let rules: Vec<LocalProxyRule> = out.rules.iter().map(valid).collect();
        let server: Vec<&LocalProxyRule> = rules.iter().filter(|r| r.path_prefix == "/.well-known/matrix/server").collect();
        assert_eq!(server.len(), 2, "{rules:#?}");
        assert_eq!(server[0].set_response_headers.len(), 2, "{rules:#?}");
        assert_eq!(server[0].respond.as_ref().unwrap().body, r#"{"m.server": "chat.example:443"}"#);
        assert!(server[1].set_response_headers.is_empty());
        let proxied = rules.iter().find(|r| r.path_prefix == "/.well-known/matrix/").unwrap();
        assert_eq!(proxied.set_response_headers.len(), 2);
        assert!(!out.warnings.iter().any(|w| w.contains("matchers of their own")), "{:?}", out.warnings);
    }

    #[test]
    fn sni_vars_matcher() {
        let out = run(":443 {\n @sni vars {http.request.tls.server_name} e.example\n reverse_proxy @sni 127.0.0.1:1\n}\n");
        let r = valid(&out.rules[0]);
        assert_eq!(r.matcher.vars.get("{http.request.tls.server_name}"), Some(&vec!["e.example".to_string()]));
    }

    #[test]
    fn sni_routed_doh_behind_a_tcp_proxy() {
        // the shape of a node where a TCP proxy hands one listener several SNIs
        let out = run(r#"
{
    auto_https off
    admin off
}
:3443 {
    bind 127.0.0.1
    header -Server
    @pseudo_v4 header_regexp CF-Connecting-IP ^(24[0-9]|25[0-5])\.
    @doh {
        expression `{http.request.tls.server_name} == "doh.example"`
        path /q
    }
    handle @doh {
        route {
            vars client_ip {http.request.header.CF-Connecting-IP}
            vars @pseudo_v4 client_ip {http.request.header.CF-Connecting-IPv6}
            rewrite * /dns-query
            reverse_proxy 127.0.0.1:18053 {
                @err status 4xx 5xx
                handle_response @err {
                    header Cache-Control "private, no-store"
                    respond "not found" 404
                }
                header_up X-Forwarded-For {http.vars.client_ip}
                header_up -CF-Connecting-IP
            }
        }
    }
    handle {
        reverse_proxy 127.0.0.1:2443
    }
    handle_errors {
        header Cache-Control "private, no-store"
        respond "not found" 404
    }
}
"#);
        let rules: Vec<LocalProxyRule> = out.rules.iter().map(valid).collect();
        assert_eq!(rules.len(), 3, "{rules:#?}");
        let (v6, v4) = (&rules[0], &rules[1]);
        for r in [v6, v4] {
            assert_eq!(r.matcher.expression.as_deref(), Some(r#"{http.request.tls.server_name} == "doh.example""#));
            assert_eq!(r.rewrite_path.as_deref(), Some("/dns-query"));
            assert_eq!(r.set_request_headers.get("x-forwarded-for").map(String::as_str), Some("{http.vars.client_ip}"));
            assert!(r.mask_upstream_errors);
        }
        // the conditional vars come first, so they win where both hold
        assert_eq!(v6.vars.get("client_ip").map(String::as_str), Some("{http.request.header.CF-Connecting-IPv6}"));
        assert_eq!(v4.vars.get("client_ip").map(String::as_str), Some("{http.request.header.CF-Connecting-IP}"));
        assert!(v6.priority < v4.priority);
        assert!(rules[2].mask_upstream_errors && rules[2].matcher.expression.is_none());
        // the masked 404 already carries Cache-Control: private, no-store
        assert!(!out.warnings.iter().any(|w| w.contains("headers set only")), "{:?}", out.warnings);
        assert!(out.warnings.iter().any(|w| w.starts_with("line 7: bind")) || out.warnings.iter().any(|w| w.contains("bind 127.0.0.1")), "{:?}", out.warnings);
    }

    #[test]
    fn broken_input_is_an_error() {
        assert!(import("a.example {\n reverse_proxy x:1\n", &Options { nodes: vec![], priority: 0, base_dir: None, env: false }).is_err());
        assert!(import("a.example {\n respond \"x\n}\n", &Options { nodes: vec![], priority: 0, base_dir: None, env: false }).is_err());
    }
}
