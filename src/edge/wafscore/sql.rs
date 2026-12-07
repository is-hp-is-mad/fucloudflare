//! SQL injection read as SQL, after libinjection's idea: the value is cut
//! into SQL tokens three times, as if it were pasted into a query bare,
//! inside '…' and inside "…", and the token shapes an injection needs are
//! looked for: a quote that ends the string and goes on as SQL (`' OR 1=1`,
//! `admin'--`), `UNION SELECT`, a second statement after `;`, a tautology,
//! timing and file functions. Words alone ("select a union card") are not
//! enough, and neither is an apostrophe ("O'Brien", "the kids' and parents'").

use super::{Finding, CERTAIN, STRONG, WEAK};

#[derive(Debug, Clone, PartialEq)]
enum Kind {
    Str,
    Num,
    Word,
    Var,
    Cmp,
    Logic,
    Op,
    LParen,
    RParen,
    Comma,
    Semi,
    Comment,
    Other,
}

#[derive(Debug, Clone)]
struct Tok {
    kind: Kind,
    /// Words in lower case; the content of a string.
    text: String,
}

const MAX_TOKENS: usize = 2048;

/// The tokens of `s`, as if it started inside a string quoted with `quote`.
/// The first token is then that string's end, and `None` comes back when
/// the value never leaves it.
fn lex(s: &str, quote: Option<char>) -> Option<Vec<Tok>> {
    let c: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    if let Some(q) = quote {
        let (text, end, closed) = string(&c, 0, q);
        if !closed {
            return None;
        }
        out.push(Tok { kind: Kind::Str, text });
        i = end;
    }
    let tok = |kind, text: String| Tok { kind, text };
    while i < c.len() && out.len() < MAX_TOKENS {
        let ch = c[i];
        let next = c.get(i + 1).copied().unwrap_or('\0');
        if ch.is_whitespace() || ch == '\u{a0}' {
            i += 1;
        } else if ch == '/' && next == '*' {
            // MySQL runs what is in /*! … */: read it as SQL
            if c.get(i + 2) == Some(&'!') {
                i += 3;
                while i < c.len() && c[i].is_ascii_digit() {
                    i += 1;
                }
                continue;
            }
            let end = (i + 2..c.len().saturating_sub(1)).find(|&j| c[j] == '*' && c[j + 1] == '/').map(|j| j + 2).unwrap_or(c.len());
            out.push(tok(Kind::Comment, String::new()));
            i = end;
        } else if ch == '*' && next == '/' {
            i += 2;
        } else if ch == '#' || (ch == '-' && next == '-') {
            out.push(tok(Kind::Comment, String::new()));
            i = c.iter().skip(i).position(|&x| x == '\n').map(|p| i + p).unwrap_or(c.len());
        } else if ch == '\'' || ch == '"' {
            let (text, end, _) = string(&c, i + 1, ch);
            out.push(tok(Kind::Str, text));
            i = end;
        } else if ch == '`' {
            let end = c.iter().skip(i + 1).position(|&x| x == '`').map(|p| i + 2 + p).unwrap_or(c.len());
            out.push(tok(Kind::Word, c[i + 1..end.saturating_sub(1).max(i + 1)].iter().collect::<String>().to_lowercase()));
            i = end;
        } else if ch.is_ascii_digit() || (ch == '.' && next.is_ascii_digit()) {
            let start = i;
            if ch == '0' && matches!(next, 'x' | 'X' | 'b' | 'B') {
                i += 2;
            }
            while i < c.len() && (c[i].is_ascii_alphanumeric() || c[i] == '.') {
                i += 1;
            }
            out.push(tok(Kind::Num, c[start..i].iter().collect()));
        } else if ch.is_alphabetic() || ch == '_' || ch == '$' {
            let start = i;
            while i < c.len() && (c[i].is_alphanumeric() || matches!(c[i], '_' | '$' | '.')) {
                i += 1;
            }
            let w: String = c[start..i].iter().collect::<String>().to_lowercase();
            let kind = match w.as_str() {
                "or" | "and" | "xor" | "div" => Kind::Logic,
                "like" | "rlike" | "regexp" | "is" | "in" | "between" | "sounds" => Kind::Cmp,
                _ => Kind::Word,
            };
            out.push(tok(kind, w));
        } else if ch == '@' {
            let start = i;
            i += 1;
            while i < c.len() && (c[i].is_alphanumeric() || matches!(c[i], '_' | '@' | '.')) {
                i += 1;
            }
            out.push(tok(Kind::Var, c[start..i].iter().collect::<String>().to_lowercase()));
        } else {
            let two: String = c[i..(i + 2).min(c.len())].iter().collect();
            let three: String = c[i..(i + 3).min(c.len())].iter().collect();
            let (kind, len) = if three == "<=>" {
                (Kind::Cmp, 3)
            } else if matches!(two.as_str(), "<>" | "!=" | "<=" | ">=") {
                (Kind::Cmp, 2)
            } else if matches!(two.as_str(), "||" | "&&") {
                (Kind::Logic, 2)
            } else {
                match ch {
                    '=' | '<' | '>' => (Kind::Cmp, 1),
                    '+' | '-' | '*' | '/' | '%' | '^' | '|' | '&' | '~' | '!' => (Kind::Op, 1),
                    '(' => (Kind::LParen, 1),
                    ')' => (Kind::RParen, 1),
                    ',' => (Kind::Comma, 1),
                    ';' => (Kind::Semi, 1),
                    _ => (Kind::Other, 1),
                }
            };
            out.push(tok(kind, c[i..(i + len).min(c.len())].iter().collect()));
            i += len;
        }
    }
    Some(out)
}

/// A string from `start` to its closing `q` (doubled or backslashed quotes
/// do not close it): its content, where reading goes on, and whether it closed.
fn string(c: &[char], start: usize, q: char) -> (String, usize, bool) {
    let mut s = String::new();
    let mut i = start;
    while i < c.len() {
        if c[i] == '\\' && i + 1 < c.len() {
            s.push(c[i + 1]);
            i += 2;
        } else if c[i] == q {
            if c.get(i + 1) == Some(&q) {
                s.push(q);
                i += 2;
            } else {
                return (s, i + 1, true);
            }
        } else {
            s.push(c[i]);
            i += 1;
        }
    }
    (s, i, false)
}

fn is(t: Option<&&Tok>, kind: Kind) -> bool {
    t.is_some_and(|t| t.kind == kind)
}

fn word(t: Option<&&Tok>, words: &[&str]) -> bool {
    t.is_some_and(|t| t.kind == Kind::Word && words.contains(&t.text.as_str()))
}

/// A function call: `name (`.
fn call(s: &[&Tok], i: usize, names: &[&str]) -> bool {
    word(s.get(i), names) && is(s.get(i + 1), Kind::LParen)
}

const TIMING: &[&str] = &["sleep", "benchmark", "pg_sleep", "dbms_lock.sleep", "dbms_pipe.receive_message", "randomblob"];
const FILES: &[&str] = &["load_file", "xp_cmdshell", "sp_oacreate", "utl_http.request", "utl_inaddr.get_host_address", "lo_import", "pg_read_file", "pg_ls_dir"];
const ERRORS: &[&str] = &["extractvalue", "updatexml", "geometrycollection", "multipoint", "polygon", "linestring", "exp", "gtid_subset", "json_keys"];
const INFO: &[&str] = &["version", "database", "user", "current_user", "system_user", "schema", "session_user", "@@version", "@@datadir", "@@hostname"];
const CATALOG: &[&str] = &["information_schema", "pg_catalog", "sysobjects", "syscolumns", "sqlite_master", "mysql.user", "sys.objects", "sys.tables", "all_tables", "user_tables"];
const STATEMENTS: &[&str] = &["select", "insert", "update", "delete", "drop", "create", "alter", "truncate", "exec", "execute", "declare", "shutdown", "waitfor", "grant", "revoke", "rename", "replace", "load", "call", "set", "handler", "copy"];

fn catalog(t: &Tok) -> bool {
    // (no string is built: this runs for every word of every value looked at)
    CATALOG.iter().any(|c| t.text.strip_prefix(c).is_some_and(|rest| rest.is_empty() || rest.starts_with('.')))
}

/// The worst shape in one reading of the value.
fn shapes(all: &[Tok], broke: bool, out: &mut Vec<Finding>) {
    let s: Vec<&Tok> = all.iter().filter(|t| t.kind != Kind::Comment).collect();
    let mut add = |points: u32, why: &str| out.push(Finding { rule: "100001", points, why: why.to_string() });
    // where the value goes on after the string it broke out of (past any `)`)
    let after = if broke { s.iter().skip(1).position(|t| t.kind != Kind::RParen).map(|p| p + 1) } else { None };
    // right where the value leaves the string (a quote elsewhere in it proves nothing)
    let near = |i: usize| after.is_some_and(|a| i <= a + 1);
    // admin'--, admin'#, ')/*
    if broke && all.iter().skip(1).find(|t| t.kind != Kind::RParen).is_some_and(|t| t.kind == Kind::Comment) {
        add(STRONG, "a quote ends the string and a comment cuts the query");
    }
    if let Some(a) = after {
        // ' OR 1=1, ' AND 'a'='a, ') or ('x'='x, ' or sleep(5)
        let logic = s[a].kind == Kind::Logic || (s[a].kind == Kind::Op && matches!(s[a].text.as_str(), "|" | "&" | "^"));
        if logic {
            let e = a + 1;
            let cmp_soon = s[e..(e + 5).min(s.len())].iter().any(|t| t.kind == Kind::Cmp);
            let operand = matches!(s.get(e).map(|t| &t.kind), Some(Kind::Num | Kind::Str | Kind::Var | Kind::LParen));
            let literal = word(s.get(e), &["true", "false", "null", "not", "exists"]);
            let ends = s.len() <= e + 1 || all.last().is_some_and(|t| t.kind == Kind::Comment);
            if call(&s, e, TIMING) || call(&s, e, &["exists", "if", "case", "substring", "substr", "ascii", "ord", "length", "char"]) {
                add(CERTAIN, "a quote ends the string and goes on with a condition");
            } else if (operand || literal || s.get(e).is_some_and(|t| t.kind == Kind::Word)) && cmp_soon {
                add(CERTAIN, "a quote ends the string and goes on with a condition");
            } else if (operand || literal) && (ends || is(s.get(e + 1), Kind::Logic)) {
                add(CERTAIN, "a quote ends the string and goes on with a condition");
            } else if operand || literal {
                add(STRONG, "a quote ends the string and goes on with OR or AND");
            }
        }
        if s[a].kind == Kind::Semi && word(s.get(a + 1), STATEMENTS) {
            add(CERTAIN, "a quote ends the string and a second statement follows");
        }
        if word(s.get(a), &["union"]) || (s[a].kind == Kind::Op && word(s.get(a + 1), &["select"])) || word(s.get(a), &["order", "group", "having", "procedure", "into", "limit"]) && (is(s.get(a + 2), Kind::Num) || is(s.get(a + 1), Kind::Num)) {
            add(STRONG, "a quote ends the string and the query goes on");
        }
    }
    for i in 0..s.len() {
        let t = s[i];
        // UNION [ALL|DISTINCT] [(] SELECT
        if t.kind == Kind::Word && t.text == "union" {
            let mut j = i + 1;
            if word(s.get(j), &["all", "distinct"]) {
                j += 1;
            }
            while is(s.get(j), Kind::LParen) {
                j += 1;
            }
            if word(s.get(j), &["select"]) {
                let rest = &s[j + 1..(j + 24).min(s.len())];
                let columns = rest.iter().filter(|t| t.kind == Kind::Comma).count();
                let sure = after == Some(i)
                    || (i > 0 && matches!(s[i - 1].kind, Kind::Num | Kind::Str | Kind::RParen))
                    || rest.iter().any(|t| (t.kind == Kind::Word && (t.text == "from" || t.text == "null" || catalog(t))) || t.kind == Kind::Var)
                    || (columns >= 1 && rest.iter().take(columns * 2 + 1).all(|t| matches!(t.kind, Kind::Num | Kind::Comma | Kind::Str)))
                    || rest.first().is_some_and(|t| t.kind == Kind::Num || (t.kind == Kind::Op && t.text == "*"));
                let shaped = columns >= 1 || rest.iter().any(|t| t.kind == Kind::LParen) || all.last().is_some_and(|t| t.kind == Kind::Comment);
                add(if sure { CERTAIN } else if shaped { STRONG } else { WEAK }, "UNION SELECT");
            }
        }
        // a second statement: ; DROP TABLE, ; EXEC xp_…, ; SELECT … FROM
        if t.kind == Kind::Semi && i + 1 < s.len() {
            let k = s[i + 1];
            let n = s.get(i + 2);
            let shape = match k.text.as_str() {
                "drop" | "truncate" | "alter" | "create" => word(n, &["table", "database", "schema", "user", "procedure", "function", "view", "index", "trigger", "login"]),
                "exec" | "execute" => n.is_some_and(|n| n.kind == Kind::Word && (n.text.starts_with("xp_") || n.text.starts_with("sp_") || n.text.starts_with("master.") || n.text == "immediate")) || is(n, Kind::LParen),
                "declare" => is(n, Kind::Var),
                "shutdown" => n.is_none() || is(n, Kind::Semi),
                "waitfor" => word(n, &["delay", "time"]),
                "select" => s[i + 2..(i + 16).min(s.len())].iter().any(|t| (t.kind == Kind::Word && (t.text == "from" || TIMING.contains(&t.text.as_str()) || catalog(t))) || t.kind == Kind::Var),
                "insert" => word(n, &["into"]),
                "update" => s.get(i + 3).is_some_and(|t| t.kind == Kind::Word && t.text == "set"),
                "delete" => word(n, &["from"]),
                "grant" | "revoke" => word(n, &["all", "select", "insert", "update", "delete", "execute"]),
                _ => false,
            };
            if k.kind == Kind::Word && shape {
                let destructive = matches!(k.text.as_str(), "drop" | "truncate" | "exec" | "execute" | "declare" | "shutdown" | "waitfor" | "grant");
                let sure = destructive || near(i) || (i > 0 && matches!(s[i - 1].kind, Kind::Num | Kind::Str | Kind::RParen));
                add(if sure { CERTAIN } else { STRONG }, "a second SQL statement after ';'");
            }
        }
        // timing: SLEEP(5), BENCHMARK(…), PG_SLEEP(…), WAITFOR DELAY '0:0:5'
        if (call(&s, i, TIMING) && matches!(s.get(i + 2).map(|t| &t.kind), Some(Kind::Num | Kind::LParen | Kind::Str)))
            || (word(Some(&t), &["waitfor"]) && word(s.get(i + 1), &["delay", "time"]) && is(s.get(i + 2), Kind::Str))
        {
            let joined = i > 0 && (matches!(s[i - 1].kind, Kind::Logic | Kind::Op | Kind::Semi | Kind::Comma | Kind::LParen | Kind::Cmp) || word(s.get(i - 1), &["select"]));
            add(if joined || near(i) { CERTAIN } else { STRONG }, "a timing function (blind injection)");
        }
        // files and the shell: LOAD_FILE(…), INTO OUTFILE '…', xp_cmdshell
        if call(&s, i, FILES) || (word(Some(&t), &["into"]) && word(s.get(i + 1), &["outfile", "dumpfile"]) && is(s.get(i + 2), Kind::Str)) || (t.kind == Kind::Word && t.text.contains("xp_cmdshell")) {
            add(CERTAIN, "a function that reads or writes files or runs commands");
        }
        // error based: EXTRACTVALUE(1, CONCAT(…)), UPDATEXML(…), FLOOR(RAND(0)*2)
        if call(&s, i, ERRORS) && (s[i + 2..(i + 10).min(s.len())].iter().any(|t| t.kind == Kind::Word && matches!(t.text.as_str(), "concat" | "select" | "user" | "version" | "database" | "concat_ws")) || s[i + 2..(i + 10).min(s.len())].iter().any(|t| t.kind == Kind::Var)) {
            let joined = i > 0 && matches!(s[i - 1].kind, Kind::Logic | Kind::Op | Kind::Comma | Kind::LParen | Kind::Cmp);
            add(if joined || near(i) { CERTAIN } else { STRONG }, "an error-based extraction function");
        }
        if call(&s, i, &["floor"]) && call(&s, i + 2, &["rand"]) {
            add(STRONG, "an error-based extraction function");
        }
        // what an injection reads: @@version, version(), information_schema
        let reads = (t.kind == Kind::Var && INFO.contains(&t.text.as_str())) || (call(&s, i, INFO) && is(s.get(i + 2), Kind::RParen)) || catalog(t);
        if reads {
            let joined = i > 0 && (matches!(s[i - 1].kind, Kind::Logic | Kind::Comma | Kind::LParen | Kind::Cmp) || word(s.get(i - 1), &["select", "from", "union"]));
            add(if joined || near(i) { STRONG } else { WEAK }, "reads the database's name, version or catalogue");
        }
        // a tautology without a quote: 1 OR 1=1, 1 AND 2>1, x' doubled away
        if t.kind == Kind::Logic && i > 0 {
            // 1) OR (1=1: a bracket may open the condition
            let k = if is(s.get(i + 1), Kind::LParen) { i + 1 } else { i };
            let l = s.get(k + 1);
            let op = s.get(k + 2);
            let r = s.get(k + 3);
            let lit = |t: Option<&&Tok>| matches!(t.map(|t| &t.kind), Some(Kind::Num | Kind::Str));
            if lit(l) && op.is_some_and(|o| o.kind == Kind::Cmp && o.text != "in") && lit(r) {
                let same = l.map(|t| &t.text) == r.map(|t| &t.text);
                let cut = all.last().is_some_and(|t| t.kind == Kind::Comment);
                add(if cut { CERTAIN } else if same || matches!(s[i - 1].kind, Kind::Num | Kind::Str | Kind::RParen) { STRONG } else { WEAK }, "a condition that is always true or false");
            } else if call(&s, i + 1, TIMING) {
                add(CERTAIN, "a timing function (blind injection)");
            } else if word(l, &["true", "false"]) && (s.len() == i + 2 || all.last().is_some_and(|t| t.kind == Kind::Comment)) && matches!(s[i - 1].kind, Kind::Num | Kind::Str) {
                add(STRONG, "a condition that is always true or false");
            }
        }
        // ORDER BY 10-- and the like, probing the number of columns
        if word(Some(&t), &["order", "group"]) && word(s.get(i + 1), &["by"]) && is(s.get(i + 2), Kind::Num) && all.last().is_some_and(|t| t.kind == Kind::Comment) && i > 0 {
            add(STRONG, "ORDER BY a column number, cut by a comment");
        }
    }
}

/// SQL injection findings for one value.
pub fn detect(value: &str) -> Vec<Finding> {
    let mut out = Vec::new();
    if !value.bytes().any(|b| matches!(b, b'\'' | b'"' | b'(' | b';' | b'=' | b'@' | b'-' | b'#' | b'/' | b'<' | b'>' | b' ' | b'\t' | b'\n' | b'|' | b'&' | b'`')) {
        return out;
    }
    if let Some(t) = lex(value, None) {
        shapes(&t, false, &mut out);
    }
    for q in ['\'', '"'] {
        if value.contains(q) {
            if let Some(t) = lex(value, Some(q)) {
                shapes(&t, true, &mut out);
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn worst(v: &str) -> u32 {
        detect(v).iter().map(|f| f.points).max().unwrap_or(0)
    }

    #[test]
    fn injections() {
        for v in [
            "' or '1'='1",
            "admin' OR 1=1--",
            "1' AND SLEEP(5)#",
            "') or ('a'='a",
            "x' || 1=1 -- ",
            "' or ''='",
            "1 UNION ALL SELECT NULL,NULL,NULL--",
            "-1 union select 1,2,3",
            "1/**/UNION/**/SELECT/**/password/**/FROM/**/users",
            "1 /*!50000UNION*/ /*!50000SELECT*/ 1,2",
            "1; DROP TABLE users",
            "1'; exec master..xp_cmdshell 'dir'--",
            "1 AND 1=1--",
            "1 or sleep(5)",
            "'; WAITFOR DELAY '0:0:5'--",
            "1 AND extractvalue(1,concat(0x7e,version()))",
            "' and 1=2 union select username,password from users--",
            "1' and exists(select * from users)--",
            "x\" or \"a\"=\"a",
            "' AND (SELECT 1 FROM (SELECT SLEEP(5))a)-- -",
            "1 into outfile '/var/www/shell.php'",
            "' or username like '%",
        ] {
            assert_eq!(worst(v), CERTAIN, "{v}: {:?}", detect(v));
        }
        for v in ["admin'--", "admin'#", "1 or 1=1", "1 order by 10--"] {
            assert!(worst(v) >= STRONG, "{v}: {:?}", detect(v));
        }
    }

    #[test]
    fn words_and_apostrophes() {
        for v in [
            "O'Brien",
            "the kids' and parents' toys",
            "rock'n'roll -- forever",
            "select a union card from the list",
            "1 or 2",
            "Tom & Jerry: cat and mouse",
            "it's -- fine",
            "Don't do it or else",
            "SELECT name FROM users WHERE id = 1",
            "We'll union select committee members",
            "guns n' roses and bon jovi",
            "a = b; c = d",
            "-- just a dash comment",
            "l'or et l'argent",
            "user@example.com",
            "Version 2.0 (beta); drop-in replacement",
        ] {
            assert!(worst(v) < STRONG, "{v}: {:?}", detect(v));
        }
    }
}
