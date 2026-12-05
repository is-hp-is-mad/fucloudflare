//! Caddy's `expression` request matcher: a small part of CEL (Common
//! Expression Language), with Caddy's placeholders (`{host}`,
//! `{http.request.tls.server_name}`, `{vars.x}`) and its matcher functions
//! (`path('/a/*')`, `header({'X': 'y'})`, `host('a.example')`...).
//!
//! What is understood: string, integer, boolean and `null` literals, lists
//! `[a, b]` and maps `{'k': v}`; `!`, `&&`, `||`, `? :`; `==`, `!=`, `<`,
//! `<=`, `>`, `>=`, `in`; `+` (numbers, strings, lists); indexing `x[i]`;
//! the string methods `startsWith`, `endsWith`, `contains`, `matches`,
//! `lowerAscii`, `upperAscii`, `trim`, `size`, `split`; the functions `size`,
//! `int`, `string`; and the matcher functions in [`MATCHERS`]. Anything else
//! is refused when the rule is saved. A placeholder's value is a string; an
//! error while evaluating (a type mismatch, say) makes the condition false,
//! as in Caddy.

use std::fmt;

/// Caddy's request matchers as functions (evaluated by the edge).
pub const MATCHERS: &[&str] = &[
    "path",
    "path_regexp",
    "host",
    "method",
    "header",
    "header_regexp",
    "query",
    "remote_ip",
    "client_ip",
    "protocol",
    "vars",
    "vars_regexp",
];

const METHODS: &[&str] = &["startsWith", "endsWith", "contains", "matches", "lowerAscii", "upperAscii", "trim", "size", "split"];
const FUNCTIONS: &[&str] = &["size", "int", "string"];

#[derive(Clone, Debug, PartialEq)]
pub enum Val {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    List(Vec<Val>),
    Map(Vec<(Val, Val)>),
}

impl fmt::Display for Val {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            Val::Null => write!(f, "null"),
            Val::Bool(b) => write!(f, "{b}"),
            Val::Int(i) => write!(f, "{i}"),
            Val::Str(s) => write!(f, "{s}"),
            Val::List(l) => write!(f, "[{}]", l.iter().map(|v| v.to_string()).collect::<Vec<_>>().join(", ")),
            Val::Map(m) => write!(f, "{{{}}}", m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", ")),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Op {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    In,
    Add,
    Sub,
}

#[derive(Clone, Debug)]
pub enum Expr {
    Lit(Val),
    Placeholder(String),
    List(Vec<Expr>),
    Map(Vec<(Expr, Expr)>),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    Bin(Op, Box<Expr>, Box<Expr>),
    Index(Box<Expr>, Box<Expr>),
    Call(String, Vec<Expr>),
    Method(Box<Expr>, String, Vec<Expr>),
}

/// What an expression is evaluated against.
pub trait Env {
    /// A placeholder's value (without braces); `None` when unknown (empty).
    fn placeholder(&self, key: &str) -> Option<String>;
    /// A matcher function (one of [`MATCHERS`]) with its evaluated arguments.
    fn matcher(&self, name: &str, args: &[Val]) -> Result<bool, String>;
    /// A regular expression (compiled once, as the edge keeps them).
    fn regex(&self, pattern: &str) -> Option<std::sync::Arc<regex::Regex>> {
        regex::Regex::new(pattern).ok().map(std::sync::Arc::new)
    }
}

// ------------------------------------------------------------ tokens ----

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Str(String),
    Int(i64),
    Ident(String),
    Placeholder(String),
    Sym(&'static str),
}

fn is_placeholder_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | ':' | '[' | ']' | '$')
}

fn tokenize(src: &str) -> Result<Vec<Tok>, String> {
    let chars: Vec<char> = src.chars().collect();
    let mut i = 0;
    let mut out = Vec::new();
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
            continue;
        }
        // a placeholder: `{` letters, digits and `_.-:` `}` (a map literal has quotes or spaces)
        if c == '{' {
            let mut j = i + 1;
            while j < chars.len() && is_placeholder_char(chars[j]) {
                j += 1;
            }
            if j > i + 1 && j < chars.len() && chars[j] == '}' && chars[i + 1].is_ascii_alphabetic() {
                out.push(Tok::Placeholder(chars[i + 1..j].iter().collect()));
                i = j + 1;
                continue;
            }
            out.push(Tok::Sym("{"));
            i += 1;
            continue;
        }
        // strings: '...', "...", r'...' (raw), with the usual escapes
        let raw = (c == 'r' || c == 'R') && matches!(chars.get(i + 1), Some('\'' | '"'));
        if c == '\'' || c == '"' || raw {
            if raw {
                i += 1;
            }
            let q = chars[i];
            let mut s = String::new();
            i += 1;
            loop {
                let Some(&ch) = chars.get(i) else { return Err("a string is not closed".into()) };
                i += 1;
                if ch == q {
                    break;
                }
                if ch == '\\' && !raw {
                    let Some(&e) = chars.get(i) else { return Err("a string is not closed".into()) };
                    i += 1;
                    s.push(match e {
                        'n' => '\n',
                        't' => '\t',
                        'r' => '\r',
                        '0' => '\0',
                        other => other,
                    });
                } else {
                    s.push(ch);
                }
            }
            out.push(Tok::Str(s));
            continue;
        }
        if c.is_ascii_digit() {
            let mut j = i;
            while j < chars.len() && chars[j].is_ascii_digit() {
                j += 1;
            }
            let text: String = chars[i..j].iter().collect();
            out.push(Tok::Int(text.parse().map_err(|_| format!("{text}: number too large"))?));
            // `u` (unsigned) suffix: the same number here
            if chars.get(j) == Some(&'u') {
                j += 1;
            }
            i = j;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let mut j = i;
            while j < chars.len() && (chars[j].is_ascii_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            out.push(Tok::Ident(chars[i..j].iter().collect()));
            i = j;
            continue;
        }
        let two: String = chars[i..(i + 2).min(chars.len())].iter().collect();
        let sym = match two.as_str() {
            "==" => Some("=="),
            "!=" => Some("!="),
            "<=" => Some("<="),
            ">=" => Some(">="),
            "&&" => Some("&&"),
            "||" => Some("||"),
            _ => None,
        };
        if let Some(s) = sym {
            out.push(Tok::Sym(s));
            i += 2;
            continue;
        }
        let one = match c {
            '!' => "!",
            '<' => "<",
            '>' => ">",
            '+' => "+",
            '-' => "-",
            '(' => "(",
            ')' => ")",
            '[' => "[",
            ']' => "]",
            '}' => "}",
            ',' => ",",
            '.' => ".",
            '?' => "?",
            ':' => ":",
            other => return Err(format!("'{other}' is not understood")),
        };
        out.push(Tok::Sym(one));
        i += 1;
    }
    Ok(out)
}

// ------------------------------------------------------------ parser ----

struct Parser {
    toks: Vec<Tok>,
    i: usize,
    depth: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.i)
    }

    fn eat(&mut self, s: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Sym(x)) if *x == s) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn eat_word(&mut self, w: &str) -> bool {
        if matches!(self.peek(), Some(Tok::Ident(x)) if x == w) {
            self.i += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, s: &str) -> Result<(), String> {
        if self.eat(s) {
            Ok(())
        } else {
            Err(format!("expected '{s}'{}", self.here()))
        }
    }

    fn here(&self) -> String {
        match self.peek() {
            Some(Tok::Sym(s)) => format!(" before '{s}'"),
            Some(Tok::Ident(s)) => format!(" before '{s}'"),
            Some(Tok::Str(s)) => format!(" before '{s}'"),
            Some(Tok::Int(n)) => format!(" before {n}"),
            Some(Tok::Placeholder(p)) => format!(" before {{{p}}}"),
            None => " at the end".into(),
        }
    }

    fn enter(&mut self) -> Result<(), String> {
        self.depth += 1;
        if self.depth > 64 {
            return Err("the expression nests too deeply".into());
        }
        Ok(())
    }

    fn expr(&mut self) -> Result<Expr, String> {
        self.enter()?;
        let c = self.or()?;
        let out = if self.eat("?") {
            let a = self.expr()?;
            self.expect(":")?;
            let b = self.expr()?;
            Expr::Cond(Box::new(c), Box::new(a), Box::new(b))
        } else {
            c
        };
        self.depth -= 1;
        Ok(out)
    }

    fn or(&mut self) -> Result<Expr, String> {
        let mut l = self.and()?;
        while self.eat("||") {
            let r = self.and()?;
            l = Expr::Or(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn and(&mut self) -> Result<Expr, String> {
        let mut l = self.cmp()?;
        while self.eat("&&") {
            let r = self.cmp()?;
            l = Expr::And(Box::new(l), Box::new(r));
        }
        Ok(l)
    }

    fn cmp(&mut self) -> Result<Expr, String> {
        let l = self.add()?;
        let op = if self.eat("==") {
            Op::Eq
        } else if self.eat("!=") {
            Op::Ne
        } else if self.eat("<=") {
            Op::Le
        } else if self.eat(">=") {
            Op::Ge
        } else if self.eat("<") {
            Op::Lt
        } else if self.eat(">") {
            Op::Gt
        } else if self.eat_word("in") {
            Op::In
        } else {
            return Ok(l);
        };
        let r = self.add()?;
        Ok(Expr::Bin(op, Box::new(l), Box::new(r)))
    }

    fn add(&mut self) -> Result<Expr, String> {
        let mut l = self.unary()?;
        loop {
            let op = if self.eat("+") {
                Op::Add
            } else if self.eat("-") {
                Op::Sub
            } else {
                return Ok(l);
            };
            let r = self.unary()?;
            l = Expr::Bin(op, Box::new(l), Box::new(r));
        }
    }

    fn unary(&mut self) -> Result<Expr, String> {
        if self.eat("!") {
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Not(Box::new(e)));
        }
        if self.eat("-") {
            self.enter()?;
            let e = self.unary()?;
            self.depth -= 1;
            return Ok(Expr::Bin(Op::Sub, Box::new(Expr::Lit(Val::Int(0))), Box::new(e)));
        }
        self.postfix()
    }

    fn postfix(&mut self) -> Result<Expr, String> {
        let mut e = self.primary()?;
        loop {
            if self.eat(".") {
                let Some(Tok::Ident(name)) = self.peek().cloned() else { return Err(format!("expected a method name{}", self.here())) };
                self.i += 1;
                if !METHODS.contains(&name.as_str()) {
                    return Err(format!("method '{name}' is not supported (only {})", METHODS.join(", ")));
                }
                self.expect("(")?;
                let args = self.args(")")?;
                e = Expr::Method(Box::new(e), name, args);
            } else if self.eat("[") {
                let i = self.expr()?;
                self.expect("]")?;
                e = Expr::Index(Box::new(e), Box::new(i));
            } else {
                return Ok(e);
            }
        }
    }

    fn args(&mut self, close: &str) -> Result<Vec<Expr>, String> {
        let mut out = Vec::new();
        if self.eat(close) {
            return Ok(out);
        }
        loop {
            out.push(self.expr()?);
            if self.eat(close) {
                return Ok(out);
            }
            self.expect(",")?;
            // a trailing comma
            if self.eat(close) {
                return Ok(out);
            }
        }
    }

    fn primary(&mut self) -> Result<Expr, String> {
        let Some(t) = self.peek().cloned() else { return Err("the expression ends too early".into()) };
        self.i += 1;
        Ok(match t {
            Tok::Str(s) => Expr::Lit(Val::Str(s)),
            Tok::Int(n) => Expr::Lit(Val::Int(n)),
            Tok::Placeholder(p) => Expr::Placeholder(p),
            Tok::Ident(w) => match w.as_str() {
                "true" => Expr::Lit(Val::Bool(true)),
                "false" => Expr::Lit(Val::Bool(false)),
                "null" => Expr::Lit(Val::Null),
                name => {
                    if !self.eat("(") {
                        return Err(format!("'{name}' is not known (variables are written as placeholders, {{vars.{name}}})"));
                    }
                    if !MATCHERS.contains(&name) && !FUNCTIONS.contains(&name) {
                        return Err(format!("function '{name}' is not supported"));
                    }
                    Expr::Call(name.to_string(), self.args(")")?)
                }
            },
            Tok::Sym("(") => {
                let e = self.expr()?;
                self.expect(")")?;
                e
            }
            Tok::Sym("[") => Expr::List(self.args("]")?),
            Tok::Sym("{") => {
                let mut pairs = Vec::new();
                if !self.eat("}") {
                    loop {
                        let k = self.expr()?;
                        self.expect(":")?;
                        let v = self.expr()?;
                        pairs.push((k, v));
                        if self.eat("}") {
                            break;
                        }
                        self.expect(",")?;
                        if self.eat("}") {
                            break;
                        }
                    }
                }
                Expr::Map(pairs)
            }
            Tok::Sym(s) => return Err(format!("'{s}' is not expected here")),
        })
    }
}

/// Parse an expression (checking what can be checked before a request comes).
pub fn parse(src: &str) -> Result<Expr, String> {
    if src.len() > 4096 {
        return Err("an expression is limited to 4096 characters".into());
    }
    let toks = tokenize(src)?;
    if toks.is_empty() {
        return Err("the expression is empty".into());
    }
    let mut p = Parser { toks, i: 0, depth: 0 };
    let e = p.expr()?;
    if p.i < p.toks.len() {
        return Err(format!("unexpected{}", p.here()));
    }
    check(&e)?;
    Ok(e)
}

/// Regular expressions given as literals must compile.
fn check(e: &Expr) -> Result<(), String> {
    let re = |x: &Expr| -> Result<(), String> {
        if let Expr::Lit(Val::Str(s)) = x {
            regex::RegexBuilder::new(s).size_limit(1 << 20).build().map_err(|err| format!("{s}: {err}"))?;
        }
        Ok(())
    };
    match e {
        Expr::Lit(_) | Expr::Placeholder(_) => Ok(()),
        Expr::List(l) => l.iter().try_for_each(check),
        Expr::Map(m) => m.iter().try_for_each(|(k, v)| check(k).and_then(|_| check(v))),
        Expr::Not(a) => check(a),
        Expr::And(a, b) | Expr::Or(a, b) | Expr::Bin(_, a, b) | Expr::Index(a, b) => check(a).and_then(|_| check(b)),
        Expr::Cond(a, b, c) => check(a).and_then(|_| check(b)).and_then(|_| check(c)),
        Expr::Call(name, args) => {
            if matches!(name.as_str(), "path_regexp" | "header_regexp" | "vars_regexp") {
                if let Some(last) = args.last() {
                    re(last)?;
                }
            }
            if FUNCTIONS.contains(&name.as_str()) && args.len() != 1 {
                return Err(format!("{name}() takes one argument"));
            }
            args.iter().try_for_each(check)
        }
        Expr::Method(on, name, args) => {
            if name == "matches" {
                if let Some(a) = args.first() {
                    re(a)?;
                }
            }
            check(on)?;
            args.iter().try_for_each(check)
        }
    }
}

// --------------------------------------------------------- evaluation ----

/// Does the expression hold? (An error is a no.)
pub fn holds(e: &Expr, env: &dyn Env) -> bool {
    matches!(eval(e, env), Ok(Val::Bool(true)))
}

fn truth(v: Val) -> Result<bool, String> {
    match v {
        Val::Bool(b) => Ok(b),
        other => Err(format!("{other} is not true or false")),
    }
}

fn as_int(v: &Val) -> Option<i64> {
    match v {
        Val::Int(i) => Some(*i),
        Val::Str(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn equal(a: &Val, b: &Val) -> bool {
    match (a, b) {
        // placeholders are strings: `{http.request.port} == 443`
        (Val::Int(_), Val::Str(_)) | (Val::Str(_), Val::Int(_)) => as_int(a).is_some() && as_int(a) == as_int(b),
        _ => a == b,
    }
}

pub fn eval(e: &Expr, env: &dyn Env) -> Result<Val, String> {
    Ok(match e {
        Expr::Lit(v) => v.clone(),
        Expr::Placeholder(p) => Val::Str(env.placeholder(p).unwrap_or_default()),
        Expr::List(l) => Val::List(l.iter().map(|x| eval(x, env)).collect::<Result<_, _>>()?),
        Expr::Map(m) => Val::Map(m.iter().map(|(k, v)| Ok((eval(k, env)?, eval(v, env)?))).collect::<Result<_, String>>()?),
        Expr::Not(a) => Val::Bool(!truth(eval(a, env)?)?),
        // CEL's `&&`/`||` forgive an error on one side when the other decides
        Expr::And(a, b) => match (eval(a, env).and_then(truth), eval(b, env).and_then(truth)) {
            (Ok(false), _) | (_, Ok(false)) => Val::Bool(false),
            (Ok(true), Ok(true)) => Val::Bool(true),
            (Err(e), _) | (_, Err(e)) => return Err(e),
        },
        Expr::Or(a, b) => match (eval(a, env).and_then(truth), eval(b, env).and_then(truth)) {
            (Ok(true), _) | (_, Ok(true)) => Val::Bool(true),
            (Ok(false), Ok(false)) => Val::Bool(false),
            (Err(e), _) | (_, Err(e)) => return Err(e),
        },
        Expr::Cond(c, a, b) => {
            if truth(eval(c, env)?)? {
                eval(a, env)?
            } else {
                eval(b, env)?
            }
        }
        Expr::Bin(op, a, b) => {
            let (a, b) = (eval(a, env)?, eval(b, env)?);
            match op {
                Op::Eq => Val::Bool(equal(&a, &b)),
                Op::Ne => Val::Bool(!equal(&a, &b)),
                Op::In => Val::Bool(match &b {
                    Val::List(l) => l.iter().any(|x| equal(x, &a)),
                    Val::Map(m) => m.iter().any(|(k, _)| equal(k, &a)),
                    Val::Str(s) => match &a {
                        Val::Str(x) => s.contains(x.as_str()),
                        _ => return Err("in: a string holds only strings".into()),
                    },
                    other => return Err(format!("in: {other} is not a list or map")),
                }),
                Op::Lt | Op::Le | Op::Gt | Op::Ge => {
                    let ord = match (&a, &b) {
                        (Val::Str(x), Val::Str(y)) if as_int(&a).is_none() || as_int(&b).is_none() => x.cmp(y),
                        _ => match (as_int(&a), as_int(&b)) {
                            (Some(x), Some(y)) => x.cmp(&y),
                            _ => return Err(format!("{a} and {b} cannot be compared")),
                        },
                    };
                    Val::Bool(match op {
                        Op::Lt => ord.is_lt(),
                        Op::Le => ord.is_le(),
                        Op::Gt => ord.is_gt(),
                        _ => ord.is_ge(),
                    })
                }
                Op::Add => match (a, b) {
                    (Val::Int(x), Val::Int(y)) => Val::Int(x.checked_add(y).ok_or("overflow")?),
                    (Val::Str(x), Val::Str(y)) => Val::Str(x + &y),
                    (Val::List(mut x), Val::List(y)) => {
                        x.extend(y);
                        Val::List(x)
                    }
                    (x, y) => return Err(format!("{x} + {y}: types differ")),
                },
                Op::Sub => match (as_int(&a), as_int(&b)) {
                    (Some(x), Some(y)) => Val::Int(x.checked_sub(y).ok_or("overflow")?),
                    _ => return Err(format!("{a} - {b}: not numbers")),
                },
            }
        }
        Expr::Index(on, i) => {
            let (on, i) = (eval(on, env)?, eval(i, env)?);
            match on {
                Val::List(l) => {
                    let n = as_int(&i).ok_or("a list index is a number")?;
                    usize::try_from(n).ok().and_then(|n| l.get(n).cloned()).ok_or("index out of range")?
                }
                Val::Map(m) => m.into_iter().find(|(k, _)| equal(k, &i)).map(|(_, v)| v).ok_or("no such key")?,
                other => return Err(format!("{other} cannot be indexed")),
            }
        }
        Expr::Call(name, args) => {
            let args: Vec<Val> = args.iter().map(|x| eval(x, env)).collect::<Result<_, _>>()?;
            match name.as_str() {
                "size" => size(&args[0])?,
                "int" => Val::Int(as_int(&args[0]).ok_or_else(|| format!("int({}): not a number", args[0]))?),
                "string" => Val::Str(args[0].to_string()),
                m => Val::Bool(env.matcher(m, &args)?),
            }
        }
        Expr::Method(on, name, args) => {
            let on = eval(on, env)?;
            let args: Vec<Val> = args.iter().map(|x| eval(x, env)).collect::<Result<_, _>>()?;
            if name == "size" {
                return size(&on);
            }
            let Val::Str(s) = on else { return Err(format!("{name}() needs a string")) };
            let arg = || match args.first() {
                Some(Val::Str(a)) => Ok(a.clone()),
                _ => Err(format!("{name}() takes a string")),
            };
            match name.as_str() {
                "startsWith" => Val::Bool(s.starts_with(&arg()?)),
                "endsWith" => Val::Bool(s.ends_with(&arg()?)),
                "contains" => Val::Bool(s.contains(&arg()?)),
                "matches" => Val::Bool(env.regex(&arg()?).ok_or("a bad regular expression")?.is_match(&s)),
                "lowerAscii" => Val::Str(s.to_ascii_lowercase()),
                "upperAscii" => Val::Str(s.to_ascii_uppercase()),
                "trim" => Val::Str(s.trim().to_string()),
                "split" => Val::List(s.split(arg()?.as_str()).map(|x| Val::Str(x.to_string())).collect()),
                other => return Err(format!("{other}() is not supported")),
            }
        }
    })
}

fn size(v: &Val) -> Result<Val, String> {
    Ok(Val::Int(match v {
        Val::Str(s) => s.chars().count() as i64,
        Val::List(l) => l.len() as i64,
        Val::Map(m) => m.len() as i64,
        other => return Err(format!("size({other})")),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    struct T(BTreeMap<&'static str, &'static str>);

    impl Env for T {
        fn placeholder(&self, key: &str) -> Option<String> {
            self.0.get(key).map(|s| s.to_string())
        }
        fn matcher(&self, name: &str, args: &[Val]) -> Result<bool, String> {
            match name {
                "host" => Ok(args.iter().any(|a| *a == Val::Str(self.0["host"].into()))),
                _ => Err("no".into()),
            }
        }
    }

    fn env() -> T {
        T([("host", "a.example"), ("http.request.tls.server_name", "b.example"), ("http.request.port", "443"), ("vars.k", "v")].into())
    }

    fn yes(src: &str) -> bool {
        holds(&parse(src).unwrap_or_else(|e| panic!("{src}: {e}")), &env())
    }

    #[test]
    fn caddy_style_expressions() {
        assert!(yes(r#"{http.request.tls.server_name} == "b.example""#));
        assert!(yes(r#"{http.request.tls.server_name} in ["x", 'b.example']"#));
        assert!(yes(r#"{http.request.tls.server_name}.endsWith(".example") && !({host} == "b.example")"#));
        assert!(yes(r#"{http.request.port} == 443 && {http.request.port} >= 400"#));
        assert!(yes(r#"host('a.example') || {nope} == 'x'"#));
        assert!(yes(r#"{vars.k} == 'v' ? true : false"#));
        assert!(yes(r#"{host}.matches(r'^[a-z]\.example$') && size({host}) == 9"#));
        assert!(yes(r#"{'a': 1, 'b': 2}['b'] == 2 && 'a' in {'a': 1}"#));
        assert!(!yes(r#"{http.request.tls.server_name} != "b.example""#));
        assert!(!yes(r#"{missing} == "x""#), "an unknown placeholder is empty");
        // an error is a no, and || forgives it when the other side holds
        assert!(!yes(r#"path('/x')"#));
        assert!(yes(r#"path('/x') || true"#));
    }

    #[test]
    fn refused_when_saved() {
        for bad in ["", "{host} ==", "foo == 1", "nosuch('x')", "{host}.reverse()", "{host}.matches('(')", "path_regexp('[')", "'x", "1 ~ 2", "size(1, 2)"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        assert!(parse(&"(".repeat(100)).is_err());
    }
}
