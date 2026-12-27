//! The small JavaScript the human check's templates are written in, read
//! into a tree (super::vm makes it the code of a machine). Only what the
//! templates use: `var`, functions and closures, `if`, `for`, `while`,
//! `try`/`catch`, `return`, `break`, `continue`, `throw`, and the
//! expressions of ES5 without regular expression literals, `switch`,
//! labels, getters, `delete` or commas outside a `for`. Every statement
//! ends with `;` or `}`: nothing is inserted.

use std::rc::Rc;

#[derive(Debug, Clone, PartialEq)]
pub enum Expr {
    Num(f64),
    Str(Rc<str>),
    True,
    False,
    Null,
    Undefined,
    This,
    Name(Rc<str>),
    Array(Vec<Expr>),
    Object(Vec<(Expr, Expr)>),
    Func(Rc<Func>),
    Unary(&'static str, Box<Expr>),
    /// `++x`, `x--` …: the change, and whether the old value is the result.
    Step { by: f64, after: bool, on: Box<Expr> },
    Binary(&'static str, Box<Expr>, Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    Cond(Box<Expr>, Box<Expr>, Box<Expr>),
    /// `a = b`, or with an operator (`a += b`).
    Assign(Option<&'static str>, Box<Expr>, Box<Expr>),
    Member(Box<Expr>, Box<Expr>),
    Call(Box<Expr>, Vec<Expr>),
    New(Box<Expr>, Vec<Expr>),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Stmt {
    Expr(Expr),
    Var(Vec<(Rc<str>, Option<Expr>)>),
    If(Expr, Box<Stmt>, Option<Box<Stmt>>),
    /// init, condition, step, body
    For(Box<Stmt>, Option<Expr>, Vec<Expr>, Box<Stmt>),
    Return(Option<Expr>),
    Throw(Expr),
    Break,
    Continue,
    Try(Vec<Stmt>, Rc<str>, Vec<Stmt>),
    Block(Vec<Stmt>),
}

/// A function: its parameters, the functions declared in it, its statements.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Func {
    pub name: Option<Rc<str>>,
    pub params: Vec<Rc<str>>,
    pub inner: Vec<Rc<Func>>,
    pub body: Vec<Stmt>,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Num(f64),
    Str(Rc<str>),
    Word(Rc<str>),
    Op(&'static str),
    End,
}

/// Longest first, so that `>>>=` is not read as `>`.
const OPS: [&str; 48] = [
    ">>>=", "===", "!==", ">>>", "<<=", ">>=", "==", "!=", "<=", ">=", "&&", "||", "++", "--", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "+", "-",
    "*", "/", "%", "&", "|", "^", "!", "~", "<", ">", "=", "?", ":", ";", ",", ".", "(", ")", "[", "]", "{", "}",
];

fn lex(src: &str) -> Result<Vec<(Tok, usize)>, String> {
    let c: Vec<char> = src.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0usize, 1usize);
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_' || c == '$';
    while i < c.len() {
        let ch = c[i];
        if ch == '\n' {
            line += 1;
        }
        if ch.is_whitespace() {
            i += 1;
        } else if ch == '/' && c.get(i + 1) == Some(&'/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if ch.is_ascii_digit() {
            let start = i;
            let hex = ch == '0' && matches!(c.get(i + 1), Some('x' | 'X'));
            i += if hex { 2 } else { 0 };
            while i < c.len() && (if hex { c[i].is_ascii_hexdigit() } else { c[i].is_ascii_digit() || c[i] == '.' }) {
                i += 1;
            }
            let text: String = c[start..i].iter().collect();
            let n = if hex { u32::from_str_radix(&text[2..], 16).ok().map(f64::from) } else { text.parse().ok() };
            out.push((Tok::Num(n.ok_or_else(|| format!("line {line}: number {text}"))?), line));
        } else if word(ch) {
            let start = i;
            while i < c.len() && word(c[i]) {
                i += 1;
            }
            out.push((Tok::Word(c[start..i].iter().collect::<String>().into()), line));
        } else if ch == '"' {
            let mut s = String::new();
            i += 1;
            while i < c.len() && c[i] != '"' {
                if c[i] == '\\' {
                    i += 1;
                    match c.get(i) {
                        Some('n') => s.push('\n'),
                        Some(x @ ('"' | '\\' | '/')) => s.push(*x),
                        other => return Err(format!("line {line}: escape {other:?}")),
                    }
                } else {
                    s.push(c[i]);
                }
                i += 1;
            }
            i += 1;
            out.push((Tok::Str(s.into()), line));
        } else {
            let rest: String = c[i..(i + 4).min(c.len())].iter().collect();
            let op = OPS.iter().find(|o| rest.starts_with(**o)).ok_or_else(|| format!("line {line}: '{ch}'"))?;
            i += op.len();
            out.push((Tok::Op(op), line));
        }
    }
    out.push((Tok::End, line));
    Ok(out)
}

struct Parser {
    toks: Vec<(Tok, usize)>,
    at: usize,
}

type Res<T> = Result<T, String>;

/// How tightly a binary operator binds (`in` and `instanceof` are words).
fn power(op: &str) -> Option<u8> {
    Some(match op {
        "||" => 1,
        "&&" => 2,
        "|" => 3,
        "^" => 4,
        "&" => 5,
        "==" | "!=" | "===" | "!==" => 6,
        "<" | ">" | "<=" | ">=" | "in" | "instanceof" => 7,
        "<<" | ">>" | ">>>" => 8,
        "+" | "-" => 9,
        "*" | "/" | "%" => 10,
        _ => return None,
    })
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.at].0
    }

    fn next(&mut self) -> Tok {
        let t = self.toks[self.at].0.clone();
        if self.at + 1 < self.toks.len() {
            self.at += 1;
        }
        t
    }

    fn fail<T>(&self, what: &str) -> Res<T> {
        Err(format!("line {}: {what}, found {:?}", self.toks[self.at].1, self.peek()))
    }

    fn is(&self, op: &str) -> bool {
        matches!(self.peek(), Tok::Op(o) if *o == op)
    }

    fn is_word(&self, w: &str) -> bool {
        matches!(self.peek(), Tok::Word(x) if &**x == w)
    }

    fn take(&mut self, op: &str) -> bool {
        let is = self.is(op);
        if is {
            self.next();
        }
        is
    }

    fn take_word(&mut self, w: &str) -> bool {
        let is = self.is_word(w);
        if is {
            self.next();
        }
        is
    }

    fn need(&mut self, op: &str) -> Res<()> {
        if self.take(op) { Ok(()) } else { self.fail(&format!("expected '{op}'")) }
    }

    fn name(&mut self) -> Res<Rc<str>> {
        match self.next() {
            Tok::Word(w) => Ok(w),
            _ => self.fail("expected a name"),
        }
    }

    /// Statements up to the closing `}` (or the end of the text), functions apart.
    fn body(&mut self, f: &mut Func) -> Res<()> {
        while !self.is("}") && *self.peek() != Tok::End {
            if self.is_word("function") {
                self.next();
                let name = self.name()?;
                f.inner.push(Rc::new(self.func(Some(name))?));
            } else {
                let s = self.stmt()?;
                f.body.push(s);
            }
        }
        Ok(())
    }

    fn func(&mut self, name: Option<Rc<str>>) -> Res<Func> {
        let mut f = Func { name, ..Default::default() };
        self.need("(")?;
        while !self.take(")") {
            f.params.push(self.name()?);
            self.take(",");
        }
        self.need("{")?;
        self.body(&mut f)?;
        self.need("}")?;
        Ok(f)
    }

    fn block(&mut self) -> Res<Vec<Stmt>> {
        self.need("{")?;
        let mut out = Vec::new();
        while !self.take("}") {
            out.push(self.stmt()?);
        }
        Ok(out)
    }

    fn var(&mut self) -> Res<Stmt> {
        let mut out = Vec::new();
        loop {
            let name = self.name()?;
            let value = if self.take("=") { Some(self.expr()?) } else { None };
            out.push((name, value));
            if !self.take(",") {
                return Ok(Stmt::Var(out));
            }
        }
    }

    fn stmt(&mut self) -> Res<Stmt> {
        if self.is("{") {
            return Ok(Stmt::Block(self.block()?));
        }
        if self.take(";") {
            return Ok(Stmt::Block(Vec::new()));
        }
        if self.is_word("function") {
            return self.fail("a function is declared at the top of one only");
        }
        if self.take_word("if") {
            self.need("(")?;
            let test = self.expr()?;
            self.need(")")?;
            let yes = self.stmt()?;
            let no = if self.take_word("else") { Some(Box::new(self.stmt()?)) } else { None };
            return Ok(Stmt::If(test, Box::new(yes), no));
        }
        if self.take_word("while") {
            self.need("(")?;
            let test = self.expr()?;
            self.need(")")?;
            return Ok(Stmt::For(Box::new(Stmt::Block(Vec::new())), Some(test), Vec::new(), Box::new(self.stmt()?)));
        }
        if self.take_word("for") {
            self.need("(")?;
            let init = if self.take(";") {
                Stmt::Block(Vec::new())
            } else {
                let s = if self.take_word("var") { self.var()? } else { Stmt::Block(self.exprs()?.into_iter().map(Stmt::Expr).collect()) };
                self.need(";")?;
                s
            };
            let test = if self.is(";") { None } else { Some(self.expr()?) };
            self.need(";")?;
            let step = if self.is(")") { Vec::new() } else { self.exprs()? };
            self.need(")")?;
            return Ok(Stmt::For(Box::new(init), test, step, Box::new(self.stmt()?)));
        }
        if self.take_word("try") {
            let tried = self.block()?;
            if !self.take_word("catch") {
                return self.fail("expected catch");
            }
            self.need("(")?;
            let name = self.name()?;
            self.need(")")?;
            return Ok(Stmt::Try(tried, name, self.block()?));
        }
        let s = if self.take_word("var") {
            self.var()?
        } else if self.take_word("return") {
            Stmt::Return(if self.is(";") { None } else { Some(self.expr()?) })
        } else if self.take_word("throw") {
            Stmt::Throw(self.expr()?)
        } else if self.take_word("break") {
            Stmt::Break
        } else if self.take_word("continue") {
            Stmt::Continue
        } else {
            Stmt::Expr(self.expr()?)
        };
        self.need(";")?;
        Ok(s)
    }

    fn exprs(&mut self) -> Res<Vec<Expr>> {
        let mut out = vec![self.expr()?];
        while self.take(",") {
            out.push(self.expr()?);
        }
        Ok(out)
    }

    fn expr(&mut self) -> Res<Expr> {
        let left = self.cond()?;
        let op = match self.peek() {
            Tok::Op(o) if o.ends_with('=') && !matches!(*o, "==" | "===" | "!=" | "!==" | "<=" | ">=") => *o,
            _ => return Ok(left),
        };
        if !matches!(left, Expr::Name(_) | Expr::Member(..)) {
            return self.fail("nothing to assign to");
        }
        self.next();
        let right = self.expr()?;
        let with = (op != "=").then(|| *OPS.iter().find(|o| **o == &op[..op.len() - 1]).unwrap_or(&"+"));
        Ok(Expr::Assign(with, Box::new(left), Box::new(right)))
    }

    fn cond(&mut self) -> Res<Expr> {
        let test = self.binary(0)?;
        if !self.take("?") {
            return Ok(test);
        }
        let yes = self.expr()?;
        self.need(":")?;
        Ok(Expr::Cond(Box::new(test), Box::new(yes), Box::new(self.expr()?)))
    }

    fn binary(&mut self, least: u8) -> Res<Expr> {
        let mut left = self.unary()?;
        loop {
            let op: &'static str = match self.peek() {
                Tok::Op(o) => o,
                Tok::Word(w) if &**w == "in" => "in",
                Tok::Word(w) if &**w == "instanceof" => "instanceof",
                _ => return Ok(left),
            };
            let Some(p) = power(op).filter(|p| *p > least) else { return Ok(left) };
            self.next();
            let right = Box::new(self.binary(p)?);
            left = match op {
                "&&" => Expr::And(Box::new(left), right),
                "||" => Expr::Or(Box::new(left), right),
                _ => Expr::Binary(op, Box::new(left), right),
            };
        }
    }

    fn unary(&mut self) -> Res<Expr> {
        for op in ["!", "~", "-", "+"] {
            if self.take(op) {
                let v = self.unary()?;
                return Ok(match (op, v) {
                    ("-", Expr::Num(n)) => Expr::Num(-n),
                    (_, v) => Expr::Unary(op, Box::new(v)),
                });
            }
        }
        if self.take_word("typeof") {
            return Ok(Expr::Unary("typeof", Box::new(self.unary()?)));
        }
        for (op, by) in [("++", 1.0), ("--", -1.0)] {
            if self.take(op) {
                return Ok(Expr::Step { by, after: false, on: Box::new(self.unary()?) });
            }
        }
        let v = self.postfix()?;
        for (op, by) in [("++", 1.0), ("--", -1.0)] {
            if self.take(op) {
                return Ok(Expr::Step { by, after: true, on: Box::new(v) });
            }
        }
        Ok(v)
    }

    fn args(&mut self) -> Res<Vec<Expr>> {
        let mut out = Vec::new();
        while !self.take(")") {
            out.push(self.expr()?);
            if !self.is(")") {
                self.need(",")?;
            }
        }
        Ok(out)
    }

    fn postfix(&mut self) -> Res<Expr> {
        let mut e = if self.take_word("new") {
            let mut callee = self.primary()?;
            while self.take(".") {
                callee = Expr::Member(Box::new(callee), Box::new(Expr::Str(self.name()?)));
            }
            self.need("(")?;
            Expr::New(Box::new(callee), self.args()?)
        } else {
            self.primary()?
        };
        loop {
            if self.take(".") {
                e = Expr::Member(Box::new(e), Box::new(Expr::Str(self.name()?)));
            } else if self.take("[") {
                let key = self.expr()?;
                self.need("]")?;
                e = Expr::Member(Box::new(e), Box::new(key));
            } else if self.take("(") {
                e = Expr::Call(Box::new(e), self.args()?);
            } else {
                return Ok(e);
            }
        }
    }

    fn primary(&mut self) -> Res<Expr> {
        Ok(match self.next() {
            Tok::Num(n) => Expr::Num(n),
            Tok::Str(s) => Expr::Str(s),
            Tok::Op("(") => {
                let e = self.expr()?;
                self.need(")")?;
                e
            }
            Tok::Op("[") => {
                let mut out = Vec::new();
                while !self.take("]") {
                    out.push(self.expr()?);
                    if !self.is("]") {
                        self.need(",")?;
                    }
                }
                Expr::Array(out)
            }
            Tok::Op("{") => {
                let mut out = Vec::new();
                while !self.take("}") {
                    let key = match self.next() {
                        Tok::Word(w) => Expr::Str(w),
                        Tok::Str(s) => Expr::Str(s),
                        _ => return self.fail("expected a key"),
                    };
                    self.need(":")?;
                    out.push((key, self.expr()?));
                    if !self.is("}") {
                        self.need(",")?;
                    }
                }
                Expr::Object(out)
            }
            Tok::Word(w) => match &*w {
                "true" => Expr::True,
                "false" => Expr::False,
                "null" => Expr::Null,
                "undefined" => Expr::Undefined,
                "this" => Expr::This,
                "function" => Expr::Func(Rc::new(self.func(None)?)),
                "switch" | "do" | "let" | "const" | "class" | "delete" | "void" | "async" | "await" | "yield" | "else" | "catch" | "finally" => return self.fail(&format!("'{w}' is not part of this JavaScript")),
                _ => Expr::Name(w),
            },
            _ => {
                self.at -= usize::from(self.at > 0);
                return self.fail("expected an expression");
            }
        })
    }
}

/// The text as one function without parameters.
pub fn parse(src: &str) -> Result<Func, String> {
    let mut p = Parser { toks: lex(src)?, at: 0 };
    let mut f = Func::default();
    p.body(&mut f)?;
    if *p.peek() != Tok::End {
        return p.fail("expected the end");
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operators_bind_as_in_javascript() {
        let one = |s: &str| match parse(s).unwrap().body.remove(0) {
            Stmt::Expr(e) => e,
            other => panic!("{other:?}"),
        };
        assert_eq!(one("a + b * c;"), one("a + (b * c);"));
        assert_eq!(one("a - b - c;"), one("(a - b) - c;"));
        assert_eq!(one("a >>> 7 | a << 25;"), one("(a >>> 7) | (a << 25);"));
        assert_eq!(one("a & b ^ c;"), one("(a & b) ^ c;"));
        assert_eq!(one("a = b = c ? d : e;"), one("a = (b = (c ? d : e));"));
        assert_eq!(one("!a.b(c)[d];"), one("!((a.b(c))[d]);"));
        assert_ne!(one("new A(b).c;"), one("new A.c(b);"));
        assert_eq!(one("a in b && c;"), one("(a in b) && c;"));
    }

    #[test]
    fn what_the_templates_do_not_use_is_refused_with_its_line() {
        assert!(parse("var a = 1;\nswitch (a) {}").unwrap_err().starts_with("line 2"));
        assert!(parse("a = 1").is_err());
        assert!(parse("if (a) { function b() {} }").is_err());
        assert!(parse("1 = a;").is_err());
    }
}
