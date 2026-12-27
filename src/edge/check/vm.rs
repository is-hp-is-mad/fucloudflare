//! The machine a check's script runs on: made anew for every fetch.
//!
//! The templates (super::js) become the code of a stack machine, and what a
//! browser gets is that machine and one block of bytes. Nothing of the check
//! can be read in it: no name of a browser feature, no string, no order of
//! steps. For every script anew:
//!
//! - the numbers of the instructions, which of them there are (pairs that
//!   often follow each other are fused into one, some come in two forms,
//!   some are never used) and how each is written;
//! - where every function and string lies in the block, with noise between;
//! - the keystream the block is read through.
//!
//! What is declared as `late_…` in a template is under a second key: the
//! number the ticket's first questions come to in a browser. Reading the
//! rest of a script therefore takes the answers of its first part, not only
//! patience. (The source of all this is open: it makes reading a script slow
//! and useless for the next one, it does not make it impossible. What
//! decides is judged on the edge, see super.)

use super::js::{Expr, Func, Stmt};
use crate::edge::probe::Rng;
use base64::Engine;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

/// What an instruction reads after its number.
#[derive(Debug, Clone, PartialEq)]
enum Arg {
    Byte(u8),
    Int(i32),
    /// A string, where it lies in the block.
    Str(Rc<str>),
    /// A place in the same function.
    Label(usize),
    /// A function of the block.
    Func(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Op {
    Int, Byte, Str, True, False, Null, Undef, This, Native,
    Load0, Load1, Load, Store0, Store,
    Dup, Dup2, Drop, Global, Get, Set, Object, Init, Array, Func,
    CallMethod, Call, New, Jump, JumpIfNot, JumpIf, Return, Throw, Try, EndTry, Unlock, Imul,
    Not, BitNot, Neg, Plus, TypeOf,
    Add, Sub, Mul, Div, Rem, And, Or, Xor, Shl, Shr, Ushr, Eq, Ne, Is, IsNot, Lt, Gt, Le, Ge, In, InstanceOf,
}

fn binary(op: &str) -> Op {
    match op {
        "+" => Op::Add,
        "-" => Op::Sub,
        "*" => Op::Mul,
        "/" => Op::Div,
        "%" => Op::Rem,
        "&" => Op::And,
        "|" => Op::Or,
        "^" => Op::Xor,
        "<<" => Op::Shl,
        ">>" => Op::Shr,
        ">>>" => Op::Ushr,
        "==" => Op::Eq,
        "!=" => Op::Ne,
        "===" => Op::Is,
        "!==" => Op::IsNot,
        "<" => Op::Lt,
        ">" => Op::Gt,
        "<=" => Op::Le,
        ">=" => Op::Ge,
        "in" => Op::In,
        _ => Op::InstanceOf,
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Ins {
    op: Op,
    args: Vec<Arg>,
}

/// One function, compiled.
struct Code {
    ins: Vec<Ins>,
    /// Where each label is (an index into `ins`).
    labels: Vec<usize>,
    params: u8,
    late: bool,
}

/// What names stand for besides the template's own: values of the ticket
/// (`T_…`), the field names (`K("name")`) and the machine's natives (`nat_…`).
pub(in crate::edge) struct Outside<'a> {
    pub values: HashMap<&'a str, Expr>,
    pub field: &'a dyn Fn(&str) -> String,
    pub natives: &'a [&'a str],
}

struct Compiler<'a> {
    out: Vec<Option<Code>>,
    scopes: Vec<HashMap<Rc<str>, u8>>,
    outside: &'a Outside<'a>,
}

/// The function under way.
struct Body {
    ins: Vec<Ins>,
    labels: Vec<usize>,
    /// Slots of catch names, in order of appearance.
    next_catch: u8,
    /// `break` and `continue` of the loops around, with how many `try` were open there.
    loops: Vec<(usize, usize, usize)>,
    tries: usize,
    late: bool,
}

impl Body {
    fn put(&mut self, op: Op, args: Vec<Arg>) {
        self.ins.push(Ins { op, args });
    }

    fn label(&mut self) -> usize {
        self.labels.push(usize::MAX);
        self.labels.len() - 1
    }

    fn here(&mut self, label: usize) {
        self.labels[label] = self.ins.len();
    }
}

/// The names a function's statements declare (`var` reaches all of it), and how many `catch` there are.
fn hoisted(stmts: &[Stmt], names: &mut Vec<Rc<str>>, catches: &mut usize) {
    for s in stmts {
        match s {
            Stmt::Var(list) => {
                for (n, _) in list {
                    if !names.contains(n) {
                        names.push(n.clone());
                    }
                }
            }
            Stmt::If(_, a, b) => {
                hoisted(std::slice::from_ref(a), names, catches);
                if let Some(b) = b {
                    hoisted(std::slice::from_ref(b), names, catches);
                }
            }
            Stmt::For(init, _, _, body) => {
                hoisted(std::slice::from_ref(init), names, catches);
                hoisted(std::slice::from_ref(body), names, catches);
            }
            Stmt::Try(a, _, b) => {
                *catches += 1;
                hoisted(a, names, catches);
                hoisted(b, names, catches);
            }
            Stmt::Block(b) => hoisted(b, names, catches),
            _ => {}
        }
    }
}

type Res<T> = Result<T, String>;

impl Compiler<'_> {
    fn func(&mut self, f: &Func, late: bool) -> Res<usize> {
        let at = self.out.len();
        self.out.push(None);
        let late = late || f.name.as_deref().is_some_and(|n| n.starts_with("late_"));
        let mut names: Vec<Rc<str>> = f.params.clone();
        for i in &f.inner {
            names.push(i.name.clone().unwrap_or_else(|| "".into()));
        }
        let mut catches = 0;
        hoisted(&f.body, &mut names, &mut catches);
        if names.len() + catches > 250 {
            return Err(format!("{:?}: too many names", f.name));
        }
        // slot 0 is the scope around
        self.scopes.push(names.iter().enumerate().map(|(i, n)| (n.clone(), i as u8 + 1)).collect());
        let mut b = Body { ins: Vec::new(), labels: Vec::new(), next_catch: names.len() as u8 + 1, loops: Vec::new(), tries: 0, late };
        for i in &f.inner {
            let id = self.func(i, late)?;
            b.put(Op::Func, vec![Arg::Func(id)]);
            self.store(&mut b, i.name.as_ref().map_or("", |n| n))?;
        }
        for s in &f.body {
            self.stmt(&mut b, s)?;
        }
        b.put(Op::Undef, vec![]);
        b.put(Op::Return, vec![]);
        self.scopes.pop();
        self.out[at] = Some(Code { ins: b.ins, labels: b.labels, params: f.params.len() as u8, late });
        Ok(at)
    }

    fn find(&self, name: &str) -> Option<(u8, u8)> {
        self.scopes.iter().rev().enumerate().find_map(|(d, s)| s.get(name).map(|slot| (d as u8, *slot)))
    }

    fn store(&self, b: &mut Body, name: &str) -> Res<()> {
        match self.find(name) {
            Some((0, slot)) => b.put(Op::Store0, vec![Arg::Byte(slot)]),
            Some((d, slot)) => b.put(Op::Store, vec![Arg::Byte(d), Arg::Byte(slot)]),
            None => return Err(format!("{name} is not declared")),
        }
        Ok(())
    }

    fn stmt(&mut self, b: &mut Body, s: &Stmt) -> Res<()> {
        match s {
            Stmt::Expr(e) => self.effect(b, e)?,
            Stmt::Var(list) => {
                for (name, value) in list {
                    if let Some(v) = value {
                        self.expr(b, v)?;
                        self.store(b, name)?;
                    }
                }
            }
            Stmt::If(test, yes, no) => {
                let (other, end) = (b.label(), b.label());
                self.expr(b, test)?;
                b.put(Op::JumpIfNot, vec![Arg::Label(other)]);
                self.stmt(b, yes)?;
                if let Some(no) = no {
                    b.put(Op::Jump, vec![Arg::Label(end)]);
                    b.here(other);
                    self.stmt(b, no)?;
                } else {
                    b.here(other);
                }
                b.here(end);
            }
            Stmt::For(init, test, step, body) => {
                self.stmt(b, init)?;
                let (top, next, end) = (b.label(), b.label(), b.label());
                b.here(top);
                if let Some(t) = test {
                    self.expr(b, t)?;
                    b.put(Op::JumpIfNot, vec![Arg::Label(end)]);
                }
                b.loops.push((end, next, b.tries));
                self.stmt(b, body)?;
                b.loops.pop();
                b.here(next);
                for e in step {
                    self.effect(b, e)?;
                }
                b.put(Op::Jump, vec![Arg::Label(top)]);
                b.here(end);
            }
            Stmt::Return(e) => {
                match e {
                    Some(e) => self.expr(b, e)?,
                    None => b.put(Op::Undef, vec![]),
                }
                b.put(Op::Return, vec![]);
            }
            Stmt::Throw(e) => {
                self.expr(b, e)?;
                b.put(Op::Throw, vec![]);
            }
            Stmt::Break | Stmt::Continue => {
                let Some(&(end, next, tries)) = b.loops.last() else { return Err("break outside of a loop".into()) };
                for _ in tries..b.tries {
                    b.put(Op::EndTry, vec![]);
                }
                b.put(Op::Jump, vec![Arg::Label(if *s == Stmt::Break { end } else { next })]);
            }
            Stmt::Try(tried, name, caught) => {
                let (handler, end) = (b.label(), b.label());
                let slot = b.next_catch;
                b.next_catch += 1;
                b.put(Op::Try, vec![Arg::Label(handler)]);
                b.tries += 1;
                for s in tried {
                    self.stmt(b, s)?;
                }
                b.tries -= 1;
                b.put(Op::EndTry, vec![]);
                b.put(Op::Jump, vec![Arg::Label(end)]);
                b.here(handler);
                b.put(Op::Store0, vec![Arg::Byte(slot)]);
                let hidden = self.scopes.last_mut().and_then(|s| s.insert(name.clone(), slot));
                for s in caught {
                    self.stmt(b, s)?;
                }
                if let Some(scope) = self.scopes.last_mut() {
                    match hidden {
                        Some(old) => scope.insert(name.clone(), old),
                        None => scope.remove(name),
                    };
                }
                b.here(end);
            }
            Stmt::Block(list) => {
                for s in list {
                    self.stmt(b, s)?;
                }
            }
        }
        Ok(())
    }

    /// An expression whose value nobody needs.
    fn effect(&mut self, b: &mut Body, e: &Expr) -> Res<()> {
        match e {
            Expr::Assign(op, to, value) if matches!(**to, Expr::Name(_)) => {
                let Expr::Name(n) = &**to else { return Ok(()) };
                if let Some(op) = op {
                    self.expr(b, to)?;
                    self.expr(b, value)?;
                    b.put(binary(op), vec![]);
                } else {
                    self.expr(b, value)?;
                }
                self.store(b, n)
            }
            Expr::Step { by, on, .. } => {
                self.expr(b, &Expr::Step { by: *by, after: false, on: on.clone() })?;
                b.put(Op::Drop, vec![]);
                Ok(())
            }
            _ => {
                self.expr(b, e)?;
                b.put(Op::Drop, vec![]);
                Ok(())
            }
        }
    }

    fn string(b: &mut Body, s: &str) {
        b.put(Op::Str, vec![Arg::Str(s.into())]);
    }

    fn args(&mut self, b: &mut Body, args: &[Expr]) -> Res<Vec<Arg>> {
        for a in args {
            self.expr(b, a)?;
        }
        Ok(vec![Arg::Byte(args.len() as u8)])
    }

    fn expr(&mut self, b: &mut Body, e: &Expr) -> Res<()> {
        match e {
            Expr::Num(n) => {
                if n.fract() == 0.0 && (0.0..256.0).contains(n) {
                    b.put(Op::Byte, vec![Arg::Byte(*n as u8)]);
                } else if n.fract() == 0.0 && (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(n) {
                    b.put(Op::Int, vec![Arg::Int(*n as i32)]);
                } else if n.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(n) {
                    b.put(Op::Int, vec![Arg::Int(*n as u32 as i32)]);
                    b.put(Op::Byte, vec![Arg::Byte(0)]);
                    b.put(Op::Ushr, vec![]);
                } else {
                    Self::string(b, &n.to_string());
                    b.put(Op::Plus, vec![]);
                }
            }
            Expr::Str(s) => Self::string(b, s),
            Expr::True => b.put(Op::True, vec![]),
            Expr::False => b.put(Op::False, vec![]),
            Expr::Null => b.put(Op::Null, vec![]),
            Expr::Undefined => b.put(Op::Undef, vec![]),
            Expr::This => b.put(Op::This, vec![]),
            Expr::Name(n) => match self.find(n) {
                Some((0, slot)) => b.put(Op::Load0, vec![Arg::Byte(slot)]),
                Some((1, slot)) => b.put(Op::Load1, vec![Arg::Byte(slot)]),
                Some((d, slot)) => b.put(Op::Load, vec![Arg::Byte(d), Arg::Byte(slot)]),
                None => {
                    if let Some(v) = self.outside.values.get(&**n) {
                        self.expr(b, &v.clone())?;
                    } else if let Some(i) = self.outside.natives.iter().position(|x| *x == &**n) {
                        b.put(Op::Native, vec![Arg::Byte(i as u8)]);
                    } else if n.starts_with("T_") || n.starts_with("nat_") {
                        return Err(format!("{n} is not given"));
                    } else {
                        b.put(Op::Global, vec![Arg::Str(n.clone())]);
                    }
                }
            },
            Expr::Array(items) => {
                let n = self.args(b, items)?;
                b.put(Op::Array, n);
            }
            Expr::Object(items) => {
                b.put(Op::Object, vec![]);
                for (k, v) in items {
                    self.expr(b, k)?;
                    self.expr(b, v)?;
                    b.put(Op::Init, vec![]);
                }
            }
            Expr::Func(f) => {
                let id = self.func(f, b.late)?;
                b.put(Op::Func, vec![Arg::Func(id)]);
            }
            Expr::Unary(op, v) => {
                self.expr(b, v)?;
                b.put(
                    match *op {
                        "!" => Op::Not,
                        "~" => Op::BitNot,
                        "-" => Op::Neg,
                        "+" => Op::Plus,
                        _ => Op::TypeOf,
                    },
                    vec![],
                );
            }
            Expr::Step { by, after, on } => {
                let change = |b: &mut Body, back: bool| {
                    b.put(Op::Byte, vec![Arg::Byte(1)]);
                    b.put(if (*by > 0.0) == back { Op::Sub } else { Op::Add }, vec![]);
                };
                match &**on {
                    Expr::Name(n) => {
                        self.expr(b, on)?;
                        if *after {
                            b.put(Op::Dup, vec![]);
                        }
                        change(b, false);
                        if !*after {
                            b.put(Op::Dup, vec![]);
                        }
                        self.store(b, n)?;
                    }
                    Expr::Member(o, k) => {
                        self.expr(b, o)?;
                        self.expr(b, k)?;
                        b.put(Op::Dup2, vec![]);
                        b.put(Op::Get, vec![]);
                        change(b, false);
                        b.put(Op::Set, vec![]);
                        if *after {
                            change(b, true);
                        }
                    }
                    _ => return Err("++ on nothing".into()),
                }
            }
            Expr::Binary(op, l, r) => {
                self.expr(b, l)?;
                self.expr(b, r)?;
                b.put(binary(op), vec![]);
            }
            Expr::And(l, r) | Expr::Or(l, r) => {
                let end = b.label();
                self.expr(b, l)?;
                b.put(Op::Dup, vec![]);
                b.put(if matches!(e, Expr::And(..)) { Op::JumpIfNot } else { Op::JumpIf }, vec![Arg::Label(end)]);
                b.put(Op::Drop, vec![]);
                self.expr(b, r)?;
                b.here(end);
            }
            Expr::Cond(test, yes, no) => {
                let (other, end) = (b.label(), b.label());
                self.expr(b, test)?;
                b.put(Op::JumpIfNot, vec![Arg::Label(other)]);
                self.expr(b, yes)?;
                b.put(Op::Jump, vec![Arg::Label(end)]);
                b.here(other);
                self.expr(b, no)?;
                b.here(end);
            }
            Expr::Assign(op, to, value) => match &**to {
                Expr::Member(o, k) => {
                    self.expr(b, o)?;
                    self.expr(b, k)?;
                    if let Some(op) = op {
                        b.put(Op::Dup2, vec![]);
                        b.put(Op::Get, vec![]);
                        self.expr(b, value)?;
                        b.put(binary(op), vec![]);
                    } else {
                        self.expr(b, value)?;
                    }
                    b.put(Op::Set, vec![]);
                }
                _ => {
                    self.effect(b, e)?;
                    self.expr(b, to)?;
                }
            },
            Expr::Member(o, k) => {
                self.expr(b, o)?;
                self.expr(b, k)?;
                b.put(Op::Get, vec![]);
            }
            Expr::Call(f, args) => match &**f {
                Expr::Name(n) if &**n == "K" => {
                    let [Expr::Str(field)] = args.as_slice() else { return Err("K takes a field's name".into()) };
                    Self::string(b, &(self.outside.field)(field));
                }
                Expr::Name(n) if &**n == "UNLOCK" => {
                    if args.len() != 2 {
                        return Err("UNLOCK takes two numbers".into());
                    }
                    self.args(b, args)?;
                    b.put(Op::Unlock, vec![]);
                    b.put(Op::Undef, vec![]);
                }
                Expr::Name(n) if &**n == "imul" => {
                    self.args(b, args)?;
                    b.put(Op::Imul, vec![]);
                }
                Expr::Member(o, k) => {
                    self.expr(b, o)?;
                    self.expr(b, k)?;
                    let n = self.args(b, args)?;
                    b.put(Op::CallMethod, n);
                }
                _ => {
                    self.expr(b, f)?;
                    let n = self.args(b, args)?;
                    b.put(Op::Call, n);
                }
            },
            Expr::New(f, args) => {
                self.expr(b, f)?;
                let n = self.args(b, args)?;
                b.put(Op::New, n);
            }
        }
        Ok(())
    }
}

/// How the machine keeps its stack.
struct Stack {
    /// The top is written before the pointer moves (or after).
    before: bool,
}

impl Stack {
    fn push(&self, v: &str) -> String {
        if self.before { format!("$S[++$p] = {v};") } else { format!("$S[$p++] = {v};") }
    }

    fn pop(&self) -> &'static str {
        if self.before { "$S[$p--]" } else { "$S[--$p]" }
    }

    fn top(&self) -> &'static str {
        if self.before { "$S[$p]" } else { "$S[$p - 1]" }
    }

    fn under(&self) -> &'static str {
        if self.before { "$S[$p - 1]" } else { "$S[$p - 2]" }
    }

    /// The top `$n` values, taken off, into `$a`.
    fn take(&self) -> &'static str {
        if self.before { "$a = $S.slice($p - $n + 1, $p + 1); $p -= $n;" } else { "$a = $S.slice($p - $n, $p); $p -= $n;" }
    }
}

/// The JavaScript of an instruction, in one of its forms.
fn handler(op: Op, form: u64, s: &Stack) -> String {
    let (pop, top, under) = (s.pop(), s.top(), s.under());
    let b = "#b";
    let bin = |o: &str| {
        if form % 2 == 0 {
            format!("$y = {pop}; {top} = {top} {o} $y;")
        } else {
            format!("$y = {pop}; $x = {pop}; {}", s.push(&format!("$x {o} $y")))
        }
    };
    let un = |o: &str| {
        if form % 2 == 0 {
            format!("{top} = {o}{top};")
        } else {
            format!("$x = {pop}; {}", s.push(&format!("{o}$x")))
        }
    };
    let word = format!("({b} | {b} << 8)");
    match op {
        Op::Int => s.push(&format!("{b} | {b} << 8 | {b} << 16 | {b} << 24")),
        Op::Byte => s.push(b),
        Op::Str => format!("$x = {word}; {}", s.push("$str($x, $k, $j)")),
        Op::True => s.push("!0"),
        Op::False => s.push("!1"),
        Op::Null => s.push("null"),
        Op::Undef => s.push("void 0"),
        Op::This => s.push("$T"),
        Op::Native => s.push(&format!("$L[{b}]")),
        Op::Load0 => s.push(&format!("$E[{b}]")),
        Op::Load1 => s.push(&format!("$E[0][{b}]")),
        Op::Load if form % 2 == 0 => format!("$x = $E; for ($n = {b}; $n; $n--) $x = $x[0]; {}", s.push(&format!("$x[{b}]"))),
        Op::Load => format!("$n = {b}; $x = $E; while ($n-- > 0) $x = $x[0]; $y = {b}; {}", s.push("$x[$y]")),
        Op::Store0 => format!("$x = {b}; $E[$x] = {pop};"),
        Op::Store => format!("$x = $E; for ($n = {b}; $n; $n--) $x = $x[0]; $y = {b}; $x[$y] = {pop};"),
        Op::Dup => format!("$x = {top}; {}", s.push("$x")),
        Op::Dup2 => format!("$y = {top}; $x = {under}; {} {}", s.push("$x"), s.push("$y")),
        Op::Drop => "$p--;".into(),
        Op::Global => format!("$x = {word}; {}", s.push("$W[$str($x, $k, $j)]")),
        Op::Get if form % 2 == 0 => format!("$y = {pop}; {top} = {top}[$y];"),
        Op::Get => format!("$y = {pop}; $x = {pop}; {}", s.push("$x[$y]")),
        Op::Set => format!("$n = {pop}; $y = {pop}; $x = {pop}; $x[$y] = $n; {}", s.push("$n")),
        Op::Object => s.push("{}"),
        Op::Init => format!("$n = {pop}; $y = {pop}; {top}[$y] = $n;"),
        Op::Array => format!("$n = {b}; {} {}", s.take(), s.push("$a")),
        Op::Func => format!("$x = {word}; $y = {b}; {}", s.push("$fun($x, $y, $E)")),
        Op::CallMethod => format!("$n = {b}; {} $y = {pop}; $x = {pop}; {}", s.take(), s.push("$x[$y].apply($x, $a)")),
        Op::Call => format!("$n = {b}; {} $x = {pop}; {}", s.take(), s.push("$x.apply(void 0, $a)")),
        Op::New => format!("$n = {b}; {} $x = {pop}; $a.unshift(null); $x = $x.bind.apply($x, $a); {}", s.take(), s.push("new $x()")),
        Op::Jump => format!("$c = {word} + $o;"),
        Op::JumpIfNot => format!("$x = {word}; if (!{pop}) $c = $x + $o;"),
        Op::JumpIf => format!("$x = {word}; if ({pop}) $c = $x + $o;"),
        Op::Return => format!("return {pop};"),
        Op::Throw => format!("throw {pop};"),
        Op::Try => format!("$x = {word}; $H.push([$x + $o, $p]);"),
        Op::EndTry => "$H.pop();".into(),
        Op::Unlock => format!("$y = {pop}; $Q[1] = [{pop} ^ #u, $y ^ #v];"),
        Op::Imul => format!("$y = {pop}; {top} = $U({top}, $y);"),
        Op::Not => un("!"),
        Op::BitNot => un("~"),
        Op::Neg => un("-"),
        Op::Plus => un("+"),
        Op::TypeOf => un("typeof "),
        Op::Add => bin("+"),
        Op::Sub => bin("-"),
        Op::Mul => bin("*"),
        Op::Div => bin("/"),
        Op::Rem => bin("%"),
        Op::And => bin("&"),
        Op::Or => bin("|"),
        Op::Xor => bin("^"),
        Op::Shl => bin("<<"),
        Op::Shr => bin(">>"),
        Op::Ushr => bin(">>>"),
        Op::Eq => bin("=="),
        Op::Ne => bin("!="),
        Op::Is => bin("==="),
        Op::IsNot => bin("!=="),
        Op::Lt => bin("<"),
        Op::Gt => bin(">"),
        Op::Le => bin("<="),
        Op::Ge => bin(">="),
        Op::In => bin("in"),
        Op::InstanceOf => bin("instanceof"),
    }
}

/// Does an instruction end where the next one is not always the one after it?
fn leaves(op: Op) -> bool {
    matches!(op, Op::Jump | Op::JumpIf | Op::JumpIfNot | Op::Return | Op::Throw | Op::Try | Op::EndTry)
}

/// Instructions in a row that share one number.
type Group = Vec<Op>;

/// One script's machine: its instructions' numbers and forms, its keystream.
struct Machine {
    stack: Stack,
    /// number, what it does, in which form
    set: Vec<(u8, Group, u64)>,
    mul: [u32; 2],
    shift: u32,
    /// The first and the second key, and what the second is masked with.
    keys: [[u32; 2]; 2],
    mask: [u32; 2],
    /// What every function starts with (a wrong key gives something else).
    mark: [u8; 2],
}

impl Machine {
    fn byte(&self, at: usize, key: usize) -> u8 {
        let [a, b] = self.keys[key];
        (((at as u32 ^ a).wrapping_mul(self.mul[0]) ^ b).wrapping_mul(self.mul[1]) >> self.shift) as u8
    }

    /// The same in the script, for `$B[pos]`; the position is moved on. (`$k`, `$j`: the key.)
    fn read(&self, pos: &str) -> String {
        format!("($B[{pos}] ^ $U($U({pos}++ ^ $k, 0x{:x}) ^ $j, 0x{:x}) >>> {} & 255)", self.mul[0], self.mul[1], self.shift)
    }
}

fn shuffle<T>(rng: &mut Rng, list: &mut [T]) {
    for i in (1..list.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        list.swap(i, j);
    }
}

/// A machine for `codes`: often used pairs fused, frequent instructions in two forms, a few that nobody uses.
fn machine(rng: &mut Rng, codes: &[Code]) -> Machine {
    let mut used: HashMap<Op, usize> = HashMap::new();
    let mut pairs: HashMap<(Op, Op), usize> = HashMap::new();
    for c in codes {
        let targets: HashSet<usize> = c.labels.iter().copied().collect();
        for (i, ins) in c.ins.iter().enumerate() {
            *used.entry(ins.op).or_default() += 1;
            if let Some(next) = c.ins.get(i + 1).filter(|_| !targets.contains(&(i + 1)) && !leaves(ins.op)) {
                *pairs.entry((ins.op, next.op)).or_default() += 1;
            }
        }
    }
    let mut groups: Vec<Group> = used.keys().map(|op| vec![*op]).collect();
    groups.sort();
    // the frequent ones a second time, in another form
    let mut frequent: Vec<(Op, usize)> = used.into_iter().collect();
    frequent.sort_by_key(|(op, n)| (std::cmp::Reverse(*n), *op));
    for (op, _) in frequent.iter().take(14) {
        if rng.next() % 3 > 0 {
            groups.push(vec![*op]);
        }
    }
    let mut pairs: Vec<((Op, Op), usize)> = pairs.into_iter().collect();
    pairs.sort_by_key(|(p, n)| (std::cmp::Reverse(*n), *p));
    pairs.truncate(44);
    shuffle(rng, &mut pairs);
    let mut fused: Vec<Group> = pairs.iter().take(rng.range(16, 24) as usize).map(|((a, b), _)| vec![*a, *b]).collect();
    // and some of three
    let more: Vec<Group> = fused.iter().flat_map(|f| pairs.iter().filter(|((a, _), _)| !leaves(f[1]) && *a == f[1]).take(1).map(|((_, b), _)| vec![f[0], f[1], *b])).take(rng.range(2, 7) as usize).collect();
    fused.extend(more);
    groups.extend(fused);
    // instructions nobody uses
    let spare = [Op::Div, Op::InstanceOf, Op::JumpIf, Op::Neg, Op::BitNot, Op::Rem, Op::Load, Op::Dup2, Op::Shr];
    for _ in 0..rng.range(3, 7) {
        groups.push(vec![spare[(rng.next() % spare.len() as u64) as usize], spare[(rng.next() % 2) as usize]]);
    }
    let mut numbers: Vec<u8> = (0..=255).collect();
    shuffle(rng, &mut numbers);
    let first_form = rng.next();
    let set = groups.into_iter().zip(numbers).enumerate().map(|(i, (g, n))| (n, g, first_form.wrapping_add(i as u64))).collect();
    Machine {
        stack: Stack { before: rng.next() % 2 == 0 },
        set,
        mul: [rng.next() as u32 | 0x0100_0001, rng.next() as u32 | 0x0100_0001],
        shift: rng.range(9, 20),
        keys: [[rng.next() as u32, rng.next() as u32], [0; 2]],
        mask: [rng.next() as u32, rng.next() as u32],
        mark: [rng.next() as u8, rng.next() as u8],
    }
}

/// A script, compiled: the machine's JavaScript (with the template's `$name`,
/// `@"text"` and hexadecimal numbers, for crate::edge::poly::render) and the block.
pub(in crate::edge) struct Made {
    pub js: String,
    pub block: String,
    /// How many bytes the block has, and how many instructions the machine knows (for the tests and figures).
    pub bytes: usize,
    pub instructions: usize,
}

/// Compile `program` for one fetch. `second`: the two numbers its first part comes to in a browser (see `UNLOCK`).
pub(in crate::edge) fn make(program: &Func, outside: &Outside, second: [u32; 2], rng: &mut Rng) -> Result<Made, String> {
    let mut c = Compiler { out: Vec::new(), scopes: Vec::new(), outside };
    let main = c.func(program, false)?;
    let codes: Vec<Code> = c.out.into_iter().flatten().collect();
    let mut m = machine(rng, &codes);
    m.keys[1] = [second[0] ^ m.mask[0], second[1] ^ m.mask[1]];

    // what lies in the block: functions and strings (each under its reader's key), in a random order, noise between
    enum Piece {
        Func(usize),
        Str(Rc<str>, bool),
    }
    let mut pieces: Vec<Piece> = (0..codes.len()).map(Piece::Func).collect();
    let mut strings: HashSet<(Rc<str>, bool)> = HashSet::new();
    for code in &codes {
        for ins in &code.ins {
            for a in &ins.args {
                if let Arg::Str(s) = a {
                    if strings.insert((s.clone(), code.late)) {
                        pieces.push(Piece::Str(s.clone(), code.late));
                    }
                }
            }
        }
    }
    shuffle(rng, &mut pieces);

    // each function's instructions, grouped as the machine has them
    let mut by_ops: HashMap<&[Op], Vec<u8>> = HashMap::new();
    for (n, g, _) in &m.set {
        by_ops.entry(g.as_slice()).or_default().push(*n);
    }
    let mut encoded: Vec<Vec<(u8, usize, usize)>> = Vec::new(); // number, first instruction, how many
    for code in &codes {
        let targets: HashSet<usize> = code.labels.iter().copied().collect();
        let (mut list, mut i) = (Vec::new(), 0);
        while i < code.ins.len() {
            let mut take = 1;
            for len in [3usize, 2] {
                if i + len <= code.ins.len() && (i + 1..i + len).all(|j| !targets.contains(&j)) {
                    let ops: Vec<Op> = code.ins[i..i + len].iter().map(|x| x.op).collect();
                    if by_ops.contains_key(ops.as_slice()) {
                        take = len;
                        break;
                    }
                }
            }
            let ops: Vec<Op> = code.ins[i..i + take].iter().map(|x| x.op).collect();
            let numbers = by_ops.get(ops.as_slice()).ok_or("an instruction without a number")?;
            list.push((numbers[(rng.next() % numbers.len() as u64) as usize], i, take));
            i += take;
        }
        encoded.push(list);
    }
    let size = |a: &Arg| match a {
        Arg::Byte(_) => 1,
        Arg::Int(_) => 4,
        Arg::Str(_) | Arg::Label(_) => 2,
        Arg::Func(_) => 3,
    };
    // where everything goes
    let mut at = rng.range(3, 40) as usize;
    let mut func_at = vec![0usize; codes.len()];
    let mut str_at: HashMap<(Rc<str>, bool), usize> = HashMap::new();
    let mut ins_at: Vec<Vec<usize>> = codes.iter().map(|c| vec![0; c.ins.len() + 1]).collect();
    for p in &pieces {
        match p {
            Piece::Func(f) => {
                func_at[*f] = at;
                at += 3; // the mark, how many parameters
                for (_, first, n) in &encoded[*f] {
                    ins_at[*f][*first] = at;
                    at += 1 + codes[*f].ins[*first..*first + *n].iter().flat_map(|i| &i.args).map(size).sum::<usize>();
                }
                ins_at[*f][codes[*f].ins.len()] = at;
            }
            Piece::Str(s, late) => {
                str_at.insert((s.clone(), *late), at);
                at += 3 + if s.is_ascii() { s.len() } else { 2 * s.encode_utf16().count() };
            }
        }
        at += rng.range(0, 6) as usize;
    }
    if at > 0xffff {
        return Err(format!("the block has {at} bytes"));
    }
    let mut block: Vec<u8> = Vec::with_capacity(at + 8);
    while block.len() < at {
        block.extend_from_slice(&rng.next().to_le_bytes());
    }
    block.truncate(at);
    let mut write = |at: &mut usize, key: usize, bytes: &[u8]| {
        for b in bytes {
            block[*at] = b ^ m.byte(*at, key);
            *at += 1;
        }
    };
    for p in &pieces {
        match p {
            Piece::Func(f) => {
                let (code, mut at) = (&codes[*f], func_at[*f]);
                let (start, key) = (at, usize::from(code.late));
                write(&mut at, key, &[m.mark[0], m.mark[1], code.params]);
                for (number, first, n) in &encoded[*f] {
                    write(&mut at, key, &[*number]);
                    for a in code.ins[*first..*first + *n].iter().flat_map(|i| &i.args) {
                        match a {
                            Arg::Byte(b) => write(&mut at, key, &[*b]),
                            Arg::Int(v) => write(&mut at, key, &v.to_le_bytes()),
                            Arg::Str(s) => write(&mut at, key, &(str_at[&(s.clone(), code.late)] as u16).to_le_bytes()),
                            // counted from the function's start
                            Arg::Label(l) => write(&mut at, key, &((ins_at[*f][code.labels[*l]] - start) as u16).to_le_bytes()),
                            Arg::Func(g) => {
                                write(&mut at, key, &(func_at[*g] as u16).to_le_bytes());
                                write(&mut at, key, &[u8::from(codes[*g].late)]);
                            }
                        }
                    }
                }
            }
            Piece::Str(s, late) => {
                let (mut at, key) = (str_at[&(s.clone(), *late)], usize::from(*late));
                let units: Vec<u16> = s.encode_utf16().collect();
                write(&mut at, key, &[u8::from(!s.is_ascii())]);
                write(&mut at, key, &(units.len() as u16).to_le_bytes());
                for u in units {
                    if s.is_ascii() { write(&mut at, key, &[u as u8]) } else { write(&mut at, key, &u.to_le_bytes()) }
                }
            }
        }
    }

    // the machine
    let next = m.read("$c");
    let mut cases: Vec<String> = m
        .set
        .iter()
        .map(|(number, group, form)| {
            let body: Vec<String> = group.iter().enumerate().map(|(i, op)| handler(*op, form.wrapping_add(i as u64), &m.stack)).collect();
            let end = if matches!(group.last(), Some(Op::Return | Op::Throw)) { "" } else { " break;" };
            format!("case {number}: {}{end}", body.join(" "))
        })
        .collect();
    shuffle(rng, &mut cases);
    let natives: Vec<String> = outside.natives.iter().map(|n| format!("${n}")).collect();
    let js = format!(
        "var $Q = [[0x{k0:x}, 0x{k1:x}], [0, 0]], $M = {{}}, $U = $W[@\"Math\"][@\"imul\"], $L = [{natives}];\n\
         var $B = (function () {{ var $r = $W[@\"atob\"](#block), $u = new $W[@\"Uint8Array\"]($r.length), $i; for ($i = 0; $i < $r.length; $i++) $u[$i] = $r.charCodeAt($i); return $u; }})();\n\
         function $str($i, $k, $j) {{ var $r = $M[$i], $n, $w; if ($r !== undefined) return $r; $r = \"\"; var $z = $i; $w = {z}; $n = {z} | {z} << 8; \
         while ($n-- > 0) $r += $W[@\"String\"].fromCharCode($w ? {z} | {z} << 8 : {z}); return $M[$i] = $r; }}\n\
         function $fun($i, $q, $E) {{ return function () {{ return $run($i, $q, $E, this, arguments); }}; }}\n\
         function $run($c, $q, $V, $T, $A) {{ var $o = $c, $k = $Q[$q][0], $j = $Q[$q][1], $E = [$V], $S = [], $p = {p0}, $H = [], $a, $n, $x, $y; \
         if ({next} !== {m0} || {next} !== {m1}) throw 0; $n = {next}; for ($x = 0; $x < $n; $x++) $E[$x + 1] = $A[$x];\n\
         for (;;) {{ try {{ for (;;) {{ switch ({next}) {{\n{cases}\ndefault: throw 1; }} }} }} catch ($e) {{ if (!$H.length) throw $e; $x = $H.pop(); $p = $x[1]; {push_e} $c = $x[0]; }} }} }}\n\
         $run({main}, 0, null, this, []);",
        k0 = m.keys[0][0],
        k1 = m.keys[0][1],
        natives = natives.join(", "),
        z = m.read("$z"),
        p0 = if m.stack.before { -1 } else { 0 },
        m0 = m.mark[0],
        m1 = m.mark[1],
        cases = cases.join("\n").replace("#b", &next).replace("#u", &format!("0x{:x}", m.mask[0])).replace("#v", &format!("0x{:x}", m.mask[1])),
        push_e = m.stack.push("$e"),
        main = func_at[main],
    );
    Ok(Made { js, block: base64::engine::general_purpose::STANDARD.encode(&block), bytes: at, instructions: m.set.len() })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Run a program on a few machines in node; what it gives to `out` must be the same on each.
    fn run(src: &str, second: [u32; 2]) -> Option<Vec<serde_json::Value>> {
        let program = super::super::js::parse(src).unwrap();
        let mut seen = Vec::new();
        for seed in 0..6 {
            let mut rng = Rng::new(seed);
            let outside = Outside { values: HashMap::from([("T_five", Expr::Num(5.0))]), field: &|f| format!("<{f}>"), natives: &["nat_twice"] };
            let made = make(&program, &outside, second, &mut rng).unwrap();
            let text = format!("(function () {{\n#{{table}}\nvar $W = this;\nfunction $nat_twice($v) {{ return 2 * $v; }}\n{}\n}})();", made.js);
            let js = crate::edge::poly::render(&text, &mut rng).replace("#block", &format!("\"{}\"", made.block));
            let file = std::env::temp_dir().join(format!("fucf-vm-{}.cjs", uuid::Uuid::new_v4().simple()));
            std::fs::write(&file, format!("globalThis.out = v => console.log(JSON.stringify(v === undefined ? null : v)); globalThis.eval && (0, eval)({});", serde_json::to_string(&js).unwrap())).unwrap();
            let ran = std::process::Command::new("node").arg(&file).output();
            let _ = std::fs::remove_file(&file);
            let Ok(ran) = ran else {
                eprintln!("no node: the machine is not run here");
                return None;
            };
            assert!(ran.status.success(), "seed {seed}: {}", String::from_utf8_lossy(&ran.stderr));
            seen.push(String::from_utf8_lossy(&ran.stdout).lines().map(|l| serde_json::from_str(l).unwrap()).collect::<Vec<serde_json::Value>>());
        }
        assert!(seen.windows(2).all(|w| w[0] == w[1]), "{seen:?}");
        seen.pop()
    }

    #[test]
    fn a_program_does_the_same_on_every_machine() {
        let src = r#"
            var a = [1, 2, 3], i, s = 0, o = { x: 1, "y z": { q: "中文 é" } };
            function add(p, q) { return p + (q === undefined ? 100 : q); }
            for (i = 0; i < a.length; i++) { if (i === 1) continue; s += a[i]; }
            out(s); out(add(1, 2)); out(add(1)); out(o["y z"].q);
            o.x += 4; o.x--; out(o.x++); out(o.x); out(++i); out(i--); out(-i);
            var f = [];
            function keep(n) { return function (m) { n += m; return [n, this === undefined || this === null]; }; }
            var k = keep(10); k(1); out(k(2)[0]);
            try { null.x; out("no"); } catch (e) { out(e instanceof TypeError); }
            function nested() { var r = 0; for (;;) { try { r++; if (r > 3) break; if (r < 3) continue; throw r; } catch (e) { r += e; } } return r; }
            out(nested());
            function early() { try { return "in"; } catch (e) { return "caught"; } }
            out(early());
            out(typeof nothing); out(typeof out); out("a" in { a: 1 }); out(0xffffffff); out(0x9e3779b9 >>> 3); out(1.5 * 2); out(imul(0x7fffffff, 3));
            out(new Array(1, 2, 3).join("-")); out(new Date(0).getTime()); out(a.map(function (v) { return v * T_five; }));
            out(nat_twice(21)); out(K("name")); out(true && 0 || "or"); out(false ? 1 : null); out(~5 & 0xff ^ 3 | 1 << 4); out([7 / 2, 7 % 4, 1 <= 1, 2 != 2, !0]);
            var w = 0; while (true) { if (++w === 5) break; } out(w);
        "#;
        let Some(got) = run(src, [0; 2]) else { return };
        let want = serde_json::json!([4, 3, 101, "中文 é", 4, 5, 4, 4, -3, 13, true, 7, "in", "undefined", "function", true, 4294967295u32, 331804471, 3, 2147483645,
            "1-2-3", 0, [5, 10, 15], 42, "<name>", "or", null, 249, [3.5, 3, true, false, true], 5]);
        assert_eq!(serde_json::Value::from(got), want);
    }

    #[test]
    fn what_is_late_opens_only_with_the_right_number() {
        let src = |n: u32| format!("function late_a() {{ return function () {{ return \"kept back\"; }}; }} UNLOCK({n}, 77); try {{ out(late_a()()); }} catch (e) {{ out(\"shut\"); }}");
        let Some(got) = run(&src(123_456_789), [123_456_789, 77]) else { return };
        assert_eq!(got, ["kept back"]);
        assert_eq!(run(&src(123_456_788), [123_456_789, 77]).unwrap(), ["shut"]);
        assert_eq!(run(&src(123_456_789), [123_456_789, 78]).unwrap(), ["shut"]);
    }

    #[test]
    fn nothing_of_the_program_is_left_to_read() {
        let program = super::super::js::parse("var d = document, late = \"getBoundingClientRect\"; d.body[late]();").unwrap();
        let outside = Outside { values: HashMap::new(), field: &|f| f.to_string(), natives: &[] };
        let made = |seed| make(&program, &outside, [1, 2], &mut Rng::new(seed)).unwrap();
        let a = made(1);
        for word in ["document", "body", "getBoundingClientRect"] {
            assert!(!a.js.contains(word) && !a.block.contains(word));
        }
        assert_ne!(a.block, made(2).block);
        assert_ne!(a.js, made(2).js);
    }
}
