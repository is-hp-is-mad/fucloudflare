//! The human check's scripts: a new one for every ticket, and a new text of
//! it every time it is fetched.
//!
//! A check whose script is the same for everyone can be read once and then
//! answered by a program that never runs it: the answer is a report of a
//! clean browser, written down. Here what the browser runs is made for the
//! ticket, from a value only the fleet can compute (a MAC of the ticket's
//! nonce, see [`Plan::of`]):
//!
//! - its puzzles: boxes laid out with padding, borders, flex, grid,
//!   `calc()` and absolute placement (measured, so only an engine that lays
//!   pages out answers them), children of generated tags counted with
//!   selectors, `encodeURIComponent` of a mixed string, and arithmetic
//!   written as JavaScript. They are code in the script, not data next to it;
//! - a cipher of its own, folding the puzzles' answers into a key. The
//!   report goes back encrypted with that key: a wrong answer to any puzzle
//!   makes a report the edge cannot read, and nothing tells which puzzle was
//!   wrong;
//! - the names of every field of the report, a number it must carry, where
//!   it is sent (a path with a tag of the ticket's own) and how the body is
//!   put together;
//! - the order of its steps, and for some tickets a second script, sent only
//!   once the first one was answered.
//!
//! What a browser gets is then made unreadable anew on every fetch (see
//! [`render`]): every name is another, every string sits in an encoded table
//! (with a decoder that differs too), numbers are written as other sums, the
//! functions come in another order with decoys among them. Two fetches of
//! the same ticket's script share no line.
//!
//! Nothing is stored: the edge makes the same plan again from the same MAC
//! when the answer comes, and knows the key a browser's answers give.
//!
//! The source is open, so this does not make a determined solver impossible;
//! what it makes impossible is answering by protocol (replaying, or writing
//! a report without running the ticket's own code in a real layout engine),
//! and it makes every ticket a new script to run.

use super::probe::{self, Op, Rng};
use base64::Engine;
use serde_json::{Map, Value};

/// The template every script is made from.
const TEMPLATE: &str = include_str!("challenge-stage.js");

/// The canonical names of the report's fields (every `#k{…}` of the
/// template), as the edge judges them.
pub const FIELDS: [&str; 55] = [
    "moves", "dist", "first", "keys", "touch", "scroll", "age", "lin", "wd", "auto", "ua", "uad", "m", "p", "b", "langs", "plug", "hc", "scr", "win", "tz",
    "chrome", "own", "wdp", "nat", "gl", "cdp", "notif", "eng", "evl", "plat", "l0", "dpr", "mem", "cnv", "ifr", "ifwd", "wk", "dev", "perm", "trusted", "dt",
    "detail", "pt", "x", "y", "hold", "ctr", "n", "ms", "s", "c", "ev", "mg", "t",
];

/// How the report goes back: always JSON (a page of another site cannot
/// send that without asking first), in one of a few shapes.
#[derive(Debug, Clone, PartialEq)]
pub enum Shape {
    /// `{key: report, …decoys}`.
    Field { key: String, decoys: Vec<(String, String)> },
    /// `[…]`, the report at `index`, decoys elsewhere.
    Slot { index: usize, decoys: Vec<String> },
    /// `{outer: {inner: report}}`.
    Nest { outer: String, inner: String },
}

/// One step of the cipher (on unsigned 32-bit numbers, as JavaScript does them).
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Mix {
    Xor(u32),
    Add(u32),
    Mul(u32),
    Rotl(u32),
    ShrXor(u32),
    ShlXor(u32),
}

impl Mix {
    fn apply(self, h: u32) -> u32 {
        match self {
            Mix::Xor(c) => h ^ c,
            Mix::Add(c) => h.wrapping_add(c),
            Mix::Mul(c) => h.wrapping_mul(c),
            Mix::Rotl(r) => h.rotate_left(r),
            Mix::ShrXor(r) => h ^ (h >> r),
            Mix::ShlXor(r) => h ^ (h << r),
        }
    }

    fn js(self) -> String {
        match self {
            Mix::Xor(c) => format!("$h = ($h ^ {}) >>> 0;", hex(c)),
            Mix::Add(c) => format!("$h = ($h + {}) >>> 0;", hex(c)),
            Mix::Mul(c) => format!("$h = $M[@\"imul\"]($h, {}) >>> 0;", hex(c)),
            Mix::Rotl(r) => format!("$h = ($h << {r} | $h >>> {}) >>> 0;", 32 - r),
            Mix::ShrXor(r) => format!("$h = ($h ^ $h >>> {r}) >>> 0;"),
            Mix::ShlXor(r) => format!("$h = ($h ^ $h << {r}) >>> 0;"),
        }
    }
}

fn hex(v: u32) -> String {
    format!("0x{v:x}")
}

/// A puzzle: code that pushes one number onto `$o`, and the number a browser pushes.
#[derive(Debug, Clone, PartialEq)]
pub struct Puzzle {
    pub js: String,
    pub want: u32,
}

/// What a ticket's script is made of (everything but its looks).
#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    /// The name each field of the report goes under.
    pub names: Vec<(&'static str, String)>,
    pub puzzles: Vec<Puzzle>,
    pub mix: Vec<Mix>,
    pub k0: u32,
    pub g: u32,
    /// A number the report carries (as `mg`).
    pub magic: u32,
    /// The tag in the path the answer goes to, and whether it comes before the ticket.
    pub tag: String,
    pub tag_first: bool,
    pub shape: Shape,
    /// The name the script registers itself under with the page.
    pub reg: String,
    /// The order of the steps (see [`flow`]).
    pub flow: u8,
    /// Does a pass of this stage ask for another script? (Only a first stage may.)
    pub second: bool,
}

/// Which script of a ticket: the first, or the one sent after the first was answered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    First,
    Second,
}

const NAME_HEAD: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_";
const NAME_TAIL: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_";

/// A field name or a tag: letters and digits.
fn word(rng: &mut Rng, lo: u32, hi: u32) -> String {
    let len = rng.range(lo, hi);
    let mut s = String::new();
    for i in 0..len {
        let set = if i == 0 { NAME_HEAD } else { NAME_TAIL };
        s.push(set[(rng.next() % set.len() as u64) as usize] as char);
    }
    s
}

/// A number written for JavaScript in one of several ways (always the same value, unsigned).
fn num(rng: &mut Rng, v: u32) -> String {
    match rng.next() % 4 {
        0 => v.to_string(),
        1 => {
            let a = rng.range(0, v);
            format!("({a} + {})", v - a)
        }
        2 => {
            let a = (rng.next() as u32) & 0xffff;
            format!("(({a} ^ {}) >>> 0)", a ^ v)
        }
        _ => hex(v),
    }
}

/// `text` as the template writes a string (`@"…"`).
fn lit(text: &str) -> String {
    format!("@\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A layout step of the probe whose value is 4 more than a multiple of 8:
/// what a browser measures may be a few pixels off at odd zoom levels, and
/// `value >> 3` is the same for anything within 3 of it.
fn layout(rng: &mut Rng) -> Op {
    let kind = [1, 2, 3, 4, 5, 7][(rng.next() % 6) as usize];
    let mut op = probe::one(rng, kind);
    let off = |v: u32| (12 - v % 8) % 8;
    match &mut op {
        Op::Box { w, p, b, border_box } => *w += off(if *border_box { *w } else { *w + 2 * *p + 2 * *b }),
        Op::Fill { w, ml, mr, .. } => *w += off(*w - *ml - *mr),
        Op::Flex { k, unit, .. } => {
            *k |= 1;
            *unit = *unit - *unit % 8 + 12;
        }
        Op::Grid { w, a, b } => *w += off(*w - *a - *b),
        Op::Calc { pct, k, px } => *px += off(*pct * *k + *px),
        Op::Abs { w, l, r } => *w += off(*w - *l - *r),
        _ => {}
    }
    op
}

/// A CSS text of number and string parts, as a JavaScript expression.
fn css(rng: &mut Rng, parts: &[Result<&str, u32>]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut text = String::new();
    for part in parts {
        match part {
            Ok(t) => text.push_str(t),
            Err(n) => {
                // a number either stays in the text or is added to it
                if rng.next() % 2 == 0 {
                    text.push_str(&n.to_string());
                } else {
                    if !text.is_empty() {
                        out.push(lit(&text));
                        text.clear();
                    }
                    out.push(num(rng, *n));
                }
            }
        }
    }
    if !text.is_empty() || out.is_empty() {
        out.push(lit(&text));
    }
    if out.first().is_some_and(|f| !f.starts_with('@')) {
        out.insert(0, lit(""));
    }
    out.join(" + ")
}

fn layout_js(rng: &mut Rng, op: &Op) -> String {
    let top = format!("$x = $mk($d, $r, {});", css(rng, &[Ok("width:3000px")]));
    let measure = match op {
        Op::Box { w, p, b, border_box } => {
            let mut parts = vec![Ok("width:"), Err(*w), Ok("px;padding:0 "), Err(*p), Ok("px;border-width:"), Err(*b), Ok("px")];
            if *border_box {
                parts.push(Ok(";box-sizing:border-box"));
            }
            format!("$o[@\"push\"]($wd($mk($d, $x, {})) >> 3);", css(rng, &parts))
        }
        Op::Fill { w, ml, mr, pl } => format!(
            "$p = $mk($d, $x, {}); $o[@\"push\"]($wd($mk($d, $p, {})) >> 3);",
            css(rng, &[Ok("width:"), Err(*w), Ok("px;padding-left:"), Err(*pl), Ok("px")]),
            css(rng, &[Ok("margin:0 "), Err(*mr), Ok("px 0 "), Err(*ml), Ok("px")]),
        ),
        Op::Flex { k, unit, m } => format!(
            "$p = $mk($d, $x, {}); for ($i = 0; $i < {}; $i++) $mk($d, $p, $i ? {} : {}); $s = 0; for ($i = 0; $i < $p[@\"children\"][@\"length\"]; $i++) $s += $wd($p[@\"children\"][$i]); $o[@\"push\"]($s >> 3);",
            css(rng, &[Ok("display:flex;width:"), Err(k * unit + (k - 1) * m), Ok("px")]),
            num(rng, *k),
            css(rng, &[Ok("flex:1 1 0px;margin-left:"), Err(*m), Ok("px")]),
            lit("flex:1 1 0px"),
        ),
        Op::Grid { w, a, b } => format!(
            "$p = $mk($d, $x, {}); $mk($d, $p, {e}); $c = $mk($d, $p, {e}); $mk($d, $p, {e}); $o[@\"push\"]($wd($c) >> 3);",
            css(rng, &[Ok("display:grid;width:"), Err(*w), Ok("px;grid-template-columns:"), Err(*a), Ok("px 1fr "), Err(*b), Ok("px")]),
            e = lit(""),
        ),
        Op::Calc { k, pct, px } => format!(
            "$p = $mk($d, $x, {}); $o[@\"push\"]($wd($mk($d, $p, {})) >> 3);",
            css(rng, &[Ok("width:"), Err(100 * k), Ok("px")]),
            css(rng, &[Ok("width:calc("), Err(*pct), Ok("% + "), Err(*px), Ok("px)")]),
        ),
        Op::Abs { w, l, r } => format!(
            "$p = $mk($d, $x, {}); $o[@\"push\"]($wd($mk($d, $p, {})) >> 3);",
            css(rng, &[Ok("position:relative;width:"), Err(*w), Ok("px;height:10px")]),
            css(rng, &[Ok("position:absolute;top:0;left:"), Err(*l), Ok("px;right:"), Err(*r), Ok("px")]),
        ),
        _ => String::new(),
    };
    format!("{top} {measure} $rm($x);")
}

fn select_puzzle(rng: &mut Rng) -> Puzzle {
    let op = loop {
        let op = probe::one(rng, 6);
        if op.value() > 0 {
            break op;
        }
    };
    let Op::Select { n, a, b, m, sel } = &op else { unreachable!() };
    let tags = probe::TAGS.iter().map(|t| lit(t)).collect::<Vec<_>>().join(", ");
    let js = format!(
        "$p = $d[@\"createElement\"](@\"div\"); for ($i = 0; $i < {}; $i++) {{ $c = $d[@\"createElement\"]([{tags}][($i * {} + {}) % 4]); $c[@\"setAttribute\"](@\"data-k\", $W[@\"String\"](($i * {} + {}) % {})); $p[@\"appendChild\"]($c); }} $o[@\"push\"]($p[@\"querySelectorAll\"]({})[@\"length\"]);",
        num(rng, *n),
        num(rng, *a),
        num(rng, *b),
        num(rng, *b),
        num(rng, *a),
        num(rng, *m),
        lit(sel)
    );
    Puzzle { js, want: op.value() }
}

fn text_puzzle(rng: &mut Rng) -> Puzzle {
    let op = probe::one(rng, 8);
    let Op::Text { s } = &op else { unreachable!() };
    Puzzle { js: format!("$o[@\"push\"]($fnv($W[@\"encodeURIComponent\"]({})));", lit(s)), want: op.value() }
}

/// An expression of unsigned 32-bit arithmetic, as JavaScript and as its value.
fn expr(rng: &mut Rng, depth: u32) -> (String, u32) {
    if depth == 0 || rng.next() % 4 == 0 {
        return match rng.next() % 4 {
            0 => {
                let s = word(rng, 3, 9);
                (format!("{}[@\"length\"]", lit(&s)), s.len() as u32)
            }
            1 => {
                let v = rng.range(1, 0xff_ffff);
                (format!("$W[@\"parseInt\"]({}, 16)", lit(&format!("{v:x}"))), v)
            }
            2 => {
                let s = word(rng, 2, 7);
                let i = (rng.next() % s.len() as u64) as usize;
                (format!("{}[@\"charCodeAt\"]({i})", lit(&s)), u32::from(s.as_bytes()[i]))
            }
            _ => {
                let v = rng.next() as u32;
                (hex(v), v)
            }
        };
    }
    let (a, va) = expr(rng, depth - 1);
    let (b, vb) = expr(rng, depth - 1);
    let r = rng.range(1, 31);
    match rng.next() % 7 {
        0 => (format!("(({a}) + ({b}) >>> 0)"), va.wrapping_add(vb)),
        1 => (format!("(({a}) - ({b}) >>> 0)"), va.wrapping_sub(vb)),
        2 => (format!("(({a}) ^ ({b}) >>> 0)"), va ^ vb),
        3 => (format!("($M[@\"imul\"]({a}, {b}) >>> 0)"), va.wrapping_mul(vb)),
        4 => (format!("(({a}) << {r} >>> 0)"), va << r),
        5 => (format!("(({a}) >>> {r})"), va >> r),
        _ => (format!("(({a}) & ({b}) | ({a}) ^ ({b}) >>> 0)"), (va & vb) | (va ^ vb)),
    }
}

fn arith_puzzle(rng: &mut Rng) -> Puzzle {
    let (js, want) = expr(rng, 3);
    Puzzle { js: format!("$o[@\"push\"]({js});"), want }
}

/// How many puzzles a script has.
fn puzzles_at(level: super::challenge::Level, stage: Stage) -> usize {
    match stage {
        Stage::Second => 3,
        Stage::First => level.probe_steps(),
    }
}

/// Should a new ticket's first script be followed by a second? (Decided
/// when the ticket is made, and kept in its nonce: see challenge::Ticket.)
/// Never in tests, which make such tickets themselves.
pub fn wants_second(level: super::challenge::Level) -> bool {
    !cfg!(test) && fresh_rng().next() % 100 < second_chance(level)
}

/// How likely (in percent) a first script asks for a second one.
fn second_chance(level: super::challenge::Level) -> u64 {
    use super::challenge::Level;
    match level {
        Level::Off | Level::Low => 0,
        Level::Medium => 30,
        Level::High => 60,
        Level::UnderAttack => 100,
    }
}

impl Plan {
    /// The plan made from `seed`.
    pub fn new(seed: &[u8], level: super::challenge::Level, stage: Stage) -> Plan {
        let mut s = [0u8; 8];
        for (i, b) in seed.iter().enumerate() {
            s[i % 8] ^= b.rotate_left((i / 8) as u32);
        }
        let mut rng = Rng(u64::from_le_bytes(s));
        let mut names: Vec<(&'static str, String)> = Vec::new();
        for field in FIELDS {
            let name = loop {
                let w = word(&mut rng, 1, 4);
                if !names.iter().any(|(_, n)| *n == w) {
                    break w;
                }
            };
            names.push((field, name));
        }
        // at least two layout puzzles, a selector, then any; in a random order
        let count = puzzles_at(level, stage).max(4);
        let mut kinds: Vec<u32> = vec![0, 0, 1];
        while kinds.len() < count {
            kinds.push([0, 0, 1, 2, 3][(rng.next() % 5) as usize]);
        }
        for i in (1..kinds.len()).rev() {
            let j = (rng.next() % (i as u64 + 1)) as usize;
            kinds.swap(i, j);
        }
        let puzzles = kinds
            .into_iter()
            .map(|k| match k {
                0 => {
                    let op = layout(&mut rng);
                    Puzzle { js: layout_js(&mut rng, &op), want: op.value() >> 3 }
                }
                1 => select_puzzle(&mut rng),
                2 => text_puzzle(&mut rng),
                _ => arith_puzzle(&mut rng),
            })
            .collect();
        let mut mix = Vec::new();
        for _ in 0..rng.range(5, 9) {
            let c = rng.next() as u32;
            mix.push(match rng.next() % 6 {
                0 => Mix::Xor(c),
                1 => Mix::Add(c),
                2 => Mix::Mul(c | 1),
                3 => Mix::Rotl(rng.range(1, 31)),
                4 => Mix::ShrXor(rng.range(5, 19)),
                _ => Mix::ShlXor(rng.range(3, 17)),
            });
        }
        // a multiplication ties the high bits to the low ones
        mix.push(Mix::Mul((rng.next() as u32) | 1));
        mix.push(Mix::ShrXor(rng.range(11, 17)));
        let shape = match rng.next() % 3 {
            0 => Shape::Field { key: word(&mut rng, 1, 6), decoys: (0..rng.range(0, 3)).map(|_| (word(&mut rng, 1, 6), word(&mut rng, 8, 40))).collect() },
            1 => {
                let len = rng.range(1, 4) as usize;
                Shape::Slot { index: (rng.next() % len as u64) as usize, decoys: (0..len - 1).map(|_| word(&mut rng, 8, 40)).collect() }
            }
            _ => Shape::Nest { outer: word(&mut rng, 1, 6), inner: word(&mut rng, 1, 6) },
        };
        // decoy field names must not be the report's
        let shape = match shape {
            Shape::Field { key, decoys } => Shape::Field { decoys: decoys.into_iter().filter(|(k, _)| *k != key).collect(), key },
            other => other,
        };
        Plan {
            names,
            puzzles,
            k0: rng.next() as u32,
            g: (rng.next() as u32) | 1,
            magic: rng.next() as u32,
            tag: word(&mut rng, 6, 12),
            tag_first: rng.next() % 2 == 0,
            shape,
            reg: word(&mut rng, 8, 14),
            flow: (rng.next() % FLOWS as u64) as u8,
            second: false,
            mix,
        }
    }

    /// The plans of a ticket's nonce, one per key the fleet's MAC is made
    /// with on this node (its own first): a ticket issued under the previous
    /// key is still answered.
    /// A first script is followed by a second when its nonce starts with `u`.
    pub fn of(waf: &super::waf::Waf, nonce: &str, level: super::challenge::Level, stage: Stage) -> Vec<Plan> {
        let second = stage == Stage::First && nonce.starts_with('u');
        waf.macs(&format!("fcf-poly|{nonce}"))
            .iter()
            .map(|mac| Plan { second, ..Plan::new(mac.as_bytes(), level, stage) })
            .collect()
    }

    fn f(&self, mut h: u32) -> u32 {
        for m in &self.mix {
            h = m.apply(h);
        }
        h
    }

    /// The key that the puzzles' answers fold into.
    pub fn key(&self, answers: &[u32]) -> u32 {
        answers.iter().fold(self.k0, |h, v| self.f(h ^ v))
    }

    /// The key a browser's right answers give.
    pub fn right_key(&self) -> u32 {
        self.key(&self.puzzles.iter().map(|p| p.want).collect::<Vec<_>>())
    }

    /// Encrypt or decrypt (the same) with the key `h`.
    pub fn crypt(&self, h: u32, bytes: &mut [u8]) {
        let mut w = 0u32;
        for (i, b) in bytes.iter_mut().enumerate() {
            if i & 3 == 0 {
                w = self.f(h.wrapping_add(((i >> 2) as u32 + 1).wrapping_mul(self.g)));
            }
            *b ^= (w >> ((i & 3) * 8)) as u8;
        }
    }

    /// The path the answer goes to, under `base` (`…/v`).
    pub fn path(&self, base: &str, sealed: &str) -> String {
        if self.tag_first {
            format!("{base}/{}/{sealed}", self.tag)
        } else {
            format!("{base}/{sealed}/{}", self.tag)
        }
    }

    fn name_of<'a>(&'a self, field: &'a str) -> &'a str {
        self.names.iter().find(|(f, _)| *f == field).map_or(field, |(_, n)| n.as_str())
    }

    /// The report with its fields under their own names again.
    fn canonical(&self, v: Value) -> Value {
        match v {
            Value::Object(o) => {
                let mut out = Map::new();
                for (k, v) in o {
                    let name = self.names.iter().find(|(_, n)| *n == k).map_or(k, |(f, _)| f.to_string());
                    out.insert(name, self.canonical(v));
                }
                Value::Object(out)
            }
            Value::Array(a) => Value::Array(a.into_iter().map(|v| self.canonical(v)).collect()),
            other => other,
        }
    }

    /// The report a body carries, under this plan: the canonical fields, or
    /// why it cannot be read.
    pub fn open(&self, body: &Value) -> Result<Value, &'static str> {
        let blob = match &self.shape {
            Shape::Field { key, .. } => body.get(key),
            Shape::Slot { index, .. } => body.get(*index),
            Shape::Nest { outer, inner } => body.get(outer).and_then(|o| o.get(inner)),
        };
        let blob = blob.and_then(Value::as_str).ok_or("bad_shape")?;
        let mut bytes = base64::engine::general_purpose::STANDARD.decode(blob).map_err(|_| "bad_answer")?;
        self.crypt(self.right_key(), &mut bytes);
        let report: Value = serde_json::from_slice(&bytes).map_err(|_| "bad_answer")?;
        if !report.is_object() {
            return Err("bad_answer");
        }
        let report = self.canonical(report);
        if report["mg"].as_u64() != Some(u64::from(self.magic)) {
            return Err("bad_answer");
        }
        Ok(report)
    }

    /// What a browser that runs this plan's script sends for `report` (with canonical fields; for tests).
    #[cfg(test)]
    pub fn seal_report(&self, report: &Value, answers: Option<&[u32]>) -> Value {
        fn rename(plan: &Plan, v: &Value) -> Value {
            match v {
                Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (plan.name_of(k).to_string(), rename(plan, v))).collect()),
                Value::Array(a) => Value::Array(a.iter().map(|v| rename(plan, v)).collect()),
                other => other.clone(),
            }
        }
        let mut report = report.clone();
        report["mg"] = Value::from(self.magic);
        let mut bytes = rename(self, &report).to_string().into_bytes();
        let key = answers.map_or_else(|| self.right_key(), |a| self.key(a));
        self.crypt(key, &mut bytes);
        let blob = Value::from(base64::engine::general_purpose::STANDARD.encode(bytes));
        match &self.shape {
            Shape::Field { key, decoys } => {
                let mut o = Map::new();
                o.insert(key.clone(), blob);
                for (k, v) in decoys {
                    o.insert(k.clone(), Value::from(v.clone()));
                }
                Value::Object(o)
            }
            Shape::Slot { index, decoys } => {
                let mut a: Vec<Value> = decoys.iter().map(|d| Value::from(d.clone())).collect();
                a.insert(*index, blob);
                Value::Array(a)
            }
            Shape::Nest { outer, inner } => serde_json::json!({ outer.clone(): { inner.clone(): blob } }),
        }
    }
}

/// What a script needs besides its plan.
pub struct Job<'a> {
    /// The sealed ticket (what the work is done on).
    pub sealed: &'a str,
    pub bits: u8,
    /// Ask for a click at once?
    pub click: bool,
    /// Where the answer goes.
    pub path: &'a str,
    /// How long to wait for the edge's answer, in milliseconds.
    pub wait_ms: u32,
}

const FLOWS: u8 = 4;

/// The steps of a script in one of [`FLOWS`] orders: collect what the
/// browser shows, solve the puzzles, do the work, answer.
fn flow(n: u8) -> &'static str {
    match n {
        0 => "$collect(function ($s) { $sig = $s; $pz = $frame($Z); $work(function ($n, $ms) { $sol = $n; $solMs = $ms; $go(); }); });",
        1 => "$pz = $frame($Z); $work(function ($n, $ms) { $sol = $n; $solMs = $ms; $collect(function ($s) { $sig = $s; $go(); }); });",
        2 => "$work(function ($n, $ms) { $sol = $n; $solMs = $ms; $collect(function ($s) { $sig = $s; $pz = $frame($Z); $go(); }); });",
        _ => "$collect(function ($s) { $sig = $s; $work(function ($n, $ms) { $sol = $n; $solMs = $ms; $pz = $frame($Z); $go(); }); });",
    }
}

fn body_js(plan: &Plan, rng: &mut Rng, wait_ms: u32) -> String {
    let mut out = format!(
        "$x[@\"setRequestHeader\"](@\"content-type\", @\"application/json\"); $x[@\"timeout\"] = {}; $x[@\"ontimeout\"] = $x[@\"onerror\"]; ",
        num(rng, wait_ms)
    );
    match &plan.shape {
        Shape::Field { key, decoys } => {
            out.push_str("var $q = {}; ");
            let mut parts: Vec<String> = decoys.iter().map(|(k, v)| format!("$q[{}] = {};", lit(k), lit(v))).collect();
            parts.insert((rng.next() % (parts.len() as u64 + 1)) as usize, format!("$q[{}] = $b;", lit(key)));
            out.push_str(&parts.join(" "));
        }
        Shape::Slot { index, decoys } => {
            let mut items: Vec<String> = decoys.iter().map(|d| lit(d)).collect();
            items.insert(*index, "$b".into());
            out.push_str(&format!("var $q = [{}];", items.join(", ")));
        }
        Shape::Nest { outer, inner } => {
            out.push_str(&format!("var $q = {{}}, $v = {{}}; $v[{}] = $b; $q[{}] = $v;", lit(inner), lit(outer)));
        }
    }
    out.push_str(" $x[@\"send\"]($J[@\"stringify\"]($q));");
    out
}

/// Statements that do nothing anyone needs, to sit among the rest.
fn junk_statement(rng: &mut Rng, i: usize) -> String {
    match rng.next() % 3 {
        0 => format!("var $jv{i} = [{}];", (0..rng.range(1, 4)).map(|_| lit(&word(rng, 3, 12))).collect::<Vec<_>>().join(", ")),
        1 => format!("var $jv{i} = {};", hex(rng.next() as u32)),
        _ => {
            let (w, v) = (word(rng, 2, 10), rng.range(1, 999));
            format!("var $jv{i} = {}[@\"length\"] ^ {};", lit(&w), num(rng, v))
        }
    }
}

/// A function nobody calls.
fn decoy_function(rng: &mut Rng, i: usize) -> String {
    let props = ["getComputedStyle", "matchMedia", "requestAnimationFrame", "devicePixelRatio", "localStorage", "crypto", "history", "location"];
    let prop = props[(rng.next() % props.len() as u64) as usize];
    match rng.next() % 3 {
        0 => format!(
            "function $jf{i}($a, $b) {{ var $c = ($a ^ {}) >>> 0; for (var $e = 0; $e < ($b & 15); $e++) $c = $M[@\"imul\"]($c ^ $e, {}) >>> 0; return $c; }}",
            hex(rng.next() as u32),
            hex((rng.next() as u32) | 1)
        ),
        1 => format!("function $jf{i}($a) {{ try {{ return typeof $W[{}] + {} + ($a | 0); }} catch ($e) {{ return {}; }} }}", lit(prop), lit(&word(rng, 1, 6)), lit("")),
        _ => {
            let (n, a, b) = (rng.range(2, 9), rng.range(3, 97), rng.range(5, 251));
            let (a, b, w) = (num(rng, a), num(rng, b), word(rng, 1, 2));
            format!("function $jf{i}($a) {{ var $b = [], $c; for ($c = 0; $c < {n}; $c++) $b[@\"push\"](($a + $c * {a}) % {b}); return $b[@\"join\"]({}); }}", lit(&w))
        }
    }
}

/// The script of a ticket: the plan's code, given a new look (see [`render`]).
pub fn script(plan: &Plan, job: &Job) -> String {
    let mut rng = fresh_rng();
    let mut text = TEMPLATE.to_string();
    let prelude: Vec<String> = (0..rng.range(1, 4) as usize).map(|i| junk_statement(&mut rng, i)).collect();
    let puzzles: Vec<String> = plan.puzzles.iter().map(|p| p.js.clone()).collect();
    let mix: Vec<String> = plan.mix.iter().map(|m| m.js()).collect();
    let slots: [(&str, String); 14] = [
        ("prelude", prelude.join("\n")),
        ("puzzles", puzzles.join("\n  ")),
        ("mix", mix.join("\n  ")),
        ("k0", hex(plan.k0)),
        ("g", hex(plan.g)),
        ("magic", num(&mut rng, plan.magic)),
        ("sealed", lit(job.sealed)),
        ("bits", num(&mut rng, u32::from(job.bits))),
        ("path", lit(job.path)),
        ("body", body_js(plan, &mut rng, job.wait_ms)),
        ("click", if job.click { "!0".into() } else { "!1".into() }),
        ("key", lit(&plan.reg)),
        ("flow", flow(plan.flow).to_string()),
        ("table", "#{table}".to_string()),
    ];
    for (slot, value) in &slots {
        text = text.replace(&format!("#{{{slot}}}"), value);
    }
    // field names
    while let Some(at) = text.find("#k{") {
        let end = at + text[at..].find('}').expect("a #k{…} is closed");
        let field = &text[at + 3..end];
        let name = lit(plan.name_of(field));
        text.replace_range(at..=end, &name);
    }
    render(&text, &mut rng)
}

/// A random source for what changes on every fetch.
fn fresh_rng() -> Rng {
    let mut seed = [0u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut seed).is_err() {
        seed = uuid::Uuid::new_v4().as_bytes()[..8].try_into().unwrap_or([7; 8]);
    }
    Rng(u64::from_le_bytes(seed))
}

const RESERVED: [&str; 64] = [
    "do", "if", "in", "for", "let", "new", "try", "var", "case", "else", "enum", "eval", "null", "this", "true", "void", "with", "await", "break", "catch",
    "class", "const", "false", "super", "throw", "while", "yield", "delete", "export", "import", "public", "return", "static", "switch", "typeof", "default",
    "extends", "finally", "package", "private", "continue", "debugger", "function", "arguments", "interface", "protected", "implements", "instanceof",
    "undefined", "NaN", "Infinity", "Math", "String", "JSON", "Object", "Array", "Number", "Date", "window", "self", "top", "name", "async", "of",
];

/// A new identifier, not one of `taken`.
fn ident(rng: &mut Rng, taken: &std::collections::HashSet<String>) -> String {
    loop {
        let len = rng.range(1, 4);
        let mut s = String::new();
        let head = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$";
        s.push(head[(rng.next() % head.len() as u64) as usize] as char);
        for _ in 0..len {
            let tail = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_$";
            s.push(tail[(rng.next() % tail.len() as u64) as usize] as char);
        }
        if !RESERVED.contains(&s.as_str()) && !taken.contains(&s) {
            return s;
        }
    }
}

/// The value of a template string's text (`\\` and `\"` are its only escapes).
fn unescape(raw: &str) -> String {
    let mut out = String::new();
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// How the string table is decoded: two kinds of keystream.
#[derive(Clone, Copy)]
enum Decoder {
    Lcg { mul: u32, add: u32 },
    XorShift,
}

impl Decoder {
    fn next(self, k: u32) -> u32 {
        match self {
            Decoder::Lcg { mul, add } => k.wrapping_mul(mul).wrapping_add(add),
            Decoder::XorShift => {
                let mut k = k;
                k ^= k << 13;
                k ^= k >> 17;
                k ^= k << 5;
                k
            }
        }
    }

    /// The six bits of a keystream value each code unit is XORed with.
    fn bits(self, k: u32) -> u16 {
        match self {
            Decoder::Lcg { .. } => (k >> 24 & 63) as u16,
            Decoder::XorShift => (k >> 7 & 63) as u16,
        }
    }

    fn js(self, k: &str) -> String {
        match self {
            Decoder::Lcg { mul, add } => format!("{k} = (Math.imul({k}, {mul}) + {add}) >>> 0; ", ),
            Decoder::XorShift => format!("{k} ^= {k} << 13; {k} ^= {k} >>> 17; {k} ^= {k} << 5; {k} >>>= 0; "),
        }
    }

    fn bits_js(self, k: &str) -> String {
        match self {
            Decoder::Lcg { .. } => format!("({k} >>> 24 & 63)"),
            Decoder::XorShift => format!("({k} >>> 7 & 63)"),
        }
    }
}

/// A string as a JavaScript string literal, safe inside an HTML `<script>` element.
fn js_string(units: &[u16]) -> String {
    let mut out = String::from("\"");
    for &u in units {
        match u {
            0x20..=0x7e if u != u16::from(b'"') && u != u16::from(b'\\') && u != u16::from(b'<') && u != u16::from(b'>') => out.push(u as u8 as char),
            _ => out.push_str(&format!("\\u{u:04x}")),
        }
    }
    out.push('"');
    out
}

/// Give a script (the template with its slots filled) a new look: its
/// strings in an encoded table, every `$name` another name, hexadecimal
/// numbers written as other sums, the functions between the shuffle marks in
/// another order with decoys among them, comments and indentation gone.
pub(super) fn render(text: &str, rng: &mut Rng) -> String {
    // the functions between the marks, in another order, with decoys
    let mut text = text.to_string();
    if let (Some(a), Some(b)) = (text.find("/*<<*/"), text.find("/*>>*/")) {
        let inner = text[a + 6..b].to_string();
        let mut parts: Vec<String> = inner.split("/*--*/").map(str::to_string).collect();
        for i in 0..rng.range(2, 5) as usize {
            parts.push(decoy_function(rng, i));
        }
        for i in (1..parts.len()).rev() {
            let j = (rng.next() % (i as u64 + 1)) as usize;
            parts.swap(i, j);
        }
        text.replace_range(a..b + 6, &parts.join("\n"));
    }

    // strings out, into the table (a placeholder of control characters in their place)
    let mut strings: Vec<String> = Vec::new();
    let mut out = String::with_capacity(text.len());
    let mut rest = text.as_str();
    while let Some(at) = rest.find("@\"") {
        out.push_str(&rest[..at]);
        let body = &rest[at + 2..];
        let mut end = 0;
        let bytes = body.as_bytes();
        while end < bytes.len() && bytes[end] != b'"' {
            end += if bytes[end] == b'\\' { 2 } else { 1 };
        }
        let value = unescape(&body[..end]);
        let idx = strings.iter().position(|s| *s == value).unwrap_or_else(|| {
            strings.push(value);
            strings.len() - 1
        });
        out.push_str(&format!("\u{1}{idx}\u{1}"));
        rest = &body[(end + 1).min(body.len())..];
    }
    out.push_str(rest);

    // comments and indentation
    let mut lines: Vec<String> = Vec::new();
    for line in out.lines() {
        let line = match line.find("//") {
            Some(at) => &line[..at],
            None => line,
        };
        let line = line.trim();
        if !line.is_empty() {
            lines.push(line.to_string());
        }
    }
    let code = lines.join("\n");

    // names
    let mut taken: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut renamed = String::with_capacity(code.len());
    let chars: Vec<char> = code.chars().collect();
    let mut i = 0;
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    while i < chars.len() {
        if chars[i] == '$' && i + 1 < chars.len() && (chars[i + 1].is_ascii_alphabetic() || chars[i + 1] == '_') && (i == 0 || !is_name(chars[i - 1])) {
            let mut j = i + 1;
            while j < chars.len() && is_name(chars[j]) {
                j += 1;
            }
            let old: String = chars[i..j].iter().collect();
            let new = names.entry(old).or_insert_with(|| {
                let n = ident(rng, &taken);
                taken.insert(n.clone());
                n
            });
            renamed.push_str(new);
            i = j;
        } else {
            renamed.push(chars[i]);
            i += 1;
        }
    }

    // hexadecimal numbers as other sums
    let mut masked = String::with_capacity(renamed.len());
    let mut rest = renamed.as_str();
    while let Some(at) = rest.find("0x") {
        let before_ok = at == 0 || !rest.as_bytes()[at - 1].is_ascii_alphanumeric() && rest.as_bytes()[at - 1] != b'_' && rest.as_bytes()[at - 1] != b'$';
        let digits = rest[at + 2..].bytes().take_while(u8::is_ascii_hexdigit).count();
        masked.push_str(&rest[..at]);
        let lit = &rest[at..at + 2 + digits];
        match (before_ok, u32::from_str_radix(&lit[2..], 16)) {
            (true, Ok(v)) if digits > 0 => {
                let a = rng.next() as u32;
                masked.push_str(&match rng.next() % 3 {
                    0 => format!("(({a} ^ {}) >>> 0)", a ^ v),
                    1 => format!("(({} + {}) >>> 0)", a >> 1, v.wrapping_sub(a >> 1)),
                    _ => v.to_string(),
                });
            }
            _ => masked.push_str(lit),
        }
        rest = &rest[at + 2 + digits..];
    }
    masked.push_str(rest);

    // the table, in another order, and its decoder
    let mut order: Vec<usize> = (0..strings.len()).collect();
    for i in (1..order.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        order.swap(i, j);
    }
    let mut slot_of = vec![0usize; strings.len()];
    for (slot, &idx) in order.iter().enumerate() {
        slot_of[idx] = slot;
    }
    let decoder = if rng.next() % 2 == 0 { Decoder::Lcg { mul: [1_103_515_245, 22_695_477, 1_664_525, 134_775_813][(rng.next() % 4) as usize], add: rng.range(1, 99_999) | 1 } } else { Decoder::XorShift };
    let (seed, mul) = (rng.next() as u32, (rng.next() as u32) | 1);
    let encoded: Vec<String> = order
        .iter()
        .enumerate()
        .map(|(slot, &idx)| {
            let mut k = (seed ^ (slot as u32 + 1).wrapping_mul(mul)) | 1;
            let units: Vec<u16> = strings[idx]
                .encode_utf16()
                .map(|u| {
                    k = decoder.next(k);
                    u ^ decoder.bits(k)
                })
                .collect();
            js_string(&units)
        })
        .collect();
    let (t, c, s, k, j, o, sf) = {
        let mut take = |taken: &mut std::collections::HashSet<String>| {
            let n = ident(rng, taken);
            taken.insert(n.clone());
            n
        };
        (take(&mut taken), take(&mut taken), take(&mut taken), take(&mut taken), take(&mut taken), take(&mut taken), take(&mut taken))
    };
    let table = format!(
        "var {t} = [{}], {c} = {{}};\nfunction {s}({j}) {{ if ({c}[{j}] !== undefined) return {c}[{j}]; var {sf} = {t}[{j}], {o} = \"\", {k} = ({seed} ^ Math.imul({j} + 1, {mul}) | 1) >>> 0, {i}; for ({i} = 0; {i} < {sf}.length; {i}++) {{ {step}{o} += String.fromCharCode({sf}.charCodeAt({i}) ^ {bits}); }} return {c}[{j}] = {o}; }}",
        encoded.join(","),
        i = format!("{j}{j}"),
        step = decoder.js(&k),
        bits = decoder.bits_js(&k),
    );
    let mut done = String::with_capacity(masked.len() + table.len());
    let mut parts = masked.split('\u{1}');
    if let Some(first) = parts.next() {
        done.push_str(first);
    }
    while let (Some(idx), Some(after)) = (parts.next(), parts.next()) {
        let idx: usize = idx.parse().unwrap_or(0);
        done.push_str(&format!("{s}({})", slot_of[idx]));
        done.push_str(after);
    }
    done.replace("#{table}", &table)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::challenge::Level;
    use serde_json::json;

    #[test]
    fn a_plan_is_made_again_from_the_same_seed_and_differs_from_another() {
        let a = Plan::new(b"seed one", Level::Medium, Stage::First);
        assert_eq!(a, Plan::new(b"seed one", Level::Medium, Stage::First));
        let b = Plan::new(b"seed two", Level::Medium, Stage::First);
        assert_ne!(a.tag, b.tag);
        assert_ne!(a.right_key(), b.right_key());
        assert_eq!(a.puzzles.len(), Level::Medium.probe_steps());
        assert_eq!(Plan::new(b"x", Level::Medium, Stage::Second).puzzles.len(), 4);
        assert!(!Plan::new(b"x", Level::UnderAttack, Stage::Second).second);
        // every field has a name of its own
        let mut names: Vec<&String> = a.names.iter().map(|(_, n)| n).collect();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), FIELDS.len());
    }

    #[test]
    fn layout_puzzles_keep_their_answer_within_three_pixels() {
        for seed in 0u64..300 {
            let mut rng = Rng(seed);
            let op = layout(&mut rng);
            let v = op.value();
            assert_eq!(v % 8, 4, "{op:?}");
            for d in [-3i64, -1, 0, 2, 3] {
                assert_eq!(((v as i64 + d) >> 3) as u32, v >> 3);
            }
        }
    }

    #[test]
    fn a_report_goes_back_only_under_the_right_answers() {
        for seed in 0u32..40 {
            let plan = Plan::new(&seed.to_le_bytes(), Level::High, Stage::First);
            let report = json!({ "n": 7, "m": "auto", "s": { "ua": "UA", "wk": { "ua": "UA" } }, "ev": { "moves": 3 } });
            let body = plan.seal_report(&report, None);
            let back = plan.open(&body).unwrap();
            assert_eq!(back["s"]["wk"]["ua"], "UA");
            assert_eq!(back["ev"]["moves"], 3);
            assert_eq!(back["mg"], plan.magic);
            // one puzzle answered one off: nothing can be read
            let mut wrong: Vec<u32> = plan.puzzles.iter().map(|p| p.want).collect();
            let at = seed as usize % wrong.len();
            wrong[at] ^= 1;
            assert_eq!(plan.open(&plan.seal_report(&report, Some(&wrong))), Err("bad_answer"));
            // another ticket's plan cannot read it either
            let other = Plan::new(&(seed + 1000).to_le_bytes(), Level::High, Stage::First);
            assert!(other.open(&body).is_err());
        }
    }

    #[test]
    fn every_fetch_reads_differently() {
        let plan = Plan::new(b"seed", Level::Medium, Stage::First);
        let job = Job { sealed: "abc.def", bits: 18, click: false, path: "/cdn-cgi/challenge-platform/v/x/abc.def", wait_ms: 8000 };
        let a = script(&plan, &job);
        let b = script(&plan, &job);
        assert_ne!(a, b);
        for s in [&a, &b] {
            assert!(!s.contains('$') || !s.contains("$work"), "no template names left");
            // no slot left as written (`#{name}`, `#k{name}`); the encoded
            // table may hold a '#' before a '{' by chance, so only a whole
            // slot name counts
            let slot_left = |open: &str| {
                s.match_indices(open).any(|(at, _)| {
                    let rest = &s[at + open.len()..];
                    rest.find('}').is_some_and(|end| end > 0 && rest[..end].bytes().all(|b| b.is_ascii_lowercase() || b == b'_'))
                })
            };
            assert!(!slot_left("#{") && !slot_left("#k{"));
            assert!(!s.contains("abc.def"), "the ticket is in the table, encoded");
            assert!(!s.contains("challenge-platform"));
            assert!(!s.contains("getBoundingClientRect"));
            assert!(!s.contains("</"));
        }
        // the lines of one are not the lines of the other
        let la: std::collections::HashSet<&str> = a.lines().filter(|l| l.len() > 12).collect();
        let shared = b.lines().filter(|l| l.len() > 12 && la.contains(l)).count();
        assert!(shared <= 2, "{shared} lines shared");
    }

    #[test]
    fn strings_come_back_out_of_the_table() {
        // the decoder in Rust, as the script runs it
        for seed in 0u64..20 {
            let mut rng = Rng(seed);
            let out = render("(function () {\n#{table}\nvar $a = @\"héllo \\\"😀\\\\ <\";\n})();", &mut rng);
            assert!(out.contains("String.fromCharCode"));
            assert!(!out.contains("héllo"));
        }
    }
}

/// The generated scripts, run in a made-up page (scripts/ui/poly-harness.mjs,
/// when node is there): every kind of puzzle, the cipher and the transport,
/// end to end. Real browsers run them in CI (scripts/ui/challenge-check.mjs).
#[cfg(test)]
mod harness {
    use super::*;
    use super::super::challenge::{work_done, Level};

    fn plan_of(i: u32) -> Plan {
        let level = [Level::Low, Level::Medium, Level::High, Level::UnderAttack][i as usize % 4];
        Plan::new(&i.to_le_bytes(), level, if i % 2 == 0 { Stage::First } else { Stage::Second })
    }

    fn dump(dir: &std::path::Path, count: u32) {
        std::fs::create_dir_all(dir).unwrap();
        for i in 0..count {
            let plan = plan_of(i);
            let sealed = format!("ticket{i}.abcdef");
            let path = plan.path("/cdn-cgi/challenge-platform/v", &sealed);
            let job = Job { sealed: &sealed, bits: 8, click: i % 5 == 4, path: &path, wait_ms: 8000 };
            std::fs::write(dir.join(format!("{i:03}.js")), script(&plan, &job)).unwrap();
            let meta = serde_json::json!({ "seed": i, "reg": plan.reg });
            std::fs::write(dir.join(format!("{i:03}.json")), meta.to_string()).unwrap();
        }
    }

    #[test]
    fn generated_scripts_run_and_the_edge_reads_their_answer() {
        let dir = std::env::temp_dir().join(format!("fucf-poly-{}", uuid::Uuid::new_v4().simple()));
        dump(&dir, 24);
        let harness = concat!(env!("CARGO_MANIFEST_DIR"), "/scripts/ui/poly-harness.mjs");
        let Ok(out) = std::process::Command::new("node").arg(harness).arg(&dir).output() else {
            eprintln!("no node: the generated scripts are not run here");
            return;
        };
        let _ = std::fs::remove_dir_all(&dir);
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let lines: Vec<Value> = text.lines().map(|l| serde_json::from_str(l).unwrap()).collect();
        assert_eq!(lines.len(), 24);
        for line in lines {
            let i = line["seed"].as_u64().unwrap() as u32;
            assert!(line["error"].is_null(), "{i}: {}", line["error"]);
            let plan = plan_of(i);
            let sealed = format!("ticket{i}.abcdef");
            let sent = &line["sent"][0];
            assert_eq!(sent["url"], plan.path("/cdn-cgi/challenge-platform/v", &sealed));
            let report = plan.open(&sent["body"]).unwrap_or_else(|e| panic!("{i}: {e}"));
            assert!(work_done(&sealed, report["n"].as_u64().unwrap(), 8));
            assert_eq!(report["m"], if i % 5 == 4 { "click" } else { "auto" });
            assert_eq!(report["s"]["ua"], "harness", "{report}");
            assert_eq!(report["s"]["langs"], 1);
            assert!(report["ev"]["age"].is_u64());
            if i % 5 == 4 {
                assert_eq!(report["c"]["trusted"], true);
                assert_eq!(report["c"]["pt"], "mouse");
            }
        }
    }

    /// `FCF_POLY_PUZZLES=dir cargo test dump_puzzles -- --ignored`: each puzzle of a plan on its own.
    #[test]
    #[ignore]
    fn dump_puzzles() {
        let Ok(dir) = std::env::var("FCF_POLY_PUZZLES") else { return };
        std::fs::create_dir_all(&dir).unwrap();
        let seed: u32 = std::env::var("FCF_POLY_SEED").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
        let plan = plan_of(seed);
        let mut rng = Rng(1);
        let helpers = TEMPLATE.split("/*--*/").filter(|p| p.contains("function $mk(") || p.contains("function $wd(") || p.contains("function $rm(") || p.contains("function $fnv(")).collect::<Vec<_>>().join("\n");
        for (i, p) in plan.puzzles.iter().enumerate() {
            let text = format!("(function () {{\n#{{table}}\nvar $W = this, $M = $W[@\"Math\"], $D = $W[@\"document\"];\n{helpers}\nvar $d = $D, $r = $D[@\"body\"], $o = [], $x, $y, $z, $i, $s, $p, $c;\n{}\n$W[@\"__out\"]([$o[0], {}]);\n}})();", p.js, p.want);
            std::fs::write(format!("{dir}/{i:03}.js"), render(&text, &mut rng)).unwrap();
            std::fs::write(format!("{dir}/{i:03}.json"), serde_json::json!({ "seed": i, "reg": "", "js": p.js }).to_string()).unwrap();
        }
    }

    /// `FCF_POLY_DUMP=dir cargo test dump_scripts -- --ignored`: scripts to look at.
    #[test]
    #[ignore]
    fn dump_scripts() {
        if let Ok(dir) = std::env::var("FCF_POLY_DUMP") {
            dump(std::path::Path::new(&dir), 6);
        }
    }
}
