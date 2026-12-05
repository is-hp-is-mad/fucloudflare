//! The browser probe: a small task, different for every ticket, that only a
//! real browser engine answers without effort.
//!
//! What a challenge page reports about its browser (webdriver flags, plugin
//! counts, a click) is the browser's own word: a script that never runs the
//! page can send the report of a clean browser. The probe is what such a
//! script cannot simply write down. The ticket asks for a handful of steps,
//! picked and sized from a value only the fleet can compute (a MAC of the
//! ticket's nonce), and the page answers with one number folded from their
//! results:
//!
//! - layout: boxes with padding and borders, a block filling its parent, a
//!   flex row, a grid with a `1fr` column, a `calc()` width, an absolutely
//!   placed box between `left` and `right`. Measured with
//!   `getBoundingClientRect`, so an engine has to lay the page out (a DOM
//!   emulation without layout answers 0);
//! - the DOM and selectors: children of generated tags and attributes, counted
//!   with `querySelectorAll` (`:nth-child`, `:not`, `+`);
//! - `encodeURIComponent` of a mixed string.
//!
//! Every value is an integer that any browser gets exactly (whole CSS pixels,
//! no text and no colours measured: a high-contrast mode changes those), and
//! the page runs the steps in a blank frame of its own, so the site's style
//! sheets and zoom cannot change them. A width may still be a pixel off after
//! rounding at an odd zoom level, so layout is allowed [`SLACK`]; the DOM steps
//! must be exact. The edge knows the answers without asking anyone: it makes
//! the same steps again from the same MAC when the answer comes. Nothing is
//! stored.
//!
//! The code is open, so a solver written for fucf can compute the same steps;
//! what the probe stops is the cheap kind of bot (an HTTP client, a script with
//! a DOM library but no layout engine), which then has to run a real browser
//! for every ticket.

use serde_json::{json, Value};

/// SplitMix64: small, fast and the same on every node.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `lo..=hi`.
    fn range(&mut self, lo: u32, hi: u32) -> u32 {
        lo + (self.next() % u64::from(hi - lo + 1)) as u32
    }
}

const TAGS: [&str; 4] = ["span", "em", "b", "i"];
/// What the strings of [`Op::Text`] are made of: letters, digits, what
/// `encodeURIComponent` escapes, and characters of two and four UTF-8 bytes.
const TEXT: [char; 16] = ['a', 'Q', 'z', '7', '0', ' ', '&', '/', '?', '-', '~', '中', '文', 'é', '😀', '='];
/// How far a measured width may be from the expected one (rounding at odd zoom levels).
pub const SLACK: i64 = 2;

/// One step of a probe.
#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    /// A block `w` wide with `p` of horizontal padding and a border of `b` on
    /// each side; `border_box`: the width includes them.
    Box { w: u32, p: u32, b: u32, border_box: bool },
    /// A block without a width inside one `w` wide, with margins `ml` and `mr`
    /// (the parent's left padding `pl` does not narrow it: content-box).
    Fill { w: u32, ml: u32, mr: u32, pl: u32 },
    /// A flex row of `k` children growing from 0, `unit` wide each, `m` apart.
    Flex { k: u32, unit: u32, m: u32 },
    /// A grid `w` wide with columns `a`px, `1fr`, `b`px: the middle one.
    Grid { w: u32, a: u32, b: u32 },
    /// `calc(pct% + px px)` in a parent `100 * k` wide.
    Calc { k: u32, pct: u32, px: u32 },
    /// `n` children of a div: tag `TAGS[(i*a + b) % 4]`, `data-k` `(i*b + a) % m`;
    /// how many match `sel`.
    Select { n: u32, a: u32, b: u32, m: u32, sel: String },
    /// An absolutely placed box with `left: l` and `right: r` in a parent `w` wide.
    Abs { w: u32, l: u32, r: u32 },
    /// `encodeURIComponent(s)`.
    Text { s: String },
}

/// FNV-1a over UTF-16 code units (what `charCodeAt` gives).
fn fnv(text: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for unit in text.encode_utf16() {
        h ^= u32::from(unit);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// `encodeURIComponent`.
fn encode_uri_component(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if c.is_ascii_alphanumeric() || "-_.!~*'()".contains(c) {
            out.push(c);
        } else {
            let mut buf = [0u8; 4];
            for b in c.encode_utf8(&mut buf).bytes() {
                out.push_str(&format!("%{b:02X}"));
            }
        }
    }
    out
}

fn tag_of(i: u32, a: u32, b: u32) -> &'static str {
    TAGS[((i * a + b) % 4) as usize]
}

fn key_of(i: u32, a: u32, b: u32, m: u32) -> u32 {
    (i * b + a) % m
}

impl Op {
    /// The step as the page gets it: `[kind, …numbers]` (and a string for a
    /// selector or a text).
    pub fn json(&self) -> Value {
        match self {
            Op::Box { w, p, b, border_box } => json!([1, w, p, b, *border_box as u8]),
            Op::Fill { w, ml, mr, pl } => json!([2, w, ml, mr, pl]),
            Op::Flex { k, unit, m } => json!([3, k, unit, m]),
            Op::Grid { w, a, b } => json!([4, w, a, b]),
            Op::Calc { k, pct, px } => json!([5, k, pct, px]),
            Op::Select { n, a, b, m, sel } => json!([6, n, a, b, m, sel]),
            Op::Abs { w, l, r } => json!([7, w, l, r]),
            Op::Text { s } => json!([8, s]),
        }
    }

    /// What a browser gets for the step.
    pub fn value(&self) -> u32 {
        match self {
            Op::Box { w, p, b, border_box } => {
                if *border_box {
                    *w
                } else {
                    w + 2 * p + 2 * b
                }
            }
            Op::Fill { w, ml, mr, .. } => w - ml - mr,
            Op::Flex { k, unit, .. } => k * unit,
            Op::Grid { w, a, b } => w - a - b,
            Op::Calc { k, pct, px } => pct * k + px,
            Op::Select { n, a, b, m, sel } => select_count(*n, *a, *b, *m, sel),
            Op::Abs { w, l, r } => w - l - r,
            Op::Text { s } => fnv(&encode_uri_component(s)),
        }
    }
}

/// How many children match a selector of the forms [`ops`] makes.
fn select_count(n: u32, a: u32, b: u32, m: u32, sel: &str) -> u32 {
    let tag = |i: u32| tag_of(i, a, b);
    let key = |i: u32| key_of(i, a, b, m);
    let attr = |s: &str| s.strip_prefix("[data-k=\"")?.strip_suffix("\"]")?.parse::<u32>().ok();
    let mut count = 0;
    for i in 0..n {
        let pos = i + 1;
        let hit = if let Some((t, rest)) = sel.split_once(":nth-child(") {
            let rest = rest.trim_end_matches(')');
            let (step, first) = rest.split_once("n+").map(|(x, y)| (x.parse::<u32>().unwrap_or(1), y.parse::<u32>().unwrap_or(0))).unwrap_or((1, 0));
            tag(i) == t && pos >= first && (pos - first) % step == 0
        } else if let Some(rest) = sel.strip_prefix(":not(") {
            let (t, a) = rest.split_once(')').unwrap_or((rest, ""));
            tag(i) != t && attr(a) == Some(key(i))
        } else if let Some((first, second)) = sel.split_once(" + ") {
            i > 0 && tag(i - 1) == first && tag(i) == second
        } else if let Some(v) = attr(sel) {
            key(i) == v
        } else {
            tag(i) == sel
        };
        count += hit as u32;
    }
    count
}

fn one(rng: &mut Rng, kind: u32) -> Op {
    match kind {
        1 => {
            let (p, b) = (rng.range(0, 24), rng.range(0, 6));
            let border_box = rng.next() % 3 == 0;
            Op::Box { w: rng.range(2 * p + 2 * b + 8, 2 * p + 2 * b + 220), p, b, border_box }
        }
        2 => {
            let (ml, mr) = (rng.range(0, 40), rng.range(0, 40));
            Op::Fill { w: rng.range(ml + mr + 10, ml + mr + 300), ml, mr, pl: rng.range(0, 30) }
        }
        3 => Op::Flex { k: rng.range(2, 6), unit: rng.range(10, 60), m: rng.range(0, 12) },
        4 => {
            let (a, b) = (rng.range(5, 80), rng.range(5, 80));
            Op::Grid { w: rng.range(a + b + 10, a + b + 260), a, b }
        }
        5 => Op::Calc { k: rng.range(1, 4), pct: rng.range(5, 95), px: rng.range(0, 40) },
        6 => {
            let (n, a, b, m) = (rng.range(6, 14), rng.range(1, 7), rng.range(1, 7), rng.range(2, 5));
            let t = TAGS[(rng.next() % 4) as usize];
            let t2 = TAGS[(rng.next() % 4) as usize];
            let v = rng.range(0, m - 1);
            let sel = match rng.next() % 5 {
                0 => t.to_string(),
                1 => format!("[data-k=\"{v}\"]"),
                2 => {
                    let step = rng.range(2, 4);
                    format!("{t}:nth-child({step}n+{})", rng.range(1, step))
                }
                3 => format!(":not({t})[data-k=\"{v}\"]"),
                _ => format!("{t} + {t2}"),
            };
            Op::Select { n, a, b, m, sel }
        }
        7 => {
            let (l, r) = (rng.range(0, 60), rng.range(0, 60));
            Op::Abs { w: rng.range(l + r + 10, l + r + 300), l, r }
        }
        _ => Op::Text { s: (0..rng.range(4, 14)).map(|_| TEXT[(rng.next() % TEXT.len() as u64) as usize]).collect() },
    }
}

/// The steps of the probe made from `seed`: `count` of them (at least 5),
/// four of them layout, one a selector, in a random order.
pub fn ops(seed: &[u8], count: usize) -> Vec<Op> {
    let mut s = [0u8; 8];
    for (i, b) in seed.iter().enumerate() {
        s[i % 8] ^= *b;
    }
    let mut rng = Rng(u64::from_le_bytes(s));
    let count = count.max(5);
    let layout = |rng: &mut Rng| [1, 2, 3, 4, 5, 7][(rng.next() % 6) as usize];
    let mut kinds: Vec<u32> = vec![layout(&mut rng), layout(&mut rng), layout(&mut rng), layout(&mut rng), 6];
    while kinds.len() < count {
        kinds.push(rng.range(1, 8));
    }
    // Fisher-Yates
    for i in (1..kinds.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        kinds.swap(i, j);
    }
    kinds.into_iter().map(|k| one(&mut rng, k)).collect()
}

impl Op {
    fn is_layout(&self) -> bool {
        !matches!(self, Op::Select { .. } | Op::Text { .. })
    }
}

/// Whether `answer` (what the page measured, one number per step) is what a
/// browser gets for `ops`. Err: the index of the first step that is not, or
/// `None` when the answer is not a list of numbers of the right length.
pub fn check(ops: &[Op], answer: &Value) -> Result<(), Option<usize>> {
    let Some(list) = answer.as_array().filter(|l| l.len() == ops.len()) else { return Err(None) };
    for (i, (op, got)) in ops.iter().zip(list).enumerate() {
        let Some(got) = got.as_i64() else { return Err(None) };
        let want = i64::from(op.value());
        let ok = if op.is_layout() { (got - want).abs() <= SLACK } else { got == want };
        if !ok {
            return Err(Some(i));
        }
    }
    Ok(())
}

/// The steps as the page gets them.
pub fn json(ops: &[Op]) -> Value {
    Value::Array(ops.iter().map(Op::json).collect())
}

/// A step from what the page gets (the inverse of [`Op::json`]).
#[cfg(test)]
pub fn from_json(v: &Value) -> Option<Op> {
    let n = |i: usize| v.get(i).and_then(Value::as_u64).and_then(|x| u32::try_from(x).ok());
    let text = |i: usize| v.get(i).and_then(Value::as_str).map(str::to_string);
    Some(match n(0)? {
        1 => Op::Box { w: n(1)?, p: n(2)?, b: n(3)?, border_box: n(4)? == 1 },
        2 => Op::Fill { w: n(1)?, ml: n(2)?, mr: n(3)?, pl: n(4)? },
        3 => Op::Flex { k: n(1)?, unit: n(2)?, m: n(3)? },
        4 => Op::Grid { w: n(1)?, a: n(2)?, b: n(3)? },
        5 => Op::Calc { k: n(1)?, pct: n(2)?, px: n(3)? },
        6 => Op::Select { n: n(1)?, a: n(2)?, b: n(3)?, m: n(4)?, sel: text(5)? },
        7 => Op::Abs { w: n(1)?, l: n(2)?, r: n(3)? },
        8 => Op::Text { s: text(1)? },
        _ => return None,
    })
}

/// What a browser answers to the steps a page got (for tests that play the browser).
#[cfg(test)]
pub fn answer(steps: &Value) -> Value {
    json!(steps.as_array().map(|a| a.iter().map(|s| from_json(s).map_or(0, |o| o.value())).collect::<Vec<_>>()).unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_seed_makes_the_same_probe_and_another_seed_another() {
        let a = ops(b"seed one", 8);
        assert_eq!(a, ops(b"seed one", 8));
        assert_ne!(a, ops(b"seed two", 8));
        assert_eq!(a.len(), 8);
        assert_eq!(ops(b"x", 1).len(), 5, "never fewer than five");
        // at least four layout steps and a selector, whatever the seed; the page gets them back as they are
        for seed in 0u32..200 {
            let o = ops(&seed.to_le_bytes(), 6);
            assert!(o.iter().filter(|o| o.is_layout()).count() >= 4);
            assert!(o.iter().any(|o| matches!(o, Op::Select { .. })));
            let right: Vec<u32> = o.iter().map(Op::value).collect();
            assert_eq!(check(&o, &json!(right)), Ok(()));
            assert_eq!(o.iter().map(|x| from_json(&x.json()).unwrap()).collect::<Vec<_>>(), o);
            assert_eq!(answer(&json(&o)), json!(right));
        }
    }

    #[test]
    fn values_are_what_a_browser_measures() {
        assert_eq!(Op::Box { w: 100, p: 10, b: 2, border_box: false }.value(), 124);
        assert_eq!(Op::Box { w: 100, p: 10, b: 2, border_box: true }.value(), 100);
        assert_eq!(Op::Fill { w: 200, ml: 15, mr: 5, pl: 30 }.value(), 180);
        assert_eq!(Op::Flex { k: 3, unit: 40, m: 6 }.value(), 120);
        assert_eq!(Op::Grid { w: 300, a: 50, b: 70 }.value(), 180);
        assert_eq!(Op::Calc { k: 3, pct: 50, px: 7 }.value(), 157);
        assert_eq!(encode_uri_component("a b&中😀~"), "a%20b%26%E4%B8%AD%F0%9F%98%80~");
        assert_eq!(Op::Abs { w: 200, l: 30, r: 20 }.value(), 150);
        assert_eq!(fnv("ab"), 0x4d2505ca);
        // children: tags span em b i span em … (a=1, b=0), keys 0 1 0 1 … (b=… see key_of)
        let sel = |s: &str| select_count(8, 1, 0, 2, s);
        assert_eq!(sel("span"), 2);
        assert_eq!(sel("em + b"), 2);
        assert_eq!(sel("i:nth-child(4n+4)"), 2);
        assert_eq!(sel("span:nth-child(2n+1)"), 2);
        assert_eq!(sel("[data-k=\"1\"]"), 8, "key_of(i, 1, 0, 2) is always 1");
        assert_eq!(sel(":not(span)[data-k=\"1\"]"), 6);
    }

    #[test]
    fn answers_are_checked_step_by_step() {
        let o = vec![Op::Box { w: 100, p: 10, b: 2, border_box: false }, Op::Select { n: 8, a: 1, b: 0, m: 2, sel: "span".into() }];
        assert_eq!(check(&o, &json!([124, 2])), Ok(()));
        assert_eq!(check(&o, &json!([125, 2])), Ok(()), "a pixel off at an odd zoom level");
        assert_eq!(check(&o, &json!([0, 2])), Err(Some(0)), "no layout engine");
        assert_eq!(check(&o, &json!([124, 3])), Err(Some(1)), "the DOM steps are exact");
        assert_eq!(check(&o, &json!([124])), Err(None));
        assert_eq!(check(&o, &json!(null)), Err(None));
        assert_eq!(check(&o, &json!([124, "2"])), Err(None));
    }
}
