//! The browser probe's steps: small tasks that only a real browser engine
//! answers without effort, from which super::poly makes the puzzles of a
//! ticket's script.
//!
//! - layout: boxes with padding and borders, a block filling its parent, a
//!   flex row, a grid with a `1fr` column, a `calc()` width, an absolutely
//!   placed box between `left` and `right` (a DOM emulation without layout
//!   answers 0);
//! - the DOM and selectors: children of generated tags and attributes, counted
//!   with `querySelectorAll` (`:nth-child`, `:not`, `+`);
//! - `encodeURIComponent` of a mixed string.
//!
//! Every value is an integer that any browser gets exactly (whole CSS pixels,
//! no text and no colours measured).


/// Numbers to make things from, the same on every node for the same start.
///
/// [`Rng::new`] is SplitMix64: small and fast, for what nobody may learn
/// anything from (whoever sees a few of its numbers can go on by themselves).
/// [`Rng::strong`] hashes a key and a counter: what one check shows of it
/// tells nothing of the rest, and it is what the human check is made from.
pub(super) enum Rng {
    Fast(u64),
    Strong { key: [u8; 32], at: u64, left: [u64; 4] },
}

impl Rng {
    pub(super) fn new(start: u64) -> Rng {
        Rng::Fast(start)
    }

    /// The numbers of `secret` for one purpose, `what`: those of another say nothing about them.
    pub(super) fn strong(secret: &[u8], what: &str) -> Rng {
        let mut h = ring::digest::Context::new(&ring::digest::SHA256);
        h.update(&(what.len() as u32).to_le_bytes());
        h.update(what.as_bytes());
        h.update(secret);
        let mut key = [0u8; 32];
        key.copy_from_slice(h.finish().as_ref());
        Rng::Strong { key, at: 0, left: [0; 4] }
    }

    /// Numbers nobody has seen, for what is different on every fetch.
    pub(super) fn fresh(what: &str) -> Rng {
        let mut secret = [0u8; 32];
        if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut secret).is_err() {
            secret[..16].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
            secret[16..].copy_from_slice(uuid::Uuid::new_v4().as_bytes());
        }
        Rng::strong(&secret, what)
    }

    pub(super) fn next(&mut self) -> u64 {
        let state = match self {
            Rng::Fast(state) => state,
            Rng::Strong { key, at, left } => {
                let i = (*at % 4) as usize;
                if i == 0 {
                    let mut block = [0u8; 40];
                    block[..32].copy_from_slice(key);
                    block[32..].copy_from_slice(&at.to_le_bytes());
                    let d = ring::digest::digest(&ring::digest::SHA256, &block);
                    for (n, b) in left.iter_mut().zip(d.as_ref().chunks_exact(8)) {
                        *n = u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
                    }
                }
                *at += 1;
                return left[i];
            }
        };
        *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `lo..=hi`.
    pub(super) fn range(&mut self, lo: u32, hi: u32) -> u32 {
        lo + (self.next() % u64::from(hi - lo + 1)) as u32
    }
}

pub(super) const TAGS: [&str; 4] = ["span", "em", "b", "i"];
/// What the strings of [`Op::Text`] are made of: letters, digits, what
/// `encodeURIComponent` escapes, and characters of two and four UTF-8 bytes.
const TEXT: [char; 16] = ['a', 'Q', 'z', '7', '0', ' ', '&', '/', '?', '-', '~', '中', '文', 'é', '😀', '='];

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
pub(super) fn fnv(text: &str) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for unit in text.encode_utf16() {
        h ^= u32::from(unit);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

/// `encodeURIComponent`.
pub(super) fn encode_uri_component(s: &str) -> String {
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

pub(super) fn one(rng: &mut Rng, kind: u32) -> Op {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strong_numbers_are_made_again_and_differ_by_purpose() {
        let ten = |mut r: Rng| (0..10).map(|_| r.next()).collect::<Vec<_>>();
        assert_eq!(ten(Rng::strong(b"s", "a")), ten(Rng::strong(b"s", "a")));
        assert_ne!(ten(Rng::strong(b"s", "a")), ten(Rng::strong(b"s", "b")));
        assert_ne!(ten(Rng::strong(b"s", "a")), ten(Rng::strong(b"t", "a")));
        assert_ne!(ten(Rng::fresh("a")), ten(Rng::fresh("a")));
        let all = ten(Rng::strong(b"s", "a"));
        assert!((1..10).all(|i| !all[..i].contains(&all[i])));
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
}
