//! What a browser's engine is asked: small pieces of work across layout,
//! painting order, animation, the cascade, canvas paths, SVG, scrolling,
//! parsing, events and forms, made with numbers of their own for every
//! ticket. The edge knows what a browser comes to and judges it (see
//! [`judge`]): the script only does the work and reports a number, whatever
//! it is, so a page without an engine learns nothing from being wrong.
//!
//! Every answer is one that Chromium, Firefox and WebKit give alike, checked
//! by the hundred in CI (scripts/ui/engine-check.mjs). A family that needs a
//! newer browser says since when, and an older one is not asked for it.
//!
//! The code is in the JavaScript of super::js, as the inside of a function
//! of `d` (a blank frame's document, 400 by 200), `r` (its body) and `w`
//! (its window), with the template's helpers: `mk(d, parent, css)` makes a
//! plain box, `wide(e)` and `tall(e)` measure one.

use crate::edge::probe::Rng;

/// Versions as in facts.tsv: major * 100 + minor, of Chrome, Firefox and Safari.
pub type Since = [u32; 3];

#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub family: &'static str,
    pub js: String,
    pub want: i64,
    /// How far off a browser may be (what is measured in pixels is rounded).
    pub slack: i64,
    pub since: Since,
}

type Family = fn(&mut Rng) -> Question;

/// Every family there is. (An order that changes makes other questions of
/// the same ticket: nodes on two builds would not agree.)
pub(in crate::edge) const FAMILIES: [Family; 16] = [nest, hit, animation, cascade, path, svg, turn, wrap, margins, scroll, form, events, parse, structure, units, realm];

/// `n` questions, each of another family while there are any left.
pub(in crate::edge) fn ask(rng: &mut Rng, n: usize) -> Vec<Question> {
    let mut order: Vec<usize> = Vec::new();
    while order.len() < n {
        let mut turn: Vec<usize> = (0..FAMILIES.len()).collect();
        for i in (1..turn.len()).rev() {
            let j = (rng.next() % (i as u64 + 1)) as usize;
            turn.swap(i, j);
        }
        order.extend(turn);
    }
    order.truncate(n);
    order.into_iter().map(|f| FAMILIES[f](rng)).collect()
}

/// No version of this browser is judged by it.
const NEVER: u32 = 999_900;

/// How a browser's answers compare: how many are wrong, how many it did not
/// give (it said it could not), and the families of the wrong ones.
#[derive(Debug, Default, PartialEq)]
pub struct Verdict {
    pub asked: usize,
    pub wrong: usize,
    pub missing: usize,
    pub families: Vec<&'static str>,
}

/// `answers`: a number for each question, null where the browser could not.
/// `version`: the browser and its version by its User-Agent (see super::facts::browser); too old for a question: not judged.
pub fn judge(questions: &[Question], answers: &serde_json::Value, version: Option<(usize, u32)>) -> Verdict {
    let mut v = Verdict::default();
    for (i, q) in questions.iter().enumerate() {
        if version.is_some_and(|(b, n)| n < q.since[b]) {
            continue;
        }
        v.asked += 1;
        match answers.get(i).and_then(|a| a.as_f64()) {
            Some(a) if (a - q.want as f64).abs() <= q.slack as f64 => {}
            // (with their protection against fingerprinting on, Firefox and Brave say "outside" to every point of a canvas path)
            Some(_) if q.family == "path" => v.asked -= 1,
            Some(_) => {
                v.wrong += 1;
                v.families.push(q.family);
            }
            None => {
                v.missing += 1;
                v.families.push(q.family);
            }
        }
    }
    v
}

fn pick<'a, T>(rng: &mut Rng, of: &'a [T]) -> &'a T {
    &of[(rng.next() % of.len() as u64) as usize]
}

/// A multiple of `step` in `lo..=hi`.
fn by(rng: &mut Rng, lo: u32, hi: u32, step: u32) -> u32 {
    rng.range(lo.div_ceil(step), hi / step) * step
}

fn letters(rng: &mut Rng, n: u32) -> String {
    (0..n).map(|_| (b'a' + (rng.next() % 26) as u8) as char).collect()
}

fn round(v: f64) -> i64 {
    v.round() as i64
}

/// Boxes in boxes, each as wide as another way of laying out makes it.
fn nest(rng: &mut Rng) -> Question {
    let first = by(rng, 500, 1100, 2);
    let mut content = f64::from(first);
    let mut outer = content;
    // (an absolutely placed box is measured from the padding's edge)
    let mut padding = 0.0;
    let mut css = format!("width:{first}px;");
    let mut js = String::from("var p = r, i;");
    let levels = rng.range(4, 6);
    for _ in 0..levels {
        // what the box around needs, what comes before and after the box, its own style
        let (mut around, mut child) = (String::new(), String::new());
        let (mut before, mut after) = (0u32, 0u32);
        let mut side = String::new();
        let (mut inside, mut pad) = (0.0, 0.0);
        match rng.next() % 9 {
            0 => {
                let (a, b) = (rng.range(0, 24), rng.range(0, 24));
                child = if rng.next() % 2 == 0 { format!("margin:0 {b}px 0 {a}px") } else { format!("margin-inline:{a}px {b}px") };
                outer = content - f64::from(a + b);
            }
            1 => {
                let p = by(rng, 60, 95, 5);
                child = format!("{}:{p}%", pick(rng, &["width", "inline-size"]));
                outer = content * f64::from(p) / 100.0;
            }
            2 => {
                let (p, n) = (by(rng, 65, 100, 5), rng.range(1, 30));
                child = format!("width:calc({p}% - {n}px)");
                outer = content * f64::from(p) / 100.0 - f64::from(n);
            }
            3 => {
                // a row whose boxes grow by their own share
                let gap = rng.range(0, 8);
                let (share, others) = (rng.range(3, 5), rng.range(1, 2));
                before = rng.range(0, others);
                after = others - before;
                around = format!("display:flex;gap:{gap}px;");
                side = "flex:1 1 0px".into();
                child = format!("flex:{share} 1 0px");
                outer = (content - f64::from(others * gap)) * f64::from(share) / f64::from(share + others);
            }
            4 => {
                let (a, gap, f) = (rng.range(6, 40), rng.range(0, 6), rng.range(3, 5));
                around = format!("display:grid;grid-template-columns:{a}px {f}fr 1fr;column-gap:{gap}px;");
                before = 1;
                after = 1;
                outer = (content - f64::from(a + 2 * gap)) * f64::from(f) / f64::from(f + 1);
            }
            5 => {
                let (p, n) = (by(rng, 50, 90, 5), by(rng, 120, 500, 4));
                let share = content * f64::from(p) / 100.0;
                let least = by(rng, 60, 118, 2);
                let which = rng.next() % 3;
                child = match which {
                    0 => format!("width:min({p}%, {n}px)"),
                    1 => format!("width:max({p}%, {least}px)"),
                    _ => format!("width:clamp({least}px, {p}%, {n}px)"),
                };
                outer = match which {
                    0 => share.min(f64::from(n)),
                    1 => share.max(f64::from(least)),
                    _ => share.max(f64::from(least)).min(f64::from(n)),
                };
            }
            6 => {
                let (a, b) = (rng.range(0, 20), rng.range(0, 20));
                around = if css.contains("absolute") { "height:20px;".into() } else { "position:relative;height:20px;".into() };
                child = format!("position:absolute;top:0;left:{a}px;right:{b}px");
                outer = content + padding - f64::from(a + b);
            }
            7 => {
                let (p, n) = (by(rng, 70, 100, 5), rng.range(1, 12));
                child = format!("box-sizing:border-box;width:{p}%;padding:0 {n}px");
                outer = content * f64::from(p) / 100.0;
                inside = f64::from(2 * n);
                pad = inside;
            }
            _ => {
                // (not a border: those are cut to whole dots of the screen)
                let (l, r) = (rng.range(1, 9), rng.range(1, 9));
                child = format!("padding:0 {r}px 0 {l}px");
                outer = content;
                inside = f64::from(l + r);
                pad = inside;
            }
        }
        js.push_str(&format!("p = mk(d, p, \"{css}{around}\");"));
        for _ in 0..before {
            js.push_str(&format!("mk(d, p, \"{side}\");"));
        }
        if after > 0 {
            // (made at once and put in front of what follows it)
            js.push_str(&format!("for (i = 0; i < {after}; i++) mk(d, p, \"{}order:1\");", if side.is_empty() { String::new() } else { format!("{side};") }));
        }
        css = format!("{child};");
        content = outer - inside;
        padding = pad;
        if content < 60.0 {
            break;
        }
    }
    js.push_str(&format!("return wide(mk(d, p, \"{css}\"));"));
    Question { family: "nest", js, want: round(outer), slack: 1, since: [8700, 6600, 1501] }
}

/// Which of a pile of boxes lies on top at three places.
fn hit(rng: &mut Rng) -> Question {
    #[derive(Clone)]
    struct Tile {
        x: i32,
        y: i32,
        w: i32,
        h: i32,
        round: bool,
        through: bool,
        /// Has it a z-index, so that what is in it is painted with it?
        context: bool,
        /// Where it is painted: (z, order) of itself, after those of the stacking context around it.
        rank: Vec<(i32, usize)>,
    }
    let n = rng.range(5, 7) as usize;
    let mut tiles: Vec<Tile> = Vec::new();
    let mut js = String::from("var b = [], t = mk(d, r, \"position:absolute;left:0;top:0;width:400px;height:200px;overflow:hidden\"), e;");
    for i in 0..n {
        let (w, h) = (by(rng, 80, 200, 10) as i32, by(rng, 60, 130, 10) as i32);
        let z = rng.range(0, 6) as i32 - 2;
        let auto = rng.next() % 4 == 0;
        // some lie inside of the one before
        let inside = (i > 0 && rng.next() % 3 == 0).then(|| i - 1);
        let (px, py) = inside.map_or((0, 0), |p| (tiles[p].x, tiles[p].y));
        let (x, y) = (by(rng, 0, (400 - w) as u32, 10) as i32, by(rng, 0, (200 - h) as u32, 10) as i32);
        let (round, through) = (rng.next() % 4 == 0, rng.next() % 6 == 0);
        let own = (if auto { 0 } else { z }, i);
        let rank = match inside {
            Some(p) => {
                let mut r = tiles[p].rank.clone();
                // (a box without a z-index makes no stacking context: what is in it goes with the rest)
                if !tiles[p].context {
                    r.pop();
                }
                r.push(own);
                r
            }
            None => vec![own],
        };
        js.push_str(&format!(
            "e = mk(d, {}, \"position:absolute;left:{}px;top:{}px;width:{w}px;height:{h}px;{}{}pointer-events:{}\"); b.push(e);",
            inside.map_or("t".to_string(), |p| format!("b[{p}]")),
            x - px,
            y - py,
            if auto { String::new() } else { format!("z-index:{z};") },
            if round { "border-radius:50%;" } else { "" },
            if through { "none" } else { "auto" },
        ));
        tiles.push(Tile { x, y, w, h, round, through, context: !auto, rank });
    }
    let sure = |x: i32, y: i32| {
        tiles.iter().all(|t| {
            if t.round {
                let (cx, cy) = (f64::from(t.x) + f64::from(t.w) / 2.0, f64::from(t.y) + f64::from(t.h) / 2.0);
                let q = ((f64::from(x) - cx) / (f64::from(t.w) / 2.0)).powi(2) + ((f64::from(y) - cy) / (f64::from(t.h) / 2.0)).powi(2);
                !(0.8..1.25).contains(&q)
            } else {
                [x - t.x, x - t.x - t.w, y - t.y, y - t.y - t.h].iter().all(|d| d.abs() >= 3)
            }
        })
    };
    let on = |t: &Tile, x: i32, y: i32| {
        if t.round {
            let (cx, cy) = (f64::from(t.x) + f64::from(t.w) / 2.0, f64::from(t.y) + f64::from(t.h) / 2.0);
            ((f64::from(x) - cx) / (f64::from(t.w) / 2.0)).powi(2) + ((f64::from(y) - cy) / (f64::from(t.h) / 2.0)).powi(2) < 1.0
        } else {
            x > t.x && x < t.x + t.w && y > t.y && y < t.y + t.h
        }
    };
    let mut want = 0i64;
    for _ in 0..3 {
        let (mut x, mut y) = (5, 5);
        for _ in 0..60 {
            x = rng.range(4, 395) as i32;
            y = rng.range(4, 195) as i32;
            if sure(x, y) && tiles.iter().any(|t| !t.through && on(t, x, y)) {
                break;
            }
        }
        let top = tiles.iter().enumerate().filter(|(_, t)| !t.through && on(t, x, y) && t.rank[0].0 >= 0).max_by(|(_, a), (_, b)| a.rank.cmp(&b.rank)).map_or(0, |(i, _)| i as i64 + 1);
        // (what is below zero lies under the pile's own box, and is not hit)
        if top > 0 && sure(x, y) {
            want = want * 9 + top;
            js.push_str(&format!("e = (e > -1 ? e : 0) * 9 + b.indexOf(d.elementFromPoint({x}, {y})) + 1;"));
        }
    }
    js.push_str("return e > -1 ? e : 0;");
    // (Safari finds nothing at a point of a frame that is out of sight: not judged there)
    Question { family: "hit", js, want, slack: 0, since: [8000, 7800, NEVER] }
}

/// The curve of `cubic-bezier(x1, y1, x2, y2)` at `t`.
fn bezier(x1: f64, y1: f64, x2: f64, y2: f64, t: f64) -> f64 {
    let at = |a: f64, b: f64, s: f64| 3.0 * (1.0 - s) * (1.0 - s) * s * a + 3.0 * (1.0 - s) * s * s * b + s * s * s;
    let (mut lo, mut hi) = (0.0, 1.0);
    for _ in 0..50 {
        let mid = (lo + hi) / 2.0;
        if at(x1, x2, mid) < t { lo = mid } else { hi = mid }
    }
    at(y1, y2, (lo + hi) / 2.0)
}

/// How wide a box is at a moment of an animation that stands still.
fn animation(rng: &mut Rng) -> Question {
    let (from, to) = (by(rng, 20, 180, 2), by(rng, 200, 380, 2));
    let (from, to) = if rng.next() % 2 == 0 { (from, to) } else { (to, from) };
    let (length, times) = (by(rng, 400, 4000, 100), rng.range(1, 4));
    let delay = by(rng, 0, 900, 50);
    let share = f64::from(by(rng, 6, 94, 1)) / 100.0;
    let turn = rng.range(0, times - 1);
    let at = f64::from(delay) + (f64::from(turn) + share) * f64::from(length);
    let direction = *pick(rng, &["normal", "reverse", "alternate", "alternate-reverse"]);
    let back = match direction {
        "normal" => false,
        "reverse" => true,
        "alternate" => turn % 2 == 1,
        _ => turn % 2 == 0,
    };
    let p = if back { 1.0 - share } else { share };
    let (easing, eased) = match rng.next() % 5 {
        0 => ("linear".to_string(), p),
        1 => {
            // (away from where a step falls)
            let n = rng.range(2, 6);
            let near = (p * f64::from(n)).fract();
            if (0.03..0.97).contains(&near) { (format!("steps({n}, end)"), (p * f64::from(n)).floor() / f64::from(n)) } else { ("linear".to_string(), p) }
        }
        2 => ("ease-in".to_string(), bezier(0.42, 0.0, 1.0, 1.0, p)),
        3 => ("ease-in-out".to_string(), bezier(0.42, 0.0, 0.58, 1.0, p)),
        _ => {
            let (a, b) = (f64::from(rng.range(1, 9)) / 10.0, f64::from(rng.range(1, 9)) / 10.0);
            (format!("cubic-bezier({a}, 0.1, {b}, 0.9)"), bezier(a, 0.1, b, 0.9, p))
        }
    };
    let want = f64::from(from) + (f64::from(to) - f64::from(from)) * eased;
    let property = *pick(rng, &["width", "minWidth"]);
    let js = format!(
        "var e = mk(d, r, \"width:10px\"), a = e.animate([{{ {property}: \"{from}px\", easing: \"{easing}\" }}, {{ {property}: \"{to}px\" }}], {{ duration: {length}, iterations: {times}, delay: {delay}, direction: \"{direction}\", fill: \"both\" }}), v; a.pause(); a.currentTime = {at}; v = wide(e); a.cancel(); return v;"
    );
    Question { family: "animation", js, want: round(want), slack: 1, since: [8400, 7500, 1400] }
}

/// Which of many rules decides how wide a box is.
fn cascade(rng: &mut Rng) -> Question {
    let (a, b, p, q, id, other) = (letters(rng, 4), letters(rng, 5), letters(rng, 6), letters(rng, 7), letters(rng, 5), letters(rng, 6));
    // a selector, does it match, how specific is it
    let pool: Vec<(String, bool, u32)> = vec![
        (format!(".{a}"), true, 10),
        (format!(".{a}.{b}"), true, 20),
        (format!("#{id}"), true, 100),
        (format!("div.{a}"), true, 11),
        ("[data-z]".into(), true, 10),
        (format!(":is(#{other}, .{a})"), true, 100),
        (format!(":where(#{id})"), true, 0),
        (format!(".{a}:not(.{q})"), true, 20),
        (format!(".{p} .{b}"), true, 20),
        (format!(".{p} > div"), true, 11),
        ("div".into(), true, 1),
        ("*".into(), true, 0),
        (format!(".{b}:first-child"), true, 20),
        (format!("div:last-child.{b}"), true, 21),
        (format!(".{q}"), false, 10),
        (format!("#{other}"), false, 100),
        (format!(".{p} + .{a}"), false, 20),
        (format!(".{a} .{b}"), false, 20),
        (format!("span.{a}"), false, 11),
        (format!(".{a}:empty.{q}"), false, 30),
    ];
    let mut text = String::new();
    // (important, layer or none, specificity, order) of the rule that wins so far
    let mut best: Option<((bool, u32, u32, usize), u32)> = None;
    for i in 0..rng.range(7, 11) as usize {
        let (selector, matches, weight) = pick(rng, &pool).clone();
        let value = by(rng, 20, 390, 2);
        let important = rng.next() % 5 == 0;
        let rule = format!("{selector} {{ width: {value}px{} }}", if important { " !important" } else { "" });
        let mut holds = matches;
        let mut layered = false;
        let rule = match rng.next() % 7 {
            0 => {
                // (never the frame's own 400: with an odd zoom it is a hair less)
                let from = by(rng, 200, 700, 50) + 20;
                holds &= from <= 400;
                format!("@media (min-width: {from}px) {{ {rule} }}")
            }
            1 => {
                let to = by(rng, 200, 700, 50) + 20;
                holds &= to >= 400;
                format!("@media (max-width: {to}px) {{ {rule} }}")
            }
            2 => format!("@supports (display: grid) {{ {rule} }}"),
            3 => {
                holds = false;
                format!("@supports (display: {}) {{ {rule} }}", letters(rng, 6))
            }
            4 => {
                layered = true;
                format!("@layer one {{ {rule} }}")
            }
            _ => rule,
        };
        text.push_str(&rule);
        text.push(' ');
        // what is in a layer loses to what is not, unless it is important
        let rank = (important, u32::from(layered == important), weight, i);
        if holds && best.is_none_or(|(r, _)| rank > r) {
            best = Some((rank, value));
        }
    }
    // no rule at all: as wide as the box around
    let around = by(rng, 200, 390, 2);
    let js = format!(
        "var s = new w.CSSStyleSheet(), p = mk(d, r, \"width:{around}px\"), e = d.createElement(\"div\"), v; s.replaceSync(\"{text}\"); p.className = \"{p}\"; e.className = \"{a} {b}\"; e.id = \"{id}\"; e.setAttribute(\"data-z\", \"1\"); p.appendChild(e); d.adoptedStyleSheets = [s]; v = wide(e); d.adoptedStyleSheets = []; return v;"
    );
    // (the rules for `div` and `*` reach the box around too, but its own style is stronger, unless they are important)
    let text_hits_parent = text.contains("!important");
    let want = best.map_or(around, |(_, v)| v);
    let js = if text_hits_parent { js.replacen(&format!("\"width:{around}px\""), &format!("\"width:{around}px !important\""), 1) } else { js };
    Question { family: "cascade", js, want: i64::from(want), slack: 1, since: [9900, 10100, 1604] }
}

/// Which points lie in a shape of several, by one filling rule or the other.
fn path(rng: &mut Rng) -> Question {
    // (x, y, half width, half height, is it round, which way it goes)
    let mut shapes: Vec<(f64, f64, f64, f64, bool, i32)> = Vec::new();
    let mut js = String::from("var c = d.createElement(\"canvas\").getContext(\"2d\"), v = 0; c.beginPath();");
    let (scale, dx, dy) = (f64::from(rng.range(2, 6)) / 2.0, f64::from(rng.range(0, 40)), f64::from(rng.range(0, 40)));
    let moved = rng.next() % 2 == 0;
    if moved {
        js.push_str(&format!("c.setTransform({scale}, 0, 0, {scale}, {dx}, {dy});"));
    }
    let real = |x: f64, y: f64| if moved { (x * scale + dx, y * scale + dy) } else { (x, y) };
    let size = if moved { scale } else { 1.0 };
    for _ in 0..rng.range(3, 5) {
        let (x, y) = (f64::from(rng.range(20, 120)), f64::from(rng.range(20, 90)));
        let (hw, hh) = (f64::from(rng.range(10, 60)), f64::from(rng.range(10, 45)));
        let way = if rng.next() % 2 == 0 { 1 } else { -1 };
        let (rx, ry) = real(x, y);
        if rng.next() % 2 == 0 {
            js.push_str(&format!("c.moveTo({}, {y}); c.arc({x}, {y}, {hw}, 0, 2 * w.Math.PI, {}); c.closePath();", x + hw, way < 0));
            shapes.push((rx, ry, hw * size, hw * size, true, way));
        } else {
            js.push_str(&format!("c.rect({}, {}, {}, {});", if way > 0 { x - hw } else { x + hw }, y - hh, 2.0 * hw * f64::from(way), 2.0 * hh));
            shapes.push((rx, ry, hw * size, hh * size, false, way));
        }
    }
    if moved {
        js.push_str("c.setTransform(1, 0, 0, 1, 0, 0);");
    }
    let mut want = 0i64;
    for _ in 0..6 {
        let even = rng.next() % 2 == 0;
        for _ in 0..80 {
            let (x, y) = (f64::from(rng.range(1, 400)), f64::from(rng.range(1, 300)));
            let clear = shapes.iter().all(|(cx, cy, hw, hh, circle, _)| {
                if *circle {
                    ((x - cx).hypot(y - cy) - hw).abs() > 3.0
                } else {
                    ((x - cx).abs() - hw).abs() > 3.0 && ((y - cy).abs() - hh).abs() > 3.0
                }
            });
            let around: Vec<i32> = shapes.iter().filter(|(cx, cy, hw, hh, circle, _)| if *circle { (x - cx).hypot(y - cy) < *hw } else { (x - cx).abs() < *hw && (y - cy).abs() < *hh }).map(|s| s.5).collect();
            if clear && (!around.is_empty() || rng.next() % 6 == 0) {
                let inside = if even { around.len() % 2 == 1 } else { around.iter().sum::<i32>() != 0 };
                want = want * 2 + i64::from(inside);
                js.push_str(&format!("v = v * 2 + (c.isPointInPath({x}, {y}, \"{}\") ? 1 : 0);", if even { "evenodd" } else { "nonzero" }));
                break;
            }
        }
    }
    js.push_str("return v;");
    Question { family: "path", js, want, slack: 0, since: [6000, 6000, 1300] }
}

/// How long a drawn line is, or where one is after some way.
fn svg(rng: &mut Rng) -> Question {
    let (mut x, mut y) = (f64::from(rng.range(0, 60)), f64::from(rng.range(0, 60)));
    let mut text = format!("M{x} {y}");
    // straight pieces with their length, and where each starts and ends
    let mut pieces: Vec<(f64, f64, f64, f64, f64)> = Vec::new();
    let mut arcs = 0.0;
    let straight_only = rng.next() % 2 == 0;
    for _ in 0..rng.range(3, 6) {
        let (a, b) = (f64::from(rng.range(5, 90)) - 40.0, f64::from(rng.range(5, 90)) - 40.0);
        let (step, nx, ny) = match rng.next() % if straight_only { 4 } else { 5 } {
            0 => (format!("l{a} {b}"), x + a, y + b),
            1 => (format!("h{a}"), x + a, y),
            2 => (format!("V{b}"), x, b),
            3 => (format!("L{a},{b}"), a, b),
            _ => {
                let q = f64::from(rng.range(8, 50));
                arcs += q * std::f64::consts::FRAC_PI_2;
                (format!("a{q} {q} 0 0 1 {q} {q}"), x + q, y + q)
            }
        };
        if !step.starts_with('a') {
            pieces.push((x, y, nx, ny, (nx - x).hypot(ny - y)));
        }
        text.push_str(&step);
        (x, y) = (nx, ny);
    }
    let whole: f64 = pieces.iter().map(|p| p.4).sum::<f64>() + arcs;
    let make = format!("var e = d.createElementNS(\"http://www.w3.org/2000/svg\", \"path\"), q; e.setAttribute(\"d\", \"{text}\");");
    if !straight_only || rng.next() % 2 == 0 {
        return Question { family: "svg", js: format!("{make} return e.getTotalLength();"), want: round(whole), slack: 1, since: [8000, 7000, 1300] };
    }
    let way = (whole * f64::from(rng.range(10, 90)) / 100.0).round();
    let mut left = way;
    let (mut px, mut py) = (x, y);
    for (ax, ay, bx, by, l) in pieces {
        if left <= l {
            let t = if l > 0.0 { left / l } else { 0.0 };
            (px, py) = (ax + (bx - ax) * t, ay + (by - ay) * t);
            break;
        }
        left -= l;
    }
    let (across, want) = if rng.next() % 2 == 0 { ("x", px) } else { ("y", py) };
    Question { family: "svg", js: format!("{make} q = e.getPointAtLength({way}); return q.{across};"), want: round(want), slack: 1, since: [8000, 7000, 1300] }
}

/// How much room a turned box takes, in one that is turned too.
fn turn(rng: &mut Rng) -> Question {
    let (w, h) = (rng.range(40, 200), rng.range(20, 120));
    let (a, b) = (rng.range(5, 85), rng.range(5, 85));
    let (s, t) = (f64::from(rng.range(5, 15)) / 10.0, f64::from(rng.range(5, 15)) / 10.0);
    let sign = if rng.next() % 2 == 0 { 1.0 } else { -1.0 };
    let angle = (f64::from(a) + sign * f64::from(b)).to_radians();
    let (sin, cos) = (angle.sin().abs(), angle.cos().abs());
    let high = rng.next() % 2 == 0;
    let want = (if high { f64::from(w) * sin + f64::from(h) * cos } else { f64::from(w) * cos + f64::from(h) * sin }) * s * t;
    let js = format!(
        "var p = mk(d, r, \"width:200px;transform:rotate({a}deg) scale({s})\"); return {}(mk(d, p, \"width:{w}px;height:{h}px;transform:scale({t}) rotate({}deg);transform-origin:{}px {}%\"));",
        if high { "tall" } else { "wide" },
        sign * f64::from(b),
        rng.range(0, 60),
        rng.range(0, 100),
    );
    Question { family: "turn", js, want: round(want), slack: 1, since: [6000, 6000, 1300] }
}

/// Where the last of many boxes ends up when they do not fit in one line.
fn wrap(rng: &mut Rng) -> Question {
    let (w, n) = (by(rng, 24, 60, 4), rng.range(7, 16));
    let around = by(rng, 130, 360, 2);
    let line = around / w;
    let lines = n.div_ceil(line);
    let last = n - (lines - 1) * line;
    let high = rng.range(5, 14);
    let across = rng.next() % 2 == 0;
    let rest = around - last * w;
    let (style, child, left) = match rng.next() % 5 {
        0 => ("display:flex;flex-wrap:wrap;align-content:flex-start;justify-content:flex-end".to_string(), "flex:none", around - w),
        1 => ("display:flex;flex-wrap:wrap;align-content:flex-start;justify-content:space-between".to_string(), "flex:none", if last == 1 { 0 } else { around - w }),
        2 => ("display:flex;flex-wrap:wrap;align-content:flex-start;flex-direction:row-reverse".to_string(), "flex:none", rest),
        3 => ("display:flow-root".to_string(), "float:left", (last - 1) * w),
        _ => ("display:flow-root;direction:rtl".to_string(), "float:right", rest),
    };
    let js = format!(
        "var p = mk(d, r, \"width:{around}px;{style}\"), i, e; for (i = 0; i < {n}; i++) e = mk(d, p, \"width:{w}px;height:{high}px;{child}\"); return {};",
        if across { "e.getBoundingClientRect().left - p.getBoundingClientRect().left" } else { "tall(p)" }
    );
    Question { family: "wrap", js, want: i64::from(if across { left } else { lines * high }), slack: 1, since: [8000, 7000, 1400] }
}

/// How high boxes are together whose margins fall into one another.
fn margins(rng: &mut Rng) -> Question {
    let mut js = String::from("var p = mk(d, r, \"display:flow-root;width:100px\"), q;");
    let mut high = 0i64;
    // the margin that waits at the bottom of what came before: its largest and its smallest part
    let (mut up, mut down) = (0i64, 0i64);
    for _ in 0..rng.range(3, 5) {
        let (t, b, h) = (i64::from(rng.range(0, 34)) - 8, i64::from(rng.range(0, 34)) - 8, i64::from(rng.range(12, 40)));
        let inner = (rng.next() % 2 == 0).then(|| i64::from(rng.range(0, 40)) - 6);
        // closed: the box keeps the margin of what is in it to itself
        let closed = rng.next() % 2 == 0;
        js.push_str(&format!("q = mk(d, p, \"margin:{t}px 0 {b}px;{}{}\");", if inner.is_none() { format!("height:{h}px;") } else { String::new() }, if closed { "overflow:hidden;" } else { "" }));
        let mut parts = vec![up, down, t];
        let mut own = h;
        if let Some(m) = inner {
            js.push_str(&format!("mk(d, q, \"height:{h}px;margin-top:{m}px\");"));
            if closed {
                own = h + m;
            } else {
                parts.push(m);
            }
        }
        high += parts.iter().copied().max().unwrap_or(0).max(0) + parts.iter().copied().min().unwrap_or(0).min(0) + own;
        (up, down) = (b.max(0), b.min(0));
    }
    high += up + down;
    js.push_str("return tall(p);");
    Question { family: "margins", js, want: high, slack: 1, since: [5800, 5300, 1300] }
}

/// How far a box can be scrolled.
fn scroll(rng: &mut Rng) -> Question {
    let (w, h) = (by(rng, 60, 200, 10), by(rng, 40, 120, 10));
    let (more_w, more_h) = (by(rng, 40, 300, 10), by(rng, 40, 300, 10));
    let (x, y) = (by(rng, 10, 400, 10), by(rng, 10, 400, 10));
    let rtl = rng.next() % 2 == 0;
    let make = format!("var e = mk(d, r, \"width:{w}px;height:{h}px;overflow:hidden;direction:{}\"); ", if rtl { "rtl" } else { "ltr" });
    let content = format!("mk(d, e, \"width:{}px;height:{}px\");", w + more_w, h + more_h);
    let (js, want) = match rng.next() % 3 {
        0 => (format!("{make}{content} e.scrollTop = {y}; return e.scrollTop;"), i64::from(y.min(more_h))),
        1 => {
            let to = if rtl { -i64::from(x) } else { i64::from(x) };
            (format!("{make}{content} e.scrollLeft = {to}; return e.scrollLeft;"), if rtl { -i64::from(x.min(more_w)) } else { i64::from(x.min(more_w)) })
        }
        _ => {
            // a sticky box stays in sight until the box it is in ends
            let (top, own) = (i64::from(rng.range(0, 10)), 10);
            let whole = i64::from(10 + h + more_h);
            let gone = i64::from(y).min(whole - i64::from(h));
            let want = (10 - gone).max(top).min(whole - gone - own);
            (
                format!("{make}var q = mk(d, e, \"\"), s; mk(d, q, \"height:10px\"); s = mk(d, q, \"position:sticky;top:{top}px;height:{own}px\"); mk(d, q, \"height:{}px\"); e.scrollTop = {y}; return s.getBoundingClientRect().top - e.getBoundingClientRect().top;", i64::from(h + more_h) - own),
                want,
            )
        }
    };
    Question { family: "scroll", js, want, slack: 1, since: [8500, 5900, 1300] }
}

/// What a form's field makes of a value.
fn form(rng: &mut Rng) -> Question {
    let make = "var e = d.createElement(\"input\");";
    let (js, want) = match rng.next() % 4 {
        0 => {
            let (lo, step) = (rng.range(0, 40), rng.range(3, 9));
            let steps = rng.range(5, 30);
            let hi = lo + step * steps + rng.range(0, step - 1);
            let v = rng.range(0, hi + 40);
            let held = v.clamp(lo, hi);
            // the nearest step, the upper of two, but never past the end
            let mut n = (held - lo) / step;
            if 2 * ((held - lo) % step) >= step && lo + (n + 1) * step <= hi {
                n += 1;
            }
            (format!("{make} e.type = \"range\"; e.min = {lo}; e.max = {hi}; e.step = {step}; e.value = {v}; return +e.value;"), i64::from(lo + n * step))
        }
        1 => {
            let (lo, step, n, k) = (rng.range(0, 30), rng.range(2, 9), rng.range(1, 20), rng.range(1, 6));
            let up = rng.next() % 2 == 0;
            let want = if up { lo + (n + k) * step } else { lo + n.saturating_sub(k) * step };
            (format!("{make} e.type = \"number\"; e.min = {lo}; e.step = {step}; e.value = {}; e.step{}({k}); return +e.value;", lo + n * step, if up { "Up" } else { "Down" }), i64::from(want))
        }
        2 => {
            let days = i64::from(rng.range(3000, 24000));
            (format!("{make} e.type = \"date\"; e.valueAsNumber = {}; e = e.value.split(\"-\"); return e[0] * 10000 + e[1] * 100 + +e[2];", days * 86_400_000), {
                // the civil date of a day count
                let z = days + 719_468;
                let era = z.div_euclid(146_097);
                let doe = z.rem_euclid(146_097);
                let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
                let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
                let mp = (5 * doy + 2) / 153;
                let (day, month) = (doy - (153 * mp + 2) / 5 + 1, if mp < 10 { mp + 3 } else { mp - 9 });
                (yoe + era * 400 + i64::from(month <= 2)) * 10_000 + month * 100 + day
            })
        }
        _ => {
            let (n, chosen, off) = (rng.range(4, 9), rng.range(1, 3), rng.range(0, 1));
            // removing what is chosen chooses the first that may be
            (
                format!("var e = d.createElement(\"select\"), i, o; for (i = 0; i < {n}; i++) {{ o = d.createElement(\"option\"); o.value = i * 7; if (i < {off}) o.disabled = true; e.appendChild(o); }} e.selectedIndex = {chosen}; e.remove({chosen}); return e.selectedIndex * 100 + e.options.length + e.value * 1000;"),
                i64::from(off * 100 + n - 1) + if off == 0 { 0 } else if chosen == 1 { 14_000 } else { 7000 },
            )
        }
    };
    Question { family: "form", js, want, slack: 0, since: [9000, 9300, 1401] }
}

/// The order in which listeners hear of an event, into a shadow tree and out again.
fn events(rng: &mut Rng) -> Question {
    // a > b > host with a shadow root > c > t (where it happens)
    let names = ["a", "b", "h", "s", "c", "t"];
    // (where, on the way down?, does it stop it?)
    let mut heard: Vec<(usize, bool, bool)> = Vec::new();
    let mut js = String::from(
        "var o = 0, a = mk(d, r, \"\"), b = mk(d, a, \"\"), h = mk(d, b, \"\"), s = h.attachShadow({ mode: \"open\" }), c = mk(d, s, \"\"), t = mk(d, c, \"\"), v; function on(e, n, down, stop) { e.addEventListener(\"fcf\", function (x) { o = (o * 31 + n) % 1000003; if (stop) x.stopPropagation(); }, down); }",
    );
    for _ in 0..rng.range(5, 8) {
        let (at, down, stop) = (rng.range(0, 5) as usize, rng.next() % 2 == 0, rng.next() % 7 == 0);
        js.push_str(&format!("on({}, {}, {down}, {stop});", names[at], heard.len() + 1));
        heard.push((at, down, stop));
    }
    let (composed, bubbles) = (rng.next() % 3 > 0, rng.next() % 4 > 0);
    js.push_str(&format!("t.dispatchEvent(new w.CustomEvent(\"fcf\", {{ bubbles: {bubbles}, composed: {composed} }})); return o;"));
    let mut o = 0i64;
    let first = if composed { 0 } else { 3 };
    // down through each, then up again; at the place itself and at the host of a shadow root it happens "at" both ways
    let mut way: Vec<(usize, bool)> = (first..6).map(|at| (at, true)).collect();
    way.extend((first..6).rev().filter(|at| bubbles || *at == 5 || *at == 2).map(|at| (at, false)));
    'all: for (at, down) in way {
        let mut stopped = false;
        for (i, (_, _, stop)) in heard.iter().enumerate().filter(|(_, (a, d, _))| *a == at && *d == down) {
            o = (o * 31 + i as i64 + 1) % 1_000_003;
            stopped |= *stop;
        }
        if stopped {
            break 'all;
        }
    }
    Question { family: "events", js, want: o, slack: 0, since: [8900, 6300, 1400] }
}

/// What a parser makes of HTML that is not well formed.
fn parse(rng: &mut Rng) -> Question {
    // how many of each: p, b, li, td, tbody, i
    let mut html = String::new();
    let mut n = [0i64; 6];
    for _ in 0..rng.range(3, 5) {
        let k = rng.range(2, 5) as usize;
        html.push_str("<section>");
        match rng.next() % 7 {
            0 => {
                html.push_str(&"<p>x".repeat(k));
                n[0] += k as i64;
            }
            1 => {
                // a misnested tag is opened again inside of the paragraph
                html.push_str("<b>1<p>2</b>3</p>");
                n[0] += 1;
                n[1] += 2;
            }
            2 => {
                html.push_str(&format!("<ul>{}</ul>", "<li>y".repeat(k)));
                n[2] += k as i64;
            }
            3 => {
                html.push_str(&format!("<table><tr>{}<tr><td></table>", "<td>".repeat(k)));
                n[3] += k as i64 + 1;
                n[4] += 1;
            }
            4 => {
                // a stray end tag makes a paragraph of its own
                html.push_str("</p>z");
                n[0] += 1;
            }
            5 => {
                // a paragraph ends where a block starts
                html.push_str("<p><i>q</i><div></div></p>");
                n[0] += 2;
                n[5] += 1;
            }
            _ => {
                // what does not belong into a table goes in front of it
                html.push_str("<table><p>w<tbody><tr><td>v</table>");
                n[0] += 1;
                n[3] += 1;
                n[4] += 1;
            }
        }
        html.push_str("</section>");
    }
    let tags = ["p", "b", "li", "td", "tbody", "i"];
    let (a, b) = (rng.range(0, 5) as usize, rng.range(0, 5) as usize);
    let js = format!(
        "var e = d.createElement(\"div\"); e.innerHTML = \"{html}\"; return e.querySelectorAll(\"{}\").length * 1000 + e.querySelectorAll(\"section > {}\").length * 100 + e.children.length + e.getElementsByTagName(\"{}\").length * 100000;",
        tags[a], "table", tags[b]
    );
    let tables = html.matches("<table>").count() as i64;
    let want = n[a] * 1000 + tables * 100 + html.matches("<section>").count() as i64 + n[b] * 100_000;
    Question { family: "parse", js, want, slack: 0, since: [6000, 6000, 1300] }
}

/// How many of a row of elements a selector finds, by where they stand.
fn structure(rng: &mut Rng) -> Question {
    let tags = ["b", "i", "u", "s"];
    let n = rng.range(9, 20) as usize;
    let row: Vec<usize> = (0..n).map(|_| (rng.next() % 3) as usize).collect();
    let mut js = format!("var e = d.createElement(\"div\"), i, t = [{}], v = 0; for (i = 0; i < t.length; i++) e.appendChild(d.createElement(\"{}\".charAt(t[i])));", row.iter().map(usize::to_string).collect::<Vec<_>>().join(", "), tags.concat());
    let mut want = 0i64;
    for _ in 0..3 {
        let (t, o) = ((rng.next() % 3) as usize, (rng.next() % 3) as usize);
        let (step, first) = (rng.range(2, 4) as usize, rng.range(1, 3) as usize);
        let fits = |pos: usize| pos >= first && (pos - first) % step == 0;
        let of_type = |i: usize, from_end: bool| if from_end { row[i..].iter().filter(|x| **x == row[i]).count() } else { row[..=i].iter().filter(|x| **x == row[i]).count() };
        let (selector, found): (String, usize) = match rng.next() % 8 {
            0 => (format!("{}:nth-last-child({step}n+{first})", tags[t]), (0..n).filter(|i| row[*i] == t && fits(n - i)).count()),
            1 => (format!("{}:nth-of-type({step}n+{first})", tags[t]), (0..n).filter(|i| row[*i] == t && fits(of_type(*i, false))).count()),
            2 => (format!(":nth-last-of-type({step}n+{first})"), (0..n).filter(|i| fits(of_type(*i, true))).count()),
            3 => (format!("{} ~ {}", tags[t], tags[o]), (0..n).filter(|i| row[*i] == o && row[..*i].contains(&t)).count()),
            4 => (format!("{}:not(:first-of-type)", tags[t]), row.iter().filter(|x| **x == t).count().saturating_sub(1)),
            5 => (format!("{} + {} + *", tags[t], tags[o]), (2..n).filter(|i| row[i - 2] == t && row[i - 1] == o).count()),
            6 => (format!(":not({}):not(:last-child)", tags[t]), (0..n - 1).filter(|i| row[*i] != t).count()),
            _ => (format!(":first-of-type, {}:nth-child(-n+{first})", tags[t]), (0..n).filter(|i| of_type(*i, false) == 1 || (row[*i] == t && *i < first)).count()),
        };
        js.push_str(&format!("v = v * 32 + e.querySelectorAll(\"{selector}\").length;"));
        want = want * 32 + found as i64;
    }
    js.push_str("return v;");
    Question { family: "structure", js, want, slack: 0, since: [6000, 6000, 1300] }
}

/// Lengths that hang on the frame's size, a font's, a variable or the writing direction.
fn units(rng: &mut Rng) -> Question {
    let (js, want) = match rng.next() % 4 {
        0 => {
            let (a, b, c) = (rng.range(5, 50), rng.range(5, 50), rng.range(1, 40));
            (format!("return wide(mk(d, r, \"width:calc({a}vw + {b}vh + {c}px)\"));"), f64::from(4 * a + 2 * b + c))
        }
        1 => {
            let (font, a, b) = (by(rng, 20, 40, 2), rng.range(2, 9), rng.range(1, 30));
            (format!("var p = mk(d, r, \"font-size:{font}px\"); return wide(mk(d, p, \"font-size:200%;width:calc({a}em - {b}px)\"));"), f64::from(2 * font * a) - f64::from(b))
        }
        2 => {
            // a variable from above, one set again on the way, one that is not there
            let (a, b, c) = (rng.range(20, 90), rng.range(20, 90), rng.range(20, 90));
            let (x, y) = (letters(rng, 4), letters(rng, 5));
            (
                format!("var p = mk(d, r, \"--{x}:{a}px;--{y}:{b}px\"), q = mk(d, p, \"--{y}:{c}px\"); return wide(mk(d, q, \"width:calc(var(--{x}) + var(--{y}, 9px) + var(--{x}{y}, {b}px))\"));"),
                f64::from(a + b + c),
            )
        }
        _ => {
            let (w, h, p, n) = (by(rng, 100, 300, 2), by(rng, 60, 180, 2), by(rng, 20, 90, 5), rng.range(5, 40));
            let across = rng.next() % 2 == 0;
            (
                format!("var p = mk(d, r, \"writing-mode:vertical-{};width:{w}px;height:{h}px\"); return {}(mk(d, p, \"inline-size:{p}%;block-size:{n}px\"));", pick(rng, &["rl", "lr"]), if across { "wide" } else { "tall" }),
                if across { f64::from(n) } else { f64::from(h * p) / 100.0 },
            )
        }
    };
    Question { family: "units", js, want: round(want), slack: 1, since: [6000, 6000, 1300] }
}

/// What holds in a real window and its frames, and is hard to have in a made-up one.
fn realm(rng: &mut Rng) -> Question {
    // an expression that is true in every browser; some are asked the other way round
    const TRUE: [&str; 22] = [
        // (of the page itself: WebKit's shows its strange side only to its own window)
        "typeof document.all === \"undefined\"",
        "document.all !== undefined && document.all !== null",
        "document.all == null",
        "d.defaultView === w",
        "w.parent === window",
        "w.frameElement.contentWindow === w",
        "w.Array !== Array",
        "!(d.body instanceof HTMLElement)",
        "d.body instanceof w.HTMLElement",
        "d.createElement(\"q\") instanceof w.HTMLQuoteElement",
        "w.Object.prototype.toString.call(w.navigator) === \"[object Navigator]\"",
        "Object.getPrototypeOf(w.HTMLDivElement) === w.HTMLElement",
        "w.Object.prototype.toString.call(d.createElement(\"canvas\").getContext(\"2d\")) === \"[object CanvasRenderingContext2D]\"",
        "refuses(function () { return w.Node.prototype.nodeType; })",
        "refuses(function () { return new w.HTMLElement(); })",
        "refuses(function () { return d.body.appendChild(d.documentElement); })",
        "refuses(function () { return d.querySelector(\"[[\"); })",
        "d.compatMode === \"BackCompat\"",
        "w.getComputedStyle(d.body).display === \"block\"",
        "d.createElement(\"x-y\").constructor === w.HTMLElement",
        "d.createElement(\"xy\").constructor === w.HTMLUnknownElement",
        "w.length === 0 && window.length > 0",
    ];
    let mut js = String::from("var v = 0; function refuses(f) { try { f(); return false; } catch (e) { return true; } }");
    let mut want = 0i64;
    let mut left: Vec<&str> = TRUE.to_vec();
    for _ in 0..9 {
        let at = (rng.next() % left.len() as u64) as usize;
        let fact = left.swap_remove(at);
        let turned = rng.next() % 2 == 0;
        js.push_str(&if turned { format!("v = v * 2 + ({fact} ? 0 : 1);") } else { format!("v = v * 2 + ({fact} ? 1 : 0);") });
        want = want * 2 + i64::from(!turned);
    }
    js.push_str("return v;");
    Question { family: "realm", js, want, slack: 0, since: [6000, 6000, 1300] }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_family_is_asked_and_compiles() {
        let mut rng = Rng::new(1);
        for f in FAMILIES {
            for _ in 0..60 {
                let q = f(&mut rng);
                super::super::js::parse(&format!("function q(d, r, w) {{ {} }}", q.js)).unwrap_or_else(|e| panic!("{}: {e}\n{}", q.family, q.js));
            }
        }
        let some: std::collections::HashSet<_> = ask(&mut rng, 8).iter().map(|q| q.family).collect();
        assert_eq!(some.len(), 8, "each of another family");
        assert_eq!(ask(&mut Rng::new(7), 20), ask(&mut Rng::new(7), 20), "made again from the same seed");
        assert_eq!(ask(&mut Rng::new(7), 20).len(), 20);
    }

    #[test]
    fn answers_are_judged_with_a_little_room_and_by_the_browsers_age() {
        let q = |family, want, slack, since| Question { family, js: String::new(), want, slack, since };
        let list = [q("a", 100, 1, [9000, 0, 0]), q("b", 7, 0, [0, 0, 0]), q("c", 5, 0, [0, 0, 0])];
        let answers = serde_json::json!([101, 7, 5]);
        assert_eq!(judge(&list, &answers, Some((0, 14000))), Verdict { asked: 3, ..Default::default() });
        let v = judge(&list, &serde_json::json!([102, null, 5.0]), None);
        assert_eq!((v.asked, v.wrong, v.missing, v.families), (3, 1, 1, vec!["a", "b"]));
        // too old for the first
        assert_eq!(judge(&list, &serde_json::json!([null, 7, 5]), Some((0, 8900))), Verdict { asked: 2, ..Default::default() });
        // nothing at all
        assert_eq!(judge(&list, &serde_json::Value::Null, None).missing, 3);
    }

    /// `FCF_ENGINE_DUMP=file cargo test dump_questions -- --ignored`: many of each, for scripts/ui/engine-check.mjs.
    #[test]
    #[ignore]
    fn dump_questions() {
        let Ok(file) = std::env::var("FCF_ENGINE_DUMP") else { return };
        let mut out = Vec::new();
        for (i, f) in FAMILIES.iter().enumerate() {
            let mut rng = Rng::new(1000 + i as u64);
            for _ in 0..150 {
                let q = f(&mut rng);
                out.push(serde_json::json!({ "family": q.family, "js": q.js, "want": q.want, "slack": q.slack, "since": q.since }));
            }
        }
        std::fs::write(file, serde_json::Value::from(out).to_string()).unwrap();
    }
}
