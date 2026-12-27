//! The human check, made so that reading it does not help.
//!
//! The source is open and every script runs in the visitor's browser, so
//! whoever has time can read one. The check is built on what is left when
//! that is taken as given:
//!
//! - **A script is read slowly and of no use for the next.** Each fetch is
//!   the code of a machine of its own (vm.rs): other instructions, other
//!   numbers, one block of bytes and no name or string of the check. All but
//!   its first part is under a key that the ticket's first questions come to
//!   in a browser. All that differs between tickets comes from strong random
//!   numbers (probe::Rng::strong): what one script shows gives away neither
//!   another ticket nor the rest of its own.
//! - **There is little time.** A script answers within about a minute of
//!   being made ([`Kind::secs`]). A person gets the time to click in a
//!   second script, which is made once the first has answered.
//! - **The edge judges.** A script measures and writes down; it knows
//!   neither what is right nor what counts. The engine's answers
//!   (engine.rs), the browser's features against its User-Agent (facts.rs),
//!   the way of the pointer (trace.rs) and the time a ticket took are
//!   compared here, and an answer never says what was wrong.
//! - **Doubt costs another round.** A machine's part, then a click when
//!   there is doubt or the rule wants one, then a picture of moving dots (or
//!   a sound) when the click looks like a program's (picture.rs).
//!
//! What stays possible: a real browser, driven so well that it cannot be
//! told from a person's, passes the first two; a program written to follow
//! the moving dots, or a person paid to look at them, passes the third.
//!
//! Nothing is stored: the plan is made again from a MAC of the ticket's
//! nonce when the answer comes, on any node. Tickets of before (their nonces
//! begin with `v`, `u` or `w`) are super::poly's.

pub mod engine;
pub mod facts;
pub mod js;
pub mod picture;
pub mod trace;
pub mod vm;

use super::poly::{self, Mix, Puzzle, Shape};
use super::probe::Rng;
use base64::Engine;
use js::Expr;
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// The script, as a template (see its head).
const STAGE: &str = include_str!("stage.js");
const NATIVES: &str = include_str!("natives.js");

/// The canonical names of the report's fields (every `K("…")` of the script), as the edge judges them.
pub const FIELDS: [&str; 58] = [
    "moves", "dist", "keys", "touch", "scroll", "age", "wd", "auto", "ua", "uad", "m", "p", "b", "langs", "plug", "hc", "scr", "win", "tz", "chrome", "own", "wdp", "nat", "gl", "cdp", "notif",
    "eng", "evl", "plat", "l0", "dpr", "mem", "cnv", "ifr", "ifwd", "wk", "dev", "perm", "trusted", "dt", "detail", "pt", "x", "y", "hold", "ctr", "n", "ms", "s", "c", "ev", "mg", "q", "fa",
    "tr", "so", "pa", "t",
];

/// What one script of the check is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The browser alone: nothing is asked of the visitor.
    Machine,
    /// The box to click.
    Click,
    /// Moving dots to look at.
    Picture,
    /// The same for the ear.
    Sound,
}

impl Kind {
    /// How long its ticket may be answered in, in seconds (before challenge::Pace stretches it).
    pub fn secs(self) -> u32 {
        match self {
            Kind::Machine => 60,
            Kind::Click => 300,
            Kind::Picture => 120,
            Kind::Sound => 180,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Kind::Machine => "machine",
            Kind::Click => "click",
            Kind::Picture => "picture",
            Kind::Sound => "sound",
        }
    }
}

/// Where in the check a ticket is; the first three characters of its nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Step {
    pub kind: Kind,
    /// How often this kind was begun again (an answer that came too late, a wrong one).
    pub round: u8,
    /// Did the pointer move before this script came?
    pub moved: bool,
    /// Was the box clicked already?
    pub clicked: bool,
}

/// How often a kind is begun again before it counts as failed.
pub const ROUNDS: u8 = 3;

impl Step {
    pub const FIRST: Step = Step { kind: Kind::Machine, round: 0, moved: false, clicked: false };

    pub fn prefix(self) -> String {
        let kind = match self.kind {
            Kind::Machine => 'a',
            Kind::Click => 'b',
            Kind::Picture => 'd',
            Kind::Sound => 'e',
        };
        format!("{kind}{}{}", self.round.min(9), u8::from(self.moved) + 2 * u8::from(self.clicked))
    }

    pub fn of(nonce: &str) -> Option<Step> {
        let b = nonce.as_bytes();
        let kind = match b.first()? {
            b'a' => Kind::Machine,
            b'b' => Kind::Click,
            b'd' => Kind::Picture,
            b'e' => Kind::Sound,
            _ => return None,
        };
        let digit = |i: usize| b.get(i).filter(|c| c.is_ascii_digit()).map(|c| c - b'0');
        let flags = digit(2)?;
        Some(Step { kind, round: digit(1)?, moved: flags & 1 == 1, clicked: flags & 2 == 2 })
    }

    /// The same kind once more.
    pub fn again(self) -> Step {
        Step { round: self.round + 1, ..self }
    }
}

/// How much a script asks, by the zone's security level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Load {
    /// Questions whose answers open the rest of the script.
    pub core: usize,
    /// Questions to the engine, and features asked for.
    pub engine: usize,
    pub features: usize,
}

impl Load {
    /// `steps`: challenge::Level::probe_steps (6 to 12).
    pub fn of(steps: usize, kind: Kind) -> Load {
        match kind {
            Kind::Machine => Load { core: steps, engine: steps, features: 20 },
            _ => Load { core: 4, engine: 4, features: 12 },
        }
    }
}

/// What a ticket's script is made of (everything but its machine).
pub struct Plan {
    pub step: Step,
    names: Vec<(&'static str, String)>,
    core: Vec<Puzzle>,
    questions: Vec<engine::Question>,
    features: Vec<usize>,
    mix: Vec<Mix>,
    k0: u32,
    g: u32,
    magic: u32,
    /// What the first questions' answers are folded with, twice.
    folds: [u32; 4],
    pub tag: String,
    pub tag_first: bool,
    shape: Shape,
    /// The name the script registers itself under with the page.
    pub reg: String,
    steps: Vec<&'static str>,
    /// What a picture shows or a sound counts.
    secret: String,
}

/// What a script needs besides its plan.
pub struct Job<'a> {
    pub sealed: &'a str,
    pub bits: u8,
    /// Where the answer goes.
    pub path: &'a str,
    pub wait_ms: u32,
}

/// What the edge found in a report, apart from what it says itself.
pub struct Found {
    pub engine: engine::Verdict,
    /// Features that can be told of this browser, and how many are not as it has them.
    pub features: (usize, usize),
}

fn shuffle<T>(rng: &mut Rng, list: &mut [T]) {
    for i in (1..list.len()).rev() {
        let j = (rng.next() % (i as u64 + 1)) as usize;
        list.swap(i, j);
    }
}

/// The same in Rust as `fold` in stage.js.
fn fold(answers: &[u32], start: u32, g: u32) -> u32 {
    answers.iter().fold(start, |h, v| {
        let h = (h ^ v).wrapping_mul(g);
        h ^ h >> 15
    })
}

impl Plan {
    /// The plan of `secret` (a MAC of the ticket's nonce). What is of one purpose is drawn apart from the rest.
    pub fn new(secret: &[u8], step: Step, load: Load) -> Plan {
        let draw = |what: &str| Rng::strong(secret, what);
        let mut rng = draw("names");
        let mut names: Vec<(&'static str, String)> = Vec::new();
        for field in FIELDS {
            let name = loop {
                let w = poly::word(&mut rng, 1, 4);
                if !names.iter().any(|(_, n)| *n == w) {
                    break w;
                }
            };
            names.push((field, name));
        }
        // at least two layout puzzles and a selector, then any, in a random order
        let mut rng = draw("core");
        let mut kinds: Vec<u64> = vec![0, 0, 1];
        while kinds.len() < load.core.max(4) {
            kinds.push([0, 0, 1, 2, 3][(rng.next() % 5) as usize]);
        }
        shuffle(&mut rng, &mut kinds);
        let core = kinds
            .into_iter()
            .map(|k| match k {
                0 => {
                    let op = poly::layout(&mut rng);
                    Puzzle { js: poly::layout_js(&mut rng, &op), want: op.value() >> 3 }
                }
                1 => poly::select_puzzle(&mut rng),
                2 => poly::text_puzzle(&mut rng),
                _ => poly::arith_puzzle(&mut rng),
            })
            .collect();
        let mut rng = draw("cipher");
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
        mix.push(Mix::Mul((rng.next() as u32) | 1));
        mix.push(Mix::ShrXor(rng.range(11, 17)));
        let (k0, g, magic) = (rng.next() as u32, (rng.next() as u32) | 1, rng.next() as u32);
        let folds = [rng.next() as u32, (rng.next() as u32) | 1, rng.next() as u32, (rng.next() as u32) | 1];
        let mut rng = draw("shape");
        let shape = match rng.next() % 3 {
            0 => {
                let key = poly::word(&mut rng, 1, 6);
                let decoys: Vec<(String, String)> = (0..rng.range(0, 3)).map(|_| (poly::word(&mut rng, 1, 6), poly::word(&mut rng, 8, 40))).collect();
                Shape::Field { decoys: decoys.into_iter().filter(|(k, _)| *k != key).collect(), key }
            }
            1 => {
                let len = rng.range(1, 4) as usize;
                Shape::Slot { index: (rng.next() % len as u64) as usize, decoys: (0..len - 1).map(|_| poly::word(&mut rng, 8, 40)).collect() }
            }
            _ => Shape::Nest { outer: poly::word(&mut rng, 1, 6), inner: poly::word(&mut rng, 1, 6) },
        };
        let mut steps = vec!["late_environment", "late_moments", "late_engine", "late_facts", "late_work"];
        shuffle(&mut rng, &mut steps);
        let mut path = draw("path");
        let mut secret_rng = draw("picture");
        Plan {
            step,
            names,
            core,
            questions: engine::ask(&mut draw("questions"), load.engine),
            features: facts::ask(&mut draw("features"), load.features),
            mix,
            k0,
            g,
            magic,
            folds,
            tag: poly::word(&mut path, 6, 12),
            tag_first: path.next() % 2 == 0,
            shape,
            reg: poly::word(&mut draw("reg"), 8, 14),
            steps,
            secret: match step.kind {
                Kind::Picture => picture::digits(&mut secret_rng),
                Kind::Sound => picture::tones(&mut secret_rng),
                _ => String::new(),
            },
        }
    }

    /// The plans of a ticket's nonce, one per key the fleet's MAC is made
    /// with on this node (its own first), or none when the nonce is not of
    /// this check.
    pub fn of(waf: &super::waf::Waf, nonce: &str, steps: usize) -> Vec<Plan> {
        let Some(step) = Step::of(nonce) else { return Vec::new() };
        waf.macs(&format!("fcf-check|{nonce}")).iter().map(|mac| Plan::new(mac.as_bytes(), step, Load::of(steps, step.kind))).collect()
    }

    fn wants(&self) -> Vec<u32> {
        self.core.iter().map(|p| p.want).collect()
    }

    /// The number the first questions come to in a browser.
    fn opened(&self) -> u32 {
        fold(&self.wants(), self.folds[0], self.folds[1])
    }

    /// The text the work is done on.
    pub fn work_text(&self, sealed: &str) -> String {
        format!("{sealed}:{:x}", self.opened())
    }

    fn f(&self, h: u32) -> u32 {
        self.mix.iter().fold(h, |h, m| m.apply(h))
    }

    /// Encrypt or decrypt (the same) with what `answers` fold into.
    fn crypt(&self, answers: &[u32], bytes: &mut [u8]) {
        let h = answers.iter().fold(self.k0, |h, v| self.f(h ^ v));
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

    fn name_of(&self, field: &str) -> String {
        self.names.iter().find(|(f, _)| *f == field).map_or_else(|| field.to_string(), |(_, n)| n.clone())
    }

    /// The report with its fields under their own names again.
    fn canonical(&self, v: Value) -> Value {
        match v {
            Value::Object(o) => Value::Object(
                o.into_iter()
                    .map(|(k, v)| {
                        let name = self.names.iter().find(|(_, n)| *n == k).map_or(k, |(f, _)| f.to_string());
                        (name, self.canonical(v))
                    })
                    .collect::<Map<_, _>>(),
            ),
            Value::Array(a) => Value::Array(a.into_iter().map(|v| self.canonical(v)).collect()),
            other => other,
        }
    }

    /// The report a body carries, under this plan: the canonical fields, or why it cannot be read.
    pub fn open(&self, body: &Value) -> Result<Value, &'static str> {
        let blob = match &self.shape {
            Shape::Field { key, .. } => body.get(key),
            Shape::Slot { index, .. } => body.get(*index),
            Shape::Nest { outer, inner } => body.get(outer).and_then(|o| o.get(inner)),
        };
        let blob = blob.and_then(Value::as_str).ok_or("bad_shape")?;
        let mut bytes = base64::engine::general_purpose::STANDARD.decode(blob).map_err(|_| "bad_answer")?;
        self.crypt(&self.wants(), &mut bytes);
        let report: Value = serde_json::from_slice(&bytes).map_err(|_| "bad_answer")?;
        let report = if report.is_object() { self.canonical(report) } else { return Err("bad_answer") };
        if report["mg"].as_u64() != Some(u64::from(self.magic)) {
            return Err("bad_answer");
        }
        Ok(report)
    }

    /// What the engine and the features in a report say of the browser `ua` names.
    pub fn found(&self, report: &Value, ua: &str) -> Found {
        Found { engine: engine::judge(&self.questions, &report["q"], facts::browser(ua)), features: facts::judge(&self.features, report["fa"].as_u64(), ua) }
    }

    /// Is it what the picture shows (or how often the tones came)?
    pub fn said_right(&self, report: &Value) -> bool {
        !self.secret.is_empty() && report["pa"].as_str() == Some(self.secret.as_str())
    }

    /// What a browser that runs this plan's script sends for `report` (with canonical fields; for tests).
    #[cfg(test)]
    pub fn seal_report(&self, report: &Value, answers: Option<&[u32]>) -> Value {
        fn rename(plan: &Plan, v: &Value) -> Value {
            match v {
                Value::Object(o) => Value::Object(o.iter().map(|(k, v)| (plan.name_of(k), rename(plan, v))).collect()),
                Value::Array(a) => Value::Array(a.iter().map(|v| rename(plan, v)).collect()),
                other => other.clone(),
            }
        }
        let mut report = report.clone();
        report["mg"] = Value::from(self.magic);
        let mut bytes = rename(self, &report).to_string().into_bytes();
        let wants = self.wants();
        self.crypt(answers.unwrap_or(&wants), &mut bytes);
        let blob = Value::from(base64::engine::general_purpose::STANDARD.encode(bytes));
        match &self.shape {
            Shape::Field { key, decoys } => {
                let mut o: Map<String, Value> = decoys.iter().map(|(k, v)| (k.clone(), Value::from(v.clone()))).collect();
                o.insert(key.clone(), blob);
                Value::Object(o)
            }
            Shape::Slot { index, decoys } => {
                let mut a: Vec<Value> = decoys.iter().map(|d| Value::from(d.clone())).collect();
                a.insert(*index, blob);
                Value::Array(a)
            }
            Shape::Nest { outer, inner } => json!({ outer.clone(): { inner.clone(): blob } }),
        }
    }

    /// What a real browser with this User-Agent answers the engine's questions and the features with (for tests).
    #[cfg(test)]
    pub fn right_answers(&self, report: &mut Value, ua: &str) {
        report["q"] = json!(self.questions.iter().map(|q| q.want).collect::<Vec<_>>());
        let mut bits = 0u64;
        for i in 0..self.features.len() {
            let with = facts::judge(&self.features[i..=i], Some(1), ua).1 == 0;
            bits |= u64::from(with) << i;
        }
        report["fa"] = json!(bits);
        report["pa"] = json!(self.secret);
    }
}

/// `$name` and `@"text"` (the way poly.rs writes its puzzles) as the plain JavaScript of js.rs.
fn plain(js: &str) -> String {
    js.replace("@\"", "\"").replace('$', "")
}

fn body_js(shape: &Shape) -> String {
    let text = |s: &str| Value::from(s).to_string();
    match shape {
        Shape::Field { key, decoys } => {
            let mut parts: Vec<String> = decoys.iter().map(|(k, v)| format!("{}: {}", text(k), text(v))).collect();
            parts.insert(parts.len() / 2, format!("{}: b", text(key)));
            format!("x.send(JSON.stringify({{ {} }}));", parts.join(", "))
        }
        Shape::Slot { index, decoys } => {
            let mut parts: Vec<String> = decoys.iter().map(|d| text(d)).collect();
            parts.insert(*index, "b".into());
            format!("x.send(JSON.stringify([{}]));", parts.join(", "))
        }
        Shape::Nest { outer, inner } => format!("x.send(JSON.stringify({{ {}: {{ {}: b }} }}));", text(outer), text(inner)),
    }
}

/// The text of the script before it is compiled.
fn source(plan: &Plan) -> String {
    let questions: Vec<String> = plan.questions.iter().enumerate().map(|(i, q)| format!("function late_q{i}(d, r, w) {{ {} }}", q.js)).collect();
    let names: Vec<String> = (0..plan.questions.len()).map(|i| format!("late_q{i}")).collect();
    STAGE
        .replace("#core\n", &(plain(&plan.core.iter().map(|p| p.js.as_str()).collect::<Vec<_>>().join("\n")) + "\n"))
        .replace("#questions\n", &(questions.join("\n") + "\n"))
        .replace("#names", &names.join(", "))
        .replace("#steps", &plan.steps.join(", "))
        .replace("#mix\n", &(plain(&plan.mix.iter().map(|m| m.js()).collect::<Vec<_>>().join("\n").replace("$M[@\"imul\"]", "imul")) + "\n"))
        .replace("#body\n", &(body_js(&plan.shape) + "\n"))
}

/// A picture's or a sound's bytes under the key the script reads them with (`$data` in natives.js).
fn covered(mut bytes: Vec<u8>, key: u32) -> String {
    let mut k = key | 1;
    for (i, b) in bytes.iter_mut().enumerate() {
        if i & 3 == 0 {
            k ^= k << 13;
            k ^= k >> 17;
            k ^= k << 5;
        }
        *b ^= (k >> ((i & 3) * 8)) as u8;
    }
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A ticket's script, made for one fetch.
pub fn script(plan: &Plan, job: &Job) -> String {
    try_script(plan, job).unwrap_or_else(|e| {
        // (the templates are compiled in the tests: this does not happen)
        tracing::error!("human check: the script could not be made: {e}");
        String::new()
    })
}

fn try_script(plan: &Plan, job: &Job) -> Result<String, String> {
    let program = js::parse(&source(plan))?;
    let num = |v: u32| Expr::Num(f64::from(v));
    let text = |s: &str| Expr::Str(s.into());
    let values: HashMap<&str, Expr> = HashMap::from([
        ("T_sealed", text(job.sealed)),
        ("T_bits", num(u32::from(job.bits))),
        ("T_path", text(job.path)),
        ("T_wait", num(job.wait_ms)),
        ("T_reg", text(&plan.reg)),
        ("T_kind", text(plan.step.kind.name())),
        ("T_magic", num(plan.magic)),
        ("T_k0", num(plan.k0)),
        ("T_g", num(plan.g)),
        ("T_h0", num(plan.folds[0])),
        ("T_h1", num(plan.folds[1])),
        ("T_h2", num(plan.folds[2])),
        ("T_h3", num(plan.folds[3])),
        ("T_facts", Expr::Array(facts::names(&plan.features).map(text).collect())),
    ]);
    // the natives this script uses, in any order; the rest of them stay out
    let mut rng = Rng::fresh("machine");
    let mut natives = vec!["nat_work"];
    let mut data = String::new();
    match plan.step.kind {
        Kind::Picture => {
            natives.push("nat_show");
            data = covered(picture::frames(&mut Rng::fresh("frames"), &plan.secret), plan.opened());
        }
        Kind::Sound => {
            natives.push("nat_play");
            data = covered(picture::sound(&mut Rng::fresh("sound"), &plan.secret), plan.opened());
        }
        _ => {}
    }
    // (the script names both: the one it does not use is not there to be called)
    let absent = ["nat_show", "nat_play"].into_iter().filter(|n| !natives.contains(n)).collect::<Vec<_>>();
    let mut beside: Vec<&str> = NATIVES.split("/*<<*/").nth(1).unwrap_or_default().split("/*>>*/").next().unwrap_or_default().split("/*--*/").collect();
    beside.retain(|part| !absent.iter().any(|n| part.contains(&format!("function ${n}("))) && !(data.is_empty() && part.contains("function $data(")));
    let mut all: Vec<&str> = natives.iter().copied().chain(absent.iter().copied()).collect();
    shuffle(&mut rng, &mut all);
    let holes: String = absent.iter().map(|n| format!("var ${n};\n")).collect();
    let field = |f: &str| plan.name_of(f);
    let made = vm::make(&program, &vm::Outside { values, field: &field, natives: &all }, [plan.opened(), fold(&plan.wants(), plan.folds[2], plan.folds[3])], &mut rng)?;
    let text = format!("(function () {{\n#{{table}}\nvar $W = this;\n{holes}/*<<*/{}/*>>*/\n{}\n}})();", beside.join("/*--*/"), made.js);
    let quoted = |s: &str| format!("\"{s}\"");
    Ok(poly::render(&text, &mut rng)
        .replace("#block", &quoted(&made.block))
        .replace("#data", &quoted(&data))
        .replace("#wide", &picture::WIDE.to_string())
        .replace("#high", &picture::HIGH.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36";

    fn plan(i: u32, kind: Kind) -> Plan {
        Plan::new(&i.to_le_bytes(), Step { kind, ..Step::FIRST }, Load::of(8, kind))
    }

    #[test]
    fn a_step_goes_into_a_nonce_and_out_again() {
        for kind in [Kind::Machine, Kind::Click, Kind::Picture, Kind::Sound] {
            for (moved, clicked) in [(false, false), (true, false), (false, true), (true, true)] {
                let step = Step { kind, round: 2, moved, clicked };
                assert_eq!(Step::of(&format!("{}0123-orule", step.prefix())), Some(step));
            }
        }
        // the nonces of before are not this check's
        for old in ["v0123", "u0123", "wm123", "wj123", ""] {
            assert_eq!(Step::of(old), None);
        }
    }

    #[test]
    fn a_plan_is_made_again_and_only_its_own_answers_open_a_report() {
        for i in 0..30 {
            let p = plan(i, Kind::Machine);
            let q = plan(i, Kind::Machine);
            assert_eq!((p.wants(), &p.tag, &p.reg, p.opened()), (q.wants(), &q.tag, &q.reg, q.opened()));
            let mut report = json!({ "n": 7, "m": "auto", "s": { "ua": UA, "wk": { "ua": UA } }, "ev": { "moves": 3 } });
            p.right_answers(&mut report, UA);
            let body = p.seal_report(&report, None);
            let back = p.open(&body).unwrap();
            assert_eq!((&back["s"]["wk"]["ua"], &back["ev"]["moves"]), (&json!(UA), &json!(3)));
            let found = p.found(&back, UA);
            assert_eq!((found.engine.asked, found.engine.wrong, found.engine.missing), (8, 0, 0));
            assert!(found.features.0 >= 15 && found.features.1 == 0, "{:?}", found.features);
            let mut wrong = p.wants();
            let at = i as usize % wrong.len();
            wrong[at] ^= 1;
            assert_eq!(p.open(&p.seal_report(&report, Some(&wrong))), Err("bad_answer"));
            assert!(plan(i + 1000, Kind::Machine).open(&body).is_err());
        }
    }

    #[test]
    fn every_kind_of_script_is_made_and_says_nothing_of_itself() {
        for kind in [Kind::Machine, Kind::Click, Kind::Picture, Kind::Sound] {
            for i in 0..12 {
                let p = plan(i, kind);
                let job = Job { sealed: "abc.def", bits: 12, path: "/cdn-cgi/challenge-platform/v/x/abc.def", wait_ms: 9000 };
                let (a, b) = (try_script(&p, &job).unwrap(), try_script(&p, &job).unwrap());
                for s in [&a, &b] {
                    for word in ["webdriver", "getBoundingClientRect", "challenge-platform", "abc.def", "isTrusted", "querySelector", "__fcfh", "late_engine", "nat_work", "</", "#data", "#block", "T_sealed"] {
                        assert!(!s.contains(word), "{word} in a script for {kind:?}");
                    }
                    if !p.secret.is_empty() {
                        assert!(!s.contains(&format!("\"{}\"", p.secret)));
                    }
                    let most = if matches!(kind, Kind::Machine | Kind::Click) { 75_000 } else { 170_000 };
                    assert!(s.len() < most, "{kind:?}: {} bytes", s.len());
                }
                // two scripts of one ticket have nothing in common but the few words of JavaScript itself
                let la: std::collections::HashSet<&str> = a.lines().filter(|l| l.len() > 24).collect();
                assert!(b.lines().filter(|l| la.contains(l)).count() <= 1);
            }
        }
    }

    /// `FCF_CHECK_DUMP=dir cargo test dump_checks -- --ignored`: scripts of every kind for real browsers
    /// (scripts/ui/check-browsers.mjs writes what they answer beside them), then
    /// `FCF_CHECK_JUDGE=dir cargo test judge_checks -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn dump_checks() {
        let Ok(dir) = std::env::var("FCF_CHECK_DUMP") else { return };
        std::fs::create_dir_all(&dir).unwrap();
        for i in 0..24u32 {
            let kind = [Kind::Machine, Kind::Click, Kind::Picture, Kind::Sound][i as usize % 4];
            let p = plan(i, kind);
            let sealed = format!("ticket{i}.abcdef");
            let path = p.path("/v", &sealed);
            let js = script(&p, &Job { sealed: &sealed, bits: 14, path: &path, wait_ms: 9000 });
            std::fs::write(format!("{dir}/{i:03}.js"), js).unwrap();
            std::fs::write(format!("{dir}/{i:03}.json"), json!({ "i": i, "kind": kind.name(), "reg": p.reg, "say": p.secret, "path": path }).to_string()).unwrap();
        }
    }

    #[test]
    #[ignore]
    fn judge_checks() {
        let Ok(dir) = std::env::var("FCF_CHECK_JUDGE") else { return };
        let mut files: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|f| f.ok()).map(|f| f.path()).filter(|f| f.to_string_lossy().contains(".answer.")).collect();
        files.sort();
        assert!(!files.is_empty(), "no answers");
        let mut bad = 0;
        for f in files {
            let a: Value = serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap();
            let i = a["i"].as_u64().unwrap() as u32;
            let kind = [Kind::Machine, Kind::Click, Kind::Picture, Kind::Sound][i as usize % 4];
            let p = plan(i, kind);
            let say = match p.open(&a["body"]) {
                Err(code) => {
                    bad += 1;
                    format!("{code}; the page: {}", a["seen"])
                }
                Ok(r) => {
                    let ua = r["s"]["ua"].as_str().unwrap_or_default().to_string();
                    let found = p.found(&r, &ua);
                    let worked = super::super::challenge::work_done(&p.work_text(&format!("ticket{i}.abcdef")), r["n"].as_u64().unwrap_or(0), 14);
                    let right = p.secret.is_empty() || p.said_right(&r);
                    // (Playwright's WebKit is no Safari of its version: its features are only shown)
                    let ok = worked && right && found.engine.wrong + found.engine.missing == 0 && (found.features.1 == 0 || ua.contains("Version/"));
                    bad += u32::from(!ok);
                    format!("{} engine {:?} features {:?} work {worked} said {right} tells {:?} trace {} {}", if ok { "ok" } else { "WRONG" }, found.engine, found.features, trace::judge(&r, ua.contains("Chrome/"), false), r["tr"].as_array().map_or(0, Vec::len), if ok { String::new() } else { r.to_string() })
                }
            };
            println!("{} {kind:?}: {say} ({} ms)", f.file_name().unwrap().to_string_lossy(), a["ms"]);
        }
        assert_eq!(bad, 0, "answers that a browser gave and the edge would not take");
    }
}
