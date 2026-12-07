// Runs the human check's generated scripts (see src/edge/poly.rs) in a page
// made up here: a DOM with just enough of a layout engine for the puzzles
// (blocks, padding, borders, box-sizing, flex, grid, calc(), absolute
// placement, the selectors the puzzles use). Real browsers are checked in CI
// (challenge-check.mjs); this checks every kind of puzzle and the cipher
// without one, and prints what each script sends.
// usage: node poly-harness.mjs <dir with N.js and N.json>  → one JSON line per script
import fs from "node:fs";
import vm from "node:vm";

const dir = process.argv[2];

function parseStyle(text) {
  const s = {};
  for (const decl of String(text || "").split(";")) {
    const i = decl.indexOf(":");
    if (i < 0) continue;
    s[decl.slice(0, i).trim().toLowerCase()] = decl.slice(i + 1).replace(/!important/g, "").trim();
  }
  return s;
}
const px = v => (v === undefined ? 0 : parseFloat(v) || 0);
function sides(v) {
  const p = String(v || "0").split(/\s+/).map(px);
  if (p.length === 1) return [p[0], p[0], p[0], p[0]];
  if (p.length === 2) return [p[0], p[1], p[0], p[1]];
  if (p.length === 3) return [p[0], p[1], p[2], p[1]];
  return p;
}
// left/right of margin, padding and border, from shorthands and longhands
function box(st) {
  const m = sides(st.margin), p = sides(st.padding), b = sides(st["border-width"] || "0");
  if (st["border"] && /^\d/.test(st["border"]) && !st["border-width"]) { const w = px(st["border"]); b.fill(w); }
  const ml = st["margin-left"] !== undefined ? px(st["margin-left"]) : m[3], mr = st["margin-right"] !== undefined ? px(st["margin-right"]) : m[1];
  const pl = st["padding-left"] !== undefined ? px(st["padding-left"]) : p[3], pr = st["padding-right"] !== undefined ? px(st["padding-right"]) : p[1];
  return { ml, mr, pl, pr, bl: b[3], br: b[1] };
}

class Node_ {
  constructor(doc, tag) { this.ownerDocument = doc; this.tagName = tag.toUpperCase(); this.localName = tag; this.children = []; this.parentNode = null; this.attrs = {}; const self = this; this.style = { cssText: "", setProperty() {} }; this.tabIndex = 0; this.listeners = {}; }
  get childNodes() { return this.children; }
  appendChild(c) { if (c.parentNode) c.parentNode.removeChild(c); c.parentNode = this; this.children.push(c); return c; }
  removeChild(c) { this.children = this.children.filter(x => x !== c); c.parentNode = null; return c; }
  remove() { if (this.parentNode) this.parentNode.removeChild(this); }
  setAttribute(k, v) { this.attrs[k] = String(v); }
  getAttribute(k) { return k in this.attrs ? this.attrs[k] : null; }
  addEventListener(t, f) { (this.listeners[t] = this.listeners[t] || []).push(f); }
  attachShadow() { return this; }
  querySelectorAll(sel) { return matchAll(this, sel); }
  querySelector(sel) { return matchAll(this, sel)[0] || null; }
  get contentDocument() { if (this.localName !== "iframe") return undefined; if (!this._doc) this._doc = makeDocument(); return this._doc; }
  get contentWindow() { return this.localName === "iframe" ? { navigator: this.ownerDocument.defaultView.navigator } : undefined; }
  getBoundingClientRect() { const w = width(this); return { width: w, height: 10, left: 0, top: 0, right: w, bottom: 10 }; }
}

// border-box width
function width(el) {
  const st = parseStyle(el.style.cssText), b = box(st);
  const parent = el.parentNode;
  const pst = parent && parent.style ? parseStyle(parent.style.cssText) : {};
  const pad = b.pl + b.pr + b.bl + b.br;
  const borderBox = st["box-sizing"] === "border-box";
  if (!parent || !parent.style) return 400;
  const pcontent = contentWidth(parent);
  if (pst.display === "flex") {
    const sibs = parent.children;
    let margins = 0;
    for (const s of sibs) { const sb = box(parseStyle(s.style.cssText)); margins += sb.ml + sb.mr; }
    return (pcontent - margins) / sibs.length;
  }
  if (pst.display === "grid") {
    const cols = (pst["grid-template-columns"] || "").split(/\s+/);
    const fixed = cols.filter(c => c.endsWith("px")).reduce((a, c) => a + px(c), 0);
    const i = parent.children.indexOf(el) % cols.length;
    return cols[i].endsWith("fr") ? pcontent - fixed : px(cols[i]);
  }
  if (st.position === "absolute" && st.left !== undefined && st.right !== undefined && !st.width) {
    const pb = box(pst);
    return pcontent + pb.pl + pb.pr - px(st.left) - px(st.right);
  }
  if (st.width && st.width !== "auto") {
    let w;
    const calc = /^calc\(\s*([\d.]+)%\s*\+\s*([\d.]+)px\s*\)$/.exec(st.width);
    if (calc) w = pcontent * parseFloat(calc[1]) / 100 + parseFloat(calc[2]);
    else w = px(st.width);
    return borderBox ? w : w + pad;
  }
  return pcontent - b.ml - b.mr;
}
function contentWidth(el) {
  if (!el.parentNode || !el.style) return 400;
  const st = parseStyle(el.style.cssText), b = box(st);
  return width(el) - b.pl - b.pr - b.bl - b.br;
}

// the selectors the puzzles use
function matches(el, sel) {
  const attr = /^\[data-k="(\d+)"\]$/;
  let m;
  if ((m = /^(\w+):nth-child\((\d+)n\+(\d+)\)$/.exec(sel))) {
    const pos = el.parentNode.children.indexOf(el) + 1, step = +m[2], first = +m[3];
    return el.localName === m[1] && pos >= first && (pos - first) % step === 0;
  }
  if ((m = /^:not\((\w+)\)(.*)$/.exec(sel))) return el.localName !== m[1] && matches(el, m[2]);
  if ((m = /^(\w+) \+ (\w+)$/.exec(sel))) {
    const sibs = el.parentNode.children, i = sibs.indexOf(el);
    return i > 0 && sibs[i - 1].localName === m[1] && el.localName === m[2];
  }
  if ((m = attr.exec(sel))) return el.getAttribute("data-k") === m[1];
  return el.localName === sel;
}
function matchAll(root, sel) {
  const out = [];
  const walk = n => { for (const c of n.children) { if (matches(c, sel)) out.push(c); walk(c); } };
  walk(root);
  return out;
}

let win;
function makeDocument() {
  const doc = { defaultView: win };
  doc.createElement = tag => new Node_(doc, tag);
  doc.documentElement = new Node_(doc, "html");
  doc.body = doc.documentElement.appendChild(new Node_(doc, "body"));
  doc.getElementById = () => null;
  return doc;
}

const results = [];
const files = fs.readdirSync(dir).filter(f => f.endsWith(".js")).sort();
for (const f of files) {
  const meta = JSON.parse(fs.readFileSync(`${dir}/${f.replace(/\.js$/, ".json")}`, "utf8"));
  const code = fs.readFileSync(`${dir}/${f}`, "utf8");
  const sent = [];
  let finished;
  const done = new Promise(r => { finished = r; });
  const timers = [];
  win = {
    Math, JSON, String, Number, Object, Array, RegExp, Function, Error, Date, Promise, Uint32Array, Int32Array, TextEncoder,
    parseInt, encodeURIComponent, Intl, console: { debug() {}, log() {} },
    btoa: s => Buffer.from(s, "latin1").toString("base64"),
    setTimeout: (fn, ms) => { const t = setTimeout(fn, Math.min(ms || 0, 50)); timers.push(t); return t; },
    performance, navigator: { userAgent: "harness", languages: ["en"], hardwareConcurrency: 4, platform: "Linux x86_64", language: "en" },
    Navigator: function () {}, Element: function () {}, HTMLCanvasElement: function () {},
    screen: { width: 1, height: 1, availWidth: 1, availHeight: 1, colorDepth: 24 },
    innerWidth: 1, innerHeight: 1, outerWidth: 1, outerHeight: 1, devicePixelRatio: 1,
    addEventListener() {},
    XMLHttpRequest: function () {
      const x = this;
      x.headers = {};
      x.open = (m, u) => { x.method = m; x.url = u; };
      x.setRequestHeader = (k, v) => { x.headers[k.toLowerCase()] = v; };
      x.send = body => {
        sent.push({ url: x.url, headers: x.headers, body: JSON.parse(body) });
        x.responseText = JSON.stringify({ ok: true });
        setTimeout(() => x.onload(), 0);
      };
    },
  };
  win.Navigator.prototype = {};
  win.Element.prototype = { getBoundingClientRect() {} };
  win.HTMLCanvasElement.prototype = { toDataURL() {} };
  win.window = win;
  win.document = makeDocument();
  win.__out = v => finished({ values: v });
  win.__fcfh = (key, run) => {
    if (key !== meta.reg) { finished({ error: "registered as " + key }); return; }
    run({
      mayAsk: true,
      state() {},
      ask(onClick) { const el = win.document.createElement("label"); setTimeout(() => onClick({ isTrusted: true, detail: 1, pointerType: "mouse", offsetX: 3, offsetY: 4 }), 5); return el; },
      done(r) { finished({ result: r }); },
      next(url, k) { finished({ next: url, key: k }); },
    });
  };
  const ctx = vm.createContext(win);
  try {
    vm.runInContext(code, ctx, { filename: f, timeout: 5000 });
  } catch (e) {
    finished({ error: String(e && e.stack || e) });
  }
  let guard;
  const out = await Promise.race([done, new Promise(r => { guard = setTimeout(() => r({ error: "timeout" }), 20000); })]);
  clearTimeout(guard);
  timers.forEach(clearTimeout);
  results.push({ file: f, seed: meta.seed, ...out, sent });
}
for (const r of results) console.log(JSON.stringify(r));
