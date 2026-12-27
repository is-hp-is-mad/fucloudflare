// The script the edge puts into a site's pages (src/edge/challenge-host.js and
// challenge-inject.js), run in a page made up here against a made-up edge:
// which checks a visitor is shown, and whether the pass is there when the
// socket needs it. The tickets' own scripts are stood in for (poly-harness.mjs
// and challenge-check.mjs run the real ones).
// usage: node --test scripts/ui/challenge-inject.test.mjs
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";

const dir = new URL("../../src/edge/", import.meta.url);
const SCRIPT = (fs.readFileSync(new URL("challenge-host.js", dir), "utf8") + fs.readFileSync(new URL("challenge-inject.js", dir), "utf8")).replace("__FCF_MARK_CSS__", '""');
const RULE = "r1";
const P = "/cdn-cgi/challenge-platform";
const later = ms => new Promise(r => setTimeout(r, ms));
async function until(what, says) {
  for (let i = 0; i < 400; i++) { if (what()) return; await later(5); }
  assert.fail("never came: " + says);
}

// quiet: how the background check goes ("off": the page passed one lately; "pass"; "held": until
// edge.release(); "click": the browser looks doubtful, it would need a click).
// The rule: a WebSocket to /m2/websockify needs a pass of its own every time.
function open({ quiet = "off", every = true } = {}) {
  const edge = { boxes: 0, pass: 0, clearance: 0, refuse: 0, checks: 0, sockets: [], events: 0, release: () => {}, n: 0, tickets: {} };
  const el = tag => {
    const on = {};
    return {
      tag, className: "", disabled: false, children: [], parentNode: null, textContent: "",
      attrs: {}, setAttribute(n, v) { this.attrs[n] = String(v); }, getAttribute(n) { return n in this.attrs ? this.attrs[n] : null; }, removeAttribute(n) { delete this.attrs[n]; },
      isConnected: true, focus() { edge.focus = this; }, remove() {},
      addEventListener(t, f) { (on[t] = on[t] || []).push(f); },
      fire(t, more) { const e = { stopped: false, preventDefault() { this.stopped = true; }, isTrusted: true, ...more }; (on[t] || []).forEach(f => f(e)); return e; },
      querySelector(sel) { return (this.q = this.q || {})[sel] = this.q[sel] || el(sel); },
      appendChild(c) {
        if (c.tag === "script") { setTimeout(() => serve(c.src), 1); return c; }
        if (c.tag === "div") {
          // the visitor clicks the box as soon as it asks
          edge.boxes++;
          const cb = c.querySelector("#x");
          const t = setInterval(() => { if (cb.attrs["aria-disabled"] !== "true" && edge.clicks !== false && c.ready) { clearInterval(t); edge.press ? edge.press(c, cb) : cb.fire("click"); } }, 2);
        }
        return c;
      },
      removeChild() {},
    };
  };
  const body = el("body");
  const ticket = (c, once) => {
    const key = "k" + ++edge.n;
    edge.tickets[key] = { c, once };
    return { t: key, s: `${P}/s/${key}`, k: key, c, w: 4000, ...(once ? { o: RULE } : {}) };
  };
  // a ticket's own script: works, asks for the click where it must, answers
  const serve = src => {
    const key = src.split("/").pop(), t = edge.tickets[key];
    win.__fcfh(key, ui => {
      const passed = clicked => {
        edge.clearance = Math.max(edge.clearance, clicked ? 2 : 1);
        if (t.once) edge.pass++;
        ui.done({ ok: true });
      };
      const ask = () => {
        if (!ui.mayAsk) { ui.done({ ok: false, code: "click" }); return; }
        ui.ask(() => setTimeout(() => passed(true), 2));
        body.lastBox && (body.lastBox.ready = true);
      };
      if (t.c) return ask();
      const go = () => (quiet === "click" && t.quiet ? ask() : passed(false));
      if (quiet === "held" && t.quiet) edge.release = go; else setTimeout(go, 2);
    });
  };
  const append = body.appendChild.bind(body);
  body.appendChild = c => { if (c.tag === "div") body.lastBox = c; return append(c); };
  const json = (status, o, h = {}) => ({
    ok: status < 400, status, url: "https://a.test/x", headers: { get: n => h[n] || null }, json: async () => o, clone() { return this; },
  });
  const challenged = () => json(403, { challenge: ticket(true, every) }, { "fcf-mitigated": "challenge" });
  const guarded = () => (every ? edge.pass > 0 : edge.clearance === 2);
  class Sock extends EventTarget {
    constructor(url) {
      super();
      edge.sockets.push(this);
      // (the cookies go with it as they are now)
      const good = guarded() && !(edge.refuse-- > 0);
      if (every && edge.pass) edge.pass--;
      setTimeout(() => {
        this.state = good ? "open" : "refused";
        this.dispatchEvent(new Event(this.state === "open" ? "open" : "close"));
      }, 2 + (edge.slow || 0));
    }
  }
  const win = new EventTarget();
  const store = { "fcf-pass": quiet === "off" ? String(Date.now()) : "0" };
  Object.assign(win, {
    WebSocket: Sock,
    XMLHttpRequest: class { send() {} },
    Request: class { constructor(u) { this.url = new URL(String(u), "https://a.test/").href; } clone() { return this; } },
    fetch: async input => {
      const u = String(input.url || input).replace("https://a.test", "");
      await later(1);
      if (u.startsWith(P + "/ticket")) { const t = ticket(false, false); edge.tickets[t.k].quiet = true; return json(200, t); }
      if (u.startsWith(P + "/check")) {
        edge.checks++;
        edge.last = u;
        if (!every && guarded()) return json(200, { ok: true });
        return challenged();
      }
      if (u === "/api/login") { if (!guarded()) return challenged(); if (every) edge.pass--; return json(200, { in: true }); }
      return json(200, {});
    },
  });
  win.window = win;
  win.requestIdleCallback = f => setTimeout(f, 1);
  const ctx = Object.assign(win, {
    document: { readyState: "complete", heard: [], addEventListener(t, f) { this.heard.push(f); }, removeEventListener(t, f) { this.heard = this.heard.filter(x => x !== f); }, get activeElement() { return edge.focus || body; }, body, documentElement: body, head: body, createElement: el, getElementById: () => null },
    navigator: { language: "zh-CN" }, location: { href: "https://a.test/m2/vnc.html", host: "a.test", origin: "https://a.test" },
    sessionStorage: { getItem: k => store[k], setItem: (k, v) => { store[k] = v; } },
    requestAnimationFrame: f => setTimeout(f, 0), setTimeout: (f, ms) => setTimeout(f, ms > 100 && ms < 3000 ? 5 : ms), clearTimeout,
    URL, CustomEvent, Event, Promise, JSON, Date, Number, String, Math, Object, encodeURIComponent,
  });
  win.addEventListener("fcf:passed", () => edge.events++);
  vm.runInContext(SCRIPT, vm.createContext(ctx));
  return { win, edge };
}
const URL_ = "wss://a.test/m2/websockify";
// what a page does on a click: ask, then connect; and what became of the socket
async function connect({ win, edge }) {
  if (!(await win.fcf.ready(URL_))) return "not ready";
  const s = new win.WebSocket(URL_);
  await until(() => s.state, "the socket's fate");
  return s.state;
}

test("one check, one connection", async () => {
  const p = open();
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 1);
  // the next connection is asked for again: that is what the rule says
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 2);
});

test("a check in the background is no pass for a rule that asks every time", async () => {
  const p = open({ quiet: "held" });
  await until(() => p.edge.n === 1 && p.edge.release.toString().includes("passed"), "the background check");
  const done = connect(p);
  await until(() => p.edge.checks === 1, "the page's question");
  await later(20);
  p.edge.release();
  assert.equal(await done, "open");
  assert.equal(p.edge.boxes, 1);
});

test("nor is one that had to be clicked after all: the visitor clicks once", async () => {
  const p = open({ quiet: "click" });
  await later(3);
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 1);
});

test("nor for a rule that asks for a click", async () => {
  const p = open({ quiet: "held", every: false });
  await until(() => p.edge.n === 1 && p.edge.release.toString().includes("passed"), "the background check");
  const done = connect(p);
  await until(() => p.edge.checks === 1, "the page's question");
  await later(20);
  p.edge.release();
  assert.equal(await done, "open");
  assert.equal(p.edge.boxes, 1);
});

test("a pass earned after a refused socket is used by the next click, not asked for again", async () => {
  const p = open();
  p.edge.refuse = 1;
  assert.equal(await connect(p), "refused");
  // the script puts the check in front of the visitor again and says when it is passed
  await until(() => p.edge.events === 2, "fcf:passed");
  assert.equal(p.edge.boxes, 2);
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 2);
  // used: the one after that needs its own
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 3);
});

test("a challenged fetch is settled and sent again, and its pass is spent by it", async () => {
  const p = open();
  const r = await p.win.fetch("/api/login");
  assert.equal(r.status, 200);
  assert.equal(p.edge.boxes, 1);
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 2);
});

test("a pass earned while a socket was being refused is still there for the next one", async () => {
  const p = open();
  // a page that connects again by itself: refused, the check comes up, and another try is under way when it is passed
  p.edge.slow = 60;
  const first = new p.win.WebSocket(URL_);
  assert.equal(await p.win.fcf.ready(URL_), true);
  await until(() => first.state, "the socket's fate");
  assert.equal(first.state, "refused");
  await later(30);
  p.edge.slow = 0;
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 1);
});

test("a pass is used up from the moment a socket is asked for, however slowly it opens", async () => {
  const p = open();
  p.edge.slow = 60;
  assert.equal(await p.win.fcf.ready(URL_), true);
  const one = new p.win.WebSocket(URL_);
  assert.equal(await p.win.fcf.ready(URL_), true);
  const two = new p.win.WebSocket(URL_);
  await until(() => one.state && two.state, "the sockets' fates");
  assert.deepEqual([one.state, two.state, p.edge.boxes], ["open", "open", 2]);
});

test("a request of the page may have used the pass up: a socket asks for its own", async () => {
  const p = open();
  assert.equal(await p.win.fcf.ready("/api/login", { ws: false }), true);
  assert.equal((await p.win.fetch("/api/login")).status, 200);
  assert.equal(p.edge.boxes, 1);
  assert.equal(await connect(p), "open");
  assert.equal(p.edge.boxes, 2);
});

test("a refused socket is named as such when the edge is asked why", async () => {
  const p = open();
  assert.equal(await p.win.fcf.ready(URL_), true);
  assert.ok(!p.edge.last.includes("r=1"), p.edge.last);
  p.edge.refuse = 1;
  new p.win.WebSocket(URL_);
  await until(() => p.edge.checks === 2, "the script's question");
  assert.ok(p.edge.last.endsWith("&r=1"), p.edge.last);
});

test("the box is worked from the keyboard alone, and gives the focus back", async () => {
  const page = open();
  const field = { isConnected: true, focus() { page.edge.focus = field; } };
  page.edge.focus = field;
  page.edge.press = (c, cb) => {
    assert.equal(page.edge.focus, cb, "the box takes the focus as it asks");
    // (a press beside the box took the focus away)
    page.edge.focus = field;
    let stopped = false;
    page.win.document.heard.forEach(f => f({ key: "Tab", preventDefault() { stopped = true; } }));
    assert.equal(stopped, true, "Tab stays with the box: the page behind it is covered");
    assert.equal(page.edge.focus, cb);
    cb.fire("keydown", { key: "a" });
    cb.fire("keydown", { key: "Enter", repeat: true });
    assert.notEqual(cb.attrs["aria-disabled"], "true", "a letter, or a key held down since before, is no answer");
    assert.equal(cb.fire("keydown", { key: "Enter" }).stopped, true);
    assert.equal(cb.attrs["aria-disabled"], "true");
    assert.equal(cb.disabled, false, "the box keeps the focus while the check goes on");
    assert.equal(cb.fire("click").stopped, true, "once is enough");
  };
  assert.equal(await connect(page), "open");
  assert.equal(page.edge.focus, field);
  assert.equal(page.win.document.heard.length, 0, "the page has its Tab key back");
});
