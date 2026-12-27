// The human check's script, as the edge writes it (see mod.rs). A browser
// never sees this text: it becomes the bytes of a machine made anew for
// every fetch (vm.rs).
//
// - plain JavaScript, the part of it that js.rs reads;
// - `T_name` is a value of the ticket, `K("name")` a field of the report under a name of the ticket's own;
// - `nat_name(…)` is a function that stays JavaScript beside the machine (natives.js), where speed counts;
// - `UNLOCK(a, b)` opens what is declared as `late_…`: until the ticket's first questions
//   are answered, nothing after them can be read, let alone run;
// - #core, #questions, #steps, #mix, #body: code made for the ticket.

var D = document, N = navigator, P = performance, t0 = P.now();
var moves = 0, dist = 0, lastX = -1, lastY = -1, keys = 0, touches = 0, scrolls = 0, trace = [];
var ui = null, frame = null;

function now() { return P.now(); }

// what a person leaves behind: pointer movement, touches, keys, scrolling (what it means is the edge's to say: trace.rs)
function moved(e) {
  if (!e.isTrusted) return;
  var x = e.clientX, y = e.clientY;
  // a move that goes nowhere (some browsers send them as the page changes under a still pointer) is no move
  if (x === lastX && y === lastY) return;
  moves++;
  if (lastX >= 0) dist += Math.hypot(x - lastX, y - lastY);
  lastX = x; lastY = y;
  trace.push([Math.round((now() - t0) * 10), Math.round(x), Math.round(y)]);
  if (trace.length > 48) trace.shift();
}

function rm(e) { if (e && e.parentNode) e.parentNode.removeChild(e); }

function mk(d, p, css) {
  var e = d.createElement("div");
  e.style.cssText = "display:block;margin:0;padding:0;border:0 solid;box-sizing:content-box;float:none;position:static;min-width:0;max-width:none;zoom:1;" + css;
  p.appendChild(e);
  return e;
}
function wide(e) { return e.getBoundingClientRect().width; }
function tall(e) { return e.getBoundingClientRect().height; }
function wd(e) { return Math.round(wide(e)); }

function fnv(t) {
  var h = 0x811c9dc5, i;
  for (i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = imul(h, 0x01000193); }
  return h >>> 0;
}

// the questions are worked on in a blank frame of their own, out of sight, where the site's style sheets and zoom cannot change them
function open() {
  var host = D.body || D.documentElement, imp = "!important;", f, m;
  try {
    f = D.createElement("iframe");
    f.setAttribute("aria-hidden", "true"); f.tabIndex = -1;
    f.style.cssText = "position:fixed" + imp + "left:-10000px" + imp + "top:0" + imp + "width:400px" + imp + "height:200px" + imp + "border:0" + imp + "display:block" + imp + "pointer-events:none" + imp;
    host.appendChild(f);
    if (f.contentDocument && f.contentDocument.body) return { f: f, d: f.contentDocument, r: f.contentDocument.body, w: f.contentWindow };
  } catch (e) {}
  rm(f);
  // no frame (or none that can be reached): a box of our own on the page, for the first questions only
  f = D.createElement("fcf-probe");
  f.style.cssText = "position:fixed" + imp + "left:-10000px" + imp + "top:0" + imp + "visibility:hidden" + imp + "display:block" + imp;
  host.appendChild(f);
  m = f.attachShadow ? f.attachShadow({ mode: "closed" }) : f;
  return { f: f, d: D, r: m, w: null };
}

// the first questions: what they come to opens the rest
function core(d, r) {
  var o = [], x, y, z, i, s, p, c, M = Math, W = window;
  #core
  return o;
}
function fold(v, h, g) {
  for (var i = 0; i < v.length; i++) { h = imul(h ^ v[i], g); h = (h ^ h >>> 15) >>> 0; }
  return h;
}

function late_native(f) {
  try {
    return typeof f === "function" && new RegExp("\\{\\s*\\[native code\\]\\s*\\}\\s*$").test(Function.prototype.toString.call(f));
  } catch (e) { return false; }
}

// the environment, the way automation gives itself away
function late_environment(next) {
  var s = sig;
  function get(k, f) { try { s[k] = f(); } catch (e) { s[k] = null; } }
  get(K("wd"), function () { return N.webdriver === true; });
  get(K("auto"), function () {
    var found = [], i, keys, re, names = ["__playwright__binding__", "__pwInitScripts", "_phantom", "callPhantom", "__nightmare", "domAutomation",
      "domAutomationController", "_selenium", "__selenium_unwrapped", "__webdriver_evaluate", "__driver_evaluate", "__webdriver_script_fn",
      "__fxdriver_unwrapped", "_Selenium_IDE_Recorder", "__lastWatirAlert", "Cypress", "__puppeteer_evaluation_script__"];
    for (i = 0; i < names.length; i++) if (names[i] in window) found.push(names[i]);
    keys = Object.getOwnPropertyNames(window).concat(Object.getOwnPropertyNames(D)); re = new RegExp("^\\$?cdc_|^\\$wdc_|^__webdriver", "i");
    for (i = 0; i < keys.length; i++) if (re.test(keys[i])) found.push(keys[i]);
    return found.slice(0, 8);
  });
  get(K("ua"), function () { return N.userAgent; });
  get(K("uad"), function () {
    var u = N.userAgentData, o = {};
    if (!u) return null;
    o[K("m")] = !!u.mobile; o[K("p")] = u.platform || "";
    o[K("b")] = (u.brands || []).map(function (x) { return x.brand; }).slice(0, 4);
    return o;
  });
  get(K("langs"), function () { return (N.languages || []).length; });
  get(K("plug"), function () { return N.plugins ? N.plugins.length : -1; });
  get(K("hc"), function () { return N.hardwareConcurrency || 0; });
  get(K("scr"), function () { var c = window.screen; return [c.width, c.height, c.availWidth, c.availHeight, c.colorDepth]; });
  get(K("win"), function () { return [window.innerWidth, window.innerHeight, window.outerWidth, window.outerHeight]; });
  get(K("tz"), function () { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; });
  get(K("touch"), function () { return N.maxTouchPoints || 0; });
  get(K("chrome"), function () { var c = window.chrome; return typeof c === "object" && c !== null; });
  get(K("own"), function () { return Object.getOwnPropertyNames(N).length; });
  get(K("wdp"), function () { var d = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver"); return d ? late_native(d.get) : null; });
  get(K("nat"), function () {
    var pm = N.permissions, lg = N.__lookupGetter__, bad = 0, i;
    var list = [Function.prototype.toString, HTMLCanvasElement.prototype.toDataURL, pm && pm.query, Element.prototype.getBoundingClientRect, Date.prototype.getTimezoneOffset,
      lg && Navigator.prototype.__lookupGetter__("languages"), Document.prototype.elementFromPoint, Element.prototype.animate, Element.prototype.attachShadow, HTMLCanvasElement.prototype.getContext];
    for (i = 0; i < list.length; i++) if (list[i] && !late_native(list[i])) bad++;
    return bad;
  });
  get(K("gl"), function () {
    var c = D.createElement("canvas"), x = c.getContext("webgl") || c.getContext("experimental-webgl"), e;
    if (!x) return "";
    e = x.getExtension("WEBGL_debug_renderer_info");
    return e ? x.getParameter(e.UNMASKED_VENDOR_WEBGL) + " / " + x.getParameter(e.UNMASKED_RENDERER_WEBGL) : String(x.getParameter(x.RENDERER));
  });
  get(K("cdp"), function () {
    // a debugger protocol client (what drives headless browsers) asks for the stack of what is logged
    var hit = false, e = new Error("");
    Object.defineProperty(e, "stack", { configurable: true, get: function () { hit = true; return ""; } });
    console.debug(e);
    return hit;
  });
  get(K("notif"), function () { var c = window.Notification; return typeof c === "undefined" ? null : c.permission; });
  // which engine runs this, whatever the User-Agent says: how it words an error, how it prints a native function
  get(K("eng"), function () {
    var z = null, m;
    try { z.f(); } catch (e) {
      m = String(e && e.message);
      return new RegExp("Cannot read propert").test(m) ? "v8" : new RegExp("null is not an object").test(m) ? "jsc" : new RegExp("null has no properties|is null").test(m) ? "sm" : "";
    }
    return "";
  });
  get(K("evl"), function () { return window.eval.toString().length; });
  get(K("plat"), function () { return N.platform || ""; });
  get(K("l0"), function () { return N.language || ""; });
  get(K("dpr"), function () { return window.devicePixelRatio || 0; });
  get(K("mem"), function () { return N.deviceMemory || 0; });
  get(K("cnv"), function () {
    // the same drawing twice: anti-detect browsers add noise, so the two differ
    function draw() {
      var c = D.createElement("canvas"), x, g;
      c.width = 220; c.height = 40;
      x = c.getContext("2d");
      if (!x) return "";
      g = x.createLinearGradient(0, 0, 220, 0); g.addColorStop(0, "#c46849"); g.addColorStop(1, "#2f7a52");
      x.fillStyle = g; x.fillRect(0, 0, 220, 40); x.fillStyle = "#111"; x.font = "16px Arial"; x.fillText("fucf 人机 😀 Wj", 6, 26);
      return c.toDataURL();
    }
    var a = draw();
    return a === "" ? null : a === draw();
  });
  // the blank frame's navigator: spoofing scripts tend to patch only the top window
  get(K("ifr"), function () {
    if (!frame.w) return null;
    s[K("ifwd")] = frame.w.navigator.webdriver === true;
    return frame.w.navigator.userAgent;
  });
  next();
}

// what takes a moment: a worker's view of the browser, the media devices it has, what it says of notifications
function late_moments(next) {
  var left = 3, over = false, s = sig, U = window.URL, url, wk;
  function one() { left--; if (left === 0 && !over) { over = true; next(); } }
  setTimeout(function () { if (!over) { over = true; next(); } }, 900);
  try {
    url = U.createObjectURL(new Blob(["var n=navigator;postMessage(JSON.stringify([n.userAgent,n.hardwareConcurrency||0,n.platform||'',(n.languages||[]).length,n.webdriver===true]))"], { type: "text/javascript" }));
    wk = new Worker(url);
    wk.onmessage = function (e) {
      var a, o = {};
      try {
        a = JSON.parse(String(e.data));
        o[K("ua")] = a[0]; o[K("hc")] = a[1]; o[K("plat")] = a[2]; o[K("langs")] = a[3]; o[K("wd")] = a[4];
        s[K("wk")] = o;
      } catch (x) {}
      wk.terminate(); U.revokeObjectURL(url); one();
    };
    wk.onerror = function () { one(); };
  } catch (e) { one(); }
  try { N.mediaDevices.enumerateDevices().then(function (d) { s[K("dev")] = d.length; one(); }, one); } catch (e) { one(); }
  // headless browsers deny notifications while claiming that they would ask
  try { N.permissions.query({ name: "notifications" }).then(function (p) { s[K("perm")] = p.state; one(); }, one); } catch (e) { one(); }
}

// what the engine is asked (engine.rs), and what it has (facts.rs)
#questions
function late_engine(next) {
  var list = [#names], out = [], i, v, r = frame.r;
  for (i = 0; i < list.length; i++) {
    v = null;
    if (frame.w) {
      try { v = Math.round(list[i](frame.d, r, frame.w)); } catch (e) {}
      while (r.firstChild) r.removeChild(r.firstChild);
    }
    out.push(typeof v === "number" && v === v ? v : null);
  }
  answers = out;
  next();
}
function late_facts(next) {
  var list = T_facts, v = 0, i, n, o, w = frame.w;
  if (w) {
    for (i = 0; i < list.length; i++) {
      try {
        n = list[i].split(":"); o = w;
        if (n.length === 1) { n = list[i].split("."); if (n.length === 2) { o = w[n[0]]; o = o && (o.prototype || o); } } else o = w[n[0]];
        if (o && n[n.length - 1] in o) v += Math.pow(2, i);
      } catch (e) {}
    }
    has = v;
  }
  next();
}
// the work's text ends in what the first questions came to: it cannot be begun before
function late_work(next) {
  nat_work(T_sealed + ":" + opened.toString(16) + ":", T_bits, function (n, ms) { sol = n; solMs = ms; next(); });
}

function late_mix(h) {
  #mix
  return h;
}
function late_seal(text, v) {
  var b = new TextEncoder().encode(text), out = "", w = 0, h = T_k0, i;
  for (i = 0; i < v.length; i++) h = late_mix((h ^ v[i]) >>> 0);
  for (i = 0; i < b.length; i++) {
    if ((i & 3) === 0) w = late_mix((h + imul((i >>> 2) + 1, T_g)) >>> 0);
    out += String.fromCharCode(b[i] ^ (w >>> (i & 3) * 8 & 255));
  }
  return btoa(out);
}

function late_send(mode, more) {
  var o = {}, ev = {}, x = new XMLHttpRequest(), b;
  ev[K("moves")] = moves; ev[K("dist")] = Math.round(dist); ev[K("keys")] = keys; ev[K("touch")] = touches; ev[K("scroll")] = scrolls; ev[K("age")] = Math.round(now() - t0);
  o[K("n")] = sol; o[K("m")] = mode; o[K("ms")] = Math.round(solMs); o[K("s")] = sig; o[K("ev")] = ev; o[K("mg")] = T_magic;
  o[K("q")] = answers; o[K("fa")] = has; o[K("tr")] = trace; o[K("c")] = null;
  if (more) more(o);
  x.open("POST", T_path);
  x.onload = function () { var r = null; try { r = JSON.parse(x.responseText); } catch (e) {} late_answered(r); };
  x.onerror = function () { late_answered({ code: "network" }); };
  x.ontimeout = x.onerror;
  x.setRequestHeader("content-type", "application/json");
  x.timeout = T_wait;
  b = late_seal(JSON.stringify(o), coreAnswers);
  #body
}
function late_answered(r) {
  if (!r || typeof r !== "object") r = {};
  if (typeof r.more === "string") { ui.next(r.more, r.k); return; }
  ui.done(r);
}

// the press behind a click: how long the button was held, where it landed, and where on the screen that was;
// a click from the keyboard or a screen reader has no press
function late_watch(el) {
  el.addEventListener("pointerdown", function (e) {
    var t = e.target, r, abs = Math.abs;
    if (!e.isTrusted) return;
    press = { at: now(), up: 0, mid: false, so: [Math.round(e.screenX - e.clientX), Math.round(e.screenY - e.clientY)] };
    r = t && t.getBoundingClientRect ? t.getBoundingClientRect() : null;
    press.mid = !!r && r.width > 4 && r.height > 4 && abs(e.clientX - (r.left + r.width / 2)) < 0.5 && abs(e.clientY - (r.top + r.height / 2)) < 0.5;
  }, true);
  el.addEventListener("pointerup", function (e) { if (e.isTrusted && press) press.up = now(); }, true);
}
function late_click(e, shown) {
  var t = now(), p = press && press.up && t - press.at < 3000 ? press : null, o = {};
  o[K("trusted")] = e.isTrusted; o[K("dt")] = Math.round(t - shown); o[K("detail")] = e.detail; o[K("pt")] = e.pointerType || "";
  o[K("x")] = Math.round(e.offsetX || 0); o[K("y")] = Math.round(e.offsetY || 0);
  o[K("hold")] = p ? Math.round(p.up - p.at) : -1; o[K("ctr")] = p ? p.mid : false;
  return [o, p ? p.so : null];
}

// run the steps one after the other, then what waits for them
function late_steps(then) {
  var list = [#steps], i = 0;
  function next() {
    if (i < list.length) { i++; list[i - 1](next); return; }
    rm(frame.f);
    then();
  }
  next();
}

// ---- what this script is for ----

function late_machine() { late_steps(function () { late_send("auto", null); }); }

// the box to click is there at once; the click goes out when the steps are done too
function late_box() {
  var click = null, ready = false, shown = now(), el;
  function go() { if (click && ready) late_send("click", function (o) { o[K("c")] = click[0]; o[K("so")] = click[1]; }); }
  if (!ui.mayAsk) { rm(frame.f); ui.done({ ok: false, code: "click" }); return; }
  el = ui.ask(function (e) {
    if (click) return;
    click = late_click(e, shown);
    ui.state("verifying");
    go();
  });
  if (el) late_watch(el);
  late_steps(function () { ready = true; go(); });
}

// something to look at, or to listen to (picture.rs), under the box
function late_puzzle() {
  var zh = new RegExp("^zh", "i").test(N.language || ""), sound = T_kind === "sound", el, box, canvas, input, ok, other, ready = false, said = null, sent = false, stop = null, line = "margin:0;font:inherit;font-size:14px;line-height:1.5;color:inherit;";
  function add(tag, p, css, text) { var e = D.createElement(tag); e.style.cssText = css; if (text) e.textContent = text; p.appendChild(e); return e; }
  function go() { if (said !== null && ready && !sent) { sent = true; late_send(said === "other" ? "other" : "said", function (o) { o[K("pa")] = said; }); } }
  function say(v) {
    if (said !== null) return;
    said = v;
    if (stop) stop();
    rm(box);
    ui.state("verifying");
    go();
  }
  if (!ui.mayAsk) { rm(frame.f); ui.done({ ok: false, code: "click" }); return; }
  el = ui.ask(function () { if (input) input.focus(); });
  ui.state("verifying");
  box = D.createElement("div");
  box.setAttribute("role", "group");
  box.style.cssText = "display:flex;flex-direction:column;gap:8px;box-sizing:border-box;width:100%;max-width:304px;padding:10px 0 2px;text-align:start;color:inherit;font:inherit;";
  if (el && el.parentNode) el.parentNode.insertBefore(box, el.nextSibling); else D.body.appendChild(box);
  if (sound) {
    add("p", box, line, zh ? "播放后分三组，每组有高音和低音。数一数每组高音响了几声，把三个数字依次填进来" : "You will hear three groups of tones. Count the high tones in each group and enter the three numbers.");
    ok = add("button", box, "font:inherit;font-size:14px;padding:7px 12px;border:1px solid currentColor;border-radius:8px;background:transparent;color:inherit;cursor:pointer;", zh ? "播放声音" : "Play the sound");
    ok.type = "button";
    ok.addEventListener("click", function (e) { e.preventDefault(); if (stop) stop(); stop = nat_play(opened); input.focus(); });
  } else {
    add("p", box, line, zh ? "点阵里有三个数字，它们的点和周围的点往相反方向走。把这三个数字填进来" : "Three digits are hidden in the dots: theirs move the other way. Enter the three digits.");
    canvas = add("canvas", box, "display:block;width:100%;image-rendering:pixelated;border-radius:8px;", "");
    canvas.setAttribute("role", "img");
    canvas.setAttribute("aria-label", zh ? "移动的点组成的三个数字，看不到可以改用声音" : "Three digits made of moving dots. If you cannot see them, use the sound instead.");
    stop = nat_show(canvas, opened);
  }
  el = add("form", box, "display:flex;gap:8px;margin:0;", "");
  input = add("input", el, "all:revert;flex:1;min-width:0;box-sizing:border-box;font:inherit;font-size:16px;letter-spacing:.3em;padding:7px 10px;border:1px solid currentColor;border-radius:8px;background:transparent;color:inherit;", "");
  input.type = "text"; input.inputMode = "numeric"; input.autocomplete = "off"; input.maxLength = 3;
  input.setAttribute("aria-label", zh ? "三个数字" : "Three digits");
  ok = add("button", el, "font:inherit;font-size:14px;padding:7px 14px;border:1px solid currentColor;border-radius:8px;background:transparent;color:inherit;cursor:pointer;", zh ? "确定" : "OK");
  ok.type = "submit";
  el.addEventListener("submit", function (e) {
    var v = input.value.split(" ").join("");
    e.preventDefault(); e.stopPropagation();
    if (v.length === 3) say(v); else input.focus();
  });
  other = add("button", box, "align-self:flex-start;font:inherit;font-size:13px;padding:2px 0;border:0;background:transparent;color:inherit;text-decoration:underline;cursor:pointer;", sound ? (zh ? "改看图" : "Use the picture instead") : zh ? "看不清，改听声音" : "Use a sound instead");
  other.type = "button";
  other.addEventListener("click", function (e) { e.preventDefault(); say("other"); });
  try { input.focus({ preventScroll: true }); } catch (e) {}
  late_steps(function () { ready = true; go(); });
}

function late_start() {
  if (T_kind === "machine") late_machine();
  else if (T_kind === "click") late_box();
  else late_puzzle();
}

// ---- from the page ----

var sig = {}, answers = null, has = null, sol = 0, solMs = 0, press = null, coreAnswers = null, opened = 0, quiet = { passive: true };
addEventListener("pointermove", moved, quiet);
addEventListener("touchstart", function (e) { if (e.isTrusted) touches++; }, quiet);
addEventListener("keydown", function (e) { if (e.isTrusted) keys++; });
addEventListener("scroll", function () { scrolls++; }, quiet);
if (typeof window.__fcfh === "function") {
  window.__fcfh(T_reg, function (u) {
    var c;
    ui = u;
    frame = open();
    try { c = core(frame.d, frame.r); } catch (e) { c = []; }
    coreAnswers = c;
    opened = fold(c, T_h0, T_h1);
    UNLOCK(opened, fold(c, T_h2, T_h3));
    try { late_start(); } catch (e) { rm(frame.f); ui.done({ ok: false, code: "script" }); }
  });
}
