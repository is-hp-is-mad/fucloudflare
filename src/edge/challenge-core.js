(function () {
  "use strict";
  var t0 = performance.now();

  // what a person leaves behind: pointer movement, touches, keys, scrolling
  var ev = { moves: 0, dist: 0, lx: -1, ly: -1, first: 0, keys: 0, touch: 0, scroll: 0, turns: 0, px: 0, py: 0 };
  function moved(e) {
    if (!e.isTrusted) return;
    ev.moves++;
    if (!ev.first) ev.first = performance.now() - t0;
    if (ev.lx >= 0) {
      var dx = e.clientX - ev.lx, dy = e.clientY - ev.ly;
      ev.dist += Math.hypot(dx, dy);
      // a hand never moves along a ruler: count the bends
      if (Math.abs(dx * ev.py - dy * ev.px) > 0.5 * Math.hypot(dx, dy) * Math.hypot(ev.px, ev.py) * 0.05) ev.turns++;
      ev.px = dx; ev.py = dy;
    }
    ev.lx = e.clientX; ev.ly = e.clientY;
  }
  addEventListener("pointermove", moved, { passive: true });
  addEventListener("touchstart", function (e) { if (e.isTrusted) ev.touch++; }, { passive: true });
  addEventListener("keydown", function (e) { if (e.isTrusted) ev.keys++; });
  addEventListener("scroll", function () { ev.scroll++; }, { passive: true });
  function events() {
    return { moves: ev.moves, dist: Math.round(ev.dist), first: Math.round(ev.first), keys: ev.keys, touch: ev.touch, scroll: ev.scroll,
      age: Math.round(performance.now() - t0), lin: ev.moves > 12 && ev.turns === 0 };
  }

  // proof of work: sha256(ticket + ":" + n) with cfg.b leading zero bits
  var K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
  var X = new Uint32Array(64);
  function block(H, W, o) {
    var i;
    for (i = 0; i < 16; i++) X[i] = W[o + i];
    for (i = 16; i < 64; i++) {
      var p = X[i - 15], q = X[i - 2];
      X[i] = (X[i - 16] + ((p >>> 7 | p << 25) ^ (p >>> 18 | p << 14) ^ (p >>> 3)) + X[i - 7] + ((q >>> 17 | q << 15) ^ (q >>> 19 | q << 13) ^ (q >>> 10))) | 0;
    }
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
    for (i = 0; i < 64; i++) {
      var t1 = (h + ((e >>> 6 | e << 26) ^ (e >>> 11 | e << 21) ^ (e >>> 25 | e << 7)) + ((e & f) ^ (~e & g)) + K[i] + X[i]) | 0;
      var t2 = (((a >>> 2 | a << 30) ^ (a >>> 13 | a << 19) ^ (a >>> 22 | a << 10)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  function zeros(H) {
    var n = 0;
    for (var i = 0; i < 8; i++) { var z = Math.clz32(H[i]); n += z; if (z < 32) break; }
    return n;
  }
  // sha256(prefix + digits(n)) with the prefix's whole blocks hashed once
  function hasher(text) {
    var pre = new TextEncoder().encode(text), full = pre.length & ~63, mid = new Int32Array([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]);
    var W = new Uint32Array(32), H = new Int32Array(8), tail = pre.subarray(full), i;
    var head = new Uint32Array(16);
    for (i = 0; i < full; i += 64) {
      for (var j = 0; j < 16; j++) head[j] = (pre[i + 4 * j] << 24 | pre[i + 4 * j + 1] << 16 | pre[i + 4 * j + 2] << 8 | pre[i + 4 * j + 3]) >>> 0;
      block(mid, head, 0);
    }
    return function (n) {
      var s = String(n), l = tail.length + s.length, w = l + 9 > 64 ? 32 : 16, k;
      for (k = 0; k < 32; k++) W[k] = 0;
      for (k = 0; k < tail.length; k++) W[k >> 2] |= tail[k] << (24 - (k & 3) * 8);
      for (var m = 0; m < s.length; m++, k++) W[k >> 2] |= s.charCodeAt(m) << (24 - (k & 3) * 8);
      W[k >> 2] |= 0x80 << (24 - (k & 3) * 8);
      W[w - 1] = (full + l) * 8;
      H.set(mid);
      block(H, W, 0);
      if (w === 32) block(H, W, 16);
      return H;
    };
  }
  function work(cfg, done) {
    var h = hasher(cfg.t + ":"), n = 0, start = performance.now();
    (function step() {
      var until = performance.now() + 40;
      while (performance.now() < until) {
        for (var k = 0; k < 1024; k++, n++) if (zeros(h(n)) >= cfg.b) { done(n, performance.now() - start); return; }
      }
      setTimeout(step, 0);
    })();
  }

  // the environment, the way automation gives itself away
  function native(f) {
    try { return typeof f === "function" && /\{\s*\[native code\]\s*\}\s*$/.test(Function.prototype.toString.call(f)); } catch (e) { return false; }
  }
  function environment() {
    var n = navigator, s = {};
    function g(k, f) { try { s[k] = f(); } catch (e) { s[k] = null; } }
    g("wd", function () { return n.webdriver === true; });
    g("auto", function () {
      var found = [], names = ["__playwright__binding__", "__pwInitScripts", "_phantom", "callPhantom", "__nightmare", "domAutomation",
        "domAutomationController", "_selenium", "__selenium_unwrapped", "__webdriver_evaluate", "__driver_evaluate", "__webdriver_script_fn",
        "__fxdriver_unwrapped", "_Selenium_IDE_Recorder", "__lastWatirAlert", "Cypress", "__puppeteer_evaluation_script__"];
      for (var i = 0; i < names.length; i++) if (names[i] in window) found.push(names[i]);
      var keys = Object.getOwnPropertyNames(window).concat(Object.getOwnPropertyNames(document));
      for (var j = 0; j < keys.length; j++) if (/^\$?cdc_|^\$wdc_|^__webdriver/i.test(keys[j])) found.push(keys[j]);
      return found.slice(0, 8);
    });
    g("ua", function () { return n.userAgent; });
    g("uad", function () {
      var u = n.userAgentData;
      return u ? { m: !!u.mobile, p: u.platform || "", b: (u.brands || []).map(function (x) { return x.brand; }).slice(0, 4) } : null;
    });
    g("langs", function () { return (n.languages || []).length; });
    g("plug", function () { return n.plugins ? n.plugins.length : -1; });
    g("hc", function () { return n.hardwareConcurrency || 0; });
    g("scr", function () { return [screen.width, screen.height, screen.availWidth, screen.availHeight, screen.colorDepth]; });
    g("win", function () { return [innerWidth, innerHeight, outerWidth, outerHeight]; });
    g("tz", function () { return Intl.DateTimeFormat().resolvedOptions().timeZone || ""; });
    g("touch", function () { return n.maxTouchPoints || 0; });
    g("chrome", function () { return typeof window.chrome === "object" && window.chrome !== null; });
    g("own", function () { return Object.getOwnPropertyNames(n).length; });
    g("wdp", function () { var d = Object.getOwnPropertyDescriptor(Navigator.prototype, "webdriver"); return d ? native(d.get) : null; });
    g("nat", function () {
      var list = [Function.prototype.toString, HTMLCanvasElement.prototype.toDataURL, n.permissions && n.permissions.query,
        Element.prototype.getBoundingClientRect, Date.prototype.getTimezoneOffset, n.__lookupGetter__ && Navigator.prototype.__lookupGetter__("languages")];
      var bad = 0;
      for (var i = 0; i < list.length; i++) if (list[i] && !native(list[i])) bad++;
      return bad;
    });
    g("gl", function () {
      var c = document.createElement("canvas"), x = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!x) return "";
      var e = x.getExtension("WEBGL_debug_renderer_info");
      return e ? x.getParameter(e.UNMASKED_VENDOR_WEBGL) + " / " + x.getParameter(e.UNMASKED_RENDERER_WEBGL) : String(x.getParameter(x.RENDERER));
    });
    g("cdp", function () {
      // a debugger protocol client (what drives headless browsers) asks for the stack of what is logged
      var hit = false, e = new Error("");
      Object.defineProperty(e, "stack", { configurable: true, get: function () { hit = true; return ""; } });
      console.debug(e);
      return hit;
    });
    g("notif", function () { return typeof Notification === "undefined" ? null : Notification.permission; });
    // which engine runs this, whatever the User-Agent says: how it words an error, how it prints a native function
    g("eng", function () {
      try { null.f(); } catch (e) {
        var m = String(e && e.message);
        return /Cannot read propert/.test(m) ? "v8" : /null is not an object/.test(m) ? "jsc" : /null has no properties|is null/.test(m) ? "sm" : "";
      }
      return "";
    });
    g("evl", function () { return eval.toString().length; });
    g("plat", function () { return n.platform || ""; });
    g("l0", function () { return n.language || ""; });
    g("dpr", function () { return window.devicePixelRatio || 0; });
    g("mem", function () { return n.deviceMemory || 0; });
    g("cnv", function () {
      // the same drawing twice: anti-detect browsers add noise, so the two differ
      function draw() {
        var c = document.createElement("canvas"); c.width = 220; c.height = 40;
        var x = c.getContext("2d"); if (!x) return "";
        var gr = x.createLinearGradient(0, 0, 220, 0); gr.addColorStop(0, "#c46849"); gr.addColorStop(1, "#2f7a52");
        x.fillStyle = gr; x.fillRect(0, 0, 220, 40); x.fillStyle = "#111"; x.font = "16px Arial"; x.fillText("fucf \u4eba\u673a \ud83d\ude00 Wj", 6, 26);
        return c.toDataURL();
      }
      var a = draw();
      return a === "" ? null : a === draw();
    });
    g("ifr", function () {
      // a fresh frame's navigator: spoofing scripts tend to patch only the top window
      if (!document.body) return null;
      var f = document.createElement("iframe");
      f.style.display = "none"; f.setAttribute("aria-hidden", "true");
      document.body.appendChild(f);
      try {
        var w = f.contentWindow;
        s.ifwd = w.navigator.webdriver === true;
        return w.navigator.userAgent;
      } finally { f.remove(); }
    });
    return s;
  }
  // what takes a moment: a worker's view of the browser, the media devices it has
  function extras(s, next) {
    var left = 2, done = false;
    function one() { if (--left === 0 && !done) { done = true; next(); } }
    setTimeout(function () { if (!done) { done = true; next(); } }, 800);
    try {
      // what a worker's navigator says (spoofing scripts tend to patch only the page's)
      var url = URL.createObjectURL(new Blob(["var n=navigator;postMessage(JSON.stringify({ua:n.userAgent,hc:n.hardwareConcurrency||0,plat:n.platform||'',langs:(n.languages||[]).length,wd:n.webdriver===true}))"], { type: "text/javascript" }));
      var wk = new Worker(url);
      wk.onmessage = function (e) { try { s.wk = JSON.parse(String(e.data)); } catch (x) {} wk.terminate(); URL.revokeObjectURL(url); one(); };
      wk.onerror = function () { one(); };
    } catch (e) { one(); }
    try {
      navigator.mediaDevices.enumerateDevices().then(function (d) { s.dev = d.length; one(); }, one);
    } catch (e) { one(); }
  }
  function collect(next) {
    var s = environment();
    permissions(s, function () { extras(s, function () { next(s); }); });
  }
  // headless browsers deny notifications while claiming that they would ask
  function permissions(s, next) {
    try {
      navigator.permissions.query({ name: "notifications" }).then(function (p) { s.perm = p.state; next(); }, function () { next(); });
    } catch (e) { next(); }
  }

  function post(cfg, body, then) {
    var x = new XMLHttpRequest();
    x.open("POST", cfg.v);
    x.setRequestHeader("content-type", "application/json");
    x.onload = function () { var r = {}; try { r = JSON.parse(x.responseText); } catch (e) {} then(r); };
    x.onerror = function () { then({ ok: false, code: "network" }); };
    x.send(JSON.stringify(body));
  }
  function report(cfg, n, ms, mode, s, clk) {
    if (cfg.p && cfg.pr === undefined) cfg.pr = probe(cfg.p);
    return { t: cfg.t, n: n, m: mode, ms: Math.round(ms), s: s, c: mode === "click" ? clk : null, ev: events(), pv: cfg.p ? cfg.pr : undefined };
  }
  // the press behind a click: how long the button was held, and whether it landed on the exact centre
  // of what it hit (where automation clicks); a click from the keyboard or a screen reader has no press
  var press = { t: 0, up: 0, ctr: false };
  function watchPress(el) {
    el.addEventListener("pointerdown", function (e) {
      if (!e.isTrusted) return;
      press.t = performance.now(); press.up = 0;
      var r = e.target && e.target.getBoundingClientRect ? e.target.getBoundingClientRect() : null;
      press.ctr = !!r && r.width > 4 && r.height > 4 && Math.abs(e.clientX - (r.left + r.width / 2)) < 0.5 && Math.abs(e.clientY - (r.top + r.height / 2)) < 0.5;
    }, true);
    el.addEventListener("pointerup", function (e) { if (e.isTrusted && press.t) press.up = performance.now(); }, true);
  }
  function clickOf(e, shown) {
    var now = performance.now(), pressed = press.t && press.up && now - press.t < 3000;
    return { trusted: e.isTrusted, dt: Math.round(now - shown), detail: e.detail, pt: e.pointerType || "", x: Math.round(e.offsetX || 0), y: Math.round(e.offsetY || 0),
      hold: pressed ? Math.round(press.up - press.t) : -1, ctr: pressed ? press.ctr : false };
  }

  // the probe (see probe.rs on the edge): steps that only an engine that lays pages out answers,
  // in a blank frame of its own, so that the site's style sheets and zoom cannot change them
  function fnv(t) {
    var h = 0x811c9dc5;
    for (var i = 0; i < t.length; i++) { h ^= t.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return h >>> 0;
  }
  var TAGS = ["span", "em", "b", "i"];
  var BASE = "display:block;margin:0;padding:0;border:0 solid;box-sizing:content-box;float:none;position:static;min-width:0;max-width:none;zoom:1;";
  function el(doc, parent, css) { var e = doc.createElement("div"); e.style.cssText = BASE + css; parent.appendChild(e); return e; }
  function wid(e) { return Math.round(e.getBoundingClientRect().width); }
  function step(doc, root, o) {
    var k = o[0], i, p, c, sum = 0, box = el(doc, root, "width:3000px");
    try {
      if (k === 1) return wid(el(doc, box, "width:" + o[1] + "px;padding:0 " + o[2] + "px;border-width:" + o[3] + "px" + (o[4] ? ";box-sizing:border-box" : "")));
      if (k === 2) { p = el(doc, box, "width:" + o[1] + "px;padding-left:" + o[4] + "px"); return wid(el(doc, p, "margin:0 " + o[3] + "px 0 " + o[2] + "px")); }
      if (k === 3) {
        p = el(doc, box, "display:flex;width:" + (o[1] * o[2] + (o[1] - 1) * o[3]) + "px");
        for (i = 0; i < o[1]; i++) el(doc, p, "flex:1 1 0px" + (i ? ";margin-left:" + o[3] + "px" : ""));
        for (i = 0; i < p.children.length; i++) sum += wid(p.children[i]);
        return sum;
      }
      if (k === 4) { p = el(doc, box, "display:grid;width:" + o[1] + "px;grid-template-columns:" + o[2] + "px 1fr " + o[3] + "px"); el(doc, p, ""); c = el(doc, p, ""); el(doc, p, ""); return wid(c); }
      if (k === 5) { p = el(doc, box, "width:" + 100 * o[1] + "px"); return wid(el(doc, p, "width:calc(" + o[2] + "% + " + o[3] + "px)")); }
      if (k === 6) {
        p = doc.createElement("div");
        for (i = 0; i < o[1]; i++) { c = doc.createElement(TAGS[(i * o[2] + o[3]) % 4]); c.setAttribute("data-k", String((i * o[3] + o[2]) % o[4])); p.appendChild(c); }
        return p.querySelectorAll(o[5]).length;
      }
      if (k === 7) { p = el(doc, box, "position:relative;width:" + o[1] + "px;height:10px"); return wid(el(doc, p, "position:absolute;top:0;left:" + o[2] + "px;right:" + o[3] + "px")); }
      if (k === 8) return fnv(encodeURIComponent(o[1]));
      return 0;
    } finally { if (box.parentNode) box.parentNode.removeChild(box); }
  }
  function probe(ops) {
    var f = null, doc = document, root = null, host = null;
    try {
      f = document.createElement("iframe");
      f.setAttribute("aria-hidden", "true"); f.tabIndex = -1;
      f.style.cssText = "position:absolute!important;left:-10000px!important;top:0!important;width:400px!important;height:200px!important;border:0!important;visibility:hidden!important;display:block!important";
      (document.body || document.documentElement).appendChild(f);
      doc = f.contentDocument;
      root = doc && (doc.body || doc.documentElement);
    } catch (e) { root = null; }
    if (!root) {
      // no frame (or none that can be reached): a box of our own on the page, out of the site's style sheets' reach
      doc = document;
      host = document.createElement("fcf-probe");
      host.style.cssText = "position:absolute!important;left:-10000px!important;top:0!important;visibility:hidden!important;display:block!important";
      (document.body || document.documentElement).appendChild(host);
      root = host.attachShadow ? host.attachShadow({ mode: "closed" }) : host;
    }
    try {
      var out = [];
      for (var i = 0; i < ops.length; i++) out.push(step(doc, root, ops[i]));
      return out;
    } catch (e) {
      return null;
    } finally {
      if (f && f.parentNode) f.parentNode.removeChild(f);
      if (host && host.parentNode) host.parentNode.removeChild(host);
    }
  }
