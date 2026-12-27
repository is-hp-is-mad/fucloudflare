
  // ---- the script in a site's pages ----
  if (window.__fcf) return;
  window.__fcf = true;
  var TICKET = "/cdn-cgi/challenge-platform/ticket", CHECK = "/cdn-cgi/challenge-platform/check", KEY = "fcf-pass", FRESH = 25 * 60 * 1000;
  var zh = /^zh/i.test(navigator.language || "");
  function t(a, b) { return zh ? a : b; }
  function passedLately() { try { return Date.now() - Number(sessionStorage.getItem(KEY) || 0) < FRESH; } catch (e) { return false; } }
  function remember() { try { sessionStorage.setItem(KEY, String(Date.now())); } catch (e) {} }

  // one check at a time, whoever asks for it
  var SCRIPTS = "/cdn-cgi/challenge-platform/s/";
  var pending = null, asking = null;
  // the unused passes of rules that ask every time (cfg.o), and since when: no other check gives one
  // (good for a little less than the edge's two minutes, see waf.rs)
  var held = {}, HELD = 100 * 1000;
  // (whatever the page asks this site for may use them up, from the moment it asks)
  function unused(rule) { return Date.now() - held[rule] < HELD; }
  // does passing the check `a` do for what `b` is asked for?
  function covers(a, b) { return !b || ((!b.o || a.o === b.o) && (a.c === true || b.c !== true)); }
  function solve(cfg, mayAsk) {
    if (pending) {
      if (!mayAsk || !asking) return pending;
      // (another kind of check is under way: this one's comes after it)
      if (!covers(asking.cfg, cfg)) return pending.then(function () { return solve(cfg, true); });
      if (asking.mayAsk) return pending;
      // a check in the background that a request now waits for: it may ask for the
      // click after all, and when it fails the request's own check comes next
      var bg = asking;
      bg.mayAsk = true;
      return pending.then(function (ok) { return ok || (bg.asked ? false : solve(cfg, true)); });
    }
    // a click is never asked for in the background: nothing to run
    if (cfg && cfg.c === true && !mayAsk) return Promise.resolve(false);
    pending = new Promise(function (resolve) {
      var box = null, wait = Number(cfg.w) || 15000;
      function end(ok, code) {
        if (ok) { remember(); if (typeof cfg.o === "string") held[cfg.o] = Date.now(); }
        if (box) box.finish(ok, code, function () { resolve(ok); }); else resolve(ok);
      }
      var ui = {
        cfg: cfg || {},
        mayAsk: mayAsk,
        state: function (st) { if (box) box.state(st); },
        ask: function (then) { ui.asked = true; if (!box) box = overlay(); box.ask(then); return box.hit; },
        done: function (r) { end(!!(r && r.ok), r && r.code); },
        next: function (url, key) { if (ours(url)) stage(url, key, wait, ui, function (code) { end(false, code); }); else end(false, "unavailable"); }
      };
      asking = ui;
      if (!ours(cfg.s) || typeof cfg.k !== "string") { end(false, "unavailable"); return; }
      stage(cfg.s, cfg.k, wait, ui, function (code) { end(false, code); });
    });
    pending.then(function (ok) {
      pending = null; asking = null;
      // the page may want to reconnect or send again at once (see docs/challenge.md)
      if (ok) try { window.dispatchEvent(new CustomEvent("fcf:passed")); } catch (e) {}
    });
    return pending;
  }
  // a ticket's script comes from this edge, never from what a page hands over
  function ours(url) { return typeof url === "string" && url.indexOf(SCRIPTS) === 0 && url.indexOf("//") < 0; }

  // the box to click, over the page, in a shadow root of its own
  function overlay() {
    var host = document.createElement("div");
    host.setAttribute("data-fcf", "");
    var root = host.attachShadow ? host.attachShadow({ mode: "closed" }) : host;
    root.innerHTML = "<style>" + MARK_CSS +
      ":host,.o{all:initial}.o{position:fixed;inset:0;z-index:2147483647;display:flex;align-items:center;justify-content:center;background:rgba(20,20,19,0);" +
      "font:15px/1.4 system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;transition:background .3s}.o.in{background:rgba(20,20,19,.45)}" +
      ".c{position:relative;display:flex;flex-direction:column;gap:12px;background:#faf9f5;color:#141413;border-radius:14px;padding:20px 22px;min-width:290px;max-width:92vw;" +
      "box-shadow:0 18px 50px rgba(0,0,0,.28);opacity:0;transform:translateY(10px) scale(.97);transition:opacity .28s,transform .38s cubic-bezier(.2,.9,.3,1.1)}" +
      ".o.in .c{opacity:1;transform:none}.o.out{background:rgba(20,20,19,0)}.o.out .c{opacity:0;transform:translateY(-6px) scale(.98)}" +
      ".h{font-weight:600}.b{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:space-between;gap:12px;border:1px solid #d9d6cc;border-radius:10px;" +
      "padding:12px 14px;background:#fff;transition:border-color .3s,background .3s}.b[data-state=done]{border-color:#9cc4ad;background:#f3f8f4}.b[data-state=fail]{border-color:#e0a89a}" +
      "label{display:flex;align-items:center;gap:10px}input{position:absolute;opacity:0;width:1px;height:1px;margin:0}" +
      ".m{font:600 12px ui-monospace,Consolas,monospace;color:#c46849}.e{color:#b5462a;font-size:13px;min-height:1em}" +
      "@media (prefers-color-scheme:dark){.c{background:#262624;color:#faf9f5}.b{background:#1f1e1d;border-color:#3d3d3a;--fc-bg:#1f1e1d;--fc-line:#6b6a64;--fc-hover:#2e2622}" +
      ".b[data-state=done]{background:#1d2a22;border-color:#2f7a52}}" +
      "@media (prefers-reduced-motion:reduce){.o,.c{transition:none}}" +
      "</style><div class=\"o\" role=\"dialog\" aria-modal=\"true\" aria-label=\"" + t("请确认你是真人", "Verify you are human") + "\"><div class=\"c\"><div class=\"h\">" + t("请确认你是真人", "Verify you are human") + "</div>" +
      "<div class=\"b\" data-state=\"working\" aria-live=\"polite\"><label class=\"fc-hit\"><input type=\"checkbox\" id=\"x\" tabindex=\"0\">" + MARK +
      "<span class=\"fc-say\"><span class=\"s-working\">" + t("正在验证…", "Verifying…") + "</span><span class=\"s-ready\">" + t("确认您是真人", "I am human") + "</span>" +
      "<span class=\"s-verifying\">" + t("正在验证…", "Verifying…") + "</span><span class=\"s-done\">" + t("成功", "Success") + "</span>" +
      "<span class=\"s-fail\">" + t("验证失败", "Verification failed") + "</span></span></label><span class=\"m\">fucf</span><span class=\"fc-bar\"></span></div>" +
      "<div class=\"e\" id=\"e\"></div></div></div>";
    (document.body || document.documentElement).appendChild(host);
    var q = function (sel) { return root.querySelector ? root.querySelector(sel) : host.querySelector(sel); };
    var o = q(".o"), b = q(".b"), cb = q("#x"), err = q("#e"), onClick = null;
    requestAnimationFrame(function () { requestAnimationFrame(function () { o.className = "o in"; }); });
    clickable(cb, function () { var then = onClick; onClick = null; return then; });
    // the keyboard stays with the box while it is there (it is the only thing in it), then goes back to where it was
    var before = document.activeElement;
    // (heard on the document: a press beside the box takes the focus to the page behind it)
    function tab(e) { if (e.key === "Tab") { e.preventDefault(); cb.focus({ preventScroll: true }); } }
    document.addEventListener("keydown", tab, true);
    function back() { document.removeEventListener("keydown", tab, true); try { if (before && before !== document.body && before.isConnected) before.focus({ preventScroll: true }); } catch (e) {} }
    var w = {
      hit: b,
      state: function (st) { b.setAttribute("data-state", st); },
      ask: function (then) { onClick = then; w.state("ready"); lock(cb, false); try { cb.focus({ preventScroll: true }); } catch (e) {} },
      finish: function (ok, code, after) {
        w.state(ok ? "done" : "fail");
        if (!ok) err.textContent = t("验证失败：", "Verification failed: ") + (code || "?");
        setTimeout(function () {
          o.className = "o out";
          setTimeout(function () { host.remove(); back(); after(); }, 320);
        }, ok ? 650 : 2400);
      }
    };
    return w;
  }

  function sameOrigin(url) { try { return new URL(url, location.href).origin === location.origin; } catch (e) { return false; } }

  // fetch: a challenged request is settled and sent again, the page never knows
  var of = window.fetch;
  if (of) {
    window.fetch = function (input, init) {
      var req;
      try { req = new Request(input, init); } catch (e) { return of.apply(this, arguments); }
      var again = null;
      try { again = req.clone(); } catch (e) {}
      if (sameOrigin(req.url)) held = {};
      return of.call(window, req).then(function (r) {
        if (r.headers.get("fcf-mitigated") !== "challenge" || !sameOrigin(r.url) || !again) return r;
        var rule;
        return r.clone().json().then(function (j) { rule = j && j.challenge && j.challenge.o; return j && j.challenge ? solve(j.challenge, true) : false; }, function () { return false; })
          .then(function (ok) {
            if (!ok) return r;
            // (sent again, it uses the pass up)
            delete held[rule];
            return of.call(window, again);
          });
      });
    };
  }

  // XHR: cannot be answered twice; the check is settled so that the next one goes through
  var send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function () {
    var x = this;
    held = {};
    x.addEventListener("load", function () {
      try {
        if (x.getResponseHeader("fcf-mitigated") === "challenge" && sameOrigin(x.responseURL || location.href)) {
          var j = JSON.parse(x.responseText);
          if (j && j.challenge) solve(j.challenge, true);
        }
      } catch (e) {}
    });
    return send.apply(this, arguments);
  };

  // WebSocket: a refused handshake tells the page nothing, so the script asks
  // the edge whether this socket meets the check, settles it, and says so with
  // the fcf:passed event; the page's next attempt goes through
  function pathOf(url) {
    try {
      var u = new URL(String(url), location.href);
      return u.host === location.host ? u.pathname + u.search : null;
    } catch (e) { return null; }
  }
  var lastFailed = 0;
  // "ok": nothing in the way; "passed": the check was settled now; "blocked" or "failed"
  // (refused: a socket just was, which may have gone out from another address than this question)
  function ready(url, ws, refused) {
    var path = pathOf(url);
    if (!path || !of) return Promise.resolve("ok");
    return of.call(window, CHECK + "?u=" + encodeURIComponent(path) + (ws ? "" : "&ws=0") + (refused ? "&r=1" : ""), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.json(); })
      .then(function (j) {
        if (j && j.ok) return "ok";
        if (!j || !j.challenge) return "blocked";
        // a rule that asks every time says so whatever the visitor holds: a pass no socket used yet will do
        if (ws && unused(j.challenge.o)) return "ok";
        // a check that keeps failing is not put in front of the visitor again and again
        if (Date.now() - lastFailed < 20000) return "failed";
        return solve(j.challenge, true).then(function (ok) {
          if (!ok) lastFailed = Date.now();
          return ok ? "passed" : "failed";
        });
      }, function () { return "ok"; });
  }
  var WS = window.WebSocket;
  if (WS && of) {
    var Wrapped = function (url, protocols) {
      var sock = protocols === undefined ? new WS(url) : new WS(url, protocols), opened = false;
      if (pathOf(url)) held = {};
      sock.addEventListener("open", function () { opened = true; });
      sock.addEventListener("close", function () { if (!opened) ready(url, true, true); });
      return sock;
    };
    Wrapped.prototype = WS.prototype;
    Wrapped.CONNECTING = 0; Wrapped.OPEN = 1; Wrapped.CLOSING = 2; Wrapped.CLOSED = 3;
    window.WebSocket = Wrapped;
  }

  // for pages that want to ask first: fcf.ready(url) before a socket or a request,
  // fcf.solve(json) with the JSON of a challenged answer they got themselves
  window.fcf = {
    ready: function (url, opts) {
      var ws = opts && "ws" in opts ? !!opts.ws : /^wss?:/i.test(String(url));
      return ready(url, ws).then(function (r) { return r === "ok" || r === "passed"; });
    },
    solve: function (j) {
      var cfg = j && j.challenge ? j.challenge : j;
      return cfg && cfg.s ? solve(cfg, true) : Promise.resolve(false);
    }
  };

  // in the background, when the page is idle: passed before anything is asked
  function quietly() {
    if (passedLately()) return;
    of.call(window, TICKET, { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (cfg) { if (cfg && cfg.s) solve(cfg, false); }, function () {});
  }
  if (of) {
    var idle = window.requestIdleCallback || function (f) { setTimeout(f, 1500); };
    if (document.readyState === "complete") idle(quietly); else addEventListener("load", function () { idle(quietly); });
  }
})();
