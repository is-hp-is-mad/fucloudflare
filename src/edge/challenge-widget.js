
  // ---- the widget a site puts into its own pages ----
  // Every element with a data-sitekey (32 lowercase hex digits; other kinds
  // of sitekey belong to other checks and are left alone) gets a box. The
  // puzzle and the answer stay on the page's own host. A browser that passes
  // gets a token, written into a hidden fcf-challenge-response field inside
  // the element (so inside the form around it), and an fcf-challenge-success
  // event; fcf-challenge-expired and fcf-challenge-error tell the rest.
  if (window.fcfChallenge) return;
  // the ticket, its script and the answer stay on this same host
  var TICKET = "/cdn-cgi/challenge-platform/widget/ticket", FIELD = "fcf-challenge-response";
  // a token lives five minutes: a new one is fetched a little before that
  var REFRESH = 290 * 1000;
  var zh = /^zh/i.test(navigator.language || "");
  function t(a, b) { return zh ? a : b; }
  var SCRIPTS = "/cdn-cgi/challenge-platform/widget/s/";
  var CSS = MARK_CSS + ":host{all:initial;display:inline-block}" +
    ".b{position:relative;overflow:hidden;display:flex;align-items:center;justify-content:space-between;gap:12px;box-sizing:border-box;width:300px;max-width:100%;min-height:65px;padding:10px 14px;" +
    "border:1px solid #d9d6cc;border-radius:10px;background:#faf9f5;color:#141413;font:14px/1.4 system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;" +
    "transition:border-color .3s,background-color .3s,box-shadow .3s}" +
    ".b[data-state=ready]{box-shadow:0 1px 0 rgba(0,0,0,.02),0 2px 10px rgba(196,104,73,.08)}.b[data-state=done]{border-color:#9cc4ad;background:#f3f8f4}.b[data-state=fail]{border-color:#e0a89a}" +
    "label{display:flex;align-items:center;gap:10px}input{position:absolute;opacity:0;width:1px;height:1px;margin:0}" +
    ".m{display:flex;flex-direction:column;align-items:flex-end;font:600 12px ui-monospace,Consolas,monospace;color:#c46849}" +
    ".m small{font:11px system-ui,sans-serif;color:#87867f;font-weight:400}.x{flex:1;min-width:0}.e{font:12px ui-monospace,Consolas,monospace;color:#b5462a}" +
    "button{display:none;font:inherit;font-size:12px;color:#c46849;background:none;border:0;padding:0;cursor:pointer;text-decoration:underline}.b[data-state=fail] button{display:inline}" +
    "@media (prefers-color-scheme:dark){.b{background:#262624;color:#faf9f5;border-color:#3d3d3a;--fc-bg:#1f1e1d;--fc-line:#6b6a64;--fc-hover:#2e2622}" +
    ".b[data-state=done]{background:#1d2a22;border-color:#2f7a52}}";

  function emit(w, name, token) {
    try { w.el.dispatchEvent(new CustomEvent(name, { bubbles: true, detail: { token: token || "" } })); } catch (e) {}
  }
  function state(w, st) { w.box.setAttribute("data-state", st); }
  function fail(w, code) {
    if (w.over) return;
    w.over = true;
    clearTimeout(w.timer);
    w.input.value = "";
    w.cb.disabled = true; w.onClick = null;
    w.err.textContent = code || "";
    state(w, "fail");
    emit(w, "fcf-challenge-error");
  }
  function passed(w, token) {
    if (w.over) return;
    w.over = true;
    w.input.value = token;
    w.cb.disabled = true; w.onClick = null;
    state(w, "done");
    emit(w, "fcf-challenge-success", token);
    w.timer = setTimeout(function () { w.input.value = ""; emit(w, "fcf-challenge-expired"); start(w); }, REFRESH);
  }
  function start(w) {
    clearTimeout(w.timer);
    w.round = (w.round || 0) + 1;
    var round = w.round;
    w.over = false; w.onClick = null;
    w.input.value = ""; w.err.textContent = "";
    w.cb.disabled = true;
    state(w, "working");
    var x = new XMLHttpRequest();
    x.open("GET", TICKET + "?sitekey=" + encodeURIComponent(w.sitekey));
    x.onload = function () {
      if (round !== w.round) return;
      var cfg = null;
      try { cfg = JSON.parse(x.responseText); } catch (e) {}
      if (x.status !== 200 || !cfg || typeof cfg.s !== "string" || cfg.s.indexOf(SCRIPTS) !== 0 || typeof cfg.k !== "string") { fail(w, (cfg && cfg.code) || "unavailable"); return; }
      var ui = {
        mayAsk: true,
        state: function (st) { if (round === w.round && !w.over) state(w, st); },
        ask: function (then) {
          if (round !== w.round) return null;
          w.onClick = then; w.cb.disabled = false;
          state(w, "ready");
          return w.box;
        },
        done: function (r) {
          if (round !== w.round) return;
          if (r && r.ok && typeof r.token === "string") passed(w, r.token); else fail(w, (r && r.code) || "failed");
        },
        next: function (url, key) {
          if (round !== w.round) return;
          if (typeof url !== "string" || url.indexOf(SCRIPTS) !== 0 || url.indexOf("//") >= 0) { fail(w, "unavailable"); return; }
          state(w, "working");
          stage(url, key, cfg.w, ui, failed);
        }
      };
      var failed = function (code) { if (round === w.round) fail(w, code); };
      stage(cfg.s, cfg.k, cfg.w, ui, failed);
    };
    x.onerror = function () { if (round === w.round) fail(w, "network"); };
    x.send();
  }

  function mount(el) {
    if (!el || el.__fcfWidget || !el.getAttribute) return;
    var sitekey = el.getAttribute("data-sitekey") || "";
    if (!/^[0-9a-f]{32}$/.test(sitekey)) return;
    var host = document.createElement("div");
    var root = host.attachShadow ? host.attachShadow({ mode: "closed" }) : host;
    root.innerHTML = "<style>" + CSS + "</style><div class=\"b\" data-state=\"working\" role=\"group\" aria-live=\"polite\">" +
      "<label class=\"fc-hit\"><input type=\"checkbox\" disabled>" + MARK + "<span class=\"fc-say\"><span class=\"s-working\">" + t("正在验证…", "Verifying…") + "</span>" +
      "<span class=\"s-ready\">" + t("确认您是真人", "Verify you are human") + "</span><span class=\"s-verifying\">" + t("正在验证…", "Verifying…") + "</span>" +
      "<span class=\"s-done\">" + t("成功", "Success") + "</span><span class=\"s-fail\">" + t("验证失败", "Verification failed") + "</span></span></label>" +
      "<span class=\"x\"><span class=\"e\"></span> <button type=\"button\">" + t("重试", "Try again") + "</button></span>" +
      "<span class=\"m\">fucf<small>" + t("人机验证", "human check") + "</small></span><span class=\"fc-bar\"></span></div>";
    var q = function (sel) { return root.querySelector ? root.querySelector(sel) : host.querySelector(sel); };
    // the field goes into the element itself (not the shadow root), so that the form around it sends it
    var input = document.createElement("input");
    input.type = "hidden"; input.name = FIELD; input.value = "";
    el.appendChild(host);
    el.appendChild(input);
    var w = { el: el, sitekey: sitekey, input: input, box: q(".b"), cb: q("input"), err: q(".e"), timer: 0, onClick: null, over: false, round: 0 };
    el.__fcfWidget = w;
    w.cb.addEventListener("click", function (e) {
      if (w.cb.disabled || !w.onClick) { e.preventDefault(); return; }
      w.cb.disabled = true;
      var then = w.onClick;
      w.onClick = null;
      then(e);
    });
    q("button").addEventListener("click", function (e) { e.preventDefault(); start(w); });
    start(w);
  }
  function scan() {
    var list = document.querySelectorAll("[data-sitekey]");
    for (var i = 0; i < list.length; i++) mount(list[i]);
  }

  window.fcfChallenge = {
    // for elements added after the page loaded
    render: function (el) { mount(el); },
    // a new token (after a form was sent: each token is accepted once)
    reset: function (el) { var w = el && el.__fcfWidget; if (w) start(w); },
    getResponse: function (el) { var w = el && el.__fcfWidget; return w ? w.input.value : ""; }
  };
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", scan); else scan();
})();
