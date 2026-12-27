(function () {
  "use strict";
  // What the challenge page, the script in a site's pages and the widget
  // share: the place where a ticket's own script (made for it on the edge,
  // see poly.rs) comes to run, a way to load one, and how the box looks.
  var REG = window.__fcfh;
  if (typeof REG !== "function" || typeof REG.wait !== "function") {
    var waiting = {}, arrived = {};
    REG = function (key, run) {
      if (typeof key !== "string" || typeof run !== "function") return;
      var w = waiting[key];
      if (w) { delete waiting[key]; w(run); } else arrived[key] = run;
    };
    REG.wait = function (key, then) {
      var r = arrived[key];
      if (r) { delete arrived[key]; then(r); } else waiting[key] = then;
    };
    REG.drop = function (key) { delete waiting[key]; delete arrived[key]; };
    try { Object.defineProperty(window, "__fcfh", { value: REG }); } catch (e) { window.__fcfh = REG; }
  }
  // wait for the script registered under `key` (loading it from `url` when there is one) and run it with `ui`;
  // fail(code) when it does not come within `wait` milliseconds
  function stage(url, key, wait, ui, fail) {
    var over = false;
    function stop(code) { if (over) return; over = true; clearTimeout(timer); REG.drop(key); fail(code); }
    var timer = setTimeout(function () { stop("timeout"); }, Math.max(4000, Number(wait) || 15000));
    REG.wait(key, function (run) {
      if (over) return;
      over = true; clearTimeout(timer);
      try { run(ui); } catch (e) { fail("script"); }
    });
    if (!url) return;
    var s = document.createElement("script");
    s.src = url; s.async = true;
    s.onerror = function () { stop("unavailable"); };
    s.onload = function () { if (s.parentNode) s.parentNode.removeChild(s); };
    (document.head || document.documentElement).appendChild(s);
  }
  // The box: a checkbox that the Tab key always reaches. While there is nothing to click it says so
  // (aria-disabled) instead of being disabled: a disabled one is passed over by Tab, and loses the
  // focus of whoever works with the keyboard. (Its tabindex is written out for Safari, whose Tab key
  // goes past checkboxes that have none.) Space, Enter and a screen reader's click are a click.
  function clickable(cb, take) {
    function press(e) {
      var then = cb.getAttribute("aria-disabled") === "true" ? null : take();
      if (!then) return false;
      lock(cb, true);
      then(e);
      return true;
    }
    cb.disabled = false;
    lock(cb, true);
    cb.addEventListener("click", function (e) { if (!press(e)) e.preventDefault(); });
    // (a checkbox knows only the space bar by itself)
    cb.addEventListener("keydown", function (e) {
      if (e.key !== "Enter") return;
      e.preventDefault();
      if (!e.repeat && press(e)) cb.checked = true;
    });
  }
  function lock(cb, on) { if (on) cb.setAttribute("aria-disabled", "true"); else { cb.removeAttribute("aria-disabled"); cb.checked = false; } }
  var MARK = "<span class=\"fc-mk\" aria-hidden=\"true\"><svg viewBox=\"0 0 28 28\"><rect class=\"fc-sq\" x=\"2\" y=\"2\" width=\"24\" height=\"24\" rx=\"6\"/>" +
    "<circle class=\"fc-ring\" cx=\"14\" cy=\"14\" r=\"11\"/><circle class=\"fc-dot\" cx=\"14\" cy=\"14\" r=\"13\"/>" +
    "<path class=\"fc-ok\" d=\"M8.6 14.6l3.6 3.6 7.2-7.8\"/><path class=\"fc-no\" d=\"M10.2 10.2l7.6 7.6M17.8 10.2l-7.6 7.6\"/></svg></span>";
  var MARK_CSS = __FCF_MARK_CSS__;
