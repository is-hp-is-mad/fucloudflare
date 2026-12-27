
  // ---- the challenge page ----
  var CFG = JSON.parse(document.getElementById("fc").textContent);
  var box = document.getElementById("box"), cb = document.getElementById("cb"), msg = document.getElementById("msg");
  var onClick = null, ended = false;
  function state(st) { box.setAttribute("data-state", st); }
  function failed(code) {
    if (ended) return;
    ended = true;
    state("fail");
    if (msg && code) msg.textContent = code;
  }
  var ui = {
    mayAsk: true,
    state: state,
    ask: function (then) {
      onClick = then;
      state("ready");
      lock(cb, false);
      try { cb.focus({ preventScroll: true }); } catch (e) {}
      return box;
    },
    done: function (r) {
      if (r && r.ok) {
        ended = true;
        state("done");
        // a risky visitor also confirms (super::pentestguard): the box is ticked, the button goes on
        var go = document.getElementById("go"), agree = document.getElementById("agree");
        if (go && agree) { agree.value = "on"; go.disabled = false; try { go.focus({ preventScroll: true }); } catch (e) {} return; }
        setTimeout(function () { if (CFG.r) location.replace(CFG.r); else location.reload(); }, 750);
      } else failed((r && r.code) || "failed");
    },
    next: function (url, key) { state("working"); stage(url, key, CFG.w, ui, failed); }
  };
  clickable(cb, function () { var then = onClick; onClick = null; return then; });
  var retry = document.getElementById("retry");
  if (retry) retry.addEventListener("click", function () { location.reload(); });
  // the ticket's own script follows this one in the page (or is fetched, when the edge is too busy to bring it)
  stage(CFG.l ? CFG.s : null, CFG.k, CFG.w, ui, failed);
})();
