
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
      cb.disabled = false;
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
  cb.addEventListener("click", function (e) {
    if (cb.disabled || !onClick) { e.preventDefault(); return; }
    cb.disabled = true;
    var then = onClick;
    onClick = null;
    then(e);
  });
  var retry = document.getElementById("retry");
  if (retry) retry.addEventListener("click", function () { location.reload(); });
  // the ticket's own script follows this one in the page
  stage(null, CFG.k, CFG.w, ui, failed);
})();
