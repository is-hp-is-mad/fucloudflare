// The page where an agent's owner signs in afresh and allows it (crate::mcp_auth).
// The session it opens lives only in this page and is signed out again at the end.
// Loaded in the page's head: the panel's light or dark comes first, the rest once the page is there.
"use strict";
(() => {
  // the panel's choice of light or dark (kept by the panel in this browser), else the system's
  let pref = "auto";
  try { pref = localStorage.getItem("cf_theme_mode") || localStorage.getItem("fucf_theme") || "auto"; } catch {}
  const os = window.matchMedia ? matchMedia("(prefers-color-scheme: dark)") : null;
  const theme = () => {
    const mode = pref === "dark" || (pref !== "light" && os && os.matches) ? "dark" : "light";
    document.documentElement.dataset.mode = mode;
    document.documentElement.style.colorScheme = mode;
  };
  theme();
  if (os && os.addEventListener) os.addEventListener("change", theme);
})();
document.addEventListener("DOMContentLoaded", () => {
  const app = document.getElementById("app");
  if (!app) return;
  const sso = app.dataset.sso === "1";
  const params = Object.fromEntries(new URLSearchParams(location.search));
  let session = "";
  let ticket = "";
  let methods = [];
  let backup = false;
  let error = "";
  let pending = false;
  // what was typed as the address stays when the form comes back with an error
  let email = "";
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const TEXT = { 2001: "邮箱或密码不对", 2002: "尝试次数太多，请稍后再试", 2003: "验证码不对（每个只能用一次）", 2004: "超时了，请重新登录", 2005: "这个账户已被停用" };
  // A rule of the panel's zone may ask for the human check before a sign-in with a password: the
  // edge's script (loaded only then) shows it, and the request goes out once more.
  async function humanCheck(r, again) {
    if (r.headers.get("fcf-mitigated") !== "challenge") return r;
    const asked = await r.json().catch(() => null);
    if (!window.fcf) await new Promise((ok, no) => {
      const s = document.createElement("script");
      s.src = "/cdn-cgi/challenge-platform/fcf.js?v=5"; s.onload = ok; s.onerror = no;
      document.head.appendChild(s);
    }).catch(() => {});
    if (!window.fcf || !asked || !(await fcf.solve(asked))) throw new Error("没有通过人机验证，请再试一次");
    return again();
  }
  async function call(path, body, auth) {
    const headers = { "Content-Type": "application/json" };
    if (auth) headers.Authorization = "Bearer " + auth;
    const ask = () => fetch("/client/v4" + path, { method: "POST", headers, body: JSON.stringify(body || {}) })
      .catch(() => { throw new Error("连不上服务器，检查一下网络再试"); });
    const r = await humanCheck(await ask(), ask);
    const d = await r.json().catch(() => ({ success: false, errors: [{ code: 0, message: "HTTP " + r.status }] }));
    if (!d.success) throw Object.assign(new Error(TEXT[d.errors[0].code] || d.errors[0].message), { code: d.errors[0].code });
    return d.result;
  }
  const b64u = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const unb64u = s => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const challengeBytes = s => (s.startsWith("fucf_p1.") ? new TextEncoder().encode(s) : unb64u(s));
  const canPasskey = () => !!(window.PublicKeyCredential && navigator.credentials);
  async function assert(challenge, verify) {
    let cred;
    try {
      cred = await navigator.credentials.get({ publicKey: { challenge: challengeBytes(challenge), rpId: location.hostname, userVerification: verify ? "required" : "preferred", timeout: 120000 } });
    } catch (e) {
      throw new Error(e.name === "NotAllowedError" ? "已取消，或没有可用的通行密钥" : "通行密钥不可用：" + e.message);
    }
    const r = cred.response;
    return { id: cred.id, client_data: b64u(r.clientDataJSON), authenticator_data: b64u(r.authenticatorData), signature: b64u(r.signature) };
  }
  // one request at a time: the buttons wait while it runs, and the one pressed says so
  function busy(btn, work) {
    if (pending) return;
    pending = true;
    error = "";
    app.querySelectorAll("button").forEach(b => { b.disabled = true; });
    const err = app.querySelector(".ferr");
    if (err) err.textContent = "";
    if (btn) { btn.dataset.text = btn.textContent; btn.textContent = btn.dataset.wait || "请稍候…"; }
    Promise.resolve().then(work).catch(fail).finally(() => { pending = false; });
  }
  const fail = e => { pending = false; error = e.message; render(); };
  function signedIn(r) {
    pending = false;
    if (r && r.token) { session = r.token; ticket = ""; error = ""; return render(); }
    if (r && r.second_step) { ticket = r.second_step.ticket; methods = r.second_step.methods || []; backup = false; error = ""; return render(); }
    fail(new Error("登录没有完成"));
  }
  // 1 sign in, 2 the second step (only when the account has one), 3 allow
  function steps(at) {
    const list = [["登录", "in"], ...(ticket || methods.length ? [["两步验证", "2fa"]] : []), ["确认授权", "ok"]];
    const n = list.findIndex(s => s[1] === at);
    return `<div class="ma-steps" aria-hidden="true">${list.map(([t], i) => `<span class="${i < n ? "done" : i === n ? "on" : ""}"><i>${i < n ? "✓" : i + 1}</i>${t}</span>`).join("<b></b>")}</div>`;
  }
  const errHtml = () => `<p class="ferr" role="alert">${esc(error)}</p>`;
  function finish(decision, btn) {
    busy(btn, async () => {
      try {
        const r = await call("/mcp/authorize/approve", { ...params, decision }, session);
        await call("/account/logout", {}, session).catch(() => {});
        session = "";
        app.innerHTML = `<div class="ma-done" role="status"><span class="ma-spin" aria-hidden="true"></span>${decision === "allow" ? "已授权，正在回到 agent" : "已拒绝，正在回到 agent"}</div>`;
        location.replace(r.redirect);
      } catch (e) {
        if (e.code === 2004) session = "";
        throw e;
      }
    });
  }
  function render() {
    if (session) {
      app.innerHTML = `${steps("ok")}<p class="sub" style="margin-bottom:12px">已经确认是你本人。要允许这个 agent 连接吗</p>${errHtml()}
        <div class="ma-row"><button type="button" id="deny" data-wait="正在拒绝…">拒绝</button><button type="button" class="pri" id="allow" data-wait="正在授权…">允许</button></div>`;
      app.querySelector("#allow").onclick = e => finish("allow", e.currentTarget);
      app.querySelector("#deny").onclick = e => finish("deny", e.currentTarget);
      app.querySelector("#allow").focus();
      return;
    }
    if (ticket) {
      const pk = methods.includes("passkey") && canPasskey() ? '<div class="divider">或</div><button type="button" class="oauth-btn" id="pk" data-wait="等待通行密钥…">用通行密钥验证</button>' : "";
      const field = backup
        ? '<label class="f"><span>备用码</span><input name="backup_code" autocomplete="one-time-code" autocapitalize="off" spellcheck="false" placeholder="xxxx-xxxx" required></label>'
        : '<label class="f"><span>验证器里的 6 位验证码</span><input name="code" inputmode="numeric" pattern="[0-9 ]*" maxlength="8" autocomplete="one-time-code" placeholder="123456" required></label>';
      app.innerHTML = `${steps("2fa")}<form id="f" novalidate>${field}${errHtml()}<button class="pri" data-wait="正在验证…">验证</button></form>${pk}
        <div class="alt"><button type="button" class="lk" id="bk">${backup ? "改用验证码" : "手机不在身边？用备用码"}</button></div>`;
      const f = app.querySelector("#f");
      f.onsubmit = e => {
        e.preventDefault();
        const v = Object.fromEntries(new FormData(f));
        const value = String(backup ? v.backup_code : v.code || "").trim().replace(/\s+/g, "");
        if (!value) { error = backup ? "填一下备用码" : "填一下 6 位验证码"; return render(); }
        busy(f.querySelector("button.pri"), () => call("/auth/second_step", { ticket, ...(backup ? { backup_code: value } : { code: value }) }).then(signedIn));
      };
      app.querySelector("#bk").onclick = () => { backup = !backup; error = ""; render(); };
      const p = app.querySelector("#pk");
      if (p) p.onclick = () => busy(p, () => assert(ticket, false).then(x => call("/auth/second_step", { ticket, passkey: x })).then(signedIn));
      f.querySelector("input").focus();
      return;
    }
    const back = encodeURIComponent(location.pathname + location.search.replace(/[?&]sso=1/, ""));
    const others = [canPasskey() ? '<button type="button" class="oauth-btn" id="pk" data-wait="等待通行密钥…">用通行密钥登录</button>' : "",
      sso ? `<a class="btn oauth-btn" id="sso" href="/client/v4/auth/oauth/login?then=${back}">单点登录</a>` : ""].filter(Boolean).join("");
    app.innerHTML = `${steps("in")}<form id="f" novalidate>
      <label class="f"><span>邮箱</span><input name="email" type="email" autocomplete="username" autocapitalize="off" spellcheck="false" placeholder="you@example.com" value="${esc(email)}" required></label>
      <label class="f"><span>密码</span><input name="password" type="password" autocomplete="current-password" required></label>
      ${errHtml()}<button class="pri" data-wait="正在登录…">登录</button></form>${others ? `<div class="divider">或</div>${others}` : ""}`;
    const f = app.querySelector("#f");
    f.onsubmit = e => {
      e.preventDefault();
      const v = Object.fromEntries(new FormData(f));
      email = String(v.email || "").trim();
      if (!email || !v.password) { error = "邮箱和密码都要填"; return render(); }
      busy(f.querySelector("button.pri"), () => call("/auth/login", { email: String(v.email).trim(), password: v.password }).then(signedIn));
    };
    if (error) (email ? f.elements.password : f.elements.email).focus();
    const p = app.querySelector("#pk");
    if (p) p.onclick = () => busy(p, () => call("/auth/passkey/begin").then(r => assert(r.challenge, true)).then(x => call("/auth/passkey/finish", x)).then(signedIn));
  }
  // back from single sign-on: the code the callback left in its cookie, for the session
  if (params.sso === "1") {
    delete params.sso;
    history.replaceState(null, "", location.pathname + "?" + new URLSearchParams(params));
    app.innerHTML = '<div class="ma-done" role="status"><span class="ma-spin" aria-hidden="true"></span>正在完成单点登录</div>';
    call("/auth/oauth/handoff").then(signedIn, fail);
  } else render();
});
