// The page where an agent's owner signs in afresh and allows it (crate::mcp_auth).
// The session it opens lives only in this page and is signed out again at the end.
"use strict";
(() => {
  const app = document.getElementById("app");
  if (!app) return;
  const params = Object.fromEntries(new URLSearchParams(location.search));
  let session = "";
  let ticket = "";
  let methods = [];
  let backup = false;
  let error = "";
  const esc = s => String(s).replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const TEXT = { 2001: "邮箱或密码不对", 2002: "尝试次数太多，请稍后再试", 2003: "验证码不对（每个只能用一次）", 2004: "超时了，请重新登录", 2005: "这个账户已被停用" };
  async function call(path, body, auth) {
    const headers = { "Content-Type": "application/json" };
    if (auth) headers.Authorization = "Bearer " + auth;
    const r = await fetch("/client/v4" + path, { method: "POST", headers, body: JSON.stringify(body || {}) });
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
  const fail = e => { error = e.message; render(); };
  function signedIn(r) {
    if (r && r.token) { session = r.token; ticket = ""; error = ""; return render(); }
    if (r && r.second_step) { ticket = r.second_step.ticket; methods = r.second_step.methods || []; backup = false; error = ""; return render(); }
    fail(new Error("登录没有完成"));
  }
  async function finish(decision) {
    try {
      const r = await call("/mcp/authorize/approve", { ...params, decision }, session);
      await call("/account/logout", {}, session).catch(() => {});
      session = "";
      app.innerHTML = decision === "allow" ? "<p>已授权，正在回到 agent……</p>" : "<p>已拒绝，正在回到 agent……</p>";
      location.replace(r.redirect);
    } catch (e) {
      if (e.code === 2004) session = "";
      fail(e);
    }
  }
  function render() {
    const err = error ? `<p class="err">${esc(error)}</p>` : "";
    if (session) {
      app.innerHTML = `${err}<p>已重新登录。确认允许这个 agent 连接吗？</p><button class="pri" id="allow">允许</button><button id="deny">拒绝</button>`;
      app.querySelector("#allow").onclick = () => finish("allow");
      app.querySelector("#deny").onclick = () => finish("deny");
      return;
    }
    if (ticket) {
      const pk = methods.includes("passkey") && canPasskey() ? '<button type="button" id="pk">用通行密钥验证</button>' : "";
      const field = backup ? '<input name="backup_code" autocomplete="one-time-code" placeholder="备用码" required>' : '<input name="code" inputmode="numeric" autocomplete="one-time-code" placeholder="6 位验证码" required>';
      app.innerHTML = `<form id="f"><p>两步验证</p>${field}${err}<button class="pri">验证</button>${pk}<button type="button" id="bk">${backup ? "用验证码" : "用备用码"}</button></form>`;
      app.querySelector("#f").onsubmit = e => {
        e.preventDefault();
        const v = Object.fromEntries(new FormData(e.target));
        call("/auth/second_step", { ticket, ...(backup ? { backup_code: v.backup_code } : { code: v.code }) }).then(signedIn, fail);
      };
      app.querySelector("#bk").onclick = () => { backup = !backup; error = ""; render(); };
      const p = app.querySelector("#pk");
      if (p) p.onclick = () => assert(ticket, false).then(x => call("/auth/second_step", { ticket, passkey: x })).then(signedIn, fail);
      return;
    }
    const back = encodeURIComponent(location.pathname + location.search.replace(/[?&]sso=1/, ""));
    app.innerHTML = `<form id="f"><input name="email" type="email" autocomplete="username" placeholder="邮箱" required>
      <input name="password" type="password" autocomplete="current-password" placeholder="密码" required>${err}<button class="pri">登录</button></form>
      ${canPasskey() ? '<button type="button" id="pk">用通行密钥登录</button>' : ""}<a class="btn" href="/client/v4/auth/oauth/login?then=${back}">单点登录</a>`;
    app.querySelector("#f").onsubmit = e => {
      e.preventDefault();
      const v = Object.fromEntries(new FormData(e.target));
      call("/auth/login", { email: v.email, password: v.password }).then(signedIn, fail);
    };
    const p = app.querySelector("#pk");
    if (p) p.onclick = () => call("/auth/passkey/begin").then(r => assert(r.challenge, true)).then(x => call("/auth/passkey/finish", x)).then(signedIn, fail);
  }
  // back from single sign-on: the code the callback left in its cookie, for the session
  if (params.sso === "1") {
    delete params.sso;
    history.replaceState(null, "", location.pathname + "?" + new URLSearchParams(params));
    call("/auth/oauth/handoff").then(signedIn, fail);
  } else render();
})();
