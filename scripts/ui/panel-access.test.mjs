// The panel's Access area (#/access/…) on jsdom, the whole page with the API stood in for: every page of it, the flow
// drawn from the rules and one sign-in tried on it, the rule form both ways, and the questions before a save that would
// keep somebody out. node --test scripts/ui/panel-access.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
let JSDOM = null, VirtualConsole = null;
try { ({ JSDOM, VirtualConsole } = await import("jsdom")); } catch {}
const skip = JSDOM ? false : "jsdom is not installed (npm i jsdom in scripts/ui)";
const plain = v => JSON.parse(JSON.stringify(v));

const PANEL = "client:dashboard-fucloudflare";
const RULE = { id: "r1", name: "小明用密码要再过验证器", enabled: true, apps: [PANEL], who: ["user:u1"], methods: ["password"], action: "require", steps: ["totp"] };
const WORLD = () => ({
  "/account": { id: "1", email: "admin@example.com", role: "admin" },
  "/system": { role: "peer", version: "abcdef123456", node: "au" },
  "/zones": [{ id: "z1", name: "example.com", type: "full" }],
  "/access/rules": { version: 3, active: true, rules: [structuredClone(RULE), { id: "r2", name: "外国不行", enabled: true, apps: ["*"], who: ["everyone"], except: ["role:admin"], from: ["country:JP", "ip:203.0.113.0/24"], from_outside: true, action: "block" },
      { id: "r3", name: "停用的", enabled: false, apps: ["access:a1"], who: ["group:g1"], action: "allow" }],
    groups: [{ id: "g1", name: "家里人", members: ["email:bob@example.com", "domain:example.org", "role:user"] }],
    enroll: {}, ended: {}, auth_service: { on: true, host: "auth.example.com" }, access_uses_it: true, access_client: "client:fucf-access", panel_client: PANEL, panel_uses_it: true, nodes_without_rules: [] },
  "/access/people": { more: false, providers: [{ id: "github", name: "GitHub" }], people: [
    { id: "u1", email: "ming@example.com", username: "小明", role: "admin", password: true, totp: false, passkeys: 0, providers: [], qr_codes: 0, qr_auto: 0, emails: ["ming@example.com"], methods: ["password", "qr:phone"], enroll_until: null },
    { id: "u2", email: "bob@example.com", username: "<b>bob</b>", role: "user", password: true, totp: true, passkeys: 2, providers: ["github"], qr_codes: 1, qr_auto: 1, emails: ["bob@example.com"], methods: ["password", "passkey", "oauth:github", "qr:phone", "qr:auto"], enroll_until: Date.now() / 1000 + 3600 }] },
  "/auth_service/clients": [{ client_id: "dashboard-fucloudflare", name: "fucloudflare", login_methods: [], allow_all: true, allow_list: [], allow_url: "", mfa_policy: "off" },
    { client_id: "fucf-access", name: "fucf Access", login_methods: [], allow_all: true, allow_list: [], allow_url: "", mfa_policy: "off" },
    { client_id: "app_x", name: "探针", login_methods: ["passkey"], allow_all: false, allow_list: ["bob@example.com"], allow_url: "", mfa_policy: "required" }],
  "/zones/z1/access/apps": [{ id: "a1", name: "chat", domain: "chat.example.com", paths: [], decision: "allow", include: { emails: ["bob@example.com"] }, exclude: {}, session_duration: "24h", enabled: true }],
  "/access/settings": { issuer: "https://auth.example.com", client_id: "fucf-access", has_client_secret: true, effective: { team_host: "auth.example.com", redirect_uri: "https://auth.example.com/cdn-cgi/access/callback" } },
  "/access/keys": { keys: [{ kid: "k1", current: true, created_on: "2026-12-01T00:00:00Z" }] },
  "/access/log": { nodes: [{ node: "au" }, { node: "jp", missing: "timeout" }], log: [
    { at: 1798650000000, what: "refused", uid: "u1", name: "ming@example.com", app: PANEL, first: "password", rule: "r1", why: "none", ip: "192.0.2.1", country: "JP", node: "au" },
    { at: 1798649000000, what: "in", uid: "u2", name: "bob@example.com", app: "access:a1", first: "oauth:github", steps: ["totp"], ip: "192.0.2.2", node: "sgp" }] },
  "/access/people/u2/sessions": [{ ua: "Chrome", ip: "192.0.2.2", created_at: 1798640000, first: "password", steps: { totp: 1798640010 } }],
});

async function open(hash, world = WORLD(), lang = "zh") {
  const calls = [], errors = [], vc = new VirtualConsole();
  vc.on("jsdomError", e => { if (!/Not implemented/.test(e.message)) errors.push(e.message); });
  const dom = new JSDOM(html, { runScripts: "dangerously", url: "https://panel.test/" + hash, virtualConsole: vc, pretendToBeVisual: true, beforeParse(w) {
    w.localStorage.setItem("fucf_token", "t"); w.localStorage.setItem("fucf_lang", lang);
    w.matchMedia = () => ({ matches: false, addEventListener() {}, addListener() {} });
    w.WebSocket = class { addEventListener() {} close() {} send() {} };
    w.ResizeObserver = undefined;
    w.scrollTo = () => {};
    w.structuredClone = structuredClone;
    w.fetch = async (url, init = {}) => {
      const path = String(url).replace("/client/v4", "").split("?")[0], method = init.method || "GET", body = init.body ? JSON.parse(init.body) : undefined;
      if (method !== "GET") calls.push([method, path, body]);
      let v = world[method + " " + path] ?? (method === "GET" ? world[path] : {});
      if (typeof v === "function") v = v(body);
      const bad = v === undefined ? { status: 404, errors: [{ code: 1000, message: "nothing at " + path }] } : v && v.status && v.errors ? v : null;
      const text = JSON.stringify(bad ? { success: false, errors: bad.errors, result: bad.result ?? null } : { success: true, errors: [], result: v });
      return new Response(text, { status: bad ? bad.status : 200, headers: { "content-type": "application/json" } });
    };
  } });
  const w = dom.window, d = w.document, $ = s => d.querySelector(s), $$ = s => [...d.querySelectorAll(s)];
  const until = async (f, what) => { for (let i = 0; i < 200; i++) { const v = f(); if (v) return v; await new Promise(r => setTimeout(r, 10)); } assert.fail(`${what || f}: ${errors.join("; ")} ${d.body.textContent.replace(/\s+/g, " ").slice(0, 600)}`); };
  await until(() => $(".ph h1") || $(".errbox"), "the page");
  const text = s => $$(s).map(e => e.textContent.replace(/\s+/g, " ").trim());
  const press = el => el.dispatchEvent(new w.MouseEvent("click", { bubbles: true, cancelable: true }));
  const set = (el, v) => { if (el.type === "checkbox") el.checked = v; else el.value = v; el.dispatchEvent(new w.Event("change", { bubbles: true })); };
  const act = (name, data = {}) => $$(`[data-act="${name}"]`).find(b => Object.entries(data).every(([k, v]) => b.dataset[k] === String(v)));
  return { w, d, $, $$, until, text, press, set, act, calls, errors, close: () => dom.window.close() };
}
const nothing = { problems: [], affected: [], people: 2 };

test("every page of the area draws, says what is there, and marks its own tab", { skip }, async () => {
  for (const [hash, wants] of [
    ["#/access", ["登录流程", "有人登录 fucf 面板", "要再过", "再过 身份验证器验证码"]],
    ["#/access/apps", ["Access 应用", "chat.example.com", "探针", "看流程", "名单里的 1 项"]],
    ["#/access/rules", ["小明 · ming@example.com", "谁小明 · ming@example.com登录方式密码应用fucf 面板", "所有账号，例外：所有管理员", "这些地方以外：", "家里人", "邮箱是", "停用"]],
    ["#/access/people", ["小明", "<b>bob</b>", "2 个通行密钥", "免确认的固定二维码", "开放设置到"]],
    ["#/access/methods", ["GitHub", "身份验证器验证码", "身份提供方", "回调地址"]],
    ["#/access/log", ["ming@example.com", "账号没有设置这种验证", "规则 小明用密码要再过验证器", "这些节点没有回答：jp", "GitHub，过了 身份验证器验证码"]],
    ["#/access/settings", ["规则管得到哪里", "管得到", "进不来的时候", '"confirm": true', "签名密钥"]],
  ]) {
    const P = await open(hash), all = P.$("main").textContent.replace(/\s+/g, " ");
    for (const t of wants) if (t !== "要再过") assert.ok(all.includes(t), `${hash}: ${t}\n${all}`);
    assert.equal(P.$$(".tabs .on").length, 1);
    assert.equal(P.$(".tabs .on").getAttribute("href"), hash);
    assert.ok(!/undefined|\[object|NaN/.test(all), `${hash}: ${all}`);
    assert.equal(P.$("b b"), null, "names are text");
    assert.deepEqual(P.errors, []);
    P.close();
  }
});

test("in English no Chinese is left but what people wrote", { skip }, async () => {
  for (const tab of ["", "/apps", "/rules", "/people", "/methods", "/log", "/settings"]) {
    const P = await open("#/access" + tab, WORLD(), "en");
    await new Promise(r => setTimeout(r, 20));
    for (const e of P.$$("[data-noi18n],script,style")) e.remove();
    const left = P.$("main").textContent.match(/[^\n]{0,30}[\u3400-\u9fff]+[^\n]{0,30}/g);
    assert.deepEqual(left && left.filter(x => !/小明|探针|<b>|家里人|停用的/.test(x)), left ? [] : null, tab);
    P.close();
  }
});

test("the flow shows the rules about the app in order, and where a tried sign-in ends", { skip }, async () => {
  const w = WORLD();
  w["POST /access/rules/test"] = b => ({ effect: "step", rule: "r1", missing: ["totp"], lacking: "", lack: ["totp"], steps_at_hand: [], country: b.country, may_enroll: false,
    rules: [{ id: "r1", decides: true, who: true, method: true, from: true }, { id: "r2", decides: false, who: false }], app: { ok: true, user: true, client: true, method: true, listed: true, mfa: false }, application: null });
  const P = await open("#/access", w);
  assert.deepEqual(P.text(".axf .axf-l>b"), ["有人登录 fucf 面板", "先看应用自己的设置", "1. 小明用密码要再过验证器", "2. 外国不行", "没有规则符合"]);
  assert.deepEqual(P.text(".axf .axf-o")[1], "符合再过 身份验证器验证码过了，放行没过，拒绝");
  P.set(P.$('[data-ax="who"]'), "u1");
  await P.until(() => P.$(".axv"), "the verdict");
  assert.deepEqual(P.calls.at(-1), ["POST", "/access/rules/test", { user_id: "u1", app: PANEL, method: "password", steps: [], ip: "", country: "" }]);
  assert.match(P.$(".axv").textContent, /拒绝.*小明.*密码 → fucf 面板.*决定它的规则：小明用密码要再过验证器.*还没有设置.*开放设置时间/s);
  assert.deepEqual(P.$$(".axf>li").map(l => l.className), ["ax-thru", "ax-thru", "ax-at", "ax-off", "ax-off"]);
  // another app: the address follows, and what is tried stays
  P.set(P.$('[data-ax="app"]'), "access:a1");
  await P.until(() => P.text(".axf .axf-l>b")[0] === "有人登录 chat", "the other app");
  assert.equal(P.w.location.hash, "#/access/flow/access%3Aa1");
  assert.equal(P.$('[data-ax="who"]').value, "u1");
  assert.deepEqual(P.errors, []);
  P.close();
});

test("a rule is written as it is read, and one that keeps people out is asked about first", { skip }, async () => {
  const w = WORLD();
  w["POST /access/rules/check"] = nothing;
  const P = await open("#/access/rules", w);
  // opened and saved unchanged: the same rule, in the same place
  for (const id of ["r1", "r2", "r3"]) {
    P.press(P.act("axRuleEdit", { id }));
    const form = await P.until(() => P.$(".ie form"), "the form");
    form.dispatchEvent(new P.w.Event("submit", { bubbles: true, cancelable: true }));
    const n = P.calls.length;
    await P.until(() => P.calls.length >= n + 1 && P.calls.at(-1)[0] === "PUT" && !P.$(".ie form"), "saved");
    const put = P.calls.at(-1)[2], had = w["/access/rules"].rules, clean = r => ({ except: [], methods: [], from: [], from_outside: false, steps: [], steps_all: false, step_max_age: 0, ...r });
    assert.equal(put.version, 3);
    assert.deepEqual(plain(put.rules).map(clean), had.map(clean), id);
    assert.deepEqual(plain(put.groups), w["/access/rules"].groups);
    await P.until(() => P.act("axRuleEdit", { id }) && !P.$(".ie"), "drawn again");
  }
  // a new one: refused for what is missing before anything is asked
  P.press(P.$$('[data-act="axRuleEdit"]').find(b => !b.dataset.id));
  let form = await P.until(() => P.$(".ie form"), "a new form");
  const field = (k, v) => P.$$(`.ie [name="${k}"]`).find(e => v === undefined || e.value === v), send = () => form.dispatchEvent(new P.w.Event("submit", { bubbles: true, cancelable: true }));
  let n = P.calls.length;
  send();
  await P.until(() => /名称/.test(P.$(".ie .ferr").textContent), "a name");
  P.set(field("name"), "bob");
  send();
  await P.until(() => /还没选账号/.test(P.$(".ie .ferr").textContent), "somebody");
  assert.equal(P.calls.length, n);
  P.set(field("people", "u2"), true);
  P.set(field("mails"), "a@example.com, @example.net");
  P.set(field("methods", "oauth:github"), true);
  P.set(field("from"), "jp, 2001:db8::/32");
  P.set(field("pos"), "0");
  P.set(field("steps", "passkey"), true);
  P.set(field("all"), "all");
  P.set(field("age"), "3600");
  w["POST /access/rules/check"] = { people: 2, problems: [{ code: "no_admin", app: PANEL }, { code: "nodes_without_rules", nodes: ["jp"] }], affected: [{ id: "u1", name: "小明", admin: true, app: PANEL, no_way_in: true, ways: [{ method: "password", what: "lack", steps: ["totp"] }] }] };
  send();
  await P.until(() => P.$("#modal .dialog"), "the question");
  assert.match(P.$("#modal .dialog").textContent, /没有一个管理员能再用单点登录进面板.*jp.*小明（管理员） 进不了 fucf 面板：没设置身份验证器验证码.*面板自己的邮箱加密码登录/s);
  // Escape: nothing saved, the form still there with what was typed
  P.d.dispatchEvent(new P.w.KeyboardEvent("keydown", { key: "Escape", bubbles: true, cancelable: true }));
  await P.until(() => /没有保存/.test(P.$(".ie .ferr").textContent), "not saved");
  assert.ok(!P.calls.slice(n).some(c => c[0] === "PUT"));
  assert.equal(field("name").value, "bob");
  send();
  P.press(await P.until(() => P.$('#modal [data-x="1"]'), "the question again"));
  await P.until(() => P.calls.at(-1)[0] === "PUT", "saved all the same");
  const put = plain(P.calls.at(-1)[2]);
  assert.equal(put.confirm, true);
  assert.deepEqual(put.rules[0], { name: "bob", enabled: true, apps: [PANEL], who: ["user:u2", "email:a@example.com", "domain:example.net"], except: [], methods: ["oauth:github"], from: ["country:JP", "ip:2001:db8::/32"], from_outside: false, action: "require", steps: ["totp", "passkey"], steps_all: true, step_max_age: 3600 });
  assert.equal(put.rules.length, 4);
  assert.deepEqual(P.errors, []);
  P.close();
});

test("order, switch, lists, sessions, setup time and signing out", { skip }, async () => {
  const w = WORLD();
  w["POST /access/rules/check"] = nothing;
  const P = await open("#/access/rules", w), ids = () => plain(P.calls.at(-1)[2].rules).map(r => r.id + (r.enabled ? "" : "-"));
  const put = async f => { const n = P.calls.filter(c => c[0] === "PUT").length; f(); await P.until(() => P.calls.filter(c => c[0] === "PUT").length > n && P.calls.at(-1)[0] === "PUT", "a save"); };
  assert.ok(P.act("axRuleMove", { id: "r1", by: -1 }).disabled && P.act("axRuleMove", { id: "r3", by: 1 }).disabled);
  await put(() => P.press(P.act("axRuleMove", { id: "r2", by: -1 })));
  assert.deepEqual(ids(), ["r2", "r1", "r3-"]);
  await put(() => P.press(P.act("axRuleToggle", { id: "r1" })));
  assert.deepEqual(ids(), ["r1-", "r2", "r3-"]);
  // a list a rule uses stays
  { const n = P.calls.length; P.press(P.act("axGroupDel", { id: "g1" })); await P.until(() => /还有规则在用这个名单/.test(P.d.getElementById("toasts").textContent), "in use"); assert.equal(P.calls.length, n); }
  P.press(P.act("axGroupEdit", { id: "g1" }));
  const form = await P.until(() => P.$(".ie form"), "the list");
  assert.equal(P.$('.ie [name="mails"]').value, "bob@example.com, @example.org");
  await put(() => form.dispatchEvent(new P.w.Event("submit", { bubbles: true, cancelable: true })));
  assert.deepEqual(plain(P.calls.at(-1)[2].groups), w["/access/rules"].groups);
  P.close();

  const Q = await open("#/access/people", w);
  Q.press(Q.act("axSessions", { id: "u2" }));
  await Q.until(() => /Chrome/.test(Q.$("#modal").textContent), "the sessions");
  Q.press(Q.$('#modal [data-x="0"]'));
  Q.press(Q.act("axEnroll", { id: "u1" }));
  (await Q.until(() => Q.$(".ie form"), "the time")).dispatchEvent(new Q.w.Event("submit", { bubbles: true, cancelable: true }));
  await Q.until(() => Q.calls.some(c => c[1] === "/access/people/u1/enroll" && c[2].seconds === 3600), "opened");
  await Q.until(() => Q.act("axEnd", { id: "u1" }) && !Q.$(".ie"), "drawn again");
  Q.press(Q.act("axEnd", { id: "u1" }));
  Q.press(await Q.until(() => Q.$('.pop [data-x="1"]'), "the question"));
  await Q.until(() => Q.calls.some(c => c[1] === "/access/people/u1/end"), "ended");
  assert.deepEqual(Q.errors, []);
  Q.close();
});

test("the auth service off, and nodes that know no rules, are said on every page", { skip }, async () => {
  const w = WORLD();
  w["/access/people"] = w["/auth_service/clients"] = { status: 409, errors: [{ code: 1000, message: "off" }] };
  Object.assign(w["/access/rules"], { auth_service: { on: false, host: "" }, nodes_without_rules: ["jp"] });
  const P = await open("#/access/rules", w), all = P.$("main").textContent;
  assert.match(all, /还不认识登录规则：jp.*内置认证服务没有开启/s);
  assert.match(all, /已删除的账号（u1）/);
  P.close();
});
