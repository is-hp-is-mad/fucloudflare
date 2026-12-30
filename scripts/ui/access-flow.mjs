// The Access area in a real browser, on a running fucf (CI): the built-in auth service with an account of its own; two
// sites behind Access, and a sign-out at the auth service that ends both; a rule
// made in the panel's form ("this account with a password also passes its authenticator"), the sign-in it stops, the
// time an administrator opens, the authenticator set up on the way, the next sign-in with a code, the way back in; and
// how the pages of the panel's Access area lie on the screen. Leaves accounts, rules and a log behind for the
// screenshots after it (layout-check.mjs).
//   node scripts/ui/access-flow.mjs <panel-url> <session-token> <zone-id> <edge https port> <out-dir>
import { chromium } from "playwright";
import { createHmac } from "node:crypto";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";

const [panel, token, zone, port, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const HOST = "id.example.com", site = "https://" + HOST, PW = "a long ui check password";
const bad = m => { console.error("sign-in rules: " + m); process.exit(1); };
const api = async (method, path, body) => {
  const r = await fetch(panel.replace(/\/$/, "") + "/client/v4" + path, { method, headers: { authorization: "Bearer " + token, "content-type": "application/json" }, body: body && JSON.stringify(body) });
  const d = await r.json();
  if (!d.success) bad(`${method} ${path}: ${JSON.stringify(d.errors)}`);
  return d.result;
};
const code = (secret, at = Date.now()) => {
  let bits = "";
  for (const c of secret.replace(/\s/g, "")) bits += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g).map(b => parseInt(b, 2))), n = Buffer.alloc(8);
  n.writeBigUInt64BE(BigInt(Math.floor(at / 30000)));
  const h = createHmac("sha1", key).update(n).digest(), o = h[19] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1e6).padStart(6, "0");
};

// (a headless browser does not get past the human check in front of a password: off until the end)
await api("PATCH", "/system/settings", { sign_in_check: "off" });
// (the certificate goes again at the end: with one, the zone sends http to https, and what CI does next is http)
let cert;
{
  const dir = mkdtempSync(tmpdir() + "/fucf-ui-");
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", "-subj", "/CN=example.com", "-addext", "subjectAltName=DNS:example.com,DNS:*.example.com", "-keyout", dir + "/key.pem", "-out", dir + "/cert.pem"], { stdio: "ignore" });
  cert = await api("POST", `/zones/${zone}/custom_certificates`, { certificate: readFileSync(dir + "/cert.pem", "utf8"), private_key: readFileSync(dir + "/key.pem", "utf8") });
}
const { d1_database_id: db } = await api("PUT", "/auth_service", { enabled: true, host: HOST, vars: { ISSUER: site } });
const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP *.example.com 127.0.0.1:${port}`] });
const back = "http://127.0.0.1:8787/client/v4/auth/oauth/callback";
const ask = `${site}/authorize?` + new URLSearchParams({ response_type: "code", client_id: "dashboard-fucloudflare", redirect_uri: back, scope: "openid email", state: "ui",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256" });
const fresh = async (opt = {}) => { const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, locale: "zh-CN", ignoreHTTPSErrors: true, ...opt }), page = await ctx.newPage(); page.on("pageerror", e => bad(String(e))); return page; };
const body = async page => (await page.locator("body").innerText()).replace(/\s+/g, " ").slice(0, 500);
const shot = (page, name) => page.screenshot({ path: `${out}/access-${name}.png`, fullPage: true });

// two accounts at the service: the first is its administrator
{
  const page = await fresh();
  for (const [name, email] of [["xiaoming", "ming@example.com"], ["bob", "bob@example.com"]]) {
    await page.goto(site + "/login", { waitUntil: "networkidle" });
    const st = await page.evaluate(async d => (await fetch("/register", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(d) })).status, { email, username: name, name, password: PW });
    // (registration closes behind the first account: the second is made below)
    if (st !== 201 && name === "xiaoming") bad("no account: " + st);
  }
  await page.context().close();
}
await api("POST", `/d1/database/${db}/query`, { sql: "UPDATE users SET role = 'admin' WHERE username = 'xiaoming'" });
const people = (await api("GET", "/access/people")).people;
const ming = people.find(p => p.username === "xiaoming") || bad("the account is not in the list");
const signIn = async page => {
  await page.goto(ask, { waitUntil: "networkidle" });
  await page.fill("#login-id", "xiaoming"); await page.fill("#login-pw", PW);
  await page.click("#form-login button[type=submit]");
};
// the app's code, whatever page says yes on the way
const arrives = async (page, press) => {
  const got = page.waitForRequest(q => q.url().startsWith(back), { timeout: 15000 }).catch(() => null);
  await press();
  const yes = page.locator('button[value="allow"], #btn-allow');
  await yes.first().click({ timeout: 4000 }).catch(() => {});
  const req = await got;
  if (!req || !new URL(req.url()).searchParams.get("code")) bad("no code for the app; at " + new URL(page.url()).pathname + ": " + await body(page));
};

// without rules: straight in
{ const page = await fresh(); await arrives(page, () => signIn(page)); await page.context().close(); }

// signed in to two sites behind Access with one sign-in; signed out at the auth service, both ask again, and the site
// of another browser does not
{
  const up = await fetch(panel.replace(/\/$/, "") + "/client/v4/workers/scripts/ui-behind", { method: "PUT", headers: { authorization: "Bearer " + token, "content-type": "application/javascript" },
    body: 'export default { fetch: r => new Response("<p>behind Access: " + new URL(r.url).hostname, { headers: { "content-type": "text/html" } }) }' });
  if (!up.ok) bad("no Worker for the sites: " + await up.text());
  await api("POST", "/access/settings/builtin", {});
  for (const n of ["one", "two"]) {
    await api("POST", `/zones/${zone}/dns_records`, { type: "A", name: n + ".example.com", content: "192.0.2.1", proxied: true });
    await api("POST", `/zones/${zone}/workers/routes`, { pattern: n + ".example.com/*", script: "ui-behind" });
    await api("POST", `/zones/${zone}/access/apps`, { name: "site " + n, domain: n + ".example.com", decision: "allow", include: { everyone: true } });
  }
  const at = async (page, n) => { await page.goto(`https://${n}.example.com/`, { waitUntil: "networkidle" }); return new URL(page.url()).hostname.split(".")[0]; };
  const enter = async page => {
    if (await at(page, "one") !== "id") bad("no sign-in asked for in front of a site: " + page.url());
    await page.fill("#login-id", "xiaoming"); await page.fill("#login-pw", PW);
    await page.click("#form-login button[type=submit]");
    await page.waitForURL("https://one.example.com/", { timeout: 15000 }).catch(async () => bad("not back on the site: " + page.url() + " " + await body(page)));
    if (await at(page, "two") !== "two" || !/behind Access: two/.test(await body(page))) bad("the second site asked again: " + await body(page));
  };
  const page = await fresh(), other = await fresh();
  await enter(page); await enter(other);
  await page.goto(site + "/account", { waitUntil: "networkidle" });
  await page.locator("form[action='/logout'] button").first().click({ timeout: 5000 }).catch(async () => bad("no sign-out on the account page: " + await body(page)));
  await page.waitForURL(u => !u.pathname.startsWith("/account"), { timeout: 15000 }).catch(async () => bad("not signed out: " + await body(page)));
  for (const n of ["one", "two"]) if (await at(page, n) !== "id") bad(`${n}.example.com is still open after the sign-out: ` + await body(page));
  if (await at(other, "one") !== "one") bad("another browser's sign-in ended too");
  // the other way round: a site's own sign-out says that it is only for that site
  await other.goto("https://one.example.com/cdn-cgi/access/logout", { waitUntil: "networkidle" });
  if (!/其他站点还登录着/.test(await body(other))) bad("the site's sign-out does not say what stays: " + await body(other));
  await shot(other, "site-signed-out");
  if (await at(other, "two") !== "two") bad("the other site ended with it");
  await page.context().close(); await other.context().close();
  console.log("signed out everywhere behind Access: ok");
}

// the rule, made in the panel
const boss = await fresh({ viewport: { width: 1440, height: 900 } });
await boss.goto(panel, { waitUntil: "networkidle" });
await boss.evaluate(t => localStorage.setItem("fucf_token", t), token);
const go = async (page, hash) => { await page.goto(panel + hash, { waitUntil: "networkidle" }); await page.reload({ waitUntil: "networkidle" }); await page.waitForTimeout(300); };
await go(boss, "#/access/rules");
await boss.click('.ch [data-act="axRuleEdit"]');
await boss.fill('.ie [name="name"]', "小明用密码要再过验证器");
await boss.check(`.ie [name="people"][value="${ming.id}"]`);
await boss.check('.ie [name="methods"][value="password"]');
await shot(boss, "rule-form");
await boss.click(".ie .ie-ft button.pri");
// the only administrator would be shut out: said first
await boss.waitForSelector("#modal .dialog", { timeout: 15000 }).catch(async () => bad("no question before the save: " + await body(boss)));
if (!/没有一个管理员/.test(await boss.locator("#modal .dialog").innerText())) bad("the question does not say it: " + await boss.locator("#modal .dialog").innerText());
await shot(boss, "rule-question");
await boss.click('#modal [data-x="1"]');
await boss.waitForSelector(".ie", { state: "detached", timeout: 15000 });
if ((await api("GET", "/access/rules")).rules.length !== 1) bad("the rule is not there");

// stopped: right password, no authenticator, and no way to add one
const phone = await fresh({ viewport: { width: 390, height: 844 } });
await signIn(phone);
await phone.waitForSelector("text=登录规则没有放行", { timeout: 15000 }).catch(async () => bad("not stopped: " + await body(phone)));
await shot(phone, "stopped");
// the time for it opened: set up on the way, and on to the app
await api("POST", `/access/people/${ming.id}/enroll`, { seconds: 3600 });
await phone.goto(ask, { waitUntil: "networkidle" });
await phone.click("#btn-enroll", { timeout: 15000 }).catch(async () => bad("no setup: " + await body(phone)));
await phone.waitForSelector("#enroll-secret:not(:empty)", { timeout: 10000 }).catch(async () => bad("no key to set up: " + await body(phone)));
const secret = await phone.locator("#enroll-secret").innerText();
await phone.fill("#enroll-code", code(secret));
await phone.click("#f-enroll button[type=submit]");
await phone.waitForSelector("#enroll-codes:not(.hidden)", { timeout: 10000 }).catch(async () => bad("not set up: " + await body(phone)));
await arrives(phone, () => phone.click("#go-on"));
await api("POST", `/access/people/${ming.id}/enroll`, { seconds: 0 });
await phone.context().close();
// the next sign-in asks for the code
{
  const page = await fresh({ colorScheme: "dark" });
  await signIn(page);
  await page.waitForSelector("#totp-code", { timeout: 15000 }).catch(async () => bad("no code asked for: " + await body(page)));
  await shot(page, "code");
  // (a code counts once: the next one)
  await page.fill("#totp-code", code(secret, Date.now() + 30000));
  await arrives(page, () => page.click("#f-totp button[type=submit]"));
  await page.context().close();
}
console.log("sign-in rules: ok");

// more rules, so that the pages have something to show; then how they lie on the screen
const rules = (await api("GET", "/access/rules")).rules;
await api("PUT", "/access/rules", { confirm: true, groups: [{ id: "family", name: "家里人", members: ["email:bob@example.com", "domain:example.org"] }], rules: [...rules,
  { name: "家里人只从这几个地方来，换了地方一律不让进", apps: ["*"], who: ["group:family", "email:a-rather-long-address-that-goes-on@subdomain.example.com"], from: ["country:JP", "ip:203.0.113.0/24", "ip:2001:db8::/32"], from_outside: true, action: "block" },
  { name: "管理员在认证服务里要两样都过", apps: ["auth", "client:fucf-access"], who: ["role:admin"], except: [`user:${ming.id}`], action: "require", steps: ["totp", "passkey"], steps_all: true, step_max_age: 3600 },
  { name: "停用着的", enabled: false, apps: ["*"], who: ["everyone"], action: "allow" }] });
const flow = () => {
  const px = n => Math.round(n * 10) / 10, box = e => { const r = e.getBoundingClientRect(); return { l: r.left, r: r.right, t: r.top, b: r.bottom, w: r.width, h: r.height }; };
  const wrong = [], rows = [...document.querySelectorAll(".axf>li")].map(li => {
    const l = box(li.querySelector(".axf-l")), a = li.querySelector(".axf-a"), o = li.querySelector(".axf-o");
    return { row: box(li), l, a: a && box(a), o: o && box(o) };
  });
  const narrow = innerWidth <= 760, near = (x, y, what) => { if (Math.abs(x - y) > 1.5) wrong.push(`${what}: ${px(x)} and ${px(y)}`); };
  rows.forEach((r, i) => {
    near(r.l.l, rows[0].l.l, `row ${i}: left edges`);
    if (i) near(r.row.t - rows[i - 1].row.b, 36, `row ${i}: the gap above`);
    if (!r.o) return;
    if (narrow) { near(r.l.r, r.o.r, `row ${i}: right edges`); if (r.o.t < r.l.b + 8) wrong.push(`row ${i}: the outcome runs into its rule`); }
    else { near(r.l.r, r.a.l, `row ${i}: the arrow starts at the rule`); near(r.a.r, r.o.l, `row ${i}: the arrow ends at the outcome`); near((r.o.t + r.o.b) / 2, (r.a.t + r.a.b) / 2, `row ${i}: the arrow meets the outcome's middle`); near(r.l.h, r.row.h, `row ${i}: the rule is as high as its row`); near(r.o.l, rows.find(x => x.o).o.l, `row ${i}: outcomes in line`); }
  });
  const labels = [...document.querySelectorAll(".axf-d,.axf-a span")].filter(e => e.getClientRects().length && e.scrollWidth > e.clientWidth + 1).map(e => e.textContent);
  if (labels.length) wrong.push("labels cut: " + labels.join(", "));
  const row = [...document.querySelectorAll(".axq>.f>select,.axq>.f>input")].map(box), byTop = {};
  for (const r of row) (byTop[Math.round(r.t)] = byTop[Math.round(r.t)] || []).push(r.h);
  return { wrong, rows: rows.length, first: rows[1] && { rule: [px(rows[1].l.w), px(rows[1].l.h)], outcome: rows[1].o && [px(rows[1].o.w), px(rows[1].o.h)] }, fields: Object.entries(byTop).map(([t, h]) => [Number(t), h.length, [...new Set(h.map(px))]]), wide: document.documentElement.scrollWidth - document.documentElement.clientWidth };
};
let wrong = 0;
for (const [vp, viewport] of [["desktop", { width: 1440, height: 900 }], ["laptop", { width: 1024, height: 768 }], ["mobile", { width: 390, height: 844 }]]) for (const [scheme, lang] of [["light", "zh"], ["dark", "en"]]) {
  const page = await fresh({ viewport, colorScheme: scheme });
  await page.goto(panel, { waitUntil: "networkidle" });
  await page.evaluate(([t, l]) => { localStorage.setItem("fucf_token", t); localStorage.setItem("fucf_lang", l); }, [token, lang]);
  const see = async name => {
    const m = await page.evaluate(flow);
    console.log(`measure flow ${vp}-${scheme}-${name}`, JSON.stringify(m));
    if (m.wrong.length || m.wide > 0) wrong++;
    await shot(page, `flow-${vp}-${scheme}-${name}`);
  };
  await go(page, "#/access");
  await see("plain");
  // from the keyboard: choosing an account draws the way it takes, and the field keeps the focus
  await page.focus('[data-ax="who"]');
  await page.selectOption('[data-ax="who"]', ming.id);
  await page.waitForSelector(".axv", { timeout: 15000 }).catch(async () => bad("nothing tried: " + await body(page)));
  if (await page.evaluate(() => document.activeElement && document.activeElement.dataset.ax) !== "who") bad("the field lost the focus");
  if (!(await page.locator(".axf>li.ax-at").count())) bad("the flow does not show where it ended");
  await see("tried");
  await page.context().close();
}
await browser.close();
await api("DELETE", `/zones/${zone}/custom_certificates/${cert.id}`);
await api("PATCH", "/system/settings", { sign_in_check: "on" });
if (wrong) bad(`${wrong} drawings do not line up (see the lines above)`);
