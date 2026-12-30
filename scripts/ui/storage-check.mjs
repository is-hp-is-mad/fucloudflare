// The panel's Workers, KV and D1 pages, used in Chromium the way a person does, on a throwaway instance: a Worker made,
// given a variable, a binding and a cron trigger, its code changed from the keyboard; a namespace and its keys; a
// database, its tables and rows; reload, back and old addresses. Everything it makes it deletes again.
//   node scripts/ui/storage-check.mjs <panel-url> <session-token> <zone-id> <out-dir>
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import assert from "node:assert/strict";

const [panel, token, zone, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
const page = await (await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "zh-CN" })).newPage();
page.setDefaultTimeout(15000);
const errors = [];
page.on("pageerror", e => errors.push(String(e)));
const api = async (path, init = {}) => (await fetch(new URL("/client/v4" + path, panel), { ...init, headers: { Authorization: "Bearer " + token, ...init.headers } })).json();
// page.waitForFunction evaluates a string again and again, which the panel's CSP refuses: asked from here instead
const until = async (fn, arg, ms = 15000) => {
  for (const end = Date.now() + ms; Date.now() < end; await page.waitForTimeout(100)) if (await page.evaluate(fn, arg).catch(() => false)) return;
  throw new Error(`waited ${ms} ms for ${fn} ${arg ?? ""}`);
};
const act = (name, where = "") => page.locator(`${where} [data-act="${name}"]`).first();
const field = name => page.locator(`.ie [name="${name}"]`);
const save = async () => { await page.click(".ie button.pri"); await page.waitForSelector(".ie", { state: "detached" }); };
const sure = async () => { await page.waitForSelector(".pop"); await page.locator(".pop button").last().click(); await page.waitForSelector(".pop", { state: "detached" }); };
const at = hash => until(h => location.hash === h, hash);
const says = text => until(t => document.querySelector("#app .wrap") && document.querySelector("#app .wrap").textContent.includes(t), text);
const open = async hash => { await page.goto(panel + hash); await until(h => location.hash === h && document.querySelector("#app .ph h1"), hash); await page.waitForLoadState("networkidle"); };
const steps = [];
const step = async (name, f) => { steps.push(name); await f(); console.log("ok", name); };

try {
  await page.goto(panel, { waitUntil: "networkidle" });
  await page.evaluate(t => localStorage.setItem("fucf_token", t), token);
  await page.reload({ waitUntil: "networkidle" });

  await step("a new Worker leads to its own page", async () => {
    await open("#/workers");
    await act("workerNew", ".ph").click();
    await field("name").fill("ui-made");
    await save(); await at("#/workers/ui-made"); await says("还没有绑定");
  });
  await step("a variable and a secret: the secret's value is not on the page", async () => {
    await page.click('.tabs a[href="#/workers/ui-made/vars"]'); await at("#/workers/ui-made/vars");
    for (const [name, type, value] of [["SITE", "text", "https://example.com"], ["PIN", "secret", "hidden-one"]]) {
      await act("wVar", ".ch").click();
      await field("env").fill(name); await field("type").selectOption(type); await field("value").fill(value);
      await save(); await says(name);
    }
    assert.ok(!(await page.content()).includes("hidden-one"));
    assert.deepEqual((await api("/workers/scripts/ui-made/settings")).result.secret_vars, ["PIN"]);
  });
  await step("a binding chosen from the namespaces there are", async () => {
    await page.click('.tabs a[href="#/workers/ui-made/bindings"]'); await at("#/workers/ui-made/bindings");
    await act("wBind", ".ch").click(); await page.waitForSelector(".ie");
    assert.equal(await field("d1").isVisible(), false, "only the fields of the chosen kind show");
    await field("type").selectOption("d1"); await field("env").fill("DB"); await field("d1").selectOption({ label: "shop" });
    await save(); await says("env.DB");
  });
  await step("a cron trigger", async () => {
    await page.click('.tabs a[href="#/workers/ui-made/triggers"]'); await at("#/workers/ui-made/triggers");
    await act("wCron", ".ch").click(); await field("cron").fill("0 3 * * *");
    await save(); await says("0 3 * * *");
  });
  await step("code changed and saved with Ctrl+S; a mistake is told beside it; an edit outlives a look at another page", async () => {
    await page.click('.tabs a[href="#/workers/ui-made/code"]'); await page.waitForSelector("#wCode");
    await page.fill("#wCode", "export default { fetch( }");
    await page.press("#wCode", "Control+s");
    await page.waitForSelector("#wCodeErr:not(:empty)");
    await page.fill("#wCode", 'export default { fetch() { return new Response("changed"); } };');
    await page.click('.nv[href="#/kv"]'); await at("#/kv"); await page.waitForSelector('.ph [data-act="kvNsAdd"]');
    await page.goBack(); await page.waitForSelector("#wCode");
    assert.match(await page.inputValue("#wCode"), /changed/);
    await page.press("#wCode", "Control+s");
    await until(() => document.querySelector('[data-act="wSave"]') && document.querySelector('[data-act="wSave"]').disabled);
    assert.match(await (await fetch(new URL("/client/v4/workers/scripts/ui-made", panel), { headers: { Authorization: "Bearer " + token } })).text(), /changed/);
  });
  await step("a route, and the settings' switch", async () => {
    await page.click('.tabs a[href="#/workers/ui-made/domains"]'); await page.waitForSelector('[data-act="wRouteEdit"]');
    await act("wRouteEdit", ".ch").click(); await field("pattern").fill("example.com/ui-made/*");
    await save(); await says("example.com/ui-made/*");
    assert.ok((await api(`/zones/${zone}/workers/routes`)).result.some(r => r.script === "ui-made"));
    await act("wRouteDel").click(); await sure(); await says("还没有路由");
    await page.click('.tabs a[href="#/workers/ui-made/settings"]'); await page.waitForSelector('[data-wcache="enabled"]', { state: "attached" });
    await page.locator('.sw:has([data-wcache="enabled"])').click();
    await until(() => document.querySelector('[data-wcache="enabled"]').defaultChecked);
    assert.equal((await api("/workers/scripts/ui-made/settings")).result.cache_options.enabled, true);
  });
  await step("a reload stays on the tab, and deleting goes back to the list", async () => {
    await page.reload({ waitUntil: "networkidle" });
    assert.equal(await page.locator(".tabs .on").textContent(), "设置");
    await act("workerDel").click(); await sure(); await at("#/workers");
    await until(() => !document.querySelector("#app .wrap").textContent.includes("ui-made"));
  });
  await step("KV: a namespace, a key written, found by its prefix, changed and deleted", async () => {
    await open("#/kv");
    await act("kvNsAdd", ".ph").click(); await field("title").fill("UI_MADE"); await save();
    await until(() => /^#\/kv\/\w+$/.test(location.hash)); await says("还是空的");
    for (const k of ["user:1", "other"]) { await act("kvPut", ".ch").click(); await field("key").fill(k); await field("value").fill("one"); await save(); await says(k); }
    await page.fill("#kvPrefixInput", "user:"); await page.press("#kvPrefixInput", "Enter");
    await until(() => !document.querySelector("#app .wrap").textContent.includes("other"));
    await act("kvView").click(); assert.equal(await field("value").inputValue(), "one"); await field("value").fill("two"); await save();
    await act("kvDel").click(); await sure(); await says("没有找到");
    await page.click('.tabs a:has-text("设置")'); await act("kvNsDel").click(); await sure(); await at("#/kv");
  });
  await step("D1: a database, a table made with SQL, its rows on a page of their own", async () => {
    await open("#/d1");
    await act("d1Add", ".ph").click(); await field("name").fill("ui_made"); await save();
    await until(() => location.hash.startsWith("#/d1/")); await says("还没有表");
    const base = await page.evaluate(() => location.hash);
    await page.click('.tabs a:has-text("查询")'); await page.waitForSelector("#d1SqlBox");
    for (const sql of ['CREATE TABLE "odd name" (id INTEGER, note TEXT)', `INSERT INTO "odd name" VALUES (1, NULL), (2, '')`]) {
      await page.fill("#d1SqlBox", sql); await page.press("#d1SqlBox", "Control+Enter"); await says("执行成功");
      // the answer taken away, so that the next one is not mistaken for this one
      await page.evaluate(() => { WUI.d1Res = null; return render(); });
      await until(() => !document.querySelector("#app .wrap").textContent.includes("执行成功"));
    }
    await page.goto(panel + base); await page.locator('a.nm:has-text("odd name")').click();
    await says("NULL"); await says("CREATE TABLE");
    await page.goBack(); await page.waitForSelector(".tabs");
    await page.click('.tabs a:has-text("设置")'); await act("d1Del").click(); await sure(); await at("#/d1");
  });
  await step("the keyboard: a tab followed with Enter keeps the focus", async () => {
    await open("#/workers/shop-front");
    await page.locator('.tabs a[href="#/workers/shop-front/bindings"]').focus();
    await page.keyboard.press("Enter"); await page.waitForSelector('.tabs a.on[href="#/workers/shop-front/bindings"]');
    assert.equal(await page.evaluate(() => document.activeElement.getAttribute("href")), "#/workers/shop-front/bindings");
  });
  await step("in English, nothing Chinese is left on these pages", async () => {
    await page.evaluate(() => localStorage.setItem("fucf_lang", "en"));
    const kv = (await api("/kv/namespaces")).result[0].id, db = (await api("/d1/database")).result.find(d => d.name === "shop").id, hd = (await api("/hyperdrive/configs")).result[0].id;
    for (const h of ["#/workers", "#/workers/~domains", "#/workers/~crons", "#/workers/~usage", ...["overview", "code", "domains", "bindings", "vars", "triggers", "settings"].map(t => "#/workers/shop-front/" + t), "#/kv", `#/kv/${kv}`, `#/kv/${kv}/settings`,
      "#/d1", `#/d1/${db}`, `#/d1/${db}/tables/orders`, `#/d1/${db}/query`, `#/d1/${db}/settings`, "#/hyperdrive", `#/hyperdrive/${hd}`, "#/workflows", "#/workflows/orders", "#/workflows/orders/settings", "#/workflows/orders/instances/order-1", "#/analytics-engine", "#/analytics-engine/query"]) {
      await open(h); await page.reload({ waitUntil: "networkidle" }); await page.waitForSelector("#app .ph h1");
      const left = await page.evaluate(() => (document.querySelector("#app .wrap").innerText.match(/.{0,30}[\u3400-\u9fff]+.{0,30}/g) || []).slice(0, 5));
      assert.deepEqual(left, [], h);
    }
  });
  assert.deepEqual(errors, [], "errors in the page's script");
} catch (e) {
  await page.screenshot({ path: `${out}/storage-check-failed.png`, fullPage: true }).catch(() => {});
  console.log(`failed at: ${steps[steps.length - 1]}\n${e && e.message}\n${page.url()}\n${(await page.locator("#app .wrap").innerText().catch(() => "")).slice(0, 1500)}\nerrors: ${errors.join("\n")}`);
  process.exitCode = 1;
}
await browser.close();
