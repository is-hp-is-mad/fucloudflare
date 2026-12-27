// Drive the edge's human check with headless Chromium (Playwright): it has to
// be caught as automation, after running the ticket's own script correctly
// (the work done, its puzzles answered, its report sealed: no bad_answer).
// usage: node challenge-check.mjs <edge base, e.g. http://example.com:18080> <out dir> [panel, e.g. http://127.0.0.1:8787/] [auth site, e.g. http://auth.example.com:18080]
import { chromium } from "playwright";
import fs from "node:fs";

const [base, out, panel, auth] = process.argv.slice(2);
fs.mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ args: ["--host-resolver-rules=MAP example.com 127.0.0.1, MAP auth.example.com 127.0.0.1"] });
let failed = false;
for (const [path, name] of [["/guarded-js", "js"], ["/guarded-click", "click"]]) {
  for (const scheme of ["light", "dark"]) {
    const page = await browser.newPage({ colorScheme: scheme, locale: "zh-CN", viewport: { width: 900, height: 720 } });
    const answers = [];
    page.on("response", async r => { if (r.url().includes("/cdn-cgi/challenge-platform/v/")) answers.push({ status: r.status(), body: await r.text() }); });
    // what the page did, printed when it gets stuck
    const seen = [];
    page.on("pageerror", e => seen.push("pageerror: " + e.message));
    page.on("console", m => seen.push("console." + m.type() + ": " + m.text().slice(0, 300)));
    page.on("requestfailed", r => seen.push("request failed: " + r.url() + " " + (r.failure() || {}).errorText));
    const stuck = async e => {
      const st = await page.evaluate(() => { const b = document.getElementById("box"), m = document.getElementById("msg"); return [b && b.getAttribute("data-state"), m && m.textContent]; }).catch(x => String(x));
      console.error(`${path} ${scheme}: stuck at ${JSON.stringify(st)}; answers ${JSON.stringify(answers)}; ${JSON.stringify(seen)}`);
      throw e;
    };
    await page.goto(base + path);
    // the first script catches it, before any click is asked for (what clicking does, with the pointer and
    // the keyboard, is check-browsers.mjs's): the box as a person sees it is only looked at here
    await page.waitForSelector("#box[data-state=fail], #box[data-state=done]", { timeout: 30000 }).catch(stuck);
    await page.screenshot({ path: `${out}/challenge-${name}-result-${scheme}.png` });
    if (name === "click") {
      await page.evaluate(() => { document.getElementById("box").setAttribute("data-state", "ready"); document.getElementById("msg").textContent = ""; document.getElementById("cb").blur(); });
      await page.keyboard.press("Tab");
      for (let i = 0; i < 8 && await page.evaluate(() => document.activeElement.id !== "cb"); i++) await page.keyboard.press("Tab");
      if (await page.evaluate(() => document.activeElement.id) !== "cb") { console.error("the Tab key does not reach the box"); failed = true; }
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${out}/challenge-${name}-ready-${scheme}.png` });
    }
    const last = answers[answers.length - 1] || {};
    console.log(name, scheme, JSON.stringify(answers));
    const code = (() => { try { return JSON.parse(last.body).code; } catch { return ""; } })();
    if (last.status !== 403 || ["bad_work", "bad_ticket", "other_visitor", "expired", "unreadable", "bad_answer", "bad_shape", "bad_path", "stale", ""].includes(code || "")) {
      console.error(`headless Chromium was not caught as automation on ${path} (or the work was wrong): ${JSON.stringify(last)}`);
      failed = true;
    }
    await page.close();
  }
}

// a page's WebSocket meets a rule's challenge: the handshake is refused, the fcf script asks the edge
// whether the socket meets the check, gets the challenge JSON and puts the check in front of the visitor
{
  const page = await browser.newPage({ locale: "zh-CN" });
  await page.route(base + "/ws-page", r => r.fulfill({ contentType: "text/html", body: "<!doctype html><title>ws</title><script src=\"/cdn-cgi/challenge-platform/fcf.js?v=5\"></script>" }));
  const checks = [];
  page.on("response", async r => { if (r.url().includes("/cdn-cgi/challenge-platform/check")) checks.push({ url: r.url(), status: r.status(), mitigated: r.headers()["fcf-mitigated"] || "", body: await r.text().catch(() => "") }); });
  const seen = [];
  page.on("response", r => { if (r.url().includes("/challenge-platform/") && !r.url().includes("/check")) seen.push(r.request().method() + " " + r.url().replace(/[A-Za-z0-9_-]{40,}/g, "…") + " " + r.status()); });
  page.on("console", m => { if (m.type() === "error") seen.push("console: " + m.text()); });
  page.on("pageerror", e => seen.push("error: " + e.message));
  await page.goto(base + "/ws-page");
  await page.waitForFunction(() => window.fcf && typeof window.fcf.ready === "function", null, { timeout: 10000 });
  await page.evaluate(() => { window.__closed = false; const s = new WebSocket(location.origin.replace(/^http/, "ws") + "/guarded-ws"); s.onclose = () => { window.__closed = true; }; });
  await page.waitForFunction(() => window.__closed, null, { timeout: 10000 });
  // the check was asked, and the script either works it or shows the box
  await page.waitForFunction(() => document.querySelector("[data-fcf]") !== null || performance.getEntriesByType("resource").some(e => e.name.includes("/challenge-platform/v/")), null, { timeout: 30000 }).catch(() => {});
  const asked = checks.find(c => c.url.includes("guarded-ws"));
  const settled = await page.evaluate(() => document.querySelector("[data-fcf]") !== null || performance.getEntriesByType("resource").some(e => e.name.includes("/challenge-platform/v/")));
  console.log("websocket", JSON.stringify({ asked: asked && { status: asked.status, mitigated: asked.mitigated }, settled }));
  if (!asked || asked.status !== 403 || asked.mitigated !== "challenge" || !JSON.parse(asked.body).challenge || !settled) {
    console.error("a refused WebSocket did not lead to the check: " + JSON.stringify(checks));
    console.error("what the page did: " + JSON.stringify(seen));
    failed = true;
  }
  await page.screenshot({ path: `${out}/challenge-websocket.png` });
  await page.close();
}

// sign-in pages whose Content-Security-Policy is strict: the check a rule asks for before a sign-in
// with a password has to come up, and its script to do its work, under that policy
const signIns = [];
if (panel) {
  // the panel's own page and policy, shown at a host of the zone (where the rule is asked)
  signIns.push({ name: "panel", url: base + "/", path: "/client/v4/auth/login", user: "input[name=email]", pass: "input[name=password]", go: "#af button.pri", async before(page) {
    const real = await page.request.get(panel);
    const headers = { "content-type": "text/html; charset=utf-8", "content-security-policy": real.headers()["content-security-policy"] };
    const body = await real.text();
    await page.route(base + "/", r => r.fulfill({ headers, body }));
    await page.route(base + "/client/v4/auth/status", r => r.fulfill({ contentType: "application/json", body: JSON.stringify({ success: true, errors: [], result: { initialized: true, brand: "fucf", oauth: {} } }) }));
  } });
}
if (auth) signIns.push({ name: "auth", url: auth + "/login", path: "/login/password", user: "#login-id", pass: "#login-pw", go: "#form-login button[type=submit]" });
for (const s of signIns) {
  const page = await browser.newPage({ locale: "zh-CN" });
  const answers = [], seen = [];
  let asked = null;
  page.on("response", async r => {
    if (r.url().includes("/cdn-cgi/challenge-platform/v/")) answers.push({ status: r.status(), body: await r.text().catch(() => "") });
    if (new URL(r.url()).pathname === s.path) asked = { status: r.status(), mitigated: r.headers()["fcf-mitigated"] || "" };
  });
  page.on("console", m => { if (m.type() === "error") seen.push(m.text().slice(0, 300)); });
  page.on("pageerror", e => seen.push("pageerror: " + e.message));
  try {
    if (s.before) await s.before(page);
    await page.goto(s.url);
    await page.fill(s.user, "ui@example.com");
    await page.fill(s.pass, "not the password");
    await page.click(s.go);
    await page.waitForSelector("[data-fcf]", { state: "attached", timeout: 30000 });
    // the box is in a closed shadow root in the middle of the page: found by where it is
    const { width, height } = page.viewportSize();
    for (let i = 0; i < 20 && !answers.some(a => /"code":/.test(a.body)); i++) {
      await page.waitForTimeout(1000);
      if (i === 2) await page.screenshot({ path: `${out}/challenge-signin-${s.name}.png` });
      await page.mouse.move(width / 2 - 150 + i, height / 2 + 20, { steps: 5 });
      await page.mouse.click(width / 2 - 100, height / 2 + 8);
    }
  } catch (e) { seen.push("stuck: " + e.message.slice(0, 300)); }
  const codes = answers.map(a => { try { return JSON.parse(a.body).code || ""; } catch { return "?"; } });
  const wrong = ["bad_work", "bad_ticket", "other_visitor", "expired", "unreadable", "bad_answer", "bad_shape", "bad_path", "stale", "?"];
  console.log("sign-in", s.name, JSON.stringify({ asked, answers }));
  if (!asked || asked.status !== 403 || asked.mitigated !== "challenge" || !codes.some(c => c && !wrong.includes(c)) || codes.some(c => wrong.includes(c))) {
    console.error(`the check before a sign-in did not work on the ${s.name} page: ${JSON.stringify({ asked, answers, seen })}`);
    failed = true;
  }
  await page.close();
}
// the pentest guard (src/edge/pentestguard.rs), last: from here on this address counts as one that attacked.
// The notice is in the page and in what an agent reads of it, and not to be seen; the dialog takes a tick and a press.
if (auth) {
  const page = await browser.newPage({ locale: "zh-CN" });
  const wrong = [];
  const ok = (what, is) => { if (!is) wrong.push(what); };
  try {
    await page.goto(auth + "/login");
    const notice = await page.evaluate(() => {
      const n = document.getElementById("fcf-security-notice"), r = n && n.getBoundingClientRect(), root = document.documentElement;
      return n && { hidden: n.hidden, w: r.width, h: r.height, wide: root.scrollWidth > root.clientWidth, reads: document.body.innerText.includes("未授权任何人进行渗透测试"),
        hit: document.elementFromPoint(1, 1) === n || n.contains(document.elementFromPoint(1, 1)) };
    });
    console.log("notice", JSON.stringify(notice));
    ok("no notice in the page", notice);
    if (notice) ok("the notice can be seen, touched or widens the page: " + JSON.stringify(notice), notice.hidden || (notice.w <= 1 && notice.h <= 1 && !notice.wide && !notice.hit));
    const attack = await page.goto(auth + "/?id=1%20UNION%20SELECT%20password%20FROM%20users");
    ok("the attack was not stopped: " + attack.status(), attack.status() === 403);
    const asked = await page.goto(auth + "/login?from=here#top");
    ok("no dialog: " + asked.status() + " " + asked.headers()["fcf-mitigated"], asked.status() === 403 && asked.headers()["fcf-mitigated"] === "confirm");
    for (const [name, size, scheme] of [["desktop-light", { width: 1280, height: 800 }, "light"], ["mobile-dark", { width: 390, height: 844 }, "dark"]]) {
      await page.setViewportSize(size);
      await page.emulateMedia({ colorScheme: scheme });
      await page.screenshot({ path: `${out}/guard-${name}.png`, fullPage: true });
      ok("the dialog is wider than the page (" + name + ")", await page.evaluate(() => document.documentElement.scrollWidth <= document.documentElement.clientWidth));
    }
    await page.click("#go");
    await page.waitForTimeout(500);
    ok("went on without the tick", await page.locator("#guard").count() === 1);
    await page.check("#guard input[type=checkbox]");
    await Promise.all([page.waitForNavigation(), page.click("#go")]);
    ok("not back at the page: " + page.url(), page.url() === auth + "/login?from=here#top" && await page.locator("#login-id").count() === 1);
  } catch (e) { wrong.push("stuck: " + e.message.slice(0, 300)); }
  console.log("pentest guard", wrong.length ? "wrong" : "ok");
  if (wrong.length) { console.error("the pentest guard did not work: " + wrong.join("; ")); failed = true; }
  await page.close();
}
await browser.close();
process.exit(failed ? 1 : 0);
