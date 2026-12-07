// Drive the edge's human check with headless Chromium (Playwright): it has to
// be caught as automation, after running the ticket's own script correctly
// (the work done, its puzzles answered, its report sealed: no bad_answer).
// usage: node challenge-check.mjs <edge base, e.g. http://example.com:18080> <out dir>
import { chromium } from "playwright";
import fs from "node:fs";

const [base, out] = process.argv.slice(2);
fs.mkdirSync(out, { recursive: true });
const browser = await chromium.launch({ args: ["--host-resolver-rules=MAP example.com 127.0.0.1"] });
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
    // an address that already failed twice (earlier in the same job: headless Chromium gets caught)
    // is asked for a click on a JS challenge too
    await page.waitForSelector("#box[data-state=ready], #box[data-state=fail], #box[data-state=done]", { timeout: 30000 }).catch(stuck);
    if (name === "click" || await page.$("#box[data-state=ready]")) {
      await page.waitForSelector("#box[data-state=ready]", { timeout: 30000 }).catch(stuck);
      await page.screenshot({ path: `${out}/challenge-${name}-ready-${scheme}.png` });
      await page.mouse.move(120, 300); await page.mouse.move(160, 330, { steps: 8 });
      await page.click(".fc-hit");
    }
    await page.waitForSelector("#box[data-state=fail], #box[data-state=done]", { timeout: 30000 }).catch(stuck);
    await page.screenshot({ path: `${out}/challenge-${name}-result-${scheme}.png` });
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
  await page.route(base + "/ws-page", r => r.fulfill({ contentType: "text/html", body: "<!doctype html><title>ws</title><script src=\"/cdn-cgi/challenge-platform/fcf.js?v=4\"></script>" }));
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
await browser.close();
process.exit(failed ? 1 : 0);
