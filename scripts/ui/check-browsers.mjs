// Runs scripts of the human check (src/edge/check, dumped by its test dump_checks) in real browsers, on a page that does what
// the fcf page scripts do, clicks and types as asked, and writes down what each would send: judge_checks then reads the answers
// as the edge does. Nothing is wrong when every browser's answer opens, its engine's answers are right and its work is done.
// usage: node check-browsers.mjs <dir of dump_checks> [chromium,firefox,webkit]
import { createRequire } from "node:module";
import fs from "node:fs";
const pw = createRequire(process.cwd() + "/x.js")(process.env.FCF_PLAYWRIGHT || "playwright");

const [dir, which = "chromium"] = process.argv.slice(2);
const jobs = fs.readdirSync(dir).filter(f => /^\d+\.js$/.test(f)).sort();
const PAGE = `<!doctype html><title>t</title><style>*{transform:none}div{padding:3px!important}</style><main><div id=box style="width:280px;height:60px;border:1px solid">box</div></main><script>
window.__fcfh = (key, run) => { window.__reg = key; window.__took = performance.now(); run({ mayAsk: true, state(s) { window.__state = s; }, ask(then) { const b = document.getElementById("box"); b.addEventListener("click", then); window.__asked = true; return b; }, done(r) { window.__done = r; }, next(u, k) { window.__done = { next: u }; } }); };
</script>`;
for (const name of which.split(",")) {
  const browser = await pw[name].launch(process.env.FCF_BROWSER ? { executablePath: process.env.FCF_BROWSER, args: ["--no-sandbox"] } : {});
  for (const f of jobs) {
    const meta = JSON.parse(fs.readFileSync(`${dir}/${f}on`, "utf8"));
    // every other one on a phone's screen, slowed down where the browser can be
    const phone = meta.i % 8 > 3;
    const page = await browser.newPage(phone ? { viewport: { width: 390, height: 780 }, hasTouch: name !== "firefox", deviceScaleFactor: 2.6 } : { viewport: { width: 1200, height: 800 } });
    const seen = [];
    let body = null, at = 0;
    page.on("pageerror", e => seen.push("pageerror: " + e.message));
    page.on("console", m => { if (m.type() === "error") seen.push(m.text().slice(0, 200)); });
    await page.route("**/*", r => {
      const path = new URL(r.request().url()).pathname;
      if (path === "/") return r.fulfill({ contentType: "text/html", body: PAGE });
      if (path === "/s.js") return r.fulfill({ contentType: "text/javascript", body: fs.readFileSync(`${dir}/${f}`, "utf8") });
      if (path === meta.path && r.request().method() === "POST") { body = JSON.parse(r.request().postData()); at = Date.now(); return r.fulfill({ contentType: "application/json", body: "{\"ok\":true}" }); }
      return r.fulfill({ status: 404, body: "" });
    });
    await page.goto("http://example.com/");
    if (phone && name === "chromium") { const c = await page.context().newCDPSession(page); await c.send("Emulation.setCPUThrottlingRate", { rate: 6 }); }
    const began = Date.now();
    await page.addScriptTag({ url: "/s.js" });
    try {
      if (meta.kind === "click") {
        await page.waitForFunction(() => window.__asked, null, { timeout: 15000 });
        await page.mouse.move(400, 300); await page.mouse.move(120, 40, { steps: 12 });
        await page.waitForTimeout(200);
        await page.click("#box", { position: { x: 31, y: 17 } });
      }
      if (meta.kind === "picture" || meta.kind === "sound") {
        const input = page.locator("form input");
        await input.waitFor({ timeout: 15000 });
        if (meta.kind === "sound") await page.locator("main button").first().click();
        await page.waitForTimeout(400);
        if (process.env.FCF_SHOTS) await page.screenshot({ path: `${process.env.FCF_SHOTS}/${name}-${meta.kind}-${phone ? "phone" : "desktop"}.png` });
        await input.fill(meta.say);
        await input.press("Enter");
      }
      for (let i = 0; i < 600 && !body; i++) await page.waitForTimeout(50);
      await page.waitForFunction(() => window.__done, null, { timeout: 5000 });
      const left = await page.evaluate(() => document.querySelectorAll("iframe, fcf-probe, main form").length);
      if (left) seen.push(`${left} elements left behind`);
    } catch (e) { seen.push("stuck: " + e.message.slice(0, 300) + " " + JSON.stringify(await page.evaluate(() => [window.__reg, window.__state, window.__done]).catch(String))); }
    if (seen.length) console.log(name, f, seen.join("; "));
    fs.writeFileSync(`${dir}/${f.slice(0, -3)}.answer.${name}.json`, JSON.stringify({ i: meta.i, ms: at - began, seen, body }));
    await page.close();
  }
  await browser.close();
}
