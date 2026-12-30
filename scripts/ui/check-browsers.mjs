// Runs scripts of the human check (src/edge/check, dumped by its test dump_checks) in real browsers, on a page that does what
// the fcf challenge page does, clicks (with the pointer, or Tab and Space or Enter), and writes down what each would send: judge_checks then reads the answers
// as the edge does. Nothing is wrong when every browser's answer opens, its engine's answers are right and its work is done.
// Four of them run once more in a browser with what extensions do to a page (functions wrapped, a property on navigator), one of
// these with navigator.webdriver hidden too, as automation does it.
// usage: node check-browsers.mjs <dir of dump_checks> [chromium,firefox,webkit]
import { createRequire } from "node:module";
import fs from "node:fs";
const pw = createRequire(process.cwd() + "/x.js")(process.env.FCF_PLAYWRIGHT || "playwright");

const [dir, which = "chromium"] = process.argv.slice(2);
let failed = false;
const jobs = fs.readdirSync(dir).filter(f => /^\d+\.js$/.test(f)).sort();
// the challenge page's own scripts and box, on a page whose styles are in the way
const src = f => fs.readFileSync(new URL("../../src/edge/" + f, import.meta.url), "utf8");
const own = src("challenge-host.js").replace("__FCF_MARK_CSS__", "\"\"") + src("challenge-page.js");
const box = /<input type=\\"checkbox\\" id=\\"cb\\"[^>]*>/.exec(src("challenge.rs"))[0].replaceAll("\\\"", "\"");
const page_of = meta => `<!doctype html><title>t</title><style>*{transform:none}div{padding:3px!important}input{position:absolute;opacity:0;width:1px;height:1px;margin:0}</style><a href="#" id="first">first</a>
<main><div id="box" style="width:280px;height:60px;border:1px solid"><label class="fc-hit" style="display:block;height:50px">${box} box</label></div><p id="msg"></p></main><a href="#">last</a>
<script type="application/json" id="fc">${JSON.stringify({ k: meta.reg, w: 20000 })}</script><script>${own}</script>`;
const wraps = () => {
  const wrap = (o, k) => { const f = o[k]; o[k] = function (...a) { return f.apply(this, a); }; };
  wrap(Element.prototype, "attachShadow"); wrap(HTMLCanvasElement.prototype, "getContext"); wrap(HTMLCanvasElement.prototype, "toDataURL"); wrap(Document.prototype, "elementFromPoint");
  Object.defineProperty(navigator, "anExtension", { configurable: true, value: {} });
};
const hides = () => Object.defineProperty(navigator, "webdriver", { configurable: true, get: () => false });
for (const name of which.split(",")) {
  const browser = await pw[name].launch(process.env.FCF_BROWSER ? { executablePath: process.env.FCF_BROWSER, args: ["--no-sandbox"] } : {});
  for (const [f, extension] of [...jobs.map(f => [f, ""]), ...jobs.slice(16, 20).map((f, n) => [f, n === 2 ? "hides" : "wraps"])]) {
    const meta = JSON.parse(fs.readFileSync(`${dir}/${f}on`, "utf8"));
    // every other one on a phone's screen, slowed down where the browser can be
    const phone = meta.i % 8 > 3;
    const page = await browser.newPage(phone ? { viewport: { width: 390, height: 780 }, hasTouch: name !== "firefox", deviceScaleFactor: 2.6 } : { viewport: { width: 1200, height: 800 } });
    if (extension) await page.addInitScript(wraps);
    if (extension === "hides") await page.addInitScript(hides);
    const how = meta.kind === "click" ? ["mouse", "space", "enter"][(meta.i >> 1) % 3] : "";
    const seen = [];
    let body = null, at = 0;
    page.on("pageerror", e => seen.push("pageerror: " + e.message));
    page.on("console", m => { if (m.type() === "error") seen.push(m.text().slice(0, 200)); });
    await page.route("**/*", r => {
      const path = new URL(r.request().url()).pathname;
      if (path === "/") return r.fulfill({ contentType: "text/html", body: page_of(meta) });
      if (path === "/s.js") return r.fulfill({ contentType: "text/javascript", body: fs.readFileSync(`${dir}/${f}`, "utf8") });
      if (path === meta.path && r.request().method() === "POST") { body = JSON.parse(r.request().postData()); at = Date.now(); return r.fulfill({ contentType: "application/json", body: "{\"ok\":false,\"code\":\"noted\"}" }); }
      return r.fulfill({ status: 204, body: "" });
    });
    await page.goto("http://example.com/");
    if (phone && name === "chromium") { const c = await page.context().newCDPSession(page); await c.send("Emulation.setCPUThrottlingRate", { rate: 6 }); }
    const began = Date.now();
    if (how === "enter") { await page.focus("#first"); await page.keyboard.press("Tab"); await page.keyboard.press("Enter"); }
    await page.addScriptTag({ url: "/s.js" });
    try {
      if (meta.kind === "click") {
        const ready = () => page.waitForSelector("#box[data-state=ready]", { timeout: 15000 });
        if (how === "mouse") {
          await ready();
          await page.mouse.move(400, 300); await page.mouse.move(120, 40, { steps: 12 });
          await page.waitForTimeout(200);
          await page.click(".fc-hit", { position: { x: 31, y: 17 } });
        } else {
          // Tab to it from the link before it once it is there, or from the start, and wait on it
          if (how === "space") { await ready(); await page.focus("#first"); await page.keyboard.press("Tab"); }
          else await ready();
          if (await page.evaluate(() => document.activeElement && document.activeElement.id) !== "cb") seen.push("the box does not have the focus");
          await page.waitForTimeout(200);
          await page.keyboard.press(how === "space" ? "Space" : "Enter");
        }
      }
      for (let i = 0; i < 600 && !body; i++) await page.waitForTimeout(50);
      await page.waitForFunction(() => document.getElementById("msg").textContent === "noted", null, { timeout: 5000 });
      const left = await page.evaluate(() => document.querySelectorAll("iframe, fcf-probe").length);
      if (left) seen.push(`${left} elements left behind`);
    } catch (e) { seen.push("stuck: " + e.message.slice(0, 300) + " " + JSON.stringify(await page.evaluate(() => [document.getElementById("box").getAttribute("data-state"), document.getElementById("msg").textContent]).catch(String))); }
    if (seen.length) failed = true, console.log(name, f, extension, seen.join("; "));
    fs.writeFileSync(`${dir}/${f.slice(0, -3)}.answer.${name}${extension && "-" + extension}.json`, JSON.stringify({ i: meta.i, extension, ms: at - began, how, seen, body }));
    await page.close();
  }
  await browser.close();
}
if (failed) process.exit(1);
