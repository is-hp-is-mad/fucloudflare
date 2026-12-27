// Asks real browsers the questions of src/edge/check/engine.rs, many of each family, and the features of facts.tsv: what they
// answer must be what the edge expects of them, or people would be taken for machines.
// usage: node engine-check.mjs <questions.json (FCF_ENGINE_DUMP=… cargo test dump_questions -- --ignored)> <facts.tsv> [chromium,firefox,webkit]
import { createRequire } from "node:module";
import fs from "node:fs";
const pw = createRequire(process.cwd() + "/x.js")(process.env.FCF_PLAYWRIGHT || "playwright");

const [file, facts, which = "chromium"] = process.argv.slice(2);
const questions = JSON.parse(fs.readFileSync(file, "utf8"));
const rows = fs.readFileSync(facts, "utf8").trim().split("\n").slice(2).map(l => l.split("\t"));
let failed = false;
for (const name of which.split(",")) {
  const browser = await pw[name].launch(process.env.FCF_BROWSER ? { executablePath: process.env.FCF_BROWSER, args: ["--no-sandbox"] } : {});
  // as people have them: a desktop, a phone's screen, a page zoomed by the display
  for (const [as, options] of [["desktop", {}], ["phone", { viewport: { width: 390, height: 700 }, deviceScaleFactor: 3 }], ["scaled", { deviceScaleFactor: 1.25 }]]) {
    const page = await browser.newPage(options);
    await page.route("http://example.com/", r => r.fulfill({ contentType: "text/html", body: "<!doctype html><style>div{padding:3px!important}</style><p>a page" }));
    await page.goto("http://example.com/");
    const got = await page.evaluate(({ questions, names }) => {
      const mk = (d, p, css) => { const e = d.createElement("div"); e.style.cssText = "display:block;margin:0;padding:0;border:0 solid;box-sizing:content-box;float:none;position:static;min-width:0;max-width:none;zoom:1;" + css; p.appendChild(e); return e; };
      const wide = e => e.getBoundingClientRect().width, tall = e => e.getBoundingClientRect().height;
      const frame = () => { const f = document.createElement("iframe"); f.style.cssText = "position:fixed!important;left:-10000px!important;top:0!important;width:400px!important;height:200px!important;border:0!important;display:block!important;"; document.body.appendChild(f); return f; };
      const out = [];
      for (let i = 0; i < questions.length; i += 8) {
        const f = frame(), d = f.contentDocument;
        for (const q of questions.slice(i, i + 8)) {
          let v;
          try { v = new Function("d", "r", "w", "mk", "wide", "tall", q.js)(d, d.body, f.contentWindow, mk, wide, tall); v = typeof v === "number" ? Math.round(v) : String(v); } catch (e) { v = String(e); }
          out.push(v);
          while (d.body.firstChild) d.body.removeChild(d.body.firstChild);
        }
        f.remove();
      }
      const W = frame().contentWindow;
      return { out, facts: names.map(n => { const m = /^(\w+)([.:])(\w+)$/.exec(n); if (!m) return n in W; const o = W[m[1]]; return o ? m[3] in (m[2] === ":" || !o.prototype ? o : o.prototype) : false; }) };
    }, { questions, names: rows.map(r => r[0]) });
    const families = {}, wrong = [];
    questions.forEach((q, i) => {
      const f = (families[q.family] ||= [0, 0]); f[0]++;
      // (not judged in this browser: engine.rs says so)
      if (q.since[["chromium", "firefox", "webkit"].indexOf(name)] === 999900) return;
      if (typeof got.out[i] !== "number" || Math.abs(got.out[i] - q.want) > q.slack) { f[1]++; if (f[1] <= 2) wrong.push(`${q.family}: ${got.out[i]}, not ${q.want}: ${q.js}`); }
    });
    // the version by Playwright's build (its WebKit is ahead of Safari's: only what every Safari has can be compared)
    const major = Number(browser.version().split(".")[0]) * 100, at = ["chromium", "firefox", "webkit"].indexOf(name);
    const odd = rows.filter((r, i) => (Number(r[at + 1]) > 0 && major >= Number(r[at + 1])) !== got.facts[i] && !(name === "webkit" && got.facts[i])).map(r => r[0]);
    const bad = Object.entries(families).filter(([, [, n]]) => n);
    console.log(`${name} ${browser.version()} ${as}: ${questions.length} questions, wrong: ${bad.map(([f, [n, w]]) => `${f} ${w}/${n}`).join(", ") || "none"}; features not as the table says: ${odd.join(" ") || "none"}`);
    for (const w of wrong) console.log("  " + w);
    // (Safari's features are not judged, facts.rs is only told of them; Playwright's build leaves some out)
    if (bad.length || (name !== "webkit" && odd.length > 6)) failed = true;
    await page.close();
  }
  await browser.close();
}
process.exit(failed ? 1 : 0);
