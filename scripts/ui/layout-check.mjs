// Every page of the panel, on a desktop and a phone: text that touches a card's edge, a block that sticks out of
// its card, a page wider than the screen. Writes a full-page screenshot of each page and layout-report.json.
//   node scripts/ui/layout-check.mjs <panel-url> <session-token> <zone-id> <out-dir> [--strict]
// With --strict it exits 1 when it found anything.
import { chromium } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const strict = args.includes("--strict");
const [panel, token, zone, out] = args.filter(a => a !== "--strict");
mkdirSync(out, { recursive: true });

const ACCOUNT = ["overview", "zones", "fleet", "steering", "lists", "workers", "kv", "d1", "proxy", "alerts", "challenges",
  "vulnpatch", "hyperdrive", "authsvc", "access", "tunnels", "account", "users", "system"];
const ZONE = ["overview", "dns", "ssl", "security", "rules", "network", "caching", "workers", "email", "analytics", "logs", "manage"];
const views = [...ACCOUNT.map(v => [v, `#/${v}`]), ...ZONE.map(t => [`zone-${t}`, `#/zone/${zone}/${t}`])];
// forms and boxes opened from a page: [name, page, button]
const opens = [
  ["leaked-cred-form", `#/zone/${zone}/security`, 'button[data-act="leakedCredEdit"]'],
  ["signed-url-paths-form", `#/zone/${zone}/security`, 'button[data-act="signedUrlPaths"]'],
  ["token-form", "#/account", 'button[data-act="tokAdd"]'],
  ["dns-record-ids", `#/zone/${zone}/dns`, 'button[data-act="recIds"]'],
  ["dns-record-edit-form", `#/zone/${zone}/dns`, 'button[data-act="recEdit"][data-id]'],
  ["dns-record-add-form", `#/zone/${zone}/dns`, '.ph button[data-act="recEdit"]'],
  ["dns-record-delete-ask", `#/zone/${zone}/dns`, 'button[data-act="recDel"]'],
  ["dns-record-id-box", `#/zone/${zone}/dns`, 'button[data-act="recApi"]'],
  ["proxy-rule-form", "#/proxy", 'button[data-act="proxyEdit"]'],
  ["proxy-import-form", "#/proxy", 'button[data-act="proxyImport"]'],
];

// runs in the page: what is wrong with the layout of what is on screen now
function inspect() {
  const found = [];
  const vw = document.documentElement.clientWidth;
  const where = el => {
    const card = el.closest(".ie,.card,.drawer,.dialog,.pop");
    const h = card && card.querySelector(".ie-hd h3,.ch h3,header h2,h2,b");
    return (h ? h.textContent.trim().slice(0, 40) : "") + " › " + (el.className && typeof el.className === "string" ? "." + el.className.trim().split(/\s+/).join(".") : el.tagName.toLowerCase());
  };
  if (document.documentElement.scrollWidth > vw + 1) found.push({ what: "page wider than the screen", px: document.documentElement.scrollWidth - vw });
  // text closer than 12px to the side of the card it is in (tables scroll on their own and keep their cells' padding)
  const boxes = document.querySelectorAll(".card,.ie,.drawer .dbody,.dialog,.pop");
  for (const box of boxes) {
    const b = box.getBoundingClientRect();
    if (!b.width) continue;
    const walker = document.createTreeWalker(box, NodeFilter.SHOW_TEXT, { acceptNode: n => n.textContent.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_REJECT });
    const seen = new Set();
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const el = n.parentElement;
      if (!el || (el.closest(".tw") && !box.closest(".tw") && !box.matches(".ie")) || el.closest(".sr,select,option,textarea,.xb") || seen.has(el)) continue;
      // a form in a table row is checked as a box of its own, not as a part of the card the table is in
      if (el.closest(".ie") && el.closest(".ie") !== box && box.contains(el.closest(".ie")) && el.closest(".tw")) continue;
      const cs = getComputedStyle(el);
      if (cs.visibility === "hidden" || cs.display === "none") continue;
      const r = document.createRange(); r.selectNodeContents(n);
      for (const t of r.getClientRects()) {
        if (!t.width || !t.height) continue;
        const left = t.left - b.left, right = b.right - t.right;
        if (left < 12 || right < 12) {
          seen.add(el);
          found.push({ what: left < 0 || right < 0 ? "text outside its card" : "text touches the card's edge", where: where(el), left: Math.round(left), right: Math.round(right), text: n.textContent.trim().slice(0, 40) });
          break;
        }
      }
    }
    // blocks that stick out sideways (a scrolling table is fine as long as the table's box itself stays inside)
    for (const el of box.querySelectorAll("*")) {
      if ((el.closest(".tw table") && !(box.matches(".ie") && box.contains(el))) || el.closest(".sr,option")) continue;
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height) continue;
      if (r.right > b.right + 1 || r.left < b.left - 1) { found.push({ what: "sticks out of its card", where: where(el), px: Math.round(Math.max(r.right - b.right, b.left - r.left)) }); break; }
    }
  }
  // a table column squeezed so narrow that its words stand one character to a line
  for (const cell of document.querySelectorAll(".tw td,.tw th")) {
    const text = cell.textContent.trim();
    if (text.length < 3) continue;
    const r = document.createRange(); r.selectNodeContents(cell);
    const lines = new Set([...r.getClientRects()].filter(t => t.width && t.height).map(t => Math.round(t.top)));
    const em = parseFloat(getComputedStyle(cell).fontSize) || 14;
    if (lines.size >= 3 && cell.getBoundingClientRect().width - 28 < 2.5 * em) {
      found.push({ what: "table column squeezed to a character per line", where: where(cell), text: text.slice(0, 40) });
    }
  }
  return found;
}

const report = {};
const browser = await chromium.launch();
for (const [vp, size] of [["desktop", { width: 1440, height: 900 }], ["mobile", { width: 390, height: 844 }]]) {
  const ctx = await browser.newContext({ viewport: size, deviceScaleFactor: 1 });
  const page = await ctx.newPage();
  await page.goto(panel, { waitUntil: "networkidle" });
  await page.evaluate(t => localStorage.setItem("fucf_token", t), token);
  const load = async hash => {
    await page.goto(panel + hash, { waitUntil: "networkidle" });
    await page.reload({ waitUntil: "networkidle" });
    await page.waitForTimeout(400);
  };
  for (const [name, hash] of views) {
    try {
      await load(hash);
      report[`${vp}/${name}`] = await page.evaluate(inspect);
      await page.screenshot({ path: `${out}/layout-${vp}-${name}.png`, fullPage: true });
    } catch (e) { report[`${vp}/${name}`] = [{ what: "could not check", error: e.message }]; }
  }
  for (const [name, hash, button] of opens) {
    try {
      await load(hash);
      const b = page.locator(button).first();
      if (!(await b.count())) { report[`${vp}/${name}`] = [{ what: "no such button", button }]; continue; }
      await b.click(); await page.waitForTimeout(500);
      report[`${vp}/${name}`] = await page.evaluate(inspect);
      await page.screenshot({ path: `${out}/layout-${vp}-${name}.png` });
    } catch (e) { report[`${vp}/${name}`] = [{ what: "could not check", error: e.message }]; }
  }
  await ctx.close();
}
await browser.close();
writeFileSync(`${out}/layout-report.json`, JSON.stringify(report, null, 2));
const bad = Object.entries(report).filter(([, f]) => f.length);
for (const [k, f] of bad) for (const x of f) console.log(k, JSON.stringify(x));
console.log(`${Object.keys(report).length} pages checked, ${bad.length} with problems`);
if (strict && bad.length) process.exit(1);
