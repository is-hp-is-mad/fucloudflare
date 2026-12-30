// Every page of the panel, on a desktop and a phone: text that touches a card's edge, a block that sticks out of
// its card, a page wider than the screen. Writes a full-page screenshot of each page and layout-report.json.
//   node scripts/ui/layout-check.mjs <panel-url> <session-token> <zone-id> <out-dir> [--strict]
// With --strict it exits 1 when it found anything; without it, only for what must not be (a table wider than its
// card on a desktop, a form in a table row with nothing of the row above it, a long value not cut or not shown in
// full). It also prints the sizes of the DNS records table ("measure …"), for a reader without the screenshots.
import { chromium } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";

const args = process.argv.slice(2);
const strict = args.includes("--strict");
const [panel, token, zone, out] = args.filter(a => a !== "--strict");
mkdirSync(out, { recursive: true });

const ACCOUNT = ["overview", "zones", "fleet", "steering", "lists", "workers", "kv", "d1", "proxy", "alerts", "challenges",
  "vulnpatch", "hyperdrive", "authsvc", "access", "access/apps", "access/rules", "access/people", "access/methods", "access/log", "access/settings", "tunnels", "account", "users", "system"];
const ZONE = ["overview", "dns", "ssl", "security", "rules", "network", "caching", "workers", "email", "analytics", "logs", "manage"];
const views = [...ACCOUNT.map(v => [v.replaceAll("/", "-"), `#/${v}`]), ...ZONE.map(t => [`zone-${t}`, `#/zone/${zone}/${t}`])];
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
  ["dns-record-long-value", `#/zone/${zone}/dns`, 'button[data-act="recMore"]'],
  ["dns-record-long-edit-form", `#/zone/${zone}/dns`, 'tr:has(.clamp) button[data-act="recEdit"]'],
  ["proxy-rule-form", "#/proxy", 'button[data-act="proxyEdit"]'],
  ["access-rule-form", "#/access/rules", '.ch button[data-act="axRuleEdit"]'],
  ["access-rule-edit-form", "#/access/rules", 'tr button[data-act="axRuleEdit"]'],
  ["access-list-form", "#/access/rules", '.ch button[data-act="axGroupEdit"]'],
  ["access-setup-time-form", "#/access/people", 'button[data-act="axEnroll"]'],
  ["access-sessions", "#/access/people", 'button[data-act="axSessions"]'],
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
  // a table wider than the card it is in, on a desktop: one value with no place to break (a DKIM key) once made the
  // whole DNS table some 3000px wide, with the row's buttons out of sight (a phone's tables do scroll sideways)
  if (vw >= 1000) for (const tw of document.querySelectorAll(".tw")) {
    if (tw.clientWidth && tw.scrollWidth > tw.clientWidth + 1) found.push({ what: "table wider than its card", must: true, where: where(tw), px: tw.scrollWidth - tw.clientWidth });
  }
  // a form opened in a table row sits right under the row it edits, and that row shows something of itself above it
  for (const row of document.querySelectorAll("tr.ie-tr")) {
    const on = row.previousElementSibling, box = row.querySelector(".ie"), tw = row.closest(".tw");
    if (!on || !box || !tw) continue;
    const a = on.getBoundingClientRect(), b = box.getBoundingClientRect(), t = tw.getBoundingClientRect();
    if (Math.abs(b.top - a.bottom) > 2) found.push({ what: "form not right under the row it edits", must: true, px: Math.round(b.top - a.bottom) });
    if (b.left < t.left - 1 || b.right > t.right + 1) found.push({ what: "form in a table row not within the table's view", must: true, left: Math.round(b.left - t.left), right: Math.round(t.right - b.right) });
    const r = document.createRange(); r.selectNodeContents(on);
    const shown = [...r.getClientRects()].some(x => x.width && x.height && x.right > t.left + 1 && x.left < t.right - 1);
    if (!shown) found.push({ what: "the row above its form shows nothing", must: true });
  }
  // a long value cut to two lines: cut indeed, two lines at most; shown in full once its button was pressed
  for (const el of document.querySelectorAll(".clamp")) {
    if (!el.getClientRects().length) continue;
    const lh = parseFloat(getComputedStyle(el).lineHeight) || 20, open = el.classList.contains("open");
    if (open ? el.scrollHeight > el.clientHeight + 1 : el.scrollHeight <= el.clientHeight + 1 || el.clientHeight > 2.6 * lh) {
      found.push({ what: open ? "long value still cut after its button" : "long value not cut to two lines", must: true, height: el.clientHeight, full: el.scrollHeight, line: lh });
    }
  }
  return found;
}
// runs in the page: the sizes of the DNS records table (printed, not judged)
function measure() {
  const tb = document.getElementById("records"), tw = tb && tb.closest(".tw");
  if (!tw) return null;
  const px = n => Math.round(n);
  const rows = [...tb.tBodies[0].rows].filter(r => !r.classList.contains("ie-tr"));
  const long = rows.find(r => r.querySelector(".clamp")), plain = rows.find(r => !r.querySelector(".clamp"));
  const out = { view: tw.clientWidth, table: tw.scrollWidth, scrolled: px(tw.scrollLeft), columns: [...tb.tHead.rows[0].cells].map(c => px(c.getBoundingClientRect().width)), row: plain ? px(plain.getBoundingClientRect().height) : null };
  if (long) {
    const v = long.querySelector(".clamp"), b = long.querySelector(".more");
    out.long = { row: px(long.getBoundingClientRect().height), cell: px(v.closest("td").getBoundingClientRect().width), value: [px(v.getBoundingClientRect().width), v.clientHeight, v.scrollHeight],
      open: v.classList.contains("open"), button: b ? [b.textContent, px(b.getBoundingClientRect().height)] : null, acts: px(tw.getBoundingClientRect().right - long.cells[long.cells.length - 1].getBoundingClientRect().right) };
  }
  const form = tb.querySelector(".ie");
  if (form) { const on = form.closest("tr").previousElementSibling; out.form = { under: px(form.getBoundingClientRect().top - on.getBoundingClientRect().bottom), width: px(form.getBoundingClientRect().width), rowText: on.cells[1] ? on.cells[1].textContent.slice(0, 30) : "" }; }
  return out;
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
      if (name === "zone-dns") console.log(`measure ${vp}/${name}`, JSON.stringify(await page.evaluate(measure)));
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
      if (name.startsWith("dns-record-")) console.log(`measure ${vp}/${name}`, JSON.stringify(await page.evaluate(measure)));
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
if ((strict && bad.length) || bad.some(([, f]) => f.some(x => x.must))) process.exit(1);
