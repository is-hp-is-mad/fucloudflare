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

const ACCOUNT = ["overview", "zones", "fleet", "steering", "lists", "workers", "workflows", "kv", "d1", "analytics-engine", "proxy", "alerts", "challenges",
  "vulnpatch", "hyperdrive", "authsvc", "access", "access/apps", "access/rules", "access/people", "access/methods", "access/log", "access/settings", "tunnels", "account", "users", "system"];
const ZONE = ["overview", "dns", "ssl", "security", "rules", "network", "caching", "workers", "email", "analytics", "logs", "manage"];
const views = [...ACCOUNT.map(v => [v.replaceAll("/", "-"), `#/${v}`]), ...ZONE.map(t => [`zone-${t}`, `#/zone/${zone}/${t}`])];
// the page of one Worker, namespace, database, config and workflow, each with its tabs (what the instance has first)
const api = async path => {
  const r = await fetch(new URL("/client/v4" + path, panel), { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) throw new Error(`${path}: ${r.status}`);
  return (await r.json()).result;
};
const add = (name, ...parts) => views.push([name, "#/" + parts.map(encodeURIComponent).join("/")]);
const last = list => list[list.length - 1];
const worker = last((await api("/workers/scripts")).sort((a, b) => Object.keys(a.kv_bindings).length - Object.keys(b.kv_bindings).length || a.crons.length - b.crons.length));
for (const t of ["~domains", "~crons", "~usage"]) add("workers-" + t.slice(1), "workers", t);
if (worker) for (const t of ["overview", "code", "domains", "bindings", "vars", "triggers", "settings"]) add("worker-" + t, "workers", worker.id, t);
const kvs = await api("/kv/namespaces"), dbs = await api("/d1/database"), kv = kvs.find(n => n.title === "SHOP_CACHE") || last(kvs), db = dbs.find(d => d.name === "shop") || last(dbs), hd = last(await api("/hyperdrive/configs")), wf = last(await api("/workflows"));
if (kv) for (const t of ["pairs", "settings"]) add("kv-" + t, "kv", kv.id, t);
if (db) {
  for (const t of ["tables", "query", "settings"]) add("d1-" + t, "d1", db.id, t);
  if (db.name === "shop") add("d1-table", "d1", db.id, "tables", "orders");
}
if (hd) add("hyperdrive-config", "hyperdrive", hd.id);
// the parts of a zone's tabs, by the panel's own list of them (a function there says who sees that part: an administrator does)
const source = await (await fetch(panel)).text(), at = source.indexOf("const ZPARTS = {");
const ZPARTS = new Function("me", "notCert", source.slice(at, source.indexOf("\n};", at) + 3) + " return ZPARTS;")({ role: "admin" }, () => true);
for (const [t, parts] of Object.entries(ZPARTS)) for (const [k] of parts.slice(1)) add(`zone-${t}-${k}`, "zone", zone, t, k);
// and those of the account's pages, with the page of one node, user, list, rule, tunnel and widget (ci.yml puts them there)
for (const [v, parts] of [["fleet", ["~map", "~releases"]], ["steering", ["~test", "~measured"]], ["users", ["~audit"]], ["account", ["~sessions", "~tokens"]], ["system", ["~nameservers", "~launch"]], ["vulnpatch", ["~source", "~skipped"]]]) for (const k of parts) add(`${v}-${k.slice(1)}`, v, k);
const [node, user, ipList, proxyRule, tunnel, widget] = await Promise.all(["/fleet", "/users", "/rules/lists", "/proxy/rules", "/cfd_tunnel", "/challenges/widgets"].map(async p => { const r = await api(p); return (r.nodes || r)[0]; }));
if (node) add("fleet-node", "fleet", node.name);
if (user) add("user", "users", user.id);
if (ipList) add("ip-list", "lists", ipList.id);
if (proxyRule) add("proxy-rule", "proxy", proxyRule.id);
if (tunnel) for (const t of ["overview", "routes", "connections", "settings"]) add("tunnel-" + t, "tunnels", tunnel.id, t);
if (widget) add("widget", "challenges", widget.id);
if (wf) {
  for (const t of ["instances", "settings"]) add("workflow-" + t, "workflows", wf.name, t);
  const run = (await api(`/workflows/${wf.name}/instances`))[0];
  if (run) add("workflow-run", "workflows", wf.name, "instances", run.id);
}
add("analytics-engine-query", "analytics-engine", "query");
// forms and boxes opened from a page: [name, page, button]
const opens = [
  ["leaked-cred-form", `#/zone/${zone}/security/api`, 'button[data-act="leakedCredEdit"]'],
  ["signed-url-paths-form", `#/zone/${zone}/security/api`, 'button[data-act="signedUrlPaths"]'],
  ["token-form", "#/account/~tokens", 'button[data-act="tokAdd"]'],
  ["dns-record-ids", `#/zone/${zone}/dns`, 'button[data-act="recIds"]'],
  ["dns-record-edit-form", `#/zone/${zone}/dns`, 'button[data-act="recEdit"][data-id]'],
  ["dns-record-add-form", `#/zone/${zone}/dns`, '.ph button[data-act="recEdit"]'],
  ["dns-record-delete-ask", `#/zone/${zone}/dns`, 'button[data-act="recDel"]'],
  ["dns-record-id-box", `#/zone/${zone}/dns`, 'button[data-act="recApi"]'],
  ["dns-record-long-value", `#/zone/${zone}/dns`, 'button[data-act="recMore"]'],
  ["dns-record-long-edit-form", `#/zone/${zone}/dns`, 'tr:has(.clamp) button[data-act="recEdit"]'],
  ["worker-new-form", "#/workers", '.ph button[data-act="workerNew"]'],
  ...(worker ? [["worker-binding-form", `#/workers/${worker.id}/bindings`, '.ch button[data-act="wBind"]'],
    ["worker-binding-edit-form", `#/workers/${worker.id}/bindings`, 'td button[data-act="wBind"]'],
    ["worker-var-form", `#/workers/${worker.id}/vars`, '.ch button[data-act="wVar"]'],
    ["worker-cron-form", `#/workers/${worker.id}/triggers`, '.ch button[data-act="wCron"]'],
    ["worker-route-form", `#/workers/${worker.id}/domains`, 'button[data-act="wRouteEdit"]'],
    ["worker-delete-ask", `#/workers/${worker.id}/settings`, 'button[data-act="workerDel"]']] : []),
  ["worker-limits-form", "#/workers/~usage", 'button[data-act="wLimits"]'],
  ...(kv ? [["kv-put-form", `#/kv/${kv.id}`, '.ch button[data-act="kvPut"]'], ["kv-primary-form", `#/kv/${kv.id}/settings`, 'button[data-act="kvPrimary"]']] : []),
  ["proxy-rule-form", "#/proxy", 'button[data-act="proxyEdit"]'],
  ["access-rule-form", "#/access/rules", '.ch button[data-act="axRuleEdit"]'],
  ["access-rule-edit-form", "#/access/rules", 'tr button[data-act="axRuleEdit"]'],
  ["access-list-form", "#/access/rules", '.ch button[data-act="axGroupEdit"]'],
  ["access-setup-time-form", "#/access/people", 'button[data-act="axEnroll"]'],
  ["access-sessions", "#/access/people", 'button[data-act="axSessions"]'],
  ...(node ? [["node-form", `#/fleet/${node.name}`, '.ph button[data-act="nodeEdit"]'], ["node-list-form", "#/fleet", 'td button[data-act="nodeEdit"]']] : []),
  ...(user ? [["user-form", `#/users/${user.id}`, '.ph button[data-act="userEdit"]']] : []),
  ...(ipList ? [["ip-list-add-form", `#/lists/${ipList.id}`, 'button[data-act="ipItemsAdd"]'], ["ip-list-delete-ask", `#/lists/${ipList.id}`, 'button[data-act="ipListDel"]']] : []),
  ...(tunnel ? [["tunnel-routes-form", `#/tunnels/${tunnel.id}/routes`, 'button[data-act="tunRules"]']] : []),
  ...(widget ? [["widget-form", `#/challenges/${widget.id}`, '.ph button[data-act="widgetEdit"]']] : []),
  ["firewall-rule-form", `#/zone/${zone}/security/rules`, 'button[data-act="ruleEdit"][data-key="firewall"]'],
  ["proxy-import-form", "#/proxy", 'button[data-act="proxyImport"]'],
];

// (measured in the page's own typeface: words may be wider in it)
const inspected = async page => { await page.evaluate(() => document.fonts.ready.then(() => {})); return page.evaluate(inspect); };
// runs in the page: what is wrong with the layout of what is on screen now
function inspect() {
  const found = [];
  if (document.querySelector(".errbox")) found.push({ what: "the page did not load", must: true, text: document.querySelector(".errbox p").textContent.slice(0, 200) });
  if (/找不到|Cannot find/.test((document.querySelector(".empty b") || { textContent: "" }).textContent)) found.push({ what: "the page says that its object is not there", must: true });
  // the tabs of an object: on one line each, the page's own one in view
  for (const tabs of document.querySelectorAll(".tabs")) {
    const t = tabs.getBoundingClientRect(), on = tabs.querySelector(".on");
    if (!on) { found.push({ what: "tabs without a current one", must: true }); continue; }
    const o = on.getBoundingClientRect(), tops = new Set([...tabs.children].map(x => Math.round(x.getBoundingClientRect().top)));
    if (tops.size > 1) found.push({ what: "tabs not on one line", must: true });
    if (o.left < t.left - 1 || o.right > t.right + 1) found.push({ what: "the current tab is out of view", must: true });
  }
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
      found.push({ what: "table column squeezed to a character per line", must: true, where: where(cell), text: text.slice(0, 40) });
    }
  }
  // a table wider than the card it is in, on a desktop: one value with no place to break (a DKIM key) once made the
  // whole DNS table some 3000px wide, with the row's buttons out of sight (a phone's tables do scroll sideways)
  // (.wide: rows of somebody's database, as many columns as they have; those do scroll)
  if (vw >= 1000) for (const tw of document.querySelectorAll(".tw:not(.wide)")) {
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
      report[`${vp}/${name}`] = await inspected(page);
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
      report[`${vp}/${name}`] = await inspected(page);
      if (name.startsWith("dns-record-")) console.log(`measure ${vp}/${name}`, JSON.stringify(await page.evaluate(measure)));
      await page.screenshot({ path: `${out}/layout-${vp}-${name}.png` });
      // the same window with addresses as long as they get (everything here signs in from 127.0.0.1)
      if (name === "access-sessions") {
        const n = await page.evaluate(() => {
          const l = [...document.querySelectorAll('#modal td .hint > span[title="127.0.0.1"]')];
          for (const e of l) e.outerHTML = '<span class="mono">2001:0db8:85a3:0000:0000:8a2e:0370:7334</span> <span class="tag">node1</span>';
          return l.length;
        });
        report[`${vp}/${name}-ipv6`] = n ? await inspected(page) : [{ what: "no address in the sessions window", must: true }];
      }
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
