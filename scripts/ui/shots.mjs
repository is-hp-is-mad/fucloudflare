// Screenshots of the panel and the edge's own pages, for reviewing the UI
// without a browser at hand (CI uploads them as an artifact).
//   node scripts/ui/shots.mjs <panel-url> <session-token> <zone-id> <out-dir> [error-page.html ...]
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const [panel, token, zone, out, ...pages] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const browser = await chromium.launch();
// virtual patch rules for the screenshots (as GET /vuln_patches/rules answers)
const vulnRule = (cve, description, severity, cvss, signatures, extra = {}) => ({
  id: cve, cve, description, severity, cvss, cvss_vector: cvss === null ? null : "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", kev: true, kev_date: "2026-12-09",
  confidence: "high", template: cve, source: `https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2026/${cve}.yaml`,
  added: "2026-12-11T13:31:56Z", probation_until: "2026-12-12T13:31:56Z", default_action: "block", enabled: true, action: "log", on_probation: true,
  override: null, signatures, hits: 0, last_hit: null, ...extra });
const VULN_RULES = [
  vulnRule("CVE-2026-142748", "Pre-Authentication Remote Code Execution in Microsoft IIS and ASP.NET Framework (NemesIIS)", "critical", 9.8, [
    { method: "GET", path: "/(x(a))/:\",1)#ifp=0endsubsharedsubnewdimr=httpcontext.current.responser.appendheader(\"x-marker\", \"*\")r.endsubsubr(__ctrl)#constp=1#endif'/../../../../../../../../windows/winsxs/*/default.aspx/" + "s".repeat(180), fragments: [{ part: "query", value: "..\\..\\..\\..\\." }] },
    ...Array.from({ length: 6 }, (_, i) => ({ method: "POST", path: `/api/v${i}/upload/*`, fragments: [{ part: "body", value: "<%@page language=\"c#\"%>" + "a".repeat(60 + i * 20) }, { part: "header:content-type", value: "multipart/form-data" }] })),
  ]),
  vulnRule("CVE-2026-136716", "Drupal Core < 10.6.23, 11.3.23, 11.4.14 - Exposed Installer Access Bypass", "critical", null, [{ method: "GET", path: "/core/install.php", fragments: [] }]),
  vulnRule("CVE-2026-129243", "GeoServer Service Security Bypass via Prefixed Service Name (x/WFS)", "high", 7.5, [{ method: "GET", path: "*", fragments: [{ part: "query", value: "service=x/wfs" }] }], { action: "block", on_probation: false, hits: 12, last_hit: "2026-12-12T06:00:00Z" }),
  vulnRule("CVE-2023-23752", "Joomla! Webservice - Password Disclosure", "medium", 5.3, [{ method: "GET", path: "/api/index.php/v1/config/application", fragments: [{ part: "query", value: "public=true" }] }], { enabled: false, action: null, on_probation: false }),
];
const views = [
  ["overview", "#/overview"], ["zones", "#/zones"], ["zone-overview", `#/zone/${zone}/overview`],
  ["zone-dns", `#/zone/${zone}/dns`], ["zone-analytics", `#/zone/${zone}/analytics`], ["fleet", "#/fleet"],
  ["steering", "#/steering"], ["account", "#/account"], ["account-tokens", "#/account/~tokens"], ["fleet-map", "#/fleet/~map"], ["fleet-releases", "#/fleet/~releases"], ["users", "#/users"], ["system", "#/system"],
  ["zone-ssl", `#/zone/${zone}/ssl`], ["zone-security", `#/zone/${zone}/security`], ["zone-security-bots", `#/zone/${zone}/security/bots`], ["zone-rules", `#/zone/${zone}/rules`], ["zone-caching", `#/zone/${zone}/caching`], ["zone-email", `#/zone/${zone}/email`],
];
// the pages of Workers and their storage, with what ci.yml put there
const api = async path => (await (await fetch(new URL("/client/v4" + path, panel), { headers: { Authorization: "Bearer " + token } })).json()).result || [];
const [kv, db] = [(await api("/kv/namespaces")).find(n => n.title === "SHOP_CACHE"), (await api("/d1/database")).find(d => d.name === "shop")];
const [node, tunnel, ipList, rule] = [((await api("/fleet")).nodes || [])[0], (await api("/cfd_tunnel"))[0], (await api("/rules/lists"))[0], (await api("/proxy/rules"))[0]];
if (node) views.push(["fleet-node", "#/fleet/" + encodeURIComponent(node.name)]);
if (tunnel) views.push(["tunnel", "#/tunnels/" + tunnel.id], ["tunnel-routes", `#/tunnels/${tunnel.id}/routes`]);
if (ipList) views.push(["ip-list", "#/lists/" + ipList.id]);
if (rule) views.push(["proxy-rule", "#/proxy/" + rule.id]);
if (kv && db) views.push(["workers", "#/workers"], ["worker-overview", "#/workers/shop-front"], ["worker-code", "#/workers/shop-front/code"], ["worker-domains", "#/workers/shop-front/domains"], ["worker-bindings", "#/workers/shop-front/bindings"],
  ["worker-vars", "#/workers/shop-front/vars"], ["worker-settings", "#/workers/shop-front/settings"], ["kv", "#/kv"], ["kv-pairs", `#/kv/${kv.id}`], ["kv-settings", `#/kv/${kv.id}/settings`], ["d1", "#/d1"], ["d1-tables", `#/d1/${db.id}`],
  ["d1-table", `#/d1/${db.id}/tables/orders`], ["d1-query", `#/d1/${db.id}/query`], ["hyperdrive", "#/hyperdrive"], ["workflows", "#/workflows"], ["workflow-run", "#/workflows/orders/instances/order-1"], ["analytics-engine", "#/analytics-engine"]);
for (const [mode, scheme] of [["light", "light"], ["dark", "dark"]]) {
  for (const [vp, size] of [["desktop", { width: 1440, height: 900 }], ["mobile", { width: 390, height: 844 }]]) {
    const ctx = await browser.newContext({ viewport: size, colorScheme: scheme, deviceScaleFactor: vp === "mobile" ? 2 : 1 });
    const page = await ctx.newPage();
    await page.addInitScript(([m]) => { try { localStorage.setItem("cf_theme_mode", m); } catch {} }, [mode]);
    // signed out
    await page.goto(panel, { waitUntil: "networkidle" });
    await page.screenshot({ path: `${out}/${mode}-${vp}-login.png` });
    // the page where an agent's owner allows it: signing in, then the question (never answered here)
    try {
      const reg = await (await fetch(new URL("/client/v4/mcp/register", panel), { method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ client_name: "Claude Code", redirect_uris: ["http://127.0.0.1:33418/callback"] }) })).json();
      const q = new URLSearchParams({ response_type: "code", client_id: reg.client_id, redirect_uri: "http://127.0.0.1:33418/callback", code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256", state: "ui" });
      await page.goto(new URL("/client/v4/mcp/authorize?" + q, panel).href, { waitUntil: "networkidle" });
      await page.screenshot({ path: `${out}/${mode}-${vp}-mcp-authorize.png`, fullPage: true });
      await page.fill('input[name="email"]', "owner@example.com");
      // one wrong password in all (more would lock the address out of signing in)
      if (mode === "light" && vp === "desktop") {
        await page.fill('input[name="password"]', "wrong password");
        await page.click("#f button.pri");
        await page.waitForSelector(".ferr:not(:empty)");
        await page.screenshot({ path: `${out}/${mode}-${vp}-mcp-authorize-error.png`, fullPage: true });
      }
      await page.fill('input[name="password"]', "a long ui check password");
      await page.click("#f button.pri");
      await page.waitForSelector("#allow");
      await page.waitForTimeout(200);
      await page.screenshot({ path: `${out}/${mode}-${vp}-mcp-authorize-allow.png`, fullPage: true });
      await page.goto(panel, { waitUntil: "networkidle" });
    } catch (e) { console.log("mcp authorize screenshots:", e.message); }
    // signed in
    await page.evaluate(t => localStorage.setItem("fucf_token", t), token);
    for (const [name, hash] of views) {
      // a change of the #hash alone is no navigation: load the page afresh
      await page.goto(panel + hash, { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      await page.waitForTimeout(400);
      await page.screenshot({ path: `${out}/${mode}-${vp}-${name}.png`, fullPage: vp === "desktop" });
    }
    if (vp === "desktop") {
      // a primary button while hovered and the form it opens (in the page)
      await page.goto(panel + "#/zones", { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      const pri = page.locator("button.pri").first();
      if (await pri.count()) {
        await pri.hover(); await page.waitForTimeout(300);
        await page.screenshot({ path: `${out}/${mode}-${vp}-button-hover.png`, clip: await pri.evaluate(e => { const r = e.getBoundingClientRect(); return { x: Math.max(0, r.x - 24), y: Math.max(0, r.y - 24), width: r.width + 48, height: r.height + 48 }; }) });
        await pri.click(); await page.waitForTimeout(500);
        await page.screenshot({ path: `${out}/${mode}-${vp}-form.png` });
        await page.keyboard.press("Escape");
      }
    }
    // the rule editor: a new firewall rule with two groups of conditions, then the same by hand
    try {
      await page.goto(panel + `#/zone/${zone}/security/rules`, { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      await page.locator('button[data-act="ruleEdit"][data-key="firewall"]').click();
      await page.waitForSelector(".xb-row");
      await page.fill('input[name="description"]', "后台只给国内访问");
      await page.fill('.xb-row[data-g="0"][data-c="0"] [data-k="v"]', "/admin");
      await page.selectOption('.xb-row[data-g="0"][data-c="0"] [data-k="op"]', "sw");
      await page.click('[data-xb="add"][data-g="0"]');
      await page.selectOption('.xb-row[data-g="0"][data-c="1"] [data-k="f"]', "ip.geoip.country");
      await page.selectOption('.xb-row[data-g="0"][data-c="1"] [data-k="op"]', "nin");
      await page.fill('.xb-row[data-g="0"][data-c="1"] [data-k="v"]', "CN HK");
      await page.click('[data-xb="addg"]');
      await page.selectOption('.xb-row[data-g="1"][data-c="0"] [data-k="f"]', "fcf.bot_score");
      await page.selectOption('.xb-row[data-g="1"][data-c="0"] [data-k="op"]', "lt");
      await page.fill('.xb-row[data-g="1"][data-c="0"] [data-k="v"]', "20");
      await page.selectOption('select[name="action"]', "managed_challenge");
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${out}/${mode}-${vp}-rule-builder.png`, fullPage: true });
      await page.locator(".ie").evaluate(e => e.scrollIntoView({ block: "end" }));
      await page.screenshot({ path: `${out}/${mode}-${vp}-rule-builder-end.png` });
      await page.click('[data-xbm="hand"]');
      await page.waitForTimeout(200);
      await page.screenshot({ path: `${out}/${mode}-${vp}-rule-builder-hand.png` });
      await page.click('[data-xbm="vis"]');
      await page.evaluate(() => localStorage.removeItem("fucf_xb_mode"));
    } catch (e) { console.log("rule builder screenshots:", e.message); }
    // the virtual patches: rules as the feeds make them (scores, one without, a very long exploit path), the list
    // sorted by CVSS, and a rule's page; the throwaway instance has no rules of its own, so the API's answer is made up
    try {
      await page.route("**/client/v4/vuln_patches/rules?*", r => r.fulfill({ contentType: "application/json", body: JSON.stringify({ success: true, errors: [], messages: [], result: VULN_RULES }) }));
      await page.goto(panel + "#/vulnpatch", { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      await page.locator('#vulnRules th button[data-col="3"]').click();
      await page.waitForTimeout(200);
      await page.locator("#vulnRules").scrollIntoViewIfNeeded();
      await page.screenshot({ path: `${out}/${mode}-${vp}-vulnpatch-sorted.png`, fullPage: vp === "desktop" });
      await page.locator('#vulnRules a[href$="/vulnpatch/CVE-2026-142748"]').click();
      await page.waitForSelector(".card .sigbox");
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${out}/${mode}-${vp}-vulnpatch-rule.png`, fullPage: true });
      const fit = await page.evaluate(() => {
        const b = document.querySelector(".sigbox"), d = b.closest(".card").getBoundingClientRect();
        return { card: [Math.round(d.left), Math.round(d.right), Math.round(d.top), Math.round(d.bottom)], screen: [innerWidth, innerHeight],
          sigboxSideways: b.scrollWidth - b.clientWidth, sigboxScrolls: b.scrollHeight > b.clientHeight, pageSideways: document.documentElement.scrollWidth - innerWidth };
      });
      console.log(`vulnpatch rule ${mode} ${vp}:`, JSON.stringify(fit));
      await page.locator(".sigbox").evaluate(e => { e.scrollTop = e.scrollHeight; });
      await page.waitForTimeout(150);
      await page.screenshot({ path: `${out}/${mode}-${vp}-vulnpatch-rule-scrolled.png` });
      await page.unroute("**/client/v4/vuln_patches/rules?*");
    } catch (e) { console.log("vulnpatch screenshots:", e.message); }
    // the DNS page's IDs: under each record's name, and a record's ID box with its DDNS script; the panel is
    // reached here without the edge, so the edge's answer to the script's "which address is this" is made up
    try {
      await page.route("**/cdn-cgi/fucf-trace", r => r.fulfill({ contentType: "text/plain", body: "fl=1\nh=dash\nip=203.0.113.9\n" }));
      await page.goto(panel + `#/zone/${zone}/dns`, { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      await page.click('button[data-act="recIds"]');
      await page.waitForSelector(".sub.rid");
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-ids.png`, fullPage: vp === "desktop" });
      await page.locator('button[data-act="recApi"]').first().click();
      await page.waitForSelector(".dialog.ddns .secret.cmd");
      await page.waitForTimeout(300);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-record-id.png` });
      const fit = await page.evaluate(() => {
        const d = document.querySelector(".dialog").getBoundingClientRect(), c = document.querySelector(".secret.cmd");
        return { dialog: [Math.round(d.left), Math.round(d.right), Math.round(d.top), Math.round(d.bottom)], screen: [innerWidth, innerHeight],
          scriptSideways: c.scrollWidth - c.clientWidth, pageSideways: document.documentElement.scrollWidth - innerWidth };
      });
      console.log(`dns record id dialog ${mode} ${vp}:`, JSON.stringify(fit));
      await page.click('.dialog [data-x="1"]');
      await page.click('button[data-act="recIds"]');
      await page.unroute("**/cdn-cgi/fucf-trace");
    } catch (e) { console.log("dns id screenshots:", e.message); }
    // DNS records edited in the page: a record's form under its row, a new record's under the page header (its
    // advanced part folded away), and the question a delete asks next to its button
    try {
      await page.goto(panel + `#/zone/${zone}/dns`, { waitUntil: "networkidle" });
      await page.reload({ waitUntil: "networkidle" });
      await page.locator('button[data-act="recEdit"][data-id]').first().click();
      await page.waitForSelector(".ie-tr .ie form");
      await page.waitForTimeout(350);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-edit-row.png`, fullPage: vp === "desktop" });
      const fit = await page.evaluate(() => {
        const e = document.querySelector(".ie").getBoundingClientRect(), tw = document.querySelector(".ie-tr").closest(".tw").getBoundingClientRect();
        return { form: [Math.round(e.left), Math.round(e.right)], table: [Math.round(tw.left), Math.round(tw.right)], pageSideways: document.documentElement.scrollWidth - innerWidth };
      });
      console.log(`dns row form ${mode} ${vp}:`, JSON.stringify(fit));
      await page.keyboard.press("Escape");
      await page.locator('.ph button[data-act="recEdit"]').click();
      await page.waitForSelector(".ie.ie-card form");
      await page.waitForTimeout(350);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-add.png` });
      await page.click(".ie-fold>summary");
      await page.waitForTimeout(200);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-add-advanced.png`, fullPage: true });
      await page.keyboard.press("Escape");
      await page.locator('button[data-act="recDel"]').first().click();
      await page.waitForSelector(".pop");
      await page.waitForTimeout(250);
      await page.screenshot({ path: `${out}/${mode}-${vp}-zone-dns-delete-ask.png` });
      await page.keyboard.press("Escape");
    } catch (e) { console.log("dns form screenshots:", e.message); }
    for (const f of pages) {
      await page.goto(pathToFileURL(resolve(f)).href);
      const base = f.split("/").pop().replace(/\.html$/, "");
      await page.screenshot({ path: `${out}/${mode}-${vp}-edge-${base}.png` });
    }
    await ctx.close();
  }
}
await browser.close();
console.log("screenshots in", out);
