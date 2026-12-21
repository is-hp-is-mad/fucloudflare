// Screenshots of the auth worker's pages as fucf serves them (CI).
//   node scripts/ui/shots-auth.mjs <origin e.g. http://auth.example.com:18080> <session cookie "name=value"> <out-dir>
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";

const [origin, cookie, out] = process.argv.slice(2);
mkdirSync(out, { recursive: true });
const host = new URL(origin).hostname;
const browser = await chromium.launch({ args: [`--host-resolver-rules=MAP ${host} 127.0.0.1`] });
const [cname, ...rest] = cookie.split("=");
for (const scheme of ["light", "dark"]) {
  for (const lang of ["zh", "en"]) {
    for (const [vp, size] of [["desktop", { width: 1280, height: 860 }], ["mobile", { width: 390, height: 844 }]]) {
      const ctx = await browser.newContext({ viewport: size, colorScheme: scheme, deviceScaleFactor: vp === "mobile" ? 2 : 1 });
      await ctx.addInitScript(l => { try { localStorage.setItem("fucf_lang", l); } catch {} }, lang);
      const page = await ctx.newPage();
      const tag = `${scheme}-${lang}-${vp}`;
      await page.goto(origin + "/login", { waitUntil: "networkidle" });
      await page.screenshot({ path: `${out}/auth-${tag}-login.png`, fullPage: true });
      if (vp === "desktop") {
        // registration closes once the first account exists: the tab is hidden then
        if (await page.isVisible("#tab-register")) {
          await page.click("#tab-register"); await page.waitForTimeout(200);
          await page.screenshot({ path: `${out}/auth-${tag}-register.png`, fullPage: true });
          await page.click("#tab-login");
        }
        await page.fill("#login-id", "nobody"); await page.fill("#login-pw", "wrong password");
        await page.click("#form-login button[type=submit]"); await page.waitForTimeout(600);
        await page.screenshot({ path: `${out}/auth-${tag}-login-error.png`, fullPage: true });
      }
      await ctx.addCookies([{ name: cname, value: rest.join("="), domain: host, path: "/", secure: false, httpOnly: true }]);
      await page.goto(origin + "/account", { waitUntil: "networkidle" });
      await page.screenshot({ path: `${out}/auth-${tag}-account.png`, fullPage: true });
      await ctx.close();
    }
  }
}

// "This site only" in a real browser, on fucf's own runtime: an app's request,
// the box ticked, a password; the app gets its code and no cookie stays here.
// The Worker sees its address without a port, so the browser uses port 80 (sent
// to the test port) or its Origin would not match and every POST be refused.
await browser.close();
const site = "http://" + host;
const plain = await chromium.launch({ args: [`--host-resolver-rules=MAP ${host} 127.0.0.1:${new URL(origin).port || 80}`] });
const back = "http://127.0.0.1:8787/client/v4/auth/oauth/callback";
const ask = () => `${site}/authorize?` + new URLSearchParams({
  response_type: "code", client_id: "dashboard-fucloudflare", redirect_uri: back, scope: "openid email", state: "ui",
  code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM", code_challenge_method: "S256" });
const fail = (m) => { console.error("this site only: " + m); process.exit(1); };
for (const [vp, size, locale] of [["desktop", { width: 1280, height: 860 }, "zh-CN"], ["mobile", { width: 390, height: 844 }, "en-US"]]) {
  const ctx = await plain.newContext({ viewport: size, locale });
  let page = await ctx.newPage();
  // the redirect back to the app (route() does not see redirects; what the
  // panel answers there does not matter here)
  const signIn = async () => {
    await page.fill("#login-id", "uicheck"); await page.fill("#login-pw", "a long ui check password");
    const [req] = await Promise.all([
      page.waitForRequest((q) => q.url().startsWith(back), { timeout: 15000 }).catch(() => null),
      page.click("#form-login button[type=submit]"),
    ]);
    if (!req || !new URL(req.url()).searchParams.get("code")) fail("no code for the app; at " + new URL(page.url()).pathname + ": " + (await page.locator("body").innerText()).slice(0, 400));
    // that tab goes on to the panel by itself: what follows has one of its own
    await page.waitForURL((u) => u.origin === new URL(back).origin, { timeout: 15000 });
    page = await ctx.newPage();
  };
  const authCookies = async () => (await ctx.cookies(site)).map((c) => c.name).filter((n) => n.startsWith("fucf_auth"));
  await page.goto(ask(), { waitUntil: "networkidle" });
  const box = page.locator("#once");
  if (await box.isChecked()) fail("ticked by default");
  const size1 = await box.boundingBox(), label = await page.locator("label.once").boundingBox();
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  console.log("measure once", vp, JSON.stringify({ box: size1, label, wide }));
  if (size1.width > 20 || size1.height > 20 || label.height > 200 || wide > 0) fail("the box does not fit the page");
  await page.click("label.once span");
  if (!(await box.isChecked())) fail("the text does not tick the box");
  await page.screenshot({ path: `${out}/auth-once-${vp}.png`, fullPage: true });
  await signIn();
  const left = await authCookies();
  if (left.length) fail("cookies left: " + left.join(", "));
  await page.goto(site + "/account", { waitUntil: "networkidle" });
  if (!page.url().includes("/login")) fail("signed in to the account page");
  // not ticked: signed in here, and the next request goes straight through
  await page.goto(ask(), { waitUntil: "networkidle" });
  await signIn();
  if (!(await authCookies()).includes("fucf_auth_sid")) fail("an ordinary sign-in left no session");
  await ctx.close();
}
console.log("this site only: ok");
await plain.close();
console.log("auth screenshots in", out);
