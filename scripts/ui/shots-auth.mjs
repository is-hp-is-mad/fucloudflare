// Screenshots of the auth worker's pages as fucf serves them (CI).
//   node scripts/ui/shots-auth.mjs <origin e.g. http://auth.example.com:18080> <session cookie "name=value"> <out-dir>
import { chromium } from "playwright";
import { mkdirSync } from "node:fs";
import { readQr } from "../../workers/auth/read-qr.mjs";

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

// Sign-in by QR code, on fucf's own runtime: a computer and a phone, then a
// new device with a fixed code. The picture is read off the page itself.
{
  const bad = (m) => { console.error("QR sign-in: " + m); process.exit(1); };
  const desk = { width: 1280, height: 860 }, hand = { width: 390, height: 844 };
  const open = async (viewport, locale, colorScheme) => (await plain.newContext({ viewport, locale, colorScheme, acceptDownloads: true })).newPage();
  const fits = async (page, what) => {
    const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    if (wide > 0) bad(`${what}: ${wide}px wider than the screen`);
  };
  const shot = (page, name) => page.screenshot({ path: `${out}/auth-qr-${name}.png`, fullPage: true });
  const watch = (page, name) => page.on("pageerror", (e) => bad(`${name}: ${e}`));
  // (page.waitForFunction evaluates a string, which these pages' CSP refuses)
  const until = async (page, fn, arg, ms = 15000) => {
    for (const end = Date.now() + ms; Date.now() < end; await page.waitForTimeout(100)) if (await page.evaluate(fn, arg).catch(() => false)) return;
    throw new Error("waited " + ms + " ms");
  };
  const text = async (page) => (await page.locator("main").innerText()).slice(0, 500);
  const agree = async (phone, number) => {
    await phone.waitForSelector("#qr-ok:enabled", { timeout: 10000 });
    await phone.fill("#qr-number", number);
    await phone.click("#qr-ok");
    await phone.waitForSelector("#qr-end:not(.hidden)", { timeout: 10000 });
  };

  const phone = await open(hand, "zh-CN", "light");
  watch(phone, "phone");
  await phone.goto(site + "/login", { waitUntil: "networkidle" });
  await phone.fill("#login-id", "uicheck"); await phone.fill("#login-pw", "a long ui check password");
  await phone.click("#form-login button[type=submit]");
  await phone.waitForURL(site + "/account");

  for (const [name, size, locale, scheme] of [["desktop", desk, "zh-CN", "light"], ["desktop-dark", desk, "en-US", "dark"], ["mobile", hand, "en-US", "dark"]]) {
    const pc = await open(size, locale, scheme);
    watch(pc, name);
    await pc.goto(ask(), { waitUntil: "networkidle" });
    await pc.click("#btn-qr");
    await pc.waitForSelector("#qr-code svg", { timeout: 10000 }).catch(async () => bad("no code: " + await text(pc)));
    const tile = await pc.locator("#qr-code").boundingBox();
    console.log("measure qr", name, JSON.stringify(tile));
    if (tile.width < 180 || tile.width > 260 || Math.abs(tile.width - tile.height) > 3) bad("the code's size: " + JSON.stringify(tile));
    await fits(pc, name);
    await shot(pc, name + "-code");
    const address = readQr(await pc.locator("#qr-code").innerHTML());
    if (!address.startsWith(site + "/qr/")) bad("the code says " + address);
    await phone.goto(address);
    await pc.waitForSelector("#qr-number:not(.hidden)", { timeout: 15000 }).catch(async () => bad("the computer shows no number: " + await text(pc)));
    if (await pc.locator("#qr-code").isVisible()) bad("the code is still there after the scan");
    if (!(await text(phone)).includes("127.0.0.1")) bad("the phone is not told the address: " + await text(phone));
    await fits(phone, "phone"); await shot(phone, name + "-phone"); await shot(pc, name + "-number");
    const [req] = await Promise.all([
      pc.waitForRequest((q) => q.url().startsWith(back), { timeout: 20000 }).catch(() => null),
      agree(phone, (await pc.locator("#qr-number").innerText()).trim()),
    ]);
    if (!req || !new URL(req.url()).searchParams.get("code")) bad("no code for the app; at " + pc.url() + ": " + await text(pc));
    await pc.context().close();
  }

  // refused on the phone: the computer says so and offers another code
  {
    const pc = await open(desk, "zh-CN", "light");
    await pc.goto(site + "/login", { waitUntil: "networkidle" });
    await pc.click("#btn-qr"); await pc.waitForSelector("#qr-code svg");
    await phone.goto(readQr(await pc.locator("#qr-code").innerHTML()));
    await phone.waitForSelector("#qr-ok:enabled"); await phone.click("#qr-no");
    await until(pc, () => document.getElementById("qr-text").textContent.includes("拒绝"), null, 15000).catch(async () => bad("not told of the refusal: " + await text(pc)));
    await pc.click("#qr-again"); await pc.waitForSelector("#qr-code svg:visible");
    await pc.context().close();
  }

  // a fixed code: made and saved on the phone, opened on a new device
  await phone.goto(site + "/account", { waitUntil: "networkidle" });
  await phone.click("#qr-new"); await phone.fill("#qr-name", "书房");
  await phone.click("#qr-form button[type=submit]");
  await phone.waitForSelector("#qr-made-code svg", { timeout: 10000 }).catch(async () => bad("no fixed code: " + await phone.locator("#qrc-msg").innerText()));
  await fits(phone, "the fixed code"); await shot(phone, "fixed-made");
  const [file] = await Promise.all([phone.waitForEvent("download", { timeout: 10000 }), phone.click("#qr-save")]);
  if (!file.suggestedFilename().endsWith(".png")) bad("the saved picture is " + file.suggestedFilename());
  await file.saveAs(`${out}/auth-qr-fixed-saved.png`);
  const fixed = readQr(await phone.locator("#qr-made-code").innerHTML());
  // (that first code's request must show without closing the picture)
  const tablet = await open(hand, "zh-CN", "dark");
  watch(tablet, "tablet");
  await tablet.goto(fixed);
  await tablet.click("#k-go");
  await until(tablet, () => /^\d\d$/.test(document.getElementById("k-number").textContent), null, 10000).catch(async () => bad("no number on the new device: " + await text(tablet)));
  const number = await tablet.locator("#k-number").innerText();
  if ((await tablet.evaluate(() => location.hash)).includes(".") === false || (await tablet.evaluate(() => location.hash)).length > 30) bad("the code's secret stays in the address bar");
  await fits(tablet, "the new device"); await shot(tablet, "fixed-asks");
  await tablet.reload();
  await until(tablet, (n) => document.getElementById("k-number").textContent === n, number, 15000).catch(async () => bad("a reload lost the request: " + await text(tablet)));
  // the owner's account page, left open, hears of it by itself
  await phone.waitForSelector("#qr-waiting .btn", { timeout: 15000 }).catch(async () => bad("the owner is not told"));
  if (!(await phone.title()).startsWith("(1)")) bad("the tab does not say so: " + await phone.title());
  await fits(phone, "the owner's page"); await shot(phone, "fixed-owner");
  await phone.click("#qr-waiting .btn"); await phone.waitForSelector("#qr-number");
  await shot(phone, "fixed-answer");
  await agree(phone, number);
  await tablet.waitForURL(site + "/account", { timeout: 20000 }).catch(async () => bad("the new device is not signed in: " + await text(tablet)));
  if (!(await text(tablet)).length || !(await tablet.locator("main").innerText()).includes("用授权码“书房”登录")) bad("the session does not say how it was opened");
  // revoked: the picture opens nothing any more
  await phone.goto(site + "/account", { waitUntil: "networkidle" });
  phone.on("dialog", (d) => d.accept());
  await phone.click('[data-qr="revoke"]');
  await until(phone, () => !document.querySelector('[data-qr="revoke"]'), null, 10000);
  const late = await open(hand, "en-US", "light");
  await late.goto(fixed); await late.click("#k-go");
  await late.waitForSelector("#k-err:not(.hidden)", { timeout: 10000 });
  if (!(await late.locator("#k-err").innerText()).includes("not valid")) bad("a revoked code: " + await text(late));
  console.log("QR sign-in: ok");
}

// An app's redirect URIs, changed on the administrators' page.
for (const [name, size, locale] of [["desktop", { width: 1280, height: 860 }, "zh-CN"], ["mobile", { width: 390, height: 844 }, "en-US"]]) {
  const bad = (m) => { console.error("redirect URIs, " + name + ": " + m); process.exit(1); };
  const page = await (await plain.newContext({ viewport: size, locale })).newPage();
  page.on("pageerror", (e) => bad(String(e)));
  await page.goto(site + "/login", { waitUntil: "networkidle" });
  await page.fill("#login-id", "uicheck"); await page.fill("#login-pw", "a long ui check password");
  await page.click("#form-login button[type=submit]");
  await page.waitForURL(site + "/account");
  await page.goto(site + "/admin", { waitUntil: "networkidle" });
  const app = "Status " + name, old = `https://${name}.old.example/cb`, moved = [`https://${name}.new.example/cb`, "http://localhost:3000/cb"];
  await page.click('[data-act="client-new"]').catch(() => bad("not an administrator: " + page.url()));
  await page.fill("#c-name", app); await page.fill("#c-uris", old); await page.uncheck("#c-secret");
  const row = page.locator(".row", { has: page.locator("b", { hasText: app }) });
  // saving reloads the page
  const saved = async (press) => { await Promise.all([page.waitForNavigation({ timeout: 15000 }), press()]).catch(async () => bad("not saved: " + await page.locator("#msg").innerText())); await page.waitForLoadState("networkidle"); };
  await saved(() => page.click("#client-form button[type=submit]"));
  await row.locator('[data-act="uris-edit"]').click();
  if ((await page.inputValue("#uris-list")) !== old) bad("the form shows " + await page.inputValue("#uris-list"));
  if (await page.isVisible("#uris-fucf")) bad("an ordinary app is called fucf's own");
  const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
  if (wide > 0) bad(`${wide}px wider than the screen`);
  await page.screenshot({ path: `${out}/auth-admin-uris-${name}.png` });
  await page.fill("#uris-list", "http://elsewhere.example/cb"); await page.click("#uris-form button[type=submit]");
  await page.waitForSelector("#msg:not(.hidden)", { timeout: 10000 }).catch(() => bad("plain http is not refused"));
  await page.fill("#uris-list", moved.join("\n"));
  await saved(() => page.click("#uris-form button[type=submit]"));
  const now = await row.innerText();
  if (now.includes(old) || !moved.every((u) => now.includes(u))) bad("after saving the row says " + now);
  // the panel's own app keeps what it has
  await page.click('[data-act="uris-edit"][data-id="dashboard-fucloudflare"]');
  if (!(await page.isVisible("#uris-fucf"))) bad("fucf's own app is not called that");
  await page.fill("#uris-list", moved[0]); await page.click("#uris-form button[type=submit]");
  await page.waitForSelector("#msg:not(.hidden)", { timeout: 10000 }).catch(() => bad("the panel's address could be taken away"));
  console.log("redirect URIs", name + ": ok;", (await page.locator("#msg").innerText()).slice(0, 80));
  await page.context().close();
}
await plain.close();
console.log("auth screenshots in", out);
