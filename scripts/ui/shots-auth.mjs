// Screenshots of the auth worker's pages as fucf serves them (CI).
//   node scripts/ui/shots-auth.mjs <origin e.g. http://auth.example.com:18080> <session cookie "name=value"> <out-dir>
import { chromium } from "playwright";
import { mkdirSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { readQr } from "../../workers/auth/read-qr.mjs";
import { QR_DRAW_SCRIPT } from "../../workers/auth/worker.js";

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
    // (everything here comes from 127.0.0.1, which is nobody's address: said so, not shown)
    const told = await text(phone);
    if (!/地址未知|address not known/.test(told) || told.includes("127.0.0.1")) bad("what the phone is told about the address: " + told);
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
  await phone.click('[data-qr="revoke"]'); await phone.click("#qr-dlg-yes");
  await until(phone, () => !document.querySelector('[data-qr="revoke"]'), null, 10000);
  const late = await open(hand, "en-US", "light");
  await late.goto(fixed); await late.click("#k-go");
  await late.waitForSelector("#k-err:not(.hidden)", { timeout: 10000 });
  if (!(await late.locator("#k-err").innerText()).includes("not valid")) bad("a revoked code: " + await text(late));
  // (revoked without the box: that device stays signed in)
  await tablet.goto(site + "/account"); if (!tablet.url().endsWith("/account")) bad("revoking a code signed its device out unasked");

  // a code that needs no yes: the warning, then a device that signs in by one press while nobody answers
  await phone.goto(site + "/account", { waitUntil: "networkidle" });
  await phone.click("#qr-new"); await phone.fill("#qr-name", "客厅");
  if (await phone.isChecked("#qr-auto") || await phone.isVisible("#qr-auto-warn")) bad("no yes needed from the start");
  await phone.click("label:has(#qr-auto)");
  if (!(await phone.isVisible("#qr-auto-warn"))) bad("nothing warns of a code that needs no yes");
  await fits(phone, "the form"); await shot(phone, "auto-form");
  await phone.click("#qr-form button[type=submit]"); await phone.waitForSelector("#qr-made-code svg");
  if (!(await phone.isVisible("#qr-made-warn"))) bad("the picture does not warn");
  await shot(phone, "auto-made");
  const auto = readQr(await phone.locator("#qr-made-code").innerHTML());
  const [pic] = await Promise.all([phone.waitForEvent("download"), phone.click("#qr-save")]);
  const picture = `${out}/auth-qr-auto-saved.png`;
  await pic.saveAs(picture);
  const tv = await open(desk, "zh-CN", "light");
  watch(tv, "tv");
  await tv.goto(auto);
  await until(tv, () => document.getElementById("k-label").textContent === "登录").catch(async () => bad("the page does not say it needs no yes: " + await text(tv)));
  if (!(await text(tv)).includes("u***k")) bad("nor whose account it is: " + await text(tv));
  await shot(tv, "auto-opens");
  await tv.click("#k-go");
  await tv.waitForURL(site + "/account", { timeout: 20000 }).catch(async () => bad("not signed in: " + await text(tv)));

  // the same code from the sign-in page: a picture of it, then the camera for "this site only"
  const scans = await open(hand, "zh-CN", "dark");
  watch(scans, "scans");
  await scans.goto(site + "/login", { waitUntil: "networkidle" });
  await scans.click("#btn-qr"); await scans.waitForSelector("#qr-code svg");
  await scans.locator("#qr-code").screenshot({ path: `${out}/auth-qr-other-device.png` });
  await scans.click("#btn-scan");
  if (await scans.isVisible("#qr-panel")) bad("both panels are open");
  await until(scans, () => document.getElementById("scan-text").textContent.includes("图片")).catch(async () => bad("no word on the missing camera: " + await text(scans)));
  await fits(scans, "the scanner"); await shot(scans, "scan-no-camera");
  await scans.setInputFiles("#scan-file", `${out}/auth-qr-other-device.png`);
  await until(scans, () => document.getElementById("scan-text").textContent.includes("另一台设备")).catch(async () => bad("another device's code: " + await text(scans)));
  await scans.setInputFiles("#scan-file", `${out}/auth-once-mobile.png`);
  await until(scans, () => document.getElementById("scan-text").textContent.includes("没找到")).catch(async () => bad("a picture without a code: " + await text(scans)));
  await scans.setInputFiles("#scan-file", picture);
  await scans.waitForURL(site + "/account", { timeout: 20000 }).catch(async () => bad("the picture did not sign in: " + await text(scans)));

  // Chromium's camera is a film of the code, held at a slant (y4m: brightness, then no color)
  {
    const { qrMatrix } = new Function(QR_DRAW_SCRIPT + "; return { qrMatrix };")();
    const m = qrMatrix(auto), [w, h, a, k] = [640, 480, 0.3, 7.5], grey = Buffer.alloc(w * h * 3 / 2, 128);
    for (let y = 0; y < h; y++) for (let x = 0; x < w; x++) {
      const [u, v] = [x - w / 2, y - h / 2], c = Math.floor((u * Math.cos(a) + v * Math.sin(a)) / k + m.length / 2), r = Math.floor((v * Math.cos(a) - u * Math.sin(a)) / k + m.length / 2);
      grey[y * w + x] = m[r] && m[r][c] ? 40 : Math.max(Math.abs(r - m.length / 2), Math.abs(c - m.length / 2)) < m.length / 2 + 4 ? 220 : 120;
    }
    const film = resolve(out, "camera.y4m"); // (Chromium opens no path with .. in it)
    writeFileSync(film, Buffer.concat([Buffer.from(`YUV4MPEG2 W${w} H${h} F10:1 Ip A1:1 C420jpeg\n`), ...[1, 2, 3].flatMap(() => [Buffer.from("FRAME\n"), grey])]));
    // (the full browser: the small headless one has no camera, nor the last switch)
    const seeing = await chromium.launch({ channel: "chromium", args: [`--host-resolver-rules=MAP ${host} 127.0.0.1:${new URL(origin).port || 80}`, "--use-fake-ui-for-media-stream", "--use-fake-device-for-media-stream", `--use-file-for-fake-video-capture=${film}`,
      // (a page over plain http is given no camera)
      `--unsafely-treat-insecure-origin-as-secure=${site}`] });
    const ctx = await seeing.newContext({ viewport: desk, locale: "zh-CN" }), page = await ctx.newPage();
    watch(page, "camera");
    await page.goto(ask(), { waitUntil: "networkidle" });
    await page.click("label.once span");
    const [req] = await Promise.all([page.waitForRequest((q) => q.url().startsWith(back), { timeout: 30000 }).catch(() => null), page.click("#btn-scan")]);
    if (!req || !new URL(req.url()).searchParams.get("code")) {
      const can = await page.evaluate(async () => ({ secure: isSecureContext, media: !!navigator.mediaDevices, seen: navigator.mediaDevices ? (await navigator.mediaDevices.enumerateDevices()).map((d) => d.kind) : [], says: document.getElementById("scan-text")?.textContent })).catch(String);
      bad("the camera gave the app no code: " + JSON.stringify(can));
    }
    const left = (await ctx.cookies(site)).map((c) => c.name).filter((n) => /^fucf_auth_(sid|once)/.test(n));
    if (left.length) bad("this site only, and yet: " + left.join(", "));
    // the preview, on a page that finds another device's code... none here, so it goes on looking
    const look = await ctx.newPage();
    await look.goto(site + "/login", { waitUntil: "networkidle" });
    await look.route("**/login/qr/scan", (r) => r.fulfill({ status: 404, contentType: "application/json", body: '{"error":"qr_code_gone"}' }));
    await look.click("#btn-scan");
    await look.waitForSelector("#scan-again:not(.hidden)", { timeout: 20000 }).catch(async () => bad("a dead code: " + await text(look)));
    if (!(await look.locator("#scan-text").innerText()).includes("无效")) bad("a dead code: " + await text(look));
    if (await look.evaluate(() => !!document.getElementById("scan-video").srcObject)) bad("the camera stays on after a code was read");
    await seeing.close();
  }

  // the switch on a code that is there, and revoking with the box: those devices are out, the phone is not
  await phone.goto(site + "/account", { waitUntil: "networkidle" });
  const mine = phone.locator('[data-qr="auto"]');
  if (!(await mine.isChecked())) bad("the switch does not say it is on");
  const switched = async (press) => { await Promise.all([phone.waitForNavigation({ timeout: 15000 }), press()]); await phone.waitForLoadState("networkidle"); };
  await switched(() => mine.click());
  if (await mine.isChecked()) bad("the switch did not go off");
  await mine.click(); await phone.waitForSelector("#qr-dlg[open]"); await fits(phone, "the dialog"); await shot(phone, "auto-dialog");
  await phone.click('#qr-dlg button[value=""]');
  if (await mine.isChecked()) bad("called off, and yet on");
  await mine.click(); await switched(() => phone.click("#qr-dlg-yes"));
  if (!(await mine.isChecked())) bad("the switch did not go on");
  await phone.click("details.uses summary"); await shot(phone, "auto-row");
  const seen = await phone.locator(".uses").innerText();
  if (!seen.includes("fucloudflare Dashboard") || !seen.includes("仅授权本网站") || !seen.includes("免确认")) bad("the latest sign-ins say " + seen);
  await phone.click('[data-qr="revoke"]');
  if (!(await phone.locator("#qr-dlg").innerText()).includes("不受影响")) bad("unticked, the dialog says " + await phone.locator("#qr-dlg").innerText());
  await phone.click("label:has(#qr-dlg-tick)"); await shot(phone, "revoke-dialog");
  if (!(await phone.locator("#qr-dlg").innerText()).includes("现在 2 个")) bad("the dialog says " + await phone.locator("#qr-dlg").innerText());
  await switched(() => phone.click("#qr-dlg-yes"));
  if (!phone.url().endsWith("/account")) bad("the owner was signed out too");
  await phone.reload(); if (!phone.url().endsWith("/account")) bad("the owner was signed out too");
  for (const [name, dev] of [["the tv", tv], ["the scanner", scans]]) { await dev.goto(site + "/account"); if (!dev.url().includes("/login")) bad(name + " is still signed in"); }
  // renewed with the box: the same for what the old picture opened
  await phone.click("#qr-new"); await phone.fill("#qr-name", "卧室"); await phone.click("label:has(#qr-auto)"); await phone.click("#qr-form button[type=submit]");
  await phone.waitForSelector("#qr-made-code svg");
  await tv.goto(readQr(await phone.locator("#qr-made-code").innerHTML()));
  await until(tv, () => document.getElementById("k-label").textContent === "登录"); await tv.click("#k-go"); await tv.waitForURL(site + "/account", { timeout: 20000 });
  await switched(() => phone.click("#qr-done"));
  await phone.click('[data-qr="renew"]'); await phone.click("label:has(#qr-dlg-tick)"); await phone.click("#qr-dlg-yes");
  await phone.waitForSelector("#qr-made-code svg:visible", { timeout: 15000 }).catch(async () => bad("no new picture: " + await phone.locator("#qrc-msg").innerText()));
  await tv.goto(site + "/account"); if (!tv.url().includes("/login")) bad("renewing with the box left the old picture's device signed in");
  console.log("QR sign-in: ok");
}

// The administrators' pages: their layout at every size and in both languages,
// then the things one does there, in a real browser on fucf's own runtime.
{
  const bad = (m) => { console.error("administration: " + m); process.exit(1); };
  const signedIn = async (opts) => {
    const page = await (await plain.newContext(opts)).newPage();
    page.on("pageerror", (e) => bad(page.url() + ": " + e));
    await page.goto(site + "/login", { waitUntil: "networkidle" });
    await page.fill("#login-id", "uicheck"); await page.fill("#login-pw", "a long ui check password");
    await page.click("#form-login button[type=submit]");
    await page.waitForURL(site + "/account");
    return page;
  };
  const pages = ["/admin/users", "/admin/apps", "/admin/apps?add=1", "/admin/apps/dashboard-fucloudflare", "/admin/providers", "/admin/providers?add=github", "/admin/qr-codes", "/admin/registration", "/admin/users?q=nobody"];
  // what does not fit or is out of line, measured in the page
  const wrong = () => {
    const out = [], box = (e) => e.getBoundingClientRect(), seen = (e) => e.offsetParent !== null || getComputedStyle(e).position === "fixed";
    const all = (sel, from = document) => [...from.querySelectorAll(sel)].filter(seen), wide = document.documentElement.clientWidth;
    // (what sticks out is clipped, so the page itself never gets wider: each part is looked at)
    for (const e of all(".top *,.pane *")) if (!e.closest("svg,thead") && box(e).width && box(e).right > wide + 1) { out.push("beyond the screen's edge: " + e.tagName + " " + e.className + " " + e.textContent.trim().slice(0, 40)); break; }
    const side = document.querySelector(".side"), pane = document.querySelector(".pane"), s = box(side), p = box(pane);
    const onTop = innerWidth <= 640 || (innerWidth <= 820 && innerHeight > innerWidth);
    if (onTop ? s.bottom > p.top + 1 : s.right > p.left || Math.abs(s.top - p.top) > 1) out.push("the menu is not " + (onTop ? "above" : "left of") + " the page");
    const here = document.querySelector(".side [aria-current]");
    if (!here || box(here).left < s.left - 1 || box(here).right > s.right + 1) out.push("the open tab is out of the menu's view");
    for (const a of all(".side a")) if (a.scrollWidth > a.clientWidth + 1) out.push("a tab's name is cut: " + a.innerText);
    for (const c of all(".card")) for (const e of all("*", c)) {
      const b = box(e), k = box(c);
      if (b.width && !e.closest("svg") && !e.closest("thead") && (b.right > k.right + 1 || b.left < k.left - 1)) { out.push("out of its card: " + e.tagName + " " + e.className + " " + e.textContent.trim().slice(0, 40)); break; }
    }
    // one row of controls: the same height and the same middle
    for (const row of all(".filters,.acts,.pages .nums")) {
      const lines = new Map();
      for (const e of [...row.children].filter((x) => seen(x) && x.type !== "hidden" && !x.matches(".clear"))) { const b = box(e), k = Math.round(b.top + b.height / 2); (lines.get(k) || lines.set(k, []).get(k)).push(b.height); }
      const mids = [...lines.keys()].sort((a, b) => a - b);
      mids.forEach((m, i) => { if (i && m - mids[i - 1] < 20) out.push("controls out of line in " + row.className + ": " + mids.join(", ")); });
      for (const h of lines.values()) if (Math.max(...h) - Math.min(...h) > 1) out.push("controls of unequal height in " + row.className + ": " + h.join(", "));
    }
    // a table: every head over its own cells
    const heads = all(".tw thead th").map(box);
    for (const tr of all(".tw tbody tr").slice(0, 3)) if (heads.length && heads[0].width > 2) [...tr.children].forEach((td, i) => { if (Math.abs(box(td).left - heads[i].left) > 1) out.push("a cell is not under its head"); });
    return out;
  };
  const sizes = { desktop: [1280, 860], laptop: [1110, 760], tablet: [1024, 768], "tablet-upright": [768, 1024], landscape: [844, 390], mobile: [390, 844], small: [360, 700] };
  const measured = [];
  for (const locale of ["zh-CN", "en-US"]) {
    const page = await signedIn({ locale, viewport: { width: 1280, height: 860 } });
    await page.goto(site + "/admin", { waitUntil: "networkidle" });
    const uid = await page.locator("tr[data-href]", { hasText: "uicheck" }).first().getAttribute("data-href").catch(() => bad("no row for uicheck: " + page.url()));
    for (const at of [...pages, uid, uid.replace("users/", "qr-codes?user=")]) {
      await page.goto(site + at, { waitUntil: "networkidle" });
      for (const [name, [width, height]] of Object.entries(sizes)) {
        await page.setViewportSize({ width, height });
        // (the menu is brought into place as the page loads)
        if (name === "tablet-upright" || name === "mobile" || name === "small") await page.reload({ waitUntil: "networkidle" });
        const found = await page.evaluate(wrong);
        for (const f of new Set(found)) measured.push(`${locale} ${name} ${at.replace(uid, "/admin/users/ID")}: ${f}`);
        if (name === "desktop" || name === "mobile" || name === "landscape") for (const scheme of locale === "zh-CN" ? ["light", "dark"] : ["light"]) {
          await page.emulateMedia({ colorScheme: scheme }); await page.waitForTimeout(80);
          await page.screenshot({ path: `${out}/auth-admin-${locale.slice(0, 2)}-${scheme}-${name}-${at.replace(uid, "user").replace(/^\/admin\//, "").replace(/\W+/g, "-")}.png`, fullPage: true });
        }
      }
      await page.setViewportSize({ width: 1280, height: 860 });
    }
    await page.context().close();
  }
  // (all of them at once, so that one run shows everything there is to put right)
  if (measured.length) bad("layout:\n" + measured.join("\n"));
  console.log("administration: layout ok,", Object.keys(sizes).length, "sizes, 2 languages,", pages.length + 2, "pages");

  for (const [name, size, locale] of [["desktop", { width: 1280, height: 860 }, "zh-CN"], ["mobile", { width: 390, height: 844 }, "en-US"]]) {
    const page = await signedIn({ viewport: size, locale }), zh = locale === "zh-CN";
    const wrongAt = (m) => bad(name + " at " + page.url().replace(site, "") + ": " + m);
    const goes = async (press, to) => { await Promise.all([page.waitForURL(to, { timeout: 15000 }), press()]).catch(async () => wrongAt(`expected ${to}; ` + (await page.locator("main").innerText()).slice(0, 300))); await page.waitForLoadState("networkidle"); };
    // saving loads the page again and says so
    const saved = async (press) => { await Promise.all([page.waitForNavigation({ timeout: 15000 }), press()]).catch(async () => wrongAt("not saved: " + (await page.locator(".alert:visible").allInnerTexts()).join(" / "))); await page.waitForLoadState("networkidle"); if (!(await page.isVisible("#msg.ok"))) wrongAt("does not say that it was saved"); };
    const yes = async () => { await page.waitForSelector("#dlg[open]", { timeout: 5000 }).catch(() => wrongAt("does not ask first")); await page.click("#dlg-yes"); };
    const refused = async (press, what) => { await press(); await page.waitForSelector("form .alert:not(.hidden)", { timeout: 10000 }).catch(() => wrongAt(what)); };

    // a new app, from the list; its addresses
    const app = "Status " + name, old = `https://${name}.old.example/cb`, moved = [`https://${name}.new.example/cb`, "http://localhost:3000/cb"];
    await page.goto(site + "/admin/apps", { waitUntil: "networkidle" });
    await goes(() => page.click('a[href="/admin/apps?add=1"]'), site + "/admin/apps?add=1");
    await page.fill("#c-name", app); await page.fill("#c-uris", old);
    await page.click("#client-form button[type=submit]");
    await page.waitForSelector("#dlg[open] .secret", { timeout: 10000 }).catch(() => wrongAt("the new secret is not shown"));
    await page.keyboard.press("Escape"); await page.waitForTimeout(100);
    if ((await page.locator("#dlg[open] .secret code").allInnerTexts()).filter((x) => /^(app|sec)_/.test(x)).length !== 2) wrongAt("the secret went with the Esc key");
    await page.screenshot({ path: `${out}/auth-admin-secret-${name}.png` });
    await goes(() => page.click("#dlg-yes"), /\/admin\/apps\/app_/);
    const appPage = page.url();
    if ((await page.inputValue("#uris-list")) !== old) wrongAt("the form shows " + await page.inputValue("#uris-list"));
    await page.fill("#uris-list", "http://elsewhere.example/cb");
    await refused(() => page.click("#uris-form button[type=submit]"), "plain http is not refused");
    await page.fill("#uris-list", moved.join("\n"));
    await saved(() => page.click("#uris-form button[type=submit]"));
    if ((await page.inputValue("#uris-list")) !== moved.join("\n")) wrongAt("after saving the form shows " + await page.inputValue("#uris-list"));
    // who may use it
    await page.uncheck("#pol-all"); await page.fill("#pol-list", "somebody"); await page.check('input[name="pol-mfa"][value="if_present"]');
    await saved(() => page.click("#policy-form button[type=submit]"));
    if (await page.isChecked("#pol-all") || (await page.inputValue("#pol-list")) !== "somebody" || !(await page.isChecked('input[name="pol-mfa"][value="if_present"]')) || !(await page.isVisible(".admin-hint"))) wrongAt("the policy was not kept");
    // the panel's own app keeps what it has
    await page.goto(site + "/admin/apps/dashboard-fucloudflare", { waitUntil: "networkidle" });
    await page.fill("#uris-list", moved[0]);
    await refused(() => page.click("#uris-form button[type=submit]"), "the panel's address could be taken away");

    // the list narrows by the address, comes back as it was left, and the row opens
    await page.goto(site + "/admin/apps", { waitUntil: "networkidle" });
    await goes(() => page.selectOption('select[name="who"]', "list"), site + "/admin/apps?who=list");
    await page.fill('input[name="q"]', name);
    await goes(() => page.press('input[name="q"]', "Enter"), new RegExp(`/admin/apps\\?q=${name}&who=list$`));
    const rows = await page.locator("tbody tr").allInnerTexts();
    if (rows.length !== 1 || !rows[0].includes(app)) wrongAt("the list shows " + JSON.stringify(rows));
    const kept = page.url();
    await page.reload({ waitUntil: "networkidle" });
    if ((await page.inputValue('select[name="who"]')) !== "list" || (await page.inputValue('input[name="q"]')) !== name) wrongAt("a reload forgets the filters");
    await goes(() => page.locator("tbody tr td").nth(2).click(), appPage);
    await goes(() => page.click("a.crumb"), kept);
    await page.goBack({ waitUntil: "networkidle" }); if (page.url() !== appPage) wrongAt("back leads to " + page.url());
    await page.click('[data-act="client-delete"]');
    await goes(yes, kept);
    if (await page.locator("tbody tr").count()) wrongAt("the deleted app is still listed");

    // a user, by keyboard from the list; an address added and taken away
    await page.goto(site + "/admin", { waitUntil: "networkidle" });
    const link = page.locator("tbody tr", { hasText: "uicheck" }).locator("a.name").first();
    await link.focus(); await goes(() => page.keyboard.press("Enter"), /\/admin\/users\/[^/?]+$/);
    await page.fill("#em-new", `${name}@more.example`);
    await saved(() => page.press("#em-new", "Enter"));
    await page.click(`[data-act="email-remove"][data-email="${name}@more.example"]`);
    await page.waitForSelector("#dlg[open]"); await page.screenshot({ path: `${out}/auth-admin-dialog-${name}.png` });
    await page.keyboard.press("Escape"); await page.waitForTimeout(100);
    if (!(await page.locator("main").innerText()).includes(`${name}@more.example`)) wrongAt("called off, and yet removed");
    await page.click(`[data-act="email-remove"][data-email="${name}@more.example"]`);
    await saved(yes);
    if ((await page.locator(".pane").innerText()).includes(`${name}@more.example`)) wrongAt("the address is still there");

    // a provider, and registration
    await page.goto(site + "/admin/providers?add=github", { waitUntil: "networkidle" });
    await page.fill("#p-id", "gh-" + name); await page.fill("#p-cid", "cid"); await page.fill("#p-secret", "a secret");
    if (!(await page.innerText("#p-cb")).endsWith(`/login/oauth/gh-${name}/callback`)) wrongAt("the callback says " + await page.innerText("#p-cb"));
    await goes(() => page.click("#provider-form button[type=submit]"), site + "/admin/providers/gh-" + name);
    if ((await page.content()).includes("a secret")) wrongAt("the provider's secret is in the page");
    await saved(() => page.click('[data-act="provider-toggle"]'));
    await page.click('[data-act="provider-delete"]'); await goes(yes, site + "/admin/providers");
    await page.goto(site + "/admin/registration", { waitUntil: "networkidle" });
    const was = await page.locator(".seg .tab.on").getAttribute("data-value"), other = was === "open" ? "closed" : "open";
    for (const v of [other, was]) { await saved(() => page.click(`.seg [data-value="${v}"]`)); if ((await page.locator(".seg .tab.on").getAttribute("data-value")) !== v) wrongAt("registration did not change to " + v); }
    // the language switch reaches options and placeholders too
    await page.goto(site + "/admin/users", { waitUntil: "networkidle" });
    const said = async () => [await page.getAttribute('input[name="q"]', "placeholder"), await page.locator('select[name="role"] option').first().innerText()].join(" ");
    const before = await said(); await page.click("#lang"); const after = await said();
    if (/Search/.test(zh ? before : after) || !/Search.*Any role/.test(zh ? after : before)) wrongAt(`languages: ${before} / ${after}`);
    console.log("administration", name + ": ok");
    await page.context().close();
  }

  // many users: pages of them, on fucf's own D1
  const page = await signedIn({ viewport: { width: 1280, height: 860 }, locale: "zh-CN" });
  await page.goto(site + "/admin/users?per=10", { waitUntil: "networkidle" });
  const total = Number((await page.locator(".pages [role=status]").innerText()).match(/共 (\d+) 个/)[1]);
  if (total > 200) {
    const last = Math.ceil(total / 10), seen = new Set(await page.locator("tbody a.name").evaluateAll((l) => l.map((a) => a.href)));
    const t0 = Date.now(); await Promise.all([page.waitForNavigation(), page.click(`.nums a[href$="page=2"]`)]); console.log("administration: page 2 of", last, "in", Date.now() - t0, "ms");
    for (const a of await page.locator("tbody a.name").evaluateAll((l) => l.map((x) => x.href))) if (seen.has(a)) bad("one user on two pages");
    await page.selectOption("[data-per]", { label: "100" }); await page.waitForURL(/per=100/); await page.waitForLoadState("networkidle");
    if ((await page.locator("tbody tr").count()) !== 100) bad("100 a page shows " + await page.locator("tbody tr").count());
    for (const q of ["seen=yes", "seen=no&sort=seen", "way=none", "email=unverified&mfa=off&since=7", "sort=name-z&q=many%201"]) {
      const t1 = Date.now(); const r = await page.goto(site + "/admin/users?" + q); if (r.status() !== 200 || !(await page.locator("tbody tr").count()) && !/way=none/.test(q)) bad(q + " answers " + r.status() + " with " + await page.locator("tbody tr").count() + " rows");
      console.log("administration:", q, Date.now() - t1, "ms");
    }
    await page.goto(site + "/admin/users?per=10&page=" + Math.ceil(last / 2), { waitUntil: "networkidle" });
    for (const [n, w] of [["desktop", 1280], ["mobile", 390]]) { await page.setViewportSize({ width: w, height: 844 }); const f = await page.evaluate(wrong); if (f.length) bad(n + ", many users: " + f.join("; ")); await page.screenshot({ path: `${out}/auth-admin-many-${n}.png`, fullPage: true }); }
  } else bad("only " + total + " users: the seeding in ci.yml did not work");
  await page.context().close();
  console.log("administration: ok");
}
await plain.close();
console.log("auth screenshots in", out);
