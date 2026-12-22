// The visual editor of rule expressions in src/panel.html: its fields against src/expr.rs, its parser against the
// grammar there, and what it writes. The part between "// <rule-builder>" and "// </rule-builder>" is pure and runs
// here as it is; the form around it runs on a stand-in DOM when jsdom is installed (cd scripts/ui && npm i jsdom).
//   node --test scripts/ui/rule-builder.test.mjs
// UPDATE=1 rewrites rule-builder-samples.txt, every expression the editor can write, which src/expr.rs parses in
// its test the_panels_editor_writes_what_the_edge_parses.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <rule-builder>"), html.indexOf("// </rule-builder>"));
assert.ok(block.length > 1000, "the rule builder is in panel.html");
const X = new Function(`${block}; return { XB_FIELDS, XB_ALIAS, XB_OPS, XB_FN, xbParse, xbGroups, xbExpr, xbCheck, xbStar, xbStars, xbIsNet, xbItems, xbField };`)();
const rust = readFileSync(new URL("../../src/expr.rs", import.meta.url), "utf8");

test("the fields are the fields of src/expr.rs, under every name it takes", () => {
  const arms = rust.slice(rust.indexOf("Ok(match word.as_str() {"), rust.indexOf("_ => return Err(format!(\"unknown field"));
  const names = [...arms.matchAll(/"([a-z0-9_.]+)"\s*(?:=>|\|)/g)].map(m => m[1]);
  assert.ok(names.length > 30, names.join(" "));
  const ours = new Set([...X.XB_FIELDS.map(f => f.f), ...Object.keys(X.XB_ALIAS)]);
  for (const n of names) assert.ok(ours.has(n), `${n} is a field of src/expr.rs the editor does not offer`);
  for (const n of ours) assert.ok(names.includes(n), `${n} is offered but src/expr.rs does not know it`);
  for (const [alias, to] of Object.entries(X.XB_ALIAS)) assert.ok(X.xbField(to), `${alias} stands for ${to}`);
  // the types, as Val::ty gives them
  const ty = rust.slice(rust.indexOf("fn ty(&self) -> Ty {"), rust.indexOf("impl Parser"));
  const line = what => ty.split("\n").find(l => l.includes(what));
  const [bools, ints] = [line("Val::Ssl"), line("Val::Len(_)")];
  for (const f of X.XB_FIELDS.filter(f => !f.arg)) {
    const v = arms.split("\n").find(l => l.includes(`"${f.f}"`)).match(/Val::(\w+)/)[1], has = l => new RegExp(`Val::${v}\\b`).test(l);
    assert.equal(f.t, v === "IpSrc" ? "ip" : has(bools) ? "b" : has(ints) ? "i" : "s", `${f.f} (Val::${v})`);
  }
});

test("expressions read into groups and are written back the same", () => {
  const same = [
    'http.request.uri.path contains "/admin" and ip.geoip.country eq "CN"',
    'http.host eq "x" and http.request.uri.path in {"/a" "/b"}',
    '(http.host eq "a" and ssl) or not ip.src in $office',
    'not starts_with(lower(http.request.uri.path), "/api") or ip.src in {192.0.2.0/24 2001:db8::/32}',
    'http.request.headers["x-api-key"] eq "" and not fcf.bot.ai_crawler',
    'http.user_agent matches "^curl/\\\\d+" and fcf.bot_score lt 30',
    'http.request.uri.path wildcard "/api/rpc2/*" and not http.host strict wildcard "*.Example.com"',
    'http.request.uri.path wildcard "/a\\\\*b/*"',
    'not ends_with(url_decode(http.request.uri.query), "\\"x\\\\y") and ip.geoip.asnum in {4134 9808}',
    "",
  ];
  for (const src of same) assert.equal(X.xbExpr(X.xbGroups(src)), src, src);
  // written the editor's way: other names, symbols, a negation folded into the operator, brackets as needed
  const tidy = [
    ['cf.threat_score > 20 && http.request.headers["X-Api-Key"] == "k"', 'fcf.threat_score gt 20 and http.request.headers["x-api-key"] eq "k"'],
    ['not http.host eq "a" or !(ssl)', 'http.host ne "a" or not ssl'],
    ['not fcf.threat_score gt 5', "fcf.threat_score le 5"],
    ['((http.host eq "a")) and (ssl and ip.src eq 192.0.2.1) or ip.src.country eq "HK"', '(http.host eq "a" and ssl and ip.src eq 192.0.2.1) or ip.geoip.country eq "HK"'],
    ['(http.host eq "a" or ssl) or http.host eq "b"', 'http.host eq "a" or ssl or http.host eq "b"'],
    ["ip.geoip.asnum in {4134, -1,}", "ip.geoip.asnum in {4134 -1}"],
    ['http.host ~ "x"', 'http.host matches "x"'],
  ];
  for (const [src, want] of tidy) assert.equal(X.xbExpr(X.xbGroups(src)), want, src);
  const g = X.xbGroups('not lower(http.request.headers["Accept"]) contains "json"')[0][0];
  assert.deepEqual(g, { f: "http.request.headers", h: "accept", fn: "lower", op: "ncontains", v: "json" });
});

test("what the editor cannot show stays in the hand-written box, with the reason", () => {
  for (const [src, why] of [
    ['http.host eq "a" and (ssl or http.host eq "b")', "或者"],
    ['not (http.host eq "a" and ssl)', "取反"],
    ["len(http.host) gt 3", "len()"],
    ["not not ssl", "两个 not"],
    ['starts_with(lower(upper(http.host)), "a")', "函数套函数"],
  ]) assert.throws(() => X.xbGroups(src), e => e.message.includes(why), src);
});

test("what src/expr.rs refuses, the editor's parser refuses too", () => {
  for (const bad of [
    "http.host", "http.host eq 5", 'ip.src eq "1.2.3.4"', 'ip.src contains "1"', 'ip.geoip.city eq "x"', "(ssl", "ssl eq true",
    'http.host eq "a" garbage', 'len(http.host) contains "a"', "ip.src in $Office", "ip.src in $", "ip.src in $office-2", "ip.src in $office.x",
    "ip.src in {$office}", "ip.src eq $office", "ip.src ne $office", "http.host in $office", "ip.geoip.asnum in $office", "$office",
    "ip.src in $office $one", `ip.src in $${"x".repeat(51)}`, "ip.src eq 1.2.3.4/33", "ip.src eq 1::2::3", 'http.host eq "a', "true",
    'http.host wildcard "a**"', 'http.host wildcard "a\\d"', "http.host wildcard", 'http.host strict "a"', 'http.host strict eq "a"', 'ip.src wildcard "10.*"', 'fcf.bot_score wildcard "1*"',
    'lower(ip.src) eq "a"', "fcf.threat_score contains \"1\"", 'http.host gt "a"', "http.host eq \"a\" and", "ip.src in {1.2.3.4", "ip.geoip.asnum eq +1",
  ]) assert.throws(() => X.xbParse(bad), undefined, bad);
  assert.throws(() => X.xbParse(`${"(".repeat(70)}ssl${")".repeat(70)}`), /64/);
  assert.equal(X.xbParse(`${"(".repeat(63)}ssl${")".repeat(63)}`).k, "truthy");
});

test("values are checked before saving, in words", () => {
  const c = (f, op, v, h = "") => X.xbCheck({ f, h, fn: "", op, v });
  assert.equal(c("http.request.uri.path", "eq", ""), "填一个值");
  assert.equal(c("http.user_agent", "eq", ""), "", "an empty header is something to match");
  assert.equal(c("http.request.uri.path", "contains", ""), "填一个值");
  assert.equal(c("ip.geoip.asnum", "gt", "4x"), "“4x”不是整数");
  assert.equal(c("ip.src", "eq", "203.0.113.0/24"), "");
  assert.match(c("ip.src", "in", "192.0.2.1, 10.0.0.300"), /10\.0\.0\.300/);
  assert.equal(c("ip.src", "nlist", ""), "选一个 IP 列表");
  assert.equal(c("ip.src", "list", "office"), "");
  assert.equal(c("ip.geoip.country", "in", ""), "至少填一个值");
  assert.match(c("http.request.headers", "eq", "1", ""), /请求头/);
  assert.equal(c("http.request.headers", "eq", "1", "X-Api-Key"), "");
  assert.equal(c("ssl", "false", ""), "");
  assert.equal(c("ssl", "eq", "1"), "选一个比较方式");
  // the items of an in box: lines for free text, any separator for codes, numbers and addresses
  assert.deepEqual(X.xbItems("CN, HK\nUS", X.xbField("ip.geoip.country")), ["CN", "HK", "US"]);
  assert.deepEqual(X.xbItems("Mozilla/5.0 (X11)\ncurl/8", X.xbField("http.user_agent")), ["Mozilla/5.0 (X11)", "curl/8"]);
  for (const [ip, ok] of [["192.0.2.1", true], ["::1", true], ["::ffff:192.0.2.1", true], ["2001:db8::/129", false], ["01.2.3.4", false], ["1:2:3:4:5:6:7:8:9", false]]) assert.equal(X.xbIsNet(ip), ok, ip);
});

test("a * that is compared as an asterisk is pointed out, and saving asks once more", () => {
  for (const [src, stars] of [
    ['http.host eq "a.example" and http.request.uri.path eq "/api/rpc2/*"', true],
    ['http.request.uri.path in {"/b" "/a/*"}', true],
    ['not (starts_with(http.request.uri.path, "/a/*") and ssl)', true],
    ['http.request.uri.path contains "/a*"', true],
    ['http.request.uri.path wildcard "/api/rpc2/*"', false],
    ['http.request.uri.path matches "^/a.*"', false],
    ['http.request.uri.path eq "/a"', false],
    ["", false], ["not an expression *", false],
  ]) assert.equal(X.xbStars(src), stars, src);
  assert.ok(X.xbStar({ f: "http.request.uri.path", op: "eq", v: "/a/*" }) && X.xbStar({ f: "http.request.uri.path", op: "nin", v: ["/b", "/a/*"] }));
  assert.ok(!X.xbStar({ f: "http.request.uri.path", op: "wildcard", v: "/a/*" }) && !X.xbStar({ f: "ip.src", op: "eq", v: "*" }));
  assert.equal(X.xbCheck({ f: "http.request.uri.path", h: "", fn: "", op: "wildcard", v: "/a/*" }), "");
  assert.match(X.xbCheck({ f: "http.request.uri.path", h: "", fn: "", op: "nswildcard", v: "/a/**" }), /两个 \*/);
});

// every field with every operator it offers, as the editor writes them
function samples() {
  const one = { s: f => f.ph || "x", i: () => "42", ip: () => "203.0.113.0/24" };
  const many = { s: () => ["CN", "HK"], i: () => ["4134", "9808"], ip: () => ["192.0.2.1", "2001:db8::/32"] };
  const out = [];
  for (const f of X.XB_FIELDS) for (const [op] of X.XB_OPS[f.t]) {
    const v = op === "list" || op === "nlist" ? "office" : op === "in" || op === "nin" ? many[f.t](f) : op === "true" || op === "false" ? "" : one[f.t](f);
    out.push(X.xbExpr([[{ f: f.f, h: f.arg ? "x-api-key" : "", fn: "", op, v }]]));
  }
  for (const [fn] of X.XB_FN.slice(1)) for (const op of ["eq", "nsw", "matches", "nin"])
    out.push(X.xbExpr([[{ f: "http.request.uri.path", h: "", fn, op, v: op === "nin" ? ["/a", "/b c"] : "/Admin" }]]));
  out.push(X.xbExpr([[{ f: "http.user_agent", h: "", fn: "", op: "contains", v: 'say "hi" \\ bye' }, { f: "ssl", op: "true", h: "", fn: "", v: "" }], [{ f: "ip.src", h: "", fn: "", op: "nlist", v: "office" }]]));
  return out;
}
test("rule-builder-samples.txt is what the editor writes, and each sample reads back the same", () => {
  const lines = samples();
  const file = new URL("./rule-builder-samples.txt", import.meta.url);
  const text = "# every expression the panel's rule editor can write (scripts/ui/rule-builder.test.mjs); src/expr.rs parses each\n" + lines.join("\n") + "\n";
  if (process.env.UPDATE) writeFileSync(file, text);
  assert.equal(readFileSync(file, "utf8"), text, "run UPDATE=1 node --test scripts/ui/rule-builder.test.mjs");
  for (const l of lines) assert.equal(X.xbExpr(X.xbGroups(l)), l, l);
});

// ---- the form, on jsdom
let JSDOM = null;
try { ({ JSDOM } = await import("jsdom")); } catch {}
function form(values, opts = {}) {
  const dom = new JSDOM('<!doctype html><body><div id="modal"></div></body>', { runScripts: "outside-only", url: "http://panel.test/" });
  const w = dom.window;
  if (opts.pref) w.localStorage.setItem("fucf_xb_mode", opts.pref);
  const part = html.slice(html.indexOf("// <rule-builder>"), html.indexOf("// ------------------------------------------------------------- building ----"));
  w.eval(`const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
    const IC = { close: "x" }, C = {}, toasts = []; const toast = m => toasts.push(m), render = () => {};
    const api = async () => [{ name: "office", kind: "ip" }, { name: "bad_bots", kind: "ip" }];
    ${part}
    window.T = { openForm, toasts };`);
  const fields = [{ k: "description", label: "说明" }, { k: "expression", label: "匹配条件", type: "expr" },
    { k: "action", label: "动作", type: "select", options: [["block", "拦截", "直接回 403"], ["log", "仅记录", "只记一笔"]] }];
  const saved = [];
  w.T.openForm("规则", fields, values, async v => { saved.push(v); });
  const $ = s => w.document.querySelector(s), $$ = s => [...w.document.querySelectorAll(s)];
  const set = (sel, value, type) => { const el = $(sel); el.value = value; el.dispatchEvent(new w.Event(type || (el.tagName === "SELECT" ? "change" : "input"), { bubbles: true })); };
  const submit = async () => { $("form").dispatchEvent(new w.Event("submit", { cancelable: true })); await new Promise(r => setTimeout(r, 5)); };
  const row = (g, c, k) => `.xb-row[data-g="${g}"][data-c="${c}"] [data-k="${k}"]`;
  return { w, $, $$, set, submit, saved, row, expr: () => $("textarea[name=expression]").value, T: w.T };
}

test("the form: an existing rule opens as groups and is edited there", { skip: !JSDOM && "jsdom is not installed" }, async () => {
  const F = form({ id: "1", expression: 'http.request.uri.path contains "/admin" and ip.geoip.country in {"CN" "HK"} or not ip.src in $office' });
  assert.equal(F.$$(".xb-grp").length, 2);
  assert.equal(F.$$(".xb-row").length, 3);
  assert.ok(F.$("textarea[name=expression]").readOnly, "the expression is shown, not typed, while the groups are in use");
  assert.equal(F.expr(), 'http.request.uri.path contains "/admin" and ip.geoip.country in {"CN" "HK"} or not ip.src in $office', "opening changes nothing");
  await new Promise(r => setTimeout(r, 5));
  assert.deepEqual([...F.$$(`${F.row(1, 0, "v")} option`).map(o => o.value)],["", "office", "bad_bots"], "IP lists are offered by name");
  F.set(F.row(0, 0, "v"), "/wp-admin");
  assert.equal(F.expr(), '(http.request.uri.path contains "/wp-admin" and ip.geoip.country in {"CN" "HK"}) or not ip.src in $office');
  // another field of another type: the operator and the value start again
  F.set(F.row(0, 0, "f"), "ip.geoip.asnum");
  assert.equal(F.$(F.row(0, 0, "op")).value, "eq");
  assert.equal(F.$(F.row(0, 0, "v")).value, "");
  assert.equal(F.w.document.activeElement, F.$(F.row(0, 0, "f")), "the menu just used keeps the focus");
  await F.submit();
  assert.equal(F.saved.length, 0);
  assert.equal(F.$(".ferr").textContent, "匹配条件里第 1 组第 1 个条件：填一个值");
  F.set(F.row(0, 0, "v"), "41x");
  assert.equal(F.$(".xb-row .xb-note").textContent, "“41x”不是整数");
  F.set(F.row(0, 0, "v"), "4134");
  F.set(F.row(0, 1, "op"), "nin");
  assert.equal(F.$(F.row(0, 1, "v")).tagName, "TEXTAREA");
  F.set(F.row(0, 1, "v"), "CN, HK\nUS");
  F.$('[data-xb="addg"]').click();
  F.set(F.row(2, 0, "f"), "ssl");
  F.set(F.row(2, 0, "op"), "false");
  assert.equal(F.expr(), '(ip.geoip.asnum eq 4134 and not ip.geoip.country in {"CN" "HK" "US"}) or not ip.src in $office or not ssl');
  F.$(`.xb-row[data-g="1"][data-c="0"] [data-xb="del"]`).click();
  F.$('[data-xb="add"][data-g="1"]').click();
  assert.equal(F.$$(".xb-row").length, 4);
  assert.equal(F.w.document.activeElement, F.$(F.row(1, 1, "f")), "a new condition gets the focus");
  F.$(`.xb-row[data-g="1"][data-c="1"] [data-xb="del"]`).click();
  await F.submit();
  assert.deepEqual(JSON.parse(JSON.stringify(F.saved)), [{ description: "", expression: '(ip.geoip.asnum eq 4134 and not ip.geoip.country in {"CN" "HK" "US"}) or not ssl', action: "block" }]);
});

test("the form: by hand, and back when the editor can show it", { skip: !JSDOM && "jsdom is not installed" }, async () => {
  const F = form({ id: "1", expression: 'http.host eq "a" and (ssl or http.host eq "b")' });
  assert.ok(F.$(".xb").classList.contains("hand"), "what the groups cannot show opens by hand");
  assert.ok(!F.$("textarea[name=expression]").readOnly);
  assert.match(F.$(".xb-msg").textContent, /只能手写/);
  F.$('[data-xbm="vis"]').click();
  assert.ok(F.$(".xb").classList.contains("hand"), "and stays so");
  assert.match(F.T.toasts.at(-1), /没法切到可视化/);
  F.set("textarea[name=expression]", 'http.host eq "a" and (ssl');
  assert.match(F.$(".xb-msg").textContent, /^写法有问题/);
  F.set("textarea[name=expression]", "cf.threat_score ge 10");
  assert.match(F.$(".xb-msg").textContent, /可以切回可视化/);
  F.$('[data-xbm="vis"]').click();
  assert.ok(!F.$(".xb").classList.contains("hand"));
  assert.equal(F.$(F.row(0, 0, "f")).value, "fcf.threat_score");
  assert.equal(F.expr(), "cf.threat_score ge 10", "as written until the groups are changed");
  assert.equal(F.w.localStorage.getItem("fucf_xb_mode"), "vis");
  await F.submit();
  assert.equal(F.saved[0].expression, "cf.threat_score ge 10");
});

test("the form: a new rule starts with one condition to fill; the action says what it does", { skip: !JSDOM && "jsdom is not installed" }, async () => {
  const F = form({});
  assert.equal(F.$$(".xb-row").length, 1);
  assert.equal(F.expr(), "");
  assert.equal(F.$("[data-optdesc]").textContent, "直接回 403");
  F.set("select[name=action]", "log");
  assert.equal(F.$("[data-optdesc]").textContent, "只记一笔");
  await F.submit();
  assert.equal(F.$(".ferr").textContent, "匹配条件里第 1 个条件：填一个值");
  F.$('[data-xb="del"]').click();
  assert.match(F.$(".xb-empty").textContent, /对所有请求生效/);
  await F.submit();
  assert.equal(F.saved[0].expression, "", "no condition: every request, as before");
  const H = form({}, { pref: "hand" });
  assert.ok(H.$(".xb").classList.contains("hand"), "the way chosen last time");
});

test("the form: clicking a menu, a value or the space around them redraws nothing", { skip: !JSDOM && "jsdom is not installed" }, () => {
  // a redraw on such a click put a new select in place of the one just opened: the dropdown closed at once
  const F = form({ id: "1", expression: 'http.request.uri.path eq "/api/auth/login" or ip.geoip.country in {"CN"}' });
  const before = F.$$(".xb-row select, .xb-row input, .xb-row textarea");
  assert.ok(before.length >= 6);
  const click = el => { for (const t of ["mousedown", "mouseup", "click"]) el.dispatchEvent(new F.w.MouseEvent(t, { bubbles: true, cancelable: true })); };
  for (const el of [...before, ...F.$$(".xb-row, .xb-grp, .xb-or, .xb-note, .xb-vis, .xb-hd, .xb-out, .xb-msg"), F.$(".xb")]) click(el);
  const after = F.$$(".xb-row select, .xb-row input, .xb-row textarea");
  assert.equal(after.length, before.length);
  assert.ok(after.every((el, i) => el === before[i]), "the same controls stay in place");
  assert.equal(F.expr(), 'http.request.uri.path eq "/api/auth/login" or ip.geoip.country in {"CN"}');
});
