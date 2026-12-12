// Origin rules that would move every site of a zone (src/panel.html, between "// <origin-guard>" and
// "// </origin-guard>"): a rule that sets an origin address, node or port with no condition, or with one that
// never looks at the hostname, is flagged; a rule for one host, or one that changes nothing of where the
// request goes, is not. The form's second press of Save and the list's mark both go by this.
//   node --test scripts/ui/panel-origin-guard.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <origin-guard>"), html.indexOf("// </origin-guard>"));
assert.ok(block.length > 300, "the origin-guard block is in panel.html");
const { originRuleWide, ORIGIN_WIDE } = new Function(`${block}; return { originRuleWide, ORIGIN_WIDE };`)();

test("an empty condition with an address or port reaches every site", () => {
  // the rule that sent a whole zone to one NAS's port
  assert.equal(originRuleWide({ expression: "", origin_host: "nas.example.com", origin_port: 5667 }), "all");
  assert.equal(originRuleWide({ expression: "  ", origin_port: 8080 }), "all");
  assert.equal(originRuleWide({ expression: null, origin_node: "jp" }), "all");
  assert.equal(originRuleWide({ origin_host: "10.0.0.1" }), "all");
  assert.equal(originRuleWide({ expression: "", origin_port: 0 }), "all", "a port of 0 is still set");
  assert.ok(ORIGIN_WIDE.all.includes("再点一次保存") && ORIGIN_WIDE.all.includes('http.host eq "'));
});

test("a condition that never names the host reaches every site", () => {
  assert.equal(originRuleWide({ expression: 'http.request.uri.path starts_with "/api"', origin_port: 3000 }), "hosts");
  assert.equal(originRuleWide({ expression: 'ip.geoip.country eq "CN"', origin_host: "cn.example.com" }), "hosts");
  assert.equal(originRuleWide({ expression: 'http.request.uri.path eq "http.host"', origin_port: 1 }), "hosts", "the text compared against is not a field");
  assert.ok(ORIGIN_WIDE.hosts.includes("没有限定主机名"));
});

test("a condition on the host is left alone", () => {
  assert.equal(originRuleWide({ expression: 'http.host eq "nas.example.com"', origin_host: "nas.example.com", origin_port: 5667 }), "");
  assert.equal(originRuleWide({ expression: 'http.host in {"a.example.com" "b.example.com"} and http.request.uri.path starts_with "/x"', origin_port: 81 }), "");
  assert.equal(originRuleWide({ expression: '(http.host eq "a.example.com")', origin_node: "jp" }), "");
  assert.equal(originRuleWide({ expression: 'http.request.full_uri contains "https://a.example.com/"', origin_port: 81 }), "");
  assert.equal(originRuleWide({ expression: 'lower(http.host) ends_with ".example.com"', origin_port: 81 }), "");
  assert.equal(originRuleWide({ expression: 'http.request.headers["Host"] eq "a.example.com"', origin_port: 81 }), "");
});

test("a rule that does not change where requests go is not flagged", () => {
  assert.equal(originRuleWide({ expression: "", host_header: "www.example.com" }), "");
  assert.equal(originRuleWide({ expression: "", sni: "x.example.com", origin_port: null, origin_host: null, origin_node: "" }), "");
  assert.equal(originRuleWide({ expression: "", origin_port: "" }), "");
  assert.equal(originRuleWide(null), "");
});

test("the form saves a flagged rule on a second press only, and the list marks it", () => {
  const edit = html.slice(html.indexOf("  ruleEdit: d => {"), html.indexOf("  ruleDel:"));
  assert.ok(edit.includes("if (w && warned !== same) { warned = same; throw new Error(w); }"), "first press shows the warning instead of saving");
  assert.match(html, /origin: \{[^\n]*warn: v => ORIGIN_WIDE\[originRuleWide\(v\)\] \|\| "", mark: r => !!originRuleWide\(r\)/);
  assert.ok(html.includes('<span class="tag warn">影响所有站点</span>'));
});
