// The security events in src/panel.html: why a request was held up, read in Chinese from the words src/edge/waf.rs,
// src/edge/botfight.rs and src/edge/botscore.rs write.
//   node --test scripts/ui/panel-security.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("const SEC_MODES ="), html.indexOf("const WAF_PARTS = ["));
const words = lang => new Function("LANG", `${block}; return secWhy;`)(lang);

test("the reasons read in Chinese", () => {
  const zh = words("zh");
  assert.equal(
    zh("Bot fight mode medium: bot score 1 (no User-Agent -30, no Accept-Language -15, no Accept -10, an old or bare TLS handshake -10, HTTP/1.1 over TLS -5, no Accept-Encoding -5)"),
    "中等：机器人分 1 (没有 User-Agent -30，没有 Accept-Language -15，没有 Accept -10，老旧或过于简单的 TLS 握手 -10，HTTPS 上用 HTTP/1.1 -5，没有 Accept-Encoding -5)");
  assert.equal(zh("Security level medium: threat score 60 (attacker, datacenter)"), "中等：IP 威胁分 60（近期攻击、机房）");
  assert.equal(zh("Security level high: threat score 30"), "严格：IP 威胁分 30");
  assert.equal(zh("登录防护"), "登录防护", "a rule's own description stays");
  assert.equal(words("en")("Security level high: threat score 30"), "Security level high: threat score 30");
});

// every sentence the edge can write has its Chinese
test("nothing the edge says stays English", () => {
  const zh = words("zh"), rust = readFileSync(new URL("../../src/edge/botfight.rs", import.meta.url), "utf8");
  const explain = rust.slice(rust.indexOf("pub fn explain("), rust.indexOf("/// Chrome 90 and later sends"));
  const said = [...explain.matchAll(/=> "([^"]+)"\.into\(\)/g)].map(m => m[1]);
  assert.equal(said.length, 5);
  for (const s of said) assert.match(zh("Bot fight mode low: " + s), /^宽松：[^]*[一-鿿]/, s), assert.doesNotMatch(zh("Bot fight mode low: " + s), /\b(the|but|is|says)\b/, s);
});
