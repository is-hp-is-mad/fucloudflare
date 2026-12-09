// The panel in English: the dictionary (I18N_EN in src/panel.html) covers every Chinese piece the panel's script
// can show, and the translator (the I18N block) turns whole texts, texts with values and mixed texts into English.
//   node --test scripts/ui/panel-i18n.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { chinesePieces, dictionary, HAN } from "./panel-i18n.mjs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const dict = dictionary(html);

// the I18N block, with the dictionary and nothing of the browser it does not need for tr()
function translator() {
  const start = html.indexOf("const I18N = (() => {");
  const end = html.indexOf("})();", start) + "})();".length;
  assert.ok(start > 0 && end > start, "the I18N block is in panel.html");
  const make = new Function("I18N_EN", "MutationObserver", "LANG", `${html.slice(start, end)}; return I18N;`);
  return make(dict, class { observe() {} disconnect() {} }, "en");
}

test("every Chinese piece of the panel has English", () => {
  const missing = chinesePieces(html).filter(p => !(p in dict));
  assert.deepEqual(missing, [], "run node scripts/ui/panel-i18n.mjs and add these to I18N_EN");
});

test("the English has as many values as the Chinese, and no Chinese", () => {
  for (const [zh, en] of Object.entries(dict)) {
    assert.equal((en.match(/\{\d*\}/g) || []).length, (zh.match(/\{\}/g) || []).length, `values of ${zh}`);
    assert.ok(!HAN.test(en), `English of ${zh}`);
    assert.ok(en.trim() || zh.trim().length <= 1, `English of ${zh} is empty`);
  }
});

test("whole texts, texts with values, and pieces of longer texts", () => {
  const { tr } = translator();
  assert.equal(tr("复制失败"), "Copy failed");
  assert.equal(tr("  复制失败 "), " Copy failed ", "the spaces around a text stay");
  assert.equal(tr("已将 HKG 分配到 亚洲"), "Assigned HKG to Asia");
  assert.equal(tr("到 2026-12-09 为止仍有效"), "Valid until 2026-12-09");
  // numbered: the English puts the values in another order
  assert.equal(
    tr("这个地址 10 分钟内失败了 20 次以上，暂时一律拒绝；换对令牌后等 10 分钟再连"),
    "This address failed more than 20 times within 10 minutes and is refused for now; fix the token and wait 10 minutes before connecting again",
  );
  // an origin error: its reason and its hint, put together by the API
  assert.equal(tr("源站配置有误：记录指定的回源节点没有登记 IPv4/IPv6 地址：在“节点”里补上它的地址。"),
    'Origin misconfigured: The origin node the record names has no IPv4/IPv6 address: add its address under "Nodes".');
  // "中文 · English" from the API: the English half
  assert.equal(tr("节点 a 离线了 5 分钟 · node a has been offline for 5 minutes"), "node a has been offline for 5 minutes");
  // not Chinese: as it is
  assert.equal(tr("example.com"), "example.com");
});
