// The IDs of the DNS page and a record's DDNS script (src/panel.html, between "// <ddns>" and "// </ddns>"):
// the copy links hand over the ID exactly, and the script, run by bash against a stand-in for the API and
// the edge's /cdn-cgi/fucf-trace, writes the record only when the address changed, with nothing but the content.
//   node --test scripts/ui/panel-ddns.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createServer } from "node:http";
import { execFile } from "node:child_process";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const block = html.slice(html.indexOf("// <ddns>"), html.indexOf("// </ddns>"));
assert.ok(block.length > 500, "the ddns block is in panel.html");
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const load = lang => new Function("esc", "LANG", `${block}; return { cp, idv, recIdLine, ddnsScript };`)(esc, lang);
const D = load("zh");

const ZONE = "0f3c2b1a9d8e7f6a5b4c3d2e1f0a9b8c", REC = "7e6d5c4b3a291807f6e5d4c3b2a19087";

test("an ID is shown as it is and its copy link copies exactly it", () => {
  const h = D.idv(REC, "记录 ID");
  assert.match(h, new RegExp(`^<span class="idv">${REC}</span><button type="button" class="lk cp" data-copy="${REC}" aria-label="复制记录 ID">复制</button>$`));
  assert.match(D.recIdLine({ id: REC }), /^<span class="sub rid">ID <span class="idv">/);
  assert.equal(D.cp('a"<b>'), '<button type="button" class="lk cp" data-copy="a&quot;&lt;b&gt;">复制</button>', "escaped");
});

test("the script names the zone and the record the way /client/v4 takes them", () => {
  const s = D.ddnsScript("https://dash.example.com", ZONE, { id: REC, type: "A" }, true);
  assert.ok(s.includes(`API="https://dash.example.com/client/v4/zones/${ZONE}/dns_records/${REC}"`));
  assert.ok(s.includes("curl -4 -fsS https://dash.example.com/cdn-cgi/fucf-trace"));
  assert.ok(D.ddnsScript("https://d", ZONE, { id: REC, type: "AAAA" }, true).includes("curl -6 -fsS https://d/cdn-cgi/fucf-trace"));
  const plain = D.ddnsScript("https://d", ZONE, { id: REC, type: "A" }, false);
  assert.ok(!plain.includes("fucf-trace") && plain.includes('IP="新的 IP"'), "without the trace, the address is the user's to fill in");
  const txt = D.ddnsScript("https://d", ZONE, { id: REC, type: "TXT" }, true);
  assert.ok(!txt.includes("fucf-trace") && !txt.includes("OLD=") && txt.includes('CONTENT="新的内容"'));
  assert.ok(!/Bearer [A-Za-z0-9_]{20,}/.test(s), "no real token in the script");
  const en = load("en").ddnsScript("https://d", ZONE, { id: REC, type: "A" }, false);
  assert.ok(en.includes('TOKEN="PUT_YOUR_API_TOKEN_HERE"') && en.includes('IP="NEW_IP"'));
});

// a stand-in for the panel's host: the edge's trace and one record behind the API
async function standIn(record, seenAs) {
  const writes = [];
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", c => (body += c));
    req.on("end", () => {
      const path = `/client/v4/zones/${ZONE}/dns_records/${REC}`;
      if (req.url === "/cdn-cgi/fucf-trace") return res.end(`fl=1f1\nh=dash\nip=${seenAs}\nts=1\nvisit_scheme=http\n`);
      if (req.url !== path) { res.statusCode = 404; return res.end("{}"); }
      if (req.headers.authorization !== "Bearer test-token") { res.statusCode = 403; return res.end("{}"); }
      if (req.method === "PATCH") {
        writes.push({ type: req.headers["content-type"], body: JSON.parse(body) });
        Object.assign(record, JSON.parse(body));
      }
      // the API's own shape: compact JSON, the record under "result"
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify({ result: { id: REC, zone_id: ZONE, name: "home.example.com", type: "A", content: record.content, proxied: record.proxied, ttl: 1 }, success: true, errors: [], messages: [] }));
    });
  });
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  return { origin: `http://127.0.0.1:${server.address().port}`, writes, close: () => new Promise(r => server.close(r)) };
}

const bash = (script, dir) => new Promise((resolve, reject) => {
  const f = join(dir, "ddns.sh");
  writeFileSync(f, script);
  execFile("bash", [f], { timeout: 15000 }, (e, stdout, stderr) => (e ? reject(new Error(stderr || e.message)) : resolve(stdout)));
});

test("run by bash, the A record's script writes the new address once and then leaves the record alone", async () => {
  const record = { content: "198.51.100.1", proxied: true };
  const s = await standIn(record, "203.0.113.9");
  const dir = mkdtempSync(join(tmpdir(), "ddns-"));
  try {
    const script = D.ddnsScript(s.origin, ZONE, { id: REC, type: "A" }, true).replace("把 API 令牌填在这里", "test-token");
    await bash(script, dir);
    assert.deepEqual(s.writes, [{ type: "application/json", body: { content: "203.0.113.9" } }], "only the content, as JSON");
    assert.equal(record.content, "203.0.113.9");
    await bash(script, dir);
    assert.equal(s.writes.length, 1, "the same address again: no write");
  } finally { rmSync(dir, { recursive: true, force: true }); await s.close(); }
});

test("run by bash, a TXT record's script writes the content it is given", async () => {
  const record = { content: "old", proxied: false };
  const s = await standIn(record, "203.0.113.9");
  const dir = mkdtempSync(join(tmpdir(), "ddns-"));
  try {
    const script = D.ddnsScript(s.origin, ZONE, { id: REC, type: "TXT" }, true).replace("把 API 令牌填在这里", "test-token").replace("新的内容", "v=spf1 -all");
    await bash(script, dir);
    assert.deepEqual(s.writes.map(w => w.body), [{ content: "v=spf1 -all" }]);
  } finally { rmSync(dir, { recursive: true, force: true }); await s.close(); }
});
