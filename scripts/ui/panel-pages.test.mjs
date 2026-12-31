// Every page of the panel other than the storage ones, with each of its parts (#/zone/ID/security/bots, #/fleet/NAME),
// drawn by the whole script of src/panel.html on made-up answers of the API: each address gives its own page, for an
// administrator, an editor and a viewer; an address from before the split still opens something; what stood on one long
// page is still found on one of its parts. node --test scripts/ui/panel-pages.test.mjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const html = readFileSync(new URL("../../src/panel.html", import.meta.url), "utf8");
const src = html.slice(html.indexOf("<script>") + 8, html.lastIndexOf("</script>"));
const script = src.slice(0, src.indexOf("// <i18n-dict>")) + "const I18N_EN = {};\n";
const EVIL = '<img src=x onerror=alert(1)>"\'';
const T = "2026-12-01T00:00:00Z", Z = "z1", ID = n => `00000000-0000-4000-8000-00000000000${n}`;

const zone = (id, name, extra = {}) => ({
  id, name, type: "full", mode: "ns", status: "active", paused: false, created_on: T, modified_on: T, name_servers: ["ns1.fucf.test", "ns2.fucf.test"], owner: { id: ID(2), email: "editor@example.com" },
  settings: { ssl: "full", always_use_https: true, waf: "block", waf_mode: "score", edge_nodes: ["au"], http2: true, http3: true, email_routing: true, auto_firewall: true, scrape_limit: "off", browser_cache_ttl: 0, cache_vary_headers: [], cache_level: "aggressive", development_mode: false,
    bot_fight_mode: "low", security_level: "medium", min_tls_version: "1.2", origin_shield: "", early_hints: true, image_resizing: false, web_analytics: true, waiting_rooms: [], custom_errors: {} },
  ...extra,
});
const NODE = (name, extra = {}) => ({
  name, role: "peer", online: true, healthy: true, in_sync: true, exe: "a".repeat(64), config_version: "123", self: name === "au",
  status: { uptime_seconds: 5000, rss_bytes: 1e8, mem_total_bytes: 1e9, load: [0.1, 0.2, 0.3], cpus: 2, cache: { objects: 5, bytes: 100, max_bytes: 1000 } }, traffic: { used_bytes: 5e9 },
  configured: { id: "n-" + name, name, enabled: true, ips: ["203.0.113.7"], country: "AU", continents: ["OC"] }, ...extra,
});
const VULN = { id: "CVE-2026-1", cve: "CVE-2026-1", description: EVIL, kev: true, default_action: "block", action: "log", enabled: true, on_probation: true, severity: "critical", cvss: 9.8, hits: 3, last_hit: T, source: "nuclei", added_on: T,
  signatures: [{ method: "GET", path: "/evil", fragments: [{ part: "query", value: EVIL }] }, { method: "POST", path: "/*", fragments: [{ part: "body", value: "<%@page" }] }] };
const ANSWERS = {
  "/account": { id: ID(1), email: "owner@example.com", role: "admin", created_on: T, last_login_on: T, two_factor: true, backup_codes_left: 5, passkeys: 1, passkey_list: [{ id: "pk1", name: EVIL, alg: -7, created_on: T, last_used_on: null }], api_key: false, sessions: [{ id: "s1", current: true, ip: "198.51.100.7", agent: "curl/8", created_on: T, last_seen_on: T, method: "password" }, { id: "s2", current: false, ip: "198.51.100.8", agent: EVIL, created_on: T, last_seen_on: T, method: "passkey" }] },
  "/system": { node: "au", role: "peer", brand: "fucf", panel_host: "panel.example.com", version: "1", name_servers: ["ns1.fucf.test", "ns2.fucf.test"], fleet: {} },
  "/zones": [zone(Z, "example.com"), zone("z2", "waits.example", { status: "pending", activation: {} })],
  "/analytics": { zones: [], totals: {}, series: [] },
  "/nodes": [{ id: "n-au", name: "au", role: "peer", enabled: true, ips: ["203.0.113.7"], country: "AU" }, { id: "n-jp", name: "jp", role: "accelerate", enabled: true, ips: [] }],
  "/fleet": { node: "au", role: "peer", config_version: "123456789", peers: {}, nodes: [NODE("au"), NODE("jp", { role: "accelerate", in_sync: false }), NODE("new", { configured: null, online: false, status: null })], release: { enabled: true, target: { sha256: "a".repeat(64), tag: "build-1", at: T }, rollout: { phase: "idle" }, trial_seconds: 60 } },
  "/fleet/updates": { settings: { enabled: true, paused: false, coordinator: "au", repo: "a/b", channel: "stable", pin: "", check_minutes: 15, soak_seconds: 60, order: ["au"] }, is_coordinator: true, release_key: true, state: { status: "idle", last_check: T }, history: [{ started_at: T, sha256: "b".repeat(64), trigger: "auto", state: "done", events: [{ node: "au", what: "updated", at: T }] }] },
  "/steering": [{ id: "st1", name: EVIL, action: "steer", nodes: ["au", "jp"], priority: 1, enabled: true, countries: ["CN"], regions: [], continents: [], asns: [4134], as_orgs: [] }],
  "/steering/measured": { "CN/4134": { au: { ms: 81.26, samples: 5, age: 60 } } },
  "/users": [{ id: ID(1), email: "owner@example.com", role: "admin", disabled: false, two_factor: true, passkeys: 1, must_change_password: false, created_on: T, last_login_on: T, locked: false }, { id: ID(2), email: "editor@example.com", role: "editor", disabled: false, two_factor: false, passkeys: 0, must_change_password: true, created_on: T, last_login_on: null, locked: false }],
  "/audit": [{ at: T, actor: "editor@example.com", action: "login", detail: EVIL, ip: "198.51.100.7" }, { at: T, actor: "owner@example.com", action: "user.create", detail: "editor@example.com (editor)", ip: "198.51.100.7" }, { at: T, actor: "x", action: "login.failed", detail: "", ip: "198.51.100.8" }],
  "/user/tokens": [{ id: "t1", name: "deploy", status: "active", policies: [], issued_on: T, modified_on: T }],
  "/user/tokens/permission_groups": [{ id: "g1", name: "DNS Read" }],
  "/accounts": [{ id: "acc", name: "fucf" }],
  "/cfd_tunnel": [],
  "/proxy/rules": [{ id: "px1", name: "site", enabled: true, priority: 10, hosts: ["a.example.com"], nodes: ["au"], action: "proxy", upstreams: [{ url: "http://127.0.0.1:3000", weight: 1 }], path_prefix: "/", basic_auth: { users: { admin: "not-shown-digest" }, realm: "in" }, set_request_headers: { "X-A": EVIL }, preserve_host: false },
    { id: "px2", name: "fixed", enabled: true, priority: 20, hosts: ["b.example.com"], upstreams: [], respond: { status: 404, body: "gone", content_type: "text/html" }, forward_auth: { url: "http://127.0.0.1:9091", copy_headers: ["Remote-User"] } }],
  "/challenges/widgets": [{ id: "w1", name: EVIL, sitekey: "0xSITE", domains: ["example.com"], difficulty: "auto", modified_on: T, created_on: T }],
  "/rules/lists": [{ id: "l1", name: "office", description: EVIL, kind: "ip", num_items: 1, num_referencing_filters: 2, modified_on: T }],
  "/rules/lists/l1/items": [{ id: "i1", ip: "198.51.100.0/24", comment: "vpn", created_on: T, modified_on: T }],
  "/vuln_patches": { enabled: true, kev_action: "block", other_action: "log", include_non_kev: true, probation_hours: 24, interval_minutes: 15, max_rules: 100, kev_urls: ["https://example.com/kev"], index_url: "https://example.com/i", templates_url: "https://example.com/t", status: { skipped_templates: [{ id: "CVE-2026-9", reason: "x" }], errors: [], rules: 1 } },
  "/vuln_patches/rules": [VULN],
  "/system/settings": { brand: "fucf", brand_default: "fucloudflare", name_servers: [{ host: "ns1.fucf.test", node: "au", family: "both", resolves: "node", nodes: [], ipv4: ["203.0.113.7"], ipv6: [] }], name_servers_from: "settings", zones: { total: 2, differ: 1 }, sign_in_check: "on",
    launch: [{ node: "au", role: "peer", started_at: T, cname_base: "cdn.example.com", panel_host: "panel.example.com", edge_ips: ["203.0.113.7"], name_servers: ["ns1.fucf.test"], geoip: true }], fleet_nodes: [{ name: "au", ok: true }] },
  "/alerts/channels": [{ id: "ch1", name: "hook", kind: "webhook", url: "https://example.com/…", events: ["node_down"], enabled: true }],
  "/alerts/active": { checked_at: T, evaluating: true, alerts: [{ event: "node_down", subject: "jp", message: "offline", since: T }] },
};
const TUN = { id: "t1", name: "home", connect_host: "tunnel.example.com", auto_update: true, created_at: T, connections: [{ colo_name: "au", id: "c1", opened_at: T, client_version: "1" }], attempts: [], clients: [] };
ANSWERS["/cfd_tunnel"] = [TUN, { ...TUN, id: "t2", name: "old", connections: [] }];
ANSWERS["/cfd_tunnel/t1"] = TUN; ANSWERS["/cfd_tunnel/t2"] = ANSWERS["/cfd_tunnel"][1];
ANSWERS["/cfd_tunnel/t1/configurations"] = { tunnel_id: "t1", config: { ingress: [{ hostname: "app.example.com", service: "https://127.0.0.1:8080", origin_request: { no_tls_verify: true } }, { service: "http_status:404" }] } };
const rule = (id, extra) => [{ id, description: EVIL, expression: 'http.host eq "example.com"', priority: 1, enabled: true, ...extra }];
Object.assign(ANSWERS, Object.fromEntries(Object.entries({
  "": zone(Z, "example.com"),
  "/dns_records": [{ id: "r1", type: "A", name: "www.example.com", content: "203.0.113.7", ttl: 1, proxied: true, enabled: true }],
  "/dnssec": { status: "active", key_tag: 1, algorithm: 13, digest_type: 2, digest: "ab", ds: "example.com. DS 1 13 2 ab" },
  "/dns_analytics": { total: 9, by_type: { A: 9 }, by_rcode: { NOERROR: 9 }, by_node: [{ node: "au", total: 9, since: T }], nodes: [] },
  "/analytics": { requests: 10, bytes: 1000, cached: 4, threats: 1, status_2xx: 9, status_3xx: 0, status_4xx: 1, status_5xx: 0, http1: 1, http2: 9, http3: 0, by_node: { au: {} }, history: [], top: {} },
  "/custom_certificates": [{ id: "ce1", hosts: ["example.com"], modified_on: T, created_on: T, expires_on: "2027-12-01T00:00:00Z" }],
  "/origins/health": { origins: [{ name: "www.example.com", address: "203.0.113.7", checks: [{ node: "au", healthy: true, checked_at: T, failures: 0 }], down_on: [] }], nodes: [] },
  "/origin_ca": { present: true, common_name: "fucf CA", created_on: T, expires_on: "2036-12-01T00:00:00Z", certificate: "PEM" },
  "/custom_hostnames": [{ id: "h1", hostname: "shop.customer.test", status: "active", created_on: T }],
  "/firewall/rules": rule("fw1", { action: "block" }), "/rate_limits": rule("rl1", { threshold: 100, period: 60, action: "block" }),
  "/bot_management/ai_crawlers": { mode: "off", crawlers: [], categories: [] },
  "/access/apps": [{ id: "aa1", name: "wiki", domain: "wiki.example.com", paths: [], decision: "allow", session_duration: 86400, enabled: true, include: { everyone: true } }],
  "/api_gateway/operations": [{ id: "op1", method: "GET", host: "api.example.com", endpoint: "/v1/{id}", created_on: T, modified_on: T }],
  "/leaked-credential-checks": { enabled: true, action: "log", rules: [], detections: [], table: { entries: 5 } },
  "/signed_urls": { paths: ["/private/*"], keys: [{ id: "k1", name: EVIL, created_on: T }] },
  "/page_shield": { enabled: true, mode: "report", header: "content-security-policy-report-only", report_uri: "/cdn-cgi/r", effective_policy: "script-src 'none'", policy: "", alerts: false }, "/page_shield/scripts": [{ id: "ps1", url: "https://cdn.example.org/a.js", host: "cdn.example.org", first_seen_at: T, last_seen_at: T, first_seen: T, last_seen: T }],
  "/origin_rules": rule("or1", { origin_host: "origin.example.com" }), "/redirect_rules": rule("rr1", { target_url: "https://example.com/new", status_code: 301 }), "/transform_rules": rule("tr1", { rewrite_path: "/x" }),
  "/snippets": rule("sn1", { name: "snip", on_error: "continue", code: "" }), "/cache_rules": rule("cr1", { cache: true, edge_ttl: 60 }), "/rulesets": [],
  "/spectrum/apps": [{ id: "sp1", protocol: "tcp/22", dns: { name: "ssh.example.com" }, origin_direct: ["tcp://203.0.113.7:22"], proxy_protocol: "off" }],
  "/waiting_rooms": [{ id: "wr1", name: "sale", host: "example.com", path_prefix: "/", total_active_users: 10, new_users_per_minute: 5, session_minutes: 5, enabled: true }],
  "/cache/analysis": { requests: 10, hits: 4, by_reason: { set_cookie: 6 }, paths: [], nodes: [], since: T },
  "/workers/routes": [{ id: "wro1", pattern: "example.com/api/*", script: "shop" }],
  "/email": { mx: ["mx.example.com"], spf: ["v=spf1 -all"], needed_records: [{ type: "MX", name: "example.com", content: "mx.example.com", priority: 10 }], spf_suggested: "v=spf1 mx -all", spf_missing_senders: ["au"], has_dkim_private_key: true, dkim_selector: "fucf", dkim_key_bits: 2048, dkim_record: { name: "fucf._domainkey.example.com", content: "v=DKIM1" } }, "/email/rules": [{ id: "em1", address: "me", action: "forward", destinations: ["me@example.net"], enabled: true }],
  "/security/events/search": { items: [{ occurred_at: T, source: "firewall", action: "block", description: EVIL, client_ip: "198.51.100.9", country: "US", asn: 64500, node: "au", method: "GET", host: "example.com", uri: "/" }], total: 1, page: 1, pages: 1, oldest: T, facets: { sources: [], actions: [], countries: [], asns: [], hosts: [] } },
  "/security/bans": { items: [{ rank: 1, ip: "198.51.100.9", country: "US", asn: 64500, attacks: 5, bans: 1, banned: true }], total: 1, page: 1, per_page: 25, pages: 1, banned_now: 1, auto_firewall: true },
  "/web_analytics/summary": { since: "2026-12-24", until: "2026-12-30", views: 0, load_ms: { samples: 0 }, days: [], paths: { top: [], other: 0 }, referrers: { top: [], other: 0, none: 0 }, countries: { top: [], other: 0 }, devices: { top: [], other: 0 } },
  "/logpush/jobs": [{ id: "lj1", name: "store", destination: "https://logs.example.net/in", batch_seconds: 30, enabled: true }],
}).map(([k, v]) => ["/zones/z1" + k, v])));
ANSWERS["/email/routing/addresses"] = [{ id: "ad1", email: "me@example.net", verified: T, created: T, created_on: T, modified: T }];
ANSWERS["/email/status"] = { by_node: [], recent: [], nodes: [] };
ANSWERS["/workers/scripts"] = [{ id: "shop" }];

// the panel's own script with just enough of a browser around it; `over` answers in place of ANSWERS
function panel(role = "admin", over = {}) {
  const calls = [], missing = [], answers = { ...ANSWERS, ...over };
  const el = () => new Proxy(function () {}, { get: (t, k) => (k in t ? t[k] : k === Symbol.toPrimitive ? () => "" : el()), set: (t, k, v) => { t[k] = v; return true; }, apply: () => null });
  const document = { title: "", hidden: false, documentElement: el(), body: el(), head: el(), activeElement: null, addEventListener() {}, getElementById: () => null, querySelector: () => null, querySelectorAll: () => [], createElement: el, createTreeWalker: () => ({ nextNode: () => null }) };
  const location = { hash: "", hostname: "panel.example.com", host: "panel.example.com", pathname: "/", search: "", origin: "https://panel.example.com", protocol: "https:" };
  const store = { fucf_token: "t" };
  const win = { addEventListener() {}, matchMedia: () => ({ matches: false, addEventListener() {} }), scrollTo() {} };
  const fetchStub = async (url, init = {}) => {
    const path = url.replace("/client/v4", ""), key = path.split("?")[0], method = init.method || "GET";
    calls.push({ method, path });
    let a = answers[key];
    if (typeof a === "function") a = a(new URLSearchParams(path.split("?")[1] || ""));
    if (key === "/account") a = { ...a, role };
    if (a === undefined) missing.push(key);
    const body = a === undefined ? { success: false, errors: [{ message: "no such thing: " + key }] } : { success: true, result: a };
    return { ok: a !== undefined, status: a === undefined ? 404 : 200, headers: { get: () => "application/json" }, json: async () => body, text: async () => "" };
  };
  const names = ["document", "location", "localStorage", "sessionStorage", "window", "addEventListener", "matchMedia", "fetch", "MutationObserver", "WebSocket", "history", "navigator", "setInterval", "setTimeout", "requestAnimationFrame", "Element"];
  const make = new Function(...names, `${script}
    return { A, C, S: () => S, NAV, ZNAV, ZPARTS, PICK, LATER, me: () => me, draw: async h => {
      location.hash = h; S = parseHash(); me = await api("GET", "/account"); sys = await api("GET", "/system"); C.zones = await api("GET", "/zones");
      LATER.last.clear();
      return VIEWS[S.view]();
    } };`);
  const p = make(document, location, { getItem: k => store[k] ?? null, setItem: (k, v) => (store[k] = v), removeItem: k => delete store[k] }, { getItem: () => null, setItem() {}, removeItem() {} }, win, () => {}, win.matchMedia, fetchStub,
    class { observe() {} disconnect() {} }, class { close() {} }, { replaceState() {} }, { language: "zh-CN", clipboard: {} }, () => 0, () => 0, () => 0, class {});
  return { ...p, calls, missing, location, open: async h => {
    calls.length = missing.length = 0;
    const v = await p.draw(h);
    for (let i = 0; i < 20; i++) await new Promise(r => setImmediate(r));
    return { ...v, all: (v.crumb || "") + v.title + (v.sub || "") + (v.acts || "") + v.body + [...p.LATER.last.values()].join("") };
  } };
}

// tests
const U = ID(2);
const ACCOUNT = ["overview", "zones", "fleet", "fleet/~map", "fleet/~releases", "fleet/au", "fleet/jp", "fleet/new", "steering", "steering/~test", "steering/~measured", "lists", "lists/l1", "proxy", "proxy/px1", "proxy/px2",
  "tunnels", "tunnels/t1", "tunnels/t2", "tunnels/t1/routes", "tunnels/t1/connections", "tunnels/t1/settings", "challenges", "challenges/w1", "vulnpatch", "vulnpatch/~source", "vulnpatch/~skipped", "vulnpatch/CVE-2026-1",
  "account", "account/~sessions", "account/~tokens", "alerts"];
const ADMIN = ["users", "users/~audit", "users/" + U, "users/" + ID(1), "system", "system/~nameservers", "system/~launch"];
const zonePages = p => p.ZNAV.flatMap(([t]) => [`zone/z1/${t}`, ...(p.ZPARTS[t] || []).filter(x => !x[2] || x[2](p.C.zone || ANSWERS["/zones/z1"])).map(x => `zone/z1/${t}/${x[0]}`)]);
// every tag that is opened is closed again, in order
function balanced(h, what) {
  const open = [], free = /^(input|br|hr|img|path|circle|rect|ellipse|meta|line|polyline)$/;
  h = h.replace(/<datalist.*?<\/datalist>/gs, "");
  for (const m of h.matchAll(/<(\/?)([a-z][a-z0-9]*)\b(?:"[^"]*"|'[^']*'|[^>"'])*>/gi)) {
    const t = m[2].toLowerCase();
    if (free.test(t) || m[0].endsWith("/>")) continue;
    if (!m[1]) open.push(t); else assert.equal(open.pop(), t, `${what}: </${t}>`);
  }
  assert.deepEqual(open, [], what);
}
const acts = h => new Set([...h.matchAll(/data-act="(\w+)"/g)].map(m => m[1]));
const current = h => [...h.matchAll(/<a class="tab on" href="([^"]*)" aria-current="page"/g)].map(m => m[1]);

test("every page and part opens for an administrator, an editor and a viewer, whole and escaped", async () => {
  for (const role of ["admin", "editor", "viewer"]) {
    const p = panel(role);
    await p.open("#/overview");
    for (const h of [...ACCOUNT, ...(role === "admin" ? ADMIN : []), ...zonePages(p)]) {
      const what = `${role} #/${h}`, v = await p.open("#/" + h).catch(e => { throw new Error(`${what}: ${e.stack}`); });
      assert.deepEqual([...new Set(p.missing)], [], what);
      balanced(v.all, what);
      assert.ok(!v.all.includes("<img"), `${what}: a value got into the page as markup`);
      const odd = v.all.replace("采集邮箱的程序读不到", "").match(/.{0,60}(undefined|\[object Object\]|NaN|没能加载|读不到|找不到).{0,60}/s);
      assert.ok(!odd, `${what}: ${odd && odd[0]}`);
      assert.ok(!v.all.includes("not-shown-digest"), `${what} shows a password's digest`);
      for (const a of acts(v.all)) assert.ok(typeof p.A[a] === "function", `${what}: the button ${a} does something`);
      assert.ok(p.calls.every(c => c.method === "GET"), what);
    }
  }
});

test("each part has an address of its own, and the plain address of a tab is its first part", async () => {
  const p = panel();
  for (const [t, parts] of Object.entries(p.ZPARTS)) {
    const bodies = new Set();
    for (const [i, [k]] of parts.entries()) {
      const v = await p.open(`#/zone/z1/${t}/${k}`);
      assert.deepEqual(current(v.body), [`#/zone/z1/${t}/${k}`], `${t}/${k}`);
      assert.equal(p.S().part, k);
      bodies.add(v.body);
      if (!i) assert.equal((await p.open(`#/zone/z1/${t}`)).body, v.body, `${t} opens ${k}`);
    }
    assert.equal(bodies.size, parts.length, `${t}: a page for each part`);
    assert.deepEqual(current((await p.open(`#/zone/z1/${t}/no-such-part`)).body), [`#/zone/z1/${t}/${parts[0][0]}`]);
  }
});

test("addresses from before the split still lead to their page", async () => {
  const p = panel();
  assert.match((await p.open("#/nodes")).all, /机群与节点/);
  for (const h of ["fleet", "steering", "vulnpatch", "users", "account", "system"]) assert.deepEqual(current((await p.open("#/" + h)).body), ["#/" + h], h);
});

test("a thing that is not there says so, with the way back", async () => {
  const p = panel();
  for (const [h, back] of [["fleet/gone", "fleet"], ["users/gone", "users"], ["lists/gone", "lists"], ["proxy/gone", "proxy"], ["tunnels/gone", "tunnels"], ["challenges/gone", "challenges"], ["vulnpatch/CVE-1", "vulnpatch"]]) {
    const v = await p.open("#/" + h);
    assert.match(v.body, /找不到/, h);
    assert.ok(v.body.includes(`href="#/${back}"`), h);
  }
});

test("a viewer's pages of single things have no button that changes them", async () => {
  const p = panel("viewer");
  for (const h of ["fleet", "fleet/au", "fleet/~map", "fleet/~releases", "lists", "lists/l1", "tunnels", "tunnels/t1", "tunnels/t1/routes", "tunnels/t1/connections", "tunnels/t1/settings", "challenges", "challenges/w1", "vulnpatch", "vulnpatch/~source", "vulnpatch/CVE-2026-1"]) {
    assert.deepEqual([...acts((await p.open("#/" + h)).all)].filter(a => a !== "retry"), [], h);
  }
});

test("a choice above a list leaves the rows it names", async () => {
  const p = panel(), rows = h => (h.match(/<tbody>.*?<\/tbody>/s) || [""])[0].split("<tr").length - 1;
  assert.equal(rows((await p.open("#/users/~audit")).all), 3);
  p.PICK.audit = "login.failed";
  const v = await p.open("#/users/~audit");
  assert.equal(rows(v.all), 1);
  assert.match(v.all, /1 \/ 3/);
  p.PICK.audit = "user";
  assert.equal(rows((await p.open("#/users/~audit")).all), 1);
  p.PICK.users = "no2fa";
  assert.match((await p.open("#/users")).all, /1 \/ 2/);
  p.PICK.fleetNodes = "bad";
  const f = (await p.open("#/fleet")).all;
  assert.ok(f.includes('href="#/fleet/jp"') && !f.includes('href="#/fleet/au"'), "a node that lags is shown, a healthy one is not");
  p.PICK.tunTable = "down";
  const t = (await p.open("#/tunnels")).all;
  assert.ok(t.includes('href="#/tunnels/t2"') && !t.includes('href="#/tunnels/t1"'));
});

test("a part asks for its own data only", async () => {
  const p = panel(), asked = async h => { await p.open("#/" + h); return p.calls.map(c => c.path); };
  assert.ok(!(await asked("account")).some(c => c.includes("/user/tokens")));
  assert.ok((await asked("account/~tokens")).some(c => c.startsWith("/user/tokens?")));
  assert.ok(!(await asked("steering")).includes("/steering/measured"));
  assert.ok(!(await asked("system")).some(c => c.includes("fleet=1")), "the nodes are asked only on the page that shows them");
  assert.ok((await asked("system/~launch")).some(c => c.includes("fleet=1")));
  assert.ok(!(await asked("users")).includes("/audit"));
  assert.ok(!(await asked("zone/z1/dns")).some(c => /dnssec|dns_analytics/.test(c)));
});

test("a page says all that is set, and what is switched off against the default", async () => {
  const p = panel(), text = async h => (await p.open("#/" + h)).body.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  assert.match(await text("tunnels/t1/routes"), /no_tls_verify/);
  assert.match(await text("proxy/px1"), /保留原始 Host 头 否/);
  const fixed = await text("proxy/px2");
  assert.match(fixed, /固定响应：状态码 404/);
  assert.match(fixed, /固定响应：内容 gone/);
  assert.match(fixed, /forward_auth：验证服务地址 http:\/\/127\.0\.0\.1:9091/);
  assert.match(await text("vulnpatch/CVE-2026-1"), /\/evil/);
});

test("a domain here for certificates alone has no empty part", async () => {
  const p = panel("admin", { "/zones/z1": zone(Z, "example.com", { type: "cert" }) });
  await p.open("#/zone/z1/overview");
  for (const h of zonePages(p)) assert.ok((await p.open("#/" + h)).all.replace(/<nav class="tabs".*?<\/nav>/s, "").replace(/<[^>]*>/g, "").trim().length > 10, h);
});

test("the audit of a user names that user alone", async () => {
  const p = panel("admin", { "/audit": [{ at: T, actor: "a", action: "user.create", detail: "xeditor@example.com (viewer)", ip: "" }, { at: T, actor: "a", action: "user.create", detail: "editor@example.com.au (viewer)", ip: "" }, { at: T, actor: "a", action: "user.delete", detail: "用户 editor@example.com。", ip: "" }] });
  const v = (await p.open("#/users/" + U)).body;
  assert.ok(!v.includes("xeditor@") && !v.includes("example.com.au") && v.includes("editor@example.com。"));
});

test("a throttled node counts as one with a problem", async () => {
  const p = panel("admin", { "/fleet": { ...ANSWERS["/fleet"], nodes: [NODE("au"), NODE("slow", { traffic: { used_bytes: 5e9, state: "throttled" } })] } });
  p.PICK.fleetNodes = "bad";
  const f = (await p.open("#/fleet")).all;
  assert.ok(f.includes('href="#/fleet/slow"') && !f.includes('href="#/fleet/au"'));
});

test("addresses: a node goes by name, a loopback one is not shown as an address, and a front that names nobody is a problem of its node", async () => {
  const text = h => h.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ");
  const at = (names, since = T) => ({ ...NODE("x").status, http3_front: { port: 443, certificate_expires_on: T, names_visitors: names, names_visitors_since: since } });
  const p = panel("admin", {
    "/system": { ...ANSWERS["/system"], node_addresses: { "203.0.113.7": "au", "2001:db8::7": EVIL } },
    "/audit": ["203.0.113.7", "127.0.0.1", "::1", "2001:db8::7", "198.51.100.7"].map(ip => ({ at: T, actor: "a", action: "login", detail: "", ip })),
    "/fleet": { ...ANSWERS["/fleet"], nodes: [NODE("au", { status: at(true) }), NODE("us5", { status: at(false) }), NODE("jp", { status: at(null, null) }), NODE("old", { status: { ...at(true), http3_front: { port: 443 } } }), NODE("own", { status: { ...at(true), http3_front: null } })] },
  });
  const audit = (await p.open("#/users/~audit")).all;
  assert.ok(!audit.includes("<img"));
  const seen = text(audit);
  assert.match(seen, /203\.0\.113\.7 节点 au/);
  assert.equal(seen.split("地址未知").length - 1, 2);
  assert.ok(!seen.includes("127.0.0.1") && !seen.includes("::1 ") && seen.includes("198.51.100.7"));
  const list = (await p.open("#/fleet")).all;
  assert.equal(text(list).split("HTTP/3 认不出访客").length - 1, 1);
  p.PICK.fleetNodes = "bad";
  const bad = (await p.open("#/fleet")).all;
  assert.ok(bad.includes('href="#/fleet/us5"') && !bad.includes('href="#/fleet/au"') && !bad.includes('href="#/fleet/jp"'));
  p.PICK.fleetNodes = "";
  for (const [node, says] of [["au", "认得出访客"], ["us5", "xForwarded: true"], ["jp", "还没查到"], ["old", "这个版本还不上报"], ["own", "HTTP/3 由 fucf 自己接"]]) assert.ok(text((await p.open("#/fleet/" + node)).all).includes(says), node);
});
