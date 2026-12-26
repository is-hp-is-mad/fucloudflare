const T = {};
const oops = async (f) => { try { const v = await f(); return v === undefined ? "no error" : v; } catch (e) { return (e && e.name) + ": " + (e && e.message); } };
const kind = async (f) => { try { const v = await f(); return v === undefined ? "no error" : v; } catch (e) { return "throws " + (e && e.name); } };
const later = (ms) => new Promise((r) => setTimeout(r, ms));
T.parse = () => { const u = new URL("HTTPS://us%20er:pä@EXAMPLE.com:443/a/../b c?q=é&x=1#frag ment"); return [u.href, u.origin, u.protocol, u.username, u.password, u.host, u.hostname, u.port, u.pathname, u.search, u.hash]; };
T.base = () => ["../x", "//h/y", "?q", "#h", "z", "/a?b=c", ""].map((r) => new URL(r, "https://a.example/p/q/r?s#t").href);
T.set = () => { const u = new URL("https://a.example/x?y=1"); u.pathname = "/ü/b"; u.search = "?a=b c"; u.hash = "z"; u.port = "8443"; u.hostname = "b.example"; u.protocol = "http"; const o = [u.href]; u.port = ""; u.search = ""; u.hash = ""; u.host = "c.example:81"; o.push(u.href); u.username = "a"; u.password = "b"; o.push(u.href); u.href = "https://new.example"; o.push(u.href); return o; };
T.params = () => { const u = new URL("https://a/?b=2&a=1&b=3"); u.searchParams.append("c d", "é&="); u.searchParams.delete("a"); u.searchParams.set("b", "x"); const o = [u.search, u.searchParams.toString(), [...u.searchParams], u.searchParams.size]; u.search = "?z=1"; o.push(u.searchParams.get("z")); u.searchParams.sort(); return o; };
T.usp = () => [new URLSearchParams("?a=1&a=2&b").toString(), new URLSearchParams({ x: "1", y: 2 }).toString(), new URLSearchParams([["p", "q r"]]).toString(), new URLSearchParams("a=1&a=2").getAll("a"), new URLSearchParams("a=%zz+b").get("a"), new URLSearchParams("a=1&b=2").has("a", "2"), new URLSearchParams(new URLSearchParams("k=v")).toString()];
T.uspIter = () => { const p = new URLSearchParams("a=1&b=2"); const o = []; p.forEach((v, k) => o.push(k + v)); return [o, [...p.keys()], [...p.values()], [...p.entries()], Object.fromEntries(p)]; };
T.bad = async () => [await kind(() => new URL("x")), await kind(() => new URL("http://")), await kind(() => new URL("http://a b/")), URL.canParse("https://a"), URL.canParse("b"), URL.canParse("b", "https://a")];
T.idn = () => new URL("https://例え.テスト/日本").href;
T.ipv = () => [new URL("http://[::1]:80/").host, new URL("http://0x7f.1/").host, new URL("http://192.168.257/").host];
T.special = () => [new URL("mailto:a@b").pathname, new URL("data:text/plain,hi").href, new URL("file:///a/b").href, new URL("blob:https://a/b").origin, new URL("foo:bar").origin];
T.json = () => JSON.stringify({ u: new URL("https://a/b") });
T.str = () => `${new URL("https://a/b?c")}` + new URLSearchParams("a=b");
T.pattern = () => { const p = new URLPattern({ pathname: "/users/:id/*" }); const m = p.exec("https://a.example/users/42/x/y"); return [p.test("https://a.example/users/42/x"), p.test("https://a.example/users"), m.pathname.groups, m.hostname.input]; };
T.pattern2 = () => { const p = new URLPattern("https://*.example.com/book{s}?/:n(\\d+)"); return [p.test("https://a.example.com/books/12"), p.test("https://a.example.com/book/1a"), p.pathname, p.hostname, p.protocol, p.search, p.exec("https://x.example.com/book/7").pathname.groups]; };
T.pattern3 = () => { const p = new URLPattern("/a/:b", "https://h.example"); return [p.test("https://h.example/a/c"), p.test("/a/c", "https://h.example"), p.test({ pathname: "/a/x" }), p.exec({ pathname: "/nope" })]; };
T.headers = async () => { const h = new Headers({ "X-B": "2", a: "1" }); h.append("a", "3"); h.append("set-cookie", "x=1"); h.append("Set-Cookie", "y=2"); return [[...h], [...h.keys()], h.get("A"), h.get("zz"), h.has("x-b"), h.getSetCookie(), await oops(() => { h.set("bad name", "x"); }), await oops(() => { h.set("a", "x\ny"); }), new Headers([["q", " pad "]]).get("q"), await kind(() => { new Headers([["q"]]); }), h.count]; };
T.headersInit = () => { const h = new Headers(new Headers({ a: "1" })); h.delete("a"); h.set("n", 5); h.set("u", undefined); return [...h]; };
T.headersForEach = () => { const o = []; new Headers({ b: "1", a: "2" }).forEach((v, k, h) => o.push(k + v + (h instanceof Headers))); return o; };

export default { async fetch(request, env, ctx) { const out = {}; const O = env.ORIGIN;
  for (const [k, f] of Object.entries(T)) { try { const v = await Promise.race([f({ request, env, ctx, O }), later(30000).then(() => "TIMEOUT")]); out[k] = v === undefined ? "undefined" : v; } catch (e) { out[k] = "THREW " + (e && e.name) + ": " + (e && e.message); } }
  return Response.json(out); } };