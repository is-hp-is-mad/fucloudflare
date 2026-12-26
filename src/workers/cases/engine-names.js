const R = {}; const t = async (k, f) => { try { R[k] = await f(); } catch (e) { R[k] = String(e) + (e.stack || ""); } };
class L { constructor() { this.lexer = { inline: (x) => x + "!" }; } 
 a() { const c = [1], l = (h, p) => h.map((f2, d) => ({ t: f2, k: this.lexer.inline(f2), p, a: c[d] })); return l(["x"], 1); }
 b() { let c = [], u = 1; for (let h of ["a"]) c.push(h); const l = (h, p) => h.map((f2, d) => ({ t: f2, k: this.lexer.inline(f2), p, a: c[d] })), o = 2; return [l(["x"], 1), o]; }
 c(o) { let u = o; if (!u) return; let r = { h: [], rows: [] }, c = [1]; for (let h of c) c.length > 5; let l = (h, p) => h.map((f, d) => ({ a: this.lexer.inline(f), q: c[d] })); r.h = l(["x"], !0); for (let h of ["r"]) r.rows.push(l([h], !1)); return r; }
 d() { const l = () => this.lexer.inline("d"); return [1].map(() => l()); }
 e() { return [1].map((x) => [2].map((y) => this.lexer.inline(x + y))); } }
const x = new L(); for (const m of "abcde") await t(m, () => x[m](1));
class Raw { #r = 1; get() { return this.#r; } } class Str { }
await t("s1", () => { const s = new String("a"); s.isEscaped = true; s.callbacks = 1; return [s.isEscaped, s.length, Object.keys(s)]; });
class Ctx { #h; #res; #layout = () => 5; html = (h) => { return [this.#res === undefined, this.#new(h)]; }; #new(h) { return h + this.#layout(); } constructor() { this.#h = 1; } text = (a) => this.#h && this.html(a); async asy(p) { const f = (h) => this.#new(h); return typeof p === "object" ? Promise.resolve(p).then(f) : f(p); } render = (...a) => { this.#layout ??= () => 1; return this.html(...a); }; }
const c = new Ctx(); await t("p1", () => c.html("a")); await t("p2", () => c.text("a")); await t("p3", () => c.asy({})); await t("p4", () => c.render("z")); const { html } = c; await t("p5", () => html("q"));
export default { fetch() { return Response.json(R); } };
