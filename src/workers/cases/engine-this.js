const R = {}; const t = (k, f) => { try { R[k] = f(); } catch (e) { R[k] = String(e); } };
class L { constructor() { this.v = "!"; }
 a() { return [1].map((x) => [2].map((y) => this.v + x + y)); }
 b() { return [1].map((x) => [2].map((y) => this.v)); }
 c() { return [1].map(() => [2].map(() => this.v)); }
 d() { const f = () => () => this.v; return f()(); }
 e() { const f = (x) => () => this.v; return f()(); }
 f() { const f = (x) => () => this.v + x; return f(1)(); }
 g() { const f = (x) => { return () => this.v + x; }; return f(1)(); }
 h() { const f = (x) => { const q = this; return () => this.v + x; }; return f(1)(); }
 i() { const z = 1; const f = (x) => () => this.v + x + z; return f(1)(); }
 j() { const f = (x) => (y) => (z) => this.v + x + y + z; return f(1)(2)(3); }
 k(...a) { const f = (x) => (y) => arguments.length + x + y; return f(1)(2); }
 l() { const f = (x) => () => new.target === undefined && x; return f(1)(); }
 get m() { return ((x) => () => this.v + x)(1)(); }
 static n() { return ((x) => () => typeof this + x)(1)(); }
 o = ((x) => () => this.v + x)(1); p = (x) => () => this.v + x; }
class M extends L { a() { const f = (x) => () => super.a() + x; return f(1)(); } constructor() { const f = (x) => () => { super(); return x; }; f(1)(); this.w = 1; } }
const x = new L(); for (const m of "abcdefghijkl") t(m, () => x[m](1)); t("m", () => x.m); t("n", () => L.n()); t("o", () => x.o()); t("p", () => x.p(1)());
t("M", () => { const q = new M(); return [q.a(), q.w]; });
t("q", function () { "use strict"; const o = { v: 3, f() { return ((x) => () => this.v + x)(1)(); } }; return o.f(); });
t("r", () => { const o = { v: 3, f: function () { return ((x) => () => { const e = eval; return this.v + x; })(1)(); } }; return o.f(); });
export default { fetch() { return Response.json(R); } };
