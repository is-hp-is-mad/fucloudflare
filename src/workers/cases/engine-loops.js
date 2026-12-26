const R = {}; const t = (k, src) => { try { R[k] = (0, eval)(src); } catch (e) { R[k] = String(e); } };
t("a", "for (let i = 0, f = () => i; i < 2; i++) f(); 1");
t("b", "for (let [a, b] = [1, 2]; a < 2; a++) ; 2");
t("c", "for (let {a} = {a: 0}; a < 2; a++) (() => a)(); 3");
t("d", "(function(){ for (let x of [1]) for (let i = 0; i < 1; i++) { var q = () => x + i; } return q(); })()");
t("e", "for (let i = 0; i < 1; i++) { let i = 5; } 4");
t("f", "(() => { let s = 0; for (let i = 0; i < 3; i++) { if (i == 1) continue; s += i; } return s; })()");
t("g", "for (const i = 0; i < 0;) ; 5");
t("h", "(() => { const fs = []; for (let i = 0; i < 3; i++) fs.push(() => i); return fs.map(f => f()).join(); })()");
t("i", "(() => { for (let i = 0, async = 1; i < 1; i++) { eval('i'); } return 6; })()");
t("j", "(async () => { for (let i = 0; i < 1; i++) await 0; })(), 7");
t("k", "(function*(){ for (let i = 0; i < 1; i++) yield i; })().next().value");
t("m", "(() => { let e = 3; for (let e = 0, n = e; e < 1; e++) ; return e; })()");
class P { #v = 1; static is(o) { return #v in o; } get() { return this.#v; } }
t("n", "1");
R.priv = [new P().get(), P.is(new P()), P.is({})];
export default { fetch() { return Response.json(R); } };
