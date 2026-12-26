const R = {}; const t = (k, f) => { try { R[k] = f(); } catch (e) { R[k] = String(e); } };
t("a", () => { const k = "z", o = {}; ({ [k]: o.p, a: [o.q], b: { c: o.r = 5 } } = { z: 1, a: [2], b: {} }); return o; });
t("b", () => { const k = "z"; let x, y, w; ({ [k]: x = 9, [k + 1]: { y }, [k + 2]: [w] } = { z1: { y: 2 }, z2: [3] }); return [x, y, w]; });
t("c", () => { const k = "z"; const f = ({ [k]: { a }, [k + 1]: [b], [k + 2]: c = 4 }) => [a, b, c]; return f({ z: { a: 1 }, z1: [2] }); });
t("d", () => { let a, b; [(a)] = [1]; ({ x: (b) } = { x: 2 }); if (a) b
  ; else a = 5; return [a, b]; });
t("e", () => { class A { "constructor"(x) { this.x = x; } } return new A(3).x; });
t("f", () => { const o = { "a-b": 1, 3: 4 }; const { "a-b": x, 3: y, ...z } = o; let p, q; ({ "a-b": p, 3: q } = o); return [x, y, z, p, q]; });
t("g", () => { let i = 0, a = []; for ({ i, j: a[0] } of [{ i: 5, j: 6 }]); return [i, a]; });
t("h", () => { const f = ({ a: { b: [c, { d = 2 } = {}] = [1] } = {}, ...r } = {}, ...s) => [c, d, r, s]; return [f(), f({ a: { b: [3, { d: 4 }] }, q: 1 }, 2, 3)]; });
t("i", () => { let n = 0; const o = { get a() { n++; return undefined; } }; const { a = "def" } = o; return [a, n]; });
t("j", () => { const { length } = "abc"; const [x, ...y] = "héy"; const { a: { b } = { b: 1 } } = {}; return [length, x, y, b]; });
t("k", () => { try { const { a: { b } } = {}; } catch (e) { return e.name; } });
export default { fetch() { return Response.json(R); } };
