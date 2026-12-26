export default { async fetch() { const o = { get value() { const v = { a: 1 }; Object.defineProperty(this, "value", { value: v }); return v; } };
 const r = []; for (let i = 0; i < 4; i++) try { r.push(o.value.a) } catch (e) { r.push(String(e)) }
 class C { get x() { const v = () => 5; Object.defineProperty(this, "x", { value: v }); n++; return v; } } let n = 0; const c = new C(); for (let i = 0; i < 4; i++) try { r.push(typeof c.x) } catch (e) { r.push(String(e)) }
 const d = new C(); for (const q of [c, d, c, d]) r.push(typeof q.x); r.push(n);
 return Response.json(r) } }
