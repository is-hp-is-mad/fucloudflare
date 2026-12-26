const r = []; const t = (re, s) => { try { const m = re.exec(s); r.push(m ? [m.index, m[0], re.lastIndex] : [null, re.lastIndex]); } catch (e) { r.push(String(e)); } };
t(/(?:^|[><\uff5c]|"|\(|\s)(https?:)/i, "a **b** https://e.test");
t(/(^|(?!_)(?:[><\uff5c]|[\s\p{P}\p{Z}\p{Cc}]))(https:|\/\/)/iu, "a **b** https://e.test");
t(/(^|(?!_)(?:[><\uff5c]|[\s\p{P}]))(https:)/giu, "a https://e.test");
t(/\/\/(?:(?:e)\.)(?=$|\s)/iy, "x//e.");
const y = /b/y; y.lastIndex = 1; t(y, "abb"); t(y, "abb"); t(y, "abb");
export default { fetch() { return Response.json(r); } };
