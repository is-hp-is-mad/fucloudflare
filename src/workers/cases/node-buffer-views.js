import { Buffer } from "node:buffer";
import { createHash } from "node:crypto";
// a Buffer that is a part of a larger ArrayBuffer, given to everything that takes bytes
const hex = (b) => Buffer.from(b).toString("hex");
export default { async fetch(request, env, ctx) {
  const part = () => Buffer.from("hello").subarray(1, 3), out = {};
  const T = {
    response: () => new Response(part()).text(),
    request: () => new Request("https://a.test/", { method: "POST", body: part() }).text(),
    blob: () => new Blob([part(), "!"]).text(),
    file: async () => (await new File([part()], "a").arrayBuffer()).byteLength,
    digest: async () => hex(await crypto.subtle.digest("SHA-256", part())),
    hash: () => createHash("sha256").update(part()).digest("hex"),
    hmac: async () => { const k = await crypto.subtle.importKey("raw", part(), { name: "HMAC", hash: "SHA-256" }, true, ["sign", "verify"]); const s = await crypto.subtle.sign("HMAC", k, part()); return [hex(s), hex(await crypto.subtle.exportKey("raw", k)), await crypto.subtle.verify("HMAC", k, Buffer.concat([Buffer.from(s), Buffer.from("x")]).subarray(0, 32), part())]; },
    aes: async () => { const k = await crypto.subtle.importKey("raw", Buffer.alloc(40, 7).subarray(4, 20), "AES-GCM", false, ["encrypt", "decrypt"]); const iv = Buffer.alloc(20, 9).subarray(3, 15); const c = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: part() }, k, part()); return [hex(c), new TextDecoder().decode(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: part() }, k, c))]; },
    decode: () => new TextDecoder().decode(part()),
    encodeInto: () => { const b = Buffer.alloc(6, 45); const r = new TextEncoder().encodeInto("ab", b.subarray(2, 5)); return [b.toString(), r.written]; },
    random: () => { const b = Buffer.alloc(6); crypto.getRandomValues(b.subarray(2, 4)); return [b[0], b[1], b[4], b[5]]; },
    stream: async () => { const s = new ReadableStream({ start(c) { c.enqueue(part()); c.close(); } }); return new Response(s).text(); },
    bytes: async () => { const s = new ReadableStream({ type: "bytes", start(c) { c.enqueue(part()); c.close(); } }); return new Response(s).text(); },
    identity: async () => { const { readable, writable } = new IdentityTransformStream(); const w = writable.getWriter(); w.write(part()); w.close(); return new Response(readable).text(); },
    gzip: async () => new Response(new Blob([part()]).stream().pipeThrough(new CompressionStream("gzip")).pipeThrough(new DecompressionStream("gzip"))).text(),
    gzipWrite: async () => { const c = new CompressionStream("gzip"); const w = c.writable.getWriter(); w.write(part()); w.close(); return new Response(c.readable.pipeThrough(new DecompressionStream("gzip"))).text(); },
    clone: () => hex(structuredClone(part())),
    websocket: async () => { const [a, b] = Object.values(new WebSocketPair()); a.accept(); b.accept(); b.binaryType = "arraybuffer"; const got = new Promise((r) => b.addEventListener("message", (e) => r(hex(e.data)))); a.send(part()); return got; },
    kv: async () => { await env.KV.put("part", part()); return env.KV.get("part"); },
    d1: async () => (await env.DB.prepare("select hex(?) as h, length(?) as l").bind(part(), part()).first()),
    form: async () => { const f = new FormData(); f.append("a", new Blob([part()]), "x.txt"); return (await (await new Response(f).formData()).get("a").text()); },
    base64: () => part().toString("base64"),
  };
  for (const [k, f] of Object.entries(T)) { try { out[k] = await f(); } catch (e) { out[k] = String(e); } }
  return Response.json(out);
} };
