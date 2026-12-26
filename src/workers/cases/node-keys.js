import c from "node:crypto"; import { promisify } from "node:util";
const T = async (f) => { try { return await f(); } catch (e) { return "ERR " + e.name + " " + (e.code || "") ; } };
export default { async fetch() { const o = {};
 for (const [t, p] of [["ec", { namedCurve: "P-256" }], ["ec", { namedCurve: "secp384r1" }], ["ec", { namedCurve: "secp521r1" }], ["ed25519"], ["x25519"], ["rsa", { modulusLength: 2048 }]]) o["pair" + t + (p ? Object.values(p)[0] : "")] = await T(() => {
   const { publicKey, privateKey } = c.generateKeyPairSync(t, p); const r = [publicKey.type, privateKey.type, privateKey.asymmetricKeyType, JSON.stringify(publicKey.asymmetricKeyDetails, (k, v) => typeof v === "bigint" ? v + "n" : v)];
   for (const type of ["pkcs8", ...(t === "ec" ? ["sec1"] : t === "rsa" ? ["pkcs1"] : [])]) for (const format of ["pem", "der"]) { const x = privateKey.export({ type, format }); r.push(typeof x, String(x).slice(0, 30).replace(/[^\x20-\x7e]/g, "?").slice(0, 5)); const back = c.createPrivateKey(format === "pem" ? x : { key: x, format, type }); r.push(c.createPublicKey(back).export({ type: "spki", format: "pem" }) === publicKey.export({ type: "spki", format: "pem" })); }
   if (t === "rsa") { const x = publicKey.export({ type: "pkcs1", format: "pem" }); r.push(x.slice(0, 32), c.createPublicKey(x).equals(publicKey)); }
   if (t !== "x25519") { const h = t === "ed25519" ? null : "sha256"; const s = c.sign(h, Buffer.from("hi"), privateKey); r.push(c.verify(h, Buffer.from("hi"), publicKey, s), c.verify(h, Buffer.from("ho"), publicKey, s)); }
   if (t !== "rsa" && t !== "ed25519") { const q = c.generateKeyPairSync(t, p); r.push(c.diffieHellman({ privateKey, publicKey: q.publicKey }).equals(c.diffieHellman({ privateKey: q.privateKey, publicKey })), c.diffieHellman({ privateKey, publicKey: q.publicKey }).length); }
   return r; });
 o.enc = await T(() => { const k = c.generateKeyPairSync("ec", { namedCurve: "prime256v1", publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "der" } }); return [typeof k.publicKey, k.publicKey.length, Buffer.isBuffer(k.privateKey)]; });
 o.async = await T(() => new Promise((res) => c.generateKeyPair("ec", { namedCurve: "P-256" }, (e, a, b) => res([e == null, a.type, b.type]))));
 o.prom = await T(async () => { const { publicKey, privateKey } = await promisify(c.generateKeyPair)("ed25519", {}); return [publicKey.type, privateKey.type]; });
 o.badcurve = await T(() => c.generateKeyPairSync("ec", { namedCurve: "nope" })); o.badtype = await T(() => c.generateKeyPairSync("zz", {})); o.nolen = await T(() => c.generateKeyPairSync("rsa", {}));
 o.key = await T(() => [c.generateKeySync("aes", { length: 256 }).symmetricKeySize, c.generateKeySync("hmac", { length: 512 }).symmetricKeySize]); o.keybad = await T(() => c.generateKeySync("aes", { length: 77 }));
 o.keycb = await T(() => new Promise((r) => c.generateKey("hmac", { length: 64 }, (e, k) => r([e == null, k.export().length]))));
 const D = "c88f01f510d9ac3f70a292daa2316de544e9aab8afe84049c62a9c57862d1433";
 o.ecdh = await T(() => { const e = c.createECDH("prime256v1"); e.setPrivateKey(D, "hex"); const f = c.createECDH("prime256v1"); f.setPrivateKey(Buffer.from("c6ef9c5d78ae012a011164acb397ce2088685d8f06bf9be0b283ab46476bee53", "hex"));
   return [e.getPublicKey("hex"), e.getPublicKey("hex", "compressed"), e.getPublicKey("hex", "hybrid"), e.getPrivateKey("hex"), e.computeSecret(f.getPublicKey(), null, "hex"), f.computeSecret(e.getPublicKey("base64"), "base64", "hex"), e.computeSecret(f.getPublicKey(undefined, "compressed")).toString("hex"), c.ECDH.convertKey(e.getPublicKey("hex"), "prime256v1", "hex", "hex", "compressed")]; });
 o.ecdhgen = await T(() => { const e = c.createECDH("secp521r1"); const k = e.generateKeys(); return [k.length, e.getPublicKey().equals(k), e.getPrivateKey().length >= 64, e.generateKeys("hex").length]; });
 o.ecdhbad = await T(() => { const e = c.createECDH("prime256v1"); e.generateKeys(); return e.computeSecret(Buffer.alloc(65, 4)); }); o.ecdhcurve = await T(() => c.createECDH("nope"));
 return Response.json(o); } };
