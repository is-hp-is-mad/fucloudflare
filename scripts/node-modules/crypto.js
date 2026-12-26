// node:crypto on the host functions of src/workers/crypto.rs.
import { Buffer } from "buffer/";
import stream from "readable-stream";
import { StringDecoder } from "string_decoder/";
const I = globalThis.__fucfInternals;
const N = I.cryptoNative();
const HASHES = { sha1: "SHA-1", "rsa-sha1": "SHA-1", sha256: "SHA-256", "rsa-sha256": "SHA-256", sha384: "SHA-384", "rsa-sha384": "SHA-384", sha512: "SHA-512", "rsa-sha512": "SHA-512", md5: "MD5", sha224: "SHA-224", "rsa-sha224": "SHA-224", "sha512-256": "SHA-512/256" };
const coded = (e, code) => Object.assign(e, { code });
const hashOf = (n) => { const h = HASHES[String(n).toLowerCase()]; if (!h) { throw new Error("Digest method not supported"); } return h; };
const bytes = (v, e) => { if (typeof v === "string") return Buffer.from(v, e === "buffer" ? undefined : e); if (v instanceof KeyObject) return v._raw; if (v instanceof ArrayBuffer) return Buffer.from(v); if (ArrayBuffer.isView(v)) return Buffer.from(v.buffer, v.byteOffset, v.byteLength); const x = new TypeError('The "data" argument must be of type string or an instance of Buffer, TypedArray, or DataView.'); x.code = "ERR_INVALID_ARG_TYPE"; throw x; };
const exact = (b) => (b.byteOffset === 0 && b.byteLength === b.buffer.byteLength ? b.buffer : b.buffer.slice(b.byteOffset, b.byteOffset + b.byteLength));
const out = (ab, e) => { const b = Buffer.from(ab); return e && e !== "buffer" ? b.toString(e) : b; };
const later = (f, cb) => { let r; try { r = f(); } catch (e) { queueMicrotask(() => cb(e)); return; } queueMicrotask(() => cb(null, r)); };

class Hash extends stream.Transform {
  constructor(name, h) { super(); this._n = name; this._h = h || N.Hasher(name); this._done = false; this._out = null; }
  copy() { if (this._done || this._out) throw coded(new Error("Digest already called"), "ERR_CRYPTO_HASH_FINALIZED"); return new Hash(this._n, N.HasherCopy(this._h)); }
  update(d, e) { if (this._done || this._out) throw coded(new Error("Digest already called"), "ERR_CRYPTO_HASH_FINALIZED"); N.HasherPush(this._h, exact(bytes(d, e))); return this; }
  digest(e) { if (this._done) throw coded(new Error("Digest already called"), "ERR_CRYPTO_HASH_FINALIZED"); this._done = true; return out(this._out || N.HasherEnd(this._h), e); }
  _transform(c, e, cb) { this.update(c, e); cb(); }
  // (written to its end as a stream, it still answers digest() once)
  _flush(cb) { this._out = N.HasherEnd(this._h); this.push(Buffer.from(this._out.slice(0))); cb(); }
}
class Hmac extends stream.Transform {
  constructor(name, key) { super(); this._n = name; this._k = exact(bytes(key)); this._d = []; this._out = null; }
  update(d, e) { if (this._d === null) throw coded(new Error("Digest already called"), "ERR_CRYPTO_HASH_FINALIZED"); this._d.push(Buffer.from(bytes(d, e))); return this; }
  _end() { const d = exact(Buffer.concat(this._d)); this._d = null; return N.Hmac(this._n, this._k, d); }
  // (asked again, it answers nothing, as in Node)
  digest(e) { if (this._out) { const o = this._out; this._out = null; return out(o, e); } return out(this._d === null ? new ArrayBuffer(0) : this._end(), e); }
  _transform(c, e, cb) { this.update(c, e); cb(); }
  _flush(cb) { this._out = this._end(); this.push(Buffer.from(this._out.slice(0))); cb(); }
}

// ---- Ciphers: AES-128/192/256 in CBC, CTR, ECB and GCM, piece by piece ----
const badTag = (n) => coded(new TypeError("Invalid authentication tag length: " + n), "ERR_CRYPTO_INVALID_AUTH_TAG");
const tagLength = (n) => { if (n !== 4 && n !== 8 && !(n >= 12 && n <= 16)) throw badTag(n); };
class Cipher extends stream.Transform {
  constructor(name, key, iv, encrypt, options) {
    super(options);
    const m = /^aes-?(128|192|256)-(cbc|ctr|gcm|ecb)$|^id-aes(128|192|256)-gcm$|^aes(128|192|256)$/i.exec(name);
    if (!m) throw coded(new Error("Unknown cipher"), "ERR_CRYPTO_UNKNOWN_CIPHER");
    this._mode = (m[2] || (m[4] ? "cbc" : "gcm")).toUpperCase(); this._key = exact(bytes(key)); this._iv = iv === null || iv === undefined ? Buffer.alloc(0) : Buffer.from(bytes(iv)); this._e = encrypt; this._tag = null; this._bits = ((options && options.authTagLength) || 16) * 8; this._pad = true; this._over = false;
    if (options && options.authTagLength !== undefined && this._mode === "GCM") { tagLength(options.authTagLength); this._tags = options.authTagLength; }
    this._text = null; this._aad = []; this._wait = Buffer.alloc(0); this._seen = 0; this._d = [];
    if (this._key.byteLength * 8 !== Number(m[1] || m[3] || m[4])) throw coded(new RangeError("Invalid key length"), "ERR_CRYPTO_INVALID_KEYLEN");
    if (this._mode === "GCM" ? this._iv.length === 0 : this._iv.length !== (this._mode === "ECB" ? 0 : 16)) throw coded(new TypeError("Invalid initialization vector"), "ERR_CRYPTO_INVALID_IV");
  }
  setAAD(b, o) { if (this._over || this._seen > 0) throw coded(new Error("Invalid state for operation setAAD"), "ERR_CRYPTO_INVALID_STATE"); this._aad.push(Buffer.from(bytes(b, o && o.encoding))); return this; }
  setAutoPadding(v) { this._pad = v !== false; return this; }
  getAuthTag() { if (!this._e || this._tag === null) throw coded(new Error("Invalid state for operation getAuthTag"), "ERR_CRYPTO_INVALID_STATE"); return this._tag; }
  setAuthTag(t, e) {
    const tag = Buffer.from(bytes(t, e));
    if (this._mode === "GCM") { tagLength(tag.length); if (this._tags !== undefined && this._tags !== tag.length) throw badTag(tag.length); }
    this._tag = tag; return this;
  }
  // a piece as the caller wants it; a character or three bytes of base64 may be in two of them
  _say(b, to) { if (!to || to === "buffer") return b; if (this._text === null) this._text = new StringDecoder(to); return this._text.write(b); }
  // what CTR makes of `data`, `at` bytes into the stream that begins with `counter`
  _stream(counter, bits, data, at) {
    const block = Buffer.from(counter), skip = at % 16; let n = Math.floor(at / 16);
    for (let i = 15; i >= 16 - bits / 8 && n > 0; i--) { n += block[i]; block[i] = n & 255; n = Math.floor(n / 256); }
    const got = Buffer.from(N.Cipher("CTR", true, this._key, exact(block), exact(skip ? Buffer.concat([Buffer.alloc(skip), data]) : data), bits));
    return skip ? got.subarray(skip) : got;
  }
  // whole blocks, without padding, going on from those before
  _blocks(data) {
    if (data.length === 0) return data;
    if (this._e) { const b = Buffer.from(N.Cipher(this._mode, true, this._key, exact(this._iv), exact(data), 0)).subarray(0, data.length); if (this._mode === "CBC") this._iv = Buffer.from(b.subarray(b.length - 16)); return b; }
    // (a block that decrypts to padding is put after them)
    const last = Buffer.from(data.subarray(data.length - 16));
    const more = Buffer.from(N.Cipher(this._mode, true, this._key, exact(this._mode === "CBC" ? last : this._iv), new ArrayBuffer(0), 0));
    const b = Buffer.from(N.Cipher(this._mode, false, this._key, exact(this._iv), exact(Buffer.concat([data, more])), 0));
    if (this._mode === "CBC") this._iv = last;
    return b;
  }
  _push(data) {
    const at = this._seen; this._seen += data.length;
    if (this._mode === "CTR") return this._stream(this._iv, 128, data, at);
    if (this._mode === "GCM") {
      this._d.push(data);
      // (the counter of an IV of another length is not made here: all of it comes with final())
      return this._iv.length === 12 ? this._stream(Buffer.concat([this._iv, Buffer.from([0, 0, 0, 2])]), 32, data, at) : Buffer.alloc(0);
    }
    const all = Buffer.concat([this._wait, data]);
    // (the last block may be padding: it waits)
    let n = all.length - (all.length % 16); if (!this._e && this._pad && n === all.length && n > 0) n -= 16;
    this._wait = Buffer.from(all.subarray(n));
    return this._blocks(all.subarray(0, n));
  }
  update(d, from, to) { if (this._over) throw coded(new Error("Unsupported state"), "ERR_CRYPTO_INVALID_STATE"); return this._say(this._push(Buffer.from(bytes(d, from))), to); }
  _last() {
    if (this._mode === "CTR") return Buffer.alloc(0);
    if (this._mode === "GCM") {
      const data = exact(Buffer.concat(this._d)), aad = exact(Buffer.concat(this._aad)), iv = exact(this._iv), rest = this._iv.length !== 12;
      this._d = [];
      if (this._e) { const b = Buffer.from(N.Cipher("GCM", true, this._key, iv, data, this._bits, aad)), n = b.length - this._bits / 8; this._tag = Buffer.from(b.subarray(n)); return rest ? b.subarray(0, n) : Buffer.alloc(0); }
      const no = () => new Error("Unsupported state or unable to authenticate data");
      if (this._tag === null) throw no();
      try { const b = Buffer.from(N.Cipher("GCM", false, this._key, iv, exact(Buffer.concat([Buffer.from(data), this._tag])), this._tag.length * 8, aad)); return rest ? b : Buffer.alloc(0); } catch { throw no(); }
    }
    if (!this._pad) { if (this._wait.length) throw coded(new Error("error:1C80006A:Provider routines::wrong final block length"), "ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH"); return this._wait; }
    if (!this._e && this._wait.length !== 16) throw coded(new Error("error:1C80006B:Provider routines::wrong final block length"), "ERR_OSSL_WRONG_FINAL_BLOCK_LENGTH");
    try { return Buffer.from(N.Cipher(this._mode, this._e, this._key, exact(this._iv), exact(this._wait), 0)); } catch { throw coded(new Error("error:1C800064:Provider routines::bad decrypt"), "ERR_OSSL_BAD_DECRYPT"); }
  }
  final(to) { if (this._over) throw coded(new Error("Unsupported state"), "ERR_CRYPTO_INVALID_STATE"); this._over = true; const b = this._say(this._last(), to); return this._text !== null && typeof b === "string" ? b + this._text.end() : b; }
  _transform(c, e, cb) { try { this.push(this.update(c, e)); cb(); } catch (x) { cb(x); } }
  _flush(cb) { try { this.push(this.final()); cb(); } catch (e) { cb(e); } }
}

// ---- Keys ----
const der = (tag, ...parts) => { const b = Buffer.concat(parts), n = b.length; const len = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 255]; return Buffer.concat([Buffer.from([tag, ...len]), b]); };
// the values of DER one after another
const parts = (b) => { const list = []; for (let at = 0; at + 1 < b.length;) { let n = b[at + 1], h = 2; if (n & 128) { const c = n & 127; n = 0; for (let i = 0; i < c; i++) n = n * 256 + b[at + 2 + i]; h += c; } if (!(at + h + n <= b.length)) break; list.push({ tag: b[at], all: b.subarray(at, at + h + n), body: b.subarray(at + h, at + h + n) }); at += h + n; } return list; };
const RSA = Buffer.from("300d06092a864886f70d0101010500", "hex");
const KINDS = [["2a864886f70d010101", "RSA", "RSA"], ["2a8648ce3d0201", "EC"], ["2b6570", "OKP", "Ed25519"], ["2b656e", "OKP", "X25519"]];
const CURVES = [["2a8648ce3d030107", "P-256"], ["2b81040022", "P-384"], ["2b81040023", "P-521"]];
class KeyObject {
  constructor(type, raw) { this.type = type; this._raw = raw; }
  get symmetricKeySize() { return this._raw ? this._raw.length : undefined; }
  get asymmetricKeyType() { return this._native ? { RSA: "rsa", EC: "ec" }[this._kind] || this._name.toLowerCase() : undefined; }
  get asymmetricKeyDetails() { if (this._kind === "RSA") { const [bits, e] = JSON.parse(N.KeyInfo(this._native)); return { modulusLength: bits, publicExponent: BigInt("0x" + Buffer.from(e, "base64url").toString("hex")) }; } return this._kind === "EC" ? { namedCurve: { "P-256": "prime256v1", "P-384": "secp384r1", "P-521": "secp521r1" }[this._name] } : {}; }
  static from(k) { if (k.type === "secret") return new KeyObject("secret", Buffer.from(k)); throw new Error("KeyObject.from() takes no such key here"); }
  equals(o) { return o instanceof KeyObject && o.type === this.type && Buffer.from(this._raw || this._der).equals(o._raw || o._der); }
  export(o = {}) {
    if (this.type === "secret") return o.format === "jwk" ? { kty: "oct", k: this._raw.toString("base64url") } : Buffer.from(this._raw);
    if (o.format === "jwk") return { kty: this._kind, ...(this._kind !== "RSA" && { crv: this._name }), ...JSON.parse(N.KeyExport(this._native, this.type === "private" ? "jwk-private" : "jwk-public")) };
    if (o.cipher !== undefined || o.passphrase !== undefined) throw coded(new Error("a key is not exported encrypted in Workers here"), "ERR_FEATURE_UNAVAILABLE_ON_PLATFORM");
    let b = Buffer.from(N.KeyExport(this._native, this.type === "private" ? "pkcs8" : "spki")), what = this.type === "private" ? "PRIVATE KEY" : "PUBLIC KEY";
    if (o.type === "pkcs1" && this._kind === "RSA") { b = this.type === "private" ? parts(parts(b)[0].body)[2].body : parts(parts(b)[0].body)[1].body.subarray(1); what = "RSA " + what; b = Buffer.from(b); }
    // (the curve is said in it then, since nothing around it does)
    else if (o.type === "sec1" && this._kind === "EC" && this.type === "private") { const all = parts(parts(b)[0].body), inside = parts(parts(all[2].body)[0].body), curve = parts(all[1].body)[1]; b = der(0x30, inside[0].all, inside[1].all, der(0xa0, curve.all), ...inside.filter((x) => x.tag === 0xa1).map((x) => x.all)); what = "EC " + what; }
    if (o.format === "der") return b;
    return "-----BEGIN " + what + "-----\n" + b.toString("base64").replace(/(.{64})/g, "$1\n").trimEnd() + "\n-----END " + what + "-----\n";
  }
}
function keyOf(given, want) {
  let o = given;
  if (o instanceof KeyObject) return o;
  if (typeof o === "object" && !ArrayBuffer.isView(o) && !(o instanceof ArrayBuffer)) { if (o.key instanceof KeyObject) return o.key; if (o.format === "jwk") return fromJwk(o.key, want); }
  else o = { key: o };
  let data = o.key, label = "";
  if (o.format !== "der") {
    const text = typeof data === "string" ? data : bytes(data).toString("latin1");
    const m = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/.exec(text);
    if (!m) { const e = new Error("error:1E08010C:DECODER routines::unsupported"); e.code = "ERR_OSSL_UNSUPPORTED"; throw e; }
    label = m[1]; data = Buffer.from(m[2].replace(/\s+/g, ""), "base64");
  } else { data = bytes(data); label = { pkcs1: want === "private" ? "RSA PRIVATE KEY" : "RSA PUBLIC KEY", sec1: "EC PRIVATE KEY", pkcs8: "PRIVATE KEY", spki: "PUBLIC KEY" }[o.type] || ""; }
  if (label === "RSA PRIVATE KEY") { data = der(0x30, Buffer.from([2, 1, 0]), RSA, der(4, data)); label = "PRIVATE KEY"; }
  if (label === "EC PRIVATE KEY") { const curve = parts((parts(data)[0] || { body: data }).body).find((x) => x.tag === 0xa0); if (!curve) throw new Error("a key that does not name its curve cannot be read here"); data = der(0x30, Buffer.from([2, 1, 0]), der(0x30, Buffer.from("06072a8648ce3d0201", "hex"), curve.body), der(4, data)); label = "PRIVATE KEY"; }
  if (label === "RSA PUBLIC KEY") { data = der(0x30, RSA, der(3, Buffer.from([0]), data)); label = "PUBLIC KEY"; }
  if (label !== "PRIVATE KEY" && label !== "PUBLIC KEY") throw new Error("a key of the kind \"" + label + "\" cannot be read here");
  const hex = data.toString("hex"), kind = KINDS.find(([oid]) => hex.includes(oid));
  if (!kind) throw new Error("Unsupported key");
  const name = kind[2] || (CURVES.find(([oid]) => hex.includes(oid)) || [])[1];
  const k = new KeyObject(label === "PRIVATE KEY" ? "private" : "public");
  k._kind = kind[1]; k._name = name; k._der = data; k._native = N.KeyImport(kind[1], k.type === "private" ? "pkcs8" : "spki", name, exact(data));
  if (want === "public" && k.type === "private") return publicOf(k);
  if (want === "private" && k.type === "public") throw new Error("a private key is needed");
  return k;
}
function publicOf(k) { const p = Buffer.from(N.KeyExport(k._native, "spki")); return keyOf({ key: p, format: "der", type: "spki" }); }
function fromJwk(j, want) {
  if (j.kty === "oct") return new KeyObject("secret", Buffer.from(j.k, "base64url"));
  const priv = j.d !== undefined && want !== "public", b = (n) => exact(Buffer.from(j[n], "base64url"));
  const k = new KeyObject(priv ? "private" : "public"); k._kind = j.kty; k._name = j.kty === "RSA" ? "RSA" : j.crv;
  const numbers = j.kty === "RSA" ? (priv ? ["n", "e", "d", "p", "q", "dp", "dq", "qi"] : ["n", "e"]) : j.kty === "EC" ? (priv ? ["x", "y", "d"] : ["x", "y"]) : priv ? ["x", "d"] : ["x"];
  k._native = N.KeyImport(j.kty, priv ? "jwk-private" : "jwk-public", k._name, ...numbers.map(b)); k._der = Buffer.from(JSON.stringify(j)); return k;
}
const constants = { RSA_PKCS1_PADDING: 1, RSA_NO_PADDING: 3, RSA_PKCS1_OAEP_PADDING: 4, RSA_PKCS1_PSS_PADDING: 6, RSA_PSS_SALTLEN_DIGEST: -1, RSA_PSS_SALTLEN_MAX_SIGN: -2, RSA_PSS_SALTLEN_AUTO: -2 };
const SIZES = { "SHA-1": 20, "SHA-224": 28, "SHA-512/256": 32, "SHA-256": 32, "SHA-384": 48, "SHA-512": 64 };
const digested = (hash, data) => (hash === "" ? exact(bytes(data)) : N.Digest(hash, exact(bytes(data))));
const how = (k, given, hash) => {
  if (k._kind === "RSA") { const pss = given && given.padding === constants.RSA_PKCS1_PSS_PADDING; const s = given && given.saltLength; return [pss ? "RSA-PSS" : "RSASSA-PKCS1-v1_5", hash, pss ? (s === undefined || s < 0 ? SIZES[hash] : s) : 0]; }
  return k._kind === "EC" ? ["ECDSA", hash, 0] : ["Ed25519", "", 0];
};
// (an ECDSA signature is two numbers of a fixed length for the host, DER for Node unless asked otherwise)
const toDer = (s) => { const h = s.length / 2; const n = (b) => { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); return der(2, b[0] & 128 ? Buffer.concat([Buffer.from([0]), b]) : b); }; return der(0x30, n(s.subarray(0, h)), n(s.subarray(h))); };
const fromDer = (s, size) => { try { let at = s[1] & 128 ? 2 + (s[1] & 127) : 2; const parts = []; for (let i = 0; i < 2; i++) { const n = s[at + 1]; let b = s.subarray(at + 2, at + 2 + n); at += 2 + n; while (b.length > size) b = b.subarray(1); parts.push(Buffer.concat([Buffer.alloc(size - b.length), b])); } return Buffer.concat(parts); } catch { return Buffer.alloc(size * 2); } };
const width = (k) => ({ "P-256": 32, "P-384": 48, "P-521": 66 })[k._name];
const raw = (k, given) => k._kind === "EC" && !(given && given.dsaEncoding === "ieee-p1363");
function signOnce(hash, data, given) { const k = keyOf(given, "private"), [a, h, salt] = how(k, given, hash); const s = Buffer.from(N.KeySign(k._native, a, h, digested(h, data), salt)); return raw(k, given) ? toDer(s) : s; }
function verifyOnce(hash, data, given, sig) { const k = keyOf(given, "public"), [a, h, salt] = how(k, given, hash); let s = bytes(sig); if (raw(k, given)) s = fromDer(s, width(k)); try { return N.KeyVerify(k._native, a, h, digested(h, data), salt, exact(s)); } catch { return false; } }
class Sign extends stream.Writable {
  constructor(n) { super(); this._n = hashOf(n); this._d = []; }
  update(d, e) { this._d.push(Buffer.from(bytes(d, e))); return this; }
  _write(c, e, cb) { this.update(c, e); cb(); }
  sign(key, e) { const s = signOnce(this._n, Buffer.concat(this._d), key); return e && e !== "buffer" ? s.toString(e) : s; }
}
class Verify extends Sign { verify(key, sig, e) { return verifyOnce(this._n, Buffer.concat(this._d), key, bytes(sig, e)); } }

const randomBytes = (n, cb) => { const make = () => { const b = Buffer.alloc(n); for (let i = 0; i < n; i += 65536) b.set(new Uint8Array(N.Random(Math.min(65536, n - i))), i); return b; }; if (cb) return later(make, cb); return make(); };
const fill = (b, at = 0, n = b.byteLength - at) => { new Uint8Array(b.buffer || b, (b.byteOffset || 0) + at, n).set(randomBytes(n)); return b; };
const randomInt = (a, b, cb) => { if (typeof b !== "number") { cb = b; b = a; a = 0; } const make = () => { const range = b - a; if (!(range > 0 && range <= 2 ** 48 - 1)) throw new RangeError('The value of "max" is out of range.'); const top = 2 ** 48 - (2 ** 48 % range); for (;;) { const x = randomBytes(6).readUIntBE(0, 6); if (x < top) return a + (x % range); } }; return cb ? later(make, cb) : make(); };
const pbkdf2Sync = (p, s, n, len, h) => Buffer.from(N.Kdf("PBKDF2", hashOf(h), exact(bytes(p)), exact(bytes(s)), n, len));
const hkdfSync = (h, k, s, info, len) => N.Kdf("HKDF", hashOf(h), exact(bytes(k)), exact(bytes(s)), exact(bytes(info)), len);
const scryptSync = (p, s, len, o = {}) => { try { return Buffer.from(N.Kdf("scrypt", "SHA-256", exact(bytes(p)), exact(bytes(s)), o.N || o.cost || 16384, len, o.r || o.blockSize || 8, o.p || o.parallelization || 1, Math.min(o.maxmem || 2 ** 25, 2 ** 30))); } catch { throw coded(new RangeError("Invalid scrypt params"), "ERR_CRYPTO_INVALID_SCRYPT_PARAMS"); } };
const timingSafeEqual = (a, b) => { a = bytes(a); b = bytes(b); if (a.length !== b.length) { throw coded(new RangeError("Input buffers must have the same byte length"), "ERR_CRYPTO_TIMING_SAFE_EQUAL_LENGTH"); } return N.Equal(exact(a), exact(b)); };
const missing = (name) => () => { const e = new Error("crypto." + name + " is not available in Workers here"); e.code = "ERR_METHOD_NOT_IMPLEMENTED"; throw e; };
const oaep = (encrypt, want) => (given, data) => { const k = keyOf(given, want); if (given && given.padding !== undefined && given.padding !== constants.RSA_PKCS1_OAEP_PADDING) throw new Error("only RSA_PKCS1_OAEP_PADDING is available in Workers here"); return Buffer.from(N.Oaep(k._native, encrypt, hashOf((given && given.oaepHash) || "sha1"), exact(bytes(data)), given && given.oaepLabel ? exact(bytes(given.oaepLabel)) : new ArrayBuffer(0))); };
// ---- New keys, and secrets two keys agree on ----
const CURVE = { "P-256": "P-256", prime256v1: "P-256", secp256r1: "P-256", "P-384": "P-384", secp384r1: "P-384", "P-521": "P-521", secp521r1: "P-521" };
const curveOf = (n) => { if (!Object.prototype.hasOwnProperty.call(CURVE, String(n))) throw coded(new TypeError("Invalid EC curve name"), "ERR_CRYPTO_INVALID_CURVE"); return CURVE[n]; };
const native = (type, kind, name, key) => { const k = new KeyObject(type); k._kind = kind; k._name = name; k._native = key; k._der = Buffer.from(N.KeyExport(key, type === "private" ? "pkcs8" : "spki")); return k; };
function generateKeyPairSync(type, o = {}) {
  let kind, name, param;
  if (type === "rsa") {
    if (typeof o.modulusLength !== "number") throw coded(new TypeError('The "options.modulusLength" property must be of type number. Received ' + (o.modulusLength === undefined ? "undefined" : typeof o.modulusLength)), "ERR_INVALID_ARG_TYPE");
    if (o.modulusLength < 512 || o.modulusLength > 4096 || o.modulusLength % 8) throw new RangeError("RSA keys are made of 512 to 4096 bits here (asked for " + o.modulusLength + ")");
    if (o.publicExponent !== undefined && o.publicExponent !== 3 && o.publicExponent !== 65537) throw new RangeError("the public exponent of an RSA key is 3 or 65537 here");
    kind = name = "RSA"; param = o.modulusLength + "," + (o.publicExponent || 65537);
  } else if (type === "ec") { kind = "EC"; param = name = curveOf(o.namedCurve); } else if (type === "ed25519" || type === "x25519") { kind = "OKP"; param = name = type === "ed25519" ? "Ed25519" : "X25519"; } else throw coded(new TypeError("The argument 'type' must be a supported key type. Received '" + String(type) + "'"), "ERR_INVALID_ARG_VALUE");
  const privateKey = native("private", kind, name, N.KeyGenerate(kind, param)), publicKey = publicOf(privateKey);
  return { publicKey: o.publicKeyEncoding ? publicKey.export(o.publicKeyEncoding) : publicKey, privateKey: o.privateKeyEncoding ? privateKey.export(o.privateKeyEncoding) : privateKey };
}
const generateKeyPair = (type, o, cb) => { if (typeof o === "function") { cb = o; o = {}; } later(() => generateKeyPairSync(type, o), (e, r) => (e ? cb(e) : cb(null, r.publicKey, r.privateKey))); };
Object.defineProperty(generateKeyPair, Symbol.for("nodejs.util.promisify.custom"), { value: async (type, o) => generateKeyPairSync(type, o) });
const generateKeySync = (type, o) => { if (type !== "hmac" && type !== "aes") throw coded(new TypeError("The argument 'type' must be a supported key type. Received '" + String(type) + "'"), "ERR_INVALID_ARG_VALUE"); const bits = o.length; if (type === "aes" ? ![128, 192, 256].includes(bits) : !(bits >= 8 && bits <= 2 ** 20)) throw coded(new TypeError("The property 'options.length' is invalid. Received " + bits), "ERR_INVALID_ARG_VALUE"); return new KeyObject("secret", randomBytes(bits >> 3)); };
const generateKey = (type, o, cb) => later(() => generateKeySync(type, o), cb);
const diffieHellman = ({ privateKey, publicKey }) => { const a = keyOf(privateKey, "private"), b = keyOf(publicKey, "public"); if (a._kind !== b._kind || a._name !== b._name || a._kind === "RSA" || a._name === "Ed25519") throw coded(new Error("Incompatible key types for Diffie-Hellman: " + a.asymmetricKeyType + " and " + b.asymmetricKeyType), "ERR_CRYPTO_INCOMPATIBLE_KEY"); return Buffer.from(N.Agree(a._native, b._native)); };
class ECDH {
  constructor(curve) { this._c = curveOf(curve); this._k = null; }
  _import(raw) { try { return N.KeyImport("EC", "raw", this._c, exact(Buffer.from(raw))); } catch { throw coded(new Error("Public key is not valid for specified curve"), "ERR_CRYPTO_ECDH_INVALID_PUBLIC_KEY"); } }
  _key() { if (!this._k) throw coded(new Error("Failed to get ECDH private key"), "ERR_CRYPTO_ECDH_INVALID_PRIVATE_KEY"); return this._k; }
  generateKeys(e, form) { this._k = N.KeyGenerate("EC", this._c); return this.getPublicKey(e, form); }
  getPublicKey(e, form) { const b = Buffer.from(N.KeyExport(this._key(), "raw")); return out(exact(packed(b, form)), e); }
  getPrivateKey(e) { return out(exact(Buffer.from(JSON.parse(N.KeyExport(this._key(), "jwk-private")).d, "base64url")), e); }
  setPrivateKey(d, e) {
    const n = width({ _name: this._c }), oid = Buffer.from((CURVES.find((c) => c[1] === this._c))[0], "hex"); let b = bytes(d, e);
    if (b.length < n) b = Buffer.concat([Buffer.alloc(n - b.length), b]);
    try { this._k = N.KeyImport("EC", "pkcs8", this._c, exact(der(0x30, Buffer.from([2, 1, 0]), der(0x30, Buffer.from("06072a8648ce3d0201", "hex"), der(6, oid)), der(4, der(0x30, Buffer.from([2, 1, 1]), der(4, b)))))); } catch { throw coded(new Error("Private key is not valid for specified curve."), "ERR_CRYPTO_INVALID_KEYTYPE"); }
  }
  setPublicKey() { throw coded(new Error("ECDH.setPublicKey() is not available in Workers here"), "ERR_METHOD_NOT_IMPLEMENTED"); }
  computeSecret(peer, from, to) { return out(N.Agree(this._key(), this._import(bytes(peer, from))), to); }
  static convertKey(key, curve, from, to, form) { const e = new ECDH(curve); return out(exact(packed(Buffer.from(N.KeyExport(e._import(bytes(key, from)), "raw")), form)), to); }
}
const packed = (b, form) => { const n = (b.length - 1) / 2; if (form === "compressed") return Buffer.concat([Buffer.from([2 + (b[2 * n] & 1)]), b.subarray(1, 1 + n)]); if (form === "hybrid") { b = Buffer.from(b); b[0] = 6 + (b[2 * n] & 1); } else if (form !== undefined && form !== "uncompressed") throw coded(new TypeError("Invalid ECDH format: " + form), "ERR_CRYPTO_ECDH_INVALID_FORMAT"); return b; };
export const crypto = {
  generateKeyPair, generateKeyPairSync, generateKey, generateKeySync, diffieHellman, ECDH, createECDH: (c) => new ECDH(c),
  Hash, Hmac, Cipheriv: Cipher, Decipheriv: Cipher, Sign, Verify, KeyObject, constants,
  createHash: (n) => new Hash(hashOf(n)), createHmac: (n, k) => new Hmac(hashOf(n), k),
  hash: (n, d, e = "hex") => out(N.Digest(hashOf(n), exact(bytes(d))), e),
  createCipheriv: (n, k, iv, o) => new Cipher(String(n), k, iv, true, o), createDecipheriv: (n, k, iv, o) => new Cipher(String(n), k, iv, false, o),
  createSign: (n) => new Sign(n), createVerify: (n) => new Verify(n),
  sign: (h, d, k, cb) => { const f = () => signOnce(h ? hashOf(h) : "", d, k); return cb ? later(f, cb) : f(); }, verify: (h, d, k, s, cb) => { const f = () => verifyOnce(h ? hashOf(h) : "", d, k, s); return cb ? later(f, cb) : f(); },
  createSecretKey: (k, e) => new KeyObject("secret", Buffer.from(bytes(k, e))), createPrivateKey: (k) => keyOf(k, "private"), createPublicKey: (k) => { const o = keyOf(k, "public"); return o.type === "private" ? publicOf(o) : o; },
  randomBytes, pseudoRandomBytes: randomBytes, prng: randomBytes, randomFillSync: fill, randomFill: (b, a, n, cb) => { const f = [a, n, cb].find((x) => typeof x === "function"); later(() => fill(b, typeof a === "number" ? a : undefined, typeof n === "number" ? n : undefined), f); }, randomInt,
  randomUUID: () => N.Uuid(), timingSafeEqual,
  scryptSync, scrypt: (p, s, len, o, cb) => { if (typeof o === "function") { cb = o; o = {}; } later(() => scryptSync(p, s, len, o), cb); },
  pbkdf2Sync, pbkdf2: (p, s, n, len, h, cb) => later(() => pbkdf2Sync(p, s, n, len, h), cb), hkdfSync, hkdf: (h, k, s, i, len, cb) => later(() => hkdfSync(h, k, s, i, len), cb),
  publicEncrypt: oaep(true, "public"), privateDecrypt: oaep(false, "private"),
  getHashes: () => Object.keys(HASHES), getCiphers: () => ["128", "192", "256"].flatMap((b) => ["cbc", "ctr", "ecb", "gcm"].map((m) => "aes-" + b + "-" + m)), getCurves: () => ["prime256v1", "secp384r1", "secp521r1"], getFips: () => 0, secureHeapUsed: () => undefined,
  get webcrypto() { return globalThis.crypto; }, get subtle() { return globalThis.crypto.subtle; }, getRandomValues: (a) => globalThis.crypto.getRandomValues(a),
};
for (const k of ["createDiffieHellman", "privateEncrypt", "publicDecrypt", "createDiffieHellmanGroup", "getDiffieHellman"]) crypto[k] = missing(k);
