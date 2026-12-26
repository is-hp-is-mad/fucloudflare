// WebCrypto (`crypto`, `crypto.subtle`, `CryptoKey`, `crypto.DigestStream`)
// on the host functions of crypto.rs. Evaluated the first time a script
// names `crypto`. Names, defaults, checks and error texts are those of
// Cloudflare's runtime.
//
// What a key is made of is in a private field of its CryptoKey: the bytes of
// a symmetric one, the host's own object for the others. Work that takes the
// host long (RSA, elliptic curves, PBKDF2) begins in a promise job of its
// own, after `await null`: the CPU limit is looked at before every job, so a
// loop that starts many of them is stopped after the first ones.
(function (I) {
  "use strict";
  const JSON = I.JSON;
  const { exactBuffer, isBytes, asU8, tag, defer } = I;
  const G = globalThis;
  const native = {};
  for (const k of ["Random", "Uuid", "Digest", "Hasher", "HasherPush", "HasherEnd", "HasherCopy", "Hmac", "Equal", "Cipher", "Kdf", "KeyImport", "KeyGenerate", "KeyInfo", "KeyExport", "KeySign", "KeyVerify", "Oaep", "Agree"]) {
    const f = G["__crypto" + k];
    // (the host names the DOMException it means in front of its message)
    native[k] = (...args) => {
      try { return f(...args); } catch (e) {
        const m = /^([A-Z]\w+Error): ([\s\S]*)$/.exec(String(e && e.message));
        throw m ? fail(m[1], m[2]) : e;
      }
    };
  }
  I.cryptoNative = () => native;
  const fail = (name, message) => new DOMException(message, name);
  const isObject = (v) => (typeof v === "object" && v !== null) || typeof v === "function";

  // ---- Arguments ----
  const NEW = {};
  const illegal = () => { throw new TypeError("Illegal constructor"); };
  const illegalThis = () => { throw new TypeError("Illegal invocation: function called with incorrect `this` reference. See https://developers.cloudflare.com/workers/observability/errors/#illegal-invocation-errors for details."); };
  const notOfType = (method, n, type, on) => new TypeError("Failed to execute '" + method + "' on '" + (on || "SubtleCrypto") + "': parameter " + n + " is not of type '" + type + "'.");
  const bufferArg = (v, method, n) => { if (!isBytes(v)) throw notOfType(method, n, "JsBufferSource"); return v; };
  const algArg = (v, method, n, type) => {
    if (v === undefined || v === null) throw notOfType(method, n, "string or " + type);
    return isObject(v) ? v : { name: v };
  };
  const formatArg = (v, method) => { if (v === undefined) throw notOfType(method, 1, "string"); return String(v); };
  const usagesArg = (v, method, n) => { if (!Array.isArray(v)) throw notOfType(method, n, "Array"); return v.map(String); };
  const field = (alg, name, where) => { const v = alg[name]; if (v === undefined) throw new TypeError('Missing field "' + name + '" in "' + (where || "algorithm") + '".'); return v; };
  const bufferField = (alg, name, type) => {
    const v = alg[name];
    if (v !== undefined && !isBytes(v)) throw new TypeError("Incorrect type for the '" + name + "' field on '" + type + "': the provided value is not of type 'JsBufferSource'.");
    return v;
  };
  const int = (v) => {
    v = Math.trunc(Number(v)) || 0;
    if (v < -2147483648 || v > 2147483647) throw new TypeError("Value out of range. Must be between -2147483648 and 2147483647 (inclusive).");
    return v;
  };
  // bytes for the host: as they are where it takes them at once, a copy where it does later
  const buf = (v) => { v = asU8(v); return v.byteLength === 0 ? new ArrayBuffer(0) : exactBuffer(v); };
  const copy = (v) => asU8(v).slice().buffer;

  // ---- Algorithms ----
  // name: [bytes of a digest, bytes of a block]
  const HASHES = { "SHA-1": [20, 64], "SHA-256": [32, 64], "SHA-384": [48, 128], "SHA-512": [64, 128], MD5: [16, 64] };
  const hashOf = (v) => {
    const name = String(isObject(v) ? v.name : v).toUpperCase();
    if (!Object.hasOwn(HASHES, name)) throw fail("NotSupportedError", "Unrecognized or unimplemented digest algorithm requested.");
    return name;
  };
  const CRYPT = ["encrypt", "decrypt", "wrapKey", "unwrapKey"], DERIVE = ["deriveKey", "deriveBits"];
  // `secret`, or `private` and `public`: the usages such a key may have; `sig`: signs, so its JWK "use" is "sig"
  const ALGS = {};
  for (const a of [
    { name: "HMAC", kind: "hmac", secret: ["sign", "verify"] },
    { name: "AES-GCM", kind: "aes", secret: CRYPT },
    { name: "AES-CBC", kind: "aes", secret: CRYPT },
    { name: "AES-CTR", kind: "aes", secret: CRYPT },
    { name: "AES-KW", kind: "aes", secret: ["wrapKey", "unwrapKey"] },
    { name: "PBKDF2", kind: "kdf", secret: DERIVE },
    { name: "HKDF", kind: "kdf", secret: DERIVE },
    { name: "RSASSA-PKCS1-v1_5", kind: "RSA", sig: true, private: ["sign"], public: ["verify"], jwk: "RS" },
    { name: "RSA-PSS", kind: "RSA", sig: true, private: ["sign"], public: ["verify"], jwk: "PS" },
    { name: "RSA-OAEP", kind: "RSA", private: ["decrypt", "unwrapKey"], public: ["encrypt", "wrapKey"], jwk: "RSA-OAEP" },
    { name: "ECDSA", kind: "EC", sig: true, private: ["sign"], public: ["verify"] },
    { name: "ECDH", kind: "EC", private: DERIVE, public: [] },
    { name: "Ed25519", kind: "OKP", curve: "Ed25519", sig: true, private: ["sign"], public: ["verify"] },
    { name: "NODE-ED25519", kind: "OKP", curve: "Ed25519", sig: true, private: ["sign"], public: ["verify"] },
    { name: "X25519", kind: "OKP", curve: "X25519", private: DERIVE, public: [] },
  ]) ALGS[a.name.toUpperCase()] = a;
  const algNamed = (alg) => { const n = String(alg.name).toUpperCase(); return Object.hasOwn(ALGS, n) ? ALGS[n] : undefined; };
  const CURVES = { "P-256": ["ES256", 256], "P-384": ["ES384", 384], "P-521": ["ES512", 521] };
  const curveOf = (alg) => {
    const given = String(field(alg, "namedCurve")), name = given.toUpperCase();
    if (!Object.hasOwn(CURVES, name)) throw fail("NotSupportedError", 'Unrecognized or unimplemented EC curve "' + given + '" requested.');
    return name;
  };
  const ORDER = ["encrypt", "decrypt", "sign", "verify", "deriveKey", "deriveBits", "wrapKey", "unwrapKey"];
  const inOrder = (usages) => ORDER.filter((u) => usages.includes(u));
  // the usages asked for, all of them of `allowed`
  function usagesOf(a, what, usages, allowed) {
    const bad = usages.find((u) => !allowed.includes(u));
    if (bad !== undefined) throw fail("SyntaxError", "Attempt to " + what + " " + a.name + ' key with invalid usage "' + bad + '".');
    return inOrder(usages);
  }

  // ---- Keys ----
  let made, inner;
  const copyAlgorithm = (alg) => {
    const out = { ...alg };
    if (out.hash !== undefined) out.hash = { ...out.hash };
    if (out.publicExponent !== undefined) out.publicExponent = out.publicExponent.slice();
    return out;
  };
  class CryptoKey {
    // { a: of ALGS, type, extractable, usages, algorithm, raw: bytes of a secret key, native: the host's object of another, curve, hash }
    #k;
    static {
      const usages = { get() { return this.#k.usages.slice(); }, enumerable: true };
      const algorithm = { get() { return copyAlgorithm(this.#k.algorithm); }, enumerable: true };
      made = (k) => {
        if (k.type !== "public" && k.usages.length === 0) throw fail("SyntaxError", "Secret/private CryptoKeys must have at least one usage.");
        const key = new CryptoKey(NEW);
        key.#k = k;
        return Object.defineProperties(key, { usages, algorithm, extractable: { value: k.extractable, enumerable: true }, type: { value: k.type, enumerable: true } });
      };
      inner = (v) => (isObject(v) && #k in v ? v.#k : undefined);
    }
    constructor(guard) { if (guard !== NEW) illegal(); }
  }
  tag(CryptoKey);
  const keyArg = (v, method, n) => { const k = inner(v); if (k === undefined) throw notOfType(method, n, "CryptoKey"); return k; };
  // `key` for `usage`, with the algorithm it was made for
  function check(alg, k, usage) {
    if (String(alg.name).toUpperCase() !== k.a.name.toUpperCase()) throw fail("InvalidAccessError", 'Requested algorithm "' + alg.name + "\" does not match this CryptoKey's algorithm \"" + k.a.name + '".');
    if (!k.usages.includes(usage)) throw fail("InvalidAccessError", 'Requested key usage "' + usage + '" does not match any usage listed in this CryptoKey.');
  }

  // ---- JSON Web Keys ----
  const b64url = (b) => I.bytesToB64(b).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  // base64url (or base64) text as bytes; undefined for what is not, and for none
  const unb64 = (s) => {
    if (s === undefined) return undefined;
    try { return I.b64ToBytes(String(s).replace(/-/g, "+").replace(/_/g, "/")).buffer; } catch (e) { return undefined; }
  };
  const checkExt = (jwk, name, extractable) => { if (jwk.ext !== undefined && !jwk.ext && extractable) throw fail("DataError", 'JWK ext field for "' + name + '" is set to false but extractable is true'); };
  const opsOf = (jwk) => {
    if (jwk.key_ops === undefined) return undefined;
    if (!Array.isArray(jwk.key_ops)) throw new TypeError("Incorrect type for the 'key_ops' field on 'JsonWebKey': the provided value is not of type 'Array'.");
    return jwk.key_ops.map(String);
  };
  const twice = (list) => list.find((x, i) => list.indexOf(x) !== i);

  // the bytes of a symmetric key in a JWK; `alg(bits)` is the "alg" it may name
  function secretJwk(jwk, a, usages, extractable, alg) {
    const hmac = a.kind === "hmac";
    const what = hmac ? 'HMAC "jwk"' : 'Symmetric "jwk"';
    if (jwk.kty !== "oct") throw fail("DataError", what + " key import requires a JSON Web Key with Key Type parameter " + (hmac ? '("kty")' : '"kty"') + ' equal to "oct" (encountered "' + jwk.kty + '").');
    if (!hmac) {
      if (jwk.use !== undefined && jwk.use !== "enc") throw fail("DataError", 'Symmetric "jwk" key must have a "use" of "enc", not "' + jwk.use + '".');
      const ops = opsOf(jwk);
      if (ops !== undefined) {
        const dup = twice(ops), missing = usages.find((u) => !ops.includes(u));
        if (dup !== undefined) throw fail("DataError", 'Symmetric "jwk" key contains duplicate value "' + dup + '", in "key_op".');
        if (missing !== undefined) throw fail("DataError", '"jwk" key missing usage "' + missing + '", in "key_ops".');
      }
    }
    checkExt(jwk, a.name, extractable);
    const raw = unb64(jwk.k);
    if (raw === undefined) throw fail("DataError", what + " key import requires a base64Url encoding of the key" + (hmac ? "" : "."));
    if (jwk.alg !== undefined) {
      const want = alg(raw.byteLength * 8);
      if (want !== undefined && jwk.alg !== want) {
        throw fail("DataError", hmac ? 'HMAC "jwk" key import specifies "alg" that is incompatible with the hash name (encountered "' + jwk.alg + '", expected "' + want + '").'
          : 'Symmetric "jwk" key contains invalid "alg" value "' + jwk.alg + '", expected "' + want + '".');
      }
    }
    return raw;
  }

  // "use", "key_ops" and "ext" of an asymmetric key's JWK
  function checkJwk(jwk, a, usages, extractable) {
    const use = a.sig ? "sig" : "enc";
    if (usages.length > 0 && jwk.use !== undefined && jwk.use !== use) throw fail("DataError", 'Asymmetric "jwk" key import with usages requires a JSON Web Key with Public Key Use parameter "use" ("' + jwk.use + '") equal to "' + use + '".');
    checkExt(jwk, a.name, extractable);
    const ops = opsOf(jwk);
    if (ops === undefined) return;
    if (twice(ops) !== undefined) throw fail("DataError", 'A JSON Web Key\'s Key Operations parameter ("key_ops") must not contain duplicates.');
    if (jwk.use !== undefined) {
      if (jwk.use !== use) throw fail("DataError", 'Asymmetric "jwk" import requires a JSON Web Key with Public Key Use "use" ("' + jwk.use + '") equal to "' + use + '".');
      const both = 'A JSON Web Key should have either a Public Key Use parameter ("use") or a Key Operations parameter ("key_ops"); otherwise, the parameters must be consistent with each other. ';
      const other = ops.find((o) => !(a.sig ? ["sign", "verify"] : a.kind === "RSA" ? CRYPT : []).includes(o));
      if (other !== undefined) {
        throw fail("DataError", both + (a.public.length === 0 ? "For public " + a.name + ' keys, there are no valid usages,so keys with a non-empty "key_ops" parameter are not allowed.'
          : "A Public Key Use for " + a.name + " would allow a Key Operations array with only " + (a.sig ? '"sign" and/or "verify"' : '"encrypt", "decrypt", "wrapKey" and/or "unwrapKey"') + ' values (not "' + other + '").'));
      }
    }
    if (usages.some((u) => !ops.includes(u))) throw fail("DataError", 'All specified key usages must be present in the JSON Web Key\'s Key Operations parameter ("key_ops").');
  }

  const RSA_JWK = { RS1: "SHA-1", RS256: "SHA-256", RS384: "SHA-384", RS512: "SHA-512", PS1: "SHA-1", PS256: "SHA-256", PS384: "SHA-384", PS512: "SHA-512", "RSA-OAEP": "SHA-1", "RSA-OAEP-256": "SHA-256", "RSA-OAEP-384": "SHA-384", "RSA-OAEP-512": "SHA-512" };
  const rsaJwkAlg = (a, hash) => { const n = hash.slice(4); return hash === "MD5" ? undefined : a.jwk === "RSA-OAEP" ? (n === "1" ? a.jwk : a.jwk + "-" + n) : a.jwk + n; };
  const unknownJwkAlg = (alg) => fail("NotSupportedError", 'Unrecognized or unimplemented algorithm "' + alg + '" listed in JSON Web Key Algorithm parameter.');
  // the numbers of a JWK, for the host
  function jwkParts(jwk, a, k) {
    const known = (name, what) => { const v = unb64(jwk[name]); if (v === undefined) throw fail("DataError", what); return v; };
    if (a.kind === "RSA") {
      if (jwk.kty !== "RSA") throw fail("DataError", a.name + ' "jwk" key import requires a JSON Web Key with Key Type parameter "kty" ("' + jwk.kty + '") equal to "RSA".');
      if (jwk.alg !== undefined) {
        if (!Object.hasOwn(RSA_JWK, jwk.alg)) throw unknownJwkAlg(jwk.alg);
        if (RSA_JWK[jwk.alg] !== k.hash) throw fail("DataError", 'JSON Web Key Algorithm parameter "alg" ("' + jwk.alg + '") does not match requested hash algorithm "' + k.hash + '".');
      }
      const parts = [
        known("n", 'Invalid RSA key in JSON Web Key; missing or invalid Modulus parameter ("n").'),
        known("e", 'Invalid RSA key in JSON Web Key; missing or invalid Exponent parameter ("e").'),
      ];
      if (jwk.d === undefined) return parts;
      parts.push(known("d", 'Invalid RSA key in JSON Web Key; missing or invalid Private Exponent parameter ("d").'));
      const CRT = { p: "First Prime Factor", q: "Second Prime Factor", dp: "First Factor CRT Exponent", dq: "Second Factor CRT Exponent", qi: "First CRT Coefficient" };
      const there = Object.keys(CRT).filter((n) => jwk[n] !== undefined);
      if (there.length === 0) return parts;
      if (there.length < 5) throw fail("DataError", 'Invalid RSA private key in JSON Web Key; if one Prime Factor or CRT Exponent/Coefficient parameter is present, then they must all be present ("p", "q", "dp", "dq", "qi").');
      for (const n of there) parts.push(known(n, "Invalid RSA key in JSON Web Key; invalid " + CRT[n] + ' parameter ("' + n + '").'));
      return parts;
    }
    if (a.kind === "EC") {
      if (jwk.kty !== "EC") throw fail("DataError", 'Elliptic curve "jwk" key import requires a JSON Web Key with Key Type parameter "kty" ("' + jwk.kty + '") equal to "EC".');
      if (a.sig && jwk.alg !== undefined) {
        const c = Object.keys(CURVES).find((n) => CURVES[n][0] === jwk.alg);
        if (c === undefined) throw unknownJwkAlg(jwk.alg);
        if (c !== k.curve) throw fail("DataError", 'JSON Web Key Algorithm parameter "alg" ("' + jwk.alg + '") does not match requested curve.');
      }
      const parts = ["x", "y"].map((n) => known(n, 'Invalid EC key in JSON Web Key; missing "' + n + '".'));
      if (jwk.d !== undefined) parts.push(known("d", 'Invalid EC key in JSON Web Key; missing or invalid private key component ("d").'));
      return parts;
    }
    if (jwk.kty !== "OKP") throw fail("DataError", k.curve + ' "jwk" key imports requires a JSON Web Key with Key Type parameter "kty" ("' + jwk.kty + '") equal to "OKP".');
    if (jwk.crv === undefined) throw fail("DataError", 'Missing field "crv" for ' + k.curve + " key.");
    if (jwk.crv !== k.curve) throw fail("NotSupportedError", "Only " + k.curve + ' is supported but "' + jwk.crv + '" was requested.');
    if (a.sig && jwk.alg !== undefined && jwk.alg !== "EdDSA" && jwk.alg !== "Ed25519") throw fail("DataError", 'JSON Web Key Algorithm parameter "alg" ("' + jwk.alg + '") does not match requested Ed25519 curve.');
    const parts = [known("x", "Invalid " + k.curve + ' key in JSON WebKey; missing or invalid public key component ("x").')];
    if (jwk.d !== undefined) parts.push(known("d", "Invalid " + k.curve + ' key in JSON Web Key; missing or invalid private key component ("d").'));
    parts.forEach((p, i) => { if (p.byteLength !== 32) throw fail("DataError", "Invalid length " + p.byteLength + " for " + (i ? "private" : "public") + " key"); });
    return parts;
  }

  // ---- Import ----
  const badFormat = (format) => fail("NotSupportedError", 'Unrecognized key import format "' + format + '".');
  async function importKey(format, data, alg, extractable, usages) {
    const a = algNamed(alg);
    if (a === undefined) throw fail("NotSupportedError", 'Unrecognized key import algorithm "' + alg.name + '" requested.');
    const isJwk = format === "jwk";
    if (isJwk && (isBytes(data) || !isObject(data))) throw new TypeError('Import data provided for "jwk" import format must be a JsonWebKey.');
    if (!isJwk && !isBytes(data)) throw new TypeError('Import data provided for "raw", "pkcs8", or "spki" import formats must be a buffer source.');
    // (no key of any kind is this long, and what is below keeps a copy)
    if (!isJwk && a.secret === undefined && data.byteLength > 65536) throw fail("DataError", "Invalid key data: too long.");
    const k = { a, type: "secret", extractable, usages: [], algorithm: { name: a.name } };
    if (a.secret !== undefined) {
      if (a.kind === "hmac") k.algorithm.hash = { name: k.hash = hashOf(field(alg, "hash")) };
      k.usages = usagesOf(a, "import secret", usages, a.secret);
      if (a.kind === "kdf") {
        if (format !== "raw") throw fail("NotSupportedError", a.name + ' key must be imported in "raw" format (requested "' + format + '")' + (a.name === "HKDF" ? "" : "."));
        if (extractable) throw fail("SyntaxError", a.name + " key cannot be extractable.");
      } else if (format !== "raw" && !isJwk) throw badFormat(format);
      const jwkAlg = (bits) => (a.kind === "hmac" ? hmacJwkAlg(k.hash) : "A" + bits + a.name.slice(4));
      if (isJwk) k.raw = secretJwk(data, a, k.usages, extractable, (bits) => (a.kind !== "hmac" && ![128, 192, 256].includes(bits) ? undefined : jwkAlg(bits)));
      else k.raw = copy(data);
      const bits = k.raw.byteLength * 8;
      if (a.kind === "aes") {
        if (![128, 192, 256].includes(bits)) throw fail("DataError", "Imported AES key length must be 128, 192, or 256 bits but provided " + bits + ".");
        k.algorithm.length = bits;
      } else if (a.kind === "hmac") {
        const length = alg.length === undefined ? bits : int(alg.length);
        if (length <= 0 || length > bits || length <= bits - 8) throw fail("DataError", "Imported HMAC key length (" + length + ") must be a non-zero value up to 7 bits less than, and no greater than, the bit length of the raw key data (" + bits + ").");
        cutBits(k.raw, length);
        k.algorithm.length = length;
      }
      return made(k);
    }
    if (a.kind === "RSA") k.hash = hashOf(field(alg, "hash"));
    else if (a.kind === "EC") k.algorithm.namedCurve = k.curve = curveOf(alg);
    else okpAlgorithm(k, alg);
    let bytes = [];
    if (isJwk) k.type = data.d !== undefined ? "private" : "public";
    else if (format === "pkcs8") k.type = "private";
    else if (format === "spki" || (format === "raw" && a.kind !== "RSA")) k.type = "public";
    else throw badFormat(format);
    k.usages = usagesOf(a, "import " + k.type, usages, a[k.type]);
    if (isJwk) {
      if (k.type === "private" && data.oth !== undefined) throw fail("NotSupportedError", "Multi-prime private keys not supported.");
      checkJwk(data, a, k.usages, extractable);
      bytes = jwkParts(data, a, k);
    } else bytes = [copy(data)];
    await null;
    k.native = native.KeyImport(a.kind, format, k.curve || a.name, ...bytes);
    if (a.kind === "RSA") rsaAlgorithm(k);
    return made(k);
  }
  function rsaAlgorithm(k, exponent) {
    const [bits, e] = JSON.parse(native.KeyInfo(k.native));
    Object.assign(k.algorithm, { modulusLength: bits, publicExponent: exponent || new Uint8Array(unb64(e)), hash: { name: k.hash } });
  }
  function okpAlgorithm(k, alg) {
    k.curve = k.a.curve;
    if (k.a.name !== "NODE-ED25519") return;
    const curve = field(alg, "namedCurve");
    if (String(curve).toUpperCase() !== "NODE-ED25519") throw fail("NotSupportedError", 'EDDSA curve "' + curve + '" isn\'t supported.');
    k.algorithm.namedCurve = "NODE-ED25519";
  }
  // a key of so many bits has zeros in the rest of its last byte
  function cutBits(raw, bits) {
    if (bits % 8 === 0) return;
    const last = new Uint8Array(raw, raw.byteLength - 1);
    last[0] &= 0xff << (8 - (bits % 8));
  }
  const hmacJwkAlg = (hash) => (hash === "MD5" ? undefined : "HS" + hash.slice(4));

  // ---- Export ----
  function exportKey(format, k) {
    const { a } = k;
    if (!k.extractable) throw fail("InvalidAccessError", "Attempt to export non-extractable " + a.name + " key.");
    if (a.secret !== undefined) {
      if (format === "raw") return k.raw.slice(0);
      if (format !== "jwk") throw fail("NotSupportedError", a.kind === "hmac" ? 'Unimplemented key export format "' + format + '".' : a.name + ' key only supports exporting "raw" & "jwk", not "' + format + '".');
      return jwkOf(k, a.kind === "hmac" ? hmacJwkAlg(k.hash) : "A" + k.algorithm.length + a.name.slice(4), "oct", { k: b64url(k.raw) });
    }
    if (format === "jwk") {
      const parts = JSON.parse(native.KeyExport(k.native, k.type === "private" ? "jwk-private" : "jwk-public"));
      return jwkOf(k, a.kind === "RSA" ? rsaJwkAlg(a, k.hash) : a.name === "Ed25519" ? "EdDSA" : undefined, a.kind, a.kind === "RSA" ? parts : { crv: k.curve, ...parts });
    }
    if (format === "raw" && a.kind !== "RSA") {
      if (k.type !== "public") throw fail("InvalidAccessError", "Raw export of " + (a.kind === "EC" ? "elliptic curve" : a.name) + " keys is only allowed for public keys.");
    } else if (format === "spki" || format === "pkcs8") {
      const want = format === "spki" ? "public" : "private";
      if (k.type !== want) throw fail("InvalidAccessError", "Asymmetric " + format + " export requires " + want + ' key (not "' + k.type + '").');
    } else throw fail("InvalidAccessError", 'Cannot export "' + a.name + '" in "' + format + '" format.');
    return native.KeyExport(k.native, format);
  }
  function jwkOf(k, alg, kty, parts) {
    const out = { kty, key_ops: k.usages.slice() };
    if (alg !== undefined) out.alg = alg;
    out.ext = true;
    return Object.assign(out, parts);
  }

  // ---- Generate ----
  async function generateKey(alg, extractable, usages) {
    const a = algNamed(alg);
    if (a === undefined || a.kind === "kdf") throw fail("NotSupportedError", 'Unrecognized key generation algorithm "' + alg.name + '" requested.');
    const k = { a, type: "secret", extractable, usages: [], algorithm: { name: a.name } };
    if (a.secret !== undefined) {
      let bits;
      if (a.kind === "hmac") {
        k.algorithm.hash = { name: k.hash = hashOf(field(alg, "hash")) };
        bits = alg.length === undefined ? HASHES[k.hash][1] * 8 : int(alg.length);
        if (bits <= 0) throw fail("OperationError", "HMAC key length must be a non-zero unsigned long integer (requested " + bits + ").");
        if (bits > 524288) throw fail("OperationError", "HMAC key length must be at most 524288 bits (requested " + bits + ").");
      } else {
        bits = int(field(alg, "length"));
        if (![128, 192, 256].includes(bits)) throw fail("OperationError", "Generated AES key length must be 128, 192, or 256 bits but requested " + bits + ".");
      }
      k.usages = usagesOf(a, "generate", usages, a.secret);
      k.algorithm.length = bits;
      k.raw = native.Random(Math.ceil(bits / 8));
      cutBits(k.raw, bits);
      return made(k);
    }
    let param = "", exponent;
    if (a.kind === "RSA") {
      k.hash = hashOf(field(alg, "hash"));
      const bits = int(field(alg, "modulusLength"));
      exponent = field(alg, "publicExponent");
      if (!isBytes(exponent)) throw new TypeError("Incorrect type for the 'publicExponent' field on 'GenerateKeyAlgorithm': the provided value is not of type 'Uint8Array'.");
      exponent = asU8(exponent).slice();
      if (bits <= 0) throw fail("OperationError", "modulusLength must be greater than zero (requested " + bits + ").");
      if (bits % 8 !== 0 || bits < 256 || bits > 16384) throw fail("OperationError", "The modulus length must be a multiple of 8 and between 256 and 16k, but " + bits + " was requested.");
      // (this runtime's own bound: a longer one is found in many seconds)
      if (bits > 4096) throw fail("OperationError", "RSA keys of more than 4096 bits are not generated here (requested " + bits + ").");
      let e = 0;
      for (const b of exponent) e = Math.min(e * 256 + b, 2 ** 40);
      if (e !== 3 && e !== 65537) throw fail("OperationError", 'The "publicExponent" must be either 3 or 65537, but got ' + (e >= 2 ** 32 ? "a number larger than 2^32" : e) + ".");
      param = bits + "," + e;
    } else if (a.kind === "EC") param = k.algorithm.namedCurve = k.curve = curveOf(alg);
    else { okpAlgorithm(k, alg); param = k.curve; }
    const all = usagesOf(a, "generate", usages, a.private.concat(a.public));
    k.usages = all.filter((u) => a.private.includes(u));
    k.type = "private";
    if (k.usages.length === 0) throw fail("SyntaxError", "Attempt to generate asymmetric keys with no valid private key usages.");
    await null;
    k.native = native.KeyGenerate(a.kind, param);
    if (a.kind === "RSA") rsaAlgorithm(k, exponent);
    return { publicKey: made({ ...k, type: "public", extractable: true, usages: all.filter((u) => a.public.includes(u)) }), privateKey: made(k) };
  }

  // ---- Sign, verify ----
  // what is signed is hashed at once, so that the script can go on with its buffer
  function prepared(alg, k, data, method) {
    const { a } = k;
    if (a.kind === "OKP") return { data: buf(data), hash: "", salt: 0 };
    let salt = 0, hash = k.hash;
    if (a.kind === "EC") {
      if (alg.hash === undefined) throw new TypeError('Missing "hash" in AlgorithmIdentifier. (ECDSA requires that the hash algorithm be specified at call time rather than on the key. This differs from other WebCrypto algorithms for historical reasons.)');
      hash = hashOf(alg.hash);
    } else if (a.name === "RSA-PSS") {
      if (alg.saltLength === undefined) {
        const why = "Failed to provide salt for RSA-PSS key operation which requires a salt";
        throw method === "sign" ? fail("DataError", why) : new TypeError(why);
      }
      salt = int(alg.saltLength);
      if (salt < 0) throw fail("DataError", "SaltLength for RSA-PSS must be non-negative (provided " + salt + ").");
    }
    return { data: native.Digest(hash, buf(data)), hash, salt };
  }
  async function sign(alg, k, data) {
    check(alg, k, "sign");
    if (k.a.kind === "hmac") return native.Hmac(k.hash, k.raw, buf(data));
    const p = prepared(alg, k, data, "sign");
    if (k.a.kind !== "OKP") await null;
    return native.KeySign(k.native, k.a.name, p.hash, p.data, p.salt);
  }
  async function verify(alg, k, signature, data) {
    check(alg, k, "verify");
    if (k.a.kind === "hmac") return native.Equal(native.Hmac(k.hash, k.raw, buf(data)), buf(signature));
    if (k.a.kind === "OKP" && signature.byteLength !== 64) throw fail("OperationError", "Invalid " + k.a.name + " signature length " + signature.byteLength);
    const p = prepared(alg, k, data, "verify");
    // (no signature is longer than an RSA key)
    if (signature.byteLength > 2048) return false;
    signature = copy(signature);
    if (k.a.kind !== "OKP") await null;
    return native.KeyVerify(k.native, k.a.name, p.hash, p.data, p.salt, signature);
  }

  // ---- Encrypt, decrypt ----
  async function crypt(alg, k, data, encrypt) {
    const { a } = k, type = "EncryptAlgorithm";
    if (a.kind === "RSA") {
      const label = bufferField(alg, "label", type);
      const small = data.byteLength <= 2048 ? copy(data) : new ArrayBuffer(2048);
      const l = label === undefined ? new ArrayBuffer(0) : copy(label);
      await null;
      return native.Oaep(k.native, encrypt, k.hash, small, l);
    }
    if (a.name === "AES-GCM") {
      const iv = bufferField(alg, "iv", type), aad = bufferField(alg, "additionalData", type);
      if (iv === undefined) field(alg, "iv");
      if (iv.byteLength === 0) throw fail("OperationError", "AES-GCM IV must not be empty.");
      const bits = alg.tagLength === undefined ? 128 : int(alg.tagLength);
      if (![32, 64, 96, 104, 112, 120, 128].includes(bits)) throw fail("OperationError", "Invalid AES-GCM tag length " + bits + ".");
      if (!encrypt && data.byteLength * 8 < bits) throw fail("OperationError", "Ciphertext length of " + data.byteLength * 8 + " bits must be greater than or equal to the size of the AES-GCM tag length of " + bits + " bits.");
      return native.Cipher("GCM", encrypt, k.raw, buf(iv), buf(data), bits, aad === undefined ? new ArrayBuffer(0) : buf(aad));
    }
    if (a.name === "AES-CBC") {
      const iv = bufferField(alg, "iv", type);
      if (iv === undefined) field(alg, "iv");
      if (iv.byteLength !== 16) throw fail("OperationError", "AES-CBC IV must be 16 bytes long (provided " + iv.byteLength + (encrypt ? " bytes" : "") + ").");
      return native.Cipher("CBC", encrypt, k.raw, buf(iv), buf(data), 0);
    }
    if (a.name === "AES-CTR") {
      const counter = bufferField(alg, "counter", type);
      if (counter === undefined) throw new TypeError('Missing "counter" member in "algorithm".');
      if (alg.length === undefined) throw new TypeError('Missing "length" member in "algorithm".');
      if (counter.byteLength !== 16) throw fail("OperationError", "Counter must have length of 16 bytes (provided " + counter.byteLength + ").");
      const bits = int(alg.length);
      if (bits < 1 || bits > 128) throw fail("OperationError", "Invalid counter of " + bits + " bits length provided.");
      return native.Cipher("CTR", encrypt, k.raw, buf(counter), buf(data), bits);
    }
    throw fail("NotSupportedError", 'The "' + (encrypt ? "encrypt" : "decrypt") + '" operation is not implemented for "' + a.name + '".');
  }
  // AES-KW only wraps; what else encrypts can wrap as well
  const wrap = async (alg, k, data, encrypt) => {
    if (k.a.name !== "AES-KW") return crypt(alg, k, data, encrypt);
    const bits = data.byteLength * 8;
    if (encrypt && bits % 64 !== 0) throw fail("OperationError", "Unwrapped key bit length must be a multiple of 64 bits but unwrapped key has a length of " + bits + " bits.");
    if (encrypt && bits < 128) throw fail("OperationError", "Unwrapped key has length " + bits / 8 + " bytes but it should be greater than or equal to 16 and less than or equal to 18446744073709551607");
    if (!encrypt && bits % 64 !== 0) throw fail("OperationError", "Provided a wrapped key to unwrap that is " + bits + " bits which isn't a multiple of 64 bits.");
    if (!encrypt && bits < 192) throw fail("OperationError", "Provided a wrapped key to unwrap this is " + bits + " bits that is less than the minimal length of 192 bits.");
    return native.Cipher("KW", encrypt, k.raw, new ArrayBuffer(0), buf(data), 0);
  };

  // ---- Derive ----
  // `length` in bits, or null where the algorithm may choose
  async function deriveBits(alg, k, length) {
    const { a } = k;
    if (a.kind === "kdf") {
      const where = "algorithm", type = "DeriveKeyAlgorithm";
      const hash = hashOf(field(alg, "hash", where));
      const salt = bufferField(alg, "salt", type);
      if (salt === undefined) field(alg, "salt", where);
      const pbkdf2 = a.name === "PBKDF2";
      const more = pbkdf2 ? int(field(alg, "iterations", where)) : bufferField(alg, "info", type);
      if (more === undefined) field(alg, "info", where);
      if (length === null) throw fail("OperationError", a.name + " cannot derive a key with null length.");
      if (length % 8 !== 0) throw fail("OperationError", a.name + " requires a derived key length that is a multiple of eight (requested " + length + ").");
      if (pbkdf2) {
        if (more <= 0) throw fail("OperationError", "PBKDF2 requires a positive iteration count (requested " + more + ").");
        // (this runtime's own bounds: Cloudflare's network stops at 100000)
        if (more > 10000000) throw fail("NotSupportedError", "Pbkdf2 failed: iteration counts above 10000000 are not supported (requested " + more + ").");
        if (length > 524288) throw fail("OperationError", "PBKDF2 derives at most 524288 bits here (requested " + length + ").");
        const work = more * Math.ceil(length / 8 / HASHES[hash][0]);
        if (work > 20000000) throw fail("NotSupportedError", "Pbkdf2 failed: " + length + " bits after " + more + " iterations are too much work.");
        if (length === 0) return new ArrayBuffer(0);
        const s = copy(salt);
        await null;
        return native.Kdf("PBKDF2", hash, k.raw, s, more, length / 8);
      }
      if (length / 8 > 255 * HASHES[hash][0]) throw fail("OperationError", "HKDF deriveBits failed.");
      if (length === 0) return new ArrayBuffer(0);
      return native.Kdf("HKDF", hash, k.raw, buf(salt), buf(more), length / 8);
    }
    const peerKey = field(alg, "public", "derivedKeyParams"), peer = inner(peerKey);
    if (peer === undefined) throw new TypeError("Incorrect type for the 'public' field on 'DeriveKeyAlgorithm': the provided value is not of type 'CryptoKey'.");
    if (peer.type !== "public") throw fail("InvalidAccessError", 'The provided key has type "' + peer.type + '", not "public"');
    if (peer.a !== a) throw fail("InvalidAccessError", a.name === "ECDH" ? 'Private key for derivation is using "ECDH" while public key is using "' + peer.a.name + '".' : "Base " + a.name + " private key cannot be used to derive a key from a peer " + peer.a.name + " public key");
    if (peer.curve !== k.curve) throw fail("InvalidAccessError", 'Private key for derivation is using curve "' + k.curve + '" while public key is using "' + peer.curve + '".');
    await null;
    const secret = native.Agree(k.native, peer.native);
    if (length === null) return secret;
    if (length > secret.byteLength * 8) throw fail("OperationError", "Derived key length (" + length + " bits) is too long (should be at most " + secret.byteLength * 8 + " bits).");
    const out = secret.slice(0, Math.ceil(length / 8));
    if (length > 0) cutBits(out, length);
    return out;
  }
  // how many bits a key of this algorithm is made of
  function lengthFor(alg) {
    const a = algNamed(alg), where = "derivedKeyParams";
    if (a !== undefined && a.kind === "aes") {
      const bits = int(field(alg, "length", where));
      if (![128, 192, 256].includes(bits)) throw fail("OperationError", "Derived AES key must be 128, 192, or 256 bits in length but provided " + bits + ".");
      return bits;
    }
    if (a !== undefined && a.kind === "hmac") {
      const hash = hashOf(field(alg, "hash", where));
      if (alg.length === undefined) return HASHES[hash][1] * 8;
      const bits = int(alg.length);
      if (bits <= 0) throw new TypeError("HMAC key length must be a non-zero unsigned long integer.");
      return bits;
    }
    if (a !== undefined && a.kind === "kdf") return null;
    throw fail("NotSupportedError", 'Unrecognized derived key type "' + alg.name + '" requested.');
  }

  // ---- SubtleCrypto, Crypto ----
  class SubtleCrypto {
    #is;
    constructor(guard) { if (guard !== NEW) illegal(); this.#is = true; }
    static #of(v) { if (!isObject(v) || !(#is in v)) illegalThis(); }
    async digest(algorithm, data) {
      SubtleCrypto.#of(this);
      const alg = algArg(algorithm, "digest", 1, "HashAlgorithm");
      bufferArg(data, "digest", 2);
      return native.Digest(hashOf(alg), buf(data));
    }
    async importKey(format, keyData, algorithm, extractable, keyUsages) {
      SubtleCrypto.#of(this);
      format = formatArg(format, "importKey");
      if (!isObject(keyData)) throw notOfType("importKey", 2, "JsBufferSource or JsonWebKey");
      return importKey(format, keyData, algArg(algorithm, "importKey", 3, "ImportKeyAlgorithm"), !!extractable, usagesArg(keyUsages, "importKey", 5));
    }
    async exportKey(format, key) {
      SubtleCrypto.#of(this);
      return exportKey(formatArg(format, "exportKey"), keyArg(key, "exportKey", 2));
    }
    async generateKey(algorithm, extractable, keyUsages) {
      SubtleCrypto.#of(this);
      return generateKey(algArg(algorithm, "generateKey", 1, "GenerateKeyAlgorithm"), !!extractable, usagesArg(keyUsages, "generateKey", 3));
    }
    async sign(algorithm, key, data) {
      SubtleCrypto.#of(this);
      return sign(algArg(algorithm, "sign", 1, "SignAlgorithm"), keyArg(key, "sign", 2), bufferArg(data, "sign", 3));
    }
    async verify(algorithm, key, signature, data) {
      SubtleCrypto.#of(this);
      return verify(algArg(algorithm, "verify", 1, "SignAlgorithm"), keyArg(key, "verify", 2), bufferArg(signature, "verify", 3), bufferArg(data, "verify", 4));
    }
    async encrypt(algorithm, key, data) {
      SubtleCrypto.#of(this);
      const alg = algArg(algorithm, "encrypt", 1, "EncryptAlgorithm"), k = keyArg(key, "encrypt", 2);
      bufferArg(data, "encrypt", 3);
      check(alg, k, "encrypt");
      return crypt(alg, k, data, true);
    }
    async decrypt(algorithm, key, data) {
      SubtleCrypto.#of(this);
      const alg = algArg(algorithm, "decrypt", 1, "EncryptAlgorithm"), k = keyArg(key, "decrypt", 2);
      bufferArg(data, "decrypt", 3);
      check(alg, k, "decrypt");
      return crypt(alg, k, data, false);
    }
    async deriveBits(algorithm, baseKey, length) {
      SubtleCrypto.#of(this);
      const alg = algArg(algorithm, "deriveBits", 1, "DeriveKeyAlgorithm"), k = keyArg(baseKey, "deriveBits", 2);
      const bits = length === undefined || length === null ? null : int(length);
      if (bits !== null && bits < 0) throw new TypeError("deriveBits length must be an unsigned long integer.");
      check(alg, k, "deriveBits");
      return deriveBits(alg, k, bits);
    }
    async deriveKey(algorithm, baseKey, derivedKeyAlgorithm, extractable, keyUsages) {
      SubtleCrypto.#of(this);
      const alg = algArg(algorithm, "deriveKey", 1, "DeriveKeyAlgorithm"), k = keyArg(baseKey, "deriveKey", 2);
      const target = algArg(derivedKeyAlgorithm, "deriveKey", 3, "ImportKeyAlgorithm"), usages = usagesArg(keyUsages, "deriveKey", 5);
      check(alg, k, "deriveKey");
      return importKey("raw", await deriveBits(alg, k, lengthFor(target)), target, !!extractable, usages);
    }
    async wrapKey(format, key, wrappingKey, wrapAlgorithm) {
      SubtleCrypto.#of(this);
      format = formatArg(format, "wrapKey");
      const k = keyArg(key, "wrapKey", 2), w = keyArg(wrappingKey, "wrapKey", 3), alg = algArg(wrapAlgorithm, "wrapKey", 4, "EncryptAlgorithm");
      check(alg, w, "wrapKey");
      const out = exportKey(format, k);
      return wrap(alg, w, format === "jwk" ? I.utf8(JSON.stringify(out)) : out, true);
    }
    async unwrapKey(format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages) {
      SubtleCrypto.#of(this);
      format = formatArg(format, "unwrapKey");
      bufferArg(wrappedKey, "unwrapKey", 2);
      const w = keyArg(unwrappingKey, "unwrapKey", 3), alg = algArg(unwrapAlgorithm, "unwrapKey", 4, "EncryptAlgorithm");
      const target = algArg(unwrappedKeyAlgorithm, "unwrapKey", 5, "ImportKeyAlgorithm"), usages = usagesArg(keyUsages, "unwrapKey", 7);
      check(alg, w, "unwrapKey");
      let data = await wrap(alg, w, wrappedKey, false);
      if (format === "jwk") {
        data = JSON.parse(I.decodeUtf8(data));
        if (!isObject(data) || data.kty === undefined) throw fail("DataError", 'Missing "kty" field or corrupt JSON unwrapping key?');
      }
      return importKey(format, data, target, !!extractable, usages);
    }
    timingSafeEqual(a, b) {
      SubtleCrypto.#of(this);
      bufferArg(a, "timingSafeEqual", 1);
      bufferArg(b, "timingSafeEqual", 2);
      if (a.byteLength !== b.byteLength) throw new TypeError("Input buffers must have the same byte length.");
      return native.Equal(buf(a), buf(b));
    }
  }

  // A WritableStream that answers the digest of what was written to it.
  class DigestStream extends WritableStream {
    #digest; #written = 0;
    constructor(algorithm) {
      if (algorithm === undefined || algorithm === null) throw new TypeError("Failed to construct 'DigestStream': constructor parameter 1 is not of type 'string or HashAlgorithm'.");
      const hasher = native.Hasher(hashOf(algorithm)), done = defer();
      super({
        write: (chunk) => {
          const bytes = typeof chunk === "string" ? I.utf8(chunk) : chunk;
          if (!isBytes(bytes)) {
            const why = new TypeError("DigestStream is a byte stream but received an object of non-ArrayBuffer/ArrayBufferView/string type on its writable side.");
            done.reject(why);
            throw why;
          }
          native.HasherPush(hasher, buf(bytes));
          this.#written += bytes.byteLength;
        },
        close: () => { done.resolve(native.HasherEnd(hasher)); },
        abort: (reason) => { done.reject(reason); },
      });
      this.#digest = done.promise;
    }
    get digest() { return this.#digest; }
    get bytesWritten() { return BigInt(this.#written); }
  }

  const INTEGERS = [Int8Array, Uint8Array, Uint8ClampedArray, Int16Array, Uint16Array, Int32Array, Uint32Array, BigInt64Array, BigUint64Array];
  class Crypto {
    #subtle;
    constructor(guard) { if (guard !== NEW) illegal(); this.#subtle = new SubtleCrypto(NEW); }
    get subtle() { if (!isObject(this) || !(#subtle in this)) illegalThis(); return this.#subtle; }
    getRandomValues(array) {
      if (!isObject(this) || !(#subtle in this)) illegalThis();
      if (!ArrayBuffer.isView(array)) throw notOfType("getRandomValues", 1, "JsArrayBufferView", "Crypto");
      if (!INTEGERS.some((T) => array instanceof T)) throw fail("TypeMismatchError", "ArrayBufferView argument to getRandomValues() must be an integer-typed view.");
      if (array.byteLength > 65536) throw fail("QuotaExceededError", "getRandomValues() only accepts buffers of size <= 64K but provided " + array.byteLength + " bytes.");
      asU8(array).set(new Uint8Array(native.Random(array.byteLength)));
      return array;
    }
    randomUUID() {
      if (!isObject(this) || !(#subtle in this)) illegalThis();
      return native.Uuid();
    }
  }
  Object.defineProperty(Crypto.prototype, "DigestStream", { value: DigestStream, writable: true, configurable: true, enumerable: true });
  for (const C of [SubtleCrypto, Crypto, DigestStream]) {
    tag(C);
    for (const k of Object.getOwnPropertyNames(C.prototype)) if (k !== "constructor") Object.defineProperty(C.prototype, k, { enumerable: true });
  }

  I.expose({ crypto: new Crypto(NEW), CryptoKey, Crypto, SubtleCrypto });
});
