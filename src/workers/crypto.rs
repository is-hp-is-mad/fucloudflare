//! What WebCrypto (`js/crypto.js`) asks of the host: digests, MACs, ciphers,
//! key derivation and asymmetric keys, on AWS-LC.
//!
//! AWS-LC is the library rustls already brings, a relative of the BoringSSL
//! under Cloudflare's own runtime, called here through its C interface
//! (`aws-lc-sys`): the safe crate over it leaves out much of what WebCrypto
//! has, such as signing with SHA-1, any salt length for RSA-PSS, ECDSA with
//! any hash on any curve, AES-GCM with an IV that is not 12 bytes or a short
//! tag, the numbers of an RSA key for its JWK, and MD5.
//!
//! The functions take and answer ArrayBuffers. The key of an asymmetric
//! algorithm is an object of the host ([`AsymmetricKey`]) that the script
//! never gets to see: `js/crypto.js` keeps it in a private field. Which
//! usages, formats and parameters an algorithm takes is checked there; here
//! only what keeps the library's own rules is. An error is thrown as
//! `"<name of the DOMException>: <text>"`.
//!
//! None of this counts against a script's instructions, so the longest work
//! is bounded where it is asked for (`js/crypto.js`) and again here: RSA keys
//! of up to [`MAX_RSA_GENERATE`] bits are made and of up to
//! [`MAX_RSA_IMPORT`] taken, and PBKDF2 stops at [`MAX_PBKDF2`] rounds.

use super::text::{buffer_arg, string_arg};
use super::{array_buffer, throw};
use aws_lc_sys as lc;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64U;
use base64::Engine;
use boa_engine::{Context, Finalize, JsData, JsError, JsObject, JsResult, JsString, JsValue, Trace};
use std::cell::RefCell;
use std::ffi::{c_int, c_void};
use std::ptr::{null, null_mut, NonNull};

/// The longest RSA key made: finding one of 4096 bits takes about a second.
const MAX_RSA_GENERATE: u32 = 4096;
/// The longest RSA key taken. A signature with it takes some 30 ms.
const MAX_RSA_IMPORT: u32 = 8192;
/// The most rounds of PBKDF2 in one call, over all blocks of its output.
const MAX_PBKDF2: u64 = 4_000_000;
/// The longest key, point or number of a key taken.
const MAX_KEY_DATA: usize = 65536;

/// Why something did not work: the DOMException's name and its text.
#[derive(Debug)]
struct Fail(&'static str, String);

type Done<T> = Result<T, Fail>;

impl From<Fail> for JsError {
    fn from(f: Fail) -> JsError {
        throw(format!("{}: {}", f.0, f.1))
    }
}

fn data_error<T>(text: impl Into<String>) -> Done<T> {
    Err(Fail("DataError", text.into()))
}

fn operation_error(text: impl Into<String>) -> Fail {
    Fail("OperationError", text.into())
}

/// An object of the library, freed when dropped.
struct Owned<T> {
    ptr: NonNull<T>,
    free: unsafe extern "C" fn(*mut T),
}

impl<T> Owned<T> {
    /// Take over what a constructor of the library answered; None for null.
    fn new(ptr: *mut T, free: unsafe extern "C" fn(*mut T)) -> Option<Owned<T>> {
        NonNull::new(ptr).map(|ptr| Owned { ptr, free })
    }

    fn get(&self) -> *mut T {
        self.ptr.as_ptr()
    }

    /// Give it to the library, which frees it from now on.
    fn hand_over(self) {
        std::mem::forget(self);
    }
}

impl<T> Drop for Owned<T> {
    fn drop(&mut self) {
        // SAFETY: `ptr` came from the constructor `free` belongs to and was not handed over.
        unsafe { (self.free)(self.ptr.as_ptr()) }
    }
}

/// The library's reason for the last failure, such as `POINT_IS_NOT_ON_CURVE`;
/// its list of errors is empty afterwards.
fn reason() -> String {
    // SAFETY: the text is one of the library's own constants, or null.
    unsafe {
        let text = lc::ERR_reason_error_string(lc::ERR_peek_last_error());
        let text = if text.is_null() { String::new() } else { std::ffi::CStr::from_ptr(text).to_string_lossy().into_owned() };
        lc::ERR_clear_error();
        text
    }
}

/// `Ok` where the library answered 1; else its list of errors is emptied.
fn ok(answer: c_int) -> Option<()> {
    if answer == 1 {
        return Some(());
    }
    clear();
    None
}

/// Forget why the last call failed.
fn clear() {
    // SAFETY: no arguments; the list is this thread's own.
    unsafe { lc::ERR_clear_error() };
}

// ---- Digests ----

#[derive(Clone, Copy)]
struct Hash {
    md: *const lc::EVP_MD,
    nid: c_int,
    len: usize,
}

fn hash_named(name: &str) -> Done<Hash> {
    // SAFETY: these answer pointers to constants.
    let (md, nid, len) = unsafe {
        match name {
            "SHA-1" => (lc::EVP_sha1(), lc::NID_sha1, 20),
            "SHA-256" => (lc::EVP_sha256(), lc::NID_sha256, 32),
            "SHA-384" => (lc::EVP_sha384(), lc::NID_sha384, 48),
            "SHA-512" => (lc::EVP_sha512(), lc::NID_sha512, 64),
            "SHA-224" => (lc::EVP_sha224(), lc::NID_sha224, 28),
            "SHA-512/256" => (lc::EVP_sha512_256(), lc::NID_sha512_256, 32),
            "MD5" => (lc::EVP_md5(), lc::NID_md5, 16),
            _ => return Err(Fail("NotSupportedError", "Unrecognized or unimplemented digest algorithm requested.".into())),
        }
    };
    Ok(Hash { md, nid, len })
}

/// A digest that is given its input in pieces.
struct Hasher {
    ctx: Owned<lc::EVP_MD_CTX>,
    len: usize,
}

impl Hasher {
    fn new(hash: Hash) -> Done<Hasher> {
        // SAFETY: a new context, initialized with a digest that lives for ever.
        unsafe {
            let ctx = Owned::new(lc::EVP_MD_CTX_new(), lc::EVP_MD_CTX_free);
            let ctx = ctx.filter(|c| lc::EVP_DigestInit_ex(c.get(), hash.md, null_mut()) == 1).ok_or_else(|| operation_error("Digest failed."))?;
            Ok(Hasher { ctx, len: hash.len })
        }
    }

    /// Another that has seen the same.
    fn copy(&self) -> Done<Hasher> {
        // SAFETY: a new context, and one that is initialized.
        unsafe {
            let ctx = Owned::new(lc::EVP_MD_CTX_new(), lc::EVP_MD_CTX_free);
            let ctx = ctx.filter(|c| lc::EVP_MD_CTX_copy_ex(c.get(), self.ctx.get()) == 1).ok_or_else(|| operation_error("Digest failed."))?;
            Ok(Hasher { ctx, len: self.len })
        }
    }

    fn push(&mut self, data: &[u8]) -> Done<()> {
        // SAFETY: the context is initialized; `data` is as long as said.
        ok(unsafe { lc::EVP_DigestUpdate(self.ctx.get(), data.as_ptr().cast::<c_void>(), data.len()) }).ok_or_else(|| operation_error("Digest failed."))
    }

    fn finish(self) -> Done<Vec<u8>> {
        let mut out = vec![0u8; 64];
        // SAFETY: no digest is longer than 64 bytes.
        ok(unsafe { lc::EVP_DigestFinal_ex(self.ctx.get(), out.as_mut_ptr(), null_mut()) }).ok_or_else(|| operation_error("Digest failed."))?;
        out.truncate(self.len);
        Ok(out)
    }
}

fn digest(hash: Hash, data: &[u8]) -> Done<Vec<u8>> {
    let mut h = Hasher::new(hash)?;
    h.push(data)?;
    h.finish()
}

fn hmac(hash: Hash, key: &[u8], data: &[u8]) -> Done<Vec<u8>> {
    let mut out = vec![0u8; 64];
    let mut len = 0;
    // SAFETY: the lengths are those of the slices; no MAC is longer than 64 bytes.
    let p = unsafe { lc::HMAC(hash.md, key.as_ptr().cast(), key.len(), data.as_ptr(), data.len(), out.as_mut_ptr(), &mut len) };
    if p.is_null() {
        return Err(operation_error("HMAC failed."));
    }
    out.truncate(hash.len);
    Ok(out)
}

/// Whether two buffers are the same, in a time that does not say where they
/// are not. Buffers of different lengths are not.
fn equal(a: &[u8], b: &[u8]) -> bool {
    // SAFETY: both are `a.len()` long.
    a.len() == b.len() && unsafe { lc::CRYPTO_memcmp(a.as_ptr().cast(), b.as_ptr().cast(), a.len()) } == 0
}

// ---- Key derivation ----

fn pbkdf2(hash: Hash, password: &[u8], salt: &[u8], rounds: u32, len: usize) -> Done<Vec<u8>> {
    if rounds == 0 || len > MAX_KEY_DATA || u64::from(rounds) * len.div_ceil(hash.len) as u64 > MAX_PBKDF2 {
        return Err(Fail("NotSupportedError", format!("Pbkdf2 failed: {rounds} iterations for {len} bytes are not supported.")));
    }
    let mut out = vec![0u8; len];
    // SAFETY: the lengths are those of the slices.
    let answer = unsafe { lc::PKCS5_PBKDF2_HMAC(password.as_ptr().cast(), password.len(), salt.as_ptr(), salt.len(), rounds, hash.md, len, out.as_mut_ptr()) };
    ok(answer).ok_or_else(|| operation_error("PBKDF2 deriveBits failed."))?;
    Ok(out)
}

fn hkdf(hash: Hash, secret: &[u8], salt: &[u8], info: &[u8], len: usize) -> Done<Vec<u8>> {
    if len > 255 * hash.len {
        return Err(operation_error("HKDF deriveBits failed."));
    }
    let mut out = vec![0u8; len];
    // SAFETY: the lengths are those of the slices.
    let answer = unsafe { lc::HKDF(out.as_mut_ptr(), len, hash.md, secret.as_ptr(), secret.len(), salt.as_ptr(), salt.len(), info.as_ptr(), info.len()) };
    ok(answer).ok_or_else(|| operation_error("HKDF deriveBits failed."))?;
    Ok(out)
}

// ---- AES ----

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Ecb,
    Cbc,
    Ctr,
    Gcm,
}

fn aes_cipher(mode: Mode, key: &[u8]) -> Done<*const lc::EVP_CIPHER> {
    // SAFETY: these answer pointers to constants.
    unsafe {
        Ok(match (mode, key.len()) {
            (Mode::Ecb, 16) => lc::EVP_aes_128_ecb(),
            (Mode::Ecb, 24) => lc::EVP_aes_192_ecb(),
            (Mode::Ecb, 32) => lc::EVP_aes_256_ecb(),
            (Mode::Cbc, 16) => lc::EVP_aes_128_cbc(),
            (Mode::Cbc, 24) => lc::EVP_aes_192_cbc(),
            (Mode::Cbc, 32) => lc::EVP_aes_256_cbc(),
            (Mode::Ctr, 16) => lc::EVP_aes_128_ctr(),
            (Mode::Ctr, 24) => lc::EVP_aes_192_ctr(),
            (Mode::Ctr, 32) => lc::EVP_aes_256_ctr(),
            (Mode::Gcm, 16) => lc::EVP_aes_128_gcm(),
            (Mode::Gcm, 24) => lc::EVP_aes_192_gcm(),
            (Mode::Gcm, 32) => lc::EVP_aes_256_gcm(),
            _ => return data_error("AES keys are of 128, 192 or 256 bits."),
        })
    }
}

/// One message through AES in `mode`, padded with CBC. With GCM, `aad` is
/// authenticated as well and `tag` is what decrypting checks, or how many
/// bytes of it encrypting appends to its output. None where decrypting finds
/// that the message is not right.
fn aes(mode: Mode, encrypt: bool, key: &[u8], iv: &[u8], data: &[u8], aad: &[u8], tag: &mut [u8]) -> Done<Option<Vec<u8>>> {
    let cipher = aes_cipher(mode, key)?;
    let failed = || operation_error("AES operation failed.");
    let (iv_len, data_len, aad_len) = match (c_int::try_from(iv.len()), c_int::try_from(data.len()), c_int::try_from(aad.len())) {
        (Ok(iv), Ok(data), Ok(aad)) if data < c_int::MAX - 32 => (iv, data, aad),
        _ => return Err(operation_error("The data is too long.")),
    };
    if (mode == Mode::Gcm && (iv.is_empty() || tag.is_empty() || tag.len() > 16)) || (matches!(mode, Mode::Cbc | Mode::Ctr) && iv.len() != 16) {
        return Err(failed());
    }
    let tag_len = tag.len() as c_int;
    let mut out = vec![0u8; data.len() + 16];
    let (mut n, mut last) = (0, 0);
    // SAFETY: the context is the library's own and freed at the end; every
    // pointer goes with the length of its slice; the output holds the input
    // and one block more, which is the most any of the modes writes.
    unsafe {
        let ctx = Owned::new(lc::EVP_CIPHER_CTX_new(), lc::EVP_CIPHER_CTX_free).ok_or_else(failed)?;
        let (c, dir) = (ctx.get(), c_int::from(encrypt));
        ok(lc::EVP_CipherInit_ex(c, cipher, null_mut(), null(), null(), dir)).ok_or_else(failed)?;
        if mode == Mode::Gcm {
            ok(lc::EVP_CIPHER_CTX_ctrl(c, lc::EVP_CTRL_AEAD_SET_IVLEN, iv_len, null_mut())).ok_or_else(failed)?;
        }
        ok(lc::EVP_CipherInit_ex(c, null(), null_mut(), key.as_ptr(), iv.as_ptr(), dir)).ok_or_else(failed)?;
        if !aad.is_empty() {
            ok(lc::EVP_CipherUpdate(c, null_mut(), &mut n, aad.as_ptr(), aad_len)).ok_or_else(failed)?;
        }
        if mode == Mode::Gcm && !encrypt {
            ok(lc::EVP_CIPHER_CTX_ctrl(c, lc::EVP_CTRL_AEAD_SET_TAG, tag_len, tag.as_mut_ptr().cast())).ok_or_else(failed)?;
        }
        n = 0;
        if !data.is_empty() {
            ok(lc::EVP_CipherUpdate(c, out.as_mut_ptr(), &mut n, data.as_ptr(), data_len)).ok_or_else(failed)?;
        }
        if ok(lc::EVP_CipherFinal_ex(c, out.as_mut_ptr().add(n as usize), &mut last)).is_none() {
            return if encrypt { Err(failed()) } else { Ok(None) };
        }
        if mode == Mode::Gcm && encrypt {
            ok(lc::EVP_CIPHER_CTX_ctrl(c, lc::EVP_CTRL_AEAD_GET_TAG, tag_len, tag.as_mut_ptr().cast())).ok_or_else(failed)?;
        }
    }
    out.truncate((n + last) as usize);
    if encrypt {
        out.extend_from_slice(tag);
    }
    Ok(Some(out))
}

/// AES-CTR with a counter in the last `bits` bits of the block: it wraps
/// there, and the bits before it stay as they are.
fn aes_ctr(key: &[u8], counter: &[u8], bits: u32, data: &[u8]) -> Done<Vec<u8>> {
    let first: [u8; 16] = counter.try_into().map_err(|_| operation_error("Counter must have length of 16 bytes."))?;
    if !(1..=128).contains(&bits) {
        return Err(operation_error(format!("Invalid counter of {bits} bits length provided.")));
    }
    let run = |iv: &[u8; 16], part: &[u8]| Ok(aes(Mode::Ctr, true, key, iv, part, &[], &mut [])?.unwrap_or_default());
    if bits == 128 {
        return run(&first, data);
    }
    let block = u128::from_be_bytes(first);
    let mask = (1u128 << bits) - 1;
    let blocks = data.len().div_ceil(16) as u128;
    if blocks > mask + 1 {
        return Err(operation_error("Counter block values will repeat."));
    }
    // how many blocks there are before the counter starts again at zero
    let before = mask - (block & mask) + 1;
    if blocks <= before {
        return run(&first, data);
    }
    let (head, tail) = data.split_at(before as usize * 16);
    let mut out = run(&first, head)?;
    out.extend(run(&(block & !mask).to_be_bytes(), tail)?);
    Ok(out)
}

/// AES key wrap (RFC 3394). None where unwrapping finds it was not this key.
fn aes_kw(wrap: bool, key: &[u8], data: &[u8]) -> Done<Option<Vec<u8>>> {
    if !data.len().is_multiple_of(8) || data.len() < if wrap { 16 } else { 24 } || data.len() > MAX_KEY_DATA {
        return Err(operation_error("The key to wrap or unwrap has a wrong length."));
    }
    if !matches!(key.len(), 16 | 24 | 32) {
        return data_error("AES keys are of 128, 192 or 256 bits.");
    }
    let mut out = vec![0u8; if wrap { data.len() + 8 } else { data.len() - 8 }];
    // SAFETY: AES_KEY is plain numbers, set by the first call; the output is
    // as long as RFC 3394 makes it; no IV means the standard one.
    let n = unsafe {
        let mut schedule: lc::AES_KEY = std::mem::zeroed();
        let bits = key.len() as u32 * 8;
        if wrap {
            lc::AES_set_encrypt_key(key.as_ptr(), bits, &mut schedule);
            lc::AES_wrap_key(&schedule, null(), out.as_mut_ptr(), data.as_ptr(), data.len())
        } else {
            lc::AES_set_decrypt_key(key.as_ptr(), bits, &mut schedule);
            lc::AES_unwrap_key(&schedule, null(), out.as_mut_ptr(), data.as_ptr(), data.len())
        }
    };
    if n == out.len() as c_int {
        return Ok(Some(out));
    }
    clear();
    if wrap { Err(operation_error("AES-KW key wrapping failed.")) } else { Ok(None) }
}

// ---- Asymmetric keys ----

/// A key pair, or a public key alone. The object that holds it is the
/// script's CryptoKey's own (js/crypto.js) and freed with it.
#[derive(JsData)]
struct AsymmetricKey {
    pkey: Owned<lc::EVP_PKEY>,
}

/// A digest under way, for `crypto.DigestStream`.
#[derive(JsData)]
struct HasherObject {
    hasher: RefCell<Option<Hasher>>,
}

impl Finalize for AsymmetricKey {}
impl Finalize for HasherObject {}

// SAFETY: neither holds anything of the garbage collector's.
unsafe impl Trace for AsymmetricKey {
    boa_engine::gc::empty_trace!();
}
// SAFETY: as above.
unsafe impl Trace for HasherObject {
    boa_engine::gc::empty_trace!();
}

fn curve_nid(name: &str) -> Done<c_int> {
    Ok(match name {
        "P-256" => lc::NID_X9_62_prime256v1,
        "P-384" => lc::NID_secp384r1,
        "P-521" => lc::NID_secp521r1,
        _ => return Err(Fail("NotSupportedError", format!("Unrecognized or unimplemented EC curve \"{name}\" requested."))),
    })
}

fn okp_id(name: &str) -> c_int {
    if name == "X25519" { lc::EVP_PKEY_X25519 } else { lc::EVP_PKEY_ED25519 }
}

fn number(bytes: &[u8]) -> Done<Owned<lc::BIGNUM>> {
    if bytes.len() > MAX_KEY_DATA {
        return data_error("Invalid key data: too long.");
    }
    // SAFETY: the length is that of the slice.
    Owned::new(unsafe { lc::BN_bin2bn(bytes.as_ptr(), bytes.len(), null_mut()) }, lc::BN_free).ok_or_else(|| operation_error("out of memory"))
}

/// A number in big-endian bytes: `len` of them, or as many as it needs.
///
/// # Safety
/// `n` is a number of the library, or null (which answers None).
unsafe fn number_bytes(n: *const lc::BIGNUM, len: Option<usize>) -> Option<Vec<u8>> {
    if n.is_null() {
        return None;
    }
    let len = len.unwrap_or(lc::BN_num_bytes(n) as usize);
    let mut out = vec![0u8; len];
    ok(lc::BN_bn2bin_padded(out.as_mut_ptr(), len, n))?;
    Some(out)
}

/// What a function that writes DER writes.
fn der(write: impl FnOnce(*mut lc::CBB) -> c_int) -> Option<Vec<u8>> {
    // SAFETY: a CBB is zeroed, initialized, and then either finished, which
    // gives its buffer to us to free, or cleaned up.
    unsafe {
        let mut cbb: lc::CBB = std::mem::zeroed();
        lc::CBB_zero(&mut cbb);
        let (mut data, mut len) = (null_mut(), 0);
        let done = lc::CBB_init(&mut cbb, 256) == 1 && write(&mut cbb) == 1 && lc::CBB_finish(&mut cbb, &mut data, &mut len) == 1;
        if !done {
            lc::CBB_cleanup(&mut cbb);
            clear();
            return None;
        }
        let out = std::slice::from_raw_parts(data, len).to_vec();
        lc::OPENSSL_free(data.cast());
        Some(out)
    }
}

impl AsymmetricKey {
    fn from_pkey(pkey: *mut lc::EVP_PKEY) -> Option<AsymmetricKey> {
        Owned::new(pkey, lc::EVP_PKEY_free).map(|pkey| AsymmetricKey { pkey })
    }

    fn from_ec(key: Owned<lc::EC_KEY>) -> Done<AsymmetricKey> {
        // SAFETY: assigning gives the key to the new EVP_PKEY.
        unsafe {
            let out = Self::from_pkey(lc::EVP_PKEY_new()).ok_or_else(|| operation_error("out of memory"))?;
            ok(lc::EVP_PKEY_assign_EC_KEY(out.pkey.get(), key.get())).ok_or_else(|| operation_error("out of memory"))?;
            key.hand_over();
            Ok(out)
        }
    }

    fn from_rsa(key: Owned<lc::RSA>) -> Done<AsymmetricKey> {
        // SAFETY: as above.
        unsafe {
            let out = Self::from_pkey(lc::EVP_PKEY_new()).ok_or_else(|| operation_error("out of memory"))?;
            ok(lc::EVP_PKEY_assign_RSA(out.pkey.get(), key.get())).ok_or_else(|| operation_error("out of memory"))?;
            key.hand_over();
            Ok(out)
        }
    }

    fn id(&self) -> c_int {
        // SAFETY: the key is there.
        unsafe { lc::EVP_PKEY_id(self.pkey.get()) }
    }

    fn rsa(&self) -> Done<*mut lc::RSA> {
        // SAFETY: the RSA key lives as long as this one does.
        let rsa = unsafe { lc::EVP_PKEY_get0_RSA(self.pkey.get()) };
        if self.id() != lc::EVP_PKEY_RSA || rsa.is_null() { Err(operation_error("Not an RSA key.")) } else { Ok(rsa) }
    }

    fn ec(&self) -> Done<*mut lc::EC_KEY> {
        // SAFETY: the EC key lives as long as this one does.
        let ec = unsafe { lc::EVP_PKEY_get0_EC_KEY(self.pkey.get()) };
        if self.id() != lc::EVP_PKEY_EC || ec.is_null() { Err(operation_error("Not an EC key.")) } else { Ok(ec) }
    }

    /// The bytes of a coordinate, which are also those of a private key and
    /// of each half of a signature on the three curves there are.
    fn ec_len(&self) -> Done<usize> {
        // SAFETY: the group is the key's own.
        Ok(unsafe { lc::EC_GROUP_get_degree(lc::EC_KEY_get0_group(self.ec()?)) }.div_ceil(8) as usize)
    }

    /// The bits and the public exponent of an RSA key.
    fn rsa_info(&self) -> Done<(u32, Vec<u8>)> {
        let rsa = self.rsa()?;
        // SAFETY: the numbers are the key's own.
        unsafe { Ok((lc::RSA_bits(rsa), number_bytes(lc::RSA_get0_e(rsa), None).unwrap_or_default())) }
    }

    /// Whether an imported RSA key is one that is used here: the public
    /// exponents Cloudflare takes, and not longer than what is worked with.
    fn check_rsa(self) -> Done<AsymmetricKey> {
        let (bits, e) = self.rsa_info()?;
        if bits > MAX_RSA_IMPORT {
            return Err(operation_error(format!("RSA keys of more than {MAX_RSA_IMPORT} bits are not supported here (this one has {bits}).")));
        }
        if e != [3] && e != [1, 0, 1] {
            let e = e.iter().fold(0u64, |n, b| n << 8 | u64::from(*b));
            return Err(operation_error(format!("Imported RSA key has invalid publicExponent {e}.")));
        }
        Ok(self)
    }

    fn generate(kind: &str, param: &str) -> Done<AsymmetricKey> {
        let failed = || operation_error("Key generation failed.");
        // SAFETY: what is made is owned at once; the library fills it in.
        unsafe {
            match kind {
                "RSA" => {
                    let (bits, e) = param.split_once(',').and_then(|(b, e)| Some((b.parse::<u32>().ok()?, e.parse::<u32>().ok()?))).ok_or_else(failed)?;
                    if !(512..=MAX_RSA_GENERATE).contains(&bits) || !matches!(e, 3 | 65537) {
                        return Err(operation_error(format!("Can't generate key: an RSA key of {bits} bits with the exponent {e} is not supported.")));
                    }
                    if bits % 128 != 0 {
                        return Err(operation_error("Can't generate key: RSA key size is required to be a multiple of 128"));
                    }
                    let rsa = Owned::new(lc::RSA_new(), lc::RSA_free).ok_or_else(failed)?;
                    let e = number(&e.to_be_bytes())?;
                    ok(lc::RSA_generate_key_ex(rsa.get(), bits as c_int, e.get(), null_mut())).ok_or_else(|| operation_error("RSA operation failed."))?;
                    Self::from_rsa(rsa)
                }
                "EC" => {
                    let key = Owned::new(lc::EC_KEY_new_by_curve_name(curve_nid(param)?), lc::EC_KEY_free).ok_or_else(failed)?;
                    ok(lc::EC_KEY_generate_key(key.get())).ok_or_else(failed)?;
                    Self::from_ec(key)
                }
                _ => {
                    let ctx = Owned::new(lc::EVP_PKEY_CTX_new_id(okp_id(param), null_mut()), lc::EVP_PKEY_CTX_free).ok_or_else(failed)?;
                    let mut out = null_mut();
                    ok(lc::EVP_PKEY_keygen_init(ctx.get())).ok_or_else(failed)?;
                    ok(lc::EVP_PKEY_keygen(ctx.get(), &mut out)).ok_or_else(failed)?;
                    Self::from_pkey(out).ok_or_else(failed)
                }
            }
        }
    }

    /// A key in DER: SubjectPublicKeyInfo, or PKCS #8 for a private one.
    fn from_der(data: &[u8], private: bool) -> Done<AsymmetricKey> {
        let format = if private { "PKCS8" } else { "SPKI" };
        if data.len() > MAX_KEY_DATA {
            return data_error(format!("Invalid {format} input."));
        }
        // SAFETY: the reader is set to the slice, which outlives it.
        let (key, left) = unsafe {
            let mut cbs: lc::CBS = std::mem::zeroed();
            lc::CBS_init(&mut cbs, data.as_ptr(), data.len());
            let key = if private { lc::EVP_parse_private_key(&mut cbs) } else { lc::EVP_parse_public_key(&mut cbs) };
            (Self::from_pkey(key), lc::CBS_len(&cbs))
        };
        let key = key.filter(|k| k.id() != lc::EVP_PKEY_RSA_PSS);
        let Some(key) = key else {
            clear();
            return data_error(format!("Invalid {format} input."));
        };
        if left > 0 {
            return data_error(format!("Invalid {left} trailing bytes after {format} input."));
        }
        Ok(key)
    }

    /// A key of `kind` (as in a JWK's "kty"). `name` is the curve, or an RSA
    /// algorithm. `parts` is the one buffer of a format that is bytes, or the
    /// numbers of a JWK in the order of [`Self::numbers`].
    fn import(kind: &str, format: &str, name: &str, parts: &[Vec<u8>]) -> Done<AsymmetricKey> {
        let Some(first) = parts.first() else { return data_error("Invalid key data.") };
        let key = match format {
            "jwk" => return Self::from_numbers(kind, name, parts),
            "raw" if kind == "EC" => return Self::from_point(name, first),
            "raw" if kind == "OKP" => {
                if first.len() != 32 {
                    return data_error(format!("{name} raw keys must be exactly 32-bytes (provided {}).", first.len()));
                }
                return Self::from_okp_public(name, first);
            }
            "spki" | "pkcs8" => Self::from_der(first, format == "pkcs8")?,
            _ => return Err(Fail("NotSupportedError", format!("Unrecognized key import format \"{format}\"."))),
        };
        match kind {
            "RSA" if key.id() != lc::EVP_PKEY_RSA => data_error("Input was not an RSA key."),
            "RSA" => key.check_rsa(),
            "EC" if key.id() != lc::EVP_PKEY_EC => data_error("Input was not an EC key."),
            "EC" => {
                // SAFETY: the group is the key's own.
                let nid = unsafe { lc::EC_GROUP_get_curve_name(lc::EC_KEY_get0_group(key.ec()?)) };
                if nid != curve_nid(name)? {
                    return data_error(format!("\"algorithm.namedCurve\" \"{name}\" does not match the curve specified by the input key data."));
                }
                Ok(key)
            }
            _ if key.id() != okp_id(name) => data_error(format!("Input was not an {name} key.")),
            _ => Ok(key),
        }
    }

    fn from_okp_public(name: &str, bytes: &[u8]) -> Done<AsymmetricKey> {
        // SAFETY: the length is that of the slice.
        let key = unsafe { lc::EVP_PKEY_new_raw_public_key(okp_id(name), null_mut(), bytes.as_ptr(), bytes.len()) };
        Self::from_pkey(key).ok_or_else(|| Fail("DataError", format!("Invalid {name} public key: {}.", reason())))
    }

    /// A public key from a point as SEC 1 writes it, compressed or not.
    fn from_point(curve: &str, bytes: &[u8]) -> Done<AsymmetricKey> {
        if bytes.is_empty() {
            return data_error("Failed to import raw EC key data.");
        }
        // SAFETY: the point and the key are of the same group; setting copies the point.
        unsafe {
            let key = Owned::new(lc::EC_KEY_new_by_curve_name(curve_nid(curve)?), lc::EC_KEY_free).ok_or_else(|| operation_error("out of memory"))?;
            let group = lc::EC_KEY_get0_group(key.get());
            let point = Owned::new(lc::EC_POINT_new(group), lc::EC_POINT_free).ok_or_else(|| operation_error("out of memory"))?;
            let fine = lc::EC_POINT_oct2point(group, point.get(), bytes.as_ptr(), bytes.len(), null_mut()) == 1
                && lc::EC_KEY_set_public_key(key.get(), point.get()) == 1
                && lc::EC_KEY_check_key(key.get()) == 1;
            if !fine {
                let why = if reason() == "POINT_IS_NOT_ON_CURVE" { "Point is not on curve" } else { "Invalid point encoding" };
                return data_error(format!("Failed to import raw EC key data: {why}.."));
            }
            Self::from_ec(key)
        }
    }

    /// A key from the numbers of a JWK: `n e [d [p q dp dq qi]]` of an RSA
    /// key, `x y [d]` of an EC key, `x [d]` of the others.
    fn from_numbers(kind: &str, name: &str, parts: &[Vec<u8>]) -> Done<AsymmetricKey> {
        match (kind, parts) {
            ("RSA", _) => {
                let n = parts.iter().map(|p| number(p)).collect::<Done<Vec<_>>>()?;
                let p: Vec<*mut lc::BIGNUM> = n.iter().map(Owned::get).collect();
                // SAFETY: the library copies the numbers, and checks that they belong together.
                let rsa = unsafe {
                    match p[..] {
                        [n, e] => lc::RSA_new_public_key(n, e),
                        [n, e, d] => lc::RSA_new_private_key_no_crt(n, e, d),
                        [n, e, d, p, q, dp, dq, qi] => lc::RSA_new_private_key(n, e, d, p, q, dp, dq, qi),
                        _ => null_mut(),
                    }
                };
                match Owned::new(rsa, lc::RSA_free) {
                    Some(rsa) => Self::from_rsa(rsa)?.check_rsa(),
                    None => {
                        clear();
                        // (an exponent the library does not take is one Cloudflare names)
                        let e = parts.get(1).into_iter().flatten().fold(0u64, |n, b| n.saturating_mul(256).saturating_add(u64::from(*b)));
                        if e != 3 && e != 65537 {
                            return Err(operation_error(format!("Imported RSA key has invalid publicExponent {e}.")));
                        }
                        data_error("Invalid RSA key in JSON Web Key.")
                    }
                }
            }
            ("EC", [x, y] | [x, y, _]) => {
                // SAFETY: the library copies the numbers; it checks the point.
                unsafe {
                    let key = Owned::new(lc::EC_KEY_new_by_curve_name(curve_nid(name)?), lc::EC_KEY_free).ok_or_else(|| operation_error("out of memory"))?;
                    let (x, y) = (number(x)?, number(y)?);
                    if lc::EC_KEY_set_public_key_affine_coordinates(key.get(), x.get(), y.get()) != 1 {
                        reason();
                        return Err(operation_error("Invalid EC key; public key coordinates \"x\" and \"y\" are invalid: Point is not on curve.."));
                    }
                    if let Some(d) = parts.get(2) {
                        let d = number(d)?;
                        if lc::BN_is_zero(d.get()) == 1 || lc::EC_KEY_set_private_key(key.get(), d.get()) != 1 {
                            reason();
                            return Err(operation_error("Invalid EC key; private key component \"d\" is invalid."));
                        }
                    }
                    if ok(lc::EC_KEY_check_key(key.get())).is_none() {
                        return data_error("Invalid EC key in JSON Web Key.");
                    }
                    Self::from_ec(key)
                }
            }
            ("OKP", [x]) => Self::from_okp_public(name, x),
            ("OKP", [_, d]) => {
                // SAFETY: the length is that of the slice.
                let key = unsafe { lc::EVP_PKEY_new_raw_private_key(okp_id(name), null_mut(), d.as_ptr(), d.len()) };
                Self::from_pkey(key).ok_or_else(|| Fail("DataError", format!("Invalid {name} private key: {}.", reason())))
            }
            _ => data_error("Invalid key in JSON Web Key."),
        }
    }

    /// The numbers of a JWK, by name.
    fn numbers(&self, private: bool) -> Done<Vec<(&'static str, Vec<u8>)>> {
        let mut out = Vec::new();
        let failed = || operation_error("The key could not be exported.");
        // SAFETY: the numbers are the key's own, and null where it has none.
        unsafe {
            if let Ok(rsa) = self.rsa() {
                for (name, n) in [
                    ("d", lc::RSA_get0_d(rsa)),
                    ("n", lc::RSA_get0_n(rsa)),
                    ("e", lc::RSA_get0_e(rsa)),
                    ("p", lc::RSA_get0_p(rsa)),
                    ("q", lc::RSA_get0_q(rsa)),
                    ("dp", lc::RSA_get0_dmp1(rsa)),
                    ("dq", lc::RSA_get0_dmq1(rsa)),
                    ("qi", lc::RSA_get0_iqmp(rsa)),
                ] {
                    if private || matches!(name, "n" | "e") {
                        out.extend(number_bytes(n, None).map(|b| (name, b)));
                    }
                }
            } else if let Ok(ec) = self.ec() {
                let point = self.raw_public()?;
                let len = self.ec_len()?;
                out.push(("x", point[1..=len].to_vec()));
                out.push(("y", point[1 + len..].to_vec()));
                if private {
                    out.push(("d", number_bytes(lc::EC_KEY_get0_private_key(ec), Some(len)).ok_or_else(failed)?));
                }
            } else {
                out.push(("x", self.raw_public()?));
                if private {
                    let (mut d, mut len) = (vec![0u8; 32], 32);
                    ok(lc::EVP_PKEY_get_raw_private_key(self.pkey.get(), d.as_mut_ptr(), &mut len)).ok_or_else(failed)?;
                    out.push(("d", d));
                }
            }
        }
        Ok(out)
    }

    /// The public key as `raw` has it: a point, not compressed, or 32 bytes.
    fn raw_public(&self) -> Done<Vec<u8>> {
        let failed = || operation_error("The key could not be exported.");
        // SAFETY: the buffers are as long as said.
        unsafe {
            if let Ok(ec) = self.ec() {
                let mut out = vec![0u8; 1 + 2 * self.ec_len()?];
                let form = lc::point_conversion_form_t::POINT_CONVERSION_UNCOMPRESSED;
                let n = lc::EC_POINT_point2oct(lc::EC_KEY_get0_group(ec), lc::EC_KEY_get0_public_key(ec), form, out.as_mut_ptr(), out.len(), null_mut());
                if n != out.len() {
                    clear();
                    return Err(failed());
                }
                return Ok(out);
            }
            let (mut out, mut len) = (vec![0u8; 32], 32);
            ok(lc::EVP_PKEY_get_raw_public_key(self.pkey.get(), out.as_mut_ptr(), &mut len)).ok_or_else(failed)?;
            Ok(out)
        }
    }

    fn export_der(&self, private: bool) -> Done<Vec<u8>> {
        let key = self.pkey.get();
        // SAFETY: the key is there for as long as it is written.
        let out = der(|cbb| unsafe { if private { lc::EVP_marshal_private_key(cbb, key) } else { lc::EVP_marshal_public_key(cbb, key) } });
        out.ok_or_else(|| operation_error("The key could not be exported."))
    }

    /// Sign `data`: the digest of the message with `hash`, or with Ed25519
    /// the message itself.
    fn sign(&self, algorithm: &str, hash: &str, data: &[u8], salt: c_int) -> Done<Vec<u8>> {
        let failed = || operation_error("Signing failed.");
        // SAFETY: the pointers go with the lengths of their slices, and the
        // output of RSA is as long as its key.
        unsafe {
            match algorithm {
                "RSASSA-PKCS1-v1_5" | "RSA-PSS" => {
                    let (rsa, hash) = (self.rsa()?, digest_of(hash, data)?);
                    let mut out = vec![0u8; lc::RSA_size(rsa) as usize];
                    let mut len = out.len();
                    if algorithm == "RSA-PSS" {
                        if lc::RSA_sign_pss_mgf1(rsa, &mut len, out.as_mut_ptr(), out.len(), data.as_ptr(), data.len(), hash.md, hash.md, salt) != 1 {
                            let why = reason();
                            return Err(operation_error(if why.contains("TOO_LARGE") || why.contains("TOO_SMALL") { "key too small for signing with given digest and salt length" } else { "Signing failed." }));
                        }
                    } else {
                        let mut n = 0;
                        if lc::RSA_sign(hash.nid, data.as_ptr(), data.len(), out.as_mut_ptr(), &mut n, rsa) != 1 {
                            return Err(operation_error(if reason() == "DIGEST_TOO_BIG_FOR_RSA_KEY" { "key too small for signing with given digest" } else { "Signing failed." }));
                        }
                        len = n as usize;
                    }
                    out.truncate(len);
                    Ok(out)
                }
                "ECDSA" => {
                    let (ec, len) = (self.ec()?, self.ec_len()?);
                    digest_of(hash, data)?;
                    let Some(sig) = Owned::new(lc::ECDSA_do_sign(data.as_ptr(), data.len(), ec), lc::ECDSA_SIG_free) else {
                        reason();
                        return Err(failed());
                    };
                    let mut out = number_bytes(lc::ECDSA_SIG_get0_r(sig.get()), Some(len)).ok_or_else(failed)?;
                    out.extend(number_bytes(lc::ECDSA_SIG_get0_s(sig.get()), Some(len)).ok_or_else(failed)?);
                    Ok(out)
                }
                _ if self.id() == lc::EVP_PKEY_ED25519 => {
                    let ctx = Owned::new(lc::EVP_MD_CTX_new(), lc::EVP_MD_CTX_free).ok_or_else(failed)?;
                    let (mut out, mut len) = (vec![0u8; 64], 64);
                    ok(lc::EVP_DigestSignInit(ctx.get(), null_mut(), null(), null_mut(), self.pkey.get())).ok_or_else(failed)?;
                    ok(lc::EVP_DigestSign(ctx.get(), out.as_mut_ptr(), &mut len, data.as_ptr(), data.len())).ok_or_else(failed)?;
                    Ok(out)
                }
                _ => Err(failed()),
            }
        }
    }

    /// Whether `sig` is a signature of `data` (as in [`Self::sign`]).
    fn verify(&self, algorithm: &str, hash: &str, data: &[u8], salt: c_int, sig: &[u8]) -> Done<bool> {
        let failed = || operation_error("Verifying failed.");
        // SAFETY: the pointers go with the lengths of their slices.
        let answer = unsafe {
            match algorithm {
                "RSASSA-PKCS1-v1_5" => {
                    let (rsa, hash) = (self.rsa()?, digest_of(hash, data)?);
                    lc::RSA_verify(hash.nid, data.as_ptr(), data.len(), sig.as_ptr(), sig.len(), rsa)
                }
                "RSA-PSS" => {
                    let (rsa, hash) = (self.rsa()?, digest_of(hash, data)?);
                    lc::RSA_verify_pss_mgf1(rsa, data.as_ptr(), data.len(), hash.md, hash.md, salt, sig.as_ptr(), sig.len())
                }
                "ECDSA" => {
                    let (ec, len) = (self.ec()?, self.ec_len()?);
                    digest_of(hash, data)?;
                    if sig.len() != 2 * len {
                        return Ok(false);
                    }
                    let (r, s) = (number(&sig[..len])?, number(&sig[len..])?);
                    let both = Owned::new(lc::ECDSA_SIG_new(), lc::ECDSA_SIG_free).ok_or_else(failed)?;
                    ok(lc::ECDSA_SIG_set0(both.get(), r.get(), s.get())).ok_or_else(failed)?;
                    r.hand_over();
                    s.hand_over();
                    lc::ECDSA_do_verify(data.as_ptr(), data.len(), both.get(), ec)
                }
                _ if self.id() == lc::EVP_PKEY_ED25519 => {
                    let ctx = Owned::new(lc::EVP_MD_CTX_new(), lc::EVP_MD_CTX_free).ok_or_else(failed)?;
                    ok(lc::EVP_DigestVerifyInit(ctx.get(), null_mut(), null(), null_mut(), self.pkey.get())).ok_or_else(failed)?;
                    lc::EVP_DigestVerify(ctx.get(), sig.as_ptr(), sig.len(), data.as_ptr(), data.len())
                }
                _ => return Err(failed()),
            }
        };
        Ok(ok(answer).is_some())
    }

    fn oaep(&self, encrypt: bool, hash: Hash, data: &[u8], label: &[u8]) -> Done<Vec<u8>> {
        let failed = || operation_error("RSA-OAEP failed encrypt/decrypt.");
        // SAFETY: the pointers go with the lengths of their slices; the output
        // is as long as the key; the copy of the label is the context's once
        // it is set, and freed here if it is not.
        unsafe {
            let mut out = vec![0u8; lc::RSA_size(self.rsa()?) as usize];
            let mut len = out.len();
            let ctx = Owned::new(lc::EVP_PKEY_CTX_new(self.pkey.get(), null_mut()), lc::EVP_PKEY_CTX_free).ok_or_else(failed)?;
            let c = ctx.get();
            ok(if encrypt { lc::EVP_PKEY_encrypt_init(c) } else { lc::EVP_PKEY_decrypt_init(c) }).ok_or_else(failed)?;
            ok(lc::EVP_PKEY_CTX_set_rsa_padding(c, lc::RSA_PKCS1_OAEP_PADDING)).ok_or_else(failed)?;
            ok(lc::EVP_PKEY_CTX_set_rsa_oaep_md(c, hash.md)).ok_or_else(failed)?;
            ok(lc::EVP_PKEY_CTX_set_rsa_mgf1_md(c, hash.md)).ok_or_else(failed)?;
            if !label.is_empty() {
                let copy = lc::OPENSSL_memdup(label.as_ptr().cast(), label.len());
                if copy.is_null() || lc::EVP_PKEY_CTX_set0_rsa_oaep_label(c, copy.cast(), label.len()) != 1 {
                    lc::OPENSSL_free(copy);
                    clear();
                    return Err(failed());
                }
            }
            let run = if encrypt { lc::EVP_PKEY_encrypt } else { lc::EVP_PKEY_decrypt };
            ok(run(c, out.as_mut_ptr(), &mut len, data.as_ptr(), data.len())).ok_or_else(failed)?;
            out.truncate(len);
            Ok(out)
        }
    }

    /// The secret this private key and another's public key have in common.
    fn agree(&self, peer: &AsymmetricKey) -> Done<Vec<u8>> {
        let failed = || operation_error("Failed to derive the shared secret.");
        if self.id() != peer.id() || !matches!(self.id(), lc::EVP_PKEY_EC | lc::EVP_PKEY_X25519) {
            return Err(failed());
        }
        // SAFETY: the output is longer than any of the secrets; both keys
        // live longer than the context.
        unsafe {
            let ctx = Owned::new(lc::EVP_PKEY_CTX_new(self.pkey.get(), null_mut()), lc::EVP_PKEY_CTX_free).ok_or_else(failed)?;
            ok(lc::EVP_PKEY_derive_init(ctx.get())).ok_or_else(failed)?;
            ok(lc::EVP_PKEY_derive_set_peer(ctx.get(), peer.pkey.get())).ok_or_else(failed)?;
            let (mut out, mut len) = (vec![0u8; 66], 66);
            if lc::EVP_PKEY_derive(ctx.get(), out.as_mut_ptr(), &mut len) != 1 {
                let why = reason();
                return Err(operation_error(if self.id() == lc::EVP_PKEY_X25519 { format!("Failed to derive EDDH key: public key routines {why}.") } else { "Failed to derive the shared secret.".into() }));
            }
            out.truncate(len);
            Ok(out)
        }
    }
}

/// The hash, if `digest` is as long as one of it.
fn digest_of(name: &str, digest: &[u8]) -> Done<Hash> {
    let hash = hash_named(name)?;
    if hash.len != digest.len() { Err(operation_error("Not a digest.")) } else { Ok(hash) }
}

// ---- What js/crypto.js calls ----

fn text_arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<String> {
    Ok(string_arg(args, i, ctx)?.to_std_string_lossy())
}

fn hash_arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<Hash> {
    Ok(hash_named(&text_arg(args, i, ctx)?)?)
}

fn number_arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<u32> {
    args.get(i).cloned().unwrap_or_default().to_u32(ctx)
}

fn flag_arg(args: &[JsValue], i: usize) -> bool {
    args.get(i).is_some_and(JsValue::to_boolean)
}

fn with_key<T>(args: &[JsValue], i: usize, f: impl FnOnce(&AsymmetricKey) -> Done<T>) -> JsResult<T> {
    let object = args.get(i).and_then(JsValue::as_object).ok_or_else(|| throw("expected a key"))?;
    let key = object.downcast_ref::<AsymmetricKey>().ok_or_else(|| throw("expected a key"))?;
    Ok(f(&key)?)
}

/// `__cryptoRandom(length)`: that many random bytes, at most 64 KiB.
pub fn host_crypto_random(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let len = number_arg(args, 0, ctx)? as usize;
    if len > 65536 {
        return Err(Fail("QuotaExceededError", "at most 64 KiB of random bytes at a time".into()).into());
    }
    let mut out = vec![0u8; len];
    // SAFETY: the length is that of the buffer.
    ok(unsafe { lc::RAND_bytes(out.as_mut_ptr(), len) }).ok_or_else(|| throw("no random bytes"))?;
    array_buffer(&out, ctx)
}

/// `__cryptoUuid()`: a random UUID (version 4).
pub fn host_crypto_uuid(_: &JsValue, _: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    Ok(JsString::from(uuid::Uuid::new_v4().to_string()).into())
}

/// `__cryptoDigest(hash, data)`.
pub fn host_crypto_digest(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let out = digest(hash_arg(args, 0, ctx)?, &buffer_arg(args, 1)?)?;
    array_buffer(&out, ctx)
}

/// `__cryptoHasher(hash)`: a digest to be given its input in pieces.
pub fn host_crypto_hasher(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let hasher = RefCell::new(Some(Hasher::new(hash_arg(args, 0, ctx)?)?));
    Ok(JsObject::from_proto_and_data(None, HasherObject { hasher }).into())
}

fn with_hasher<T>(args: &[JsValue], f: impl FnOnce(&mut Option<Hasher>) -> JsResult<T>) -> JsResult<T> {
    let object = args.first().and_then(JsValue::as_object).ok_or_else(|| throw("expected a digest"))?;
    let hasher = object.downcast_ref::<HasherObject>().ok_or_else(|| throw("expected a digest"))?;
    let mut hasher = hasher.hasher.borrow_mut();
    f(&mut hasher)
}

/// `__cryptoHasherPush(hasher, data)`.
pub fn host_crypto_hasher_push(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let data = buffer_arg(args, 1)?;
    with_hasher(args, |h| Ok(h.as_mut().ok_or_else(|| throw("the digest is done"))?.push(&data)?))?;
    Ok(JsValue::undefined())
}

/// `__cryptoHasherCopy(hasher)`: another that has seen the same.
pub fn host_crypto_hasher_copy(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let copy = with_hasher(args, |h| Ok(h.as_ref().ok_or_else(|| throw("the digest is done"))?.copy()?))?;
    Ok(JsObject::from_proto_and_data(None, HasherObject { hasher: RefCell::new(Some(copy)) }).into())
}

/// `__cryptoHasherEnd(hasher)`: the digest.
pub fn host_crypto_hasher_end(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let out = with_hasher(args, |h| Ok(h.take().ok_or_else(|| throw("the digest is done"))?.finish()?))?;
    array_buffer(&out, ctx)
}

/// `__cryptoHmac(hash, key, data)`.
pub fn host_crypto_hmac(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let out = hmac(hash_arg(args, 0, ctx)?, &buffer_arg(args, 1)?, &buffer_arg(args, 2)?)?;
    array_buffer(&out, ctx)
}

/// `__cryptoEqual(a, b)`: whether they are the same, see [`equal`].
pub fn host_crypto_equal(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    Ok(equal(&buffer_arg(args, 0)?, &buffer_arg(args, 1)?).into())
}

/// The most memory scrypt may be given (`maxmem`; Node's own word is 32 MiB),
/// and the most work: some seconds of it.
const MAX_SCRYPT_MEMORY: usize = 160 << 20;
const MAX_SCRYPT: u64 = 1 << 23;

/// scrypt of cost `[n, r, p]` in `memory` bytes at most.
fn scrypt(password: &[u8], salt: &[u8], [n, r, p]: [u32; 3], len: usize, memory: usize) -> Done<Vec<u8>> {
    if len > MAX_KEY_DATA || u64::from(n).saturating_mul(r.into()).saturating_mul(p.into()) > MAX_SCRYPT {
        return Err(operation_error("Invalid scrypt params"));
    }
    let mut out = vec![0u8; len];
    // (what it works in is the node's memory, and not counted as the script's)
    let needs = (u64::from(n) + u64::from(p)).saturating_mul(r.into()).saturating_mul(128).min(memory.min(MAX_SCRYPT_MEMORY) as u64);
    let room = super::room::Reading::new(&super::running());
    if !room.more_now(needs as usize) {
        return Err(operation_error("the node has no memory left for scrypt"));
    }
    // SAFETY: the pointers go with the lengths of their slices.
    let done = unsafe { lc::EVP_PBE_scrypt(password.as_ptr().cast(), password.len(), salt.as_ptr(), salt.len(), n.into(), r.into(), p.into(), memory.min(MAX_SCRYPT_MEMORY), out.as_mut_ptr(), out.len()) };
    ok(done).ok_or_else(|| operation_error("Invalid scrypt params"))?;
    Ok(out)
}

/// `__cryptoCipher(mode, encrypt, key, iv, data, bits, aad)`: AES. `bits` is
/// the length of a GCM tag, or of a CTR counter; only GCM has `aad`.
pub fn host_crypto_cipher(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let mode = text_arg(args, 0, ctx)?;
    let encrypt = flag_arg(args, 1);
    let (key, iv, data, bits) = (buffer_arg(args, 2)?, buffer_arg(args, 3)?, buffer_arg(args, 4)?, number_arg(args, 5, ctx)?);
    let undone = |len: usize, out: usize| {
        operation_error(format!(
            "Decryption failed. This could be due to a ciphertext authentication failure, bad padding, incorrect CryptoKey, or another algorithm-specific reason. Input length was {len}, output length expected to be {out} for AES-{mode}"
        ))
    };
    let out = match mode.as_str() {
        "CTR" => aes_ctr(&key, &iv, bits, &data)?,
        "ECB" => aes(Mode::Ecb, encrypt, &key, &[], &data, &[], &mut [])?.ok_or_else(|| undone(data.len(), data.len()))?,
        "CBC" => aes(Mode::Cbc, encrypt, &key, &iv, &data, &[], &mut [])?.ok_or_else(|| undone(data.len(), (data.len() / 16).saturating_sub(1) * 16))?,
        "KW" => aes_kw(encrypt, &key, &data)?.ok_or_else(|| operation_error("AES-KW key unwrapping failed."))?,
        "GCM" => {
            let aad = buffer_arg(args, 6)?;
            if !(32..=128).contains(&bits) || bits % 8 != 0 {
                return Err(operation_error(format!("Invalid AES-GCM tag length {bits}.")).into());
            }
            let n = bits as usize / 8;
            if encrypt {
                aes(Mode::Gcm, true, &key, &iv, &data, &aad, &mut vec![0u8; n])?.unwrap_or_default()
            } else {
                let at = data.len().checked_sub(n).ok_or_else(|| undone(data.len(), 0))?;
                let (body, tag) = data.split_at(at);
                aes(Mode::Gcm, false, &key, &iv, body, &aad, &mut tag.to_vec())?.ok_or_else(|| undone(at, at))?
            }
        }
        _ => return Err(throw("unknown cipher")),
    };
    array_buffer(&out, ctx)
}

/// `__cryptoKdf("PBKDF2", hash, password, salt, iterations, bytes)` or
/// `__cryptoKdf("HKDF", hash, secret, salt, info, bytes)` or
/// `__cryptoKdf("scrypt", any hash, password, salt, N, bytes, r, p, memory)`.
pub fn host_crypto_kdf(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let name = text_arg(args, 0, ctx)?;
    let hash = hash_arg(args, 1, ctx)?;
    // (this takes long by itself, and a script may do it again and again)
    ctx.look_at_watch()?;
    let (key, salt, len) = (buffer_arg(args, 2)?, buffer_arg(args, 3)?, number_arg(args, 5, ctx)? as usize);
    let out = if name == "scrypt" { scrypt(&key, &salt, [number_arg(args, 4, ctx)?, number_arg(args, 6, ctx)?, number_arg(args, 7, ctx)?], len, number_arg(args, 8, ctx)? as usize)? } else if name == "PBKDF2" { pbkdf2(hash, &key, &salt, number_arg(args, 4, ctx)?, len)? } else { hkdf(hash, &key, &salt, &buffer_arg(args, 4)?, len)? };
    array_buffer(&out, ctx)
}

/// `__cryptoKeyImport(kind, format, name, ...parts)`, see
/// [`AsymmetricKey::import`].
pub fn host_crypto_key_import(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (kind, format, name) = (text_arg(args, 0, ctx)?, text_arg(args, 1, ctx)?, text_arg(args, 2, ctx)?);
    let parts = (3..args.len().min(11)).map(|i| buffer_arg(args, i)).collect::<JsResult<Vec<_>>>()?;
    let key = AsymmetricKey::import(&kind, &format, &name, &parts)?;
    Ok(JsObject::from_proto_and_data(None, key).into())
}

/// `__cryptoKeyGenerate(kind, param)`: `param` is the curve, or `bits,exponent`.
pub fn host_crypto_key_generate(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    ctx.look_at_watch()?;
    let key = AsymmetricKey::generate(&text_arg(args, 0, ctx)?, &text_arg(args, 1, ctx)?)?;
    Ok(JsObject::from_proto_and_data(None, key).into())
}

/// `__cryptoKeyInfo(key)`: `[bits, exponent]` of an RSA key, in JSON.
pub fn host_crypto_key_info(_: &JsValue, args: &[JsValue], _: &mut Context) -> JsResult<JsValue> {
    let (bits, e) = with_key(args, 0, AsymmetricKey::rsa_info)?;
    Ok(JsString::from(serde_json::json!([bits, B64U.encode(e)]).to_string()).into())
}

/// `__cryptoKeyExport(key, format)`: the bytes, or for `jwk-public` and
/// `jwk-private` the numbers of the JWK, in JSON.
pub fn host_crypto_key_export(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let format = text_arg(args, 1, ctx)?;
    let out = match format.as_str() {
        "raw" => with_key(args, 0, AsymmetricKey::raw_public)?,
        "spki" | "pkcs8" => with_key(args, 0, |k| k.export_der(format == "pkcs8"))?,
        "jwk-public" | "jwk-private" => {
            let numbers = with_key(args, 0, |k| k.numbers(format == "jwk-private"))?;
            let members: Vec<String> = numbers.iter().map(|(name, n)| format!("\"{name}\":\"{}\"", B64U.encode(n))).collect();
            return Ok(JsString::from(format!("{{{}}}", members.join(","))).into());
        }
        _ => return Err(throw("unknown format")),
    };
    array_buffer(&out, ctx)
}

/// `__cryptoKeySign(key, algorithm, hash, data, salt)`, see
/// [`AsymmetricKey::sign`].
pub fn host_crypto_key_sign(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (algorithm, hash, data) = (text_arg(args, 1, ctx)?, text_arg(args, 2, ctx)?, buffer_arg(args, 3)?);
    let salt = salt_arg(args, 4, ctx)?;
    let out = with_key(args, 0, |k| k.sign(&algorithm, &hash, &data, salt))?;
    array_buffer(&out, ctx)
}

/// `__cryptoKeyVerify(key, algorithm, hash, data, salt, signature)`.
pub fn host_crypto_key_verify(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (algorithm, hash, data) = (text_arg(args, 1, ctx)?, text_arg(args, 2, ctx)?, buffer_arg(args, 3)?);
    let (salt, sig) = (salt_arg(args, 4, ctx)?, buffer_arg(args, 5)?);
    Ok(with_key(args, 0, |k| k.verify(&algorithm, &hash, &data, salt, &sig))?.into())
}

/// The length of a salt: never one of the negative numbers that mean
/// something else to the library.
fn salt_arg(args: &[JsValue], i: usize, ctx: &mut Context) -> JsResult<c_int> {
    Ok(c_int::try_from(number_arg(args, i, ctx)?).unwrap_or(c_int::MAX))
}

/// `__cryptoOaep(key, encrypt, hash, data, label)`.
pub fn host_crypto_oaep(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let (hash, data, label) = (hash_arg(args, 2, ctx)?, buffer_arg(args, 3)?, buffer_arg(args, 4)?);
    let out = with_key(args, 0, |k| k.oaep(flag_arg(args, 1), hash, &data, &label))?;
    array_buffer(&out, ctx)
}

/// `__cryptoAgree(key, peer)`: the shared secret of ECDH or X25519.
pub fn host_crypto_agree(_: &JsValue, args: &[JsValue], ctx: &mut Context) -> JsResult<JsValue> {
    let peer = args.get(1).and_then(JsValue::as_object).ok_or_else(|| throw("expected a key"))?;
    let peer = peer.downcast_ref::<AsymmetricKey>().ok_or_else(|| throw("expected a key"))?;
    let out = with_key(args, 0, |k| k.agree(&peer))?;
    array_buffer(&out, ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn un(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn hash(name: &str) -> Hash {
        hash_named(name).unwrap()
    }

    #[test]
    fn digests_and_macs() {
        let all = |name: &str| hex(&digest(hash(name), b"abc").unwrap());
        assert_eq!(all("SHA-1"), "a9993e364706816aba3e25717850c26c9cd0d89d");
        assert_eq!(all("SHA-256"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(all("SHA-384").starts_with("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"));
        assert!(all("SHA-512").starts_with("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea2"));
        assert_eq!(all("MD5"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(hash_named("SHA-9").err().unwrap().0, "NotSupportedError");
        // RFC 4231, test case 2
        assert_eq!(hex(&hmac(hash("SHA-256"), b"Jefe", b"what do ya want for nothing?").unwrap()), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        assert!(equal(b"ab", b"ab") && equal(b"", b"") && !equal(b"ab", b"ac") && !equal(b"ab", b"abc"));
    }

    #[test]
    fn key_derivation() {
        // RFC 5869, A.1 and A.4
        let (salt, info) = (un("000102030405060708090a0b0c"), un("f0f1f2f3f4f5f6f7f8f9"));
        assert_eq!(
            hex(&hkdf(hash("SHA-256"), &[0x0b; 22], &salt, &info, 42).unwrap()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        assert_eq!(
            hex(&hkdf(hash("SHA-1"), &[0x0b; 11], &salt, &info, 42).unwrap()),
            "085a01ea1b10f36933068b56efa5ad81a4f14b822f5b091568a9cdd4f155fda2c22e422478d305f3f896"
        );
        assert!(hkdf(hash("SHA-256"), b"x", b"", b"", 255 * 32).is_ok());
        assert!(hkdf(hash("SHA-256"), b"x", b"", b"", 255 * 32 + 1).is_err());
        // RFC 6070
        assert_eq!(hex(&pbkdf2(hash("SHA-1"), b"password", b"salt", 1, 20).unwrap()), "0c60c80f961f0e71f3a9b524af6012062fe037a6");
        assert_eq!(hex(&pbkdf2(hash("SHA-1"), b"password", b"salt", 4096, 20).unwrap()), "4b007901b765489abead49d926f721d065a429c1");
        assert!(pbkdf2(hash("SHA-1"), b"password", b"salt", 0, 20).is_err());
        assert_eq!(pbkdf2(hash("SHA-1"), b"password", b"salt", 10_000_001, 40).unwrap_err().0, "NotSupportedError");
    }

    #[test]
    fn aes_gcm_with_any_iv_and_tag() {
        // test case 6 of the GCM specification: an IV of 60 bytes
        let key = un("feffe9928665731c6d6a8f9467308308");
        let iv = un("9313225df88406e555909c5aff5269aa6a7a9538534f7da1e4c303d2a318a728c3c0c95156809539fcf0e2429a6b525416aedbf5a0de6a57a637b39b");
        let plain = un("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39");
        let aad = un("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let sealed = aes(Mode::Gcm, true, &key, &iv, &plain, &aad, &mut [0; 16]).unwrap().unwrap();
        assert_eq!(
            hex(&sealed),
            "8ce24998625615b603a033aca13fb894be9112a5c3a211a8ba262a3cca7e2ca701e4a9a4fba43c90ccdcb281d48c7c6fd62875d2aca417034c34aee5619cc5aefffe0bfa462af43c1699d050"
        );
        for tag in [4, 8, 12, 13, 14, 15, 16] {
            let (body, mut t) = (&sealed[..60], sealed[60..60 + tag].to_vec());
            assert_eq!(aes(Mode::Gcm, false, &key, &iv, body, &aad, &mut t).unwrap().unwrap(), plain);
            t[0] ^= 1;
            assert!(aes(Mode::Gcm, false, &key, &iv, body, &aad, &mut t).unwrap().is_none(), "a wrong tag of {tag} bytes");
        }
        // the empty message under an empty key, test case 1
        assert_eq!(hex(&aes(Mode::Gcm, true, &[0; 16], &[0; 12], b"", b"", &mut [0; 16]).unwrap().unwrap()), "58e2fccefa7e3061367f1d57a4e7455a");
        assert!(aes(Mode::Gcm, true, &[0; 17], &[0; 12], b"", b"", &mut [0; 16]).is_err());
        assert!(aes(Mode::Gcm, true, &[0; 16], b"", b"", b"", &mut [0; 16]).is_err());
    }

    #[test]
    fn aes_ctr_wraps_where_its_counter_ends() {
        // SP 800-38A, F.5.1
        let key = un("2b7e151628aed2a6abf7158809cf4f3c");
        let counter = un("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        let plain = un("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51");
        assert_eq!(hex(&aes_ctr(&key, &counter, 128, &plain).unwrap()), "874d6191b620e3261bef6864990db6ce9806f66b7970fdff8617187bb9fffdff");
        // the block a counter of that many bits gives, one by one
        let block = |c: u128| aes_ctr(&key, &c.to_be_bytes(), 128, &[0; 16]).unwrap();
        for (start, bits, next) in [(u128::MAX, 7, u128::MAX - 127), (u128::MAX, 64, u128::MAX << 64), (u128::MAX, 128, 0), (0xfe, 1, 0xff), (0xff, 1, 0xfe), (0xff, 8, 0), (0xff, 9, 0x100)] {
            let out = aes_ctr(&key, &start.to_be_bytes(), bits, &[0; 20]).unwrap();
            assert_eq!((&out[..16], &out[16..]), (&block(start)[..], &block(next)[..4]), "{start:x} of {bits} bits");
        }
        assert!(aes_ctr(&key, &counter, 1, &[0; 32]).is_ok());
        assert!(aes_ctr(&key, &counter, 1, &[0; 33]).is_err(), "no counter value is used twice");
        assert!(aes_ctr(&key, &counter, 0, b"").is_err() && aes_ctr(&key, &counter, 129, b"").is_err());
    }

    #[test]
    fn aes_cbc_and_key_wrap() {
        // SP 800-38A, F.2.1, with the block of padding behind it
        let (key, iv) = (un("2b7e151628aed2a6abf7158809cf4f3c"), un("000102030405060708090a0b0c0d0e0f"));
        let out = aes(Mode::Cbc, true, &key, &iv, &un("6bc1bee22e409f96e93d7e117393172a"), &[], &mut []).unwrap().unwrap();
        assert_eq!((hex(&out[..16]).as_str(), out.len()), ("7649abac8119b246cee98e9b12e9197d", 32));
        assert_eq!(aes(Mode::Cbc, false, &key, &iv, &out, &[], &mut []).unwrap().unwrap(), un("6bc1bee22e409f96e93d7e117393172a"));
        assert!(aes(Mode::Cbc, false, &key, &iv, &out[..16], &[], &mut []).unwrap().is_none(), "no padding there");
        // RFC 3394, 4.1 and 4.6
        for (kek, plain, wrapped) in [
            ("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff", "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
            (
                "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
                "00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f",
                "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
            ),
        ] {
            let (kek, mut wrapped) = (un(kek), un(wrapped));
            assert_eq!(aes_kw(true, &kek, &un(plain)).unwrap().unwrap(), wrapped);
            assert_eq!(aes_kw(false, &kek, &wrapped).unwrap().unwrap(), un(plain));
            wrapped[3] ^= 1;
            assert!(aes_kw(false, &kek, &wrapped).unwrap().is_none());
        }
        assert!(aes_kw(true, &key, &[0; 15]).is_err() && aes_kw(true, &key, &[0; 8]).is_err() && aes_kw(false, &key, &[0; 16]).is_err());
    }

    #[test]
    fn edwards_and_montgomery_curves() {
        // RFC 8032, 7.1, test 2
        let (seed, public) = (un("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"), un("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"));
        let key = AsymmetricKey::import("OKP", "jwk", "Ed25519", &[public.clone(), seed.clone()]).unwrap();
        let sig = key.sign("Ed25519", "", &[0x72], 0).unwrap();
        assert_eq!(hex(&sig), "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00");
        let public_key = AsymmetricKey::import("OKP", "raw", "Ed25519", std::slice::from_ref(&public)).unwrap();
        assert!(public_key.verify("Ed25519", "", &[0x72], 0, &sig).unwrap() && !public_key.verify("Ed25519", "", &[0x73], 0, &sig).unwrap());
        assert_eq!(key.numbers(true).unwrap(), [("x", public.clone()), ("d", seed.clone())]);
        let pkcs8 = key.export_der(true).unwrap();
        assert_eq!(hex(&pkcs8), format!("302e020100300506032b657004220420{}", hex(&seed)));
        assert_eq!(AsymmetricKey::import("OKP", "pkcs8", "Ed25519", std::slice::from_ref(&pkcs8)).unwrap().raw_public().unwrap(), public);
        assert!(AsymmetricKey::import("OKP", "pkcs8", "X25519", &[pkcs8]).is_err(), "a key of another curve");
        assert!(public_key.export_der(true).is_err() && public_key.sign("Ed25519", "", b"x", 0).is_err() && public_key.numbers(true).is_err());
        // RFC 7748, 6.1
        let bob = un("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
        let alice = AsymmetricKey::import("OKP", "raw", "X25519", &[un("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")]).unwrap();
        let bob = AsymmetricKey::import("OKP", "jwk", "X25519", &[vec![0; 32], bob]).unwrap();
        assert_eq!(hex(&bob.raw_public().unwrap()), "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
        assert_eq!(hex(&bob.agree(&alice).unwrap()), "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");
        let zero = AsymmetricKey::import("OKP", "raw", "X25519", &[vec![0; 32]]).unwrap();
        assert!(bob.agree(&zero).is_err() && bob.agree(&public_key).is_err());
    }

    #[test]
    fn elliptic_curves() {
        // RFC 6979, A.2.5: signatures of "sample" by a P-256 key
        let x = un("60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6");
        let y = un("7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299");
        let d = un("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
        let public = AsymmetricKey::import("EC", "jwk", "P-256", &[x.clone(), y.clone()]).unwrap();
        for (name, sig) in [
            ("SHA-1", "61340c88c3aaebeb4f6d667f672ca9759a6ccaa9fa8811313039ee4a35471d326d7f147dac089441bb2e2fe8f7a3fa264b9c475098fdcf6e00d7c996e1b8b7eb"),
            ("SHA-256", "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"),
            ("SHA-384", "0eafea039b20e9b42309fb1d89e213057cbf973dc0cfc8f129edddc800ef77194861f0491e6998b9455193e34e7b0d284ddd7149a74b95b9261f13abde940954"),
            ("SHA-512", "8496a60b5e9b47c825488827e0495b0e3fa109ec4568fd3f8d1097678eb97f002362ab1adbe2b8adf9cb9edab740ea6049c028114f2460f96554f61fae3302fe"),
        ] {
            let digest = digest(hash(name), b"sample").unwrap();
            assert!(public.verify("ECDSA", name, &digest, 0, &un(sig)).unwrap(), "{name}");
            assert!(!public.verify("ECDSA", name, &digest, 0, &un(sig)[..63]).unwrap() && !public.verify("ECDSA", name, &digest, 0, &[0; 64]).unwrap());
        }
        let key = AsymmetricKey::import("EC", "jwk", "P-256", &[x.clone(), y.clone(), d.clone()]).unwrap();
        assert_eq!(key.numbers(true).unwrap(), [("x", x.clone()), ("y", y.clone()), ("d", d.clone())]);
        // what does not belong together is no key
        let why = |parts: &[Vec<u8>]| AsymmetricKey::import("EC", "jwk", "P-256", parts).err().unwrap().1;
        assert!(why(&[y.clone(), x.clone()]).contains("not on curve"));
        assert!(why(&[x.clone(), y.clone(), vec![0; 32]]).contains("\"d\" is invalid"));
        assert_eq!(why(&[x.clone(), y.clone(), vec![5; 32]]), "Invalid EC key in JSON Web Key.");
        // every curve with every hash, through every format
        for (curve, len) in [("P-256", 32), ("P-384", 48), ("P-521", 66)] {
            let key = AsymmetricKey::generate("EC", curve).unwrap();
            let raw = key.raw_public().unwrap();
            let mut compressed = raw[..=len].to_vec();
            compressed[0] = 2 + (raw[2 * len] & 1);
            let private = AsymmetricKey::import("EC", "pkcs8", curve, &[key.export_der(true).unwrap()]).unwrap();
            for public in [("spki", key.export_der(false).unwrap()), ("raw", raw.clone()), ("raw", compressed)] {
                let public = AsymmetricKey::import("EC", public.0, curve, &[public.1]).unwrap();
                assert_eq!(public.raw_public().unwrap(), raw);
                for name in ["SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5"] {
                    let digest = digest(hash(name), b"x").unwrap();
                    let sig = private.sign("ECDSA", name, &digest, 0).unwrap();
                    assert_eq!(sig.len(), 2 * len);
                    assert!(public.verify("ECDSA", name, &digest, 0, &sig).unwrap(), "{curve} {name}");
                }
                assert!(public.export_der(true).is_err() && public.numbers(true).is_err(), "it has no private key");
            }
            let other = AsymmetricKey::generate("EC", curve).unwrap();
            assert_eq!(key.agree(&other).unwrap(), other.agree(&key).unwrap());
            assert_eq!(key.agree(&other).unwrap().len(), len);
        }
        assert!(AsymmetricKey::generate("EC", "P-256").unwrap().agree(&AsymmetricKey::generate("EC", "P-384").unwrap()).is_err());
    }

    #[test]
    fn rsa() {
        let key = AsymmetricKey::generate("RSA", "1024,65537").unwrap();
        assert_eq!(key.rsa_info().unwrap(), (1024, vec![1, 0, 1]));
        let public = AsymmetricKey::import("RSA", "spki", "RSA-PSS", &[key.export_der(false).unwrap()]).unwrap();
        assert_eq!(public.numbers(false).unwrap().iter().map(|(name, _)| *name).collect::<Vec<_>>(), ["n", "e"]);
        let numbers: std::collections::HashMap<&str, Vec<u8>> = std::collections::HashMap::from_iter(key.numbers(true).unwrap());
        let order: [Vec<u8>; 8] = ["n", "e", "d", "p", "q", "dp", "dq", "qi"].map(|name| numbers[name].clone());
        let whole = AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &order).unwrap();
        // (a key of only n, e and d works as well)
        let short = AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &order[..3]).unwrap();
        for name in ["SHA-1", "SHA-256", "SHA-384", "SHA-512", "MD5"] {
            let digest = digest(hash(name), b"x").unwrap();
            let sig = whole.sign("RSASSA-PKCS1-v1_5", name, &digest, 0).unwrap();
            assert_eq!(sig, short.sign("RSASSA-PKCS1-v1_5", name, &digest, 0).unwrap());
            assert!(public.verify("RSASSA-PKCS1-v1_5", name, &digest, 0, &sig).unwrap() && !public.verify("RSASSA-PKCS1-v1_5", name, &digest, 0, &sig[1..]).unwrap());
            for salt in [0, 1, 20, 32] {
                let sig = whole.sign("RSA-PSS", name, &digest, salt).unwrap();
                assert!(public.verify("RSA-PSS", name, &digest, salt, &sig).unwrap(), "{name} {salt}");
                assert!(!public.verify("RSA-PSS", name, &digest, salt + 1, &sig).unwrap(), "the length of the salt is checked");
            }
            assert!(whole.sign("RSA-PSS", name, &digest, 400).unwrap_err().1.starts_with("key too small"));
        }
        for name in ["SHA-1", "SHA-256", "SHA-384"] {
            for label in [&b""[..], b"label"] {
                let sealed = public.oaep(true, hash(name), b"hi", label).unwrap();
                assert_eq!(whole.oaep(false, hash(name), &sealed, label).unwrap(), b"hi");
                assert!(whole.oaep(false, hash(name), &sealed, b"other").is_err());
            }
        }
        assert!(public.sign("RSASSA-PKCS1-v1_5", "SHA-256", &[0; 32], 0).is_err() && public.export_der(true).is_err());
        assert!(whole.sign("RSASSA-PKCS1-v1_5", "SHA-256", &[0; 31], 0).is_err(), "what is signed is a digest");
        // what is not a key of this kind, or too long to work with
        let ec = AsymmetricKey::generate("EC", "P-256").unwrap().export_der(false).unwrap();
        assert_eq!(AsymmetricKey::import("RSA", "spki", "RSA-PSS", &[ec]).err().unwrap().1, "Input was not an RSA key.");
        let mut wrong = order.clone();
        wrong[3][0] ^= 1;
        assert!(AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &wrong).is_err());
        assert_eq!(AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &[order[0].clone(), vec![2]]).err().unwrap().1, "Imported RSA key has invalid publicExponent 2.");
        assert!(AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &[vec![0xff; 1025], vec![1, 0, 1]]).is_err());
        assert!(AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &[]).is_err() && AsymmetricKey::import("RSA", "jwk", "RSA-PSS", &order[..1]).is_err());
        assert!(AsymmetricKey::generate("RSA", "8192,65537").is_err() && AsymmetricKey::generate("RSA", "2048,5").is_err() && AsymmetricKey::generate("RSA", "").is_err());
        // DER that is not whole, or more than it
        let mut spki = key.export_der(false).unwrap();
        assert!(AsymmetricKey::from_der(&spki[..50], false).is_err() && AsymmetricKey::from_der(&spki, true).is_err() && AsymmetricKey::from_der(b"", false).is_err());
        spki.push(0);
        assert_eq!(AsymmetricKey::from_der(&spki, false).err().unwrap().1, "Invalid 1 trailing bytes after SPKI input.");
    }

    /// What a script gets to see of it: each check answers true.
    const SCRIPT: &str = r#"
        const S = crypto.subtle, enc = (s) => new TextEncoder().encode(s), F = (n, v = 1) => new Uint8Array(n).fill(v);
        const hex = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
        const fails = async (name, f) => { try { await f(); } catch (e) { return e.name === name && (name === "TypeError" || e instanceof DOMException) || e.name + ": " + e.message; } return "no error"; };
        const GCM = { name: "AES-GCM", iv: F(12) }, HM = { name: "HMAC", hash: "SHA-256" };
        const T = {
            async nothing_leaks() {
                const k = await S.importKey("raw", enc("secret"), HM, false, ["sign"]);
                const p = (await S.generateKey("Ed25519", false, ["sign", "verify"])).privateKey;
                const seen = JSON.stringify([k, p]) + Object.getOwnPropertyNames(k) + Object.getOwnPropertySymbols(p);
                return seen === '[{"usages":["sign"],"algorithm":{"name":"HMAC","hash":{"name":"SHA-256"},"length":48},"extractable":false,"type":"secret"},{"usages":["sign"],"algorithm":{"name":"Ed25519"},"extractable":false,"type":"private"}]usages,algorithm,extractable,type' || seen;
            },
            async not_changed_by_the_script() {
                const k = await S.importKey("raw", F(16), "AES-GCM", true, ["encrypt"]);
                k.usages.push("decrypt"); k.algorithm.name = "AES-CBC";
                return k.algorithm.name === "AES-GCM" && await fails("InvalidAccessError", () => S.decrypt(GCM, k, F(20)));
            },
            async copies_what_it_is_given() {
                const p = await S.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]), A = { name: "ECDSA", hash: "SHA-384" };
                const data = enc("abc"), signing = S.sign(A, p.privateKey, data);
                data[0] = 0;
                const sig = new Uint8Array(await signing), checking = S.verify(A, p.publicKey, sig, enc("abc"));
                sig[0] ^= 1;
                return await checking && !(await S.verify(A, p.publicKey, sig, enc("abc")));
            },
            async not_extractable() { return fails("InvalidAccessError", async () => S.exportKey("raw", await S.importKey("raw", F(16), "AES-GCM", false, ["encrypt"]))); },
            async wrong_usage() { return fails("InvalidAccessError", async () => S.verify("HMAC", await S.importKey("raw", F(16), HM, false, ["sign"]), F(32), F(1))); },
            async usage_of_another_kind() { return fails("SyntaxError", () => S.importKey("raw", F(16), HM, false, ["encrypt"])); },
            async no_usage() { return fails("SyntaxError", () => S.generateKey({ name: "AES-GCM", length: 128 }, false, [])); },
            async bad_key() { return fails("DataError", () => S.importKey("spki", F(91), { name: "ECDSA", namedCurve: "P-256" }, true, ["verify"])); },
            async bad_algorithm() { return fails("NotSupportedError", () => S.digest("SHA-9", F(1))); },
            async bad_ciphertext() { return fails("OperationError", async () => S.decrypt(GCM, await S.importKey("raw", F(16), "AES-GCM", false, ["decrypt"]), F(20))); },
            async no_key() { return fails("TypeError", () => S.sign("HMAC", {}, F(1))); },
            async rejects_and_does_not_throw() { return S.sign().catch((e) => e instanceof TypeError); },
            async too_much_work() {
                const k = await S.importKey("raw", enc("pw"), "PBKDF2", false, ["deriveBits"]), P = { name: "PBKDF2", salt: F(8), hash: "SHA-256" };
                return (await S.deriveBits({ ...P, iterations: 200000 }, k, 256)).byteLength === 32 && await fails("NotSupportedError", () => S.deriveBits({ ...P, iterations: 10000001 }, k, 256))
                    && await fails("OperationError", () => S.generateKey({ name: "RSA-PSS", modulusLength: 8192, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" }, true, ["sign"]));
            },
            async wraps_as_jwk() {
                const w = await S.importKey("raw", F(32), "AES-GCM", false, ["wrapKey", "unwrapKey"]);
                const p = await S.generateKey({ name: "RSA-PSS", modulusLength: 1024, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-1" }, true, ["sign", "verify"]);
                const k = await S.unwrapKey("jwk", await S.wrapKey("jwk", p.privateKey, w, GCM), w, GCM, { name: "RSA-PSS", hash: "SHA-1" }, false, ["sign"]);
                const A = { name: "RSA-PSS", saltLength: 7 };
                return !k.extractable && S.verify(A, p.publicKey, await S.sign(A, k, enc("x")), enc("x"));
            },
            async jwk_without_empty_members() {
                const p = await S.generateKey({ name: "ECDH", namedCurve: "P-521" }, true, ["deriveBits"]), j = await S.exportKey("jwk", p.publicKey);
                return Object.keys(j).join() === "kty,key_ops,ext,crv,x,y" && j.x.length === 88;
            },
            async digest_stream() {
                const d = new crypto.DigestStream("MD5"), w = d.getWriter();
                await w.write("a"); await w.write(enc("bc")); await w.close();
                return d instanceof WritableStream && d.bytesWritten === 3n && hex(await d.digest) === "900150983cd24fb0d6963f7d28e17f72";
            },
            async random() {
                return crypto.getRandomValues(new Uint16Array(32768)).some((x) => x > 255) && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(crypto.randomUUID())
                    && await fails("QuotaExceededError", () => crypto.getRandomValues(new Uint8Array(65537))) && await fails("TypeMismatchError", () => crypto.getRandomValues(new Float64Array(1)));
            },
            async tags() { return String(crypto) + S + (crypto instanceof Crypto) + (S instanceof SubtleCrypto) === "[object Crypto][object SubtleCrypto]truetrue" && await fails("TypeError", () => new CryptoKey()); },
        };
        export default { async fetch() {
            const wrong = {};
            for (const k in T) { let r; try { r = await T[k](); } catch (e) { r = "threw " + e.name + ": " + e.message; } if (r !== true) wrong[k] = r; }
            return Response.json({ checks: Object.keys(T).length, wrong });
        } };"#;

    fn answer(src: &str, cpu_ms: Option<u64>) -> (u16, String) {
        let dir = std::env::temp_dir().join(format!("fucf-crypto-{}", uuid::Uuid::new_v4().simple()));
        let store = std::sync::Arc::new(crate::store::Store::open(&dir.join("s.json"), vec![]).unwrap());
        let (cache, waf) = (crate::edge::cache::Cache::new(1 << 20), crate::edge::waf::Waf::new());
        let edge = std::sync::Arc::new(crate::edge::Edge::new(store.clone(), std::sync::Arc::new(cache), std::sync::Arc::new(waf), vec![]).unwrap());
        let script = super::super::WorkerScript { name: "crypto".into(), script: src.into(), ..Default::default() };
        let info = super::super::ReqInfo { method: "GET".into(), host: "crypto.example".into(), path: "/".into(), ..Default::default() };
        let rt = tokio::runtime::Runtime::new().unwrap();
        if let Some(ms) = cpu_ms {
            rt.block_on(store.set_worker_limits_async(move |l| l.changed(&serde_json::json!({ "admin_cpu_ms": ms })).map_err(crate::store::StoreError::Invalid))).unwrap();
        }
        let out = rt.block_on(async {
            match super::super::run(edge, store.snapshot(), std::sync::Arc::new(script), info, Default::default()).await {
                Ok(r) => (r.status().as_u16(), String::from_utf8_lossy(&http_body_util::BodyExt::collect(r.into_body()).await.unwrap().to_bytes()).into_owned()),
                Err(e) => (e.status, e.detail.to_string()),
            }
        });
        let _ = std::fs::remove_dir_all(dir);
        out
    }

    #[test]
    fn a_script_sees_webcrypto_as_cloudflare_has_it() {
        assert_eq!(answer(SCRIPT, None), (200, r#"{"checks":18,"wrong":{}}"#.into()));
    }

    /// Host work is not counted by the instruction: a script that starts a
    /// lot of it at once is stopped by the clock after the first pieces.
    #[test]
    fn a_loop_of_slow_work_is_stopped() {
        let start = std::time::Instant::now();
        let (status, _) = answer(
            r#"export default { async fetch() {
                const k = await crypto.subtle.importKey("raw", new Uint8Array(8), "PBKDF2", false, ["deriveBits"]);
                const all = [];
                for (let i = 0; i < 500; i++) all.push(crypto.subtle.deriveBits({ name: "PBKDF2", salt: new Uint8Array(8), iterations: 1000000, hash: "SHA-512" }, k, 512));
                await Promise.all(all);
                return new Response("done");
            } };"#,
            Some(50),
        );
        assert_eq!(status, 500);
        assert!(start.elapsed() < std::time::Duration::from_secs(60), "{:?}", start.elapsed());
    }
}
