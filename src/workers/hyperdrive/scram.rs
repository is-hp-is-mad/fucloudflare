//! The password exchanges of PostgreSQL: SCRAM-SHA-256 (RFC 5802 and
//! RFC 7677, the default since PostgreSQL 14) and the older MD5 one.
//!
//! SCRAM never sends the password: the client proves it knows it, and the
//! server proves it knows the salted form of it, which this client checks
//! before it takes the server's word that authentication succeeded. No
//! channel binding is offered (the GS2 header is `n,,`): that is what the
//! client says when it does not support it, so a server that offers
//! `SCRAM-SHA-256-PLUS` still accepts it.
//!
//! The password is used as it is: SASLprep (RFC 4013) is not applied. For
//! ASCII passwords, and for others already in NFKC form without the
//! characters SASLprep maps away, that gives the same bytes as libpq.
//!
//! Everything here is pure computation over byte strings, with ring for
//! PBKDF2, HMAC and SHA-256; the RFC 7677 example is a test vector.

use base64::Engine;
use ring::{digest, hmac, pbkdf2};
use std::num::NonZeroU32;

/// More iterations than any real server asks for (PostgreSQL's default is
/// 4096); a server asking for more is refused rather than computed for.
const MAX_ITERATIONS: u32 = 1_000_000;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// A SCRAM-SHA-256 exchange in progress, from the client's side.
pub struct Scram {
    client_first_bare: String,
    nonce: String,
    password: Vec<u8>,
    /// Set by [`Scram::client_final`]: the server signature to expect.
    expect: Option<Vec<u8>>,
}

/// Written out by hand so that the password never lands in a log line.
impl std::fmt::Debug for Scram {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scram").field("nonce", &self.nonce).field("password", &"<redacted>").finish()
    }
}

impl Scram {
    /// Start an exchange with a client nonce (printable, no comma). The
    /// user name is empty for PostgreSQL, which takes it from the startup
    /// message; the RFC's examples have one.
    pub fn new(user: &str, password: &str, nonce: &str) -> Scram {
        let user = user.replace('=', "=3D").replace(',', "=2C");
        Scram { client_first_bare: format!("n={user},r={nonce}"), nonce: nonce.to_string(), password: password.as_bytes().to_vec(), expect: None }
    }

    /// A random client nonce: 18 bytes in base64 (24 characters, no comma).
    pub fn random_nonce() -> Option<String> {
        use ring::rand::SecureRandom;
        let mut bytes = [0u8; 18];
        ring::rand::SystemRandom::new().fill(&mut bytes).ok()?;
        Some(b64(&bytes))
    }

    /// The `client-first-message`, for `SASLInitialResponse`.
    pub fn client_first(&self) -> Vec<u8> {
        format!("n,,{}", self.client_first_bare).into_bytes()
    }

    /// Answer the `server-first-message` with the `client-final-message`
    /// (the proof), for `SASLResponse`.
    pub fn client_final(&mut self, server_first: &[u8]) -> Result<Vec<u8>, String> {
        let server_first = std::str::from_utf8(server_first).map_err(|_| "the server's SCRAM message is not UTF-8".to_string())?;
        let (mut nonce, mut salt, mut iterations) = (None, None, None);
        for part in server_first.split(',') {
            match part.split_once('=') {
                Some(("r", v)) => nonce = Some(v),
                Some(("s", v)) => salt = Some(v),
                Some(("i", v)) => iterations = Some(v),
                Some(("m", _)) => return Err("the server asks for a SCRAM extension this client does not know".into()),
                _ => {}
            }
        }
        let nonce = nonce.ok_or("the server's SCRAM message has no nonce")?;
        // the server's nonce must extend ours, or this is not our exchange
        if !nonce.starts_with(&self.nonce) || nonce.len() == self.nonce.len() {
            return Err("the server's SCRAM nonce does not continue the client's".into());
        }
        let salt = base64::engine::general_purpose::STANDARD.decode(salt.ok_or("the server's SCRAM message has no salt")?).map_err(|_| "the server's SCRAM salt is not base64".to_string())?;
        let iterations: u32 = iterations.ok_or("the server's SCRAM message has no iteration count")?.parse().map_err(|_| "the server's SCRAM iteration count is not a number".to_string())?;
        let iterations = NonZeroU32::new(iterations).filter(|i| i.get() <= MAX_ITERATIONS).ok_or("the server's SCRAM iteration count is out of range")?;

        let mut salted = [0u8; 32];
        pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, iterations, &salt, &self.password, &mut salted);
        let salted_key = hmac::Key::new(hmac::HMAC_SHA256, &salted);
        let client_key = hmac::sign(&salted_key, b"Client Key");
        let stored_key = digest::digest(&digest::SHA256, client_key.as_ref());
        let without_proof = format!("c=biws,r={nonce}");
        let auth_message = format!("{},{server_first},{without_proof}", self.client_first_bare);
        let signature = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, stored_key.as_ref()), auth_message.as_bytes());
        let proof: Vec<u8> = client_key.as_ref().iter().zip(signature.as_ref()).map(|(a, b)| a ^ b).collect();
        let server_key = hmac::sign(&salted_key, b"Server Key");
        self.expect = Some(hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, server_key.as_ref()), auth_message.as_bytes()).as_ref().to_vec());
        Ok(format!("{without_proof},p={}", b64(&proof)).into_bytes())
    }

    /// Check the `server-final-message`: the server's signature, compared
    /// in constant time. Only after this may `AuthenticationOk` be believed.
    pub fn verify_server(&self, server_final: &[u8]) -> Result<(), String> {
        let expect = self.expect.as_ref().ok_or("the server ended SCRAM before the client's proof")?;
        let text = std::str::from_utf8(server_final).map_err(|_| "the server's SCRAM message is not UTF-8".to_string())?;
        if let Some(err) = text.strip_prefix("e=") {
            return Err(format!("the server refused the SCRAM proof: {}", err.chars().take(200).collect::<String>()));
        }
        let given = text.split(',').find_map(|p| p.strip_prefix("v=")).ok_or("the server's final SCRAM message has no signature")?;
        let given = base64::engine::general_purpose::STANDARD.decode(given).map_err(|_| "the server's SCRAM signature is not base64".to_string())?;
        if given.len() != expect.len() || !constant_time_eq(&given, expect) {
            return Err("the server's SCRAM signature is wrong: it does not know the password".into());
        }
        Ok(())
    }

    /// The `server-final-message` an honest server sends, for tests that
    /// play the server.
    #[cfg(test)]
    pub(crate) fn server_final(&self) -> Vec<u8> {
        format!("v={}", b64(self.expect.as_deref().unwrap_or_default())).into_bytes()
    }
}

/// Byte strings of equal length compared without an early exit.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The answer to `AuthenticationMD5Password`: `"md5"` followed by
/// `md5(md5(password + user) + salt)` in hex.
pub fn md5_password(user: &str, password: &str, salt: [u8; 4]) -> String {
    let inner = hex(&md5([password.as_bytes(), user.as_bytes()].concat().as_slice()));
    let mut outer = inner.into_bytes();
    outer.extend_from_slice(&salt);
    format!("md5{}", hex(&md5(&outer)))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// MD5 (RFC 1321), for the MD5 password exchange alone: ring has no MD5,
/// and the exchange needs nothing but the digest of short strings.
fn md5(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11,
        16, 23, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    // K[i] = floor(abs(sin(i + 1)) * 2^32)
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122,
        0xfd987193, 0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6,
        0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60,
        0xbebfbc70, 0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1, 0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bits = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bits.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let m: Vec<u32> = chunk.chunks_exact(4).map(|w| u32::from_le_bytes([w[0], w[1], w[2], w[3]])).collect();
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    for (i, w) in [a0, b0, c0, d0].iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 7677, section 3: user "user", password "pencil".
    #[test]
    fn the_rfc_7677_example_exchange_is_reproduced_byte_for_byte() {
        let mut s = Scram::new("user", "pencil", "rOprNGfwEbeRWgbNEkqO");
        assert_eq!(s.client_first(), b"n,,n=user,r=rOprNGfwEbeRWgbNEkqO".to_vec());
        let server_first = b"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
        let fin = s.client_final(server_first).unwrap();
        assert_eq!(
            String::from_utf8(fin).unwrap(),
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert_eq!(s.verify_server(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="), Ok(()));
    }

    #[test]
    fn a_server_that_does_not_know_the_password_is_caught() {
        let mut s = Scram::new("", "pencil", "rOprNGfwEbeRWgbNEkqO");
        s.client_final(b"r=rOprNGfwEbeRWgbNEkqOabc,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096").unwrap();
        assert!(s.verify_server(b"v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=").is_err());
        assert!(s.verify_server(b"v=AAAA").is_err());
        assert!(s.verify_server(b"e=invalid-proof").unwrap_err().contains("invalid-proof"));
        assert!(s.verify_server(b"x=1").is_err());
        // a final message before any proof was sent
        let early = Scram::new("", "pencil", "abc");
        assert!(early.verify_server(b"v=AAAA").is_err());
    }

    #[test]
    fn a_server_first_message_that_breaks_the_rules_is_refused() {
        let first = |msg: &[u8]| Scram::new("", "pw", "clientnonce").client_final(msg);
        // the nonce does not continue ours, or adds nothing
        assert!(first(b"r=othernonce123,s=c2FsdA==,i=4096").is_err());
        assert!(first(b"r=clientnonce,s=c2FsdA==,i=4096").is_err());
        // salt or count missing or bad
        assert!(first(b"r=clientnonceX,i=4096").is_err());
        assert!(first(b"r=clientnonceX,s=!!!,i=4096").is_err());
        assert!(first(b"r=clientnonceX,s=c2FsdA==").is_err());
        assert!(first(b"r=clientnonceX,s=c2FsdA==,i=0").is_err());
        assert!(first(b"r=clientnonceX,s=c2FsdA==,i=99999999").is_err());
        assert!(first(b"m=ext,r=clientnonceX,s=c2FsdA==,i=4096").is_err());
        assert!(first(b"\xff").is_err());
        assert!(first(b"r=clientnonceX,s=c2FsdA==,i=4096").is_ok());
    }

    #[test]
    fn user_names_are_escaped_and_nonces_have_no_commas() {
        assert_eq!(Scram::new("a=b,c", "pw", "n").client_first(), b"n,,n=a=3Db=2Cc,r=n".to_vec());
        let nonce = Scram::random_nonce().unwrap();
        assert_eq!(nonce.len(), 24);
        assert!(!nonce.contains(','));
        assert_ne!(nonce, Scram::random_nonce().unwrap());
        assert!(!format!("{:?}", Scram::new("", "hunter2-test", "n")).contains("hunter2"));
    }

    #[test]
    fn md5_matches_the_rfc_1321_test_suite() {
        let cases: [(&[u8], &str); 4] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (b"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a"),
        ];
        for (input, want) in cases {
            assert_eq!(hex(&md5(input)), want);
        }
    }

    #[test]
    fn the_md5_password_answer_hashes_password_user_and_salt() {
        let salt = [0x01, 0x02, 0x03, 0x04];
        let inner = hex(&md5(b"secretpostgres"));
        let mut outer = inner.into_bytes();
        outer.extend_from_slice(&salt);
        let want = format!("md5{}", hex(&md5(&outer)));
        assert_eq!(md5_password("postgres", "secret", salt), want);
        assert_eq!(want.len(), 35);
        assert_ne!(md5_password("postgres", "secret", [0, 0, 0, 0]), want);
    }
}
