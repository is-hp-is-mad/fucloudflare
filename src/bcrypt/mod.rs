//! bcrypt (`$2a$`, `$2b$`, `$2y$`): the password hashes Caddy's `basicauth`
//! and `htpasswd -B` write, for the `basic_auth` of proxy rules.
//!
//! Blowfish's tables are the digits of pi ([`pi`]); the rest is the
//! "expensive key schedule" of Provos and Mazières. Checked against the
//! OpenBSD/crypt_blowfish test vectors and against hashes made by the
//! Python `bcrypt` package (see the tests).

mod pi;

const ALPHABET: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
/// Costs accepted for hashes that are checked on the request path: 2^16
/// rounds already take seconds; more would let one rule stall a node.
pub const MAX_COST: u32 = 16;
pub const MIN_COST: u32 = 4;

struct Blowfish {
    p: [u32; 18],
    s: [[u32; 256]; 4],
}

impl Blowfish {
    fn initial() -> Blowfish {
        let mut p = [0u32; 18];
        p.copy_from_slice(&pi::PI_WORDS[..18]);
        let mut s = [[0u32; 256]; 4];
        for (i, sbox) in s.iter_mut().enumerate() {
            sbox.copy_from_slice(&pi::PI_WORDS[18 + 256 * i..18 + 256 * (i + 1)]);
        }
        Blowfish { p, s }
    }

    #[inline]
    fn f(&self, x: u32) -> u32 {
        let [a, b, c, d] = x.to_be_bytes();
        (self.s[0][a as usize].wrapping_add(self.s[1][b as usize]) ^ self.s[2][c as usize]).wrapping_add(self.s[3][d as usize])
    }

    #[inline]
    fn encipher(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        l ^= self.p[0];
        let mut i = 1;
        while i <= 16 {
            r ^= self.f(l) ^ self.p[i];
            l ^= self.f(r) ^ self.p[i + 1];
            i += 2;
        }
        r ^= self.p[17];
        (r, l)
    }

    /// The key schedule step; `salt` empty means no salt (`Expand0Key`).
    fn expand(&mut self, salt: &[u8], key: &[u8]) {
        let mut j = 0;
        for i in 0..18 {
            self.p[i] ^= stream_word(key, &mut j);
        }
        let mut js = 0;
        let (mut l, mut r) = (0u32, 0u32);
        let mut next = |l: &mut u32, r: &mut u32, me: &Blowfish| {
            if !salt.is_empty() {
                *l ^= stream_word(salt, &mut js);
                *r ^= stream_word(salt, &mut js);
            }
            (*l, *r) = me.encipher(*l, *r);
        };
        let mut i = 0;
        while i < 18 {
            next(&mut l, &mut r, self);
            self.p[i] = l;
            self.p[i + 1] = r;
            i += 2;
        }
        for b in 0..4 {
            let mut k = 0;
            while k < 256 {
                next(&mut l, &mut r, self);
                self.s[b][k] = l;
                self.s[b][k + 1] = r;
                k += 2;
            }
        }
    }
}

/// Four bytes of `data` (cyclically) as a big-endian word.
fn stream_word(data: &[u8], j: &mut usize) -> u32 {
    let mut w = 0u32;
    for _ in 0..4 {
        w = (w << 8) | u32::from(data[*j % data.len()]);
        *j = (*j + 1) % data.len();
    }
    w
}

/// The 23 bytes bcrypt keeps of `password` with `cost` and `salt`.
fn raw(password: &[u8], cost: u32, salt: &[u8; 16]) -> [u8; 23] {
    // the password and its terminating NUL, at most 72 bytes ($2a$, $2b$, $2y$ alike)
    let mut key: Vec<u8> = password.iter().copied().take(72).collect();
    if key.len() < 72 {
        key.push(0);
    }
    let mut bf = Blowfish::initial();
    bf.expand(salt, &key);
    for _ in 0..(1u64 << cost) {
        bf.expand(&[], &key);
        bf.expand(&[], salt);
    }
    let text = b"OrpheanBeholderScryDoubt";
    let mut words = [0u32; 6];
    let mut j = 0;
    for w in &mut words {
        *w = stream_word(text, &mut j);
    }
    for _ in 0..64 {
        for pair in words.chunks_mut(2) {
            (pair[0], pair[1]) = bf.encipher(pair[0], pair[1]);
        }
    }
    let mut out = [0u8; 24];
    for (i, w) in words.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
    }
    let mut kept = [0u8; 23];
    kept.copy_from_slice(&out[..23]);
    kept
}

fn encode(data: &[u8]) -> String {
    let mut out = String::new();
    let mut i = 0;
    while i < data.len() {
        let c1 = data[i];
        out.push(ALPHABET[(c1 >> 2) as usize] as char);
        let mut c = (c1 & 0x03) << 4;
        i += 1;
        if i >= data.len() {
            out.push(ALPHABET[c as usize] as char);
            break;
        }
        let c2 = data[i];
        c |= c2 >> 4;
        out.push(ALPHABET[c as usize] as char);
        c = (c2 & 0x0f) << 2;
        i += 1;
        if i >= data.len() {
            out.push(ALPHABET[c as usize] as char);
            break;
        }
        let c3 = data[i];
        c |= c3 >> 6;
        out.push(ALPHABET[c as usize] as char);
        out.push(ALPHABET[(c3 & 0x3f) as usize] as char);
        i += 1;
    }
    out
}

fn decode(text: &[u8], want: usize) -> Option<Vec<u8>> {
    let val = |c: u8| ALPHABET.iter().position(|&a| a == c).map(|p| p as u8);
    let mut out = Vec::with_capacity(want);
    let mut i = 0;
    while out.len() < want {
        let c1 = val(*text.get(i)?)?;
        let c2 = val(*text.get(i + 1)?)?;
        out.push((c1 << 2) | ((c2 & 0x30) >> 4));
        if out.len() >= want {
            break;
        }
        let c3 = val(*text.get(i + 2)?)?;
        out.push(((c2 & 0x0f) << 4) | ((c3 & 0x3c) >> 2));
        if out.len() >= want {
            break;
        }
        let c4 = val(*text.get(i + 3)?)?;
        out.push(((c3 & 0x03) << 6) | c4);
        i += 4;
    }
    Some(out)
}

/// The parts of a hash: (variant letter, cost, salt, 23-byte digest).
fn parse(hash: &str) -> Option<(char, u32, [u8; 16], Vec<u8>)> {
    let rest = hash.strip_prefix("$2")?;
    let mut chars = rest.chars();
    let variant = chars.next()?;
    if !matches!(variant, 'a' | 'b' | 'y') {
        return None;
    }
    let rest = chars.as_str().strip_prefix('$')?;
    let (cost, tail) = rest.split_once('$')?;
    if cost.len() != 2 || tail.len() != 53 {
        return None;
    }
    let cost: u32 = cost.parse().ok()?;
    let salt_vec = decode(&tail.as_bytes()[..22], 16)?;
    let digest = decode(&tail.as_bytes()[22..], 23)?;
    let mut salt = [0u8; 16];
    salt.copy_from_slice(&salt_vec);
    Some((variant, cost, salt, digest))
}

/// Is `hash` a bcrypt hash this module can check (and its cost acceptable)?
pub fn is_hash(hash: &str) -> bool {
    parse(hash).is_some_and(|(_, cost, _, _)| (MIN_COST..=MAX_COST).contains(&cost))
}

/// Does `password` match `hash`? False for anything that is not a usable hash.
pub fn verify(password: &[u8], hash: &str) -> bool {
    let Some((_, cost, salt, digest)) = parse(hash) else { return false };
    if !(MIN_COST..=MAX_COST).contains(&cost) {
        return false;
    }
    let got = raw(password, cost, &salt);
    crate::auth::ct_eq(&got, &digest)
}

/// A new `$2b$` hash of `password`.
pub fn hash(password: &[u8], cost: u32) -> Result<String, String> {
    use ring::rand::SecureRandom;
    if !(MIN_COST..=MAX_COST).contains(&cost) {
        return Err(format!("cost must be between {MIN_COST} and {MAX_COST}"));
    }
    let mut salt = [0u8; 16];
    ring::rand::SystemRandom::new().fill(&mut salt).map_err(|_| "no randomness".to_string())?;
    Ok(format!("$2b${cost:02}${}{}", encode(&salt), encode(&raw(password, cost, &salt))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_tables_are_the_digits_of_pi() {
        assert_eq!(pi::PI_WORDS[0], 0x243f6a88);
        assert_eq!(pi::PI_WORDS[17], 0x8979fb1b);
        assert_eq!(pi::PI_WORDS[18], 0xd1310ba6);
        assert_eq!(*pi::PI_WORDS.last().unwrap(), 0x3ac372e6);
    }

    #[test]
    fn matches_known_hashes() {
        // crypt_blowfish / OpenBSD vectors
        assert!(verify(b"U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.E5YPO9kmyuRGyh0XouQYb4YMJKvyOeW"));
        assert!(verify(b"U*U*", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"));
        assert!(verify(b"U*U*U", "$2a$05$XXXXXXXXXXXXXXXXXXXXXOAcXxm9kjPGEMsLznoKqmqw7tc8WCx4a"));
        assert!(verify(
            b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789chars after 72 are ignored",
            "$2a$05$abcdefghijklmnopqrstuu5s2v8.iXieOjg/.AySBTTZIIVFJeBui"
        ));
        // made by the Python bcrypt package
        assert!(verify(b"", "$2b$04$GzBxdzV.I7aqpj5Eykd4IOw0V5Zh9gP6tOxu8YRDaJNkc/yBeyMYm"));
        assert!(verify(b"U*U", "$2b$05$6.NZSZMRg66ssB5sM7Ff5Oze4T4hx7fMcgLAmaL1T4qOCjgpicQH2"));
        assert!(verify(b"hunter2", "$2b$06$MivuwbsmawGAGz/VHmRU1ejlyWEPm3lcT9kLTY3yNR/RGesgQG8KC"));
        assert!(verify(&[b'x'; 72], "$2b$04$miHTLvliFXZrJDm9g0zvmu58/3Cwd.RSpSZo2Oa7XPFDb2BmsuTuu"));
        assert!(verify("密码".as_bytes(), "$2b$05$7zHbM4YA9W11.5NIKSFRIO0yuaq5VgiW9A56jSTLDUuL9KRoP5PQ2"));
        // $2y$ (htpasswd -B) is $2b$ by another name
        assert!(verify(b"hunter2", "$2y$06$MivuwbsmawGAGz/VHmRU1ejlyWEPm3lcT9kLTY3yNR/RGesgQG8KC"));
    }

    #[test]
    fn refuses_what_does_not_match() {
        assert!(!verify(b"hunter3", "$2b$06$MivuwbsmawGAGz/VHmRU1ejlyWEPm3lcT9kLTY3yNR/RGesgQG8KC"));
        assert!(!verify(b"U*U", "$2a$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"));
        assert!(!verify(b"x", "plain"));
        assert!(!verify(b"x", "$2x$05$CCCCCCCCCCCCCCCCCCCCC.VGOzA784oUp/Z0DY336zx7pLYAy0lwK"));
        // too expensive to check on the request path
        assert!(!is_hash("$2b$20$MivuwbsmawGAGz/VHmRU1ejlyWEPm3lcT9kLTY3yNR/RGesgQG8KC"));
    }

    #[test]
    fn hashes_it_makes_check_out() {
        let h = hash(b"correct horse", 4).unwrap();
        assert!(h.starts_with("$2b$04$") && h.len() == 60);
        assert!(is_hash(&h));
        assert!(verify(b"correct horse", &h));
        assert!(!verify(b"correct horse!", &h));
        assert_eq!(encode(&decode(b"MivuwbsmawGAGz/VHmRU1e", 16).unwrap()), "MivuwbsmawGAGz/VHmRU1e");
    }
}
