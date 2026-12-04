//! Mutation fuzzing for the parsers that read what strangers send.
//!
//! No external fuzzer is needed: each target starts from a few valid
//! inputs (seeds), mutates them with a small deterministic generator and
//! feeds the result to the parser, which must neither panic nor hang. A run
//! with the defaults is short enough for every `cargo test`; a long one is
//!
//! ```text
//! FUCF_FUZZ_ITERS=2000000 FUCF_FUZZ_SEED=7 cargo test fuzz_ -- --nocapture
//! ```
//!
//! A failing case prints the input that broke the parser, as hex.

use std::sync::atomic::{AtomicUsize, Ordering};

/// How many mutated inputs each target tries.
pub fn iters(default: usize) -> usize {
    std::env::var("FUCF_FUZZ_ITERS").ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// A small, fast and reproducible generator (xorshift64*).
pub struct Rng(u64);

impl Rng {
    pub fn new(salt: u64) -> Rng {
        let seed = std::env::var("FUCF_FUZZ_SEED").ok().and_then(|v| v.parse().ok()).unwrap_or(0x9e37_79b9_7f4a_7c15u64);
        Rng((seed ^ salt.wrapping_mul(0x2545_f491_4f6c_dd1d)) | 1)
    }

    pub fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }

    pub fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

/// Bytes that tend to sit on the edges of parsers.
const INTERESTING: &[u8] = &[0, 1, 0x7f, 0x80, 0xff, 0xfe, 0x3f, 0x40, 0xc0, 0xc1, b'\r', b'\n', b' ', b'\t', b':', b'.', b'/', b'%', b'\\', b'"', b'{', b'(', b';', b',', b'=', b'-', b'0', b'9', b'a', b'z'];

/// One mutation of `seed`, borrowing from `others` for splices.
pub fn mutate(rng: &mut Rng, seed: &[u8], others: &[Vec<u8>], max_len: usize) -> Vec<u8> {
    let mut out = seed.to_vec();
    for _ in 0..1 + rng.below(6) {
        let len = out.len();
        match rng.below(10) {
            // flip a bit
            0 if len > 0 => {
                let i = rng.below(len);
                out[i] ^= 1 << rng.below(8);
            }
            // an interesting byte
            1 if len > 0 => {
                let i = rng.below(len);
                out[i] = INTERESTING[rng.below(INTERESTING.len())];
            }
            // a random byte
            2 if len > 0 => {
                let i = rng.below(len);
                out[i] = rng.next() as u8;
            }
            // insert bytes
            3 => {
                let i = rng.below(len + 1);
                let n = 1 + rng.below(8);
                let b = if rng.chance(2) { INTERESTING[rng.below(INTERESTING.len())] } else { rng.next() as u8 };
                out.splice(i..i, std::iter::repeat_n(b, n));
            }
            // delete a run
            4 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(16));
                out.drain(i..i + n);
            }
            // duplicate a run, many times (lengths and nesting grow)
            5 if len > 0 => {
                let i = rng.below(len);
                let n = 1 + rng.below((len - i).min(32));
                let piece = out[i..i + n].to_vec();
                let most = if rng.chance(8) { 200 } else { 4 };
                for _ in 0..1 + rng.below(most) {
                    out.splice(i..i, piece.iter().copied());
                }
            }
            // splice in a piece of another seed
            6 if !others.is_empty() => {
                let other = &others[rng.below(others.len())];
                if !other.is_empty() {
                    let a = rng.below(other.len());
                    let b = a + rng.below(other.len() - a) + 1;
                    let i = rng.below(len + 1);
                    out.splice(i..i, other[a..b].iter().copied());
                }
            }
            // overwrite a big-endian 16-bit length with an extreme value
            7 if len >= 2 => {
                let i = rng.below(len - 1);
                let v: u16 = [0, 1, 0x7fff, 0x8000, 0xffff, 0xc000, 0x3fff, len as u16][rng.below(8)];
                out[i..i + 2].copy_from_slice(&v.to_be_bytes());
            }
            // truncate
            8 if len > 0 => out.truncate(rng.below(len)),
            // ASCII digits (numbers in text formats)
            _ => {
                let i = rng.below(len + 1);
                let digits = ["0", "-1", "65535", "65536", "4294967296", "18446744073709551616", "999999999999999999999", "1e309", "-0"][rng.below(9)];
                out.splice(i..i, digits.bytes());
            }
        }
    }
    out.truncate(max_len);
    out
}

/// Feed `iters` mutations of `seeds` to `target`; report the input of the
/// first panic.
pub fn run(name: &str, salt: u64, seeds: &[Vec<u8>], iters: usize, max_len: usize, target: impl Fn(&[u8])) {
    let mut rng = Rng::new(salt);
    // the seeds themselves first
    for s in seeds {
        check(name, s, &target);
    }
    for _ in 0..iters {
        let seed = &seeds[rng.below(seeds.len())];
        let input = mutate(&mut rng, seed, seeds, max_len);
        check(name, &input, &target);
    }
}

static DONE: AtomicUsize = AtomicUsize::new(0);

fn check(name: &str, input: &[u8], target: &impl Fn(&[u8])) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| target(input)));
    if result.is_err() {
        panic!("fuzz target {name} panicked on input (hex): {}", hex(input));
    }
    DONE.fetch_add(1, Ordering::Relaxed);
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[cfg(test)]
mod targets {
    use super::*;

    fn strs(list: &[&str]) -> Vec<Vec<u8>> {
        list.iter().map(|s| s.as_bytes().to_vec()).collect()
    }

    #[test]
    fn fuzz_rule_expressions() {
        let seeds = strs(&[
            r#"http.host eq "example.com" and not ip.src in {192.0.2.0/24 2001:db8::/32}"#,
            r#"(http.request.uri.path contains "/admin" or http.request.method in {"POST" "PUT"}) and cf.bot_management.score lt 30"#,
            r#"lower(http.request.uri.path) matches "^/api/v[0-9]+/" and len(http.cookie) gt 10"#,
            r#"any(http.request.headers.names[*] == "x-test") and starts_with(http.user_agent, "curl")"#,
            r#"http.request.uri.query wildcard "*a=1*" && ip.geoip.country ne "CN" || ssl"#,
            r#"concat("a", to_string(cf.threat_score)) eq "a0""#,
        ]);
        run("expr", 1, &seeds, iters(20_000), 4096, |b| {
            let _ = crate::expr::Expr::parse(&String::from_utf8_lossy(b));
        });
    }

    #[test]
    fn fuzz_expression_nesting_is_bounded() {
        // deep nesting must be refused, not overflow the stack
        for open in ["(", "not ", "!", "lower(", "any("] {
            let src = format!("{}ssl", open.repeat(100_000));
            let _ = std::thread::Builder::new()
                .stack_size(256 << 10)
                .spawn(move || {
                    let _ = crate::expr::Expr::parse(&src);
                })
                .unwrap()
                .join()
                .expect("deeply nested expression overflowed the stack");
        }
    }

    #[test]
    fn fuzz_client_hello_fingerprint() {
        let ext = |id: u16, body: &[u8]| [&id.to_be_bytes()[..], &(body.len() as u16).to_be_bytes(), body].concat();
        let exts = [ext(0, b"\x00\x0e\x00\x00\x0bexample.com"), ext(0x10, b"\x00\x05\x02h2\x01x"), ext(0x0d, b"\x00\x04\x04\x03\x08\x04"), ext(0x2b, b"\x04\x03\x04\x03\x03"), ext(0x0a0a, b"")].concat();
        let ciphers = [0x13u8, 0x01, 0x13, 0x02, 0xc0, 0x2b, 0x0a, 0x0a];
        let body = [&[3, 3][..], &[7; 32], &[1, 9], &(ciphers.len() as u16).to_be_bytes(), &ciphers, &[1, 0], &(exts.len() as u16).to_be_bytes(), &exts].concat();
        let hs = [&[1, 0][..], &(body.len() as u16).to_be_bytes(), &body].concat();
        let hello = [&[22, 3, 1][..], &(hs.len() as u16).to_be_bytes(), &hs].concat();
        run("ja4", 2, &[hello], iters(50_000), 4096, |b| {
            let _ = crate::edge::ja4::of(b);
        });
    }

    #[test]
    fn fuzz_der_certificate_validity() {
        let (cert, _) = crate::fuzz::targets::self_signed_der();
        run("der", 3, &[cert], iters(20_000), 8192, |b| {
            let _ = crate::edge::tls::cert_validity(b);
            let _ = crate::edge::tls::der(b);
        });
    }

    pub(super) fn self_signed_der() -> (Vec<u8>, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["example.com".to_string()]).unwrap().self_signed(&key).unwrap();
        (cert.der().to_vec(), cert.pem())
    }

    #[test]
    fn fuzz_content_range() {
        let seeds = strs(&["bytes 0-99/1000", "bytes 100-199/*", "bytes */1000", "bytes 18446744073709551615-18446744073709551615/18446744073709551615"]);
        run("content-range", 4, &seeds, iters(20_000), 256, |b| {
            if let Some((first, last, total)) = crate::edge::chunked::parse_content_range(&String::from_utf8_lossy(b)) {
                let _ = crate::edge::chunked::bounds(first, total.max(1));
                let _ = crate::edge::chunked::chunks_for(first.min(last), last.max(first));
            }
        });
    }

    #[test]
    fn fuzz_tunnel_tokens_and_services() {
        let seeds = strs(&["http://localhost:8080", "tcp://127.0.0.1:22", "https://[::1]:443", "unix:/run/x.sock", "eyJhIjoiYiJ9", "http_status:404"]);
        run("tunnel", 5, &seeds, iters(20_000), 1024, |b| {
            let s = String::from_utf8_lossy(b);
            let _ = crate::tunnel::Service::parse(&s);
            let _ = crate::tunnel::Token::decode(&s);
            let _ = crate::tunnel::client::parse_addr(&s, 443);
        });
    }

    #[test]
    fn fuzz_database_backend_messages() {
        let mut seeds = Vec::new();
        // tag byte first, then the message body
        for (tag, body) in [
            (b'R', vec![0, 0, 0, 0]),
            (b'R', [&[0, 0, 0, 10][..], b"SCRAM-SHA-256\0\0"].concat()),
            (b'T', [&[0, 1][..], b"id\0", &[0, 0, 0, 1, 0, 1, 0, 0, 0, 23, 0, 4, 0xff, 0xff, 0xff, 0xff, 0, 0]].concat()),
            (b'D', vec![0, 2, 0, 0, 0, 1, b'7', 0xff, 0xff, 0xff, 0xff]),
            (b'E', b"SERROR\0C42601\0Msyntax\0\0".to_vec()),
            (b'C', b"SELECT 1\0".to_vec()),
            (b'Z', b"I".to_vec()),
            (b'S', b"server_version\x0016\0".to_vec()),
        ] {
            seeds.push([&[tag][..], &body].concat());
        }
        run("pg-wire", 6, &seeds, iters(50_000), 4096, |b| {
            if let Some((tag, body)) = b.split_first() {
                let _ = crate::workers::hyperdrive::wire::decode(*tag, body);
            }
        });
    }
}
