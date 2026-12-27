#![allow(dead_code)]
mod edge {
    #[path = "../../../../src/edge/probe.rs"]
    pub mod probe;
    #[path = "../../../../src/edge/poly.rs"]
    pub mod poly;
    #[path = "../../../../src/edge/check/mod.rs"]
    pub mod check;
    pub mod waf { pub struct Waf; impl Waf { pub fn macs(&self, s: &str) -> Vec<String> { vec![format!("{s}-mac")] } } }
    pub mod challenge {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum Level { Off, Low, Medium, High, UnderAttack }
        impl Level { pub fn probe_steps(self) -> usize { [6, 6, 8, 10, 12][self as usize] } }
        pub fn work_done(text: &str, n: u64, bits: u8) -> bool {
            let d = ring::digest::digest(&ring::digest::SHA256, format!("{text}:{n}").as_bytes());
            u32::from_be_bytes(d.as_ref()[..4].try_into().unwrap()).leading_zeros() >= u32::from(bits)
        }
    }
}
fn main() {}
