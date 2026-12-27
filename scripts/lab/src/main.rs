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
        pub fn work_done(_: &str, _: u64, _: u8) -> bool { true }
    }
}
fn main() {}
