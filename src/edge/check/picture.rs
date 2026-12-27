//! What a doubtful visitor is shown (or plays) after the click: something a
//! person sees or hears at once and no single look at the page gives away.
//!
//! - The picture is made of dots that move: three digits' dots go one way,
//!   all others the other way. In any one picture every dot is as likely
//!   light as dark, inside of a digit and outside, so a screenshot shows
//!   noise and nothing else. The frames are drawn here and sent as they
//!   are: the digits are not in the script.
//! - The sound is for who cannot see it: three groups of tones, and in each
//!   the high ones are counted. It is made here too.
//!
//! Neither is impossible for a program that takes the frames (or the sound)
//! and works on them. It is another program than one that reads the page,
//! and it has to be done within the ticket's time, on every ticket.

use crate::edge::probe::Rng;

/// The picture's size in dots, and how many frames it has.
pub const WIDE: usize = 112;
pub const HIGH: usize = 52;
pub const FRAMES: usize = 32;

/// The digits, 5 wide and 7 high, the leftmost dot in the highest bit.
const FONT: [[u8; 7]; 10] = [
    [0b01110, 0b10001, 0b10001, 0b10001, 0b10001, 0b10001, 0b01110],
    [0b00100, 0b01100, 0b00100, 0b00100, 0b00100, 0b00100, 0b01110],
    [0b01110, 0b10001, 0b00001, 0b00110, 0b01000, 0b10000, 0b11111],
    [0b11110, 0b00001, 0b00001, 0b01110, 0b00001, 0b00001, 0b11110],
    [0b00010, 0b00110, 0b01010, 0b10010, 0b11111, 0b00010, 0b00010],
    [0b11111, 0b10000, 0b11110, 0b00001, 0b00001, 0b10001, 0b01110],
    [0b01110, 0b10000, 0b10000, 0b11110, 0b10001, 0b10001, 0b01110],
    [0b11111, 0b00001, 0b00010, 0b00100, 0b00100, 0b01000, 0b01000],
    [0b01110, 0b10001, 0b10001, 0b01110, 0b10001, 0b10001, 0b01110],
    [0b01110, 0b10001, 0b10001, 0b01111, 0b00001, 0b00001, 0b01110],
];

/// The three digits of a ticket's picture.
pub(in crate::edge) fn digits(rng: &mut Rng) -> String {
    (0..3).map(|_| char::from(b'0' + rng.range(0, 9) as u8)).collect()
}

/// How often the high tone comes in each of the sound's three groups.
pub(in crate::edge) fn tones(rng: &mut Rng) -> String {
    (0..3).map(|_| char::from(b'0' + rng.range(1, 5) as u8)).collect()
}

/// Where the digits are: true for each dot that is part of one.
fn mask(rng: &mut Rng, text: &str) -> Vec<bool> {
    let mut m = vec![false; WIDE * HIGH];
    // each digit in a place of its own, a little up or down, leaning a little
    let mut x0 = 5 + rng.range(0, 5) as i32;
    for d in text.bytes() {
        let glyph = &FONT[usize::from(d.wrapping_sub(b'0') % 10)];
        let y0 = rng.range(3, 7) as i32;
        let lean = rng.range(0, 4) as i32 - 2;
        // the glyph's dots six times as large, with their corners joined (between four of them, by how near each is)
        let ink = |cx: i32, cy: i32| ((0..5).contains(&cx) && (0..7).contains(&cy) && glyph[cy as usize] >> (4 - cx) & 1 == 1) as i32;
        for y in 0..42i32 {
            for x in 0..30i32 {
                let (u, v) = (2 * x + 1 - 6, 2 * y + 1 - 6);
                let (cx, cy, fx, fy) = (u.div_euclid(12), v.div_euclid(12), u.rem_euclid(12), v.rem_euclid(12));
                let near = ink(cx, cy) * (12 - fx) * (12 - fy) + ink(cx + 1, cy) * fx * (12 - fy) + ink(cx, cy + 1) * (12 - fx) * fy + ink(cx + 1, cy + 1) * fx * fy;
                if near >= 58 {
                    let (px, py) = (x0 + x + lean * (21 - y) / 21, y0 + y);
                    if (0..WIDE as i32).contains(&px) && (0..HIGH as i32).contains(&py) {
                        m[(py * WIDE as i32 + px) as usize] = true;
                    }
                }
            }
        }
        x0 += 33 + rng.range(0, 2) as i32;
    }
    m
}

/// The frames, one bit for each dot, line by line, the first in the highest
/// bit; shown forwards and backwards in turn. `rng` must be a strong one:
/// its numbers can be seen here.
pub(in crate::edge) fn frames(rng: &mut Rng, text: &str) -> Vec<u8> {
    let mask = mask(rng, text);
    // two fields of dots, wide enough to be moved over by every frame
    let span = WIDE + FRAMES;
    let mut field = || {
        let mut bits = Vec::with_capacity(span * HIGH + 64);
        while bits.len() < span * HIGH {
            let n = rng.next();
            bits.extend((0..64).map(|i| n >> i & 1 == 1));
        }
        bits
    };
    let (near, far) = (field(), field());
    let right = rng.next() % 2 == 0;
    let mut out = Vec::with_capacity(FRAMES * WIDE * HIGH / 8);
    for f in 0..FRAMES {
        for y in 0..HIGH {
            for x in (0..WIDE).step_by(8) {
                let mut byte = 0u8;
                // one dot in ten is another one in every frame
                let noise = rng.next();
                for i in 0..8 {
                    let at = y * WIDE + x + i;
                    let (dots, forth) = if mask[at] { (&near, right) } else { (&far, !right) };
                    let mut dot = dots[y * span + x + i + if forth { FRAMES - 1 - f } else { f }];
                    let n = (noise >> (i * 8)) as u8;
                    if n < 26 {
                        dot = n & 1 == 1;
                    }
                    byte = byte << 1 | u8::from(dot);
                }
                out.push(byte);
            }
        }
    }
    out
}

/// Samples in a second of the sound.
pub const RATE: usize = 8000;

/// The sound, one unsigned byte for each sample: three groups of short tones,
/// high ones and low ones, with a longer pause between the groups.
pub(in crate::edge) fn sound(rng: &mut Rng, counts: &str) -> Vec<u8> {
    let mut out: Vec<f64> = Vec::new();
    let quiet = |out: &mut Vec<f64>, ms: u32| out.extend(std::iter::repeat_n(0.0, RATE * ms as usize / 1000));
    quiet(&mut out, 250);
    for (g, c) in counts.bytes().enumerate() {
        if g > 0 {
            quiet(&mut out, 900);
        }
        let high = usize::from(c.wrapping_sub(b'0')) % 10;
        let low = rng.range(1, 2) as usize;
        let mut order: Vec<bool> = std::iter::repeat_n(true, high).chain(std::iter::repeat_n(false, low)).collect();
        for i in (1..order.len()).rev() {
            let j = (rng.next() % (i as u64 + 1)) as usize;
            order.swap(i, j);
        }
        for tone in order {
            let hz = if tone { 1050.0 + f64::from(rng.range(0, 200)) } else { 260.0 + f64::from(rng.range(0, 60)) };
            let n = RATE * rng.range(100, 130) as usize / 1000;
            for i in 0..n {
                // (in and out softly: no clicks)
                let edge = (i.min(n - i) as f64 / 80.0).min(1.0);
                out.push((i as f64 * hz * std::f64::consts::TAU / RATE as f64).sin() * 0.55 * edge);
            }
            quiet(&mut out, rng.range(130, 170));
        }
    }
    quiet(&mut out, 200);
    let mut noise = 0u64;
    out.iter()
        .enumerate()
        .map(|(i, v)| {
            if i % 8 == 0 {
                noise = rng.next();
            }
            let hiss = f64::from((noise >> (i % 8 * 8)) as u8) / 255.0 - 0.5;
            ((v + hiss * 0.12) * 120.0 + 128.0).clamp(0.0, 255.0) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dot(frames: &[u8], f: usize, x: usize, y: usize) -> bool {
        frames[f * WIDE * HIGH / 8 + y * WIDE / 8 + x / 8] >> (7 - x % 8) & 1 == 1
    }

    #[test]
    fn one_frame_shows_nothing_and_all_of_them_do() {
        for seed in 0..6u8 {
            let secret = [seed; 4];
            let text = digits(&mut Rng::strong(&secret, "digits"));
            let mut rng = Rng::strong(&secret, "frames");
            let all = frames(&mut rng, &text);
            assert_eq!(all.len(), FRAMES * WIDE * HIGH / 8);
            let mask = mask(&mut Rng::strong(&secret, "frames"), &text);
            let digits = mask.iter().filter(|m| **m).count();
            assert!((800..3000).contains(&digits), "{digits} dots");
            for f in [0, 7, FRAMES - 1] {
                // as light in the digits as around them
                let light = |inside: bool| {
                    let (mut n, mut all_of) = (0.0, 0.0);
                    for y in 0..HIGH {
                        for x in 0..WIDE {
                            if mask[y * WIDE + x] == inside {
                                all_of += 1.0;
                                n += f64::from(u8::from(dot(&all, f, x, y)));
                            }
                        }
                    }
                    n / all_of
                };
                assert!((light(true) - 0.5).abs() < 0.07 && (light(false) - 0.5).abs() < 0.07, "frame {f}");
                // and nothing repeats within it
                let same = (0..HIGH).flat_map(|y| (0..WIDE - 32).map(move |x| (x, y))).filter(|(x, y)| dot(&all, f, *x, *y) == dot(&all, f, x + 32, *y)).count();
                assert!((same as f64 / (HIGH * (WIDE - 32)) as f64 - 0.5).abs() < 0.05);
            }
            // from one frame to the next the digits' dots go one way and the others the other way
            let (mut with, mut against) = ([0usize; 2], [0usize; 2]);
            for f in 0..FRAMES - 1 {
                for y in 0..HIGH {
                    for x in 1..WIDE - 1 {
                        let i = y * WIDE + x;
                        if mask[i - 1] == mask[i] && mask[i + 1] == mask[i] {
                            let d = dot(&all, f, x, y);
                            with[usize::from(mask[i])] += usize::from(dot(&all, f + 1, x + 1, y) == d);
                            against[usize::from(mask[i])] += usize::from(dot(&all, f + 1, x - 1, y) == d);
                        }
                    }
                }
            }
            assert_ne!(with[0] > against[0], with[1] > against[1]);
        }
    }

    #[test]
    fn the_sound_is_short_and_made_again() {
        for seed in 0..6u8 {
            let counts = tones(&mut Rng::strong(&[seed], "tones"));
            assert!(counts.bytes().all(|c| (b'1'..=b'5').contains(&c)) && counts.len() == 3);
            let s = sound(&mut Rng::strong(&[seed], "sound"), &counts);
            assert!((2 * RATE..9 * RATE).contains(&s.len()), "{} samples", s.len());
        }
    }

    /// `FCF_PICTURE=dir cargo test look_at_a_picture -- --ignored`: a frame, and what moves which way (PGM).
    #[test]
    #[ignore]
    fn look_at_a_picture() {
        let Ok(dir) = std::env::var("FCF_PICTURE") else { return };
        let text = digits(&mut Rng::fresh("digits"));
        let mut rng = Rng::fresh("frames");
        let all = frames(&mut rng, &text);
        let mut one = format!("P2 {WIDE} {HIGH} 255\n");
        for y in 0..HIGH {
            for x in 0..WIDE {
                one.push_str(if dot(&all, 3, x, y) { "210 " } else { "90 " });
            }
        }
        std::fs::write(format!("{dir}/frame-{text}.pgm"), one).unwrap();
        std::fs::write(format!("{dir}/sound.raw"), sound(&mut rng, "352")).unwrap();
        std::fs::write(format!("{dir}/frames-{text}.bin"), &all).unwrap();
    }
}
