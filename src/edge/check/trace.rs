//! How the pointer came to the box and pressed it, as the script saw it:
//! the last movements with their times, and the press. The script only
//! writes them down; what they mean is decided here, where a page cannot
//! look.

use serde_json::Value;

/// What a press tells: points, whether it is a sign of a driven browser (or
/// something people's browsers do too), and its name in the log.
pub type Tell = (u32, bool, &'static str);

/// `report`: `tr` (movements: `[time in tenths of a millisecond, x, y]`),
/// `so` (how far the press's place on the screen is from its place in the
/// page), `c` (the click), `s.win` (the window). `v8`: a Chromium by its User-Agent; `mobile`: a phone by it.
pub fn judge(report: &Value, v8: bool, mobile: bool) -> Vec<Tell> {
    let mut out = Vec::new();
    if report["c"]["pt"] != "mouse" {
        return out;
    }
    let moves: Vec<[f64; 3]> = report["tr"].as_array().into_iter().flatten().filter_map(|m| Some([m.get(0)?.as_f64()? / 10.0, m.get(1)?.as_f64()?, m.get(2)?.as_f64()?])).collect();
    let steps: Vec<[f64; 3]> = moves.windows(2).map(|w| [w[1][0] - w[0][0], w[1][1] - w[0][1], w[1][2] - w[0][2]]).collect();
    // Chromium hands a page one movement for each picture it paints; a driver's come as fast as it can send them
    if v8 && steps.len() >= 6 && steps.iter().filter(|s| s[0] < 0.9).count() * 5 >= steps.len() * 4 {
        out.push((2, true, "pointer_faster_than_a_screen"));
    }
    // a hand speeds up, slows down and bends: the same step again and again is a machine's
    let long: Vec<&[f64; 3]> = steps.iter().filter(|s| s[1].hypot(s[2]) >= 5.0).collect();
    if long.len() >= 8 {
        let same = long.windows(2).filter(|w| (w[1][1] - w[0][1]).abs() <= 1.0 && (w[1][2] - w[0][2]).abs() <= 1.0).count();
        if same * 10 >= (long.len() - 1) * 9 {
            out.push((2, true, "linear_pointer"));
        }
    }
    // a press made by a debugger's protocol lies at the same place on the screen as in the page, though there is a window around it
    let win = |i: usize| report["s"]["win"].get(i).and_then(Value::as_i64).unwrap_or(0);
    if v8 && !mobile && win(3) - win(1) >= 40 && report["so"].get(0).and_then(Value::as_i64) == Some(0) && report["so"].get(1).and_then(Value::as_i64) == Some(0) {
        out.push((2, true, "press_off_the_screen"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn report(moves: Vec<[i64; 3]>, so: [i64; 2]) -> Value {
        json!({ "tr": moves, "so": so, "c": { "pt": "mouse" }, "s": { "win": [1500, 760, 1516, 870] } })
    }

    #[test]
    fn a_hand_says_nothing_and_a_script_does() {
        // a movement every 16 ms or so, faster in the middle, bending
        let hand: Vec<[i64; 3]> = [(0, 0), (4, 2), (15, 6), (37, 15), (70, 27), (104, 37), (130, 49), (145, 52), (152, 55), (155, 55), (156, 56)].iter().enumerate().map(|(i, (x, y))| [i as i64 * 163, 300 + x, 200 + y]).collect();
        assert!(judge(&report(hand.clone(), [8, 95]), true, false).is_empty());
        // the same places all at once
        let at_once = hand.iter().enumerate().map(|(i, m)| [i as i64 * 2, m[1], m[2]]).collect();
        assert_eq!(judge(&report(at_once, [8, 95]), true, false), [(2, true, "pointer_faster_than_a_screen")]);
        // the same step ten times
        let ruler = (0..11).map(|i| [i * 160, 100 + 9 * i, 50 + 4 * i]).collect();
        assert_eq!(judge(&report(ruler, [8, 95]), true, false), [(2, true, "linear_pointer")]);
        // slow and straight is what a careful hand does
        let slow = (0..11).map(|i| [i * 160, 100 + 2 * i, 50]).collect();
        assert!(judge(&report(slow, [8, 95]), true, false).is_empty());
        assert_eq!(judge(&report(hand.clone(), [0, 0]), true, false), [(2, true, "press_off_the_screen")]);
        // a window that fills the screen has nothing around it
        let mut full = report(hand.clone(), [0, 0]);
        full["s"]["win"] = json!([1920, 1080, 1920, 1080]);
        assert!(judge(&full, true, false).is_empty());
        // a finger and a keyboard have no way to look at
        let mut touch = report(vec![], [0, 0]);
        touch["c"]["pt"] = json!("touch");
        assert!(judge(&touch, true, true).is_empty());
        // Firefox may round its clock to a tenth of a second
        let coarse = hand.iter().map(|m| [0, m[1], m[2]]).collect();
        assert!(judge(&report(coarse, [8, 95]), false, false).is_empty());
    }
}
