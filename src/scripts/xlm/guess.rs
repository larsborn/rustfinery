//! Port of `guess.py`: the day of the month whose trace is most readable.

use super::engine::XlmEngine;

/// `guess_day`.
pub fn guess_day(engine: &mut XlmEngine<'_>) -> i64 {
    let mut best_day = 0i64;
    let mut best_ratio = 1.0f64;
    let start_point = engine.start_point.clone();
    for day in 1..32 {
        let mut trial = engine.trial(day);
        let mut unprintable: u64 = 0;
        let mut total: u64 = 0;
        let mut index: u64 = 0;
        trial.run(&start_point, &mut |step, char_errors| {
            for c in step.text.chars() {
                let o = crate::scripts::base::pystr::ord(c);
                if !(32..=128).contains(&o) {
                    unprintable += 1;
                }
            }
            total += step.text.chars().count() as u64;
            let keep = !(index > 10
                && (unprintable as f64 + char_errors as f64) / (if total == 0 { 1 } else { total }) as f64 > best_ratio);
            index += 1;
            keep
        });
        let char_errors = trial.char_errors;
        let ratio = if total > 0 { (unprintable as f64 + char_errors as f64) / total as f64 } else { 1.0 };
        if ratio < best_ratio {
            best_ratio = ratio;
            best_day = day;
            if ratio == 0.0 {
                break;
            }
        }
    }
    best_day
}
