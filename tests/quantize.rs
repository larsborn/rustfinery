//! Colour quantization of `rustfinery::image::quant` (`Image.quantize`, `Image.convert('P',
//! palette=ADAPTIVE)`) and GIF files of RGB-based images against what Pillow computed
//! (`conformance/core/quantize*.jsonl`, written by `conformance/tools/quant_vectors.py`).

#[path = "pillow_images/common.rs"]
mod common;

use common::{compare, error_class, error_message, hex, image, load, Tally};
use rustfinery::image::{quant, save};
use serde_json::Value as Json;

fn check_error(got: rustfinery::Result<()>, case: &Json) -> Option<String> {
    match (got, case.get("error")) {
        (Ok(()), None) => None,
        (Ok(()), Some(e)) => Some(format!("no error, Python raised {}", e)),
        (Err(e), None) => Some(format!("error {:?}", e)),
        (Err(e), Some(want)) => {
            let class = error_class(&e);
            if class != want.as_str().unwrap() {
                return Some(format!("{} ({}) instead of {}", class, error_message(&e), want));
            }
            let msg = case["message"].as_str().unwrap();
            if class == "ValueError" && error_message(&e) != msg {
                return Some(format!("message {:?} instead of {:?}", error_message(&e), msg));
            }
            None
        }
    }
}

fn run(file: &str) {
    let mut tally = Tally::default();
    for (line, v) in load(file).iter().enumerate() {
        let im = image(&v["in"]);
        for (k, case) in v["cases"].as_array().unwrap().iter().enumerate() {
            let op = case["op"].as_str().unwrap();
            let label = || format!("{}:{} case {} {} {} {}x{}", file, line + 1, k, op, im.mode.name(), im.width, im.height);
            let problem = match op {
                "quantize" | "adaptive" => {
                    let colors = case["colors"].as_i64().unwrap() as i32;
                    let got = if op == "quantize" {
                        quant::quantize(&im, colors, case["method"].as_i64(), case["kmeans"].as_i64().unwrap() as i32)
                    } else {
                        quant::convert_adaptive(&im, colors)
                    };
                    match got {
                        Ok(out) => match case.get("out") {
                            Some(want) => compare(&out, want),
                            None => check_error(Ok(()), case),
                        },
                        Err(e) => check_error(Err(e), case),
                    }
                }
                "gif" => match save::save(&im, "GIF") {
                    Ok(bytes) => match case.get("bytes") {
                        Some(want) if hex(&bytes) == want.as_str().unwrap() => None,
                        Some(_) => Some("GIF bytes differ".into()),
                        None => check_error(Ok(()), case),
                    },
                    Err(e) => check_error(Err(e), case),
                },
                _ => panic!("op {}", op),
            };
            tally.check(label, problem);
        }
    }
    tally.finish(file);
}

#[test]
fn quantize_small() {
    run("quantize.jsonl");
}

#[test]
fn quantize_large() {
    run("quantize_large.jsonl");
}
