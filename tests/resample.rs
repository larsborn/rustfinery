//! `Image.resize` (all filters, boxes, `reducing_gap`), `Image.reduce`, `Image.thumbnail` and ICO
//! files of `rustfinery::image::resample` against what Pillow computed
//! (`conformance/core/resample_*.jsonl`, `resample_ico_*.jsonl`, written by
//! `conformance/tools/resample_vectors.py`).

#[path = "pillow_images/common.rs"]
mod common;

use common::{compare, error_class, error_message, hex, image, load, num, Tally};
use rustfinery::image::resample::{self, Resampling};
use rustfinery::image::save;
use serde_json::Value as Json;

fn filter(name: &str) -> Resampling {
    match name {
        "nearest" => Resampling::Nearest,
        "box" => Resampling::Box,
        "bilinear" => Resampling::Bilinear,
        "hamming" => Resampling::Hamming,
        "bicubic" => Resampling::Bicubic,
        "lanczos" => Resampling::Lanczos,
        "mks2013" => Resampling::Mks2013,
        "mks2021" => Resampling::Mks2021,
        _ => panic!("filter {}", name),
    }
}

fn pair(v: &Json) -> (i64, i64) {
    let a = v.as_array().unwrap();
    (a[0].as_i64().unwrap(), a[1].as_i64().unwrap())
}

fn opt_f64(v: Option<&Json>) -> Option<f64> {
    match v {
        None | Some(Json::Null) => None,
        Some(x) => Some(num(x)),
    }
}

fn check_error(e: rustfinery::Error, case: &Json) -> Option<String> {
    let Some(want) = case.get("error") else {
        return Some(format!("error {:?}", e));
    };
    let class = error_class(&e);
    if class != want.as_str().unwrap() {
        return Some(format!("{} ({}) instead of {}", class, error_message(&e), want));
    }
    let msg = case["message"].as_str().unwrap();
    if error_message(&e) != msg {
        return Some(format!("message {:?} instead of {:?}", error_message(&e), msg));
    }
    None
}

fn run(stem: &str) {
    let mut tally = Tally::default();
    let mut files = 0;
    for k in 0.. {
        let name = format!("{}_{}.jsonl", stem, k);
        if !common::root_exists(&name) {
            break;
        }
        files += 1;
        for (line, v) in load(&name).iter().enumerate() {
            let im = image(&v["in"]);
            for (c, case) in v["cases"].as_array().unwrap().iter().enumerate() {
                let op = case["op"].as_str().unwrap();
                let label = || {
                    let text = case.to_string();
                    format!("{}:{} case {} {} {} {}x{} {}", name, line + 1, c, op, im.mode.name(), im.width, im.height, &text[..text.len().min(160)])
                };
                let got = match op {
                    "resize" => {
                        let bx = match &case["box"] {
                            Json::Null => None,
                            Json::Array(a) => Some([num(&a[0]), num(&a[1]), num(&a[2]), num(&a[3])]),
                            x => panic!("box {}", x),
                        };
                        resample::resize(&im, pair(&case["size"]), filter(case["filter"].as_str().unwrap()), bx, opt_f64(case.get("gap")))
                    }
                    "reduce" => {
                        let bx = match &case["box"] {
                            Json::Null => None,
                            Json::Array(a) => Some([a[0].as_i64().unwrap(), a[1].as_i64().unwrap(), a[2].as_i64().unwrap(), a[3].as_i64().unwrap()]),
                            x => panic!("box {}", x),
                        };
                        resample::reduce(&im, pair(&case["factor"]), bx)
                    }
                    "thumbnail" => {
                        let (w, h) = pair(&case["size"]);
                        resample::thumbnail(&im, (w as f64, h as f64), filter(case["filter"].as_str().unwrap()), opt_f64(case.get("gap")))
                    }
                    "ico" => {
                        let problem = match save::save(&im, "ICO") {
                            Ok(bytes) => match case.get("bytes") {
                                Some(want) if hex(&bytes) == want.as_str().unwrap() => None,
                                Some(_) => Some("ICO bytes differ".into()),
                                None => Some("no error".into()),
                            },
                            Err(e) => check_error(e, case),
                        };
                        tally.check(label, problem);
                        continue;
                    }
                    _ => panic!("op {}", op),
                };
                let problem = match (got, case.get("out")) {
                    (Ok(out), Some(want)) => compare(&out, want),
                    (Ok(_), None) => Some(format!("no error, Python raised {}", case["error"])),
                    (Err(e), _) => check_error(e, case),
                };
                tally.check(label, problem);
            }
        }
    }
    assert!(files > 0, "no files {}_*.jsonl", stem);
    tally.finish(stem);
}

#[test]
fn resample_resize_reduce_thumbnail() {
    run("resample");
}

#[test]
fn resample_ico() {
    run("resample_ico");
}
