//! Pillow operations of `rustfinery::image::ops` against `conformance/core/image_ops.jsonl`, and
//! the Python float helpers of the QR reader against `conformance/core/image_ops_math.jsonl`
//! (both written by `conformance/tools/image_vectors_qr.py`).

use super::common::{hex, load, unhex};
use rustfinery::image::ops::{self, Filter, Method};
use rustfinery::image::{convert::convert, Image, Mode};
#[cfg(feature = "formats")]
use rustfinery::units::formats::general::qr::{finders, pymath};
use serde_json::Value as Json;

fn image(v: &Json) -> Image {
    let mode = Mode::from_name(v["mode"].as_str().unwrap()).unwrap();
    let (w, h) = (v["w"].as_u64().unwrap() as usize, v["h"].as_u64().unwrap() as usize);
    let raw = unhex(v["hex"].as_str().unwrap());
    let mut im = Image::new(mode, w, h);
    match mode {
        Mode::RGBA => im.data.copy_from_slice(&raw),
        _ => im.data.copy_from_slice(&raw),
    }
    im
}

fn filter(name: &str) -> Filter {
    match name {
        "nearest" => Filter::Nearest,
        "bilinear" => Filter::Bilinear,
        "bicubic" => Filter::Bicubic,
        "box" => Filter::Box,
        _ => panic!("filter {}", name),
    }
}

/// A number; floats are written as `f:<repr>` because serde_json does not parse them exactly.
fn num(v: &Json) -> f64 {
    match v.as_str() {
        Some(s) => s.strip_prefix("f:").unwrap().parse().unwrap(),
        None => v.as_f64().unwrap(),
    }
}

fn f64s(v: &Json) -> Vec<f64> {
    v.as_array().unwrap().iter().map(num).collect()
}

enum Got {
    Image(Image),
    Json(Json),
}

fn run(op: &str, p: &Json, inputs: &[Image]) -> rustfinery::Result<Got> {
    let a = &inputs[0];
    Ok(Got::Image(match op {
        "box_blur" => ops::box_blur(a, num(&p["radius"]) as f32)?,
        "kernel" => ops::kernel(
            a,
            p["size"].as_u64().unwrap() as usize,
            &f64s(&p["kernel"]),
            num(&p["scale"]),
            num(&p["offset"]),
        )?,
        "min_filter" => ops::min_filter(a, p["size"].as_u64().unwrap() as usize)?,
        "max_filter" => ops::max_filter(a, p["size"].as_u64().unwrap() as usize)?,
        "reduce" => ops::reduce(a, p["n"].as_u64().unwrap() as usize)?,
        "resize" => {
            let bx = if p["box"].is_null() {
                None
            } else {
                let b = f64s(&p["box"]);
                Some([b[0], b[1], b[2], b[3]])
            };
            ops::resize(
                a,
                p["w"].as_u64().unwrap() as usize,
                p["h"].as_u64().unwrap() as usize,
                filter(p["filter"].as_str().unwrap()),
                bx,
            )?
        }
        "transform" => {
            let d = &p["data"];
            let method = match p["method"].as_str().unwrap() {
                "affine" => {
                    let v = f64s(d);
                    Method::Affine([v[0], v[1], v[2], v[3], v[4], v[5]])
                }
                "perspective" => {
                    let v = f64s(d);
                    Method::Perspective([v[0], v[1], v[2], v[3], v[4], v[5], v[6], v[7]])
                }
                "mesh" => Method::Mesh(
                    d.as_array()
                        .unwrap()
                        .iter()
                        .map(|cell| {
                            let b: Vec<i64> = cell[0].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
                            let q = f64s(&cell[1]);
                            ([b[0], b[1], b[2], b[3]], [q[0], q[1], q[2], q[3], q[4], q[5], q[6], q[7]])
                        })
                        .collect(),
                ),
                m => panic!("method {}", m),
            };
            ops::transform(
                a,
                p["w"].as_u64().unwrap() as usize,
                p["h"].as_u64().unwrap() as usize,
                &method,
                filter(p["filter"].as_str().unwrap()),
                p["fill"].as_u64().unwrap() as u8,
            )?
        }
        "darker" => ops::darker(a, &inputs[1])?,
        "lighter" => ops::lighter(a, &inputs[1])?,
        "add" => ops::add(a, &inputs[1], num(&p["scale"]), p["offset"].as_i64().unwrap() as i32)?,
        "subtract" => ops::subtract(a, &inputs[1], num(&p["scale"]), p["offset"].as_i64().unwrap() as i32)?,
        "blend" => ops::blend(a, &inputs[1], num(&p["alpha"]))?,
        "composite" => ops::composite(a, &inputs[1], &inputs[2])?,
        "invert" => ops::invert(a),
        "expand" => ops::expand(a, p["border"].as_u64().unwrap() as usize, p["fill"].as_u64().unwrap() as u8),
        "point" => {
            let lut: Vec<i64> = p["lut"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
            ops::point_lut(a, &lut)?
        }
        "crop" => {
            let b: Vec<i64> = p["box"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
            ops::crop(a, b[0], b[1], b[2], b[3])?
        }
        "paste" => {
            let pos: Vec<i64> = p["pos"].as_array().unwrap().iter().map(|x| x.as_i64().unwrap()).collect();
            let mut t = a.clone();
            ops::paste(&mut t, &inputs[1], pos[0], pos[1])?;
            t
        }
        "getcolors2" => {
            return Ok(Got::Json(match ops::getcolors_count(a, 2) {
                None => Json::Null,
                Some(n) => Json::from(n),
            }))
        }
        "histogram_mask" => return Ok(Got::Json(Json::from(ops::histogram_masked(a, &inputs[1]).to_vec()))),
        "getextrema" => {
            let (lo, hi) = ops::getextrema_l(a).unwrap();
            return Ok(Got::Json(Json::from(vec![lo, hi])));
        }
        "getextrema_f" => {
            let (lo, hi) = ops::getextrema_f(a).unwrap();
            return Ok(Got::Json(Json::from(vec![hex(&(lo as f64).to_le_bytes()), hex(&(hi as f64).to_le_bytes())])));
        }
        "point_f" => convert(&ops::point_transform_f(a, num(&p["scale"]), num(&p["offset"]))?, Mode::F)?,
        "convert_l" => convert(a, Mode::L)?,
        "alpha_composite" => {
            let s = p["shade"].as_u64().unwrap() as u8;
            let bg = Image::filled(Mode::RGBA, a.width, a.height, &[s, s, s, 255]);
            ops::alpha_composite(&bg, a)?
        }
        _ => panic!("unknown op {}", op),
    }))
}

#[test]
fn pillow_operations() {
    let records = load("image_ops.jsonl");
    let mut failures = Vec::new();
    for (k, r) in records.iter().enumerate() {
        let op = r["op"].as_str().unwrap();
        let inputs: Vec<Image> = r["in"].as_array().unwrap().iter().map(image).collect();
        let got = run(op, &r["params"], &inputs);
        let problem = match (got, r.get("error"), r.get("out")) {
            (Err(e), Some(_), _) => {
                let _ = e;
                None
            }
            (Err(e), None, _) => Some(format!("unexpected error {}", e)),
            (Ok(_), Some(err), _) => Some(format!("expected error {}", err)),
            (Ok(Got::Image(im)), None, Some(want)) => {
                if want.is_object() {
                    let (w, h) = (want["w"].as_u64().unwrap() as usize, want["h"].as_u64().unwrap() as usize);
                    let data = unhex(want["hex"].as_str().unwrap());
                    if im.width != w || im.height != h {
                        Some(format!("size {}x{} instead of {}x{}", im.width, im.height, w, h))
                    } else if im.data != data {
                        let first = im.data.iter().zip(&data).position(|(a, b)| a != b).unwrap_or(0);
                        Some(format!("pixels differ at byte {} ({} vs {})", first, im.data.get(first).copied().unwrap_or(0), data[first]))
                    } else {
                        None
                    }
                } else {
                    Some("expected a value".into())
                }
            }
            (Ok(Got::Json(v)), None, Some(want)) => {
                if &v != want {
                    Some(format!("{} instead of {}", v, want))
                } else {
                    None
                }
            }
            _ => Some("malformed record".into()),
        };
        if let Some(p) = problem {
            failures.push(format!("#{} {} {}: {}", k, op, r["params"], p));
        }
    }
    for f in failures.iter().take(40) {
        eprintln!("{}", f);
    }
    assert!(failures.is_empty(), "{} of {} image operations differ from Pillow", failures.len(), records.len());
    assert!(!records.is_empty(), "no records");
}

#[cfg(feature = "formats")]
fn d(s: &Json) -> f64 {
    let b = unhex(s.as_str().unwrap());
    f64::from_le_bytes(b.try_into().unwrap())
}

/// The helpers live in the `qr` unit, which needs the feature `formats`.
#[cfg(feature = "formats")]
#[test]
fn python_float_helpers() {
    let records = load("image_ops_math.jsonl");
    let mut failures = Vec::new();
    for r in &records {
        let args = r["args"].as_array().unwrap();
        let got = match r["fn"].as_str().unwrap() {
            "hypot" => Json::from(hex(&pymath::hypot(d(&args[0]), d(&args[1])).to_le_bytes())),
            "round1" => Json::from(hex(&pymath::round1(d(&args[0])).to_le_bytes())),
            "hash" => Json::from(pymath::hash_float(d(&args[0])).to_string()),
            "sum" => Json::from(hex(&pymath::sum(args.iter().map(d)).to_le_bytes())),
            "hash_tuple" => Json::from(pymath::hash_tuple(&args.iter().map(d).collect::<Vec<_>>()).to_string()),
            "pow" => Json::from(hex(&d(&args[0]).powf(d(&args[1])).to_le_bytes())),
            "log" => Json::from(hex(&d(&args[0]).ln().to_le_bytes())),
            "rings" => Json::from(finders::ring_indices()),
            f => panic!("unknown function {}", f),
        };
        if got != r["out"] {
            failures.push(format!("{} {:?}: {} instead of {}", r["fn"], args, got, r["out"]));
        }
    }
    for f in failures.iter().take(40) {
        eprintln!("{}", f);
    }
    assert!(failures.is_empty(), "{} of {} float helpers differ from Python", failures.len(), records.len());
    assert!(!records.is_empty(), "no records");
}
