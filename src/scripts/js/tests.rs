//! Calibration helpers. `frame_depths` (ignored by default) reads `temp/js/gen/depth_inputs.json`
//! and writes, for every input, the frames the synthesizer counts at its deepest point with
//! `convert` as frame 1, which `temp/js/gen/depth_py.py` measures in the reference.

use super::parser::parse;
use super::synth::{JsSynthesizer, SynthOptions};

/// The smallest frame limit under which the synthesizer prints `source`.
fn depth_of(source: &str, options: &SynthOptions) -> usize {
    let (mut low, mut high) = (0usize, 1usize << 20);
    while high - low > 1 {
        let mid = (low + high) / 2;
        let (mut tree, script) = parse(source).expect("parses");
        tree.set_frame_limit(mid, 0);
        let mut synth = JsSynthesizer::new(options.clone());
        if synth.synthesize(&mut tree, script).is_ok() {
            high = mid;
        } else {
            low = mid;
        }
    }
    high
}

#[test]
#[ignore]
fn frame_depths() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("temp/js/gen");
    let text = std::fs::read_to_string(root.join("depth_inputs.json")).unwrap();
    let items: serde_json::Value = serde_json::from_str(&text).unwrap();
    let handle = std::thread::Builder::new()
        .stack_size(1 << 30)
        .spawn(move || {
            let mut out = Vec::new();
            for item in items.as_array().unwrap() {
                let source = item["src"].as_str().unwrap();
                let opts = &item["opts"];
                let options = SynthOptions {
                    indent: opts["indent"].as_str().unwrap_or("  ").to_string(),
                    line_length: 140,
                    unescape_strings: opts["unescape_strings"].as_bool().unwrap_or(false),
                    strip_comments: opts["strip_comments"].as_bool().unwrap_or(false),
                };
                out.push(serde_json::json!({"name": item["name"], "depth": depth_of(source, &options)}));
            }
            out
        })
        .unwrap();
    let out = handle.join().unwrap();
    std::fs::write(root.join("depth_rust.json"), serde_json::to_string_pretty(&out).unwrap()).unwrap();
}
