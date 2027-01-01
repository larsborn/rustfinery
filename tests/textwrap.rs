//! `crate::extract::table::wrap` against `textwrap.wrap` of CPython (conformance/core/textwrap.jsonl).

#[test]
fn wrap_matches_reference() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/conformance/core/textwrap.jsonl");
    let text = std::fs::read_to_string(path).unwrap();
    let mut failures = Vec::new();
    let mut total = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let input = v["text"].as_str().unwrap();
        let width = v["width"].as_u64().unwrap() as usize;
        let want: Vec<String> = v["lines"].as_array().unwrap().iter().map(|l| l.as_str().unwrap().to_string()).collect();
        let got = rustfinery::extract::table::wrap(input, width);
        total += 1;
        if got != want {
            failures.push(format!("{:?} @{}: want {:?} got {:?}", input, width, want, got));
        }
    }
    for f in failures.iter().take(20) {
        println!("{f}");
    }
    assert!(failures.is_empty(), "{} of {} wrap vectors differ", failures.len(), total);
}
