//! Published pipelines that start with `ef` and therefore depend on the files in the working
//! directory. Each vector in `conformance/fixtures/published/vectors.jsonl` names a fixture
//! directory (`cwd`, relative to the crate root) that `conformance/tools/published_fixtures.py`
//! builds; the pipeline runs with that directory as the working directory, as it did in Python.
//!
//! The working directory belongs to the whole process, so this file holds a single test that runs
//! the vectors one after the other; no other test may be added to it.

use std::fs;
use std::path::Path;

use serde_json::Value as Json;

fn strings(json: &Json) -> Vec<String> {
    json.as_array().map(|a| a.iter().map(|v| v.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default()
}

fn decode(text: &str) -> Vec<u8> {
    if let Some(rest) = text.strip_prefix("t:") {
        return rest.as_bytes().to_vec();
    }
    let digits = text.strip_prefix("h:").expect("data is prefixed with t: or h:");
    (0..digits.len()).step_by(2).map(|k| u8::from_str_radix(&digits[k..k + 2], 16).unwrap()).collect()
}

fn show(data: &[u8]) -> String {
    if data.len() <= 200 && data.iter().all(|b| (0x20..0x7F).contains(b) || *b == b'\n') {
        format!("{:?}", String::from_utf8_lossy(data))
    } else {
        let hex: String = data.iter().take(64).map(|b| format!("{:02x}", b)).collect();
        format!("h:{}{} ({} bytes)", hex, if data.len() > 64 { "..." } else { "" }, data.len())
    }
}

enum Run {
    Pass,
    Pending(String),
    Fail(String),
}

fn run_vector(vector: &Json) -> Run {
    let stages: Vec<Vec<String>> = vector["pipeline"].as_array().unwrap().iter().map(strings).collect();
    for stage in &stages {
        if !rustfinery::unit::implemented(&stage[0].replace('-', "_")) {
            return Run::Pending(stage[0].clone());
        }
    }
    let expects_error = vector.get("error").is_some();
    let pipeline = match rustfinery::pipeline::Pipeline::from_stages(&stages) {
        Ok(p) => p,
        Err(rustfinery::Error::NotImplemented(what)) => return Run::Pending(what),
        Err(_) if expects_error => return Run::Pass,
        Err(e) => return Run::Fail(format!("cannot be assembled: {} ({})", e, e.python_name())),
    };
    let input = decode(vector["input"].as_str().unwrap());
    match pipeline.run(&input) {
        Err(rustfinery::Error::NotImplemented(what)) => Run::Pending(what),
        Err(_) if expects_error => Run::Pass,
        Err(e) => Run::Fail(format!("unexpected error: {} ({})", e, e.python_name())),
        Ok(_) if expects_error => Run::Fail(format!(
            "expected an error ({}: {})",
            vector["error"].as_str().unwrap_or(""),
            vector["message"].as_str().unwrap_or("")
        )),
        Ok(feed) => {
            let want = decode(vector["output"].as_str().unwrap());
            let got = feed.to_bytes();
            if got == want {
                Run::Pass
            } else {
                Run::Fail(format!("output differs:\n      want {}\n      got  {}", show(&want), show(&got)))
            }
        }
    }
}

#[test]
fn published_pipelines_run_in_their_fixture_directories() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let path = root.join("conformance/fixtures/published/vectors.jsonl");
    let text = fs::read_to_string(&path).expect("run conformance/tools/published_fixtures.py first");
    let divergences: Json = fs::read_to_string(root.join("conformance/divergences.json"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or(Json::Null);
    let home = std::env::current_dir().unwrap();
    let (mut pass, mut pending, mut known) = (0, Vec::new(), 0);
    let mut failures = Vec::new();
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let vector: Json = serde_json::from_str(line).unwrap();
        let id = vector["id"].as_str().unwrap().to_string();
        let cwd = root.join(vector["cwd"].as_str().expect("fixture vectors name their directory"));
        assert!(cwd.is_dir(), "{}: the fixture directory {} is missing", id, cwd.display());
        std::env::set_current_dir(&cwd).unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run_vector(&vector)))
            .unwrap_or_else(|_| Run::Fail("panicked".into()));
        std::env::set_current_dir(&home).unwrap();
        match outcome {
            Run::Pass => pass += 1,
            Run::Pending(what) => pending.push(format!("{} ({})", id, what)),
            Run::Fail(problem) => match divergences.get(&id).and_then(Json::as_str) {
                Some(reason) => {
                    known += 1;
                    println!("  known: {} ({}): {}", id, reason, problem.replace('\n', " "));
                }
                None => failures.push(format!("{} in {}\n      {}", id, cwd.display(), problem)),
            },
        }
    }
    for failure in &failures {
        println!("  - {}", failure);
    }
    println!(
        "published fixture vectors: {} pass, {} fail, {} known, {} pending {:?}",
        pass,
        failures.len(),
        known,
        pending.len(),
        pending
    );
    assert!(failures.is_empty(), "{} published fixture vectors fail", failures.len());
}
