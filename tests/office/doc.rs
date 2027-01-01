//! Library tests of the xtdoc/docmeta/doctxt area.
#![cfg(any(not(office_only), office_doc))]
//!
//! Compares `convert_msi_name` and `msi_table_stream_name` of `xtdoc` with the Python functions
//! for the names in `conformance/core/office_doc_names.jsonl` (written by
//! `conformance/tools/office_vectors_doc.py`). The units themselves are tested by the vectors
//! in `conformance/vectors/extra/{xtdoc,docmeta,doctxt}.jsonl`.

use std::fs;
use std::path::Path;

use rustfinery::units::formats::office::xtdoc::{convert_msi_name, msi_table_stream_name};
use serde_json::Value;

#[test]
fn msi_names() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/core/office_doc_names.jsonl");
    let text = fs::read_to_string(&path).expect("run conformance/tools/office_vectors_doc.py");
    let (mut passed, mut failed) = (0, 0);
    for line in text.lines() {
        let vector: Value = serde_json::from_str(line).unwrap();
        let table = vector["table"].as_str().unwrap();
        let stream = msi_table_stream_name(table);
        let decoded = convert_msi_name(table);
        if stream == vector["stream"].as_str().unwrap() && decoded == vector["decoded"].as_str().unwrap() {
            passed += 1;
        } else {
            failed += 1;
            eprintln!("{:?}: stream {:?} / {:?}, decoded {:?} / {:?}", table, stream, vector["stream"], decoded, vector["decoded"]);
        }
    }
    eprintln!("office doc (names): {} passed, {} failed", passed, failed);
    assert_eq!(failed, 0);
}
