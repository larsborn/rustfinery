//! Differential tests of `rustfinery::image` against vectors that Pillow computed
//! (`conformance/core/image*.jsonl`, written by `conformance/tools/image_vectors*.py`).

#[path = "image/common.rs"]
mod common;
#[path = "image/decode.rs"]
mod decode;
#[path = "image/jpeg.rs"]
mod jpeg;
#[path = "image/ops.rs"]
mod ops;
#[path = "image/units.rs"]
mod units;
#[path = "image/zlibng.rs"]
mod zlibng;
