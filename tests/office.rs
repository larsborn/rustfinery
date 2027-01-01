//! Library tests of the office port: each area compares what the Python library computes
//! (`conformance/core/office_<area>*.jsonl`, written by
//! `conformance/tools/office_vectors_<area>.py`) with the Rust port.
//!
//! Every area file starts with `#![cfg(any(not(office_only), office_<area>))]`; see
//! `rustfinery::ole`.
#![cfg(feature = "formats-office")]
#![allow(unexpected_cfgs)]

#[path = "office/crypt.rs"]
mod crypt;
#[path = "office/doc.rs"]
mod doc;
#[path = "office/formula.rs"]
mod formula;
#[path = "office/mail.rs"]
mod mail;
#[path = "office/mdb.rs"]
mod mdb;
#[path = "office/msi.rs"]
mod msi;
#[path = "office/olefile.rs"]
mod olefile;
#[path = "office/one.rs"]
mod one;
#[path = "office/pcode.rs"]
mod pcode;
#[path = "office/rtf.rs"]
mod rtf;
#[path = "office/vba.rs"]
mod vba;
#[path = "office/xlm.rs"]
mod xlm;
#[path = "office/xls.rs"]
mod xls;
