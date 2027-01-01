//! Microsoft Office container formats: a port of `refinery.lib.ole` and of the libraries that the
//! office units share (`refinery.lib.rtfc`, `access`, `outlook`, `cab`).
//!
//! Every module file starts with `#![cfg(any(not(office_only), office_<area>))]`. A normal build
//! compiles everything; `RUSTFLAGS="--cfg office_only --cfg office_<area> ..."` compiles only
//! the named areas, which lets the areas be worked on independently.
#![allow(unexpected_cfgs)]

pub mod access;
pub mod cab;
pub mod crypto;
pub mod decompiler;
pub mod file;
pub mod forms;
pub mod onenote;
pub mod outlook;
pub mod pcode;
pub mod rtf;
pub mod rtfc;
pub mod text;
pub mod vba;
