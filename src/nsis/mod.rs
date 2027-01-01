//! A port of `refinery.lib.nsis`: parsing and extraction of Nullsoft Scriptable Install System
//! installers, and the decompilation of their script.
//!
//! - [`archive`]: the first header, the decompression of the header and the items, the script
//!   header with its instructions, strings and sections, and the list of files.
//! - [`decompiler`] and [`controlflow`]: the NSIS script that `xtnsis` emits as `setup.nsis`.
//! - [`pyflate`]: the NSIS variants of bzip2 and deflate, as `refinery.lib.thirdparty.pyflate`
//!   decodes them.
//! - [`lzma`]: LZMA streams as Python's `lzma.LZMAFile` reads them, with the x86 BCJ filter.
//!
//! The module needs the decompressors of the compression units and is compiled with the
//! feature `formats-archive`.

#![cfg(feature = "formats-archive")]
// The ports keep the index arithmetic of the Python code.
#![allow(clippy::needless_range_loop, clippy::too_many_arguments)]

pub mod archive;
pub mod controlflow;
pub mod decompiler;
pub mod lzma;
pub mod pyflate;
