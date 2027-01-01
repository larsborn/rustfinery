//! Automatic decryption of byte-wise polyalphabetic ciphers: a port of the unit `autoxor`, which
//! builds on the key search of `xkey`.

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::id;
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::xkey::{self, How};

#[derive(Clone, Copy, PartialEq)]
enum Method {
    Xor,
    Sub,
}

impl Method {
    fn name(self) -> &'static str {
        match self {
            Method::Xor => "xor",
            Method::Sub => "sub",
        }
    }

    /// The unit `xor` or `sub` with a key of bytes, which is repeated over the data.
    fn apply(self, data: &[u8], key: &[u8]) -> Vec<u8> {
        data.iter()
            .zip(key.iter().cycle())
            .map(|(&d, &k)| match self {
                Method::Xor => d ^ k,
                Method::Sub => d.wrapping_sub(k),
            })
            .collect()
    }
}

/// Whether the text is matched entirely by the Python expression `[\s\w!-~]+` for strings.
fn looks_like_text(text: &str) -> bool {
    !text.is_empty()
        && text.chars().all(|c| {
            // Python's `\s` for strings also contains the separators U+001C to U+001F; its `\w`
            // contains the alphanumeric characters and the underscore.
            c.is_whitespace() || ('\x1c'..='\x1f').contains(&c) || c.is_alphanumeric() || ('!'..='~').contains(&c)
        })
}

/// Detect and decrypt polyalphabetic byte-wise encryption such as XOR or ADD ciphers.
#[derive(Default)]
pub struct Autoxor;

impl Unit for Autoxor {
    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let mut fallback: Option<(Method, Vec<u8>, Vec<u8>)> = None;
        let result = xkey::attack(&data.data, args)?;

        if let Some(result) = &result {
            let key = &result.key;
            let mut methods = Vec::new();
            if result.xor != Some(false) {
                methods.push(Method::Xor);
            }
            if result.xor != Some(true) {
                methods.push(Method::Sub);
            }
            for method in methods {
                let name = method.name();
                args.log_debug(format!("attempting {} for detected key", name));
                let bin = method.apply(&data.data, key);
                let space = method.apply(&[0], &[0x20]);
                for k in 0..0x1000usize {
                    let rest = &bin[k.min(bin.len())..];
                    let t = if k == 0 { id::try_get_structured_data_type(rest)? } else { id::try_get_executable_type(rest)? };
                    if let Some(t) = t {
                        args.log_info(format!(
                            "method {} resulted in non-blob data ({}) at offset 0x{:X}; returning buffer",
                            name,
                            t.mnemonic(),
                            k
                        ));
                        out.emit_labelled(bin, [("key", Value::Bytes(key.clone())), ("method", Value::Bytes(name.into()))]);
                        return Ok(());
                    }
                    // Every offset behind the end of the buffer checks the same empty view.
                    if k >= bin.len() {
                        break;
                    }
                }
                if fallback.is_none() {
                    fallback = Some((method, key.clone(), bin.clone()));
                }
                if bin.iter().all(|&b| b == 0) {
                    continue;
                }
                let as_text = method.apply(&bin, &space);
                let is_text = std::str::from_utf8(&as_text).is_ok_and(looks_like_text);
                if is_text {
                    args.log_info("detected likely text input; automatically shifting towards space character");
                    let key = method.apply(&vec![0x20; key.len()], key);
                    out.emit_labelled(as_text, [("key", Value::Bytes(key)), ("method", Value::Bytes(name.into()))]);
                    return Ok(());
                }
            }
        }

        match (fallback, result) {
            (Some((_, key, bin)), Some(result)) => {
                if result.how == How::Freq && result.score < 8.0 {
                    args.log_warn(format!(
                        "unrecognized format, no confirmed crib, low score ({:.2}%); the output is likely junk",
                        result.score
                    ));
                }
                out.emit_labelled(bin, [("key", Value::Bytes(key))]);
            }
            _ => {
                args.log_warn("no key was found; returning original data");
                out.pass(data);
            }
        }
        Ok(())
    }
}
