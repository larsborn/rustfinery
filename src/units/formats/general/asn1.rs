//! `asn1`: parses ASN.1 (BER/DER) encoded structures and converts them to JSON.

use std::rc::Rc;

use crate::args::Args;
use crate::asn1::defs::defs;
use crate::asn1::reader::{decode_element, plain, Decoding, Issue};
use crate::asn1::tree::{Buf, Tree};
use crate::chunk::Chunk;
use crate::error::{Error, Result};
use crate::extract::encoder;
use crate::unit::{Out, Unit};

/// Parse ASN.1 (BER/DER) encoded structures and convert them to JSON.
#[derive(Default)]
pub struct Asn1;

/// `_decoded`: the decoding of the first element, or `None` when the input holds none.
fn decoded(args: &Args, tree: &mut Tree, view: &Buf, format: Option<&str>) -> Result<Option<Decoding>> {
    let d = defs();
    let Some(node) = tree.parse(view, 0, None, 0) else { return Ok(None) };
    let end = tree.node(node).end();
    let rest = &view[end..];
    if !rest.is_empty() {
        if rest.iter().any(|b| *b != 0) {
            args.log_warn(format!("{} bytes after the element at offset 0x{:X} are not decoded", rest.len(), end));
        } else {
            args.log_info(format!("{} bytes of zero padding after the element", rest.len()));
        }
    }
    if let Some(name) = format {
        let folded = name.to_lowercase();
        let Some((name, schema, _)) = d.roots.iter().find(|(n, _, _)| n.to_lowercase() == folded) else {
            return Err(Error::Value(format!("Unknown format: {}", name)));
        };
        args.log_info(format!("decoding as {}", name));
        return decode_element(tree, view, node, *schema, false).map(Some).map_err(|e| Error::Value(e.0));
    }
    let size = {
        let n = tree.node(node);
        n.end() - n.start
    };
    for (name, schema, floor) in &d.roots {
        if size < *floor {
            continue;
        }
        let Ok(decoding) = decode_element(tree, view, node, *schema, true) else { continue };
        args.log_info(format!("decoded as {}", name));
        return Ok(Some(decoding));
    }
    decode_element(tree, view, node, d.any, false).map(Some).map_err(|e| Error::Value(e.0))
}

/// `_report`
fn report(args: &Args, problems: &[Issue]) {
    let mut counts: Vec<(crate::asn1::tree::Problem, usize)> = Vec::new();
    for issue in problems {
        match counts.iter_mut().find(|(p, _)| *p == issue.problem) {
            Some(entry) => entry.1 += 1,
            None => counts.push((issue.problem, 1)),
        }
    }
    let mut order: Vec<usize> = (0..counts.len()).collect();
    order.sort_by_key(|&k| std::cmp::Reverse(counts[k].1));
    for k in order {
        let (problem, count) = counts[k];
        let positions: Vec<String> = problems
            .iter()
            .filter(|i| i.problem == problem)
            .map(|i| if i.detail.is_empty() { format!("0x{:X}", i.offset) } else { format!("0x{:X} ({})", i.offset, i.detail) })
            .collect();
        let listed = positions.iter().take(10).cloned().collect::<Vec<_>>().join(", ");
        let more = if count > 10 { format!(" and at {} more offsets", count - 10) } else { String::new() };
        args.log_warn(format!("{} at {}{}", problem.value(), listed, more));
    }
}

impl Unit for Asn1 {
    fn setup(&mut self, args: &mut Args) -> Result<()> {
        encoder::setup(args)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let format = args.opt_str("format")?.map(str::to_string);
        let input = &data.data;
        let result = crate::json::on_deep_stack(|| -> Result<Option<Vec<u8>>> {
            let view: Buf = Rc::from(&input[..]);
            let mut tree = Tree::new();
            let Some(decoding) = decoded(args, &mut tree, &view, format.as_deref())? else {
                args.log_info("the input holds no element");
                return Ok(None);
            };
            let problems = decoding.problems();
            if !problems.is_empty() {
                report(args, &problems);
            }
            encoder::to_json(args, plain(&decoding.value)).map(Some)
        })?;
        out.emit(result.unwrap_or_default());
        Ok(())
    }
}
