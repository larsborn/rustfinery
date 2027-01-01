use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::unit::{Out, Unit};
use crate::value::Value;

use super::pcaplib::{captured_packets, network_layers, LinkType};

/// Extracts packets from packet capture (PCAP and PCAP-NG) files.
#[derive(Default)]
pub struct Pcap;

/// Whether the data starts with the magic of a capture file.
pub fn handles(data: &[u8]) -> Option<bool> {
    const MAGICS: [&[u8]; 5] =
        [b"\xD4\xC3\xB2\xA1", b"\xA1\xB2\xC3\xD4", b"\x4D\x3C\xB2\xA1", b"\xA1\xB2\x3C\x4D", b"\x0A\x0D\x0D\x0A"];
    if data.len() >= 4 && MAGICS.contains(&&data[..4]) {
        Some(true)
    } else {
        None
    }
}

/// The time of a capture as `datetime.fromtimestamp(seconds, utc).isoformat(' ', 'seconds')`
/// gives it; `None` for a time that the reference implementation cannot convert.
fn timestamp(seconds: f64) -> Option<String> {
    // The largest time that the C runtime converts to a date; this differs between systems.
    const LIMIT: f64 = if cfg!(windows) { 32536850399.0 } else { 253402300799.0 };
    if !seconds.is_finite() {
        return None;
    }
    let mut whole = seconds.trunc();
    // The time is rounded to microseconds before the seconds are taken from it.
    let micro = (seconds.fract() * 1e6).round_ties_even();
    if micro >= 1e6 {
        whole += 1.0;
    } else if micro < 0.0 {
        whole -= 1.0;
    }
    if !(0.0..=LIMIT).contains(&whole) {
        return None;
    }
    let time = chrono::DateTime::from_timestamp(whole as i64, 0)?;
    Some(time.format("%Y-%m-%d %H:%M:%S+00:00").to_string())
}

fn pack(payload: &[u8], link: LinkType, seconds: Option<f64>, out: &mut Out) {
    let mut meta = vec![("link", Value::Str(link.name().to_string()))];
    if let Some(time) = seconds.and_then(timestamp) {
        meta.push(("time", Value::Str(time)));
    }
    out.emit_labelled(payload.to_vec(), meta);
}

impl Unit for Pcap {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        handles(data)
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let error = if args.flag("link") {
            let (packets, error) = captured_packets(&data.data);
            for packet in packets {
                pack(packet.frame, packet.link_type, packet.seconds, out);
            }
            error
        } else {
            let (packets, error) = network_layers(&data.data);
            for packet in packets {
                pack(packet.payload, packet.link_type, packet.seconds, out);
            }
            error
        };
        match error {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
}
