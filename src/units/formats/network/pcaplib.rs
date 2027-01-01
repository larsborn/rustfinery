//! Packet captures: reading PCAP and PCAP-NG files, unwrapping link layers, parsing IP, TCP and
//! UDP headers, and reassembling TCP streams.
//!
//! A port of `refinery.lib.pcap`.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::error::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkType {
    Unknown,
    Null,
    Ethernet,
    LinuxSll,
    RawIp,
}

impl LinkType {
    fn from(value: u32) -> LinkType {
        match value {
            0 => LinkType::Null,
            1 => LinkType::Ethernet,
            113 => LinkType::LinuxSll,
            228 => LinkType::RawIp,
            _ => LinkType::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            LinkType::Unknown => "UNKNOWN",
            LinkType::Null => "NULL",
            LinkType::Ethernet => "ETHERNET",
            LinkType::LinuxSll => "LINUX_SLL",
            LinkType::RawIp => "RAW_IP",
        }
    }
}

const ETHER_IPV4: u32 = 0x0800;
const ETHER_IPV6: u32 = 0x86DD;
const ETHER_VLAN: u32 = 0x8100;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    Tcp = 6,
    Udp = 17,
}

impl Protocol {
    fn from(value: u8) -> Option<Protocol> {
        match value {
            6 => Some(Protocol::Tcp),
            17 => Some(Protocol::Udp),
            _ => None,
        }
    }
}

pub const TCP_SYN: u8 = 0x02;
pub const TCP_ACK: u8 = 0x10;

pub struct CapturedPacket<'a> {
    pub link_type: LinkType,
    pub frame: &'a [u8],
    pub seconds: Option<f64>,
}

pub struct NetworkPacket<'a> {
    pub payload: &'a [u8],
    pub link_type: LinkType,
    pub seconds: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct TransportSegment {
    pub protocol: Protocol,
    pub src_addr: String,
    pub dst_addr: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Datagram {
    pub protocol: Protocol,
    pub src_addr: String,
    pub dst_addr: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// The data ended before a field was complete.
struct Eof;

/// Reads integers and byte strings from a buffer in the byte order that is currently set.
struct Reader<'a> {
    data: &'a [u8],
    position: usize,
    bigendian: bool,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8], bigendian: bool) -> Reader<'a> {
        Reader { data, position: 0, bigendian }
    }

    fn eof(&self) -> bool {
        self.position >= self.data.len()
    }

    fn tell(&self) -> usize {
        self.position
    }

    fn remaining(&self) -> usize {
        self.data.len() - self.position
    }

    fn read_exactly(&mut self, count: usize) -> std::result::Result<&'a [u8], Eof> {
        if count > self.remaining() {
            // A read that fails consumes what is left, as the reader of the reference does.
            self.position = self.data.len();
            return Err(Eof);
        }
        let start = self.position;
        self.position += count;
        Ok(&self.data[start..self.position])
    }

    fn uint(&mut self, size: usize) -> std::result::Result<u64, Eof> {
        let bytes = self.read_exactly(size)?;
        let mut value = 0u64;
        if self.bigendian {
            for b in bytes {
                value = value << 8 | *b as u64;
            }
        } else {
            for b in bytes.iter().rev() {
                value = value << 8 | *b as u64;
            }
        }
        Ok(value)
    }

    fn u8(&mut self) -> std::result::Result<u8, Eof> {
        Ok(self.uint(1)? as u8)
    }

    fn u16(&mut self) -> std::result::Result<u16, Eof> {
        Ok(self.uint(2)? as u16)
    }

    fn u32(&mut self) -> std::result::Result<u32, Eof> {
        Ok(self.uint(4)? as u32)
    }

    fn u64(&mut self) -> std::result::Result<u64, Eof> {
        self.uint(8)
    }
}

/// Reads the packets of a classic capture file. An invalid magic is an error; a file that is
/// cut off ends the list.
fn pcap_classic<'a>(reader: &mut Reader<'a>, packets: &mut Vec<CapturedPacket<'a>>) -> Result<()> {
    let Ok(magic) = reader.u32() else { return Ok(()) };
    let scale = match magic {
        0xA1B2C3D4 => {
            reader.bigendian = false;
            1e-6
        }
        0xA1B23C4D => {
            reader.bigendian = false;
            1e-9
        }
        0xD4C3B2A1 => {
            reader.bigendian = true;
            1e-6
        }
        0x4D3CB2A1 => {
            reader.bigendian = true;
            1e-9
        }
        _ => return Err(Error::Value(format!("invalid PCAP magic: 0x{:08X}", magic))),
    };
    // The versions, the time zone, the accuracy and the snapshot length are not used.
    let header = (|| -> std::result::Result<u32, Eof> {
        reader.u16()?;
        reader.u16()?;
        reader.u32()?;
        reader.u32()?;
        reader.u32()?;
        reader.u32()
    })();
    let Ok(link_type) = header else { return Ok(()) };
    let link_type = LinkType::from(link_type);
    while !reader.eof() {
        let record = (|| -> std::result::Result<(u32, u32, u32), Eof> {
            let seconds = reader.u32()?;
            let fraction = reader.u32()?;
            let included = reader.u32()?;
            reader.u32()?;
            Ok((seconds, fraction, included))
        })();
        let Ok((ts_sec, ts_frac, incl_len)) = record else { break };
        let Ok(frame) = reader.read_exactly(incl_len as usize) else { break };
        let seconds = ts_sec as f64 + ts_frac as f64 * scale;
        packets.push(CapturedPacket { link_type, frame, seconds: Some(seconds) });
    }
    Ok(())
}

fn ng_timestamp_scale(options: &[u8], bigendian: bool) -> f64 {
    let word = |at: usize| {
        let pair = [options[at], options[at + 1]];
        if bigendian {
            u16::from_be_bytes(pair) as usize
        } else {
            u16::from_le_bytes(pair) as usize
        }
    };
    let mut offset = 0;
    let mut scale = 1e-6;
    while offset + 4 <= options.len() {
        let code = word(offset);
        let size = word(offset + 2);
        offset += 4;
        if code == 0 {
            break;
        }
        if code == 9 && size >= 1 && offset < options.len() {
            let resolution = options[offset];
            if resolution & 0x80 != 0 {
                scale = 2f64.powi(-((resolution & 0x7F) as i32));
            } else {
                scale = 10f64.powf(-(resolution as f64));
            }
        }
        offset += (size + 3) & !3;
    }
    scale
}

enum Stop {
    Eof,
    Invalid(Error),
}

impl From<Eof> for Stop {
    fn from(_: Eof) -> Stop {
        Stop::Eof
    }
}

/// Reads the packets of a PCAP-NG file.
fn pcap_ng<'a>(reader: &mut Reader<'a>, packets: &mut Vec<CapturedPacket<'a>>) -> Result<()> {
    let mut interfaces: Vec<(LinkType, f64)> = Vec::new();
    while !reader.eof() {
        let block_start = reader.tell();
        let Ok(block_type) = reader.u32() else { break };
        let Ok(block_length) = reader.u32() else { break };
        let mut block_length = block_length as i64;
        let mut body_length = block_length - 12;
        if body_length < 0 {
            break;
        }
        let mut block = || -> std::result::Result<(), Stop> {
            match block_type {
                0x0A0D0D0A => {
                    interfaces.clear();
                    let bom = reader.u32()?;
                    let needs_swap = if bom == 0x1A2B3C4D {
                        let swap = reader.bigendian;
                        reader.bigendian = false;
                        swap
                    } else if bom == 0x4D3C2B1A {
                        let swap = !reader.bigendian;
                        reader.bigendian = true;
                        swap
                    } else {
                        return Err(Stop::Invalid(Error::Value(format!(
                            "invalid PCAP-NG byte order magic: 0x{:08X}",
                            bom
                        ))));
                    };
                    if needs_swap {
                        block_length = (block_length as u32).swap_bytes() as i64;
                    }
                    body_length = block_length - 12;
                    reader.u16()?;
                    reader.u16()?;
                    reader.u64()?;
                    let remaining = body_length - (reader.tell() as i64 - block_start as i64 - 8);
                    if remaining > 0 {
                        reader.read_exactly(remaining as usize)?;
                    }
                }
                0x00000001 => {
                    let link_type = LinkType::from(reader.u16()? as u32);
                    reader.u16()?;
                    reader.u32()?;
                    let remaining = body_length - 8;
                    let options: &[u8] = if remaining > 0 { reader.read_exactly(remaining as usize)? } else { &[] };
                    let scale = ng_timestamp_scale(options, reader.bigendian);
                    interfaces.push((link_type, scale));
                }
                0x00000006 => {
                    let interface = reader.u32()? as usize;
                    let high = reader.u32()? as u64;
                    let low = reader.u32()? as u64;
                    let captured = reader.u32()? as i64;
                    reader.u32()?;
                    let (link_type, scale) = interfaces.get(interface).copied().unwrap_or((LinkType::Ethernet, 1e-6));
                    let frame = reader.read_exactly(captured as usize)?;
                    let seconds = ((high << 32) | low) as f64 * scale;
                    packets.push(CapturedPacket { link_type, frame, seconds: Some(seconds) });
                    let padded = (captured + 3) & !3;
                    let skip = padded - captured;
                    let remaining = body_length - 20 - padded;
                    if skip > 0 {
                        reader.read_exactly(skip as usize)?;
                    }
                    if remaining > 0 {
                        reader.read_exactly(remaining as usize)?;
                    }
                }
                _ => {
                    reader.read_exactly(body_length as usize)?;
                }
            }
            // The length of the block is repeated at its end.
            reader.u32()?;
            Ok(())
        };
        match block() {
            Ok(()) => {}
            Err(Stop::Eof) => break,
            Err(Stop::Invalid(error)) => return Err(error),
        }
    }
    Ok(())
}

/// The raw link-layer frames of a classic PCAP or PCAP-NG capture, and the error that ended
/// the reading, if any: the packets before it are valid.
pub fn captured_packets(data: &[u8]) -> (Vec<CapturedPacket<'_>>, Option<Error>) {
    let mut packets = Vec::new();
    let mut reader = Reader::new(data, false);
    let result = if data.starts_with(b"\x0A\x0D\x0D\x0A") {
        pcap_ng(&mut reader, &mut packets)
    } else {
        pcap_classic(&mut reader, &mut packets)
    };
    (packets, result.err())
}

/// Removes the link layer of a frame; `None` if the frame does not carry IPv4 or IPv6.
fn parse_link_layer(link_type: LinkType, frame: &[u8]) -> Option<&[u8]> {
    let be16 = |data: &[u8], at: usize| u16::from_be_bytes([data[at], data[at + 1]]) as u32;
    match link_type {
        LinkType::Ethernet => {
            if frame.len() < 14 {
                return None;
            }
            let mut etype = be16(frame, 12);
            let mut payload = &frame[14..];
            while etype == ETHER_VLAN {
                if payload.len() < 4 {
                    return None;
                }
                etype = be16(payload, 2);
                payload = &payload[4..];
            }
            (etype == ETHER_IPV4 || etype == ETHER_IPV6).then_some(payload)
        }
        LinkType::Null => {
            if frame.len() < 4 {
                return None;
            }
            let family = u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]);
            matches!(family, 2 | 24 | 28 | 30).then_some(&frame[4..])
        }
        LinkType::LinuxSll => {
            if frame.len() < 16 {
                return None;
            }
            let etype = be16(frame, 14);
            (etype == ETHER_IPV4 || etype == ETHER_IPV6).then_some(&frame[16..])
        }
        LinkType::RawIp => {
            let version = frame.first()? >> 4;
            (version == 4 || version == 6).then_some(frame)
        }
        LinkType::Unknown => None,
    }
}

/// The network-layer payloads of a capture: the data of each packet from its IP header on.
pub fn network_layers(data: &[u8]) -> (Vec<NetworkPacket<'_>>, Option<Error>) {
    let (packets, error) = captured_packets(data);
    let layers = packets
        .into_iter()
        .filter_map(|packet| {
            let payload = parse_link_layer(packet.link_type, packet.frame)?;
            Some(NetworkPacket { payload, link_type: packet.link_type, seconds: packet.seconds })
        })
        .collect();
    (layers, error)
}

struct IpPacket<'a> {
    protocol: Protocol,
    src: String,
    dst: String,
    payload: &'a [u8],
}

fn ipv4(data: &[u8]) -> Option<IpPacket<'_>> {
    let mut reader = Reader::new(data, true);
    let ihl = (reader.u8().ok()? & 0x0F) as usize * 4;
    if ihl < 20 {
        return None;
    }
    reader.u8().ok()?;
    let total_length = reader.u16().ok()? as usize;
    reader.u16().ok()?;
    if reader.u16().ok()? & 0x1FFF != 0 {
        // Only the first fragment of a fragmented packet is read.
        return None;
    }
    reader.u8().ok()?;
    let protocol = Protocol::from(reader.u8().ok()?)?;
    reader.u16().ok()?;
    let src = reader.read_exactly(4).ok()?;
    let dst = reader.read_exactly(4).ok()?;
    let address = |b: &[u8]| Ipv4Addr::new(b[0], b[1], b[2], b[3]).to_string();
    if ihl > 20 {
        reader.read_exactly(ihl - 20).ok()?;
    }
    // Packets that were captured at a network card with TCP segmentation offload carry a zero
    // total length, because the card never filled in the field.
    let remaining = if total_length == 0 {
        reader.remaining()
    } else {
        total_length.saturating_sub(ihl).min(reader.remaining())
    };
    let payload = reader.read_exactly(remaining).ok()?;
    Some(IpPacket { protocol, src: address(src), dst: address(dst), payload })
}

fn ipv6(data: &[u8]) -> Option<IpPacket<'_>> {
    let mut reader = Reader::new(data, true);
    reader.u32().ok()?;
    let payload_length = reader.u16().ok()? as usize;
    let mut next_header = reader.u8().ok()?;
    reader.u8().ok()?;
    let address = |b: &[u8]| {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(b);
        Ipv6Addr::from(octets).to_string()
    };
    let src = address(reader.read_exactly(16).ok()?);
    let dst = address(reader.read_exactly(16).ok()?);
    // A zero payload length is written by segmentation offload and by jumbograms.
    let payload_size = if payload_length == 0 { reader.remaining() } else { payload_length.min(reader.remaining()) };
    let payload_start = reader.tell();
    while matches!(next_header, 0 | 43 | 44 | 60 | 135 | 139 | 140) {
        if next_header == 44 {
            return None;
        }
        let ext_next = reader.u8().ok()?;
        let ext_len = (reader.u8().ok()? as usize + 1) * 8;
        if ext_len > 2 {
            reader.read_exactly(ext_len - 2).ok()?;
        }
        next_header = ext_next;
    }
    let protocol = Protocol::from(next_header)?;
    let consumed = reader.tell() - payload_start;
    let payload = reader.read_exactly(payload_size.saturating_sub(consumed)).ok()?;
    Some(IpPacket { protocol, src, dst, payload })
}

/// Parses a network-layer payload into a segment of the given protocol; `None` if the payload
/// does not parse or carries another protocol.
pub fn parse_transport_segment(network_payload: &[u8], protocol: Protocol) -> Option<TransportSegment> {
    let version = network_payload.first()? >> 4;
    let ip = match version {
        4 => ipv4(network_payload)?,
        6 => ipv6(network_payload)?,
        _ => return None,
    };
    if ip.protocol != protocol {
        return None;
    }
    let mut reader = Reader::new(ip.payload, true);
    let src_port = reader.u16().ok()?;
    let dst_port = reader.u16().ok()?;
    match protocol {
        Protocol::Tcp => {
            let seq = reader.u32().ok()?;
            let ack = reader.u32().ok()?;
            let data_offset = ((reader.u8().ok()? >> 4) & 0x0F) as usize * 4;
            if data_offset < 20 {
                return None;
            }
            let flags = reader.u8().ok()?;
            reader.u16().ok()?;
            reader.u16().ok()?;
            reader.u16().ok()?;
            if data_offset > 20 {
                reader.read_exactly(data_offset - 20).ok()?;
            }
            let payload = reader.read_exactly(reader.remaining()).ok()?.to_vec();
            Some(TransportSegment { protocol, src_addr: ip.src, dst_addr: ip.dst, src_port, dst_port, seq, ack, flags, payload })
        }
        Protocol::Udp => {
            let length = reader.u16().ok()? as i64;
            reader.u16().ok()?;
            let mut payload_length = length - 8;
            if payload_length < 0 || payload_length > reader.remaining() as i64 {
                payload_length = reader.remaining() as i64;
            }
            let payload = reader.read_exactly(payload_length as usize).ok()?.to_vec();
            Some(TransportSegment {
                protocol,
                src_addr: ip.src,
                dst_addr: ip.dst,
                src_port,
                dst_port,
                seq: 0,
                ack: 0,
                flags: 0,
                payload,
            })
        }
    }
}

/// The signed 32-bit distance from the sequence number `b` to `a`.
fn seq_delta(a: u32, b: u32) -> i64 {
    a.wrapping_sub(b) as i32 as i64
}

/// Puts the segments of one direction of a conversation in order and removes what overlaps.
fn reassemble(segments: &[(u32, &[u8], usize)]) -> Vec<u8> {
    let Some(first) = segments.first() else { return Vec::new() };
    let anchor = first.0;
    let mut ordered: Vec<&(u32, &[u8], usize)> = segments.iter().collect();
    ordered.sort_by_key(|s| (seq_delta(s.0, anchor), s.2));
    let mut result = Vec::new();
    let mut next_off = seq_delta(ordered[0].0, anchor);
    for (seq, data, _) in ordered {
        let off = seq_delta(*seq, anchor);
        let length = data.len() as i64;
        if off + length <= next_off {
            continue;
        }
        if off < next_off {
            result.extend_from_slice(&data[(next_off - off) as usize..]);
        } else {
            result.extend_from_slice(data);
        }
        next_off = off + length;
    }
    result
}

/// Reassembles TCP segments into datagrams. Segments are grouped by their addresses, ports and
/// acknowledgement number, so that each half of every exchange becomes one datagram; the
/// datagrams are in the order of the first segment that contributes to each.
pub fn reassemble_tcp(segments: &[TransportSegment]) -> Vec<Datagram> {
    type Key<'a> = (&'a str, u16, &'a str, u16, u32);
    let mut first_index: HashMap<Key, usize> = HashMap::new();
    let mut order: Vec<Key> = Vec::new();
    let mut flows: HashMap<Key, Vec<(u32, &[u8], usize)>> = HashMap::new();
    for (index, segment) in segments.iter().enumerate() {
        let key: Key = (&segment.src_addr, segment.src_port, &segment.dst_addr, segment.dst_port, segment.ack);
        first_index.entry(key).or_insert(index);
        if !segment.payload.is_empty() {
            flows
                .entry(key)
                .or_insert_with(|| {
                    order.push(key);
                    Vec::new()
                })
                .push((segment.seq, &segment.payload, index));
        }
    }
    let mut datagrams: Vec<(usize, Datagram)> = Vec::new();
    for key in order {
        let payload = reassemble(&flows[&key]);
        if !payload.is_empty() {
            datagrams.push((
                first_index[&key],
                Datagram {
                    protocol: Protocol::Tcp,
                    src_addr: key.0.to_string(),
                    dst_addr: key.2.to_string(),
                    src_port: key.1,
                    dst_port: key.3,
                    payload,
                },
            ));
        }
    }
    datagrams.sort_by_key(|item| item.0);
    datagrams.into_iter().map(|item| item.1).collect()
}

/// Every UDP segment with a payload is one datagram.
pub fn reassemble_udp(segments: &[TransportSegment]) -> Vec<Datagram> {
    segments
        .iter()
        .filter(|segment| !segment.payload.is_empty())
        .map(|segment| Datagram {
            protocol: Protocol::Udp,
            src_addr: segment.src_addr.clone(),
            dst_addr: segment.dst_addr.clone(),
            src_port: segment.src_port,
            dst_port: segment.dst_port,
            payload: segment.payload.clone(),
        })
        .collect()
}
