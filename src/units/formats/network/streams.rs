use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use crate::args::Args;
use crate::chunk::Chunk;
use crate::error::Result;
use crate::frame::ChunkIter;
use crate::unit::{Out, Shared, Unit};
use crate::value::Value;

use super::pcaplib::{
    parse_transport_segment, reassemble_tcp, reassemble_udp, Datagram, Protocol, TransportSegment, TCP_ACK, TCP_SYN,
};

/// The payloads of all packets of a frame, which the filter hands to `process` together with
/// the first packet: a port of the filter of `StreamReassemblyUnit`.
type Payloads = Rc<RefCell<Option<Vec<Vec<u8>>>>>;

fn collect(mut chunks: ChunkIter, payloads: Payloads) -> ChunkIter {
    let mut carrier: Option<Chunk> = None;
    let mut collected: Vec<Vec<u8>> = Vec::new();
    let mut done = false;
    Box::new(std::iter::from_fn(move || {
        if done {
            return None;
        }
        loop {
            match chunks.next() {
                Some(Err(error)) => {
                    done = true;
                    return Some(Err(error));
                }
                Some(Ok(chunk)) => {
                    if !chunk.visible() {
                        return Some(Ok(chunk));
                    }
                    collected.push(chunk.data.clone());
                    if carrier.is_none() {
                        carrier = Some(chunk);
                    }
                }
                None => {
                    done = true;
                    let mut carrier = carrier.take()?;
                    for stale in ["link", "time"] {
                        carrier.meta.discard(stale);
                    }
                    *payloads.borrow_mut() = Some(std::mem::take(&mut collected));
                    return Some(Ok(carrier));
                }
            }
        }
    }))
}

/// The segments of the given protocol in the packets that the filter collected, or in the
/// chunk itself when the unit is applied to a single chunk.
fn segments(data: &Chunk, payloads: &Payloads, protocol: Protocol) -> Vec<TransportSegment> {
    match payloads.borrow_mut().take() {
        Some(payloads) => payloads.iter().filter_map(|payload| parse_transport_segment(payload, protocol)).collect(),
        None => parse_transport_segment(&data.data, protocol).into_iter().collect(),
    }
}

fn is_capture(data: &[u8]) -> Option<bool> {
    super::pcap::handles(data)
}

type Endpoint = (String, u16);

/// The two endpoints of a conversation, regardless of the direction.
fn conversation(src_addr: &str, src_port: u16, dst_addr: &str, dst_port: u16) -> (Endpoint, Endpoint) {
    let a = (src_addr.to_string(), src_port);
    let b = (dst_addr.to_string(), dst_port);
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

fn socket(address: &str, port: u16) -> Value {
    Value::Str(format!("{}:{}", address, port))
}

/// Reassembles TCP streams from the network-layer packets emitted by `pcap`.
#[derive(Default)]
pub struct Tcp {
    payloads: Payloads,
}

impl Tcp {
    /// Determines the client endpoint of every conversation. The handshake is authoritative;
    /// without one, the endpoint with the higher port number is taken to be the client, and
    /// the source of the first segment if the ports are equal.
    fn identify_clients(segments: &[TransportSegment]) -> HashMap<(Endpoint, Endpoint), Endpoint> {
        let mut clients: HashMap<(Endpoint, Endpoint), Endpoint> = HashMap::new();
        let mut endpoints: Vec<((Endpoint, Endpoint), (Endpoint, Endpoint))> = Vec::new();
        for segment in segments {
            let src = (segment.src_addr.clone(), segment.src_port);
            let dst = (segment.dst_addr.clone(), segment.dst_port);
            let key = conversation(&segment.src_addr, segment.src_port, &segment.dst_addr, segment.dst_port);
            if !endpoints.iter().any(|(k, _)| *k == key) {
                endpoints.push((key.clone(), (src.clone(), dst.clone())));
            }
            if clients.contains_key(&key) {
                continue;
            }
            if segment.flags & TCP_SYN != 0 {
                clients.insert(key, if segment.flags & TCP_ACK != 0 { dst } else { src });
            }
        }
        for (key, (src, dst)) in endpoints {
            if clients.contains_key(&key) {
                continue;
            }
            let client = if src.1 == dst.1 || src.1 > dst.1 { src } else { dst };
            clients.insert(key, client);
        }
        clients
    }
}

impl Unit for Tcp {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        is_capture(data)
    }

    fn filter(&mut self, chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        collect(chunks, self.payloads.clone())
    }

    fn process(&mut self, data: &mut Chunk, args: &Args, out: &mut Out) -> Result<()> {
        let segments = segments(data, &self.payloads, Protocol::Tcp);
        let merge = args.flag("merge");
        let client = args.flag("client");
        let server = args.flag("server");

        let clients = Self::identify_clients(&segments);
        let datagrams = reassemble_tcp(&segments);
        let key = |d: &Datagram| conversation(&d.src_addr, d.src_port, &d.dst_addr, d.dst_port);
        let mut streams: Vec<(Endpoint, Endpoint)> = Vec::new();
        for datagram in &datagrams {
            let key = key(datagram);
            if !streams.contains(&key) {
                streams.push(key);
            }
        }
        let is_forward = |d: &Datagram| {
            clients.get(&key(d)).is_some_and(|client| client.0 == d.src_addr && client.1 == d.src_port)
        };
        let visible = |d: &Datagram| {
            let forward = is_forward(d);
            !(server && forward) && !(client && !forward)
        };
        let labels = |d: &Datagram| {
            let stream = streams.iter().position(|k| *k == key(d)).unwrap_or(0);
            [
                ("src", socket(&d.src_addr, d.src_port)),
                ("dst", socket(&d.dst_addr, d.dst_port)),
                ("stream", Value::int(stream)),
            ]
        };

        if !merge {
            for datagram in &datagrams {
                if visible(datagram) {
                    out.emit_labelled(datagram.payload.clone(), labels(datagram));
                }
            }
            return Ok(());
        }

        for stream in &streams {
            for forward in [true, false] {
                let parts: Vec<&Datagram> =
                    datagrams.iter().filter(|d| key(d) == *stream && is_forward(d) == forward).collect();
                let Some(head) = parts.first() else { continue };
                if !visible(head) {
                    continue;
                }
                let payload: Vec<u8> = parts.iter().flat_map(|part| part.payload.iter().copied()).collect();
                out.emit_labelled(payload, labels(head));
            }
        }
        Ok(())
    }
}

/// Extracts UDP datagrams from the network-layer packets emitted by `pcap`.
#[derive(Default)]
pub struct Udp {
    payloads: Payloads,
}

impl Unit for Udp {
    fn handles(&self, data: &[u8]) -> Option<bool> {
        is_capture(data)
    }

    fn filter(&mut self, chunks: ChunkIter, _args: &Shared) -> ChunkIter {
        collect(chunks, self.payloads.clone())
    }

    fn process(&mut self, data: &mut Chunk, _args: &Args, out: &mut Out) -> Result<()> {
        let segments = segments(data, &self.payloads, Protocol::Udp);
        for datagram in reassemble_udp(&segments) {
            out.emit_labelled(
                datagram.payload,
                [
                    ("src", socket(&datagram.src_addr, datagram.src_port)),
                    ("dst", socket(&datagram.dst_addr, datagram.dst_port)),
                ],
            );
        }
        Ok(())
    }
}
