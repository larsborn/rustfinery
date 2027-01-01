//! Units of the group `formats`, part `network`.

pub mod dns;
pub mod http;
pub mod pcap;
pub mod pcaplib;
pub mod streams;

#[cfg(test)]
mod tests;

crate::units::unit_entries! {
    "dns" => dns::Dns,
    "http" => http::Http,
    "pcap" => pcap::Pcap,
    "tcp" => streams::Tcp,
    "udp" => streams::Udp,
}
