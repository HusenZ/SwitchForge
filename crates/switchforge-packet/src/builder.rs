//! Construction of well-formed frames for workloads and tests.
//!
//! Built frames carry correct IPv4 header checksums and correct TCP/UDP
//! checksums (computed over the IPv4 pseudo-header), and are padded to the
//! 60-byte Ethernet minimum.

use crate::checksum::internet_checksum;
use crate::headers::{
    ETHERNET_HEADER_LEN, ETHERNET_MIN_FRAME_LEN, ETHERTYPE_IPV4, IPPROTO_TCP, IPPROTO_UDP,
    IPV4_MIN_HEADER_LEN, TCP_MIN_HEADER_LEN, UDP_HEADER_LEN,
};
use crate::mac::MacAddr;
use std::net::Ipv4Addr;

/// IPv4 header parameters for [`build_ipv4_frame`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Spec {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub ttl: u8,
    pub dscp_ecn: u8,
    pub identification: u16,
}

impl Ipv4Spec {
    /// A spec with TTL 64 and zeroed DSCP/identification.
    pub fn new(src: Ipv4Addr, dst: Ipv4Addr) -> Self {
        Ipv4Spec {
            src,
            dst,
            ttl: 64,
            dscp_ecn: 0,
            identification: 0,
        }
    }
}

/// Transport layer to place inside the IPv4 datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum L4Spec {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: u8,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    /// No transport header; the given IP protocol number is used and the payload follows directly.
    Raw {
        protocol: u8,
    },
}

/// Deterministic payload filler: byte `i` is `i mod 251` (a prime, so patterns do not align).
pub fn payload_pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// Builds an Ethernet II frame with `payload`, padded with zeros to 60 bytes.
pub fn build_ethernet_frame(dst: MacAddr, src: MacAddr, ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut f =
        Vec::with_capacity((ETHERNET_HEADER_LEN + payload.len()).max(ETHERNET_MIN_FRAME_LEN));
    f.extend_from_slice(&dst.0);
    f.extend_from_slice(&src.0);
    f.extend_from_slice(&ethertype.to_be_bytes());
    f.extend_from_slice(payload);
    if f.len() < ETHERNET_MIN_FRAME_LEN {
        f.resize(ETHERNET_MIN_FRAME_LEN, 0);
    }
    f
}

/// Error returned when a requested frame cannot be represented.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildError(pub String);

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BuildError {}

/// Builds a complete Ethernet/IPv4/(TCP|UDP|raw) frame with `payload_len` bytes of
/// application payload from [`payload_pattern`].
pub fn build_ipv4_frame(
    dst_mac: MacAddr,
    src_mac: MacAddr,
    ip: &Ipv4Spec,
    l4: &L4Spec,
    payload_len: usize,
) -> Result<Vec<u8>, BuildError> {
    let (protocol, l4_header_len) = match l4 {
        L4Spec::Tcp { .. } => (IPPROTO_TCP, TCP_MIN_HEADER_LEN),
        L4Spec::Udp { .. } => (IPPROTO_UDP, UDP_HEADER_LEN),
        L4Spec::Raw { protocol } => (*protocol, 0),
    };
    let total = IPV4_MIN_HEADER_LEN + l4_header_len + payload_len;
    if total > usize::from(u16::MAX) {
        return Err(BuildError(format!(
            "IPv4 datagram of {total} bytes exceeds 65535"
        )));
    }
    let payload = payload_pattern(payload_len);

    let mut seg = Vec::with_capacity(l4_header_len + payload_len);
    match *l4 {
        L4Spec::Tcp {
            src_port,
            dst_port,
            flags,
        } => {
            seg.extend_from_slice(&src_port.to_be_bytes());
            seg.extend_from_slice(&dst_port.to_be_bytes());
            seg.extend_from_slice(&1u32.to_be_bytes()); // seq
            seg.extend_from_slice(&0u32.to_be_bytes()); // ack
            seg.push(5 << 4); // data offset 5, no options
            seg.push(flags);
            seg.extend_from_slice(&65535u16.to_be_bytes()); // window
            seg.extend_from_slice(&[0, 0]); // checksum placeholder
            seg.extend_from_slice(&[0, 0]); // urgent
        }
        L4Spec::Udp { src_port, dst_port } => {
            let len = (UDP_HEADER_LEN + payload_len) as u16;
            seg.extend_from_slice(&src_port.to_be_bytes());
            seg.extend_from_slice(&dst_port.to_be_bytes());
            seg.extend_from_slice(&len.to_be_bytes());
            seg.extend_from_slice(&[0, 0]);
        }
        L4Spec::Raw { .. } => {}
    }
    seg.extend_from_slice(&payload);

    let csum_at = match l4 {
        L4Spec::Tcp { .. } => Some(16),
        L4Spec::Udp { .. } => Some(6),
        L4Spec::Raw { .. } => None,
    };
    if let Some(at) = csum_at {
        let mut pseudo = Vec::with_capacity(12 + seg.len());
        pseudo.extend_from_slice(&ip.src.octets());
        pseudo.extend_from_slice(&ip.dst.octets());
        pseudo.push(0);
        pseudo.push(protocol);
        pseudo.extend_from_slice(&(seg.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(&seg);
        let mut c = internet_checksum(&pseudo);
        if protocol == IPPROTO_UDP && c == 0 {
            c = 0xffff; // RFC 768: a computed zero is transmitted as all ones.
        }
        seg[at..at + 2].copy_from_slice(&c.to_be_bytes());
    }

    let mut iph = [0u8; IPV4_MIN_HEADER_LEN];
    iph[0] = 0x45;
    iph[1] = ip.dscp_ecn;
    iph[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    iph[4..6].copy_from_slice(&ip.identification.to_be_bytes());
    iph[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF
    iph[8] = ip.ttl;
    iph[9] = protocol;
    iph[12..16].copy_from_slice(&ip.src.octets());
    iph[16..20].copy_from_slice(&ip.dst.octets());
    let c = internet_checksum(&iph);
    iph[10..12].copy_from_slice(&c.to_be_bytes());

    let mut l3 = Vec::with_capacity(total);
    l3.extend_from_slice(&iph);
    l3.extend_from_slice(&seg);
    Ok(build_ethernet_frame(dst_mac, src_mac, ETHERTYPE_IPV4, &l3))
}
