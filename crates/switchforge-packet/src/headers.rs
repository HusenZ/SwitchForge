//! Parsed header representations and the parser itself.
//!
//! The parser is zero-copy over a borrowed frame: it reads fixed offsets after
//! checking that they exist and never mutates or copies the frame.

use crate::checksum::internet_checksum;
use crate::error::ParseError;
use crate::mac::MacAddr;
use std::net::Ipv4Addr;

/// Length of an Ethernet II header (destination, source, EtherType).
pub const ETHERNET_HEADER_LEN: usize = 14;
/// Minimum IPv4 header length (IHL = 5).
pub const IPV4_MIN_HEADER_LEN: usize = 20;
/// Minimum TCP header length (data offset = 5).
pub const TCP_MIN_HEADER_LEN: usize = 20;
/// UDP header length.
pub const UDP_HEADER_LEN: usize = 8;

/// EtherType for IPv4.
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// EtherType for ARP.
pub const ETHERTYPE_ARP: u16 = 0x0806;
/// EtherType for IPv6 (carried, not parsed, in Phase 1).
pub const ETHERTYPE_IPV6: u16 = 0x86dd;
/// IEEE 802.1Q VLAN tag (not supported in Phase 1).
pub const ETHERTYPE_VLAN: u16 = 0x8100;
/// IEEE 802.1ad service VLAN tag (not supported in Phase 1).
pub const ETHERTYPE_QINQ: u16 = 0x88a8;
/// Legacy pre-standard Q-in-Q tag (not supported in Phase 1).
pub const ETHERTYPE_QINQ_LEGACY: u16 = 0x9100;

/// IP protocol number for TCP.
pub const IPPROTO_TCP: u8 = 6;
/// IP protocol number for UDP.
pub const IPPROTO_UDP: u8 = 17;
/// IP protocol number for ICMP.
pub const IPPROTO_ICMP: u8 = 1;

/// Smallest Ethernet frame without FCS (64 bytes on the wire minus the 4-byte FCS).
pub const ETHERNET_MIN_FRAME_LEN: usize = 60;
/// Default maximum accepted frame length (jumbo frames up to 9216 bytes).
pub const DEFAULT_MAX_FRAME_LEN: usize = 9216;

/// Tunable parser strictness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    /// Frames shorter than this are rejected as runts. Must be at least 14.
    pub min_frame_len: usize,
    /// Frames longer than this are rejected as giants.
    pub max_frame_len: usize,
    /// When true, the IPv4 header checksum must verify.
    pub verify_ipv4_checksum: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        ParseOptions {
            min_frame_len: ETHERNET_MIN_FRAME_LEN,
            max_frame_len: DEFAULT_MAX_FRAME_LEN,
            verify_ipv4_checksum: true,
        }
    }
}

/// Ethernet II header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EthernetHeader {
    pub dst: MacAddr,
    pub src: MacAddr,
    pub ethertype: u16,
}

/// IPv4 header (options are validated for length and skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Header {
    /// Header length in 32-bit words (5..=15).
    pub ihl: u8,
    pub dscp_ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    /// The three flag bits (reserved, DF, MF) in the low bits.
    pub flags: u8,
    /// Fragment offset in 8-byte units.
    pub fragment_offset: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
}

impl Ipv4Header {
    /// Header length in bytes.
    pub fn header_len(&self) -> usize {
        usize::from(self.ihl) * 4
    }

    /// True when the More Fragments flag is set.
    pub fn more_fragments(&self) -> bool {
        self.flags & 0b001 != 0
    }

    /// True when this datagram is a fragment (MF set or non-zero offset).
    pub fn is_fragment(&self) -> bool {
        self.more_fragments() || self.fragment_offset != 0
    }
}

/// TCP header (options are validated for length and skipped).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    /// Header length in 32-bit words (5..=15).
    pub data_offset: u8,
    /// The nine flag bits NS..FIN.
    pub flags: u16,
    pub window: u16,
    pub checksum: u16,
    pub urgent: u16,
}

/// UDP header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub length: u16,
    pub checksum: u16,
}

/// Transport-layer content of an IPv4 datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp(TcpHeader),
    Udp(UdpHeader),
    /// Any other IP protocol; its payload is not inspected.
    Other,
    /// A non-initial fragment: there is no transport header to read.
    NonInitialFragment,
}

/// Network-layer content of an Ethernet frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Network {
    Ipv4 {
        header: Ipv4Header,
        transport: Transport,
    },
    /// Any supported non-IPv4 EtherType (ARP, IPv6, ...): carried as an L2-only frame.
    Other,
}

/// A successfully parsed frame. It borrows nothing; the original bytes stay with the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedPacket {
    pub ethernet: EthernetHeader,
    pub network: Network,
    pub frame_len: usize,
}

/// The header fields the forwarding pipeline can match on.
///
/// Fields that a frame does not carry are `None` (for example L4 ports of an ICMP datagram).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketFields {
    pub src_mac: MacAddr,
    pub dst_mac: MacAddr,
    pub ethertype: u16,
    pub src_ip: Option<Ipv4Addr>,
    pub dst_ip: Option<Ipv4Addr>,
    pub ip_proto: Option<u8>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
}

impl ParsedPacket {
    /// Extracts the match fields.
    pub fn fields(&self) -> PacketFields {
        let mut f = PacketFields {
            src_mac: self.ethernet.src,
            dst_mac: self.ethernet.dst,
            ethertype: self.ethernet.ethertype,
            src_ip: None,
            dst_ip: None,
            ip_proto: None,
            src_port: None,
            dst_port: None,
        };
        if let Network::Ipv4 { header, transport } = &self.network {
            f.src_ip = Some(header.src);
            f.dst_ip = Some(header.dst);
            f.ip_proto = Some(header.protocol);
            match transport {
                Transport::Tcp(t) => {
                    f.src_port = Some(t.src_port);
                    f.dst_port = Some(t.dst_port);
                }
                Transport::Udp(u) => {
                    f.src_port = Some(u.src_port);
                    f.dst_port = Some(u.dst_port);
                }
                Transport::Other | Transport::NonInitialFragment => {}
            }
        }
        f
    }
}

#[inline]
fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

#[inline]
fn be32(b: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

#[inline]
fn mac_at(b: &[u8], at: usize) -> MacAddr {
    let mut m = [0u8; 6];
    m.copy_from_slice(&b[at..at + 6]);
    MacAddr(m)
}

/// Parses an Ethernet II frame (without FCS).
///
/// Never panics. Any frame that cannot be fully validated is rejected with a [`ParseError`].
pub fn parse(frame: &[u8], opts: &ParseOptions) -> Result<ParsedPacket, ParseError> {
    let len = frame.len();
    if len < ETHERNET_HEADER_LEN {
        return Err(ParseError::EthernetTruncated { len });
    }
    if len < opts.min_frame_len {
        return Err(ParseError::FrameTooShort {
            len,
            min: opts.min_frame_len,
        });
    }
    if len > opts.max_frame_len {
        return Err(ParseError::FrameTooLong {
            len,
            max: opts.max_frame_len,
        });
    }

    let ethernet = EthernetHeader {
        dst: mac_at(frame, 0),
        src: mac_at(frame, 6),
        ethertype: be16(frame, 12),
    };
    let et = ethernet.ethertype;
    if et < 0x0600 || et == ETHERTYPE_VLAN || et == ETHERTYPE_QINQ || et == ETHERTYPE_QINQ_LEGACY {
        return Err(ParseError::UnsupportedEtherType { ethertype: et });
    }

    let network = if et == ETHERTYPE_IPV4 {
        parse_ipv4(&frame[ETHERNET_HEADER_LEN..], opts)?
    } else {
        Network::Other
    };

    Ok(ParsedPacket {
        ethernet,
        network,
        frame_len: len,
    })
}

fn parse_ipv4(b: &[u8], opts: &ParseOptions) -> Result<Network, ParseError> {
    let available = b.len();
    if available < IPV4_MIN_HEADER_LEN {
        return Err(ParseError::Ipv4Truncated { available });
    }
    let version = b[0] >> 4;
    if version != 4 {
        return Err(ParseError::Ipv4BadVersion { version });
    }
    let ihl = b[0] & 0x0f;
    if ihl < 5 {
        return Err(ParseError::Ipv4BadIhl { ihl });
    }
    let header_len = usize::from(ihl) * 4;
    if header_len > available {
        return Err(ParseError::Ipv4HeaderTruncated {
            header_len,
            available,
        });
    }
    let total_length = be16(b, 2);
    let tl = usize::from(total_length);
    // Bytes past total_length are Ethernet padding and are permitted.
    if tl < header_len || tl > available {
        return Err(ParseError::Ipv4BadTotalLength {
            total_length,
            header_len,
            available,
        });
    }
    if opts.verify_ipv4_checksum {
        // Summing a header that includes a valid checksum yields zero.
        let residue = internet_checksum(&b[..header_len]);
        if residue != 0 {
            let stored = be16(b, 10);
            let mut copy = [0u8; 60];
            copy[..header_len].copy_from_slice(&b[..header_len]);
            copy[10] = 0;
            copy[11] = 0;
            let computed = internet_checksum(&copy[..header_len]);
            return Err(ParseError::Ipv4BadChecksum { stored, computed });
        }
    }
    let flags_frag = be16(b, 6);
    let header = Ipv4Header {
        ihl,
        dscp_ecn: b[1],
        total_length,
        identification: be16(b, 4),
        flags: (flags_frag >> 13) as u8,
        fragment_offset: flags_frag & 0x1fff,
        ttl: b[8],
        protocol: b[9],
        checksum: be16(b, 10),
        src: Ipv4Addr::new(b[12], b[13], b[14], b[15]),
        dst: Ipv4Addr::new(b[16], b[17], b[18], b[19]),
    };

    let payload = &b[header_len..tl];
    let transport = if header.fragment_offset != 0 {
        Transport::NonInitialFragment
    } else {
        match header.protocol {
            IPPROTO_TCP => Transport::Tcp(parse_tcp(payload)?),
            IPPROTO_UDP => Transport::Udp(parse_udp(payload, header.more_fragments())?),
            _ => Transport::Other,
        }
    };
    Ok(Network::Ipv4 { header, transport })
}

fn parse_tcp(b: &[u8]) -> Result<TcpHeader, ParseError> {
    let available = b.len();
    if available < TCP_MIN_HEADER_LEN {
        return Err(ParseError::TcpTruncated { available });
    }
    let data_offset = b[12] >> 4;
    if data_offset < 5 {
        return Err(ParseError::TcpBadDataOffset { data_offset });
    }
    let header_len = usize::from(data_offset) * 4;
    if header_len > available {
        return Err(ParseError::TcpHeaderTruncated {
            header_len,
            available,
        });
    }
    Ok(TcpHeader {
        src_port: be16(b, 0),
        dst_port: be16(b, 2),
        seq: be32(b, 4),
        ack: be32(b, 8),
        data_offset,
        flags: (u16::from(b[12] & 0x01) << 8) | u16::from(b[13]),
        window: be16(b, 14),
        checksum: be16(b, 16),
        urgent: be16(b, 18),
    })
}

fn parse_udp(b: &[u8], more_fragments: bool) -> Result<UdpHeader, ParseError> {
    let available = b.len();
    if available < UDP_HEADER_LEN {
        return Err(ParseError::UdpTruncated { available });
    }
    let length = be16(b, 4);
    let l = usize::from(length);
    // In a first fragment the UDP length covers the whole datagram, so only the
    // lower bound can be checked.
    if l < UDP_HEADER_LEN || (!more_fragments && l > available) {
        return Err(ParseError::UdpBadLength { length, available });
    }
    Ok(UdpHeader {
        src_port: be16(b, 0),
        dst_port: be16(b, 2),
        length,
        checksum: be16(b, 6),
    })
}
