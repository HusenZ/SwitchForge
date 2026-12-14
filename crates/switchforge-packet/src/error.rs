//! Parse errors. Every malformed or unsupported frame maps to exactly one variant.

use std::fmt;

/// Reason a frame was rejected by the parser.
///
/// Parsing never panics: every boundary is checked before it is read and any
/// violation is reported through one of these variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ParseError {
    /// Fewer than 14 bytes: not even an Ethernet header.
    EthernetTruncated { len: usize },
    /// Shorter than the configured minimum frame length (runt frame).
    FrameTooShort { len: usize, min: usize },
    /// Longer than the configured maximum frame length (giant frame).
    FrameTooLong { len: usize, max: usize },
    /// EtherType/length field is an IEEE 802.3 length (< 0x0600) or a VLAN tag,
    /// neither of which Phase 1 supports.
    UnsupportedEtherType { ethertype: u16 },
    /// Fewer than 20 bytes after the Ethernet header of an IPv4 frame.
    Ipv4Truncated { available: usize },
    /// IPv4 version field is not 4.
    Ipv4BadVersion { version: u8 },
    /// IPv4 IHL below 5 (20 bytes).
    Ipv4BadIhl { ihl: u8 },
    /// IHL claims more header bytes than the frame contains.
    Ipv4HeaderTruncated { header_len: usize, available: usize },
    /// Total length is smaller than the header or larger than the frame.
    Ipv4BadTotalLength {
        total_length: u16,
        header_len: usize,
        available: usize,
    },
    /// Header checksum does not verify.
    Ipv4BadChecksum { stored: u16, computed: u16 },
    /// Fewer than 20 bytes of TCP header inside the IPv4 payload.
    TcpTruncated { available: usize },
    /// TCP data offset below 5.
    TcpBadDataOffset { data_offset: u8 },
    /// TCP data offset claims more header bytes than the IPv4 payload contains.
    TcpHeaderTruncated { header_len: usize, available: usize },
    /// Fewer than 8 bytes of UDP header inside the IPv4 payload.
    UdpTruncated { available: usize },
    /// UDP length below 8 or larger than the IPv4 payload.
    UdpBadLength { length: u16, available: usize },
}

impl ParseError {
    /// A stable, machine-readable name for this error class (used in traces and counters).
    pub fn kind(&self) -> &'static str {
        match self {
            ParseError::EthernetTruncated { .. } => "ethernet_truncated",
            ParseError::FrameTooShort { .. } => "frame_too_short",
            ParseError::FrameTooLong { .. } => "frame_too_long",
            ParseError::UnsupportedEtherType { .. } => "unsupported_ethertype",
            ParseError::Ipv4Truncated { .. } => "ipv4_truncated",
            ParseError::Ipv4BadVersion { .. } => "ipv4_bad_version",
            ParseError::Ipv4BadIhl { .. } => "ipv4_bad_ihl",
            ParseError::Ipv4HeaderTruncated { .. } => "ipv4_header_truncated",
            ParseError::Ipv4BadTotalLength { .. } => "ipv4_bad_total_length",
            ParseError::Ipv4BadChecksum { .. } => "ipv4_bad_checksum",
            ParseError::TcpTruncated { .. } => "tcp_truncated",
            ParseError::TcpBadDataOffset { .. } => "tcp_bad_data_offset",
            ParseError::TcpHeaderTruncated { .. } => "tcp_header_truncated",
            ParseError::UdpTruncated { .. } => "udp_truncated",
            ParseError::UdpBadLength { .. } => "udp_bad_length",
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            ParseError::EthernetTruncated { len } => {
                write!(f, "frame of {len} bytes is shorter than an Ethernet header (14)")
            }
            ParseError::FrameTooShort { len, min } => {
                write!(f, "frame of {len} bytes is below the minimum of {min}")
            }
            ParseError::FrameTooLong { len, max } => {
                write!(f, "frame of {len} bytes exceeds the maximum of {max}")
            }
            ParseError::UnsupportedEtherType { ethertype } => {
                write!(f, "unsupported EtherType/length 0x{ethertype:04x}")
            }
            ParseError::Ipv4Truncated { available } => {
                write!(f, "IPv4 header needs 20 bytes, {available} available")
            }
            ParseError::Ipv4BadVersion { version } => write!(f, "IPv4 version field is {version}"),
            ParseError::Ipv4BadIhl { ihl } => write!(f, "IPv4 IHL {ihl} is below 5"),
            ParseError::Ipv4HeaderTruncated { header_len, available } => write!(
                f,
                "IPv4 header length {header_len} exceeds {available} available bytes"
            ),
            ParseError::Ipv4BadTotalLength { total_length, header_len, available } => write!(
                f,
                "IPv4 total length {total_length} invalid (header {header_len}, available {available})"
            ),
            ParseError::Ipv4BadChecksum { stored, computed } => write!(
                f,
                "IPv4 header checksum 0x{stored:04x} does not match computed 0x{computed:04x}"
            ),
            ParseError::TcpTruncated { available } => {
                write!(f, "TCP header needs 20 bytes, {available} available")
            }
            ParseError::TcpBadDataOffset { data_offset } => {
                write!(f, "TCP data offset {data_offset} is below 5")
            }
            ParseError::TcpHeaderTruncated { header_len, available } => write!(
                f,
                "TCP header length {header_len} exceeds {available} available bytes"
            ),
            ParseError::UdpTruncated { available } => {
                write!(f, "UDP header needs 8 bytes, {available} available")
            }
            ParseError::UdpBadLength { length, available } => write!(
                f,
                "UDP length {length} invalid ({available} bytes of IPv4 payload)"
            ),
        }
    }
}

impl std::error::Error for ParseError {}
