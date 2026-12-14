//! # switchforge-packet
//!
//! Safe, zero-copy parsing of Ethernet II, IPv4, TCP and UDP headers, plus a
//! builder for well-formed frames.
//!
//! The parser validates every length field against the bytes actually present
//! and returns a [`ParseError`] instead of panicking on malformed input. It
//! never modifies the frame it reads.

#![forbid(unsafe_code)]
#![warn(missing_debug_implementations)]

pub mod builder;
pub mod checksum;
pub mod error;
pub mod headers;
pub mod mac;

pub use builder::{
    build_ethernet_frame, build_ipv4_frame, payload_pattern, BuildError, Ipv4Spec, L4Spec,
};
pub use checksum::internet_checksum;
pub use error::ParseError;
pub use headers::*;
pub use mac::{MacAddr, MacParseError};
