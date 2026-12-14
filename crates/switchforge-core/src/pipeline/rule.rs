//! Rule, match and action types.

use crate::ports::{PortId, PortSet};
use std::net::Ipv4Addr;
use switchforge_packet::{MacAddr, PacketFields};

/// MAC match with a bit mask (`value & mask == field & mask`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacMatch {
    pub value: MacAddr,
    pub mask: MacAddr,
}

impl MacMatch {
    pub fn exact(value: MacAddr) -> Self {
        MacMatch {
            value,
            mask: MacAddr::BROADCAST,
        }
    }

    #[inline]
    pub fn matches(&self, mac: MacAddr) -> bool {
        let m = self.mask.to_u64();
        (mac.to_u64() & m) == (self.value.to_u64() & m)
    }
}

/// An IPv4 CIDR prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Ipv4Prefix {
    pub addr: Ipv4Addr,
    /// Prefix length 0..=32 (validated by configuration loading).
    pub len: u8,
}

impl Ipv4Prefix {
    pub fn mask(&self) -> u32 {
        if self.len == 0 {
            0
        } else {
            u32::MAX << (32 - u32::from(self.len.min(32)))
        }
    }

    #[inline]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let m = self.mask();
        (u32::from(ip) & m) == (u32::from(self.addr) & m)
    }
}

/// An inclusive L4 port range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    pub lo: u16,
    pub hi: u16,
}

impl PortRange {
    pub fn exact(p: u16) -> Self {
        PortRange { lo: p, hi: p }
    }

    #[inline]
    pub fn contains(&self, p: u16) -> bool {
        self.lo <= p && p <= self.hi
    }
}

/// Match criteria. `None` is a wildcard.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct MatchSpec {
    pub in_ports: Option<PortSet>,
    pub src_mac: Option<MacMatch>,
    pub dst_mac: Option<MacMatch>,
    pub ethertype: Option<u16>,
    pub src_ip: Option<Ipv4Prefix>,
    pub dst_ip: Option<Ipv4Prefix>,
    pub ip_proto: Option<u8>,
    pub src_port: Option<PortRange>,
    pub dst_port: Option<PortRange>,
}

#[inline]
fn opt_match<C, V>(crit: &Option<C>, val: Option<V>, f: impl Fn(&C, V) -> bool) -> bool {
    match crit {
        None => true,
        Some(c) => match val {
            Some(v) => f(c, v),
            None => false,
        },
    }
}

impl MatchSpec {
    /// True when every specified criterion holds for this packet.
    #[inline]
    pub fn matches(&self, f: &PacketFields, in_port: PortId) -> bool {
        if let Some(ports) = self.in_ports {
            if !ports.contains(in_port) {
                return false;
            }
        }
        if let Some(m) = &self.src_mac {
            if !m.matches(f.src_mac) {
                return false;
            }
        }
        if let Some(m) = &self.dst_mac {
            if !m.matches(f.dst_mac) {
                return false;
            }
        }
        if let Some(et) = self.ethertype {
            if et != f.ethertype {
                return false;
            }
        }
        opt_match(&self.src_ip, f.src_ip, |p, ip| p.contains(ip))
            && opt_match(&self.dst_ip, f.dst_ip, |p, ip| p.contains(ip))
            && opt_match(&self.ip_proto, f.ip_proto, |p, v| *p == v)
            && opt_match(&self.src_port, f.src_port, |r, v| r.contains(v))
            && opt_match(&self.dst_port, f.dst_port, |r, v| r.contains(v))
    }
}

/// What to do with a matching packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    /// Send one copy to `port`.
    Forward { port: PortId },
    /// Discard the packet.
    Drop,
    /// Send one copy to every enabled port in `ports` (or every configured port
    /// when `None`), never back to the ingress port.
    Flood { ports: Option<PortSet> },
}

/// A forwarding rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rule {
    pub id: u32,
    pub priority: u32,
    pub matches: MatchSpec,
    pub action: Action,
}
