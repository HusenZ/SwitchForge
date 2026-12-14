//! # switchforge-refmodel
//!
//! An **independent** reference model of SwitchForge's forwarding behaviour,
//! written directly from the specification in `PLAN.md` and used only for
//! differential testing.
//!
//! It deliberately shares no logic with the engine: it reads header fields by
//! raw byte offset instead of using `switchforge-packet`, interprets the
//! configuration file's strings itself, and selects rules by collecting every
//! match and taking the maximum `(priority, -id)` instead of scanning a sorted
//! table. It is slow and simple on purpose.
//!
//! It also contains a single-egress-port FIFO timing model (Lindley recursion)
//! used to check serialization delay, drop-tail admission and FIFO order.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::net::Ipv4Addr;
use switchforge_core::config::{ActionFile, ConfigFile, MatchFile, NumOrString};

/// The reference model's verdict for one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefOutcome {
    /// Rejected by validation; the string is the error class name.
    Malformed(&'static str),
    /// Dropped by the pipeline; the string is the drop reason key.
    Drop(&'static str),
    /// Delivered to these egress ports.
    Deliver(BTreeSet<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefDecision {
    pub rule: Option<u32>,
    pub outcome: RefOutcome,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Fields {
    dmac: [u8; 6],
    smac: [u8; 6],
    ethertype: u16,
    ip: Option<([u8; 4], [u8; 4], u8)>,
    l4: Option<(u16, u16)>,
}

fn rd16(f: &[u8], i: usize) -> u16 {
    (u16::from(f[i]) << 8) | u16::from(f[i + 1])
}

fn ones_complement_sum_is_ffff(h: &[u8]) -> bool {
    let mut s: u64 = 0;
    let mut i = 0;
    while i + 1 < h.len() {
        s += u64::from(rd16(h, i));
        i += 2;
    }
    while s >> 16 != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    s == 0xffff
}

/// Field extraction straight from the specification's validation order.
fn extract(f: &[u8], min: usize, max: usize, verify: bool) -> Result<Fields, &'static str> {
    if f.len() < 14 {
        return Err("ethernet_truncated");
    }
    if f.len() < min {
        return Err("frame_too_short");
    }
    if f.len() > max {
        return Err("frame_too_long");
    }
    let mut dmac = [0u8; 6];
    let mut smac = [0u8; 6];
    dmac.copy_from_slice(&f[0..6]);
    smac.copy_from_slice(&f[6..12]);
    let ethertype = rd16(f, 12);
    if ethertype < 1536 || [0x8100, 0x88a8, 0x9100].contains(&ethertype) {
        return Err("unsupported_ethertype");
    }
    let mut out = Fields {
        dmac,
        smac,
        ethertype,
        ip: None,
        l4: None,
    };
    if ethertype != 0x0800 {
        return Ok(out);
    }
    let ip = &f[14..];
    if ip.len() < 20 {
        return Err("ipv4_truncated");
    }
    if ip[0] / 16 != 4 {
        return Err("ipv4_bad_version");
    }
    let hl = usize::from(ip[0] % 16) * 4;
    if hl < 20 {
        return Err("ipv4_bad_ihl");
    }
    if hl > ip.len() {
        return Err("ipv4_header_truncated");
    }
    let tl = usize::from(rd16(ip, 2));
    if tl < hl || tl > ip.len() {
        return Err("ipv4_bad_total_length");
    }
    if verify && !ones_complement_sum_is_ffff(&ip[..hl]) {
        return Err("ipv4_bad_checksum");
    }
    let proto = ip[9];
    out.ip = Some((
        [ip[12], ip[13], ip[14], ip[15]],
        [ip[16], ip[17], ip[18], ip[19]],
        proto,
    ));
    let frag = rd16(ip, 6);
    let more_fragments = frag & 0x2000 != 0;
    if frag & 0x1fff != 0 {
        return Ok(out);
    }
    let seg = &ip[hl..tl];
    if proto == 6 {
        if seg.len() < 20 {
            return Err("tcp_truncated");
        }
        let doff = usize::from(seg[12] >> 4) * 4;
        if doff < 20 {
            return Err("tcp_bad_data_offset");
        }
        if doff > seg.len() {
            return Err("tcp_header_truncated");
        }
        out.l4 = Some((rd16(seg, 0), rd16(seg, 2)));
    } else if proto == 17 {
        if seg.len() < 8 {
            return Err("udp_truncated");
        }
        let ul = usize::from(rd16(seg, 4));
        if ul < 8 || (!more_fragments && ul > seg.len()) {
            return Err("udp_bad_length");
        }
        out.l4 = Some((rd16(seg, 0), rd16(seg, 2)));
    }
    Ok(out)
}

fn num(v: &NumOrString) -> u64 {
    match v {
        NumOrString::Num(n) => *n,
        NumOrString::Str(s) => {
            let s = s.trim();
            match s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                Some(h) => u64::from_str_radix(h, 16).expect("valid hex"),
                None => s.parse().expect("valid number"),
            }
        }
    }
}

fn mac_bytes(s: &str) -> [u8; 6] {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = s.split([':', '-']).collect();
    assert_eq!(parts.len(), 6, "MAC {s}");
    for (i, p) in parts.iter().enumerate() {
        out[i] = u8::from_str_radix(p, 16).expect("hex octet");
    }
    out
}

fn mac_matches(spec: &str, mac: [u8; 6]) -> bool {
    let (v, m) = match spec.split_once('/') {
        Some((v, m)) => (mac_bytes(v), mac_bytes(m)),
        None => (mac_bytes(spec), [0xff; 6]),
    };
    (0..6).all(|i| mac[i] & m[i] == v[i] & m[i])
}

fn prefix_matches(spec: &str, ip: [u8; 4]) -> bool {
    let (a, len) = match spec.split_once('/') {
        Some((a, l)) => (a, l.parse::<u32>().expect("prefix length")),
        None => (spec, 32),
    };
    let net: Ipv4Addr = a.parse().expect("IPv4");
    let net = net.octets();
    // Compare bit by bit, most significant first.
    (0..len as usize).all(|bit| {
        let byte = bit / 8;
        let mask = 0x80u8 >> (bit % 8);
        (ip[byte] & mask) == (net[byte] & mask)
    })
}

fn l4_matches(spec: &NumOrString, port: u16) -> bool {
    if let NumOrString::Str(s) = spec {
        if let Some((lo, hi)) = s.split_once('-') {
            let lo: u16 = lo.trim().parse().expect("lo");
            let hi: u16 = hi.trim().parse().expect("hi");
            return lo <= port && port <= hi;
        }
    }
    num(spec) == u64::from(port)
}

fn rule_matches(m: &MatchFile, f: &Fields, in_port: u8) -> bool {
    if let Some(l) = &m.in_ports {
        if !l.contains(&in_port) {
            return false;
        }
    }
    if let Some(s) = &m.src_mac {
        if !mac_matches(s, f.smac) {
            return false;
        }
    }
    if let Some(s) = &m.dst_mac {
        if !mac_matches(s, f.dmac) {
            return false;
        }
    }
    if let Some(e) = &m.ethertype {
        if num(e) != u64::from(f.ethertype) {
            return false;
        }
    }
    let needs_ip = m.src_ip.is_some() || m.dst_ip.is_some() || m.ip_proto.is_some();
    if needs_ip {
        let Some((src, dst, proto)) = f.ip else {
            return false;
        };
        if let Some(p) = &m.src_ip {
            if !prefix_matches(p, src) {
                return false;
            }
        }
        if let Some(p) = &m.dst_ip {
            if !prefix_matches(p, dst) {
                return false;
            }
        }
        if let Some(p) = &m.ip_proto {
            if num(p) != u64::from(proto) {
                return false;
            }
        }
    }
    if m.src_port.is_some() || m.dst_port.is_some() {
        let Some((sp, dp)) = f.l4 else { return false };
        if let Some(r) = &m.src_port {
            if !l4_matches(r, sp) {
                return false;
            }
        }
        if let Some(r) = &m.dst_port {
            if !l4_matches(r, dp) {
                return false;
            }
        }
    }
    true
}

/// The reference switch: configuration interpreted directly from the file model.
#[derive(Debug, Clone)]
pub struct RefSwitch {
    cfg: ConfigFile,
}

impl RefSwitch {
    /// Wraps a configuration file. The file is assumed to have passed validation.
    pub fn new(cfg: &ConfigFile) -> Self {
        RefSwitch { cfg: cfg.clone() }
    }

    fn enabled(&self, p: u8) -> bool {
        self.cfg.ports.iter().any(|x| x.id == p && x.enabled)
    }

    fn apply(&self, a: &ActionFile, in_port: u8, from_rule: bool) -> RefOutcome {
        match a {
            ActionFile::Drop => RefOutcome::Drop(if from_rule {
                "rule_drop"
            } else {
                "no_matching_rule"
            }),
            ActionFile::Forward { port } => {
                if self.enabled(*port) {
                    RefOutcome::Deliver([*port].into_iter().collect())
                } else {
                    RefOutcome::Drop("egress_port_disabled")
                }
            }
            ActionFile::Flood { ports } => {
                let candidates: Vec<u8> = match ports {
                    Some(l) => l.clone(),
                    None => self.cfg.ports.iter().map(|p| p.id).collect(),
                };
                let set: BTreeSet<u8> = candidates
                    .into_iter()
                    .filter(|p| *p != in_port && self.enabled(*p))
                    .collect();
                if set.is_empty() {
                    RefOutcome::Drop("flood_no_eligible_ports")
                } else {
                    RefOutcome::Deliver(set)
                }
            }
        }
    }

    /// Decides the fate of `frame` arriving on `in_port`.
    pub fn decide(&self, frame: &[u8], in_port: u8) -> RefDecision {
        if !self.enabled(in_port) {
            return RefDecision {
                rule: None,
                outcome: RefOutcome::Drop("ingress_port_disabled"),
            };
        }
        let p = &self.cfg.parser;
        let f = match extract(
            frame,
            p.min_frame_len,
            p.max_frame_len,
            p.verify_ipv4_checksum,
        ) {
            Ok(f) => f,
            Err(kind) => {
                return RefDecision {
                    rule: None,
                    outcome: RefOutcome::Malformed(kind),
                }
            }
        };
        let best = self
            .cfg
            .rules
            .iter()
            .filter(|r| rule_matches(&r.matches, &f, in_port))
            .max_by(|a, b| a.priority.cmp(&b.priority).then(b.id.cmp(&a.id)));
        match best {
            Some(r) => RefDecision {
                rule: Some(r.id),
                outcome: self.apply(&r.action, in_port, true),
            },
            None => RefDecision {
                rule: None,
                outcome: self.apply(&self.cfg.default_action, in_port, false),
            },
        }
    }
}

/// Expected fate of one packet at a single egress FIFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefTx {
    Sent { start_ps: u64, end_ps: u64 },
    Dropped,
}

/// Single-port FIFO timing reference (Lindley recursion with drop-tail).
///
/// `packets` are `(ready_ps, wire_bytes, frame_bytes)` in the order they reach
/// the egress port. A packet that reaches the port while the link is busy waits
/// if fewer than `cap_packets` packets (and, if set, at most `cap_bytes` frame
/// bytes including it) are waiting; otherwise it is dropped. At equal times a
/// transmission completing frees the link before a new packet is admitted.
pub fn reference_fifo(
    packets: &[(u64, u64, u64)],
    bandwidth_bps: u64,
    cap_packets: usize,
    cap_bytes: Option<u64>,
) -> Vec<RefTx> {
    let mut out = Vec::with_capacity(packets.len());
    // (start, end, frame_bytes) of admitted packets.
    let mut admitted: Vec<(u64, u64, u64)> = Vec::new();
    for &(ready, wire, bytes) in packets {
        let waiting: Vec<&(u64, u64, u64)> =
            admitted.iter().filter(|(s, _, _)| *s > ready).collect();
        let busy = admitted.iter().any(|(s, e, _)| *s <= ready && ready < *e);
        let last_end = admitted.last().map_or(0, |(_, e, _)| *e);
        let bits = u128::from(wire) * 8 * 1_000_000_000_000u128;
        let ser = bits.div_ceil(u128::from(bandwidth_bps)) as u64;
        if !busy && waiting.is_empty() {
            let start = ready.max(last_end);
            admitted.push((start, start + ser, bytes));
            out.push(RefTx::Sent {
                start_ps: start,
                end_ps: start + ser,
            });
            continue;
        }
        let wbytes: u64 = waiting.iter().map(|(_, _, b)| *b).sum();
        let fits = waiting.len() < cap_packets && cap_bytes.is_none_or(|c| wbytes + bytes <= c);
        if fits {
            let start = last_end.max(ready);
            admitted.push((start, start + ser, bytes));
            out.push(RefTx::Sent {
                start_ps: start,
                end_ps: start + ser,
            });
        } else {
            out.push(RefTx::Dropped);
        }
    }
    out
}
