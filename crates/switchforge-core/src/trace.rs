//! Packet traces: one record per observable event, plus a running digest.

use crate::ports::{PortId, PortSet};
use serde::ser::SerializeSeq;
use serde::{Serialize, Serializer};
use std::io::{self, Write};

/// Why a packet (or one copy of a packet) was dropped. Every drop has exactly one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DropReason {
    /// The frame failed parsing; `kind` is the [`switchforge_packet::ParseError::kind`] name.
    Malformed { kind: &'static str },
    /// The frame arrived on an administratively disabled port.
    IngressPortDisabled,
    /// No rule matched and the default action is drop.
    NoMatchingRule,
    /// A matching rule's action is drop.
    RuleDrop { rule_id: u32 },
    /// The selected egress port is disabled.
    EgressPortDisabled { port: PortId },
    /// A flood had no eligible egress ports.
    FloodNoEligiblePorts,
    /// The egress FIFO was at its packet or byte capacity (drop-tail).
    QueueFull { port: PortId },
}

impl DropReason {
    /// Stable counter key, e.g. `"queue_full"` or `"malformed:ipv4_bad_checksum"`.
    pub fn key(&self) -> String {
        match self {
            DropReason::Malformed { kind } => format!("malformed:{kind}"),
            DropReason::IngressPortDisabled => "ingress_port_disabled".into(),
            DropReason::NoMatchingRule => "no_matching_rule".into(),
            DropReason::RuleDrop { .. } => "rule_drop".into(),
            DropReason::EgressPortDisabled { .. } => "egress_port_disabled".into(),
            DropReason::FloodNoEligiblePorts => "flood_no_eligible_ports".into(),
            DropReason::QueueFull { .. } => "queue_full".into(),
        }
    }

    fn code(&self) -> u64 {
        match self {
            DropReason::Malformed { kind } => {
                1 | (kind
                    .bytes()
                    .fold(0u64, |h, b| h.wrapping_mul(31).wrapping_add(u64::from(b)))
                    << 8)
            }
            DropReason::IngressPortDisabled => 2,
            DropReason::NoMatchingRule => 3,
            DropReason::RuleDrop { rule_id } => 4 | (u64::from(*rule_id) << 8),
            DropReason::EgressPortDisabled { port } => 5 | (u64::from(*port) << 8),
            DropReason::FloodNoEligiblePorts => 6,
            DropReason::QueueFull { port } => 7 | (u64::from(*port) << 8),
        }
    }
}

impl Serialize for DropReason {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.key())
    }
}

fn ser_ports<S: Serializer>(p: &PortSet, s: S) -> Result<S::Ok, S::Error> {
    let mut seq = s.serialize_seq(Some(p.len()))?;
    for x in p.iter() {
        seq.serialize_element(&x)?;
    }
    seq.end()
}

fn ser_rule<S: Serializer>(r: &Option<u32>, s: S) -> Result<S::Ok, S::Error> {
    match r {
        Some(id) => s.serialize_u32(*id),
        None => s.serialize_none(),
    }
}

/// The outcome recorded in a [`TraceEvent::Decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictKind {
    Forward,
    Flood,
    Drop,
}

/// One trace record. `t` is simulated time in picoseconds; `packet` is the
/// arrival index; `copy` numbers the copies of a flooded packet in ascending
/// egress-port order (0 for unicast).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum TraceEvent {
    Arrival {
        t: u64,
        packet: u32,
        port: PortId,
        len: u32,
    },
    Decision {
        t: u64,
        packet: u32,
        #[serde(serialize_with = "ser_rule")]
        rule: Option<u32>,
        verdict: VerdictKind,
        #[serde(serialize_with = "ser_ports")]
        ports: PortSet,
    },
    Enqueue {
        t: u64,
        packet: u32,
        copy: u8,
        port: PortId,
        queue_packets: u32,
        queue_bytes: u64,
    },
    TxStart {
        t: u64,
        packet: u32,
        copy: u8,
        port: PortId,
    },
    TxComplete {
        t: u64,
        packet: u32,
        copy: u8,
        port: PortId,
        latency_ps: u64,
    },
    Drop {
        t: u64,
        packet: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        copy: Option<u8>,
        #[serde(skip_serializing_if = "Option::is_none")]
        port: Option<PortId>,
        reason: DropReason,
    },
}

impl TraceEvent {
    /// Simulated time of the event.
    pub fn time(&self) -> u64 {
        match *self {
            TraceEvent::Arrival { t, .. }
            | TraceEvent::Decision { t, .. }
            | TraceEvent::Enqueue { t, .. }
            | TraceEvent::TxStart { t, .. }
            | TraceEvent::TxComplete { t, .. }
            | TraceEvent::Drop { t, .. } => t,
        }
    }

    fn words(&self) -> [u64; 6] {
        match *self {
            TraceEvent::Arrival {
                t,
                packet,
                port,
                len,
            } => [1, t, u64::from(packet), u64::from(port), u64::from(len), 0],
            TraceEvent::Decision {
                t,
                packet,
                rule,
                verdict,
                ports,
            } => [
                2,
                t,
                u64::from(packet),
                rule.map_or(u64::MAX, u64::from),
                verdict as u64,
                u64::from(ports.bits()),
            ],
            TraceEvent::Enqueue {
                t,
                packet,
                copy,
                port,
                queue_packets,
                queue_bytes,
            } => [
                3,
                t,
                u64::from(packet) | (u64::from(copy) << 32) | (u64::from(port) << 40),
                u64::from(queue_packets),
                queue_bytes,
                0,
            ],
            TraceEvent::TxStart {
                t,
                packet,
                copy,
                port,
            } => [4, t, u64::from(packet), u64::from(copy), u64::from(port), 0],
            TraceEvent::TxComplete {
                t,
                packet,
                copy,
                port,
                latency_ps,
            } => [
                5,
                t,
                u64::from(packet),
                u64::from(copy),
                u64::from(port),
                latency_ps,
            ],
            TraceEvent::Drop {
                t,
                packet,
                copy,
                port,
                reason,
            } => [
                6,
                t,
                u64::from(packet),
                copy.map_or(u64::MAX, u64::from),
                port.map_or(u64::MAX, u64::from),
                reason.code(),
            ],
        }
    }
}

/// Order-sensitive 64-bit digest over trace events (FNV-1a over 64-bit words).
///
/// Two runs with identical inputs must produce identical digests; this is how
/// determinism is checked without storing full traces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceDigest(u64);

impl Default for TraceDigest {
    fn default() -> Self {
        TraceDigest(0xcbf2_9ce4_8422_2325)
    }
}

impl TraceDigest {
    #[inline]
    pub fn update(&mut self, ev: &TraceEvent) {
        for w in ev.words() {
            self.0 = (self.0 ^ w).wrapping_mul(0x0000_0100_0000_01b3);
        }
    }

    pub fn value(&self) -> u64 {
        self.0
    }

    pub fn hex(&self) -> String {
        format!("{:016x}", self.0)
    }
}

/// Writes events as JSON Lines (one object per line).
pub fn write_jsonl<W: Write>(events: &[TraceEvent], mut out: W) -> io::Result<()> {
    for ev in events {
        serde_json::to_writer(&mut out, ev).map_err(io::Error::other)?;
        out.write_all(b"\n")?;
    }
    out.flush()
}
