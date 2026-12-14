//! Simulation results. Everything here is derived from simulated time only,
//! so it is fully deterministic (wall-clock measurements live in `bench`).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Latency distribution in picoseconds (nearest-rank percentiles).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatencySummary {
    pub count: u64,
    pub min_ps: u64,
    pub mean_ps: u64,
    pub p50_ps: u64,
    pub p90_ps: u64,
    pub p99_ps: u64,
    pub p999_ps: u64,
    pub max_ps: u64,
}

impl LatencySummary {
    /// Summarizes `samples`, sorting them in place.
    pub fn from_samples(samples: &mut [u64]) -> Self {
        if samples.is_empty() {
            return LatencySummary::default();
        }
        samples.sort_unstable();
        let n = samples.len() as u64;
        // Nearest-rank: smallest value with at least q of the samples at or below it.
        let pct = |per_mille: u64| -> u64 {
            let rank = (per_mille * n).div_ceil(1000).max(1);
            samples[(rank - 1) as usize]
        };
        let sum: u128 = samples.iter().map(|&s| u128::from(s)).sum();
        LatencySummary {
            count: n,
            min_ps: samples[0],
            mean_ps: (sum / u128::from(n)) as u64,
            p50_ps: pct(500),
            p90_ps: pct(900),
            p99_ps: pct(990),
            p999_ps: pct(999),
            max_ps: samples[samples.len() - 1],
        }
    }
}

/// Per-port counters and derived metrics.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct PortReport {
    pub id: u8,
    pub name: String,
    pub enabled: bool,
    pub bandwidth_bps: u64,
    pub queue_capacity_packets: u32,
    pub queue_capacity_bytes: Option<u64>,
    /// Frames received on this port (all of them, including ones later dropped).
    pub rx_packets: u64,
    pub rx_bytes: u64,
    /// Frames fully transmitted out of this port.
    pub tx_packets: u64,
    pub tx_bytes: u64,
    /// Copies admitted to this port's egress (queued or sent straight to an idle link).
    pub admitted_packets: u64,
    /// Drops of packets that arrived on this port, before any queue, by reason.
    pub ingress_drops: BTreeMap<String, u64>,
    /// Drops at this port's egress queue, by reason.
    pub egress_drops: BTreeMap<String, u64>,
    pub max_queue_packets: u32,
    pub max_queue_bytes: u64,
    /// Time-weighted mean number of waiting packets over the simulation window.
    pub avg_queue_packets: f64,
    /// Total time the egress link was transmitting.
    pub busy_ps: u64,
    /// `busy_ps / duration_ps`.
    pub utilization: f64,
    /// Ingress-arrival to egress-last-bit latency of frames sent on this port.
    pub latency: LatencySummary,
}

/// Switch-wide totals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Totals {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    /// Packets that left the pipeline with at least one egress target.
    pub forwarded_packets: u64,
    /// Packets dropped before any egress queue (parse errors, rules, ...).
    pub ingress_dropped_packets: u64,
    /// Egress copies created (1 per forwarded unicast packet, n per flood).
    pub copies_created: u64,
    pub copies_admitted: u64,
    /// Copies dropped at an egress queue.
    pub egress_dropped_copies: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub drops_by_reason: BTreeMap<String, u64>,
}

/// The complete, deterministic result of one simulation run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SimReport {
    pub config_name: String,
    pub packets: u64,
    /// Discrete events processed (arrivals + pipeline completions + transmission completions).
    pub events_processed: u64,
    /// Time of the first arrival.
    pub start_ps: u64,
    /// Time of the last event.
    pub end_ps: u64,
    /// `end_ps - start_ps`; the window used for utilization and occupancy.
    pub duration_ps: u64,
    pub totals: Totals,
    pub latency: LatencySummary,
    pub ports: Vec<PortReport>,
    /// Hex digest of the full event trace (identical inputs => identical digest).
    pub trace_digest: String,
}

impl SimReport {
    /// Checks packet conservation. Every received packet must be either
    /// dropped with a reason or forwarded; every copy created must be either
    /// transmitted or dropped with a reason. Returns a description of the first
    /// violation.
    pub fn check_conservation(&self) -> Result<(), String> {
        let t = &self.totals;
        let rx: u64 = self.ports.iter().map(|p| p.rx_packets).sum();
        if rx != self.packets || t.rx_packets != self.packets {
            return Err(format!(
                "rx {rx} / {} != packets {}",
                t.rx_packets, self.packets
            ));
        }
        if t.forwarded_packets + t.ingress_dropped_packets != self.packets {
            return Err(format!(
                "forwarded {} + ingress-dropped {} != packets {}",
                t.forwarded_packets, t.ingress_dropped_packets, self.packets
            ));
        }
        if t.copies_admitted + t.egress_dropped_copies != t.copies_created {
            return Err(format!(
                "admitted {} + egress-dropped {} != copies {}",
                t.copies_admitted, t.egress_dropped_copies, t.copies_created
            ));
        }
        if t.tx_packets != t.copies_admitted {
            return Err(format!(
                "transmitted {} != admitted {} (packets left in queues)",
                t.tx_packets, t.copies_admitted
            ));
        }
        let reasons: u64 = t.drops_by_reason.values().sum();
        if reasons != t.ingress_dropped_packets + t.egress_dropped_copies {
            return Err(format!(
                "drop reasons sum {reasons} != ingress {} + egress {}",
                t.ingress_dropped_packets, t.egress_dropped_copies
            ));
        }
        let port_tx: u64 = self.ports.iter().map(|p| p.tx_packets).sum();
        if port_tx != t.tx_packets {
            return Err(format!(
                "per-port tx {port_tx} != total tx {}",
                t.tx_packets
            ));
        }
        for p in &self.ports {
            if p.max_queue_packets > p.queue_capacity_packets {
                return Err(format!("port {} queue exceeded its packet capacity", p.id));
            }
            if let Some(cap) = p.queue_capacity_bytes {
                if p.max_queue_bytes > cap {
                    return Err(format!("port {} queue exceeded its byte capacity", p.id));
                }
            }
        }
        Ok(())
    }

    /// Renders a fixed-width per-port statistics table.
    pub fn render_table(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        let t = &self.totals;
        let _ = writeln!(
            s,
            "switch {:?}: {} packets, {} events, simulated {} (trace digest {})",
            self.config_name,
            self.packets,
            self.events_processed,
            crate::time::format_ps(self.duration_ps),
            self.trace_digest
        );
        let _ = writeln!(
            s,
            "forwarded {}  ingress-dropped {}  copies {}  egress-dropped {}  transmitted {} ({} bytes)",
            t.forwarded_packets,
            t.ingress_dropped_packets,
            t.copies_created,
            t.egress_dropped_copies,
            t.tx_packets,
            t.tx_bytes
        );
        let _ = writeln!(
            s,
            "latency: min {}  p50 {}  p99 {}  max {}",
            crate::time::format_ps(self.latency.min_ps),
            crate::time::format_ps(self.latency.p50_ps),
            crate::time::format_ps(self.latency.p99_ps),
            crate::time::format_ps(self.latency.max_ps)
        );
        let _ = writeln!(
            s,
            "{:>4} {:>10} {:>12} {:>10} {:>12} {:>9} {:>9} {:>7} {:>9} {:>6} {:>12}",
            "port",
            "rx_pkts",
            "rx_bytes",
            "tx_pkts",
            "tx_bytes",
            "in_drop",
            "q_drop",
            "max_q",
            "avg_q",
            "util",
            "p99_lat"
        );
        for p in &self.ports {
            let in_drop: u64 = p.ingress_drops.values().sum();
            let eg_drop: u64 = p.egress_drops.values().sum();
            let _ = writeln!(
                s,
                "{:>4} {:>10} {:>12} {:>10} {:>12} {:>9} {:>9} {:>7} {:>9.2} {:>5.1}% {:>12}",
                p.id,
                p.rx_packets,
                p.rx_bytes,
                p.tx_packets,
                p.tx_bytes,
                in_drop,
                eg_drop,
                p.max_queue_packets,
                p.avg_queue_packets,
                p.utilization * 100.0,
                if p.latency.count > 0 {
                    crate::time::format_ps(p.latency.p99_ps)
                } else {
                    "-".into()
                }
            );
        }
        if !t.drops_by_reason.is_empty() {
            let _ = writeln!(s, "drops by reason:");
            for (k, v) in &t.drops_by_reason {
                let _ = writeln!(s, "  {k:<36} {v}");
            }
        }
        s
    }
}
