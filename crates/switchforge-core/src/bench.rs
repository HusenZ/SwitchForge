//! Benchmark scenarios and report generation.
//!
//! Each scenario builds a synthetic configuration and workload, then measures:
//!
//! * **simulation wall time** for the whole run (median of `repeats` runs), from
//!   which events/s and packets/s are derived,
//! * **processing overhead**: wall time of parse + classify alone per packet,
//! * the deterministic simulated metrics (drops, queue occupancy, utilization,
//!   latency) from the [`SimReport`].
//!
//! Every repeat must produce the same trace digest; the report says whether it did.
//! Wall-clock numbers depend on the machine and build profile and are reported
//! as measured, never estimated.

use crate::config::{ConfigError, SwitchConfig};
use crate::sim::{simulate, SimOptions};
use crate::stats::SimReport;
use crate::time::{format_ps, PS_PER_SEC};
use crate::traffic::{generate, synthetic_config, Pattern, SizeMix, TrafficSpec};
use crate::workload::Workload;
use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::hint::black_box;
use std::time::Instant;
use switchforge_packet::parse;

/// A named benchmark configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scenario {
    pub name: String,
    pub description: String,
    pub ports: usize,
    pub bandwidth_bps: u64,
    pub queue_capacity_packets: u32,
    pub acl_rules: usize,
    pub traffic: TrafficSpec,
}

/// The standard scenario set; `packets` frames each.
pub fn standard_scenarios(packets: u64) -> Vec<Scenario> {
    const G10: u64 = 10_000_000_000;
    const G25: u64 = 25_000_000_000;
    let t = |pattern, load_percent, seed| TrafficSpec {
        pattern,
        packets,
        load_percent,
        sizes: SizeMix::Imix,
        seed,
    };
    vec![
        Scenario {
            name: "uniform-4p".into(),
            description: "4 x 10G ports, uniform all-to-all at 70% load, IMIX, 4 forwarding rules".into(),
            ports: 4,
            bandwidth_bps: G10,
            queue_capacity_packets: 128,
            acl_rules: 0,
            traffic: t(Pattern::Uniform, 70, 1),
        },
        Scenario {
            name: "uniform-16p-acl64".into(),
            description: "16 x 10G ports, uniform all-to-all at 90% load, IMIX, 64 ACL rules ahead of 16 forwarding rules".into(),
            ports: 16,
            bandwidth_bps: G10,
            queue_capacity_packets: 256,
            acl_rules: 64,
            traffic: t(Pattern::Uniform, 90, 2),
        },
        Scenario {
            name: "incast-16p".into(),
            description: "16 x 10G ports, 15 senders at 30% load each into port 0 (4.5x oversubscribed), IMIX".into(),
            ports: 16,
            bandwidth_bps: G10,
            queue_capacity_packets: 64,
            acl_rules: 0,
            traffic: t(Pattern::Incast { sink: 0 }, 30, 3),
        },
        Scenario {
            name: "burst-8p".into(),
            description: "8 x 25G ports, line-rate bursts of 32 frames to random ports, 60% average load, IMIX".into(),
            ports: 8,
            bandwidth_bps: G25,
            queue_capacity_packets: 64,
            acl_rules: 0,
            traffic: t(Pattern::Burst { burst_len: 32 }, 60, 4),
        },
        Scenario {
            name: "mixed-8p-flood".into(),
            description: "8 x 10G ports, 50% load, 2% broadcast (flooded), 1% to UDP discard (rule drop), 16 ACL rules, IMIX".into(),
            ports: 8,
            bandwidth_bps: G10,
            queue_capacity_packets: 128,
            acl_rules: 16,
            traffic: t(
                Pattern::Mixed { broadcast_per_mille: 20, discard_per_mille: 10 },
                50,
                5,
            ),
        },
    ]
}

/// Measured results of one scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScenarioResult {
    pub scenario: Scenario,
    pub rules: usize,
    /// Wall time of each full simulation run, in nanoseconds.
    pub run_wall_ns: Vec<u64>,
    pub median_wall_ns: u64,
    /// `events_processed / median wall time`.
    pub events_per_sec: f64,
    /// `packets / median wall time`.
    pub packets_per_sec: f64,
    /// Median parse + classify wall time per packet, in nanoseconds.
    pub processing_ns_per_packet: f64,
    /// All repeats produced the same trace digest.
    pub deterministic: bool,
    /// Conservation check result (`"ok"` or the violation).
    pub conservation: String,
    /// Delivered bytes per second of simulated time, over all ports.
    pub simulated_throughput_bps: f64,
    pub report: SimReport,
}

fn median(v: &mut [u64]) -> u64 {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Wall time of parse + classify for every arrival, in nanoseconds per packet (median of `repeats`).
pub fn processing_overhead(cfg: &SwitchConfig, wl: &Workload, repeats: usize) -> f64 {
    if wl.arrivals.is_empty() {
        return 0.0;
    }
    let mut runs = Vec::with_capacity(repeats.max(1));
    for _ in 0..repeats.max(1) {
        let start = Instant::now();
        let mut acc = 0u64;
        for a in &wl.arrivals {
            let frame = black_box(wl.frame(a));
            if let Ok(p) = parse(frame, &cfg.parse_options) {
                let d = cfg.pipeline.classify(&p.fields(), a.port);
                acc = acc.wrapping_add(u64::from(d.rule_id.unwrap_or(0)));
            }
        }
        black_box(acc);
        runs.push(start.elapsed().as_nanos() as u64);
    }
    median(&mut runs) as f64 / wl.arrivals.len() as f64
}

/// Builds and runs one scenario `repeats` times.
pub fn run_scenario(s: &Scenario, repeats: usize) -> Result<ScenarioResult, ConfigError> {
    let file = synthetic_config(
        s.ports,
        s.bandwidth_bps,
        s.queue_capacity_packets,
        s.acl_rules,
    );
    let rules = file.rules.len();
    let cfg = file.validate()?;
    let wl = generate(&cfg, &s.traffic)?;

    let mut walls = Vec::new();
    let mut digests = Vec::new();
    let mut report = None;
    for _ in 0..repeats.max(1) {
        let start = Instant::now();
        let out = simulate(&cfg, &wl, SimOptions::default())?;
        walls.push(start.elapsed().as_nanos() as u64);
        digests.push(out.report.trace_digest.clone());
        report = Some(out.report);
    }
    let report = report.expect("at least one run");
    let run_wall_ns = walls.clone();
    let med = median(&mut walls).max(1);
    let secs = med as f64 / 1e9;
    let sim_secs = report.duration_ps as f64 / PS_PER_SEC as f64;
    Ok(ScenarioResult {
        scenario: s.clone(),
        rules,
        run_wall_ns,
        median_wall_ns: med,
        events_per_sec: report.events_processed as f64 / secs,
        packets_per_sec: report.packets as f64 / secs,
        processing_ns_per_packet: processing_overhead(&cfg, &wl, repeats),
        deterministic: digests.windows(2).all(|w| w[0] == w[1]),
        conservation: match report.check_conservation() {
            Ok(()) => "ok".into(),
            Err(e) => e,
        },
        simulated_throughput_bps: if sim_secs > 0.0 {
            report.totals.tx_bytes as f64 * 8.0 / sim_secs
        } else {
            0.0
        },
        report,
    })
}

/// Host and build information recorded with the results.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchEnvironment {
    pub os: String,
    pub arch: String,
    pub logical_cpus: usize,
    pub profile: String,
    pub repeats: usize,
    pub packets_per_scenario: u64,
}

impl BenchEnvironment {
    pub fn capture(repeats: usize, packets: u64) -> Self {
        BenchEnvironment {
            os: std::env::consts::OS.into(),
            arch: std::env::consts::ARCH.into(),
            logical_cpus: std::thread::available_parallelism().map_or(1, |n| n.get()),
            profile: if cfg!(debug_assertions) {
                "debug".into()
            } else {
                "release".into()
            },
            repeats,
            packets_per_scenario: packets,
        }
    }
}

/// The full benchmark output.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchReport {
    pub environment: BenchEnvironment,
    pub results: Vec<ScenarioResult>,
}

fn si(v: f64) -> String {
    if v >= 1e9 {
        format!("{:.2} G", v / 1e9)
    } else if v >= 1e6 {
        format!("{:.2} M", v / 1e6)
    } else if v >= 1e3 {
        format!("{:.2} k", v / 1e3)
    } else {
        format!("{v:.2} ")
    }
}

impl BenchReport {
    /// Renders the report as Markdown.
    pub fn to_markdown(&self) -> String {
        let e = &self.environment;
        let mut s = String::new();
        let _ = writeln!(s, "# SwitchForge benchmark report\n");
        let _ = writeln!(
            s,
            "Environment: {} / {}, {} logical CPUs, `{}` build, single-threaded simulator, \
             {} packets per scenario, median of {} runs.\n",
            e.os, e.arch, e.logical_cpus, e.profile, e.packets_per_scenario, e.repeats
        );
        let _ = writeln!(s, "Wall-clock figures are measurements from this run on this machine; simulated figures are deterministic.\n");
        let _ = writeln!(s, "## Summary\n");
        let _ = writeln!(
            s,
            "| scenario | ports | rules | packets | events | wall (median) | events/s | packets/s | parse+classify ns/pkt | deterministic | conservation |"
        );
        let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|---:|:-:|:-:|");
        for r in &self.results {
            let _ = writeln!(
                s,
                "| {} | {} | {} | {} | {} | {:.1} ms | {}| {}| {:.1} | {} | {} |",
                r.scenario.name,
                r.scenario.ports,
                r.rules,
                r.report.packets,
                r.report.events_processed,
                r.median_wall_ns as f64 / 1e6,
                si(r.events_per_sec),
                si(r.packets_per_sec),
                r.processing_ns_per_packet,
                if r.deterministic { "yes" } else { "NO" },
                r.conservation
            );
        }
        let _ = writeln!(s, "\n## Simulated results\n");
        let _ = writeln!(
            s,
            "| scenario | simulated time | delivered | throughput | dropped (ingress / queue) | latency p50 | p99 | max | max queue | mean util |"
        );
        let _ = writeln!(s, "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|");
        for r in &self.results {
            let rep = &r.report;
            let maxq = rep
                .ports
                .iter()
                .map(|p| p.max_queue_packets)
                .max()
                .unwrap_or(0);
            let util: f64 = rep.ports.iter().map(|p| p.utilization).sum::<f64>()
                / rep.ports.len().max(1) as f64;
            let _ = writeln!(
                s,
                "| {} | {} | {} | {}b/s | {} / {} | {} | {} | {} | {} | {:.1}% |",
                r.scenario.name,
                format_ps(rep.duration_ps),
                rep.totals.tx_packets,
                si(r.simulated_throughput_bps),
                rep.totals.ingress_dropped_packets,
                rep.totals.egress_dropped_copies,
                format_ps(rep.latency.p50_ps),
                format_ps(rep.latency.p99_ps),
                format_ps(rep.latency.max_ps),
                maxq,
                util * 100.0
            );
        }
        for r in &self.results {
            let rep = &r.report;
            let _ = writeln!(
                s,
                "\n## {}\n\n{}\n",
                r.scenario.name, r.scenario.description
            );
            let _ = writeln!(
                s,
                "Run wall times (ms): {}. Trace digest `{}`.\n",
                r.run_wall_ns
                    .iter()
                    .map(|n| format!("{:.1}", *n as f64 / 1e6))
                    .collect::<Vec<_>>()
                    .join(", "),
                rep.trace_digest
            );
            if !rep.totals.drops_by_reason.is_empty() {
                let reasons: Vec<String> = rep
                    .totals
                    .drops_by_reason
                    .iter()
                    .map(|(k, v)| format!("`{k}` {v}"))
                    .collect();
                let _ = writeln!(s, "Drops by reason: {}.\n", reasons.join(", "));
            }
            let _ = writeln!(
                s,
                "| port | rx pkts | tx pkts | queue drops | max queue | mean queue | utilization | p99 latency |"
            );
            let _ = writeln!(s, "|---:|---:|---:|---:|---:|---:|---:|---:|");
            for p in &rep.ports {
                let qd: u64 = p.egress_drops.values().sum();
                let _ = writeln!(
                    s,
                    "| {} | {} | {} | {} | {} | {:.2} | {:.1}% | {} |",
                    p.id,
                    p.rx_packets,
                    p.tx_packets,
                    qd,
                    p.max_queue_packets,
                    p.avg_queue_packets,
                    p.utilization * 100.0,
                    if p.latency.count > 0 {
                        format_ps(p.latency.p99_ps)
                    } else {
                        "-".into()
                    }
                );
            }
        }
        s
    }
}

/// Runs scenarios (all, or those whose name contains `filter`).
pub fn run_benchmarks(
    packets: u64,
    repeats: usize,
    filter: Option<&str>,
    mut progress: impl FnMut(&ScenarioResult),
) -> Result<BenchReport, ConfigError> {
    let mut results = Vec::new();
    for s in standard_scenarios(packets) {
        if let Some(f) = filter {
            if !s.name.contains(f) {
                continue;
            }
        }
        let r = run_scenario(&s, repeats)?;
        progress(&r);
        results.push(r);
    }
    Ok(BenchReport {
        environment: BenchEnvironment::capture(repeats, packets),
        results,
    })
}
