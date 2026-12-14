//! Simulation engine behaviour: timing, queues, isolation, drops, determinism.

mod common;

use common::*;
use std::collections::{BTreeMap, BTreeSet};
use switchforge_core::config::ConfigFile;
use switchforge_core::sim::{simulate, SimOptions, SimOutput};
use switchforge_core::time::serialization_delay_ps;
use switchforge_core::trace::{DropReason, TraceEvent};
use switchforge_core::traffic::{generate, synthetic_config, Pattern, SizeMix, TrafficSpec};
use switchforge_core::{SwitchConfig, Workload};
use switchforge_packet::MacAddr;

const ALL: SimOptions = SimOptions {
    record_trace: true,
    record_tx: true,
};

fn run(cfg: &SwitchConfig, wl: &Workload) -> SimOutput {
    let out = simulate(cfg, wl, ALL).expect("simulation runs");
    out.report.check_conservation().expect("conservation holds");
    check_trace_invariants(cfg, wl, &out);
    out
}

/// Per-port bandwidths: `bws[i]` for port i, queue `q` everywhere, routing 10.0.p.0/24 -> p.
fn mixed_bw_config(bws: &[u64], q: u32, delay_ps: u64) -> SwitchConfig {
    let mut c = routed_config(bws.len() as u8, G1, q).source;
    for (i, bw) in bws.iter().enumerate() {
        c.ports[i].bandwidth_bps = *bw;
    }
    c.pipeline_delay_ps = delay_ps;
    c.validate().unwrap()
}

/// Invariants that must hold for every run, checked from the full trace.
fn check_trace_invariants(cfg: &SwitchConfig, wl: &Workload, out: &SimOutput) {
    let mut last_t = 0;
    let mut enq: BTreeMap<u8, Vec<(u32, u8)>> = BTreeMap::new();
    let mut started: BTreeMap<u8, Vec<(u32, u8)>> = BTreeMap::new();
    let mut completed = BTreeSet::new();
    let mut drops = 0u64;
    for ev in &out.trace {
        assert!(ev.time() >= last_t, "trace time went backwards at {ev:?}");
        last_t = ev.time();
        match *ev {
            TraceEvent::Enqueue {
                packet,
                copy,
                port,
                queue_packets,
                queue_bytes,
                ..
            } => {
                let pc = cfg.port(port).unwrap();
                assert!(
                    queue_packets <= pc.queue_capacity_packets,
                    "queue over capacity"
                );
                if let Some(cap) = pc.queue_capacity_bytes {
                    assert!(queue_bytes <= cap, "queue over byte capacity");
                }
                enq.entry(port).or_default().push((packet, copy));
            }
            TraceEvent::TxStart {
                packet, copy, port, ..
            } => {
                started.entry(port).or_default().push((packet, copy));
            }
            TraceEvent::TxComplete {
                packet, copy, port, ..
            } => {
                // A (packet, copy) pair is unique across ports, so keying on it
                // also catches the same copy being sent out of two ports.
                assert!(completed.insert((packet, copy)), "copy transmitted twice");
                let _ = port;
            }
            TraceEvent::Drop { .. } => drops += 1,
            _ => {}
        }
    }
    // FIFO: transmission order equals admission order on every port.
    assert_eq!(enq, started, "FIFO order violated");
    // Every drop in the trace is counted under exactly one reason.
    let t = &out.report.totals;
    assert_eq!(drops, t.drops_by_reason.values().sum::<u64>());
    assert_eq!(completed.len() as u64, t.tx_packets);

    // Link bandwidth: each transmission lasts exactly its serialization time and
    // transmissions on one port never overlap.
    let mut by_port: BTreeMap<u8, Vec<_>> = BTreeMap::new();
    for r in &out.tx_log {
        by_port.entry(r.port).or_default().push(*r);
        let pc = cfg.port(r.port).unwrap();
        let len = wl.frames[r.frame as usize].len() as u64 + u64::from(pc.wire_overhead_bytes);
        assert_eq!(
            r.end_ps - r.start_ps,
            serialization_delay_ps(len, pc.bandwidth_bps)
        );
        // Bytes out are the bytes in.
        let original = wl.arrivals[r.packet as usize].frame;
        assert_eq!(wl.frames[r.frame as usize], wl.frames[original as usize]);
        assert!(r.start_ps >= wl.arrivals[r.packet as usize].time_ps + cfg.pipeline_delay_ps);
    }
    for recs in by_port.values() {
        for w in recs.windows(2) {
            assert!(w[1].start_ps >= w[0].end_ps, "overlapping transmissions");
        }
    }
}

#[test]
fn single_packet_latency_is_pipeline_plus_serialization() {
    let cfg = mixed_bw_config(&[G1, G1], 8, 500_000);
    let wl = workload(vec![(1_000_000, 0, udp_len_to(1, 1000))]);
    let out = run(&cfg, &wl);
    let r = out.tx_log[0];
    assert_eq!((r.port, r.start_ps, r.end_ps), (1, 1_500_000, 9_500_000)); // 8 us at 1 Gb/s
    assert_eq!(out.report.latency.max_ps, 8_500_000);
    assert_eq!(out.report.ports[1].tx_bytes, 1000);
    assert_eq!(out.report.ports[0].rx_packets, 1);
}

#[test]
fn serialization_back_to_back_and_utilization() {
    // Four 10G ingress ports send 1000 B at t=0 to a 1G egress port.
    let cfg = mixed_bw_config(&[G10, G10, G10, G10, G1], 8, 0);
    let wl = workload((0..4).map(|p| (0, p, udp_len_to(4, 1000))).collect());
    let out = run(&cfg, &wl);
    let times: Vec<(u32, u64, u64)> = out
        .tx_log
        .iter()
        .map(|r| (r.packet, r.start_ps, r.end_ps))
        .collect();
    assert_eq!(
        times,
        vec![
            (0, 0, 8_000_000),
            (1, 8_000_000, 16_000_000),
            (2, 16_000_000, 24_000_000),
            (3, 24_000_000, 32_000_000)
        ]
    );
    let p4 = &out.report.ports[4];
    assert_eq!(p4.busy_ps, 32_000_000);
    assert_eq!(p4.utilization, 1.0);
    assert_eq!(p4.max_queue_packets, 3);
    // Mean waiting packets over 32 us: 3 for 8 us, 2 for 8 us, 1 for 8 us = 48/32.
    assert!((p4.avg_queue_packets - 1.5).abs() < 1e-12);
}

#[test]
fn wire_overhead_is_serialized() {
    let mut c = mixed_bw_config(&[G1, G1], 8, 0).source;
    c.ports[1].wire_overhead_bytes = 24;
    let cfg = c.validate().unwrap();
    let out = run(&cfg, &workload(vec![(0, 0, udp_len_to(1, 1000))]));
    assert_eq!(out.tx_log[0].end_ps, 8_192_000);
}

#[test]
fn queue_overflow_is_drop_tail_with_reason() {
    // Ten 10G ports send at t=0 to a 1G port whose queue holds 3.
    let mut bws = vec![G10; 10];
    bws.push(G1);
    let cfg = mixed_bw_config(&bws, 3, 0);
    let wl = workload((0..10).map(|p| (0, p, udp_len_to(10, 1000))).collect());
    let out = run(&cfg, &wl);
    let rep = &out.report;
    assert_eq!(rep.totals.tx_packets, 4); // one on the wire + three queued
    assert_eq!(rep.totals.egress_dropped_copies, 6);
    assert_eq!(rep.totals.drops_by_reason.get("queue_full"), Some(&6));
    assert_eq!(rep.ports[10].egress_drops.get("queue_full"), Some(&6));
    assert_eq!(rep.ports[10].max_queue_packets, 3);
    let sent: Vec<u32> = out.tx_log.iter().map(|r| r.packet).collect();
    assert_eq!(sent, vec![0, 1, 2, 3]);
    let dropped: Vec<u32> = out
        .trace
        .iter()
        .filter_map(|e| match e {
            TraceEvent::Drop {
                packet,
                reason: DropReason::QueueFull { port: 10 },
                ..
            } => Some(*packet),
            _ => None,
        })
        .collect();
    assert_eq!(dropped, vec![4, 5, 6, 7, 8, 9]); // tail drop: latecomers lose
}

#[test]
fn byte_capacity_limits_queue() {
    let mut bws = vec![G10; 7];
    bws.push(G1);
    let mut c = mixed_bw_config(&bws, 100, 0).source;
    c.ports[7].queue_capacity_bytes = Some(2500);
    let cfg = c.validate().unwrap();
    let mut items: Vec<(u64, u8, Vec<u8>)> = (0..6).map(|p| (0, p, udp_len_to(7, 1000))).collect();
    items.push((0, 6, udp_len_to(7, 60)));
    let out = run(&cfg, &workload(items));
    // 1 on the wire, 2 x 1000 B queued, 3 dropped, the 60 B frame still fits (2060 <= 2500).
    let sent: Vec<u32> = out.tx_log.iter().map(|r| r.packet).collect();
    assert_eq!(sent, vec![0, 1, 2, 6]);
    assert_eq!(out.report.ports[7].max_queue_bytes, 2060);
    assert_eq!(
        out.report.totals.drops_by_reason.get("queue_full"),
        Some(&3)
    );
}

#[test]
fn space_freed_at_the_same_instant_is_reused() {
    // Queue capacity 1. Packet 0 transmits 0..8 us, packet 1 waits. Packet 2 reaches
    // the egress exactly when packet 0 completes: completion is processed first,
    // packet 1 starts, and packet 2 takes the freed slot instead of being dropped.
    let cfg = mixed_bw_config(&[G10, G10, G1], 1, 0);
    let wl = workload(vec![
        (0, 0, udp_len_to(2, 1000)),
        (0, 1, udp_len_to(2, 1000)),
        (8_000_000, 0, udp_len_to(2, 1000)),
    ]);
    let out = run(&cfg, &wl);
    assert_eq!(out.report.totals.tx_packets, 3);
    assert_eq!(out.tx_log[2].start_ps, 16_000_000);
}

#[test]
fn congested_port_does_not_affect_other_ports() {
    // Ports 0..2 at 10G. Port 3 is a slow 1G port with a tiny queue; port 4 is 10G.
    let cfg = mixed_bw_config(&[G10, G10, G10, G1, G10], 2, 300_000);
    let gap = 1_000_000; // 1 us between frames on each 10G ingress port (>= 0.8 us serialization)
    let mut victim = Vec::new(); // port 0 -> port 4, every other slot
    let mut aggressor = Vec::new(); // ports 0,1,2 -> port 3
    for k in 0..200u64 {
        if k % 2 == 0 {
            victim.push((k * gap, 0u8, udp_len_to(4, 1000)));
        } else {
            aggressor.push((k * gap, 0u8, udp_len_to(3, 1000)));
        }
        aggressor.push((k * gap, 1, udp_len_to(3, 1000)));
        aggressor.push((k * gap, 2, udp_len_to(3, 1000)));
    }
    let alone = run(&cfg, &workload(victim.clone()));
    let mut both_items = victim.clone();
    both_items.extend(aggressor);
    let both = run(&cfg, &workload(both_items));

    assert!(
        both.report.ports[3]
            .egress_drops
            .get("queue_full")
            .copied()
            .unwrap_or(0)
            > 300
    );
    let lat = |o: &SimOutput| -> Vec<u64> {
        o.tx_log
            .iter()
            .filter(|r| r.port == 4)
            .map(|r| r.end_ps)
            .collect()
    };
    let p4_alone: Vec<(u64, u64)> = alone
        .tx_log
        .iter()
        .filter(|r| r.port == 4)
        .map(|r| (r.start_ps, r.end_ps))
        .collect();
    let p4_both: Vec<(u64, u64)> = both
        .tx_log
        .iter()
        .filter(|r| r.port == 4)
        .map(|r| (r.start_ps, r.end_ps))
        .collect();
    assert_eq!(p4_alone.len(), 100);
    assert_eq!(
        p4_alone, p4_both,
        "port 4 timing changed when port 3 was congested"
    );
    assert_eq!(lat(&alone), lat(&both));
    assert_eq!(both.report.ports[4].egress_drops.len(), 0);
    assert_eq!(both.report.ports[4].latency, alone.report.ports[4].latency);
}

#[test]
fn flooding_makes_one_copy_per_target_and_preserves_bytes() {
    let mut c = ConfigFile::with_ports(5, G1, 8);
    c.ports[3].enabled = false;
    c.rules = serde_json::from_str(
        r#"[{"id":1,"priority":1,"match":{"dst_mac":"ff:ff:ff:ff:ff:ff"},"action":{"type":"flood"}}]"#,
    )
    .unwrap();
    let cfg = c.validate().unwrap();
    let frame = eth(MacAddr::BROADCAST, hmac(1), 0x0806, 28);
    let wl = workload(vec![(0, 2, frame.clone())]);
    let out = run(&cfg, &wl);
    let got: Vec<(u8, u8)> = out.tx_log.iter().map(|r| (r.port, r.copy)).collect();
    assert_eq!(got, vec![(0, 0), (1, 1), (4, 2)]); // not ingress 2, not disabled 3
    for r in &out.tx_log {
        assert_eq!(&wl.frames[r.frame as usize][..], &frame[..]);
    }
    assert_eq!(out.report.totals.copies_created, 3);
    assert_eq!(out.report.totals.forwarded_packets, 1);
}

#[test]
fn every_drop_class_is_recorded_with_its_reason() {
    let cfg = config(
        r#"{"pipeline_delay_ps":0,
            "ports":[
              {"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":8},
              {"id":1,"bandwidth_bps":1000000000,"queue_capacity_packets":8},
              {"id":2,"bandwidth_bps":1000000000,"queue_capacity_packets":8,"enabled":false}],
            "rules":[
              {"id":10,"priority":10,"match":{"ip_proto":6,"dst_port":23},"action":{"type":"drop"}},
              {"id":11,"priority":5,"match":{"dst_ip":"10.0.1.0/24"},"action":{"type":"forward","port":1}},
              {"id":12,"priority":5,"match":{"dst_ip":"10.0.2.0/24"},"action":{"type":"forward","port":2}},
              {"id":13,"priority":5,"match":{"ethertype":"0x0806"},"action":{"type":"flood","ports":[0,2]}}]}"#,
    );
    let good = udp("10.0.0.5", "10.0.1.5", 1, 2, 10);
    let mut bad_csum = good.clone();
    bad_csum[22] ^= 0xff;
    let mut vlan = good.clone();
    vlan[12] = 0x81;
    vlan[13] = 0x00;
    let step = 100_000_000; // far apart: no line-rate conflicts
    let items = vec![
        (0, 0u8, good.clone()),                                      // delivered
        (step, 0, bad_csum),                                         // malformed:ipv4_bad_checksum
        (2 * step, 0, good[..40].to_vec()),                          // malformed:frame_too_short
        (3 * step, 0, vlan),         // malformed:unsupported_ethertype
        (4 * step, 0, vec![0u8; 5]), // malformed:ethernet_truncated
        (5 * step, 0, udp("10.0.0.5", "10.0.9.9", 1, 2, 10)), // no_matching_rule
        (6 * step, 0, tcp("10.0.0.5", "10.0.1.5", 1, 23, 0)), // rule_drop
        (7 * step, 0, udp("10.0.0.5", "10.0.2.5", 1, 2, 10)), // egress_port_disabled
        (8 * step, 2, good.clone()), // ingress_port_disabled
        (9 * step, 0, eth(MacAddr::BROADCAST, hmac(1), 0x0806, 28)), // flood_no_eligible_ports
    ];
    let wl = workload(items);
    let out = run(&cfg, &wl);
    let expected: BTreeMap<String, u64> = [
        "malformed:ipv4_bad_checksum",
        "malformed:frame_too_short",
        "malformed:unsupported_ethertype",
        "malformed:ethernet_truncated",
        "no_matching_rule",
        "rule_drop",
        "egress_port_disabled",
        "ingress_port_disabled",
        "flood_no_eligible_ports",
    ]
    .into_iter()
    .map(|k| (k.to_string(), 1))
    .collect();
    assert_eq!(out.report.totals.drops_by_reason, expected);
    assert_eq!(out.report.totals.tx_packets, 1);
    assert_eq!(out.report.totals.ingress_dropped_packets, 9);
    assert_eq!(
        out.report.ports[2]
            .ingress_drops
            .get("ingress_port_disabled"),
        Some(&1)
    );
    // Each drop names the rule where one applies.
    assert!(out.trace.iter().any(|e| matches!(
        e,
        TraceEvent::Drop {
            reason: DropReason::RuleDrop { rule_id: 10 },
            ..
        }
    )));
}

#[test]
fn ingress_line_rate_is_enforced() {
    let cfg = mixed_bw_config(&[G1, G1], 8, 0);
    // 1000 B at 1 Gb/s takes 8 us to receive; 7.999 us apart is impossible.
    let wl = workload(vec![
        (0, 0, udp_len_to(1, 1000)),
        (7_999_999, 0, udp_len_to(1, 1000)),
    ]);
    let e = simulate(&cfg, &wl, SimOptions::default()).unwrap_err();
    assert!(e.0.contains("line rate"), "{e}");
    let ok = workload(vec![
        (0, 0, udp_len_to(1, 1000)),
        (8_000_000, 0, udp_len_to(1, 1000)),
    ]);
    simulate(&cfg, &ok, SimOptions::default()).unwrap();
    let mut c = cfg.source.clone();
    c.enforce_ingress_line_rate = false;
    simulate(&c.validate().unwrap(), &wl, SimOptions::default()).unwrap();
}

#[test]
fn workload_naming_an_unconfigured_port_is_rejected() {
    let cfg = routed_config(2, G1, 8);
    let wl = workload(vec![(0, 5, udp_len_to(1, 100))]);
    assert!(simulate(&cfg, &wl, SimOptions::default()).is_err());
}

#[test]
fn empty_workload() {
    let cfg = routed_config(2, G1, 8);
    let out = run(&cfg, &Workload::default());
    assert_eq!(out.report.packets, 0);
    assert_eq!(out.report.events_processed, 0);
}

fn scenario(
    pattern: Pattern,
    ports: usize,
    q: u32,
    packets: u64,
    load: u32,
    seed: u64,
) -> (SwitchConfig, Workload) {
    let cfg = synthetic_config(ports, G10, q, 8).validate().unwrap();
    let spec = TrafficSpec {
        pattern,
        packets,
        load_percent: load,
        sizes: SizeMix::Imix,
        seed,
    };
    let wl = generate(&cfg, &spec).unwrap();
    (cfg, wl)
}

#[test]
fn incast_drops_only_at_the_sink() {
    let (cfg, wl) = scenario(Pattern::Incast { sink: 0 }, 8, 32, 50_000, 40, 7);
    let out = run(&cfg, &wl);
    let rep = &out.report;
    let sink_drops = rep.ports[0]
        .egress_drops
        .get("queue_full")
        .copied()
        .unwrap_or(0);
    assert!(
        sink_drops > 10_000,
        "7 x 40% into one port must overflow ({sink_drops})"
    );
    assert_eq!(rep.totals.egress_dropped_copies, sink_drops);
    assert!(rep.ports[0].utilization > 0.99);
    assert_eq!(rep.ports[0].max_queue_packets, 32);
    for p in &rep.ports[1..] {
        assert_eq!(p.tx_packets, 0);
    }
}

#[test]
fn bursts_fill_queues_without_exceeding_them() {
    let (cfg, wl) = scenario(Pattern::Burst { burst_len: 64 }, 4, 16, 40_000, 50, 11);
    let out = run(&cfg, &wl);
    for p in &out.report.ports {
        assert!(p.max_queue_packets <= 16);
    }
    assert!(out.report.ports.iter().any(|p| p.max_queue_packets == 16));
    assert!(out.report.totals.egress_dropped_copies > 0);
}

#[test]
fn identical_inputs_replay_identically() {
    let spec = TrafficSpec {
        pattern: Pattern::Mixed {
            broadcast_per_mille: 50,
            discard_per_mille: 20,
        },
        packets: 30_000,
        load_percent: 85,
        sizes: SizeMix::Imix,
        seed: 99,
    };
    let cfg_a = synthetic_config(6, G10, 24, 4).validate().unwrap();
    let cfg_b = synthetic_config(6, G10, 24, 4).validate().unwrap();
    let wl_a = generate(&cfg_a, &spec).unwrap();
    let wl_b = generate(&cfg_b, &spec).unwrap();
    assert_eq!(wl_a, wl_b);
    let a = run(&cfg_a, &wl_a);
    let b = run(&cfg_b, &wl_b);
    assert_eq!(a.trace, b.trace);
    assert_eq!(a.tx_log, b.tx_log);
    assert_eq!(a.report, b.report);
    assert_eq!(
        serde_json::to_string(&a.report).unwrap(),
        serde_json::to_string(&b.report).unwrap()
    );
    // Trace recording does not change results.
    let quiet = simulate(&cfg_a, &wl_a, SimOptions::default()).unwrap();
    assert_eq!(quiet.report, a.report);
    // A different seed gives a different trace.
    let wl_c = generate(&cfg_a, &TrafficSpec { seed: 100, ..spec }).unwrap();
    let c = simulate(&cfg_a, &wl_c, SimOptions::default()).unwrap();
    assert_ne!(c.report.trace_digest, a.report.trace_digest);
}

#[test]
fn over_one_million_events_hold_all_invariants() {
    let (cfg, wl) = scenario(
        Pattern::Mixed {
            broadcast_per_mille: 10,
            discard_per_mille: 10,
        },
        8,
        64,
        350_000,
        95,
        2024,
    );
    let out = run(&cfg, &wl);
    assert!(
        out.report.events_processed >= 1_000_000,
        "{}",
        out.report.events_processed
    );
    let again = simulate(&cfg, &wl, SimOptions::default()).unwrap();
    assert_eq!(again.report, out.report);
}
