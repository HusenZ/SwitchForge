//! Differential tests: the engine against the independent reference model
//! in `switchforge-refmodel`, on randomly generated rules and packets.

mod common;

use common::*;
use std::collections::BTreeMap;
use switchforge_core::config::{ActionFile, ConfigFile, MatchFile, NumOrString, RuleFile};
use switchforge_core::pipeline::Verdict;
use switchforge_core::rng::SplitMix64;
use switchforge_core::sim::{simulate, SimOptions};
use switchforge_core::trace::{DropReason, TraceEvent};
use switchforge_core::workload::{Arrival, Workload};
use switchforge_core::SwitchConfig;
use switchforge_packet::{
    build_ethernet_frame, build_ipv4_frame, parse, Ipv4Spec, L4Spec, MacAddr,
};
use switchforge_refmodel::{reference_fifo, RefOutcome, RefSwitch, RefTx};

// Small value domains so that random rules and packets collide often.
const MACS: [[u8; 6]; 4] = [
    [2, 0, 0, 0, 0, 1],
    [2, 0, 0, 0, 0, 2],
    [2, 0, 0, 0, 1, 1],
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
];
const IPS: [[u8; 4]; 5] = [
    [10, 0, 0, 1],
    [10, 0, 1, 1],
    [10, 1, 0, 1],
    [192, 168, 0, 1],
    [10, 0, 0, 2],
];
const L4: [u16; 5] = [22, 53, 80, 443, 8080];

fn pick<T: Copy>(r: &mut SplitMix64, v: &[T]) -> T {
    v[r.below(v.len() as u64) as usize]
}

fn mac_str(m: [u8; 6]) -> String {
    MacAddr(m).to_string()
}

fn random_config(r: &mut SplitMix64) -> ConfigFile {
    let n = 2 + r.below(15) as usize; // 2..=16 ports
    let mut c = ConfigFile::with_ports(n, G10, 1 + r.below(8) as u32);
    for p in c.ports.iter_mut() {
        p.enabled = !r.chance(1, 6);
    }
    c.parser.verify_ipv4_checksum = !r.chance(1, 5);
    let ports: Vec<u8> = (0..n as u8).collect();
    let action = |r: &mut SplitMix64| match r.below(4) {
        0 => ActionFile::Drop,
        1 => ActionFile::Flood { ports: None },
        2 => {
            let k = 1 + r.below(3);
            ActionFile::Flood {
                ports: Some((0..k).map(|_| pick(r, &ports)).collect()),
            }
        }
        _ => ActionFile::Forward {
            port: pick(r, &ports),
        },
    };
    c.default_action = action(r);
    let nrules = r.below(30);
    for id in 0..nrules {
        let mut m = MatchFile::default();
        let opt = |r: &mut SplitMix64| r.chance(1, 4);
        if opt(r) {
            m.in_ports = Some((0..1 + r.below(3)).map(|_| pick(r, &ports)).collect());
        }
        if opt(r) {
            m.src_mac = Some(mac_str(pick(r, &MACS)));
        }
        if opt(r) {
            m.dst_mac = Some(if r.chance(1, 3) {
                "01:00:00:00:00:00/01:00:00:00:00:00".into()
            } else {
                mac_str(pick(r, &MACS))
            });
        }
        if opt(r) {
            m.ethertype = Some(NumOrString::Str(
                pick(r, &["0x0800", "0x0806", "0x86dd"]).into(),
            ));
        }
        let prefix = |r: &mut SplitMix64| -> String {
            let a = pick(r, &IPS);
            match r.below(4) {
                0 => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
                1 => format!("{}.{}.{}.0/24", a[0], a[1], a[2]),
                2 => format!("{}.0.0.0/8", a[0]),
                _ => "0.0.0.0/0".into(),
            }
        };
        if opt(r) {
            m.src_ip = Some(prefix(r));
        }
        if opt(r) {
            m.dst_ip = Some(prefix(r));
        }
        if opt(r) {
            m.ip_proto = Some(NumOrString::Num(pick(r, &[1, 6, 17])));
        }
        let l4 = |r: &mut SplitMix64| -> NumOrString {
            if r.chance(1, 3) {
                let a = pick(r, &L4);
                let b = pick(r, &L4);
                NumOrString::Str(format!("{}-{}", a.min(b), a.max(b)))
            } else {
                NumOrString::Num(u64::from(pick(r, &L4)))
            }
        };
        if opt(r) {
            m.src_port = Some(l4(r));
        }
        if opt(r) {
            m.dst_port = Some(l4(r));
        }
        c.rules.push(RuleFile {
            id: (r.below(1000) as u32) * 100 + id as u32, // unique, unordered ids
            priority: r.below(4) as u32,                  // many priority ties
            matches: m,
            action: action(r),
        });
    }
    c
}

fn random_frame(r: &mut SplitMix64) -> Vec<u8> {
    let dst = MacAddr(pick(r, &MACS));
    let src = MacAddr(pick(r, &MACS[..3]));
    let mut f = match r.below(6) {
        0 => build_ethernet_frame(dst, src, pick(r, &[0x0806, 0x86dd, 0x88cc]), &[7; 40]),
        k => {
            let l4 = match k {
                1 | 2 => L4Spec::Tcp {
                    src_port: pick(r, &L4),
                    dst_port: pick(r, &L4),
                    flags: 2,
                },
                3 | 4 => L4Spec::Udp {
                    src_port: pick(r, &L4),
                    dst_port: pick(r, &L4),
                },
                _ => L4Spec::Raw { protocol: 1 },
            };
            let s = pick(r, &IPS);
            let d = pick(r, &IPS);
            build_ipv4_frame(
                dst,
                src,
                &Ipv4Spec::new(s.into(), d.into()),
                &l4,
                r.below(200) as usize,
            )
            .unwrap()
        }
    };
    // A third of frames get damaged: truncation, byte flips, or a VLAN tag.
    match r.below(9) {
        0 => {
            let cut = r.below(f.len() as u64 + 1) as usize;
            f.truncate(cut);
        }
        1 | 2 => {
            for _ in 0..1 + r.below(3) {
                let at = r.below(f.len() as u64) as usize;
                f[at] = r.next_u64() as u8;
            }
        }
        3 => {
            f[12] = 0x81;
            f[13] = 0x00;
        }
        _ => {}
    }
    f
}

/// The engine's answer in the reference model's vocabulary.
fn engine_outcome(cfg: &SwitchConfig, frame: &[u8], in_port: u8) -> (Option<u32>, RefOutcome) {
    if !cfg.port(in_port).unwrap().enabled {
        return (None, RefOutcome::Drop("ingress_port_disabled"));
    }
    let p = match parse(frame, &cfg.parse_options) {
        Ok(p) => p,
        Err(e) => return (None, RefOutcome::Malformed(e.kind())),
    };
    let d = cfg.pipeline.classify(&p.fields(), in_port);
    let out = match d.verdict {
        Verdict::Forward { .. } | Verdict::Flood { .. } => {
            RefOutcome::Deliver(d.verdict.targets().iter().collect())
        }
        Verdict::Drop(pd) => RefOutcome::Drop(match pd {
            switchforge_core::pipeline::PipelineDrop::NoMatchingRule => "no_matching_rule",
            switchforge_core::pipeline::PipelineDrop::RuleDrop => "rule_drop",
            switchforge_core::pipeline::PipelineDrop::EgressPortDisabled { .. } => {
                "egress_port_disabled"
            }
            switchforge_core::pipeline::PipelineDrop::FloodNoEligiblePorts => {
                "flood_no_eligible_ports"
            }
        }),
    };
    (d.rule_id, out)
}

#[test]
fn pipeline_matches_reference_on_random_rules_and_packets() {
    let mut r = SplitMix64::new(0x5eed);
    let mut compared = 0;
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    for _ in 0..60 {
        let file = random_config(&mut r);
        let cfg = file.validate().expect("random config is valid");
        let reference = RefSwitch::new(&file);
        for _ in 0..2_000 {
            let frame = random_frame(&mut r);
            let in_port = r.below(file.ports.len() as u64) as u8;
            let want = reference.decide(&frame, in_port);
            let got = engine_outcome(&cfg, &frame, in_port);
            assert_eq!(
                (got.0, &got.1),
                (want.rule, &want.outcome),
                "frame {frame:02x?} on port {in_port} with config {}",
                file.to_json_pretty()
            );
            let k = match &want.outcome {
                RefOutcome::Malformed(k) => format!("malformed:{k}"),
                RefOutcome::Drop(k) => k.to_string(),
                RefOutcome::Deliver(s) if s.len() > 1 => "flood".into(),
                RefOutcome::Deliver(_) => "deliver".into(),
            };
            *kinds.entry(k).or_default() += 1;
            compared += 1;
        }
    }
    assert_eq!(compared, 120_000);
    // The random inputs must actually exercise every outcome class.
    for k in [
        "deliver",
        "flood",
        "rule_drop",
        "no_matching_rule",
        "egress_port_disabled",
        "ingress_port_disabled",
    ] {
        assert!(
            kinds.get(k).copied().unwrap_or(0) > 0,
            "outcome {k} never exercised: {kinds:?}"
        );
    }
    assert!(
        kinds.keys().filter(|k| k.starts_with("malformed:")).count() >= 5,
        "{kinds:?}"
    );
}

#[test]
fn simulated_decisions_match_reference() {
    let mut r = SplitMix64::new(77);
    for _ in 0..10 {
        let mut file = random_config(&mut r);
        file.enforce_ingress_line_rate = false;
        let cfg = file.validate().unwrap();
        let reference = RefSwitch::new(&file);
        let mut wl = Workload::default();
        for i in 0..3_000u64 {
            wl.frames.push(random_frame(&mut r).into());
            let port = r.below(file.ports.len() as u64) as u8;
            wl.arrivals.push(Arrival {
                time_ps: i * 50_000,
                port,
                frame: i as u32,
            });
        }
        let out = simulate(
            &cfg,
            &wl,
            SimOptions {
                record_trace: true,
                record_tx: false,
            },
        )
        .unwrap();
        out.report.check_conservation().unwrap();
        // Rebuild each packet's fate from the trace.
        let mut fate: BTreeMap<u32, (Option<u32>, RefOutcome)> = BTreeMap::new();
        for ev in &out.trace {
            match *ev {
                TraceEvent::Decision {
                    packet,
                    rule,
                    ports,
                    ..
                } if !ports.is_empty() => {
                    fate.insert(packet, (rule, RefOutcome::Deliver(ports.iter().collect())));
                }
                TraceEvent::Decision { packet, rule, .. } => {
                    fate.insert(packet, (rule, RefOutcome::Drop("?")));
                }
                TraceEvent::Drop {
                    packet,
                    copy: None,
                    reason,
                    ..
                } => {
                    let rule = fate.get(&packet).and_then(|f| f.0);
                    let o = match reason {
                        DropReason::Malformed { kind } => RefOutcome::Malformed(kind),
                        DropReason::IngressPortDisabled => {
                            RefOutcome::Drop("ingress_port_disabled")
                        }
                        DropReason::NoMatchingRule => RefOutcome::Drop("no_matching_rule"),
                        DropReason::RuleDrop { .. } => RefOutcome::Drop("rule_drop"),
                        DropReason::EgressPortDisabled { .. } => {
                            RefOutcome::Drop("egress_port_disabled")
                        }
                        DropReason::FloodNoEligiblePorts => {
                            RefOutcome::Drop("flood_no_eligible_ports")
                        }
                        DropReason::QueueFull { .. } => unreachable!("queue drops carry a copy"),
                    };
                    fate.insert(packet, (rule, o));
                }
                _ => {}
            }
        }
        assert_eq!(
            fate.len(),
            wl.arrivals.len(),
            "every packet has a recorded fate"
        );
        for (i, a) in wl.arrivals.iter().enumerate() {
            let want = reference.decide(wl.frame(a), a.port);
            assert_eq!(fate[&(i as u32)], (want.rule, want.outcome), "packet {i}");
        }
    }
}

#[test]
fn egress_fifo_timing_matches_reference() {
    let mut r = SplitMix64::new(4242);
    for round in 0..200 {
        // 8 ingress ports at 10G feed port 8 at a random lower rate.
        let egress_bw = pick(&mut r, &[G1, 2_500_000_000, 5_000_000_000, G10]);
        let cap = 1 + r.below(6) as u32;
        let byte_cap = if r.chance(1, 3) {
            Some(500 + r.below(4000))
        } else {
            None
        };
        let delay = pick(&mut r, &[0u64, 250_000, 1_000_000]);
        let mut c = routed_config(9, G10, cap).source;
        c.ports[8].bandwidth_bps = egress_bw;
        c.ports[8].queue_capacity_bytes = byte_cap;
        c.ports[8].wire_overhead_bytes = pick(&mut r, &[0, 24]);
        c.pipeline_delay_ps = delay;
        let cfg = c.validate().unwrap();

        let mut items = Vec::new();
        let mut next_free = [0u64; 8];
        for _ in 0..(20 + r.below(200)) {
            let port = r.below(8) as u8;
            let len = pick(&mut r, &[60usize, 128, 590, 1000, 1514]);
            let ser = switchforge_core::time::serialization_delay_ps(len as u64, G10);
            // Either back-to-back or after a random gap; sometimes exactly simultaneous with others.
            let t = next_free[port as usize]
                + if r.chance(1, 2) {
                    0
                } else {
                    r.below(3_000_000)
                };
            next_free[port as usize] = t + ser;
            items.push((t + ser, port, udp_len_to(8, len)));
        }
        let wl = workload(items);
        let out = simulate(
            &cfg,
            &wl,
            SimOptions {
                record_trace: false,
                record_tx: true,
            },
        )
        .unwrap();
        out.report.check_conservation().unwrap();

        let pc = cfg.port(8).unwrap();
        let input: Vec<(u64, u64, u64)> = wl
            .arrivals
            .iter()
            .map(|a| {
                let len = wl.frame(a).len() as u64;
                (
                    a.time_ps + delay,
                    len + u64::from(pc.wire_overhead_bytes),
                    len,
                )
            })
            .collect();
        let want = reference_fifo(&input, egress_bw, cap as usize, byte_cap);
        let mut got = vec![RefTx::Dropped; wl.arrivals.len()];
        for t in &out.tx_log {
            got[t.packet as usize] = RefTx::Sent {
                start_ps: t.start_ps,
                end_ps: t.end_ps,
            };
        }
        assert_eq!(got, want, "round {round}");
    }
}
