//! Deterministic synthetic traffic generation.
//!
//! Generated traffic follows a fixed addressing plan so that it pairs with
//! [`synthetic_config`]: the host behind port `p` has MAC `02:00:00:00:pp:01`
//! and IPv4 address `10.0.p.1`, and port `p` owns subnet `10.0.p.0/24`.
//!
//! All randomness comes from [`SplitMix64`] seeded by the caller, and all
//! arithmetic is integer, so a given `(config, spec)` always produces the same
//! workload on every platform.

use crate::config::{
    ActionFile, ConfigError, ConfigFile, MatchFile, NumOrString, RuleFile, SwitchConfig,
};
use crate::ports::PortId;
use crate::rng::SplitMix64;
use crate::time::serialization_delay_ps;
use crate::workload::{Arrival, Workload};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use switchforge_packet::{build_ipv4_frame, Ipv4Spec, L4Spec, MacAddr};

/// MAC address of host `host` behind port `port`.
pub fn host_mac(port: PortId, host: u8) -> MacAddr {
    MacAddr([0x02, 0, 0, 0, port, host])
}

/// IPv4 address of host `host` behind port `port`.
pub fn host_ip(port: PortId, host: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, port, host)
}

/// UDP "discard" port; [`synthetic_config`] drops traffic to it.
pub const DISCARD_PORT: u16 = 9;

/// A configuration matching the synthetic addressing plan:
///
/// * `acl_rules` high-priority drop rules for TCP/23 from `192.168.0.0/16`
///   hosts (never matched by generated traffic; they make every lookup scan a
///   realistic rule table first),
/// * rule 1 (priority 500): broadcast destination MAC → flood,
/// * rule 2 (priority 400): UDP to the discard port → drop,
/// * rule `100 + p` (priority 100): `10.0.p.0/24` → forward to port `p`,
/// * default action: drop.
pub fn synthetic_config(
    num_ports: usize,
    bandwidth_bps: u64,
    queue_capacity_packets: u32,
    acl_rules: usize,
) -> ConfigFile {
    let mut c = ConfigFile::with_ports(num_ports, bandwidth_bps, queue_capacity_packets);
    c.name = format!("synthetic-{num_ports}p");
    for i in 0..acl_rules {
        c.rules.push(RuleFile {
            id: 10_000 + i as u32,
            priority: 1_000 + i as u32,
            matches: MatchFile {
                src_ip: Some(format!("192.168.{}.{}", (i / 256) % 256, i % 256)),
                ip_proto: Some(NumOrString::Num(6)),
                dst_port: Some(NumOrString::Num(23)),
                ..MatchFile::default()
            },
            action: ActionFile::Drop,
        });
    }
    c.rules.push(RuleFile {
        id: 1,
        priority: 500,
        matches: MatchFile {
            dst_mac: Some("ff:ff:ff:ff:ff:ff".into()),
            ..MatchFile::default()
        },
        action: ActionFile::Flood { ports: None },
    });
    c.rules.push(RuleFile {
        id: 2,
        priority: 400,
        matches: MatchFile {
            ip_proto: Some(NumOrString::Num(17)),
            dst_port: Some(NumOrString::Num(u64::from(DISCARD_PORT))),
            ..MatchFile::default()
        },
        action: ActionFile::Drop,
    });
    for p in 0..num_ports.min(crate::MAX_PORTS) as u8 {
        c.rules.push(RuleFile {
            id: 100 + u32::from(p),
            priority: 100,
            matches: MatchFile {
                dst_ip: Some(format!("10.0.{p}.0/24")),
                ..MatchFile::default()
            },
            action: ActionFile::Forward { port: p },
        });
    }
    c
}

/// Who sends to whom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Pattern {
    /// Every enabled port sends to uniformly random other ports.
    Uniform,
    /// Every enabled port except `sink` sends to `sink`.
    Incast { sink: PortId },
    /// Every enabled port sends back-to-back bursts of `burst_len` frames to one
    /// random destination, then idles so the average load matches.
    Burst { burst_len: u32 },
    /// Uniform, plus a share of broadcast frames (flooded) and of UDP frames to
    /// the discard port (dropped by rule), in parts per thousand.
    Mixed {
        broadcast_per_mille: u32,
        discard_per_mille: u32,
    },
}

/// Frame-size distribution (lengths exclude the 4-byte FCS).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SizeMix {
    Fixed {
        len: usize,
    },
    /// Simple IMIX: 7 x 60 B, 4 x 590 B, 1 x 1514 B per 12 frames.
    Imix,
}

/// Parameters for [`generate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficSpec {
    pub pattern: Pattern,
    /// Total frames across all senders.
    pub packets: u64,
    /// Offered load per sending port, as a percentage of its line rate (1..=100).
    pub load_percent: u32,
    pub sizes: SizeMix,
    pub seed: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Dst {
    Port(PortId),
    Broadcast,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FrameKey {
    src: PortId,
    dst: Dst,
    len: usize,
    udp: bool,
    discard: bool,
}

fn build_frame(k: &FrameKey) -> Result<Vec<u8>, ConfigError> {
    let (dst_mac, dst_ip) = match k.dst {
        Dst::Port(p) => (host_mac(p, 1), host_ip(p, 1)),
        Dst::Broadcast => (MacAddr::BROADCAST, Ipv4Addr::new(10, 0, 255, 255)),
    };
    let l4 = if k.udp {
        L4Spec::Udp {
            src_port: 20_000 + u16::from(k.src),
            dst_port: if k.discard { DISCARD_PORT } else { 5_000 },
        }
    } else {
        L4Spec::Tcp {
            src_port: 10_000 + u16::from(k.src),
            dst_port: 80,
            flags: 0x10,
        }
    };
    let hdr = 14 + 20 + if k.udp { 8 } else { 20 };
    let payload = k.len.saturating_sub(hdr);
    build_ipv4_frame(
        dst_mac,
        host_mac(k.src, 1),
        &Ipv4Spec::new(host_ip(k.src, 1), dst_ip),
        &l4,
        payload,
    )
    .map_err(|e| ConfigError(e.0))
}

fn pick_len(rng: &mut SplitMix64, sizes: SizeMix) -> usize {
    match sizes {
        SizeMix::Fixed { len } => len,
        SizeMix::Imix => match rng.below(12) {
            0..=6 => 60,
            7..=10 => 590,
            _ => 1514,
        },
    }
}

/// Generates a workload for `cfg`. Every sender respects its ingress line rate.
pub fn generate(cfg: &SwitchConfig, spec: &TrafficSpec) -> Result<Workload, ConfigError> {
    if !(1..=100).contains(&spec.load_percent) {
        return Err(ConfigError("load_percent must be 1..=100".into()));
    }
    if spec.packets > crate::workload::MAX_WORKLOAD_PACKETS {
        return Err(ConfigError("too many packets".into()));
    }
    if let SizeMix::Fixed { len } = spec.sizes {
        if !(60..=9216).contains(&len) {
            return Err(ConfigError("fixed frame length must be 60..=9216".into()));
        }
    }
    let enabled: Vec<PortId> = cfg
        .ports
        .iter()
        .filter(|p| p.enabled)
        .map(|p| p.id)
        .collect();
    let senders: Vec<PortId> = match spec.pattern {
        Pattern::Incast { sink } => {
            if !enabled.contains(&sink) {
                return Err(ConfigError(format!(
                    "incast sink {sink} is not an enabled port"
                )));
            }
            enabled.iter().copied().filter(|p| *p != sink).collect()
        }
        _ => enabled.clone(),
    };
    if senders.is_empty() || enabled.len() < 2 {
        return Err(ConfigError(
            "traffic generation needs at least two enabled ports".into(),
        ));
    }
    if let Pattern::Burst { burst_len } = spec.pattern {
        if burst_len == 0 {
            return Err(ConfigError("burst_len must be positive".into()));
        }
    }

    let mut rng = SplitMix64::new(spec.seed);
    let mut frames: Vec<Box<[u8]>> = Vec::new();
    let mut index: BTreeMap<FrameKey, u32> = BTreeMap::new();
    let mut arrivals: Vec<Arrival> = Vec::with_capacity(spec.packets as usize);
    let n = senders.len() as u64;
    let load = u64::from(spec.load_percent);

    for (si, &src) in senders.iter().enumerate() {
        let port = cfg.port(src).expect("enabled port is configured");
        let quota = spec.packets / n + u64::from((si as u64) < spec.packets % n);
        let others: Vec<PortId> = enabled.iter().copied().filter(|p| *p != src).collect();
        // Stagger senders deterministically so they do not all start in lock-step.
        let mut t: u64 = rng.below(1_000_000);
        let mut burst_left = 0u32;
        let mut burst_dst = Dst::Port(others[0]);
        // Serialization time of the burst in progress; the idle gap that follows a
        // burst is sized from it so the average load matches `load_percent`.
        let mut burst_ser: u64 = 0;
        for _ in 0..quota {
            let mut pre_idle: u64 = 0;
            let mut udp = rng.chance(1, 2);
            let mut discard = false;
            let dst = match spec.pattern {
                Pattern::Uniform => Dst::Port(others[rng.below(others.len() as u64) as usize]),
                Pattern::Incast { sink } => Dst::Port(sink),
                Pattern::Burst { burst_len } => {
                    if burst_left == 0 {
                        if burst_ser > 0 {
                            pre_idle = burst_ser * (100 - load) / load;
                        }
                        burst_ser = 0;
                        burst_left = burst_len;
                        burst_dst = Dst::Port(others[rng.below(others.len() as u64) as usize]);
                    }
                    burst_left -= 1;
                    burst_dst
                }
                Pattern::Mixed {
                    broadcast_per_mille,
                    discard_per_mille,
                } => {
                    let r = rng.below(1000) as u32;
                    if r < broadcast_per_mille {
                        Dst::Broadcast
                    } else {
                        if r < broadcast_per_mille + discard_per_mille {
                            udp = true;
                            discard = true;
                        }
                        Dst::Port(others[rng.below(others.len() as u64) as usize])
                    }
                }
            };
            let len = pick_len(&mut rng, spec.sizes);
            let key = FrameKey {
                src,
                dst,
                len,
                udp,
                discard,
            };
            let frame = match index.get(&key) {
                Some(&f) => f,
                None => {
                    frames.push(build_frame(&key)?.into());
                    let f = (frames.len() - 1) as u32;
                    index.insert(key, f);
                    f
                }
            };
            let wire = frames[frame as usize].len() as u64 + u64::from(port.wire_overhead_bytes);
            let ser = serialization_delay_ps(wire, port.bandwidth_bps);
            let idle = match spec.pattern {
                // Frames inside a burst are back-to-back; the idle gap precedes the next burst.
                Pattern::Burst { .. } => {
                    burst_ser += ser;
                    pre_idle
                }
                _ => ser * (100 - load) / load,
            };
            // Uniform jitter in [0, 2*idle] keeps the mean idle time at `idle`.
            let jitter = if idle > 0 {
                rng.range_inclusive(0, 2 * idle)
            } else {
                0
            };
            t = t
                .checked_add(ser + jitter)
                .ok_or_else(|| ConfigError("generated time overflows u64".into()))?;
            arrivals.push(Arrival {
                time_ps: t,
                port: src,
                frame,
            });
        }
    }
    arrivals.sort_by_key(|a| a.time_ps); // stable: ties ordered by sender
    Ok(Workload { frames, arrivals })
}
