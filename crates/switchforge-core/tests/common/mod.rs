//! Shared helpers for integration tests.
#![allow(dead_code)]

use std::net::Ipv4Addr;
use switchforge_core::config::{ConfigFile, SwitchConfig};
use switchforge_core::workload::{Arrival, Workload};
use switchforge_packet::{build_ethernet_frame, build_ipv4_frame, Ipv4Spec, L4Spec, MacAddr};

pub const G1: u64 = 1_000_000_000;
pub const G10: u64 = 10_000_000_000;

pub fn mac(s: &str) -> MacAddr {
    s.parse().unwrap()
}

/// Host MAC 02:00:00:00:00:<n>.
pub fn hmac(n: u8) -> MacAddr {
    MacAddr([2, 0, 0, 0, 0, n])
}

pub fn ip(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}

pub fn udp(src: &str, dst: &str, sport: u16, dport: u16, payload: usize) -> Vec<u8> {
    build_ipv4_frame(
        hmac(2),
        hmac(1),
        &Ipv4Spec::new(ip(src), ip(dst)),
        &L4Spec::Udp {
            src_port: sport,
            dst_port: dport,
        },
        payload,
    )
    .unwrap()
}

pub fn tcp(src: &str, dst: &str, sport: u16, dport: u16, payload: usize) -> Vec<u8> {
    build_ipv4_frame(
        hmac(2),
        hmac(1),
        &Ipv4Spec::new(ip(src), ip(dst)),
        &L4Spec::Tcp {
            src_port: sport,
            dst_port: dport,
            flags: 0x18,
        },
        payload,
    )
    .unwrap()
}

pub fn eth(dst: MacAddr, src: MacAddr, ethertype: u16, payload: usize) -> Vec<u8> {
    build_ethernet_frame(dst, src, ethertype, &vec![0xab; payload])
}

/// A UDP frame of exactly `len` bytes to 10.0.<dst>.1.
pub fn udp_len_to(dst: u8, len: usize) -> Vec<u8> {
    let f = udp("10.9.9.9", &format!("10.0.{dst}.1"), 1000, 2000, len - 42);
    assert_eq!(f.len(), len);
    f
}

pub fn config(json: &str) -> SwitchConfig {
    ConfigFile::from_json(json).unwrap().validate().unwrap()
}

/// `n` ports of `bw` b/s and `q` packets, rule `10.0.p.0/24 -> p` for each, zero pipeline delay.
pub fn routed_config(n: u8, bw: u64, q: u32) -> SwitchConfig {
    let mut c = ConfigFile::with_ports(n as usize, bw, q);
    c.pipeline_delay_ps = 0;
    let rules: Vec<String> = (0..n)
        .map(|p| {
            format!(
                r#"{{"id":{},"priority":100,"match":{{"dst_ip":"10.0.{p}.0/24"}},"action":{{"type":"forward","port":{p}}}}}"#,
                100 + u32::from(p)
            )
        })
        .collect();
    let json = format!(r#"[{}]"#, rules.join(","));
    c.rules = serde_json::from_str(&json).unwrap();
    c.validate().unwrap()
}

/// Builds a workload from `(time_ps, port, frame)` triples (frames are interned per triple).
pub fn workload(items: Vec<(u64, u8, Vec<u8>)>) -> Workload {
    let mut w = Workload::default();
    for (t, p, f) in items {
        w.frames.push(f.into());
        w.arrivals.push(Arrival {
            time_ps: t,
            port: p,
            frame: (w.frames.len() - 1) as u32,
        });
    }
    w.arrivals.sort_by_key(|a| a.time_ps);
    w
}
