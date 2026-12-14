//! Packet workloads: the JSON file format and the in-memory representation.
//!
//! A workload is a list of frame arrivals `(time_ps, ingress port, frame bytes)`.
//! `time_ps` is the instant the **last bit** of the frame has been received
//! (store-and-forward). Frames are interned in a table so that large workloads
//! with repeated frames stay compact.
//!
//! Arrivals are stably sorted by time; ties keep file order (explicit
//! `packets` first, then `generators` in order). The packet id used in traces
//! is the index in that sorted order.

use crate::config::{ConfigError, NumOrString, SwitchConfig};
use crate::ports::{PortId, MAX_PORTS};
use crate::time::serialization_delay_ps;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::Path;
use switchforge_packet::{
    build_ethernet_frame, build_ipv4_frame, payload_pattern, Ipv4Spec, L4Spec, MacAddr,
};

/// Identifier written into workload files.
pub const WORKLOAD_FORMAT: &str = "switchforge-workload/v1";
/// Upper bound on arrivals in one workload.
pub const MAX_WORKLOAD_PACKETS: u64 = 50_000_000;
/// Upper bound on the size of one frame in a workload (giant frames beyond the
/// parser limit are allowed so that rejection can be tested).
pub const MAX_WORKLOAD_FRAME_LEN: usize = 65_600;
/// Upper bound on distinct frames in one workload.
pub const MAX_WORKLOAD_FRAMES: usize = 1_000_000;

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

fn default_format() -> String {
    WORKLOAD_FORMAT.to_string()
}
fn default_ttl() -> u8 {
    64
}

/// How to build one frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum FrameSpec {
    /// Raw bytes as hex (whitespace allowed). May be malformed on purpose.
    Hex { data: String },
    /// Ethernet II header followed by `payload_len` pattern bytes (padded to 60).
    Ethernet {
        dst_mac: String,
        src_mac: String,
        ethertype: NumOrString,
        payload_len: usize,
    },
    /// Ethernet/IPv4/UDP with valid checksums.
    Udp {
        dst_mac: String,
        src_mac: String,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload_len: usize,
        #[serde(default = "default_ttl")]
        ttl: u8,
    },
    /// Ethernet/IPv4/TCP with valid checksums.
    Tcp {
        dst_mac: String,
        src_mac: String,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        payload_len: usize,
        #[serde(default)]
        flags: u8,
        #[serde(default = "default_ttl")]
        ttl: u8,
    },
    /// Ethernet/IPv4 with an arbitrary protocol number and no transport header.
    Ipv4 {
        dst_mac: String,
        src_mac: String,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        protocol: u8,
        payload_len: usize,
        #[serde(default = "default_ttl")]
        ttl: u8,
    },
}

/// Exactly one of `frame` or `frame_ref` (an index into the workload's `frames` table).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PacketFile {
    pub time_ps: u64,
    pub port: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame: Option<FrameSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub frame_ref: Option<usize>,
}

/// A compact description of many arrivals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum GeneratorFile {
    /// `count` frames at `start_ps`, `start_ps + interval_ps`, ...
    ConstantRate {
        port: u8,
        start_ps: u64,
        count: u64,
        interval_ps: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame: Option<FrameSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame_ref: Option<usize>,
    },
    /// `bursts` bursts of `burst_size` frames `spacing_ps` apart; burst `k` starts at
    /// `start_ps + k * burst_interval_ps`.
    Burst {
        port: u8,
        start_ps: u64,
        bursts: u64,
        burst_size: u64,
        spacing_ps: u64,
        burst_interval_ps: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame: Option<FrameSpec>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frame_ref: Option<usize>,
    },
}

/// The workload file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkloadFile {
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub frames: Vec<FrameSpec>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub packets: Vec<PacketFile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generators: Vec<GeneratorFile>,
}

/// One frame arriving at an ingress port.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Arrival {
    /// Time the last bit has been received, in picoseconds.
    pub time_ps: u64,
    pub port: PortId,
    /// Index into [`Workload::frames`].
    pub frame: u32,
}

/// A loaded workload: interned frames plus time-ordered arrivals.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Workload {
    pub frames: Vec<Box<[u8]>>,
    pub arrivals: Vec<Arrival>,
}

fn mac(s: &str) -> Result<MacAddr, ConfigError> {
    s.parse().map_err(|e| ConfigError(format!("{e}")))
}

fn decode_hex(s: &str) -> Result<Vec<u8>, ConfigError> {
    let digits: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.len() % 2 != 0 {
        return err("hex frame has an odd number of digits");
    }
    if digits.len() / 2 > MAX_WORKLOAD_FRAME_LEN {
        return err(format!("hex frame exceeds {MAX_WORKLOAD_FRAME_LEN} bytes"));
    }
    let val = |c: u8| -> Result<u8, ConfigError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => err(format!("invalid hex digit {:?}", c as char)),
        }
    };
    digits
        .chunks_exact(2)
        .map(|p| Ok((val(p[0])? << 4) | val(p[1])?))
        .collect()
}

/// Encodes bytes as lowercase hex.
pub fn encode_hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b {
        s.push(H[(x >> 4) as usize] as char);
        s.push(H[(x & 15) as usize] as char);
    }
    s
}

impl FrameSpec {
    /// Builds the frame bytes.
    pub fn build(&self) -> Result<Vec<u8>, ConfigError> {
        let check = |n: usize| {
            if n > MAX_WORKLOAD_FRAME_LEN {
                err(format!("payload_len {n} exceeds {MAX_WORKLOAD_FRAME_LEN}"))
            } else {
                Ok(())
            }
        };
        let bytes = match self {
            FrameSpec::Hex { data } => decode_hex(data)?,
            FrameSpec::Ethernet {
                dst_mac,
                src_mac,
                ethertype,
                payload_len,
            } => {
                check(*payload_len)?;
                let et = match ethertype {
                    NumOrString::Num(n) if *n <= 0xffff => *n as u16,
                    NumOrString::Str(s) => {
                        let s = s.trim();
                        let v = match s.strip_prefix("0x") {
                            Some(h) => u16::from_str_radix(h, 16).ok(),
                            None => s.parse().ok(),
                        };
                        v.ok_or_else(|| ConfigError(format!("invalid ethertype {s:?}")))?
                    }
                    NumOrString::Num(n) => return err(format!("ethertype {n} exceeds 0xffff")),
                };
                build_ethernet_frame(
                    mac(dst_mac)?,
                    mac(src_mac)?,
                    et,
                    &payload_pattern(*payload_len),
                )
            }
            FrameSpec::Udp {
                dst_mac,
                src_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload_len,
                ttl,
            } => {
                check(*payload_len)?;
                let mut ip = Ipv4Spec::new(*src_ip, *dst_ip);
                ip.ttl = *ttl;
                build_ipv4_frame(
                    mac(dst_mac)?,
                    mac(src_mac)?,
                    &ip,
                    &L4Spec::Udp {
                        src_port: *src_port,
                        dst_port: *dst_port,
                    },
                    *payload_len,
                )
                .map_err(|e| ConfigError(e.0))?
            }
            FrameSpec::Tcp {
                dst_mac,
                src_mac,
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                payload_len,
                flags,
                ttl,
            } => {
                check(*payload_len)?;
                let mut ip = Ipv4Spec::new(*src_ip, *dst_ip);
                ip.ttl = *ttl;
                build_ipv4_frame(
                    mac(dst_mac)?,
                    mac(src_mac)?,
                    &ip,
                    &L4Spec::Tcp {
                        src_port: *src_port,
                        dst_port: *dst_port,
                        flags: *flags,
                    },
                    *payload_len,
                )
                .map_err(|e| ConfigError(e.0))?
            }
            FrameSpec::Ipv4 {
                dst_mac,
                src_mac,
                src_ip,
                dst_ip,
                protocol,
                payload_len,
                ttl,
            } => {
                check(*payload_len)?;
                let mut ip = Ipv4Spec::new(*src_ip, *dst_ip);
                ip.ttl = *ttl;
                build_ipv4_frame(
                    mac(dst_mac)?,
                    mac(src_mac)?,
                    &ip,
                    &L4Spec::Raw {
                        protocol: *protocol,
                    },
                    *payload_len,
                )
                .map_err(|e| ConfigError(e.0))?
            }
        };
        if bytes.len() > MAX_WORKLOAD_FRAME_LEN {
            return err(format!(
                "frame of {} bytes exceeds {MAX_WORKLOAD_FRAME_LEN}",
                bytes.len()
            ));
        }
        Ok(bytes)
    }
}

impl WorkloadFile {
    pub fn load(path: &Path) -> Result<WorkloadFile, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("cannot read {}: {e}", path.display())))?;
        Self::from_json(&text).map_err(|e| ConfigError(format!("{}: {}", path.display(), e.0)))
    }

    pub fn from_json(text: &str) -> Result<WorkloadFile, ConfigError> {
        serde_json::from_str(text).map_err(|e| ConfigError(format!("invalid workload JSON: {e}")))
    }

    /// Builds the in-memory workload, validating every frame and count.
    pub fn build(&self) -> Result<Workload, ConfigError> {
        if self.format != WORKLOAD_FORMAT {
            return err(format!(
                "unsupported workload format {:?} (expected {WORKLOAD_FORMAT:?})",
                self.format
            ));
        }
        if self.frames.len() > MAX_WORKLOAD_FRAMES {
            return err(format!("more than {MAX_WORKLOAD_FRAMES} frames"));
        }
        let mut w = Workload::default();
        for (i, f) in self.frames.iter().enumerate() {
            w.frames.push(
                f.build()
                    .map_err(|e| ConfigError(format!("frames[{i}]: {}", e.0)))?
                    .into(),
            );
        }
        let table_len = w.frames.len();

        let resolve = |w: &mut Workload,
                       frame: &Option<FrameSpec>,
                       frame_ref: &Option<usize>,
                       ctx: &str|
         -> Result<u32, ConfigError> {
            match (frame, frame_ref) {
                (Some(spec), None) => {
                    if w.frames.len() >= MAX_WORKLOAD_FRAMES {
                        return err(format!("{ctx}: more than {MAX_WORKLOAD_FRAMES} frames"));
                    }
                    let b = spec
                        .build()
                        .map_err(|e| ConfigError(format!("{ctx}: {}", e.0)))?;
                    w.frames.push(b.into());
                    Ok((w.frames.len() - 1) as u32)
                }
                (None, Some(r)) if *r < table_len => Ok(*r as u32),
                (None, Some(r)) => err(format!(
                    "{ctx}: frame_ref {r} out of range (table has {table_len})"
                )),
                _ => err(format!(
                    "{ctx}: exactly one of frame or frame_ref is required"
                )),
            }
        };
        let check_port = |p: u8, ctx: &str| {
            if usize::from(p) >= MAX_PORTS {
                err(format!("{ctx}: port {p} is outside 0..{}", MAX_PORTS - 1))
            } else {
                Ok(())
            }
        };

        let mut total: u64 = self.packets.len() as u64;
        for g in &self.generators {
            let n = match g {
                GeneratorFile::ConstantRate { count, .. } => *count,
                GeneratorFile::Burst {
                    bursts, burst_size, ..
                } => bursts.saturating_mul(*burst_size),
            };
            total = total.saturating_add(n);
        }
        if total > MAX_WORKLOAD_PACKETS {
            return err(format!(
                "workload has {total} packets; the limit is {MAX_WORKLOAD_PACKETS}"
            ));
        }
        w.arrivals.reserve(total as usize);

        for (i, p) in self.packets.iter().enumerate() {
            let ctx = format!("packets[{i}]");
            check_port(p.port, &ctx)?;
            let frame = resolve(&mut w, &p.frame, &p.frame_ref, &ctx)?;
            w.arrivals.push(Arrival {
                time_ps: p.time_ps,
                port: p.port,
                frame,
            });
        }
        for (i, g) in self.generators.iter().enumerate() {
            let ctx = format!("generators[{i}]");
            match g {
                GeneratorFile::ConstantRate {
                    port,
                    start_ps,
                    count,
                    interval_ps,
                    frame,
                    frame_ref,
                } => {
                    check_port(*port, &ctx)?;
                    let f = resolve(&mut w, frame, frame_ref, &ctx)?;
                    for k in 0..*count {
                        let t = interval_ps
                            .checked_mul(k)
                            .and_then(|d| start_ps.checked_add(d))
                            .ok_or_else(|| ConfigError(format!("{ctx}: time overflows u64")))?;
                        w.arrivals.push(Arrival {
                            time_ps: t,
                            port: *port,
                            frame: f,
                        });
                    }
                }
                GeneratorFile::Burst {
                    port,
                    start_ps,
                    bursts,
                    burst_size,
                    spacing_ps,
                    burst_interval_ps,
                    frame,
                    frame_ref,
                } => {
                    check_port(*port, &ctx)?;
                    let f = resolve(&mut w, frame, frame_ref, &ctx)?;
                    for b in 0..*bursts {
                        for k in 0..*burst_size {
                            let t = burst_interval_ps
                                .checked_mul(b)
                                .and_then(|d| start_ps.checked_add(d))
                                .and_then(|s| {
                                    spacing_ps.checked_mul(k).and_then(|d| s.checked_add(d))
                                })
                                .ok_or_else(|| ConfigError(format!("{ctx}: time overflows u64")))?;
                            w.arrivals.push(Arrival {
                                time_ps: t,
                                port: *port,
                                frame: f,
                            });
                        }
                    }
                }
            }
        }
        w.arrivals.sort_by_key(|a| a.time_ps); // stable: ties keep file order
        Ok(w)
    }
}

impl Workload {
    /// Loads and builds a workload file.
    pub fn load(path: &Path) -> Result<Workload, ConfigError> {
        WorkloadFile::load(path)?.build()
    }

    /// Frame bytes of an arrival.
    pub fn frame(&self, a: &Arrival) -> &[u8] {
        &self.frames[a.frame as usize]
    }

    /// Checks the workload against a switch configuration: every ingress port
    /// must be configured, and (when the configuration enforces it) consecutive
    /// arrivals on one port must be at least one serialization time apart.
    pub fn validate_against(&self, cfg: &SwitchConfig) -> Result<(), ConfigError> {
        let mut last: [Option<u64>; MAX_PORTS] = [None; MAX_PORTS];
        for (i, a) in self.arrivals.iter().enumerate() {
            let Some(port) = cfg.port(a.port) else {
                return err(format!(
                    "packet {i}: ingress port {} is not configured",
                    a.port
                ));
            };
            if a.frame as usize >= self.frames.len() {
                return err(format!("packet {i}: frame index {} out of range", a.frame));
            }
            if i > 0 && a.time_ps < self.arrivals[i - 1].time_ps {
                return err(format!("packet {i}: arrivals are not sorted by time"));
            }
            if cfg.enforce_ingress_line_rate {
                let len = self.frames[a.frame as usize].len() as u64
                    + u64::from(port.wire_overhead_bytes);
                let ser = serialization_delay_ps(len, port.bandwidth_bps);
                if let Some(prev) = last[a.port as usize] {
                    if a.time_ps - prev < ser {
                        return err(format!(
                            "packet {i}: arrives on port {} {} ps after the previous frame, but \
                             receiving {} bytes at {} b/s takes {} ps (line rate exceeded; set \
                             enforce_ingress_line_rate=false to allow)",
                            a.port,
                            a.time_ps - prev,
                            len,
                            port.bandwidth_bps,
                            ser
                        ));
                    }
                }
                last[a.port as usize] = Some(a.time_ps);
            }
        }
        Ok(())
    }

    /// Serializes to the workload file format (frames as hex, packets by reference).
    pub fn to_file(&self, description: &str) -> WorkloadFile {
        WorkloadFile {
            format: default_format(),
            description: description.to_string(),
            frames: self
                .frames
                .iter()
                .map(|f| FrameSpec::Hex {
                    data: encode_hex(f),
                })
                .collect(),
            packets: self
                .arrivals
                .iter()
                .map(|a| PacketFile {
                    time_ps: a.time_ps,
                    port: a.port,
                    frame: None,
                    frame_ref: Some(a.frame as usize),
                })
                .collect(),
            generators: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trip() {
        let b = vec![0u8, 1, 0xab, 0xff];
        assert_eq!(decode_hex(&encode_hex(&b)).unwrap(), b);
        assert_eq!(decode_hex("00 01\nAB ff").unwrap(), b);
        assert!(decode_hex("0").is_err());
        assert!(decode_hex("zz").is_err());
    }

    #[test]
    fn generators_and_sorting() {
        let json = r#"{
            "frames": [{"type":"hex","data":"ffffffffffff020000000001080600"}],
            "packets": [{"time_ps": 50, "port": 1, "frame_ref": 0}],
            "generators": [
                {"kind":"constant_rate","port":0,"start_ps":0,"count":3,"interval_ps":50,"frame_ref":0},
                {"kind":"burst","port":2,"start_ps":10,"bursts":2,"burst_size":2,"spacing_ps":5,"burst_interval_ps":100,"frame_ref":0}
            ]
        }"#;
        let w = WorkloadFile::from_json(json).unwrap().build().unwrap();
        let got: Vec<(u64, u8)> = w.arrivals.iter().map(|a| (a.time_ps, a.port)).collect();
        assert_eq!(
            got,
            vec![
                (0, 0),
                (10, 2),
                (15, 2),
                (50, 1),
                (50, 0),
                (100, 0),
                (110, 2),
                (115, 2)
            ]
        );
    }

    #[test]
    fn rejects_bad_refs_and_ports() {
        let bad_ref = r#"{"packets":[{"time_ps":0,"port":0,"frame_ref":3}]}"#;
        assert!(WorkloadFile::from_json(bad_ref).unwrap().build().is_err());
        let bad_port =
            r#"{"packets":[{"time_ps":0,"port":16,"frame":{"type":"hex","data":"00"}}]}"#;
        assert!(WorkloadFile::from_json(bad_port).unwrap().build().is_err());
        let both = r#"{"frames":[{"type":"hex","data":"00"}],"packets":[{"time_ps":0,"port":0,"frame_ref":0,"frame":{"type":"hex","data":"00"}}]}"#;
        assert!(WorkloadFile::from_json(both).unwrap().build().is_err());
        let unknown_field = r#"{"packets":[],"bogus":1}"#;
        assert!(WorkloadFile::from_json(unknown_field).is_err());
    }
}
