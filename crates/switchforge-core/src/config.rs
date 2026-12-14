//! Switch configuration: the JSON file format and its validation.
//!
//! The file format ([`ConfigFile`]) is a plain serde data model. Nothing in it
//! is trusted: [`ConfigFile::validate`] checks every value and produces a
//! [`SwitchConfig`], the only type the simulator accepts.

use crate::pipeline::{Action, Ipv4Prefix, MacMatch, MatchSpec, Pipeline, PortRange, Rule};
use crate::ports::{PortId, PortSet, MAX_PORTS};
use crate::time::PS_PER_SEC;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::net::Ipv4Addr;
use std::path::Path;
use switchforge_packet::{MacAddr, ParseOptions, DEFAULT_MAX_FRAME_LEN, ETHERNET_MIN_FRAME_LEN};

/// Identifier written into configuration files.
pub const CONFIG_FORMAT: &str = "switchforge-config/v1";
/// Upper bound on rules per switch.
pub const MAX_RULES: usize = 65_536;
/// Lowest accepted link bandwidth (1 kb/s).
pub const MIN_BANDWIDTH_BPS: u64 = 1_000;
/// Highest accepted link bandwidth (10 Tb/s).
pub const MAX_BANDWIDTH_BPS: u64 = 10_000_000_000_000;
/// Highest accepted per-port queue capacity in packets.
pub const MAX_QUEUE_PACKETS: u32 = 10_000_000;
/// Highest accepted pipeline delay (1 s).
pub const MAX_PIPELINE_DELAY_PS: u64 = PS_PER_SEC;
/// Largest frame the parser can be configured to accept.
pub const MAX_FRAME_LEN_LIMIT: usize = 65_535;

/// A configuration or input validation failure, with a human-readable location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(pub String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ConfigError {}

fn err<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError(msg.into()))
}

fn default_format() -> String {
    CONFIG_FORMAT.to_string()
}
fn default_pipeline_delay_ps() -> u64 {
    500_000 // 500 ns
}
fn default_true() -> bool {
    true
}
fn default_min_frame() -> usize {
    ETHERNET_MIN_FRAME_LEN
}
fn default_max_frame() -> usize {
    DEFAULT_MAX_FRAME_LEN
}
fn is_true(b: &bool) -> bool {
    *b
}
fn is_zero(v: &u32) -> bool {
    *v == 0
}

/// Parser settings in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParserFile {
    #[serde(default = "default_min_frame")]
    pub min_frame_len: usize,
    #[serde(default = "default_max_frame")]
    pub max_frame_len: usize,
    #[serde(default = "default_true")]
    pub verify_ipv4_checksum: bool,
}

impl Default for ParserFile {
    fn default() -> Self {
        ParserFile {
            min_frame_len: default_min_frame(),
            max_frame_len: default_max_frame(),
            verify_ipv4_checksum: true,
        }
    }
}

/// One port in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PortFile {
    pub id: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Link rate in bits per second (applies to both ingress and egress).
    pub bandwidth_bps: u64,
    /// Maximum number of packets waiting in the egress FIFO (excludes the packet being transmitted).
    pub queue_capacity_packets: u32,
    /// Optional byte limit on the egress FIFO (excludes the packet being transmitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub queue_capacity_bytes: Option<u64>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    /// Extra bytes per frame on the wire (e.g. 24 = preamble+SFD 8, FCS 4, IFG 12). Default 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub wire_overhead_bytes: u32,
}

/// An action in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum ActionFile {
    Forward {
        port: u8,
    },
    Drop,
    Flood {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ports: Option<Vec<u8>>,
    },
}

/// A number or a string such as `"0x0800"`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum NumOrString {
    Num(u64),
    Str(String),
}

/// Match criteria in the configuration file. Absent fields are wildcards.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchFile {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_ports: Option<Vec<u8>>,
    /// `"aa:bb:cc:dd:ee:ff"` or `"aa:bb:cc:dd:ee:ff/ff:ff:ff:00:00:00"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_mac: Option<String>,
    /// A number or a string such as `"0x0800"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ethertype: Option<NumOrString>,
    /// `"10.0.0.0/8"` or a single address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_proto: Option<NumOrString>,
    /// A port number or an inclusive range `"1000-2000"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_port: Option<NumOrString>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dst_port: Option<NumOrString>,
}

/// A rule in the configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleFile {
    pub id: u32,
    pub priority: u32,
    #[serde(rename = "match", default)]
    pub matches: MatchFile,
    pub action: ActionFile,
}

/// The complete configuration file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConfigFile {
    #[serde(default = "default_format")]
    pub format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    /// Fixed ingress-to-queue processing latency in picoseconds.
    #[serde(default = "default_pipeline_delay_ps")]
    pub pipeline_delay_ps: u64,
    #[serde(default)]
    pub parser: ParserFile,
    /// Applied when no rule matches. Defaults to drop.
    #[serde(default = "default_action_drop")]
    pub default_action: ActionFile,
    /// Reject workloads whose arrivals on a port are closer together than that
    /// port's line rate allows.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enforce_ingress_line_rate: bool,
    pub ports: Vec<PortFile>,
    #[serde(default)]
    pub rules: Vec<RuleFile>,
}

fn default_action_drop() -> ActionFile {
    ActionFile::Drop
}

/// A validated port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortConfig {
    pub id: PortId,
    pub name: String,
    pub bandwidth_bps: u64,
    pub queue_capacity_packets: u32,
    pub queue_capacity_bytes: Option<u64>,
    pub enabled: bool,
    pub wire_overhead_bytes: u32,
}

/// A validated switch configuration, ready to simulate.
#[derive(Debug, Clone)]
pub struct SwitchConfig {
    pub name: String,
    pub pipeline_delay_ps: u64,
    pub parse_options: ParseOptions,
    pub enforce_ingress_line_rate: bool,
    /// Ports sorted by id.
    pub ports: Vec<PortConfig>,
    pub pipeline: Pipeline,
    /// The file this configuration was validated from.
    pub source: ConfigFile,
}

impl SwitchConfig {
    /// Loads and validates a JSON configuration file.
    pub fn load(path: &Path) -> Result<SwitchConfig, ConfigError> {
        ConfigFile::load(path)?.validate()
    }

    pub fn port(&self, id: PortId) -> Option<&PortConfig> {
        self.ports.iter().find(|p| p.id == id)
    }

    pub fn configured_ports(&self) -> PortSet {
        self.ports.iter().map(|p| p.id).collect()
    }

    pub fn enabled_ports(&self) -> PortSet {
        self.ports
            .iter()
            .filter(|p| p.enabled)
            .map(|p| p.id)
            .collect()
    }
}

impl ConfigFile {
    /// Reads a configuration file without validating its values.
    pub fn load(path: &Path) -> Result<ConfigFile, ConfigError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ConfigError(format!("cannot read {}: {e}", path.display())))?;
        Self::from_json(&text).map_err(|e| ConfigError(format!("{}: {}", path.display(), e.0)))
    }

    pub fn from_json(text: &str) -> Result<ConfigFile, ConfigError> {
        serde_json::from_str(text)
            .map_err(|e| ConfigError(format!("invalid configuration JSON: {e}")))
    }

    pub fn to_json_pretty(&self) -> String {
        serde_json::to_string_pretty(self).expect("config serializes")
    }

    /// Writes the file as pretty JSON.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        std::fs::write(path, self.to_json_pretty() + "\n")
            .map_err(|e| ConfigError(format!("cannot write {}: {e}", path.display())))
    }

    /// A configuration with `n` identical enabled ports and no rules.
    pub fn with_ports(n: usize, bandwidth_bps: u64, queue_capacity_packets: u32) -> ConfigFile {
        ConfigFile {
            format: default_format(),
            name: String::new(),
            pipeline_delay_ps: default_pipeline_delay_ps(),
            parser: ParserFile::default(),
            default_action: ActionFile::Drop,
            enforce_ingress_line_rate: true,
            ports: (0..n.min(MAX_PORTS) as u8)
                .map(|id| PortFile {
                    id,
                    name: None,
                    bandwidth_bps,
                    queue_capacity_packets,
                    queue_capacity_bytes: None,
                    enabled: true,
                    wire_overhead_bytes: 0,
                })
                .collect(),
            rules: Vec::new(),
        }
    }

    /// Validates every value and compiles the pipeline.
    pub fn validate(&self) -> Result<SwitchConfig, ConfigError> {
        if self.format != CONFIG_FORMAT {
            return err(format!(
                "unsupported config format {:?} (expected {CONFIG_FORMAT:?})",
                self.format
            ));
        }
        if self.pipeline_delay_ps > MAX_PIPELINE_DELAY_PS {
            return err(format!(
                "pipeline_delay_ps {} exceeds the 1 s limit",
                self.pipeline_delay_ps
            ));
        }
        let p = &self.parser;
        if p.min_frame_len < switchforge_packet::ETHERNET_HEADER_LEN {
            return err("parser.min_frame_len must be at least 14");
        }
        if p.max_frame_len < p.min_frame_len || p.max_frame_len > MAX_FRAME_LEN_LIMIT {
            return err(format!(
                "parser.max_frame_len must be between min_frame_len ({}) and {MAX_FRAME_LEN_LIMIT}",
                p.min_frame_len
            ));
        }

        if self.ports.is_empty() {
            return err("at least one port is required");
        }
        if self.ports.len() > MAX_PORTS {
            return err(format!(
                "{} ports configured; the limit is {MAX_PORTS}",
                self.ports.len()
            ));
        }
        let mut seen = BTreeSet::new();
        let mut ports = Vec::with_capacity(self.ports.len());
        for pf in &self.ports {
            let ctx = format!("port {}", pf.id);
            if usize::from(pf.id) >= MAX_PORTS {
                return err(format!("{ctx}: port ids must be 0..{}", MAX_PORTS - 1));
            }
            if !seen.insert(pf.id) {
                return err(format!("{ctx}: duplicate port id"));
            }
            if !(MIN_BANDWIDTH_BPS..=MAX_BANDWIDTH_BPS).contains(&pf.bandwidth_bps) {
                return err(format!(
                    "{ctx}: bandwidth_bps {} outside {MIN_BANDWIDTH_BPS}..={MAX_BANDWIDTH_BPS}",
                    pf.bandwidth_bps
                ));
            }
            if pf.queue_capacity_packets == 0 || pf.queue_capacity_packets > MAX_QUEUE_PACKETS {
                return err(format!(
                    "{ctx}: queue_capacity_packets must be 1..={MAX_QUEUE_PACKETS}"
                ));
            }
            if let Some(b) = pf.queue_capacity_bytes {
                if b == 0 {
                    return err(format!("{ctx}: queue_capacity_bytes must be positive"));
                }
            }
            if pf.wire_overhead_bytes > 1024 {
                return err(format!("{ctx}: wire_overhead_bytes must be at most 1024"));
            }
            ports.push(PortConfig {
                id: pf.id,
                name: pf.name.clone().unwrap_or_else(|| format!("p{}", pf.id)),
                bandwidth_bps: pf.bandwidth_bps,
                queue_capacity_packets: pf.queue_capacity_packets,
                queue_capacity_bytes: pf.queue_capacity_bytes,
                enabled: pf.enabled,
                wire_overhead_bytes: pf.wire_overhead_bytes,
            });
        }
        ports.sort_by_key(|p| p.id);
        let configured: PortSet = ports.iter().map(|p| p.id).collect();
        let enabled: PortSet = ports.iter().filter(|p| p.enabled).map(|p| p.id).collect();

        let default_action = compile_action(&self.default_action, configured)
            .map_err(|e| ConfigError(format!("default_action: {}", e.0)))?;

        if self.rules.len() > MAX_RULES {
            return err(format!(
                "{} rules configured; the limit is {MAX_RULES}",
                self.rules.len()
            ));
        }
        let mut ids = BTreeSet::new();
        let mut rules = Vec::with_capacity(self.rules.len());
        for rf in &self.rules {
            let ctx = format!("rule {}", rf.id);
            if !ids.insert(rf.id) {
                return err(format!("{ctx}: duplicate rule id"));
            }
            let matches = compile_match(&rf.matches, configured)
                .map_err(|e| ConfigError(format!("{ctx}: {}", e.0)))?;
            let action = compile_action(&rf.action, configured)
                .map_err(|e| ConfigError(format!("{ctx}: {}", e.0)))?;
            rules.push(Rule {
                id: rf.id,
                priority: rf.priority,
                matches,
                action,
            });
        }

        Ok(SwitchConfig {
            name: self.name.clone(),
            pipeline_delay_ps: self.pipeline_delay_ps,
            parse_options: ParseOptions {
                min_frame_len: p.min_frame_len,
                max_frame_len: p.max_frame_len,
                verify_ipv4_checksum: p.verify_ipv4_checksum,
            },
            enforce_ingress_line_rate: self.enforce_ingress_line_rate,
            ports,
            pipeline: Pipeline::new(rules, default_action, configured, enabled),
            source: self.clone(),
        })
    }
}

fn port_set(list: &[u8], configured: PortSet, what: &str) -> Result<PortSet, ConfigError> {
    if list.is_empty() {
        return err(format!("{what} must not be empty"));
    }
    let mut s = PortSet::EMPTY;
    for &p in list {
        if !configured.contains(p) {
            return err(format!("{what} names port {p}, which is not configured"));
        }
        s.insert(p);
    }
    Ok(s)
}

fn compile_action(a: &ActionFile, configured: PortSet) -> Result<Action, ConfigError> {
    Ok(match a {
        ActionFile::Forward { port } => {
            if !configured.contains(*port) {
                return err(format!("forward to port {port}, which is not configured"));
            }
            Action::Forward { port: *port }
        }
        ActionFile::Drop => Action::Drop,
        ActionFile::Flood { ports } => Action::Flood {
            ports: match ports {
                None => None,
                Some(list) => Some(port_set(list, configured, "flood ports")?),
            },
        },
    })
}

/// Parses `"aa:..:ff"` or `"aa:..:ff/mask"`.
pub fn parse_mac_match(s: &str) -> Result<MacMatch, ConfigError> {
    let (v, m) = match s.split_once('/') {
        Some((v, m)) => (v, Some(m)),
        None => (s, None),
    };
    let value: MacAddr = v.trim().parse().map_err(|e| ConfigError(format!("{e}")))?;
    let mask: MacAddr = match m {
        Some(m) => m.trim().parse().map_err(|e| ConfigError(format!("{e}")))?,
        None => MacAddr::BROADCAST,
    };
    if value.to_u64() & !mask.to_u64() & 0xffff_ffff_ffff != 0 {
        return err(format!("MAC match {s:?} has bits set outside its mask"));
    }
    Ok(MacMatch { value, mask })
}

/// Parses `"a.b.c.d/len"` or `"a.b.c.d"` (= /32). Host bits must be zero.
pub fn parse_ipv4_prefix(s: &str) -> Result<Ipv4Prefix, ConfigError> {
    let (a, l) = match s.split_once('/') {
        Some((a, l)) => (a, Some(l)),
        None => (s, None),
    };
    let addr: Ipv4Addr = a
        .trim()
        .parse()
        .map_err(|_| ConfigError(format!("invalid IPv4 address {a:?}")))?;
    let len: u8 = match l {
        None => 32,
        Some(l) => l
            .trim()
            .parse()
            .ok()
            .filter(|v| *v <= 32)
            .ok_or_else(|| ConfigError(format!("invalid prefix length in {s:?}")))?,
    };
    let p = Ipv4Prefix { addr, len };
    if u32::from(addr) & !p.mask() != 0 {
        return err(format!("prefix {s:?} has host bits set"));
    }
    Ok(p)
}

fn parse_uint(v: &NumOrString, max: u64, what: &str) -> Result<u64, ConfigError> {
    let n = match v {
        NumOrString::Num(n) => Some(*n),
        NumOrString::Str(s) => {
            let s = s.trim();
            if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                u64::from_str_radix(h, 16).ok()
            } else {
                s.parse().ok()
            }
        }
    };
    match n {
        Some(n) if n <= max => Ok(n),
        _ => err(format!("{what}: {v:?} is not an integer in 0..={max}")),
    }
}

/// Parses an L4 port match: a number or `"lo-hi"`.
pub fn parse_port_range(v: &NumOrString) -> Result<PortRange, ConfigError> {
    if let NumOrString::Str(s) = v {
        if let Some((lo, hi)) = s.split_once('-') {
            let lo = parse_uint(&NumOrString::Str(lo.to_string()), 65535, "port range")? as u16;
            let hi = parse_uint(&NumOrString::Str(hi.to_string()), 65535, "port range")? as u16;
            if lo > hi {
                return err(format!("port range {s:?} is empty (lo > hi)"));
            }
            return Ok(PortRange { lo, hi });
        }
    }
    Ok(PortRange::exact(parse_uint(v, 65535, "port")? as u16))
}

fn compile_match(m: &MatchFile, configured: PortSet) -> Result<MatchSpec, ConfigError> {
    Ok(MatchSpec {
        in_ports: match &m.in_ports {
            None => None,
            Some(l) => Some(port_set(l, configured, "in_ports")?),
        },
        src_mac: m.src_mac.as_deref().map(parse_mac_match).transpose()?,
        dst_mac: m.dst_mac.as_deref().map(parse_mac_match).transpose()?,
        ethertype: m
            .ethertype
            .as_ref()
            .map(|v| parse_uint(v, 0xffff, "ethertype").map(|n| n as u16))
            .transpose()?,
        src_ip: m.src_ip.as_deref().map(parse_ipv4_prefix).transpose()?,
        dst_ip: m.dst_ip.as_deref().map(parse_ipv4_prefix).transpose()?,
        ip_proto: m
            .ip_proto
            .as_ref()
            .map(|v| parse_uint(v, 255, "ip_proto").map(|n| n as u8))
            .transpose()?,
        src_port: m.src_port.as_ref().map(parse_port_range).transpose()?,
        dst_port: m.dst_port.as_ref().map(parse_port_range).transpose()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        assert_eq!(parse_ipv4_prefix("10.0.0.0/8").unwrap().len, 8);
        assert_eq!(parse_ipv4_prefix("10.1.2.3").unwrap().len, 32);
        assert!(parse_ipv4_prefix("10.0.0.1/8").is_err());
        assert!(parse_ipv4_prefix("10.0.0.0/33").is_err());
        assert!(parse_ipv4_prefix("300.0.0.0/8").is_err());
        assert_eq!(parse_ipv4_prefix("0.0.0.0/0").unwrap().mask(), 0);
    }

    #[test]
    fn port_ranges() {
        assert_eq!(
            parse_port_range(&NumOrString::Num(80)).unwrap(),
            PortRange::exact(80)
        );
        assert_eq!(
            parse_port_range(&NumOrString::Str("1000-2000".into())).unwrap(),
            PortRange { lo: 1000, hi: 2000 }
        );
        assert!(parse_port_range(&NumOrString::Str("2000-1000".into())).is_err());
        assert!(parse_port_range(&NumOrString::Num(70000)).is_err());
    }

    #[test]
    fn mac_masks() {
        let m = parse_mac_match("01:00:00:00:00:00/01:00:00:00:00:00").unwrap();
        assert!(m.matches(MacAddr::BROADCAST));
        assert!(parse_mac_match("03:00:00:00:00:00/01:00:00:00:00:00").is_err());
    }
}
