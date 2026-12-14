//! `switchforge`: command-line front end for the SwitchForge simulator.

#![forbid(unsafe_code)]

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::fs::File;
use std::io::BufWriter;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;
use switchforge_core::bench::run_benchmarks;
use switchforge_core::config::{
    ActionFile, ConfigError, ConfigFile, MatchFile, NumOrString, PortFile, RuleFile,
};
use switchforge_core::sim::{simulate, SimOptions};
use switchforge_core::stats::SimReport;
use switchforge_core::trace::write_jsonl;
use switchforge_core::traffic::{generate, synthetic_config, Pattern, SizeMix, TrafficSpec};
use switchforge_core::workload::{Workload, WorkloadFile};

type CliResult = Result<(), String>;

#[derive(Parser)]
#[command(
    name = "switchforge",
    version,
    about = "Deterministic packet-level simulator of a programmable multi-port switch",
    long_about = "SwitchForge simulates a programmable switch in discrete simulated time. \
                  It processes frames as byte buffers; it does not use real network interfaces."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create, inspect and edit switch configuration files.
    #[command(subcommand)]
    Config(ConfigCmd),
    /// Generate and validate packet workloads.
    #[command(subcommand)]
    Workload(WorkloadCmd),
    /// Run a workload through a switch configuration.
    Run(RunArgs),
    /// Display per-port statistics from a stats JSON file written by `run --stats-out`.
    Stats {
        file: PathBuf,
        /// Print the raw JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Run the benchmark scenarios and write a report.
    Bench(BenchArgs),
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Write a new configuration with N identical ports.
    Init {
        #[arg(long)]
        ports: usize,
        #[arg(long, default_value_t = 10_000_000_000)]
        bandwidth_bps: u64,
        #[arg(long, default_value_t = 128)]
        queue_packets: u32,
        /// Add the synthetic addressing-plan rules (10.0.p.0/24 -> port p, broadcast flood, UDP/9 drop).
        #[arg(long)]
        synthetic_rules: bool,
        /// With --synthetic-rules: number of extra ACL rules placed ahead of forwarding.
        #[arg(long, default_value_t = 0)]
        acl_rules: usize,
        #[arg(long)]
        out: PathBuf,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Validate a configuration file.
    Validate { file: PathBuf },
    /// Print a validated configuration summary, ports and rules in evaluation order.
    Show { file: PathBuf },
    /// Add a port.
    AddPort {
        file: PathBuf,
        #[command(flatten)]
        port: PortArgs,
    },
    /// Change settings of an existing port (unspecified settings are kept).
    SetPort {
        file: PathBuf,
        #[command(flatten)]
        port: PortArgs,
    },
    /// Remove a port (fails if a rule still refers to it).
    RemovePort {
        file: PathBuf,
        #[arg(long)]
        id: u8,
    },
    /// Add a forwarding rule.
    AddRule(AddRuleArgs),
    /// Remove a rule by id.
    RemoveRule {
        file: PathBuf,
        #[arg(long)]
        id: u32,
    },
    /// Set the action applied when no rule matches.
    SetDefault {
        file: PathBuf,
        /// forward:<port> | drop | flood | flood:<p,p,...>
        #[arg(long)]
        action: String,
    },
}

#[derive(Args)]
struct PortArgs {
    #[arg(long)]
    id: u8,
    #[arg(long)]
    name: Option<String>,
    #[arg(long)]
    bandwidth_bps: Option<u64>,
    #[arg(long)]
    queue_packets: Option<u32>,
    /// Byte limit for the egress queue; 0 removes the limit.
    #[arg(long)]
    queue_bytes: Option<u64>,
    #[arg(long)]
    enabled: Option<bool>,
    #[arg(long)]
    wire_overhead_bytes: Option<u32>,
}

#[derive(Args)]
struct AddRuleArgs {
    file: PathBuf,
    #[arg(long)]
    id: u32,
    #[arg(long)]
    priority: u32,
    /// Comma-separated ingress ports.
    #[arg(long, value_delimiter = ',')]
    in_ports: Option<Vec<u8>>,
    #[arg(long)]
    src_mac: Option<String>,
    #[arg(long)]
    dst_mac: Option<String>,
    /// e.g. 0x0800
    #[arg(long)]
    ethertype: Option<String>,
    /// CIDR prefix or address.
    #[arg(long)]
    src_ip: Option<String>,
    #[arg(long)]
    dst_ip: Option<String>,
    #[arg(long)]
    ip_proto: Option<String>,
    /// Port or inclusive range lo-hi.
    #[arg(long)]
    src_port: Option<String>,
    #[arg(long)]
    dst_port: Option<String>,
    /// forward:<port> | drop | flood | flood:<p,p,...>
    #[arg(long)]
    action: String,
}

#[derive(Clone, Copy, ValueEnum)]
enum PatternArg {
    Uniform,
    Incast,
    Burst,
    Mixed,
}

#[derive(Subcommand)]
enum WorkloadCmd {
    /// Generate a synthetic workload (addressing plan of `config init --synthetic-rules`).
    Generate {
        #[arg(long)]
        config: PathBuf,
        #[arg(long, value_enum)]
        pattern: PatternArg,
        #[arg(long)]
        packets: u64,
        #[arg(long, default_value_t = 50)]
        load_percent: u32,
        /// `imix` or a fixed frame length in bytes (60..=9216).
        #[arg(long, default_value = "imix")]
        sizes: String,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        /// Incast destination port.
        #[arg(long, default_value_t = 0)]
        sink: u8,
        #[arg(long, default_value_t = 32)]
        burst_len: u32,
        #[arg(long, default_value_t = 20)]
        broadcast_per_mille: u32,
        #[arg(long, default_value_t = 10)]
        discard_per_mille: u32,
        #[arg(long)]
        out: PathBuf,
    },
    /// Validate a workload file against a configuration.
    Validate {
        file: PathBuf,
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Args)]
struct RunArgs {
    #[arg(long)]
    config: PathBuf,
    #[arg(long)]
    workload: PathBuf,
    /// Write the full packet trace as JSON Lines.
    #[arg(long)]
    trace: Option<PathBuf>,
    /// Write the statistics report as JSON.
    #[arg(long)]
    stats_out: Option<PathBuf>,
    /// Print the statistics report as JSON instead of a table.
    #[arg(long)]
    json: bool,
}

#[derive(Args)]
struct BenchArgs {
    #[arg(long, default_value_t = 1_000_000)]
    packets: u64,
    #[arg(long, default_value_t = 3)]
    repeats: usize,
    /// Only run scenarios whose name contains this string.
    #[arg(long)]
    scenario: Option<String>,
    #[arg(long)]
    out_md: Option<PathBuf>,
    #[arg(long)]
    out_json: Option<PathBuf>,
}

fn e(err: ConfigError) -> String {
    err.0
}

fn parse_action(s: &str) -> Result<ActionFile, String> {
    let ports = |list: &str| -> Result<Vec<u8>, String> {
        list.split(',')
            .map(|p| {
                p.trim()
                    .parse::<u8>()
                    .map_err(|_| format!("invalid port {p:?} in action"))
            })
            .collect()
    };
    match s.split_once(':') {
        None if s == "drop" => Ok(ActionFile::Drop),
        None if s == "flood" => Ok(ActionFile::Flood { ports: None }),
        Some(("forward", p)) => Ok(ActionFile::Forward {
            port: p
                .trim()
                .parse()
                .map_err(|_| format!("invalid port {p:?} in action"))?,
        }),
        Some(("flood", l)) => Ok(ActionFile::Flood {
            ports: Some(ports(l)?),
        }),
        _ => Err(format!(
            "invalid action {s:?}: expected forward:<port>, drop, flood or flood:<p,p,...>"
        )),
    }
}

fn num_or_str(s: &Option<String>) -> Option<NumOrString> {
    s.as_ref().map(|v| match v.parse::<u64>() {
        Ok(n) => NumOrString::Num(n),
        Err(_) => NumOrString::Str(v.clone()),
    })
}

/// Validates then writes; an invalid edit is never saved.
fn save_validated(file: &Path, cfg: &ConfigFile) -> CliResult {
    let v = cfg
        .validate()
        .map_err(|err| format!("refusing to save: {}", err.0))?;
    cfg.save(file).map_err(e)?;
    println!(
        "saved {} ({} ports, {} rules)",
        file.display(),
        v.ports.len(),
        v.pipeline.rules().len()
    );
    Ok(())
}

fn apply_port(p: &mut PortFile, a: &PortArgs) {
    if let Some(n) = &a.name {
        p.name = Some(n.clone());
    }
    if let Some(b) = a.bandwidth_bps {
        p.bandwidth_bps = b;
    }
    if let Some(q) = a.queue_packets {
        p.queue_capacity_packets = q;
    }
    if let Some(b) = a.queue_bytes {
        p.queue_capacity_bytes = if b == 0 { None } else { Some(b) };
    }
    if let Some(en) = a.enabled {
        p.enabled = en;
    }
    if let Some(w) = a.wire_overhead_bytes {
        p.wire_overhead_bytes = w;
    }
}

fn config_cmd(cmd: ConfigCmd) -> CliResult {
    match cmd {
        ConfigCmd::Init {
            ports,
            bandwidth_bps,
            queue_packets,
            synthetic_rules,
            acl_rules,
            out,
            force,
        } => {
            if out.exists() && !force {
                return Err(format!(
                    "{} exists (use --force to overwrite)",
                    out.display()
                ));
            }
            if ports == 0 || ports > switchforge_core::MAX_PORTS {
                return Err(format!(
                    "--ports must be 1..={}",
                    switchforge_core::MAX_PORTS
                ));
            }
            let cfg = if synthetic_rules {
                synthetic_config(ports, bandwidth_bps, queue_packets, acl_rules)
            } else {
                ConfigFile::with_ports(ports, bandwidth_bps, queue_packets)
            };
            save_validated(&out, &cfg)
        }
        ConfigCmd::Validate { file } => {
            let v = ConfigFile::load(&file)
                .and_then(|c| c.validate())
                .map_err(e)?;
            println!(
                "{}: valid ({} ports, {} rules)",
                file.display(),
                v.ports.len(),
                v.pipeline.rules().len()
            );
            Ok(())
        }
        ConfigCmd::Show { file } => {
            let v = ConfigFile::load(&file)
                .and_then(|c| c.validate())
                .map_err(e)?;
            println!("name: {:?}", v.name);
            println!("pipeline delay: {} ps", v.pipeline_delay_ps);
            println!(
                "parser: frames {}..={} bytes, verify IPv4 checksum: {}",
                v.parse_options.min_frame_len,
                v.parse_options.max_frame_len,
                v.parse_options.verify_ipv4_checksum
            );
            println!("enforce ingress line rate: {}", v.enforce_ingress_line_rate);
            println!("ports:");
            for p in &v.ports {
                println!(
                    "  {:>2} {:<8} {:>15} b/s  queue {} pkts{}  overhead {} B  {}",
                    p.id,
                    p.name,
                    p.bandwidth_bps,
                    p.queue_capacity_packets,
                    p.queue_capacity_bytes
                        .map(|b| format!(" / {b} B"))
                        .unwrap_or_default(),
                    p.wire_overhead_bytes,
                    if p.enabled { "enabled" } else { "DISABLED" }
                );
            }
            println!("rules (evaluation order):");
            for r in v.pipeline.rules() {
                println!(
                    "  id {:>6} prio {:>6}  {:?} -> {:?}",
                    r.id, r.priority, r.matches, r.action
                );
            }
            println!("default action: {:?}", v.pipeline.default_action());
            Ok(())
        }
        ConfigCmd::AddPort { file, port } => {
            let mut cfg = ConfigFile::load(&file).map_err(e)?;
            if cfg.ports.iter().any(|p| p.id == port.id) {
                return Err(format!("port {} already exists (use set-port)", port.id));
            }
            let mut p = PortFile {
                id: port.id,
                name: None,
                bandwidth_bps: port
                    .bandwidth_bps
                    .ok_or("--bandwidth-bps is required for a new port")?,
                queue_capacity_packets: port
                    .queue_packets
                    .ok_or("--queue-packets is required for a new port")?,
                queue_capacity_bytes: None,
                enabled: true,
                wire_overhead_bytes: 0,
            };
            apply_port(&mut p, &port);
            cfg.ports.push(p);
            cfg.ports.sort_by_key(|p| p.id);
            save_validated(&file, &cfg)
        }
        ConfigCmd::SetPort { file, port } => {
            let mut cfg = ConfigFile::load(&file).map_err(e)?;
            let p = cfg
                .ports
                .iter_mut()
                .find(|p| p.id == port.id)
                .ok_or_else(|| format!("port {} does not exist (use add-port)", port.id))?;
            apply_port(p, &port);
            save_validated(&file, &cfg)
        }
        ConfigCmd::RemovePort { file, id } => {
            let mut cfg = ConfigFile::load(&file).map_err(e)?;
            let before = cfg.ports.len();
            cfg.ports.retain(|p| p.id != id);
            if cfg.ports.len() == before {
                return Err(format!("port {id} does not exist"));
            }
            save_validated(&file, &cfg)
        }
        ConfigCmd::AddRule(a) => {
            let mut cfg = ConfigFile::load(&a.file).map_err(e)?;
            if cfg.rules.iter().any(|r| r.id == a.id) {
                return Err(format!("rule {} already exists", a.id));
            }
            cfg.rules.push(RuleFile {
                id: a.id,
                priority: a.priority,
                matches: MatchFile {
                    in_ports: a.in_ports.clone(),
                    src_mac: a.src_mac.clone(),
                    dst_mac: a.dst_mac.clone(),
                    ethertype: num_or_str(&a.ethertype),
                    src_ip: a.src_ip.clone(),
                    dst_ip: a.dst_ip.clone(),
                    ip_proto: num_or_str(&a.ip_proto),
                    src_port: num_or_str(&a.src_port),
                    dst_port: num_or_str(&a.dst_port),
                },
                action: parse_action(&a.action)?,
            });
            save_validated(&a.file, &cfg)
        }
        ConfigCmd::RemoveRule { file, id } => {
            let mut cfg = ConfigFile::load(&file).map_err(e)?;
            let before = cfg.rules.len();
            cfg.rules.retain(|r| r.id != id);
            if cfg.rules.len() == before {
                return Err(format!("rule {id} does not exist"));
            }
            save_validated(&file, &cfg)
        }
        ConfigCmd::SetDefault { file, action } => {
            let mut cfg = ConfigFile::load(&file).map_err(e)?;
            cfg.default_action = parse_action(&action)?;
            save_validated(&file, &cfg)
        }
    }
}

fn workload_cmd(cmd: WorkloadCmd) -> CliResult {
    match cmd {
        WorkloadCmd::Generate {
            config,
            pattern,
            packets,
            load_percent,
            sizes,
            seed,
            sink,
            burst_len,
            broadcast_per_mille,
            discard_per_mille,
            out,
        } => {
            let cfg = ConfigFile::load(&config)
                .and_then(|c| c.validate())
                .map_err(e)?;
            let sizes = if sizes == "imix" {
                SizeMix::Imix
            } else {
                SizeMix::Fixed {
                    len: sizes
                        .parse()
                        .map_err(|_| format!("invalid --sizes {sizes:?}"))?,
                }
            };
            let pattern = match pattern {
                PatternArg::Uniform => Pattern::Uniform,
                PatternArg::Incast => Pattern::Incast { sink },
                PatternArg::Burst => Pattern::Burst { burst_len },
                PatternArg::Mixed => Pattern::Mixed {
                    broadcast_per_mille,
                    discard_per_mille,
                },
            };
            let spec = TrafficSpec {
                pattern,
                packets,
                load_percent,
                sizes,
                seed,
            };
            let wl = generate(&cfg, &spec).map_err(e)?;
            let desc = serde_json::to_string(&spec).unwrap_or_default();
            let f = File::create(&out)
                .map_err(|err| format!("cannot write {}: {err}", out.display()))?;
            serde_json::to_writer(BufWriter::new(f), &wl.to_file(&desc))
                .map_err(|err| format!("cannot write {}: {err}", out.display()))?;
            println!(
                "wrote {} ({} packets, {} distinct frames)",
                out.display(),
                wl.arrivals.len(),
                wl.frames.len()
            );
            Ok(())
        }
        WorkloadCmd::Validate { file, config } => {
            let cfg = ConfigFile::load(&config)
                .and_then(|c| c.validate())
                .map_err(e)?;
            let wl = Workload::load(&file).map_err(e)?;
            wl.validate_against(&cfg).map_err(e)?;
            println!(
                "{}: valid ({} packets, {} distinct frames)",
                file.display(),
                wl.arrivals.len(),
                wl.frames.len()
            );
            Ok(())
        }
    }
}

fn run_cmd(a: RunArgs) -> CliResult {
    let cfg = ConfigFile::load(&a.config)
        .and_then(|c| c.validate())
        .map_err(e)?;
    let wl = WorkloadFile::load(&a.workload)
        .and_then(|w| w.build())
        .map_err(e)?;
    let start = Instant::now();
    let out = simulate(
        &cfg,
        &wl,
        SimOptions {
            record_trace: a.trace.is_some(),
            record_tx: false,
        },
    )
    .map_err(e)?;
    let wall = start.elapsed();
    if let Err(v) = out.report.check_conservation() {
        return Err(format!("internal error: conservation check failed: {v}"));
    }
    if let Some(path) = &a.trace {
        let f =
            File::create(path).map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        write_jsonl(&out.trace, BufWriter::new(f))
            .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        eprintln!("trace: {} events -> {}", out.trace.len(), path.display());
    }
    if let Some(path) = &a.stats_out {
        let json = serde_json::to_string_pretty(&out.report).expect("report serializes");
        std::fs::write(path, json + "\n")
            .map_err(|err| format!("cannot write {}: {err}", path.display()))?;
        eprintln!("stats -> {}", path.display());
    }
    if a.json {
        println!(
            "{}",
            serde_json::to_string_pretty(&out.report).expect("report serializes")
        );
    } else {
        print!("{}", out.report.render_table());
    }
    eprintln!("wall time: {:.3} ms", wall.as_secs_f64() * 1e3);
    Ok(())
}

fn stats_cmd(file: &Path, json: bool) -> CliResult {
    let text = std::fs::read_to_string(file)
        .map_err(|err| format!("cannot read {}: {err}", file.display()))?;
    let report: SimReport = serde_json::from_str(&text)
        .map_err(|err| format!("{}: not a stats report: {err}", file.display()))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("report serializes")
        );
    } else {
        print!("{}", report.render_table());
    }
    Ok(())
}

fn bench_cmd(a: BenchArgs) -> CliResult {
    if cfg!(debug_assertions) {
        eprintln!("warning: debug build; use `cargo run --release` for meaningful timings");
    }
    let report = run_benchmarks(a.packets, a.repeats, a.scenario.as_deref(), |r| {
        eprintln!(
            "{:<20} {:>9} pkts {:>9} events  median {:>9.1} ms  {:>7.2} M events/s  parse+classify {:>6.1} ns/pkt  deterministic={} conservation={}",
            r.scenario.name,
            r.report.packets,
            r.report.events_processed,
            r.median_wall_ns as f64 / 1e6,
            r.events_per_sec / 1e6,
            r.processing_ns_per_packet,
            r.deterministic,
            r.conservation
        );
    })
    .map_err(e)?;
    if report.results.is_empty() {
        return Err("no scenario matched".into());
    }
    let md = report.to_markdown();
    if let Some(p) = &a.out_md {
        std::fs::write(p, &md).map_err(|err| format!("cannot write {}: {err}", p.display()))?;
        eprintln!("markdown report -> {}", p.display());
    } else {
        print!("{md}");
    }
    if let Some(p) = &a.out_json {
        let json = serde_json::to_string_pretty(&report).expect("report serializes");
        std::fs::write(p, json + "\n")
            .map_err(|err| format!("cannot write {}: {err}", p.display()))?;
        eprintln!("json report -> {}", p.display());
    }
    if report
        .results
        .iter()
        .any(|r| !r.deterministic || r.conservation != "ok")
    {
        return Err("a scenario failed its determinism or conservation check".into());
    }
    Ok(())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let res = match cli.command {
        Command::Config(c) => config_cmd(c),
        Command::Workload(w) => workload_cmd(w),
        Command::Run(r) => run_cmd(r),
        Command::Stats { file, json } => stats_cmd(&file, json),
        Command::Bench(b) => bench_cmd(b),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::FAILURE
        }
    }
}
