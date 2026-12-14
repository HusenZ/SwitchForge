//! `cargo bench -p switchforge-core`: micro-benchmarks of the packet-processing
//! path (parse, classify) and of the whole simulator, without external crates.
//! Results are printed as measured on this machine; nothing is estimated.

use std::hint::black_box;
use std::time::Instant;
use switchforge_core::bench::processing_overhead;
use switchforge_core::sim::{simulate, SimOptions};
use switchforge_core::traffic::{generate, synthetic_config, Pattern, SizeMix, TrafficSpec};
use switchforge_packet::parse;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let packets = 1_000_000;
    println!(
        "{:<34} {:>14} {:>14}",
        "benchmark", "ns/packet", "Mpackets/s"
    );
    for (ports, acl) in [(4usize, 0usize), (16, 0), (16, 64), (16, 256)] {
        let cfg = synthetic_config(ports, 10_000_000_000, 128, acl)
            .validate()
            .unwrap();
        let spec = TrafficSpec {
            pattern: Pattern::Uniform,
            packets,
            load_percent: 80,
            sizes: SizeMix::Imix,
            seed: 1,
        };
        let wl = generate(&cfg, &spec).unwrap();

        let parse_ns = median(
            (0..5)
                .map(|_| {
                    let t = Instant::now();
                    for a in &wl.arrivals {
                        black_box(parse(black_box(wl.frame(a)), &cfg.parse_options).is_ok());
                    }
                    t.elapsed().as_nanos() as f64 / packets as f64
                })
                .collect(),
        );
        let pc_ns = processing_overhead(&cfg, &wl, 5);
        let sim_ns = median(
            (0..3)
                .map(|_| {
                    let t = Instant::now();
                    black_box(simulate(&cfg, &wl, SimOptions::default()).unwrap());
                    t.elapsed().as_nanos() as f64 / packets as f64
                })
                .collect(),
        );
        let rules = cfg.pipeline.rules().len();
        for (name, ns) in [
            (format!("parse ({ports}p)"), parse_ns),
            (format!("parse+classify ({ports}p, {rules} rules)"), pc_ns),
            (format!("full simulation ({ports}p, {rules} rules)"), sim_ns),
        ] {
            println!("{name:<34} {ns:>14.1} {:>14.2}", 1e3 / ns);
        }
    }
}
