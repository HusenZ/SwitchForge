# SwitchForge handoff

Status as of 2026-12-14: **Phase 1 (core switch engine) is complete.** Phases 2–6 in
[PLAN.md](PLAN.md) have not been started.

## Where things are

| Area | Location |
|---|---|
| Header parsing, frame builder | `crates/switchforge-packet/src/{headers,builder,checksum,mac,error}.rs` |
| Match-action pipeline | `crates/switchforge-core/src/pipeline/` |
| Config format and validation | `crates/switchforge-core/src/config.rs` |
| Workload format | `crates/switchforge-core/src/workload.rs` |
| Bounded FIFO | `crates/switchforge-core/src/queue.rs` |
| Discrete-event engine | `crates/switchforge-core/src/sim.rs` |
| Trace events, drop reasons, digest | `crates/switchforge-core/src/trace.rs` |
| Statistics and conservation check | `crates/switchforge-core/src/stats.rs` |
| Synthetic traffic | `crates/switchforge-core/src/traffic.rs` |
| Benchmark scenarios and reports | `crates/switchforge-core/src/bench.rs`, `crates/switchforge-core/benches/pipeline.rs` |
| CLI | `crates/switchforge-cli/src/main.rs` |
| Reference model (tests only) | `crates/switchforge-refmodel/src/lib.rs` |
| Tests | `crates/*/tests/*.rs` plus unit tests in modules |
| Benchmark results | `docs/BENCHMARKS.md`, `docs/benchmarks.json`, `docs/microbench.txt` |

## Verification log

All commands were run on 2026-12-14 on an Apple M4 (10 cores, 16 GB), macOS, Rust
1.100.1 stable (cargo 1.100.1). Note: on this machine `cargo` is not on `PATH`; it was
invoked via `~/.rustup/toolchains/stable-aarch64-apple-darwin/bin`.

| Command | Result |
|---|---|
| `cargo fmt --all -- --check` | clean |
| `cargo clippy --workspace --all-targets -- -D warnings` | clean, no warnings |
| `cargo test --workspace` | **70 passed, 0 failed, 0 ignored** |
| `cargo build --workspace --release` | success |
| `switchforge bench --packets 1000000 --repeats 5 ...` | 5 scenarios, all deterministic, all conserving (see below) |
| `cargo bench -p switchforge-core` | written to `docs/microbench.txt` |

Test breakdown:

| Suite | Tests | Covers |
|---|---:|---|
| `switchforge-packet` unit | 5 | MAC parsing, RFC 1071 checksum |
| `switchforge-packet/tests/parsing.rs` | 16 | Ethernet/IPv4/TCP/UDP fields, options, padding, fragments, every parse error, all truncations, 200k mutated and 100k random frames, input never modified |
| `switchforge-core` unit | 13 | serialization arithmetic, SplitMix64 reference values, FIFO limits, port sets, prefix/range/MAC parsing, workload generators and hex |
| `tests/pipeline.rs` | 7 | each match field, IP/L4 presence semantics, priority, id tie-break, rule drop, default action, flood exclusions |
| `tests/config.rs` | 6 | rejection of invalid ports, rules and globals; JSON round trip |
| `tests/simulation.rs` | 16 | exact latency and serialization, back-to-back timing, utilization, wire overhead, drop-tail overflow, byte capacity, same-instant slot reuse, cross-port isolation, flood copies and byte preservation, every drop reason, line-rate validation, incast, bursts, deterministic replay, a run of over 1,000,000 events under all invariants |
| `tests/differential.rs` | 3 | 120,000 random (rule set, frame) decisions vs reference; full-sim decisions vs reference; egress timing vs reference FIFO on 200 random workloads |
| `switchforge-cli/tests/cli.rs` | 4 | config editing (including refused invalid edits), workload generate/validate, run, trace, stats, examples, bad input, bench |

The differential tests were mutation-checked: swapping the rule-id tie-break and
swapping the same-instant event ranks were each caught, then reverted.

Benchmark summary (release, 1M packets per scenario, median of 5):

| scenario | events | wall | events/s | parse+classify ns/pkt |
|---|---:|---:|---:|---:|
| uniform-4p | 3,000,000 | 132.3 ms | 22.67M | 34.1 |
| uniform-16p-acl64 | 3,000,000 | 230.5 ms | 13.02M | 115.9 |
| incast-16p | 2,200,826 | 90.6 ms | 24.30M | 26.9 |
| burst-8p | 2,974,925 | 140.7 ms | 21.15M | 35.9 |
| mixed-8p-flood | 3,110,106 | 163.0 ms | 19.08M | 54.4 |

Wall-clock numbers vary from run to run and machine to machine; the simulated results
(drops, latency, occupancy, digests) do not.

## Design decisions worth knowing

- Time is integer picoseconds. Same-instant ordering: transmission completions, then
  pipeline completions, then arrivals, then insertion order.
- `time_ps` in a workload is when the **last bit** has arrived (store-and-forward).
  Workloads that exceed an ingress link's rate are rejected unless the config sets
  `enforce_ingress_line_rate: false`.
- Queue capacity counts **waiting** packets; the packet being transmitted is not in
  the queue.
- `wire_overhead_bytes` defaults to 0 so that delays are easy to reason about; set 24
  for Ethernet preamble, SFD, FCS and inter-frame gap.
- Utilization and mean queue occupancy use the window from the first arrival to the
  last event.
- Rules that constrain IPv4 fields only match IPv4; rules that constrain L4 ports only
  match TCP/UDP frames with a transport header.
- Forwarding to the ingress port is allowed for an explicit `forward` (hairpin);
  `flood` never includes the ingress port.
- The reference model must stay independent: change PLAN.md's spec first, then both
  the engine and the reference.

## Known limitations

See README "Limitations". The main ones for future work: linear rule lookup (cost grows
with rule count), one FIFO per port, per-packet latency samples held in memory, and no
real network I/O by design.

## Next steps (Phase 2, not started)

1. Add `queues_per_port` and a classification step (DSCP or rule action → queue).
2. Implement Strict Priority, WRR and DRR behind a `Scheduler` trait; keep the
   single-queue path bit-identical to Phase 1 (compare trace digests).
3. Extend `switchforge-refmodel` with reference schedulers and add differential tests.
4. Per-queue statistics and trace fields.

## Environment notes

- Building needs only crates.io access for `serde`, `serde_json` and `clap`.
- No Docker, cloud services or network hardware are used or needed.
