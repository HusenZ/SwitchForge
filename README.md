# SwitchForge

SwitchForge is a programmable software network switch built from scratch in Rust.

**Phase 1** (this release) is a **deterministic packet-level network simulator** of one
switch with up to 16 ports. Frames are real Ethernet/IPv4/TCP/UDP byte buffers. They are
parsed and validated, classified by a programmable match-action pipeline, placed in
bounded per-port FIFO queues and serialized onto links of configured bandwidth, all in
discrete simulated time.

> SwitchForge does **not** forward traffic through physical or virtual network
> interfaces. It simulates packet processing in simulated time.

## What it does

- **Parsing**: Ethernet II, IPv4 (options skipped), TCP and UDP. Every length field is
  checked against the bytes present. Malformed or unsupported frames (runts, giants,
  802.3/VLAN, bad IHL/total length/checksum, truncated L4) are rejected with a named
  reason and never crash the simulator.
- **Match-action pipeline**: match on ingress port, source/destination MAC (with mask),
  EtherType, source/destination IPv4 prefix, IP protocol and TCP/UDP source/destination
  port (exact or range). Actions are forward, drop and controlled flood (all ports or a
  chosen subset, never back to the ingress port). Priority is deterministic: higher
  priority first, then lower rule id.
- **Multi-port switch**: up to 16 ports, each with its own link rate, bounded drop-tail
  FIFO (packet and optional byte limit) and transmitter. A full queue on one port cannot
  delay traffic to any other port.
- **Discrete-event simulation**: arrival, pipeline processing delay, queue admission or
  rejection, serialization delay, transmission completion. Integer-picosecond time and a
  total event order make every run reproducible.
- **Observability**: JSON Lines packet traces, a trace digest, and per-port statistics:
  rx/tx packets and bytes, drops by reason, max and time-averaged queue occupancy,
  utilization, and latency percentiles.
- **Verification**: 70 tests, including differential tests against an independent
  reference model (`switchforge-refmodel`).

## Quick start

Requires Rust 1.82 or later (`rustup` stable).

```bash
cargo build --release
```

```bash
./target/release/switchforge run --config examples/basic-4port.json --workload examples/basic-workload.json
```

Example output (abridged):

```
switch "basic-4port": 61 packets, 162 events, simulated 488.436 us (trace digest 649a200b1ffabd25)
forwarded 56  ingress-dropped 5  copies 59  egress-dropped 19  transmitted 40 (33982 bytes)
port    rx_pkts     rx_bytes    tx_pkts     tx_bytes   in_drop    q_drop   max_q     avg_q   util      p99_lat
   1          2          202         22        30594         0        19      16      4.41  50.1%   197.972 us
...
drops by reason:
  malformed:frame_too_short            1
  malformed:ipv4_bad_checksum          1
  malformed:unsupported_ethertype      1
  no_matching_rule                     1
  queue_full                           19
  rule_drop                            1
```

## CLI

```
switchforge config init --ports N [--bandwidth-bps B] [--queue-packets Q] [--synthetic-rules] [--acl-rules N] --out FILE
switchforge config validate FILE
switchforge config show FILE
switchforge config add-port FILE --id P --bandwidth-bps B --queue-packets Q [--queue-bytes N] [--enabled BOOL] [--wire-overhead-bytes N]
switchforge config set-port FILE --id P [same options]
switchforge config remove-port FILE --id P
switchforge config add-rule FILE --id ID --priority N [--in-ports 0,1] [--src-mac M[/MASK]] [--dst-mac ...]
                                 [--ethertype 0x0800] [--src-ip CIDR] [--dst-ip CIDR] [--ip-proto N]
                                 [--src-port P|LO-HI] [--dst-port ...] --action forward:P|drop|flood|flood:P,P
switchforge config remove-rule FILE --id ID
switchforge config set-default FILE --action ...
switchforge workload generate --config FILE --pattern uniform|incast|burst|mixed --packets N [--load-percent L] [--sizes imix|LEN] [--seed S] --out FILE
switchforge workload validate FILE --config FILE
switchforge run --config FILE --workload FILE [--trace OUT.jsonl] [--stats-out OUT.json] [--json]
switchforge stats STATS.json [--json]
switchforge bench [--packets 1000000] [--repeats 3] [--scenario NAME] [--out-md FILE] [--out-json FILE]
```

Config edits are validated before saving, so an invalid edit never reaches the file.

A full session:

```bash
B=./target/release/switchforge
$B config init --ports 8 --synthetic-rules --queue-packets 64 --out switch.json
$B config add-rule switch.json --id 900 --priority 2000 --ip-proto 6 --dst-port 22 --action drop
$B workload generate --config switch.json --pattern incast --sink 0 --packets 200000 --load-percent 40 --out incast.json
$B run --config switch.json --workload incast.json --trace trace.jsonl --stats-out stats.json
$B stats stats.json
```

## File formats

Both formats are JSON, reject unknown fields, and are fully validated before use.

**Configuration** (`switchforge-config/v1`, see [examples/basic-4port.json](examples/basic-4port.json)):

| Field | Meaning | Default |
|---|---|---|
| `pipeline_delay_ps` | ingress-to-egress processing latency | 500000 (500 ns) |
| `parser.min_frame_len` / `max_frame_len` | runt / giant limits, bytes without FCS | 60 / 9216 |
| `parser.verify_ipv4_checksum` | reject bad IPv4 header checksums | true |
| `default_action` | applied when no rule matches | drop |
| `enforce_ingress_line_rate` | reject workloads faster than an ingress link allows | true |
| `ports[]` | `id` (0–15), `bandwidth_bps`, `queue_capacity_packets`, optional `queue_capacity_bytes`, `enabled`, `wire_overhead_bytes` (e.g. 24 for preamble+FCS+IFG) | – |
| `rules[]` | `id`, `priority`, `match` {`in_ports`, `src_mac`, `dst_mac`, `ethertype`, `src_ip`, `dst_ip`, `ip_proto`, `src_port`, `dst_port`}, `action` {`type`: `forward`/`drop`/`flood`, `port`/`ports`} | – |

**Workload** (`switchforge-workload/v1`, see [examples/basic-workload.json](examples/basic-workload.json)):
a `frames` table, explicit `packets` (`time_ps`, ingress `port`, and `frame` or
`frame_ref`), and `generators` (`constant_rate`, `burst`). A frame is `hex` bytes
(may be deliberately malformed) or a structured `ethernet`, `udp`, `tcp` or `ipv4`
spec built with correct checksums. `time_ps` is when the frame's last bit has arrived.

**Trace** (JSON Lines): one object per event, `arrival`, `decision`, `enqueue`,
`tx_start`, `tx_complete`, `drop`, each with simulated time `t` in picoseconds.

## Benchmarks

Measured on an Apple M4 (10 cores, 16 GB), macOS, release build, single-threaded,
1,000,000 IMIX packets per scenario, median of 5 runs. Full report:
[docs/BENCHMARKS.md](docs/BENCHMARKS.md) (raw data: [docs/benchmarks.json](docs/benchmarks.json)).

| scenario | ports | rules | events | wall | events/s | parse+classify | drops (ingress / queue) | latency p50 / p99 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| uniform-4p, 70% load | 4 | 6 | 3.00M | 132.3 ms | 22.7M | 34.1 ns | 0 / 0 | 1.23 / 3.93 µs |
| uniform-16p-acl64, 90% | 16 | 82 | 3.00M | 230.5 ms | 13.0M | 115.9 ns | 0 / 0 | 2.72 / 14.67 µs |
| incast-16p, 15→1 at 4.5× | 16 | 18 | 2.20M | 90.6 ms | 24.3M | 26.9 ns | 0 / 799,174 | 21.05 / 28.33 µs |
| burst-8p, 25G bursts of 32 | 8 | 10 | 2.97M | 140.7 ms | 21.2M | 35.9 ns | 0 / 25,075 | 1.78 / 9.05 µs |
| mixed-8p-flood, 2% bcast | 8 | 26 | 3.11M | 163.0 ms | 19.1M | 54.4 ns | 10,050 / 0 | 0.97 / 3.41 µs |

Wall time and rates are this machine's measurements; latency, drops and the other
simulated values are deterministic. Every scenario produced the same trace digest
across all repeats and passed the conservation check. Rule lookup is a linear scan, so
its cost grows with table size: see [docs/microbench.txt](docs/microbench.txt)
(34 ns/packet at 6 rules, 360 ns/packet at 274 rules).

Reproduce:

```bash
./target/release/switchforge bench --packets 1000000 --repeats 5 --out-md docs/BENCHMARKS.md --out-json docs/benchmarks.json
```

```bash
cargo bench -p switchforge-core
```

## Development

```bash
cargo fmt --all -- --check
```

```bash
cargo clippy --workspace --all-targets -- -D warnings
```

```bash
cargo test --workspace
```

## Repository layout

```
crates/switchforge-packet    header parsing and frame building (no dependencies)
crates/switchforge-core      pipeline, queues, simulator, config, workloads, traffic, bench
crates/switchforge-cli       the `switchforge` binary
crates/switchforge-refmodel  independent reference model for differential tests
examples/                    sample configuration and workload
docs/                        benchmark reports
PLAN.md                      architecture, design, roadmap, completion criteria
HANDOFF.md                   current state, verification log, next steps
```

## Limitations (Phase 1)

- Simulation only: no real or virtual NICs, no wall-clock pacing.
- One switch; one FIFO per egress port (priority queues and schedulers are Phase 2).
- Store-and-forward; no cut-through. Ingress has no buffer or contention model beyond
  line-rate validation and a fixed pipeline delay.
- IPv4 only at L3. IPv6, ARP and others are forwarded as L2-only frames; VLAN-tagged
  and 802.3 length-field frames are rejected. TCP/UDP checksums are not verified; IP
  options and TCP options are length-checked and skipped. No TTL decrement or header
  rewriting (bytes are forwarded unchanged by design).
- Rule lookup is a linear scan (see benchmarks).
- Latency percentiles keep one 8-byte sample per transmitted copy in memory.
- No MAC learning; forwarding is fully rule-driven (flood can be a default action).

## License

MIT.
