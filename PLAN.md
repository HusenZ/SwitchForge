# SwitchForge: engineering plan

SwitchForge is a programmable software network switch written from scratch in Rust.
Phase 1 delivers a **deterministic packet-level simulator** of one switch: frames are
real byte buffers that are parsed, classified by a match-action pipeline, queued and
serialized in simulated time. It does not send or receive on physical or virtual
network interfaces.

The hard problem the project targets is congestion isolation: many ports, independent
queues, bursts and incast, and scheduling, without congestion on one output port
spilling onto unrelated ports.

---

## 1. Architecture

```
                         +------------------------------------------------+
 workload.json --------> |  switchforge-core                              |
 (frames, arrivals)      |                                                |
                         |  workload  --> sim (discrete-event engine)     |
 config.json ----------> |  config    -->   |  per arrival:               |
 (ports, rules)          |                  |   parse  (switchforge-packet)
                         |                  |   classify (pipeline)       |
                         |                  |   admit to egress FIFO(s)   |
                         |                  |   serialize on egress link  |
                         |                  v                             |
                         |  trace (JSONL + digest)   stats (SimReport)    |
                         +------------------------------------------------+
                                  ^                       ^
                    switchforge-cli (bench, run, config, workload, stats)
                    switchforge-refmodel (independent oracle, tests only)
```

| Crate | Responsibility | Depends on |
|---|---|---|
| `switchforge-packet` | Ethernet II / IPv4 / TCP / UDP parsing with full boundary validation; frame builder with correct checksums. No dependencies. | none |
| `switchforge-core` | Port sets, match-action pipeline, config + workload formats and validation, bounded FIFO, discrete-event engine, trace, statistics, synthetic traffic, benchmark harness. | packet, serde, serde_json |
| `switchforge-cli` | `switchforge` binary: config editing, workload generation/validation, run, stats, bench. | core, packet, clap |
| `switchforge-refmodel` | Independent reference model of forwarding decisions and of single-port FIFO timing, written from this spec. Used only by tests. | core (file data model only) |

The core has no knowledge of any future API or UI. Everything it produces is plain
serde data (`SimReport`, `TraceEvent`, `BenchReport`) that a FastAPI service or a
React front end can consume later without changes to the engine.

## 2. Packet-processing pipeline

For each frame (stages run at the times given in section 3):

1. **Ingress**: count rx packets/bytes on the ingress port. A frame arriving on a
   disabled port is dropped (`ingress_port_disabled`).
2. **Parse** (`switchforge_packet::parse`), zero-copy and never panicking. Checks run
   in this order, and the first failure decides the drop reason
   (`malformed:<kind>`):
   1. `len < 14`: `ethernet_truncated`
   2. `len < min_frame_len` (default 60, runt): `frame_too_short`
   3. `len > max_frame_len` (default 9216): `frame_too_long`
   4. EtherType `< 0x0600` (802.3 length) or a VLAN tag (`0x8100`, `0x88a8`,
      `0x9100`): `unsupported_ethertype`
   5. If EtherType is IPv4 (`0x0800`):
      `ipv4_truncated` (< 20 bytes), `ipv4_bad_version`, `ipv4_bad_ihl` (IHL < 5),
      `ipv4_header_truncated`, `ipv4_bad_total_length` (total length < header or
      > bytes present; trailing Ethernet padding is allowed),
      `ipv4_bad_checksum` (if `verify_ipv4_checksum`).
   6. Non-initial fragments (offset ≠ 0) carry no L4 header. Otherwise
      TCP: `tcp_truncated`, `tcp_bad_data_offset`, `tcp_header_truncated`;
      UDP: `udp_truncated`, `udp_bad_length` (length < 8, or > payload unless MF set).
   Other EtherTypes (ARP, IPv6, LLDP, ...) are carried as L2-only frames.
3. **Classify** (`Pipeline::classify`): fields `in_port, src_mac, dst_mac (value/mask),
   ethertype, src_ip, dst_ip (CIDR), ip_proto, src_port, dst_port (exact or range)`.
   * Absent fields are wildcards.
   * A rule constraining an IPv4 field matches only IPv4 frames; a rule constraining an
     L4 port matches only TCP/UDP frames with a transport header.
   * Total order: **priority descending, then rule id ascending**. First match wins.
     If nothing matches, `default_action` applies (default: drop, `no_matching_rule`).
4. **Act**:
   * `forward {port}`: one copy, or `egress_port_disabled` if that port is disabled.
   * `drop`: `rule_drop` (with the rule id in the trace).
   * `flood {ports?}`: one copy per port in the set (all configured ports if omitted)
     that is enabled and is not the ingress port, in ascending port order, copy
     numbers 0..n-1. An empty result is `flood_no_eligible_ports`.
5. **Egress admission** per copy: idle link → transmit now; else append to the port's
   FIFO if both its packet and byte limits allow; else drop (`queue_full`, drop-tail).
6. **Transmit**: the link is busy for `ceil((len + wire_overhead) * 8 / bandwidth)`;
   then the next queued copy starts immediately.

Original frame bytes are never copied or modified: the workload's frame table is
immutable and every queued copy refers to it by index.

## 3. Event-simulation design

Time is an integer number of **picoseconds** (`u64`, about 213 days of range), so
100 Gb/s serialization delays are exact and no float ever affects ordering.

| Event | Time | Rank |
|---|---|---|
| Transmission complete (port) | start + serialization | 0 |
| Pipeline complete (packet) | arrival + `pipeline_delay_ps` | 1 |
| Arrival (packet) | given by workload (last bit received) | 2 |

Events are ordered by `(time, rank, insertion sequence)`. Rank 0 before 1 means a
queue slot freed at time *t* can be used by a packet reaching the egress at *t*.
Arrivals are streamed from the pre-sorted workload and merged with a binary min-heap
of internal events, so the heap holds only in-flight work (O(ports + pipeline
occupancy)), not the whole workload.

Determinism rules: no randomness inside the engine, no wall-clock input, only
`BTreeMap`/`Vec` (never hash-map iteration), and workload generation uses an explicitly
specified PRNG (SplitMix64) with integer arithmetic. A running 64-bit FNV-1a digest
over every trace event is part of every report, so replay can be checked without
storing traces.

The workload is validated against the config before running: ingress ports must
exist, arrivals must be sorted, and (by default) arrivals on one port must be at
least one serialization time apart, since a link cannot deliver faster than its rate.

## 4. Data structures and queue management

* `PortSet`: 16-bit mask; iteration is always ascending (deterministic flood order).
* `Pipeline`: `Vec<Rule>` sorted once at load; linear first-match scan.
* `BoundedFifo`: `VecDeque<QueuedPacket>` plus a byte counter; `try_push` is the only
  way in and refuses anything over either limit, so capacity holds by construction.
  Capacity counts *waiting* packets; the packet on the wire is held separately.
* `QueuedPacket` (24 bytes): packet id, copy number, frame index, length, ingress
  port, arrival time.
* Per-port state: FIFO, in-flight slot, counters, time-weighted queue integral,
  busy time, latency samples.
* `Workload`: interned frame table (`Vec<Box<[u8]>>`) plus `Vec<Arrival>` (16 bytes
  each), so 1M-packet workloads with few distinct frames stay small.

## 5. Correctness guarantees and how each is checked

| # | Guarantee | Mechanism | Tests |
|---|---|---|---|
| 1 | Forward only per matching rules | single classify path; reference model | `pipeline.rs`, `differential.rs` (120k random cases + full-sim comparison) |
| 2 | No silent duplication or corruption | copies only from flood, numbered; frames immutable | trace invariant: each (packet, copy) sent at most once; bytes out == bytes in |
| 3 | Queues never exceed capacity | `try_push` refuses; report check | every enqueue checked against capacity; `max_queue <= cap` |
| 4 | FIFO per output queue | `VecDeque` | per-port enqueue order == transmit order on every run |
| 5 | No cross-port blocking | per-port FIFO + transmitter; ingress never waits | `congested_port_does_not_affect_other_ports` (bit-identical timing) |
| 6 | Bandwidth respected | exact integer serialization | each tx lasts exactly its serialization time; no overlap; FIFO timing vs Lindley reference |
| 7 | Malformed input never crashes | checked reads only | every truncation, 200k mutated and 100k random frames |
| 8 | Identical input → identical output | section 3 | full trace + report equality, digest per benchmark repeat |
| – | Every drop has a reason | `DropReason` on every drop path | sum of reasons == drops; one test per reason |
| – | Conservation | `SimReport::check_conservation` | checked after every test run, CLI run and benchmark |

## 6. Testing and benchmark strategy

* Unit tests in each module (MAC parsing, checksum against RFC 1071, SplitMix64
  reference outputs, serialization arithmetic, FIFO limits, config parsing helpers).
* Integration tests: `switchforge-packet/tests/parsing.rs`,
  `switchforge-core/tests/{pipeline,config,simulation,differential}.rs`,
  `switchforge-cli/tests/cli.rs` (runs the real binary).
* Differential testing against `switchforge-refmodel`, which re-implements extraction
  by raw offsets, interprets rule strings itself and picks the max-priority match by
  brute force. The tests were mutation-checked: a wrong tie-break and a wrong
  same-instant event order are each caught.
* Benchmarks: `switchforge bench` runs five 1M-packet scenarios (2.2–3.1M events each)
  on 4, 8 and 16 ports, repeats each, and records wall time, events/s, packets/s,
  parse+classify ns/packet, drops, queue occupancy, utilization, latency
  percentiles, determinism and conservation. `cargo bench -p switchforge-core`
  measures parse, parse+classify and full simulation versus rule-table size.
  Results: `docs/BENCHMARKS.md`, `docs/benchmarks.json`, `docs/microbench.txt`.

## 7. Technical risks

| Risk | Impact | Mitigation |
|---|---|---|
| Linear rule scan | Lookup cost grows with table size (measured: 34 ns/pkt at 6 rules, 360 ns/pkt at 274 rules) | Phase 4: decision-tree / tuple-space classifier, validated against the same reference model |
| Latency samples kept per packet | Memory grows with workload (8 B per transmitted copy) | Switch to fixed-error histograms (HDR-style) for very large runs |
| Full traces are large | ~84 bytes of JSON per event (measured) | Trace is opt-in; digest always on; future: binary or sampled traces |
| Store-and-forward only | Cut-through latency not modelled | Documented; add as a port mode later |
| Single switch, single thread | Limits scale of multi-switch phases | Phase 5 design: per-switch event queues with a global ordered merge; keep determinism first |
| Spec drift between engine and reference | Differential tests stop meaning anything | The reference is written from this file; PLAN.md is the contract and must change first |

## 8. Roadmap

| Phase | Scope | Status |
|---|---|---|
| **1. Core switch engine** | Parsing, match-action pipeline, 16-port switch with per-port bounded FIFOs, deterministic DES with bandwidth and serialization, CLI, traces, stats, tests, reference model, benchmarks | **Done** |
| 2. Multi-queue egress and scheduling | N priority queues per port, classification to queues (DSCP / rule action), Strict Priority, Weighted Round Robin, Deficit Round Robin; per-queue stats; starvation and fairness tests against reference schedulers | Planned |
| 3. Congestion management and shaping | Per-queue thresholds, shared-buffer pools with dynamic thresholds, RED/WRED and ECN marking, token-bucket shapers and policers, PFC-style pause modelling | Planned |
| 4. Multiple interconnected switches | Topology files, links with propagation delay, multi-hop forwarding, faster classifier, end-to-end path metrics | Planned |
| 5. Large-scale benchmarks | 100M+ events, fat-tree and leaf-spine topologies, Python verification and benchmark harness comparing against independent models | Planned |
| 6. Control API and visualisation | FastAPI service around the core (config, runs, traces), React + TypeScript visualisation of queues, drops and latency over time | Planned |

Phases 2–6 are not started.

## 9. Completion criteria

### Phase 1 (all met, verified by command output recorded in HANDOFF.md)

- [x] `cargo fmt --all -- --check` clean
- [x] `cargo clippy --workspace --all-targets -- -D warnings` clean
- [x] `cargo test --workspace` passes (70 tests)
- [x] `cargo build --workspace --release` succeeds
- [x] Every parse error class has a test; random and truncated input never panics
- [x] Pipeline decisions match the reference model on ≥100k random (rule set, frame) cases
- [x] Egress timing matches the reference FIFO model on 200 random workloads
- [x] A ≥1M-event run passes all trace invariants and replays identically
- [x] Benchmarks: ≥1M packets per scenario on 4, 8 and 16 ports; all deterministic, all conserving
- [x] README, PLAN, HANDOFF written; limitations documented

### Phase 2 (draft)

- SP, WRR and DRR schedulers each match an independent reference scheduler on random
  workloads; DRR byte-fairness within one quantum per round; no starvation under WRR/DRR.
- Per-queue capacity and ordering invariants hold on ≥10M-event runs.
- Single-queue configurations reproduce Phase 1 traces bit-for-bit.
