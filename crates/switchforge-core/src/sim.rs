//! Deterministic discrete-event simulation of one switch.
//!
//! ## Model
//!
//! * **Arrival** (`t_a`): the last bit of a frame has been received on its
//!   ingress port. Receive counters are updated. A frame on a disabled port is
//!   dropped here.
//! * **Pipeline completion** (`t_a + pipeline_delay_ps`): the frame is parsed
//!   and classified. Malformed frames and drop verdicts are recorded with their
//!   reason. Otherwise one copy per target port is offered to that port's egress,
//!   in ascending port order.
//! * **Egress admission**: if the port's link is idle the copy starts
//!   transmitting immediately; otherwise it is appended to the port's bounded
//!   FIFO, or dropped (drop-tail, `queue_full`) when the FIFO is at capacity.
//! * **Transmission completion** (`start + serialization delay`): the last bit
//!   has left the egress port; the next queued copy (if any) starts at once.
//!
//! Each egress port has its own FIFO and its own transmitter, and ingress never
//! waits for egress, so a full queue on one port cannot delay or block traffic
//! to any other port.
//!
//! ## Determinism
//!
//! Events are totally ordered by `(time, rank, sequence)`: transmission
//! completions (rank 0) before pipeline completions (rank 1) before arrivals
//! (rank 2) at the same instant, and insertion order within a rank. There is no
//! randomness, no wall-clock input and no hash-map iteration in the engine, so
//! identical inputs give identical traces and statistics.

use crate::config::{ConfigError, PortConfig, SwitchConfig};
use crate::pipeline::{PipelineDrop, Verdict};
use crate::ports::{PortId, PortSet, MAX_PORTS};
use crate::queue::{BoundedFifo, QueuedPacket};
use crate::stats::{LatencySummary, PortReport, SimReport, Totals};
use crate::time::serialization_delay_ps;
use crate::trace::{DropReason, TraceDigest, TraceEvent, VerdictKind};
use crate::workload::Workload;
use std::cmp::{Ordering, Reverse};
use std::collections::{BTreeMap, BinaryHeap};
use switchforge_packet::parse;

const RANK_TX_COMPLETE: u8 = 0;
const RANK_PIPELINE: u8 = 1;
const RANK_ARRIVAL: u8 = 2;

/// What to record besides the statistics.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SimOptions {
    /// Keep every [`TraceEvent`] in memory (the digest is always computed).
    pub record_trace: bool,
    /// Keep a [`TxRecord`] for every transmitted copy.
    pub record_tx: bool,
}

/// One completed transmission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRecord {
    pub port: PortId,
    pub packet: u32,
    pub copy: u8,
    /// Index of the transmitted bytes in the workload's frame table.
    pub frame: u32,
    pub start_ps: u64,
    pub end_ps: u64,
}

/// Everything a run produces.
#[derive(Debug, Clone)]
pub struct SimOutput {
    pub report: SimReport,
    /// Empty unless [`SimOptions::record_trace`] was set.
    pub trace: Vec<TraceEvent>,
    /// Empty unless [`SimOptions::record_tx`] was set.
    pub tx_log: Vec<TxRecord>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventKind {
    TxComplete { port: PortId },
    PipelineDone { packet: u32 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Event {
    time: u64,
    rank: u8,
    seq: u64,
    kind: EventKind,
}

impl Ord for Event {
    fn cmp(&self, o: &Self) -> Ordering {
        (self.time, self.rank, self.seq).cmp(&(o.time, o.rank, o.seq))
    }
}

impl PartialOrd for Event {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

struct PortState {
    cfg: PortConfig,
    queue: BoundedFifo,
    in_flight: Option<(QueuedPacket, u64)>,
    rx_packets: u64,
    rx_bytes: u64,
    tx_packets: u64,
    tx_bytes: u64,
    admitted: u64,
    ingress_drops: BTreeMap<DropReason, u64>,
    egress_drops: BTreeMap<DropReason, u64>,
    max_q_packets: u32,
    max_q_bytes: u64,
    q_area: u128,
    q_last_change: u64,
    busy_ps: u64,
    latencies: Vec<u64>,
}

impl PortState {
    fn note_queue_change(&mut self, now: u64) {
        let dt = now.saturating_sub(self.q_last_change);
        self.q_area += self.queue.len() as u128 * u128::from(dt);
        self.q_last_change = now;
    }
}

struct Engine<'a> {
    cfg: &'a SwitchConfig,
    wl: &'a Workload,
    opts: SimOptions,
    ports: Vec<Option<PortState>>,
    heap: BinaryHeap<Reverse<Event>>,
    seq: u64,
    now: u64,
    events: u64,
    digest: TraceDigest,
    trace: Vec<TraceEvent>,
    tx_log: Vec<TxRecord>,
    totals: Totals,
    drops: BTreeMap<DropReason, u64>,
}

/// Runs a workload through a switch to completion (until every queue drains).
///
/// The workload is validated against the configuration first; invalid input
/// is rejected with an error, never a panic.
pub fn simulate(
    cfg: &SwitchConfig,
    wl: &Workload,
    opts: SimOptions,
) -> Result<SimOutput, ConfigError> {
    wl.validate_against(cfg)?;
    if wl.arrivals.len() > u32::MAX as usize {
        return Err(ConfigError("workload exceeds 2^32 packets".into()));
    }
    let mut e = Engine::new(cfg, wl, opts);
    e.run();
    Ok(e.finish())
}

impl<'a> Engine<'a> {
    fn new(cfg: &'a SwitchConfig, wl: &'a Workload, opts: SimOptions) -> Self {
        let start = wl.arrivals.first().map_or(0, |a| a.time_ps);
        let mut ports: Vec<Option<PortState>> = (0..MAX_PORTS).map(|_| None).collect();
        for pc in &cfg.ports {
            ports[pc.id as usize] = Some(PortState {
                cfg: pc.clone(),
                queue: BoundedFifo::new(pc.queue_capacity_packets, pc.queue_capacity_bytes),
                in_flight: None,
                rx_packets: 0,
                rx_bytes: 0,
                tx_packets: 0,
                tx_bytes: 0,
                admitted: 0,
                ingress_drops: BTreeMap::new(),
                egress_drops: BTreeMap::new(),
                max_q_packets: 0,
                max_q_bytes: 0,
                q_area: 0,
                q_last_change: start,
                busy_ps: 0,
                latencies: Vec::new(),
            });
        }
        Engine {
            cfg,
            wl,
            opts,
            ports,
            heap: BinaryHeap::new(),
            seq: 0,
            now: start,
            events: 0,
            digest: TraceDigest::default(),
            trace: Vec::new(),
            tx_log: Vec::new(),
            totals: Totals::default(),
            drops: BTreeMap::new(),
        }
    }

    #[inline]
    fn port(&mut self, id: PortId) -> &mut PortState {
        self.ports[id as usize]
            .as_mut()
            .expect("port validated against configuration")
    }

    #[inline]
    fn emit(&mut self, ev: TraceEvent) {
        self.digest.update(&ev);
        if self.opts.record_trace {
            self.trace.push(ev);
        }
    }

    fn schedule(&mut self, time: u64, rank: u8, kind: EventKind) {
        self.seq += 1;
        self.heap.push(Reverse(Event {
            time,
            rank,
            seq: self.seq,
            kind,
        }));
    }

    fn run(&mut self) {
        let arrivals = &self.wl.arrivals;
        let mut next = 0usize;
        loop {
            let take_arrival = match (arrivals.get(next), self.heap.peek()) {
                (None, None) => break,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (Some(a), Some(Reverse(ev))) => (a.time_ps, RANK_ARRIVAL) < (ev.time, ev.rank),
            };
            self.events += 1;
            if take_arrival {
                let idx = next as u32;
                next += 1;
                debug_assert!(arrivals[idx as usize].time_ps >= self.now);
                self.now = arrivals[idx as usize].time_ps;
                self.on_arrival(idx);
            } else {
                let Reverse(ev) = self.heap.pop().expect("peeked");
                debug_assert!(ev.time >= self.now, "time went backwards");
                self.now = ev.time;
                match ev.kind {
                    EventKind::TxComplete { port } => self.on_tx_complete(port),
                    EventKind::PipelineDone { packet } => self.on_pipeline_done(packet),
                }
            }
        }
    }

    fn drop_ingress(&mut self, packet: u32, port: PortId, reason: DropReason) {
        self.totals.ingress_dropped_packets += 1;
        *self.drops.entry(reason).or_default() += 1;
        *self.port(port).ingress_drops.entry(reason).or_default() += 1;
        let t = self.now;
        self.emit(TraceEvent::Drop {
            t,
            packet,
            copy: None,
            port: None,
            reason,
        });
    }

    fn on_arrival(&mut self, packet: u32) {
        let a = self.wl.arrivals[packet as usize];
        let len = self.wl.frames[a.frame as usize].len() as u32;
        let t = self.now;
        self.emit(TraceEvent::Arrival {
            t,
            packet,
            port: a.port,
            len,
        });
        self.totals.rx_packets += 1;
        self.totals.rx_bytes += u64::from(len);
        let st = self.port(a.port);
        st.rx_packets += 1;
        st.rx_bytes += u64::from(len);
        if !st.cfg.enabled {
            self.drop_ingress(packet, a.port, DropReason::IngressPortDisabled);
            return;
        }
        let done = t.saturating_add(self.cfg.pipeline_delay_ps);
        self.schedule(done, RANK_PIPELINE, EventKind::PipelineDone { packet });
    }

    fn on_pipeline_done(&mut self, packet: u32) {
        let a = self.wl.arrivals[packet as usize];
        let frame = &self.wl.frames[a.frame as usize];
        let t = self.now;
        let parsed = match parse(frame, &self.cfg.parse_options) {
            Ok(p) => p,
            Err(e) => {
                self.drop_ingress(packet, a.port, DropReason::Malformed { kind: e.kind() });
                return;
            }
        };
        let decision = self.cfg.pipeline.classify(&parsed.fields(), a.port);
        let (verdict, ports) = match decision.verdict {
            Verdict::Forward { .. } => (VerdictKind::Forward, decision.verdict.targets()),
            Verdict::Flood { ports } => (VerdictKind::Flood, ports),
            Verdict::Drop(_) => (VerdictKind::Drop, PortSet::EMPTY),
        };
        self.emit(TraceEvent::Decision {
            t,
            packet,
            rule: decision.rule_id,
            verdict,
            ports,
        });

        if let Verdict::Drop(d) = decision.verdict {
            let reason = match d {
                PipelineDrop::NoMatchingRule => DropReason::NoMatchingRule,
                PipelineDrop::RuleDrop => DropReason::RuleDrop {
                    rule_id: decision.rule_id.expect("rule drop has a rule"),
                },
                PipelineDrop::EgressPortDisabled { port } => {
                    DropReason::EgressPortDisabled { port }
                }
                PipelineDrop::FloodNoEligiblePorts => DropReason::FloodNoEligiblePorts,
            };
            self.drop_ingress(packet, a.port, reason);
            return;
        }

        self.totals.forwarded_packets += 1;
        for (copy, port) in ports.iter().enumerate() {
            self.totals.copies_created += 1;
            let qp = QueuedPacket {
                packet,
                copy: copy as u8,
                frame: a.frame,
                len: frame.len() as u32,
                ingress: a.port,
                arrival_ps: a.time_ps,
            };
            self.admit(port, qp);
        }
    }

    fn admit(&mut self, port: PortId, qp: QueuedPacket) {
        let t = self.now;
        let st = self.port(port);
        if st.in_flight.is_none() {
            debug_assert!(st.queue.is_empty(), "idle link with a non-empty queue");
            st.admitted += 1;
            self.totals.copies_admitted += 1;
            self.emit(TraceEvent::Enqueue {
                t,
                packet: qp.packet,
                copy: qp.copy,
                port,
                queue_packets: 0,
                queue_bytes: 0,
            });
            self.start_tx(port, qp);
            return;
        }
        st.note_queue_change(t);
        match st.queue.try_push(qp) {
            Ok(()) => {
                st.admitted += 1;
                let (qn, qb) = (st.queue.len() as u32, st.queue.bytes());
                st.max_q_packets = st.max_q_packets.max(qn);
                st.max_q_bytes = st.max_q_bytes.max(qb);
                self.totals.copies_admitted += 1;
                self.emit(TraceEvent::Enqueue {
                    t,
                    packet: qp.packet,
                    copy: qp.copy,
                    port,
                    queue_packets: qn,
                    queue_bytes: qb,
                });
            }
            Err(qp) => {
                let reason = DropReason::QueueFull { port };
                *st.egress_drops.entry(reason).or_default() += 1;
                self.totals.egress_dropped_copies += 1;
                *self.drops.entry(reason).or_default() += 1;
                self.emit(TraceEvent::Drop {
                    t,
                    packet: qp.packet,
                    copy: Some(qp.copy),
                    port: Some(port),
                    reason,
                });
            }
        }
    }

    fn start_tx(&mut self, port: PortId, qp: QueuedPacket) {
        let t = self.now;
        let st = self.port(port);
        let wire = u64::from(qp.len) + u64::from(st.cfg.wire_overhead_bytes);
        let ser = serialization_delay_ps(wire, st.cfg.bandwidth_bps);
        st.in_flight = Some((qp, t));
        st.busy_ps += ser;
        self.emit(TraceEvent::TxStart {
            t,
            packet: qp.packet,
            copy: qp.copy,
            port,
        });
        self.schedule(
            t.saturating_add(ser),
            RANK_TX_COMPLETE,
            EventKind::TxComplete { port },
        );
    }

    fn on_tx_complete(&mut self, port: PortId) {
        let t = self.now;
        let st = self.port(port);
        let (qp, start) = st
            .in_flight
            .take()
            .expect("tx completion without a packet in flight");
        let latency = t - qp.arrival_ps;
        st.tx_packets += 1;
        st.tx_bytes += u64::from(qp.len);
        st.latencies.push(latency);
        self.totals.tx_packets += 1;
        self.totals.tx_bytes += u64::from(qp.len);
        self.emit(TraceEvent::TxComplete {
            t,
            packet: qp.packet,
            copy: qp.copy,
            port,
            latency_ps: latency,
        });
        if self.opts.record_tx {
            self.tx_log.push(TxRecord {
                port,
                packet: qp.packet,
                copy: qp.copy,
                frame: qp.frame,
                start_ps: start,
                end_ps: t,
            });
        }
        let st = self.port(port);
        st.note_queue_change(t);
        if let Some(next) = st.queue.pop() {
            self.start_tx(port, next);
        }
    }

    fn finish(mut self) -> SimOutput {
        let start = self.wl.arrivals.first().map_or(0, |a| a.time_ps);
        let end = self.now;
        let duration = end - start;
        let mut all_lat = Vec::with_capacity(self.totals.tx_packets as usize);
        let mut reports = Vec::with_capacity(self.cfg.ports.len());
        for slot in self.ports.iter_mut() {
            let Some(st) = slot.as_mut() else { continue };
            st.note_queue_change(end);
            debug_assert!(st.queue.is_empty() && st.in_flight.is_none());
            all_lat.extend_from_slice(&st.latencies);
            let keyed = |m: &BTreeMap<DropReason, u64>| {
                let mut out: BTreeMap<String, u64> = BTreeMap::new();
                for (k, v) in m {
                    *out.entry(k.key()).or_default() += v;
                }
                out
            };
            reports.push(PortReport {
                id: st.cfg.id,
                name: st.cfg.name.clone(),
                enabled: st.cfg.enabled,
                bandwidth_bps: st.cfg.bandwidth_bps,
                queue_capacity_packets: st.cfg.queue_capacity_packets,
                queue_capacity_bytes: st.cfg.queue_capacity_bytes,
                rx_packets: st.rx_packets,
                rx_bytes: st.rx_bytes,
                tx_packets: st.tx_packets,
                tx_bytes: st.tx_bytes,
                admitted_packets: st.admitted,
                ingress_drops: keyed(&st.ingress_drops),
                egress_drops: keyed(&st.egress_drops),
                max_queue_packets: st.max_q_packets,
                max_queue_bytes: st.max_q_bytes,
                avg_queue_packets: if duration > 0 {
                    st.q_area as f64 / duration as f64
                } else {
                    0.0
                },
                busy_ps: st.busy_ps,
                utilization: if duration > 0 {
                    st.busy_ps as f64 / duration as f64
                } else {
                    0.0
                },
                latency: LatencySummary::from_samples(&mut st.latencies),
            });
        }
        let mut drops_by_reason = BTreeMap::new();
        for (k, v) in &self.drops {
            *drops_by_reason.entry(k.key()).or_default() += v;
        }
        self.totals.drops_by_reason = drops_by_reason;
        let report = SimReport {
            config_name: self.cfg.name.clone(),
            packets: self.wl.arrivals.len() as u64,
            events_processed: self.events,
            start_ps: start,
            end_ps: end,
            duration_ps: duration,
            totals: self.totals,
            latency: LatencySummary::from_samples(&mut all_lat),
            ports: reports,
            trace_digest: self.digest.hex(),
        };
        SimOutput {
            report,
            trace: self.trace,
            tx_log: self.tx_log,
        }
    }
}
