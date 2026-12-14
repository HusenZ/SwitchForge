//! # switchforge-core
//!
//! The SwitchForge switch engine:
//!
//! * [`pipeline`]: a programmable match-action pipeline with deterministic priority.
//! * [`queue`]: bounded drop-tail egress FIFOs.
//! * [`sim`]: a deterministic discrete-event simulator of a multi-port switch
//!   with per-port queues, link bandwidth and serialization delay.
//! * [`config`] and [`workload`]: validated JSON input formats.
//! * [`traffic`]: deterministic synthetic traffic generation.
//! * [`bench`]: benchmark scenarios and report generation.
//!
//! This is a packet-level **simulator**: frames are processed as byte buffers
//! in simulated time. Nothing here sends or receives on real network interfaces.

#![forbid(unsafe_code)]

pub mod bench;
pub mod config;
pub mod pipeline;
pub mod ports;
pub mod queue;
pub mod rng;
pub mod sim;
pub mod stats;
pub mod time;
pub mod trace;
pub mod traffic;
pub mod workload;

pub use config::{ConfigError, ConfigFile, SwitchConfig};
pub use ports::{PortId, PortSet, MAX_PORTS};
pub use sim::{simulate, SimOptions, SimOutput, TxRecord};
pub use stats::SimReport;
pub use trace::{DropReason, TraceEvent};
pub use workload::{Arrival, Workload, WorkloadFile};
