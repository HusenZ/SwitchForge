//! The programmable match-action forwarding pipeline.
//!
//! Rules are evaluated in a fixed total order: **higher priority first, then
//! lower rule id first**. The first matching rule's action is applied. If no
//! rule matches, the pipeline's default action applies.
//!
//! Matching semantics:
//! * A field that is absent from a rule is a wildcard.
//! * A rule that constrains any IPv4 field (`src_ip`, `dst_ip`, `ip_proto`)
//!   only matches IPv4 packets.
//! * A rule that constrains an L4 port only matches TCP or UDP packets that
//!   carry a transport header (non-initial fragments never match).

mod rule;

pub use rule::{Action, Ipv4Prefix, MacMatch, MatchSpec, PortRange, Rule};

use crate::ports::{PortId, PortSet};
use switchforge_packet::PacketFields;

/// Why the pipeline decided to drop a packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PipelineDrop {
    /// No rule matched and the default action is drop.
    NoMatchingRule,
    /// A matching rule's action is drop.
    RuleDrop,
    /// The selected egress port is administratively disabled.
    EgressPortDisabled { port: PortId },
    /// A flood resolved to no eligible ports (all excluded, disabled or the ingress port).
    FloodNoEligiblePorts,
}

/// Where a packet goes after the pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// One copy to one egress port.
    Forward {
        port: PortId,
    },
    /// One copy to each port of a non-empty set (controlled flooding).
    Flood {
        ports: PortSet,
    },
    Drop(PipelineDrop),
}

impl Verdict {
    /// The egress ports this verdict targets (empty for drops).
    pub fn targets(&self) -> PortSet {
        match *self {
            Verdict::Forward { port } => std::iter::once(port).collect(),
            Verdict::Flood { ports } => ports,
            Verdict::Drop(_) => PortSet::EMPTY,
        }
    }
}

/// The pipeline's result for one packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Decision {
    /// The id of the matching rule, or `None` when the default action applied.
    pub rule_id: Option<u32>,
    pub verdict: Verdict,
}

/// A compiled, immutable rule table.
#[derive(Debug, Clone)]
pub struct Pipeline {
    rules: Vec<Rule>,
    default_action: Action,
    configured_ports: PortSet,
    enabled_ports: PortSet,
}

impl Pipeline {
    /// Builds a pipeline. Rules are sorted into evaluation order here.
    ///
    /// The caller (configuration validation) guarantees that rule ids are unique
    /// and that every port an action names is configured.
    pub fn new(
        mut rules: Vec<Rule>,
        default_action: Action,
        configured_ports: PortSet,
        enabled_ports: PortSet,
    ) -> Self {
        rules.sort_by(|a, b| b.priority.cmp(&a.priority).then(a.id.cmp(&b.id)));
        Pipeline {
            rules,
            default_action,
            configured_ports,
            enabled_ports,
        }
    }

    /// Rules in evaluation order.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn default_action(&self) -> &Action {
        &self.default_action
    }

    /// Classifies a packet that arrived on `in_port`.
    pub fn classify(&self, fields: &PacketFields, in_port: PortId) -> Decision {
        for rule in &self.rules {
            if rule.matches.matches(fields, in_port) {
                return Decision {
                    rule_id: Some(rule.id),
                    verdict: self.resolve(&rule.action, in_port, false),
                };
            }
        }
        Decision {
            rule_id: None,
            verdict: self.resolve(&self.default_action, in_port, true),
        }
    }

    fn resolve(&self, action: &Action, in_port: PortId, is_default: bool) -> Verdict {
        match action {
            Action::Drop => Verdict::Drop(if is_default {
                PipelineDrop::NoMatchingRule
            } else {
                PipelineDrop::RuleDrop
            }),
            Action::Forward { port } => {
                if self.enabled_ports.contains(*port) {
                    Verdict::Forward { port: *port }
                } else {
                    Verdict::Drop(PipelineDrop::EgressPortDisabled { port: *port })
                }
            }
            Action::Flood { ports } => {
                let candidates = ports.unwrap_or(self.configured_ports);
                let targets = candidates.intersection(self.enabled_ports).without(in_port);
                if targets.is_empty() {
                    Verdict::Drop(PipelineDrop::FloodNoEligiblePorts)
                } else {
                    Verdict::Flood { ports: targets }
                }
            }
        }
    }
}
