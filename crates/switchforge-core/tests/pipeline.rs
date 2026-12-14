//! Match-action pipeline: field matching, priority, defaults, flooding.

mod common;

use common::*;
use switchforge_core::pipeline::{PipelineDrop, Verdict};
use switchforge_core::PortSet;
use switchforge_packet::{parse, MacAddr, PacketFields, ParseOptions};

fn fields(f: &[u8]) -> PacketFields {
    parse(f, &ParseOptions::default()).unwrap().fields()
}

fn ports(n: u8) -> String {
    (0..n)
        .map(|i| format!(r#"{{"id":{i},"bandwidth_bps":1000000000,"queue_capacity_packets":8}}"#))
        .collect::<Vec<_>>()
        .join(",")
}

fn sw(rules: &str, default: &str) -> switchforge_core::SwitchConfig {
    config(&format!(
        r#"{{"ports":[{}],"rules":[{rules}],"default_action":{default}}}"#,
        ports(4)
    ))
}

fn fwd(p: u8) -> Verdict {
    Verdict::Forward { port: p }
}

#[test]
fn each_field_matches_and_mismatches() {
    let f = tcp("10.1.2.3", "10.0.1.7", 40000, 443, 10);
    let fl = fields(&f);
    let cases: Vec<(&str, bool)> = vec![
        (r#"{"in_ports":[0]}"#, true),
        (r#"{"in_ports":[1,2]}"#, false),
        (r#"{"src_mac":"02:00:00:00:00:01"}"#, true),
        (r#"{"src_mac":"02:00:00:00:00:09"}"#, false),
        (r#"{"dst_mac":"02:00:00:00:00:02"}"#, true),
        (r#"{"dst_mac":"02:00:00:00:00:00/ff:ff:ff:ff:ff:00"}"#, true),
        (
            r#"{"dst_mac":"03:00:00:00:00:00/ff:00:00:00:00:00"}"#,
            false,
        ),
        (r#"{"ethertype":2048}"#, true),
        (r#"{"ethertype":"0x0800"}"#, true),
        (r#"{"ethertype":"0x86dd"}"#, false),
        (r#"{"src_ip":"10.1.0.0/16"}"#, true),
        (r#"{"src_ip":"10.2.0.0/16"}"#, false),
        (r#"{"src_ip":"10.1.2.3"}"#, true),
        (r#"{"dst_ip":"10.0.1.0/24"}"#, true),
        (r#"{"dst_ip":"0.0.0.0/0"}"#, true),
        (r#"{"dst_ip":"10.0.2.0/24"}"#, false),
        (r#"{"ip_proto":6}"#, true),
        (r#"{"ip_proto":17}"#, false),
        (r#"{"src_port":40000}"#, true),
        (r#"{"src_port":"39000-41000"}"#, true),
        (r#"{"src_port":"1-1024"}"#, false),
        (r#"{"dst_port":443}"#, true),
        (r#"{"dst_port":"443-443"}"#, true),
        (r#"{"dst_port":80}"#, false),
        (
            r#"{"ip_proto":6,"dst_port":443,"dst_ip":"10.0.1.0/24","in_ports":[0]}"#,
            true,
        ),
        (
            r#"{"ip_proto":6,"dst_port":443,"dst_ip":"10.0.1.0/24","in_ports":[3]}"#,
            false,
        ),
        (r#"{}"#, true),
    ];
    for (m, expect) in cases {
        let cfg = sw(
            &format!(
                r#"{{"id":1,"priority":1,"match":{m},"action":{{"type":"forward","port":2}}}}"#
            ),
            r#"{"type":"drop"}"#,
        );
        let d = cfg.pipeline.classify(&fl, 0);
        if expect {
            assert_eq!(
                (d.rule_id, d.verdict),
                (Some(1), fwd(2)),
                "{m} should match"
            );
        } else {
            assert_eq!(d.rule_id, None, "{m} should not match");
            assert_eq!(d.verdict, Verdict::Drop(PipelineDrop::NoMatchingRule));
        }
    }
}

#[test]
fn ip_and_port_criteria_require_those_headers() {
    let arp = fields(&eth(MacAddr::BROADCAST, hmac(1), 0x0806, 28));
    let icmp = fields(&{
        use switchforge_packet::*;
        build_ipv4_frame(
            hmac(2),
            hmac(1),
            &Ipv4Spec::new(ip("1.1.1.1"), ip("2.2.2.2")),
            &L4Spec::Raw { protocol: 1 },
            8,
        )
        .unwrap()
    });
    for (m, on_arp, on_icmp) in [
        (r#"{"dst_ip":"0.0.0.0/0"}"#, false, true),
        (r#"{"ip_proto":1}"#, false, true),
        (r#"{"dst_port":"0-65535"}"#, false, false),
        (r#"{"ethertype":"0x0806"}"#, true, false),
    ] {
        let cfg = sw(
            &format!(
                r#"{{"id":1,"priority":1,"match":{m},"action":{{"type":"forward","port":1}}}}"#
            ),
            r#"{"type":"drop"}"#,
        );
        assert_eq!(
            cfg.pipeline.classify(&arp, 0).rule_id.is_some(),
            on_arp,
            "{m} on ARP"
        );
        assert_eq!(
            cfg.pipeline.classify(&icmp, 0).rule_id.is_some(),
            on_icmp,
            "{m} on ICMP"
        );
    }
}

#[test]
fn highest_priority_wins_regardless_of_order() {
    let fl = fields(&udp("10.0.0.1", "10.0.3.3", 1, 53, 0));
    let a =
        r#"{"id":1,"priority":10,"match":{"ip_proto":17},"action":{"type":"forward","port":1}}"#;
    let b =
        r#"{"id":2,"priority":50,"match":{"dst_port":53},"action":{"type":"forward","port":2}}"#;
    let c = r#"{"id":3,"priority":30,"match":{},"action":{"type":"forward","port":3}}"#;
    for order in [[a, b, c], [c, b, a], [b, a, c]] {
        let cfg = sw(&order.join(","), r#"{"type":"drop"}"#);
        let d = cfg.pipeline.classify(&fl, 0);
        assert_eq!((d.rule_id, d.verdict), (Some(2), fwd(2)));
    }
}

#[test]
fn equal_priority_ties_break_on_lowest_rule_id() {
    let fl = fields(&udp("10.0.0.1", "10.0.3.3", 1, 53, 0));
    let r7 = r#"{"id":7,"priority":5,"match":{},"action":{"type":"forward","port":1}}"#;
    let r3 =
        r#"{"id":3,"priority":5,"match":{"ip_proto":17},"action":{"type":"forward","port":2}}"#;
    for order in [[r7, r3], [r3, r7]] {
        let d = sw(&order.join(","), r#"{"type":"drop"}"#)
            .pipeline
            .classify(&fl, 0);
        assert_eq!(d.rule_id, Some(3));
    }
}

#[test]
fn rule_drop_and_default_actions() {
    let fl = fields(&tcp("10.0.0.1", "10.0.1.1", 1, 23, 0));
    let drop_telnet =
        r#"{"id":9,"priority":100,"match":{"ip_proto":6,"dst_port":23},"action":{"type":"drop"}}"#;
    let d = sw(drop_telnet, r#"{"type":"forward","port":3}"#)
        .pipeline
        .classify(&fl, 0);
    assert_eq!(
        (d.rule_id, d.verdict),
        (Some(9), Verdict::Drop(PipelineDrop::RuleDrop))
    );

    // Unknown destination: no rule matches -> default action.
    let other = fields(&tcp("10.0.0.1", "10.0.1.1", 1, 22, 0));
    let d = sw(drop_telnet, r#"{"type":"drop"}"#)
        .pipeline
        .classify(&other, 0);
    assert_eq!(
        (d.rule_id, d.verdict),
        (None, Verdict::Drop(PipelineDrop::NoMatchingRule))
    );
    let d = sw(drop_telnet, r#"{"type":"forward","port":3}"#)
        .pipeline
        .classify(&other, 0);
    assert_eq!((d.rule_id, d.verdict), (None, fwd(3)));
    let d = sw(drop_telnet, r#"{"type":"flood"}"#)
        .pipeline
        .classify(&other, 1);
    assert_eq!(
        d.verdict,
        Verdict::Flood {
            ports: [0, 2, 3].into_iter().collect()
        }
    );
}

#[test]
fn flooding_excludes_ingress_and_disabled_ports() {
    let cfg = config(
        r#"{"ports":[
            {"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":8},
            {"id":1,"bandwidth_bps":1000000000,"queue_capacity_packets":8},
            {"id":2,"bandwidth_bps":1000000000,"queue_capacity_packets":8,"enabled":false},
            {"id":5,"bandwidth_bps":1000000000,"queue_capacity_packets":8}],
          "rules":[
            {"id":1,"priority":10,"match":{"dst_mac":"ff:ff:ff:ff:ff:ff"},"action":{"type":"flood"}},
            {"id":2,"priority":10,"match":{"ethertype":"0x88cc"},"action":{"type":"flood","ports":[1,2]}},
            {"id":3,"priority":10,"match":{"ethertype":"0x0806"},"action":{"type":"flood","ports":[2]}},
            {"id":4,"priority":10,"match":{"ethertype":"0x9000"},"action":{"type":"forward","port":2}}]}"#,
    );
    let bcast = fields(&eth(MacAddr::BROADCAST, hmac(1), 0x0800 + 1, 10));
    let set = |v: &[u8]| -> PortSet { v.iter().copied().collect() };
    assert_eq!(
        cfg.pipeline.classify(&bcast, 0).verdict,
        Verdict::Flood {
            ports: set(&[1, 5])
        }
    );
    assert_eq!(
        cfg.pipeline.classify(&bcast, 5).verdict,
        Verdict::Flood {
            ports: set(&[0, 1])
        }
    );
    let lldp = fields(&eth(hmac(9), hmac(1), 0x88cc, 10));
    assert_eq!(
        cfg.pipeline.classify(&lldp, 0).verdict,
        Verdict::Flood { ports: set(&[1]) }
    );
    assert_eq!(
        cfg.pipeline.classify(&lldp, 1).verdict,
        Verdict::Drop(PipelineDrop::FloodNoEligiblePorts)
    );
    let arp = fields(&eth(hmac(9), hmac(1), 0x0806, 10));
    assert_eq!(
        cfg.pipeline.classify(&arp, 0).verdict,
        Verdict::Drop(PipelineDrop::FloodNoEligiblePorts)
    );
    let x = fields(&eth(hmac(9), hmac(1), 0x9000, 10));
    assert_eq!(
        cfg.pipeline.classify(&x, 0).verdict,
        Verdict::Drop(PipelineDrop::EgressPortDisabled { port: 2 })
    );
}

#[test]
fn rules_are_held_in_evaluation_order() {
    let cfg = sw(
        r#"{"id":5,"priority":1,"action":{"type":"drop"}},
           {"id":2,"priority":9,"action":{"type":"drop"}},
           {"id":1,"priority":1,"action":{"type":"drop"}},
           {"id":4,"priority":9,"action":{"type":"drop"}}"#,
        r#"{"type":"drop"}"#,
    );
    let ids: Vec<u32> = cfg.pipeline.rules().iter().map(|r| r.id).collect();
    assert_eq!(ids, vec![2, 4, 1, 5]);
}
