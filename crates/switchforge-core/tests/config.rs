//! Configuration validation: every invalid input is rejected with an error.

use switchforge_core::config::ConfigFile;

fn check(json: &str) -> Result<(), String> {
    ConfigFile::from_json(json)
        .and_then(|c| c.validate())
        .map(|_| ())
        .map_err(|e| e.0)
}

const P0: &str = r#"{"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":8}"#;
const P1: &str = r#"{"id":1,"bandwidth_bps":1000000000,"queue_capacity_packets":8}"#;

fn with_rule(rule: &str) -> String {
    format!(r#"{{"ports":[{P0},{P1}],"rules":[{rule}]}}"#)
}

#[test]
fn minimal_config_is_valid() {
    check(&format!(r#"{{"ports":[{P0}]}}"#)).unwrap();
}

#[test]
fn rejects_invalid_ports() {
    let bad = [
        r#"{"ports":[]}"#.to_string(),
        format!(r#"{{"ports":[{P0},{P0}]}}"#),
        r#"{"ports":[{"id":16,"bandwidth_bps":1000000000,"queue_capacity_packets":8}]}"#.into(),
        r#"{"ports":[{"id":0,"bandwidth_bps":0,"queue_capacity_packets":8}]}"#.into(),
        r#"{"ports":[{"id":0,"bandwidth_bps":999,"queue_capacity_packets":8}]}"#.into(),
        r#"{"ports":[{"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":0}]}"#.into(),
        r#"{"ports":[{"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":8,"queue_capacity_bytes":0}]}"#.into(),
        r#"{"ports":[{"id":0,"bandwidth_bps":1000000000,"queue_capacity_packets":8,"speed":1}]}"#.into(),
        r#"{"ports":[{"id":-1,"bandwidth_bps":1000000000,"queue_capacity_packets":8}]}"#.into(),
    ];
    for j in bad {
        assert!(check(&j).is_err(), "should reject {j}");
    }
    // Seventeen ports.
    let many: Vec<String> = (0..17)
        .map(|i| {
            format!(
                r#"{{"id":{},"bandwidth_bps":1000000000,"queue_capacity_packets":8}}"#,
                i % 16
            )
        })
        .collect();
    assert!(check(&format!(r#"{{"ports":[{}]}}"#, many.join(","))).is_err());
    // Sixteen is fine.
    let sixteen: Vec<String> = (0..16)
        .map(|i| format!(r#"{{"id":{i},"bandwidth_bps":1000000000,"queue_capacity_packets":8}}"#))
        .collect();
    check(&format!(r#"{{"ports":[{}]}}"#, sixteen.join(","))).unwrap();
}

#[test]
fn rejects_invalid_rules() {
    let bad = [
        r#"{"id":1,"priority":1,"action":{"type":"forward","port":7}}"#,
        r#"{"id":1,"priority":1,"action":{"type":"flood","ports":[0,9]}}"#,
        r#"{"id":1,"priority":1,"action":{"type":"flood","ports":[]}}"#,
        r#"{"id":1,"priority":1,"action":{"type":"teleport"}}"#,
        r#"{"id":1,"priority":1,"match":{"in_ports":[5]},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"src_mac":"zz:00:00:00:00:00"},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"dst_ip":"10.0.0.1/24"},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"dst_ip":"10.0.0.0/40"},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"ip_proto":256},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"ethertype":"0x10000"},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"dst_port":"90-80"},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"dst_port":65536},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"match":{"vlan":5},"action":{"type":"drop"}}"#,
        r#"{"id":1,"priority":1,"action":{"type":"drop"}},{"id":1,"priority":2,"action":{"type":"drop"}}"#,
    ];
    for r in bad {
        assert!(check(&with_rule(r)).is_err(), "should reject {r}");
    }
}

#[test]
fn rejects_invalid_globals() {
    for j in [
        format!(r#"{{"format":"switchforge-config/v9","ports":[{P0}]}}"#),
        format!(r#"{{"pipeline_delay_ps":1000000000001,"ports":[{P0}]}}"#),
        format!(r#"{{"parser":{{"min_frame_len":10}},"ports":[{P0}]}}"#),
        format!(r#"{{"parser":{{"min_frame_len":100,"max_frame_len":99}},"ports":[{P0}]}}"#),
        format!(r#"{{"parser":{{"max_frame_len":70000}},"ports":[{P0}]}}"#),
        format!(r#"{{"default_action":{{"type":"forward","port":3}},"ports":[{P0}]}}"#),
        "not json".to_string(),
        format!(r#"{{"ports":[{P0}],"extra":true}}"#),
    ] {
        assert!(check(&j).is_err(), "should reject {j}");
    }
}

#[test]
fn errors_name_the_offending_item() {
    let e = check(&with_rule(
        r#"{"id":42,"priority":1,"action":{"type":"forward","port":7}}"#,
    ))
    .unwrap_err();
    assert!(e.contains("rule 42") && e.contains("port 7"), "{e}");
}

#[test]
fn round_trips_through_json() {
    let c = switchforge_core::traffic::synthetic_config(8, 10_000_000_000, 64, 5);
    let back = ConfigFile::from_json(&c.to_json_pretty()).unwrap();
    assert_eq!(back, c);
    back.validate().unwrap();
}
