//! End-to-end tests of the `switchforge` binary.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_switchforge"))
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().expect("binary runs")
}

fn ok(args: &[&str]) -> String {
    let o = run(args);
    assert!(
        o.status.success(),
        "switchforge {args:?} failed:\n{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8(o.stdout).unwrap()
}

fn fails(args: &[&str]) -> String {
    let o = run(args);
    assert!(!o.status.success(), "switchforge {args:?} should fail");
    String::from_utf8(o.stderr).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("cli-{}-{name}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

#[test]
fn configure_generate_run_and_show_stats() {
    let d = tmp("flow");
    let cfg = d.join("switch.json");
    let wl = d.join("wl.json");
    let trace = d.join("trace.jsonl");
    let stats = d.join("stats.json");

    ok(&[
        "config",
        "init",
        "--ports",
        "4",
        "--synthetic-rules",
        "--queue-packets",
        "16",
        "--out",
        s(&cfg),
    ]);
    fails(&["config", "init", "--ports", "4", "--out", s(&cfg)]); // exists, no --force
    ok(&[
        "config",
        "add-port",
        s(&cfg),
        "--id",
        "7",
        "--bandwidth-bps",
        "1000000000",
        "--queue-packets",
        "8",
    ]);
    ok(&[
        "config",
        "set-port",
        s(&cfg),
        "--id",
        "7",
        "--enabled",
        "false",
    ]);
    ok(&[
        "config",
        "add-rule",
        s(&cfg),
        "--id",
        "50",
        "--priority",
        "900",
        "--ip-proto",
        "6",
        "--dst-port",
        "20-21",
        "--action",
        "drop",
    ]);
    ok(&[
        "config",
        "add-rule",
        s(&cfg),
        "--id",
        "51",
        "--priority",
        "1",
        "--in-ports",
        "0,1",
        "--action",
        "flood:2,3",
    ]);
    // Invalid edits are refused and leave the file untouched.
    let before = std::fs::read(&cfg).unwrap();
    assert!(fails(&[
        "config",
        "add-rule",
        s(&cfg),
        "--id",
        "52",
        "--priority",
        "1",
        "--action",
        "forward:12"
    ])
    .contains("not configured"));
    assert!(fails(&[
        "config",
        "add-rule",
        s(&cfg),
        "--id",
        "50",
        "--priority",
        "1",
        "--action",
        "drop"
    ])
    .contains("already exists"));
    assert!(fails(&[
        "config",
        "add-rule",
        s(&cfg),
        "--id",
        "53",
        "--priority",
        "1",
        "--dst-ip",
        "10.0.0.1/8",
        "--action",
        "drop"
    ])
    .contains("host bits"));
    assert!(fails(&["config", "remove-port", s(&cfg), "--id", "3"]).contains("refusing to save"));
    assert_eq!(std::fs::read(&cfg).unwrap(), before);
    ok(&["config", "remove-rule", s(&cfg), "--id", "51"]);
    ok(&["config", "set-default", s(&cfg), "--action", "flood"]);
    let shown = ok(&["config", "show", s(&cfg)]);
    assert!(
        shown.contains("DISABLED") && shown.contains("id     50"),
        "{shown}"
    );
    ok(&["config", "validate", s(&cfg)]);

    ok(&[
        "workload",
        "generate",
        "--config",
        s(&cfg),
        "--pattern",
        "incast",
        "--packets",
        "5000",
        "--load-percent",
        "60",
        "--out",
        s(&wl),
    ]);
    ok(&["workload", "validate", s(&wl), "--config", s(&cfg)]);

    let table = ok(&[
        "run",
        "--config",
        s(&cfg),
        "--workload",
        s(&wl),
        "--trace",
        s(&trace),
        "--stats-out",
        s(&stats),
    ]);
    assert!(table.contains("queue_full"), "{table}");
    let lines = std::fs::read_to_string(&trace).unwrap();
    assert!(lines.lines().count() > 5000);
    for l in lines.lines().take(100) {
        let v: serde_json::Value = serde_json::from_str(l).unwrap();
        assert!(v.get("event").is_some() && v.get("t").is_some());
    }
    let again = ok(&["stats", s(&stats)]);
    assert_eq!(again, table);
    let json = ok(&["stats", s(&stats), "--json"]);
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["packets"], 5000);

    // Same inputs, same outputs.
    let trace2 = d.join("trace2.jsonl");
    ok(&[
        "run",
        "--config",
        s(&cfg),
        "--workload",
        s(&wl),
        "--trace",
        s(&trace2),
    ]);
    assert_eq!(
        std::fs::read(&trace).unwrap(),
        std::fs::read(&trace2).unwrap()
    );
}

#[test]
fn bundled_examples_run() {
    let r = repo();
    let cfg = r.join("examples/basic-4port.json");
    let wl = r.join("examples/basic-workload.json");
    ok(&["config", "validate", s(&cfg)]);
    let out = ok(&["run", "--config", s(&cfg), "--workload", s(&wl)]);
    for k in [
        "malformed:ipv4_bad_checksum",
        "malformed:frame_too_short",
        "malformed:unsupported_ethertype",
        "rule_drop",
        "no_matching_rule",
        "queue_full",
    ] {
        assert!(out.contains(k), "missing {k} in\n{out}");
    }
}

#[test]
fn bad_inputs_fail_cleanly() {
    let d = tmp("bad");
    let junk = d.join("junk.json");
    std::fs::write(&junk, "{ not json").unwrap();
    assert!(fails(&["config", "validate", s(&junk)]).contains("invalid configuration JSON"));
    assert!(fails(&["config", "validate", s(&d.join("missing.json"))]).contains("cannot read"));
    let r = repo();
    assert!(fails(&[
        "run",
        "--config",
        s(&r.join("examples/basic-4port.json")),
        "--workload",
        s(&junk)
    ])
    .contains("invalid workload JSON"));
    let o = run(&["stats", s(&junk)]);
    assert!(!o.status.success());
}

#[test]
fn bench_smoke() {
    let d = tmp("bench");
    let md = d.join("b.md");
    let js = d.join("b.json");
    ok(&[
        "bench",
        "--packets",
        "2000",
        "--repeats",
        "2",
        "--scenario",
        "incast",
        "--out-md",
        s(&md),
        "--out-json",
        s(&js),
    ]);
    let text = std::fs::read_to_string(&md).unwrap();
    assert!(
        text.contains("incast-16p") && text.contains("| yes | ok |"),
        "{text}"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&js).unwrap()).unwrap();
    assert_eq!(v["results"][0]["deterministic"], true);
}
