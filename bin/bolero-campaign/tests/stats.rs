//! `stats` end to end, on a campaign root with each kind of property
//! directory: a final report, a run killed mid-way, a property with inputs but
//! no report, and a test that never fuzzed (whose records it drops).

use std::{fs, path::Path, process::Command};

fn report(is_final: bool, end_runs: u64, end_edges: u64) -> String {
    format!(
        r#"{{"schema":3,"engine":"libfuzzer","target":"t","final":{is_final},"seeding":false,
        "verdict":"plateaued","max_time_secs":10,"max_runs":null,"plateau_doublings":2,
        "plateau_min_runs":16384,"stopped_on_plateau":{is_final},"fuzz_runs":{fuzz},
        "quiet_fraction":0.9,"quiet_doublings":3.3219,"last_edge_gain":{{"runs":100,"micros":5}},
        "last_feature_gain":null,"generated":10,"valid":4,"slowest_input_secs":0,
        "start":{{"runs":10,"elapsed_micros":1000,"edges":50,"features":60,"corpus_units":1,
        "corpus_bytes":1,"peak_rss_mb":30}},
        "end":{{"runs":{end_runs},"elapsed_micros":4000000,"edges":{end_edges},"features":70,
        "corpus_units":5,"corpus_bytes":9,"peak_rss_mb":40}},
        "trajectory":{{"columns":["runs","elapsed_micros","edges","features"],
        "rows":[[10,1000,50,60],[110,2000,55,65],[{end_runs},4000000,{end_edges},70]]}}}}"#,
        fuzz = end_runs - 10,
    )
}

fn property(root: &Path, dir: &str, files: &[(&str, &str)]) {
    let dir = root.join(dir);
    fs::create_dir_all(dir.join("corpus")).unwrap();
    fs::create_dir_all(dir.join("artifacts")).unwrap();
    for (name, text) in files {
        fs::write(dir.join(name), text).unwrap();
    }
}

#[test]
fn a_row_per_fuzzed_property() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    property(
        r,
        "bin/done",
        &[
            ("report.json", &report(true, 20_010, 55)),
            ("id", "my-bin\tm::done\n"),
            ("budget", "10\tknown\n"),
            ("minimized", "9\t3\t1\n"),
        ],
    );
    property(
        r,
        "bin/killed",
        &[
            ("report.json", &report(false, 1_010, 55)),
            ("artifacts/crash-1", "x"),
            ("artifacts/slow-unit-2", "x"),
        ],
    );
    property(
        r,
        "bin/guest",
        &[("corpus/input", "x"), ("stderr.log", "fuzzing\n")],
    );
    property(r, "bin/plain", &[("id", "my-bin\tm::plain\n")]);
    // A record from this version's wrapper, beside the earlier campaign's
    // files of `done`.
    property(
        r,
        "bin/recorded",
        &[
            ("report.json", &report(true, 20_010, 55)),
            (
                "record.json",
                r#"{"schema":1,"binary":"my-bin","test":"m::recorded","runner":"nextest","engine":"libfuzzer","budget":{"seconds":40,"reason":"new"},"exit":{"code":0},"merge":{"outcome":"merged","before":8,"after":2,"seconds":3}}"#,
            ),
        ],
    );

    // A merge that failed, and left the corpus as the run did.
    property(
        r,
        "bin/unmerged",
        &[
            ("report.json", &report(true, 20_010, 55)),
            (
                "record.json",
                r#"{"schema":1,"binary":"my-bin","test":"m::unmerged","runner":"nextest","engine":"libfuzzer","budget":{"seconds":40,"reason":"new"},"exit":{"code":0},"merge":{"outcome":"kept","reason":"the merge exited with 101"}}"#,
            ),
        ],
    );

    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["stats".as_ref(), r.as_os_str()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(summary.starts_with("5 properties fuzzed\n"), "{summary}");
    assert!(summary.contains("  merge-kept  1\n"), "{summary}");
    assert!(
        summary.contains("the merge failed and left the corpus whole")
            && summary.contains(": the merge exited with 101  my-bin m::unmerged\n"),
        "{summary}"
    );
    assert!(
        summary.contains("2 quiet doublings after 16384 executions"),
        "{summary}"
    );
    assert!(summary.contains("  finding     1\n"), "{summary}");
    assert!(summary.contains("  no-report   1\n"), "{summary}");
    assert!(summary.contains("  unfinished  1\n"), "{summary}");
    assert!(
        summary.contains("merged      2: 17 inputs to 5 in 4 s"),
        "{summary}"
    );

    let jsonl = fs::read_to_string(r.join("stats.jsonl")).unwrap();
    let rows: Vec<&str> = jsonl.lines().collect();
    assert_eq!(rows.len(), 5);
    // Sorted by binary, then test; the keys in their fixed order.
    assert_eq!(
        rows[0],
        r#"{"binary":"bin","test":"guest","budget_s":null,"budget_reason":null,"merged_from":null,"merged_to":null,"merge_s":null,"merge_kept":null,"artifacts":0,"source":"none","verdict":null,"quiet_doublings":null,"stopped_on_plateau":false,"execs":null,"fuzz_execs":null,"exec_per_sec":null,"seconds":null,"edges_start":null,"edges_end":null,"edge_gain":null,"last_edge_exec":null,"late_jump":0,"features_start":null,"features_end":null,"valid_pct":null,"corpus":null,"slowest_unit_s":null,"peak_rss_mb":null,"classes":["no-report"]}"#
    );
    assert!(
        rows[1].starts_with(r#"{"binary":"bin","test":"killed","#),
        "{}",
        rows[1]
    );
    assert!(
        rows[1].contains(r#""artifacts":1,"source":"checkpoint","verdict":null,"#),
        "{}",
        rows[1]
    );
    assert!(
        rows[1].ends_with(r#""classes":["finding","unfinished","low-valid"]}"#),
        "{}",
        rows[1]
    );
    assert_eq!(
        rows[2],
        r#"{"binary":"my-bin","test":"m::done","budget_s":10,"budget_reason":"known","merged_from":9,"merged_to":3,"merge_s":1,"merge_kept":null,"artifacts":0,"source":"report","verdict":"plateaued","quiet_doublings":3.32,"stopped_on_plateau":true,"execs":20010,"fuzz_execs":20000,"exec_per_sec":5002.5,"seconds":4,"edges_start":50,"edges_end":55,"edge_gain":5,"last_edge_exec":100,"late_jump":0,"features_start":60,"features_end":70,"valid_pct":40,"corpus":5,"slowest_unit_s":0,"peak_rss_mb":40,"classes":["low-valid"]}"#
    );

    let tsv = fs::read_to_string(r.join("stats.tsv")).unwrap();
    let header = tsv.lines().next().unwrap();
    assert!(
        header.starts_with("binary\ttest\tsource\tverdict\tclasses\t"),
        "{header}"
    );
    assert_eq!(tsv.lines().count(), 6);
    assert!(
        rows[3].starts_with(r#"{"binary":"my-bin","test":"m::recorded","budget_s":40,"budget_reason":"new","merged_from":8,"merged_to":2,"merge_s":3,"#),
        "{}",
        rows[3]
    );

    assert!(
        rows[4].contains(r#""merge_s":null,"merge_kept":"the merge exited with 101","#)
            && rows[4].ends_with(r#""classes":["merge-kept","low-valid"]}"#),
        "{}",
        rows[4]
    );

    // The idle property's records went, with its directory; the rest stay.
    assert!(!r.join("bin/plain").exists());
    assert!(r.join("bin/guest/stderr.log").exists());
    assert!(r.join("bin/done/id").exists());
    // Its failure is listed; its slow input is not.
    let failed = summary.split("inputs that failed").nth(1).expect(&summary);
    assert!(
        failed.contains("bin/killed/artifacts/crash-1\n"),
        "{summary}"
    );
    assert!(!failed.contains("slow-unit-"), "{summary}");
}

#[test]
fn a_root_without_fuzzed_properties_is_an_error() {
    let root = tempfile::tempdir().unwrap();
    property(root.path(), "bin/plain", &[]);
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["stats".as_ref(), root.path().as_os_str()])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
}
