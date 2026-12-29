//! Exercise `stats` with a final report, a checkpoint, inputs without a report
//! and a passing test that left no evidence of fuzzing.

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
            (
                "record.json",
                r#"{"schema":1,"binary":"my-bin","test":"m::done","runner":"nextest","engine":"libfuzzer","budget":{"seconds":10,"reason":"known"},"exit":{"code":0},"merge":{"outcome":"merged","before":9,"after":3,"seconds":1}}"#,
            ),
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
    let plain = record("now", "m::plain", 0, &[]);
    property(r, "bin/plain", &[("record.json", &plain)]);
    // A failed merge preserves the original corpus.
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
    assert!(summary.starts_with("4 properties fuzzed\n"), "{summary}");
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
        summary.contains("merged      1: 9 inputs to 3 in 1 s"),
        "{summary}"
    );

    let jsonl = fs::read_to_string(r.join("stats.jsonl")).unwrap();
    let rows: Vec<&str> = jsonl.lines().collect();
    assert_eq!(rows.len(), 4);
    // Sorted by binary, then test; the keys in their fixed order.
    assert_eq!(
        rows[0],
        r#"{"binary":"bin","test":"guest","budget_s":null,"budget_reason":null,"merged_from":null,"merged_to":null,"merge_s":null,"merge_kept":null,"artifacts":0,"source":"none","verdict":null,"quiet_doublings":null,"stopped_on_plateau":false,"execs":null,"fuzz_execs":null,"exec_per_sec":null,"seconds":null,"edges_start":null,"edges_end":null,"edge_gain":null,"last_edge_exec":null,"late_jump":0,"features_start":null,"features_end":null,"valid_pct":null,"corpus":null,"slowest_unit_s":null,"peak_rss_mb":null,"earlier":false,"classes":["no-report"]}"#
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
        r#"{"binary":"my-bin","test":"m::done","budget_s":10,"budget_reason":"known","merged_from":9,"merged_to":3,"merge_s":1,"merge_kept":null,"artifacts":0,"source":"report","verdict":"plateaued","quiet_doublings":3.32,"stopped_on_plateau":true,"execs":20010,"fuzz_execs":20000,"exec_per_sec":5002.5,"seconds":4,"edges_start":50,"edges_end":55,"edge_gain":5,"last_edge_exec":100,"late_jump":0,"features_start":60,"features_end":70,"valid_pct":40,"corpus":5,"slowest_unit_s":0,"peak_rss_mb":40,"earlier":false,"classes":["low-valid"]}"#
    );

    let tsv = fs::read_to_string(r.join("stats.tsv")).unwrap();
    let header = tsv.lines().next().unwrap();
    assert!(
        header.starts_with("binary\ttest\tsource\tverdict\tclasses\t"),
        "{header}"
    );
    assert_eq!(tsv.lines().count(), 5);
    assert!(
        rows[3].contains(r#""merge_s":null,"merge_kept":"the merge exited with 101","#)
            && rows[3].ends_with(r#""classes":["merge-kept","low-valid"]}"#),
        "{}",
        rows[3]
    );

    // Nothing in the properties' directories changed.
    assert!(r.join("bin/plain/record.json").exists());
    assert!(r.join("bin/plain/corpus").exists());
    assert!(r.join("bin/guest/stderr.log").exists());
    assert!(r.join("bin/done/record.json").exists());
    // Exclude slow inputs from findings.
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

fn stats(root: &Path) -> (String, Vec<serde_json::Value>) {
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["stats".as_ref(), root.as_os_str()])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let rows = fs::read_to_string(root.join("stats.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    (String::from_utf8(out.stdout).unwrap(), rows)
}

fn record(campaign: &str, test: &str, exit: i32, before: &[&str]) -> String {
    serde_json::json!({
        "schema": 1, "campaign": campaign, "binary": "b", "test": test,
        "artifacts_before": before, "exit": {"code": exit},
    })
    .to_string()
}

/// [`record`], of a run that wrote the artifacts `findings`.
fn found(campaign: &str, test: &str, exit: i32, before: &[&str], findings: &[&str]) -> String {
    let mut r: serde_json::Value =
        serde_json::from_str(&record(campaign, test, exit, before)).unwrap();
    r["findings"] = serde_json::json!(findings);
    r.to_string()
}

/// An input that fails only in the merge leaves a passing run, whose row would
/// clear an earlier finding from the calibration.
#[test]
fn an_input_that_failed_in_the_merge_is_a_finding() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    fs::write(r.join(".started"), "now\n").unwrap();
    let done = report(true, 20_010, 55);
    let run = |test: &str, merge: serde_json::Value, files: &[&str]| {
        let mut record: serde_json::Value =
            serde_json::from_str(&record("now", test, 0, &[])).unwrap();
        record["merge"] = merge;
        let dir = format!("b/{test}");
        fs::create_dir_all(r.join(&dir).join("merge.artifacts")).unwrap();
        let record = record.to_string();
        let mut all = vec![("report.json", done.as_str()), ("record.json", &record)];
        all.extend(files.iter().map(|&file| (file, "x")));
        property(r, &dir, &all);
    };
    let kept = serde_json::json!({"outcome": "kept", "reason": "why"});
    run("crashed", kept.clone(), &["merge.artifacts/crash-1"]);
    run("slow", kept.clone(), &["merge.artifacts/slow-unit-1"]);
    // Ran out of time, say.
    run("stopped", kept, &[]);
    // From an earlier run, as this one was not merged.
    run(
        "unmerged",
        serde_json::Value::Null,
        &["merge.artifacts/crash-1"],
    );

    let (summary, rows) = stats(r);
    let found: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row["test"].as_str().unwrap(),
                row["artifacts"].as_u64().unwrap(),
                row["classes"]
                    .as_array()
                    .unwrap()
                    .contains(&"finding".into()),
            )
        })
        .collect();
    assert_eq!(
        found,
        [
            ("crashed", 1, true),
            ("slow", 0, false),
            ("stopped", 0, false),
            ("unmerged", 0, false)
        ]
    );
    let failed = summary.split("inputs that failed").nth(1).expect(&summary);
    assert!(
        failed.contains("b/crashed/merge.artifacts/crash-1\n"),
        "{summary}"
    );
    assert_eq!(failed.matches("merge.artifacts").count(), 1, "{summary}");
}

/// Attribute each row and artifact to the correct campaign.
#[test]
fn only_this_campaigns_results_count() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    fs::write(r.join(".started"), "now\n").unwrap();
    let done = report(true, 20_010, 55);
    let crash = ("artifacts/crash-1", "x");
    let run = |dir: &str, record: &str, files: &[(&str, &str)]| {
        let mut all = vec![("report.json", done.as_str()), ("record.json", record)];
        all.extend(files);
        property(r, dir, &all);
    };
    run(
        "b/fixed",
        &record("now", "fixed", 0, &["crash-1"]),
        &[crash],
    );
    run("b/new", &record("now", "new", 77, &[]), &[crash]);
    run(
        "b/still",
        &found("now", "still", 77, &["crash-1"], &["crash-1"]),
        &[crash],
    );
    // The latest failure produced no new finding.
    run(
        "b/setup",
        &found("now", "setup", 101, &["crash-1"], &[]),
        &[crash],
    );
    run(
        "b/unreached",
        &record("before", "unreached", 77, &[]),
        &[crash],
    );

    let (summary, rows) = stats(r);
    assert!(summary.starts_with("4 properties fuzzed\n"), "{summary}");
    assert!(
        summary.contains("not reached this campaign: 1,"),
        "{summary}"
    );
    assert!(summary.contains("  finding     2\n"), "{summary}");
    assert!(!summary.contains("b/fixed/artifacts"), "{summary}");
    assert!(!summary.contains("b/unreached/artifacts"), "{summary}");
    let found: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row["test"].as_str().unwrap(),
                row["earlier"].as_bool().unwrap(),
                row["classes"]
                    .as_array()
                    .unwrap()
                    .contains(&"finding".into()),
            )
        })
        .collect();
    // The unreached property keeps its row, for the next calibration.
    assert_eq!(
        found,
        [
            ("fixed", false, false),
            ("new", false, true),
            ("setup", false, false),
            ("still", false, true),
            ("unreached", true, true),
        ]
    );
}

/// A test that failed before it fuzzed is reported, and its log kept.
#[test]
fn a_test_that_failed_in_setup_is_not_lost() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    property(
        r,
        "b/setup",
        &[
            ("record.json", &record("now", "setup", 101, &[])),
            ("stderr.log", "panicked\n"),
        ],
    );
    let (summary, rows) = stats(r);
    assert!(summary.starts_with("0 properties fuzzed\n"), "{summary}");
    assert!(summary.contains("exit code 101  b setup\n"), "{summary}");
    assert_eq!(rows[0]["classes"], serde_json::json!(["failed"]));
    assert!(r.join("b/setup/stderr.log").exists());
}

/// The wrapper writes its record first; a corpus may be from a cache.
#[test]
fn a_test_that_never_ended_did_not_fuzz_but_is_not_lost() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let record = r#"{"schema":1,"binary":"b","test":"hung","exit":null}"#;
    property(
        r,
        "b/hung",
        &[("record.json", record), ("corpus/input", "x")],
    );
    let (summary, rows) = stats(r);
    assert!(summary.starts_with("0 properties fuzzed\n"), "{summary}");
    assert_eq!(rows[0]["classes"], serde_json::json!(["unfinished"]));
}

fn calibrate(root: &Path, file: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["calibrate".as_ref(), root.as_os_str(), file.as_os_str()])
        .output()
        .unwrap()
}

/// A CI cache may restore corpora and calibration without records. Preserve
/// calibration for properties the campaign never reached.
#[test]
fn calibration_keeps_what_a_campaign_did_not_learn() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let file = r.join("calibration/all.jsonl");
    let done = report(true, 20_010, 55);
    fs::write(r.join(".started"), "now\n").unwrap();
    fs::write(
        r.join(".tests"),
        "# campaign now\nb/ran\nb/unreached\nb/hung\nb/fresh\nb/stopped\nb/replayed\nb/broken\nb/silent\nb/garbled\n",
    )
    .unwrap();
    property(
        r,
        "calibration",
        &[(
            "all.jsonl",
            r#"{"binary":"b","test":"ran","classes":["finding"]}
{"binary":"b","test":"unreached","classes":["finding"]}
{"binary":"b","test":"hung","classes":["finding"]}
{"binary":"b","test":"stopped","classes":["finding"]}
{"binary":"b","test":"replayed","classes":["finding"]}
{"binary":"b","test":"broken","classes":[]}
{"binary":"b","test":"silent","classes":["finding"]}
{"binary":"b","test":"garbled","classes":["finding"]}
{"binary":"b","test":"deleted","classes":[]}
"#,
        )],
    );
    let hung = |test: &str| {
        serde_json::json!({"schema": 1, "campaign": "now", "binary": "b", "test": test}).to_string()
    };
    property(r, "b/unreached", &[("corpus/input", "x")]);
    property(r, "b/hung", &[("record.json", &hung("hung"))]);
    property(r, "b/fresh", &[("record.json", &hung("fresh"))]);

    let before = fs::read_to_string(&file).unwrap();
    let out = calibrate(r, &file);
    assert!(!out.status.success(), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("no test ran"), "{error}");
    assert_eq!(fs::read_to_string(&file).unwrap(), before);

    property(
        r,
        "b/ran",
        &[
            ("report.json", &done),
            ("record.json", &record("now", "ran", 0, &[])),
        ],
    );
    // Compare an interruption after seed replay, a replay-only pass and a new
    // finding.
    property(
        r,
        "b/stopped",
        &[
            ("report.json", &report(false, 10, 50)),
            ("record.json", &record("now", "stopped", 72, &[])),
        ],
    );
    property(
        r,
        "b/replayed",
        &[
            ("report.json", &report(true, 10, 50)),
            ("record.json", &record("now", "replayed", 0, &[])),
        ],
    );
    property(
        r,
        "b/broken",
        &[
            ("report.json", &report(false, 1_010, 55)),
            ("artifacts/crash-1", "x"),
            (
                "record.json",
                &found("now", "broken", 77, &[], &["crash-1"]),
            ),
        ],
    );
    // Both tests passed without evidence of fuzzing.
    let passed = |test| record("now", test, 0, &[]);
    property(
        r,
        "b/silent",
        &[("corpus/input", "x"), ("record.json", &passed("silent"))],
    );
    property(
        r,
        "b/garbled",
        &[("report.json", "{"), ("record.json", &passed("garbled"))],
    );
    // An incomplete list could discard a result from this campaign.
    let tests = fs::read_to_string(r.join(".tests")).unwrap();
    fs::write(r.join(".tests"), tests.replace("b/ran\n", "")).unwrap();
    let out = calibrate(r, &file);
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(fs::read_to_string(&file).unwrap(), before);
    fs::write(r.join(".tests"), tests).unwrap();

    let out = calibrate(r, &file);
    assert!(out.status.success(), "{out:?}");
    let rows: Vec<serde_json::Value> = fs::read_to_string(&file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let kept: Vec<_> = rows
        .iter()
        .map(|row| {
            (
                row["test"].as_str().unwrap(),
                row["classes"]
                    .as_array()
                    .unwrap()
                    .contains(&"finding".into()),
            )
        })
        .collect();
    // `fresh` never ran, so it stays new.
    assert_eq!(
        kept,
        [
            ("broken", true),
            ("garbled", true),
            ("hung", true),
            ("ran", false),
            ("replayed", true),
            ("silent", true),
            ("stopped", true),
            ("unreached", true),
        ]
    );
    // A relative filename needs no parent directory.
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["calibrate".as_ref(), r.as_os_str(), "here.jsonl".as_ref()])
        .current_dir(r)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(r.join("here.jsonl").exists());
}

/// A malformed report affects only its own counters.
#[test]
fn a_bad_report_does_not_stop_the_rest() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    property(r, "b/bad", &[("report.json", "{"), ("corpus/input", "x")]);
    property(r, "b/binary", &[("corpus/input", "x")]);
    fs::write(r.join("b/binary/report.json"), b"\xff").unwrap();
    property(r, "b/good", &[("report.json", &report(true, 20_010, 55))]);
    let (_, rows) = stats(r);
    assert_eq!(rows[0]["classes"], serde_json::json!(["no-report"]));
    assert_eq!(rows[1]["classes"], serde_json::json!(["no-report"]));
    assert_eq!(rows[2]["verdict"], "plateaued");
}

/// Exclude earlier results and their plateau rule from the summary.
#[test]
fn the_plateau_rule_is_the_latest_campaigns() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    fs::write(r.join(".started"), "now\n").unwrap();
    let record = |campaign, test| {
        format!(
            r#"{{"schema":1,"campaign":"{campaign}","binary":"b","test":"{test}","exit":{{"code":0}}}}"#
        )
    };
    let now = report(true, 20_010, 55);
    let before = now.replace(r#""plateau_doublings":2"#, r#""plateau_doublings":7"#);
    assert_ne!(now, before);
    property(
        r,
        "b/a",
        &[
            ("report.json", &before),
            ("record.json", &record("before", "a")),
        ],
    );
    property(
        r,
        "b/z",
        &[("report.json", &now), ("record.json", &record("now", "z"))],
    );
    let (summary, _) = stats(r);
    assert!(summary.contains("2 quiet doublings"), "{summary}");
}

/// Seed replay alone cannot establish flat coverage.
#[test]
fn only_a_property_that_fuzzed_can_be_flat() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    property(r, "b/a", &[("report.json", &report(true, 10, 50))]);
    property(r, "b/b", &[("report.json", &report(true, 20_010, 50))]);
    let (_, rows) = stats(r);
    let classes = |row: &serde_json::Value| row["classes"].to_string();
    assert!(!classes(&rows[0]).contains("flat") && classes(&rows[0]).contains("replay-only"));
    assert!(classes(&rows[1]).contains("flat"), "{}", rows[1]);
}
