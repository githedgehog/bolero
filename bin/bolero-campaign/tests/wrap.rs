//! `wrap` end to end, with a shell script standing in for a property built
//! with libFuzzer: it reads `BOLERO_LIBFUZZER_ARGS` as bolero would.

use std::{fs, path::Path, process::Command};

/// Fuzzing adds three inputs to the corpus and writes a report. `FAKE_EXIT`
/// sets the exit code. `FAKE_CRASH` names the failure artifact.
///
/// A merge keeps one input. Set `FAKE_MERGE` to `fail` for a nonzero exit,
/// `crash` for a failure artifact or `again` for a successful retry.
const PROPERTY: &str = r#"
set -eu
set -- $BOLERO_LIBFUZZER_ARGS
for last; do :; done
case " $BOLERO_LIBFUZZER_ARGS " in
*" -merge=1 "*)
    merged=$(echo "$BOLERO_LIBFUZZER_ARGS" | awk '{ print $(NF-1) }')
    echo "MERGE-OUTER: 3 files, 0 in the initial corpus"
    if [ "${FAKE_MERGE:-}" = fail ]; then exit 1; fi
    cp "$last/a" "$merged/"
    if [ "${FAKE_MERGE:-}" = crash ]; then
        cp "$last/b" "$last/../merge.artifacts/crash-b"
    fi
    if [ "${FAKE_MERGE:-}" = again ]; then
        echo "MERGE-OUTER: successful in 2 attempt(s)"
        exit 0
    fi
    echo "MERGE-OUTER: successful in 1 attempt(s)"
    ;;
*)
    echo "args: $BOLERO_LIBFUZZER_ARGS"
    echo "threads: $RUST_TEST_THREADS"
    echo "fuzzing" >&2
    for f in a b c; do echo "$f" > "$last/$f"; done
    if [ -n "${FAKE_CRASH:-}" ]; then echo x > "$last/../artifacts/$FAKE_CRASH"; fi
    echo '{"final":true}' > "$BOLERO_REPORT"
    exit "${FAKE_EXIT:-0}"
    ;;
esac
"#;

fn wrap(root: &Path, extra: &[(&str, &str)]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["wrap", "--", "sh", "-c", PROPERTY])
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("NEXTEST_BINARY_ID", "my-crate::fuzz")
        .env("NEXTEST_TEST_NAME", "m::prop")
        .env("BOLERO_CAMPAIGN_ROOT", root)
        .env("BOLERO_CAMPAIGN_SECONDS", "7")
        .env("BOLERO_CAMPAIGN_LIBFUZZER_FLAGS", "-max_len=64")
        .envs(extra.iter().copied())
        .output()
        .expect("runs")
}

fn record(dir: &Path) -> serde_json::Value {
    serde_json::from_str(&read(dir.join("record.json"))).unwrap()
}

fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path.as_ref()).unwrap_or_else(|e| panic!("{}: {e}", path.as_ref().display()))
}

#[test]
fn a_passing_run_leaves_its_records_and_a_merged_corpus() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[]);
    assert!(out.status.success(), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    let stdout = read(dir.join("stdout.log"));
    assert_eq!(String::from_utf8_lossy(&out.stdout), stdout);
    assert!(
        stdout.contains(&format!(
            "args: -max_len=64 -timeout=240 -max_total_time=7 -artifact_prefix={0}/artifacts/ {0}/corpus",
            dir.display()
        )),
        "{stdout}"
    );
    assert!(stdout.contains("threads: 1"), "{stdout}");
    assert_eq!(read(dir.join("stderr.log")), "fuzzing\n");
    let r = record(&dir);
    assert_eq!(r["schema"], 1);
    assert_eq!(r["binary"], "my-crate::fuzz");
    assert_eq!(r["test"], "m::prop");
    assert_eq!(r["runner"], "nextest");
    assert_eq!(r["engine"], "libfuzzer");
    assert_eq!(
        r["budget"],
        serde_json::json!({"seconds": 7, "reason": "uniform"})
    );
    assert_eq!(r["exit"], serde_json::json!({"code": 0}));
    assert_eq!(read(dir.join("report.json")), "{\"final\":true}\n");
    assert!(read(dir.join("merge.log")).contains("MERGE-OUTER: successful"));
    assert_eq!(r["merge"]["outcome"], "merged");
    assert_eq!(
        (&r["merge"]["before"], &r["merge"]["after"]),
        (&3.into(), &1.into())
    );
    assert!(!dir.join("record.json.partial").exists());
    let corpus: Vec<_> = fs::read_dir(dir.join("corpus")).unwrap().collect();
    assert_eq!(corpus.len(), 1);
    assert!(!dir.join("corpus.merged").exists());
    assert!(dir.join("artifacts").is_dir());
}

#[test]
fn a_failing_run_exits_as_it_did_and_is_not_merged() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[("FAKE_EXIT", "3")]);
    assert_eq!(out.status.code(), Some(3));
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert!(!dir.join("merge.log").exists());
    assert_eq!(fs::read_dir(dir.join("corpus")).unwrap().count(), 3);
    let r = record(&dir);
    assert_eq!(r["exit"], serde_json::json!({"code": 3}));
    assert_eq!(r["merge"], serde_json::Value::Null);
}

#[test]
fn a_failed_merge_keeps_the_corpus() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[("FAKE_MERGE", "fail")]);
    assert!(out.status.success(), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert_eq!(fs::read_dir(dir.join("corpus")).unwrap().count(), 3);
    assert_eq!(
        record(&dir)["merge"],
        serde_json::json!({"outcome": "kept", "reason": "the merge exited with 1"})
    );
    assert!(!dir.join("corpus.merged").exists());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("could not minimize the corpus of m::prop"),
        "{stderr}"
    );
}

#[test]
fn no_merge_when_it_is_switched_off() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[("BOLERO_CAMPAIGN_MERGE_SECONDS", "0")]);
    assert!(out.status.success(), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert!(!dir.join("merge.log").exists());
}

#[test]
fn the_last_runs_records_go_and_the_corpus_stays() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("my-crate__fuzz/m__prop");
    fs::create_dir_all(dir.join("corpus")).unwrap();
    fs::write(dir.join("corpus/old"), "old").unwrap();
    fs::write(dir.join("merge.log"), "stale").unwrap();
    fs::write(dir.join("report.json.7-0.partial"), "stale").unwrap();
    let out = wrap(
        root.path(),
        &[("FAKE_EXIT", "1"), ("BOLERO_CAMPAIGN_MERGE_SECONDS", "0")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(dir.join("corpus/old").exists());
    assert!(!dir.join("merge.log").exists());
    assert!(!dir.join("report.json.7-0.partial").exists());
    assert_eq!(record(&dir)["exit"], serde_json::json!({"code": 1}));
}

#[test]
fn calibration_sets_the_budget() {
    let root = tempfile::tempdir().unwrap();
    // The previous campaign has no row for this property.
    let index = root.path().join("stats.jsonl");
    fs::write(
        &index,
        "{\"binary\":\"my-crate::fuzz\",\"test\":\"other\",\"classes\":[]}\n",
    )
    .unwrap();
    let out = wrap(
        root.path(),
        &[
            ("BOLERO_CAMPAIGN_CALIBRATED", index.to_str().unwrap()),
            ("BOLERO_CAMPAIGN_NEW_FACTOR", "4"),
            ("BOLERO_CAMPAIGN_MERGE_SECONDS", "0"),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert_eq!(
        record(&dir)["budget"],
        serde_json::json!({"seconds": 28, "reason": "new"})
    );
    assert!(read(dir.join("stdout.log")).contains("-max_total_time=28"));
}

#[test]
fn without_a_runner_it_refuses() {
    let root = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["wrap", "--", "true"])
        .env_clear()
        .env("BOLERO_CAMPAIGN_ROOT", root.path())
        .env("BOLERO_CAMPAIGN_SECONDS", "7")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("NEXTEST_BINARY_ID"));
}

/// Even without `list`, reject tests that would share a corpus in one campaign.
#[test]
fn a_directory_belongs_to_one_test_in_a_campaign() {
    let root = tempfile::tempdir().unwrap();
    let other = [("NEXTEST_TEST_NAME", "m__prop")];
    start(root.path());
    assert!(wrap(root.path(), &[]).status.success());
    let out = wrap(root.path(), &other);
    assert!(!out.status.success(), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("would share the directory"), "{error}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert_eq!(record(&dir)["test"], "m::prop");
    // A renamed test can reuse its corpus in a later campaign.
    start(root.path());
    assert!(wrap(root.path(), &other).status.success());
}

/// Simulate an interruption between the two renames.
#[test]
fn a_corpus_set_aside_by_an_interrupted_merge_comes_back() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("my-crate__fuzz/m__prop");
    fs::create_dir_all(dir.join("corpus.old")).unwrap();
    fs::write(dir.join("corpus.old/kept"), "x").unwrap();
    let out = wrap(root.path(), &[("FAKE_MERGE", "fail")]);
    assert!(out.status.success(), "{out:?}");
    assert!(dir.join("corpus/kept").exists());
    assert!(!dir.join("corpus.old").exists());
}

fn start(root: &Path) {
    let status = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("start")
        .arg(root)
        .status()
        .unwrap();
    assert!(status.success());
}

/// Distinguish findings from this campaign from older artifacts.
#[test]
fn a_finding_is_an_artifact_that_the_campaign_wrote() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let dir = r.join("my-crate__fuzz/m__prop");
    let findings = |env: &[(&str, &str)]| {
        wrap(r, env);
        record(&dir)["findings"].clone()
    };
    let crash = |name| [("FAKE_EXIT", "77"), ("FAKE_CRASH", name)];
    start(r);
    assert_eq!(findings(&crash("crash-1")), serde_json::json!(["crash-1"]));
    // Retries retain earlier findings from the same campaign.
    assert_eq!(findings(&[]), serde_json::json!(["crash-1"]));
    assert_eq!(
        findings(&crash("crash-2")),
        serde_json::json!(["crash-1", "crash-2"])
    );
    // The next campaign counts only artifacts it creates or overwrites.
    start(r);
    assert_eq!(findings(&[("FAKE_EXIT", "101")]), serde_json::json!([]));
    start(r);
    assert_eq!(findings(&crash("crash-2")), serde_json::json!(["crash-2"]));
    // A read-only artifact with a future timestamp must not block the next run.
    let old = dir.join("artifacts/crash-1");
    let ahead = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    fs::File::options()
        .append(true)
        .open(&old)
        .unwrap()
        .set_modified(ahead)
        .unwrap();
    fs::set_permissions(&old, std::os::unix::fs::PermissionsExt::from_mode(0o444)).unwrap();
    start(r);
    assert_eq!(findings(&[]), serde_json::json!([]));
    assert!(fs::metadata(&old).unwrap().modified().unwrap() < ahead);
}

/// libFuzzer can skip a crashing input and still report success.
#[test]
fn an_input_that_a_merge_crashes_on_is_kept() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[("FAKE_MERGE", "crash")]);
    assert!(out.status.success(), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert_eq!(fs::read_dir(dir.join("corpus")).unwrap().count(), 3);
    assert!(dir.join("merge.artifacts/crash-b").exists());
    let reason = record(&dir)["merge"]["reason"].to_string();
    assert!(reason.contains("an input failed"), "{reason}");
    // Preserve the original corpus even when a retry leaves no crash artifact.
    assert!(wrap(root.path(), &[("FAKE_MERGE", "again")])
        .status
        .success());
    assert_eq!(fs::read_dir(dir.join("corpus")).unwrap().count(), 3);
    let reason = record(&dir)["merge"]["reason"].to_string();
    assert!(reason.contains("start again"), "{reason}");
    // The next merge starts afresh.
    assert!(wrap(root.path(), &[]).status.success());
    assert!(!dir.join("merge.artifacts").exists());
}

/// A supervisor might signal only the wrapper.
#[test]
fn a_signal_to_the_wrapper_alone_stops_the_command() {
    use std::time::{Duration, Instant};
    let root = tempfile::tempdir().unwrap();
    let mut wrapper = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .args(["wrap", "--", "sleep", "60"])
        .env("NEXTEST_BINARY_ID", "b")
        .env("NEXTEST_TEST_NAME", "t")
        .env("BOLERO_CAMPAIGN_ROOT", root.path())
        .env("BOLERO_CAMPAIGN_SECONDS", "7")
        .spawn()
        .unwrap();
    let started = Instant::now();
    while !root.path().join("b/t/stdout.log").exists() {
        assert!(started.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(10));
    }
    unsafe { libc::kill(wrapper.id() as i32, libc::SIGTERM) };
    assert_eq!(wrapper.wait().unwrap().code(), Some(143));
    assert!(started.elapsed() < Duration::from_secs(30));
    let exit = record(&root.path().join("b/t"))["exit"].clone();
    assert_eq!(exit, serde_json::json!({"signal": 15}));
}

#[test]
fn a_mistake_leaves_the_last_runs_records() {
    let root = tempfile::tempdir().unwrap();
    assert!(wrap(root.path(), &[]).status.success());
    let missing = [
        ("BOLERO_CAMPAIGN_CALIBRATED", "/none/stats.jsonl"),
        ("BOLERO_CAMPAIGN_NEW_FACTOR", "4"),
    ];
    let out = wrap(root.path(), &missing);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert!(dir.join("report.json").exists() && dir.join("merge.log").exists());
}
