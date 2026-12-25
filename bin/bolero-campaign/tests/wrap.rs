//! `wrap` end to end, with a shell script standing in for a property built
//! with libFuzzer: it reads `BOLERO_LIBFUZZER_ARGS` as bolero would.

use std::{fs, path::Path, process::Command};

/// Fuzzing adds three inputs to the corpus (the last argument) and writes a
/// report.  `FAKE_EXIT` sets its exit code.
const PROPERTY: &str = r#"
set -eu
set -- $BOLERO_LIBFUZZER_ARGS
for last; do :; done
echo "args: $BOLERO_LIBFUZZER_ARGS"
echo "threads: $RUST_TEST_THREADS"
echo "fuzzing" >&2
for f in a b c; do echo "$f" > "$last/$f"; done
echo '{"final":true}' > "$BOLERO_REPORT"
exit "${FAKE_EXIT:-0}"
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
fn a_passing_run_leaves_its_records_and_its_corpus() {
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
    assert!(!dir.join("record.json.partial").exists());
    let corpus: Vec<_> = fs::read_dir(dir.join("corpus")).unwrap().collect();
    assert_eq!(corpus.len(), 3);
    assert!(dir.join("artifacts").is_dir());
}

#[test]
fn a_failing_run_exits_as_it_did() {
    let root = tempfile::tempdir().unwrap();
    let out = wrap(root.path(), &[("FAKE_EXIT", "3")]);
    assert_eq!(out.status.code(), Some(3));
    let dir = root.path().join("my-crate__fuzz/m__prop");
    assert_eq!(fs::read_dir(dir.join("corpus")).unwrap().count(), 3);
    let r = record(&dir);
    assert_eq!(r["exit"], serde_json::json!({"code": 3}));
}

#[test]
fn the_last_runs_records_go_and_the_corpus_stays() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("my-crate__fuzz/m__prop");
    fs::create_dir_all(dir.join("corpus")).unwrap();
    fs::write(dir.join("corpus/old"), "old").unwrap();
    fs::write(dir.join("report.json.7-0.partial"), "stale").unwrap();
    let out = wrap(root.path(), &[("FAKE_EXIT", "1")]);
    assert_eq!(out.status.code(), Some(1));
    assert!(dir.join("corpus/old").exists());
    assert!(!dir.join("report.json.7-0.partial").exists());
    assert_eq!(record(&dir)["exit"], serde_json::json!({"code": 1}));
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

/// Reject a second test that would reuse the first test's directory.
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

fn start(root: &Path) {
    let status = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("start")
        .arg(root)
        .status()
        .unwrap();
    assert!(status.success());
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
