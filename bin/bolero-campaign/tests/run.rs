//! `run` end to end, with a shell script standing in for a test binary with
//! libtest's harness: it lists its tests, and runs one with `--exact`.

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

/// Lists three tests and a benchmark. `m::pass` writes a report and corpus
/// input, `m::fail` fails and `m::skip` is ignored.
const BINARY: &str = r#"#!/bin/sh
set -eu
case "$*" in
"--list --format terse")
    printf 'm::pass: test\nm::fail: test\nm::skip: test\nm::bench: bench\n'
    ;;
"--list --format terse --ignored")
    printf 'm::skip: test\n'
    ;;
"--exact m::pass --nocapture")
    set -- $BOLERO_LIBFUZZER_ARGS
    for last; do :; done
    echo "fuzzing $BOLERO_CAMPAIGN_TEST" >&2
    echo a > "$last/a"
    echo '{"final":true}' > "$BOLERO_REPORT"
    ;;
"--exact m::fail --nocapture")
    echo "failing" >&2
    exit 101
    ;;
*)
    echo "unexpected arguments: $*" >&2
    exit 2
    ;;
esac
"#;

fn binary(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("props-0123456789abcdef");
    fs::write(&path, BINARY).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

#[test]
fn run_fuzzes_each_test_through_wrap() {
    let bin = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("run")
        .arg(r)
        .args(["--jobs", "2", "--"])
        .arg(binary(bin.path()))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("BOLERO_CAMPAIGN_SECONDS", "5")
        .env("BOLERO_CAMPAIGN_MERGE_SECONDS", "0")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    // One test failed.
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(stdout.contains("PASS ["), "{stdout}");
    assert!(stdout.contains("FAIL 101 ["), "{stdout}");
    assert!(
        stdout.contains("2 of 2 tests ran: 1 passed, 1 failed, 0 timed out"),
        "{stdout}"
    );
    // The tests' own output stays in their logs.
    assert!(!stdout.contains("fuzzing"), "{stdout}");

    let id = fs::read_to_string(r.join(".started")).unwrap();
    assert_eq!(
        fs::read_to_string(r.join(".tests")).unwrap(),
        format!("# campaign {id}props/m__pass\nprops/m__fail\nprops/m__skip\n")
    );
    // Each run's record names the campaign, for `prune` and `stats`.
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(r.join("props/m__pass/record.json")).unwrap())
            .unwrap();
    assert_eq!(record["campaign"], id.trim());
    let pass = r.join("props/m__pass");
    assert_eq!(
        fs::read_to_string(pass.join("stderr.log")).unwrap(),
        "fuzzing m::pass\n"
    );
    assert!(pass.join("corpus/a").exists());
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(pass.join("record.json")).unwrap()).unwrap();
    assert_eq!(record["runner"], "libtest");
    assert_eq!(record["binary"], "props");
    assert_eq!(record["test"], "m::pass");
    assert_eq!(record["budget"]["seconds"], 5);
    let failed = r.join("props/m__fail/record.json");
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(failed).unwrap()).unwrap();
    assert_eq!(record["exit"]["code"], 101);
}

#[test]
fn run_needs_the_campaign_settings_first() {
    let bin = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("run")
        .arg(root.path())
        .arg("--")
        .arg(binary(bin.path()))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("BOLERO_CAMPAIGN_SECONDS"));
    // Nothing ran, nothing was listed.
    assert!(!root.path().join(".tests").exists());
}

/// Simulate a harness-free binary that calls Bolero from a helper of `main`.
/// During discovery it prints a target that looks like a libtest test. During
/// fuzzing it rejects libtest arguments and environment settings.
const NO_HARNESS: &str = r#"#!/bin/sh
set -eu
if [ "${CARGO_BOLERO_SELECT:-}" = all ]; then
    printf '\n{"__bolero_target":"v0.5.0","exe":"%s","work_dir":"/w","package_name":"p","is_harnessed":true,"test_name":"fuzz_bytes"}\n' "$0"
    exit 0
fi
if [ $# -ne 0 ] || [ -n "${BOLERO_TEST_NAME:-}" ] || [ "${BOLERO_LIBTEST_HARNESS:-0}" != 0 ]; then
    echo "run as a libtest test: $* ${BOLERO_TEST_NAME:-}" >&2
    exit 2
fi
set -- $BOLERO_LIBFUZZER_ARGS
for last; do :; done
echo "fuzzing $BOLERO_CAMPAIGN_TEST" >&2
echo a > "$last/a"
echo '{"final":true}' > "$BOLERO_REPORT"
"#;

#[test]
fn run_fuzzes_a_binary_without_a_harness_as_one_property() {
    let bin = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let path = bin.path().join("fuzz_bytes-0123456789abcdef");
    fs::write(&path, NO_HARNESS).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("run")
        .arg(r)
        .arg("--")
        .arg(&path)
        .arg(binary(bin.path()))
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        // Inherited names must not reach a binary without a harness.
        .env("BOLERO_TEST_NAME", "inherited")
        .env("BOLERO_CAMPAIGN_SECONDS", "5")
        .env("BOLERO_CAMPAIGN_MERGE_SECONDS", "0")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("3 of 3 tests ran: 2 passed, 1 failed, 0 timed out"),
        "{stdout}\n{out:?}"
    );
    let id = fs::read_to_string(r.join(".started")).unwrap();
    assert_eq!(
        fs::read_to_string(r.join(".tests")).unwrap(),
        format!(
            "# campaign {id}fuzz_bytes/fuzz_bytes\nprops/m__pass\nprops/m__fail\nprops/m__skip\n"
        )
    );
    let dir = r.join("fuzz_bytes/fuzz_bytes");
    assert_eq!(
        fs::read_to_string(dir.join("stderr.log")).unwrap(),
        "fuzzing fuzz_bytes\n"
    );
    assert!(dir.join("corpus/a").exists());
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("record.json")).unwrap()).unwrap();
    assert_eq!(record["runner"], "no-harness");
    assert_eq!(record["exit"]["code"], 0);
}

/// Simulate a hanging libFuzzer merge. Start a subprocess, record its PID and
/// wait for it.
const HANGING_MERGE: &str = r#"#!/bin/sh
set -eu
case "$*" in
"--list --format terse")
    printf 'm::slow_merge: test\n'
    exit 0
    ;;
"--list --format terse --ignored")
    exit 0
    ;;
esac
set -- $BOLERO_LIBFUZZER_ARGS
for last; do :; done
case " $BOLERO_LIBFUZZER_ARGS " in
*" -merge=1 "*)
    sleep 600 &
    echo $! > "$HANGING_MERGE_PID"
    wait
    ;;
esac
echo a > "$last/a"
echo '{"final":true}' > "$BOLERO_REPORT"
"#;

/// Stopping `run` must also stop the merge. The wrapper receives SIGTERM and
/// terminates the merge's separate process group.
#[test]
fn a_stopped_run_stops_a_merge_in_progress() {
    use std::time::{Duration, Instant};
    let bin = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let path = bin.path().join("slow");
    fs::write(&path, HANGING_MERGE).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let pid_file = bin.path().join("merge.pid");
    let run = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
        .arg("run")
        .arg(r)
        .arg("--")
        .arg(&path)
        .env_clear()
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HANGING_MERGE_PID", &pid_file)
        .env("BOLERO_CAMPAIGN_SECONDS", "5")
        .env("BOLERO_CAMPAIGN_MERGE_SECONDS", "600")
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    while !pid_file.exists() || fs::read_to_string(&pid_file).unwrap().trim().is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "no merge started"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let merge: i32 = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    unsafe { libc::kill(run.id() as i32, libc::SIGINT) };
    let out = run.wait_with_output().unwrap();
    // The wrapper responded to SIGTERM before the grace period expired.
    assert!(
        started.elapsed() < Duration::from_secs(9),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(out.status.code(), Some(130), "{out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("STOPPED ["), "{stdout}");

    // The merge process may briefly remain as a zombie.
    std::thread::sleep(Duration::from_millis(200));
    let alive = unsafe { libc::kill(merge, 0) } == 0;
    let state = fs::read_to_string(format!("/proc/{merge}/stat")).unwrap_or_default();
    assert!(!alive || state.contains(") Z "), "{state}");
    let dir = r.join("slow/m__slow_merge");
    let record: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("record.json")).unwrap()).unwrap();
    assert_eq!(
        record["merge"],
        serde_json::json!({"outcome": "kept", "reason": "the merge was stopped by signal 15"})
    );
    // The corpus the merge would have replaced is kept.
    assert!(dir.join("corpus/a").exists());
    assert!(!dir.join("corpus.merged").exists());
}

/// Preserve the previous campaign for `prune` and `calibrate` when validation
/// fails.
#[test]
fn a_mistake_does_not_end_the_last_campaign() {
    let bin = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let started = root.path().join(".started");
    fs::write(&started, "last\n").unwrap();
    let run = |binary: &Path, env: &[(&str, &str)]| {
        let out = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"))
            .arg("run")
            .arg(root.path())
            .arg("--")
            .arg(binary)
            .env("BOLERO_CAMPAIGN_SECONDS", "5")
            .envs(env.iter().copied())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(fs::read_to_string(&started).unwrap(), "last\n");
    };
    run(&bin.path().join("mistyped"), &[]);
    let missing = [
        ("BOLERO_CAMPAIGN_CALIBRATED", "/none/stats.jsonl"),
        ("BOLERO_CAMPAIGN_NEW_FACTOR", "2"),
    ];
    run(&binary(bin.path()), &missing);
    let ignored = bin.path().join("ignored");
    fs::write(&ignored, "#!/bin/sh\necho 'm::skip: test'\n").unwrap();
    fs::set_permissions(&ignored, fs::Permissions::from_mode(0o755)).unwrap();
    run(&ignored, &[]);
}
