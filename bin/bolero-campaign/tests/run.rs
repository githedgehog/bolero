//! `run` end to end, with a shell script standing in for a test binary with
//! libtest's harness: it lists its tests, and runs one with `--exact`.

use std::{fs, os::unix::fs::PermissionsExt, path::Path, process::Command};

/// Lists two tests and a benchmark.  `m::pass` fuzzes as the `wrap` tests'
/// property does; `m::fail` fails.
const BINARY: &str = r#"#!/bin/sh
set -eu
case "$*" in
"--list --format terse")
    printf 'm::pass: test\nm::fail: test\nm::bench: bench\n'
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

    assert_eq!(
        fs::read_to_string(r.join(".tests")).unwrap(),
        "props/m__pass\nprops/m__fail\n"
    );
    assert!(r.join(".started").exists());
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

/// A test binary without libtest's harness, as bolero's `check!()` in `main`
/// behaves: asked by `CARGO_BOLERO_SELECT`, it prints its target and fuzzes
/// nothing, whatever its arguments; run bare, it fuzzes.  It refuses the
/// arguments and variables only a libtest test is run with.
const NO_HARNESS: &str = r#"#!/bin/sh
set -eu
if [ "${CARGO_BOLERO_SELECT:-}" = all ]; then
    printf '\n{"__bolero_target":"v0.5.0","exe":"%s","work_dir":"/w","package_name":"p","is_harnessed":false,"test_name":"fuzz_bytes"}\n' "$0"
    exit 0
fi
if [ $# -ne 0 ] || [ -n "${BOLERO_LIBTEST_HARNESS:-}${BOLERO_TEST_NAME:-}" ]; then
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
    assert_eq!(
        fs::read_to_string(r.join(".tests")).unwrap(),
        "fuzz_bytes/fuzz_bytes\nprops/m__pass\nprops/m__fail\n"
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
