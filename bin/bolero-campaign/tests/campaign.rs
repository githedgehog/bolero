//! `list`, `prune` and `replay` end to end.

use std::{
    fs,
    path::Path,
    process::{Command, Output},
    time::{Duration, SystemTime},
};

fn tool(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_bolero-campaign"));
    cmd.args(args).env_remove("GITHUB_STEP_SUMMARY");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn root_str(root: &Path) -> &str {
    root.to_str().unwrap()
}

#[test]
fn list_keeps_the_runners_list() {
    let root = tempfile::tempdir().unwrap();
    let r = root_str(root.path());
    // nextest's `--message-format oneline`: binary id, then test name.
    let out = tool(
        &[
            "list",
            r,
            "--",
            "printf",
            "my-crate::fuzz m::a\\nmy-crate::fuzz m::b\\n",
        ],
        &[],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        fs::read_to_string(root.path().join(".tests")).unwrap(),
        "my-crate__fuzz/m__a\nmy-crate__fuzz/m__b\n"
    );
}

#[test]
fn list_asks_libtest_binaries() {
    let root = tempfile::tempdir().unwrap();
    let bin = root.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let script = bin.join("t-0123456789abcdef");
    fs::write(&script, "#!/bin/sh\nprintf 'a::b: test\\nc: bench\\n'\n").unwrap();
    fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let r = root_str(root.path());
    let named = format!("other={}", script.display());
    let out = tool(
        &[
            "list",
            r,
            "--runner",
            "libtest",
            "--",
            script.to_str().unwrap(),
            &named,
        ],
        &[],
    );
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        fs::read_to_string(root.path().join(".tests")).unwrap(),
        "t/a__b\nother/a__b\n"
    );
    // Two binaries one name would mix their corpora.
    let out = tool(
        &[
            "list",
            r,
            "--runner",
            "libtest",
            "--",
            script.to_str().unwrap(),
            script.to_str().unwrap(),
        ],
        &[],
    );
    assert!(!out.status.success(), "{out:?}");
}

#[test]
fn list_refuses_an_empty_or_failed_list() {
    let root = tempfile::tempdir().unwrap();
    let r = root_str(root.path());
    assert!(!tool(&["list", r, "--", "true"], &[]).status.success());
    assert!(
        !tool(&["list", r, "--", "sh", "-c", "echo b t; exit 3"], &[])
            .status
            .success()
    );
    assert!(!root.path().join(".tests").exists());
}

#[test]
fn prune_drops_what_the_list_no_longer_names() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let past = SystemTime::now() - Duration::from_secs(60);
    fs::write(r.join(".started"), "").unwrap();
    fs::File::options()
        .write(true)
        .open(r.join(".started"))
        .unwrap()
        .set_modified(past)
        .unwrap();
    for dir in ["b/kept", "b/gone"] {
        fs::create_dir_all(r.join(dir).join("corpus")).unwrap();
        fs::write(r.join(dir).join("corpus/input"), "xy").unwrap();
        fs::write(r.join(dir).join("record.json"), "{}").unwrap();
    }
    fs::write(r.join(".tests"), "b/kept\n").unwrap();
    let out = tool(&["prune", root_str(r)], &[]);
    assert!(out.status.success(), "{out:?}");
    assert!(r.join("b/kept/corpus/input").exists());
    assert!(!r.join("b/gone").exists());
    let summary = String::from_utf8_lossy(&out.stdout);
    assert!(summary.contains("1 corpora, 1 inputs"), "{summary}");
}

#[test]
fn replay_adds_the_kept_corpus() {
    let root = tempfile::tempdir().unwrap();
    let corpus = root.path().join("my-crate__fuzz/m__a/corpus");
    fs::create_dir_all(&corpus).unwrap();
    let show = [
        "replay",
        "--",
        "sh",
        "-c",
        "printf %s \"$BOLERO_CORPUS_DIRS\"",
    ];
    let nextest = [
        ("NEXTEST_BINARY_ID", "my-crate::fuzz"),
        ("NEXTEST_TEST_NAME", "m::a"),
    ];

    let mut env = nextest.to_vec();
    env.push(("BOLERO_CAMPAIGN_REPLAY_ROOT", root_str(root.path())));
    let out = tool(&show, &env);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        corpus.to_str().unwrap()
    );

    // Without a corpus for the test, or without a root, it runs unchanged.
    env[1] = ("NEXTEST_TEST_NAME", "m::b");
    assert_eq!(tool(&show, &env).stdout, b"");
    assert_eq!(tool(&show, &nextest).stdout, b"");
    // The command's status is the wrapper's.
    assert_eq!(
        tool(&["replay", "--", "sh", "-c", "exit 7"], &nextest)
            .status
            .code(),
        Some(7)
    );
}
