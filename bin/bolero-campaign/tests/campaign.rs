//! `list`, `prune` and `replay` (as a wrapper and as a runner) end to end.

use std::{
    fs,
    path::Path,
    process::{Command, Output},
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

/// Starts a campaign and returns its ID.
fn start(root: &Path) -> String {
    let out = tool(&["start", root_str(root)], &[]);
    assert!(out.status.success(), "{out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

#[test]
fn list_keeps_the_runners_list() {
    let root = tempfile::tempdir().unwrap();
    let r = root_str(root.path());
    // Listing requires a campaign ID.
    let out = tool(&["list", r, "--", "echo", "b t"], &[]);
    assert!(!out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stderr).contains("bolero-campaign start"));
    let id = start(root.path());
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
        format!("# campaign {id}\nmy-crate__fuzz/m__a\nmy-crate__fuzz/m__b\n")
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
    let id = start(root.path());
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
        format!("# campaign {id}\nt/a__b\nother/a__b\n")
    );
    // Binaries with the same name would share corpora.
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
    start(root.path());
    assert!(!tool(&["list", r, "--", "true"], &[]).status.success());
    assert!(
        !tool(&["list", r, "--", "sh", "-c", "echo b t; exit 3"], &[])
            .status
            .success()
    );
    assert!(!root.path().join(".tests").exists());
}

/// Simulate a second campaign starting during discovery.
#[test]
fn list_is_for_the_campaign_it_began_in() {
    let root = tempfile::tempdir().unwrap();
    let r = root_str(root.path());
    start(root.path());
    let slow = "echo other > \"$1/.started\"; echo c a::b";
    let out = tool(&["list", r, "--", "sh", "-c", slow, "sh", r], &[]);
    assert!(!out.status.success(), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("another campaign started"), "{error}");
    assert!(!root.path().join(".tests").exists());
}

/// `a::b` and `a__b` map to the same directory.
#[test]
fn list_refuses_tests_that_would_share_a_directory() {
    let root = tempfile::tempdir().unwrap();
    let r = root_str(root.path());
    start(root.path());
    let out = tool(&["list", r, "--", "printf", "c a::b\\nc a__b\\n"], &[]);
    assert!(!out.status.success(), "{out:?}");
    let error = String::from_utf8_lossy(&out.stderr);
    assert!(error.contains("c a::b and c a__b"), "{error}");
    assert!(!root.path().join(".tests").exists());
}

#[test]
fn prune_drops_what_the_list_no_longer_names() {
    let root = tempfile::tempdir().unwrap();
    let r = root.path();
    let id = start(r);
    for (dir, campaign) in [("b/kept", id.as_str()), ("b/gone", "earlier")] {
        fs::create_dir_all(r.join(dir).join("corpus")).unwrap();
        fs::write(r.join(dir).join("corpus/input"), "xy").unwrap();
        let record = serde_json::json!({
            "schema": 1, "campaign": campaign, "binary": "b", "test": dir.trim_start_matches("b/"),
            "exit": {"code": 0},
        });
        fs::write(r.join(dir).join("record.json"), record.to_string()).unwrap();
    }
    fs::write(r.join(".tests"), format!("# campaign {id}\nb/kept\n")).unwrap();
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
    // An empty corpus supplies no inputs.
    assert_eq!(tool(&show, &env).stdout, b"");
    fs::write(corpus.join("input"), "x").unwrap();
    let out = tool(&show, &env);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        corpus.to_str().unwrap()
    );
    // An interrupted merge left the corpus in `corpus.old`.
    let old = corpus.with_extension("old");
    fs::rename(&corpus, &old).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&tool(&show, &env).stdout),
        old.to_str().unwrap()
    );

    // Fall back to `corpus.old` even if an empty `corpus` now exists.
    fs::create_dir(&corpus).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&tool(&show, &env).stdout),
        old.to_str().unwrap()
    );

    // Bolero skips hidden files and follows symlinks to files.
    fs::write(corpus.join(".gitkeep"), "").unwrap();
    assert_eq!(
        String::from_utf8_lossy(&tool(&show, &env).stdout),
        old.to_str().unwrap()
    );
    std::os::unix::fs::symlink(old.join("input"), corpus.join("link")).unwrap();
    assert_eq!(
        String::from_utf8_lossy(&tool(&show, &env).stdout),
        corpus.to_str().unwrap()
    );

    // Without a corpus for the test, or without a root, it runs unchanged.
    env[1] = ("NEXTEST_TEST_NAME", "m::b");
    assert_eq!(tool(&show, &env).stdout, b"");
    assert_eq!(tool(&show, &nextest).stdout, b"");
    // A relative root would resolve differently in each package.
    let out = tool(
        &show,
        &[nextest[0], nextest[1], ("BOLERO_CAMPAIGN_REPLAY_ROOT", "c")],
    );
    assert!(!out.status.success(), "{out:?}");
    // A missing root still allows the wrapped test to run.
    let out = tool(
        &show,
        &[
            nextest[0],
            nextest[1],
            ("BOLERO_CAMPAIGN_REPLAY_ROOT", "/none/c"),
        ],
    );
    assert!(out.status.success(), "{out:?}");
    // An explicit crash directory takes precedence.
    env[1] = ("NEXTEST_TEST_NAME", "m::a");
    env.push(("BOLERO_CORPUS_DIRS", "/crashes"));
    assert_eq!(tool(&show, &env).stdout, b"/crashes");
    // This override also works outside a test runner.
    assert_eq!(tool(&show, &env[2..]).stdout, b"/crashes");
    // A path containing the list separator cannot be encoded.
    let odd = root.path().join("a:b");
    fs::create_dir_all(odd.join("my-crate__fuzz/m__a/corpus")).unwrap();
    fs::write(odd.join("my-crate__fuzz/m__a/corpus/input"), "x").unwrap();
    let odd = ("BOLERO_CAMPAIGN_REPLAY_ROOT", root_str(&odd));
    let out = tool(&show, &[nextest[0], nextest[1], odd]);
    assert!(!out.status.success(), "{out:?}");
    // The command's status is the wrapper's.
    assert_eq!(
        tool(&["replay", "--", "sh", "-c", "exit 7"], &nextest)
            .status
            .code(),
        Some(7)
    );
}

/// A corpus that cannot be read must not pass for an absent one.
#[test]
fn replay_refuses_a_corpus_it_cannot_read() {
    use std::os::unix::fs::{symlink, PermissionsExt};
    let bin = tempfile::tempdir().unwrap();
    let binary = bin.path().join("props");
    fs::write(&binary, BARE).unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("props/bare");
    let corpus = dir.join("corpus");
    fs::create_dir_all(&dir).unwrap();

    let refused = |named: &Path| {
        let wrapped = tool(
            &["replay", "--", "echo", "ran"],
            &[
                ("NEXTEST_BINARY_ID", "props"),
                ("NEXTEST_TEST_NAME", "bare"),
                ("BOLERO_CAMPAIGN_REPLAY_ROOT", root_str(root.path())),
            ],
        );
        let alone = tool(
            &["replay", root_str(root.path()), "--", root_str(&binary)],
            &[],
        );
        for out in [wrapped, alone] {
            assert_eq!(out.status.code(), Some(2), "{out:?}");
            assert!(out.stdout.is_empty(), "{out:?}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains(named.to_str().unwrap()), "{stderr}");
        }
    };

    // These two fail for every user, root included.
    fs::write(&corpus, "").unwrap();
    refused(&corpus);
    fs::remove_file(&corpus).unwrap();
    fs::create_dir(&corpus).unwrap();
    fs::write(corpus.join("input"), "x").unwrap();
    symlink("loop", corpus.join("loop")).unwrap();
    refused(&corpus.join("loop"));
    fs::remove_file(corpus.join("loop")).unwrap();

    // The files cannot be listed (0o000), or listed but not opened (0o444).
    for mode in [0o000, 0o444] {
        fs::set_permissions(&corpus, fs::Permissions::from_mode(mode)).unwrap();
        // Root can still read a directory with no permission bits.
        if fs::metadata(corpus.join("input")).is_err() {
            refused(&corpus);
        }
    }
    fs::set_permissions(&corpus, fs::Permissions::from_mode(0o755)).unwrap();
}

/// A test binary with libtest's harness: `m::kept` and `m::fresh` print the
/// corpus they replay, and `m::fail` fails.
const HARNESSED: &str = r#"#!/bin/sh
case "$*" in
"--list --format terse") printf 'm::kept: test\nm::fresh: test\nm::fail: test\nm::skip: test\n' ;;
"--list --format terse --ignored") printf 'm::skip: test\n' ;;
"--exact m::kept --nocapture" | "--exact m::fresh --nocapture") echo "replaying [${BOLERO_CORPUS_DIRS:-}]" ;;
"--exact m::fail --nocapture") echo "it broke" >&2; exit 101 ;;
*) echo "unexpected arguments: $*" >&2; exit 2 ;;
esac
"#;

/// A test binary without a harness: one property, run with no arguments.
const BARE: &str = r#"#!/bin/sh
if [ -n "${CARGO_BOLERO_SELECT:-}" ]; then
    echo '{"__bolero_target":"v0.5.0","is_harnessed":false,"test_name":"bare"}'
    exit 0
fi
[ $# -eq 0 ] || exit 2
[ -n "${BOLERO_CORPUS_DIRS:-}" ] || exit 3
"#;

#[test]
fn replay_runs_each_test_alone_with_its_kept_corpus() {
    use std::os::unix::fs::PermissionsExt;
    let bin = tempfile::tempdir().unwrap();
    let write = |name: &str, script: &str| {
        let path = bin.path().join(name);
        fs::write(&path, script).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_str().unwrap().to_string()
    };
    let harnessed = write("props-0123456789abcdef", HARNESSED);
    let bare = write("bare", BARE);
    let root = tempfile::tempdir().unwrap();
    for dir in ["props/m__kept/corpus", "bare/bare/corpus"] {
        let corpus = root.path().join(dir);
        fs::create_dir_all(&corpus).unwrap();
        fs::write(corpus.join("input"), "a").unwrap();
    }
    let before = fs::read_dir(root.path()).unwrap().count();

    let out = tool(
        &[
            "replay",
            root_str(root.path()),
            "--jobs",
            "2",
            "--",
            &harnessed,
            &bare,
        ],
        &[],
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    // Each test ran alone, with its corpus if one was kept.
    assert!(
        stdout.contains("PASS [") && stdout.contains("props m::kept  (1 kept inputs)"),
        "{stdout}"
    );
    assert!(stdout.contains("bare bare  (1 kept inputs)"), "{stdout}");
    assert!(stdout.contains("props m::fresh\n"), "{stdout}");
    // A failed test's output follows its line; a passing test's does not.
    assert!(stdout.contains("props m::fail\nit broke\n"), "{stdout}");
    assert!(!stdout.contains("replaying"), "{stdout}");
    assert!(
        stdout.contains("4 of 4 tests ran: 3 passed, 1 failed"),
        "{stdout}"
    );
    assert!(stdout.contains("2 of them replayed a corpus"), "{stdout}");
    // It wrote nothing under the root.
    assert_eq!(fs::read_dir(root.path()).unwrap().count(), before);

    // Reject an empty test set.
    let empty = write("empty", "#!/bin/sh\n");
    let out = tool(&["replay", root_str(root.path()), "--", &empty], &[]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // Standalone replay requires an existing root.
    let missing = root.path().join("missing");
    let out = tool(&["replay", missing.to_str().unwrap(), "--", &bare], &[]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
}

/// CI may ask cargo for colours everywhere.
#[test]
fn list_asks_for_no_colours() {
    let root = tempfile::tempdir().unwrap();
    start(root.path());
    let show = "printf 'b %s\\n' \"$CARGO_TERM_COLOR\"";
    let args = ["list", root_str(root.path()), "--", "sh", "-c", show];
    let out = tool(&args, &[("CARGO_TERM_COLOR", "always")]);
    assert!(out.status.success(), "{out:?}");
    let listed = fs::read_to_string(root.path().join(".tests")).unwrap();
    assert!(listed.ends_with("b/never\n"), "{listed}");
}
