//! `list` and `prune` end to end.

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
