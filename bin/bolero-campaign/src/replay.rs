//! Replays the corpora a campaign kept, in an ordinary (non-fuzzing) test
//! build, so that what a campaign found stays a regression test.
//!
//! Two ways:
//!
//! - `replay -- <command>...`: an ordinary test run's wrapper (nextest's
//!   `run-wrapper`, say).  With `BOLERO_CAMPAIGN_REPLAY_ROOT` naming a
//!   campaign root and a corpus there for the runner's test, the command runs
//!   with `BOLERO_CORPUS_DIRS` set to it; otherwise, or if that is set already
//!   (to reproduce a crash, say), it runs unchanged.  Either
//!   way the wrapper becomes the command, so the runner sees the test's own
//!   exit.
//! - `replay <root> [--jobs N] -- [<name>=]<test binary>...`: without
//!   nextest, `replay` is the runner, as `run` is for a campaign.  It lists
//!   every test in the binaries (see [`crate::list`]), and runs each alone,
//!   with its kept corpus if `<root>` has one: `<binary> --exact <test>`, or
//!   `<binary>` without libtest's harness.  It prints a line per test, and a
//!   failed test's output, and exits 1 if any failed.  It writes nothing under
//!   `<root>`, which may be read-only.
//!
//! How much of a corpus bolero replays is `BOLERO_CORPUS_REPLAY`'s business.

use crate::{
    layout::PropertyDir,
    list::{self, Harness, Test},
    process,
    run::{self, Args, Outcome},
    runner,
};
use anyhow::{Context, Result};
use std::{
    ffi::OsString,
    io::Write,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Names the campaign root whose corpora ordinary runs replay.
pub const REPLAY_ROOT: &str = "BOLERO_CAMPAIGN_REPLAY_ROOT";

const USAGE: &str = "usage: bolero-campaign replay -- <command> [<arg>...]
       bolero-campaign replay <campaign root> [--jobs N] -- [<name>=]<test binary>...";

pub fn main(args: &[OsString]) -> Result<u8> {
    match args.first().and_then(|a| a.to_str()) {
        Some("--") if args.len() > 1 => wrapper(&args[1..]),
        Some("--") | None => anyhow::bail!("{USAGE}"),
        Some(_) => runner(args),
    }
}

const CORPUS_DIRS: &str = "BOLERO_CORPUS_DIRS";

/// The corpus a campaign at `root` kept for a property, if it kept one with
/// inputs in it, and unless the caller names what to replay.
fn kept_corpus(root: &Path, binary: &str, test: &str) -> Option<PathBuf> {
    if std::env::var_os(CORPUS_DIRS).is_some_and(|dirs| !dirs.is_empty()) {
        return None;
    }
    PropertyDir::new(root, binary, test)
        .kept_corpus()
        .filter(|corpus| inputs(corpus) > 0)
}

fn wrapper(command: &[OsString]) -> Result<u8> {
    let mut cmd = process::command(command)?;
    let root = std::env::var_os(REPLAY_ROOT).filter(|r| !r.is_empty());
    if let Some(root) = root.map(PathBuf::from) {
        // nextest runs each test in its package's directory: a relative root
        // would name none, and every test would pass without its corpus.
        if root.is_relative() {
            anyhow::bail!("{REPLAY_ROOT}={} is not an absolute path", root.display());
        }
        let runner = runner::detect(|name| std::env::var(name).ok())?;
        let property = runner.property();
        if let Some(corpus) = kept_corpus(&root, &property.binary, &property.test) {
            cmd.env(CORPUS_DIRS, corpus);
        }
    }
    let error = cmd.exec();
    Err(error).with_context(|| format!("running {:?}", command[0]))
}

fn runner(args: &[OsString]) -> Result<u8> {
    let Args {
        root,
        jobs,
        binaries,
    } = Args::parse(args, USAGE)?;
    if !root.is_dir() {
        anyhow::bail!("{} is not a campaign root", root.display());
    }
    let root = std::path::absolute(&root).context("finding the campaign root")?;
    let tests = list::without_ignored(list::binary_tests(&binaries)?);
    process::catch_stop_signals();
    let total = tests.len();
    let results = run::each_test(tests, jobs, |test| {
        let corpus = kept_corpus(&root, &test.binary.name, &test.name);
        let start = Instant::now();
        let (status, output) =
            process::run_captured(command(test, corpus.as_deref()), Duration::MAX)?;
        let outcome = Outcome::of(status);
        let note = match &corpus {
            Some(corpus) => format!("  ({} kept inputs)", inputs(corpus)),
            None => String::new(),
        };
        // One lock for the line and the output, so that tests running
        // alongside do not interleave with it.
        let mut out = std::io::stdout().lock();
        run::report_to(&mut out, outcome, start.elapsed(), test, &note);
        if matches!(outcome, Outcome::Fail(_) | Outcome::Timeout) {
            let _ = out.write_all(&output);
            if !output.ends_with(b"\n") {
                let _ = out.write_all(b"\n");
            }
        }
        Ok(outcome)
    })?;
    let replayed = results
        .iter()
        .filter(|(t, _)| kept_corpus(&root, &t.binary.name, &t.name).is_some())
        .count();
    let passed = run::summarize(&results, total);
    println!(
        "{replayed} of them replayed a corpus kept under {}",
        root.display()
    );
    Ok(run::exit_status(passed, total))
}

/// A test's command, alone in its process, with `corpus` as extra inputs.
fn command(test: &Test, corpus: Option<&Path>) -> Command {
    let mut cmd = Command::new(&test.binary.path);
    if test.harness == Harness::Libtest {
        cmd.args(["--exact", &test.name]);
    }
    if let Some(corpus) = corpus {
        cmd.env(CORPUS_DIRS, corpus);
    }
    cmd.stdin(Stdio::null());
    cmd
}

/// How many inputs bolero replays from a corpus: the files in the directory
/// itself, but for hidden ones.
fn inputs(corpus: &Path) -> usize {
    std::fs::read_dir(corpus).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| e.path().is_file() && !e.file_name().as_encoded_bytes().starts_with(b"."))
            .count()
    })
}
