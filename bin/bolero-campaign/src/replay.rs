//! Replay saved corpora in an ordinary test build.
//!
//! `replay -- <command>...` wraps a single test. Look up its corpus under the
//! absolute path in `BOLERO_CAMPAIGN_REPLAY_ROOT`. If the root is unset or no
//! corpus is available, run the command unchanged. The wrapper uses exec so the
//! runner sees the test's own exit status.
//!
//! In both forms, a missing corpus directory supplies no inputs. If one exists
//! but cannot be read, exit with status 2 and name it.
//!
//! `replay <root> [--jobs N] -- [<name>=]<test binary>...` runs each
//! non-ignored test in its own process in the current directory. The root must
//! exist and can be read-only. Print a line for each test and the tail of any
//! failing test's output. Exit with status 1 on test failure.
//!
//! Set `BOLERO_CORPUS_DIRS` to the saved corpus when available. A nonempty
//! value supplied by the caller takes precedence. Bolero samples these inputs
//! by default. Set `BOLERO_CORPUS_REPLAY=all` for full replay.
//!
//! Leave campaign `artifacts/` out of ordinary runs. After fixing a bug, copy
//! its reproducer to the target's `crashes/` directory for regression testing.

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
    io::{ErrorKind, Write},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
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

/// Encodes a single directory for [`CORPUS_DIRS`]. Reject paths containing the
/// list separator so Bolero cannot split them into multiple paths.
fn as_list(corpus: &Path) -> Result<OsString> {
    std::env::join_paths([corpus]).with_context(|| format!("replaying {}", corpus.display()))
}

/// Whether the caller supplied an explicit corpus list.
fn corpus_named() -> bool {
    std::env::var_os(CORPUS_DIRS).is_some_and(|dirs| !dirs.is_empty())
}

/// A saved corpus and the number of inputs in it.
struct Kept {
    corpus: PathBuf,
    inputs: usize,
}

/// Finds a nonempty saved corpus unless the caller supplied one.
fn kept_corpus(root: &Path, binary: &str, test: &str) -> Result<Option<Kept>> {
    if corpus_named() {
        return Ok(None);
    }
    let dir = PropertyDir::new(root, binary, test);
    // An interrupted swap may have left the inputs in `corpus.old`.
    for corpus in [dir.corpus(), dir.corpus_old()] {
        let inputs = count_inputs(&corpus)?;
        if inputs > 0 {
            return Ok(Some(Kept { corpus, inputs }));
        }
    }
    Ok(None)
}

fn wrapper(command: &[OsString]) -> Result<u8> {
    let mut cmd = process::command(command)?;
    let root = std::env::var_os(REPLAY_ROOT).filter(|r| !r.is_empty() && !corpus_named());
    if let Some(root) = root.map(PathBuf::from) {
        // nextest changes directories for each package. A relative root could
        // silently skip the intended corpus.
        if root.is_relative() {
            anyhow::bail!("{REPLAY_ROOT}={} is not an absolute path", root.display());
        }
        let runner = runner::detect(|name| std::env::var(name).ok())?;
        let property = runner.property();
        if let Some(kept) = kept_corpus(&root, &property.binary, &property.test)? {
            cmd.env(CORPUS_DIRS, as_list(&kept.corpus)?);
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
    if tests.is_empty() {
        anyhow::bail!("there are no tests to run in these binaries");
    }
    process::catch_stop_signals();
    let total = tests.len();
    let replayed = AtomicUsize::new(0);
    let results = run::each_test(tests, jobs, |test| {
        let kept = kept_corpus(&root, &test.binary.name, &test.name)?;
        let start = Instant::now();
        let command = command(test, kept.as_ref().map(|kept| kept.corpus.as_path()))?;
        let (status, output) = process::run_captured(command, Duration::MAX)?;
        let outcome = Outcome::of(status);
        let note = match &kept {
            Some(kept) => {
                replayed.fetch_add(1, Ordering::Relaxed);
                format!("  ({} kept inputs)", kept.inputs)
            }
            None => String::new(),
        };
        // Keep each result and its output together when tests run in parallel.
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
    let passed = run::summarize(&results, total);
    println!(
        "{} of them replayed a corpus kept under {}",
        replayed.into_inner(),
        root.display()
    );
    Ok(run::exit_status(passed, total))
}

/// A test's command, alone in its process, with `corpus` as extra inputs.
fn command(test: &Test, corpus: Option<&Path>) -> Result<Command> {
    let mut cmd = Command::new(&test.binary.path);
    if test.harness == Harness::Libtest {
        // Disable libtest buffering so an abort cannot discard captured output.
        cmd.args(["--exact", &test.name, "--nocapture"]);
    }
    if let Some(corpus) = corpus {
        cmd.env(CORPUS_DIRS, as_list(corpus)?);
    }
    cmd.stdin(Stdio::null());
    Ok(cmd)
}

/// Counts inputs available for replay. Bolero reads only non-hidden files
/// directly inside the directory and may sample them. A missing directory
/// counts as empty. Return any other error, or the test would pass without
/// replaying its corpus.
fn count_inputs(corpus: &Path) -> Result<usize> {
    let reading = |path: &Path| format!("reading {}", path.display());
    let entries = match std::fs::read_dir(corpus) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(0),
        r => r.with_context(|| reading(corpus))?,
    };
    let mut n = 0;
    for entry in entries {
        let entry = entry.with_context(|| reading(corpus))?;
        if entry.file_name().as_encoded_bytes().starts_with(b".") {
            continue;
        }
        let path = entry.path();
        match std::fs::metadata(&path) {
            // A dangling link is not an input.
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            r => n += usize::from(r.with_context(|| reading(&path))?.is_file()),
        }
    }
    Ok(n)
}
