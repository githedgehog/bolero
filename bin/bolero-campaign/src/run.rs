//! `run <root> [--jobs N] -- [<name>=]<test binary>...` runs a campaign without
//! nextest.
//!
//! Check settings and discover tests before starting the campaign. Save the
//! full list, including ignored tests, then run each non-ignored test through
//! `wrap` in a separate process. Limit concurrency with `--jobs`.
//!
//! Run `<binary> --exact <test> --nocapture` for libtest and `<binary>` for
//! `harness = false`. Tests inherit the current directory, so relative paths
//! may resolve differently than under Cargo or nextest.
//!
//! Each wrapper logs its test's output. Print one line per test and exit with
//! status 1 if any test fails.
//!
//! Allow the maximum property budget plus the merge limit and [`SLACK`]. On
//! timeout, send SIGTERM to the test's process group. Give the wrapper up to
//! [`process::GRACE`] to stop any merge before sending SIGKILL. A caught stop
//! signal triggers the same shutdown for all running tests.

use crate::{
    budget, campaign,
    config::{self, Config},
    engine,
    layout::PropertyDir,
    list::{self, Binary, Harness, Test},
    process, runner,
};
use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::Mutex,
    time::{Duration, Instant},
};

const USAGE: &str =
    "usage: bolero-campaign run <campaign root> [--jobs N] -- [<name>=]<test binary>...";

/// Extra seconds for startup, seed replay and per-input timeout detection. Seed
/// replay counts against libFuzzer's budget, but libFuzzer checks the total
/// time limit only after replay. A slow corpus can overrun the budget.
pub const SLACK: u64 = 600;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(u8),
    Timeout,
    Stopped,
}

impl Outcome {
    /// Maps the result of [`process::run_limited`] to a test outcome.
    pub fn of(status: Option<std::process::ExitStatus>) -> Self {
        match status {
            Some(s) if s.success() => Outcome::Pass,
            Some(s) => Outcome::Fail(process::exit_code(s)),
            None if process::stop_signal().is_some() => Outcome::Stopped,
            None => Outcome::Timeout,
        }
    }
}

/// Arguments shared by the standalone `run` and `replay` commands.
pub struct Args {
    pub root: PathBuf,
    pub jobs: usize,
    pub binaries: Vec<Binary>,
}

impl Args {
    pub fn parse(args: &[OsString], usage: &str) -> Result<Self> {
        let split = args
            .iter()
            .position(|a| a == "--")
            .context(usage.to_string())?;
        let (options, binaries) = (&args[..split], &args[split + 1..]);
        let mut root = None;
        let mut jobs = std::thread::available_parallelism().map_or(1, |n| n.get());
        let mut it = options
            .iter()
            .map(|a| a.to_str().context(usage.to_string()));
        while let Some(arg) = it.next() {
            match arg? {
                "--jobs" => {
                    jobs = it
                        .next()
                        .transpose()?
                        .and_then(|n| n.parse().ok())
                        .filter(|&n| n > 0)
                        .context(usage.to_string())?;
                }
                a if a.starts_with("--") || root.is_some() => bail!("{usage}"),
                a => root = Some(PathBuf::from(a)),
            }
        }
        let root = root.context(usage.to_string())?;
        if binaries.is_empty() {
            bail!("{usage}");
        }
        let binaries = binaries
            .iter()
            .map(|a| Binary::parse(a))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            root,
            jobs,
            binaries,
        })
    }
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let Args {
        root,
        jobs,
        binaries,
    } = Args::parse(args, USAGE)?;
    let root = std::path::absolute(&root).context("finding the campaign root")?;
    let root_text = root
        .to_str()
        .context("the campaign root is not UTF-8")?
        .to_string();
    // Resolve relative paths here because `wrap` requires absolute paths.
    let calibrated = match std::env::var(config::CALIBRATED) {
        Ok(index) if !index.is_empty() => Some(
            std::path::absolute(&index)
                .context("finding the calibration")?
                .to_str()
                .context("the calibration's path is not UTF-8")?
                .to_string(),
        ),
        _ => None,
    };
    // Validate settings before replacing the previous campaign ID.
    let config = Config::from_lookup(|name| {
        if name == config::ROOT {
            Some(root_text.clone())
        } else if name == config::CALIBRATED {
            calibrated.clone()
        } else {
            std::env::var(name).ok()
        }
    })?;

    engine::arg(&root)?;
    if let Some((index, _)) = &config.calibrated {
        budget::check(index)?;
    }
    let tests = list::binary_tests(&binaries)?;
    let names: Vec<_> = tests
        .iter()
        .map(|t| (t.binary.name.clone(), t.name.clone()))
        .collect();
    list::keys(&names)?;
    let tests = list::without_ignored(tests);
    if tests.is_empty() {
        bail!("there are no tests to run in these binaries");
    }

    let id = campaign::start(&root)?;
    list::write(&root, &id, &names)?;

    let limit = Duration::from_secs(
        config
            .longest()
            .saturating_add(config.merge_seconds)
            .saturating_add(SLACK),
    );
    let exe = std::env::current_exe().context("finding this tool's own path")?;
    process::catch_stop_signals();

    let total = tests.len();
    let results = each_test(tests, jobs, |test| {
        let (outcome, took) = run_one(&exe, &root_text, calibrated.as_deref(), test, limit)?;
        report(outcome, took, test, "");
        Ok(outcome)
    })?;
    let passed = summarize(&results, total);
    for (test, outcome) in &results {
        if !matches!(outcome, Outcome::Pass | Outcome::Stopped) {
            println!(
                "  {}  (see {})",
                PropertyDir::key(&test.binary.name, &test.name),
                PropertyDir::new(&root, &test.binary.name, &test.name)
                    .stderr_log()
                    .display()
            );
        }
    }
    println!(
        "summarise it with: bolero-campaign stats {}",
        root.display()
    );
    Ok(exit_status(passed, total))
}

/// Runs up to `jobs` tests concurrently and sorts results by binary and test
/// name. Workers stop taking new tests when they observe an error or a stop
/// signal. A failing test still returns a result.
pub fn each_test<R: Send>(
    tests: Vec<Test>,
    jobs: usize,
    one: impl Fn(&Test) -> Result<R> + Sync,
) -> Result<Vec<(Test, R)>> {
    let total = tests.len();
    let queue = Mutex::new(tests.into_iter());
    let results = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(total) {
            scope.spawn(|| loop {
                if process::stop_signal().is_some() || !errors.lock().unwrap().is_empty() {
                    return;
                }
                let Some(test) = queue.lock().unwrap().next() else {
                    return;
                };
                match one(&test) {
                    Ok(result) => results.lock().unwrap().push((test, result)),
                    Err(error) => errors.lock().unwrap().push(format!("{error:#}")),
                }
            });
        }
    });
    if let Some(error) = errors.into_inner().unwrap().into_iter().next() {
        bail!(error);
    }
    let mut results = results.into_inner().unwrap();
    results.sort_by(|a, b| (&a.0.binary.name, &a.0.name).cmp(&(&b.0.binary.name, &b.0.name)));
    Ok(results)
}

/// Prints the summary and returns the number of passing tests.
pub fn summarize(results: &[(Test, Outcome)], total: usize) -> usize {
    let count = |f: fn(&Outcome) -> bool| results.iter().filter(|r| f(&r.1)).count();
    let passed = count(|o| *o == Outcome::Pass);
    let stopped = count(|o| *o == Outcome::Stopped);
    println!(
        "\n{} of {total} tests ran: {passed} passed, {} failed, {} timed out{}",
        results.len() - stopped,
        count(|o| matches!(o, Outcome::Fail(_))),
        count(|o| *o == Outcome::Timeout),
        if stopped > 0 {
            format!("; {stopped} stopped by a signal")
        } else {
            String::new()
        },
    );
    passed
}

/// Returns 128 plus the stop signal number, or 0 for success and 1 for failure.
pub fn exit_status(passed: usize, total: usize) -> u8 {
    if let Some(signal) = process::stop_signal() {
        return 128u8.wrapping_add(signal as u8);
    }
    if passed == total {
        0
    } else {
        1
    }
}

fn run_one(
    exe: &std::path::Path,
    root: &str,
    calibrated: Option<&str>,
    test: &Test,
    limit: Duration,
) -> Result<(Outcome, Duration)> {
    let mut cmd = Command::new(exe);
    cmd.arg("wrap").arg("--").arg(&test.binary.path);
    match test.harness {
        Harness::Libtest => {
            cmd.args(["--exact", &test.name, "--nocapture"])
                .env(runner::HARNESS, "libtest");
        }
        Harness::None => {
            cmd.env(runner::HARNESS, "none");
        }
    }
    if let Some(index) = calibrated {
        cmd.env(config::CALIBRATED, index);
    }
    cmd.env(config::ROOT, root)
        .env(config::ECHO, "0")
        .env(runner::BINARY, &test.binary.name)
        .env(runner::TEST, &test.name)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let start = Instant::now();
    let status = process::run_limited(cmd, limit)?;
    Ok((Outcome::of(status), start.elapsed()))
}

/// Prints one test result followed by `note`.
pub fn report(outcome: Outcome, took: Duration, test: &Test, note: &str) {
    report_to(&mut std::io::stdout().lock(), outcome, took, test, note);
}

/// Writes a test result to `out`.
pub fn report_to(out: &mut impl Write, outcome: Outcome, took: Duration, test: &Test, note: &str) {
    let status = match outcome {
        Outcome::Pass => "PASS".to_string(),
        Outcome::Fail(code) => format!("FAIL {code}"),
        Outcome::Timeout => "TIMEOUT".to_string(),
        Outcome::Stopped => "STOPPED".to_string(),
    };
    let _ = writeln!(
        out,
        "{status:>8} [{:>7.1}s] {} {}{note}",
        took.as_secs_f64(),
        test.binary.name,
        test.name
    );
}
