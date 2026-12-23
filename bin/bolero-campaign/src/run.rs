//! `run <root> [--jobs N] -- [<name>=]<test binary>...`: a campaign over test
//! binaries without nextest, with libtest's own harness or with none
//! (`harness = false`).
//!
//! `run` is then the test runner: it lists every test in the binaries (see
//! `list`), marks the campaign started, and runs each test alone through
//! `wrap` (`<binary> --exact <test> --nocapture`, or `<binary>` without a
//! harness), `--jobs` at a time, each named to its wrapper by the
//! [`crate::runner::Libtest`] variables.  The
//! settings are `wrap`'s, from `BOLERO_CAMPAIGN_*` variables, except that
//! the root is the argument.
//!
//! Each test's output stays in its directory's logs; `run` prints a line per
//! test, and exits 1 if any failed.  A test still running when its longest
//! possible budget, the merge's time and [`SLACK`] have passed is killed with
//! its processes.  So is every test on SIGINT, SIGTERM or SIGHUP: each gets
//! SIGTERM, which its wrapper passes on to a merge in progress, and SIGKILL
//! [`process::GRACE`] later.

use crate::{
    campaign,
    config::{self, Config},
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

/// Seconds past a test's budget and merge before it is killed: for seed
/// replay, which libFuzzer's time limit does not cover, and start-up.
pub const SLACK: u64 = 600;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Pass,
    Fail(u8),
    Timeout,
    Stopped,
}

impl Outcome {
    /// What a test's process came to: [`process::run_limited`]'s status.
    pub fn of(status: Option<std::process::ExitStatus>) -> Self {
        match status {
            Some(s) if s.success() => Outcome::Pass,
            Some(s) => Outcome::Fail(process::exit_code(s)),
            None if process::stop_signal().is_some() => Outcome::Stopped,
            None => Outcome::Timeout,
        }
    }
}

/// The arguments `run` and `replay`'s runner share: `<campaign root>
/// [--jobs N] -- [<name>=]<test binary>...`.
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
    // The wrappers run where this does, so a path that is relative here names
    // the same file to them; they do not know that, and refuse one.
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
    // Checked now, rather than once per test by each wrapper.
    let config = Config::from_lookup(|name| {
        if name == config::ROOT {
            Some(root_text.clone())
        } else if name == config::CALIBRATED {
            calibrated.clone()
        } else {
            std::env::var(name).ok()
        }
    })?;

    let id = campaign::start(&root)?;
    let tests = list::binary_tests(&binaries)?;
    list::write(
        &root,
        &id,
        &tests
            .iter()
            .map(|t| (t.binary.name.clone(), t.name.clone()))
            .collect::<Vec<_>>(),
    )?;

    let tests = list::without_ignored(tests);
    let limit = Duration::from_secs(config.longest() + config.merge_seconds + SLACK);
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

/// Runs `one` on each test, `jobs` at a time, and gives each test's result,
/// sorted by binary and test.  Starts no test after a [`process::stop_signal`]
/// (catch them first); stops at the first error.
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

/// Prints how the tests went, and gives the number that passed.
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

/// The runner's exit status: 128 and the signal that stopped it, 0 if every
/// test passed, or 1.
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

/// Prints a line for a test, and `note` after it.
pub fn report(outcome: Outcome, took: Duration, test: &Test, note: &str) {
    report_to(&mut std::io::stdout().lock(), outcome, took, test, note);
}

/// [`report`], to `out`.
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
