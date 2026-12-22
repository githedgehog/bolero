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
//! its processes.  So is every test on SIGINT or SIGTERM.

use crate::{
    config::{self, Config},
    layout::PropertyDir,
    list::{self, Binary, Harness, Test},
    process, prune, runner,
};
use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

const USAGE: &str =
    "usage: bolero-campaign run <campaign root> [--jobs N] -- [<name>=]<test binary>...";

/// Seconds past a test's budget and merge before it is killed: for seed
/// replay, which libFuzzer's time limit does not cover, and start-up.
pub const SLACK: u64 = 600;

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    Fail(u8),
    Timeout,
    Stopped,
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let split = args.iter().position(|a| a == "--").context(USAGE)?;
    let (options, binaries) = (&args[..split], &args[split + 1..]);
    let mut root = None;
    let mut jobs = std::thread::available_parallelism().map_or(1, |n| n.get());
    let mut it = options.iter().map(|a| a.to_str().context(USAGE));
    while let Some(arg) = it.next() {
        match arg? {
            "--jobs" => {
                jobs = it
                    .next()
                    .transpose()?
                    .and_then(|n| n.parse().ok())
                    .filter(|&n| n > 0)
                    .context(USAGE)?;
            }
            a if a.starts_with("--") || root.is_some() => bail!("{USAGE}"),
            a => root = Some(PathBuf::from(a)),
        }
    }
    let root = root.context(USAGE)?;
    if binaries.is_empty() {
        bail!("{USAGE}");
    }
    let root_text = root
        .to_str()
        .context("the campaign root is not UTF-8")?
        .to_string();
    // Checked now, rather than once per test by each wrapper.
    let config = Config::from_lookup(|name| {
        if name == config::ROOT {
            Some(root_text.clone())
        } else {
            std::env::var(name).ok()
        }
    })?;
    let binaries = binaries
        .iter()
        .map(|a| Binary::parse(a))
        .collect::<Result<Vec<_>>>()?;

    fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    fs::write(prune::started_file(&root), "")?;
    let tests = list::binary_tests(&binaries)?;
    list::write(
        &root,
        &tests
            .iter()
            .map(|t| (t.binary.name.clone(), t.name.clone()))
            .collect::<Vec<_>>(),
    )?;

    let limit = Duration::from_secs(config.longest() + config.merge_seconds + SLACK);
    let exe = std::env::current_exe().context("finding this tool's own path")?;
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // SAFETY: the handler only stores to an atomic.
        unsafe { libc::signal(signal, on_signal as *const () as libc::sighandler_t) };
    }

    let total = tests.len();
    let queue = Mutex::new(tests.into_iter());
    let results = Mutex::new(Vec::new());
    let errors = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..jobs.min(total) {
            scope.spawn(|| loop {
                if STOP.load(Ordering::Relaxed) {
                    return;
                }
                let Some(test) = queue.lock().unwrap().next() else {
                    return;
                };
                match run_one(&exe, &root_text, &test, limit) {
                    Ok((outcome, took)) => {
                        report(outcome, took, &test.binary.name, &test.name);
                        results
                            .lock()
                            .unwrap()
                            .push((outcome, test.binary.name, test.name));
                    }
                    Err(error) => errors.lock().unwrap().push(format!("{error:#}")),
                }
            });
        }
    });
    if let Some(error) = errors.into_inner().unwrap().into_iter().next() {
        bail!(error);
    }

    let mut results = results.into_inner().unwrap();
    results.sort_by(|a, b| (&a.1, &a.2).cmp(&(&b.1, &b.2)));
    let count = |f: fn(&Outcome) -> bool| results.iter().filter(|r| f(&r.0)).count();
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
    for (outcome, binary, test) in &results {
        if !matches!(outcome, Outcome::Pass | Outcome::Stopped) {
            println!(
                "  {}  (see {})",
                PropertyDir::key(binary, test),
                PropertyDir::new(&root, binary, test).stderr_log().display()
            );
        }
    }
    println!(
        "summarise it with: bolero-campaign stats {}",
        root.display()
    );
    if STOP.load(Ordering::Relaxed) {
        return Ok(130);
    }
    Ok(if passed == total { 0 } else { 1 })
}

fn run_one(
    exe: &std::path::Path,
    root: &str,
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
    cmd.env(config::ROOT, root)
        .env(config::ECHO, "0")
        .env(runner::BINARY, &test.binary.name)
        .env(runner::TEST, &test.name)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let start = Instant::now();
    let status = process::run_limited(cmd, limit, &STOP)?;
    let outcome = match status {
        Some(s) if s.success() => Outcome::Pass,
        Some(s) => Outcome::Fail(process::exit_code(s)),
        None if STOP.load(Ordering::Relaxed) => Outcome::Stopped,
        None => Outcome::Timeout,
    };
    Ok((outcome, start.elapsed()))
}

fn report(outcome: Outcome, took: Duration, binary: &str, test: &str) {
    let status = match outcome {
        Outcome::Pass => "PASS".to_string(),
        Outcome::Fail(code) => format!("FAIL {code}"),
        Outcome::Timeout => "TIMEOUT".to_string(),
        Outcome::Stopped => "STOPPED".to_string(),
    };
    let mut out = std::io::stdout().lock();
    let _ = writeln!(
        out,
        "{status:>8} [{:>7.1}s] {binary} {test}",
        took.as_secs_f64()
    );
}
