//! `wrap -- <command>...` runs one property on behalf of a test runner.
//!
//! 1. Request a lock on the property directory, choose the budget and prepare
//!    the engine command before removing any previous records.
//! 2. Keep the corpus and artifacts. Replace the previous records and write the
//!    test name and budget to `record.json` before starting the command.
//! 3. Capture output in `stdout.log` and `stderr.log`, direct Bolero's report
//!    to `report.json` and record the exit status.
//! 4. After a pass, merge a nonempty corpus if merging is enabled and no stop
//!    signal is pending. Record the merge result.
//!
//! Normally the wrapper returns the command's exit code. On a caught SIGINT,
//! SIGTERM or SIGHUP, it returns 128 plus the signal number. The command shares
//! the wrapper's process group and may receive the signal directly. The wrapper
//! forwards the signal if the command is still running after a short delay. A
//! merge runs in a separate process group, so the wrapper explicitly stops that
//! group on interruption.

use crate::{
    budget::Budget,
    campaign,
    config::{Config, EngineKind},
    engine::{count_files, recover_corpus, Engine, LibFuzzer},
    layout::PropertyDir,
    process,
    record::{self, BudgetRecord, Exit, Merge, Record},
    runner,
};
use anyhow::{bail, Context, Result};
use std::{ffi::OsString, fs, os::unix::process::ExitStatusExt, time::Duration};

pub fn main(command: &[OsString]) -> Result<u8> {
    process::catch_stop_signals();
    let config = Config::from_env()?;
    let runner = runner::detect(|name| std::env::var(name).ok())?;
    let property = runner.property();
    let dir = PropertyDir::new(&config.root, &property.binary, &property.test);
    // Hold the lock across both the read and write phases.
    let _lock = dir.lock()?;
    let campaign = campaign::current(&config.root)?;
    // A test may have been renamed since the previous campaign.
    if let Some(other) = Record::read(&dir)?
        .filter(|r| campaign.is_some() && r.campaign == campaign)
        .filter(|r| (&r.binary, &r.test) != (&property.binary, &property.test))
    {
        bail!(
            "{} {} and {} {} would share the directory {}; rename one",
            other.binary,
            other.test,
            property.binary,
            property.test,
            PropertyDir::key(&property.binary, &property.test)
        );
    }
    // Validate settings before clearing the previous run's records.
    let budget = Budget::choose(&config);
    let engine: Box<dyn Engine> = match config.engine {
        EngineKind::LibFuzzer => Box::new(LibFuzzer {
            flags: config.libfuzzer_flags.clone(),
        }),
    };
    let mut cmd = process::command(command)?;
    runner.prepare(&mut cmd);
    cmd.envs(engine.fuzz_env(&dir, &budget)?);
    recover_corpus(&dir)?;
    for d in [dir.corpus(), dir.artifacts()] {
        fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    }
    if let Some(signal) = process::stop_signal() {
        return Ok(128u8.wrapping_add(signal as u8));
    }
    let records = dir
        .last_run_records()
        .context("listing the last run's records")?;
    for record in records {
        match fs::remove_file(&record) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", record.display()))
            }
            _ => {}
        }
    }

    // Record the names and budget even if the wrapper later dies with its
    // child.
    let mut record = Record {
        schema: record::SCHEMA,
        campaign,
        binary: property.binary.clone(),
        test: property.test.clone(),
        runner: Some(runner.name().into()),
        engine: Some(engine.name().into()),
        budget: Some(BudgetRecord {
            seconds: budget.seconds,
            reason: budget.reason.as_str().into(),
        }),
        exit: None,
        merge: None,
    };
    record.write(&dir)?;

    // Only the fuzzing run should write the report.
    cmd.env("BOLERO_REPORT", dir.report());
    let status = process::run_teed(cmd, &dir.stdout_log(), &dir.stderr_log())?;
    record.exit = Some(match (status.code(), status.signal()) {
        (Some(code), _) => Exit::Code(code),
        (None, Some(signal)) => Exit::Signal(signal),
        (None, None) => Exit::Code(-1),
    });
    record.write(&dir)?;

    // Even a replay-only pass may have a nonempty corpus to merge.
    if status.success()
        && process::stop_signal().is_none()
        && config.merge_seconds > 0
        && count_files(&dir.corpus())? > 0
    {
        let limit = Duration::from_secs(config.merge_seconds);
        let merge = engine
            .minimize(&dir, command, runner.as_ref(), limit)
            .unwrap_or_else(|error| Merge::Kept {
                reason: format!("{error:#}"),
            });
        if let Merge::Kept { reason } = &merge {
            warn(&format!(
                "could not minimize the corpus of {}; keeping it: {reason} (see {})",
                property.test,
                dir.merge_log().display()
            ));
        }
        record.merge = Some(merge);
        record.write(&dir)?;
    }
    if let Some(signal) = process::stop_signal() {
        return Ok(128u8.wrapping_add(signal as u8));
    }
    Ok(process::exit_code(status))
}

/// A warning on stderr; an annotation when GitHub Actions runs us.
fn warn(message: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true") {
        eprintln!("::warning::{message}");
    } else {
        eprintln!("warning: bolero-campaign: {message}");
    }
}
