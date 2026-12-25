//! `wrap -- <command>...` runs one property on behalf of a test runner.
//!
//! 1. Request a lock on the property directory, choose the budget and prepare
//!    the engine command before removing any previous records.
//! 2. Keep the corpus and artifacts. Replace the previous records and write the
//!    test name and budget to `record.json` before starting the command.
//! 3. Capture output in `stdout.log` and `stderr.log`, direct Bolero's report
//!    to `report.json` and record the exit status.
//!
//! Normally the wrapper returns the command's exit code. On a caught SIGINT,
//! SIGTERM or SIGHUP, it returns 128 plus the signal number. The command shares
//! the wrapper's process group and may receive the signal directly. The wrapper
//! forwards the signal if the command is still running after a short delay.

use crate::{
    budget::Budget,
    campaign,
    config::{Config, EngineKind},
    engine::{Engine, LibFuzzer},
    layout::PropertyDir,
    process,
    record::{self, BudgetRecord, Exit, Record},
    runner,
};
use anyhow::{bail, Context, Result};
use std::{ffi::OsString, fs, os::unix::process::ExitStatusExt};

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
    };
    record.write(&dir)?;

    cmd.env("BOLERO_REPORT", dir.report());
    let status = process::run_teed(cmd, &dir.stdout_log(), &dir.stderr_log())?;
    record.exit = Some(match (status.code(), status.signal()) {
        (Some(code), _) => Exit::Code(code),
        (None, Some(signal)) => Exit::Signal(signal),
        (None, None) => Exit::Code(-1),
    });
    record.write(&dir)?;

    if let Some(signal) = process::stop_signal() {
        return Ok(128u8.wrapping_add(signal as u8));
    }
    Ok(process::exit_code(status))
}
