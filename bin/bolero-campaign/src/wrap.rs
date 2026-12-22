//! `wrap -- <command>...`: one property's fuzzing run, as a test runner's
//! wrapper.
//!
//! The runner starts the wrapper in place of the property's process, once per
//! property.  The wrapper
//!
//! 1. makes the property's directory, keeping its corpus and artifacts and
//!    dropping the last run's records;
//! 2. chooses the property's budget (see [`crate::budget`]);
//! 3. runs the command with the engine's settings, bolero's report in the
//!    directory, and its output copied to `stdout.log` and `stderr.log`;
//! 4. if the property passed, merges its corpus down to the inputs that keep
//!    its coverage, so a corpus carried from campaign to campaign does not
//!    only grow;
//! 5. exits as the command did.

use crate::{
    budget::Budget,
    config::{Config, EngineKind},
    engine::{count_files, Engine, LibFuzzer},
    layout::PropertyDir,
    process, runner,
};
use anyhow::{Context, Result};
use std::{ffi::OsString, fs, time::Duration};

pub fn main(command: &[OsString]) -> Result<u8> {
    let config = Config::from_env()?;
    let runner = runner::detect(|name| std::env::var(name).ok())?;
    let property = runner.property();
    let dir = PropertyDir::new(&config.root, &property.binary, &property.test);
    for d in [dir.corpus(), dir.artifacts()] {
        fs::create_dir_all(&d).with_context(|| format!("creating {}", d.display()))?;
    }
    for record in dir.last_run_records() {
        match fs::remove_file(&record) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("removing {}", record.display()))
            }
            _ => {}
        }
    }
    fs::write(
        dir.id(),
        format!("{}\t{}\n", property.binary, property.test),
    )?;

    let budget = Budget::choose(&config, &PropertyDir::key(&property.binary, &property.test))?;
    fs::write(
        dir.budget(),
        format!("{}\t{}\n", budget.seconds, budget.reason.as_str()),
    )?;

    let engine: Box<dyn Engine> = match config.engine {
        EngineKind::LibFuzzer => Box::new(LibFuzzer {
            flags: config.libfuzzer_flags.clone(),
        }),
    };
    let mut cmd = process::command(command)?;
    runner.prepare(&mut cmd);
    cmd.envs(engine.fuzz_env(&dir, &budget)?);
    // Set for this run alone, so that the merge cannot replace the report.
    cmd.env("BOLERO_REPORT", dir.report());
    let status = process::run_teed(cmd, &dir.stdout_log(), &dir.stderr_log())?;

    // Only a passing property that fuzzed has a corpus worth merging.
    if status.success() && config.merge_seconds > 0 && count_files(&dir.corpus())? > 0 {
        let limit = Duration::from_secs(config.merge_seconds);
        match engine.minimize(&dir, command, runner.as_ref(), limit) {
            Ok(Some(m)) => fs::write(
                dir.minimized(),
                format!("{}\t{}\t{}\n", m.before, m.after, m.seconds),
            )?,
            Ok(None) => warn(&format!(
                "could not minimize the corpus of {}; keeping it (see {})",
                property.test,
                dir.merge_log().display()
            )),
            Err(error) => warn(&format!(
                "could not minimize the corpus of {}; keeping it: {error:#}",
                property.test
            )),
        }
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
