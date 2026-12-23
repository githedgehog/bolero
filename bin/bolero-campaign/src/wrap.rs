//! `wrap -- <command>...`: one property's fuzzing run, as a test runner's
//! wrapper.
//!
//! The runner starts the wrapper in place of the property's process, once per
//! property.  The wrapper
//!
//! 1. makes the property's directory, keeping its corpus and artifacts and
//!    dropping the last run's records;
//! 2. chooses the property's budget (see [`crate::budget`]) and writes its
//!    record (see [`crate::record`]), again after each step below;
//! 3. runs the command with the engine's settings, bolero's report in the
//!    directory, and its output copied to `stdout.log` and `stderr.log`;
//! 4. if the property passed, merges its corpus down to the inputs that keep
//!    its coverage, so a corpus carried from campaign to campaign does not
//!    only grow;
//! 5. exits as the command did.
//!
//! SIGINT, SIGTERM or SIGHUP stop the wrapper after it has written its
//! record: a merge in progress is killed, with the processes it started, and
//! one not yet started does not start.  The wrapper then exits with 128 and
//! the signal's number.  The command itself gets such a signal from its
//! sender directly, sharing the wrapper's process group; a merge, in a group
//! of its own, would not, and would outlive a wrapper that died of it.

use crate::{
    budget::Budget,
    campaign,
    config::{Config, EngineKind},
    engine::{count_files, recover_corpus, Engine, LibFuzzer},
    layout::{failing_inputs, PropertyDir},
    process,
    record::{self, BudgetRecord, Exit, Merge, Record},
    runner,
};
use anyhow::{bail, Context, Result};
use std::{
    collections::BTreeMap,
    ffi::{CString, OsString},
    fs,
    os::unix::{ffi::OsStrExt, process::ExitStatusExt},
    path::Path,
    time::{Duration, SystemTime},
};

pub fn main(command: &[OsString]) -> Result<u8> {
    process::catch_stop_signals();
    let config = Config::from_env()?;
    let runner = runner::detect(|name| std::env::var(name).ok())?;
    let property = runner.property();
    let dir = PropertyDir::new(&config.root, &property.binary, &property.test);
    let campaign = campaign::current(&config.root)?;
    let last = Record::read(&dir)?.filter(|r| campaign.is_some() && r.campaign == campaign);
    // `list` refuses names that share a directory, but not every campaign
    // has a list.  A record from an earlier campaign may be a renamed test's.
    if let Some(other) = last
        .as_ref()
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
    // A retry that passes does not undo what the first attempt found.
    let found = match &last {
        Some(record) => record.failing(&dir)?,
        None => Vec::new(),
    };
    recover_corpus(&dir)?;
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

    let budget = Budget::choose(&config, &PropertyDir::key(&property.binary, &property.test))?;
    let engine: Box<dyn Engine> = match config.engine {
        EngineKind::LibFuzzer => Box::new(LibFuzzer {
            flags: config.libfuzzer_flags.clone(),
        }),
    };
    // Written now, so that a wrapper killed with its property still leaves
    // the names and the budget.
    let before = settled_artifact_times(&dir)?;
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
        artifacts_before: before
            .keys()
            .filter(|name| !found.contains(name))
            .cloned()
            .collect(),
        findings: None,
        exit: None,
        merge: None,
    };
    record.write(&dir)?;

    let mut cmd = process::command(command)?;
    runner.prepare(&mut cmd);
    cmd.envs(engine.fuzz_env(&dir, &budget)?);
    // Set for this run alone, so that the merge cannot replace the report.
    cmd.env("BOLERO_REPORT", dir.report());
    let status = process::run_teed(cmd, &dir.stdout_log(), &dir.stderr_log(), config.echo)?;
    record.exit = Some(match (status.code(), status.signal()) {
        (Some(code), _) => Exit::Code(code),
        (None, Some(signal)) => Exit::Signal(signal),
        (None, None) => Exit::Code(-1),
    });
    // Artifacts are named by content, so failing again on an input that an
    // earlier run kept adds no file, but writes the old one anew.
    record.findings = Some(
        artifact_times(&dir)?
            .into_iter()
            .filter(|(name, time)| found.contains(name) || before.get(name) != Some(time))
            .map(|(name, _)| name)
            .collect(),
    );
    record.write(&dir)?;

    // Only a passing property that fuzzed has a corpus worth merging, and
    // only if the wrapper is not being stopped.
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

/// [`artifact_times`] before a run, of files old enough that the run cannot
/// write one again within a tick of the file system's clock (a second, on
/// some), which would leave its time as it was.
fn settled_artifact_times(dir: &PropertyDir) -> Result<BTreeMap<String, SystemTime>> {
    const TICK: Duration = Duration::from_secs(2);
    let now = SystemTime::now();
    for (name, time) in artifact_times(dir)? {
        // One from the future may come from another machine's clock.
        if now.duration_since(time).map_or(true, |age| age < TICK) {
            // A file that is not ours keeps its time.  At worst the run fails
            // on it again within the same tick, and is `failed` but no finding.
            let _ = set_modified(&dir.artifacts().join(name), now - TICK);
        }
    }
    artifact_times(dir)
}

/// Sets a file's modification time by its path, which takes owning it, but not
/// being allowed to write to it as `File::set_modified` does.
fn set_modified(path: &Path, time: SystemTime) -> Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    let since = time.duration_since(SystemTime::UNIX_EPOCH)?;
    // SAFETY: a zeroed timespec is a valid one, and both are filled in below.
    let mut times: [libc::timespec; 2] = unsafe { std::mem::zeroed() };
    times[0].tv_nsec = libc::UTIME_OMIT;
    times[1].tv_sec = since.as_secs().try_into()?;
    times[1].tv_nsec = since.subsec_nanos().into();
    // SAFETY: utimensat(2) only reads the path and the two times.
    if unsafe { libc::utimensat(libc::AT_FDCWD, path.as_ptr(), times.as_ptr(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// The inputs that failed, and when each was last written.
fn artifact_times(dir: &PropertyDir) -> Result<BTreeMap<String, SystemTime>> {
    failing_inputs(&dir.artifacts())?
        .into_iter()
        .map(|name| {
            let path = dir.artifacts().join(&name);
            let time = fs::metadata(&path)
                .and_then(|m| m.modified())
                .with_context(|| format!("reading {}", path.display()))?;
            Ok((name, time))
        })
        .collect()
}

/// A warning on stderr; an annotation when GitHub Actions runs us.
fn warn(message: &str) {
    if std::env::var_os("GITHUB_ACTIONS").is_some_and(|v| v == "true") {
        eprintln!("::warning::{message}");
    } else {
        eprintln!("warning: bolero-campaign: {message}");
    }
}
