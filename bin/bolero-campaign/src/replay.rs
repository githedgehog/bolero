//! `replay -- <command>...`: an ordinary test run's wrapper, which points
//! bolero at the corpus a campaign kept for the property, so the run replays
//! it.
//!
//! With `BOLERO_CAMPAIGN_REPLAY_ROOT` naming a campaign root and a corpus
//! there for this test, the command runs with `BOLERO_CORPUS_DIRS` set to it;
//! otherwise it runs unchanged.  Either way the wrapper becomes the command,
//! so the runner sees the test's own exit.  How much of the corpus bolero
//! replays is `BOLERO_CORPUS_REPLAY`'s business.

use crate::{layout::PropertyDir, process, runner};
use anyhow::{Context, Result};
use std::{ffi::OsString, os::unix::process::CommandExt};

/// Names the campaign root whose corpora ordinary runs replay.
pub const REPLAY_ROOT: &str = "BOLERO_CAMPAIGN_REPLAY_ROOT";

pub fn main(command: &[OsString]) -> Result<u8> {
    let mut cmd = process::command(command)?;
    let root = std::env::var_os(REPLAY_ROOT).filter(|r| !r.is_empty());
    if let Some(root) = root {
        let runner = runner::detect(|name| std::env::var(name).ok())?;
        let property = runner.property();
        let corpus = PropertyDir::new(root.as_ref(), &property.binary, &property.test).corpus();
        if corpus.is_dir() {
            cmd.env("BOLERO_CORPUS_DIRS", corpus);
        }
    }
    let error = cmd.exec();
    Err(error).with_context(|| format!("running {:?}", command[0]))
}
