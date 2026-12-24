//! Replay saved corpora in an ordinary test build.
//!
//! `replay -- <command>...` wraps a single test. Look up its corpus under the
//! absolute path in `BOLERO_CAMPAIGN_REPLAY_ROOT`. If the root is unset or no
//! corpus is available, run the command unchanged. The wrapper uses exec so the
//! runner sees the test's own exit status.
//!
//! Set `BOLERO_CORPUS_DIRS` to the saved corpus when available. A nonempty
//! value supplied by the caller takes precedence. Bolero samples these inputs
//! by default. Set `BOLERO_CORPUS_REPLAY=all` for full replay.
//!
//! Leave campaign `artifacts/` out of ordinary runs. After fixing a bug, copy
//! its reproducer to the target's `crashes/` directory for regression testing.

use crate::{layout::PropertyDir, process, runner};
use anyhow::{Context, Result};
use std::{
    ffi::OsString,
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
};

/// Names the campaign root whose corpora ordinary runs replay.
pub const REPLAY_ROOT: &str = "BOLERO_CAMPAIGN_REPLAY_ROOT";

const USAGE: &str = "usage: bolero-campaign replay -- <command> [<arg>...]";

pub fn main(args: &[OsString]) -> Result<u8> {
    match args.first().and_then(|a| a.to_str()) {
        Some("--") if args.len() > 1 => wrapper(&args[1..]),
        _ => anyhow::bail!("{USAGE}"),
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

/// Finds a nonempty saved corpus unless the caller supplied one.
fn kept_corpus(root: &Path, binary: &str, test: &str) -> Option<PathBuf> {
    if corpus_named() {
        return None;
    }
    let dir = PropertyDir::new(root, binary, test);
    // An interrupted swap may have left the inputs in `corpus.old`.
    [dir.corpus(), dir.corpus_old()]
        .into_iter()
        .find(|corpus| inputs(corpus) > 0)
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
        if let Some(corpus) = kept_corpus(&root, &property.binary, &property.test) {
            cmd.env(CORPUS_DIRS, as_list(&corpus)?);
        }
    }
    let error = cmd.exec();
    Err(error).with_context(|| format!("running {:?}", command[0]))
}

/// Counts inputs available for replay. Bolero reads only non-hidden files
/// directly inside the directory and may sample them.
fn inputs(corpus: &Path) -> usize {
    std::fs::read_dir(corpus).map_or(0, |entries| {
        entries
            .flatten()
            .filter(|e| e.path().is_file() && !e.file_name().as_encoded_bytes().starts_with(b"."))
            .count()
    })
}
