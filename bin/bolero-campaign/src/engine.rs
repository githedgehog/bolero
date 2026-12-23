//! The fuzzing engine inside a property's process.
//!
//! An engine driver turns a property's directory and budget into the
//! environment its engine reads, and shrinks a corpus after a run if the
//! engine can.  Only libFuzzer so far.  Engines whose fuzzer runs in a process
//! of its own (AFL, honggfuzz) would also need a driver to watch the fuzzer's
//! stats file for the report; libFuzzer and LibAFL report from inside the
//! property's process.

use crate::{budget::Budget, layout::PropertyDir, process, record::Merge, runner::Runner};
use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    path::Path,
    time::{Duration, Instant},
};

pub trait Engine {
    /// The engine's name, for the record.
    fn name(&self) -> &'static str;

    /// The environment for one fuzzing run of the property in `dir`.
    fn fuzz_env(&self, dir: &PropertyDir, budget: &Budget) -> Result<Vec<(&'static str, String)>>;

    /// Shrinks the corpus in `dir` to the inputs that keep its coverage, by
    /// running `command` again, for at most `limit`.  Unless the merge
    /// succeeded, the old corpus stays, whatever the merge did.
    fn minimize(
        &self,
        dir: &PropertyDir,
        command: &[OsString],
        runner: &dyn Runner,
        limit: Duration,
    ) -> Result<Merge>;
}

/// libFuzzer, which bolero runs in the property's process and configures
/// with `BOLERO_LIBFUZZER_ARGS`.
pub struct LibFuzzer {
    /// Flags for every run, separated by spaces.
    pub flags: String,
}

impl LibFuzzer {
    /// bolero splits `BOLERO_LIBFUZZER_ARGS` on single spaces, so no part of
    /// it may hold one.  Others read it too (a VM runner forwarding the corpus
    /// into a guest, say), so keep its shape: flags, then the directories.
    fn args(&self, rest: &[String]) -> String {
        self.flags
            .split(' ')
            .filter(|f| !f.is_empty())
            .map(str::to_string)
            .chain(rest.iter().cloned())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// A path as one libFuzzer argument.
fn arg(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    if s.contains(char::is_whitespace) {
        bail!("{s} holds whitespace, which bolero's libFuzzer arguments cannot");
    }
    Ok(s.to_string())
}

impl LibFuzzer {
    /// `BOLERO_LIBFUZZER_ARGS` for a merge of the corpus in `dir` that may
    /// take `limit`.
    ///
    /// libFuzzer's merge ignores `-max_total_time`; it checks the time only
    /// while replaying seeds and fuzzing.  The flag is there for whatever
    /// runs the property, which may have to size a deadline of its own: n-vm
    /// reads it to decide how long the VM a property runs in may live, and
    /// without it gives a merge only the VM's fixed allowance.
    fn merge_args(&self, dir: &PropertyDir, limit: Duration) -> Result<String> {
        Ok(self.args(&[
            "-merge=1".to_string(),
            format!("-max_total_time={}", limit.as_secs()),
            format!("-artifact_prefix={}/", arg(&dir.merge_artifacts())?),
            arg(&dir.merged())?,
            arg(&dir.corpus())?,
        ]))
    }
}

impl Engine for LibFuzzer {
    fn name(&self) -> &'static str {
        "libfuzzer"
    }

    fn fuzz_env(&self, dir: &PropertyDir, budget: &Budget) -> Result<Vec<(&'static str, String)>> {
        let args = self.args(&[
            format!("-max_total_time={}", budget.seconds),
            format!("-artifact_prefix={}/", arg(&dir.artifacts())?),
            arg(&dir.corpus())?,
        ]);
        Ok(vec![("BOLERO_LIBFUZZER_ARGS", args)])
    }

    fn minimize(
        &self,
        dir: &PropertyDir,
        command: &[OsString],
        runner: &dyn Runner,
        limit: Duration,
    ) -> Result<Merge> {
        let started = Instant::now();
        let merged = dir.merged();
        let scratch = dir.merge_artifacts();
        // Left behind by a merge that was killed, if anything.
        remove_dir_if_present(&merged)?;
        remove_dir_if_present(&scratch)?;
        std::fs::create_dir(&merged)?;
        std::fs::create_dir(&scratch)?;
        let before = count_files(&dir.corpus())?;
        let mut cmd = process::command(command)?;
        // The runner names the test to libFuzzer's relaunch (see
        // `Runner::prepare`).
        runner.prepare(&mut cmd);
        cmd.env("BOLERO_LIBFUZZER_ARGS", self.merge_args(dir, limit)?);
        let status = process::run_logged(cmd, &dir.merge_log(), limit)?;
        let result = (|| {
            // Keep the old corpus unless libFuzzer says the merge succeeded: a
            // merge that ran the wrong test, or could not relaunch at all,
            // must not empty it.
            let kept = |reason: String| Ok(Merge::Kept { reason });
            match status {
                None => {
                    return kept(match process::stop_signal() {
                        Some(signal) => format!("the merge was stopped by signal {signal}"),
                        None => format!("the merge ran out of its {}s", limit.as_secs()),
                    })
                }
                Some(s) if !s.success() => {
                    return kept(format!("the merge exited with {}", process::exit_code(s)))
                }
                Some(_) => {}
            }
            if !merge_succeeded(&std::fs::read_to_string(dir.merge_log())?) {
                return kept("libFuzzer did not report a successful merge".into());
            }
            let after = count_files(&merged)?;
            if after == 0 {
                return kept("the merge kept no inputs".into());
            }
            remove_dir_if_present(&dir.corpus())?;
            std::fs::rename(&merged, dir.corpus())?;
            Ok(Merge::Merged {
                before,
                after,
                seconds: started.elapsed().as_secs(),
            })
        })();
        remove_dir_if_present(&merged)?;
        remove_dir_if_present(&scratch)?;
        result
    }
}

/// libFuzzer's outer merge process prints this once the merged corpus is
/// complete.  A runner that relays the process's output may tag each line
/// (n-vm relays a VM guest's stderr as `[guest.err] ...`), so bracketed tags
/// before it count for nothing.
fn merge_succeeded(log: &str) -> bool {
    log.lines().any(|line| {
        let mut rest = line;
        while let Some(tagged) = rest.strip_prefix('[') {
            match tagged.split_once("] ") {
                Some((_, after)) => rest = after,
                None => break,
            }
        }
        rest.starts_with("MERGE-OUTER: successful")
    })
}

fn remove_dir_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Files under `dir`, at any depth; 0 if it does not exist.
pub fn count_files(dir: &Path) -> Result<u64> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        r => r.with_context(|| format!("reading {}", dir.display()))?,
    };
    let mut n = 0;
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            n += count_files(&entry.path())?;
        } else if kind.is_file() {
            n += 1;
        }
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::Reason;

    #[test]
    fn the_args_keep_their_shape() {
        let engine = LibFuzzer {
            flags: "-max_len=4096  -len_control=0 ".into(),
        };
        let dir = PropertyDir::new(Path::new("/c"), "b", "t");
        let budget = Budget {
            seconds: 20,
            reason: Reason::Uniform,
        };
        assert_eq!(
            engine.fuzz_env(&dir, &budget).unwrap(),
            [(
                "BOLERO_LIBFUZZER_ARGS",
                "-max_len=4096 -len_control=0 -max_total_time=20 \
                 -artifact_prefix=/c/b/t/artifacts/ /c/b/t/corpus"
                    .to_string()
            )]
        );
        // No flags leaves no empty argument.
        let bare = LibFuzzer {
            flags: String::new(),
        };
        assert!(bare.fuzz_env(&dir, &budget).unwrap()[0]
            .1
            .starts_with("-max_total_time"));
    }

    #[test]
    fn a_merge_declares_its_limit_and_keeps_its_artifacts_beside_the_corpus() {
        let engine = LibFuzzer {
            flags: "-max_len=4096".into(),
        };
        let dir = PropertyDir::new(Path::new("/c"), "b", "t");
        assert_eq!(
            engine.merge_args(&dir, Duration::from_secs(600)).unwrap(),
            "-max_len=4096 -merge=1 -max_total_time=600 \
             -artifact_prefix=/c/b/t/merge.artifacts/ /c/b/t/corpus.merged /c/b/t/corpus"
        );
    }

    #[test]
    fn a_root_with_whitespace_is_refused() {
        let engine = LibFuzzer {
            flags: String::new(),
        };
        let dir = PropertyDir::new(Path::new("/my campaign"), "b", "t");
        let budget = Budget {
            seconds: 1,
            reason: Reason::Uniform,
        };
        assert!(engine.fuzz_env(&dir, &budget).is_err());
    }

    #[test]
    fn only_the_outer_success_line_counts() {
        assert!(merge_succeeded(
            "MERGE-OUTER: 3 files\nMERGE-OUTER: successful in 1 attempt(s)\n"
        ));
        assert!(!merge_succeeded("MERGE-INNER: successful\n"));
        assert!(!merge_succeeded("  MERGE-OUTER: successful\n"));
        assert!(merge_succeeded(
            "[guest.err] MERGE-OUTER: attempt 1\n[guest.err] MERGE-OUTER: successful in 1 attempt(s)\n"
        ));
        assert!(!merge_succeeded("[guest.err] MERGE-OUTER: attempt 1\n"));
        assert!(!merge_succeeded("[guest.err MERGE-OUTER: successful\n"));
    }
}
