//! The engine driver configures fuzzing runs and optional corpus merges.
//! Currently only libFuzzer is supported.

use crate::{
    budget::Budget,
    layout::{failing_inputs, PropertyDir},
    process,
    record::Merge,
    runner::Runner,
};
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

    /// Reruns `command` with a time limit to reduce the corpus while preserving
    /// coverage. Replace the corpus only after a successful merge.
    fn minimize(
        &self,
        dir: &PropertyDir,
        command: &[OsString],
        runner: &dyn Runner,
        limit: Duration,
    ) -> Result<Merge>;
}

/// Default per-input timeout in seconds. libFuzzer normally allows 20 minutes
/// and checks periodically. A shorter timeout gives it time to save a hanging
/// input before the test runner stops the process.
const TIMEOUT: u64 = 240;

/// Bolero configures the in-process libFuzzer engine through
/// `BOLERO_LIBFUZZER_ARGS`.
pub struct LibFuzzer {
    /// Flags for every run, separated by whitespace.
    pub flags: String,
}

impl LibFuzzer {
    /// Bolero splits `BOLERO_LIBFUZZER_ARGS` on spaces. Keep flags before
    /// directories so runners can identify paths to forward into a VM.
    fn args(&self, rest: &[String]) -> String {
        let timeout = (!self.flags.contains("-timeout=")).then(|| format!("-timeout={TIMEOUT}"));
        self.flags
            .split_whitespace()
            .map(str::to_string)
            .chain(timeout)
            .chain(rest.iter().cloned())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// A path as one libFuzzer argument.
pub fn arg(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    if s.contains(char::is_whitespace) {
        bail!("{s} holds whitespace, which separates libFuzzer's arguments");
    }
    Ok(s.to_string())
}

impl LibFuzzer {
    /// Builds `BOLERO_LIBFUZZER_ARGS` for a corpus merge.
    ///
    /// Omit `-max_len`, which can truncate older inputs, and `-only_ascii`,
    /// which assumes the output contains only ASCII. Existing corpora may
    /// contain longer inputs or arbitrary bytes.
    ///
    /// libFuzzer ignores `-max_total_time` during a merge. Pass the limit for
    /// external runners that use it to set their own deadlines, such as a VM's
    /// lifetime. The wrapper enforces the merge timeout.
    fn merge_args(&self, dir: &PropertyDir, limit: Duration) -> Result<String> {
        const LIMITS: [&str; 2] = ["max_len", "only_ascii"];
        let flags = self.flags.split_whitespace().filter(|flag| {
            let name = flag.trim_start_matches('-').split('=').next();
            !name.is_some_and(|name| LIMITS.contains(&name))
        });
        let merge = Self {
            flags: flags.collect::<Vec<_>>().join(" "),
        };
        Ok(merge.args(&[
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
        // Discard scratch data from an interrupted merge.
        remove_dir_if_present(&merged)?;
        remove_dir_if_present(&scratch)?;
        std::fs::create_dir(&merged)?;
        std::fs::create_dir(&scratch)?;
        let before = count_files(&dir.corpus())?;
        let mut cmd = process::command(command)?;
        // Relaunch the same property during the merge.
        runner.prepare(&mut cmd);
        cmd.env("BOLERO_LIBFUZZER_ARGS", self.merge_args(dir, limit)?);
        // Preserve the fuzzing report across the merge.
        cmd.env_remove("BOLERO_REPORT");
        let status = process::run_logged(cmd, &dir.merge_log(), limit)?;
        let result = (|| {
            // A command that ran the wrong test can exit successfully without
            // merging anything. Require confirmation from libFuzzer.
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
            // libFuzzer can skip a crashing input on restart. Keep the original
            // corpus so we retain the reproducer.
            if !failing_inputs(&scratch)?.is_empty() {
                return kept("an input failed during the merge, which left it out".into());
            }
            match merge_attempts(&String::from_utf8_lossy(&std::fs::read(dir.merge_log())?)) {
                None => return kept("libFuzzer did not report a successful merge".into()),
                Some(1) => {}
                Some(_) => {
                    return kept(
                        "the merge had to start again, and may have left inputs out".into(),
                    )
                }
            }
            let after = count_files(&merged)?;
            if after == 0 {
                return kept("the merge kept no inputs".into());
            }
            replace_corpus(dir)?;
            Ok(Merge::Merged {
                before,
                after,
                seconds: started.elapsed().as_secs(),
            })
        })();
        remove_dir_if_present(&merged)?;
        // Keep crash artifacts for diagnosis until the next merge.
        if count_files(&scratch)? == 0 {
            remove_dir_if_present(&scratch)?;
        }
        result
    }
}

/// Reads the attempt count from libFuzzer's merge success message. The outer
/// process retries when the inner process dies.
///
/// Ignore bracketed prefixes that runners add to relayed output, such as
/// `[guest.err]`.
fn merge_attempts(log: &str) -> Option<u64> {
    log.lines().find_map(|line| {
        let mut rest = line;
        while let Some(tagged) = rest.strip_prefix('[') {
            match tagged.split_once("] ") {
                Some((_, after)) => rest = after,
                None => break,
            }
        }
        rest.strip_prefix("MERGE-OUTER: successful in ")?
            .split_once(' ')?
            .0
            .parse()
            .ok()
    })
}

/// Renames `corpus` to `corpus.old` before installing `corpus.merged`. Keep the
/// backup until the second rename succeeds so [`recover_corpus`] can recover
/// from an interruption between renames.
fn replace_corpus(dir: &PropertyDir) -> Result<()> {
    let (corpus, old, merged) = (dir.corpus(), dir.corpus_old(), dir.merged());
    remove_dir_if_present(&old)?;
    std::fs::rename(&corpus, &old)
        .with_context(|| format!("setting aside {}", corpus.display()))?;
    if let Err(error) = std::fs::rename(&merged, &corpus) {
        std::fs::rename(&old, &corpus).with_context(|| {
            format!(
                "restoring the corpus from {}, where it is still",
                old.display()
            )
        })?;
        return Err(error).with_context(|| format!("replacing {}", corpus.display()));
    }
    // The new corpus is usable even if cleanup fails.
    let _ = remove_dir_if_present(&old);
    Ok(())
}

/// Finishes or rolls back an interrupted swap. Keep a nonempty `corpus` and
/// otherwise restore `corpus.old`. Call before creating `corpus`.
pub fn recover_corpus(dir: &PropertyDir) -> Result<()> {
    let (corpus, old) = (dir.corpus(), dir.corpus_old());
    if !old.exists() {
        return Ok(());
    }
    if count_files(&corpus)? > 0 {
        return remove_dir_if_present(&old);
    }
    remove_dir_if_present(&corpus)?;
    std::fs::rename(&old, &corpus)
        .with_context(|| format!("restoring the corpus from {}", old.display()))
}

fn remove_dir_if_present(path: &Path) -> Result<()> {
    match std::fs::remove_dir_all(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

/// Counts files recursively, including links to files but skipping hidden
/// files. A missing directory counts as empty.
pub fn count_files(dir: &Path) -> Result<u64> {
    let entries = match std::fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        r => r.with_context(|| format!("reading {}", dir.display()))?,
    };
    let mut n = 0;
    for entry in entries {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            n += count_files(&entry.path())?;
        } else if entry.path().is_file() && !entry.file_name().as_encoded_bytes().starts_with(b".")
        {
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
            flags: "-max_len=4096\n\t-len_control=0 ".into(),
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
                "-max_len=4096 -len_control=0 -timeout=240 -max_total_time=20 \
                 -artifact_prefix=/c/b/t/artifacts/ /c/b/t/corpus"
                    .to_string()
            )]
        );
        // An empty flag list must not introduce an empty argument.
        let bare = LibFuzzer {
            flags: String::new(),
        };
        assert!(bare.fuzz_env(&dir, &budget).unwrap()[0]
            .1
            .starts_with("-timeout=240 -max_total_time"));
        let own = LibFuzzer {
            flags: "-timeout=9".into(),
        };
        assert!(own.fuzz_env(&dir, &budget).unwrap()[0]
            .1
            .starts_with("-timeout=9 -max_total_time"));
    }

    #[test]
    fn a_merge_declares_its_limit_and_keeps_its_artifacts_beside_the_corpus() {
        let engine = LibFuzzer {
            flags: "-max_len=4096 -use_value_profile=1 -only_ascii=1".into(),
        };
        let dir = PropertyDir::new(Path::new("/c"), "b", "t");
        assert_eq!(
            engine.merge_args(&dir, Duration::from_secs(600)).unwrap(),
            "-use_value_profile=1 -timeout=240 -merge=1 -max_total_time=600 \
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

    /// Creates each named corpus with one input of the same name. Append `/` to
    /// create an empty corpus.
    fn corpora(names: &[&str]) -> (tempfile::TempDir, PropertyDir) {
        let root = tempfile::tempdir().unwrap();
        let dir = PropertyDir::new(root.path(), "b", "t");
        for name in names {
            let bare = name.trim_end_matches('/');
            let path = dir.corpus().with_file_name(bare);
            std::fs::create_dir_all(&path).unwrap();
            if bare == *name {
                std::fs::write(path.join(name), "x").unwrap();
            }
        }
        (root, dir)
    }

    #[test]
    fn a_merged_corpus_takes_the_old_ones_place() {
        let (_root, dir) = corpora(&["corpus", "corpus.merged"]);
        replace_corpus(&dir).unwrap();
        assert!(dir.corpus().join("corpus.merged").exists());
        assert!(!dir.corpus().join("corpus").exists());
        assert!(!dir.corpus_old().exists() && !dir.merged().exists());
    }

    #[test]
    fn a_corpus_that_cannot_be_replaced_stays() {
        let (_root, dir) = corpora(&["corpus"]);
        assert!(replace_corpus(&dir).is_err());
        assert!(dir.corpus().join("corpus").exists());
    }

    /// Every state a kill can leave `replace_corpus` in.
    #[test]
    fn an_interrupted_replacement_keeps_a_whole_corpus() {
        for (left, kept) in [
            (&["corpus", "corpus.merged"][..], "corpus"),
            (&["corpus.old", "corpus.merged"], "corpus.old"),
            (&["corpus/", "corpus.old"], "corpus.old"),
            (&["corpus", "corpus.old"], "corpus"),
        ] {
            let (_root, dir) = corpora(left);
            recover_corpus(&dir).unwrap();
            assert!(dir.corpus().join(kept).exists(), "{left:?}");
            assert!(!dir.corpus_old().exists(), "{left:?}");
        }
    }

    #[test]
    fn only_the_outer_success_line_counts() {
        let attempts = merge_attempts;
        assert_eq!(
            attempts("MERGE-OUTER: 3 files\nMERGE-OUTER: successful in 1 attempt(s)\n"),
            Some(1)
        );
        assert_eq!(
            attempts("MERGE-OUTER: successful in 12 attempt(s)\n"),
            Some(12)
        );
        assert_eq!(attempts("MERGE-INNER: successful in 1 attempt(s)\n"), None);
        assert_eq!(
            attempts("  MERGE-OUTER: successful in 1 attempt(s)\n"),
            None
        );
        assert_eq!(
            attempts("[guest.err] MERGE-OUTER: attempt 1\n[guest.err] MERGE-OUTER: successful in 1 attempt(s)\n"),
            Some(1)
        );
        assert_eq!(attempts("[guest.err] MERGE-OUTER: attempt 1\n"), None);
        assert_eq!(
            attempts("[guest.err MERGE-OUTER: successful in 1 attempt(s)\n"),
            None
        );
    }

    /// Match Bolero's handling of hidden files and symlinks.
    #[test]
    fn a_link_is_an_input_and_a_hidden_file_is_not() {
        let (_root, dir) = corpora(&["corpus/", "corpus.old"]);
        std::fs::write(dir.corpus().join(".gitkeep"), "").unwrap();
        assert_eq!(count_files(&dir.corpus()).unwrap(), 0);
        recover_corpus(&dir).unwrap();
        assert!(dir.corpus().join("corpus.old").exists());
        std::os::unix::fs::symlink("corpus.old", dir.corpus().join("link")).unwrap();
        std::os::unix::fs::symlink("nowhere", dir.corpus().join("broken")).unwrap();
        assert_eq!(count_files(&dir.corpus()).unwrap(), 2);
    }
}
