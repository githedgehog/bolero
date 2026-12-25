//! The engine driver translates a property's directory and budget into
//! environment variables for the fuzzing engine. Currently only libFuzzer is
//! supported.

use crate::{budget::Budget, layout::PropertyDir};
use anyhow::{bail, Context, Result};
use std::path::Path;

pub trait Engine {
    /// The engine's name, for the record.
    fn name(&self) -> &'static str;

    /// The environment for one fuzzing run of the property in `dir`.
    fn fuzz_env(&self, dir: &PropertyDir, budget: &Budget) -> Result<Vec<(&'static str, String)>>;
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
fn arg(path: &Path) -> Result<String> {
    let s = path
        .to_str()
        .with_context(|| format!("{} is not UTF-8", path.display()))?;
    if s.contains(char::is_whitespace) {
        bail!("{s} holds whitespace, which separates libFuzzer's arguments");
    }
    Ok(s.to_string())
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
}
