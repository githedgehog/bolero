//! Campaign settings inherited by each wrapper through `BOLERO_CAMPAIGN_*`
//! environment variables.

use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;

/// Absolute path to the campaign root. Required by `wrap`.
pub const ROOT: &str = "BOLERO_CAMPAIGN_ROOT";
/// Required time budget per property, in seconds.
pub const SECONDS: &str = "BOLERO_CAMPAIGN_SECONDS";
/// Merge timeout in seconds. Set to 0 to skip merging.
pub const MERGE_SECONDS: &str = "BOLERO_CAMPAIGN_MERGE_SECONDS";
/// Fuzzing engine. Currently only `libfuzzer` is supported.
pub const ENGINE: &str = "BOLERO_CAMPAIGN_ENGINE";
/// libFuzzer flags shared by every property, separated by whitespace.
pub const LIBFUZZER_FLAGS: &str = "BOLERO_CAMPAIGN_LIBFUZZER_FLAGS";

/// Reject flags that change how many processes or corpora libFuzzer uses,
/// override wrapper settings, select another mode or mask failures.
const NOT_FOR_CAMPAIGNS: [&str; 15] = [
    "cleanse_crash",
    "error_exitcode",
    "exact_artifact_path",
    "fork",
    "help",
    "ignore_remaining_args",
    "interrupt_exitcode",
    "jobs",
    "merge",
    "merge_control_file",
    "merge_inner",
    "minimize_crash",
    "set_cover_merge",
    "timeout_exitcode",
    "workers",
];

const DEFAULT_MERGE_SECONDS: u64 = 600;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EngineKind {
    LibFuzzer,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub root: PathBuf,
    pub seconds: u64,
    pub merge_seconds: u64,
    pub engine: EngineKind,
    pub libfuzzer_flags: String,
}

impl Config {
    pub fn from_env() -> Result<Self> {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    /// Reads the settings through `lookup`, which returns a variable's value,
    /// or `None` when it is unset.  An empty value counts as unset.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self> {
        let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
        let required = |name: &str| get(name).ok_or_else(|| anyhow!("{name} is not set"));
        let number = |name: &str, value: String| {
            value
                .parse::<u64>()
                .with_context(|| format!("{name}={value:?} is not a whole number"))
        };
        // libFuzzer treats zero as unlimited.
        let positive = |name: &str, value: String| match number(name, value)? {
            0 => bail!("{name} is 0; it must be at least 1"),
            n => Ok(n),
        };
        // nextest runs each test in its package directory, so relative paths
        // can resolve differently across packages.
        let absolute = |name: &str, value: String| {
            let path = PathBuf::from(value);
            if path.is_relative() {
                bail!("{name}={} is not an absolute path", path.display());
            }
            Ok(path)
        };
        let root = absolute(ROOT, required(ROOT)?)?;
        let seconds = positive(SECONDS, required(SECONDS)?)?;
        let merge_seconds = match get(MERGE_SECONDS) {
            None => DEFAULT_MERGE_SECONDS,
            Some(v) => number(MERGE_SECONDS, v)?,
        };
        let engine = match get(ENGINE).as_deref() {
            None | Some("libfuzzer") => EngineKind::LibFuzzer,
            Some(other) => bail!("{ENGINE}={other:?}: the only engine so far is libfuzzer"),
        };
        let libfuzzer_flags = get(LIBFUZZER_FLAGS).unwrap_or_default();
        for flag in libfuzzer_flags.split_whitespace() {
            // Only the wrapper can supply corpus paths.
            if !flag.starts_with('-') {
                bail!("{LIBFUZZER_FLAGS}: {flag:?} is not a flag");
            }
            let name = flag.trim_start_matches('-').split('=').next();
            if name.is_some_and(|name| NOT_FOR_CAMPAIGNS.contains(&name)) {
                bail!("{LIBFUZZER_FLAGS}: {flag} is not for a campaign, which runs its tests in parallel, merges each corpus itself, goes by exit codes, and says where everything goes");
            }
        }
        Ok(Self {
            root,
            seconds,
            merge_seconds,
            engine,
            libfuzzer_flags,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(vars: &[(&str, &str)]) -> Result<Config> {
        let vars: HashMap<_, _> = vars
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        Config::from_lookup(|name| vars.get(name).cloned())
    }

    #[test]
    fn the_least_a_campaign_needs() {
        let c = config(&[(ROOT, "/c"), (SECONDS, "20")]).unwrap();
        assert_eq!(
            c,
            Config {
                root: "/c".into(),
                seconds: 20,
                merge_seconds: 600,
                engine: EngineKind::LibFuzzer,
                libfuzzer_flags: String::new(),
            }
        );
    }

    #[test]
    fn every_setting() {
        let c = config(&[
            (ROOT, "/c"),
            (SECONDS, "20"),
            (MERGE_SECONDS, "0"),
            (ENGINE, "libfuzzer"),
            (LIBFUZZER_FLAGS, "-max_len=4096 -len_control=0"),
        ])
        .unwrap();
        assert_eq!(c.merge_seconds, 0);
        assert_eq!(c.libfuzzer_flags, "-max_len=4096 -len_control=0");
    }

    #[test]
    fn mistakes_are_named() {
        let error = |vars| config(vars).unwrap_err().to_string();
        assert!(error(&[(SECONDS, "20")]).contains(ROOT));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "")]).contains(SECONDS));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "20s")]).contains("whole number"));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "20"), (ENGINE, "afl")]).contains("afl"));
        assert!(error(&[(ROOT, "c"), (SECONDS, "20")]).contains("not an absolute path"));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "0")]).contains("at least 1"));
        let flags = |flags| {
            let vars = [(ROOT, "/c"), (SECONDS, "20"), (LIBFUZZER_FLAGS, flags)];
            config(&vars).unwrap_err().to_string()
        };
        assert!(flags("-max_len=9 /corpus").contains("not a flag"));
        for flag in [
            "-fork=2",
            "-ignore_remaining_args=1",
            "-max_len=9\n-jobs=2",
            "-max_len=9 -exact_artifact_path=/x",
            "-error_exitcode=0",
        ] {
            assert!(flags(flag).contains("not for a campaign"), "{flag}");
        }
    }
}
