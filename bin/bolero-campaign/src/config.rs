//! A campaign's settings, from `BOLERO_CAMPAIGN_*` environment variables.
//!
//! The test runner passes its environment through to each property's wrapper,
//! so the variables are how whoever starts a campaign configures it.

use anyhow::{anyhow, bail, Context, Result};
use std::path::PathBuf;

/// Where each property's directory goes.  Required.
pub const ROOT: &str = "BOLERO_CAMPAIGN_ROOT";
/// The time budget for each property, in seconds.  Required.
pub const SECONDS: &str = "BOLERO_CAMPAIGN_SECONDS";
/// An earlier campaign's `stats.jsonl`, to budget by; see [`crate::budget`].
pub const CALIBRATED: &str = "BOLERO_CAMPAIGN_CALIBRATED";
/// What to multiply the budget by for a property the index does not know, or
/// knows to have failed.  Required with [`CALIBRATED`].
pub const NEW_FACTOR: &str = "BOLERO_CAMPAIGN_NEW_FACTOR";
/// How long a corpus merge after the run may take, in seconds; 0 skips it.
pub const MERGE_SECONDS: &str = "BOLERO_CAMPAIGN_MERGE_SECONDS";
/// The engine inside the property's process.  Default `libfuzzer`.
pub const ENGINE: &str = "BOLERO_CAMPAIGN_ENGINE";
/// libFuzzer flags shared by every property, separated by spaces.
pub const LIBFUZZER_FLAGS: &str = "BOLERO_CAMPAIGN_LIBFUZZER_FLAGS";
/// `0` keeps a property's output out of the wrapper's own stdout and stderr
/// (it still goes to the property's logs).  `run` sets it, so that its
/// properties do not interleave their output.
pub const ECHO: &str = "BOLERO_CAMPAIGN_ECHO";

/// libFuzzer flags that make a run something else than fuzzing one corpus in
/// one process, or that override the arguments `wrap` puts after them.
const NOT_FOR_CAMPAIGNS: [&str; 12] = [
    "cleanse_crash",
    "exact_artifact_path",
    "fork",
    "help",
    "ignore_remaining_args",
    "jobs",
    "merge",
    "merge_control_file",
    "merge_inner",
    "minimize_crash",
    "set_cover_merge",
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
    /// The calibration index and the factor for properties not known to it.
    pub calibrated: Option<(PathBuf, u64)>,
    pub merge_seconds: u64,
    pub engine: EngineKind,
    pub libfuzzer_flags: String,
    pub echo: bool,
}

impl Config {
    /// The longest budget a property can get.
    pub fn longest(&self) -> u64 {
        let factor = self.calibrated.as_ref().map_or(1, |(_, factor)| *factor);
        self.seconds.saturating_mul(factor)
    }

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
        // Zero is no limit to the engine, not no time.
        let positive = |name: &str, value: String| match number(name, value)? {
            0 => bail!("{name} is 0; it must be at least 1"),
            n => Ok(n),
        };
        // nextest runs each test in its package's directory, where a relative
        // path would name something else for each.
        let absolute = |name: &str, value: String| {
            let path = PathBuf::from(value);
            if path.is_relative() {
                bail!("{name}={} is not an absolute path", path.display());
            }
            Ok(path)
        };
        let root = absolute(ROOT, required(ROOT)?)?;
        let seconds = positive(SECONDS, required(SECONDS)?)?;
        let calibrated = match get(CALIBRATED) {
            None => None,
            Some(index) => Some((
                absolute(CALIBRATED, index)?,
                positive(NEW_FACTOR, required(NEW_FACTOR)?)?,
            )),
        };
        let merge_seconds = match get(MERGE_SECONDS) {
            None => DEFAULT_MERGE_SECONDS,
            Some(v) => number(MERGE_SECONDS, v)?,
        };
        let engine = match get(ENGINE).as_deref() {
            None | Some("libfuzzer") => EngineKind::LibFuzzer,
            Some(other) => bail!("{ENGINE}={other:?}: the only engine so far is libfuzzer"),
        };
        let libfuzzer_flags = get(LIBFUZZER_FLAGS).unwrap_or_default();
        for flag in libfuzzer_flags.split(' ').filter(|f| !f.is_empty()) {
            // The corpora are this tool's to name, and it has a corpus and a
            // report for each run, not for several at once.
            if !flag.starts_with('-') {
                bail!("{LIBFUZZER_FLAGS}: {flag:?} is not a flag");
            }
            let name = flag.trim_start_matches('-').split('=').next();
            if name.is_some_and(|name| NOT_FOR_CAMPAIGNS.contains(&name)) {
                bail!("{LIBFUZZER_FLAGS}: {flag} is not for a campaign, which runs its tests in parallel, merges each corpus itself, and says where everything goes");
            }
        }
        Ok(Self {
            root,
            seconds,
            calibrated,
            merge_seconds,
            engine,
            libfuzzer_flags,
            echo: get(ECHO).as_deref() != Some("0"),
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
                calibrated: None,
                merge_seconds: 600,
                engine: EngineKind::LibFuzzer,
                libfuzzer_flags: String::new(),
                echo: true,
            }
        );
    }

    #[test]
    fn every_setting() {
        let c = config(&[
            (ROOT, "/c"),
            (SECONDS, "20"),
            (CALIBRATED, "/c/stats.jsonl"),
            (NEW_FACTOR, "4"),
            (MERGE_SECONDS, "0"),
            (ENGINE, "libfuzzer"),
            (LIBFUZZER_FLAGS, "-max_len=4096 -len_control=0"),
            (ECHO, "0"),
        ])
        .unwrap();
        assert_eq!(c.calibrated, Some(("/c/stats.jsonl".into(), 4)));
        assert_eq!(c.longest(), 80);
        assert!(!c.echo);
        assert_eq!(c.merge_seconds, 0);
        assert_eq!(c.libfuzzer_flags, "-max_len=4096 -len_control=0");
    }

    #[test]
    fn mistakes_are_named() {
        let error = |vars| config(vars).unwrap_err().to_string();
        assert!(error(&[(SECONDS, "20")]).contains(ROOT));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "")]).contains(SECONDS));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "20s")]).contains("whole number"));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "20"), (CALIBRATED, "/i")]).contains(NEW_FACTOR));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "20"), (ENGINE, "afl")]).contains("afl"));
        assert!(error(&[(ROOT, "c"), (SECONDS, "20")]).contains("not an absolute path"));
        assert!(error(&[(ROOT, "/c"), (SECONDS, "0")]).contains("at least 1"));
        let index = [
            (ROOT, "/c"),
            (SECONDS, "20"),
            (CALIBRATED, "i"),
            (NEW_FACTOR, "4"),
        ];
        assert!(error(&index).contains("not an absolute path"));
        let flags = |flags| {
            let vars = [(ROOT, "/c"), (SECONDS, "20"), (LIBFUZZER_FLAGS, flags)];
            config(&vars).unwrap_err().to_string()
        };
        assert!(flags("-max_len=9 /corpus").contains("not a flag"));
        for flag in [
            "-fork=2",
            "-ignore_remaining_args=1",
            "-max_len=9 -exact_artifact_path=/x",
        ] {
            assert!(flags(flag).contains("not for a campaign"), "{flag}");
        }
        let factor = [
            (ROOT, "/c"),
            (SECONDS, "20"),
            (CALIBRATED, "/i"),
            (NEW_FACTOR, "0"),
        ];
        assert!(error(&factor).contains("at least 1"));
    }
}
