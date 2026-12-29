//! The wrapper writes `record.json` before starting the property so its name
//! and budget survive an interruption. It replaces the record atomically after
//! the test and again after any merge.

use crate::layout::{failing_inputs, PropertyDir};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;

pub const SCHEMA: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    /// The campaign the run was part of (see [`crate::campaign`]); `None` if
    /// none was started.
    #[serde(default)]
    pub campaign: Option<String>,
    /// Original binary and test names before conversion to directory slugs.
    pub binary: String,
    pub test: String,
    /// Runner and engine selected by `wrap`.
    pub runner: Option<String>,
    pub engine: Option<String>,
    pub budget: Option<BudgetRecord>,
    /// Pre-existing failure artifacts, excluding findings from earlier attempts
    /// in this campaign.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts_before: Vec<String>,
    /// Failure artifacts created or overwritten during this run, including
    /// earlier attempts in the same campaign. `None` until the run ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<String>>,
    /// How the property's process ended; `None` while it runs, or if the
    /// wrapper was killed with it.
    pub exit: Option<Exit>,
    /// The corpus merge after the run, if one was tried.
    pub merge: Option<Merge>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BudgetRecord {
    pub seconds: u64,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Code(i32),
    Signal(i32),
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum Merge {
    /// The corpus was replaced by the merged one.
    Merged {
        before: u64,
        after: u64,
        seconds: u64,
    },
    /// The old corpus stays; `reason` says why.
    Kept { reason: String },
}

impl Exit {
    /// Whether the property exited with status zero.
    pub fn passed(self) -> bool {
        self == Self::Code(0)
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Code(code) => write!(f, "exit code {code}"),
            Self::Signal(signal) => write!(f, "signal {signal}"),
        }
    }
}

impl Record {
    /// Returns findings still present on disk. For interrupted runs without a
    /// final list, use filenames absent from [`Self::artifacts_before`].
    pub fn failing(&self, dir: &PropertyDir) -> Result<Vec<String>> {
        let mut names = failing_inputs(&dir.artifacts())?;
        names.retain(|name| match &self.findings {
            Some(findings) => findings.contains(name),
            None => !self.artifacts_before.contains(name),
        });
        Ok(names)
    }

    /// The inputs that failed as this run's corpus was merged, which the
    /// wrapper leaves in `dir` with the corpus until the next merge.  It passes
    /// the property all the same, so only this shows them.
    pub fn failing_in_merge(&self, dir: &PropertyDir) -> Result<Vec<String>> {
        match self.merge {
            Some(Merge::Kept { .. }) => failing_inputs(&dir.merge_artifacts()),
            Some(Merge::Merged { .. }) | None => Ok(Vec::new()),
        }
    }

    /// Replaces `record.json` in `dir`.
    pub fn write(&self, dir: &PropertyDir) -> Result<()> {
        let (path, partial) = (dir.record(), dir.record_partial());
        let text = serde_json::to_string(self).expect("a record serializes") + "\n";
        fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
        fs::rename(&partial, &path).with_context(|| format!("writing {}", path.display()))
    }

    /// Reads the record if present. Warn and return `None` for malformed
    /// records.
    pub fn read(dir: &PropertyDir) -> Result<Option<Self>> {
        let path = dir.record();
        let text = match fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            r => r.with_context(|| format!("reading {}", path.display()))?,
        };
        match serde_json::from_slice(&text) {
            Ok(record) => Ok(Some(record)),
            Err(e) => {
                eprintln!(
                    "warning: bolero-campaign: {} is no record: {e}",
                    path.display()
                );
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir() -> (tempfile::TempDir, PropertyDir) {
        let root = tempfile::tempdir().unwrap();
        let dir = PropertyDir::new(root.path(), "b", "t");
        fs::create_dir_all(dir.corpus()).unwrap();
        (root, dir)
    }

    #[test]
    fn a_record_round_trips_in_its_json_shape() {
        let (_root, dir) = dir();
        let record = Record {
            schema: SCHEMA,
            campaign: Some("c1".into()),
            binary: "my-crate::fuzz".into(),
            test: "m::prop".into(),
            runner: Some("nextest".into()),
            engine: Some("libfuzzer".into()),
            budget: Some(BudgetRecord {
                seconds: 10,
                reason: "known".into(),
            }),
            artifacts_before: Vec::new(),
            findings: Some(vec!["crash-2".into()]),
            exit: Some(Exit::Signal(9)),
            merge: Some(Merge::Kept {
                reason: "the merge ran out of time".into(),
            }),
        };
        record.write(&dir).unwrap();
        let text = fs::read_to_string(dir.record()).unwrap();
        assert_eq!(
            text,
            "{\"schema\":1,\"campaign\":\"c1\",\"binary\":\"my-crate::fuzz\",\"test\":\"m::prop\",\
             \"runner\":\"nextest\",\"engine\":\"libfuzzer\",\
             \"budget\":{\"seconds\":10,\"reason\":\"known\"},\
             \"findings\":[\"crash-2\"],\"exit\":{\"signal\":9},\
             \"merge\":{\"outcome\":\"kept\",\"reason\":\"the merge ran out of time\"}}\n"
        );
        assert_eq!(Record::read(&dir).unwrap(), Some(record));
        assert!(!dir.record_partial().exists());
    }

    #[test]
    fn no_record_at_all_is_none() {
        let (_root, dir) = dir();
        assert_eq!(Record::read(&dir).unwrap(), None);
        fs::write(dir.record(), "{").unwrap();
        assert_eq!(Record::read(&dir).unwrap(), None);
    }

    #[test]
    fn a_file_that_is_not_text_is_no_record() {
        let (_root, dir) = dir();
        fs::write(dir.record(), b"\xff\xfe").unwrap();
        assert!(Record::read(&dir).unwrap().is_none());
    }
}
