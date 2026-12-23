//! The wrapper's record of one property's run: `record.json`.
//!
//! The wrapper writes it when the run starts, so a wrapper killed with its
//! property still leaves the names and the budget, and again when the run and
//! the merge are over.  Each write replaces the file whole.
//!
//! It replaces the tab-separated `id`, `budget` and `minimized` files of
//! earlier campaigns, which [`Record::read`] still reads for a directory no
//! run has written a record to since.

use crate::layout::{failing_inputs, PropertyDir};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{fs, path::Path};

pub const SCHEMA: u32 = 1;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Record {
    pub schema: u32,
    /// The campaign the run was part of (see [`crate::campaign`]); `None` if
    /// none was started, or for a record from before campaigns had IDs.
    #[serde(default)]
    pub campaign: Option<String>,
    /// The names the property's directory slugs came from.
    pub binary: String,
    pub test: String,
    /// The test runner and the engine, as `wrap` knew them.
    pub runner: Option<String>,
    pub engine: Option<String>,
    pub budget: Option<BudgetRecord>,
    /// The artifacts earlier runs had left when this one started, by name,
    /// so that a finding since fixed is not taken for this run's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub artifacts_before: Vec<String>,
    /// The artifacts this run wrote, new or over an earlier run's, and those
    /// of earlier attempts at it in the same campaign.  `None` until the run
    /// is over; see [`Record::failing`].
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
    /// Whether the property's process ended as a passing test does.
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
    /// The inputs that failed in this run, of those still in `dir`.  A record
    /// that does not say, its wrapper killed with the property, leaves the
    /// ones that were not there before.
    pub fn failing(&self, dir: &PropertyDir) -> Result<Vec<String>> {
        let mut names = failing_inputs(&dir.artifacts())?;
        names.retain(|name| match &self.findings {
            Some(findings) => findings.contains(name),
            None => !self.artifacts_before.contains(name),
        });
        Ok(names)
    }

    /// Replaces `record.json` in `dir`.
    pub fn write(&self, dir: &PropertyDir) -> Result<()> {
        let (path, partial) = (dir.record(), dir.record_partial());
        let text = serde_json::to_string(self).expect("a record serializes") + "\n";
        fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
        fs::rename(&partial, &path).with_context(|| format!("writing {}", path.display()))
    }

    /// The record in `dir`: `record.json`, or what an earlier campaign's
    /// `id`, `budget` and `minimized` say.  `None` if there is neither.
    pub fn read(dir: &PropertyDir) -> Result<Option<Self>> {
        if let Some(text) = read_if_present(&dir.record())? {
            let record = serde_json::from_str(&text)
                .with_context(|| format!("reading {}", dir.record().display()))?;
            return Ok(Some(record));
        }
        let legacy = |path: &Path| -> Result<Option<Vec<String>>> {
            Ok(read_if_present(path)?.map(|text| {
                let text = text.trim_end();
                text.split('\t').map(str::to_string).collect()
            }))
        };
        let (id, budget, minimized) = (
            legacy(&dir.legacy_id())?,
            legacy(&dir.legacy_budget())?,
            legacy(&dir.legacy_minimized())?,
        );
        if id.is_none() && budget.is_none() && minimized.is_none() {
            return Ok(None);
        }
        let id = id.unwrap_or_default();
        let field = |v: &Option<Vec<String>>, i: usize| v.as_ref().and_then(|v| v.get(i)).cloned();
        let number = |v: &Option<Vec<String>>, i: usize| field(v, i).and_then(|s| s.parse().ok());
        Ok(Some(Self {
            schema: 0,
            campaign: None,
            binary: id.first().cloned().unwrap_or_default(),
            test: id.get(1).cloned().unwrap_or_default(),
            runner: None,
            engine: None,
            budget: number(&budget, 0).map(|seconds| BudgetRecord {
                seconds,
                reason: field(&budget, 1).unwrap_or_default(),
            }),
            artifacts_before: Vec::new(),
            findings: None,
            exit: None,
            merge: match (
                number(&minimized, 0),
                number(&minimized, 1),
                number(&minimized, 2),
            ) {
                (Some(before), Some(after), Some(seconds)) => Some(Merge::Merged {
                    before,
                    after,
                    seconds,
                }),
                _ => None,
            },
        }))
    }
}

fn read_if_present(path: &Path) -> Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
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
    fn an_earlier_campaigns_files_are_read() {
        let (_root, dir) = dir();
        fs::write(dir.legacy_id(), "my-crate::fuzz\tm::prop\n").unwrap();
        fs::write(dir.legacy_budget(), "40\tnew\n").unwrap();
        fs::write(dir.legacy_minimized(), "9\t3\t1\n").unwrap();
        let record = Record::read(&dir).unwrap().unwrap();
        assert_eq!(record.binary, "my-crate::fuzz");
        assert_eq!(record.test, "m::prop");
        assert_eq!(
            record.budget,
            Some(BudgetRecord {
                seconds: 40,
                reason: "new".into()
            })
        );
        assert_eq!(
            record.merge,
            Some(Merge::Merged {
                before: 9,
                after: 3,
                seconds: 1
            })
        );
    }

    #[test]
    fn no_record_at_all_is_none() {
        let (_root, dir) = dir();
        assert_eq!(Record::read(&dir).unwrap(), None);
    }
}
