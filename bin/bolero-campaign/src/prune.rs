//! `prune <root>`: drop the corpora of tests the campaign did not list,
//! before the campaign's corpora are kept for the next one (a CI cache, say).
//!
//! It goes by the campaign's test list (see `list`) rather than by what ran,
//! so an interrupted campaign keeps the corpora of the properties it never
//! reached.  It refuses, deleting nothing, unless the list is the latest
//! campaign's (see [`crate::campaign`]), some property ran in that campaign,
//! and the list names every property that did: a list that misses one was made
//! by another filter than the run, and would cost others their corpora too.
//!
//! Most of a campaign's tests are no properties, and leave only their logs and
//! record.  `prune` drops those too, if the test passed in this campaign.

use crate::{
    campaign,
    layout::{self, PropertyDir},
    list,
    record::{Exit, Record},
};
use anyhow::{bail, Context, Result};
use std::{fs, io::Write as _, path::Path};

/// What `prune` did.
#[derive(Debug, PartialEq, Eq)]
pub struct Pruned {
    pub ran: usize,
    pub dropped: Vec<String>,
    pub corpora: usize,
    pub inputs: u64,
    pub bytes: u64,
}

impl Pruned {
    pub fn summary(&self) -> String {
        format!(
            "fuzz corpus: {} corpora, {} inputs, {} MiB; {} tests ran; dropped {} the campaign no longer lists",
            self.corpora,
            self.inputs,
            self.bytes / (1 << 20),
            self.ran,
            self.dropped.len()
        )
    }
}

pub fn prune(root: &Path) -> Result<Pruned> {
    let id = campaign::required(root)?;
    let known = match list::read(root)? {
        Some((Some(campaign), known)) if campaign == id && !known.is_empty() => known,
        _ => bail!(
            "no test list from this campaign ({}); not keeping its corpus",
            list::tests_file(root).display()
        ),
    };
    let mut ran = 0;
    let mut gone = Vec::new();
    let mut unlisted = Vec::new();
    let mut idle = Vec::new();
    for (key, dir) in layout::property_dirs(root)? {
        let property = PropertyDir::at(dir.clone());
        // Anything else is not a property's directory, whatever it is.
        let ours = [property.record(), property.corpus(), property.artifacts()];
        if !ours.iter().any(|p| p.exists()) {
            continue;
        }
        let record =
            Record::read(&property)?.filter(|r| r.campaign.as_deref() == Some(id.as_str()));
        let now = record.is_some();
        if now {
            ran += 1;
        }
        if !known.contains(&key) {
            if now {
                unlisted.push(key.clone());
            }
            gone.push((key, dir));
        } else if record.and_then(|r| r.exit).is_some_and(Exit::passed) && kept_nothing(&property)?
        {
            idle.push(dir);
        }
    }
    if ran == 0 {
        bail!("no property ran this campaign; not keeping its corpus");
    }
    if let Some(first) = unlisted.first() {
        bail!(
            "{} of the {ran} tests that ran are not in this campaign's test list ({}), {first} first; not pruning by it",
            unlisted.len(),
            list::tests_file(root).display()
        );
    }
    for dir in gone.iter().map(|(_, dir)| dir).chain(&idle) {
        fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
    }

    let (mut corpora, mut inputs, mut bytes) = (0, 0, 0);
    for (_, dir) in layout::property_dirs(root)? {
        let corpus = dir.join("corpus");
        let (n, size) = files_and_bytes(&corpus)?;
        if fs::read_dir(&corpus).is_ok_and(|mut d| d.next().is_some()) {
            corpora += 1;
        }
        inputs += n;
        bytes += size;
    }
    Ok(Pruned {
        ran,
        dropped: gone.into_iter().map(|(key, _)| key).collect(),
        corpora,
        inputs,
        bytes,
    })
}

/// Whether a run left neither a report nor an input.
fn kept_nothing(property: &PropertyDir) -> Result<bool> {
    Ok(!property.report().exists()
        && files_and_bytes(&property.corpus())?.0 == 0
        && files_and_bytes(&property.artifacts())?.0 == 0)
}

/// Files under `dir` at any depth, and their bytes; nothing if it is missing.
fn files_and_bytes(dir: &Path) -> Result<(u64, u64)> {
    let entries = match fs::read_dir(dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((0, 0)),
        r => r.with_context(|| format!("reading {}", dir.display()))?,
    };
    let (mut n, mut bytes) = (0, 0);
    for entry in entries {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            let (m, b) = files_and_bytes(&entry.path())?;
            n += m;
            bytes += b;
        } else if kind.is_file() {
            n += 1;
            bytes += entry.metadata()?.len();
        }
    }
    Ok((n, bytes))
}

pub fn main(args: &[std::ffi::OsString]) -> Result<u8> {
    let [root] = args else {
        bail!("usage: bolero-campaign prune <campaign root>");
    };
    let pruned = prune(Path::new(root))?;
    let summary = pruned.summary();
    println!("{summary}");
    // GitHub Actions shows this file on the run's page.
    if let Some(path) = std::env::var_os("GITHUB_STEP_SUMMARY").filter(|p| !p.is_empty()) {
        let mut file = fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(path)?;
        writeln!(file, "{summary}")?;
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A run of the property `key` in `campaign`, one input kept.
    fn ran(root: &Path, key: &str, campaign: Option<&str>) {
        let dir = PropertyDir::at(root.join(key));
        fs::create_dir_all(dir.corpus()).unwrap();
        fs::write(dir.corpus().join("input"), "12345").unwrap();
        Record {
            campaign: campaign.map(str::to_string),
            ..Record::default()
        }
        .write(&dir)
        .unwrap();
    }

    fn list(root: &Path, id: &str, keys: &[&str]) {
        let text = format!("# campaign {id}\n{}\n", keys.join("\n"));
        fs::write(list::tests_file(root), text).unwrap();
    }

    /// A campaign that ran `b/kept`, over a root where an earlier one ran
    /// `b/old`, and whose test list names `listed`.
    fn campaign(listed: &[&str]) -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        ran(r, "b/old", Some("earlier"));
        let id = campaign::start(r).unwrap();
        ran(r, "b/kept", Some(&id));
        list(r, &id, listed);
        root
    }

    fn refusal(root: &Path) -> String {
        let error = prune(root).unwrap_err().to_string();
        assert!(root.join("b/old/corpus/input").exists());
        assert!(root.join("b/kept/corpus/input").exists());
        error
    }

    #[test]
    fn unlisted_corpora_go_and_listed_ones_stay() {
        let root = campaign(&["b/kept", "b/never-ran"]);
        let pruned = prune(root.path()).unwrap();
        assert_eq!(
            pruned,
            Pruned {
                ran: 1,
                dropped: vec!["b/old".into()],
                corpora: 1,
                inputs: 1,
                bytes: 5,
            }
        );
        assert!(root.path().join("b/kept/corpus/input").exists());
        assert!(!root.path().join("b/old").exists());
        assert!(pruned
            .summary()
            .contains("1 corpora, 1 inputs, 0 MiB; 1 tests ran; dropped 1"));
    }

    /// Of the tests that kept nothing, only one that passed in this campaign
    /// has nothing to say.
    #[test]
    fn only_a_passing_test_that_kept_nothing_is_tidied() {
        let root = campaign(&[
            "b/kept",
            "b/old",
            "b/idle",
            "b/failed",
            "b/running",
            "b/before",
        ]);
        let r = root.path();
        let id = campaign::current(r).unwrap();
        for (key, campaign, exit) in [
            ("b/idle", id.clone(), Some(Exit::Code(0))),
            ("b/failed", id.clone(), Some(Exit::Code(101))),
            ("b/running", id, None),
            ("b/before", Some("earlier".into()), Some(Exit::Code(0))),
        ] {
            let dir = PropertyDir::at(r.join(key));
            fs::create_dir_all(dir.corpus()).unwrap();
            fs::write(dir.stderr_log(), "why\n").unwrap();
            Record {
                campaign,
                exit,
                ..Record::default()
            }
            .write(&dir)
            .unwrap();
        }
        assert!(prune(r).unwrap().dropped.is_empty());
        assert!(!r.join("b/idle").exists());
        for key in ["b/failed", "b/running", "b/before"] {
            assert!(r.join(key).join("stderr.log").exists(), "{key}");
        }
    }

    /// A deleted property goes even if it kept no corpus, only a finding; a
    /// directory that is no property's stays.
    #[test]
    fn what_goes_is_a_property_corpus_or_not() {
        let root = campaign(&["b/kept", "b/old"]);
        let crash = root.path().join("b/crashed/artifacts/crash-1");
        fs::create_dir_all(crash.parent().unwrap()).unwrap();
        fs::write(&crash, "x").unwrap();
        let other = root.path().join("not/ours/id");
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&other, "someone's").unwrap();
        assert_eq!(prune(root.path()).unwrap().dropped, ["b/crashed"]);
        assert!(other.exists());
    }

    #[test]
    fn an_earlier_campaigns_list_deletes_nothing() {
        let root = campaign(&["b/kept"]);
        list(root.path(), "earlier", &["b/kept"]);
        assert!(refusal(root.path()).contains("no test list"));
        // Nor does one that names no campaign, or no list at all.
        fs::write(list::tests_file(root.path()), "b/kept\n").unwrap();
        assert!(refusal(root.path()).contains("no test list"));
        fs::remove_file(list::tests_file(root.path())).unwrap();
        assert!(refusal(root.path()).contains("no test list"));
    }

    #[test]
    fn nothing_ran_deletes_nothing() {
        let root = campaign(&["b/kept"]);
        let id = campaign::start(root.path()).unwrap();
        list(root.path(), &id, &["b/kept"]);
        assert!(refusal(root.path()).contains("no property ran"));
    }

    /// The list and the run disagree about which tests there are.
    #[test]
    fn a_list_that_misses_what_ran_deletes_nothing() {
        let root = campaign(&["b/other"]);
        let error = refusal(root.path());
        assert!(error.contains("1 of the 1 tests that ran"), "{error}");
        assert!(error.contains("b/kept"), "{error}");
    }

    #[test]
    fn no_campaign_started_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        assert!(prune(root.path())
            .unwrap_err()
            .to_string()
            .contains(".started"));
    }
}
