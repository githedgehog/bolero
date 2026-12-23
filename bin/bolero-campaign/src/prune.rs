//! `prune <root>`: drop the corpora of tests the campaign did not list,
//! before the campaign's corpora are kept for the next one (a CI cache, say).
//!
//! It goes by the campaign's test list (see `list`) rather than by what ran,
//! so an interrupted campaign keeps the corpora of the properties it never
//! reached.  It refuses, deleting nothing, unless the list is the latest
//! campaign's (see [`crate::campaign`]), some test ran in that campaign (a
//! wrapper that could not start its test does not count),
//! and the list names every property that did: a list that misses one was made
//! by another filter than the run, and would cost others their corpora too.
//!
//! Most of a campaign's tests are no properties, and leave only their logs and
//! record.  `prune` drops those too, if the test passed in this campaign.
//!
//! It deletes only what is certain to be a property's directory (see
//! [`PropertyDir::is_propertys`]), and first puts back a corpus that a merge
//! cut short has left aside, since what is kept next may be only `corpus`.

use crate::{
    campaign,
    engine::recover_corpus,
    layout::{self, PropertyDir},
    list::{self, Validated},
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
    // Everything is checked before anything is touched.
    let id = campaign::required(root)?;
    let Validated { known, ran } =
        list::validated(root).context("not pruning this campaign's corpora")?;
    let mut gone = Vec::new();
    let mut idle = Vec::new();
    for (key, dir) in layout::property_dirs(root)? {
        let property = PropertyDir::at(dir.clone());
        if !property.is_propertys(&key)? {
            continue;
        }
        if !known.contains(&key) {
            gone.push((key, dir));
            continue;
        }
        recover_corpus(&property)?;
        let passed = Record::read(&property)?
            .filter(|r| r.campaign.as_deref() == Some(id.as_str()))
            .and_then(|r| r.exit)
            .is_some_and(Exit::passed);
        if passed && kept_nothing(&property)? {
            idle.push(dir);
        }
    }
    for dir in gone.iter().map(|(_, dir)| dir).chain(&idle) {
        fs::remove_dir_all(dir).with_context(|| format!("removing {}", dir.display()))?;
        // The binary's directory, if that was its last test: fails otherwise.
        if let Some(binary) = dir.parent() {
            let _ = fs::remove_dir(binary);
        }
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
        let (binary, test) = key.split_once('/').unwrap();
        Record {
            campaign: campaign.map(str::to_string),
            binary: binary.into(),
            test: test.into(),
            exit: Some(Exit::Code(0)),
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
        let error = format!("{:#}", prune(root).unwrap_err());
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
                binary: "b".into(),
                test: key.trim_start_matches("b/").into(),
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
        let crash = root
            .path()
            .join("b/crashed/artifacts/crash-da39a3ee5e6b4b0d3255bfef95601890afd80709");
        fs::create_dir_all(crash.parent().unwrap()).unwrap();
        fs::write(&crash, "x").unwrap();
        let other = root.path().join("not/ours/id");
        fs::create_dir_all(other.parent().unwrap()).unwrap();
        fs::write(&other, "someone's").unwrap();
        assert_eq!(prune(root.path()).unwrap().dropped, ["b/crashed"]);
        assert!(other.exists());
    }

    /// Somebody else's directory may well have an `artifacts`, or a record
    /// that is not ours.
    #[test]
    fn a_directory_that_may_not_be_a_propertys_stays() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        fs::create_dir_all(r.join("mine/results/artifacts")).unwrap();
        fs::write(r.join("mine/results/notes.txt"), "mine").unwrap();
        ran(r, "b/copy", None);
        fs::rename(r.join("b/copy"), r.join("b/elsewhere")).unwrap();
        fs::write(r.join("b/elsewhere/notes.txt"), "mine").unwrap();
        assert!(prune(r).unwrap().dropped.is_empty());
        assert!(r.join("mine/results/notes.txt").exists());
        assert!(r.join("b/elsewhere/notes.txt").exists());
    }

    /// Killed between a merge's two renames, with no `wrap` since: what is
    /// cached next is only `corpus`.
    #[test]
    fn a_corpus_set_aside_comes_back_first() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        for key in ["b/kept", "b/old"] {
            fs::rename(r.join(key).join("corpus"), r.join(key).join("corpus.old")).unwrap();
        }
        let pruned = prune(r).unwrap();
        assert_eq!((pruned.corpora, pruned.inputs), (2, 2));
        assert!(r.join("b/kept/corpus/input").exists());
        assert!(r.join("b/old/corpus/input").exists());
    }

    #[test]
    fn a_refusal_changes_nothing() {
        let root = campaign(&["b/kept"]);
        let r = root.path();
        let id = campaign::start(r).unwrap();
        list(r, &id, &["b/kept"]);
        fs::create_dir(r.join("b/kept/corpus.old")).unwrap();
        fs::write(r.join("b/kept/corpus.old/only"), "x").unwrap();
        assert!(refusal(r).contains("no test ran"));
        assert!(r.join("b/kept/corpus.old/only").exists());
    }

    /// Without a record, what is in the directory must be the engine's.
    #[test]
    fn inputs_without_a_record_are_known_by_their_names() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        for file in [
            format!("c/cached/corpus/{sha1}"),
            format!("c/crashed/artifacts/crash-{sha1}"),
            "c/report/artifacts/crash-report.txt".into(),
            format!("c/reports/artifacts/crash-{sha1}/notes.txt"),
            "c/notes/artifacts/notes.txt".into(),
            "c/seeds/corpus/mine".into(),
            format!("c/both/corpus/{sha1}"),
            "c/both/artifacts/notes.txt".into(),
        ] {
            let path = r.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, "x").unwrap();
        }
        assert_eq!(prune(r).unwrap().dropped, ["c/cached", "c/crashed"]);
        assert!(r.join("c/notes/artifacts/notes.txt").exists());
        assert!(r.join("c/seeds/corpus/mine").exists());
        assert!(r.join("c/report/artifacts/crash-report.txt").exists());
        assert!(r.join("c/reports/artifacts").exists());
        assert!(r.join("c/both/artifacts/notes.txt").exists());
    }

    /// Every wrapper failed to start its test, so nothing shows that the list
    /// is of what runs.
    #[test]
    fn a_test_that_never_started_did_not_run() {
        let root = campaign(&["b/kept"]);
        let dir = PropertyDir::at(root.path().join("b/kept"));
        let record = Record::read(&dir).unwrap().unwrap();
        Record {
            exit: None,
            ..record
        }
        .write(&dir)
        .unwrap();
        assert!(refusal(root.path()).contains("no test ran"));
        // Killed with its test, the wrapper leaves no exit, but a report.
        fs::write(dir.report(), "{}").unwrap();
        assert_eq!(prune(root.path()).unwrap().ran, 1);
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
        assert!(refusal(root.path()).contains("no test ran"));
    }

    /// The list and the run disagree about which tests there are.
    #[test]
    fn a_list_that_misses_what_ran_deletes_nothing() {
        let root = campaign(&["b/other"]);
        let error = refusal(root.path());
        assert!(error.contains("1 of the tests that ran"), "{error}");
        assert!(error.contains("b/kept"), "{error}");
    }

    #[test]
    fn no_campaign_started_is_an_error() {
        let root = tempfile::tempdir().unwrap();
        assert!(format!("{:#}", prune(root.path()).unwrap_err()).contains(".started"));
    }
}
