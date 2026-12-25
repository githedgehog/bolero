//! `prune <root> [--whole-suite]` removes obsolete test directories.
//!
//! Validate the current campaign's test list before making changes (see
//! [`list::validated`]). Use the list so an interrupted campaign keeps the
//! corpora of tests it never reached. Preserve unlisted binaries unless the
//! caller supplies `--whole-suite`.
//!
//! List every test in each selected binary. A filtered list can make a live
//! test look obsolete. Keep unrelated files outside the campaign directories.
//! With a matching record, [`PropertyDir::is_propertys`] trusts the contents of
//! `corpus`, `corpus.old` and `artifacts`.
//!
//! Recover interrupted corpus swaps for retained properties before caching.
//! Also remove directories for tests that passed in this campaign and left no
//! report, corpus inputs or artifacts.

use crate::{
    campaign,
    engine::recover_corpus,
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
    /// Number of preserved properties in unlisted binaries.
    pub unlisted: usize,
    pub corpora: usize,
    pub inputs: u64,
    pub bytes: u64,
}

impl Pruned {
    pub fn summary(&self) -> String {
        let unlisted = match self.unlisted {
            0 => String::new(),
            n => format!(
                ", and kept {n} of binaries it does not list ({} drops them)",
                list::WHOLE_SUITE
            ),
        };
        format!(
            "fuzz corpus: {} corpora, {} inputs, {} MiB; {} tests ran; dropped {} the campaign no longer lists{unlisted}",
            self.corpora,
            self.inputs,
            self.bytes / (1 << 20),
            self.ran,
            self.dropped.len()
        )
    }
}

pub fn prune(root: &Path, whole_suite: bool) -> Result<Pruned> {
    // Validate the campaign before recovering corpora or removing directories.
    let id = campaign::required(root)?;
    let listed = list::validated(root).context("not pruning this campaign's corpora")?;
    let mut gone = Vec::new();
    let mut idle = Vec::new();
    let mut unlisted = 0;
    for (key, dir) in layout::property_dirs(root)? {
        let property = PropertyDir::at(dir.clone());
        if !property.is_propertys(&key)? {
            continue;
        }
        if listed.is_gone(&key, whole_suite) {
            gone.push((key, dir));
            continue;
        }
        if !listed.known.contains(&key) {
            unlisted += 1;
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
        // Remove the binary directory if it is now empty.
        if let Some(binary) = dir.parent() {
            let _ = fs::remove_dir(binary);
        }
    }

    let (mut corpora, mut inputs, mut bytes) = (0, 0, 0);
    for (_, dir) in layout::property_dirs(root)? {
        let corpus = dir.join("corpus");
        let (n, size) = files_and_bytes(&corpus)?;
        if n > 0 {
            corpora += 1;
        }
        inputs += n;
        bytes += size;
    }
    Ok(Pruned {
        ran: listed.ran,
        unlisted,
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

/// Recursively totals regular files and bytes. A missing directory counts as
/// empty.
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
    let (args, whole_suite) = list::whole_suite(args);
    let [root] = args[..] else {
        bail!("usage: bolero-campaign prune <campaign root> [--whole-suite]");
    };
    let pruned = prune(Path::new(root), whole_suite)?;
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

    /// Sets up a current run of `b/kept` and an earlier run of `b/old` with the
    /// supplied test list.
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
        let error = format!("{:#}", prune(root, false).unwrap_err());
        assert!(root.join("b/old/corpus/input").exists());
        assert!(root.join("b/kept/corpus/input").exists());
        error
    }

    #[test]
    fn unlisted_corpora_go_and_listed_ones_stay() {
        let root = campaign(&["b/kept", "b/never-ran"]);
        let pruned = prune(root.path(), false).unwrap();
        assert_eq!(
            pruned,
            Pruned {
                ran: 1,
                unlisted: 0,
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

    /// Retain logs for failed, unfinished and earlier runs even when there are
    /// no inputs.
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
        assert!(prune(r, false).unwrap().dropped.is_empty());
        assert!(!r.join("b/idle").exists());
        for key in ["b/failed", "b/running", "b/before"] {
            assert!(r.join(key).join("stderr.log").exists(), "{key}");
        }
    }

    /// A failure artifact alone can identify an obsolete property.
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
        assert_eq!(prune(root.path(), false).unwrap().dropped, ["b/crashed"]);
        assert!(other.exists());
    }

    /// An artifacts directory or an unrelated record alone cannot establish
    /// ownership.
    #[test]
    fn a_directory_that_may_not_be_a_propertys_stays() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        fs::create_dir_all(r.join("mine/results/artifacts")).unwrap();
        fs::write(r.join("mine/results/notes.txt"), "mine").unwrap();
        ran(r, "b/copy", None);
        fs::rename(r.join("b/copy"), r.join("b/elsewhere")).unwrap();
        fs::write(r.join("b/elsewhere/notes.txt"), "mine").unwrap();
        assert!(prune(r, false).unwrap().dropped.is_empty());
        assert!(r.join("mine/results/notes.txt").exists());
        assert!(r.join("b/elsewhere/notes.txt").exists());
    }

    /// Recover a swap interrupted between renames before the cache saves only
    /// `corpus`.
    #[test]
    fn a_corpus_set_aside_comes_back_first() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        for key in ["b/kept", "b/old"] {
            fs::rename(r.join(key).join("corpus"), r.join(key).join("corpus.old")).unwrap();
        }
        let pruned = prune(r, false).unwrap();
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

    /// Without a record, require engine-style filenames.
    #[test]
    fn inputs_without_a_record_are_known_by_their_names() {
        let root = campaign(&["b/kept", "b/old"]);
        let r = root.path();
        let sha1 = "da39a3ee5e6b4b0d3255bfef95601890afd80709";
        for file in [
            format!("c/cached/corpus/{sha1}"),
            "c/cached/report.json.7-0.partial".into(),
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
        let pruned = prune(r, false).unwrap();
        assert!(pruned.dropped.is_empty());
        assert_eq!(pruned.unlisted, 2);
        assert!(pruned.summary().contains("--whole-suite"));
        assert_eq!(prune(r, true).unwrap().dropped, ["c/cached", "c/crashed"]);
        assert!(r.join("c/notes/artifacts/notes.txt").exists());
        assert!(r.join("c/seeds/corpus/mine").exists());
        assert!(r.join("c/report/artifacts/crash-report.txt").exists());
        assert!(r.join("c/reports/artifacts").exists());
        assert!(r.join("c/both/artifacts/notes.txt").exists());
    }

    /// A wrapper record alone cannot show that a test ran.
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
        // A report proves the test ran even if the wrapper never recorded its
        // exit.
        fs::write(dir.report(), "{}").unwrap();
        assert_eq!(prune(root.path(), false).unwrap().ran, 1);
    }

    #[test]
    fn an_earlier_campaigns_list_deletes_nothing() {
        let root = campaign(&["b/kept"]);
        list(root.path(), "earlier", &["b/kept"]);
        assert!(refusal(root.path()).contains("no test list"));
        // Reject both untagged and missing lists.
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
        assert!(format!("{:#}", prune(root.path(), false).unwrap_err()).contains(".started"));
    }

    /// A matching record does not permit unexpected top-level files.
    #[test]
    fn a_propertys_directory_with_other_files_in_it_stays() {
        let root = campaign(&["b/kept"]);
        let r = root.path();
        fs::write(r.join("b/old/notes.txt"), "mine").unwrap();
        // An unrelated JSON file can have the same name.
        fs::create_dir_all(r.join("mine/results")).unwrap();
        fs::write(r.join("mine/results/record.json"), r#"{"best":9}"#).unwrap();
        // A copy of a property's directory, down to the engine's names.
        let input = "corpus/da39a3ee5e6b4b0d3255bfef95601890afd80709";
        ran(r, "b/copied", None);
        fs::rename(
            r.join("b/copied/corpus/input"),
            r.join("b/copied").join(input),
        )
        .unwrap();
        fs::rename(r.join("b/copied"), r.join("b/copy")).unwrap();
        assert!(prune(r, false).unwrap().dropped.is_empty());
        assert!(r.join("b/old/notes.txt").exists());
        assert!(r.join("mine/results/record.json").exists());
        assert!(r.join("b/copy").join(input).exists());
    }

    /// Reject unexpected files in scratch directories and directories posing as
    /// files.
    #[test]
    fn a_file_of_someone_elses_keeps_the_directory() {
        for theirs in [
            "corpus.merged/notes.txt",
            "merge.artifacts/notes.txt",
            "report.json.mine.partial/notes.txt",
            "report.json.1-0.partial/notes.txt",
            "stderr.log/notes.txt",
        ] {
            let root = campaign(&["b/kept"]);
            let file = root.path().join("b/old").join(theirs);
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(&file, "mine").unwrap();
            assert!(prune(root.path(), true).unwrap().dropped.is_empty());
            assert!(file.exists(), "{theirs}");
        }
    }
}
