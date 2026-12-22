//! `prune <root>`: drop the corpora of tests the campaign did not list,
//! before the campaign's corpora are kept for the next one (a CI cache, say).
//!
//! It goes by the campaign's test list (see `list`) rather than by what ran,
//! so an interrupted campaign keeps the corpora of the properties it never
//! reached.  It refuses, deleting nothing, without a list written since the
//! campaign started (`<root>/.started`, which the caller touches), or if no
//! property ran since.

use crate::{layout, list};
use anyhow::{bail, Context, Result};
use std::{
    collections::HashSet,
    fs,
    io::Write as _,
    path::{Path, PathBuf},
    time::SystemTime,
};

/// The marker the caller touches when a campaign starts.
pub fn started_file(root: &Path) -> PathBuf {
    root.join(".started")
}

fn mtime(path: &Path) -> Option<SystemTime> {
    fs::metadata(path).and_then(|m| m.modified()).ok()
}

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
    let started = mtime(&started_file(root)).with_context(|| {
        format!(
            "{} is missing; no campaign started here",
            started_file(root).display()
        )
    })?;
    let tests_file = list::tests_file(root);
    let tests = fs::read_to_string(&tests_file).unwrap_or_default();
    if tests.is_empty() || mtime(&tests_file).is_none_or(|listed| listed <= started) {
        bail!(
            "no test list from this campaign ({}); not keeping its corpus",
            tests_file.display()
        );
    }
    let known: HashSet<&str> = tests.lines().filter(|l| !l.is_empty()).collect();
    let mut ran = 0;
    let mut gone = Vec::new();
    for (key, dir) in layout::property_dirs(root)? {
        if !dir.join("corpus").exists() {
            continue;
        }
        // Every run writes its record first; an earlier campaign's wrapper
        // wrote its log.
        let last_run = mtime(&dir.join("record.json")).or_else(|| mtime(&dir.join("stderr.log")));
        if last_run.is_some_and(|t| t > started) {
            ran += 1;
        }
        if !known.contains(key.as_str()) {
            gone.push((key, dir));
        }
    }
    if ran == 0 {
        bail!("no property ran this campaign; not keeping its corpus");
    }
    for (_, dir) in &gone {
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
    use std::time::Duration;

    fn touch(path: &Path, at: SystemTime) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        file.set_modified(at).unwrap();
    }

    /// A campaign root that started at `t0`, with `kept` and `old` property
    /// directories and a test list naming `listed`.
    fn campaign(listed: &[&str]) -> (tempfile::TempDir, SystemTime) {
        let root = tempfile::tempdir().unwrap();
        let r = root.path();
        let t0 = SystemTime::now() - Duration::from_secs(1000);
        let after = t0 + Duration::from_secs(10);
        touch(&started_file(r), t0);
        for dir in ["b/kept", "b/old"] {
            touch(&r.join(dir).join("corpus/input"), t0);
            fs::write(r.join(dir).join("corpus/input"), "12345").unwrap();
        }
        touch(&r.join("b/kept/record.json"), after);
        let text: String = listed.iter().map(|l| format!("{l}\n")).collect();
        fs::write(list::tests_file(r), text).unwrap();
        touch(&list::tests_file(r), after);
        (root, t0)
    }

    #[test]
    fn unlisted_corpora_go_and_listed_ones_stay() {
        let (root, _) = campaign(&["b/kept", "b/never-ran"]);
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

    #[test]
    fn a_stale_list_deletes_nothing() {
        let (root, t0) = campaign(&["b/kept"]);
        touch(&list::tests_file(root.path()), t0 - Duration::from_secs(5));
        assert!(prune(root.path())
            .unwrap_err()
            .to_string()
            .contains("no test list"));
        assert!(root.path().join("b/old").exists());
    }

    #[test]
    fn nothing_ran_deletes_nothing() {
        let (root, t0) = campaign(&["b/kept"]);
        touch(
            &root.path().join("b/kept/record.json"),
            t0 - Duration::from_secs(5),
        );
        assert!(prune(root.path())
            .unwrap_err()
            .to_string()
            .contains("no property ran"));
        assert!(root.path().join("b/old").exists());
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
