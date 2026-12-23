//! Where a property's records go.
//!
//! `<root>/<slug(binary)>/<slug(test)>/`, with the names in [`PropertyDir`].
//! Tools that read a campaign (calibration, pruning, a CI cache) depend on
//! this shape.

use crate::{engine::count_files, record::Record};
use std::path::{Path, PathBuf};

/// A binary or test name as one directory name: every byte outside
/// `A-Za-z0-9_.-` becomes `_`, as `tr -c 'A-Za-z0-9_.-' _` does, so a
/// character of several bytes becomes several `_`.  A leading `.` becomes `_`
/// too, and so does an empty name: `..` would leave the campaign root, and
/// [`property_dirs`] skips dot directories.  Distinct names can share a slug;
/// `list` refuses two that do, and the record keeps the original names.
pub fn slug(name: &str) -> String {
    let slug: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-') {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    match slug.strip_prefix('.') {
        Some(rest) => format!("_{rest}"),
        None if slug.is_empty() => "_".into(),
        None => slug,
    }
}

/// The property directories under a campaign root, as their keys
/// (`<binary>/<test>`) and paths, sorted.  Dot directories are not
/// properties'.
pub fn property_dirs(root: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
    use anyhow::Context;
    let subdirs = |dir: &Path| -> anyhow::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_dir() && !name.starts_with('.') {
                names.push(name);
            }
        }
        Ok(names)
    };
    let mut dirs = Vec::new();
    for binary in subdirs(root)? {
        for test in subdirs(&root.join(&binary))? {
            dirs.push((format!("{binary}/{test}"), root.join(&binary).join(&test)));
        }
    }
    dirs.sort();
    Ok(dirs)
}

/// One property's directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyDir(PathBuf);

impl PropertyDir {
    pub fn new(root: &Path, binary: &str, test: &str) -> Self {
        Self(root.join(slug(binary)).join(slug(test)))
    }

    /// The directory at `path`, as found under a campaign root.
    pub fn at(path: PathBuf) -> Self {
        Self(path)
    }

    /// The property's key in a calibration index: `<slug(binary)>/<slug(test)>`.
    pub fn key(binary: &str, test: &str) -> String {
        format!("{}/{}", slug(binary), slug(test))
    }

    /// Inputs that reached new coverage; the engine reads and adds to it.
    pub fn corpus(&self) -> PathBuf {
        self.0.join("corpus")
    }

    /// Inputs that failed.
    pub fn artifacts(&self) -> PathBuf {
        self.0.join("artifacts")
    }

    /// Bolero's report on the last run (`BOLERO_REPORT`).
    pub fn report(&self) -> PathBuf {
        self.0.join("report.json")
    }

    /// Where bolero writes a report before renaming it over [`Self::report`].
    pub fn report_partial(&self) -> PathBuf {
        self.0.join("report.json.partial")
    }

    /// The wrapper's record of the run; see [`crate::record`].
    pub fn record(&self) -> PathBuf {
        self.0.join("record.json")
    }

    /// Where the wrapper writes a record before renaming it over
    /// [`Self::record`].
    pub fn record_partial(&self) -> PathBuf {
        self.0.join("record.json.partial")
    }

    /// Earlier campaigns' `<binary>\t<test>`, now in [`Self::record`].
    pub fn legacy_id(&self) -> PathBuf {
        self.0.join("id")
    }

    /// Earlier campaigns' `<seconds>\t<reason>`, now in [`Self::record`].
    pub fn legacy_budget(&self) -> PathBuf {
        self.0.join("budget")
    }

    /// Earlier campaigns' `<inputs before>\t<inputs after>\t<seconds>` after a
    /// corpus merge, now in [`Self::record`].
    pub fn legacy_minimized(&self) -> PathBuf {
        self.0.join("minimized")
    }

    /// The corpus merge's output.
    pub fn merge_log(&self) -> PathBuf {
        self.0.join("merge.log")
    }

    /// Where a merge writes the smaller corpus before it replaces the old one.
    pub fn merged(&self) -> PathBuf {
        self.0.join("corpus.merged")
    }

    /// Where the old corpus waits while the merged one takes its place.
    pub fn corpus_old(&self) -> PathBuf {
        self.0.join("corpus.old")
    }

    /// The corpus there is, if one has inputs: [`Self::corpus`], or the old one
    /// that a merge cut short has left aside, as `recover_corpus` chooses.
    pub fn kept_corpus(&self) -> Option<PathBuf> {
        [self.corpus(), self.corpus_old()]
            .into_iter()
            .find(|dir| count_files(dir).is_ok_and(|n| n > 0))
    }

    /// Whether the directory, found under `key`, is certain to be a
    /// property's.  Its record says so, by the names that led to the key; or,
    /// for a corpus restored without one, it holds inputs named as the engine
    /// names them, and nothing else that this tool did not name.
    pub fn is_propertys(&self, key: &str) -> anyhow::Result<bool> {
        if let Some(record) = Record::read(self)? {
            if Self::key(&record.binary, &record.test) == key {
                return Ok(true);
            }
        }
        let mut inputs = 0;
        for dir in [self.corpus(), self.corpus_old(), self.artifacts()] {
            if !dir.is_dir() {
                continue;
            }
            for entry in std::fs::read_dir(&dir)? {
                let entry = entry?;
                if !entry.file_type()?.is_file()
                    || !is_engines(&entry.file_name().to_string_lossy())
                {
                    return Ok(false);
                }
                inputs += 1;
            }
        }
        if inputs == 0 {
            return Ok(false);
        }
        let known = self.names();
        for entry in std::fs::read_dir(&self.0)? {
            if !known.contains(&entry?.path()) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Everything the wrapper puts in a property's directory.
    fn names(&self) -> Vec<PathBuf> {
        let mut names = vec![
            self.corpus(),
            self.corpus_old(),
            self.merged(),
            self.artifacts(),
            self.merge_artifacts(),
            self.record(),
            self.stderr_log(),
            self.stdout_log(),
        ];
        names.extend(self.last_run_records());
        names
    }

    /// Where a merge that crashes writes its artifact: not among the
    /// property's, since the run itself passed.  Beside the corpus rather than
    /// in the system's temporary directory, so that whatever can reach the
    /// corpus can reach this too -- a VM guest, say, which sees the
    /// directories the merge's arguments name and little else.
    pub fn merge_artifacts(&self) -> PathBuf {
        self.0.join("merge.artifacts")
    }

    pub fn stderr_log(&self) -> PathBuf {
        self.0.join("stderr.log")
    }

    pub fn stdout_log(&self) -> PathBuf {
        self.0.join("stdout.log")
    }

    /// The records of the last run, removed before the next one starts.  The
    /// corpus and artifacts carry over; the next run writes its own record.
    pub fn last_run_records(&self) -> [PathBuf; 7] {
        [
            self.report(),
            self.report_partial(),
            self.record_partial(),
            self.merge_log(),
            self.legacy_id(),
            self.legacy_budget(),
            self.legacy_minimized(),
        ]
    }
}

/// Whether libFuzzer names files so: an input by its SHA-1, an artifact by what
/// went wrong and the input's SHA-1.
fn is_engines(name: &str) -> bool {
    let input = ["crash-", "leak-", "oom-", "slow-unit-", "timeout-"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);
    input.len() == 40 && input.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The files in an artifact directory that failed, sorted by name: all but
/// libFuzzer's `slow-unit-*`, inputs that only took long.  Empty without the
/// directory.
pub fn failing_inputs(artifacts: &Path) -> anyhow::Result<Vec<String>> {
    use anyhow::Context;
    let entries = match std::fs::read_dir(artifacts) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        r => r.with_context(|| format!("reading {}", artifacts.display()))?,
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if entry.file_type()?.is_file() && !name.starts_with("slow-unit-") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slugs_keep_safe_characters_only() {
        assert_eq!(slug("dataplane-lpm"), "dataplane-lpm");
        assert_eq!(slug("prefix::ip::tests::v4"), "prefix__ip__tests__v4");
        assert_eq!(slug("a b/c.d_e"), "a_b_c.d_e");
        // One `_` per byte, as tr makes it.
        assert_eq!(slug("ü"), "__");
    }

    #[test]
    fn a_property_lives_under_its_slugs() {
        let dir = PropertyDir::new(Path::new("/c"), "my-crate::bin/x", "m::t");
        assert_eq!(
            dir.record(),
            Path::new("/c/my-crate__bin_x/m__t/record.json")
        );
        assert_eq!(dir.corpus(), Path::new("/c/my-crate__bin_x/m__t/corpus"));
        assert_eq!(
            PropertyDir::key("my-crate::bin/x", "m::t"),
            "my-crate__bin_x/m__t"
        );
    }

    #[test]
    fn slow_inputs_did_not_fail() {
        let dir = tempfile::tempdir().unwrap();
        for f in ["leak-3", "crash-1", "slow-unit-2"] {
            std::fs::write(dir.path().join(f), "").unwrap();
        }
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        assert_eq!(failing_inputs(dir.path()).unwrap(), ["crash-1", "leak-3"]);
        assert!(failing_inputs(&dir.path().join("missing"))
            .unwrap()
            .is_empty());
    }

    #[test]
    fn no_name_leaves_the_root_or_hides_in_it() {
        assert_eq!(slug(".."), "_.");
        assert_eq!(slug("."), "_");
        assert_eq!(slug(".hidden"), "_hidden");
        assert_eq!(slug(""), "_");
        assert_eq!(slug("a..b"), "a..b");
    }
}
