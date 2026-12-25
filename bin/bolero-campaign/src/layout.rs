//! Store each property's files under `<root>/<slug(binary)>/<slug(test)>/`.
//! Keep this layout stable across builds so cached corpora remain usable.

use crate::{engine::count_files, record::Record};
use std::path::{Path, PathBuf};

/// Converts a binary or test name to a directory name. Replace each byte
/// outside `A-Za-z0-9_.-` with `_`, including each byte of a multibyte
/// character. Replace a leading dot or an empty name with `_` to avoid hidden
/// and special paths. Shorten long names with a hash of the original name.
///
/// Distinct names can share a slug. `list` rejects colliding keys. The record
/// preserves both original names.
pub fn slug(name: &str) -> String {
    /// Common filesystem limit in bytes per path component.
    const LONGEST: usize = 255;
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
    let slug = match slug.strip_prefix('.') {
        Some(rest) => format!("_{rest}"),
        None if slug.is_empty() => "_".into(),
        None => slug,
    };
    if slug.len() <= LONGEST {
        return slug;
    }
    // Use FNV-1a so directory names stay stable across Rust releases.
    let hash = name.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
    });
    format!("{}-{hash:016x}", &slug[..LONGEST - 17])
}

/// Lists property directories sorted by key (`<binary>/<test>`). Skip invalid
/// slugs such as `lost+found` and hidden directories.
pub fn property_dirs(root: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
    find_property_dirs(root, Err)
}

/// Like [`property_dirs`], but warn and skip unreadable binary or property
/// directories.
pub fn readable_property_dirs(root: &Path) -> anyhow::Result<Vec<(String, PathBuf)>> {
    let warn = |error: anyhow::Error| {
        eprintln!("warning: bolero-campaign: skipping a directory: {error:#}");
        Ok(())
    };
    let mut dirs = find_property_dirs(root, warn)?;
    dirs.retain(|(_, dir)| match std::fs::read_dir(dir) {
        Ok(_) => true,
        Err(e) => {
            warn(anyhow::Error::from(e).context(format!("reading {}", dir.display()))).is_err()
        }
    });
    Ok(dirs)
}

fn find_property_dirs(
    root: &Path,
    unreadable: impl Fn(anyhow::Error) -> anyhow::Result<()>,
) -> anyhow::Result<Vec<(String, PathBuf)>> {
    use anyhow::Context;
    let subdirs = |dir: &Path| -> anyhow::Result<Vec<String>> {
        let mut names = Vec::new();
        for entry in std::fs::read_dir(dir).with_context(|| format!("reading {}", dir.display()))? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type()?.is_dir() && slug(&name) == name {
                names.push(name);
            }
        }
        Ok(names)
    };
    let mut dirs = Vec::new();
    for binary in subdirs(root)? {
        let tests = match subdirs(&root.join(&binary)) {
            Ok(tests) => tests,
            Err(error) => {
                unreadable(error)?;
                continue;
            }
        };
        for test in tests {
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

    /// Corpus inputs retained by the engine for future runs.
    pub fn corpus(&self) -> PathBuf {
        self.0.join("corpus")
    }

    /// Engine artifacts, including failing and slow inputs.
    pub fn artifacts(&self) -> PathBuf {
        self.0.join("artifacts")
    }

    /// Bolero's report on the last run (`BOLERO_REPORT`).
    pub fn report(&self) -> PathBuf {
        self.0.join("report.json")
    }

    /// Temporary reports left by interrupted writes to [`Self::report`]. Each
    /// has the form `report.json.<process>-<n>.partial`.
    fn report_partials(&self) -> std::io::Result<Vec<PathBuf>> {
        let entries = match std::fs::read_dir(&self.0) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            r => r?,
        };
        let mut partials = Vec::new();
        for entry in entries {
            let name = entry?.file_name();
            if name.to_str().is_some_and(is_report_partial) {
                partials.push(self.0.join(name));
            }
        }
        Ok(partials)
    }

    /// Requests an exclusive advisory lock until the returned file is dropped.
    /// Fail on contention and continue on other lock errors. The descriptor
    /// closes on exec.
    pub fn lock(&self) -> anyhow::Result<std::fs::File> {
        use anyhow::Context;
        use std::os::fd::AsRawFd;
        std::fs::create_dir_all(&self.0)
            .with_context(|| format!("creating {}", self.0.display()))?;
        let path = self.lock_file();
        let file =
            std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
        // SAFETY: flock(2) on a descriptor that `file` holds open.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            // Some filesystems lack locking support. Only contention is fatal.
            if error.kind() == std::io::ErrorKind::WouldBlock {
                anyhow::bail!("another test or campaign is using {}", self.0.display());
            }
        }
        Ok(file)
    }

    fn lock_file(&self) -> PathBuf {
        self.0.join("lock")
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

    /// Prefers a nonempty `corpus` and falls back to `corpus.old` after an
    /// interrupted swap.
    pub fn kept_corpus(&self) -> Option<PathBuf> {
        [self.corpus(), self.corpus_old()]
            .into_iter()
            .find(|dir| count_files(dir).is_ok_and(|n| n > 0))
    }

    /// Checks whether `prune` can treat this directory as campaign data.
    ///
    /// Reject unexpected top-level entries and check the filenames in both
    /// merge scratch directories. With a matching record, assume the campaign
    /// owns everything under `corpus`, `corpus.old` and `artifacts`. Without a
    /// record, require at least one input or artifact there and check every
    /// filename against the engine's naming convention.
    pub fn is_propertys(&self, key: &str) -> anyhow::Result<bool> {
        let (dirs, files) = self.names()?;
        for entry in std::fs::read_dir(&self.0)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let named = |names: &[PathBuf]| names.contains(&entry.path());
            if !(kind.is_dir() && named(&dirs) || kind.is_file() && named(&files)) {
                return Ok(false);
            }
        }
        // Check merge scratch directories even when a record exists.
        if [self.merged(), self.merge_artifacts()]
            .iter()
            .any(|dir| engines_files(dir).is_none())
        {
            return Ok(false);
        }
        if let Some(record) = Record::read(self)? {
            return Ok(Self::key(&record.binary, &record.test) == key);
        }
        if self.record().exists() {
            return Ok(false);
        }
        let mut inputs = 0;
        for dir in [self.corpus(), self.corpus_old(), self.artifacts()] {
            match engines_files(&dir) {
                Some(n) => inputs += n,
                None => return Ok(false),
            }
        }
        Ok(inputs > 0)
    }

    /// Allowed top-level directories and files.
    fn names(&self) -> std::io::Result<(Vec<PathBuf>, Vec<PathBuf>)> {
        let dirs = vec![
            self.corpus(),
            self.corpus_old(),
            self.merged(),
            self.artifacts(),
            self.merge_artifacts(),
        ];
        let mut files = vec![
            self.record(),
            self.lock_file(),
            self.stderr_log(),
            self.stdout_log(),
        ];
        files.extend(self.last_run_records()?);
        Ok((dirs, files))
    }

    /// Keep merge artifacts separate from failures during fuzzing until the
    /// next merge. Store them beside the corpus so a VM with access only to the
    /// paths in the merge arguments can write them.
    pub fn merge_artifacts(&self) -> PathBuf {
        self.0.join("merge.artifacts")
    }

    pub fn stderr_log(&self) -> PathBuf {
        self.0.join("stderr.log")
    }

    pub fn stdout_log(&self) -> PathBuf {
        self.0.join("stdout.log")
    }

    /// Remove the previous run's records but preserve its corpus and artifacts.
    pub fn last_run_records(&self) -> std::io::Result<Vec<PathBuf>> {
        let mut records = self.report_partials()?;
        records.extend([self.report(), self.record_partial(), self.merge_log()]);
        Ok(records)
    }
}

/// Counts engine files, returning zero for a missing directory and `None` for
/// unreadable directories or unexpected entries.
fn engines_files(dir: &Path) -> Option<usize> {
    if !dir.exists() {
        return Some(0);
    }
    let mut n = 0;
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        if !entry.file_type().ok()?.is_file() || !is_engines(&entry.file_name().to_string_lossy()) {
            return None;
        }
        n += 1;
    }
    Some(n)
}

/// Matches libFuzzer's SHA-1 filenames and prefixed artifact names.
fn is_engines(name: &str) -> bool {
    let input = ["crash-", "leak-", "oom-", "slow-unit-", "timeout-"]
        .iter()
        .find_map(|prefix| name.strip_prefix(prefix))
        .unwrap_or(name);
    input.len() == 40 && input.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Matches Bolero's temporary `report.json.<process>-<n>.partial` files.
fn is_report_partial(name: &str) -> bool {
    let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("report.json.")
        .and_then(|name| name.strip_suffix(".partial"))
        .and_then(|name| name.split_once('-'))
        .is_some_and(|(process, n)| number(process) && number(n))
}

/// Returns sorted failure artifact names, excluding libFuzzer's `slow-unit-*`
/// files. A missing directory yields an empty list.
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
        assert_eq!(slug("my-crate"), "my-crate");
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

    #[test]
    fn a_directory_takes_one_wrapper_at_a_time() {
        let root = tempfile::tempdir().unwrap();
        let dir = PropertyDir::new(root.path(), "b", "m::t");
        let held = dir.lock().unwrap();
        let other = PropertyDir::new(root.path(), "b", "m__t");
        assert!(other.lock().unwrap_err().to_string().contains("another"));
        drop(held);
        // Another test may have forked a child that still holds the descriptor
        // until exec.
        let free = (0..100).any(|_| {
            std::thread::sleep(std::time::Duration::from_millis(20));
            other.lock().is_ok()
        });
        assert!(free);
    }

    #[test]
    fn a_name_too_long_for_a_directory_keeps_its_beginning() {
        let longest = "m".repeat(255);
        assert_eq!(slug(&longest), longest);
        let (a, b) = (
            slug(&(longest.clone() + "a")),
            slug(&(longest.clone() + "b")),
        );
        assert_eq!((a.len(), b.len()), (255, 255));
        assert!(a.starts_with(&longest[..200]));
        assert_ne!(a, b);
        // A change would orphan the existing corpus.
        assert_eq!(&a[239..], "eb7ad58a563faef1");
    }

    #[test]
    fn a_report_partial_is_named_by_process_and_number() {
        assert!(is_report_partial("report.json.123-0.partial"));
        for other in ["notes", "-0", "1-", "1", "1-0.x"] {
            assert!(!is_report_partial(&format!("report.json.{other}.partial")));
        }
    }

    #[test]
    fn what_cannot_be_read_is_skipped_or_an_error() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let locked = root.path().join("a");
        // Ignore invalid directory names regardless of permissions.
        std::fs::create_dir_all(root.path().join("lost+found/t")).unwrap();
        std::fs::create_dir_all(root.path().join("b/t")).unwrap();
        std::fs::create_dir(&locked).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o0)).unwrap();
        // Root can still read a directory with no permission bits.
        if std::fs::read_dir(&locked).is_err() {
            assert!(property_dirs(root.path()).is_err());
        }
        let dirs = readable_property_dirs(root.path()).unwrap();
        assert_eq!(dirs, [("b/t".into(), root.path().join("b/t"))]);
        std::fs::remove_dir(&locked).unwrap();
        assert_eq!(property_dirs(root.path()).unwrap(), dirs);
    }
}
