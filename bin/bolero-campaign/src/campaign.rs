//! `start <root>` assigns a new campaign ID.
//!
//! Corpora and records can survive several campaigns. Cache restores can change
//! timestamps, and coarse clocks can give two runs the same timestamp. Use the
//! ID to distinguish current records from older ones.
//!
//! `start` writes the ID to `<root>/.started`. `wrap` copies it into each
//! property's record. `list` also writes it to the test list header.
//!
//! Run only one campaign per root. Starting another changes the ID that
//! subsequent wrappers read.

use anyhow::{bail, Context, Result};
use std::{
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

/// Where a root keeps the ID of its latest campaign.
pub fn started_file(root: &Path) -> PathBuf {
    root.join(".started")
}

/// Writes `<path>.partial` and renames it over `path`.
pub fn write_whole(path: &Path, text: &str) -> Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
    fs::rename(&partial, path).with_context(|| format!("writing {}", path.display()))
}

/// Starts a campaign in `root`, creating it if need be, and returns its ID.
pub fn start(root: &Path) -> Result<String> {
    // Combine the timestamp and process ID to distinguish starts in this root.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let id = format!("{:x}-{:x}", now.as_nanos(), std::process::id());
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    write_whole(&started_file(root), &format!("{id}\n"))?;
    Ok(id)
}

/// The ID of the latest campaign in `root`; `None` if none started there, or
/// if `.started` is empty.
pub fn current(root: &Path) -> Result<Option<String>> {
    let path = started_file(root);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text.trim().to_string()).filter(|id| !id.is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// Like [`current`], but returns an error if the root has no campaign ID.
pub fn required(root: &Path) -> Result<String> {
    current(root)?.with_context(|| {
        format!(
            "{} holds no campaign ID; begin one with `bolero-campaign start`",
            started_file(root).display()
        )
    })
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let [root] = args else {
        bail!("usage: bolero-campaign start <campaign root>");
    };
    println!("{}", start(Path::new(root))?);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_start_is_a_new_campaign() {
        let root = tempfile::tempdir().unwrap();
        let r = root.path().join("new");
        assert_eq!(current(&r).unwrap(), None);
        let first = start(&r).unwrap();
        assert_eq!(current(&r).unwrap().as_ref(), Some(&first));
        let second = start(&r).unwrap();
        assert_ne!(first, second);
        assert_eq!(required(&r).unwrap(), second);
    }

    #[test]
    fn an_empty_marker_is_no_campaign() {
        let root = tempfile::tempdir().unwrap();
        fs::write(started_file(root.path()), "").unwrap();
        assert_eq!(current(root.path()).unwrap(), None);
        assert!(required(root.path())
            .unwrap_err()
            .to_string()
            .contains("bolero-campaign start"));
    }
}
