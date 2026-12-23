//! `start <root>`: begin a campaign, and give it an ID.
//!
//! A campaign root outlives a campaign: its corpora carry over, and so do the
//! records of properties the next campaign never reaches.  The ID says which
//! is which.  `start` writes it to `<root>/.started`; `list` heads the test
//! list with it, and `wrap` puts it in each property's record.  What compares
//! them does not depend on file times, which a restored cache rewrites and a
//! coarse clock makes equal.
//!
//! A root has one campaign at a time: a second one that starts in it takes over
//! what the first has yet to record.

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

/// Replaces `path` whole, by way of `<path>.partial`.
pub fn write_whole(path: &Path, text: &str) -> Result<()> {
    let mut partial = path.as_os_str().to_owned();
    partial.push(".partial");
    let partial = PathBuf::from(partial);
    fs::write(&partial, text).with_context(|| format!("writing {}", partial.display()))?;
    fs::rename(&partial, path).with_context(|| format!("writing {}", path.display()))
}

/// Starts a campaign in `root`, creating it if need be, and returns its ID.
pub fn start(root: &Path) -> Result<String> {
    // Unique among the campaigns of one root, which is all it is compared
    // with: two would have to start in the same nanosecond and process.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let id = format!("{:x}-{:x}", now.as_nanos(), std::process::id());
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    write_whole(&started_file(root), &format!("{id}\n"))?;
    Ok(id)
}

/// The ID of the latest campaign in `root`; `None` if none started there, or
/// if `.started` is the empty marker of an earlier version.
pub fn current(root: &Path) -> Result<Option<String>> {
    let path = started_file(root);
    match fs::read_to_string(&path) {
        Ok(text) => Ok(Some(text.trim().to_string()).filter(|id| !id.is_empty())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// [`current`], for what cannot do without one.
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
