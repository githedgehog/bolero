//! `calibrate <root> <file>`: bring the calibration in `file` up to date with
//! the campaign in `root`, for later campaigns to budget by (see
//! [`crate::budget`]).
//!
//! A campaign rarely reaches every property, and what it knows of the others
//! may be no more than a corpus from a cache.  So a property gets a new row
//! only if it passed in this campaign, or failed on an input, and otherwise
//! keeps the one it has in `file`.  A run that was stopped, or failed for a
//! reason of its own, says nothing of the input that an earlier one failed on;
//! nor does one that passed without a report that it fuzzed, since it may only
//! have replayed its corpus, which that input is not in.  Properties the
//! campaign's test list no longer names lose theirs.
//!
//! It refuses what `prune` does (see [`list::validated`]), changing nothing.

use crate::{
    budget, campaign, list,
    stats::{self, News},
};
use anyhow::{bail, Context, Result};
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

/// Returns how many rows are new, and how many `file` now holds.
pub fn calibrate(root: &Path, file: &Path) -> Result<(usize, usize)> {
    let known = list::validated(root).context("not calibrating")?.known;
    let text = match fs::read_to_string(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        r => r.with_context(|| format!("reading {}", file.display()))?,
    };
    let mut rows: BTreeMap<String, String> = budget::keyed(&text)
        .with_context(|| format!("reading {}", file.display()))?
        .into_iter()
        .map(|(key, line)| (key, line.to_string()))
        .collect();
    let mut news = 0;
    for line in stats::lines(root)? {
        match line.news {
            News::Result => {
                news += 1;
                rows.insert(line.key, line.json);
            }
            // Better than nothing: it says that the property is not new.
            News::Seen => {
                rows.entry(line.key).or_insert(line.json);
            }
            News::None => {}
        }
    }
    rows.retain(|key, _| known.contains(key));
    if let Some(dir) = file.parent().filter(|d| !d.as_os_str().is_empty()) {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut text = String::new();
    for row in rows.values() {
        text += row;
        text.push('\n');
    }
    campaign::write_whole(file, &text)?;
    Ok((news, rows.len()))
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let [root, file] = args else {
        bail!("usage: bolero-campaign calibrate <campaign root> <calibration file>");
    };
    let (news, total) = calibrate(Path::new(root), Path::new(file))?;
    println!(
        "calibration: {total} properties, {news} from this campaign, in {}",
        Path::new(file).display()
    );
    Ok(0)
}
