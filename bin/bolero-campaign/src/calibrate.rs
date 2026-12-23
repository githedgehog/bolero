//! `calibrate <root> <file>`: bring the calibration in `file` up to date with
//! the campaign in `root`, for later campaigns to budget by (see
//! [`crate::budget`]).
//!
//! A campaign rarely reaches every property, and what it knows of the others
//! may be no more than a corpus from a cache.  So a property gets a new row
//! only if this campaign learned something about it, and otherwise keeps the
//! one it has in `file`: that it failed, say, until a run says otherwise.
//! Properties the campaign's test list no longer names lose theirs.

use crate::{budget, campaign, list, stats};
use anyhow::{bail, Context, Result};
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

/// Returns how many rows are new, and how many `file` now holds.
pub fn calibrate(root: &Path, file: &Path) -> Result<(usize, usize)> {
    let id = campaign::required(root)?;
    let known = list::required(root, &id).context("not calibrating")?;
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
        if line.news {
            news += 1;
            rows.insert(line.key, line.json);
        } else if line.earlier {
            // Better than nothing: it says that the property is not new.
            rows.entry(line.key).or_insert(line.json);
        }
    }
    if news == 0 {
        bail!(
            "no property ran in this campaign ({}); not calibrating",
            root.display()
        );
    }
    rows.retain(|key, _| known.contains(key));
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let text: String = rows.values().map(|row| format!("{row}\n")).collect();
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
