//! `calibrate <root> <file> [--whole-suite]` updates the index used by
//! [`crate::budget`].
//!
//! Replace a row when this campaign found a failing input or the property
//! passed with a final report showing executions after seed replay. A pass
//! alone might mean the property only replayed its corpus, which can omit the
//! failing input.
//!
//! Earlier results and passes without evidence of fuzzing can fill missing rows
//! but never overwrite an existing finding. Use the same validation and removal
//! rules as `prune` (see [`list::validated`]).

use crate::{
    budget, campaign, list,
    stats::{self, News},
};
use anyhow::{bail, Context, Result};
use std::{collections::BTreeMap, ffi::OsString, fs, path::Path};

/// Returns the number of results from this campaign and the total rows
/// retained.
pub fn calibrate(root: &Path, file: &Path, whole_suite: bool) -> Result<(usize, usize)> {
    let listed = list::validated(root).context("not calibrating")?;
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
            // An earlier result still tells us the property has run before.
            News::Seen => {
                rows.entry(line.key).or_insert(line.json);
            }
            News::None => {}
        }
    }
    rows.retain(|key, _| !listed.is_gone(key, whole_suite));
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
    let (args, whole_suite) = list::whole_suite(args);
    let [root, file] = args[..] else {
        bail!(
            "usage: bolero-campaign calibrate <campaign root> <calibration file> [--whole-suite]"
        );
    };
    let (news, total) = calibrate(Path::new(root), Path::new(file), whole_suite)?;
    println!(
        "calibration: {total} properties, {news} from this campaign, in {}",
        Path::new(file).display()
    );
    Ok(0)
}
