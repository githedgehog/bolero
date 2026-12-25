//! `list <root> -- <command>...` saves the output of nextest's test discovery.
//!
//! Write the campaign ID followed by one `<slug(binary)>/<slug(test)>` key per
//! line to `<root>/.tests`. Save the list after `start` and before running
//! tests so `prune` can preserve corpora even if the campaign stops early.
//!
//! Discovery cannot tell which tests call Bolero. Include all tests in each
//! selected binary. With nextest, use `--run-ignored all` to include ignored
//! tests and protect their corpora from pruning.

use crate::{
    campaign,
    layout::{self, PropertyDir},
    process,
    record::Record,
};
use anyhow::{bail, Context, Result};
use std::{
    collections::{HashMap, HashSet},
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const USAGE: &str = "usage: bolero-campaign list <campaign root> -- <command> [<arg>...]";

/// The test list's file under a campaign root.
pub fn tests_file(root: &std::path::Path) -> PathBuf {
    root.join(".tests")
}

/// Header prefix for the campaign ID. Directory keys cannot contain `#`.
const CAMPAIGN: &str = "# campaign ";

/// Requires a nonempty test list for campaign `id`.
fn required(root: &Path, id: &str) -> Result<HashSet<String>> {
    match read(root)? {
        Some((Some(campaign), known)) if campaign == id && !known.is_empty() => Ok(known),
        _ => bail!(
            "no test list from this campaign ({})",
            tests_file(root).display()
        ),
    }
}

/// A test list checked against the current campaign's records.
pub struct Validated {
    /// Directory keys for the listed tests.
    pub known: HashSet<String>,
    /// How many tests ran.
    pub ran: usize,
}

impl Validated {
    /// Treat a missing test as obsolete if the list includes another test from
    /// its binary or the caller declared the list complete with
    /// `--whole-suite`.
    pub fn is_gone(&self, key: &str, whole_suite: bool) -> bool {
        let binary = |key: &str| key.split_once('/').map(|(binary, _)| binary.to_string());
        !self.known.contains(key)
            && (whole_suite || self.known.iter().any(|known| binary(known) == binary(key)))
    }
}

/// Consider omitted binaries obsolete as well as omitted tests.
pub const WHOLE_SUITE: &str = "--whole-suite";

/// Removes [`WHOLE_SUITE`] from the arguments and reports whether it was
/// present.
pub fn whole_suite(args: &[OsString]) -> (Vec<&OsString>, bool) {
    let rest: Vec<_> = args.iter().filter(|a| *a != WHOLE_SUITE).collect();
    let given = rest.len() < args.len();
    (rest, given)
}

/// Validates the latest campaign without modifying it.
///
/// The list must belong to this campaign and include every current wrapper
/// record. Require an exit status or report from at least one test. Otherwise
/// the wrappers may all have failed before starting their tests.
pub fn validated(root: &Path) -> Result<Validated> {
    let id = campaign::required(root)?;
    let known = required(root, &id)?;
    let mut ran = 0;
    let mut unlisted = Vec::new();
    for (key, dir) in layout::property_dirs(root)? {
        let property = PropertyDir::at(dir);
        let Some(record) = Record::read(&property)? else {
            continue;
        };
        if record.campaign.as_ref() != Some(&id) {
            continue;
        }
        // A wrapper creates its record before starting the test.
        if record.exit.is_some() || property.report().exists() {
            ran += 1;
        }
        if !known.contains(&key) {
            unlisted.push(key);
        }
    }
    if ran == 0 {
        bail!("no test ran in this campaign ({})", root.display());
    }
    if let Some(first) = unlisted.first() {
        bail!(
            "{} of the tests that ran are not in this campaign's test list ({}), {first} first",
            unlisted.len(),
            tests_file(root).display()
        );
    }
    Ok(Validated { known, ran })
}

/// Reads the optional campaign ID and directory keys. Returns `None` if the
/// list is missing.
pub fn read(root: &Path) -> Result<Option<(Option<String>, HashSet<String>)>> {
    let path = tests_file(root);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    let campaign = text
        .lines()
        .next()
        .and_then(|l| l.strip_prefix(CAMPAIGN))
        .map(str::to_string);
    let keys = text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect();
    Ok(Some((campaign, keys)))
}

/// The tests `cargo nextest list --message-format oneline` printed, as
/// `(binary id, test name)`.
pub fn nextest_oneline(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|line| {
            // A harness other than libtest may have spaces in its tests' names.
            let (binary, test) = line.trim().split_once(char::is_whitespace)?;
            Some((binary.to_string(), test.trim_start().to_string()))
        })
        .collect()
}

/// A list command's stdout; its stderr passes through.
fn list_output(mut cmd: Command, name: &OsStr) -> Result<String> {
    let output = cmd
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {name:?}"))?;
    if !output.status.success() {
        bail!(
            "{name:?} exited with {}; no test list written",
            process::exit_code(output.status)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Checks the campaign ID again before saving the list in case another campaign
/// started during discovery.
pub fn write(root: &Path, id: &str, tests: &[(String, String)]) -> Result<()> {
    let mut text = format!("{CAMPAIGN}{id}\n");
    for key in keys(tests)? {
        text += &key;
        text.push('\n');
    }
    if campaign::required(root)? != id {
        bail!(
            "another campaign started in {} meanwhile; no test list written",
            root.display()
        );
    }
    campaign::write_whole(&tests_file(root), &text)?;
    println!(
        "listed {} tests in {}",
        tests.len(),
        tests_file(root).display()
    );
    Ok(())
}

/// Builds directory keys. Reject an empty list, control characters and distinct
/// tests that map to the same directory.
pub fn keys(tests: &[(String, String)]) -> Result<Vec<String>> {
    if tests.is_empty() {
        bail!("no tests listed; no test list written");
    }
    let mut keys = Vec::new();
    let mut named = HashMap::new();
    for (binary, test) in tests {
        if [binary, test]
            .iter()
            .any(|name| name.contains(char::is_control))
        {
            bail!("{binary:?} {test:?} holds control characters, colours perhaps");
        }
        let key = PropertyDir::key(binary, test);
        // A collision would mix two tests' corpora.
        if let Some((b, t)) = named.insert(key.clone(), (binary, test)) {
            if (b, t) != (binary, test) {
                bail!("{b} {t} and {binary} {test} would share the directory {key}; rename one");
            }
        }
        keys.push(key);
    }
    Ok(keys)
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let (root, command) = match args {
        [root, dashes, command @ ..] if dashes == "--" && !command.is_empty() => {
            (Path::new(root), command)
        }
        _ => bail!("{USAGE}"),
    };
    // Capture the campaign ID before running a potentially slow command.
    let id = campaign::required(root)?;
    let mut cmd = process::command(command)?;
    // Forced colour output can put escape sequences in test names.
    cmd.env("CARGO_TERM_COLOR", "never");
    let tests = nextest_oneline(&list_output(cmd, &command[0])?);
    write(root, &id, &tests)?;
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nextests_one_line_format() {
        let listed = nextest_oneline(
            "my-crate prefix::tests::a\n\
             other::bin/x drivers::x::y  \n\
             other::bin/x a name with spaces\n\
             \n\
             lonely\n",
        );
        assert_eq!(
            listed,
            [
                ("my-crate".into(), "prefix::tests::a".into()),
                ("other::bin/x".into(), "drivers::x::y".into()),
                ("other::bin/x".into(), "a name with spaces".into()),
            ]
        );
    }

    #[test]
    fn a_name_with_an_escape_sequence_is_refused() {
        let names = [("\u{1b}[35;1mt\u{1b}[0m".to_string(), "a".to_string())];
        assert!(keys(&names).unwrap_err().to_string().contains("control"));
    }
}
