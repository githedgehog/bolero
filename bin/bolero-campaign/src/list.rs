//! `list <root> [--runner nextest] -- <command>...`: the campaign's test list.
//!
//! Runs the runner's list command (which tests, from which build, is the
//! caller's business) and writes the directory of every test it lists to
//! `<root>/.tests`, one `<slug(binary)>/<slug(test)>` a line.  `prune` keeps
//! the directories listed there, so list before the campaign runs: an
//! interrupted campaign then still keeps the corpora of the properties it
//! never reached.
//!
//! A runner lists every test, not only the properties: nothing outside a test
//! says whether it calls bolero.

use crate::{layout::PropertyDir, process};
use anyhow::{bail, Context, Result};
use std::{ffi::OsString, fs, path::PathBuf, process::Stdio};

const USAGE: &str =
    "usage: bolero-campaign list <campaign root> [--runner nextest] -- <command>...";

/// The test list's file under a campaign root.
pub fn tests_file(root: &std::path::Path) -> PathBuf {
    root.join(".tests")
}

/// The tests `cargo nextest list --message-format oneline` printed, as
/// `(binary id, test name)`.
pub fn nextest_oneline(stdout: &str) -> Vec<(String, String)> {
    stdout
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            Some((fields.next()?.to_string(), fields.next()?.to_string()))
        })
        .collect()
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let split = args.iter().position(|a| a == "--").context(USAGE)?;
    let (options, command) = (&args[..split], &args[split + 1..]);
    let mut root = None;
    let mut it = options.iter().map(|a| a.to_str().context(USAGE));
    while let Some(arg) = it.next() {
        match arg? {
            "--runner" => match it.next().transpose()? {
                Some("nextest") => {}
                other => bail!("--runner {other:?}: the only runner so far is nextest"),
            },
            a if a.starts_with("--") || root.is_some() => bail!("{USAGE}"),
            a => root = Some(PathBuf::from(a)),
        }
    }
    let root = root.context(USAGE)?;
    let output = process::command(command)?
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .with_context(|| format!("running {:?}", command[0]))?;
    if !output.status.success() {
        bail!(
            "{:?} exited with {}; no test list written",
            command[0],
            process::exit_code(output.status)
        );
    }
    let tests = nextest_oneline(&String::from_utf8_lossy(&output.stdout));
    if tests.is_empty() {
        bail!("{:?} listed no tests; no test list written", command[0]);
    }
    fs::create_dir_all(&root).with_context(|| format!("creating {}", root.display()))?;
    let text: String = tests
        .iter()
        .map(|(binary, test)| PropertyDir::key(binary, test) + "\n")
        .collect();
    fs::write(tests_file(&root), text)?;
    println!(
        "listed {} tests in {}",
        tests.len(),
        tests_file(&root).display()
    );
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nextests_one_line_format() {
        let listed = nextest_oneline(
            "dataplane-lpm prefix::tests::a\n\
             dataplane::bin/dataplane drivers::x::y  \n\
             \n\
             lonely\n",
        );
        assert_eq!(
            listed,
            [
                ("dataplane-lpm".into(), "prefix::tests::a".into()),
                ("dataplane::bin/dataplane".into(), "drivers::x::y".into()),
            ]
        );
    }
}
