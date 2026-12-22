//! `list <root> [--runner nextest|libtest] -- <command or binaries>...`: the
//! campaign's test list.
//!
//! With nextest (the default), runs the runner's list command (which tests,
//! from which build, is the caller's business); with libtest, asks each test
//! binary for its tests.  Writes the directory of every test listed to
//! `<root>/.tests`, one `<slug(binary)>/<slug(test)>` a line.  `prune` keeps
//! the directories listed there, so list before the campaign runs: an
//! interrupted campaign then still keeps the corpora of the properties it
//! never reached.
//!
//! A runner lists every test, not only the properties: nothing outside a test
//! says whether it calls bolero.

use crate::{layout::PropertyDir, process};
use anyhow::{bail, Context, Result};
use std::{
    ffi::{OsStr, OsString},
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const USAGE: &str = "usage: bolero-campaign list <campaign root> [--runner nextest] -- <command>...
       bolero-campaign list <campaign root> --runner libtest -- [<name>=]<test binary>...";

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

/// A test binary to list and run under libtest, and the name its directories
/// go by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binary {
    pub name: String,
    pub path: PathBuf,
}

impl Binary {
    /// `<name>=<path>`, or a path alone, named by its file name without the
    /// `-<16 hex digits>` cargo adds (so a rebuilt binary keeps its corpora).
    /// Name binaries whose file names would clash.
    pub fn parse(arg: &OsStr) -> Result<Self> {
        let text = arg.to_string_lossy();
        if let Some((name, path)) = text.split_once('=') {
            if !name.is_empty() && !name.contains('/') {
                return Ok(Self {
                    name: name.to_string(),
                    path: path.into(),
                });
            }
        }
        let path = PathBuf::from(arg);
        let file = path
            .file_name()
            .with_context(|| format!("{} names no file", path.display()))?
            .to_string_lossy()
            .into_owned();
        let name = match file.rsplit_once('-') {
            Some((stem, hash))
                if hash.len() == 16 && hash.bytes().all(|b| b.is_ascii_hexdigit()) =>
            {
                stem.to_string()
            }
            _ => file,
        };
        Ok(Self { name, path })
    }
}

/// The tests `<binary> --list --format terse` printed: `<test>: test` lines
/// (benchmarks are not tests).
pub fn libtest_terse(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .filter_map(|line| line.strip_suffix(": test"))
        .map(str::to_string)
        .collect()
}

/// Every test in `binaries`, in order.
pub fn libtest_tests(binaries: &[Binary]) -> Result<Vec<(Binary, String)>> {
    let mut tests = Vec::new();
    let mut names = std::collections::HashMap::new();
    for binary in binaries {
        if let Some(other) = names.insert(binary.name.clone(), binary.path.clone()) {
            bail!(
                "{} and {} would share the name {}; name one (<name>=<path>)",
                other.display(),
                binary.path.display(),
                binary.name
            );
        }
        let mut cmd = Command::new(&binary.path);
        cmd.args(["--list", "--format", "terse"]);
        let listed = list_output(cmd, binary.path.as_os_str()).with_context(|| {
            format!(
                "listing the tests of {} (a binary without libtest's harness, \
                 `harness = false`, cannot list them)",
                binary.path.display()
            )
        })?;
        for test in libtest_terse(&listed) {
            tests.push((binary.clone(), test));
        }
    }
    Ok(tests)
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

/// Writes the campaign's test list.
pub fn write(root: &Path, tests: &[(String, String)]) -> Result<()> {
    if tests.is_empty() {
        bail!("no tests listed; no test list written");
    }
    fs::create_dir_all(root).with_context(|| format!("creating {}", root.display()))?;
    let text: String = tests
        .iter()
        .map(|(binary, test)| PropertyDir::key(binary, test) + "\n")
        .collect();
    fs::write(tests_file(root), text)?;
    println!(
        "listed {} tests in {}",
        tests.len(),
        tests_file(root).display()
    );
    Ok(())
}

pub fn main(args: &[OsString]) -> Result<u8> {
    let split = args.iter().position(|a| a == "--").context(USAGE)?;
    let (options, rest) = (&args[..split], &args[split + 1..]);
    let mut root = None;
    let mut libtest = false;
    let mut it = options.iter().map(|a| a.to_str().context(USAGE));
    while let Some(arg) = it.next() {
        match arg? {
            "--runner" => match it.next().transpose()? {
                Some("nextest") => libtest = false,
                Some("libtest") => libtest = true,
                other => bail!("--runner {other:?}: nextest or libtest"),
            },
            a if a.starts_with("--") || root.is_some() => bail!("{USAGE}"),
            a => root = Some(PathBuf::from(a)),
        }
    }
    let root = root.context(USAGE)?;
    let tests = if libtest {
        let binaries = rest
            .iter()
            .map(|a| Binary::parse(a))
            .collect::<Result<Vec<_>>>()?;
        libtest_tests(&binaries)?
            .into_iter()
            .map(|(binary, test)| (binary.name, test))
            .collect()
    } else {
        let name = rest.first().context(USAGE)?;
        nextest_oneline(&list_output(process::command(rest)?, name)?)
    };
    write(&root, &tests)?;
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

    #[test]
    fn libtests_terse_format() {
        let listed = libtest_terse("m::a: test\nm::b: bench\nm::c: test\n");
        assert_eq!(listed, ["m::a", "m::c"]);
    }

    #[test]
    fn a_binary_is_named_without_cargos_hash() {
        let name = |arg: &str| Binary::parse(arg.as_ref()).unwrap().name;
        assert_eq!(
            name("target/debug/deps/my_crate-0123456789abcdef"),
            "my_crate"
        );
        assert_eq!(name("out/wrap-df90f3c63c022f6b"), "wrap");
        assert_eq!(name("bin/my-tests"), "my-tests");
        assert_eq!(name("bin/x-0123456789abcdeg"), "x-0123456789abcdeg");
        let named = Binary::parse("lpm=/t/x-0123456789abcdef".as_ref()).unwrap();
        assert_eq!(
            named,
            Binary {
                name: "lpm".into(),
                path: "/t/x-0123456789abcdef".into()
            }
        );
        // A path with `=` in a directory is still a path.
        assert_eq!(name("/a=b/c"), "c");
    }
}
