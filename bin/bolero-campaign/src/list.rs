//! `list <root> [--runner nextest|libtest] -- <command or binaries>...`
//!
//! By default, run the supplied nextest list command. With `--runner libtest`,
//! query the binaries directly, including those built with `harness = false`
//! (see [`binary_tests`]).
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

const USAGE: &str = "usage: bolero-campaign list <campaign root> [--runner nextest] -- <command>...
       bolero-campaign list <campaign root> --runner libtest -- [<name>=]<test binary>...";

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

/// A test binary and the name used for its campaign directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binary {
    pub name: String,
    pub path: PathBuf,
}

impl Binary {
    /// Accepts `<name>=<path>` or a path. Strip Cargo's 16-digit hex suffix so
    /// rebuilds reuse the same corpus. Supply an explicit name to disambiguate
    /// binaries.
    pub fn parse(arg: &OsStr) -> Result<Self> {
        let text = arg.to_string_lossy();
        if let Some((name, path)) = text.split_once('=') {
            // nextest names a program's own tests `<crate>::bin/<program>`.
            let is_id = name.contains("::") && !name.starts_with(['/', '.']);
            if !name.is_empty() && (!name.contains('/') || is_id) {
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

/// How a test binary runs one property.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Harness {
    /// libtest's: `<binary> --exact <test>`.
    Libtest,
    /// None (`harness = false`): the binary's `main` is the property, and
    /// runs as `<binary>` alone.
    None,
}

/// A test discovered in a binary.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Test {
    pub binary: Binary,
    pub name: String,
    pub harness: Harness,
    /// Skip ignored tests during execution but list them to preserve their
    /// corpora.
    pub ignored: bool,
}

/// Parses `<test>: test` lines from libtest, ignoring benchmarks.
///
/// With `CARGO_BOLERO_SELECT=all`, a harness-free binary prints a JSON target
/// for each Bolero call it reaches. Use the first target because fuzzing never
/// returns from that call.
///
/// A target called from a helper of `main` may incorrectly identify itself as a
/// libtest test. The JSON line itself identifies a harness-free binary because
/// libtest never executes tests while listing them.
pub fn listing(stdout: &str) -> Result<Vec<(String, Harness)>> {
    #[derive(serde::Deserialize)]
    struct Target {
        test_name: String,
    }
    let mut tests = Vec::new();
    for line in stdout.lines() {
        if let Some(test) = line.strip_suffix(": test") {
            tests.push((test.to_string(), Harness::Libtest));
        } else if line.starts_with(r#"{"__bolero_target""#) {
            let target: Target = serde_json::from_str(line)
                .with_context(|| format!("reading bolero's target from {line}"))?;
            if !tests.iter().any(|(_, harness)| *harness == Harness::None) {
                tests.push((target.test_name, Harness::None));
            }
        }
    }
    Ok(tests)
}

/// Discovers tests in binary order with `CARGO_BOLERO_SELECT=all` and `--list
/// --format terse`. Query libtest again with `--ignored` to mark ignored tests.
///
/// Listing a harness-free binary runs its `main`. Only Bolero targets that
/// honour the selection variable can be expected to skip fuzzing.
pub fn binary_tests(binaries: &[Binary]) -> Result<Vec<Test>> {
    let mut tests = Vec::new();
    let mut names = std::collections::HashMap::new();
    for binary in binaries {
        if let Some(other) = names.insert(layout::slug(&binary.name), binary.path.clone()) {
            bail!(
                "{} and {} would share the name {}; name one (<name>=<path>)",
                other.display(),
                binary.path.display(),
                binary.name
            );
        }
        let list = |ignored: &[&str]| {
            let mut cmd = Command::new(&binary.path);
            cmd.args(["--list", "--format", "terse"])
                .args(ignored)
                .env("CARGO_BOLERO_SELECT", "all");
            let listed = list_output(cmd, binary.path.as_os_str())
                .with_context(|| format!("listing the tests of {}", binary.path.display()))?;
            listing(&listed)
        };
        let listed = list(&[])?;
        let ignored = if listed.iter().any(|(_, h)| *h == Harness::Libtest) {
            list(&["--ignored"])?
        } else {
            Vec::new()
        };
        for (name, harness) in listed {
            tests.push(Test {
                binary: binary.clone(),
                ignored: ignored.iter().any(|(ignored, _)| *ignored == name),
                name,
                harness,
            });
        }
    }
    Ok(tests)
}

/// Reports the number of ignored tests and returns the remaining tests.
pub fn without_ignored(tests: Vec<Test>) -> Vec<Test> {
    let (ignored, run): (Vec<_>, Vec<_>) = tests.into_iter().partition(|t| t.ignored);
    if !ignored.is_empty() {
        println!("not running {} ignored tests", ignored.len());
    }
    run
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
    // Capture the campaign ID before running a potentially slow command.
    let id = campaign::required(&root)?;
    let tests = if libtest {
        let binaries = rest
            .iter()
            .map(|a| Binary::parse(a))
            .collect::<Result<Vec<_>>>()?;
        binary_tests(&binaries)?
            .into_iter()
            .map(|test| (test.binary.name, test.name))
            .collect()
    } else {
        let name = rest.first().context(USAGE)?;
        let mut cmd = process::command(rest)?;
        // Forced colour output can put escape sequences in test names.
        cmd.env("CARGO_TERM_COLOR", "never");
        nextest_oneline(&list_output(cmd, name)?)
    };
    write(&root, &id, &tests)?;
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
    fn libtests_terse_format() {
        let listed = listing("m::a: test\nm::b: bench\nm::c: test\n").unwrap();
        assert_eq!(
            listed,
            [
                ("m::a".into(), Harness::Libtest),
                ("m::c".into(), Harness::Libtest)
            ]
        );
    }

    /// The line bolero printed for examples/basic's `fuzz_bytes`, shortened.
    #[test]
    fn a_binary_without_a_harness_is_its_bolero_target() {
        let listed = listing(
            "\n{\"__bolero_target\":\"v0.5.0\",\"exe\":\"/t/fuzz_bytes-e700ec5ec0fb8403\",\
             \"work_dir\":\"/b/tests/fuzz_bytes\",\"package_name\":\"basic\",\
             \"is_harnessed\":false,\"test_name\":\"fuzz_bytes\"}\n",
        )
        .unwrap();
        assert_eq!(listed, [("fuzz_bytes".into(), Harness::None)]);
        assert!(listing("{\"__bolero_target\":\"v0.5.0\"}\n").is_err());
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
        assert_eq!(name("./a::b=b/c"), "c");
        // nextest's name for a program's own tests.
        assert_eq!(
            name("my-crate::bin/x=/t/x-0123456789abcdef"),
            "my-crate::bin/x"
        );
    }

    #[test]
    fn a_name_with_an_escape_sequence_is_refused() {
        let names = [("\u{1b}[35;1mt\u{1b}[0m".to_string(), "a".to_string())];
        assert!(keys(&names).unwrap_err().to_string().contains("control"));
    }
}
