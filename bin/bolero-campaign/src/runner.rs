//! The test runner that starts a property's process.
//!
//! A runner names the property its wrapper was started for, and knows what
//! the process needs to run one property alone.  nextest starts wrappers
//! itself; for a test binary with only libtest's own harness, `run` is the
//! runner, and names each property to its wrapper (see [`Libtest`]).

use anyhow::{bail, Result};
use std::process::Command;

/// The property a wrapper runs: its test binary and its test name, as the
/// runner spells them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Property {
    pub binary: String,
    pub test: String,
}

pub trait Runner {
    /// The runner's name, for the record.
    fn name(&self) -> &'static str;

    fn property(&self) -> &Property;

    /// Settles what the property's process needs, before it starts.
    fn prepare(&self, command: &mut Command);
}

/// nextest, which runs each test in a process of its own and names it in
/// `NEXTEST_BINARY_ID` and `NEXTEST_TEST_NAME`.
pub struct Nextest {
    property: Property,
}

impl Runner for Nextest {
    fn name(&self) -> &'static str {
        "nextest"
    }

    fn property(&self) -> &Property {
        &self.property
    }

    fn prepare(&self, command: &mut Command) {
        // nextest runs one test per process, but libtest still starts a
        // thread to run it, and that thread's 60-second "has been running for
        // over 60 seconds" timer adds coverage mid-run.  One test thread runs
        // the test on the main thread, with no timer.
        command.env("RUST_TEST_THREADS", "1");
        name_to_relaunch(command, &self.property);
    }
}

/// Names the libtest test to the engine's relaunches of the binary (a
/// libFuzzer merge's inner process, say), which run that test alone.  bolero
/// would otherwise guess the name from the function that calls it, which is
/// not the test when the call is in a helper or in a function a test macro
/// generates (n-vm runs a test's body in one), and then the relaunch runs no
/// test at all.  The runner knows the name for certain.
fn name_to_relaunch(command: &mut Command, property: &Property) {
    command
        .env("BOLERO_LIBTEST_HARNESS", "1")
        .env("BOLERO_TEST_NAME", &property.test);
}

/// A test binary run directly, one property a process, with the property
/// named in [`BINARY`] and [`TEST`]: by `run`, or by any other runner that
/// sets them.  The binary has libtest's harness (`<binary> --exact <test>`)
/// unless [`HARNESS`] is `none` (`harness = false`, `<binary>` alone).
pub struct Libtest {
    property: Property,
    harnessed: bool,
}

/// The name of a [`Libtest`] property's binary, as its directory is named.
pub const BINARY: &str = "BOLERO_CAMPAIGN_BINARY";
/// The name of a [`Libtest`] property, as libtest lists it.
pub const TEST: &str = "BOLERO_CAMPAIGN_TEST";
/// `none` for a [`Libtest`] binary without libtest's harness.
pub const HARNESS: &str = "BOLERO_CAMPAIGN_HARNESS";

impl Runner for Libtest {
    fn name(&self) -> &'static str {
        if self.harnessed {
            "libtest"
        } else {
            "no-harness"
        }
    }

    fn property(&self) -> &Property {
        &self.property
    }

    fn prepare(&self, command: &mut Command) {
        if self.harnessed {
            // As for nextest: the test on libtest's main thread, without the
            // 60-second timer, and its name for relaunches.
            command.env("RUST_TEST_THREADS", "1");
            name_to_relaunch(command, &self.property);
        } else {
            // A relaunch told of a libtest test would pass libtest's
            // arguments to a `main` that has none.  Said outright, since
            // bolero takes a target in a helper of `main` for a libtest one.
            command
                .env("BOLERO_LIBTEST_HARNESS", "0")
                .env_remove("BOLERO_TEST_NAME");
        }
    }
}

/// The runner that started this process, from its environment.  Names set
/// for this tool come first, so that `run` under nextest still names its own
/// properties.
pub fn detect(lookup: impl Fn(&str) -> Option<String>) -> Result<Box<dyn Runner>> {
    let named = |b: &str, t: &str| {
        Some(Property {
            binary: lookup(b).filter(|v| !v.is_empty())?,
            test: lookup(t).filter(|v| !v.is_empty())?,
        })
    };
    if let Some(property) = named(BINARY, TEST) {
        let harnessed = match lookup(HARNESS).as_deref() {
            None | Some("" | "libtest") => true,
            Some("none") => false,
            Some(other) => bail!("{HARNESS}={other:?}: libtest or none"),
        };
        return Ok(Box::new(Libtest {
            property,
            harnessed,
        }));
    }
    if let Some(property) = named("NEXTEST_BINARY_ID", "NEXTEST_TEST_NAME") {
        return Ok(Box::new(Nextest { property }));
    }
    bail!(
        "no test runner found: neither {BINARY} and {TEST} nor \
         NEXTEST_BINARY_ID and NEXTEST_TEST_NAME are set"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nextest_names_the_property() {
        let runner = detect(|name| match name {
            "NEXTEST_BINARY_ID" => Some("crate::bin/x".into()),
            "NEXTEST_TEST_NAME" => Some("m::t".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(
            runner.property(),
            &Property {
                binary: "crate::bin/x".into(),
                test: "m::t".into()
            }
        );
        let mut command = Command::new("true");
        runner.prepare(&mut command);
        let mut envs: Vec<_> = command.get_envs().collect();
        envs.sort();
        assert_eq!(
            envs,
            [
                ("BOLERO_LIBTEST_HARNESS".as_ref(), Some("1".as_ref())),
                ("BOLERO_TEST_NAME".as_ref(), Some("m::t".as_ref())),
                ("RUST_TEST_THREADS".as_ref(), Some("1".as_ref())),
            ]
        );
    }

    #[test]
    fn names_for_this_tool_come_first() {
        let runner = detect(|name| match name {
            "NEXTEST_BINARY_ID" => Some("outer".into()),
            "NEXTEST_TEST_NAME" => Some("outer".into()),
            BINARY => Some("my_tests".into()),
            TEST => Some("m::t".into()),
            _ => None,
        })
        .unwrap();
        assert_eq!(runner.name(), "libtest");
        assert_eq!(runner.property().binary, "my_tests");
    }

    #[test]
    fn a_binary_without_a_harness_names_no_test_to_relaunches() {
        let lookup = |harness: &'static str| {
            move |name: &str| match name {
                BINARY => Some("fuzz_bytes".into()),
                TEST => Some("fuzz_bytes".into()),
                HARNESS => Some(harness.into()),
                _ => None,
            }
        };
        let runner = detect(lookup("none")).unwrap();
        assert_eq!(runner.name(), "no-harness");
        let mut command = Command::new("true");
        command.env("BOLERO_TEST_NAME", "inherited");
        runner.prepare(&mut command);
        let mut envs: Vec<_> = command.get_envs().collect();
        envs.sort();
        assert_eq!(
            envs,
            [
                ("BOLERO_LIBTEST_HARNESS".as_ref(), Some("0".as_ref())),
                ("BOLERO_TEST_NAME".as_ref(), None),
            ]
        );
        assert_eq!(detect(lookup("libtest")).unwrap().name(), "libtest");
        assert!(detect(lookup("criterion")).is_err());
    }

    #[test]
    fn no_runner_is_an_error() {
        assert!(detect(|_| None).is_err());
    }
}
