//! The runner identifies the property and configures the command to run it in
//! isolation. nextest starts wrappers directly. The standalone `run` command
//! uses [`Libtest`] for binaries with or without a harness.

use anyhow::{bail, Result};
use std::process::Command;

/// Binary and test names supplied by the runner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Property {
    pub binary: String,
    pub test: String,
}

pub trait Runner {
    /// The runner's name, for the record.
    fn name(&self) -> &'static str;

    fn property(&self) -> &Property;

    /// Configures the command for this runner.
    fn prepare(&self, command: &mut Command);
}

/// nextest identifies one test per process with `NEXTEST_BINARY_ID` and
/// `NEXTEST_TEST_NAME`.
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
        // With multiple test threads, libtest's 60-second warning can add
        // coverage during fuzzing. A single test thread disables the timer.
        command.env("RUST_TEST_THREADS", "1");
        name_to_relaunch(command, &self.property);
    }
}

/// Pass the exact libtest name to engine relaunches. Bolero might otherwise
/// infer a helper or macro-generated function name and relaunch the binary with
/// a filter that matches no tests.
fn name_to_relaunch(command: &mut Command, property: &Property) {
    command
        .env("BOLERO_LIBTEST_HARNESS", "1")
        .env("BOLERO_TEST_NAME", &property.test);
}

/// The standalone runner sets [`BINARY`] and [`TEST`] for each wrapper. By
/// default, run a single libtest test with `--exact`. Set [`HARNESS`] to `none`
/// to run a harness-free binary without arguments.
pub struct Libtest {
    property: Property,
    harnessed: bool,
}

/// Binary name used to derive the campaign directory.
pub const BINARY: &str = "BOLERO_CAMPAIGN_BINARY";
/// Test name supplied by the standalone runner.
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
            // Disable the libtest timer and pass the test name to relaunches.
            command.env("RUST_TEST_THREADS", "1");
            name_to_relaunch(command, &self.property);
        } else {
            // Bolero can mistake a helper of `main` for a libtest test.
            // Explicitly disable the harness so relaunches omit libtest
            // arguments.
            command
                .env("BOLERO_LIBTEST_HARNESS", "0")
                .env_remove("BOLERO_TEST_NAME");
        }
    }
}

/// Detects the runner from the environment. Prefer explicit campaign variables
/// so `run` also works from inside a nextest test.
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
