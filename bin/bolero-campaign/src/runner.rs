//! The test runner that starts a property's process.
//!
//! A runner names the property its wrapper was started for, and knows what
//! the process needs to run one property alone.  Only nextest runs
//! wrappers today; cargo-bolero, or libtest without a runner, would be a
//! second implementation.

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
    }
}

/// The runner that started this process, from its environment.
pub fn detect(lookup: impl Fn(&str) -> Option<String>) -> Result<Box<dyn Runner>> {
    match (lookup("NEXTEST_BINARY_ID"), lookup("NEXTEST_TEST_NAME")) {
        (Some(binary), Some(test)) => Ok(Box::new(Nextest {
            property: Property { binary, test },
        })),
        _ => bail!(
            "no test runner found: NEXTEST_BINARY_ID and NEXTEST_TEST_NAME are \
             not set (only nextest runs wrappers so far)"
        ),
    }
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
        let envs: Vec<_> = command.get_envs().collect();
        assert_eq!(envs, [("RUST_TEST_THREADS".as_ref(), Some("1".as_ref()))]);
    }

    #[test]
    fn no_runner_is_an_error() {
        assert!(detect(|_| None).is_err());
    }
}
