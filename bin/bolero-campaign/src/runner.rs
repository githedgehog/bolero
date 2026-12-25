//! The runner identifies the property and configures the command to run it in
//! isolation.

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

/// The runner that started this process, from its environment.
pub fn detect(lookup: impl Fn(&str) -> Option<String>) -> Result<Box<dyn Runner>> {
    let get = |name: &str| lookup(name).filter(|v| !v.is_empty());
    if let (Some(binary), Some(test)) = (get("NEXTEST_BINARY_ID"), get("NEXTEST_TEST_NAME")) {
        return Ok(Box::new(Nextest {
            property: Property { binary, test },
        }));
    }
    bail!("no test runner found: NEXTEST_BINARY_ID and NEXTEST_TEST_NAME are not set")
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
    fn no_runner_is_an_error() {
        assert!(detect(|_| None).is_err());
    }
}
