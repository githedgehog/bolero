//! How long a property may fuzz.
//!
//! Without calibration every property gets the campaign's budget.  With a
//! calibration index from an earlier campaign, a property the index knows gets
//! it too; one it does not know (a new property), or knows to have failed,
//! gets the budget times the new-property factor.
//!
//! An index has a line per property: `<slug(binary)>/<slug(test)>\t<class>`,
//! where the class is `known` or `finding`.

use crate::config::Config;
use anyhow::{Context, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// No calibration.
    Uniform,
    /// The index knows the property.
    Known,
    /// The index knows the property failed.
    Finding,
    /// The index does not know the property.
    New,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uniform => "uniform",
            Self::Known => "known",
            Self::Finding => "finding",
            Self::New => "new",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub seconds: u64,
    pub reason: Reason,
}

impl Budget {
    /// The budget for the property with calibration key `key`.
    pub fn choose(config: &Config, key: &str) -> Result<Self> {
        let Some((index, factor)) = &config.calibrated else {
            return Ok(Self::from_index(config.seconds, key, None));
        };
        let text = std::fs::read_to_string(index)
            .with_context(|| format!("reading the calibration index {}", index.display()))?;
        Ok(Self::from_index(
            config.seconds,
            key,
            Some((&text, *factor)),
        ))
    }

    fn from_index(seconds: u64, key: &str, index: Option<(&str, u64)>) -> Self {
        let Some((text, factor)) = index else {
            return Self {
                seconds,
                reason: Reason::Uniform,
            };
        };
        let class = text
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(k, _)| *k == key)
            .map(|(_, class)| class);
        let reason = match class {
            Some("known") => Reason::Known,
            Some("finding") => Reason::Finding,
            _ => Reason::New,
        };
        let seconds = match reason {
            Reason::Known | Reason::Uniform => seconds,
            Reason::Finding | Reason::New => seconds.saturating_mul(factor),
        };
        Self { seconds, reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INDEX: &str = "b/old\tknown\nb/broken\tfinding\n";

    #[test]
    fn without_calibration_every_property_gets_the_budget() {
        let b = Budget::from_index(20, "b/old", None);
        assert_eq!((b.seconds, b.reason), (20, Reason::Uniform));
    }

    #[test]
    fn calibration_extends_new_and_failed_properties() {
        let b = |key| Budget::from_index(20, key, Some((INDEX, 4)));
        assert_eq!(
            b("b/old"),
            Budget {
                seconds: 20,
                reason: Reason::Known
            }
        );
        assert_eq!(
            b("b/broken"),
            Budget {
                seconds: 80,
                reason: Reason::Finding
            }
        );
        assert_eq!(
            b("b/fresh"),
            Budget {
                seconds: 80,
                reason: Reason::New
            }
        );
        // A key is matched whole, not as a prefix.
        assert_eq!(b("b/ol").reason, Reason::New);
    }

    #[test]
    fn an_unknown_class_counts_as_new() {
        let b = Budget::from_index(20, "b/x", Some(("b/x\tsomething\n", 3)));
        assert_eq!(
            b,
            Budget {
                seconds: 60,
                reason: Reason::New
            }
        );
    }
}
