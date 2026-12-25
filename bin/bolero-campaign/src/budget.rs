//! Choose a time budget for each property.
//!
//! Without calibration, every property gets the base budget. With calibration,
//! multiply it by the configured factor for new properties and those with a
//! `finding`. All other properties keep the base budget.
//!
//! Match rows by directory key so a property keeps its history across campaigns
//! as long as its binary and test slugs stay the same.

use crate::{config::Config, layout::PropertyDir};
use anyhow::{Context, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// No calibration.
    Uniform,
    /// The property has a row without a `finding`.
    Known,
    /// The calibration row includes a `finding`.
    Finding,
    /// The property has no calibration row.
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
            return Self::from_index(config.seconds, key, None);
        };
        let text = std::fs::read_to_string(index)
            .with_context(|| format!("reading the calibration {}", index.display()))?;
        Self::from_index(config.seconds, key, Some((&text, *factor)))
            .with_context(|| format!("reading the calibration {}", index.display()))
    }

    fn from_index(seconds: u64, key: &str, index: Option<(&str, u64)>) -> Result<Self> {
        let Some((text, factor)) = index else {
            return Ok(Self {
                seconds,
                reason: Reason::Uniform,
            });
        };
        let mut reason = Reason::New;
        for (i, line) in text
            .lines()
            .enumerate()
            .filter(|(_, l)| !l.trim().is_empty())
        {
            let row: Row = serde_json::from_str(line).with_context(|| format!("line {}", i + 1))?;
            if PropertyDir::key(&row.binary, &row.test) == key {
                reason = if row.classes.iter().any(|c| c == "finding") {
                    Reason::Finding
                } else {
                    Reason::Known
                };
                break;
            }
        }
        let seconds = match reason {
            Reason::Known | Reason::Uniform => seconds,
            Reason::Finding | Reason::New => seconds.saturating_mul(factor),
        };
        Ok(Self { seconds, reason })
    }
}

/// Checks that every row in `index` has the fields [`Budget::choose`] needs.
pub fn check(index: &std::path::Path) -> Result<()> {
    std::fs::read_to_string(index)
        .map_err(anyhow::Error::from)
        .and_then(|text| keyed(&text).map(|_| ()))
        .with_context(|| format!("reading the calibration {}", index.display()))
}

/// Pairs each property key with its original JSON line.
pub fn keyed(text: &str) -> Result<Vec<(String, &str)>> {
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
        .map(|(i, line)| {
            let row: Row = serde_json::from_str(line).with_context(|| format!("line {}", i + 1))?;
            Ok((PropertyDir::key(&row.binary, &row.test), line))
        })
        .collect()
}

/// Fields used to look up a property and choose its budget.
#[derive(serde::Deserialize)]
struct Row {
    binary: String,
    test: String,
    classes: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATS: &str = concat!(
        r#"{"binary":"my-crate::fuzz","test":"m::old","classes":[]}"#,
        "\n",
        r#"{"binary":"my-crate::fuzz","test":"m::broken","classes":["finding","slow"]}"#,
        "\n\n",
    );

    fn budget(key: &str) -> Budget {
        Budget::from_index(20, key, Some((STATS, 4))).unwrap()
    }

    #[test]
    fn without_calibration_every_property_gets_the_budget() {
        let b = Budget::from_index(20, "b/old", None).unwrap();
        assert_eq!((b.seconds, b.reason), (20, Reason::Uniform));
    }

    #[test]
    fn calibration_extends_new_and_failed_properties() {
        assert_eq!(
            budget("my-crate__fuzz/m__old"),
            Budget {
                seconds: 20,
                reason: Reason::Known
            }
        );
        assert_eq!(
            budget("my-crate__fuzz/m__broken"),
            Budget {
                seconds: 80,
                reason: Reason::Finding
            }
        );
        assert_eq!(
            budget("my-crate__fuzz/m__fresh"),
            Budget {
                seconds: 80,
                reason: Reason::New
            }
        );
        // A key is matched whole, not as a prefix.
        assert_eq!(budget("my-crate__fuzz/m__ol").reason, Reason::New);
    }

    #[test]
    fn a_row_this_cannot_read_is_an_error() {
        let error = Budget::from_index(20, "b/x", Some(("{}\n", 4))).unwrap_err();
        assert!(format!("{error:#}").contains("line 1"), "{error:#}");
    }
}
