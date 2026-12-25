//! How long a property may fuzz.

use crate::config::Config;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Every property gets the campaign's budget.
    Uniform,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uniform => "uniform",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub seconds: u64,
    pub reason: Reason,
}

impl Budget {
    pub fn choose(config: &Config) -> Self {
        Self {
            seconds: config.seconds,
            reason: Reason::Uniform,
        }
    }
}
