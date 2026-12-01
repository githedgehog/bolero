//! libFuzzer's side of [`bolero_engine::report`].
//!
//! The patched libFuzzer (see `bolero-fixes.patch`) calls an observer with a
//! [`Stats`] at three moments: once the seed corpus has been replayed
//! (`INITED`), whenever an input adds coverage (`NEW`, `REDUCE`), and when the
//! fuzzing loop ends (`DONE`).  This maps those onto a
//! [`Recorder`](bolero_engine::report::Recorder)'s start, progress and finish.

use bolero_engine::report::{Budget, Snapshot};

/// Mirrors `BoleroLibFuzzerStats` in the patched `FuzzerLoop.cpp`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Stats {
    pub runs: u64,
    pub elapsed_micros: u64,
    /// Distinct PCs (edges) observed.
    pub cov: u64,
    pub features: u64,
    pub corpus_units: u64,
    pub corpus_bytes: u64,
    pub new_units: u64,
    pub peak_rss_mb: u64,
    pub slowest_unit_secs: u64,
    /// `-max_total_time`, or 0 when unlimited.
    pub max_total_time_secs: u64,
    /// `-runs`, or `u64::MAX` when unlimited.
    pub max_runs: u64,
}

impl Stats {
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            runs: self.runs,
            elapsed_micros: self.elapsed_micros,
            edges: Some(self.cov),
            features: Some(self.features),
            corpus_units: Some(self.corpus_units),
            corpus_bytes: Some(self.corpus_bytes),
            peak_rss_mb: Some(self.peak_rss_mb),
        }
    }

    pub fn budget(&self) -> Budget {
        Budget {
            max_time_secs: Some(self.max_total_time_secs).filter(|&t| t != 0),
            max_runs: Some(self.max_runs).filter(|&r| r != u64::MAX),
        }
    }
}

/// Mirrors `BoleroLibFuzzerEvent` in the patched `FuzzerLoop.cpp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Inited,
    New,
    Reduce,
    Done,
}

impl Event {
    pub fn from_raw(raw: i32) -> Option<Self> {
        Some(match raw {
            0 => Self::Inited,
            1 => Self::New,
            2 => Self::Reduce,
            3 => Self::Done,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_budgets_are_none() {
        let unlimited = Stats {
            max_total_time_secs: 0,
            max_runs: u64::MAX,
            ..Stats::default()
        };
        assert_eq!(unlimited.budget(), Budget::default());
        let limited = Stats {
            max_total_time_secs: 60,
            max_runs: 0,
            ..Stats::default()
        };
        assert_eq!(
            limited.budget(),
            Budget {
                max_time_secs: Some(60),
                max_runs: Some(0)
            }
        );
    }

    #[test]
    fn events_match_the_patch() {
        let events: Vec<_> = (0..5).map(Event::from_raw).collect();
        assert_eq!(
            events,
            [
                Some(Event::Inited),
                Some(Event::New),
                Some(Event::Reduce),
                Some(Event::Done),
                None
            ]
        );
    }
}
