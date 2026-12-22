//! libFuzzer's side of [`bolero_engine::report`].
//!
//! The patched libFuzzer (see `bolero-fixes.patch`) calls an observer with a
//! [`Stats`] at three moments: once the seed corpus has been replayed
//! (`INITED`), whenever an input adds coverage (`NEW`, `REDUCE`), at most once
//! a second while the run goes on (`PULSE`, during the seed corpus too), and
//! when the fuzzing loop ends (`DONE`).  This maps those onto a
//! [`Recorder`](bolero_engine::report::Recorder)'s start, progress, checkpoint
//! and finish.

use bolero_engine::report::{Budget, PlateauRule, Snapshot};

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
    /// `-plateau_doublings`, or 0 when a plateau does not stop the run.
    pub plateau_doublings: u64,
    /// `-plateau_min_runs`.
    pub plateau_min_runs: u64,
    /// 1 if the run stopped on a plateau rather than its budget.
    pub stopped_on_plateau: u64,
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

    /// The rule the run's coverage is judged by.  A run that a plateau does
    /// not stop is still judged by the default number of doublings, with the
    /// floor it was given.
    pub fn plateau_rule(&self) -> PlateauRule {
        let default = PlateauRule::default();
        PlateauRule {
            quiet_doublings: u32::try_from(self.plateau_doublings)
                .ok()
                .filter(|&d| d != 0)
                .unwrap_or(default.quiet_doublings),
            min_runs: self.plateau_min_runs,
        }
    }

    pub fn stopped_on_plateau(&self) -> bool {
        self.stopped_on_plateau != 0
    }
}

/// Mirrors `BoleroLibFuzzerEvent` in the patched `FuzzerLoop.cpp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Inited,
    New,
    Reduce,
    Done,
    Pulse,
}

impl Event {
    pub fn from_raw(raw: i32) -> Option<Self> {
        Some(match raw {
            0 => Self::Inited,
            1 => Self::New,
            2 => Self::Reduce,
            3 => Self::Done,
            4 => Self::Pulse,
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
    fn a_plateau_that_does_not_stop_is_judged_by_the_default() {
        let judged = Stats {
            plateau_doublings: 0,
            plateau_min_runs: 100,
            ..Stats::default()
        };
        assert_eq!(
            judged.plateau_rule(),
            PlateauRule {
                quiet_doublings: PlateauRule::default().quiet_doublings,
                min_runs: 100
            }
        );
        let stopping = Stats {
            plateau_doublings: 3,
            plateau_min_runs: 16384,
            ..Stats::default()
        };
        assert_eq!(
            stopping.plateau_rule(),
            PlateauRule {
                quiet_doublings: 3,
                min_runs: 16384
            }
        );
    }

    #[test]
    fn events_match_the_patch() {
        let events: Vec<_> = (0..6).map(Event::from_raw).collect();
        assert_eq!(
            events,
            [
                Some(Event::Inited),
                Some(Event::New),
                Some(Event::Reduce),
                Some(Event::Done),
                Some(Event::Pulse),
                None
            ]
        );
    }
}
