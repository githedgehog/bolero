//! What a fuzzing run found, as data rather than log lines.
//!
//! The question a report answers is the one a time budget raises: when the
//! budget ran out, had coverage stopped growing, or was the fuzzer still
//! finding new edges?  A property that is still discovering at the end of its
//! budget would very likely find more with a longer one.
//!
//! An engine that can watch its fuzzer's progress feeds a [`Recorder`]: one
//! [`Snapshot`] when fuzzing proper starts (after any seed corpus has been
//! replayed), one whenever coverage grows, and one at the end.  The end yields
//! a [`Report`], which [`Report::publish`] prints a warning for, if the run
//! warrants one, and writes as JSON to the file named by [`REPORT_ENV`].
//!
//! Engines that cannot watch progress from inside the test process (AFL and
//! honggfuzz keep their counters in a separate fuzzer process) simply never
//! create a recorder, and so publish nothing.  Tooling reads a missing report
//! as "unknown", never as "plateaued".  Such engines can still produce the same
//! [`Report`] from their fuzzer's output after the run.
//!
//! Positions in a run are counted in executions, not seconds.  Executions to
//! plateau carry over between machines and between a loaded and an idle CI
//! runner; seconds do not.  Seconds are recorded beside them because budgets
//! are set in seconds.

use core::fmt::{self, Write as _};

/// Set this to a file path to get each run's [`Report`] as JSON.
pub const REPORT_ENV: &str = "BOLERO_REPORT";

/// A run with fewer mutated executions than this cannot be judged.  A few
/// hundred executions is what a whole-pipeline property manages in a minute;
/// its coverage curve says more about the seed corpus than about the property.
pub const MIN_JUDGED_RUNS: u64 = 1000;

/// Coverage that last grew within this final fraction of a run's executions is
/// still growing.
pub const DISCOVERING_TAIL: f64 = 0.2;

/// The fuzzer's counters at one moment.
///
/// Only executions and time are required; an engine fills in what its fuzzer
/// tracks and leaves the rest `None`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    /// Inputs executed so far, seed corpus included.
    pub runs: u64,
    /// Microseconds since the fuzzer started.
    pub elapsed_micros: u64,
    /// Distinct coverage edges observed.  The verdict is judged on these.
    pub edges: Option<u64>,
    /// libFuzzer's features: edges refined by hit-count buckets, and so on.
    /// They keep creeping up long after the edges stop, so they are recorded
    /// but not judged.
    pub features: Option<u64>,
    pub corpus_units: Option<u64>,
    pub corpus_bytes: Option<u64>,
    pub peak_rss_mb: Option<u64>,
}

/// The limits a run was given.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Budget {
    pub max_time_secs: Option<u64>,
    pub max_runs: Option<u64>,
}

/// Facts about a whole run that are not counters at a moment.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub budget: Budget,
    /// Inputs the generator was asked to turn into a value.
    pub generated: u64,
    /// Of those, the ones it accepted.
    pub valid: u64,
    pub slowest_input_secs: Option<u64>,
}

/// One point on the coverage curve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Point {
    pub runs: u64,
    pub elapsed_micros: u64,
    pub edges: Option<u64>,
    pub features: Option<u64>,
}

impl From<&Snapshot> for Point {
    fn from(s: &Snapshot) -> Self {
        Self {
            runs: s.runs,
            elapsed_micros: s.elapsed_micros,
            edges: s.edges,
            features: s.features,
        }
    }
}

/// Collects snapshots from the start of fuzzing to the end.
#[derive(Debug)]
pub struct Recorder {
    engine: &'static str,
    target: String,
    start: Option<Snapshot>,
    trajectory: Vec<Point>,
}

impl Recorder {
    /// `engine` names the engine in the report; `target` names the property.
    pub fn new(engine: &'static str, target: String) -> Self {
        Self {
            engine,
            target,
            start: None,
            trajectory: Vec::new(),
        }
    }

    /// Fuzzing proper starts: any seed corpus has been replayed.
    pub fn start(&mut self, snapshot: &Snapshot) {
        self.start = Some(*snapshot);
        self.trajectory.clear();
        self.trajectory.push(snapshot.into());
    }

    /// Coverage may have grown.  Snapshots that change neither edges nor
    /// features are dropped: they add nothing to the curve.
    pub fn progress(&mut self, snapshot: &Snapshot) {
        let point = Point::from(snapshot);
        let changed = self
            .trajectory
            .last()
            .is_none_or(|last| last.edges != point.edges || last.features != point.features);
        if changed {
            self.trajectory.push(point);
        }
    }

    /// The run is over.  A recorder that was never started treats the end as
    /// the start, so a report is still produced.
    pub fn finish(&mut self, end: &Snapshot, totals: Totals) -> Report {
        let start = self.start.take().unwrap_or(*end);
        let mut trajectory = core::mem::take(&mut self.trajectory);
        if trajectory.last() != Some(&Point::from(end)) {
            trajectory.push(end.into());
        }
        Report::new(
            self.engine,
            self.target.clone(),
            start,
            *end,
            trajectory,
            totals,
        )
    }
}

/// Whether the run's budget looks long enough.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Coverage stopped growing well before the end of the run.
    Plateaued,
    /// Coverage was still growing near the end; a longer run would likely find
    /// more.
    Discovering,
    /// Too few executions to tell, or no coverage to judge.
    Inconclusive,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Plateaued => "plateaued",
            Self::Discovering => "discovering",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// The last point at which a measure grew, relative to the start of fuzzing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Gain {
    /// Executions from the start of fuzzing to this point.
    pub runs: u64,
    /// Microseconds from the start of fuzzing to this point.
    pub micros: u64,
}

/// Everything known about a finished run.
#[derive(Clone, Debug, PartialEq)]
pub struct Report {
    pub engine: &'static str,
    /// The property, as bolero names it.
    pub target: String,
    /// When fuzzing proper started: after any seed corpus was replayed.
    pub start: Snapshot,
    pub end: Snapshot,
    /// From `start` to `end` inclusive.
    pub trajectory: Vec<Point>,
    pub totals: Totals,
    pub last_edge_gain: Option<Gain>,
    pub last_feature_gain: Option<Gain>,
    pub verdict: Verdict,
}

impl Report {
    pub fn new(
        engine: &'static str,
        target: String,
        start: Snapshot,
        end: Snapshot,
        trajectory: Vec<Point>,
        totals: Totals,
    ) -> Self {
        let last_edge_gain = last_gain(&start, &trajectory, |p| p.edges);
        let last_feature_gain = last_gain(&start, &trajectory, |p| p.features);
        let fuzz_runs = end.runs.saturating_sub(start.runs);
        let verdict = if end.edges.is_none() || fuzz_runs < MIN_JUDGED_RUNS {
            Verdict::Inconclusive
        } else {
            match last_edge_gain {
                Some(gain) if quiet_fraction(gain.runs, fuzz_runs) < DISCOVERING_TAIL => {
                    Verdict::Discovering
                }
                _ => Verdict::Plateaued,
            }
        };
        Self {
            engine,
            target,
            start,
            end,
            trajectory,
            totals,
            last_edge_gain,
            last_feature_gain,
            verdict,
        }
    }

    /// Executions after the start of fuzzing proper.
    pub fn fuzz_runs(&self) -> u64 {
        self.end.runs.saturating_sub(self.start.runs)
    }

    /// Fraction of the fuzzing executions after edge coverage last grew; 1.0
    /// when it never grew.
    pub fn quiet_fraction(&self) -> f64 {
        match self.last_edge_gain {
            Some(gain) => quiet_fraction(gain.runs, self.fuzz_runs()),
            None => 1.0,
        }
    }

    /// The one-line warning to print, if the run warrants one.
    pub fn warning(&self) -> Option<String> {
        let secs = |micros: u64| micros as f64 / 1e6;
        let budget = match self.totals.budget.max_time_secs {
            None => String::new(),
            Some(t) => format!(" of a {t}s budget"),
        };
        match self.verdict {
            Verdict::Plateaued => None,
            Verdict::Discovering => {
                let gain = self.last_edge_gain?;
                Some(format!(
                    "WARNING: bolero: {}: coverage was still growing when the run ended: \
                     last new edge at execution {} of {} ({:.0}%), {:.1}s into fuzzing{}; \
                     a longer run would likely find more",
                    self.target,
                    gain.runs,
                    self.fuzz_runs(),
                    100.0 * (1.0 - self.quiet_fraction()),
                    secs(gain.micros),
                    budget,
                ))
            }
            // No coverage counters: nothing to judge, and the engine said so
            // by not providing any.
            Verdict::Inconclusive if self.end.edges.is_none() => None,
            // `-runs=0` and the like replay the corpus without fuzzing.
            Verdict::Inconclusive if self.fuzz_runs() == 0 => None,
            Verdict::Inconclusive => Some(format!(
                "WARNING: bolero: {}: only {} executions after the seed corpus{}; \
                 too few to tell whether coverage has stopped growing",
                self.target,
                self.fuzz_runs(),
                budget,
            )),
        }
    }

    /// Prints the warning, if any, and writes the report to the file named by
    /// [`REPORT_ENV`], if set.  A report is a diagnostic: failing to write one
    /// warns and carries on.
    pub fn publish(&self) {
        if let Some(warning) = self.warning() {
            eprintln!("{warning}");
        }
        let Some(path) = std::env::var_os(REPORT_ENV) else {
            return;
        };
        if let Err(error) = std::fs::write(&path, self.to_json() + "\n") {
            eprintln!(
                "WARNING: bolero: could not write the report to {}: {error}",
                std::path::Path::new(&path).display()
            );
        }
    }

    /// The report as one JSON object.
    ///
    /// Hand-written so the engine needs no serializer.  Times are integer
    /// microseconds so that every number is exact; counters an engine does not
    /// track are `null`.
    pub fn to_json(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out)
            .expect("writing to a String cannot fail");
        out
    }

    fn write_json(&self, out: &mut String) -> fmt::Result {
        write!(out, "{{\"schema\":1,\"engine\":")?;
        write_json_str(out, self.engine)?;
        write!(out, ",\"target\":")?;
        write_json_str(out, &self.target)?;
        let t = &self.totals;
        write!(
            out,
            ",\"verdict\":\"{}\",\"max_time_secs\":{},\"max_runs\":{}",
            self.verdict.as_str(),
            Opt(t.budget.max_time_secs),
            Opt(t.budget.max_runs),
        )?;
        write!(
            out,
            ",\"fuzz_runs\":{},\"quiet_fraction\":{:.4}",
            self.fuzz_runs(),
            self.quiet_fraction()
        )?;
        write!(out, ",\"last_edge_gain\":")?;
        write_gain(out, self.last_edge_gain)?;
        write!(out, ",\"last_feature_gain\":")?;
        write_gain(out, self.last_feature_gain)?;
        write!(
            out,
            ",\"generated\":{},\"valid\":{},\"slowest_input_secs\":{}",
            t.generated,
            t.valid,
            Opt(t.slowest_input_secs)
        )?;
        write!(out, ",\"start\":")?;
        write_snapshot(out, &self.start)?;
        write!(out, ",\"end\":")?;
        write_snapshot(out, &self.end)?;
        write!(
            out,
            ",\"trajectory\":{{\"columns\":[\"runs\",\"elapsed_micros\",\"edges\",\"features\"],\"rows\":["
        )?;
        for (i, p) in self.trajectory.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(
                out,
                "[{},{},{},{}]",
                p.runs,
                p.elapsed_micros,
                Opt(p.edges),
                Opt(p.features)
            )?;
        }
        out.push_str("]}}");
        Ok(())
    }
}

/// An optional counter as JSON: the number or `null`.
struct Opt(Option<u64>);

impl fmt::Display for Opt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) => write!(f, "{v}"),
            None => f.write_str("null"),
        }
    }
}

fn quiet_fraction(gain_runs: u64, fuzz_runs: u64) -> f64 {
    if fuzz_runs == 0 {
        return 1.0;
    }
    fuzz_runs.saturating_sub(gain_runs) as f64 / fuzz_runs as f64
}

/// The last point after `start` where `measure` grew.
fn last_gain(
    start: &Snapshot,
    trajectory: &[Point],
    measure: impl Fn(&Point) -> Option<u64>,
) -> Option<Gain> {
    let mut best = measure(&Point::from(start))?;
    let mut last = None;
    for p in trajectory {
        let Some(m) = measure(p) else { continue };
        if m > best {
            best = m;
            last = Some(Gain {
                runs: p.runs.saturating_sub(start.runs),
                micros: p.elapsed_micros.saturating_sub(start.elapsed_micros),
            });
        }
    }
    last
}

fn write_gain(out: &mut String, gain: Option<Gain>) -> fmt::Result {
    match gain {
        None => write!(out, "null"),
        Some(g) => write!(out, "{{\"runs\":{},\"micros\":{}}}", g.runs, g.micros),
    }
}

fn write_snapshot(out: &mut String, s: &Snapshot) -> fmt::Result {
    write!(
        out,
        "{{\"runs\":{},\"elapsed_micros\":{},\"edges\":{},\"features\":{},\
         \"corpus_units\":{},\"corpus_bytes\":{},\"peak_rss_mb\":{}}}",
        s.runs,
        s.elapsed_micros,
        Opt(s.edges),
        Opt(s.features),
        Opt(s.corpus_units),
        Opt(s.corpus_bytes),
        Opt(s.peak_rss_mb),
    )
}

fn write_json_str(out: &mut String, s: &str) -> fmt::Result {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => out.push(c),
        }
    }
    out.push('"');
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snap(runs: u64, secs: u64, edges: u64, features: u64) -> Snapshot {
        Snapshot {
            runs,
            elapsed_micros: secs * 1_000_000,
            edges: Some(edges),
            features: Some(features),
            ..Snapshot::default()
        }
    }

    fn totals() -> Totals {
        Totals {
            budget: Budget {
                max_time_secs: Some(60),
                max_runs: None,
            },
            generated: 10,
            valid: 9,
            slowest_input_secs: None,
        }
    }

    /// The first snapshot starts the run, the last finishes it.
    fn run(snapshots: &[Snapshot]) -> Report {
        let (first, rest) = snapshots.split_first().expect("a start");
        let (last, middle) = rest.split_last().expect("an end");
        let mut recorder = Recorder::new("test", "crate::prop".into());
        recorder.start(first);
        for s in middle {
            recorder.progress(s);
        }
        recorder.finish(last, totals())
    }

    #[test]
    fn plateau_early_in_the_run() {
        let r = run(&[
            snap(100, 1, 50, 80),
            snap(600, 2, 60, 90),
            snap(2_100, 3, 70, 100),
            snap(10_100, 60, 70, 100),
        ]);
        assert_eq!(r.verdict, Verdict::Plateaued);
        assert_eq!(r.fuzz_runs(), 10_000);
        assert_eq!(
            r.last_edge_gain,
            Some(Gain {
                runs: 2_000,
                micros: 2_000_000
            })
        );
        assert!((r.quiet_fraction() - 0.8).abs() < 1e-9);
        assert_eq!(r.warning(), None);
    }

    #[test]
    fn coverage_growing_at_the_end() {
        let r = run(&[
            snap(0, 0, 50, 80),
            snap(9_500, 57, 51, 81),
            snap(10_000, 60, 51, 81),
        ]);
        assert_eq!(r.verdict, Verdict::Discovering);
        let warning = r.warning().expect("warns");
        assert!(warning.contains("crate::prop"), "{warning}");
        assert!(
            warning.contains("execution 9500 of 10000 (95%)"),
            "{warning}"
        );
        assert!(warning.contains("of a 60s budget"), "{warning}");
    }

    #[test]
    fn a_features_only_gain_does_not_count_as_discovering() {
        let r = run(&[
            snap(0, 0, 50, 80),
            snap(1_000, 1, 60, 90),
            snap(9_900, 59, 60, 91),
            snap(10_000, 60, 60, 91),
        ]);
        assert_eq!(r.verdict, Verdict::Plateaued);
        assert_eq!(r.last_feature_gain.map(|g| g.runs), Some(9_900));
    }

    #[test]
    fn no_gain_at_all_is_a_plateau() {
        let r = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        assert_eq!(r.verdict, Verdict::Plateaued);
        assert_eq!(r.last_edge_gain, None);
        assert_eq!(r.quiet_fraction(), 1.0);
    }

    #[test]
    fn too_few_runs_is_inconclusive() {
        let r = run(&[
            snap(3_000, 30, 50, 80),
            snap(3_150, 58, 51, 81),
            snap(3_179, 60, 51, 81),
        ]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        assert!(r.warning().expect("warns").contains("only 179 executions"));
    }

    #[test]
    fn a_corpus_replay_is_inconclusive_but_quiet() {
        let r = run(&[snap(3_000, 30, 50, 80), snap(3_000, 30, 50, 80)]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        assert_eq!(r.warning(), None);
    }

    #[test]
    fn no_coverage_counters_is_inconclusive_but_quiet() {
        let bare = |runs: u64, secs: u64| Snapshot {
            runs,
            elapsed_micros: secs * 1_000_000,
            ..Snapshot::default()
        };
        let r = run(&[bare(0, 0), bare(1_000_000, 60)]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        assert_eq!(r.last_edge_gain, None);
        assert_eq!(r.warning(), None);
    }

    #[test]
    fn unchanged_snapshots_are_dropped() {
        let r = run(&[
            snap(0, 0, 50, 80),
            snap(10, 0, 50, 80),
            snap(20, 0, 51, 81),
            snap(30, 0, 51, 81),
            snap(40, 1, 51, 81),
        ]);
        let runs: Vec<_> = r.trajectory.iter().map(|p| p.runs).collect();
        assert_eq!(runs, [0, 20, 40]);
    }

    #[test]
    fn json_shape() {
        let mut r = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        r.target = "a\"b\\c\n".into();
        r.totals.budget.max_time_secs = None;
        r.trajectory[1].features = None;
        let json = r.to_json();
        assert!(
            json.starts_with(
                r#"{"schema":1,"engine":"test","target":"a\"b\\c\u000a","verdict":"plateaued","max_time_secs":null,"max_runs":null,"#
            ),
            "{json}"
        );
        assert!(json.contains(r#""last_edge_gain":null"#), "{json}");
        assert!(
            json.contains(r#""generated":10,"valid":9,"slowest_input_secs":null"#),
            "{json}"
        );
        assert!(json.contains(r#""corpus_units":null"#), "{json}");
        assert!(
            json.ends_with(r#""rows":[[0,0,50,80],[10000,60000000,50,null]]}}"#),
            "{json}"
        );
    }
}
