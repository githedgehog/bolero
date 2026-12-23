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
//! A run can be killed before it ends: by a test harness's timeout, or by a
//! crash.  So an engine also publishes a [`Recorder::checkpoint`] every so
//! often, a report on the run so far with `final` false, which the final report
//! replaces.  Each write replaces the file whole, so a reader never sees half of
//! one.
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
//!
//! Edge coverage grows in a handful of discrete steps, each one input that
//! reached new code, and the gaps between steps grow as a run goes on.  So the
//! verdict asks how many doublings of the run have passed since the last step
//! (see [`PlateauRule`]), not how steep the curve is or how much of the growth
//! came when.  How many edges a step added says how much code sat behind a
//! branch, not how productive the fuzzer still is; it is not judged.

use core::fmt::{self, Write as _};

/// Set this to a file path to get each run's [`Report`] as JSON.
pub const REPORT_ENV: &str = "BOLERO_REPORT";

/// When a run's edge coverage counts as having stopped growing.
///
/// A run of `n` executions after the seed corpus, whose edge coverage last grew
/// at execution `g`, has been quiet for `log2(n / g)` doublings.  It has
///
/// - plateaued once it has been quiet for `quiet_doublings` doublings and has
///   run `min_runs` executions;
/// - is still discovering if coverage grew within the last doubling (`g > n/2`);
/// - is inconclusive in between, or when it is too short to judge.
///
/// The defaults (two doublings, 2^14 executions) come from replaying the
/// stopping rule over a 60-second campaign of 744 properties: it would have
/// stopped half of them early, and 18 of those went on to find a new edge
/// before the minute was out.  Coverage steps come in bursts, so a single
/// quiet doubling is weak evidence, and most early false stops fall below
/// about 2^14 executions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlateauRule {
    pub quiet_doublings: u32,
    pub min_runs: u64,
}

impl Default for PlateauRule {
    fn default() -> Self {
        Self {
            quiet_doublings: 2,
            min_runs: 1 << 14,
        }
    }
}

impl PlateauRule {
    /// The verdict on a run of `fuzz_runs` executions whose edge coverage last
    /// grew at `last_gain` (counted from the start of fuzzing; `None` if it
    /// never grew).
    pub fn judge(&self, fuzz_runs: u64, last_gain: Option<u64>) -> Verdict {
        let last_gain = last_gain.unwrap_or(0);
        if fuzz_runs > 0 && last_gain > fuzz_runs / 2 {
            Verdict::Discovering
        } else if fuzz_runs >= self.min_runs
            && last_gain <= fuzz_runs >> self.quiet_doublings.min(63)
        {
            Verdict::Plateaued
        } else {
            Verdict::Inconclusive
        }
    }
}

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
    /// The rule the verdict is judged by.
    pub plateau: PlateauRule,
    /// The run ended because it plateaued, not because its budget ran out.
    pub stopped_on_plateau: bool,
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

    /// A report on the run so far, which leaves the recorder as it was.  Before
    /// [`start`](Self::start) the run is still replaying its seed corpus: the
    /// report starts at `now` and says it is `seeding`.
    pub fn checkpoint(&self, now: &Snapshot, totals: Totals) -> Report {
        let mut trajectory = self.trajectory.clone();
        if trajectory.last() != Some(&Point::from(now)) {
            trajectory.push(now.into());
        }
        let mut report = Report::new(
            self.engine,
            self.target.clone(),
            self.start.unwrap_or(*now),
            *now,
            trajectory,
            totals,
        );
        report.is_final = false;
        report.seeding = self.start.is_none();
        report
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

/// Whether the run's budget looks long enough; see [`PlateauRule`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Edge coverage has not grown for the rule's quiet doublings.
    Plateaued,
    /// Edge coverage grew within the last doubling of the run; a longer run
    /// would likely find more.
    Discovering,
    /// Quiet for too few doublings to call a plateau, too few executions to
    /// judge, or no coverage counters at all.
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
    /// The verdict on the run so far, for a report that is not final.
    pub verdict: Verdict,
    /// The run ended and this is its last report.  A report that is not final
    /// is the last one a run published before it was killed or crashed, or one
    /// from a run that is still going.
    pub is_final: bool,
    /// The run was still replaying its seed corpus.
    pub seeding: bool,
}

/// The open file that `path` names by its descriptor, sharing its offset, if
/// that is how it names one.  Opening `/dev/stdout` anew would start at the
/// beginning of the file it is redirected to, and renaming over it would
/// replace that file.
#[cfg(all(unix, not(kani)))]
fn open_stream(path: &std::path::Path) -> Option<std::io::Result<std::fs::File>> {
    let path = path.to_str()?;
    let fd: std::os::fd::RawFd = match path {
        "/dev/stdout" => 1,
        "/dev/stderr" => 2,
        _ => ["/dev/fd/", "/proc/self/fd/"]
            .iter()
            .find_map(|dir| path.strip_prefix(dir))?
            .parse()
            .ok()
            .filter(|fd| *fd >= 0)?,
    };
    // SAFETY: borrowed only to be duplicated, which fails if it is not open.
    let borrowed = unsafe { std::os::fd::BorrowedFd::borrow_raw(fd) };
    Some(borrowed.try_clone_to_owned().map(std::fs::File::from))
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
        let verdict = if end.edges.is_none() {
            Verdict::Inconclusive
        } else {
            totals
                .plateau
                .judge(fuzz_runs, last_edge_gain.map(|gain| gain.runs))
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
            is_final: true,
            seeding: false,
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

    /// Doublings of the run since edge coverage last grew, `log2(n / g)`;
    /// `None` when it never grew (or the run is empty), which is as quiet as a
    /// run of that length can be.
    pub fn quiet_doublings(&self) -> Option<f64> {
        let gain = self.last_edge_gain?;
        let runs = self.fuzz_runs();
        (gain.runs > 0 && runs > 0).then(|| (runs as f64 / gain.runs as f64).log2())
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
            Verdict::Inconclusive if self.fuzz_runs() < self.totals.plateau.min_runs => {
                Some(format!(
                    "WARNING: bolero: {}: only {} executions after the seed corpus{}; \
                     too few to tell whether coverage has stopped growing",
                    self.target,
                    self.fuzz_runs(),
                    budget,
                ))
            }
            Verdict::Inconclusive => Some(format!(
                "WARNING: bolero: {}: edge coverage last grew at execution {} of {}{}; \
                 too recently to call a plateau ({} quiet doublings), too long ago to \
                 call it still growing",
                self.target,
                self.last_edge_gain.map_or(0, |gain| gain.runs),
                self.fuzz_runs(),
                budget,
                self.totals.plateau.quiet_doublings,
            )),
        }
    }

    /// Prints the warning, if any and the report is final, and writes the
    /// report to the file named by [`REPORT_ENV`], if set.  A report is a
    /// diagnostic: failing to write one warns and carries on.
    ///
    /// Not under Kani: a proof has no environment or files, and code shared
    /// by every engine must not call this.
    #[cfg(not(kani))]
    pub fn publish(&self) {
        if self.is_final {
            if let Some(warning) = self.warning() {
                eprintln!("{warning}");
            }
        }
        let Some(path) = std::env::var_os(REPORT_ENV) else {
            return;
        };
        let path = std::path::Path::new(&path);
        if let Err(error) = self.write_to(path) {
            eprintln!(
                "WARNING: bolero: could not write the report to {}: {error}",
                path.display()
            );
        }
    }

    /// Writes the report to `path` through a sibling file renamed over it, so
    /// that a reader, or a run killed mid-write, never leaves half a report.
    /// A symlink stays, and what it names is replaced or created.  A stream the
    /// process has open, such as `/dev/stdout`, is written to as the process
    /// itself would, whatever it is redirected to; so is what is not a file.
    #[cfg(not(kani))]
    pub fn write_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let text = self.to_json() + "\n";
        let mut path = path.to_path_buf();
        // As many links as Linux follows.
        for _ in 0..40 {
            #[cfg(unix)]
            if let Some(stream) = open_stream(&path) {
                // What the process has printed so far comes first.
                let _ = std::io::stdout().flush();
                return stream?.write_all(text.as_bytes());
            }
            let Ok(target) = std::fs::read_link(&path) else {
                break;
            };
            path = match path.parent() {
                Some(dir) => dir.join(target),
                None => target,
            };
        }
        if std::fs::metadata(&path).is_ok_and(|there| !there.is_file()) {
            return std::fs::File::options()
                .write(true)
                .open(path)?
                .write_all(text.as_bytes());
        }
        let mut partial = path.as_os_str().to_owned();
        partial.push(".partial");
        let partial = std::path::PathBuf::from(partial);
        std::fs::write(&partial, text)?;
        std::fs::rename(&partial, path)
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
        write!(out, "{{\"schema\":3,\"engine\":")?;
        write_json_str(out, self.engine)?;
        write!(out, ",\"target\":")?;
        write_json_str(out, &self.target)?;
        write!(
            out,
            ",\"final\":{},\"seeding\":{}",
            self.is_final, self.seeding
        )?;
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
            ",\"plateau_doublings\":{},\"plateau_min_runs\":{},\"stopped_on_plateau\":{}",
            t.plateau.quiet_doublings, t.plateau.min_runs, t.stopped_on_plateau,
        )?;
        write!(
            out,
            ",\"fuzz_runs\":{},\"quiet_fraction\":{:.4},\"quiet_doublings\":",
            self.fuzz_runs(),
            self.quiet_fraction()
        )?;
        match self.quiet_doublings() {
            Some(d) => write!(out, "{d:.3}")?,
            None => out.push_str("null"),
        }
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
            // A floor small enough for the hand-written curves below.
            plateau: PlateauRule {
                quiet_doublings: 2,
                min_runs: 1_000,
            },
            stopped_on_plateau: false,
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
            snap(3_020, 31, 51, 81),
            snap(3_179, 60, 51, 81),
        ]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        assert!(r.warning().expect("warns").contains("only 179 executions"));
    }

    #[test]
    fn growth_within_the_last_doubling_is_discovering_however_short_the_run() {
        let r = run(&[
            snap(3_000, 30, 50, 80),
            snap(3_150, 58, 51, 81),
            snap(3_179, 60, 51, 81),
        ]);
        assert_eq!(r.verdict, Verdict::Discovering);
    }

    #[test]
    fn quiet_for_one_doubling_but_not_two_is_inconclusive() {
        let r = run(&[
            snap(0, 0, 50, 80),
            snap(3_000, 18, 51, 81),
            snap(10_000, 60, 51, 81),
        ]);
        assert_eq!(r.verdict, Verdict::Inconclusive);
        let quiet = r.quiet_doublings().expect("grew");
        assert!((quiet - (10_000f64 / 3_000f64).log2()).abs() < 1e-9);
        let warning = r.warning().expect("warns");
        assert!(
            warning.contains("last grew at execution 3000 of 10000"),
            "{warning}"
        );
    }

    #[test]
    fn the_rule_at_its_boundaries() {
        let rule = PlateauRule {
            quiet_doublings: 2,
            min_runs: 1_000,
        };
        // Exactly two doublings quiet, at the floor.
        assert_eq!(rule.judge(1_000, Some(250)), Verdict::Plateaued);
        assert_eq!(rule.judge(1_000, Some(251)), Verdict::Inconclusive);
        // Exactly one doubling quiet is not yet "still growing".
        assert_eq!(rule.judge(1_000, Some(500)), Verdict::Inconclusive);
        assert_eq!(rule.judge(1_000, Some(501)), Verdict::Discovering);
        // Below the floor, quiet is not enough.
        assert_eq!(rule.judge(999, None), Verdict::Inconclusive);
        assert_eq!(rule.judge(1_000, None), Verdict::Plateaued);
        assert_eq!(rule.judge(0, None), Verdict::Inconclusive);
        // A huge doubling count cannot overflow the shift.
        let strict = PlateauRule {
            quiet_doublings: 200,
            min_runs: 0,
        };
        assert_eq!(strict.judge(u64::MAX, None), Verdict::Plateaued);
        assert_eq!(strict.judge(u64::MAX, Some(2)), Verdict::Inconclusive);
    }

    #[test]
    fn the_default_rule_is_two_doublings_after_two_to_the_fourteen() {
        assert_eq!(
            PlateauRule::default(),
            PlateauRule {
                quiet_doublings: 2,
                min_runs: 16_384
            }
        );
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
    fn a_checkpoint_judges_the_run_so_far_and_changes_nothing() {
        let mut recorder = Recorder::new("test", "crate::prop".into());
        recorder.start(&snap(0, 0, 50, 80));
        recorder.progress(&snap(1_000, 1, 60, 90));
        let so_far = recorder.checkpoint(&snap(1_200, 2, 60, 90), totals());
        assert!(!so_far.is_final);
        assert!(!so_far.seeding);
        assert_eq!(so_far.fuzz_runs(), 1_200);
        assert_eq!(so_far.verdict, Verdict::Discovering);
        assert_eq!(so_far.trajectory.len(), 3);
        assert!(so_far
            .to_json()
            .contains(r#""final":false,"seeding":false"#));
        // The checkpoint's end point is not kept: the final report has the
        // curve it would have had without one.
        let end = recorder.finish(&snap(10_000, 60, 60, 90), totals());
        assert!(end.is_final);
        assert_eq!(end.verdict, Verdict::Plateaued);
        let runs: Vec<_> = end.trajectory.iter().map(|p| p.runs).collect();
        assert_eq!(runs, [0, 1_000, 10_000]);
    }

    #[test]
    fn a_checkpoint_before_the_start_is_seeding() {
        let recorder = Recorder::new("test", "crate::prop".into());
        let seeding = recorder.checkpoint(&snap(500, 3, 40, 70), totals());
        assert!(seeding.seeding);
        assert!(!seeding.is_final);
        assert_eq!(seeding.fuzz_runs(), 0);
        assert_eq!(seeding.verdict, Verdict::Inconclusive);
        assert_eq!(seeding.start.runs, 500);
    }

    #[test]
    fn a_report_replaces_the_last_one_whole() {
        let dir = std::env::temp_dir().join(format!("bolero-report-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let mut recorder = Recorder::new("test", "crate::prop".into());
        recorder.start(&snap(0, 0, 50, 80));
        recorder
            .checkpoint(&snap(100, 1, 50, 80), totals())
            .write_to(&path)
            .unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains(r#""final":false"#));
        recorder
            .finish(&snap(10_000, 60, 50, 80), totals())
            .write_to(&path)
            .unwrap();
        assert!(std::fs::read_to_string(&path)
            .unwrap()
            .contains(r#""final":true"#));
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            std::os::unix::fs::symlink(&path, &link).unwrap();
            let report = recorder.checkpoint(&snap(200, 1, 50, 80), totals());
            report.write_to(&link).unwrap();
            assert!(std::fs::symlink_metadata(&link).unwrap().is_symlink());
            assert!(std::fs::read_to_string(&path)
                .unwrap()
                .contains(r#""final":false"#));
            // What it names need not be there yet, nor be named in full.
            let early = dir.join("early.json");
            std::os::unix::fs::symlink("later.json", &early).unwrap();
            report.write_to(&early).unwrap();
            assert!(std::fs::symlink_metadata(&early).unwrap().is_symlink());
            assert!(dir.join("later.json").is_file());
            // A stream that is redirected to a file: what is in it stays, and
            // each report and whatever else is printed follow one another.
            use std::io::Write;
            use std::os::fd::AsRawFd;
            let log = dir.join("log");
            let mut stream = std::fs::File::create(&log).unwrap();
            let fd = format!("/dev/fd/{}", stream.as_raw_fd());
            stream.write_all(b"before\n").unwrap();
            report.write_to(std::path::Path::new(&fd)).unwrap();
            stream.write_all(b"between\n").unwrap();
            report.write_to(std::path::Path::new(&fd)).unwrap();
            let json = report.to_json();
            assert_eq!(
                std::fs::read_to_string(&log).unwrap(),
                format!("before\n{json}\nbetween\n{json}\n")
            );
            // Not a file, and in a directory that takes no `.partial`.
            report.write_to(std::path::Path::new("/dev/null")).unwrap();
        }
        std::fs::remove_dir_all(&dir).unwrap();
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
                r#"{"schema":3,"engine":"test","target":"a\"b\\c\u000a","final":true,"seeding":false,"verdict":"plateaued","max_time_secs":null,"max_runs":null,"#
            ),
            "{json}"
        );
        assert!(
            json.contains(
                r#""plateau_doublings":2,"plateau_min_runs":1000,"stopped_on_plateau":false,"fuzz_runs":10000,"quiet_fraction":1.0000,"quiet_doublings":null,"#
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
