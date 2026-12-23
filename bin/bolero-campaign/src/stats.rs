//! `stats <root> [--top N]`: a row per property of a campaign, from bolero's
//! reports, in `stats.tsv` and `stats.jsonl`, and a summary on stdout.
//!
//! The report carries the coverage verdict, judged by the rule that stops a
//! run on a plateau, so nothing here judges coverage again.  A report that is
//! not final is from a run that did not end (it crashed, timed out or ran out
//! of memory): its counters are used, its verdict is not.  A property with no
//! report at all (an engine that writes none, or a VM guest that could not)
//! gets a row with only the wrapper's records.
//!
//! A root keeps the rows of properties the latest campaign (see
//! [`crate::campaign`]) did not reach, marked `earlier`: calibration still
//! wants them, and the summary leaves them out.  Nothing in a property's
//! directory is changed, so `stats` can run beside a campaign; `prune` is what
//! tidies.
//!
//! `stats.jsonl` is read back by later campaigns as their calibration, so its
//! keys and their order stay as they are.

use crate::{
    campaign,
    engine::count_files,
    layout::{property_dirs, PropertyDir},
    record::{Exit, Merge, Record},
};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::{
    fmt::Write as _,
    fs,
    path::{Path, PathBuf},
};

/// Flag properties below this execution rate as slow.
const SLOW_EXEC_PER_SEC: f64 = 10.0;
/// Flag generators with a valid input percentage below this threshold.
const LOW_VALID_PCT: f64 = 50.0;
/// Flag a single late increase that accounts for most of the edge gain.
/// Background threads can cause this pattern by updating shared counters.
const LATE_JUMP_WINDOW: f64 = 0.05;
const LATE_JUMP_SHARE: f64 = 0.5;

/// The part of bolero's report (schema 2 or 3) read here.
#[derive(Debug, Deserialize)]
struct Report {
    schema: u32,
    /// Schema 3; a schema 2 report is always final.
    #[serde(default = "yes", rename = "final")]
    is_final: bool,
    /// Schema 3: the run was still replaying its seed corpus.
    #[serde(default)]
    seeding: bool,
    verdict: String,
    plateau_doublings: u64,
    plateau_min_runs: u64,
    stopped_on_plateau: bool,
    fuzz_runs: u64,
    quiet_doublings: Option<f64>,
    last_edge_gain: Option<Gain>,
    generated: u64,
    valid: u64,
    slowest_input_secs: Option<u64>,
    start: Snapshot,
    end: Snapshot,
    trajectory: Trajectory,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct Gain {
    runs: u64,
}

#[derive(Debug, Deserialize)]
struct Snapshot {
    runs: u64,
    elapsed_micros: u64,
    edges: Option<u64>,
    features: Option<u64>,
    corpus_units: Option<u64>,
    peak_rss_mb: Option<u64>,
}

#[derive(Debug, Deserialize)]
struct Trajectory {
    columns: Vec<String>,
    rows: Vec<Vec<Option<u64>>>,
}

/// Where a row's counters came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    /// The final report.
    Report,
    /// The last report of a run that did not end.
    Checkpoint,
    /// No report.
    None,
}

impl Source {
    fn as_str(self) -> &'static str {
        match self {
            Self::Report => "report",
            Self::Checkpoint => "checkpoint",
            Self::None => "none",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Counters {
    verdict: Option<String>,
    quiet_doublings: Option<f64>,
    stopped_on_plateau: bool,
    execs: Option<u64>,
    fuzz_execs: Option<u64>,
    exec_per_sec: Option<f64>,
    seconds: Option<f64>,
    edges_start: Option<u64>,
    edges_end: Option<u64>,
    edge_gain: Option<i64>,
    last_edge_exec: Option<u64>,
    late_jump: u64,
    features_start: Option<u64>,
    features_end: Option<u64>,
    valid_pct: Option<f64>,
    corpus: Option<u64>,
    slowest_unit_s: Option<u64>,
    peak_rss_mb: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct Row {
    binary: String,
    test: String,
    budget_s: Option<f64>,
    budget_reason: Option<String>,
    merged_from: Option<f64>,
    merged_to: Option<f64>,
    merge_s: Option<f64>,
    /// Why the merge left the corpus as it was, when it did.
    merge_kept: Option<String>,
    /// From an earlier campaign than the root's latest.
    earlier: bool,
    /// Whether the record is from a wrapper that keeps the exit.
    wrapped: bool,
    exit: Option<Exit>,
    /// The inputs that failed in this run.
    failing: Vec<PathBuf>,
    /// Whether it left a report or inputs.  A test that failed, or never
    /// ended, without either may be no property at all, but has a row, so that
    /// it is not missed.
    fuzzed: bool,
    source: Source,
    counters: Counters,
    classes: Vec<&'static str>,
}

impl Row {
    /// Whether the wrapper left neither the test's exit nor a report: it could
    /// not start the test, was killed with it, or is still running it.  Inputs
    /// in the corpus are then an earlier run's.
    fn never_ended(&self) -> bool {
        self.wrapped && self.exit.is_none() && self.source == Source::None
    }

    fn news(&self) -> News {
        let passed = self.exit.is_some_and(Exit::passed);
        // Only a final report tells: a run that lost its report may have done
        // no more than replay its corpus.
        let fuzzed = self.source == Source::Report && self.counters.fuzz_execs > Some(0);
        if self.earlier {
            News::Seen
        } else if !self.failing.is_empty() || passed && fuzzed {
            News::Result
        } else if passed {
            News::Seen
        } else {
            News::None
        }
    }
}

/// Rounds as JavaScript's `Math.round(v * 10 ** places) / 10 ** places`.
fn round(v: f64, places: i32) -> f64 {
    let scale = 10f64.powi(places);
    (v * scale + 0.5).floor() / scale
}

/// The largest single edge increase in the final window of the executions
/// after the seeds, from `start` to `end`.
fn late_jump(curve: &[(u64, u64)], start: u64, end: u64) -> u64 {
    let from = end as f64 - LATE_JUMP_WINDOW * end.saturating_sub(start) as f64;
    curve
        .windows(2)
        .filter(|w| w[1].0 as f64 >= from)
        .map(|w| w[1].1.saturating_sub(w[0].1))
        .max()
        .unwrap_or(0)
}

/// The counters from a report, whether it is final, and the corpus size when
/// fuzzing started.
fn from_report(r: &Report) -> (Counters, Source, Option<u64>) {
    let column = |name: &str| r.trajectory.columns.iter().position(|c| c == name);
    let curve: Vec<(u64, u64)> = match (column("runs"), column("edges")) {
        (Some(runs), Some(edges)) => r
            .trajectory
            .rows
            .iter()
            .filter_map(|p| Some((p.get(runs).copied()??, p.get(edges).copied()??)))
            .collect(),
        _ => Vec::new(),
    };
    let seconds = r.end.elapsed_micros as f64 / 1e6;
    let exec_per_sec = (seconds > 0.0).then(|| round(r.end.runs as f64 / seconds, 1));
    let valid_pct =
        (r.generated > 0).then(|| round(100.0 * r.valid as f64 / r.generated as f64, 1));
    // A run killed while it replayed its seed corpus never started fuzzing:
    // its report starts where it ended.
    if r.seeding {
        let counters = Counters {
            execs: Some(r.end.runs),
            fuzz_execs: Some(0),
            exec_per_sec,
            seconds: Some(round(seconds, 1)),
            edges_end: r.end.edges,
            features_end: r.end.features,
            valid_pct,
            corpus: r.end.corpus_units,
            slowest_unit_s: r.slowest_input_secs,
            peak_rss_mb: r.end.peak_rss_mb,
            ..Counters::default()
        };
        return (counters, Source::Checkpoint, None);
    }
    let counters = Counters {
        verdict: r.is_final.then(|| r.verdict.clone()),
        quiet_doublings: r.quiet_doublings.map(|d| round(d, 2)),
        stopped_on_plateau: r.stopped_on_plateau,
        execs: Some(r.end.runs),
        fuzz_execs: Some(r.fuzz_runs),
        // libFuzzer's own rate divides by whole seconds; this does not.
        exec_per_sec,
        seconds: Some(round(seconds, 1)),
        edges_start: r.start.edges,
        edges_end: r.end.edges,
        edge_gain: match (r.start.edges, r.end.edges) {
            (Some(s), Some(e)) => Some(e as i64 - s as i64),
            _ => None,
        },
        last_edge_exec: r.last_edge_gain.as_ref().map(|g| g.runs),
        late_jump: late_jump(&curve, r.start.runs, r.end.runs),
        features_start: r.start.features,
        features_end: r.end.features,
        valid_pct,
        corpus: r.end.corpus_units,
        slowest_unit_s: r.slowest_input_secs,
        peak_rss_mb: r.end.peak_rss_mb,
    };
    let source = if r.is_final {
        Source::Report
    } else {
        Source::Checkpoint
    };
    (counters, source, r.start.corpus_units)
}

/// The classes a row falls in; `seed_corpus` is the corpus size at the start.
fn classify(row: &Row, seed_corpus: Option<u64>) -> Vec<&'static str> {
    let c = &row.counters;
    let mut classes = Vec::new();
    if !row.failing.is_empty() {
        classes.push("finding");
    }
    if row.exit.is_some_and(|e| !e.passed()) {
        classes.push("failed");
    }
    if row.source == Source::None && row.fuzzed {
        classes.push("no-report");
    }
    if row.source == Source::Checkpoint || row.never_ended() {
        classes.push("unfinished");
    }
    // Its corpus stays as large as the run left it, and the next run replays
    // all of it.
    if row.merge_kept.is_some() {
        classes.push("merge-kept");
    }
    // The time limit runs from the start of seed replay, so a large corpus of
    // slow inputs can leave none of the budget for fuzzing.
    if c.fuzz_execs == Some(0) {
        classes.push("replay-only");
    }
    if c.exec_per_sec.is_some_and(|r| r < SLOW_EXEC_PER_SEC) {
        classes.push("slow");
    }
    if c.valid_pct.is_some_and(|v| v < LOW_VALID_PCT) {
        classes.push("low-valid");
    }
    // No edge gained from an empty start suggests the property ignores its
    // input.  A restored corpus may already cover every reachable edge, and an
    // empty corpus still holds libFuzzer's one empty input.
    if c.edge_gain == Some(0) && seed_corpus.is_some_and(|n| n <= 1) {
        classes.push("flat");
    }
    if let Some(gain) = c.edge_gain.filter(|&g| g > 0) {
        if c.late_jump as f64 > LATE_JUMP_SHARE * gain as f64 {
            classes.push("late-jump");
        }
    }
    classes
}

fn read_or_empty(path: &Path) -> Result<String> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

/// The rows, and the plateau rule the reports were judged by.
fn collect(root: &Path) -> Result<(Vec<Row>, Option<String>)> {
    let id = campaign::current(root)?;
    let mut rows = Vec::new();
    let mut rule = None;
    for (_, dir) in property_dirs(root)? {
        {
            let bin = dir.parent().map(Path::to_path_buf).unwrap_or_default();
            let property = PropertyDir::at(dir.clone());
            let text = read_or_empty(&property.report())?;
            // One bad report costs its own row's counters, not the others'.
            let report: Option<Report> = if text.is_empty() {
                None
            } else {
                serde_json::from_str(&text)
                    .map_err(anyhow::Error::from)
                    .and_then(|r: Report| match r.schema {
                        2 | 3 => Ok(r),
                        other => bail!("schema {other} is neither 2 nor 3"),
                    })
                    .map_err(|e| {
                        eprintln!(
                            "warning: bolero-campaign: skipping the report {}: {e}",
                            property.report().display()
                        )
                    })
                    .ok()
            };
            let record = Record::read(&property)?.unwrap_or_default();
            let failed = record.exit.is_some_and(|e| !e.passed());
            let wrapped = record.schema > 0;
            let failing = record.failing(&property)?;
            let inputs = !record.artifacts_before.is_empty()
                || match property.kept_corpus() {
                    Some(corpus) => count_files(&corpus)? > 0,
                    None => false,
                };
            let never_ended = wrapped && record.exit.is_none() && text.is_empty();
            let fuzzed = report.is_some() || !failing.is_empty() || inputs && !never_ended;
            if !fuzzed && !failed && !never_ended {
                continue;
            }
            let (counters, source, seed_corpus) = match &report {
                Some(r) => from_report(r),
                None => (Counters::default(), Source::None, None),
            };
            if rule.is_none() {
                if let Some(r) = &report {
                    rule = Some(format!(
                        "{} quiet doublings after {} executions",
                        r.plateau_doublings, r.plateau_min_runs
                    ));
                }
            }
            let name = |p: &Path| {
                p.file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into_owned()
            };
            let (merged_from, merged_to, merge_s) = match record.merge {
                Some(Merge::Merged {
                    before,
                    after,
                    seconds,
                }) => (
                    Some(before as f64),
                    Some(after as f64),
                    Some(seconds as f64),
                ),
                _ => (None, None, None),
            };
            let merge_kept = match record.merge {
                Some(Merge::Kept { reason }) => Some(reason),
                _ => None,
            };
            let mut row = Row {
                binary: Some(record.binary)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| name(&bin)),
                test: Some(record.test)
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| name(&dir)),
                budget_s: record.budget.as_ref().map(|b| b.seconds as f64),
                budget_reason: record.budget.map(|b| b.reason),
                merged_from,
                merged_to,
                merge_s,
                merge_kept,
                earlier: id.is_some() && record.campaign != id,
                wrapped,
                exit: record.exit,
                failing: failing
                    .iter()
                    .map(|name| property.artifacts().join(name))
                    .collect(),
                fuzzed,
                source,
                counters,
                classes: Vec::new(),
            };
            row.classes = classify(&row, seed_corpus);
            rows.push(row);
        }
    }
    rows.sort_by(|a, b| a.binary.cmp(&b.binary).then_with(|| a.test.cmp(&b.test)));
    Ok((rows, rule))
}

/// What a row tells calibration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum News {
    /// This campaign fuzzed the property to the end, or found an input that
    /// fails.
    Result,
    /// The property has run before, or passed without a report that says it
    /// fuzzed: it is not new, but nothing says that an earlier finding is gone.
    Seen,
    /// It was stopped, or failed without an input to show for it.
    None,
}

/// A row as calibration keeps it.
pub struct Line {
    /// The property's directory (see [`PropertyDir::key`]).
    pub key: String,
    /// The row in `stats.jsonl`.
    pub json: String,
    pub news: News,
}

/// What `stats.jsonl` holds, for calibration.
pub fn lines(root: &Path) -> Result<Vec<Line>> {
    let (rows, _) = collect(root)?;
    Ok(rows
        .iter()
        .map(|row| Line {
            key: PropertyDir::key(&row.binary, &row.test),
            json: row.json(),
            news: row.news(),
        })
        .collect())
}

/// A value as a TSV cell or a JSON value.
enum Cell<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
    List(&'a [&'static str]),
}

impl Cell<'_> {
    fn tsv(&self) -> String {
        match self {
            Self::Null => String::new(),
            Self::Bool(b) => b.to_string(),
            Self::Int(i) => i.to_string(),
            Self::Float(f) => js_number(*f),
            Self::Str(s) => s.to_string(),
            Self::List(l) => l.join(","),
        }
    }

    fn json(&self) -> String {
        match self {
            Self::Null => "null".into(),
            Self::Str(s) => serde_json::to_string(s).expect("a string serializes"),
            Self::List(l) => serde_json::to_string(l).expect("strings serialize"),
            other => other.tsv(),
        }
    }
}

/// A number as JavaScript prints it: whole numbers without a fraction.
fn js_number(f: f64) -> String {
    if f.is_finite() && f.fract() == 0.0 && f.abs() < 1e21 {
        format!("{}", f as i64)
    } else {
        format!("{f}")
    }
}

impl Row {
    /// The keys of `stats.jsonl`, in its order.
    const JSON_KEYS: [&'static str; 30] = [
        "binary",
        "test",
        "budget_s",
        "budget_reason",
        "merged_from",
        "merged_to",
        "merge_s",
        "merge_kept",
        "artifacts",
        "source",
        "verdict",
        "quiet_doublings",
        "stopped_on_plateau",
        "execs",
        "fuzz_execs",
        "exec_per_sec",
        "seconds",
        "edges_start",
        "edges_end",
        "edge_gain",
        "last_edge_exec",
        "late_jump",
        "features_start",
        "features_end",
        "valid_pct",
        "corpus",
        "slowest_unit_s",
        "peak_rss_mb",
        "earlier",
        "classes",
    ];

    /// The columns of `stats.tsv`, in its order.
    const COLUMNS: [&'static str; 30] = [
        "binary",
        "test",
        "source",
        "verdict",
        "classes",
        "quiet_doublings",
        "stopped_on_plateau",
        "budget_s",
        "budget_reason",
        "execs",
        "fuzz_execs",
        "exec_per_sec",
        "seconds",
        "edges_start",
        "edges_end",
        "edge_gain",
        "last_edge_exec",
        "late_jump",
        "features_start",
        "features_end",
        "valid_pct",
        "corpus",
        "merged_from",
        "merged_to",
        "merge_s",
        "merge_kept",
        "slowest_unit_s",
        "peak_rss_mb",
        "artifacts",
        "earlier",
    ];

    fn get(&self, key: &str) -> Cell<'_> {
        let c = &self.counters;
        let int = |v: Option<u64>| v.map_or(Cell::Null, |v| Cell::Int(v as i64));
        let float = |v: Option<f64>| v.map_or(Cell::Null, Cell::Float);
        match key {
            "binary" => Cell::Str(&self.binary),
            "test" => Cell::Str(&self.test),
            "budget_s" => float(self.budget_s),
            "budget_reason" => self.budget_reason.as_deref().map_or(Cell::Null, Cell::Str),
            "merged_from" => float(self.merged_from),
            "merged_to" => float(self.merged_to),
            "merge_s" => float(self.merge_s),
            "merge_kept" => self.merge_kept.as_deref().map_or(Cell::Null, Cell::Str),
            "artifacts" => Cell::Int(self.failing.len() as i64),
            "source" => Cell::Str(self.source.as_str()),
            "verdict" => c.verdict.as_deref().map_or(Cell::Null, Cell::Str),
            "quiet_doublings" => float(c.quiet_doublings),
            "stopped_on_plateau" => Cell::Bool(c.stopped_on_plateau),
            "execs" => int(c.execs),
            "fuzz_execs" => int(c.fuzz_execs),
            "exec_per_sec" => float(c.exec_per_sec),
            "seconds" => float(c.seconds),
            "edges_start" => int(c.edges_start),
            "edges_end" => int(c.edges_end),
            "edge_gain" => c.edge_gain.map_or(Cell::Null, Cell::Int),
            "last_edge_exec" => int(c.last_edge_exec),
            "late_jump" => Cell::Int(c.late_jump as i64),
            "features_start" => int(c.features_start),
            "features_end" => int(c.features_end),
            "valid_pct" => float(c.valid_pct),
            "corpus" => int(c.corpus),
            "slowest_unit_s" => int(c.slowest_unit_s),
            "peak_rss_mb" => int(c.peak_rss_mb),
            "earlier" => Cell::Bool(self.earlier),
            "classes" => Cell::List(&self.classes),
            other => unreachable!("no column {other}"),
        }
    }

    fn json(&self) -> String {
        let fields: Vec<_> = Self::JSON_KEYS
            .iter()
            .map(|k| format!("\"{k}\":{}", self.get(k).json()))
            .collect();
        format!("{{{}}}", fields.join(","))
    }

    fn tsv(&self) -> String {
        Self::COLUMNS
            .iter()
            .map(|k| self.get(k).tsv())
            .collect::<Vec<_>>()
            .join("\t")
    }
}

/// `list` sorted by `key`, stably, so that ties keep the rows' order.
fn by(mut list: Vec<&Row>, key: fn(&Row) -> f64, descending: bool) -> Vec<&Row> {
    list.sort_by(|a, b| {
        let o = key(a).total_cmp(&key(b));
        if descending {
            o.reverse()
        } else {
            o
        }
    });
    list
}

fn summary(all: &[Row], top: usize, rule: Option<&str>) -> String {
    let mut out = String::new();
    let rows: Vec<&Row> = all.iter().filter(|r| !r.earlier).collect();
    let count = |c: &str| {
        rows.iter()
            .copied()
            .filter(|r| r.classes.contains(&c))
            .collect::<Vec<_>>()
    };
    let verdict = |v: &str| {
        rows.iter()
            .copied()
            .filter(|r| r.counters.verdict.as_deref() == Some(v))
            .collect::<Vec<_>>()
    };
    let _ = writeln!(
        out,
        "{} properties fuzzed",
        rows.iter().filter(|r| r.fuzzed).count()
    );
    if all.len() > rows.len() {
        let _ = writeln!(
            out,
            "  not reached this campaign: {}, whose earlier results are not counted here",
            all.len() - rows.len()
        );
    }
    let _ = writeln!(out, "  edge coverage ({}):", rule.unwrap_or("no reports"));
    for v in ["plateaued", "inconclusive", "discovering"] {
        let _ = writeln!(out, "    {v:<13} {}", verdict(v).len());
    }
    let stopped = rows
        .iter()
        .filter(|r| r.counters.stopped_on_plateau)
        .count();
    let _ = writeln!(out, "    stopped early on a plateau: {stopped}");
    for c in [
        "finding",
        "failed",
        "no-report",
        "unfinished",
        "merge-kept",
        "replay-only",
        "slow",
        "low-valid",
        "flat",
        "late-jump",
    ] {
        let _ = writeln!(out, "  {c:<11} {}", count(c).len());
    }
    let merged: Vec<_> = rows.iter().filter(|r| r.merged_from.is_some()).collect();
    if !merged.is_empty() {
        let sum =
            |f: fn(&Row) -> Option<f64>| merged.iter().map(|r| f(r).unwrap_or(0.0)).sum::<f64>();
        let _ = writeln!(
            out,
            "  merged      {}: {} inputs to {} in {} s",
            merged.len(),
            js_number(sum(|r| r.merged_from)),
            js_number(sum(|r| r.merged_to)),
            js_number(sum(|r| r.merge_s)),
        );
    }
    let n = |v: Cell| {
        format!(
            "{:>9}",
            match v.tsv() {
                s if s.is_empty() => "-".to_string(),
                s => s,
            }
        )
    };
    let mut section = |title: &str, list: Vec<&Row>, show: &dyn Fn(&Row) -> String| {
        if list.is_empty() {
            return;
        }
        let more = if list.len() > top {
            format!(", top {top}")
        } else {
            String::new()
        };
        let _ = writeln!(out, "\n{title} ({}{more}):", list.len());
        for r in list.iter().take(top) {
            let _ = writeln!(out, "  {}  {} {}", show(r), r.binary, r.test);
        }
    };
    let rate = |r: &Row| r.counters.exec_per_sec.unwrap_or(0.0);
    section(
        "discovering: edges grew within the last doubling, by executions/s",
        by(verdict("discovering"), rate, true),
        &|r| {
            format!(
                "{}/s gain {}",
                n(r.get("exec_per_sec")),
                n(r.get("edge_gain"))
            )
        },
    );
    section(
        "failed: the test itself did not pass; see its stderr.log",
        count("failed"),
        &|r| format!("{:>13}", r.exit.map_or(String::new(), |e| e.to_string())),
    );
    section(
        "unfinished: the run did not end normally, or has yet to; counters from its last report",
        count("unfinished"),
        &|r| {
            format!(
                "execs {} findings {}",
                n(r.get("execs")),
                n(r.get("artifacts"))
            )
        },
    );
    section(
        "merge-kept: the merge failed and left the corpus whole; see its merge.log",
        count("merge-kept"),
        &|r| {
            format!(
                "corpus {}: {}",
                n(r.get("corpus")),
                r.merge_kept.as_deref().unwrap_or("")
            )
        },
    );
    section(
        "no-report: no report at all; see the property's logs",
        count("no-report"),
        &|r| format!("corpus dir, findings {}", n(r.get("artifacts"))),
    );
    section(
        "replay-only: seed replay took the whole budget, by seconds",
        by(
            count("replay-only"),
            |r| r.counters.seconds.unwrap_or(0.0),
            true,
        ),
        &|r| format!("{} s corpus {}", n(r.get("seconds")), n(r.get("corpus"))),
    );
    section(
        "late-jump: most growth in one late step, likely another thread",
        by(count("late-jump"), |r| r.counters.late_jump as f64, true),
        &|r| {
            format!(
                "jump {} of {}",
                n(r.get("late_jump")),
                n(r.get("edge_gain"))
            )
        },
    );
    section(
        "slow: too few executions for a budget to mean much",
        by(count("slow"), rate, false),
        &|r| format!("{}/s execs {}", n(r.get("exec_per_sec")), n(r.get("execs"))),
    );
    section(
        "low-valid: the generator rejects most inputs",
        by(
            count("low-valid"),
            |r| r.counters.valid_pct.unwrap_or(0.0),
            false,
        ),
        &|r| format!("{}% valid", n(r.get("valid_pct"))),
    );
    section(
        "peak RSS",
        by(
            rows.clone(),
            |r| r.counters.peak_rss_mb.unwrap_or(0) as f64,
            true,
        ),
        &|r| format!("{} MiB", n(r.get("peak_rss_mb"))),
    );
    out.trim_end().to_string()
}

pub fn main(args: &[std::ffi::OsString]) -> Result<u8> {
    const USAGE: &str = "usage: bolero-campaign stats <campaign root> [--top N]";
    let args: Vec<String> = args
        .iter()
        .map(|a| a.to_str().map(str::to_string).context(USAGE))
        .collect::<Result<_>>()?;
    let mut root = None;
    let mut top = 15;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--top" => {
                top = it.next().and_then(|n| n.parse().ok()).context(USAGE)?;
            }
            a if a.starts_with("--") || root.is_some() => bail!("{USAGE}"),
            a => root = Some(PathBuf::from(a)),
        }
    }
    let root = root.context(USAGE)?;
    let (rows, rule) = collect(&root)?;
    if rows.is_empty() {
        eprintln!(
            "bolero-campaign: no fuzzed properties under {}",
            root.display()
        );
        return Ok(1);
    }
    let mut tsv = Row::COLUMNS.join("\t") + "\n";
    let mut jsonl = String::new();
    for r in &rows {
        tsv += &(r.tsv() + "\n");
        jsonl += &(r.json() + "\n");
    }
    let (tsv_path, jsonl_path) = (root.join("stats.tsv"), root.join("stats.jsonl"));
    fs::write(&tsv_path, tsv)?;
    fs::write(&jsonl_path, jsonl)?;
    println!("{}", summary(&rows, top, rule.as_deref()));
    println!(
        "\nwrote {} and {}",
        tsv_path.display(),
        jsonl_path.display()
    );
    let failed: Vec<_> = rows
        .iter()
        .filter(|r| !r.earlier)
        .flat_map(|r| &r.failing)
        .collect();
    if !failed.is_empty() {
        println!(
            "\ninputs that failed (to replay one, run its test from an ordinary, \
             non-fuzzing build with BOLERO_CORPUS_DIRS=<its directory> \
             BOLERO_CORPUS_REPLAY=all):"
        );
        for path in failed {
            println!("  {}", path.display());
        }
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounding_and_numbers_are_javascripts() {
        assert_eq!(round(2.25, 1), 2.3);
        assert_eq!(round(1.005, 2), 1.0);
        assert_eq!(js_number(12.0), "12");
        assert_eq!(js_number(12.5), "12.5");
        assert_eq!(js_number(0.1 + 0.2), "0.30000000000000004");
    }

    #[test]
    fn the_late_jump_is_the_largest_step_in_the_last_twentieth() {
        let curve = [(0, 10), (100, 20), (960, 25), (990, 40), (1000, 41)];
        assert_eq!(late_jump(&curve, 0, 1000), 15);
        assert_eq!(late_jump(&curve[..2], 0, 1000), 0);
        // Mostly seeds: 960 is early in what came after.
        assert_eq!(late_jump(&[(950, 10), (960, 25), (1000, 26)], 950, 1000), 1);
    }
}
