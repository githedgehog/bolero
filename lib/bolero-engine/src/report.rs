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
//! Periodic [`Recorder::checkpoint`] reports preserve progress if a run crashes
//! or times out. They carry `final: false` until the final report replaces them.
//! File replacement is normally atomic. The in-place fallback described in
//! [`Report::write_to`] can expose partial JSON.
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

/// Set this to the destination for JSON reports.
///
/// Reopen the path to read each update. Writers normally replace the file
/// atomically. Workers sharing a path publish independent reports, so the
/// last replacement wins.
///
/// Pipes and streams such as `/dev/stdout` receive only the final report.
///
/// An interrupted write can leave a sibling file named
/// `<name>.<pid>-<n>.partial`. Long filenames use `report` as the prefix.
/// The engine leaves cleanup to the caller.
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

    /// Snapshot progress without modifying the recorder. Before
    /// [`start`](Self::start), use `now` as the start and set `seeding`.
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

/// A snapshot of an ongoing or completed run.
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
    /// Coverage assessment at the time of this report.
    pub verdict: Verdict,
    /// True for a completed run. A checkpoint can outlive the process
    /// if the run crashes or is killed.
    pub is_final: bool,
    /// The run was still replaying its seed corpus.
    pub seeding: bool,
}

/// A path that refers to an open file descriptor.
#[cfg(all(unix, not(kani)))]
enum Stream {
    /// A descriptor owned by this process.
    Own(std::os::fd::RawFd),
    /// A descriptor from another process, accessed via `/proc/<pid>/fd`.
    Other,
}

#[cfg(all(unix, not(kani)))]
impl Stream {
    fn named_by(path: &std::path::Path) -> Option<Self> {
        let path = path.to_str()?;
        let (own, fd) = match path {
            "/dev/stdout" => (true, "1"),
            "/dev/stderr" => (true, "2"),
            _ => match path.strip_prefix("/dev/fd/") {
                Some(fd) => (true, fd),
                None => {
                    let (process, fd) = path.strip_prefix("/proc/")?.split_once("/fd/")?;
                    let own = matches!(process, "self" | "thread-self")
                        || process.parse() == Ok(std::process::id());
                    (own, fd)
                }
            },
        };
        let fd = fd.parse().ok().filter(|fd| *fd >= 0)?;
        Some(if own { Self::Own(fd) } else { Self::Other })
    }

    /// Duplicate local descriptors to share the current offset. Reopening
    /// redirected stdout could overwrite earlier output. Append when the
    /// descriptor belongs to another process.
    fn open(&self, path: &std::path::Path) -> std::io::Result<std::fs::File> {
        extern "C" {
            fn dup(fd: core::ffi::c_int) -> core::ffi::c_int;
        }
        let Self::Own(fd) = *self else {
            return std::fs::File::options().append(true).open(path);
        };
        // Not `BorrowedFd`, which may only name an open descriptor.
        // SAFETY: `dup` takes any number, and fails if it names no open file.
        let copy = unsafe { dup(fd) };
        if copy < 0 {
            return Err(std::io::Error::last_os_error());
        }
        // SAFETY: just opened, and nothing else has it.
        let copy = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(copy) };
        Ok(copy.into())
    }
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

    /// Publish a checkpoint or final report if [`REPORT_ENV`] is set.
    /// Only final reports emit coverage warnings. Write errors produce
    /// a warning and the run continues.
    ///
    /// Kani proofs exclude environment and file access.
    #[cfg(not(kani))]
    pub fn publish(&self) {
        use core::sync::atomic::{AtomicBool, Ordering};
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
            // Warn on the first failed checkpoint and any failed final write.
            static WARNED: AtomicBool = AtomicBool::new(false);
            if WARNED.swap(true, Ordering::Relaxed) && !self.is_final {
                return;
            }
            eprintln!(
                "WARNING: bolero: could not write the report to {}: {error}",
                path.display()
            );
        }
    }

    /// Write JSON to `path`, following symlinks to their destination.
    ///
    /// Normally a unique sibling file replaces the destination atomically.
    /// If replacement is unavailable, an in-place write may expose partial
    /// JSON. Pipes and streams such as `/dev/stdout` receive direct writes.
    /// Skip checkpoints for these destinations because reopening a pipe
    /// after its reader exits can block indefinitely.
    #[cfg(not(kani))]
    pub fn write_to(&self, path: &std::path::Path) -> std::io::Result<()> {
        use std::io::Write;
        let text = self.to_json() + "\n";
        let mut path = path.to_path_buf();
        let mut links = 0;
        loop {
            #[cfg(unix)]
            if let Some(stream) = Stream::named_by(&path) {
                if !self.is_final {
                    return Ok(());
                }
                // What the process has printed so far comes first.
                let _ = std::io::stdout().flush();
                return stream.open(&path)?.write_all(text.as_bytes());
            }
            let Ok(there) = std::fs::symlink_metadata(&path) else {
                break;
            };
            if !there.is_symlink() {
                break;
            }
            #[cfg(unix)]
            if is_anothers_in_shared_dir(&there, &path) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "a symbolic link that someone else put into a shared directory",
                ));
            }
            let target = std::fs::read_link(&path)?;
            // Match Linux's 40-link limit. Stop before a rename could
            // replace a link in a cycle.
            links += 1;
            if links > 40 {
                return Err(std::io::Error::other("too many levels of symbolic links"));
            }
            path = match path.parent() {
                Some(dir) => dir.join(target),
                None => target,
            };
        }
        if let Ok(there) = std::fs::metadata(&path) {
            if there.is_dir() {
                return Err(std::io::ErrorKind::IsADirectory.into());
            }
            if !there.is_file() {
                if !self.is_final {
                    return Ok(());
                }
                // Open with O_CREAT so Linux applies its FIFO ownership checks
                // in shared directories.
                return std::fs::write(path, text);
            }
        }
        replace_file(&path, text.as_bytes())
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

/// Check symlink ownership before manually resolving a link.
///
/// Linux's `fs.protected_symlinks` check applies when following a link.
/// Reading the link and opening its target separately bypasses that check,
/// so apply the ownership rule here.
#[cfg(all(unix, not(kani)))]
fn is_anothers_in_shared_dir(link: &std::fs::Metadata, path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    extern "C" {
        fn geteuid() -> u32;
    }
    let dir = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => std::path::Path::new("."),
    };
    // SAFETY: it takes nothing and always succeeds.
    let user = unsafe { geteuid() };
    std::fs::metadata(dir).map_or(true, |dir| {
        is_anothers(link.uid(), user, dir.uid(), dir.mode())
    })
}

/// In a sticky, world-writable directory, reject links owned by anyone
/// other than the current user or the directory owner.
#[cfg(all(unix, not(kani)))]
fn is_anothers(owner: u32, user: u32, dir_owner: u32, dir_mode: u32) -> bool {
    const STICKY_AND_WRITABLE_BY_ALL: u32 = 0o1002;
    dir_mode & STICKY_AND_WRITABLE_BY_ALL == STICKY_AND_WRITABLE_BY_ALL
        && owner != user
        && owner != dir_owner
}

/// Replace `path` atomically when possible, preserving ownership and mode.
///
/// A writable file may be on a mount point, in a read-only directory, or
/// owned by a user outside the current namespace. In those cases, writing
/// in place can expose partial JSON to readers or leave it after a crash.
#[cfg(not(kani))]
fn replace_file(path: &std::path::Path, contents: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let overwrite = |error| {
        let mut file = std::fs::File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .open(path)
            // Preserve the original replacement error for diagnostics.
            .map_err(|_| error)?;
        file.write_all(contents)
    };
    let fall_back = |error| match is_full(&error) {
        true => Err(error),
        false => overwrite(error),
    };
    let (mut file, partial) = match create_partial(path) {
        Ok(created) => created,
        Err(error) => return fall_back(error),
    };
    let discard = |error| {
        let _ = std::fs::remove_file(&partial);
        error
    };
    if let Err(error) = resemble(&file, path) {
        return fall_back(discard(error));
    }
    // If the temporary write fails, leave the previous report intact.
    if let Err(error) = file.write_all(contents) {
        return Err(discard(error));
    }
    std::fs::rename(&partial, path).or_else(|error| fall_back(discard(error)))
}

/// Avoid truncating the previous report when a space or quota error
/// prevents atomic replacement.
#[cfg(not(kani))]
fn is_full(error: &std::io::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    matches!(error.kind(), StorageFull | QuotaExceeded)
}

/// Copy ownership and permissions from `path` if it exists.
#[cfg(not(kani))]
fn resemble(file: &std::fs::File, path: &std::path::Path) -> std::io::Result<()> {
    let Ok(old) = std::fs::metadata(path) else {
        return Ok(());
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{fchown, MetadataExt};
        let new = file.metadata()?;
        if (new.uid(), new.gid()) != (old.uid(), old.gid()) {
            fchown(file, Some(old.uid()), Some(old.gid()))?;
        }
    }
    file.set_permissions(old.permissions())
}

/// Exclusively create a sibling file for this write. Workers sharing a
/// report path must never write through the same temporary file. Use a
/// short prefix for long names to leave room for the PID and counter.
#[cfg(not(kani))]
fn create_partial(path: &std::path::Path) -> std::io::Result<(std::fs::File, std::path::PathBuf)> {
    let name = path.file_name().filter(|name| name.len() <= 100);
    let name = name.unwrap_or("report".as_ref());
    let mut n = 0;
    loop {
        let mut partial = name.to_owned();
        partial.push(format!(".{}-{n}.partial", std::process::id()));
        let partial = path.with_file_name(partial);
        match std::fs::File::create_new(&partial) {
            // Another writer or a previous process with this PID used the name.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => n += 1,
            created => return created.map(|file| (file, partial)),
        }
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
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn a_report_goes_where_its_path_leads() {
        use std::{io::Write, os::fd::AsRawFd, os::unix::fs::symlink, path::Path};
        let dir = std::env::temp_dir().join(format!("bolero-report-to-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        let json = report.to_json();
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        // Check for stale bytes and leftover temporary files.
        std::fs::write(dir.join("report.json"), "x".repeat(json.len() * 2)).unwrap();
        report.write_to(&dir.join("report.json")).unwrap();
        assert_eq!(read("report.json"), format!("{json}\n"));
        let left: Vec<_> = std::fs::read_dir(&dir).unwrap().collect();
        assert_eq!(left.len(), 1, "{left:?}");
        // Preserve a relative symlink even when its target does not exist yet.
        symlink("later.json", dir.join("link.json")).unwrap();
        for _ in 0..2 {
            report.write_to(&dir.join("link.json")).unwrap();
            assert!(dir.join("link.json").is_symlink());
            assert_eq!(read("later.json"), format!("{json}\n"));
        }
        // Writes through a redirected stream share its file offset.
        let mut stream = std::fs::File::create(dir.join("log")).unwrap();
        let fd = format!("/dev/fd/{}", stream.as_raw_fd());
        stream.write_all(b"before\n").unwrap();
        report.write_to(Path::new(&fd)).unwrap();
        stream.write_all(b"between\n").unwrap();
        report.write_to(Path::new(&fd)).unwrap();
        assert_eq!(read("log"), format!("before\n{json}\nbetween\n{json}\n"));
        // Checkpoints must leave the stream unchanged.
        let mut so_far = report.clone();
        so_far.is_final = false;
        so_far.write_to(Path::new(&fd)).unwrap();
        // Validate the destination even for checkpoints.
        assert!(so_far.write_to(&dir).is_err());
        assert_eq!(read("log"), format!("before\n{json}\nbetween\n{json}\n"));
        // A link to itself leads nowhere, and stays too.
        symlink("loop.json", dir.join("loop.json")).unwrap();
        assert!(report.write_to(&dir.join("loop.json")).is_err());
        assert!(dir.join("loop.json").is_symlink());
        // Exercise local and remote descriptors through /proc.
        for process in ["self".into(), std::process::id().to_string()] {
            let before = read("log");
            let fd = format!("/proc/{process}/fd/{}", stream.as_raw_fd());
            if Path::new(&fd).exists() {
                report.write_to(Path::new(&fd)).unwrap();
                assert_eq!(read("log"), format!("{before}{json}\n"));
            }
        }
        let mut other = std::process::Command::new("cat")
            .stdin(std::process::Stdio::piped())
            .stdout(stream.try_clone().unwrap())
            .spawn()
            .unwrap();
        let before = read("log");
        let fd = format!("/proc/{}/fd/1", other.id());
        if Path::new(&fd).exists() {
            report.write_to(Path::new(&fd)).unwrap();
            assert_eq!(read("log"), format!("{before}{json}\n"));
        }
        drop(other.stdin.take());
        other.wait().unwrap();
        // Device writes need no temporary file.
        report.write_to(Path::new("/dev/null")).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn a_report_keeps_the_permissions_of_the_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("bolero-report-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        let report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        let mode = |mode| std::fs::Permissions::from_mode(mode);
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, mode(0o600)).unwrap();
        report.write_to(&path).unwrap();
        let now = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(now & 0o777, 0o600);
        // A read-only directory can still contain a writable report.
        std::fs::write(&path, "x".repeat(10_000)).unwrap();
        std::fs::set_permissions(&dir, mode(0o500)).unwrap();
        let written = report.write_to(&path);
        std::fs::set_permissions(&dir, mode(0o700)).unwrap();
        written.unwrap();
        let read = std::fs::read_to_string(&path).unwrap();
        assert_eq!(read, report.to_json() + "\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_report_whose_name_leaves_no_room_for_another_is_written() {
        let dir = std::env::temp_dir().join(format!("bolero-report-long-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("x".repeat(250));
        let report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        for _ in 0..2 {
            report.write_to(&path).unwrap();
            let read = std::fs::read_to_string(&path).unwrap();
            assert_eq!(read, report.to_json() + "\n");
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn anothers_link_in_a_shared_directory_is_not_followed() {
        let (me, other, root) = (1000, 1001, 0);
        assert!(is_anothers(other, me, root, 0o41777));
        assert!(is_anothers(other, root, root, 0o41777));
        assert!(!is_anothers(me, me, root, 0o41777));
        assert!(!is_anothers(root, me, root, 0o41777));
        // The ownership rule requires both the sticky bit and world write access.
        assert!(!is_anothers(other, me, other, 0o40755));
        assert!(!is_anothers(other, me, root, 0o40777));
    }

    #[test]
    fn a_directory_is_not_a_report() {
        let dir = std::env::temp_dir().join(format!("bolero-report-dir-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        for path in [&dir, std::path::Path::new("/")] {
            let error = report.write_to(path).unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::IsADirectory);
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn only_a_full_disk_spares_the_last_report() {
        use std::io::{Error, ErrorKind};
        assert!(is_full(&ErrorKind::StorageFull.into()));
        assert!(is_full(&ErrorKind::QuotaExceeded.into()));
        assert!(!is_full(&ErrorKind::PermissionDenied.into()));
        // For an owner that is not mapped in this user namespace.
        assert!(!is_full(&ErrorKind::InvalidInput.into()));
        assert!(!is_full(&Error::other("anything else")));
    }

    #[test]
    #[cfg(unix)]
    fn a_closed_descriptor_is_an_error() {
        let report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
        let closed = std::path::Path::new("/dev/fd/987654");
        assert!(report.write_to(closed).is_err());
    }

    #[test]
    fn reports_written_at_once_stay_whole() {
        let dir = std::env::temp_dir().join(format!("bolero-report-many-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("report.json");
        // Simulate a stale temporary file after PID reuse.
        let left = format!("report.json.{}-0.partial", std::process::id());
        std::fs::write(dir.join(&left), "left").unwrap();
        // Different lengths expose overlapping writes.
        let reports: Vec<_> = (0..8)
            .map(|i| {
                let mut report = run(&[snap(0, 0, 50, 80), snap(10_000, 60, 50, 80)]);
                report.target = "x".repeat(i * 5_000);
                report
            })
            .collect();
        let whole: Vec<_> = reports.iter().map(|r| r.to_json() + "\n").collect();
        reports[0].write_to(&path).unwrap();
        std::thread::scope(|scope| {
            for report in &reports {
                scope.spawn(|| {
                    for _ in 0..100 {
                        report.write_to(&path).unwrap();
                        let read = std::fs::read_to_string(&path).unwrap();
                        assert!(whole.contains(&read), "{} bytes", read.len());
                    }
                });
            }
        });
        let mut names: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["report.json", &left]);
        assert_eq!(std::fs::read_to_string(dir.join(&left)).unwrap(), "left");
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
