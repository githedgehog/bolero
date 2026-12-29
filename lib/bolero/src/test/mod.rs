#![cfg_attr(fuzzing_random, allow(dead_code))]

use bolero_engine::{
    driver::{self, exhaustive, object::Object},
    rng, Engine, Failure, Seed, TargetLocation, Test,
};
use core::{fmt, mem::size_of, time::Duration};
use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

type ExhastiveDriver = Box<Object<exhaustive::Driver>>;

/// Names more directories whose files are replayed as inputs, as a
/// [`std::env::split_paths`] list.
///
/// A fuzzing engine may keep its corpus somewhere this engine cannot derive
/// from the test's location: a campaign's own directory, or a test binary run
/// from an archive, where `file!()` names a path that no longer exists. They
/// are replayed after `crashes` and before `corpus` in the target's own work
/// directory, in a random order, and how many depends on [`CORPUS_REPLAY_ENV`].
///
/// A listed directory that does not exist supplies no inputs. If one exists
/// but cannot be read, the test fails.
pub const CORPUS_DIRS_ENV: &str = "BOLERO_CORPUS_DIRS";

/// How much of [`CORPUS_DIRS_ENV`] to replay: `sample` (the default) or `all`.
///
/// `sample` replays at most half as many files as the test asks for iterations,
/// on top of those iterations: a test asking for 64 generates 64 inputs and
/// replays up to 32 files. A test may ask for just enough iterations to assert
/// something about its generator's distribution, and replayed files are no
/// sample of that. A time limit covers both, and replay gets only the first
/// half of it. The order is random, so successive runs work through a corpus
/// larger than the budget.
///
/// `all` replays every listed file without consuming the test's iteration
/// or time budget. Replay proceeds even if earlier inputs have exhausted
/// the time budget. Use this mode for coverage runs.
pub const CORPUS_REPLAY_ENV: &str = "BOLERO_CORPUS_REPLAY";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CorpusReplay {
    Sample,
    All,
}

impl CorpusReplay {
    fn from_env() -> Self {
        Self::parse(std::env::var_os(CORPUS_REPLAY_ENV).as_deref())
    }

    fn parse(value: Option<&std::ffi::OsStr>) -> Self {
        match value.map(|value| value.to_str()) {
            None | Some(Some("" | "sample")) => Self::Sample,
            Some(Some("all")) => Self::All,
            Some(other) => panic!("{CORPUS_REPLAY_ENV} must be `sample` or `all`, not {other:?}"),
        }
    }
}

mod input;
mod outcome;
mod report;

/// Engine implementation which mimics Rust's default test
/// harness. By default, the test inputs will include any present
/// `corpus` and `crashes` files, as well as generating
#[derive(Debug)]
pub struct TestEngine {
    location: TargetLocation,
    rng_cfg: rng::Options,
}

struct NamedTest {
    name: String,
    data: input::Test,
    /// How the test time limit applies; see [`CORPUS_REPLAY_ENV`].
    timing: Timing,
}

impl fmt::Display for NamedTest {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if let input::Test::Rng(test) = &self.data {
            write!(f, "[BOLERO_RANDOM_SEED={}]", test.seed)
        } else {
            write!(f, "{}", self.name)
        }
    }
}

impl From<input::RngTest> for NamedTest {
    #[inline]
    fn from(value: input::RngTest) -> Self {
        Self {
            name: String::new(),
            data: input::Test::Rng(value),
            timing: Timing::Limited,
        }
    }
}

/// Every file directly in `dir`, skipping dotfiles, as an input. A missing
/// directory has none, and a dangling link is not one. Any other failure to
/// read the directory or examine an entry is an error naming the path.
fn dir_tests(dir: PathBuf) -> Result<impl Iterator<Item = Result<NamedTest, String>>, String> {
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => Some(entries),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => return Err(unreadable(&dir, error)),
    };
    let is_file = |path: &Path| match std::fs::metadata(path) {
        Ok(metadata) => Ok(metadata.is_file()),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(unreadable(path, error)),
    };
    Ok(entries.into_iter().flatten().filter_map(move |entry| {
        let path = match entry {
            Ok(entry) => entry.path(),
            Err(error) => return Some(Err(unreadable(&dir, error))),
        };
        let hidden = path
            .file_name()
            .is_some_and(|name| name.as_encoded_bytes().starts_with(b"."));
        if hidden {
            return None;
        }
        match is_file(&path) {
            Ok(true) => Some(Ok(NamedTest {
                name: format!("{}", path.display()),
                data: input::Test::File(input::FileTest { path }),
                timing: Timing::Limited,
            })),
            Ok(false) => None,
            Err(error) => Some(Err(error)),
        }
    }))
}

fn unreadable(path: &Path, error: std::io::Error) -> String {
    format!("could not read {}: {error}", path.display())
}

/// The inputs in every directory of a [`CORPUS_DIRS_ENV`]-style list, in
/// order. Empty entries and missing directories contribute nothing. The first
/// path that cannot be read is an error: whoever listed it expects its inputs
/// to run.
fn listed_dir_tests(dirs: Option<std::ffi::OsString>) -> Result<Vec<NamedTest>, String> {
    let mut tests = vec![];
    for dir in dirs.iter().flat_map(std::env::split_paths) {
        if !dir.as_os_str().is_empty() {
            for test in dir_tests(dir)? {
                tests.push(test?);
            }
        }
    }
    Ok(tests)
}

/// A group of test inputs. A timeout stops iteration over this group
/// so the engine can still run untimed inputs in later groups.
type Inputs = Box<dyn Iterator<Item = NamedTest>>;

/// How the test time limit applies to one input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Timing {
    /// Runs until the limit.
    Limited,
    /// Runs only in the first half of the limit, leaving the rest to
    /// generated inputs.
    FirstHalf,
    /// Runs whatever the limit says.
    Untimed,
}

#[derive(Debug, PartialEq, Eq)]
enum TimeCheck {
    Run,
    Skip,
    Stop,
}

fn time_check(timing: Timing, elapsed: Duration, limit: Option<Duration>) -> TimeCheck {
    let Some(limit) = limit else {
        return TimeCheck::Run;
    };
    match timing {
        Timing::Untimed => TimeCheck::Run,
        _ if elapsed > limit => TimeCheck::Stop,
        Timing::FirstHalf if elapsed > limit / 2 => TimeCheck::Skip,
        Timing::Limited | Timing::FirstHalf => TimeCheck::Run,
    }
}

/// Applies `mode` to the listed corpus and returns the inputs to replay.
/// `Sample` shuffles it, keeps at most half as many files as `iterations`, and
/// gives them half the time. `All` keeps every file and lifts the time limit
/// from it.
fn budget_listed_tests(
    mut tests: Vec<NamedTest>,
    iterations: usize,
    mode: CorpusReplay,
) -> Vec<NamedTest> {
    use rand::{
        rngs::{StdRng, SysRng},
        seq::SliceRandom,
        SeedableRng,
    };

    match mode {
        CorpusReplay::All => {
            for test in &mut tests {
                test.timing = Timing::Untimed;
            }
        }
        CorpusReplay::Sample => {
            let mut rng = StdRng::try_from_rng(&mut SysRng).expect("failed to seed from the OS");
            tests.shuffle(&mut rng);
            tests.truncate(iterations / 2);
            for test in &mut tests {
                test.timing = Timing::FirstHalf;
            }
        }
    }
    tests
}

/// What to print for a failure. A generated input's `error` gives the seed that
/// reproduces it. Name the file of a replayed one: it cannot be found otherwise,
/// and the next run may not pick it again.
fn failure_report(data: &input::Test, error: &str) -> String {
    match data {
        input::Test::File(file) => {
            format!("{error}\nfailed on the input in {}\n", file.path.display())
        }
        input::Test::Rng(_) => format!("{error}\n"),
    }
}

impl TestEngine {
    #[allow(dead_code)]
    pub fn new(location: TargetLocation) -> Self {
        Self {
            location,
            rng_cfg: Default::default(),
        }
    }

    pub fn with_test_time(&mut self, test_time: Duration) -> &mut Self {
        self.rng_cfg.test_time = self.rng_cfg.test_time.or(Some(test_time));
        self
    }

    pub fn with_iterations(&mut self, iterations: usize) -> &mut Self {
        self.rng_cfg.iterations = self.rng_cfg.iterations.or(Some(iterations));
        self
    }

    pub fn with_max_len(&mut self, max_len: usize) -> &mut Self {
        self.rng_cfg.max_len = self.rng_cfg.max_len.or(Some(max_len));
        self
    }

    /// The directory holding this target's corpus, if it can be located.
    ///
    /// `None` rather than a panic: the work dir is resolved from `file!()`,
    /// which a build may have remapped to a path that does not exist where the
    /// test runs -- an archived test binary, or one built with
    /// `--remap-path-prefix`. That is not an error. The only caller reads a
    /// corpus directory that is already optional, so an unresolvable work dir
    /// means "no corpus files", exactly as an absent directory does. So does an
    /// unreadable one, as a remapped path may lead anywhere.
    fn sub_dir<'a, D: Iterator<Item = &'a str>>(&self, dirs: D) -> Option<PathBuf> {
        let mut fuzz_target_path = self.location.work_dir()?;

        fuzz_target_path.extend(dirs);

        Some(fuzz_target_path)
    }

    fn file_tests<'a, D: Iterator<Item = &'a str> + std::panic::UnwindSafe>(
        &self,
        sub_dirs: D,
    ) -> impl Iterator<Item = NamedTest> {
        self.sub_dir(sub_dirs)
            .and_then(|dir| dir_tests(dir).ok())
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
    }

    /// The listed corpus to replay.
    fn listed_corpus_tests(&self, mode: CorpusReplay) -> Vec<NamedTest> {
        let iterations = self.rng_cfg.iterations_or_default();
        let tests = listed_dir_tests(std::env::var_os(CORPUS_DIRS_ENV))
            .unwrap_or_else(|error| panic!("{CORPUS_DIRS_ENV}: {error}"));
        budget_listed_tests(tests, iterations, mode)
    }

    fn seed_tests(&self) -> impl Iterator<Item = input::RngTest> {
        self.rng_cfg
            .seed
            .into_iter()
            .map(move |seed| input::RngTest { seed })
    }

    fn rng_tests(&self, iterations: usize) -> impl Iterator<Item = input::RngTest> {
        use rand::{
            rngs::{StdRng, SysRng},
            Rng, SeedableRng,
        };

        // use StdRng for high entropy seeds
        let mut seed_rng = StdRng::try_from_rng(&mut SysRng).expect("failed to seed from the OS");

        (0..iterations).map(move |_| {
            let mut seed = [0; size_of::<Seed>()];
            seed_rng.fill_bytes(&mut seed);
            let seed = Seed::from_le_bytes(seed);
            input::RngTest { seed }
        })
    }

    #[cfg(fuzzing_random)]
    fn tests(&self) -> Vec<Inputs> {
        vec![
            Box::new(self.seed_tests().map(|t| t.into())),
            Box::new(
                self.rng_tests(self.rng_cfg.iterations_or_default())
                    .map(|t| t.into()),
            ),
        ]
    }

    #[cfg(not(fuzzing_random))]
    fn tests(&self) -> Vec<Inputs> {
        self.tests_with(self.listed_corpus_tests(CorpusReplay::from_env()))
    }

    /// Everything to run, with `listed` as the listed corpus.
    #[cfg(not(fuzzing_random))]
    fn tests_with(&self, listed: Vec<NamedTest>) -> Vec<Inputs> {
        let before = self
            .seed_tests()
            .map(|t| t.into())
            .chain(self.file_tests(["crashes"].iter().cloned()))
            .chain(self.file_tests(["afl_state", "crashes"].iter().cloned()))
            .chain(self.file_tests(["afl_state", "hangs"].iter().cloned()));
        let after = self
            .file_tests(["corpus"].iter().cloned())
            .chain(self.file_tests(["afl_state", "queue"].iter().cloned()))
            .chain(
                self.rng_tests(self.rng_cfg.iterations_or_default())
                    .map(|t| t.into()),
            );
        vec![
            Box::new(before),
            Box::new(listed.into_iter()),
            Box::new(after),
        ]
    }

    fn run_with_value<T>(self, test: T, options: driver::Options) -> bolero_engine::Never
    where
        T: Test,
        T::Value: core::fmt::Debug,
    {
        if options.exhaustive() {
            let mut buffer = vec![];

            let testfn = |mut driver: Box<Object<exhaustive::Driver>>, test: &mut T| {
                let mut input = input::ExhastiveInput {
                    driver: &mut driver,
                    buffer: &mut buffer,
                };

                let result = match test.test(&mut input) {
                    Ok(is_valid) => Ok(is_valid),
                    Err(error) => {
                        // restart the driver to replay what was selected, set failure phase,
                        // then re-run so the application can capture diagnostic output
                        input.driver.replay();
                        bolero_engine::test_context::update(|ctx| {
                            ctx.run_phase = bolero_engine::RunPhase::Failure;
                        });
                        let _ = test.test(&mut input);
                        input.driver.replay();
                        let input = test.generate_value(&mut input);
                        let error = Failure {
                            seed: None,
                            error,
                            input,
                        };
                        Err(error.to_string())
                    }
                };

                (driver, result)
            };

            return self.run_exhaustive(test, testfn, options);
        }

        let file_options = options.clone();
        let rng_options = options;

        let file_options = &file_options;
        let rng_options = &rng_options;

        let mut buffer = vec![];
        let mut cache = driver::cache::Cache::default();
        let testfn = |test: &mut T, data: &input::Test| {
            buffer.clear();
            match data {
                input::Test::File(file) => {
                    file.read_into(&mut buffer)?;

                    let mut input = input::Bytes::new(&buffer, file_options);
                    test.test(&mut input).map_err(|error| {
                        let shrunken = test.shrink(buffer.clone(), data.seed(), file_options);

                        if let Some(shrunken) = shrunken {
                            format!("{shrunken:#}")
                        } else {
                            // Shrinking was skipped or made no progress.
                            // Set failure phase and re-run the original input so the
                            // application can capture diagnostic output.
                            bolero_engine::test_context::update(|ctx| {
                                ctx.run_phase = bolero_engine::RunPhase::Failure;
                            });
                            let mut replay = input::Bytes::new(&buffer, file_options);
                            let _ = test.test(&mut replay);
                            format!(
                                "{:#}",
                                Failure {
                                    seed: data.seed(),
                                    error,
                                    input: buffer.clone()
                                }
                            )
                        }
                    })
                }
                input::Test::Rng(conf) => {
                    let mut input = conf.input(&mut buffer, &mut cache, rng_options);
                    test.test(&mut input).map_err(|error| {
                        let shrunken = if rng_options.shrink_time_or_default().is_zero() {
                            None
                        } else {
                            // reseed the input and buffer the rng for shrinking
                            let mut input = conf.buffered_input(&mut buffer, rng_options);
                            let _ = test.generate_value(&mut input);

                            // Shrink the recorded rng stream as an `RngReplayInput` so it
                            // replays through the same `driver::Rng` that produced the
                            // failure. Shrinking it as a plain `Vec<u8>` would replay via a
                            // `ByteSliceDriver`, generating a *different* value that often
                            // passes, causing the shrinker to give up and report the
                            // original, unshrunk failure.
                            let mut replay = buffer.clone();
                            test.shrink(
                                input::RngReplayInput {
                                    buffer: &mut replay,
                                },
                                data.seed(),
                                rng_options,
                            )
                        };

                        if let Some(shrunken) = shrunken {
                            format!("{shrunken:#}")
                        } else {
                            // Shrinking was skipped or made no progress.
                            // Set failure phase and re-run the original input so the
                            // application can capture diagnostic output.
                            bolero_engine::test_context::update(|ctx| {
                                ctx.run_phase = bolero_engine::RunPhase::Failure;
                            });
                            buffer.clear();
                            let mut replay = conf.input(&mut buffer, &mut cache, rng_options);
                            let _ = test.test(&mut replay);
                            buffer.clear();
                            let mut input = conf.input(&mut buffer, &mut cache, rng_options);
                            let input = test.generate_value(&mut input);
                            format!(
                                "{:#}",
                                Failure {
                                    seed: data.seed(),
                                    error,
                                    input
                                }
                            )
                        }
                    })
                }
            }
        };

        self.run_tests(
            test,
            testfn,
            !rng_options.shrink_time_or_default().is_zero(),
        )
    }

    #[cfg(feature = "std")]
    fn run_with_scope<T, R>(self, test: T, options: driver::Options)
    where
        T: FnMut() -> R + core::panic::RefUnwindSafe,
        R: bolero_engine::IntoResult,
    {
        if options.exhaustive() {
            let testfn = |driver: ExhastiveDriver, test: &mut T| {
                let (driver, result) = bolero_engine::any::run(driver, test);
                let result = result.map_err(|error| {
                    Failure {
                        seed: None,
                        error,
                        input: (),
                    }
                    .to_string()
                });
                (driver, result)
            };

            return self.run_exhaustive(test, testfn, options);
        }

        let file_options = options.clone();
        let rng_options = options;

        let file_options = &file_options;
        let rng_options = &rng_options;

        let mut buffer = vec![];
        // TODO
        // let mut cache = driver::cache::Cache::default();
        let file_driver = bolero_engine::driver::bytes::Driver::new(vec![], file_options);
        let file_driver = bolero_engine::driver::object::Object(file_driver);
        let file_driver = Box::new(file_driver);
        let mut file_driver = Some(file_driver);

        let testfn = |test: &mut T, data: &input::Test| {
            buffer.clear();
            match data {
                input::Test::File(file) => {
                    let mut buf = core::mem::take(&mut buffer);
                    file.read_into(&mut buf)?;

                    let mut driver = file_driver.take().unwrap();
                    driver.reset(buf, file_options);
                    let (mut driver, result) = bolero_engine::any::run(driver, test);
                    buffer = driver.reset(vec![], file_options);
                    file_driver = Some(driver);

                    // TODO shrinking

                    result.map_err(|error| {
                        Failure {
                            seed: None,
                            error,
                            input: (), // TODO figure out a better input to show
                        }
                        .to_string()
                    })
                }
                input::Test::Rng(conf) => {
                    let seed = conf.seed;
                    let driver = conf.driver(rng_options);
                    let driver = Box::new(Object(driver));
                    let (_driver, result) = bolero_engine::any::run(driver, test);

                    // TODO shrinking

                    result.map_err(|error| {
                        Failure {
                            seed: Some(seed),
                            error,
                            input: (), // TODO figure out a better input to show
                        }
                        .to_string()
                    })
                }
            }
        };

        // run_with_scope does not yet implement shrinking (see TODO comments inside
        // the testfn closure above). Pass shrink_enabled=false so the context
        // accurately reflects that no shrink phase will occur.
        self.run_tests(test, testfn, false)
    }

    fn run_tests<S, T>(mut self, state: S, testfn: T, shrink_enabled: bool)
    where
        T: FnMut(&mut S, &input::Test) -> Result<bool, String>,
    {
        // if we're fuzzing with cargo-bolero and the iteration count isn't specified
        // then go forever
        if cfg!(fuzzing_random) && self.rng_cfg.iterations.is_none() {
            self.rng_cfg.iterations = Some(usize::MAX);
        }

        let tests = self.tests();
        self.run_inputs(tests, state, testfn, shrink_enabled)
    }

    fn run_inputs<S, T>(
        &self,
        parts: Vec<Inputs>,
        mut state: S,
        mut testfn: T,
        shrink_enabled: bool,
    ) where
        T: FnMut(&mut S, &input::Test) -> Result<bool, String>,
    {
        let start_time = std::time::Instant::now();
        let test_time = if cfg!(fuzzing_random) {
            self.rng_cfg.test_time
        } else {
            Some(self.rng_cfg.test_time_or_default()).filter(|v| *v < Duration::MAX)
        };

        let mut report = report::Report::default();
        if cfg!(fuzzing_random) {
            report.spawn_timer();
        }

        let mut outcome = outcome::Outcome::new(&self.location, start_time);

        bolero_engine::panic::set_hook();
        bolero_engine::panic::forward_panic(false);

        // Enter the context once before the loop; update mutable fields per iteration
        // using setters to avoid the cost of constructing a new guard each iteration.
        let mut ctx = bolero_engine::TestRunContext::new(
            bolero_engine::EngineKind::Test,
            bolero_engine::TestInput::default(),
            0,
            bolero_engine::RunPhase::Normal,
        );
        ctx.shrink_enabled = shrink_enabled;
        let _ctx_guard = bolero_engine::test_context::enter(ctx);

        // Untimed inputs come on top of the test's budget, so the time they take
        // does not count against the limit the generated inputs run to.
        let mut untimed_spent = Duration::ZERO;

        // Counts the inputs that ran, not those skipped.
        let mut iteration = 0;

        for part in parts {
            for input in part {
                let elapsed = start_time.elapsed().saturating_sub(untimed_spent);
                match time_check(input.timing, elapsed, test_time) {
                    TimeCheck::Run => {}
                    TimeCheck::Skip => continue,
                    TimeCheck::Stop => {
                        if let Some(limit) = test_time {
                            outcome.on_exit(outcome::ExitReason::MaxDurationExceeded {
                                limit,
                                default: self.rng_cfg.test_time.is_none(),
                            });
                        }
                        break;
                    }
                }

                outcome.on_named_test(&input.data);

                // Clear any on_failure callback from the previous iteration, then update
                // the context for this iteration.
                bolero_engine::test_context::clear_on_failure();
                bolero_engine::test_context::update(|ctx| {
                    ctx.input = match &input.data {
                        input::Test::Rng(t) => bolero_engine::TestInput::new(Some(t.seed), None),
                        input::Test::File(f) => {
                            bolero_engine::TestInput::new(None, Some(f.path.clone()))
                        }
                    };
                    ctx.iteration = iteration;
                    ctx.run_phase = bolero_engine::RunPhase::Normal;
                });
                iteration += 1;

                let input_start = std::time::Instant::now();
                let result = testfn(&mut state, &input.data);
                if input.timing == Timing::Untimed {
                    untimed_spent += input_start.elapsed();
                }

                match result {
                    Ok(is_valid) => {
                        report.on_result(is_valid);
                    }
                    Err(err) => {
                        bolero_engine::test_context::update(|ctx| {
                            ctx.run_phase = bolero_engine::RunPhase::Failure;
                        });
                        bolero_engine::test_context::invoke_on_failure();
                        bolero_engine::panic::forward_panic(true);
                        outcome.on_exit(outcome::ExitReason::TestFailure);
                        drop(outcome);
                        eprint!("{}", failure_report(&input.data, &err));
                        panic!("test failed");
                    }
                }
            }
        }
    }

    fn run_exhaustive<S, F>(self, mut state: S, mut testfn: F, options: driver::Options)
    where
        F: FnMut(ExhastiveDriver, &mut S) -> (ExhastiveDriver, Result<bool, String>),
    {
        bolero_engine::panic::set_hook();
        bolero_engine::panic::forward_panic(false);

        let driver = exhaustive::Driver::new(&options);
        let mut driver = Box::new(Object(driver));
        let test_time = self.rng_cfg.test_time;
        let start_time = std::time::Instant::now();

        let mut report = report::Report::default();
        // when running exhaustive tests, it's nice to have the progress displayed
        report.spawn_timer();

        let mut outcome = outcome::Outcome::new(&self.location, start_time);

        // Enter the context once before the loop; update mutable fields per iteration
        // using setters to avoid the cost of constructing a new guard each iteration.
        let mut ctx = bolero_engine::TestRunContext::new(
            bolero_engine::EngineKind::Test,
            bolero_engine::TestInput::default(),
            0,
            bolero_engine::RunPhase::Normal,
        );
        // Exhaustive mode never shrinks
        ctx.shrink_enabled = false;
        let _ctx_guard = bolero_engine::test_context::enter(ctx);

        let mut iteration = 0u64;

        while driver.step().is_continue() {
            if let Some(test_time) = test_time {
                if start_time.elapsed() > test_time {
                    outcome.on_exit(outcome::ExitReason::MaxDurationExceeded {
                        limit: test_time,
                        default: false,
                    });
                    break;
                }
            }

            outcome.on_exhaustive_input();

            // Clear any on_failure callback from the previous iteration, then update
            // the context for this iteration.
            bolero_engine::test_context::clear_on_failure();
            bolero_engine::test_context::update(|ctx| {
                ctx.iteration = iteration;
                ctx.run_phase = bolero_engine::RunPhase::Normal;
            });
            iteration += 1;

            let (drvr, result) = testfn(driver, &mut state);
            driver = drvr;

            match result {
                Ok(is_valid) => {
                    report.on_estimate(driver.estimate());
                    report.on_result(is_valid);
                }
                Err(error) => {
                    bolero_engine::test_context::update(|ctx| {
                        ctx.run_phase = bolero_engine::RunPhase::Failure;
                    });
                    bolero_engine::test_context::invoke_on_failure();
                    bolero_engine::panic::forward_panic(true);
                    outcome.on_exit(outcome::ExitReason::TestFailure);
                    drop(outcome);
                    eprintln!("{error}");
                    panic!("test failed");
                }
            }
        }
    }
}

impl<T> Engine<T> for TestEngine
where
    T: Test,
    T::Value: core::fmt::Debug,
{
    type Output = ();

    fn run(self, test: T, options: driver::Options) -> Self::Output {
        self.run_with_value(test, options);
        bolero_engine::panic::forward_panic(true);
    }
}

#[cfg(feature = "std")]
impl bolero_engine::ScopedEngine for TestEngine {
    type Output = ();

    fn run<F, R>(self, test: F, options: driver::Options) -> Self::Output
    where
        F: FnMut() -> R + core::panic::RefUnwindSafe,
        R: bolero_engine::IntoResult,
    {
        self.run_with_scope(test, options);
        bolero_engine::panic::forward_panic(true);
    }
}

#[cfg(test)]
mod corpus_dirs_tests {
    use super::*;

    fn names(dirs: Option<std::ffi::OsString>) -> Vec<String> {
        let mut names: Vec<_> = listed_dir_tests(dirs)
            .unwrap()
            .into_iter()
            .map(|test| {
                let input::Test::File(file) = test.data else {
                    panic!("a listed directory yields only files");
                };
                file.path
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    #[test]
    fn every_listed_directory_is_read_and_dotfiles_are_not() {
        let root = std::env::temp_dir().join(format!("bolero-corpus-dirs-{}", std::process::id()));
        let (corpus, artifacts) = (root.join("corpus"), root.join("artifacts"));
        std::fs::create_dir_all(&corpus).unwrap();
        std::fs::create_dir_all(artifacts.join("nested")).unwrap();
        std::fs::write(corpus.join("a"), b"a").unwrap();
        std::fs::write(corpus.join(".lock"), b"").unwrap();
        std::fs::write(artifacts.join("crash-b"), b"b").unwrap();

        let missing = root.join("missing");
        let list = std::env::join_paths([&artifacts, &missing, &corpus]).unwrap();
        let with_empty =
            std::env::join_paths([artifacts.as_path(), std::path::Path::new(""), &corpus]).unwrap();

        assert_eq!(names(Some(list)), ["a", "crash-b"]);
        assert_eq!(names(Some(with_empty)), ["a", "crash-b"]);
        assert!(names(None).is_empty());
        assert!(names(Some("".into())).is_empty());

        std::fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_listed_directory_that_cannot_be_read_is_an_error() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = std::env::temp_dir().join(format!("bolero-unreadable-{}", std::process::id()));
        let (good, bad) = (root.join("good"), root.join("bad"));
        std::fs::create_dir_all(&good).unwrap();
        std::fs::create_dir_all(&bad).unwrap();
        std::fs::write(good.join("a"), b"a").unwrap();
        std::fs::write(bad.join("b"), b"b").unwrap();
        // A dangling link is not an input, and not an error.
        symlink("missing", good.join("dangling")).unwrap();
        let refused = |dir: &Path, named: &Path| {
            let list = std::env::join_paths([&good, dir]).unwrap();
            let error = listed_dir_tests(Some(list)).err().expect("an error");
            assert!(error.contains(&named.display().to_string()), "{error}");
        };
        assert_eq!(names(Some(good.clone().into())), ["a"]);

        // These two fail for every user, root included.
        refused(&good.join("a"), &good.join("a"));
        symlink("loop", bad.join("loop")).unwrap();
        refused(&bad, &bad.join("loop"));
        std::fs::remove_file(bad.join("loop")).unwrap();

        // The files cannot be listed (0o000), or listed but not opened (0o444).
        for mode in [0o000, 0o444] {
            std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(mode)).unwrap();
            // Root can still read a directory with no permission bits.
            if std::fs::metadata(bad.join("b")).is_err() {
                refused(&bad, &bad);
            }
        }
        std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::remove_dir_all(&root).unwrap();
    }

    fn files(n: usize) -> Vec<NamedTest> {
        (0..n)
            .map(|i| NamedTest {
                name: i.to_string(),
                data: input::Test::File(input::FileTest {
                    path: PathBuf::from(i.to_string()),
                }),
                timing: Timing::Limited,
            })
            .collect()
    }

    fn sorted_names(tests: &[NamedTest]) -> Vec<usize> {
        let mut names: Vec<usize> = tests.iter().map(|t| t.name.parse().unwrap()).collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn a_sample_replays_at_most_half_as_many_files_as_iterations() {
        let replayed = budget_listed_tests(files(100), 16, CorpusReplay::Sample);
        assert_eq!(replayed.len(), 8);
        assert!(replayed.iter().all(|t| t.timing == Timing::FirstHalf));
        let names = sorted_names(&replayed);
        assert!(names.windows(2).all(|w| w[0] != w[1]), "no input twice");
        assert!(names.iter().all(|&n| n < 100));
    }

    #[test]
    fn a_corpus_smaller_than_its_share_is_replayed_whole() {
        for iterations in [16, usize::MAX] {
            let replayed = budget_listed_tests(files(5), iterations, CorpusReplay::Sample);
            assert_eq!(sorted_names(&replayed), [0, 1, 2, 3, 4]);
        }
        let replayed = budget_listed_tests(files(5), 1, CorpusReplay::Sample);
        assert!(replayed.is_empty(), "half of one iteration is no file");
    }

    #[test]
    fn a_corpus_takes_no_iteration_from_the_generator() {
        let mut engine = engine();
        // Override any environment configuration.
        engine.rng_cfg.iterations = Some(16);
        engine.rng_cfg.seed = None;
        for (mode, expected) in [(CorpusReplay::Sample, 8), (CorpusReplay::All, 100)] {
            let count = |generated: bool| {
                engine
                    .tests_with(budget_listed_tests(files(100), 16, mode))
                    .into_iter()
                    .flatten()
                    .filter(|test| matches!(test.data, input::Test::Rng(_)) == generated)
                    .count()
            };
            assert_eq!(count(true), 16, "{mode:?}");
            assert_eq!(count(false), expected, "{mode:?}");
        }
    }

    #[test]
    fn a_sample_is_not_always_the_same_prefix() {
        let first = |_| {
            budget_listed_tests(files(1000), 8, CorpusReplay::Sample)[0]
                .name
                .clone()
        };
        let firsts: std::collections::BTreeSet<String> = (0..16).map(first).collect();
        assert!(
            firsts.len() > 1,
            "16 shuffles of 1000 inputs all began with {firsts:?}"
        );
    }

    #[test]
    fn all_replays_every_file_untimed() {
        let replayed = budget_listed_tests(files(100), 16, CorpusReplay::All);
        assert_eq!(sorted_names(&replayed), (0..100).collect::<Vec<_>>());
        assert!(replayed.iter().all(|t| t.timing == Timing::Untimed));
    }

    #[test]
    fn replay_gets_the_first_half_of_the_time_and_generated_inputs_the_rest() {
        let limit = Some(Duration::from_secs(10));
        let at = Duration::from_secs;
        assert_eq!(time_check(Timing::FirstHalf, at(4), limit), TimeCheck::Run);
        assert_eq!(time_check(Timing::FirstHalf, at(6), limit), TimeCheck::Skip);
        assert_eq!(time_check(Timing::Limited, at(6), limit), TimeCheck::Run);
        assert_eq!(
            time_check(Timing::FirstHalf, at(11), limit),
            TimeCheck::Stop
        );
        assert_eq!(time_check(Timing::Limited, at(11), limit), TimeCheck::Stop);
        assert_eq!(time_check(Timing::Untimed, at(11), limit), TimeCheck::Run);
        assert_eq!(time_check(Timing::FirstHalf, at(11), None), TimeCheck::Run);
    }

    fn engine() -> TestEngine {
        TestEngine::new(TargetLocation {
            package_name: "bolero",
            manifest_dir: "",
            module_path: "bolero",
            file: "",
            line: 0,
            item_path: "",
            test_name: Some("run".into()),
        })
    }

    /// Returns the name and iteration number of each input that ran.
    /// Generated inputs use the name `generated`. The test sleeps for 510 ms
    /// on inputs named `slow`.
    fn run(limit: Duration, parts: Vec<Inputs>) -> Vec<(String, u64)> {
        let mut engine = engine();
        // Set the limit directly to override any environment configuration.
        engine.rng_cfg.test_time = Some(limit);
        let mut ran = vec![];
        engine.run_inputs(
            parts,
            &mut ran,
            |ran, input| {
                let name = match input {
                    input::Test::File(file) => file.path.display().to_string(),
                    input::Test::Rng(_) => "generated".into(),
                };
                if name == "slow" {
                    std::thread::sleep(Duration::from_millis(510));
                }
                let iteration = bolero_engine::test_context::current_context()
                    .unwrap()
                    .iteration;
                ran.push((name, iteration));
                Ok(true)
            },
            false,
        );
        // Restore panic reporting so assertion failures are visible.
        bolero_engine::panic::forward_panic(true);
        ran
    }

    fn file(name: &str, timing: Timing) -> NamedTest {
        NamedTest {
            name: name.into(),
            data: input::Test::File(input::FileTest { path: name.into() }),
            timing,
        }
    }

    #[test]
    fn the_limit_ends_only_the_part_it_is_reached_in() {
        let made = std::rc::Rc::new(std::cell::Cell::new(0));
        let counter = made.clone();
        let crashes = std::iter::once(file("slow", Timing::Limited)).chain(
            std::iter::repeat_with(move || {
                counter.set(counter.get() + 1);
                file("crash", Timing::Limited)
            })
            // Bound the iterator so a regression cannot hang the test.
            .take(1000),
        );
        let listed = [file("a", Timing::Untimed), file("b", Timing::Untimed)];
        let generated = std::iter::repeat_with(|| input::RngTest { seed: 0 }.into()).take(1000);
        let parts: Vec<Inputs> = vec![
            Box::new(crashes),
            Box::new(listed.into_iter()),
            Box::new(generated),
        ];
        let ran = run(Duration::from_millis(40), parts);
        let names: Vec<_> = ran.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["slow", "a", "b"]);
        assert_eq!(made.get(), 1, "the limit cuts off the files not yet read");
    }

    #[test]
    fn a_file_that_cannot_be_read_is_named() {
        let path =
            std::env::temp_dir().join(format!("bolero-no-such-input-{}", std::process::id()));
        let error = input::FileTest { path: path.clone() }
            .read_into(&mut vec![])
            .unwrap_err();
        assert!(error.contains(&path.display().to_string()), "{error}");
    }

    #[test]
    fn a_failure_names_the_file_it_was_replayed_from() {
        let replayed = file("corpus/a", Timing::Untimed).data;
        assert_eq!(
            failure_report(&replayed, "it broke"),
            "it broke\nfailed on the input in corpus/a\n"
        );
        let generated = input::Test::Rng(input::RngTest { seed: 0 });
        assert_eq!(failure_report(&generated, "it broke"), "it broke\n");
    }

    #[test]
    fn a_skipped_file_is_not_an_iteration() {
        let tests = [
            file("slow", Timing::Limited),
            file("skipped", Timing::FirstHalf),
            file("last", Timing::Untimed),
        ];
        let ran = run(Duration::from_secs(1), vec![Box::new(tests.into_iter())]);
        assert_eq!(ran, [("slow".into(), 0), ("last".into(), 1)]);
    }

    #[test]
    fn the_replay_mode_parses_and_defaults_to_sample() {
        use std::ffi::OsStr;
        assert_eq!(CorpusReplay::parse(None), CorpusReplay::Sample);
        assert_eq!(
            CorpusReplay::parse(Some(OsStr::new(""))),
            CorpusReplay::Sample
        );
        assert_eq!(
            CorpusReplay::parse(Some(OsStr::new("sample"))),
            CorpusReplay::Sample
        );
        assert_eq!(
            CorpusReplay::parse(Some(OsStr::new("all"))),
            CorpusReplay::All
        );
    }

    #[test]
    #[should_panic(expected = "must be `sample` or `all`")]
    fn an_unknown_replay_mode_is_an_error() {
        CorpusReplay::parse(Some(std::ffi::OsStr::new("everything")));
    }
}
