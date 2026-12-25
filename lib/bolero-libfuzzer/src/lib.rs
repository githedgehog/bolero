//! libfuzzer plugin for bolero
//!
//! This crate should not be used directly. Instead, use `bolero`.
//!
//! The engine publishes a [`bolero_engine::report::Report`] when fuzzing ends
//! and warns on stderr if coverage may still be growing. Set `BOLERO_REPORT`
//! to receive JSON. Regular files also receive periodic checkpoints marked
//! `final: false`. Pipes and streams receive only the final report.

#[doc(hidden)]
#[cfg(any(test, all(feature = "lib", fuzzing_libfuzzer)))]
pub mod report;

#[doc(hidden)]
#[cfg(any(test, all(feature = "lib", fuzzing_libfuzzer)))]
pub mod fuzzer {
    use crate::report::{Event, Stats};
    use bolero_engine::report::{Recorder, Totals, REPORT_ENV};
    use bolero_engine::{
        driver, input, panic, Engine, Failure, Input, Never, ScopedEngine, TargetLocation, Test,
    };
    use core::time::Duration;
    use std::{
        ffi::CString,
        io::{Read, Seek, Write},
        os::raw::{c_char, c_int},
        sync::{
            atomic::{self, AtomicU64},
            Mutex,
        },
    };

    extern "C" {
        // entrypoint for libfuzzer
        pub fn LLVMFuzzerStartTest(a: c_int, b: *const *const c_char) -> c_int;

        // added by bolero-fixes.patch
        fn BoleroLibFuzzerSetObserver(observer: Option<extern "C" fn(c_int, *const Stats)>);
        fn BoleroLibFuzzerCheckpoint();
        fn BoleroLibFuzzerStartClock();
    }

    type TestFn<'a> = &'a mut dyn FnMut(&[u8]);

    static mut TESTFN: Option<TestFn> = None;

    #[derive(Debug, Default)]
    pub struct LibFuzzerEngine {
        target: String,
        harnessed: bool,
    }

    impl LibFuzzerEngine {
        pub fn new(location: TargetLocation) -> Self {
            Self {
                target: location.item_path(),
                harnessed: location.is_harnessed(),
            }
        }
    }

    /// Return the environment variables missing from a harnessed relaunch.
    ///
    /// `lookup` supplies existing values, including those set by cargo-bolero.
    /// An empty or zero `BOLERO_LIBTEST_HARNESS` disables the harness.
    /// Otherwise, the child needs both the harness flag and the test name
    /// to avoid running unrelated tests.
    pub(crate) fn relaunch_env(
        harnessed: bool,
        target: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Vec<(&'static str, String)> {
        if !says_harnessed(&lookup).unwrap_or(harnessed) {
            return vec![];
        }
        [
            ("BOLERO_LIBTEST_HARNESS", "1"),
            ("BOLERO_TEST_NAME", target),
        ]
        .into_iter()
        .filter(|(name, _)| lookup(name).filter(|v| !v.is_empty()).is_none())
        .map(|(name, value)| (name, value.to_string()))
        .collect()
    }

    /// What `BOLERO_LIBTEST_HARNESS` says, if it is set.
    fn says_harnessed(lookup: impl Fn(&str) -> Option<String>) -> Option<bool> {
        lookup("BOLERO_LIBTEST_HARNESS").map(|value| !matches!(value.as_str(), "" | "0"))
    }

    /// Resolve the libtest name of the fuzz target.
    ///
    /// Trust a single `--exact` filter. Otherwise validate `given`
    /// (`BOLERO_TEST_NAME`) or try the thread and function names. Either
    /// can be misleading if the test starts a thread or calls a helper.
    ///
    /// Use the filtered test list when available. Probing executes test
    /// code, so exclude tests the caller didn't select. Require exactly
    /// one candidate to reach `target`.
    ///
    /// Return `Ok(None)` if the binary reaches the target without a harness.
    /// An explicit harness declaration (`declared`) disables this fallback.
    pub(crate) fn libtest_name(
        target: &str,
        given: Option<String>,
        declared: bool,
        thread: Option<&str>,
        args: impl Iterator<Item = String>,
        listed: impl FnOnce() -> Option<Vec<String>>,
        reaches: impl Fn(Option<&str>) -> bool,
    ) -> Result<Option<String>, String> {
        let exact = exact_name(args);
        let unharnessed = || !declared && reaches(None);
        if let Some(given) = given {
            let named = match exact {
                Some(exact) => exact == given,
                None => {
                    listed().is_none_or(|listed| listed.contains(&given)) && reaches(Some(&given))
                }
            };
            return if named {
                Ok(Some(given))
            } else if unharnessed() {
                Ok(None)
            } else {
                Err(format!(
                    "BOLERO_TEST_NAME is {given}, but that is not the test that runs {target}"
                ))
            };
        }
        if exact.is_some() {
            return Ok(exact);
        }
        let mut names: Vec<_> = thread
            .filter(|name| *name != "main")
            .into_iter()
            .chain([target])
            .map(ToString::to_string)
            .collect();
        names.dedup();
        match listed() {
            Some(listed) if listed.len() <= 1 => names = listed,
            Some(listed) => names.retain(|name| listed.contains(name)),
            None => {}
        }
        names.retain(|name| reaches(Some(name)));
        match names.pop() {
            Some(name) if names.is_empty() => Ok(Some(name)),
            None if unharnessed() => Ok(None),
            // A thread that the test started can have another test's name.
            _ => Err(format!(
                "cannot tell which test {target} runs in, to start it again: \
                 run the test alone, with `<its name> --exact`"
            )),
        }
    }

    /// List tests matching the original filters. A failed listing returns
    /// `None` because even a harnessed binary can fail to list its tests.
    fn listed_tests() -> Option<Vec<String>> {
        let (options, names) = filters(std::env::args());
        let list = |option: Option<&str>| {
            let mut command = std::process::Command::new(std::env::args_os().next()?);
            command
                .arg("--list")
                .args(&options)
                .args(option)
                .arg("--")
                .args(&names)
                // An unharnessed binary may ignore --list. Ask Bolero
                // to print target metadata instead of starting a run.
                .env("CARGO_BOLERO_SELECT", "all");
            Some(test_names(&printed(command).ok()?))
        };
        let mut tests = list(None)?;
        // The list has the ignored tests too, even if they are not to run.
        let runs_ignored = |arg: &String| arg == "--ignored" || arg == "--include-ignored";
        if tests.len() > 1 && !options.iter().any(runs_ignored) {
            let ignored = list(Some("--ignored"))?;
            tests.retain(|test| !ignored.contains(test));
        }
        Some(tests)
    }

    /// The tests in what libtest prints for `--list`.
    fn test_names(list: &str) -> Vec<String> {
        list.lines()
            .filter_map(|line| line.strip_suffix(": test"))
            .map(ToString::to_string)
            .collect()
    }

    /// Capture stdout from a successful command. Use a temporary file
    /// because descendants can keep a pipe open after the command exits.
    fn printed(mut command: std::process::Command) -> std::io::Result<String> {
        static FILES: AtomicU64 = AtomicU64::new(0);
        let n = FILES.fetch_add(1, atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("bolero-list-{}-{n}", std::process::id()));
        // A previous process with the same PID may have left this file.
        let _ = std::fs::remove_file(&path);
        let mut file = std::fs::File::options()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        // Unlink immediately in case we exit early. If the platform
        // requires closing the file first, retry after reading it.
        let removed = std::fs::remove_file(&path);
        let status = command
            .stdin(std::process::Stdio::null())
            .stdout(file.try_clone()?)
            .stderr(std::process::Stdio::null())
            .status();
        let mut output = Vec::new();
        // The command wrote through the same file offset.
        let read = file.rewind().and_then(|()| file.read_to_end(&mut output));
        drop(file);
        if removed.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        read?;
        if !status?.success() {
            return Err(std::io::Error::other("the command failed"));
        }
        Ok(String::from_utf8_lossy(&output).into_owned())
    }

    /// Ask a probe to exit with [`REACHED`] when it reaches this target.
    const PROBE: &str = "__BOLERO_LIBFUZZER_PROBE";

    /// Distinguish a successful probe from ordinary test exit codes.
    const REACHED: c_int = 94;

    /// Run a probe with the child's arguments and check its exit status.
    /// `None` probes the binary without libtest arguments.
    fn reaches(test: Option<&str>, target: &str) -> bool {
        let Some(program) = std::env::args_os().next() else {
            return false;
        };
        let mut command = std::process::Command::new(program);
        match test {
            // As in `Command::programArguments`, in FuzzerCommand.h.
            Some(test) => command
                .args([test, "--exact", "--include-ignored", "--nocapture"])
                .args(["--quiet", "--test-threads", "1"])
                .env("BOLERO_LIBTEST_HARNESS", "1")
                .env("BOLERO_TEST_NAME", test),
            // Make libtest reject this probe before running any tests
            // if the binary unexpectedly has a harness.
            None => command.env("RUST_TEST_THREADS", "0"),
        };
        command
            .env(PROBE, target)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|status| status.code() == Some(REACHED))
    }

    /// Tells a relaunch which target it is for.
    const RELAUNCHED_TARGET: &str = "__BOLERO_LIBFUZZER_TARGET";

    /// Reject a relaunch that reaches a different target. Worker flags
    /// and environment variables can change which code runs after a probe.
    fn mistaken(expected: Option<&str>, target: &str) -> Option<String> {
        let expected = expected.filter(|expected| *expected != target)?;
        Some(format!(
            "started again for {expected}, but got to {target}: \
             run the test alone, with `<its name> --exact`"
        ))
    }

    /// Split `BOLERO_LIBFUZZER_ARGS` on spaces by default. A leading ASCII
    /// unit separator selects the encoding that preserves spaces in paths.
    fn split_flags(flags: &str) -> Vec<String> {
        match flags.strip_prefix('\x1f') {
            Some(flags) => flags.split('\x1f').map(ToString::to_string).collect(),
            None => flags
                .split(' ')
                // A relaunch may have no flags left.
                .filter(|flag| !flag.is_empty())
                .map(ToString::to_string)
                .collect(),
        }
    }

    /// Whether libFuzzer starts the binary again for these flags.
    fn relaunches(flags: &[String]) -> bool {
        const FLAGS: [&str; 6] = [
            "-merge",
            "-set_cover_merge",
            "-fork",
            "-jobs",
            "-minimize_crash",
            "-cleanse_crash",
        ];
        flags
            .iter()
            .filter_map(|flag| flag.split_once('='))
            .any(|(name, value)| FLAGS.contains(&name) && value != "0")
    }

    /// The one test that libtest's arguments name, if they do.
    fn exact_name(args: impl Iterator<Item = String>) -> Option<String> {
        let (options, mut names) = filters(args);
        let exact = options.iter().any(|arg| arg == "--exact");
        names.pop().filter(|_| exact && names.is_empty())
    }

    /// Extract the libtest options and names that control test selection.
    fn filters(args: impl Iterator<Item = String>) -> (Vec<String>, Vec<String>) {
        let (mut options, mut names) = (Vec::new(), Vec::new());
        let mut args = args.skip(1);
        while let Some(arg) = args.next() {
            match arg.as_str() {
                // After `--`, even option-like arguments are test names.
                "--" => names.extend(args.by_ref()),
                "--skip" => options.extend(args.next().map(|name| format!("--skip={name}"))),
                "--exact" | "--ignored" | "--include-ignored" => options.push(arg),
                // The other options that take a value.
                "--test-threads" | "--format" | "--color" | "--logfile" | "--shuffle-seed"
                | "-Z" => {
                    args.next();
                }
                option if option.starts_with("--skip=") => options.push(arg),
                option if option.starts_with('-') => {}
                _ => names.push(arg),
            }
        }
        (options, names)
    }

    /// Report a relaunch error and terminate the process.
    fn refuse(error: &str) -> ! {
        // Not `eprintln!`, whose output libtest keeps to itself.
        let _ = writeln!(std::io::stderr(), "ERROR: bolero: {error}");
        std::process::exit(1);
    }

    /// Checkpoint the failure and print the error before shrinking or
    /// replaying the input. Either operation can time out.
    fn failed(error: &panic::PanicError, next: &str) {
        unsafe { BoleroLibFuzzerCheckpoint() }
        eprintln!("test failed; {next}...\n{error}");
    }

    /// Restart the per-input timeout for the next operation.
    fn start_clock() {
        unsafe { BoleroLibFuzzerStartClock() }
    }

    /// Give each shrink attempt its own timeout. Shrinking can span many
    /// test runs and exceed a single input's time budget.
    struct Timed<'a, T>(&'a mut T);

    impl<T: Test> Test for Timed<'_, T> {
        type Value = T::Value;

        fn test<I: Input<Result<bool, panic::PanicError>>>(
            &mut self,
            input: &mut I,
        ) -> Result<bool, panic::PanicError> {
            start_clock();
            self.0.test(input)
        }

        fn generate_value<I: Input<Self::Value>>(&self, input: &mut I) -> Self::Value {
            start_clock();
            self.0.generate_value(input)
        }
    }

    /// One fuzzer, and so one run, per process.
    static RECORDER: Mutex<Option<Recorder>> = Mutex::new(None);
    /// Exact counts for the report; [`GeneratorReport`] only prints a sample.
    static GENERATED: AtomicU64 = AtomicU64::new(0);
    static VALID: AtomicU64 = AtomicU64::new(0);

    /// libFuzzer calls this from its fuzzing thread; see `report`.
    extern "C" fn observe(event: c_int, stats: *const Stats) {
        let (Some(event), Some(stats)) = (Event::from_raw(event), unsafe { stats.as_ref() }) else {
            return;
        };
        let Ok(mut recorder) = RECORDER.lock() else {
            return;
        };
        let Some(recorder) = recorder.as_mut() else {
            return;
        };
        let totals = || Totals {
            budget: stats.budget(),
            generated: GENERATED.load(atomic::Ordering::Relaxed),
            valid: VALID.load(atomic::Ordering::Relaxed),
            slowest_input_secs: Some(stats.slowest_unit_secs),
            plateau: stats.plateau_rule(),
            stopped_on_plateau: stats.stopped_on_plateau(),
        };
        // Avoid cloning the trajectory when no report destination is set.
        let checkpoint = |recorder: &Recorder| {
            if std::env::var_os(REPORT_ENV).is_some() {
                recorder.checkpoint(&stats.snapshot(), totals()).publish();
            }
        };
        match event {
            // Record the end of seeding even if the run fails before
            // the next periodic checkpoint.
            Event::Inited => {
                recorder.start(&stats.snapshot());
                checkpoint(recorder);
            }
            Event::New | Event::Reduce => recorder.progress(&stats.snapshot()),
            Event::Pulse => checkpoint(recorder),
            Event::Done => recorder.finish(&stats.snapshot(), totals()).publish(),
        }
    }

    impl<T: Test> Engine<T> for LibFuzzerEngine
    where
        T::Value: core::fmt::Debug,
    {
        type Output = Never;

        fn run(self, mut test: T, options: driver::Options) -> Self::Output {
            panic::set_hook();
            panic::forward_panic(false);

            let mut ctx = bolero_engine::TestRunContext::new(
                bolero_engine::EngineKind::LibFuzzer,
                bolero_engine::TestInput::default(),
                0,
                bolero_engine::RunPhase::Normal,
            );
            // The non-scoped libfuzzer path shrinks failing inputs (see `test.shrink`
            // below), so report shrinking as enabled unless the shrink budget is zero.
            ctx.shrink_enabled = !options.shrink_time_or_default().is_zero();
            let _ctx_guard = bolero_engine::test_context::enter(ctx);

            let options = &options;
            let mut cache = driver::cache::Cache::default();
            let mut report = GeneratorReport::default();

            let mut iteration = 0u64;
            start(self.target, self.harnessed, &mut |slice: &[u8]| {
                // Clear any on_failure callback from the previous iteration, then reset
                // the per-iteration context fields before running this input.
                bolero_engine::test_context::clear_on_failure();
                bolero_engine::test_context::update(|ctx| {
                    ctx.iteration = iteration;
                    ctx.run_phase = bolero_engine::RunPhase::Normal;
                });
                iteration += 1;

                let mut input = input::cache::Bytes::new(slice, options, &mut cache);

                match test.test(&mut input) {
                    Ok(is_valid) => {
                        report.on_result(is_valid);
                    }
                    Err(error) => {
                        failed(&error, "shrinking input");

                        let mut test = Timed(&mut test);
                        let shrunken = test.shrink(slice.to_vec(), None, options);

                        if let Some(shrunken) = shrunken {
                            // shrink.rs already ran the final confirmed-failure execution
                            // with RunPhase::Failure set
                            eprintln!("{shrunken:#}");
                        } else {
                            // Shrinking was skipped or made no progress.
                            // Set failure phase and re-run the original input so the
                            // application can capture diagnostic output.
                            bolero_engine::test_context::update(|ctx| {
                                ctx.run_phase = bolero_engine::RunPhase::Failure;
                            });
                            let mut replay = input::cache::Bytes::new(slice, options, &mut cache);
                            let _ = test.test(&mut replay);
                            let input = input::Bytes::new(slice, options);
                            eprintln!(
                                "{:#}",
                                Failure {
                                    seed: None,
                                    error,
                                    input
                                }
                            );
                        }

                        start_clock();
                        bolero_engine::test_context::invoke_on_failure();
                        std::process::abort();
                    }
                }
            })
        }
    }

    impl ScopedEngine for LibFuzzerEngine {
        type Output = Never;

        fn run<F, R>(self, mut test: F, options: driver::Options) -> Self::Output
        where
            F: FnMut() -> R + core::panic::RefUnwindSafe,
            R: bolero_engine::IntoResult,
        {
            panic::set_hook();
            panic::forward_panic(false);

            let mut ctx = bolero_engine::TestRunContext::new(
                bolero_engine::EngineKind::LibFuzzer,
                bolero_engine::TestInput::default(),
                0,
                bolero_engine::RunPhase::Normal,
            );
            // The scoped libfuzzer path does not shrink (see the caching TODO below),
            // so it transitions straight from Normal to Failure on a failing input.
            ctx.shrink_enabled = false;
            let _ctx_guard = bolero_engine::test_context::enter(ctx);

            let options = &options;
            // TODO implement caching
            // let mut cache = driver::cache::Cache::default();
            let mut report = GeneratorReport::default();

            // extend the lifetime of the bytes so it can be stored in local storage
            let driver = bolero_engine::driver::bytes::Driver::new(&[][..], options);
            let driver = bolero_engine::driver::object::Object(driver);
            let driver = Box::new(driver);
            let mut driver = Some(driver);

            let mut iteration = 0u64;
            start(self.target, self.harnessed, &mut |slice: &[u8]| {
                // extend the lifetime of the slice so it can be stored in TLS
                let input: &'static [u8] = unsafe { core::mem::transmute::<&[u8], &[u8]>(slice) };

                // Clear any on_failure callback from the previous iteration, then reset
                // the per-iteration context fields before running this input.
                bolero_engine::test_context::clear_on_failure();
                bolero_engine::test_context::update(|ctx| {
                    ctx.iteration = iteration;
                    ctx.run_phase = bolero_engine::RunPhase::Normal;
                });
                iteration += 1;

                let mut drv = driver.take().unwrap();
                drv.reset(input, options);
                let (drv, result) = bolero_engine::any::run(drv, &mut test);
                driver = Some(drv);

                match result {
                    Ok(is_valid) => {
                        report.on_result(is_valid);
                    }
                    Err(error) => {
                        failed(&error, "running input again");
                        // No shrinking in scoped mode: set the Failure phase and replay
                        // the same input so the application can capture diagnostic
                        // output, then invoke the failure callback before aborting.
                        bolero_engine::test_context::update(|ctx| {
                            ctx.run_phase = bolero_engine::RunPhase::Failure;
                        });
                        let mut drv = driver.take().unwrap();
                        drv.reset(input, options);
                        let (drv, _) = bolero_engine::any::run(drv, &mut test);
                        driver = Some(drv);

                        eprintln!(
                            "{:#}",
                            Failure {
                                seed: None,
                                error,
                                input: (),
                            }
                        );

                        start_clock();
                        bolero_engine::test_context::invoke_on_failure();
                        std::process::abort();
                    }
                }
            });
        }
    }

    /// Prints how many inputs the generator rejects, at most once a second.
    ///
    /// Nothing here may first run at a time of the clock's choosing: this code
    /// is instrumented, so its edges count as coverage of whichever input is
    /// executing when they first run.  A thread ticking once a second (as this
    /// used to) has its first wake-up credited to some input around the one
    /// second mark, and a print held back until a second has passed does the
    /// same on the fuzzing thread.  Either looks like the property discovering
    /// something late.  So the first rejection prints at once, and later
    /// prints, rate-limited by reading the clock, take the same branches.  The
    /// clock is read only while the generator is rejecting inputs, so a
    /// property whose generator accepts everything pays nothing for it.
    #[derive(Default)]
    struct GeneratorReport {
        total_runs: u64,
        window_runs: u64,
        total_valid: u64,
        window_valid: u64,
        last_print: Option<std::time::Instant>,
    }

    impl GeneratorReport {
        pub fn on_result(&mut self, is_valid: bool) {
            GENERATED.fetch_add(1, atomic::Ordering::Relaxed);
            if is_valid {
                VALID.fetch_add(1, atomic::Ordering::Relaxed);
            }
            self.window_runs += 1;
            if is_valid {
                self.window_valid += 1;
            }

            // nothing to report
            if self.window_runs == self.window_valid {
                return;
            }

            let now = std::time::Instant::now();
            if let Some(last) = self.last_print {
                if now.duration_since(last) < Duration::from_secs(1) {
                    return;
                }
            }
            self.last_print = Some(now);

            self.total_runs += self.window_runs;
            self.total_valid += self.window_valid;

            let total_perc = self.total_valid as f32 / self.total_runs as f32 * 100.0;
            let window_perc = self.window_valid as f32 / self.window_runs as f32 * 100.0;
            println!(
                "#{}\tGENERATE\tvalid: {} ({:.2}%) valid/s: {} ({:.2}%)",
                self.total_runs, self.total_valid, total_perc, self.window_valid, window_perc,
            );
            self.window_runs = 0;
            self.window_valid = 0;
        }
    }

    fn start<F: FnMut(&[u8])>(target: String, harnessed: bool, run_one_test: &mut F) -> Never {
        unsafe {
            TESTFN = Some(std::mem::transmute::<TestFn, TestFn>(
                run_one_test as &mut dyn FnMut(&[u8]),
            ));
        }

        // Libfuzzer can generate multiple jobs that can make the binary recurse.
        // Still, let’s limit recursion depth to some reasonable amount.
        let recursion_level = std::env::var("__BOLERO_LIBFUZZER_RECURSE")
            .as_deref()
            .unwrap_or("0")
            .parse()
            .unwrap_or(usize::MAX);

        if recursion_level > 10 {
            eprintln!("LOOPING BINARY");
            std::process::exit(1);
        }

        std::env::set_var(
            "__BOLERO_LIBFUZZER_RECURSE",
            (recursion_level + 1).to_string(),
        );

        let flags: Vec<String> = std::env::var("BOLERO_LIBFUZZER_ARGS")
            .map(|flags| split_flags(&flags))
            .expect("missing libfuzzer args");

        let lookup = |name: &str| std::env::var(name).ok();
        if let Some(probed) = lookup(PROBE) {
            std::process::exit(if probed == target { REACHED } else { 1 });
        }
        if let Some(error) = mistaken(lookup(RELAUNCHED_TARGET).as_deref(), &target) {
            refuse(&error);
        }
        let declared = says_harnessed(lookup);
        if relaunches(&flags) {
            let test = if declared.unwrap_or(harnessed) {
                libtest_name(
                    &target,
                    lookup("BOLERO_TEST_NAME").filter(|name| !name.is_empty()),
                    declared == Some(true),
                    std::thread::current().name(),
                    std::env::args(),
                    listed_tests,
                    |test| reaches(test, &target),
                )
            } else if reaches(None, &target) {
                Ok(None)
            } else {
                // With a harness after all, a relaunch would run every test.
                let source = declared.map_or("", |_| ", as BOLERO_LIBTEST_HARNESS says");
                Err(format!(
                    "cannot start {target} again: without a test harness{source}, \
                     and without arguments, this binary does not get to it"
                ))
            };
            let test = test.unwrap_or_else(|error| refuse(&error));
            if let Some(test) = test {
                for (name, value) in relaunch_env(harnessed, &test, lookup) {
                    std::env::set_var(name, value);
                }
            }
        }

        if relaunches(&flags) {
            std::env::set_var(RELAUNCHED_TARGET, &target);
        }

        // create a vector of NULL terminated strings
        let args = std::env::args()
            .next()
            .as_deref()
            .into_iter()
            .chain(flags.iter().map(String::as_str))
            .map(|arg| CString::new(arg).unwrap())
            .collect::<Vec<_>>();

        // convert the strings to raw pointers
        let c_args = args
            .iter()
            .map(|arg| arg.as_ptr())
            .chain(Some(core::ptr::null())) // add a null pointer to the end
            .collect::<Vec<_>>();

        if let Ok(mut recorder) = RECORDER.lock() {
            *recorder = Some(Recorder::new("libfuzzer", target));
        }
        unsafe { BoleroLibFuzzerSetObserver(Some(observe)) };

        let res = unsafe { LLVMFuzzerStartTest(args.len() as c_int, c_args.as_ptr()) };

        std::process::exit(res);
    }

    #[doc(hidden)]
    #[no_mangle]
    pub unsafe extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
        let data_slice = std::slice::from_raw_parts(data, size);
        (TESTFN.as_mut().expect("uninitialized test function"))(data_slice);
        0
    }

    #[doc(hidden)]
    #[no_mangle]
    pub unsafe extern "C" fn LLVMFuzzerInitialize(
        _argc: *const isize,
        _argv: *const *const *const u8,
    ) -> isize {
        0
    }

    #[cfg(test)]
    mod tests {
        use super::{exact_name, libtest_name, relaunch_env, split_flags};

        #[test]
        fn a_harnessed_target_is_named_to_its_relaunch() {
            assert_eq!(
                relaunch_env(true, "a::b::fuzz", |_| None),
                vec![
                    ("BOLERO_LIBTEST_HARNESS", "1".to_string()),
                    ("BOLERO_TEST_NAME", "a::b::fuzz".to_string()),
                ]
            );
        }

        #[test]
        fn an_unharnessed_target_needs_nothing() {
            assert!(relaunch_env(false, "a::b::fuzz", |_| None).is_empty());
        }

        #[test]
        fn variables_set_already_are_kept() {
            let set = |harness: Option<&'static str>, test: Option<&'static str>| {
                relaunch_env(true, "a::b::fuzz", |name| {
                    let value = match name {
                        "BOLERO_LIBTEST_HARNESS" => harness,
                        _ => test,
                    };
                    value.map(str::to_string)
                })
            };
            assert!(set(Some("1"), Some("other")).is_empty());
            assert_eq!(
                set(None, Some("other")),
                vec![("BOLERO_LIBTEST_HARNESS", "1".to_string())]
            );
            assert_eq!(
                set(Some("1"), None),
                vec![("BOLERO_TEST_NAME", "a::b::fuzz".to_string())]
            );
            assert_eq!(set(Some("1"), Some("")), set(Some("1"), None));
            // cargo-bolero sets the harness flag to zero for standalone binaries.
            assert!(set(Some("0"), None).is_empty());
            assert!(set(Some(""), None).is_empty());
        }

        /// Simulate test discovery for `m::target`. Only the probes in
        /// `reaching` succeed, with `None` representing a standalone run.
        fn named(
            given: Option<&str>,
            thread: Option<&str>,
            args: &str,
            listed: Option<&[&str]>,
            reaching: &[Option<&str>],
        ) -> Result<Option<String>, String> {
            libtest_name(
                "m::target",
                given.map(str::to_string),
                false,
                thread,
                args.split(' ').map(str::to_string),
                || listed.map(|l| l.iter().map(ToString::to_string).collect()),
                |test| reaching.contains(&test),
            )
        }

        fn some(name: &str) -> Result<Option<String>, String> {
            Ok(Some(name.to_string()))
        }

        #[test]
        fn a_test_is_named_by_what_gets_to_the_target() {
            let (t, target) = (Some("m::t"), Some("m::target"));
            let tests: Option<&[&str]> = Some(&["m::t", "m::target", "m::u"]);
            // Try a helper called by m::t, then a test that runs the target
            // directly or on a separate thread.
            assert_eq!(named(None, t, "bin", tests, &[t]), some("m::t"));
            for thread in [target, Some("worker"), Some("main"), None, t] {
                let name = named(None, thread, "bin", tests, &[target]);
                assert_eq!(name, some("m::target"), "{thread:?}");
            }
            // A single listed test takes precedence over the thread name.
            let one: Option<&[&str]> = Some(&["m::t"]);
            assert_eq!(
                named(None, Some("m::u"), "bin m::t", one, &[t]),
                some("m::t")
            );
            // Reject missing, ambiguous and filtered-out matches.
            assert!(named(None, t, "bin", tests, &[]).is_err());
            assert!(named(None, t, "bin", tests, &[t, target]).is_err());
            assert!(named(None, t, "bin", Some(&["a", "b"]), &[t]).is_err());
        }

        #[test]
        fn the_arguments_are_certain_but_a_given_name_is_not() {
            let u = Some("m::u");
            let asked = "bin --exact m::u";
            assert_eq!(named(None, None, asked, None, &[]), some("m::u"));
            assert_eq!(named(u, None, asked, None, &[]), some("m::u"));
            assert_eq!(named(u, None, "bin", None, &[u]), some("m::u"));
            let old = Some("m::old");
            for args in [asked, "bin"] {
                let stale = named(old, None, args, None, &[u]);
                assert!(stale.unwrap_err().contains("BOLERO_TEST_NAME is m::old"));
            }
            // Both tests call the same helper. The filter excludes m::old,
            // so a stale name must never select it.
            assert!(named(old, None, asked, None, &[old, u]).is_err());
            assert!(named(old, None, "bin m::u", Some(&["m::u"]), &[old, u]).is_err());
            assert_eq!(named(u, None, "bin", Some(&["m::u"]), &[u]), some("m::u"));
        }

        #[test]
        fn a_binary_without_a_harness_has_to_get_to_the_target() {
            let t = Some("m::t");
            // An unharnessed binary may reject --list or list no tests.
            for listed in [None, Some(&[][..])] {
                assert_eq!(named(None, t, "bin", listed, &[None]), Ok(None));
                assert!(named(None, t, "bin", listed, &[]).is_err());
            }
            assert_eq!(named(Some("m::old"), t, "bin", None, &[None]), Ok(None));
            // A successful test probe can recover from a failed listing.
            assert_eq!(named(None, t, "bin", None, &[t]), some("m::t"));
            // An explicit harness declaration rules out a standalone run.
            let args = ["bin".to_string()].into_iter();
            let declared = libtest_name("t", None, true, None, args, || None, |t| t.is_none());
            assert!(declared.is_err());
        }

        #[test]
        fn flags_with_spaces_stay_whole() {
            assert_eq!(split_flags("-runs=1  /a/b "), ["-runs=1", "/a/b"]);
            assert_eq!(
                split_flags("\x1f-artifact_prefix=/a b/\x1f/c"),
                ["-artifact_prefix=/a b/", "/c"]
            );
        }

        #[test]
        fn only_flags_that_relaunch_need_a_name() {
            let relaunches = |flags: &str| {
                super::relaunches(&flags.split(' ').map(str::to_string).collect::<Vec<_>>())
            };
            assert!(relaunches("-max_len=8 -merge=1 a b"));
            assert!(relaunches("-jobs=2"));
            assert!(!relaunches("-jobs=0 -merge=0 corpus"));
            assert!(!relaunches("-merge_control_file=f -merge_inner=1"));
        }

        #[test]
        fn the_arguments_name_one_test_with_exact() {
            let name =
                |args: &str| exact_name(args.split(' ').map(str::to_string)).unwrap_or_default();
            assert_eq!(name("bin --exact m::t --nocapture"), "m::t");
            assert_eq!(name("bin m::t --test-threads 1 --exact"), "m::t");
            assert_eq!(name("bin m::t"), "");
            assert_eq!(name("bin --exact a b"), "");
            assert_eq!(name("bin --exact a --skip b"), "a");
            // After --, libtest treats --exact as a second filter.
            assert_eq!(name("bin -- a --exact"), "");
            assert_eq!(name("bin --exact -- a"), "a");
        }

        #[test]
        fn the_list_is_of_the_tests_that_the_arguments_ask_for() {
            let args = |args: &str| super::filters(args.split(' ').map(str::to_string));
            let (options, names) =
                args("bin a --logfile f --skip b --nocapture --skip=c --ignored --color=never");
            assert_eq!(options, ["--skip=b", "--skip=c", "--ignored"]);
            assert_eq!(names, ["a"]);
            let (options, names) = args("bin --ignored -- a --exact");
            assert_eq!(options, ["--ignored"]);
            assert_eq!(names, ["a", "--exact"]);
        }

        #[test]
        fn a_relaunch_must_get_to_the_same_target() {
            assert_eq!(super::mistaken(None, "m::t"), None);
            assert_eq!(super::mistaken(Some("m::t"), "m::t"), None);
            assert!(super::mistaken(Some("m::t"), "m::u")
                .unwrap()
                .contains("m::u"));
        }

        #[test]
        #[cfg(unix)]
        fn a_process_left_behind_does_not_hold_up_the_list() {
            let start = std::time::Instant::now();
            let mut command = std::process::Command::new("sh");
            command.args(["-c", "sleep 20 & echo 'm::t: test'"]);
            assert_eq!(super::printed(command).unwrap(), "m::t: test\n");
            assert!(start.elapsed().as_secs() < 10);
            // Discard potentially incomplete output on failure.
            let mut command = std::process::Command::new("sh");
            command.args(["-c", "echo 'm::t: test'; exit 1"]);
            assert!(super::printed(command).is_err());
        }

        #[test]
        fn a_list_names_tests_and_not_what_else_is_in_it() {
            let list = "m::t: test\nm::b: benchmark\n\n1 test, 1 benchmark\n";
            assert_eq!(super::test_names(list), ["m::t"]);
        }
    }
}

#[doc(hidden)]
#[cfg(all(feature = "lib", fuzzing_libfuzzer))]
pub use fuzzer::*;
