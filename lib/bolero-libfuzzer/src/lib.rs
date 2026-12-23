//! libfuzzer plugin for bolero
//!
//! This crate should not be used directly. Instead, use `bolero`.
//!
//! When a run ends, the engine publishes a [`bolero_engine::report::Report`]:
//! a warning on stderr if coverage had not stopped growing, and the full
//! report as JSON in the file `BOLERO_REPORT` names, if set.  While the run goes
//! on, it rewrites that file about once a second with a report on the run so
//! far, marked as not final.

#[doc(hidden)]
#[cfg(any(test, all(feature = "lib", fuzzing_libfuzzer)))]
pub mod report;

#[doc(hidden)]
#[cfg(any(test, all(feature = "lib", fuzzing_libfuzzer)))]
pub mod fuzzer {
    use crate::report::{Event, Stats};
    use bolero_engine::report::{Recorder, Totals};
    use bolero_engine::{
        driver, input, panic, Engine, Failure, Never, ScopedEngine, TargetLocation, Test,
    };
    use core::time::Duration;
    use std::{
        ffi::CString,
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

    /// The variables a relaunch of this binary needs to run `target` again,
    /// beyond those `is_set` says are set already.
    ///
    /// libFuzzer relaunches the binary for `-merge`, `-fork` and `-jobs`, and
    /// bolero-fixes.patch passes these two to the relaunch. Without them, a
    /// libtest harness relaunched runs every test in the binary rather than
    /// this one, and a merge then measures the wrong target. Whoever already
    /// set one, such as cargo-bolero, keeps its value; `BOLERO_LIBTEST_HARNESS`
    /// set to `0` or to nothing says there is no harness, as in the patch.
    pub(crate) fn relaunch_env(
        harnessed: bool,
        target: &str,
        lookup: impl Fn(&str) -> Option<String>,
    ) -> Vec<(&'static str, String)> {
        let harnessed = match lookup("BOLERO_LIBTEST_HARNESS").as_deref() {
            Some("" | "0") => false,
            Some(_) => true,
            None => harnessed,
        };
        if !harnessed {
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

    /// The name libtest knows a harnessed target's test by. The function the
    /// target is in may be a helper of the test, whose name runs no test at
    /// all. A test run alone is named in the arguments. Failing that, libtest
    /// names the thread that a test runs on after it, unless it is the main
    /// one; but a test may start threads, and name them, itself.
    pub(crate) fn libtest_name(
        thread: Option<&str>,
        args: impl Iterator<Item = String>,
    ) -> Option<String> {
        exact_name(args).or_else(|| {
            thread
                .filter(|name| *name != "main")
                .map(ToString::to_string)
        })
    }

    /// The one test that libtest's arguments name, if they do.
    fn exact_name(args: impl Iterator<Item = String>) -> Option<String> {
        let args: Vec<_> = args.skip(1).collect();
        if !args.iter().any(|arg| arg == "--exact") {
            return None;
        }
        let mut names = Vec::new();
        let mut args = args.iter();
        while let Some(arg) = args.next() {
            match arg.as_str() {
                // The options of libtest that take a value.
                "--test-threads" | "--skip" | "--format" | "--color" | "--logfile"
                | "--shuffle-seed" | "-Z" => {
                    args.next();
                }
                arg if arg.starts_with('-') => {}
                arg => names.push(arg),
            }
        }
        match names[..] {
            [name] => Some(name.to_string()),
            _ => None,
        }
    }

    /// Publishes a report before the process aborts on a failed input.
    fn checkpoint() {
        unsafe { BoleroLibFuzzerCheckpoint() }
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
        match event {
            // Published at once: a run that fails within a second would
            // otherwise leave no report, or one that says it never fuzzed.
            Event::Inited => {
                recorder.start(&stats.snapshot());
                recorder.checkpoint(&stats.snapshot(), totals()).publish();
            }
            Event::New | Event::Reduce => recorder.progress(&stats.snapshot()),
            Event::Pulse => recorder.checkpoint(&stats.snapshot(), totals()).publish(),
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
                        checkpoint();
                        eprintln!("test failed; shrinking input...");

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
                        checkpoint();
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

        let test = libtest_name(std::thread::current().name(), std::env::args());
        for (name, value) in relaunch_env(harnessed, test.as_deref().unwrap_or(&target), |name| {
            std::env::var(name).ok()
        }) {
            std::env::set_var(name, value);
        }

        // create a vector of NULL terminated strings
        let args = std::env::args()
            .next()
            .as_deref()
            .into_iter()
            .chain(
                std::env::var("BOLERO_LIBFUZZER_ARGS")
                    .expect("missing libfuzzer args")
                    .split(' '),
            )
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

    #[cfg(test)]
    mod tests {
        use super::{libtest_name, relaunch_env};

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
            // As cargo-bolero says that there is no harness.
            assert!(set(Some("0"), None).is_empty());
            assert!(set(Some(""), None).is_empty());
        }

        #[test]
        fn a_test_is_named_by_its_thread_or_the_arguments() {
            let name = |thread, args: &str| {
                libtest_name(thread, args.split(' ').map(str::to_string)).unwrap_or_default()
            };
            assert_eq!(name(Some("m::t"), "bin"), "m::t");
            assert_eq!(name(Some("main"), "bin --exact m::t --nocapture"), "m::t");
            assert_eq!(
                name(Some("main"), "bin m::t --test-threads 1 --exact"),
                "m::t"
            );
            assert_eq!(name(Some("main"), "bin m::t"), "");
            assert_eq!(name(Some("main"), "bin --exact a b"), "");
            assert_eq!(name(None, "bin"), "");
            // The test runs the target on a thread of its own.
            assert_eq!(name(Some("worker"), "bin --exact m::t"), "m::t");
        }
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
}

#[doc(hidden)]
#[cfg(all(feature = "lib", fuzzing_libfuzzer))]
pub use fuzzer::*;
