//! Runs coverage-guided fuzz campaigns of bolero properties.
//!
//! A campaign fuzzes every property of a test suite for a time budget each,
//! and keeps what each one found in a directory of its own:
//!
//! ```text
//! <root>/<binary>/<test>/corpus/      inputs that reached new coverage
//! <root>/<binary>/<test>/artifacts/   inputs that failed
//! <root>/<binary>/<test>/report.json  bolero's report on the run
//! ```
//!
//! The tool knows two things about how a property runs, each behind an
//! interface of its own:
//!
//! - the test runner that starts the property's process and names it
//!   ([`runner`]: nextest, or `run`, over libtest's own harness or none), and
//! - the fuzzing engine inside that process ([`engine`]; libFuzzer for now).
//!
//! It knows nothing about the project it runs in.  Settings come from
//! `BOLERO_CAMPAIGN_*` environment variables ([`config`]).
//!
//! Subcommands:
//!
//! - `start <root>`: begin a campaign, giving it the ID that tells its records
//!   from an earlier campaign's ([`campaign`]).  First of all, except before
//!   `run`, which starts its own.
//! - `wrap -- <command>...`: run one property's fuzzing command, as a test
//!   runner's wrapper (nextest's `run-wrapper`), and leave its records in its
//!   directory.
//! - `stats <root> [--top N]`: a row per property from bolero's reports, in
//!   `stats.tsv` and `stats.jsonl`, a summary, and the inputs that failed.
//!   Changes nothing in the properties' directories.
//! - `run <root> [--jobs N] -- <test binary>...`: a whole campaign over test
//!   binaries without nextest, `run` itself the runner (one test a process,
//!   by libtest's harness or, with `harness = false`, by `main`), each test
//!   through `wrap`.
//! - `list <root> [--runner nextest|libtest] -- ...`: list the campaign's
//!   tests, by the runner's list command or by asking each test binary, and
//!   keep them in `<root>/.tests`.
//! - `prune <root>`: after a campaign, drop the directories of properties
//!   `.tests` no longer names.
//! - `calibrate <root> <file>`: after a campaign, bring the statistics that
//!   later campaigns budget by up to date with it.
//! - `replay -- <command>...`: run a property's test, as a test runner's
//!   wrapper, with the corpus a campaign kept for it (from
//!   `BOLERO_CAMPAIGN_REPLAY_ROOT`) as extra inputs.
//! - `replay <root> [--jobs N] -- <test binary>...`: every test in the
//!   binaries without nextest, `replay` itself the runner, each with the
//!   corpus kept for it under `<root>`.

mod budget;
mod calibrate;
mod campaign;
mod config;
mod engine;
mod layout;
mod list;
mod process;
mod prune;
mod record;
mod replay;
mod run;
mod runner;
mod stats;
mod wrap;

use std::process::ExitCode;

const USAGE: &str = "usage: bolero-campaign start <campaign root>
       bolero-campaign wrap -- <command> [<arg>...]
       bolero-campaign stats <campaign root> [--top N]
       bolero-campaign run <campaign root> [--jobs N] -- [<name>=]<test binary>...
       bolero-campaign list <campaign root> [--runner nextest] -- <command> [<arg>...]
       bolero-campaign list <campaign root> --runner libtest -- [<name>=]<test binary>...
       bolero-campaign prune <campaign root>
       bolero-campaign calibrate <campaign root> <calibration file>
       bolero-campaign replay -- <command> [<arg>...]
       bolero-campaign replay <campaign root> [--jobs N] -- [<name>=]<test binary>...";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.first().and_then(|a| a.to_str()) {
        Some("wrap") => match args.get(1).and_then(|a| a.to_str()) {
            Some("--") if args.len() > 2 => wrap::main(&args[2..]),
            _ => Err(anyhow::anyhow!("{USAGE}")),
        },
        Some("start") => campaign::main(&args[1..]),
        Some("stats") => stats::main(&args[1..]),
        Some("replay") => replay::main(&args[1..]),
        Some("list") => list::main(&args[1..]),
        Some("calibrate") => calibrate::main(&args[1..]),
        Some("prune") => prune::main(&args[1..]),
        Some("run") => run::main(&args[1..]),
        _ => Err(anyhow::anyhow!("{USAGE}")),
    };
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("bolero-campaign: {error:#}");
            ExitCode::from(2)
        }
    }
}
