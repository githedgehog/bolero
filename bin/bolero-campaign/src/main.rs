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
//!   ([`runner`]; nextest for now), and
//! - the fuzzing engine inside that process ([`engine`]; libFuzzer for now).
//!
//! It knows nothing about the project it runs in.  Settings come from
//! `BOLERO_CAMPAIGN_*` environment variables ([`config`]).
//!
//! Subcommands:
//!
//! - `wrap -- <command>...`: run one property's fuzzing command, as a test
//!   runner's wrapper (nextest's `run-wrapper`), and leave its records in its
//!   directory.
//! - `stats <root> [--top N]`: a row per property from bolero's reports, in
//!   `stats.tsv` and `stats.jsonl`, and a summary.

mod budget;
mod config;
mod engine;
mod layout;
mod process;
mod record;
mod runner;
mod stats;
mod wrap;

use std::process::ExitCode;

const USAGE: &str = "usage: bolero-campaign wrap -- <command> [<arg>...]
       bolero-campaign stats <campaign root> [--top N]";

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.first().and_then(|a| a.to_str()) {
        Some("wrap") => match args.get(1).and_then(|a| a.to_str()) {
            Some("--") if args.len() > 2 => wrap::main(&args[2..]),
            _ => Err(anyhow::anyhow!("{USAGE}")),
        },
        Some("stats") => stats::main(&args[1..]),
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
