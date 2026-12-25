//! Run coverage-guided fuzz campaigns across a test suite.
//!
//! Each property gets a time budget and a directory under
//! `<root>/<binary>/<test>/`. The engine keeps corpus inputs in `corpus/` and
//! failure artifacts in `artifacts/` across campaigns. The wrapper saves logs,
//! Bolero's `report.json` and its own `record.json` for the latest run.
//!
//! The [`runner`] identifies the test, [`engine`] configures libFuzzer and
//! [`config`] reads `BOLERO_CAMPAIGN_*` settings.
//!
//! ## Commands
//!
//! - `start <root>` assigns a new campaign ID.
//! - `list <root> [--runner nextest|libtest] -- ...` saves the test list for
//!   this campaign.
//! - `wrap -- <command>...` runs one test under libFuzzer as a nextest
//!   run-wrapper.
//! - `run <root> [--jobs N] -- <test binary>...` starts a campaign, saves the
//!   full list and runs each non-ignored test through `wrap` without nextest.
//! - `stats <root> [--top N]` writes `stats.tsv` and `stats.jsonl` and prints a
//!   summary without changing any property directory.
//! - `prune <root> [--whole-suite]` removes obsolete test directories and
//!   cleans up passing tests that kept no inputs or report.
//! - `calibrate <root> <file> [--whole-suite]` updates the budget index for
//!   later campaigns.
//! - `replay -- <command>...` wraps an ordinary test with its saved corpus
//!   under `BOLERO_CAMPAIGN_REPLAY_ROOT`.
//! - `replay <root> [--jobs N] -- <test binary>...` runs each non-ignored test
//!   directly with its saved corpus, if available.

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
       bolero-campaign prune <campaign root> [--whole-suite]
       bolero-campaign calibrate <campaign root> <calibration file> [--whole-suite]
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
