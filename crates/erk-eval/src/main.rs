//! `erk-eval [check|run|update] [--root DIR]`, from the repository root (`make eval`).
//!
//! - `check` (default): print the numbers and compare them with `docs/evals-baseline.json`.
//!   Exit 1 when something got worse, or when the numbers differ and the baseline is stale.
//! - `run`: print the numbers.
//! - `update`: write the baseline.

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use erk_eval::baseline::{Baseline, Verdict, compare};
use erk_eval::corpus::{generate, parse_specs, read_negatives};
use erk_eval::eval::{Results, evaluate, render};
use erk_scan::Scanner;

const SPECS: &str = "crates/erk-eval/corpus/seed.jsonl";
const BASELINE: &str = "docs/evals-baseline.json";
/// Fixed, so the generated positives (and the numbers) are the same on every run.
const SEED: u64 = 0x6572_6b2d_6576_616c;

enum Command {
    Check,
    Run,
    Update,
}

fn measure(root: &std::path::Path) -> Result<Results, String> {
    let specs = fs::read_to_string(root.join(SPECS)).map_err(|e| format!("{SPECS}: {e}"))?;
    let positives = generate(&parse_specs(&specs).map_err(|e| e.to_string())?, SEED);
    let negatives = read_negatives(root).map_err(|e| e.to_string())?;
    evaluate(&Scanner::default(), &positives, &negatives).map_err(|e| e.to_string())
}

fn run() -> Result<bool, String> {
    let mut command = Command::Check;
    let mut root = PathBuf::from(".");
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "check" => command = Command::Check,
            "run" => command = Command::Run,
            "update" => command = Command::Update,
            "--root" => root = args.next().ok_or("--root needs a directory")?.into(),
            _ => return Err(format!("usage: erk-eval [check|run|update] [--root DIR] (got `{arg}`)")),
        }
    }
    let results = measure(&root)?;
    print!("{}", render(&results));
    println!("erk is a best effort, not a guarantee: these numbers describe a small synthetic corpus.");
    let now = Baseline::from_results(&results);
    let path = root.join(BASELINE);
    match command {
        Command::Run => Ok(true),
        Command::Update => {
            fs::write(&path, now.to_json()).map_err(|e| format!("{BASELINE}: {e}"))?;
            println!("wrote {BASELINE}");
            Ok(true)
        }
        Command::Check => {
            let text = fs::read_to_string(&path).map_err(|e| format!("{BASELINE}: {e} (run `make eval-update`)"))?;
            let base = Baseline::parse(&text).map_err(|e| format!("{BASELINE}: {e}"))?;
            match compare(&base, &now) {
                Verdict::Same => {
                    println!("matches {BASELINE}");
                    Ok(true)
                }
                Verdict::Worse(lines) => {
                    for line in lines {
                        eprintln!("worse than {BASELINE}: {line}");
                    }
                    Ok(false)
                }
                Verdict::Differs => {
                    eprintln!("nothing got worse, but the numbers differ from {BASELINE}: run `make eval-update` and commit it");
                    Ok(false)
                }
            }
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("erk-eval: {e}");
            ExitCode::from(2)
        }
    }
}
