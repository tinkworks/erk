//! `erk-eval [check|run|update] [--root DIR]`, from the repository root (`make eval`).
//!
//! - `check` (default): print the numbers and compare them with `docs/evals-baseline.json`.
//!   Exit 1 when something got worse, or when the numbers differ and the baseline is stale.
//! - `run`: print the numbers.
//! - `update`: write the baseline.
//! - `corpus --corpus PATH [--margin-threshold M]`: evaluate the materialized #23 corpus JSONL
//!   instead of the seed. With the `tot-classifier` feature built and
//!   `ERK_CLASSIFIER_MODEL`/`ERK_CLASSIFIER_PIN` set, the tot model is attached to entropy
//!   candidates; without them it runs the no-classifier baseline. `--margin-threshold M` replaces
//!   `DecisionPolicy::DEFAULT` with the policy equivalent to tot's operating margin threshold
//!   (keep when `score >= logistic(M)`, no confidence floor).
//! - `candidates --corpus PATH --out DIR`: write each string of that corpus the entropy detector
//!   flags, with its context and label, as a dataset `tot eval` reads (docs/evals.md).
//! - `realtext --dir DIR [--places | --update]`: count what each detector finds in the real text
//!   `scripts/realtext.py fetch DIR` downloaded, and compare with
//!   `docs/evals-realtext-baseline.json`, with the exit codes of `check`. `--places` also lists
//!   where each finding is, never its text; `--update` writes the baseline.

use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use erk_eval::baseline::{Baseline, Verdict, compare};
use erk_eval::candidates;
use erk_eval::corpus::{generate, parse_specs, read_negatives};
use erk_eval::eval::{Results, evaluate, render};
use erk_eval::real_corpus::{decision_policy_for_margin, evaluate_corpus, parse_items, read_corpus, render_corpus};
use erk_eval::realtext;
use erk_scan::{Classifier, DecisionPolicy, builtin};

const SPECS: &str = "crates/erk-eval/corpus/seed.jsonl";
const BASELINE: &str = "docs/evals-baseline.json";
const REALTEXT_BASELINE: &str = "docs/evals-realtext-baseline.json";
/// Fixed, so the generated positives (and the numbers) are the same on every run.
const SEED: u64 = 0x6572_6b2d_6576_616c;

enum Command {
    Check,
    Corpus,
    Run,
    Update,
}

/// The optional tot classifier configured by the same environment variables as the CLI.
fn configured_classifier() -> Result<Option<Arc<dyn Classifier>>, String> {
    #[cfg(feature = "tot-classifier")]
    {
        erk_tot::load_from_env().map(|classifier| classifier.map(Arc::from)).map_err(|err| err.to_string())
    }
    #[cfg(not(feature = "tot-classifier"))]
    {
        if std::env::var_os("ERK_CLASSIFIER_MODEL").is_some() || std::env::var_os("ERK_CLASSIFIER_PIN").is_some() {
            return Err("ERK_CLASSIFIER_MODEL/ERK_CLASSIFIER_PIN is set, but this build has no tot-classifier feature".to_owned());
        }
        Ok(None)
    }
}

fn measure(root: &std::path::Path) -> Result<Results, String> {
    let specs = fs::read_to_string(root.join(SPECS)).map_err(|e| format!("{SPECS}: {e}"))?;
    let positives = generate(&parse_specs(&specs).map_err(|e| e.to_string())?, SEED);
    let negatives = read_negatives(root).map_err(|e| e.to_string())?;
    evaluate(&builtin, &positives, &negatives).map_err(|e| e.to_string())
}

/// `erk-eval realtext`.
fn run_realtext(args: impl Iterator<Item = String>) -> Result<bool, String> {
    let mut args = args;
    let mut root = PathBuf::from(".");
    let mut dir = None;
    let mut places = false;
    let mut update = false;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--root" => root = args.next().ok_or("--root needs a directory")?.into(),
            "--dir" => dir = Some(PathBuf::from(args.next().ok_or("--dir needs a directory")?)),
            "--places" => places = true,
            "--update" => update = true,
            _ => return Err(format!("usage: erk-eval realtext --dir DIR [--places] [--update] [--root DIR] (got `{arg}`)")),
        }
    }
    let dir = dir.ok_or("realtext needs --dir DIR (filled by `scripts/realtext.py fetch DIR`)")?;
    let sources = realtext::read_sources(&dir)?;
    let detectors = builtin();
    let names: BTreeSet<String> = detectors.iter().map(|d| d.kind().name().to_owned()).collect();
    let real = realtext::measure(&dir, &sources, detectors)?;
    print!("{}", realtext::render(&real, &names));
    println!("erk is a best effort, not a guarantee: these numbers describe this text, not yours.");
    if places {
        print!("\n{}", realtext::render_places(&real.places));
    }
    let now = realtext::Baseline::from_measured(&real);
    let path = root.join(REALTEXT_BASELINE);
    if update {
        fs::write(&path, now.to_json()).map_err(|e| format!("{REALTEXT_BASELINE}: {e}"))?;
        println!("wrote {REALTEXT_BASELINE}");
        return Ok(true);
    }
    let text = fs::read_to_string(&path).map_err(|e| format!("{REALTEXT_BASELINE}: {e} (record it with --update)"))?;
    let base = realtext::Baseline::parse(&text).map_err(|e| format!("{REALTEXT_BASELINE}: {e}"))?;
    let diff = realtext::compare(&base, &now);
    for id in &diff.missing {
        eprintln!("not compared, not fetched: {id}");
    }
    for line in &diff.worse {
        eprintln!("worse than {REALTEXT_BASELINE}: {line}");
    }
    for line in &diff.stale {
        eprintln!("differs from {REALTEXT_BASELINE}: {line}");
    }
    let compared = base.sources.len().saturating_sub(diff.missing.len());
    if compared == 0 {
        return Err("no source of the baseline was fetched, so nothing was compared".to_owned());
    }
    let same = diff.worse.is_empty() && diff.stale.is_empty();
    if same {
        println!("matches {REALTEXT_BASELINE} ({compared} of {} sources compared)", base.sources.len());
    } else {
        eprintln!("check the findings (--places), then record the numbers with --update and commit them");
    }
    Ok(same)
}

/// `erk-eval candidates`.
fn run_candidates(mut args: impl Iterator<Item = String>) -> Result<bool, String> {
    let mut corpus = None;
    let mut out = None;
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--corpus" => corpus = Some(PathBuf::from(args.next().ok_or("--corpus needs a file")?)),
            "--out" => out = Some(PathBuf::from(args.next().ok_or("--out needs a directory")?)),
            _ => return Err(format!("usage: erk-eval candidates --corpus FILE --out DIR (got `{arg}`)")),
        }
    }
    let corpus = corpus.ok_or("candidates needs --corpus FILE")?;
    let out = out.ok_or("candidates needs --out DIR")?;
    let text = fs::read_to_string(&corpus).map_err(|e| format!("{}: {e}", corpus.display()))?;
    let dataset = candidates::export(&parse_items(&text)?)?;
    dataset.write(&out)?;
    println!("{}", dataset.summary());
    Ok(true)
}

fn run() -> Result<bool, String> {
    if std::env::args().nth(1).as_deref() == Some("candidates") {
        return run_candidates(std::env::args().skip(2));
    }
    if std::env::args().nth(1).as_deref() == Some("realtext") {
        return run_realtext(std::env::args().skip(2));
    }
    let mut command = Command::Check;
    let mut root = PathBuf::from(".");
    let mut corpus = None;
    let mut margin_threshold = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "check" => command = Command::Check,
            "corpus" => command = Command::Corpus,
            "run" => command = Command::Run,
            "update" => command = Command::Update,
            "--root" => root = args.next().ok_or("--root needs a directory")?.into(),
            "--corpus" => corpus = Some(PathBuf::from(args.next().ok_or("--corpus needs a file")?)),
            "--margin-threshold" => {
                let raw = args.next().ok_or("--margin-threshold needs a number")?;
                let value: f64 = raw.parse().map_err(|_| format!("--margin-threshold needs a finite number, got `{raw}`"))?;
                if !value.is_finite() {
                    return Err(format!("--margin-threshold needs a finite number, got `{raw}`"));
                }
                margin_threshold = Some(value);
            }
            _ => {
                return Err(format!(
                    "usage: erk-eval [check|run|update] [--root DIR] | corpus --corpus FILE [--margin-threshold FLOAT] | candidates --corpus FILE --out DIR | realtext --dir DIR [--places] [--update] (got `{arg}`)"
                ));
            }
        }
    }
    if let Command::Corpus = command {
        let path = corpus.ok_or("corpus needs --corpus FILE")?;
        let corpus = read_corpus(&path)?;
        let classifier = configured_classifier()?;
        let policy = match margin_threshold {
            Some(threshold) => decision_policy_for_margin(threshold)?,
            None => DecisionPolicy::DEFAULT,
        };
        let results = evaluate_corpus(classifier.as_ref(), &corpus, policy).map_err(|err| err.to_string())?;
        print!("{}", render_corpus(&results, classifier.as_ref(), policy, margin_threshold));
        println!("erk is a best effort, not a guarantee: these numbers describe a small synthetic corpus.");
        return Ok(true);
    }
    if corpus.is_some() {
        return Err("--corpus is only valid with corpus".to_owned());
    }
    if margin_threshold.is_some() {
        return Err("--margin-threshold is only valid with corpus".to_owned());
    }
    let results = measure(&root)?;
    print!("{}", render(&results));
    println!("erk is a best effort, not a guarantee: these numbers describe a small synthetic corpus.");
    let now = Baseline::from_results(&results);
    let path = root.join(BASELINE);
    match command {
        Command::Corpus | Command::Run => Ok(true),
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
