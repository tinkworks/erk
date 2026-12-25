//! Throughput of `erk scan FILE` as a process on a text with a finding on every line (#117), its
//! report included: most of what made that slow was the line number of each finding, which the
//! library doesn't work out.
//!
//! `findings_bench --erk PATH --input FILE [--rounds N] [--report FILE]`, with `FILE` written by
//! `findings_input`. It warms one run, times `--rounds` runs, checks that each reports every line,
//! and prints the median in MiB/s. `--report` adds the result to a perf-report file.
//!
//! Built with the feature `work-count` it starts no process: it adds the bytes the library's scan of the same
//! text reads per input byte. The process's own reading of the text for line numbers isn't in that count.

mod report;

use std::path::PathBuf;

struct Options {
    erk: Option<PathBuf>,
    input: PathBuf,
    rounds: usize,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Options, String> {
    let (mut erk, mut input, mut rounds, mut report) = (None, None, 5, None);
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--erk" => erk = Some(PathBuf::from(value)),
            "--input" => input = Some(PathBuf::from(value)),
            "--rounds" => rounds = value.parse().map_err(|_| format!("bad number for {flag}: {value}"))?,
            "--report" => report = Some(PathBuf::from(value)),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if rounds == 0 {
        return Err("--rounds must be at least 1".to_owned());
    }
    Ok(Options { erk, input: input.ok_or("--input is missing")?, rounds, report })
}

/// The number of lines of the input, each of which holds one finding.
fn read(options: &Options) -> Result<(Vec<u8>, usize), String> {
    let input = std::fs::read(&options.input).map_err(|err| format!("{}: {err}", options.input.display()))?;
    let lines = input.split(|&byte| byte == b'\n').count().saturating_sub(1);
    if lines == 0 {
        return Err("the input has no line".to_owned());
    }
    Ok((input, lines))
}

#[cfg(feature = "work-count")]
fn run() -> Result<(), String> {
    let options = parse_args()?;
    let (input, findings) = read(&options)?;
    let path = options.report.as_deref().ok_or("--report is missing: a build with work-count only counts")?;
    if options.erk.is_some() || options.rounds == 0 {
        return Err("a build with work-count starts no erk".to_owned());
    }
    report::add_count(path, &format!("erk scan, {findings} findings"), input.len(), || {
        let scan = erk_scan::Scanner::default().scan(&input).map_err(|err| format!("scan: {err}"))?;
        let found = scan.report.findings().len();
        if found == findings { Ok(()) } else { Err(format!("expected {findings} findings, found {found}")) }
    })
}

#[cfg(not(feature = "work-count"))]
#[expect(clippy::disallowed_methods, reason = "the benchmark times a process of its own")]
fn timed(erk: &std::path::Path, input: &std::path::Path, findings: usize) -> Result<std::time::Duration, String> {
    let mut command = std::process::Command::new(erk);
    // No store of known secrets: the machine's own would be read and matched.
    command.arg("scan").arg(input).env("XDG_DATA_HOME", "/nonexistent").stdin(std::process::Stdio::null());
    let started = std::time::Instant::now();
    let out = command.output().map_err(|err| format!("{}: {err}", erk.display()))?;
    let elapsed = started.elapsed();
    let lines = out.stdout.split(|&byte| byte == b'\n').count().saturating_sub(1);
    if out.status.code() != Some(1) || lines != findings {
        return Err(format!("erk scan: {}, {lines} lines for {findings} findings", out.status));
    }
    Ok(elapsed)
}

#[cfg(not(feature = "work-count"))]
fn run() -> Result<(), String> {
    let options = parse_args()?;
    let (input, findings) = read(&options)?;
    let erk = options.erk.as_deref().ok_or("--erk is missing")?;
    timed(erk, &options.input, findings)?;
    let mut durations = Vec::with_capacity(options.rounds);
    for _ in 0..options.rounds {
        durations.push(timed(erk, &options.input, findings)?);
    }
    durations.sort();
    let median = durations.get(durations.len() / 2).copied().unwrap_or_default().as_secs_f64();
    if median <= 0.0 {
        return Err("the clock did not move".to_owned());
    }
    let speed = input.len() as f64 / 1_048_576.0 / median;
    println!(
        "findings_bench findings={findings} rounds={} scanned_bytes={} median_ms={:.1} median_mib_per_second={speed:.1} ok",
        options.rounds,
        input.len(),
        median * 1000.0,
    );
    if let Some(path) = &options.report {
        report::add_speed(path, &format!("erk scan, {findings} findings"), speed)?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("findings_bench: {error}");
        std::process::exit(2);
    }
}
