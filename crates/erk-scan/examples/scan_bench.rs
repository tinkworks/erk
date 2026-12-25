//! Reproducible throughput benchmark for whole-input and streaming scans.
//!
//! Builds a deterministic input of `--mib` MiB of ordinary prose (words from a small fixed
//! vocabulary, one line per ~72 characters) with four runtime-generated provider-key tokens
//! planted on separate lines, spread across the input. It warms one scan, then times
//! `--rounds` scans, verifies the findings and redacted bytes, and prints the median and range in
//! MiB/s (medians of at least 3 runs are the documented convention).
//!
//! `--mode whole` times `Scanner::scan` over the whole input.
//!
//! `--mode detectors` times each detector of a whole-input scan and prints where the time went.
//!
//! `--mode stream` times `Scanner::stream` fed in `--chunk`-byte pieces plus `finish`, hashing each
//! emitted piece so the whole redacted output is never held in memory. These two modes use the same
//! scanner: the whole-input scan gives the reference finding count and SHA-256 of the redacted
//! output (kept only as a digest), and every streaming round must reproduce that digest and length
//! byte for byte.
//!
//! `--report FILE` adds the result to a perf-report file: the median, or, built with the feature
//! `work-count`, the bytes read per input byte.

mod report;

use std::ops::Range;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use erk_scan::{Detector, Hits, Kind, Scan, Scanner, builtin};
use ring::digest::{Context, SHA256, digest};

const PLANTED_SECRETS: usize = 4;
const SECRET_PREFIX: &[u8] = b"ghp_";
const SECRET_LEN: usize = 36;
const SECRET_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const WORDS: &[&str] = &[
    "the", "quick", "brown", "fox", "jumps", "over", "lazy", "dog", "a", "line", "of", "ordinary", "text", "for", "scanning", "streams",
    "with", "stable", "output", "and", "bounded", "memory", "when", "input", "arrives", "in", "small", "chunks", "the", "result",
    "matches", "whole", "bytes", "every", "time",
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn byte(&mut self, bound: usize) -> usize {
        let upper = u64::try_from(bound).unwrap_or(1).max(1);
        usize::try_from(self.next() % upper).unwrap_or(0)
    }
}

enum Mode {
    Whole,
    Stream,
    Detectors,
}

struct Options {
    mode: Mode,
    mib: usize,
    rounds: usize,
    chunk: usize,
    report: Option<std::path::PathBuf>,
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options { mode: Mode::Whole, mib: 16, rounds: 5, chunk: 4096, report: None };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--mode" => {
                options.mode = match value.as_str() {
                    "whole" => Mode::Whole,
                    "stream" => Mode::Stream,
                    "detectors" => Mode::Detectors,
                    other => return Err(format!("unknown mode {other} (expected whole, stream or detectors)")),
                };
            }
            "--mib" | "--rounds" | "--chunk" => {
                let number = value.parse::<usize>().map_err(|_| format!("bad number for {flag}: {value}"))?;
                match flag.as_str() {
                    "--mib" => options.mib = number,
                    "--rounds" => options.rounds = number,
                    _ => options.chunk = number,
                }
            }
            "--report" => options.report = Some(value.into()),
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if options.mib == 0 {
        return Err("--mib must be at least 1".to_owned());
    }
    if options.rounds == 0 {
        return Err("--rounds must be at least 1".to_owned());
    }
    if options.chunk == 0 {
        return Err("--chunk must be at least 1".to_owned());
    }
    Ok(options)
}

struct Planted {
    range: Range<usize>,
    secret: Vec<u8>,
}

/// A deterministic `mib`-MiB prose input with `PLANTED_SECRETS` generated tokens planted at line
/// starts, spread across the input. Returns the input and each token's range and bytes.
fn build_input(mib: usize) -> Result<(Vec<u8>, Vec<Planted>), String> {
    let total_len = 1_048_576usize.checked_mul(mib).ok_or_else(|| "input size overflows usize".to_owned())?;
    let mut input = Vec::with_capacity(total_len);
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    let mut chars_in_line = 0usize;
    while input.len() < total_len {
        let word = WORDS.get(rng.byte(WORDS.len())).copied().unwrap_or("the");
        if input.len().saturating_add(word.len()).saturating_add(1) > total_len {
            input.resize(total_len, b' ');
            break;
        }
        if chars_in_line > 0 && chars_in_line.saturating_add(word.len()) > 72 {
            input.push(b'\n');
            chars_in_line = 0;
        } else if chars_in_line > 0 {
            input.push(b' ');
            chars_in_line = chars_in_line.saturating_add(1);
        }
        input.extend_from_slice(word.as_bytes());
        chars_in_line = chars_in_line.saturating_add(word.len());
    }
    if input.len() != total_len {
        return Err("input builder overshot its length".to_owned());
    }

    let mut planted = Vec::with_capacity(PLANTED_SECRETS);
    let mut cursor = 0usize;
    for index in 0..PLANTED_SECRETS {
        let slot = index.saturating_add(1);
        let count = PLANTED_SECRETS.saturating_add(1);
        let target =
            total_len.checked_mul(slot).and_then(|n| n.checked_div(count)).ok_or_else(|| "planted position overflows".to_owned())?;
        let search_from = target.max(cursor);
        let at = input
            .get(search_from..)
            .and_then(|rest| rest.iter().position(|byte| *byte == b'\n'))
            .map(|offset| search_from.saturating_add(offset).saturating_add(1))
            .ok_or_else(|| "no line start after the planted position".to_owned())?;
        let mut secret = Vec::with_capacity(SECRET_PREFIX.len().saturating_add(SECRET_LEN));
        secret.extend_from_slice(SECRET_PREFIX);
        for _ in 0..SECRET_LEN {
            let byte =
                SECRET_ALPHABET.get(rng.byte(SECRET_ALPHABET.len())).copied().ok_or_else(|| "secret alphabet is empty".to_owned())?;
            secret.push(byte);
        }
        let end = at.checked_add(secret.len()).ok_or_else(|| "planted end overflows".to_owned())?;
        let after = end.checked_add(1).ok_or_else(|| "planted line end overflows".to_owned())?;
        if at >= total_len || after > total_len {
            return Err("input is too small for the planted secrets".to_owned());
        }
        let Some(destination) = input.get_mut(at..end) else {
            return Err("planted range is out of bounds".to_owned());
        };
        destination.copy_from_slice(&secret);
        if let Some(newline) = input.get_mut(end) {
            *newline = b'\n';
        }
        cursor = after;
        planted.push(Planted { range: at..end, secret });
    }
    Ok((input, planted))
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    digest(&SHA256, bytes).as_ref().to_vec()
}

struct Reference {
    len: usize,
    digest: Vec<u8>,
}

fn verify_scan(scan: &Scan, input: &[u8], planted: &[Planted]) -> Result<Reference, String> {
    let findings = scan.report.findings();
    if findings.len() != planted.len() {
        return Err(format!("expected {} findings, found {}", planted.len(), findings.len()));
    }
    for (finding, planted) in findings.iter().zip(planted) {
        if finding.range() != planted.range {
            return Err(format!("finding at {:?}, expected {:?}", finding.range(), planted.range));
        }
    }
    for planted in planted {
        let secret = planted.secret.as_slice();
        if scan.redacted.windows(secret.len()).any(|window| window == secret) {
            return Err("redacted output still holds a planted secret".to_owned());
        }
    }
    if scan.redacted == input {
        return Err("redacted output equals the input".to_owned());
    }
    Ok(Reference { len: scan.redacted.len(), digest: sha256(&scan.redacted) })
}

#[expect(clippy::disallowed_methods, reason = "the benchmark measures scan wall time")]
fn timed_whole(scanner: &Scanner, input: &[u8]) -> Result<(Duration, Scan), String> {
    let started = Instant::now();
    let scan = scanner.scan(input).map_err(|err| format!("whole scan: {err}"))?;
    let elapsed = started.elapsed();
    Ok((elapsed, scan))
}

#[expect(clippy::disallowed_methods, reason = "the benchmark measures scan wall time")]
fn timed_stream(scanner: &Scanner, input: &[u8], chunk: usize) -> Result<(Duration, Reference), String> {
    let started = Instant::now();
    let mut stream = scanner.stream();
    let mut hasher = Context::new(&SHA256);
    let mut len = 0usize;
    for piece in input.chunks(chunk) {
        let emitted = stream.feed(piece).map_err(|err| format!("stream feed: {err}"))?;
        len = len.saturating_add(emitted.len());
        hasher.update(&emitted);
    }
    let tail = stream.finish().map_err(|err| format!("stream finish: {err}"))?;
    len = len.saturating_add(tail.len());
    hasher.update(&tail);
    let elapsed = started.elapsed();
    Ok((elapsed, Reference { len, digest: hasher.finish().as_ref().to_vec() }))
}

fn rate(bytes: usize, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        return 0.0;
    }
    let mib = bytes as f64 / 1_048_576.0;
    mib / seconds
}

fn summarize(bytes: usize, mut durations: Vec<Duration>) -> Result<(f64, f64, f64), String> {
    if durations.is_empty() {
        return Err("no timed rounds".to_owned());
    }
    durations.sort();
    let median = durations.get(durations.len().checked_div(2).unwrap_or(0)).copied().unwrap_or_default();
    let fastest = durations.first().copied().unwrap_or_default();
    let slowest = durations.last().copied().unwrap_or_default();
    Ok((rate(bytes, median), rate(bytes, slowest), rate(bytes, fastest)))
}

/// A built-in detector that adds the time each `detect` takes to a counter.
struct Timed {
    inner: Box<dyn Detector>,
    nanos: Arc<AtomicU64>,
}

impl Detector for Timed {
    fn kind(&self) -> Kind {
        self.inner.kind()
    }

    #[expect(clippy::disallowed_methods, reason = "the benchmark measures detector wall time")]
    fn detect(&self, input: &[u8], hits: &mut Hits) {
        let started = Instant::now();
        self.inner.detect(input, hits);
        self.nanos.fetch_add(u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX), Ordering::Relaxed);
    }

    fn shortest_text(&self) -> usize {
        self.inner.shortest_text()
    }
}

/// Prints how long each detector takes of a whole-input scan, all its passes: the median of the
/// rounds, slowest first, then what is left (merging, redaction, the search for placeholders).
/// Work the detectors share counts for the first that asks for it.
fn profile(options: &Options, input: &[u8], planted: &[Planted]) -> Result<(), String> {
    let mut clocks: Vec<(Kind, Arc<AtomicU64>, Vec<Duration>)> = Vec::new();
    let detectors = builtin()
        .into_iter()
        .map(|inner| {
            let nanos = Arc::new(AtomicU64::new(0));
            clocks.push((inner.kind(), Arc::clone(&nanos), Vec::new()));
            Box::new(Timed { inner, nanos }) as Box<dyn Detector>
        })
        .collect();
    let scanner = Scanner::new(detectors);
    verify_scan(&scanner.scan(input).map_err(|err| format!("warmup scan: {err}"))?, input, planted)?;
    let (mut totals, mut rest) = (Vec::new(), Vec::new());
    for _ in 0..options.rounds {
        for (_, nanos, _) in &clocks {
            nanos.store(0, Ordering::Relaxed);
        }
        let (elapsed, scan) = timed_whole(&scanner, input)?;
        verify_scan(&scan, input, planted)?;
        let mut left = elapsed;
        for (_, nanos, times) in &mut clocks {
            let time = Duration::from_nanos(nanos.load(Ordering::Relaxed));
            left = left.saturating_sub(time);
            times.push(time);
        }
        totals.push(elapsed);
        rest.push(left);
    }
    let median = |mut times: Vec<Duration>| {
        times.sort();
        times.get(times.len().checked_div(2).unwrap_or(0)).copied().unwrap_or_default().as_secs_f64() * 1000.0
    };
    let total = median(totals);
    let mut rows: Vec<(&str, f64)> = clocks.into_iter().map(|(kind, _, times)| (kind.name(), median(times))).collect();
    rows.sort_by(|a, b| b.1.total_cmp(&a.1));
    rows.push(("(outside the detectors)", median(rest)));
    for (name, ms) in rows {
        println!("{name:<28} {ms:>9.1} ms {:>5.1}%", ms / total * 100.0);
    }
    println!("scan_bench mode=detectors mib={} rounds={} median_ms={total:.1} ok", options.mib, options.rounds);
    Ok(())
}

fn run() -> Result<(), String> {
    let options = parse_args()?;
    let (input, planted) = build_input(options.mib)?;
    if matches!(options.mode, Mode::Detectors) {
        return profile(&options, &input, &planted);
    }
    let scanner = Scanner::default();

    let warmup = scanner.scan(&input).map_err(|err| format!("warmup scan: {err}"))?;
    let reference = verify_scan(&warmup, &input, &planted)?;
    drop(warmup);

    let streams = matches!(options.mode, Mode::Stream);
    let name = if streams {
        format!("scan stream, {} MiB in {}-byte chunks", options.mib, options.chunk)
    } else {
        format!("scan whole, {} MiB", options.mib)
    };
    #[cfg(feature = "work-count")]
    if let Some(path) = &options.report {
        return report::add_count(path, &name, input.len(), || {
            if streams { timed_stream(&scanner, &input, options.chunk).map(drop) } else { timed_whole(&scanner, &input).map(drop) }
        });
    }

    let mut durations = Vec::with_capacity(options.rounds);
    match options.mode {
        Mode::Whole => {
            for _ in 0..options.rounds {
                let (elapsed, scan) = timed_whole(&scanner, &input)?;
                let round = verify_scan(&scan, &input, &planted)?;
                if round.len != reference.len || round.digest != reference.digest {
                    return Err("whole-input redacted output changed between rounds".to_owned());
                }
                durations.push(elapsed);
            }
        }
        Mode::Stream => {
            let (_, warm) = timed_stream(&scanner, &input, options.chunk)?;
            if warm.len != reference.len || warm.digest != reference.digest {
                return Err("streaming redacted output differs from whole-input scan".to_owned());
            }
            for _ in 0..options.rounds {
                let (elapsed, round) = timed_stream(&scanner, &input, options.chunk)?;
                if round.len != reference.len || round.digest != reference.digest {
                    return Err("streaming redacted output differs from whole-input scan".to_owned());
                }
                durations.push(elapsed);
            }
        }
        Mode::Detectors => {}
    }
    let (median, slowest, fastest) = summarize(input.len(), durations)?;
    let mode = match options.mode {
        Mode::Whole => "whole",
        Mode::Stream => "stream",
        Mode::Detectors => "detectors",
    };
    let chunk = match options.mode {
        Mode::Whole | Mode::Detectors => String::new(),
        Mode::Stream => format!(" chunk={}", options.chunk),
    };
    println!(
        "scan_bench mode={mode} mib={} rounds={}{chunk} scanned_bytes={} findings={} redacted_bytes={} median_mib_per_second={median:.1} range_mib_per_second={slowest:.1}-{fastest:.1} ok",
        options.mib,
        options.rounds,
        input.len(),
        planted.len(),
        reference.len,
    );
    #[cfg(not(feature = "work-count"))]
    if let Some(path) = &options.report {
        report::add_speed(path, &name, median)?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("scan_bench: {error}");
        std::process::exit(2);
    }
}
