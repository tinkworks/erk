//! Reproducible throughput benchmark for whole-input and streaming scans.
//!
//! Builds a deterministic input of `--mib` MiB of ordinary text with four runtime-generated
//! provider-key tokens planted on separate lines, spread across the input. `--text` says which:
//! `prose` (the default: words from a small fixed vocabulary, one line per ~72 characters), `log`
//! (timestamps, UUIDs, paths and `key=value` fields), `transcript` (JSON Lines whose strings hold
//! escaped code) or `diff` (hunks of code). `--text keys` is a token on every line instead, `--keys`
//! of them and no `--mib`, for the cost of a finding; `--write FILE` writes the input there and scans
//! nothing, for timing the CLI on it. It warms one scan, then times
//! `--rounds` scans, verifies the findings and redacted bytes, and prints the median and range in
//! MiB/s (medians of at least 3 runs are the documented convention).
//!
//! `--mode whole` times `Scanner::scan` over the whole input.
//!
//! `--mode detectors` times a scan with each detector alone, and prints the milliseconds of each, the
//! slowest first. A detector alone still pays for the walk all of them share, so these don't add up.
//!
//! `--mode stream` times `Scanner::stream` fed in `--chunk`-byte pieces plus `finish`, hashing each
//! emitted piece so the whole redacted output is never held in memory. Both modes use the same
//! scanner: the whole-input scan gives the reference finding count and SHA-256 of the redacted
//! output (kept only as a digest), and every streaming round must reproduce that digest and length
//! byte for byte.

use std::collections::HashSet;
use std::ops::Range;
use std::time::{Duration, Instant};

use erk_scan::{Scan, Scanner};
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

#[derive(Clone, Copy)]
enum Text {
    Prose,
    Log,
    Transcript,
    Diff,
    Keys,
}

impl Text {
    fn name(self) -> &'static str {
        match self {
            Self::Prose => "prose",
            Self::Log => "log",
            Self::Transcript => "transcript",
            Self::Diff => "diff",
            Self::Keys => "keys",
        }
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
    text: Text,
    keys: usize,
    write: Option<String>,
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options { mode: Mode::Whole, mib: 16, rounds: 5, chunk: 4096, text: Text::Prose, keys: 8000, write: None };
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
            "--text" => {
                let all = [Text::Prose, Text::Log, Text::Transcript, Text::Diff, Text::Keys];
                options.text = all.into_iter().find(|text| text.name() == value).ok_or_else(|| format!("unknown text {value}"))?;
            }
            "--write" => options.write = Some(value),
            "--mib" | "--rounds" | "--chunk" | "--keys" => {
                let number = value.parse::<usize>().map_err(|_| format!("bad number for {flag}: {value}"))?;
                match flag.as_str() {
                    "--mib" => options.mib = number,
                    "--rounds" => options.rounds = number,
                    "--keys" => options.keys = number,
                    _ => options.chunk = number,
                }
            }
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

/// `total_len` bytes of prose, the last few blank.
fn prose(total_len: usize, rng: &mut Rng) -> Result<Vec<u8>, String> {
    let mut input = Vec::with_capacity(total_len);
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
    Ok(input)
}

fn hex(rng: &mut Rng, len: usize) -> String {
    (0..len).map(|_| char::from_digit(u32::try_from(rng.byte(16)).unwrap_or(0), 16).unwrap_or('0')).collect()
}

fn uuid(rng: &mut Rng) -> String {
    [8, 4, 4, 4, 12].map(|len| hex(rng, len)).join("-")
}

fn words(rng: &mut Rng, count: usize) -> String {
    let words: Vec<&str> = (0..count).map(|_| WORDS.get(rng.byte(WORDS.len())).copied().unwrap_or("the")).collect();
    words.join(" ")
}

/// One line of `text`, with its line end.
fn line(text: Text, rng: &mut Rng) -> String {
    match text {
        Text::Prose | Text::Keys => format!("{}\n", words(rng, 13)),
        Text::Log => format!(
            "2026-12-{:02}T{:02}:{:02}:{:02}.{:06}Z  INFO request{{id={} method=GET path=/api/v1/items/{}}}: server::http: status=200 latency_ms={} {}\n",
            rng.byte(28).saturating_add(1),
            rng.byte(24),
            rng.byte(60),
            rng.byte(60),
            rng.byte(1_000_000),
            uuid(rng),
            rng.byte(100_000),
            rng.byte(900),
            words(rng, 4),
        ),
        Text::Transcript => format!(
            "{{\"type\":\"assistant\",\"uuid\":\"{}\",\"message\":{{\"role\":\"assistant\",\"content\":[{{\"type\":\"text\",\"text\":\"{}\\n\\tfn main() {{\\n\\t\\tprintln!(\\\"{{}}\\\", items.len());\\n\\t}}\\n\"}}],\"usage\":{{\"input_tokens\":{},\"output_tokens\":{}}}}}}}\n",
            uuid(rng),
            words(rng, 30),
            rng.byte(10_000),
            rng.byte(1000),
        ),
        Text::Diff => {
            let (at, name) = (rng.byte(900), words(rng, 2).replace(' ', "_"));
            format!(
                "@@ -{at},4 +{at},5 @@ impl Reader {{\n     fn {name}(&self, input: &[u8]) -> Option<usize> {{\n-        let start = self.{name}.get(at)?;\n+        // {}\n+        let start = self.{name}.get(at.saturating_add({}))?;\n         Some(start)\n",
                words(rng, 9),
                rng.byte(64),
            )
        }
    }
}

fn token(rng: &mut Rng) -> Result<Vec<u8>, String> {
    let mut secret = SECRET_PREFIX.to_vec();
    for _ in 0..SECRET_LEN {
        let byte = SECRET_ALPHABET.get(rng.byte(SECRET_ALPHABET.len())).copied().ok_or_else(|| "secret alphabet is empty".to_owned())?;
        secret.push(byte);
    }
    Ok(secret)
}

/// `count` lines of `token ` and a generated token.
fn build_keys(count: usize) -> Result<(Vec<u8>, Vec<Planted>), String> {
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    let (mut input, mut planted) = (Vec::new(), Vec::new());
    for _ in 0..count {
        input.extend_from_slice(b"token ");
        let start = input.len();
        let secret = token(&mut rng)?;
        input.extend_from_slice(&secret);
        planted.push(Planted { range: start..input.len(), secret });
        input.push(b'\n');
    }
    Ok((input, planted))
}

/// A deterministic `mib`-MiB input of `text` with `PLANTED_SECRETS` generated tokens planted at line
/// starts, spread across the input. Returns the input and each token's range and bytes.
fn build_input(text: Text, mib: usize) -> Result<(Vec<u8>, Vec<Planted>), String> {
    let total_len = 1_048_576usize.checked_mul(mib).ok_or_else(|| "input size overflows usize".to_owned())?;
    let mut rng = Rng(0x243f_6a88_85a3_08d3);
    let mut input = if matches!(text, Text::Prose) {
        prose(total_len, &mut rng)?
    } else {
        let mut input = Vec::with_capacity(total_len);
        loop {
            let line = line(text, &mut rng);
            if input.len().saturating_add(line.len()) > total_len {
                break;
            }
            input.extend_from_slice(line.as_bytes());
        }
        input.resize(total_len, b' ');
        input
    };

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
        let secret = token(&mut rng)?;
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
    // One look at the output however many secrets there are: all of them have one length and prefix.
    let secrets: HashSet<&[u8]> = planted.iter().map(|planted| planted.secret.as_slice()).collect();
    let len = SECRET_PREFIX.len().saturating_add(SECRET_LEN);
    if scan.redacted.windows(len).any(|window| window.starts_with(SECRET_PREFIX) && secrets.contains(window)) {
        return Err("redacted output still holds a planted secret".to_owned());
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

/// Prints the median time of a scan with each detector alone.
fn each_detector(input: &[u8], rounds: usize) -> Result<(), String> {
    let mut times = Vec::new();
    for detector in erk_scan::builtin() {
        let kind = detector.kind();
        let scanner = Scanner::new(vec![detector]);
        let mut durations = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            durations.push(timed_whole(&scanner, input)?.0);
        }
        durations.sort();
        times.push((durations.get(rounds.checked_div(2).unwrap_or(0)).copied().unwrap_or_default(), kind));
    }
    times.sort_by_key(|&(time, _)| std::cmp::Reverse(time));
    for (time, kind) in times {
        println!("{:>8.1} ms {kind}", time.as_secs_f64() * 1000.0);
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let options = parse_args()?;
    let (input, planted) = match options.text {
        Text::Keys => build_keys(options.keys)?,
        text => build_input(text, options.mib)?,
    };
    if let Some(path) = &options.write {
        return std::fs::write(path, &input).map_err(|err| format!("{path}: {err}"));
    }
    let scanner = Scanner::default();

    let warmup = scanner.scan(&input).map_err(|err| format!("warmup scan: {err}"))?;
    let reference = verify_scan(&warmup, &input, &planted)?;
    drop(warmup);

    let mut durations = Vec::with_capacity(options.rounds);
    match options.mode {
        Mode::Detectors => return each_detector(&input, options.rounds),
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
    }
    let (median, slowest, fastest) = summarize(input.len(), durations)?;
    let (mode, chunk) = match options.mode {
        Mode::Stream => ("stream", format!(" chunk={}", options.chunk)),
        Mode::Whole | Mode::Detectors => ("whole", String::new()),
    };
    println!(
        "scan_bench mode={mode} text={} mib={:.1} rounds={}{chunk} scanned_bytes={} findings={} redacted_bytes={} median_mib_per_second={median:.1} range_mib_per_second={slowest:.1}-{fastest:.1} ok",
        options.text.name(),
        input.len() as f64 / 1_048_576.0,
        options.rounds,
        input.len(),
        planted.len(),
        reference.len,
    );
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("scan_bench: {error}");
        std::process::exit(2);
    }
}
