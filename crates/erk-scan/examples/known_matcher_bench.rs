//! Reproducible throughput benchmark for the known-secret matcher.
//!
//! Builds a deterministic key, `--entries` enrolled secrets, and an input of `--mib` MiB made
//! from a deterministic 1 MiB pseudo-random block (repeated `--mib` times). With `--secrets N`,
//! the first `N` enrolled secrets are planted at spread positions in the block, so each appears
//! once per MiB; with `--secrets 0` the input holds no known secret. It warms one scan, then
//! times `--rounds` scans, checks every hit count and range, and prints the median and range in
//! MiB/s (medians of at least 3 runs are the documented convention).
//!
//! `--report FILE` adds the result to a perf-report file: the median, or, built with the feature
//! `work-count`, the bytes read per input byte.

mod report;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use erk_scan::{Entry, KEY_LEN, Key, Matcher, WINDOW_LEN, enroll};

const KEY_BYTES: [u8; KEY_LEN] =
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = u8::try_from(self.next() >> 56).unwrap_or(0);
        }
    }
}

struct Options {
    entries: usize,
    mib: usize,
    secrets: usize,
    rounds: usize,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Options, String> {
    let mut options = Options { entries: 1000, mib: 16, secrets: 0, rounds: 5, report: None };
    let mut args = std::env::args().skip(1);
    while let Some(flag) = args.next() {
        let value = args.next().ok_or_else(|| format!("missing value for {flag}"))?;
        if flag == "--report" {
            options.report = Some(PathBuf::from(value));
            continue;
        }
        let number = value.parse::<usize>().map_err(|_| format!("bad number for {flag}: {value}"))?;
        match flag.as_str() {
            "--entries" => options.entries = number,
            "--mib" => options.mib = number,
            "--secrets" => options.secrets = number,
            "--rounds" => options.rounds = number,
            other => return Err(format!("unknown flag {other}")),
        }
    }
    if options.mib == 0 {
        return Err("--mib must be at least 1".to_owned());
    }
    if options.rounds == 0 {
        return Err("--rounds must be at least 1".to_owned());
    }
    if options.secrets > options.entries {
        return Err("--secrets must not exceed --entries".to_owned());
    }
    Ok(options)
}

fn rate(bytes: usize, elapsed: Duration) -> f64 {
    let seconds = elapsed.as_secs_f64();
    if seconds <= 0.0 {
        return 0.0;
    }
    let mib = bytes as f64 / 1_048_576.0;
    mib / seconds
}

#[expect(clippy::disallowed_methods, reason = "the benchmark measures scan wall time")]
fn run() -> Result<(), String> {
    let options = parse_args()?;
    let key = Key::from_bytes(KEY_BYTES);
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut entries: Vec<Entry> = Vec::with_capacity(options.entries);
    let mut secrets: Vec<Vec<u8>> = Vec::with_capacity(options.entries);
    for index in 0..options.entries {
        let extra = index.checked_rem(41).unwrap_or(0);
        let len = 24usize.checked_add(extra).unwrap_or(24);
        let mut secret = vec![0u8; len];
        rng.fill(&mut secret);
        let label = format!("entry-{index}");
        let entry = enroll(&key, &label, &secret).map_err(|err| format!("enroll {label}: {err}"))?;
        entries.push(entry);
        secrets.push(secret);
    }
    let matcher = Matcher::new(&key, &entries).map_err(|err| format!("matcher: {err}"))?;

    let block_len = 1usize << 20;
    let mut block = vec![0u8; block_len];
    rng.fill(&mut block);
    if options.secrets > block_len.checked_div(128).unwrap_or(0) {
        return Err("--secrets is too many to spread across the 1 MiB block".to_owned());
    }
    let inserted = options.secrets.min(secrets.len());
    for index in 0..inserted {
        let slot = index.checked_add(1).unwrap_or(1);
        let count = inserted.checked_add(1).unwrap_or(inserted);
        let at = block_len.checked_mul(slot).and_then(|n| n.checked_div(count)).unwrap_or(0);
        let Some(secret) = secrets.get(index) else { continue };
        let Some(end) = at.checked_add(secret.len()) else { continue };
        let Some(destination) = block.get_mut(at..end) else { continue };
        destination.copy_from_slice(secret);
    }
    let Some(total_len) = block_len.checked_mul(options.mib) else {
        return Err("input size overflows usize".to_owned());
    };
    let mut input = Vec::with_capacity(total_len);
    for _ in 0..options.mib {
        input.extend_from_slice(&block);
    }
    let expected_hits = inserted.saturating_mul(options.mib);
    let verify = |hits: &[erk_scan::KnownHit]| -> Result<(), String> {
        if hits.len() != expected_hits {
            return Err(format!("expected {expected_hits} hits, found {}", hits.len()));
        }
        for hit in hits {
            if hit.range.start >= hit.range.end || hit.range.end > input.len() || hit.range.end.saturating_sub(hit.range.start) < WINDOW_LEN
            {
                return Err(format!("invalid hit range {:?}", hit.range));
            }
        }
        Ok(())
    };

    verify(&matcher.find(&input))?;
    let name = format!("known secrets, {} entries, {} MiB with {inserted} per MiB", options.entries, options.mib);
    #[cfg(feature = "work-count")]
    if let Some(path) = &options.report {
        return report::add_count(path, &name, input.len(), || verify(&matcher.find(&input)));
    }
    let mut durations: Vec<Duration> = Vec::with_capacity(options.rounds);
    for _ in 0..options.rounds {
        let started = Instant::now();
        let hits = matcher.find(&input);
        let elapsed = started.elapsed();
        verify(&hits)?;
        durations.push(elapsed);
    }
    durations.sort();
    let median = durations.get(durations.len().checked_div(2).unwrap_or(0)).copied().unwrap_or_default();
    let fastest = durations.first().copied().unwrap_or_default();
    let slowest = durations.last().copied().unwrap_or_default();
    println!(
        "known_matcher_bench entries={} mib={} secrets={} rounds={} scanned_bytes={} hits_per_round={} median_mib_per_second={:.1} range_mib_per_second={:.1}-{:.1} ok",
        options.entries,
        options.mib,
        inserted,
        options.rounds,
        input.len(),
        expected_hits,
        rate(input.len(), median),
        rate(input.len(), slowest),
        rate(input.len(), fastest),
    );
    #[cfg(not(feature = "work-count"))]
    if let Some(path) = &options.report {
        report::add_speed(path, &name, rate(input.len(), median))?;
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("known_matcher_bench: {error}");
        std::process::exit(2);
    }
}
