//! Streaming redaction with a bounded carry buffer.
//!
//! A [`StreamScanner`] borrows a [`Scanner`], accepts input in chunks, and emits the same redacted
//! bytes a whole-input scan would produce, while holding at most [`STREAM_CARRY_BYTES`] input
//! bytes. It reuses the scanner's detectors, limits and digest key, so placeholders match a
//! whole-input scan byte for byte.
//!
//! # Carry protocol
//!
//! Every built-in detector has a bounded single-pass match span and bounded lookaround once the
//! context and entropy caps are applied: the longest single detector span is `MAX_DETECTOR_SPAN`
//! (a private key block, quoted value, line value, URL password, header value, block scalar or
//! base64 PEM token; all capped at `context::MAX_QUOTED` plus a label), and the longest lookbehind
//! and lookahead are `WINDOW_LEAD_BYTES` and `WINDOW_TRAIL_BYTES`. A known-secret hit is at most
//! [`crate::MAX_SECRET_LEN`] bytes and a JWT is at most three 4096-byte parts.
//!
//! Fixed-point redaction can merge overlapping hits and map a later-pass hit back over earlier
//! placeholders, widening a finding past one detector's span. `MAX_MATCH_SPAN` is the maximum
//! merged finding span a scan may report: two maximum detector spans bridged by a known-secret hit
//! of at most [`crate::MAX_SECRET_LEN`] bytes. A merge or fixed-point widening past
//! `MAX_MATCH_SPAN` fails the scan closed with [`ScanError::MergedFindingTooLarge`], so every
//! successful scan's findings fit in `MAX_MATCH_SPAN`, and `WINDOW_TRAIL_BYTES` covers one plus the
//! lookahead margin. The stream maps that scan error to [`ScanError::StreamCarryExceeded`].
//!
//! The scanner keeps the un-emitted input in `buf`, together with a lead of `WINDOW_LEAD_BYTES`
//! bytes already emitted as context for detectors that look behind a value (a key before its
//! value, a line start, a base64 PEM prefix). When the buffer is full it scans the whole window
//! with [`Scanner::scan`], which recomputes the fixed point for the window, and emits up to the
//! last position at least `WINDOW_TRAIL_BYTES` before the end, moved back to a finding boundary so
//! a finding is never split. Keeping that tail means bytes appended later cannot change a finding
//! or create one overlapping the emitted prefix, and the lead means a later-pass hit near the
//! start of the window still has its context. The tail is kept in input bytes, so redaction
//! shrinking a placeholder cannot shorten the context below a span. [`finish`](StreamScanner::finish)
//! scans the final buffer (including the lead) and flushes it without the trail margin.
//!
//! This is the chunk-carry protocol modeled in `docs/verification/StreamingCarry.tla`, with the
//! model's `MaxSecret` abstracting the longest detector span and `Carry` covering that span plus
//! lookaround.
//!
//! # Errors and limits
//!
//! [`Limits::max_input_bytes`](crate::Limits::max_input_bytes) applies to the total bytes fed:
//! the feed that would exceed it fails with [`ScanError::InputTooLarge`] and changes nothing.
//! [`Limits::max_hits`](crate::Limits::max_hits) counts hits across the stream; exceeding it fails
//! with [`ScanError::TooManyHits`], [`ScanError::InvalidHit`] and [`ScanError::Unsettled`] pass
//! through from the scanner. A custom [`Detector`](crate::Detector) must report hits and read
//! context within `MAX_MATCH_SPAN` and the carry window's bounds, like the built-ins do; a hit or
//! merged finding wider than `MAX_MATCH_SPAN`, or a full window that cannot free space because a
//! hit spans more than the un-emitted tail allows, fails closed with
//! [`ScanError::StreamCarryExceeded`] rather than dropping input or emitting a partial result.
//! Unlike [`Scanner::scan`], a stream cannot retract bytes already returned by an earlier `feed`
//! when a later `feed` or `finish` returns an error: stop on the first error and do not send the
//! output collected so far. Small inputs are scanned on each feed so an error surfaces on the feed
//! that carries it (the default built-in scanner under default limits is skipped there, since a
//! small input cannot fail for it); larger buffered inputs surface an error when the window is
//! scanned or on `finish`.

use crate::context;
use crate::error::ScanError;
use crate::report::Finding;
use crate::scan::Scanner;

/// The longest match span any built-in detector can report in one pass: a private key block is the
/// largest (`-----BEGIN <label>-----`, at most 64 KiB of body, and its optional footer), with a
/// little room for the other context and base64 PEM caps.
pub(crate) const MAX_DETECTOR_SPAN: usize = context::MAX_QUOTED.saturating_add(256);

/// The longest merged or fixed-point finding a scan may report: two maximum single-pass detector
/// spans bridged by one known-secret hit of at most [`crate::MAX_SECRET_LEN`] bytes. A wider merge
/// or fixed-point widening fails the scan closed with [`ScanError::MergedFindingTooLarge`], so
/// every successful scan's findings fit this bound and `WINDOW_TRAIL_BYTES` covers one.
pub(crate) const MAX_MATCH_SPAN: usize = MAX_DETECTOR_SPAN.saturating_mul(2).saturating_add(crate::MAX_SECRET_LEN);

/// The most bytes before a hit a detector reads to decide it: a key, separator, blanks, line start
/// or base64 PEM block cap.
pub(crate) const WINDOW_LEAD_BYTES: usize = context::MAX_QUOTED.saturating_add(4096);

/// The most bytes after a hit a detector reads to decide it: a line end, URL tail or value mask.
const WINDOW_LOOKAHEAD: usize = context::MAX_QUOTED.saturating_mul(2).saturating_add(4096);

/// The un-emitted tail kept after each emit: a future hit that could still be changed by bytes not
/// yet fed has to be at least its span plus its lookahead from the window's end.
pub(crate) const WINDOW_TRAIL_BYTES: usize = MAX_MATCH_SPAN.saturating_add(WINDOW_LOOKAHEAD);

/// The most input bytes a [`StreamScanner`] holds at once: enough for the lead, the trail margin
/// and a batch of new input to emit. It bounds [`StreamScanner::buffered_bytes`] independently of
/// the total input length and chunk sizes.
pub const STREAM_CARRY_BYTES: usize = 768 * 1024;

/// The largest input scanned on every feed so errors in a small stream surface promptly.
const EARLY_SCAN_BYTES: usize = 4096;

// The carry covers the longest merged finding and leaves room to emit after keeping the lead and
// the trail margin.
const _: () = assert!(MAX_DETECTOR_SPAN <= MAX_MATCH_SPAN);
const _: () = assert!(crate::MAX_SECRET_LEN <= MAX_MATCH_SPAN);
const _: () = assert!(MAX_MATCH_SPAN <= WINDOW_TRAIL_BYTES);
const _: () = assert!(WINDOW_TRAIL_BYTES <= STREAM_CARRY_BYTES);
const _: () = assert!(STREAM_CARRY_BYTES >= MAX_MATCH_SPAN + WINDOW_LOOKAHEAD);
const _: () = assert!(STREAM_CARRY_BYTES > WINDOW_LEAD_BYTES + WINDOW_TRAIL_BYTES);

impl Scanner {
    /// Creates a streaming redaction over this scanner.
    ///
    /// The stream borrows the scanner and uses the same detectors, limits and digest key, so a
    /// placeholder is the same as in a whole-input scan of the same bytes.
    #[must_use]
    pub fn stream(&self) -> StreamScanner<'_> {
        StreamScanner::new(self)
    }

    /// The carry bound for [`Scanner::stream`], also available as [`STREAM_CARRY_BYTES`].
    pub const STREAM_CARRY_BYTES: usize = STREAM_CARRY_BYTES;
}

/// Incremental redaction over a borrowed [`Scanner`]. See the module docs for the carry contract.
pub struct StreamScanner<'a> {
    scanner: &'a Scanner,
    /// Raw input bytes from `base_abs` to `fed_abs`: an already-emitted lead followed by the
    /// uncommitted window.
    buf: Vec<u8>,
    /// Absolute input offset of `buf[0]`.
    base_abs: usize,
    /// Total bytes fed so far; also the absolute offset just past `buf`.
    fed_abs: usize,
    /// Absolute input offset up to which redacted output has been returned.
    committed_abs: usize,
    /// Findings whose bytes were already emitted, for the cumulative hit limit.
    committed_findings: usize,
}

impl<'a> StreamScanner<'a> {
    /// Creates a streaming scanner borrowing `scanner`.
    #[must_use]
    pub fn new(scanner: &'a Scanner) -> Self {
        Self { scanner, buf: Vec::new(), base_abs: 0, fed_abs: 0, committed_abs: 0, committed_findings: 0 }
    }

    /// The carry bound: the maximum number of input bytes held internally.
    pub const STREAM_CARRY_BYTES: usize = STREAM_CARRY_BYTES;

    /// Feeds the next chunk and returns newly emitted redacted bytes (possibly empty).
    ///
    /// An empty chunk is a no-op. A chunk larger than the remaining buffer space is split into
    /// internal slices so [`buffered_bytes`](Self::buffered_bytes) stays within
    /// [`STREAM_CARRY_BYTES`] even for a very large chunk; the returned `Vec` holds all bytes
    /// emitted for the chunk. Fails with [`ScanError::InputTooLarge`] if the total bytes fed would
    /// exceed the scanner's input limit, and with [`ScanError::StreamCarryExceeded`] if a full
    /// buffer cannot emit safely because a detector's hit exceeds the carry window; on any error
    /// stop feeding and do not use the bytes returned by earlier feeds (see the module docs).
    pub fn feed(&mut self, chunk: &[u8]) -> Result<Vec<u8>, ScanError> {
        if chunk.is_empty() {
            return Ok(Vec::new());
        }
        let limit = self.scanner.limits().max_input_bytes;
        let total = self.fed_abs.saturating_add(chunk.len());
        if total > limit {
            return Err(ScanError::InputTooLarge { len: total, limit });
        }
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < chunk.len() {
            let room = STREAM_CARRY_BYTES.saturating_sub(self.buf.len());
            if room == 0 {
                let emitted = self.emit_ready(false)?;
                out.extend_from_slice(&emitted);
                if self.buf.len() >= STREAM_CARRY_BYTES {
                    return Err(ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES });
                }
                continue;
            }
            let take = room.min(chunk.len().saturating_sub(pos));
            let end = pos.saturating_add(take);
            let slice = chunk.get(pos..end).unwrap_or_default();
            self.buf.extend_from_slice(slice);
            self.fed_abs = self.fed_abs.saturating_add(slice.len());
            pos = end;
            if self.buf.len() >= STREAM_CARRY_BYTES {
                let emitted = self.emit_ready(false)?;
                out.extend_from_slice(&emitted);
                if self.buf.len() >= STREAM_CARRY_BYTES {
                    return Err(ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES });
                }
            } else if self.committed_abs == 0 && self.buf.len() <= EARLY_SCAN_BYTES && self.scanner.probes_small_streams() {
                // Scan small prefixes so an error in a small input is reported on the feed that
                // carries it rather than only on finish. The report is not emitted here.
                let _ = self.scan_window(&self.buf)?;
            }
        }
        Ok(out)
    }

    /// Flushes every remaining buffered byte, redacted, and finishes the stream.
    pub fn finish(mut self) -> Result<Vec<u8>, ScanError> {
        self.emit_ready(true)
    }

    /// The number of input bytes currently held internally: the un-emitted window plus the
    /// already-emitted lead kept as context, excluding bytes just returned as output. Never
    /// exceeds [`STREAM_CARRY_BYTES`].
    #[must_use]
    pub fn buffered_bytes(&self) -> usize {
        self.buf.len()
    }

    /// Scans a window, mapping a merged-finding span-cap failure to the stream carry error (a
    /// finding wider than `MAX_MATCH_SPAN` cannot fit the carry's trail margin).
    fn scan_window(&self, input: &[u8]) -> Result<crate::scan::Scan, ScanError> {
        match self.scanner.scan(input) {
            Ok(scan) => Ok(scan),
            Err(ScanError::MergedFindingTooLarge { .. }) => Err(ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES }),
            Err(err) => Err(err),
        }
    }

    /// Scans the buffered window and emits the safe prefix (or all of it when `finish` is set).
    fn emit_ready(&mut self, finish: bool) -> Result<Vec<u8>, ScanError> {
        if self.buf.is_empty() {
            return Ok(Vec::new());
        }
        let scan = self.scan_window(&self.buf)?;
        let findings = scan.report.findings();
        let local_committed = self.committed_abs.saturating_sub(self.base_abs);
        let mut candidate = if finish { self.buf.len() } else { self.buf.len().saturating_sub(WINDOW_TRAIL_BYTES) };
        if candidate <= local_committed {
            self.check_budget(findings, local_committed)?;
            return Ok(Vec::new());
        }
        // Never commit inside a finding: move back to its start. Findings are disjoint and sorted,
        // so moving back cannot land inside an earlier one.
        for finding in findings {
            let range = finding.range();
            if range.start < candidate && candidate < range.end {
                candidate = range.start;
            }
        }
        if candidate <= local_committed {
            self.check_budget(findings, local_committed)?;
            return Ok(Vec::new());
        }
        self.check_budget(findings, local_committed)?;
        let mut out = Vec::new();
        let mut cursor = local_committed;
        let mut newly_committed = 0usize;
        for finding in findings {
            let range = finding.range();
            if range.end <= local_committed {
                continue;
            }
            if range.start >= candidate {
                break;
            }
            if range.start < local_committed {
                // A finding straddling an earlier commit cannot be re-emitted; the trail margin
                // keeps it from happening. Leave the remaining bytes untouched rather than panic.
                continue;
            }
            out.extend_from_slice(self.buf.get(cursor..range.start).unwrap_or_default());
            out.extend_from_slice(finding.placeholder().as_str().as_bytes());
            cursor = range.end.max(cursor);
            newly_committed = newly_committed.saturating_add(1);
        }
        out.extend_from_slice(self.buf.get(cursor..candidate).unwrap_or_default());
        self.committed_findings = self.committed_findings.saturating_add(newly_committed);
        let commit_abs = self.base_abs.saturating_add(candidate);
        self.committed_abs = commit_abs;
        if !finish {
            let new_base = commit_abs.saturating_sub(WINDOW_LEAD_BYTES).max(self.base_abs);
            let drop = new_base.saturating_sub(self.base_abs).min(self.buf.len());
            if drop > 0 {
                self.buf.drain(..drop);
                self.base_abs = new_base;
            }
        }
        Ok(out)
    }

    /// Enforces the scanner's hit limit across committed and active findings.
    fn check_budget(&self, findings: &[Finding], local_committed: usize) -> Result<(), ScanError> {
        let limit = self.scanner.limits().max_hits;
        let active = findings.iter().filter(|finding| finding.range().end > local_committed).count();
        if self.committed_findings.saturating_add(active) > limit {
            return Err(ScanError::TooManyHits { limit });
        }
        Ok(())
    }
}

#[cfg(test)]
mod span;

#[cfg(test)]
mod splits;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::{Detector, Hits};
    use crate::known::{KEY_LEN, Key, Matcher, enroll};
    use crate::report::{Kind, KindName};
    use crate::scan::MAX_PASSES;
    use crate::{Limits, Scanner};

    const ALNUM: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
    const DIGITS: &[u8] = b"0123456789";

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn byte(&mut self, alphabet: &[u8]) -> u8 {
            let at = usize::try_from(self.next().checked_rem(alphabet.len() as u64).unwrap_or(0)).unwrap_or(0);
            alphabet.get(at).copied().unwrap_or(b'a')
        }
    }

    fn token(seed: u64, alphabet: &[u8], len: usize) -> String {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
        (0..len).map(|_| char::from(rng.byte(alphabet))).collect()
    }

    fn github_pat(seed: u64) -> String {
        format!("ghp_{}", token(seed, ALNUM, 36))
    }

    fn entropy_token(seed: u64) -> String {
        // A fixed character-class pattern with a safe uppercase at every fourth byte, so the
        // token is high entropy and contains no long literal from the source.
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).max(1));
        let bytes: Vec<u8> = (0..32usize)
            .map(|i| {
                let alphabet: &[u8] = match i.checked_rem(4).unwrap_or(0) {
                    0 => b"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
                    1 => DIGITS,
                    2 => LOWER,
                    _ => ALNUM,
                };
                rng.byte(alphabet)
            })
            .collect();
        String::from_utf8(bytes).unwrap_or_default()
    }

    fn stream_all(scanner: &Scanner, input: &[u8], chunks: &[usize]) -> Vec<u8> {
        let mut stream = scanner.stream();
        let mut out = Vec::new();
        let mut at = 0usize;
        for &size in chunks {
            let end = at.saturating_add(size).min(input.len());
            let slice = input.get(at..end).unwrap_or_default();
            out.extend_from_slice(&stream.feed(slice).expect("feeds"));
            assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
            at = end;
            if at >= input.len() {
                break;
            }
        }
        if at < input.len() {
            let slice = input.get(at..).unwrap_or_default();
            out.extend_from_slice(&stream.feed(slice).expect("feeds"));
        }
        out.extend_from_slice(&stream.finish().expect("finishes"));
        out
    }

    fn fixed_len_chunks(len: usize, size: usize) -> Vec<usize> {
        let mut sizes = Vec::new();
        let mut at = 0usize;
        while at < len {
            let take = size.min(len.saturating_sub(at));
            sizes.push(take);
            at = at.saturating_add(take);
        }
        sizes
    }

    fn corpus() -> Vec<Vec<u8>> {
        let pat1 = github_pat(1);
        let pat2 = github_pat(2);
        let entropy = entropy_token(3);
        vec![
            Vec::new(),
            b"hello world\n".to_vec(),
            b"nothing to see \xff\xfe here".to_vec(),
            format!("token: {pat1} password=hunter2x\n").into_bytes(),
            format!("DB_PASSWORD=hunter2x\nAuthorization: Bearer {pat2}\n").into_bytes(),
            format!("{{\"password\": \"hunter2x\", \"token\": \"{pat2}\"}}\n").into_bytes(),
            b"https://bob:hunter2x@example.com/x postgres://app:hunter2y@db/app\n".to_vec(),
            format!("deploy with {entropy} today\n").into_bytes(),
            format!("password=[ERK:github-pat:0123abcd] [ERK:known:ffffffff] {pat1}\n").into_bytes(),
            format!("{pat1}{pat1}{pat2}").into_bytes(),
            "password=\"cut off to the end\nnext line".as_bytes().to_vec(),
            vec![b'\xff'; 64],
        ]
    }

    #[test]
    fn stream_output_equals_whole_scan_for_every_chunk_split() {
        let scanner = Scanner::default();
        for input in corpus() {
            let expected = scanner.scan(&input).expect("whole scan").redacted;
            // all at once, one byte at a time, every single split point, random splits and empty
            // chunks between.
            let mut splits: Vec<Vec<usize>> = vec![vec![input.len()], fixed_len_chunks(input.len(), 1)];
            for cut in 0..=input.len() {
                let first = cut;
                let second = input.len().saturating_sub(cut);
                splits.push(vec![first, 0, second]);
            }
            let mut rng = Rng(0x5eed_u64);
            for _ in 0..8 {
                let mut sizes = Vec::new();
                let mut left = input.len();
                while left > 0 {
                    let take = usize::try_from(rng.next().checked_rem(17).unwrap_or(0)).unwrap_or(0).min(left);
                    sizes.push(take);
                    if take == 0 && rng.next().checked_rem(3) == Some(0) {
                        sizes.push(1usize.min(left));
                        left = left.saturating_sub(1);
                    } else {
                        left = left.saturating_sub(take);
                    }
                }
                sizes.push(input.len().saturating_sub(sizes.iter().sum::<usize>()));
                splits.push(sizes);
            }
            splits.push(vec![STREAM_CARRY_BYTES.saturating_add(10), 0]);
            for sizes in splits {
                let got = stream_all(&scanner, &input, &sizes);
                assert_eq!(got, expected, "input {:?} with chunk sizes {sizes:?}", String::from_utf8_lossy(&input));
            }
        }
    }

    #[test]
    fn a_known_secret_split_across_chunks_keeps_its_placeholder() {
        let key = Key::from_bytes([7u8; KEY_LEN]);
        let secret = b"known-secret-for-test-1234".to_vec();
        let entry = enroll(&key, "deploy-key", &secret).expect("enroll");
        let matcher = Matcher::new(&key, &[entry]).expect("matcher");
        let mut detectors = crate::builtin();
        detectors.push(Box::new(matcher));
        let scanner = Scanner::new(detectors);
        let mut input = b"before ".to_vec();
        let start = input.len();
        input.extend_from_slice(&secret);
        let end = input.len();
        input.extend_from_slice(b" after\n");
        let expected = scanner.scan(&input).expect("whole scan").redacted;
        assert!(!expected.windows(secret.len()).any(|w| w == secret.as_slice()), "known secret survived");
        let placeholder = crate::report::without_digests(&expected);
        assert!(placeholder.contains("[ERK:known]"), "{placeholder}");
        for cut in 0..=input.len() {
            for sizes in [vec![cut, input.len().saturating_sub(cut)], fixed_len_chunks(input.len(), 1), vec![input.len()]] {
                let got = stream_all(&scanner, &input, &sizes);
                assert_eq!(got, expected, "cut {cut} sizes {sizes:?}");
            }
        }
        // Every prefix and suffix around a secret split at every byte inside it is still caught.
        for split in start..=end {
            let got = stream_all(&scanner, &input, &[split, input.len().saturating_sub(split)]);
            assert_eq!(got, expected, "split {split}");
        }
    }

    #[test]
    fn a_large_input_stays_bounded_and_matches_whole_scan() {
        let scanner = Scanner::default();
        let pat = github_pat(11);
        let secret = b"password=hunter2x\n";
        let mut input = Vec::new();
        let line = b"2026-12-15T00:00:00Z INFO worker status=ok path/to/file.txt\n";
        while input.len() < STREAM_CARRY_BYTES + 88 * 1024 {
            input.extend_from_slice(line);
            if input.len() > 250 * 1024 && input.len() < 270 * 1024 {
                input.extend_from_slice(pat.as_bytes());
                input.push(b'\n');
            }
            if input.len() > 500 * 1024 && input.len() < 520 * 1024 {
                input.extend_from_slice(secret);
            }
        }
        let expected = scanner.scan(&input).expect("whole scan").redacted;
        let mut stream = scanner.stream();
        let mut out = Vec::new();
        let mut emitted_during_feed = false;
        let mut max_buffered = 0usize;
        for chunk in input.chunks(4096) {
            let emitted = stream.feed(chunk).expect("feeds");
            if !emitted.is_empty() {
                emitted_during_feed = true;
            }
            out.extend_from_slice(&emitted);
            let buffered = stream.buffered_bytes();
            max_buffered = max_buffered.max(buffered);
            assert!(buffered <= STREAM_CARRY_BYTES, "buffered {buffered}");
        }
        out.extend_from_slice(&stream.finish().expect("finishes"));
        assert_eq!(out, expected);
        assert!(emitted_during_feed, "the stream emitted nothing before finish");
        assert!(max_buffered > 0 && max_buffered <= STREAM_CARRY_BYTES);
    }

    #[test]
    fn chunks_larger_than_the_carry_stay_bounded() {
        let scanner = Scanner::default();
        let pat = github_pat(12);
        let mut input = Vec::new();
        let line = b"plain log line with words and status=ok\n";
        while input.len() < STREAM_CARRY_BYTES.saturating_mul(2).saturating_add(4096) {
            input.extend_from_slice(line);
        }
        let at = input.len().saturating_div(2);
        input.splice(at..at, format!("token={pat}\n").into_bytes());
        let expected = scanner.scan(&input).expect("whole scan").redacted;
        let mut stream = scanner.stream();
        let out = stream.feed(&input).expect("one large feed");
        assert!(!out.is_empty(), "a chunk larger than the carry emits before finish");
        assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
        let mut full = out;
        full.extend_from_slice(&stream.finish().expect("finishes"));
        assert_eq!(full, expected);
    }

    #[derive(Clone, Copy)]
    struct AtName;
    impl KindName for AtName {
        const NAME: &'static str = "at";
    }

    /// Flags every `@` as a one-byte hit.
    struct EveryAt;

    impl Detector for EveryAt {
        fn kind(&self) -> Kind {
            Kind::of::<AtName>()
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            for (i, &byte) in input.iter().enumerate() {
                if byte == b'@' {
                    hits.push(i..i.saturating_add(1));
                }
            }
        }
    }

    #[test]
    fn a_bounded_custom_detector_streams_like_a_whole_scan() {
        let scanner = Scanner::new(vec![Box::new(EveryAt)]);
        let mut input = Vec::new();
        while input.len() < STREAM_CARRY_BYTES.saturating_add(8192) {
            input.extend_from_slice(b"abcdefghijklmnopqrstuvwx@");
        }
        let expected = scanner.scan(&input).expect("whole scan").redacted;
        let mut stream = scanner.stream();
        let mut out = Vec::new();
        for chunk in input.chunks(4096) {
            out.extend_from_slice(&stream.feed(chunk).expect("feeds"));
            assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
        }
        out.extend_from_slice(&stream.finish().expect("finishes"));
        assert_eq!(out, expected);
    }

    struct WholeWindow;

    impl Detector for WholeWindow {
        fn kind(&self) -> Kind {
            Kind::of::<AtName>()
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            if !input.is_empty() {
                hits.push(0..input.len());
            }
        }
    }

    #[test]
    fn a_custom_detector_wider_than_the_carry_fails_closed_with_stream_carry_exceeded() {
        let scanner = Scanner::new(vec![Box::new(WholeWindow)]);
        let input = vec![b'a'; STREAM_CARRY_BYTES.saturating_add(128)];
        let mut stream = scanner.stream();
        let err = stream.feed(&input).expect_err("a hit wider than the carry must fail");
        assert_eq!(err, ScanError::StreamCarryExceeded { limit: STREAM_CARRY_BYTES });
        assert!(!err.to_string().contains("aaa"));
        assert_eq!(err.to_string(), format!("a detector hit or context exceeds the streaming carry window of {STREAM_CARRY_BYTES} bytes"));
    }

    #[test]
    fn a_dense_hit_tail_does_not_grow_with_the_number_of_hits() {
        let scanner = Scanner::new(vec![Box::new(EveryAt)]);
        let mut input = Vec::new();
        while input.len() < STREAM_CARRY_BYTES.saturating_mul(2).saturating_add(2048) {
            input.extend_from_slice(b"abcdefghijklmnopqrstuvwx@");
        }
        let expected = scanner.scan(&input).expect("whole scan").redacted;
        let mut stream = scanner.stream();
        let mut out = Vec::new();
        let mut max_buffered = 0usize;
        for chunk in input.chunks(777) {
            out.extend_from_slice(&stream.feed(chunk).expect("feeds"));
            let buffered = stream.buffered_bytes();
            max_buffered = max_buffered.max(buffered);
            assert!(buffered <= STREAM_CARRY_BYTES, "buffered {buffered}");
        }
        out.extend_from_slice(&stream.finish().expect("finishes"));
        assert_eq!(out, expected);
        assert!(max_buffered <= STREAM_CARRY_BYTES);
    }

    #[test]
    fn max_input_bytes_across_chunks_fails_on_the_offending_feed() {
        let scanner = Scanner::default().with_limits(Limits { max_input_bytes: 10, ..Limits::default() });
        let mut stream = scanner.stream();
        assert_eq!(stream.feed(b""), Ok(Vec::new()));
        assert!(stream.feed(b"12345").is_ok());
        assert!(stream.feed(b"6789").is_ok());
        assert_eq!(stream.feed(b""), Ok(Vec::new()));
        assert!(stream.feed(b"0").is_ok());
        assert_eq!(stream.feed(b"1"), Err(ScanError::InputTooLarge { len: 11, limit: 10 }));
        assert_eq!(stream.buffered_bytes(), 10);
    }

    #[test]
    fn too_many_hits_across_the_stream_fails_with_too_many_hits() {
        let scanner = Scanner::default().with_limits(Limits { max_hits: 1, ..Limits::default() });
        let first = github_pat(21);
        let second = github_pat(22);
        let input = format!("{first}\n{second}\n");
        let mut stream = scanner.stream();
        let result = stream.feed(input.as_bytes()).and_then(|out| {
            let mut all = out;
            all.extend_from_slice(&stream.finish()?);
            Ok(all)
        });
        assert_eq!(result, Err(ScanError::TooManyHits { limit: 1 }));

        // Across a carry flush: the first hit is committed and dropped from the context, and the
        // second hit later in the stream must still count against the same limit.
        let scanner = Scanner::new(vec![Box::new(EveryAt)]).with_limits(Limits { max_hits: 1, ..Limits::default() });
        let mut input = vec![b'a'; STREAM_CARRY_BYTES.saturating_add(4096)];
        input[STREAM_CARRY_BYTES.saturating_sub(1024)] = b'@';
        input.extend_from_slice(&vec![b'a'; 8192]);
        input.push(b'@');
        let mut stream = scanner.stream();
        let mut error = None;
        for chunk in input.chunks(4096) {
            match stream.feed(chunk) {
                Ok(_) => {}
                Err(err) => {
                    error = Some(err);
                    break;
                }
            }
        }
        if error.is_none() {
            error = stream.finish().err();
        }
        assert_eq!(error, Some(ScanError::TooManyHits { limit: 1 }));
    }

    struct AfterPlaceholder {
        all: bool,
    }

    impl Detector for AfterPlaceholder {
        fn kind(&self) -> Kind {
            Kind::of::<AtName>()
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            let Some(last) = input.iter().rposition(|&b| b == b']') else { return };
            for (i, &b) in input.iter().enumerate().skip(last) {
                if b == b'z' {
                    hits.push(i..i.saturating_add(1));
                    if !self.all {
                        return;
                    }
                }
            }
        }
    }

    struct NeedleQQ;
    impl KindName for NeedleQQ {
        const NAME: &'static str = "qq";
    }
    impl Detector for NeedleQQ {
        fn kind(&self) -> Kind {
            Kind::of::<NeedleQQ>()
        }

        fn detect(&self, input: &[u8], hits: &mut Hits) {
            for start in 0..input.len().saturating_sub(1) {
                if input.get(start..start.saturating_add(2)) == Some(b"qq") {
                    hits.push(start..start.saturating_add(2));
                }
            }
        }
    }

    #[test]
    fn an_unsettled_stream_returns_unsettled() {
        let scanner = Scanner::new(vec![Box::new(NeedleQQ), Box::new(AfterPlaceholder { all: false })]);
        let unsettled = format!("qq{}", "z".repeat(MAX_PASSES.saturating_sub(1)));
        let mut stream = scanner.stream();
        let result = stream.feed(unsettled.as_bytes()).and_then(|out| {
            let mut all = out;
            all.extend_from_slice(&stream.finish()?);
            Ok(all)
        });
        assert_eq!(result, Err(ScanError::Unsettled { passes: MAX_PASSES }));
    }

    #[test]
    fn invalid_hits_pass_through_as_invalid_hit_errors() {
        struct Bad;
        impl Detector for Bad {
            fn kind(&self) -> Kind {
                Kind::of::<AtName>()
            }
            fn detect(&self, _input: &[u8], hits: &mut Hits) {
                hits.push(0..99);
            }
        }
        let scanner = Scanner::new(vec![Box::new(Bad)]);
        let mut stream = scanner.stream();
        let result = stream.feed(b"short").and_then(|_| stream.finish());
        assert_eq!(result, Err(ScanError::InvalidHit { kind: Kind::of::<AtName>(), range: 0..99, input_len: 5 }));
    }

    #[test]
    fn feed_is_a_no_op_for_empty_chunks_and_buffered_bytes_is_exact() {
        let scanner = Scanner::default();
        let mut stream = scanner.stream();
        assert_eq!(stream.feed(b""), Ok(Vec::new()));
        assert_eq!(stream.buffered_bytes(), 0);
        assert_eq!(stream.feed(b"hello").map(|o| o.len()), Ok(0));
        assert_eq!(stream.buffered_bytes(), 5);
        assert_eq!(stream.finish(), Ok(b"hello".to_vec()));
    }

    #[test]
    fn cap_regressions_keep_context_values_bounded() {
        // Values over the MAX_QUOTED value cap are no hit instead of an unbounded span.
        let long = format!("password={}", "a".repeat(context::MAX_QUOTED + 10));
        let scan = Scanner::default().scan(long.as_bytes()).expect("scans");
        assert!(scan.report.is_empty(), "an over-cap value was a hit");
        let quoted = format!("password=\"{}\n", "a".repeat(context::MAX_QUOTED + 10));
        let scan = Scanner::default().scan(quoted.as_bytes()).expect("scans");
        assert!(scan.report.is_empty(), "an over-cap quoted value was a hit");
        let url = format!("https://u:{}@host", "a".repeat(context::MAX_QUOTED + 10));
        let scan = Scanner::default().scan(url.as_bytes()).expect("scans");
        assert!(scan.report.is_empty(), "an over-cap URL password was a hit");
        // A value under the cap is still found.
        let ok = scanning_ok_secret();
        let scan = Scanner::default().scan(format!("password={ok}\n").as_bytes()).expect("scans");
        assert_eq!(scan.report.findings().len(), 1);
    }

    fn scanning_ok_secret() -> String {
        token(91, ALNUM, 12)
    }

    #[test]
    fn cap_regressions_keep_entropy_spans_bounded() {
        // A base64 PEM token over the cap is skipped as a blob; under the cap it is still redacted.
        let key = "-----BEGIN PRIVATE KEY-----\n";
        let body: String = std::iter::repeat_n("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0NTY3\n", 1600).collect();
        let block = format!("{key}{body}-----END PRIVATE KEY-----\n");
        let encoded = base64_of(block.as_bytes());
        assert!(encoded.len() > 64 * 1024, "{}", encoded.len());
        let scan = Scanner::default().scan(encoded.as_bytes()).expect("scans");
        assert!(scan.report.is_empty(), "an over-cap base64 PEM token was a hit");
    }

    fn base64_of(bytes: &[u8]) -> String {
        const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = u32::from(chunk.first().copied().unwrap_or(0));
            let b1 = u32::from(chunk.get(1).copied().unwrap_or(0));
            let b2 = u32::from(chunk.get(2).copied().unwrap_or(0));
            let n = b0.checked_shl(16).unwrap_or(0) | b1.checked_shl(8).unwrap_or(0) | b2;
            for i in 0..4usize {
                let index =
                    (n.checked_shr(18u32.saturating_sub(u32::try_from(i.saturating_mul(6)).unwrap_or(0))).unwrap_or(0) & 63) as usize;
                if i <= chunk.len() {
                    out.push(char::from(TABLE.get(index).copied().unwrap_or(b'A')));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        type PropLine = (usize, u64, usize);

        fn random_chunks(input_len: usize, sizes: &[usize]) -> Vec<usize> {
            let mut out = Vec::new();
            let mut left = input_len;
            for &size in sizes {
                if left == 0 {
                    out.push(0);
                    continue;
                }
                let take = size.checked_rem(left.saturating_add(1)).unwrap_or(0);
                out.push(take);
                left = left.saturating_sub(take);
            }
            if left > 0 {
                out.push(left);
            }
            out
        }

        #[test]
        fn any_bytes_stream_like_a_whole_scan_for_any_chunks() {
            let scanner = Scanner::default();
            property(
                (gens::bytes_len(0..=160), gens::vec(gens::usize_range(0..=48), 0..=8)),
                |cx, (input, sizes): (Vec<u8>, Vec<usize>)| {
                    let expected = scanner.scan(&input);
                    let chunks = random_chunks(input.len(), &sizes);
                    let mut stream = scanner.stream();
                    let mut out = Vec::new();
                    let mut at = 0usize;
                    for size in &chunks {
                        let end = at.saturating_add(*size).min(input.len());
                        let slice = input.get(at..end).unwrap_or_default();
                        match stream.feed(slice) {
                            Ok(emitted) => out.extend_from_slice(&emitted),
                            Err(err) => {
                                prop_assert!(expected.is_err(), "stream failed on {input:?}: {err}");
                                return;
                            }
                        }
                        prop_assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
                        at = end;
                    }
                    // An empty chunk in the middle is a no-op.
                    prop_assert_eq!(stream.feed(b""), Ok(Vec::new()));
                    match stream.finish() {
                        Ok(emitted) => out.extend_from_slice(&emitted),
                        Err(err) => {
                            prop_assert!(expected.is_err(), "finish failed on {input:?}: {err}");
                            return;
                        }
                    }
                    if let Ok(scan) = expected {
                        if !scan.report.is_empty() {
                            cx.collect("redacted something");
                        }
                        if !input.is_ascii() {
                            cx.collect("non-ascii");
                        }
                        if chunks.len() >= 3 {
                            cx.collect("several chunks");
                        }
                        prop_assert_eq!(out, scan.redacted, "input {input:?}");
                        // Redacting the stream's output again changes nothing.
                        let again = scanner.scan(&out).expect("re-scans");
                        prop_assert!(again.report.is_empty(), "not idempotent on {input:?}");
                        prop_assert_eq!(again.redacted, out);
                    }
                },
            )
            .cover("non-ascii", 5.0)
            .cover("several chunks", 20.0)
            .check();
        }

        #[test]
        fn generated_secrets_stream_like_a_whole_scan_for_any_chunks() {
            let scanner = Scanner::default();
            let line = gens::tuple((gens::usize_range(0..=6), gens::u64_range(0..=u64::MAX), gens::usize_range(0..=3)));
            property((gens::vec(line, 0..=3), gens::usize_range(0..=2)), |cx, (lines, raw_family): (Vec<PropLine>, usize)| {
                let mut input = String::new();
                for (template, seed, sep) in &lines {
                    let secret = match raw_family {
                        0 => github_pat(*seed),
                        1 => entropy_token(*seed),
                        _ => token(*seed, ALNUM, 14),
                    };
                    match template.checked_rem(7).unwrap_or(0) {
                        0 => input.push_str(&format!("password={secret}")),
                        1 => input.push_str(&format!("Authorization: Bearer {secret}")),
                        2 => input.push_str(&format!("{{\"token\": \"{secret}\"}}")),
                        3 => input.push_str(&format!("https://bob:{secret}@example.com/x")),
                        4 => input.push_str(&format!("deploy with {secret} today")),
                        5 => input.push_str(&format!("token: {} password=hunter2x", github_pat(*seed))),
                        _ => input.push_str("clean line with words"),
                    }
                    input.push_str(["\n", "\r\n", "\n\n", " "][sep.checked_rem(4).unwrap_or(0)]);
                }
                let bytes = input.into_bytes();
                let expected = scanner.scan(&bytes);
                let mut stream = scanner.stream();
                let mut out = Vec::new();
                let mut at = 0usize;
                let mut rng = Rng(lines.iter().fold(0x9e37_u64, |acc, (_, seed, _)| acc ^ seed).max(1));
                while at < bytes.len() {
                    let take = usize::try_from(rng.next().checked_rem(17).unwrap_or(0)).unwrap_or(0).min(bytes.len().saturating_sub(at));
                    let end = at.saturating_add(take);
                    let slice = bytes.get(at..end).unwrap_or_default();
                    match stream.feed(slice) {
                        Ok(emitted) => out.extend_from_slice(&emitted),
                        Err(err) => {
                            prop_assert!(expected.is_err(), "stream failed: {err}");
                            return;
                        }
                    }
                    prop_assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
                    at = end;
                }
                match stream.finish() {
                    Ok(emitted) => out.extend_from_slice(&emitted),
                    Err(err) => {
                        prop_assert!(expected.is_err(), "finish failed: {err}");
                        return;
                    }
                }
                let scan = expected.expect("scans");
                if !scan.report.is_empty() {
                    cx.collect("redacted something");
                }
                if scan.report.findings().len() >= 2 {
                    cx.collect("several hits");
                }
                prop_assert_eq!(out, scan.redacted, "input {:?}", String::from_utf8_lossy(&bytes));
                let again = scanner.scan(&out).expect("re-scans");
                prop_assert!(again.report.is_empty(), "not idempotent on {:?}", String::from_utf8_lossy(&bytes));
                prop_assert_eq!(again.redacted, out);
            })
            .cover("redacted something", 50.0)
            .cover("several hits", 20.0)
            .check();
        }
    }
}
