//! Arbitrary bytes fed to the streaming scanner under arbitrary chunk splits: never panics, stays
//! within the carry bound, and matches a whole-input scan byte for byte.
#![no_main]

use std::sync::OnceLock;

use erk_scan::{STREAM_CARRY_BYTES, Scanner};
use libfuzzer_sys::fuzz_target;

fn scanner() -> &'static Scanner {
    static SCANNER: OnceLock<Scanner> = OnceLock::new();
    SCANNER.get_or_init(Scanner::default)
}

/// Input layout: the first byte is the number of chunk-size bytes that follow (clamped to the
/// remaining input); those bytes are chunk lengths (`0` is an empty chunk, `255` is larger than the
/// rest, others are 1..=254 bytes); the rest of the input is the data to scan.
fn split(input: &[u8]) -> (&[u8], &[u8]) {
    let Some((&raw, rest)) = input.split_first() else {
        return (&[], &[]);
    };
    let sizes_len = usize::from(raw).min(rest.len());
    let (sizes, data) = rest.split_at(sizes_len);
    (sizes, data)
}

fuzz_target!(|input: &[u8]| {
    let scanner = scanner();
    let (sizes, data) = split(input);
    let expected = scanner.scan(data);
    let mut stream = scanner.stream();
    let mut out = Vec::new();
    let mut at = 0usize;
    for &raw in sizes {
        let size = match raw {
            0 => 0,
            255 => data.len().saturating_add(1),
            other => usize::from(other),
        };
        let end = at.saturating_add(size).min(data.len());
        let chunk = data.get(at..end).unwrap_or_default();
        match stream.feed(chunk) {
            Ok(emitted) => out.extend_from_slice(&emitted),
            Err(err) => {
                assert!(expected.is_err(), "stream failed on data the whole scan accepted: {err}");
                return;
            }
        }
        assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
        at = end;
    }
    if at < data.len() {
        let chunk = data.get(at..).unwrap_or_default();
        match stream.feed(chunk) {
            Ok(emitted) => out.extend_from_slice(&emitted),
            Err(err) => {
                assert!(expected.is_err(), "stream failed on data the whole scan accepted: {err}");
                return;
            }
        }
        assert!(stream.buffered_bytes() <= STREAM_CARRY_BYTES);
    }
    match stream.finish() {
        Ok(emitted) => out.extend_from_slice(&emitted),
        Err(err) => {
            assert!(expected.is_err(), "stream failed on data the whole scan accepted: {err}");
            return;
        }
    }
    let scan = expected.expect("stream produced output for data the whole scan refused");
    assert_eq!(out, scan.redacted, "stream output differs from the whole-input scan");
    if out.len() <= scanner.limits().max_input_bytes {
        let again = scanner.scan(&out).expect("streamed output scans");
        assert!(again.report.is_empty(), "redacting the streamed output again found new secrets");
        assert_eq!(again.redacted, out, "redacting the streamed output again changed it");
    }
});
