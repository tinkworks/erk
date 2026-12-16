//! Arbitrary bytes into the scanner: never panics, and an `Ok` scan agrees with its report and is
//! idempotent.
#![no_main]

use std::sync::OnceLock;

use erk_scan::Scanner;
use libfuzzer_sys::fuzz_target;

fn scanner() -> &'static Scanner {
    static SCANNER: OnceLock<Scanner> = OnceLock::new();
    SCANNER.get_or_init(Scanner::default)
}

fuzz_target!(|input: &[u8]| {
    let scanner = scanner();
    let Ok(scan) = scanner.scan(input) else { return };
    let mut expected = Vec::new();
    let mut at = 0usize;
    for finding in scan.report.findings() {
        let range = finding.range();
        assert!(range.start >= at && range.start < range.end && range.end <= input.len(), "bad finding range {range:?}");
        let placeholder = finding.placeholder().as_str();
        let kind = finding.kind().name();
        let digest = placeholder
            .strip_prefix("[ERK:")
            .and_then(|rest| rest.strip_prefix(kind))
            .and_then(|rest| rest.strip_prefix(':'))
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or_else(|| panic!("bad placeholder shape {placeholder}"));
        assert!(
            digest.len() == 8 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "bad placeholder {placeholder}"
        );
        expected.extend_from_slice(input.get(at..range.start).unwrap_or_default());
        expected.extend_from_slice(placeholder.as_bytes());
        at = range.end;
    }
    expected.extend_from_slice(input.get(at..).unwrap_or_default());
    assert_eq!(scan.redacted, expected, "redacted output does not match the findings");
    if scan.redacted.len() <= scanner.limits().max_input_bytes {
        let again = scanner.scan(&scan.redacted).expect("redacted output scans");
        assert!(again.report.is_empty(), "redacting twice found new secrets");
        assert_eq!(again.redacted, scan.redacted, "redacting twice changed the output");
    }
});
