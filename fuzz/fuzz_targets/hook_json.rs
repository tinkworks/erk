//! Arbitrary bytes into the hook JSON filter: never panics, a decision is a JSON object, and errors
//! are safe.
#![no_main]

use std::sync::OnceLock;

use erk_scan::Scanner;
use erk_scan::hook::process_hook_json;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn scanner() -> &'static Scanner {
    static SCANNER: OnceLock<Scanner> = OnceLock::new();
    SCANNER.get_or_init(Scanner::default)
}

fuzz_target!(|input: &[u8]| {
    let scanner = scanner();
    for redact in [false, true] {
        match process_hook_json(input, scanner, redact) {
            Ok(Some(out)) => {
                assert!(out.ends_with(b"\n"), "decision output does not end in a newline");
                let value: Value = serde_json::from_slice(&out).expect("decision output is valid JSON");
                let object = value.as_object().expect("decision output is a JSON object");
                assert!(
                    object.keys().any(|key| matches!(key.as_str(), "decision" | "hookSpecificOutput" | "systemMessage")),
                    "decision output has no decision field: {object:?}"
                );
            }
            Ok(None) => {}
            Err(err) => {
                let text = err.to_string();
                assert!(text.starts_with("erk: "), "unsafe error message: {text}");
                assert!(text.is_ascii(), "error message is not ASCII: {text}");
            }
        }
    }
});
