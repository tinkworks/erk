//! Pagination cursors: no input panics, and a cursor that decodes encodes back to the same value.
#![no_main]

use erk_core::paginator::{decode, encode};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    if let Ok(value) = decode::<(u64, String)>(input) {
        assert_eq!(decode::<(u64, String)>(&encode(&value)), Ok(value));
    }
});
