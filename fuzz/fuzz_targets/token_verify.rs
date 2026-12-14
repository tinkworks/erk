//! HS256 token verification: no input panics, and nothing verifies under a key that never signed.
#![no_main]

use erk_tokens::{Hmac256, StandardClaims};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &str| {
    let signer = Hmac256::new(b"fuzz-key-that-signs-nothing");
    assert!(signer.verify::<StandardClaims>(input).is_err());
});
