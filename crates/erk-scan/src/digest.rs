//! The digest in a placeholder: `[ERK:<kind>:<digest>]` names the secret it replaced without
//! revealing it, so the same secret reads the same everywhere in one run and two secrets read apart.
//!
//! The digest is `SipHash` keyed with a random 128-bit key that a [`Scanner`](crate::Scanner) draws when
//! it is built (std's [`RandomState`]) and never shows, cut to its low 32 bits and written as
//! [`DIGEST_LEN`] lowercase hex digits. Without the key a digest is no test of a guess: it says nothing
//! of the secret's bytes or length. The key lives as long as the scanner, which is what "one run"
//! means: placeholders agree across the scans of one scanner and not across scanners.
//!
//! Collisions: two different secrets get the same digest with odds of 1 in 2^32. Among `n`
//! different secrets of one run, some two share one with odds of about `n² / 2^33`: 1 in 8,600 for
//! 1,000 secrets, about 1 in 86 for 10,000. A collision only makes two secrets read alike in the
//! output; both are still redacted.
//!
//! [`digest`] is the one function that makes a digest. Issue #8 (matching known secrets by keyed
//! hashes) replaces it with its own keyed-hash scheme; nothing else needs to change.

use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;

/// How many hex digits a placeholder's digest has.
pub(crate) const DIGEST_LEN: usize = 8;

/// The secret key of one run. It has no `Debug` and no accessor, so it cannot be printed or leave
/// the scanner.
pub(crate) struct DigestKey(RandomState);

impl DigestKey {
    /// A fresh key from the operating system's randomness.
    pub(crate) fn random() -> Self {
        Self(RandomState::new())
    }
}

/// The digest of one secret, shown as [`DIGEST_LEN`] lowercase hex digits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Digest(u32);

impl fmt::Display for Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:08x}", self.0)
    }
}

/// The digest of `secret` under `key`: equal secrets give equal digests, and a digest reveals
/// nothing of its secret to anyone without the key.
pub(crate) fn digest(key: &DigestKey, secret: &[u8]) -> Digest {
    let [a, b, c, d, ..] = key.0.hash_one(secret).to_le_bytes();
    Digest(u32::from_le_bytes([a, b, c, d]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_digest_is_eight_lowercase_hex_digits() {
        let key = DigestKey::random();
        for secret in [b"".as_slice(), b"a", b"hunter2", &[0xff; 300]] {
            let shown = digest(&key, secret).to_string();
            assert_eq!(shown.len(), DIGEST_LEN, "{shown}");
            assert!(shown.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{shown}");
        }
        assert_eq!(Digest(0xab).to_string(), "000000ab");
    }

    #[test]
    fn one_key_gives_one_digest_per_secret() {
        let key = DigestKey::random();
        assert_eq!(digest(&key, b"hunter2-Zq9xV7pL3mK8wR"), digest(&key, b"hunter2-Zq9xV7pL3mK8wR"));
        assert_ne!(digest(&key, b"hunter2-Zq9xV7pL3mK8wR"), digest(&key, b"hunter2-Zq9xV7pL3mK8wS"));
    }

    #[test]
    fn two_keys_give_different_digests() {
        // Odds of a false failure: 1 in 2^32 per secret; all three would have to agree.
        let (a, b) = (DigestKey::random(), DigestKey::random());
        let secrets = [b"one".as_slice(), b"two", b"three"];
        assert!(secrets.iter().any(|s| digest(&a, s) != digest(&b, s)));
    }
}
