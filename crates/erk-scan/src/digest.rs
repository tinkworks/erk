//! The digest in a placeholder: `[ERK:<kind>:<digest>]` names the secret it replaced without
//! revealing it, so the same secret reads the same everywhere in one run and two secrets read apart.
//!
//! The digest is `SipHash` (std's `DefaultHasher`, which is `SipHash` 1-3 today but unspecified)
//! keyed with a 128-bit key that a [`Scanner`](crate::Scanner) draws when it is built (std's
//! [`RandomState`]) and never shows, cut to its low 32 bits and written as [`DIGEST_LEN`] lowercase
//! hex digits. Without the key a digest says nothing of the secret's bytes or length. The key lives
//! as long as the scanner, which is what "one run" means: placeholders agree across the scans of
//! one scanner and not across scanners.
//!
//! Within one scanner the digest depends only on the secret's bytes, so it links equal secrets and
//! is a test of a guess for anyone who can scan chosen text with that scanner and see the output.
//! A scanner must not be shared across users or trust boundaries; use one per run or per user.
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
    /// A key that differs per scanner. std's `RandomState` reads the operating system's randomness
    /// once per thread and adds 1 to its first key for each later `RandomState` on that thread, so
    /// two scanners on one thread have distinct but related keys. That is fine here: the keys are
    /// not shown, and no related-key attack on `SipHash` is known; the digest is cut to 32 bits.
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
/// nothing of its secret to anyone without the key or a scanner that uses it.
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

    /// Statistical tests of what a digest must not leak: its secret's length or any prefix of its
    /// bytes. Each bit of a digest is a fair coin, so over `n` secrets its count of ones is about
    /// `n / 2` with a spread of `sqrt(n) / 2`; a bound of 6 spreads fails by chance about once in
    /// 500 million per bit. A digest that is a function of the length or of a prefix makes some bit
    /// constant over a group of secrets, which is 12 or more spreads out.
    mod leaks {
        use super::*;

        /// A xorshift64 stream, so the secrets are made at run time and are the same every run.
        struct Bytes(u64);

        impl Bytes {
            fn fill(&mut self, out: &mut [u8]) {
                for byte in out {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    *byte = self.0.to_le_bytes()[3];
                }
            }
        }

        /// Asserts that each of the 32 bits is set in about half of `digests`.
        fn assert_bits_are_fair(digests: &[Digest], what: &str) {
            let n = digests.len();
            let spread = (n as f64).sqrt() / 2.0;
            for bit in 0..32 {
                let ones = digests.iter().filter(|d| d.0 >> bit & 1 == 1).count();
                let off = (ones as f64 - n as f64 / 2.0).abs();
                assert!(off <= 6.0 * spread, "{what}: bit {bit} is set in {ones} of {n}");
            }
        }

        /// Secrets that share their first `prefix` bytes and differ after: the digests are spread
        /// as if the secrets shared nothing. A digest of the first 4 bytes fails this.
        #[test]
        fn a_digest_does_not_depend_on_any_prefix_of_the_secret() {
            let key = DigestKey::random();
            let mut rng = Bytes(0x9E37_79B9_7F4A_7C15);
            for prefix in [1, 2, 3, 4, 8, 12] {
                let mut head = [0; 12];
                rng.fill(&mut head);
                let digests: Vec<Digest> = (0..4096)
                    .map(|_| {
                        let mut secret = [0; 24];
                        rng.fill(&mut secret);
                        secret[..prefix].copy_from_slice(&head[..prefix]);
                        digest(&key, &secret)
                    })
                    .collect();
                assert_bits_are_fair(&digests, &format!("a shared prefix of {prefix} bytes"));
            }
        }

        /// Secrets of one length (3 bytes or more, so there are enough different ones): the digests are spread as if the length were not there, for each
        /// length. A digest with the length in it, such as in its low byte, fails this.
        #[test]
        fn a_digest_does_not_depend_on_the_length_of_the_secret() {
            let key = DigestKey::random();
            let mut rng = Bytes(0xD1B5_4A32_D192_ED03);
            for len in [3, 7, 8, 9, 15, 16, 17, 24, 31, 32, 33, 64, 100, 255, 256] {
                let digests: Vec<Digest> = (0..1024)
                    .map(|_| {
                        let mut secret = vec![0; len];
                        rng.fill(&mut secret);
                        digest(&key, &secret)
                    })
                    .collect();
                assert_bits_are_fair(&digests, &format!("secrets of {len} bytes"));
            }
        }

        /// Secrets that differ only in length (zeros, 0 to 1,023 of them): no digest has the length
        /// in its low byte more often than chance (4 of 1,024 are expected).
        #[test]
        fn secrets_that_differ_only_in_length_do_not_show_it() {
            let key = DigestKey::random();
            let matches = (0..1024u32).filter(|&len| digest(&key, &vec![0; len as usize]).0 & 0xff == len & 0xff).count();
            assert!(matches <= 24, "{matches} of 1024 digests have the secret's length in their low byte");
            let distinct: std::collections::HashSet<_> = (0..1024usize).map(|len| digest(&key, &vec![0; len])).collect();
            assert!(distinct.len() >= 1020, "{} distinct digests of 1024 lengths", distinct.len());
        }
    }
}
