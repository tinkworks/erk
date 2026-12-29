//! Strings a person marked as harmless (design in `docs/harmless.md`): keyed tags of whole strings.

use std::collections::HashSet;
use std::fmt;

use ring::hmac;

use super::{Entry, Key, MAX_SECRET_LEN, MIN_SECRET_LEN, TAG_LEN, secret_tag, signing_key};

/// The strings a person marked as harmless, by keyed hashes only.
///
/// The entropy detector drops a token when all of its bytes are one of these strings, whatever is
/// around it. No other detector asks: a provider key, the value of a secret-like name and a known
/// secret are reported even if the same bytes are marked here.
///
/// It has no `Debug` of its contents and holds no string in clear.
pub struct Harmless {
    signing: hmac::Key,
    tags: HashSet<[u8; TAG_LEN]>,
}

impl Harmless {
    /// The strings of `entries`, made by [`enroll`](super::enroll) with the same `key`; with another
    /// key nothing matches.
    #[must_use]
    pub fn new(key: &Key, entries: &[Entry]) -> Self {
        Self { signing: signing_key(key), tags: entries.iter().map(|entry| entry.secret_tag).collect() }
    }

    /// True if no string is marked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.tags.is_empty()
    }

    /// True if `text`, whole, is a marked string.
    #[must_use]
    pub fn contains(&self, text: &[u8]) -> bool {
        !self.is_empty()
            && (MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&text.len())
            && self.tags.contains(&secret_tag(&self.signing, text.len(), text))
    }
}

impl fmt::Debug for Harmless {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Harmless").field("strings", &self.tags.len()).finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::known::{KEY_LEN, enroll};

    #[test]
    fn only_the_whole_string_under_the_same_key_is_harmless() {
        let key = Key::from_bytes([7; KEY_LEN]);
        let text = b"a marked string of its own";
        let entry = enroll(&key, "one", text).expect("enroll");
        let harmless = Harmless::new(&key, std::slice::from_ref(&entry));
        assert!(harmless.contains(text));
        for other in [&text[1..], &text[..text.len() - 1], b"a marked string of its owN", b"", b"short", &[b'a'; 5000]] {
            assert!(!harmless.contains(other));
        }
        assert!(!Harmless::new(&Key::from_bytes([8; KEY_LEN]), &[entry]).contains(text));
        assert!(!Harmless::new(&key, &[]).contains(text));
        assert_eq!(format!("{harmless:?}"), "Harmless { strings: 1, .. }");
    }
}
