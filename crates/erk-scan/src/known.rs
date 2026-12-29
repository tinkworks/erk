//! Keyed hashes for known-secret matching (design in `docs/known-secrets.md`).
//!
//! This module holds the pure computation: a [`Key`] and an [`Entry`] for each enrolled secret,
//! made by [`enroll`] from a label and the secret bytes, the serializable [`Record`] that the
//! store writes, and the [`Matcher`] that slides the fixed window over bytes and verifies both
//! tags before reporting a [`KnownHit`]. It does no I/O and never keeps the secret: an entry holds
//! only a length, two keyed tags and a keyed rolling-filter value, all computed with
//! HMAC-SHA256 from `ring`.
//!
//! - **Key.** 32 bytes from [`Key::generate`] (the OS RNG) or [`Key::from_bytes`]. The key has
//!   no `Debug`, `Display` or public byte accessor, so it cannot be printed or logged by accident.
//! - **Secret tag.** `HMAC-SHA256(k, "erk:secret:v1\0" || u32_le(L) || secret)[..16]`.
//! - **Window tag.** `HMAC-SHA256(k, "erk:window:v1\0" || secret[o..o+16])[..16]` where
//!   `o = (L - 16) / 2` is the middle window.
//! - **Filter.** `(c + sum(i in 0..16: b[i] * a^(15 - i))) mod (2^61 - 1)`, with `a` and `c`
//!   derived from `k` as `a = 2 + (u64_be(HMAC(k, "erk:filter-a:v1\0")[..8]) mod (p - 3))` and
//!   `c = u64_be(HMAC(k, "erk:filter-c:v1\0")[..8]) mod p`, `p = 2^61 - 1`.
//! - **Length mask.** `len_mask = u16_le(L) XOR HMAC(k, "erk:len:v1\0" || secret_tag)[..2]`, so a
//!   store file alone does not reveal the length.
//!
//! Tags, mask and filter are written lowercase hex: the tags are 32, the mask 4 and the filter 16
//! hex digits (the filter's 61-bit value as 8 little-endian bytes). Loading rejects bad hex, a bad
//! length or a value outside the field; errors never quote the secret or the record.
//!
//! erk is a best effort, not a guarantee. Secrets shorter than [`MIN_SECRET_LEN`] or longer than
//! [`MAX_SECRET_LEN`] are rejected when enrolled; a transformed or unenrolled secret does not
//! match.

use std::fmt;

use ring::hmac;
use ring::rand::SecureRandom;
use serde::{Deserialize, Serialize};

use crate::detect::{Detector, Hits};
use crate::report::{Kind, KindName};

mod harmless;
mod matcher;
pub use harmless::Harmless;
pub use matcher::{KnownHit, Matcher, MatcherError};

/// The kind name of every known-secret hit: `known`.
///
/// A known hit gets the same redaction and report as any other finding, with placeholder
/// `[ERK:known:<digest>]` and the entry's user-chosen label in the [`Finding`](crate::Finding),
/// never in the placeholder.
pub struct Known;

impl KindName for Known {
    const NAME: &'static str = "known";
}

impl Detector for Matcher {
    fn kind(&self) -> Kind {
        Kind::of::<Known>()
    }

    fn detect(&self, input: &[u8], hits: &mut Hits) {
        for hit in self.find(input) {
            hits.push_labeled(hit.range, hit.label);
        }
    }

    fn shortest_text(&self) -> usize {
        self.shortest_secret()
    }
}

/// The fixed window length, in bytes, slid over input text by the matcher.
pub const WINDOW_LEN: usize = 16;

/// The shortest secret that can be enrolled, in bytes.
pub const MIN_SECRET_LEN: usize = 16;

/// The longest secret that can be enrolled, in bytes.
pub const MAX_SECRET_LEN: usize = 4096;

/// The length of each tag, in bytes: the first 128 bits of the HMAC-SHA256 output.
pub const TAG_LEN: usize = 16;

/// The length of a store key, in bytes: 256 bits from the OS RNG.
pub const KEY_LEN: usize = 32;

/// The longest label, in bytes.
const MAX_LABEL_LEN: usize = 64;

/// `2^61 - 1`, the prime field of the rolling filter.
const FIELD_PRIME: u64 = 2_305_843_009_213_693_951;

/// `FIELD_PRIME - 3`, the range `a` is reduced into before adding 2.
const BASE_SPAN: u64 = 2_305_843_009_213_693_948;

const SECRET_DOMAIN: &[u8] = b"erk:secret:v1\0";
const WINDOW_DOMAIN: &[u8] = b"erk:window:v1\0";
const LEN_DOMAIN: &[u8] = b"erk:len:v1\0";
const FILTER_BASE_DOMAIN: &[u8] = b"erk:filter-a:v1\0";
const FILTER_OFFSET_DOMAIN: &[u8] = b"erk:filter-c:v1\0";

/// A store's 32-byte master key.
///
/// It has no `Debug`, `Display` or public byte accessor, so it cannot be printed, logged or
/// copied out by accident. It is never written into the store or its records.
pub struct Key {
    bytes: [u8; KEY_LEN],
}

/// Why a key could not be generated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyError;

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("could not read random bytes from the operating system")
    }
}

impl std::error::Error for KeyError {}

impl Key {
    /// A new key from the operating system's random generator (`ring::rand::SystemRandom`).
    ///
    /// It is never derived from a password: a passphrase needs a real KDF, which this scheme does
    /// not have.
    pub fn generate() -> Result<Key, KeyError> {
        let rng = ring::rand::SystemRandom::new();
        let mut bytes = [0u8; KEY_LEN];
        rng.fill(&mut bytes).map_err(|_| KeyError)?;
        let key = Key { bytes };
        Ok(key)
    }

    /// A key from exactly 32 bytes, for loading an existing key file.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_LEN]) -> Key {
        Key { bytes }
    }
}

/// Why a secret or label could not be enrolled. No variant holds input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrollError {
    /// The secret is shorter than [`MIN_SECRET_LEN`] bytes.
    TooShort,
    /// The secret is longer than [`MAX_SECRET_LEN`] bytes.
    TooLong,
    /// The label is empty.
    EmptyLabel,
    /// The label is longer than 64 bytes.
    LabelTooLong,
    /// The label contains a control character.
    LabelNotPrintable,
}

impl fmt::Display for EnrollError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "secret is shorter than {MIN_SECRET_LEN} bytes"),
            Self::TooLong => write!(f, "secret is longer than {MAX_SECRET_LEN} bytes"),
            Self::EmptyLabel => f.write_str("label is empty"),
            Self::LabelTooLong => f.write_str("label is longer than 64 bytes"),
            Self::LabelNotPrintable => f.write_str("label contains a control character"),
        }
    }
}

impl std::error::Error for EnrollError {}

/// Why a stored [`Record`] could not be decoded. No variant quotes the record's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// The record's label is invalid.
    Label(EnrollError),
    /// `len_mask` is not four lowercase hex digits.
    BadLengthMask,
    /// `window_tag` is not 32 lowercase hex digits.
    BadWindowTag,
    /// `secret_tag` is not 32 lowercase hex digits.
    BadSecretTag,
    /// `filter` is not 16 lowercase hex digits, or is not below `2^61 - 1`.
    BadFilter,
    /// The unmasked length is outside [`MIN_SECRET_LEN`]`..=`[`MAX_SECRET_LEN`].
    InvalidLength,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Label(err) => write!(f, "invalid label: {err}"),
            Self::BadLengthMask => f.write_str("length mask is not 4 lowercase hex digits"),
            Self::BadWindowTag => f.write_str("window tag is not 32 lowercase hex digits"),
            Self::BadSecretTag => f.write_str("secret tag is not 32 lowercase hex digits"),
            Self::BadFilter => f.write_str("filter is not a valid 61-bit lowercase hex value"),
            Self::InvalidLength => write!(f, "unmasked length is outside {MIN_SECRET_LEN}..={MAX_SECRET_LEN} bytes"),
        }
    }
}

impl std::error::Error for RecordError {}

/// One enrolled secret's keyed hashes, held in memory by a store or matcher.
///
/// It holds no secret bytes: just the label, the secret's length, the two 16-byte tags and the
/// 61-bit filter value. Two entries for the same secret under different labels share tags and
/// filter; their labels differ.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The user-chosen label reported on a hit; clear text, so it must not hold a secret.
    pub label: String,
    /// The secret's length in bytes, between [`MIN_SECRET_LEN`] and [`MAX_SECRET_LEN`].
    pub len: usize,
    /// Keyed tag of the secret's middle 16-byte window.
    pub window_tag: [u8; TAG_LEN],
    /// Keyed tag of the whole secret and its length.
    pub secret_tag: [u8; TAG_LEN],
    /// Keyed rolling-prefilter value of the middle window, below `2^61 - 1`.
    pub filter: u64,
}

/// The serializable row of one entry, with lowercase hex strings.
///
/// `len_mask` hides the secret's length under the store key. The other fields are keyed tags and
/// the filter value; none holds a byte of the secret. The store writes these as JSON.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The entry's label, 1 to 64 printable UTF-8 bytes.
    pub label: String,
    /// `u16_le(len) XOR HMAC-SHA256(k, "erk:len:v1\0" || secret_tag)[..2]`, 4 lowercase hex digits.
    pub len_mask: String,
    /// Keyed tag of the middle window, 32 lowercase hex digits.
    pub window_tag: String,
    /// Keyed tag of the whole secret, 32 lowercase hex digits.
    pub secret_tag: String,
    /// 61-bit filter value as 8 little-endian bytes, 16 lowercase hex digits.
    pub filter: String,
}

/// Enrolls one secret under `label` and `key`: validates both and computes only keyed values.
///
/// The secret is read once here and not kept; the returned [`Entry`] holds no secret bytes. The
/// label is 1 to 64 printable UTF-8 bytes with no control characters; the secret is
/// [`MIN_SECRET_LEN`] to [`MAX_SECRET_LEN`] bytes. Errors name the rule, never the input.
pub fn enroll(key: &Key, label: &str, secret: &[u8]) -> Result<Entry, EnrollError> {
    validate_label(label)?;
    if secret.len() < MIN_SECRET_LEN {
        return Err(EnrollError::TooShort);
    }
    if secret.len() > MAX_SECRET_LEN {
        return Err(EnrollError::TooLong);
    }
    let len = secret.len();
    let offset = len.checked_sub(WINDOW_LEN).and_then(|n| n.checked_div(2)).unwrap_or(0);
    let window = secret.get(offset..).and_then(|rest| rest.get(..WINDOW_LEN)).unwrap_or_default();
    let signing = signing_key(key);
    let secret_tag = secret_tag(&signing, len, secret);
    let window_tag = window_tag(&signing, window);
    let filter = filter_value(key, window);
    Ok(Entry { label: label.to_owned(), len, window_tag, secret_tag, filter })
}

fn validate_label(label: &str) -> Result<(), EnrollError> {
    if label.is_empty() {
        return Err(EnrollError::EmptyLabel);
    }
    if label.len() > MAX_LABEL_LEN {
        return Err(EnrollError::LabelTooLong);
    }
    if label.chars().any(char::is_control) {
        return Err(EnrollError::LabelNotPrintable);
    }
    Ok(())
}

impl Entry {
    /// This entry's serializable row under `key`, with the length masked.
    #[must_use]
    pub fn to_record(&self, key: &Key) -> Record {
        let len_le = u16::try_from(self.len).unwrap_or(0).to_le_bytes();
        let pad = hmac_tag(key, &[LEN_DOMAIN, &self.secret_tag]);
        let mut mask = [0u8; 2];
        for (i, slot) in mask.iter_mut().enumerate() {
            *slot = len_le.get(i).copied().unwrap_or(0) ^ pad.get(i).copied().unwrap_or(0);
        }
        Record {
            label: self.label.clone(),
            len_mask: hex(&mask),
            window_tag: hex(&self.window_tag),
            secret_tag: hex(&self.secret_tag),
            filter: hex(&self.filter.to_le_bytes()),
        }
    }

    /// Decodes a stored row under `key`: validates the label, hex digits, filter range and the
    /// unmasked length. Errors never quote the record.
    pub fn from_record(key: &Key, record: &Record) -> Result<Entry, RecordError> {
        validate_label(&record.label).map_err(RecordError::Label)?;
        let secret_tag = unhex::<TAG_LEN>(&record.secret_tag).ok_or(RecordError::BadSecretTag)?;
        let window_tag = unhex::<TAG_LEN>(&record.window_tag).ok_or(RecordError::BadWindowTag)?;
        let mask = unhex::<2>(&record.len_mask).ok_or(RecordError::BadLengthMask)?;
        let filter_bytes = unhex::<8>(&record.filter).ok_or(RecordError::BadFilter)?;
        let filter = u64::from_le_bytes(filter_bytes);
        if filter >= FIELD_PRIME {
            return Err(RecordError::BadFilter);
        }
        let pad = hmac_tag(key, &[LEN_DOMAIN, &secret_tag]);
        let low = mask[0] ^ pad[0];
        let high = mask[1] ^ pad[1];
        let len = usize::from(u16::from_le_bytes([low, high]));
        if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&len) {
            return Err(RecordError::InvalidLength);
        }
        Ok(Entry { label: record.label.clone(), len, window_tag, secret_tag, filter })
    }
}

/// The HMAC signing key for a store key, built once per enrollment or matcher.
pub(super) fn signing_key(key: &Key) -> hmac::Key {
    hmac::Key::new(hmac::HMAC_SHA256, &key.bytes)
}

fn hmac_tag(key: &Key, parts: &[&[u8]]) -> [u8; TAG_LEN] {
    tag_with(&signing_key(key), parts)
}

fn tag_with(signing: &hmac::Key, parts: &[&[u8]]) -> [u8; TAG_LEN] {
    let mut context = hmac::Context::with_key(signing);
    for part in parts {
        context.update(part);
    }
    let tag = context.sign();
    let mut out = [0u8; TAG_LEN];
    if let Some(head) = tag.as_ref().get(..TAG_LEN) {
        out.copy_from_slice(head);
    }
    out
}

/// The keyed tag of a 16-byte window, shared by enrollment and matching.
pub(super) fn window_tag(signing: &hmac::Key, window: &[u8]) -> [u8; TAG_LEN] {
    tag_with(signing, &[WINDOW_DOMAIN, window])
}

/// The keyed tag of a whole secret and its length, shared by enrollment and matching.
pub(super) fn secret_tag(signing: &hmac::Key, len: usize, secret: &[u8]) -> [u8; TAG_LEN] {
    let len_le = u32::try_from(len).unwrap_or(0).to_le_bytes();
    tag_with(signing, &[SECRET_DOMAIN, &len_le, secret])
}

fn first_u64_be(tag: &[u8; TAG_LEN]) -> u64 {
    let bytes: [u8; 8] = tag.get(..8).and_then(|s| s.try_into().ok()).unwrap_or([0; 8]);
    u64::from_be_bytes(bytes)
}

/// The filter's base `a` derived from `key`.
pub(super) fn filter_base(key: &Key) -> u64 {
    let tag = hmac_tag(key, &[FILTER_BASE_DOMAIN]);
    let reduced = first_u64_be(&tag).checked_rem(BASE_SPAN).unwrap_or(0);
    reduced.checked_add(2).unwrap_or(2)
}

/// The filter's offset `c` derived from `key`.
pub(super) fn filter_offset(key: &Key) -> u64 {
    let tag = hmac_tag(key, &[FILTER_OFFSET_DOMAIN]);
    first_u64_be(&tag).checked_rem(FIELD_PRIME).unwrap_or(0)
}

/// `value mod (2^61 - 1)`, folded with the Mersenne prime's end-around carry.
fn reduce_mod_field(value: u128) -> u64 {
    let prime = u128::from(FIELD_PRIME);
    let mut acc = value;
    loop {
        let folded = (acc & prime).checked_add(acc >> 61).unwrap_or(prime);
        if folded < prime {
            return u64::try_from(folded).unwrap_or(0);
        }
        acc = folded.saturating_sub(prime);
    }
}

pub(super) fn add_mod_field(left: u64, right: u64) -> u64 {
    u128::from(left).checked_add(u128::from(right)).map_or(0, reduce_mod_field)
}

fn mul_mod_field(left: u64, right: u64) -> u64 {
    u128::from(left).checked_mul(u128::from(right)).map_or(0, reduce_mod_field)
}

/// The window's polynomial `sum(i in 0..W: b[i] * a^(W-1-i)) mod p`, without the offset `c`.
pub(super) fn filter_polynomial(base: u64, window: &[u8]) -> u64 {
    let mut sum = 0u64;
    for &byte in window {
        sum = add_mod_field(mul_mod_field(sum, base), u64::from(byte));
    }
    sum
}

/// `a^(WINDOW_LEN - 1) mod p`, the weight of a window's outgoing first byte when sliding.
pub(super) fn leading_weight(base: u64) -> u64 {
    let mut weight = 1u64;
    let mut step = 0usize;
    let steps = WINDOW_LEN.saturating_sub(1);
    while step < steps {
        weight = mul_mod_field(weight, base);
        step = step.saturating_add(1);
    }
    weight
}

/// Slides the window polynomial one byte: removes `outgoing` at `leading` weight, shifts by
/// `base` and appends `incoming`.
pub(super) fn slide_filter(previous: u64, outgoing: u8, incoming: u8, base: u64, leading: u64) -> u64 {
    let removed = mul_mod_field(u64::from(outgoing), leading);
    let without =
        u128::from(previous).checked_add(u128::from(FIELD_PRIME)).and_then(|sum| sum.checked_sub(u128::from(removed))).unwrap_or(0);
    let shifted = reduce_mod_field(without);
    let next = u128::from(shifted).checked_mul(u128::from(base)).and_then(|product| product.checked_add(u128::from(incoming))).unwrap_or(0);
    reduce_mod_field(next)
}

/// `(c + sum(i in 0..W: b[i] * a^(W-1-i))) mod p`, computed with Horner's rule.
fn filter_value(key: &Key, window: &[u8]) -> u64 {
    let a = filter_base(key);
    add_mod_field(filter_polynomial(a, window), filter_offset(key))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn unhex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let raw = text.as_bytes();
    if raw.len() != N.checked_mul(2)? {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = raw.as_chunks::<2>();
    for (slot, pair) in out.iter_mut().zip(pairs) {
        let digit = |byte: u8| match byte {
            b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
            b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
            _ => None,
        };
        *slot = (digit(pair[0])?.checked_shl(4).unwrap_or(0)) | digit(pair[1])?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const KEY_BYTES: [u8; KEY_LEN] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

    fn fixed_key() -> Key {
        Key::from_bytes(KEY_BYTES)
    }

    #[test]
    fn constants_match_the_design() {
        assert_eq!(WINDOW_LEN, 16);
        assert_eq!(MIN_SECRET_LEN, 16);
        assert_eq!(MAX_SECRET_LEN, 4096);
        assert_eq!(TAG_LEN, 16);
        assert_eq!(KEY_LEN, 32);
        assert_eq!(FIELD_PRIME, (1u64 << 61) - 1);
    }

    #[test]
    fn generated_keys_differ_and_enroll_distinctly() {
        let first = Key::generate().expect("OS RNG");
        let second = Key::generate().expect("OS RNG");
        let secret = b"0123456789abcdef";
        let a = enroll(&first, "label", secret).expect("enroll");
        let b = enroll(&second, "label", secret).expect("enroll");
        // Odds of two random keys agreeing on either 128-bit tag or the filter are negligible.
        assert_ne!((a.secret_tag, a.window_tag, a.filter), (b.secret_tag, b.window_tag, b.filter));
    }

    #[test]
    fn secret_length_boundaries_are_enforced() {
        let key = fixed_key();
        for len in [0usize, 1, 15] {
            assert_eq!(enroll(&key, "label", &vec![b'a'; len]), Err(EnrollError::TooShort), "len {len}");
        }
        assert!(enroll(&key, "label", &[b'a'; 16]).is_ok());
        let longest = vec![b'a'; 4096];
        assert!(enroll(&key, "label", &longest).is_ok());
        let too_long = vec![b'a'; 4097];
        assert_eq!(enroll(&key, "label", &too_long), Err(EnrollError::TooLong));
    }

    #[test]
    fn labels_are_validated_without_quoting_them() {
        let key = fixed_key();
        let secret = b"0123456789abcdef";
        assert_eq!(enroll(&key, "", secret), Err(EnrollError::EmptyLabel));
        assert!(enroll(&key, &"a".repeat(64), secret).is_ok());
        assert!(enroll(&key, &"é".repeat(32), secret).is_ok(), "64 UTF-8 bytes");
        assert_eq!(enroll(&key, &"a".repeat(65), secret), Err(EnrollError::LabelTooLong));
        assert_eq!(enroll(&key, &"é".repeat(33), secret), Err(EnrollError::LabelTooLong), "66 UTF-8 bytes");
        for label in ["bad\nlabel", "tab\there", "nul\0here", "del\u{7f}here", "\u{85}"] {
            let err = enroll(&key, label, secret).expect_err("control character");
            assert_eq!(err, EnrollError::LabelNotPrintable, "{label:?}");
            assert!(!format!("{err}").contains(label));
        }
        assert_ne!(EnrollError::TooShort.to_string(), "");
        assert_ne!(EnrollError::TooLong.to_string(), "");
        assert_ne!(EnrollError::LabelTooLong.to_string(), "");
        assert!(!EnrollError::TooShort.to_string().contains("0123456789abcdef"));
    }

    #[test]
    fn tags_and_filter_match_the_independent_vector() {
        // Computed with Python's hmac/hashlib from docs/known-secrets.md for key bytes 0..31,
        // label "test" and the 16-byte secret "0123456789abcdef".
        let key = fixed_key();
        let entry = enroll(&key, "test", b"0123456789abcdef").expect("enroll");
        assert_eq!(entry.len, 16);
        assert_eq!(filter_base(&key), 632_047_755_126_341_600);
        assert_eq!(filter_offset(&key), 540_186_678_862_603_109);
        assert_eq!(filter_value(&key, b"0123456789abcdef"), 0x0431_26ce_40f1_2ce3);
        let record = entry.to_record(&key);
        assert_eq!(
            record,
            Record {
                label: "test".into(),
                len_mask: "c74a".into(),
                window_tag: "3ed2754f892f5a88bd78055450e2dfe5".into(),
                secret_tag: "9f48cd510f7745637c6a11a45736425c".into(),
                filter: "e32cf140ce263104".into(),
            }
        );
        let back = Entry::from_record(&key, &record).expect("round trip");
        assert_eq!(back, entry);
        let serialized = serde_json::to_value(&record).expect("serialize");
        assert_eq!(
            serialized,
            json!({
                "label": "test",
                "len_mask": "c74a",
                "window_tag": "3ed2754f892f5a88bd78055450e2dfe5",
                "secret_tag": "9f48cd510f7745637c6a11a45736425c",
                "filter": "e32cf140ce263104",
            })
        );
    }

    #[test]
    fn the_middle_window_is_used_and_length_is_tagged() {
        let key = fixed_key();
        let short = enroll(&key, "short", b"0123456789abcdef").expect("enroll");
        // Length 18: offset (18 - 16) / 2 = 1, so the middle window is bytes 1..17.
        let long = enroll(&key, "long", b"X0123456789abcdefY").expect("enroll");
        assert_eq!(long.len, 18);
        assert_eq!(short.window_tag, long.window_tag);
        assert_eq!(short.filter, long.filter);
        assert_ne!(short.secret_tag, long.secret_tag);
        // The window domain is separate from the whole-secret domain.
        assert_ne!(short.window_tag, short.secret_tag);
        // A 17-byte secret also has offset 0: same window, different whole-secret tag.
        let longer = enroll(&key, "longer", b"0123456789abcdefX").expect("enroll");
        assert_eq!(short.window_tag, longer.window_tag);
        assert_ne!(short.secret_tag, longer.secret_tag);
        // Another key gives different tags and filter for the same secret.
        let other = Key::from_bytes([9; KEY_LEN]);
        let elsewhere = enroll(&other, "short", b"0123456789abcdef").expect("enroll");
        assert_ne!(short.secret_tag, elsewhere.secret_tag);
        assert_ne!(short.window_tag, elsewhere.window_tag);
        assert_ne!(short.filter, elsewhere.filter);
    }

    #[test]
    fn fixed_vectors_for_longer_secrets_pin_the_middle_offset_and_mask() {
        let key = fixed_key();
        let record = enroll(&key, "test", &[b'Z'; 4096]).expect("enroll").to_record(&key);
        assert_eq!(record.len_mask, "62c6");
        assert_eq!(record.window_tag, "677977bda84ecb375576da8f8f3e2ae5");
        assert_eq!(record.secret_tag, "192fcea081d38cfbcd4e5ed20336aa7c");
        assert_eq!(record.filter, "081746fff054751c");
        let back = Entry::from_record(&key, &record).expect("round trip");
        assert_eq!(back.len, 4096);
    }

    #[test]
    fn record_round_trips_and_fields_have_fixed_lowercase_hex() {
        let key = fixed_key();
        for secret in [b"0123456789abcdef".as_slice(), &[b'q'; 17], &[b'w'; 100], &[b'e'; 4096]] {
            let entry = enroll(&key, "round-trip", secret).expect("enroll");
            let record = entry.to_record(&key);
            assert_eq!(record.label, "round-trip");
            assert_eq!(record.len_mask.len(), 4);
            assert_eq!(record.window_tag.len(), TAG_LEN * 2);
            assert_eq!(record.secret_tag.len(), TAG_LEN * 2);
            assert_eq!(record.filter.len(), 16);
            for text in [&record.len_mask, &record.window_tag, &record.secret_tag, &record.filter] {
                assert!(text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "not lowercase hex: {text}");
            }
            assert_eq!(Entry::from_record(&key, &record).expect("decode"), entry);
        }
    }

    #[test]
    fn len_mask_hides_the_length_and_needs_the_key() {
        let key = fixed_key();
        let a = enroll(&key, "a", b"0123456789abcdef").expect("enroll");
        let b = enroll(&key, "b", b"ZYXWVUTSRQPONMLK").expect("enroll");
        let record_a = a.to_record(&key);
        let record_b = b.to_record(&key);
        assert_ne!(record_a.len_mask, "1000", "the 16-byte length in little-endian hex");
        assert_ne!(record_a.len_mask, "0010", "the 16-byte length in big-endian hex");
        // Same length, different secret tag: the pad differs, so the mask is not the length.
        assert_eq!(a.len, b.len);
        assert_ne!(record_a.len_mask, record_b.len_mask);
        // With another key, the mask decodes to something else or fails validation.
        let other = Key::from_bytes([7; KEY_LEN]);
        match Entry::from_record(&other, &record_a) {
            Ok(entry) => assert_ne!(entry.len, a.len),
            Err(err) => assert!(matches!(err, RecordError::InvalidLength | RecordError::Label(_))),
        }
    }

    #[test]
    fn corrupted_records_are_rejected() {
        let key = Key::from_bytes([1; KEY_LEN]);
        let good = enroll(&key, "test", b"Z".repeat(16).as_slice()).expect("enroll").to_record(&key);
        assert_eq!(good.secret_tag, "2f9b3e6db1ac3601d2ce8c5bc8a8b163");
        assert_eq!(good.len_mask, "9eea");
        let with = |change: &dyn Fn(&mut Record)| {
            let mut record = good.clone();
            change(&mut record);
            Entry::from_record(&key, &record)
        };
        assert_eq!(with(&|r| r.label.clear()), Err(RecordError::Label(EnrollError::EmptyLabel)));
        assert_eq!(with(&|r| r.label = "a".repeat(65)), Err(RecordError::Label(EnrollError::LabelTooLong)));
        assert_eq!(with(&|r| r.label = "bad\n".into()), Err(RecordError::Label(EnrollError::LabelNotPrintable)));
        assert_eq!(with(&|r| r.len_mask = "9ee".into()), Err(RecordError::BadLengthMask));
        assert_eq!(with(&|r| r.len_mask = "9EEA".into()), Err(RecordError::BadLengthMask));
        assert_eq!(with(&|r| r.len_mask = "9gea".into()), Err(RecordError::BadLengthMask));
        assert_eq!(with(&|r| r.len_mask = "81ea".into()), Err(RecordError::InvalidLength), "L = 15");
        assert_eq!(with(&|r| r.len_mask = "8ffa".into()), Err(RecordError::InvalidLength), "L = 4097");
        assert!(with(&|r| r.len_mask = "8efa".into()).is_ok(), "L = 4096");
        assert_eq!(with(&|r| r.window_tag = r.window_tag.to_uppercase()), Err(RecordError::BadWindowTag));
        assert_eq!(
            with(&|r| {
                r.window_tag.pop();
            }),
            Err(RecordError::BadWindowTag)
        );
        assert_eq!(with(&|r| r.secret_tag = "zz".into()), Err(RecordError::BadSecretTag));
        assert_eq!(with(&|r| r.secret_tag.push('0')), Err(RecordError::BadSecretTag));
        assert_eq!(with(&|r| r.filter = "ffffffffffffffff".into()), Err(RecordError::BadFilter), "2^64 - 1");
        let prime = (FIELD_PRIME).to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(with(&|r| r.filter = prime.clone()), Err(RecordError::BadFilter), "filter = p");
        let below = (FIELD_PRIME - 1).to_le_bytes().iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert!(with(&|r| r.filter = below.clone()).is_ok(), "filter = p - 1");
        assert_eq!(with(&|r| r.filter = "E32CF140CE263104".into()), Err(RecordError::BadFilter));
        assert_eq!(
            with(&|r| {
                r.filter.pop();
            }),
            Err(RecordError::BadFilter)
        );
        // Error displays never quote the record.
        let err = with(&|r| r.secret_tag = "0123456789abcdef".into()).expect_err("bad secret tag");
        let text = format!("{err:?} {err}");
        assert!(!text.contains("0123456789abcdef"));
    }

    #[test]
    fn secret_does_not_appear_in_a_record() {
        let key = fixed_key();
        let secret = b"Zq9-xV7-pL3-mK8-wR2-nT5-yU6-iO1";
        let record = enroll(&key, "label", secret).expect("enroll").to_record(&key);
        let rendered = serde_json::to_vec(&record).expect("serialize");
        for window in secret.windows(4) {
            assert!(!rendered.windows(window.len()).any(|w| w == window), "record holds part of the secret");
        }
    }

    /// A low-entropy runtime-built secret no built-in detector finds: only a known matcher does.
    /// No four bytes of it are all hex digits, so a placeholder's random digest can't hold a window of it.
    fn phrase_secret() -> Vec<u8> {
        format!("{} phrase {} for matching", "gh".repeat(3), "jk".repeat(2)).into_bytes()
    }

    fn matcher_scanner(key: &Key, labels_and_secrets: &[(&str, &[u8])], matcher_first: bool) -> crate::Scanner {
        let entries: Vec<Entry> = labels_and_secrets.iter().map(|&(label, secret)| enroll(key, label, secret).expect("enroll")).collect();
        let matcher = Matcher::new(key, &entries).expect("matcher");
        let known: Box<dyn Detector> = Box::new(matcher);
        let mut detectors: Vec<Box<dyn Detector>> = Vec::new();
        if matcher_first {
            detectors.push(known);
            detectors.extend(crate::builtin());
        } else {
            detectors.extend(crate::builtin());
            detectors.push(known);
        }
        crate::Scanner::new(detectors)
    }

    #[test]
    fn a_known_hit_has_kind_known_label_and_placeholder_without_the_secret() {
        let key = fixed_key();
        let secret = phrase_secret();
        let scanner = matcher_scanner(&key, &[("my-label", &secret)], false);
        let mut input = b"prefix \xff ".to_vec();
        let start = input.len();
        input.extend_from_slice(&secret);
        let end = input.len();
        input.extend_from_slice(b" suffix");
        let scan = scanner.scan(&input).expect("scans");
        let [finding] = scan.report.findings() else { panic!("one finding: {:?}", scan.report) };
        assert_eq!(finding.kind(), Kind::of::<Known>());
        assert_eq!(finding.kind().name(), "known");
        assert_eq!(finding.label(), Some("my-label"));
        assert_eq!(finding.range(), start..end);
        let placeholder = finding.placeholder().as_str();
        let digest = placeholder.strip_prefix("[ERK:known:").and_then(|p| p.strip_suffix(']')).expect("[ERK:known:<digest>]");
        assert_eq!(digest.len(), 8, "{placeholder}");
        assert!(digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)), "{placeholder}");
        assert!(!placeholder.contains("my-label"), "the label stays out of the placeholder: {placeholder}");
        let expected = [b"prefix \xff ".as_slice(), placeholder.as_bytes(), b" suffix"].concat();
        assert_eq!(scan.redacted, expected);
        assert!(!scan.redacted.windows(secret.len()).any(|w| w == secret.as_slice()), "secret remains in the output");

        // Report debug and fields hold no window of the secret.
        let mut rendered = format!("{:?}", scan.report);
        rendered.push_str(&format!("{:?} {} {:?} {:?}", finding, finding.kind(), finding.placeholder(), finding.range()));
        for window in secret.windows(4) {
            assert!(!window.iter().all(u8::is_ascii_hexdigit), "a digest can hold {}", String::from_utf8_lossy(window));
            assert!(!rendered.as_bytes().windows(window.len()).any(|w| w == window), "report holds part of the secret: {rendered}");
        }

        // Same placeholder within one scanner for the same secret at another position, and redacting
        // twice changes nothing.
        let mut alone = b"x".to_vec();
        alone.extend_from_slice(&secret);
        let again = scanner.scan(&alone).expect("scans");
        assert_eq!(again.report.findings()[0].placeholder(), finding.placeholder());
        let twice = scanner.scan(&scan.redacted).expect("scans");
        assert!(twice.report.is_empty(), "{:?}", twice.report);
        assert_eq!(twice.redacted, scan.redacted);
    }

    #[test]
    fn the_same_secret_under_two_labels_gives_one_deterministic_finding() {
        let key = fixed_key();
        let secret = phrase_secret();
        let alpha_first = matcher_scanner(&key, &[("alpha", &secret), ("beta", &secret)], false);
        let beta_first = matcher_scanner(&key, &[("beta", &secret), ("alpha", &secret)], true);
        for scanner in [&alpha_first, &beta_first] {
            let scan = scanner.scan(&secret).expect("scans");
            let [finding] = scan.report.findings() else { panic!("one finding: {:?}", scan.report) };
            assert_eq!(finding.kind(), Kind::of::<Known>());
            assert_eq!(finding.label(), Some("alpha"));
            assert_eq!(finding.range(), 0..secret.len());
        }
    }

    #[test]
    fn a_known_secret_that_is_a_format_key_gets_the_representative_kind_and_label() {
        let key = fixed_key();
        let format_key = format!("ghp_{}", "aB3".repeat(12)).into_bytes();
        // Built-in detectors first (as in `builtin()` plus a matcher): the format hit has the same
        // range and runs first, so the finding is `github-pat` with no label.
        let builtin_first = matcher_scanner(&key, &[("my-known", &format_key)], false);
        let scan = builtin_first.scan(&format_key).expect("scans");
        let [finding] = scan.report.findings() else { panic!("one finding: {:?}", scan.report) };
        assert_eq!(finding.kind().name(), "github-pat");
        assert_eq!(finding.label(), None);
        assert!(!scan.redacted.windows(format_key.len()).any(|w| w == format_key.as_slice()));

        // A matcher first (or starting earlier/longer) is the representative: kind `known` with
        // its label, and the format hit inside it takes no slot.
        let matcher_first = matcher_scanner(&key, &[("my-known", &format_key)], true);
        let scan = matcher_first.scan(&format_key).expect("scans");
        let [finding] = scan.report.findings() else { panic!("one finding: {:?}", scan.report) };
        assert_eq!(finding.kind(), Kind::of::<Known>());
        assert_eq!(finding.label(), Some("my-known"));
        assert!(!scan.redacted.windows(format_key.len()).any(|w| w == format_key.as_slice()));
    }

    #[test]
    fn an_empty_matcher_leaves_the_builtin_scan_behavior_identical() {
        let key = fixed_key();
        let empty = Matcher::new(&key, &[]).expect("empty matcher");
        let mut detectors = crate::builtin();
        detectors.push(Box::new(empty));
        let with_empty = crate::Scanner::new(detectors);
        let default = crate::Scanner::default();
        let clean: &[u8] = b"plain text, nothing to find\n";
        let a = with_empty.scan(clean).expect("scans");
        let b = default.scan(clean).expect("scans");
        assert_eq!(a.report.findings(), b.report.findings());
        assert_eq!(a.redacted, b.redacted);
        let format_key = format!("ghp_{}", "aB3".repeat(12));
        let input = format!("token {format_key}\n");
        let a = with_empty.scan(input.as_bytes()).expect("scans");
        let b = default.scan(input.as_bytes()).expect("scans");
        let shape = |scan: &crate::Scan| -> Vec<(Kind, std::ops::Range<usize>, Option<String>)> {
            scan.report.findings().iter().map(|f| (f.kind(), f.range(), f.label().map(str::to_owned))).collect()
        };
        assert_eq!(shape(&a), shape(&b));
        assert_eq!(a.report.findings()[0].kind().name(), "github-pat");
        assert_eq!(a.report.findings()[0].label(), None);
        assert_eq!(crate::report::without_digests(&a.redacted), crate::report::without_digests(&b.redacted));
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// Upper-case letters no report field or kind name spells (Finding, Kind, Placeholder, Some,
        /// ERK): every fourth secret byte is one, so a four-byte window of a generated secret cannot
        /// appear in static report text by accident.
        const SAFE_UPPER: &[u8] = b"ABCDGHIJLMNOQTUVWXYZ";

        /// Random 16..=64 byte secrets in arbitrary surrounding bytes through a known matcher:
        /// the secret is found with kind `known`, its label and a fixed-shape placeholder, gone
        /// from the output, absent from every report field (four-byte windows included), and
        /// redacting twice changes nothing.
        #[test]
        fn a_generated_known_secret_is_redacted_reported_and_idempotent() {
            let surrounding = gens::bytes_len(0..=24);
            property(
                (gens::bytes_len(MIN_SECRET_LEN..=64), surrounding.clone(), surrounding),
                |cx, (mut secret, prefix, suffix): (Vec<u8>, Vec<u8>, Vec<u8>)| {
                    for (i, byte) in secret.iter_mut().enumerate() {
                        if i.checked_rem(4) == Some(0) {
                            let at = i.checked_div(4).unwrap_or(0).checked_rem(SAFE_UPPER.len()).unwrap_or(0);
                            if let Some(&safe) = SAFE_UPPER.get(at) {
                                *byte = safe;
                            }
                        }
                    }
                    let key = fixed_key();
                    let entry = enroll(&key, "generated", &secret).expect("enroll");
                    let matcher = Matcher::new(&key, &[entry]).expect("matcher");
                    let scanner = crate::Scanner::new(vec![Box::new(matcher)]);
                    let mut input = Vec::new();
                    input.extend_from_slice(&prefix);
                    let start = input.len();
                    input.extend_from_slice(&secret);
                    let end = input.len();
                    input.extend_from_slice(&suffix);
                    let scan = scanner.scan(&input).expect("scans");
                    let findings = scan.report.findings();
                    cx.collect("known hit");
                    // A hit can be widened over a multi-byte character at either end.
                    prop_assert!(findings.iter().any(|finding| finding.range().start <= start && finding.range().end >= end));
                    prop_assert!(!scan.redacted.windows(secret.len()).any(|window| window == secret.as_slice()));
                    for finding in findings {
                        prop_assert_eq!(finding.kind(), Kind::of::<Known>());
                        prop_assert_eq!(finding.label(), Some("generated"));
                        let placeholder = finding.placeholder().as_str();
                        let digest = placeholder.strip_prefix("[ERK:known:").and_then(|p| p.strip_suffix(']'));
                        prop_assert!(
                            digest.is_some_and(|d| d.len() == 8 && d.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))),
                            "{placeholder}"
                        );
                    }
                    let mut fields = vec![format!("{:?}", scan.report)];
                    for finding in findings {
                        fields.push(format!("{finding:?}"));
                        fields.push(finding.kind().to_string());
                        fields.push(finding.placeholder().as_str().to_owned());
                        fields.push(format!("{:?}", finding.range()));
                    }
                    for window in secret.windows(4) {
                        for field in &fields {
                            prop_assert!(
                                !field.as_bytes().windows(window.len()).any(|w| w == window),
                                "report field {field:?} holds {:?} of the secret",
                                String::from_utf8_lossy(window)
                            );
                        }
                    }
                    let twice = scanner.scan(&scan.redacted).expect("scans");
                    prop_assert!(twice.report.is_empty());
                    prop_assert_eq!(twice.redacted, scan.redacted);
                },
            )
            .cover("known hit", 99.0)
            .check();
        }
    }
}
