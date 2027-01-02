//! The windowed matcher for known secrets (design in `docs/known-secrets.md`).
//!
//! [`Matcher::find`] slides a fixed 16-byte window over the input and maintains the keyed rolling
//! filter in constant time per byte. The filter is only a prefilter: a filter hit computes the
//! window tag in constant time and compares it with the stored tags, and only a window-tag match
//! computes the whole-secret tag and verifies the exact span. Both tag comparisons go through
//! `subtle`'s `ct_eq`, so timing does not short-circuit them.
//!
//! The matcher owns an immutable table built from the key and entries; it is reusable for many
//! `find` calls and allocates nothing per input byte. Overlapping hits are all returned; merging
//! and redaction belong to the scanner. Streaming state (`StreamState`/`feed`/`finish`) is a later
//! issue; `find` is the whole-input adapter.

use std::collections::BTreeSet;
use std::fmt;
use std::ops::Range;

use ring::hmac;
use subtle::ConstantTimeEq as _;

use super::{
    Entry, FIELD_PRIME, Key, MAX_SECRET_LEN, MIN_SECRET_LEN, WINDOW_LEN, add_mod_field, filter_base, filter_offset, filter_polynomial,
    leading_weight, secret_tag, signing_key, slide_filter, window_tag,
};

const EMPTY: usize = usize::MAX;
const BITSET_BITS: usize = 1 << 16;
const BITSET_WORDS: usize = BITSET_BITS / 64;

/// One known secret found in the input, covering the whole secret from `range.start` to
/// `range.end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KnownHit {
    /// The entry's label; clear text, so it must not hold a secret.
    pub label: String,
    /// The whole secret's byte range in the input.
    pub range: Range<usize>,
}

/// Why a [`Matcher`] could not be built from its entries. No variant quotes input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatcherError {
    /// Two entries have the same label.
    DuplicateLabel,
    /// An entry's length is outside [`MIN_SECRET_LEN`]`..=`[`MAX_SECRET_LEN`] bytes.
    InvalidLength,
    /// An entry's filter is not below `2^61 - 1`.
    BadFilter,
}

impl fmt::Display for MatcherError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DuplicateLabel => f.write_str("duplicate entry label"),
            Self::InvalidLength => write!(f, "entry length is outside {MIN_SECRET_LEN}..={MAX_SECRET_LEN} bytes"),
            Self::BadFilter => f.write_str("entry filter is not a valid 61-bit value"),
        }
    }
}

impl std::error::Error for MatcherError {}

struct Bucket {
    filter: u64,
    start: usize,
    count: usize,
}

/// A reusable, immutable matcher built from a key and its enrolled entries.
///
/// Building validates the entries and groups them by filter in an open-addressed table with a
/// small bitset in front. `find` slides one 16-byte window at a time, updates the keyed rolling
/// filter with checked arithmetic, and verifies both keyed tags in constant time before emitting
/// a hit. It never keeps or reports secret bytes.
pub struct Matcher {
    signing: hmac::Key,
    base: u64,
    offset: u64,
    leading: u64,
    entries: Vec<Entry>,
    order: Vec<usize>,
    buckets: Vec<Bucket>,
    table: Vec<usize>,
    bitset: Box<[u64]>,
}

impl Matcher {
    /// Builds a matcher for `entries` under `key`.
    ///
    /// Labels must be unique, every length must be in [`MIN_SECRET_LEN`]`..=`[`MAX_SECRET_LEN`],
    /// and every filter must be below the field prime. Labels are clear text; entries hold only
    /// keyed hashes and the filter, never a secret.
    pub fn new(key: &Key, entries: &[Entry]) -> Result<Matcher, MatcherError> {
        let mut labels = BTreeSet::new();
        for entry in entries {
            if !(MIN_SECRET_LEN..=MAX_SECRET_LEN).contains(&entry.len) {
                return Err(MatcherError::InvalidLength);
            }
            if entry.filter >= FIELD_PRIME {
                return Err(MatcherError::BadFilter);
            }
            if !labels.insert(entry.label.as_str()) {
                return Err(MatcherError::DuplicateLabel);
            }
        }
        let base = filter_base(key);
        let offset = filter_offset(key);
        let leading = leading_weight(base);
        let signed = signing_key(key);
        let owned = entries.to_vec();

        let mut order: Vec<usize> = (0..owned.len()).collect();
        order.sort_by_key(|&index| owned.get(index).map_or(0, |entry| entry.filter));
        let mut buckets: Vec<Bucket> = Vec::new();
        let mut at = 0usize;
        while at < order.len() {
            let filter = owned.get(order.get(at).copied().unwrap_or(0)).map_or(0, |entry| entry.filter);
            let start = at;
            while at < order.len() {
                let current = owned.get(order.get(at).copied().unwrap_or(0)).map_or(0, |entry| entry.filter);
                if current != filter {
                    break;
                }
                at = at.saturating_add(1);
            }
            buckets.push(Bucket { filter, start, count: at.saturating_sub(start) });
        }

        let wanted = buckets.len().saturating_mul(2).max(2);
        let table_len = wanted.checked_next_power_of_two().unwrap_or(2);
        let mask = table_len.saturating_sub(1);
        let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
        let mut table = vec![EMPTY; table_len];
        let mut bitset = vec![0u64; BITSET_WORDS];
        for (bucket_index, bucket) in buckets.iter().enumerate() {
            let index = usize::try_from(bucket.filter & 0xffff).unwrap_or(0);
            let word = index >> 6;
            let bit = index & 63;
            let bit_mask = 1u64.checked_shl(u32::try_from(bit).unwrap_or(0)).unwrap_or(0);
            if let Some(slot) = bitset.get_mut(word) {
                *slot |= bit_mask;
            }
            let mut slot = usize::try_from(mix(bucket.filter) & mask_u64).unwrap_or(0);
            while table.get(slot).is_some_and(|&occupant| occupant != EMPTY) {
                slot = slot.saturating_add(1) & mask;
            }
            if let Some(cell) = table.get_mut(slot) {
                *cell = bucket_index;
            }
        }

        Ok(Matcher { signing: signed, base, offset, leading, entries: owned, order, buckets, table, bitset: bitset.into_boxed_slice() })
    }

    /// True when the matcher has no entries; [`Matcher::find`] then does no per-byte work.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The length of the shortest enrolled secret; with none enrolled, no text is long enough.
    pub(super) fn shortest_secret(&self) -> usize {
        self.entries.iter().map(|entry| entry.len).min().unwrap_or(usize::MAX)
    }

    /// Finds every occurrence of an enrolled secret in `input`.
    ///
    /// Hits are sorted by `range.start` then `label`; overlapping hits are all returned. A filter
    /// or window-tag match alone never emits a hit: both keyed tags must match. Any bytes are
    /// accepted, including non-UTF-8, and the span is always inside `input`.
    #[must_use]
    pub fn find(&self, input: &[u8]) -> Vec<KnownHit> {
        let mut hits = Vec::new();
        if self.is_empty() {
            return hits;
        }
        let Some(first) = input.get(..WINDOW_LEN) else { return hits };
        crate::work::add(input.len());
        let mut poly = filter_polynomial(self.base, first);
        for (pos, window) in input.windows(WINDOW_LEN).enumerate() {
            if pos != 0 {
                let outgoing = pos.checked_sub(1).and_then(|index| input.get(index)).copied().unwrap_or(0);
                let incoming = window.last().copied().unwrap_or(0);
                poly = slide_filter(poly, outgoing, incoming, self.base, self.leading);
            }
            let filter = add_mod_field(poly, self.offset);
            if !self.might_contain(filter) {
                continue;
            }
            let Some(bucket) = self.bucket(filter) else { continue };
            crate::work::add(WINDOW_LEN);
            let tag = window_tag(&self.signing, window);
            let end_of_bucket = bucket.start.saturating_add(bucket.count);
            let Some(indices) = self.order.get(bucket.start..end_of_bucket) else { continue };
            for &entry_index in indices {
                let Some(entry) = self.entries.get(entry_index) else { continue };
                if !tags_equal(&tag, &entry.window_tag) {
                    continue;
                }
                let offset = entry.len.checked_sub(WINDOW_LEN).and_then(|extra| extra.checked_div(2)).unwrap_or(0);
                let Some(start) = pos.checked_sub(offset) else { continue };
                let Some(end) = start.checked_add(entry.len) else { continue };
                let Some(candidate) = input.get(start..end) else { continue };
                crate::work::add(candidate.len());
                let whole = secret_tag(&self.signing, entry.len, candidate);
                if tags_equal(&whole, &entry.secret_tag) {
                    hits.push(KnownHit { label: entry.label.clone(), range: start..end });
                }
            }
        }
        hits.sort_by(|left, right| {
            left.range
                .start
                .cmp(&right.range.start)
                .then_with(|| left.label.cmp(&right.label))
                .then_with(|| left.range.end.cmp(&right.range.end))
        });
        hits
    }

    fn might_contain(&self, filter: u64) -> bool {
        let index = usize::try_from(filter & 0xffff).unwrap_or(0);
        let word = index >> 6;
        let bit = index & 63;
        let bit_mask = 1u64.checked_shl(u32::try_from(bit).unwrap_or(0)).unwrap_or(0);
        self.bitset.get(word).is_some_and(|value| value & bit_mask != 0)
    }

    fn bucket(&self, filter: u64) -> Option<&Bucket> {
        let mask = self.table.len().saturating_sub(1);
        let mask_u64 = u64::try_from(mask).unwrap_or(u64::MAX);
        let mut slot = usize::try_from(mix(filter) & mask_u64).unwrap_or(0);
        loop {
            let occupant = *self.table.get(slot)?;
            if occupant == EMPTY {
                return None;
            }
            let bucket = self.buckets.get(occupant)?;
            if bucket.filter == filter {
                return Some(bucket);
            }
            slot = slot.saturating_add(1) & mask;
        }
    }
}

fn mix(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

/// Whether two tags are the same, compared in constant time; tags of different lengths are not.
/// Not inlined: `find`'s loop over every byte stays small.
#[inline(never)]
fn tags_equal(left: &[u8], right: &[u8]) -> bool {
    left.ct_eq(right).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::known::{KEY_LEN, enroll};

    const KEY_BYTES: [u8; KEY_LEN] =
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];

    fn fixed_key() -> Key {
        Key::from_bytes(KEY_BYTES)
    }

    fn matcher_for(key: &Key, labels_and_secrets: &[(&str, &[u8])]) -> Matcher {
        let entries: Vec<Entry> = labels_and_secrets.iter().map(|&(label, secret)| enroll(key, label, secret).expect("enroll")).collect();
        Matcher::new(key, &entries).expect("matcher")
    }

    fn matcher_error(result: Result<Matcher, MatcherError>) -> MatcherError {
        match result {
            Err(error) => error,
            Ok(_) => panic!("expected Matcher::new to reject the entries"),
        }
    }

    #[test]
    fn tags_are_equal_only_in_every_byte_and_in_length() {
        let tag: [u8; 16] = std::array::from_fn(|at| u8::try_from(at).expect("small"));
        assert!(tags_equal(&tag, &tag.clone()));
        assert!(tags_equal(&[], &[]));
        for at in 0..tag.len() {
            for bit in 0..8 {
                let mut other = tag;
                other[at] ^= 1 << bit;
                assert!(!tags_equal(&tag, &other), "byte {at}, bit {bit}");
            }
            assert!(!tags_equal(&tag, &tag[..at]), "the first {at} bytes");
            assert!(!tags_equal(&tag[..at], &tag), "the first {at} bytes");
        }
    }

    /// What the benchmarks' reports count (docs/ci.md): the text once, and what is hashed.
    #[test]
    fn the_bytes_read_are_counted() {
        let key = fixed_key();
        let secret = b"a-known-secret-of-some-length-0123456789";
        let matcher = matcher_for(&key, &[("one", secret)]);
        let text = [b"before ".as_slice(), secret, b" after"].concat();
        let read = crate::work::of(|| assert_eq!(matcher.find(&text).len(), 1));
        assert_eq!(read, text.len() + WINDOW_LEN + secret.len());
    }

    #[test]
    fn a_known_secret_is_found_at_every_offset_in_any_surrounding() {
        let key = fixed_key();
        let secret: &[u8] = b"Zq9-xV7-pL3-mK8-wR2-nT5-yU6-iO1";
        let matcher = matcher_for(&key, &[("label", secret)]);
        let prefixes: &[&[u8]] = &[b"", b"plain ascii prefix ", "héllo 🌍 ".as_bytes(), b"\xff\x00\x80\xfe\xc3\x28"];
        let suffixes: &[&[u8]] = &[b"", b" suffix", "—end".as_bytes(), b"\xfe\xff\x10"];
        for prefix in prefixes {
            for suffix in suffixes {
                for cut in 0..=prefix.len() {
                    let mut input = Vec::new();
                    input.extend_from_slice(prefix.get(..cut).unwrap_or_default());
                    let start = input.len();
                    input.extend_from_slice(secret);
                    let end = input.len();
                    input.extend_from_slice(suffix);
                    let hits = matcher.find(&input);
                    assert_eq!(hits, vec![KnownHit { label: "label".to_owned(), range: start..end }], "{prefix:?}/{cut}/{suffix:?}");
                }
            }
        }
    }

    #[test]
    fn multiple_entries_labels_lengths_and_duplicate_secrets() {
        let key = fixed_key();
        let first: &[u8] = b"0123456789abcdef";
        let second: &[u8] = b"a different secret of length twenty-four";
        let third: &[u8] = b"another-secret-with-odd-length-19";
        let entries: Vec<Entry> = vec![
            enroll(&key, "first", first).expect("enroll"),
            enroll(&key, "second", second).expect("enroll"),
            enroll(&key, "third", third).expect("enroll"),
            enroll(&key, "dup-a", first).expect("enroll"),
            enroll(&key, "dup-b", first).expect("enroll"),
        ];
        let matcher = Matcher::new(&key, &entries).expect("matcher");
        let mut input = Vec::new();
        input.extend_from_slice(b"lead ");
        let first_start = input.len();
        input.extend_from_slice(first);
        let first_end = input.len();
        input.extend_from_slice(b" gap ");
        let second_start = input.len();
        input.extend_from_slice(second);
        let second_end = input.len();
        input.extend_from_slice(b" gap ");
        let third_start = input.len();
        input.extend_from_slice(third);
        let third_end = input.len();
        input.extend_from_slice(b" trail");
        let hits = matcher.find(&input);
        let expected = vec![
            KnownHit { label: "dup-a".to_owned(), range: first_start..first_end },
            KnownHit { label: "dup-b".to_owned(), range: first_start..first_end },
            KnownHit { label: "first".to_owned(), range: first_start..first_end },
            KnownHit { label: "second".to_owned(), range: second_start..second_end },
            KnownHit { label: "third".to_owned(), range: third_start..third_end },
        ];
        assert_eq!(hits, expected);

        let mut near_miss = Vec::new();
        near_miss.extend_from_slice(b"head ");
        near_miss.extend_from_slice(b"X123456789abcdef");
        near_miss.extend_from_slice(b" tail");
        assert_eq!(matcher.find(&near_miss), Vec::<KnownHit>::new());

        let other_key = Key::from_bytes([9; KEY_LEN]);
        let elsewhere = Matcher::new(&other_key, &entries).expect("matcher under another key");
        assert_eq!(elsewhere.find(&input), Vec::<KnownHit>::new(), "wrong key must miss");
    }

    #[test]
    fn empty_matcher_and_length_boundaries() {
        let key = fixed_key();
        let empty = Matcher::new(&key, &[]).expect("empty matcher");
        assert!(empty.is_empty());
        assert_eq!(empty.find(b"anything at all"), Vec::<KnownHit>::new());

        let shortest = b"0123456789abcdef";
        let longest = vec![b'Z'; MAX_SECRET_LEN];
        let matcher = matcher_for(&key, &[("short", shortest), ("long", &longest)]);
        assert!(!matcher.is_empty());
        let mut input = Vec::new();
        input.extend_from_slice(b"before ");
        let short_start = input.len();
        input.extend_from_slice(shortest);
        let short_end = input.len();
        input.extend_from_slice(b" middle ");
        let long_start = input.len();
        input.extend_from_slice(&longest);
        let long_end = input.len();
        input.extend_from_slice(b" after");
        assert_eq!(
            matcher.find(&input),
            vec![
                KnownHit { label: "short".to_owned(), range: short_start..short_end },
                KnownHit { label: "long".to_owned(), range: long_start..long_end },
            ]
        );
    }

    #[test]
    fn a_shared_middle_window_hits_only_the_matching_secret() {
        let key = fixed_key();
        let window = b"0123456789abcdef";
        let mut secret_a = window.to_vec();
        secret_a.push(b'A');
        let mut secret_b = window.to_vec();
        secret_b.push(b'B');
        let entry_a = enroll(&key, "a", &secret_a).expect("enroll");
        let entry_b = enroll(&key, "b", &secret_b).expect("enroll");
        assert_eq!(entry_a.window_tag, entry_b.window_tag);
        assert_eq!(entry_a.filter, entry_b.filter);
        assert_ne!(entry_a.secret_tag, entry_b.secret_tag);
        let matcher = Matcher::new(&key, &[entry_a, entry_b]).expect("matcher");

        let mut input = Vec::new();
        input.extend_from_slice(b"...");
        let start = input.len();
        input.extend_from_slice(&secret_a);
        let end = input.len();
        input.extend_from_slice(b"...");
        assert_eq!(matcher.find(&input), vec![KnownHit { label: "a".to_owned(), range: start..end }]);

        let mut input_b = Vec::new();
        input_b.extend_from_slice(b"...");
        let start_b = input_b.len();
        input_b.extend_from_slice(&secret_b);
        let end_b = input_b.len();
        input_b.extend_from_slice(b"...");
        assert_eq!(matcher.find(&input_b), vec![KnownHit { label: "b".to_owned(), range: start_b..end_b }]);
    }

    #[test]
    fn filter_and_window_collisions_without_both_tags_are_no_hit() {
        let key = fixed_key();
        let a: &[u8] = b"AAAAAAAAAAAAAAAA";
        let b: &[u8] = b"BBBBBBBBBBBBBBBB";
        let entry_a = enroll(&key, "a", a).expect("enroll");
        let mut entry_b = enroll(&key, "b", b).expect("enroll");
        entry_b.filter = entry_a.filter;
        let matcher = Matcher::new(&key, &[entry_a.clone(), entry_b]).expect("matcher");
        assert_eq!(
            matcher.find(a),
            vec![KnownHit { label: "a".to_owned(), range: 0..16 }],
            "the colliding entry's window tag must reject it"
        );

        let mut bad_window = entry_a.clone();
        bad_window.window_tag[0] ^= 0xff;
        let matcher = Matcher::new(&key, &[bad_window]).expect("matcher");
        assert_eq!(matcher.find(a), Vec::<KnownHit>::new(), "window tag mismatch must reject");

        let mut bad_secret = entry_a.clone();
        bad_secret.secret_tag[0] ^= 0xff;
        let matcher = Matcher::new(&key, &[bad_secret]).expect("matcher");
        assert_eq!(matcher.find(a), Vec::<KnownHit>::new(), "secret tag mismatch must reject");
    }

    #[test]
    fn matcher_rejects_bad_entries() {
        let key = fixed_key();
        let secret: &[u8] = b"0123456789abcdef";
        let good = enroll(&key, "good", secret).expect("enroll");

        let mut second = enroll(&key, "good", b"fedcba9876543210").expect("enroll");
        assert_eq!(matcher_error(Matcher::new(&key, &[good.clone(), second.clone()])), MatcherError::DuplicateLabel);
        second.label = "other".to_owned();

        for len in [0usize, 1, MIN_SECRET_LEN.saturating_sub(1), MAX_SECRET_LEN.saturating_add(1)] {
            let mut bad = good.clone();
            bad.len = len;
            assert_eq!(matcher_error(Matcher::new(&key, &[bad])), MatcherError::InvalidLength, "len {len}");
        }
        for filter in [FIELD_PRIME, u64::MAX] {
            let mut bad = good.clone();
            bad.filter = filter;
            assert_eq!(matcher_error(Matcher::new(&key, &[bad])), MatcherError::BadFilter, "filter {filter}");
        }
        let mut edge = good.clone();
        edge.filter = FIELD_PRIME.checked_sub(1).expect("p - 1");
        assert!(Matcher::new(&key, &[edge]).is_ok());

        for err in [MatcherError::DuplicateLabel, MatcherError::InvalidLength, MatcherError::BadFilter] {
            let text = format!("{err} {err:?}");
            assert_ne!(text, "");
            assert!(!text.contains("0123456789abcdef"));
        }
    }

    #[test]
    fn arbitrary_bytes_never_panic_and_hits_stay_in_bounds() {
        let key = fixed_key();
        let matcher = matcher_for(&key, &[("a", b"AAAAAAAAAAAAAAAA"), ("b", b"another-secret-0002")]);
        let mut rng = 0x1234_5678_9abc_def1u64;
        let mut buffer = Vec::new();
        for len in [0usize, 1, 15, 16, 17, 31, 32, 64, 257] {
            buffer.clear();
            for _ in 0..len {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                buffer.push(u8::try_from(rng & 0xff).unwrap_or(0));
            }
            for hit in matcher.find(&buffer) {
                assert!(hit.range.start < hit.range.end && hit.range.end <= buffer.len());
                assert!(hit.label == "a" || hit.label == "b");
            }
        }
        assert_eq!(matcher.find(&[0xff; 15]), Vec::<KnownHit>::new());
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "timing is the feature: a quadratic scan takes minutes here, a linear one milliseconds")]
    fn a_repeated_middle_window_scans_in_linear_time() {
        let key = fixed_key();
        let window = b"0123456789abcdef";
        let matcher = matcher_for(&key, &[("known", window)]);
        let size = 1usize << 20;
        let mut input = Vec::with_capacity(size);
        while input.len() < size {
            input.extend_from_slice(window);
        }
        let started = std::time::Instant::now();
        let hits = matcher.find(&input);
        let elapsed = started.elapsed();
        assert_eq!(hits.len(), size.checked_div(WINDOW_LEN).unwrap_or(0));
        assert!(elapsed < crate::test_time::cap(30), "{elapsed:?}");
    }

    mod props {
        use super::*;
        use tear_pbt::prelude::*;
        use tear_pbt::property;

        /// Random secrets, surrounding bytes, offsets and byte flips: the secret is found at its
        /// range, and a one-byte change anywhere in the secret is missed.
        #[test]
        fn a_generated_secret_is_found_and_a_one_byte_change_is_missed() {
            let key = fixed_key();
            let surrounding = gens::bytes_len(0..=24);
            property(
                (
                    gens::bytes_len(MIN_SECRET_LEN..=64),
                    surrounding.clone(),
                    surrounding,
                    gens::usize_range(0..=24),
                    gens::usize_range(0..=63),
                ),
                |cx, (secret, prefix, suffix, cut, flip): (Vec<u8>, Vec<u8>, Vec<u8>, usize, usize)| {
                    let entry = enroll(&key, "generated", &secret).expect("enroll");
                    let matcher = Matcher::new(&key, &[entry]).expect("matcher");
                    let mut input = Vec::new();
                    let prefix_len = cut.min(prefix.len());
                    input.extend_from_slice(prefix.get(..prefix_len).unwrap_or_default());
                    let start = input.len();
                    input.extend_from_slice(&secret);
                    let end = input.len();
                    input.extend_from_slice(&suffix);
                    let expected = KnownHit { label: "generated".to_owned(), range: start..end };
                    let hits = matcher.find(&input);
                    prop_assert!(hits.contains(&expected));

                    let mut occurrences = 0usize;
                    for window in input.windows(secret.len()) {
                        if window == secret.as_slice() {
                            occurrences = occurrences.saturating_add(1);
                        }
                    }
                    if occurrences == 1 {
                        cx.collect("single occurrence");
                        prop_assert_eq!(hits, vec![expected.clone()]);
                    }

                    let at = flip.checked_rem(secret.len()).unwrap_or(0);
                    let mut changed = input.clone();
                    if let Some(byte) = changed.get_mut(start.saturating_add(at)) {
                        *byte ^= 0x01;
                    }
                    let changed_hits = matcher.find(&changed);
                    prop_assert!(!changed_hits.iter().any(|hit| hit.range == (start..end)));
                    if occurrences == 1 {
                        prop_assert!(changed_hits.is_empty());
                    }
                },
            )
            .cover("single occurrence", 50.0)
            .check();
        }
    }
}
