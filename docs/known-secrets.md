# Known secrets by keyed hashes

Known-secret matching finds the user's own secrets in text without storing them in clear. It
keeps a keyed hash of each enrolled secret, slides a fixed window over the input, and redacts a
known secret only when the whole secret matches. This is the design for issue #8; issues #9
(store), #10 (matcher), #11 (sources), #12 (placeholders and reports), #13 and #14 (streaming)
implement it.

erk is a best effort, not a guarantee: a transformed secret, or one shorter or longer than the
limits below, passes through unchanged unless another detector finds it.

## Scheme

Crypto is `HMAC-SHA256` from `ring`, already a workspace dependency; no new dependency and no
`aws-lc-rs`. Tags are the first 16 bytes (128 bits) of the HMAC output.

| Parameter | Value | Reason |
| --- | --- | --- |
| Key | 32 random bytes (256 bits), one per store | Drawn from the OS RNG; never derived from a password |
| Tag | 128 bits of HMAC-SHA256 | Collision odds negligible (table below); 32 bits are too few |
| Window length `W` | 16 bytes | Fixed on both sides; shorter secrets are rejected at enrollment |
| Enrolled secret length `L` | 16 to 4096 bytes | Bounds the match span and the streaming buffer (#13) |
| Window offset `o` | `(L - W) / 2` | Middle window: avoids shared PEM headers and provider prefixes |
| Prefilter | 64-bit keyed rolling polynomial | One update per input byte; keyed so the store is not dictionary-testable |

Every enrolled secret has three values, all keyed with the store's master key `k` and domain
separated (the strings below are ASCII prefixes; `u32_le` is the length in little endian bytes):

```
secret_tag = HMAC-SHA256(k, "erk:secret:v1\0" || u32_le(L) || secret)[0..16]
window_tag = HMAC-SHA256(k, "erk:window:v1\0" || secret[o..o+W])[0..16]
filter     = (c + sum(i in 0..W: b[i] * a^(W-1-i))) mod (2^61 - 1)
```

The filter's base `a` and offset `c` are derived from `k` with HMAC-SHA256 and fixed domain
strings. The polynomial is over the prime field `p = 2^61 - 1`; `a` is reduced into `[2, p - 2]`.
Two distinct 16-byte windows collide in the filter with odds at most `15 / (p - 2)` over the
random base. The filter is a prefilter only: it never decides a hit.

### Matching rule

1. Slide a `W`-byte window over the input at every offset `p`, maintaining the keyed rolling
   filter in constant time per byte.
2. On a filter match, compute `window_tag` of `input[p..p+W]` and compare it in constant time
   with stored window tags. On a match, the candidate starts at `s = p - o`; `s` must not be
   before the input start.
3. Compute `secret_tag` of `input[s..s+L]` and compare it with the stored tag. Only when both
   tags match is there a finding, covering all `L` bytes from `s` with the entry's label.
4. Overlapping findings merge and are redacted by the existing scanner rules; #12 gives known
   hits the kind `known`. A filter or single window match never redacts anything.

The secret is matched on exact bytes, at any offset and in any surrounding text. Nothing is
fuzzy: a changed, escaped, wrapped or encoded secret does not match.

### Short and long secrets

- **Shorter than 16 bytes** is rejected at enrollment with an explicit `TooShort` error (never
  echoing the secret). Matching a short secret would need a window per possible length at every
  input byte, and short secrets are the easiest to guess offline if the key is ever stolen. #11
  reports how many source values were skipped for being too short.
- **Longer than 4096 bytes** is rejected with `TooLong`. The cap bounds the streaming carry
  buffer (#13) and verification cost; large PEM private keys are already caught by the
  `private-key-block` format detector. The cap can become a setting later.
- **Between 16 and 4096 bytes** uses one 16-byte window at the middle offset plus the whole-secret
  tag. One window per secret is enough because the input slides over every byte; no overlapping
  or tiled windows per secret are stored. The middle offset avoids a shared header (`-----BEGIN`,
  an API prefix) matching many labels and triggering verification repeatedly; it is derived
  from `L`, so no extra metadata is stored.

### Rejected alternatives

- **SHA-256 of `key || window`** instead of HMAC: length extension and non-standard keying;
  HMAC-SHA256 is already available in `ring`.
- **32-bit tags**, like the placeholder digest: a 64 MiB scan against 1,000 entries expects
  about 15.6 random window matches. 64-bit tags would be 3.6e-9 per scan; 128 bits leave a wide
  margin. The 32-bit placeholder digest names findings within one scanner; it is not a match
  store.
- **A single window match as a finding**: it confirms only 16 bytes, so a shared substring would
  be over-redacted. Requiring the whole-secret tag is what prevents that.
- **All offsets or tiled windows per secret**: storage grows with `L`, the store leaks equality
  of every shared 16-byte substring, and whole-secret verification makes them unnecessary.
- **Variable-length windows per secret**: each input byte would need one HMAC per distinct
  enrolled length, or a separate matcher pass per length.
- **Salted hashes instead of a keyed hash**: a salt is stored with the hash, so a stolen store
  still allows an offline dictionary attack. Only a key held elsewhere stops that.
- **Key stored beside the hash in the same file or record**: one stolen file then allows offline
  guessing; the key is a separate secret.

## Key handling

- **Generation.** 32 bytes from `ring::rand::SystemRandom`. The HMAC is not a password KDF:
  never derive the key from a passphrase without a real KDF; a passphrase-protected key is
  future work, not this design.
- **Where it lives.** In a separate file from the store, in the user's private state directory
  (for example `$XDG_DATA_HOME/erk/key`, or the platform equivalent), mode 0600 in a 0700
  directory on Unix, created without overwriting an existing file and refusing a world- or
  group-readable existing key. On Windows, restrict the file ACL as far as std allows and say so
  in the docs. An OS keychain would add platform dependencies and is left as a later option; an
  environment variable leaks to child processes, `/proc` and crash logs and is not a default
  (tests use an in-memory key).
- **Handling.** The key type has no `Debug`, `Display` or accessor that prints it; it is never
  logged, written to the store, or passed on the command line. The filter base and offset are
  subkeys derived with distinct HMAC domain strings; they are never written in clear either.
- **Loss and rotation.** HMAC tags cannot be re-keyed from the hashes: there is no plaintext to
  re-hash, and a reversible stored form would defeat the design. A lost key makes the store
  useless, and a new key requires re-enrolling the secrets from their sources (#11) or, for a
  transition, keeping the old key in a key-id slot until re-enrollment finishes (#9 can add key
  ids later). Rotating a key makes old entries miss, never match wrongly.

## What the store holds

The store is I/O and lives outside `erk-scan` (#9). The pure computation of tags lives in
`erk-scan`; the store file has these fields:

| Field | Size | Meaning |
| --- | --- | --- |
| `version` | 1 | Format version, 1 |
| `label` | 1-64 printable UTF-8 bytes, no control bytes | User-chosen, unique; reported on a hit |
| `len_mask` | 2 bytes, hex | `L` XOR `HMAC-SHA256(k, "erk:len:v1\0" || secret_tag)[0..2]` |
| `window_tag` | 16 bytes, hex | Keyed tag of the middle 16-byte window |
| `secret_tag` | 16 bytes, hex | Keyed tag of the whole secret and its length |
| `filter` | 8 bytes, hex | Keyed rolling-prefilter value (61-bit value, little endian) |

A JSON document with `version` and an `entries` array sorted by label holds them; timestamps are
not stored. Loading validates the version, label, hex lengths, unique labels and that the
unmasked `L` is in 16..=4096; a malformed row is an error that never quotes the input. The store
is written atomically (temporary file in the same directory, mode 0600, then rename), by one process
at a time (a lock on `.known.json.lock`), and once for all the values of one `known add`. `add` takes
a secret, hashes it and drops it; `remove` takes a label; `list` returns labels only, never
secrets (and need not show lengths). The store bytes hold no secret or part of one.

Lengths are masked so a stolen store alone does not reveal them; with the key and `secret_tag`
the mask recovers `L`. A store file is not authenticated as a whole: without the key an attacker
cannot forge tags, and corrupting tags or labels causes misses or errors, not false matches.
Labels are clear text: tell users not to put a secret in a label.

## Threat model

### What an attacker with the store learns

**Without the key.** The store reveals:

- the format version, the number of entries and the user-chosen labels;
- random-looking tags and filters: no bytes of a secret, no confirmation of a guess offline, and
  no way to test dictionary candidates;
- equality: two rows with the same `secret_tag` hold the same secret, and two with the same
  `window_tag` (or `filter`) share the same middle 16-byte window. This leaks duplicate secrets
  and shared substrings, not their bytes;
- nothing about length: `len_mask` is a one-time-pad XOR of a 2-byte keyed pad, uniform to
  someone without the key (the label may hint, and `list` shows the label).

It cannot recover a secret's bytes or length, cannot tell whether an enrolled secret appears in
text without scanning, and cannot forge a tag for a guessed secret. Even a low-entropy secret is
safe from an offline attack against this file alone. Two caveats: a label the user filled with
the secret is plaintext, and **the scanner is an online oracle** - anyone who can submit chosen
text to a scanner with this store and see redactions can test a guess without the key. Keep the
matcher behind the user boundary, as with one `Scanner` per run; tag comparisons are constant
time so local timing does not short-circuit them. **Frequency**: the store records no occurrence
counts, timestamps or scan history; a scan's report reveals occurrences only to its caller.

**With the key.** Together with the store, the attacker can unmask lengths and compute
`window_tag` and `secret_tag` for any candidate, then compare with the store offline. That is a
confirmation and dictionary attack: weak or short secrets fall quickly, and HMAC-SHA256 is fast
(no memory-hard KDF), so the key must be protected like a password. They can also enroll
arbitrary entries or corrupt the store. 128-bit tags still make reversing a high-entropy secret
or finding a collision infeasible; the attack is guessing candidates, not inverting the tag.
With the key alone and no store, there are no tags to compare and no secret is revealed.

**Not protected against.** Secrets transformed after enrollment (base64, URL encoding, JSON
escaping, line wrapping, case changes), secrets never enrolled, secrets shorter than 16 or
longer than 4096 bytes, a compromised key file or same-user/root attacker, memory dumps or swap
during `add` or scan, secrets in process arguments or environment variables, a lost or rotated
key, or tampering that causes misses. The store does not itself hide that the user has enrolled
secrets, how many, or their labels.

### False match rate

Let `N` be the number of stored entries, `M` input bytes, `T = max(0, M - W + 1)` window
positions (for the default 64 MiB input limit, `T = 2^26`), and `p = 2^61 - 1`. A collision is
a tag or filter match from different bytes; it is checked by the next, independent tag:

| Event | Odds per scan | Effect |
| --- | --- | --- |
| Filter collision with one stored window | at most `T * N * 15 / (p - 2)` | One extra window HMAC, then rejected |
| Window tag collision with one stored window | `T * N / 2^128` | One extra whole-secret HMAC |
| Report on input that does not contain the secret | `T * N / 2^256` (both tags) | A false finding; plus `2^-8L` per position if random input literally equals a secret |
| Birthday collision among `N` stored 128-bit tags | `N * (N - 1) / 2^129` | Two entries share a tag; harmless, both still checked by their other tag |

At `M = 64 MiB` (`T = 2^26`):

| `N` | Filter probes | Window tag matches | False findings (both tags) | Stored-tag birthday |
| ---: | ---: | ---: | ---: | ---: |
| 10 | 4.4e-9 | 2.0e-30 | 5.8e-69 | 1.3e-37 |
| 100 | 4.4e-8 | 2.0e-29 | 5.8e-68 | 1.5e-35 |
| 1,000 | 4.4e-7 | 2.0e-28 | 5.8e-67 | 1.5e-33 |
| 10,000 | 4.4e-6 | 2.0e-27 | 5.8e-66 | 1.5e-31 |

The conservative bound on any false report, including random input literally matching a 16-byte
secret, is the window-tag column (2.0e-28 per 64 MiB scan at 1,000 entries). For longer secrets
the exact-match term shrinks as `2^-8L`. Filter collisions among stored entries are also
harmless: at `N = 1,000` the birthday odds in the 61-bit filter are about 2.2e-13, and a shared
filter still requires each entry's tags to verify. Odds scale linearly with `M`. A false filter
or window match costs one HMAC, not a false finding.

## Performance

The matcher runs on every byte, so the plaintext-byte cost must be small and crypto must stay off
the hot path:

- **Per byte:** one rolling filter update (a multiply-add modulo `2^61 - 1`) and one table
  probe. No HMAC.
- **On a filter match:** one `HMAC-SHA256` of 16 bytes for `window_tag`; only on its match one
  HMAC over the `L`-byte candidate span for `secret_tag`. For normal text these are rare: with
  1,000 entries and 64 MiB, the table above predicts under one extra HMAC per scan.
- **Lookup:** an open-addressed map or sorted array of the stored 64-bit filters to entry
  indices; a small bitset can reject almost all bytes before the map probe. The exact structure
  is #10's choice; it must stay linear in input bytes and allocate nothing per byte.
- **Bounds:** rolling state is constant. Verification reads at most `L <= 4096` bytes; an input
  that repeats a stored window can force a whole-secret HMAC per position, so worst-case work is
  `O(M * L)` with `L` bounded by 4096, while normal scans are `O(M)` with small constants.
  `ring` is already in the workspace and builds on every target; no unsafe code.
- **Streaming:** the matcher is a byte-stream automaton (rolling state plus a carry buffer of at
  most `max_enrolled_len` bytes, zero when the store is empty). Bytes older than the longest
  secret that could still start in them are emitted; arbitrary chunk splits give the same hits
  as a whole-input scan. In the scanner, `Scanner::stream()` returns a `StreamScanner` that runs
  every detector (including an attached `Matcher`) over a bounded carry window of
  `STREAM_CARRY_BYTES`; its placeholders and final bytes equal a whole-input scan. #14 adds the
  exhaustive per-detector split tests.
- **Measurement:** no numbers are published here. #10 adds a benchmark row to
  [`benchmarks.md`](benchmarks.md) (bytes per second, date, machine, command) reproducing it and
  a bullet in [`benchmarks-pending.md`](benchmarks-pending.md) until measured.

## Interface sketch for #9-#14

`erk-scan` stays pure (no I/O, no async):

- Constants: `WINDOW_LEN = 16`, `MIN_SECRET_LEN = 16`, `MAX_SECRET_LEN = 4096`,
  `TAG_LEN = 16`.
- `Key`: 32 bytes; constructors from OS RNG (`Key::generate`) or bytes (`Key::from_bytes`);
  no `Debug`, `Display` or public byte accessor; never logged.
- `Entry` (a store row in memory): `label`, `len`, `window_tag`, `secret_tag`, `filter`, with
  length masking on serialization (`Entry::to_record(&Key)`, `Entry::from_record(&Key, record)`).
- `enroll(&Key, label, secret) -> Result<Entry, EnrollError>`; errors are `TooShort`,
  `TooLong`, `EmptyLabel`, none holding secret bytes.
- `Matcher::new(&Key, entries) -> Result<Matcher, StoreError>` (rejects bad lengths, duplicate
  labels, malformed records); `Matcher::is_empty()`. The matcher owns an immutable entry table.
- Streaming state: `Matcher::state(&self) -> StreamState`; `StreamState::feed(&mut self, chunk:
  &[u8], hits: &mut Hits)` and `finish(&mut self, hits)` push `KnownHit { label, range }` in
  input order. A whole-input adapter implements the existing `Detector` trait by feeding one
  slice and finishing. Invariants: never panics on any bytes, never reads past its input,
  verifies both tags before emitting, is deterministic across chunk boundaries, and its state is
  bounded by `max_enrolled_len`.
- Store side (#9, outside `erk-scan`, e.g. in the CLI): `Store::open(store_path, key_path)`,
  `add(label, secret)`, `remove(label)`, `list() -> Vec<Label>`, `load(&Key) -> Matcher`, with
  atomic 0600 writes, 0600 `O_EXCL` key creation, and typed errors that never quote the secret.
  #11 calls `add` from env, `.env` and password-manager sources and drops each value; nothing is
  printed or logged.
- Scanner and report (#12): a known hit has kind `known` and the entry's label in its `Finding`.
  The placeholder is `[ERK:known:<digest>]`, the existing fixed-width shape and digest, with the
  label kept in the report rather than inside the placeholder. `Matcher` implements `Detector`,
  merging follows the representative hit's kind and label, redaction stays idempotent and the
  report never holds secret bytes.

Property and regression test hooks for #9-#14: store bytes and serialized records contain no
secret or substring of it; `enroll` accepts/rejects at the length boundaries; matching finds a
known secret at every offset and in arbitrary surrounding text; every chunk split (one byte,
every single split, several chunks) gives the same hits as whole input; same secret gets the
same placeholder in one scanner; redacting twice changes nothing; arbitrary bytes never panic
or read past the input; scanning time stays linear under the cap test used for the other
detectors; key rotation/loss produces misses and no false matches.

## Limits

- **Best effort, not a guarantee.** Byte-exact matching only; an encoded, escaped, wrapped or
  otherwise changed secret is missed unless another detector catches it. Secrets shorter than 16
  bytes or longer than 4096 bytes are skipped. A lost key or an unenrolled secret is a miss.
- **The key is the boundary.** Without it the store is safe (aside from labels and equality);
  with it, any low-entropy secret can be guessed offline. The key file's 0600 mode protects
  against other local users, not against root, the same user's malware, backups that copy the
  key with the store, or memory dumps.
- **The store leaks metadata.** Labels, entry count, duplicate secrets and shared middle windows
  are visible to a store-only attacker unless labels are secret or entries are deduplicated;
  placeholders and `list` are fixed-shape and hide length, but a `Report`'s byte range still
  tells the report reader the matched span's length.
- **The scanner is an oracle.** A caller who can scan chosen text with the user's store can
  confirm guesses without the key. Do not expose that capability across a trust boundary.
- **No guarantee against availability attacks.** Corrupting the store causes misses or errors;
  repeating a stored window can make one scan do more HMAC work, bounded by `MAX_SECRET_LEN`.

## Open questions for the owner

Recommendations are in bold; the doc can be adjusted once these are decided.

1. **Minimum enrolled length: 16 bytes (recommended), rejecting shorter values.** Should
   passwords of 8-15 bytes also be matched? That needs a per-length matcher and is weaker if the
   key leaks; recommend keeping 16 for the first cut.
2. **Maximum enrolled length: 4096 bytes (recommended).** Enlarge to 64 KiB to match the
   `MAX_QUOTED`/private-key limit if large private keys should enroll, at the cost of a larger
   streaming carry buffer (#13).
3. **Key storage: separate 0600 file in the user state directory (recommended).** Add OS
   keychain integration now, or keep an environment-variable override? Recommend the file now,
   no env override outside tests, keychain later; rotation means re-enroll from sources.
4. **Store length masking: keep `len_mask` (recommended), or store `len` in clear for
   simplicity.** Masking hides lengths from a store-only thief for negligible cost; plain `len`
   is easier to inspect and the length leaks anyway if the key is stolen.
5. **Placeholder for #12: `[ERK:known:<digest>]` with the label in the report (chosen), or
   put the label in the placeholder (`[ERK:known:<label>:<digest>]`).** The fixed shape needs no
   parser change and keeps labels out of `redact` output text; putting it in output requires label
   sanitizing and extending placeholder parsing. The CLI `scan` report shows the label as plain
   trailing `label <label>` (escaped in `--json`) and `redact` never writes it.
