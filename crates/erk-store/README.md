# erk-store

The local store of known secrets for erk: [`Store`] adds a secret once, keeps only keyed hashes,
lists labels, removes entries and persists a JSON file. The design is in
[`docs/known-secrets.md`](../../docs/known-secrets.md) (issue #8); the pure keyed-hash types live in
`erk-scan`. The public contract is in [docs/api.md](../../docs/api.md) and versioning and pinning
rules are in [docs/versioning.md](../../docs/versioning.md).

erk is a best effort, not a guarantee: a transformed or unenrolled secret is missed unless another
detector finds it, and a lost key makes the store useless. Labels are clear text, so do not put a
secret in a label.

## What is stored

The store file has only the format version, the labels, and per entry:

- `len_mask`: the secret's length (`u16` little endian) XORed with the first two bytes of
  `HMAC-SHA256(k, "erk:len:v1\0" || secret_tag)`, as four lowercase hex digits;
- `window_tag`: 16 bytes of HMAC of the secret's middle 16-byte window, as 32 lowercase hex digits;
- `secret_tag`: 16 bytes of HMAC over the length and whole secret, as 32 lowercase hex digits;
- `filter`: the keyed 61-bit rolling-filter value as 8 little-endian bytes, 16 lowercase hex digits.

The JSON document is `{"version":1,"entries":[...]}` with entries sorted by label and no
timestamps. No secret byte, prefix or suffix is stored. The store is not authenticated as a whole:
without the key an attacker cannot forge tags; corrupting a row causes an error or a miss, never a
false match.

`Store::open` loads the key file if present, otherwise creates it with 32 random bytes from
`ring::rand::SystemRandom`, whole or not at all, and never overwrites an existing key. On Unix the key
file is created mode `0600` and an existing key with any group or other permission bit is refused;
a parent directory we create is mode `0700`. On Windows no ACL is changed (std exposes none); the
key inherits the profile directory's ACL, which is a known limitation. Keep the key apart from the
store: one stolen file must not permit offline guesses. Losing or rotating the key means
re-enrolling the secrets from their sources.

The store file is replaced in one step (a temporary file in the same directory, `0600` on Unix, then
rename), so a stopped process leaves the old store or the new one, and perhaps the temporary file,
which holds no secret either. Each change holds a lock on the empty file `.<store name>.lock` beside
the store and starts from what the store holds then, so processes that change it at the same time
lose nothing; one that waits longer than 30 seconds fails. The key is never exposed by the
library API, logged, or written into the store.

## API

- `Store::open(store_path, key_path) -> Result<Store, StoreError>`
- `Store::add(&mut self, label, secret) -> Result<(), StoreError>`: unique labels; a duplicate is
  `StoreError::DuplicateLabel`; validates length 16..=4096 and the label.
- `Store::add_all(&mut self, secrets) -> Result<(), StoreError>`: many `(label, secret)` pairs with one
  save, all of them or none.
- `Store::saves(&self) -> u64`: how many times this `Store` has written its file.
- `Store::remove(&mut self, label) -> Result<bool, StoreError>`: `true` if an entry was removed,
  `false` when absent.
- `Store::list(&self) -> Vec<&str>`: sorted labels only, never secrets or lengths.
- `Store::entries(&self) -> &[Entry]`: the in-memory entries for the matcher (issue #10).
- `Store::harmless(&self) -> Harmless`: the entries as strings marked as harmless, for a store that
  holds those in a file of its own ([docs/harmless.md](../../docs/harmless.md)).
- `StoreError` and `EnrollError`: typed errors; no error quotes a secret or file content.
