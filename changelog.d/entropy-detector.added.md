- Flags random-looking tokens that no format or key gives away, as `[ERK:high-entropy]`: base64,
  hex and passwords with symbols, each with its own minimum length and entropy threshold. Hashes
  of digest length and after a hash label (lockfile checksums, git SHAs), UUIDs, base64 images and
  data URIs, URLs, and names made of words are left alone. Expect some false positives; the rules
  are in `crates/erk-scan/README.md`. erk is a best effort, not a guarantee.
