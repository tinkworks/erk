- Flags random-looking tokens that no format or key gives away, as `[ERK:high-entropy:3f9a0c21]`: base64,
  hex, and passwords with symbols (`=`, `.`, `:`, `/` and the rest included), each with its own
  minimum length and entropy threshold. Query values in URLs (an Azure SAS `sig=`, a `key=`) and
  Telegram bot tokens in a URL path are read; base64 of PEM text with a private key anywhere in it
  (a kubeconfig `client-key-data:`, a `tls.pem` bundle with the certificate first) is flagged
  whatever its length. A key that its format and the entropy detector both find takes one slot of
  the hit limit. Hashes of digest length and after a hash
  label (lockfile checksums, git SHAs), UUIDs, base64 images and data URIs, certificates and public
  keys, URL hosts and paths, and names made of words are left alone, and JSON stays valid after
  redaction. A hex key of a digest's length (`openssl rand -hex 32`) is found only by its key name.
  Expect some false positives; the rules are in `crates/erk-scan/README.md`. erk is a best effort,
  not a guarantee.
