- A known-secret matcher finds the user's enrolled secrets in bytes at any offset, in any
  surrounding text, using only keyed hashes: a keyed rolling 16-byte filter prefilters bytes, and
  the middle-window tag and whole-secret tag are both verified in constant time before a hit. A
  filter or single-window match never redacts anything; secrets shorter than 16 or longer than
  4096 bytes, or changed bytes, are skipped, and erk is a best effort, not a guarantee.
