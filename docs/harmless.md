# Strings marked as harmless

The entropy detector flags a string because it looks random. A build ID, a checksum or a test value can
look exactly like a token, and no rule or model can tell them apart from the string alone. A person who
knows can say so once: `erk harmless add`.

## What a mark does

- `erk harmless add [FILE] --at LINE[:COLUMN]` scans the text as `erk scan FILE` does and marks the
  string reported there. Without `--at` the text must have exactly one finding. `--label` names the mark;
  else it is `item-1`, `item-2` and so on.
- From then on the entropy detector drops that string: the same bytes, whole, whatever is around them, in
  `scan`, `redact` and `hook`, with or without a classifier. One byte more, less or different is another
  string and is flagged.
- `erk harmless list` prints the labels, and `erk harmless remove LABEL` takes a mark back.

`--at` is a place in the plain text of FILE, as `erk scan FILE` prints it with no `--diff`, `--log` or
`--transcript`. For a string those modes report, scan the plain file, or give the string on stdin.

## What cannot be marked

Only a `high-entropy` finding can. Everything else erk finds has a reason beyond looking random:
a provider's key format, a name like `password` before it, or your own list of known secrets. Those
detectors never ask the list, so marking a string cannot hide it from them, now or in a later text.
`add` refuses such a finding, and adds nothing when another detector finds the string as well.

A string longer than 4,096 bytes can't be marked. Base64 of a PEM block with a secret in it is not judged
by how random it looks, so a mark on it is refused too.

Sometimes erk reads a stretch of text as one password only when nothing inside it was flagged. Marking a
string inside can then make erk report the longer stretch. `add` says so and where; look at all of it
before you mark that as well.

The last line of base64 that is wrapped into lines can be flagged because of the line before it, however
short it is. One under 16 bytes can't be marked. Mark the line before it: then neither is flagged.

## Where it is kept

In `<state-dir>/harmless.json`, with the format and the key of the known-secret store
([known-secrets.md](known-secrets.md)): a label and keyed hashes, never the string. If the key file is
missing or a file is malformed, every command exits 2 instead of skipping the list. The list is
one person's, on one machine; it is not shared through a repository.

In the library, `Store::harmless` in `erk-store` gives the `Harmless` set that
`erk_scan::builtin_with_harmless` takes.

## Limits

- erk takes your word for it. A real secret marked as harmless goes through everywhere.
- Whoever can write to the state directory can add marks. That includes an agent whose tool calls
  `erk hook` filters, if it may run `erk harmless` or write there. Deny it both if that matters to you.
  A mark still can't hide a provider key, the value of a secret-like name or a known secret.
