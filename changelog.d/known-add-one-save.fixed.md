- `erk known add` saves the store once, not once per value: a file with thousands of values took
  minutes, and now takes a fraction of a second. If a label is refused or the save fails, no value is
  added; before, those that came first stayed.
- Runs of `erk known add` and `erk known remove` at the same time no longer lose each other's
  changes: each waits for the one before it, up to 30 seconds. An empty file, `.known.json.lock`, stays
  beside the store.
