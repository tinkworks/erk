- `erk scan` no longer reads its input from the start for the line number of each finding: a file with
  thousands of findings took seconds to minutes, and now takes time in proportion to its size. Clean
  text no longer costs more for a `Cookie` header with many session cookies, a very long file path in
  a diff or a very long key in a transcript.
