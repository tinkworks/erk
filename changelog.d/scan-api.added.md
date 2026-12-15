- The `erk-scan` library: one call takes text and returns it with each secret replaced by a
  placeholder such as `[ERK:github-token:3f9a0c21]`, plus a report of each secret's kind and position that
  never holds the secret itself. Input over 64 MiB is refused rather than partly scanned. erk is a
  best effort, not a guarantee.
