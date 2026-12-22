- `erk scan` takes time in proportion to its input again: it no longer reads the whole input from
  the start for the line number of each finding, so a file with thousands of findings no longer
  hangs.
