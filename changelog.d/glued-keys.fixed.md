- Two provider keys with no byte between them (`ghp_…ghp_…`), or a key right after a letter or digit
  (`xghp_…`), were left in clear. A key whose format has one body length and a distinctive prefix
  (such as `ghp_`, `npm_`, `glptt-`) is now found there, when its body holds a letter and a digit.
  erk stays a best effort, not a guarantee.
