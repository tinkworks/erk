- `--transcript` finds secrets in JSON held inside a string, such as a tool's result: a YAML or env
  password, or a token written with `\u` escapes, however deep it is nested or if it is cut short. The
  text below each string is decoded and scanned too, up to 24 levels; a string with a hit only there is
  redacted whole. A string escaped more than 24 times over, which only text made for it is, fails the
  run (exit 2) instead of passing unjudged, and so do strings that decode to more than 64 MiB plus 16
  times the input in all. Strings with escapes take longer to scan, about one more scan per level they
  hold.
