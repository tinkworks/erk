- `--transcript` finds secrets in JSON held inside a string, such as a tool's result: a YAML or env
  password, or a token written with `\u` escapes, nested up to 3 deep or cut short. The text below
  each string is decoded and scanned too, up to 4 levels; a string with a hit only there is redacted
  whole, and a string escaped more than 4 times over fails the run (exit 2) instead of passing
  unjudged. Strings with escapes take longer to scan, about one more scan per level they hold.
