- `erk scan` and `erk redact`: scan a file or stdin and report secrets, or write the text back
  with each secret replaced by a stable placeholder, in plain text or JSON; exit codes say
  whether anything was found, and an unscannable input fails with nothing on stdout.
