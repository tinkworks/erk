- A private key was left partly in clear when something stood around its lines: an indent (YAML), quotes and `\n` (JSON,
  code), a comment mark, a time stamp, blanks for line breaks, and any key in `--diff` or `--log`. Often its first line
  stayed, which in a P-256 key holds 12 of the 32 secret bytes. Such a key is now a `private-key-block`, redacted whole.
