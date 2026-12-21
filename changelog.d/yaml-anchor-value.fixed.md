- A YAML value that starts with `&` or `!` was skipped as an anchor or tag, so `password: &hunter2`
  stayed in clear, and a long one kept its first 128 bytes. A tag or anchor is now skipped only when
  a value follows it on its line; otherwise it is the value and is redacted whole.
