- A YAML value that starts with `&` or `!` was skipped as an anchor or tag, so `password: &hunter2`
  stayed in clear, and a long one kept its first 128 bytes. A tag or anchor that ends its line is now
  the value and is redacted whole, unless the lines below it are its block node, it is a `!!` or
  word-only tag (`!Ref`), or it is a Rust type (`token: &str,`, `&'a str`).
