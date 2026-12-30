- `erk hook` no longer denies an edit of one Rust field line whose type is a primitive: `token: u32,`,
  `pub token: u64,`. A literal token there is still found.
