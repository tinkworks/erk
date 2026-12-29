- `erk hook` no longer denies an edit of one Rust field line whose type is plain: `token: Uuid`,
  `token: auth::Token`, `token: Option<Secret>`. A literal token there, or a name alone such as
  `token: SecretToken`, is still found.
