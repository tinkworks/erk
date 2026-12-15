- Finds secrets by where they sit, not only by their format: values of secret-like keys
  (`password=…`, `"token": "…"`, `api_key: …`, `.env` lines, YAML block scalars), `Authorization` and
  API key headers, session cookies, and the password in URLs and database connection strings. The
  key, the header's scheme and the URL's user and host are kept; only the value is redacted.
  Placeholders such as `${PASSWORD}` and `<password>` are left alone. The list is in
  `crates/erk-scan/README.md`; erk is a best effort, not a guarantee.
