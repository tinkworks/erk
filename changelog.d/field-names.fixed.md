- `--transcript` and `hook` scan a JSON value together with the name of its field, as a plain `scan` of
  the text does, so a password, key or `Authorization` value that only its name gives away is found. A
  number that is a secret by its name becomes its placeholder, a string.
- Every mode, plain `scan` and `redact` included, also reads the strings of a list under a secret name
  (`"tokens": ["..."]`), a `value` member beside a `name` or `key` member, headers in JSON that is held in
  a string, a header whose value is an object with a `value` member, and any string under a cookie header. A quoted cookie in JSON text is
  redacted whole, without breaking the JSON. The library has `Scanner::scan_field` for callers that parsed the document.
- Fewer false hits: the type name `string` as a value, numbers of up to 5 digits, or with a sign, a
  fraction or an exponent, under a `token` name, and an object, list or `null` as the value of a quoted header name, where the hit broke the JSON.
