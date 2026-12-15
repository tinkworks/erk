- Redacting erk's output again changes nothing, also where a redaction shows another secret: in
  `token: ghp_… password=hunter2x`, `password=…` used to be redacted only on a second run, and so
  were a token in a URL that a redacted password had joined to the next word, and a JSON value
  after a redacted token. A scan now reads its own output again until nothing new turns up, which
  takes a second pass over text with secrets, and returns that. A scan that still finds something
  new after 8 passes fails with no output (`ScanError::Unsettled`), as one over the hit limit
  does. erk is a best effort, not a guarantee.
