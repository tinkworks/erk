- Scanning is about a quarter faster: the context detectors for JSON, YAML, `.env`, generic
  `key=value` and connection string assignments now share one pass over the input, with the same
  findings as before.
