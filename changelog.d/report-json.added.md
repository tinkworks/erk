- `erk-scan` reports serialize as versioned JSON through `Report::to_json` and
  `REPORT_JSON_VERSION`; every `erk scan`/`erk redact --json` summary now starts with
  `"version": 1` and follows the schema in `docs/report.schema.json`.
