- `erk_scan::hook` exposes the pure hook-JSON filter that `erk hook` uses (`HookInput::parse`,
  `HookInput::process`, `process_hook_json` and `HookJsonError`) so embedders and the `hook_json`
  fuzz target can run its redaction and decision path without I/O; errors never quote the input.
  erk is a best effort, not a guarantee.
