# Claude Code hook (`erk hook`)

`erk hook` filters one JSON value from stdin: the payload Claude Code sends to a
[command hook](https://code.claude.com/docs/en/hooks). It scans every string value and object key
with the same scanner as `erk scan` and `erk redact` (built-in format, entropy and context
detectors, plus any enrolled known secrets from `--state-dir`), and answers with one JSON decision
that Claude Code understands. The JSON stays valid after redaction, and a secret is never printed.

erk is a best effort, not a guarantee: a secret no detector knows passes through unseen. The event
names and decision fields below are from the Claude Code hooks reference fetched 2026-12-15.

## Usage

```console
erk hook < hook-input.json
erk hook --redact < hook-input.json
erk hook --state-dir "$HOME/.local/share/erk" < hook-input.json
```

The input must be a JSON object with a string `hook_event_name`. JSON strings are decoded before
scanning, so a secret written with `\u` escapes is still found. Object keys are scanned too, and a
redacted key that would collide with another key gets a numeric suffix (`#2`, `#3`) so no field is
lost. A value is scanned together with the name of its field, so one that only the name gives away
(`password`, `api_key`, `Authorization`) is found
([which names and values](../crates/erk-scan/README.md#names-and-values-apart)). Booleans and null
pass through unchanged, and so do numbers, except one that is a secret by its field's name: with
`--redact` it becomes its placeholder, a string. Arrays and nested objects keep their shape.

With no finding, `erk hook` prints nothing and exits `0` (with or without `--redact`). With a
finding, it prints one JSON object on stdout, never the secret (the reason names only the count and
kinds, such as `erk: found 1 secret(s) (github-pat) in hook input`), and exits `0`. Invalid JSON,
an input that is not an object or has no string `hook_event_name`, or a known-secret store whose
key is missing or that is malformed exits `2`: stderr carries a safe message that never quotes the
input, and stdout is empty.

## Block-by-default and `--redact`

Without `--redact` a finding blocks the action where Claude Code lets a hook block:

| Event | Default answer on a finding |
| --- | --- |
| `PreToolUse` | `hookSpecificOutput.permissionDecision: "deny"` with `permissionDecisionReason` |
| `PermissionRequest` | `hookSpecificOutput.decision.behavior: "deny"` with `message` |
| `UserPromptSubmit` | `decision: "block"` with `reason` and `hookSpecificOutput.suppressOriginalPrompt: true` |
| `PostToolUse`, `UserPromptExpansion`, `PostToolUseFailure`, `PostToolBatch`, `Stop`, `SubagentStop`, `ConfigChange`, `PreCompact`, `TeammateIdle`, `TaskCompleted`, `TaskCreated`, `PreModelSwitch`, `PreSkillShellCommand`, `Elicitation`, `ElicitationResult` | top-level `decision: "block"` with `reason` |
| Unknown event name | top-level `decision: "block"` with `reason` (safe default) |
| `SessionStart`, `Setup`, `InstructionsLoaded`, `MessageDisplay`, `PermissionDenied`, `Notification`, `SubagentStart`, `StopFailure`, `Interrupt`, `CwdChanged`, `DirectoryAdded`, `FileChanged`, `WorktreeCreate`, `WorktreeRemove`, `PostCompact`, `PostModelSwitch`, `SessionEnd` | `systemMessage` warning that secrets were found and not redacted |

`--redact` rewrites content where Claude Code supports doing so in flight and falls back to the
default block or warning elsewhere:

| Event | `--redact` answer on a finding |
| --- | --- |
| `PreToolUse` | `hookSpecificOutput.permissionDecision: "ask"` with `updatedInput` (the redacted `tool_input`) so the user reviews the changed call; falls back to `deny` when `tool_input` is not an object |
| `PostToolUse` | `hookSpecificOutput.updatedToolOutput` (the redacted `tool_response`) with `additionalContext`; falls back to top-level `decision: "block"` when there is no `tool_response` |
| `UserPromptSubmit` | top-level `decision: "block"` with `suppressOriginalPrompt` (the prompt cannot be rewritten, and suppressing it keeps the secret out of the block message) |
| every other event | the default answer above (block, or the `systemMessage` warning where Claude Code has no decision control) |

`WorktreeCreate` reads a command hook's stdout as a worktree path and discards `systemMessage`, so
its warning JSON cannot be delivered as a message; it is still valid JSON with no secret. A
`PreToolUse` hook with a `Bash` matcher does not apply `updatedInput` to some Monitor commands
(see the Claude Code reference).

## Example configuration

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [
          {
            "type": "command",
            "command": "erk hook --redact"
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "erk hook --redact"
          }
        ]
      }
    ]
  }
}
```

Use `erk hook` without `--redact` for a hook that only blocks. Always exit `0` on a printed
decision: `erk hook` does.

## Known secrets

`--state-dir <DIR>` selects the known-secret store used by `erk known`, `erk scan` and `erk redact`
(default `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or `%APPDATA%\erk` on
Windows). When a store exists its enrolled secrets are matched as kind `known` and redacted to
`[ERK:known:<digest>]`; the label is never printed. An absent store directory behaves as built-in
detectors only and is never created. A store whose `key` file is missing or whose `known.json` or
`harmless.json` is malformed fails closed with exit `2`.

Strings you marked with `erk harmless add` ([harmless.md](harmless.md)) are not flagged by the hook either. If
the agent must not add marks itself, deny it `erk harmless` and writes to the state directory.
