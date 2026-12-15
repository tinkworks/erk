//! `erk hook`: filter a Claude Code hook's JSON input before Claude acts on it.
//!
//! Reads one JSON object from stdin with a string `hook_event_name`, scans every string value and
//! object key with the same scanner as `scan`/`redact` (built-in detectors plus any enrolled known
//! secrets from `--state-dir`), and keeps the JSON valid. Escaped JSON strings are decoded before
//! scanning, so `\u` escapes cannot hide a secret; a redacted object key that collides with another
//! key gets a numeric suffix (`#2`, `#3`) so no field is dropped.
//!
//! Block-by-default: with no finding nothing is printed and the exit code is 0. With a finding it
//! prints one JSON decision and never the secret, only the finding count and kinds:
//!
//! - `PreToolUse`: `hookSpecificOutput.permissionDecision` `"deny"` with a reason; `--redact` asks
//!   the user to confirm (`"ask"`) with the redacted `tool_input` as `updatedInput`, falling back
//!   to `"deny"` when `tool_input` is not an object.
//! - `PostToolUse`: top-level `decision: "block"` with a reason; `--redact` replaces the result
//!   through `hookSpecificOutput.updatedToolOutput` when `tool_response` is present (falling back
//!   to the block decision otherwise), with `additionalContext` saying what was found.
//! - `UserPromptSubmit`: top-level `decision: "block"` and
//!   `hookSpecificOutput.suppressOriginalPrompt: true`, so the blocked prompt (which holds the
//!   secret) is not echoed in the block message. It cannot rewrite the prompt, so `--redact` blocks
//!   too.
//! - Other events with top-level decision control (`UserPromptExpansion`, `PostToolUseFailure`,
//!   `PostToolBatch`, `Stop`, `SubagentStop`, `ConfigChange`, `PreCompact`, `TeammateIdle`,
//!   `TaskCompleted`, `TaskCreated`, `PreModelSwitch`, `PreSkillShellCommand`, `Elicitation`,
//!   `ElicitationResult`) block with `{"decision":"block","reason":...}`; they cannot rewrite
//!   content in flight, so `--redact` blocks too. Unknown event names use the same safe block.
//! - `PermissionRequest`: denies through `hookSpecificOutput.decision` (`behavior: "deny"` and
//!   `message`), because Claude Code reads no top-level block decision for that event.
//! - Events with no blocking or decision control get `{"systemMessage": ...}` warning that secrets
//!   were found and not redacted: `SessionStart`, `Setup`, `InstructionsLoaded`, `MessageDisplay`,
//!   `PermissionDenied`, `Notification`, `SubagentStart`, `StopFailure`, `Interrupt`, `CwdChanged`,
//!   `DirectoryAdded`, `FileChanged`, `WorktreeCreate`, `WorktreeRemove`, `PostCompact`,
//!   `PostModelSwitch`, `SessionEnd`. (For `WorktreeCreate` a command hook's stdout is read as a
//!   worktree path, so the warning JSON cannot be delivered as a message; it still prints valid
//!   JSON that names no secret.)
//!
//! The blockability table is from the Claude Code hooks reference (fetched 2026-12-15). erk is a
//! best effort, not a guarantee: a secret no detector knows passes through unseen.
//!
//! Exit codes: `0` for any valid hook input, including a block decision, and `2` on error
//! (invalid input or a known-secret store whose key is missing or that is malformed) with a safe
//! message on stderr and nothing on stdout.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;
use std::path::PathBuf;

use erk_scan::{Report, Scanner};
use serde_json::{Map, Value, json};

#[derive(clap::Args)]
pub(crate) struct Args {
    /// Directory holding the known-secret store (`known.json`) and its key (`key`).
    ///
    /// Defaults to `$XDG_DATA_HOME/erk`, else `$HOME/.local/share/erk` on Unix or
    /// `%APPDATA%\erk` on Windows. A missing store is fine; a store whose key is missing is an
    /// error (exit 2), so known secrets are never silently skipped.
    #[arg(long, value_name = "DIR")]
    pub(crate) state_dir: Option<PathBuf>,
    /// Return redacted content where Claude Code can rewrite it in flight (`updatedInput` for
    /// `PreToolUse`, `updatedToolOutput` for `PostToolUse`); block or warn elsewhere.
    #[arg(long)]
    pub(crate) redact: bool,
}

/// Events the Claude Code hooks reference gives no blocking or decision control: a finding can only
/// be reported as a `systemMessage` warning.
const WARNING_ONLY_EVENTS: &[&str] = &[
    "CwdChanged",
    "DirectoryAdded",
    "FileChanged",
    "InstructionsLoaded",
    "Interrupt",
    "MessageDisplay",
    "Notification",
    "PermissionDenied",
    "PostCompact",
    "PostModelSwitch",
    "SessionEnd",
    "SessionStart",
    "Setup",
    "StopFailure",
    "SubagentStart",
    "WorktreeCreate",
    "WorktreeRemove",
];

/// Runs the hook filter: `0` for any valid hook input, `2` on error (nothing on stdout).
pub(crate) fn run(args: Args) -> u8 {
    match run_inner(&args) {
        Ok(()) => 0,
        Err(message) => {
            eprintln!("{message}");
            2
        }
    }
}

fn run_inner(args: &Args) -> Result<(), String> {
    let state_dir = super::known::resolve_optional_state_dir(args.state_dir.as_deref())?;
    let (_, input) = super::io::read_input(None)?;
    let value: Value = serde_json::from_slice(&input).map_err(|err| format!("erk: hook input is not valid JSON: {err}"))?;
    let event = event_name(&value)?;
    let scanner = super::io::scanner(state_dir.as_deref())?;
    let mut summary = Summary::default();
    let redacted = redact_value(&value, &scanner, &mut summary)?;
    if summary.count == 0 {
        return Ok(());
    }
    let out = decision(event, args.redact, &redacted, &value, &summary);
    let mut text = serde_json::to_string(&out).map_err(|err| format!("erk: output JSON: {err}"))?;
    text.push('\n');
    super::io::write_stdout(text.as_bytes())
}

fn event_name(value: &Value) -> Result<&str, String> {
    let Some(object) = value.as_object() else {
        return Err("erk: hook input must be a JSON object with a string `hook_event_name`".to_owned());
    };
    match object.get("hook_event_name") {
        Some(Value::String(name)) => Ok(name.as_str()),
        _ => Err("erk: hook input must be a JSON object with a string `hook_event_name`".to_owned()),
    }
}

/// Totals across every scanned string and key: the count and the sorted kinds. Holds no input text.
#[derive(Default)]
struct Summary {
    count: usize,
    kinds: BTreeSet<String>,
}

impl Summary {
    fn record(&mut self, report: &Report) {
        self.count = self.count.saturating_add(report.findings().len());
        for finding in report.findings() {
            self.kinds.insert(finding.kind().to_string());
        }
    }

    fn findings(&self) -> String {
        let kinds: Vec<&str> = self.kinds.iter().map(String::as_str).collect();
        format!("{} secret(s) ({})", self.count, kinds.join(", "))
    }

    fn reason(&self) -> String {
        format!("erk: found {} in hook input", self.findings())
    }

    fn warning(&self, event: &str) -> String {
        format!("erk: found {} in {event} input; not redacted", self.findings())
    }
}

/// Redacts one JSON value recursively: strings are scanned, object keys are scanned and made
/// unique, arrays keep their order, and numbers, booleans and null pass through unchanged.
fn redact_value(value: &Value, scanner: &Scanner, summary: &mut Summary) -> Result<Value, String> {
    Ok(match value {
        Value::String(text) => Value::String(redact_string(text, scanner, summary)?),
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(redact_value(item, scanner, summary)?);
            }
            Value::Array(out)
        }
        Value::Object(map) => Value::Object(redact_map(map, scanner, summary)?),
        other => other.clone(),
    })
}

fn redact_map(map: &Map<String, Value>, scanner: &Scanner, summary: &mut Summary) -> Result<Map<String, Value>, String> {
    let mut out = Map::new();
    for (key, value) in map {
        let redacted_key = redact_string(key, scanner, summary)?;
        let redacted_value = redact_value(value, scanner, summary)?;
        let unique = unique_key(&out, redacted_key);
        out.insert(unique, redacted_value);
    }
    Ok(out)
}

/// `key` unless `out` already has it: then `key#2`, `key#3`, ... so a redacted key never overwrites
/// another field.
fn unique_key(out: &Map<String, Value>, key: String) -> String {
    if !out.contains_key(&key) {
        return key;
    }
    let mut n = 2usize;
    loop {
        let candidate = format!("{key}#{n}");
        if !out.contains_key(&candidate) {
            return candidate;
        }
        let Some(next) = n.checked_add(1) else {
            return format!("{key}#{n}");
        };
        n = next;
    }
}

fn redact_string(text: &str, scanner: &Scanner, summary: &mut Summary) -> Result<String, String> {
    let scan = scanner.scan(text.as_bytes()).map_err(|err| format!("erk: {err}"))?;
    summary.record(&scan.report);
    if scan.report.is_empty() {
        return Ok(text.to_owned());
    }
    String::from_utf8(scan.redacted).map_err(|_| "erk: redacted string is not valid UTF-8".to_owned())
}

fn decision(event: &str, redact: bool, redacted: &Value, original: &Value, summary: &Summary) -> Value {
    let reason = summary.reason();
    match event {
        "PreToolUse" => pre_tool_use(redact, redacted, original, &reason),
        "PostToolUse" => post_tool_use(redact, redacted, original, &reason),
        "PermissionRequest" => permission_request(&reason),
        "UserPromptSubmit" => user_prompt_submit(&reason),
        event if WARNING_ONLY_EVENTS.contains(&event) => json!({"systemMessage": summary.warning(event)}),
        _ => json!({"decision": "block", "reason": reason}),
    }
}

fn pre_tool_use(redact: bool, redacted: &Value, original: &Value, reason: &str) -> Value {
    let has_object_input = original.get("tool_input").is_some_and(Value::is_object);
    if redact
        && has_object_input
        && let Some(updated) = redacted.get("tool_input")
    {
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": format!("{reason}; review the redacted input"),
                "updatedInput": updated,
            }
        });
    }
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": format!("{reason}; tool call blocked"),
        }
    })
}

fn post_tool_use(redact: bool, redacted: &Value, original: &Value, reason: &str) -> Value {
    if redact
        && original.get("tool_response").is_some()
        && let Some(updated) = redacted.get("tool_response")
    {
        return json!({
            "hookSpecificOutput": {
                "hookEventName": "PostToolUse",
                "updatedToolOutput": updated,
                "additionalContext": format!("{reason}; tool response redacted"),
            }
        });
    }
    json!({"decision": "block", "reason": reason})
}

fn permission_request(reason: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": "PermissionRequest",
            "decision": {"behavior": "deny", "message": reason},
        }
    })
}

fn user_prompt_submit(reason: &str) -> Value {
    json!({
        "decision": "block",
        "reason": reason,
        "hookSpecificOutput": {
            "hookEventName": "UserPromptSubmit",
            "suppressOriginalPrompt": true,
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unique_key_appends_a_counter_on_collision() {
        let mut map = Map::new();
        map.insert("x".to_owned(), Value::Null);
        assert_eq!(unique_key(&map, "x".to_owned()), "x#2");
        assert_eq!(unique_key(&map, "y".to_owned()), "y");
        map.insert("x#2".to_owned(), Value::Null);
        assert_eq!(unique_key(&map, "x".to_owned()), "x#3");
    }

    #[test]
    fn event_name_requires_an_object_with_a_string_event() {
        assert_eq!(event_name(&json!({"hook_event_name": "Stop"})).expect("event"), "Stop");
        for bad in [json!([]), json!("Stop"), json!({}), json!({"hook_event_name": 1}), json!({"hook_event_name": null})] {
            let err = event_name(&bad).expect_err("error");
            assert_eq!(err, "erk: hook input must be a JSON object with a string `hook_event_name`");
        }
    }

    #[test]
    fn every_event_has_a_defined_response_and_unknown_events_block() {
        let redacted = json!({"hook_event_name": "X", "tool_input": {"command": "echo [ERK:github-pat:00000000]"}});
        let original = json!({"hook_event_name": "X", "tool_input": {"command": "echo secret"}});
        let summary = Summary { count: 1, kinds: BTreeSet::from(["github-pat".to_owned()]) };
        let block = decision("UnknownFutureEvent", false, &redacted, &original, &summary);
        assert_eq!(block["decision"], "block");
        assert_eq!(block["reason"], "erk: found 1 secret(s) (github-pat) in hook input");
        let warn = decision("Notification", true, &redacted, &original, &summary);
        assert_eq!(warn["systemMessage"], "erk: found 1 secret(s) (github-pat) in Notification input; not redacted");
        let ask = decision("PreToolUse", true, &redacted, &original, &summary);
        assert_eq!(ask["hookSpecificOutput"]["permissionDecision"], "ask");
        let deny = decision("PreToolUse", false, &redacted, &original, &summary);
        assert_eq!(deny["hookSpecificOutput"]["permissionDecision"], "deny");
        assert!(deny["hookSpecificOutput"]["permissionDecisionReason"].as_str().is_some_and(|r| r.ends_with("tool call blocked")));
        let prompt = decision("UserPromptSubmit", true, &redacted, &original, &summary);
        assert_eq!(prompt["decision"], "block");
        assert_eq!(prompt["hookSpecificOutput"]["suppressOriginalPrompt"], true);
        let permission = decision("PermissionRequest", true, &redacted, &original, &summary);
        assert_eq!(permission["hookSpecificOutput"]["decision"]["behavior"], "deny");
    }
}
