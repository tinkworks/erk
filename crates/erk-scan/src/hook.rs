//! The pure hook-JSON filter shared by `erk hook` and the `hook_json` fuzz target.
//!
//! [`HookInput::parse`] reads one JSON object with a string `hook_event_name` from bytes.
//! [`HookInput::process`] scans every string value and object key with a [`Scanner`], keeps the JSON
//! valid, and turns any finding into one JSON decision. [`process_hook_json`] does both in one call.
//! It does no I/O, starts no threads and needs no async runtime.
//!
//! A value is scanned with the name of its field ([`Field`]), so one that only the name gives away is
//! found. Escaped JSON strings are decoded before scanning, so `\u` escapes cannot hide a secret; a
//! redacted object key that collides with another key gets a numeric suffix (`#2`, `#3`) so no
//! field is dropped. Block-by-default: with no finding there is no output (`Ok(None)`). With a
//! finding the output is one JSON object followed by a newline, never the secret, only the finding
//! count and kinds:
//!
//! - `PreToolUse`: `hookSpecificOutput.permissionDecision` `"deny"` with a reason; with `redact`
//!   asks the user to confirm (`"ask"`) with the redacted `tool_input` as `updatedInput`, falling
//!   back to `"deny"` when `tool_input` is not an object.
//! - `PostToolUse`: top-level `decision: "block"` with a reason; with `redact` replaces the result
//!   through `hookSpecificOutput.updatedToolOutput` when `tool_response` is present (falling back
//!   to the block decision otherwise), with `additionalContext` saying what was found.
//! - `UserPromptSubmit`: top-level `decision: "block"` and
//!   `hookSpecificOutput.suppressOriginalPrompt: true`, so the blocked prompt (which holds the
//!   secret) is not echoed in the block message. It cannot rewrite the prompt, so `redact` blocks
//!   too.
//! - Other events with top-level decision control block with `{"decision":"block","reason":...}`;
//!   they cannot rewrite content in flight, so `redact` blocks too. Unknown event names use the
//!   same safe block.
//! - `PermissionRequest`: denies through `hookSpecificOutput.decision` (`behavior: "deny"` and
//!   `message`), because Claude Code reads no top-level block decision for that event.
//! - Events with no blocking or decision control get `{"systemMessage": ...}` warning that secrets
//!   were found and not redacted: `SessionStart`, `Setup`, `InstructionsLoaded`, `MessageDisplay`,
//!   `PermissionDenied`, `Notification`, `SubagentStart`, `StopFailure`, `Interrupt`, `CwdChanged`,
//!   `DirectoryAdded`, `FileChanged`, `WorktreeCreate`, `WorktreeRemove`, `PostCompact`,
//!   `PostModelSwitch`, `SessionEnd`.
//!
//! The blockability table is from the Claude Code hooks reference (fetched 2026-12-15). erk is a
//! best effort, not a guarantee: a secret no detector knows passes through unseen.

use std::collections::BTreeSet;
use std::fmt;

use serde_json::{Map, Value, json};

use crate::{Blocks, Field, Report, ScanError, Scanner};

/// Why hook JSON processing failed. It never holds any byte of the input: messages name only the
/// error kind, a line/column from the parser, or a scan error, and always start with `erk: `.
#[derive(Debug)]
#[non_exhaustive]
pub enum HookJsonError {
    /// The input is not valid JSON.
    InvalidJson(serde_json::Error),
    /// The input is not a JSON object with a string `hook_event_name`.
    InvalidEvent,
    /// A string or key failed to scan under the scanner's limits.
    Scan(ScanError),
    /// A redacted string was not valid UTF-8 (it cannot happen for built-in detectors).
    InvalidUtf8,
    /// The decision value failed to serialize as JSON.
    OutputJson(serde_json::Error),
}

impl fmt::Display for HookJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidJson(err) => write!(f, "erk: hook input is not valid JSON: {err}"),
            Self::InvalidEvent => f.write_str("erk: hook input must be a JSON object with a string `hook_event_name`"),
            Self::Scan(err) => write!(f, "erk: {err}"),
            Self::InvalidUtf8 => f.write_str("erk: redacted string is not valid UTF-8"),
            Self::OutputJson(err) => write!(f, "erk: output JSON: {err}"),
        }
    }
}

impl std::error::Error for HookJsonError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidJson(err) | Self::OutputJson(err) => Some(err),
            Self::Scan(err) => Some(err),
            Self::InvalidEvent | Self::InvalidUtf8 => None,
        }
    }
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

/// One parsed hook input: the JSON value and its validated `hook_event_name`.
///
/// Parsing is separate from processing so a caller can validate the input before opening a
/// known-secret store, preserving the order in which `erk hook` reports errors.
pub struct HookInput {
    value: Value,
    event: String,
}

impl HookInput {
    /// Parses `input` and requires a JSON object with a string `hook_event_name`.
    pub fn parse(input: &[u8]) -> Result<Self, HookJsonError> {
        let value: Value = serde_json::from_slice(input).map_err(HookJsonError::InvalidJson)?;
        let event = event_name(&value)?.to_owned();
        Ok(Self { value, event })
    }

    /// Scans every string value and key in this input and returns the decision's stdout bytes, or
    /// `None` when nothing was found. `Some(bytes)` is one JSON object followed by a newline.
    pub fn process(&self, scanner: &Scanner, redact: bool) -> Result<Option<Vec<u8>>, HookJsonError> {
        let mut summary = Summary::default();
        let redacted = redact_value(&self.value, Field::NONE, scanner, &mut summary)?;
        if summary.count == 0 {
            return Ok(None);
        }
        let out = decision(&self.event, redact, &redacted, &self.value, &summary);
        let mut text = serde_json::to_string(&out).map_err(HookJsonError::OutputJson)?;
        text.push('\n');
        Ok(Some(text.into_bytes()))
    }
}

/// Parses `input`, scans it with `scanner`, and returns the decision JSON bytes (`Some`, one object
/// plus a newline) or `None` when nothing was found. `redact` enables in-flight rewriting for the
/// events that support it. Never quotes input bytes in an error.
pub fn process_hook_json(input: &[u8], scanner: &Scanner, redact: bool) -> Result<Option<Vec<u8>>, HookJsonError> {
    HookInput::parse(input)?.process(scanner, redact)
}

fn event_name(value: &Value) -> Result<&str, HookJsonError> {
    let Some(object) = value.as_object() else {
        return Err(HookJsonError::InvalidEvent);
    };
    match object.get("hook_event_name") {
        Some(Value::String(name)) => Ok(name.as_str()),
        _ => Err(HookJsonError::InvalidEvent),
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

/// Redacts one JSON value recursively: strings are scanned with what the name of their `field` says,
/// object keys are scanned and made unique, arrays keep their order. A number whose field makes it a
/// secret becomes a string, its placeholder; other numbers, booleans and null pass through unchanged.
fn redact_value(value: &Value, field: Field, scanner: &Scanner, summary: &mut Summary) -> Result<Value, HookJsonError> {
    Ok(match value {
        Value::String(text) => Value::String(redact_string(text, field, &Blocks::default(), scanner, summary)?),
        Value::Number(number) if field.reads_number(&number.to_string()) => {
            let text = number.to_string();
            let redacted = redact_string(&text, field, &Blocks::default(), scanner, summary)?;
            if redacted == text { value.clone() } else { Value::String(redacted) }
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            // The items may be the lines of a text: a patch, or a file read line by line.
            let mut blocks = scanner.blocks_of_list(&items.iter().map(Value::as_str).collect::<Vec<_>>(), field.element()).into_iter();
            for item in items {
                out.push(match (item, blocks.next()) {
                    (Value::String(text), Some(blocks)) => Value::String(redact_string(text, field.element(), &blocks, scanner, summary)?),
                    _ => redact_value(item, field.element(), scanner, summary)?,
                });
            }
            Value::Array(out)
        }
        Value::Object(map) => Value::Object(redact_map(map, field, scanner, summary)?),
        other => other.clone(),
    })
}

fn redact_map(
    map: &Map<String, Value>,
    parent: Field,
    scanner: &Scanner,
    summary: &mut Summary,
) -> Result<Map<String, Value>, HookJsonError> {
    let mut out = Map::new();
    for (key, value) in map {
        let field = parent.member(key, |member| map.get(member).and_then(Value::as_str));
        let redacted_key = redact_string(key, Field::NONE, &Blocks::default(), scanner, summary)?;
        let redacted_value = redact_value(value, field, scanner, summary)?;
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

/// `blocks` are those of the list that `text` is in.
fn redact_string(text: &str, field: Field, blocks: &Blocks, scanner: &Scanner, summary: &mut Summary) -> Result<String, HookJsonError> {
    let scan = scanner.scan_part(field, text.as_bytes(), blocks).map_err(HookJsonError::Scan)?;
    summary.record(&scan.report);
    if scan.report.is_empty() {
        return Ok(text.to_owned());
    }
    String::from_utf8(scan.redacted).map_err(|_| HookJsonError::InvalidUtf8)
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

    fn github_token() -> String {
        format!("ghp_{}", "Ab3".repeat(12))
    }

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
            assert!(matches!(event_name(&bad), Err(HookJsonError::InvalidEvent)));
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

    #[test]
    fn clean_input_returns_none_and_a_finding_returns_valid_json_without_the_secret() {
        let scanner = Scanner::default();
        let clean = br#"{"hook_event_name":"PreToolUse","tool_input":{"command":"echo hello"}}"#;
        assert_eq!(process_hook_json(clean, &scanner, false).expect("processes"), None);
        assert_eq!(process_hook_json(clean, &scanner, true).expect("processes"), None);

        let secret = github_token();
        for redact in [false, true] {
            let input = serde_json::to_vec(&json!({
                "hook_event_name": "PreToolUse",
                "tool_input": {"command": format!("echo {secret}")},
            }))
            .expect("serialize");
            let out = process_hook_json(&input, &scanner, redact).expect("processes").expect("decision");
            assert!(out.ends_with(b"\n"));
            let text = String::from_utf8_lossy(&out);
            assert!(!text.contains(&secret), "secret survived: {text}");
            let parsed: Value = serde_json::from_slice(&out).expect("valid JSON");
            assert_eq!(parsed["hookSpecificOutput"]["hookEventName"], "PreToolUse");
            let decision = if redact { "ask" } else { "deny" };
            assert_eq!(parsed["hookSpecificOutput"]["permissionDecision"], decision);
        }
    }

    /// A value that only its field's name gives away is found, alone or in a list, and the redacted input
    /// keeps the names, its shape and what is no secret.
    #[test]
    fn a_value_is_scanned_with_the_name_of_its_field() {
        let scanner = Scanner::default();
        let made_up = format!("Zq{}", "x7Lm".repeat(3));
        let tool_input = json!({
            "password": made_up, "headers": {"Authorization": [format!("Bearer {made_up}")]}, "api_keys": [made_up, "none"],
            "env": [{"value": made_up, "on": true, "name": "DB_PASSWORD"}], "db_password": 90210, "token": 7, "max_tokens": 4096,
        });
        let input = json!({"hook_event_name": "PreToolUse", "tool_input": tool_input}).to_string();
        let out = process_hook_json(input.as_bytes(), &scanner, true).expect("processes").expect("decision");
        let text = String::from_utf8(out).expect("UTF-8");
        assert!(!text.contains(&made_up) && !text.contains("90210"), "{text}");
        assert!(text.contains("found 5 secret(s) (authorization-header, json-secret)"), "{text}");
        let parsed: Value = serde_json::from_str(&text).expect("valid JSON");
        let updated = &parsed["hookSpecificOutput"]["updatedInput"];
        assert_eq!(updated["env"][0]["value"], updated["password"], "one secret, one placeholder");
        assert_eq!(updated["api_keys"], json!([updated["password"], "none"]));
        assert_eq!((&updated["token"], &updated["max_tokens"], &updated["env"][0]["on"]), (&json!(7), &json!(4096), &json!(true)));
        assert!(updated["db_password"].is_string());
        let again = json!({"hook_event_name": "PreToolUse", "tool_input": updated}).to_string();
        assert_eq!(process_hook_json(again.as_bytes(), &scanner, true).expect("processes"), None, "redacting twice changes nothing");
    }

    /// #151, #154: ordinary code and config is allowed, and a literal token in each of the same places is denied.
    #[test]
    fn a_write_with_no_secret_is_allowed_and_a_literal_in_its_place_is_denied() {
        let scanner = Scanner::default();
        let decide = |content: &str| {
            let input =
                json!({"hook_event_name": "PreToolUse", "tool_name": "Write", "tool_input": {"file_path": "x", "content": content}});
            process_hook_json(input.to_string().as_bytes(), &scanner, false).expect("processes")
        };
        for (before, value, after) in [
            ("permissions:\n  id-token: ", "write", "\n"),
            ("pub struct Frame { node: u32, token: ", "TokenIndex", " }"),
            ("pub fn new(token: ", "Option<Secret>", ") -> Self {"),
            ("export GH_TOKEN=\"", "$(gh auth token)", "\""),
            // #154
            ("pub struct Frame {\n    node: u32,\n    token: ", "TokenIndex", ",\n}\n"),
            ("pub struct Frame {\n    pub token: ", "Uuid", ",\n}\n"),
            ("struct Frame { token: ", "Uuid", " }"),
            ("fn new(token: ", "auth::Token", ") {}"),
            ("token: ", "Uuid", ""),
            ("    pub token: ", "auth::Token", ",\n"),
            ("    pub token: ", "u64", ",\n"),
            ("GH_TOKEN=", "$(gh auth token)", " cmd"),
            ("cmd --token=", "$(gh auth token)", ""),
        ] {
            assert_eq!(decide(&format!("{before}{value}{after}")), None, "{before}{value}{after}");
            for literal in [github_token(), "hunter2x".to_owned()] {
                let out = decide(&format!("{before}{literal}{after}")).expect("a decision");
                let out = String::from_utf8(out).expect("UTF-8");
                assert!(out.contains("\"permissionDecision\":\"deny\"") && !out.contains(&literal), "{before}: {out}");
            }
        }
        // A permission in parsed JSON, where only the field's name gives a value away.
        let field = |name: &str, value: &str| {
            let input = json!({"hook_event_name": "PreToolUse", "tool_input": {"permissions": {name: value}}});
            process_hook_json(input.to_string().as_bytes(), &scanner, false).expect("processes")
        };
        assert_eq!(field("id-token", "write"), None);
        assert!(field("id-token", "hunter2x").is_some() && field("token", "write").is_some());
    }

    #[test]
    fn errors_are_safe_and_do_not_quote_the_input() {
        let scanner = Scanner::default();
        let secret = github_token();
        let err = process_hook_json(format!("{{\"hook_event_name\": {secret}").as_bytes(), &scanner, false).expect_err("invalid JSON");
        assert!(err.to_string().starts_with("erk: hook input is not valid JSON: "));
        assert!(!err.to_string().contains(&secret));
        let err = process_hook_json(format!("[\"{secret}\"]").as_bytes(), &scanner, false).expect_err("not an object");
        assert_eq!(err.to_string(), "erk: hook input must be a JSON object with a string `hook_event_name`");
        assert!(!err.to_string().contains(&secret));
    }
}
