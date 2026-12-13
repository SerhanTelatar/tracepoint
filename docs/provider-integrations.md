# Provider Integrations

Tracepoint uses independent adapters for **Claude Code** and **Gemini CLI** verified against their official hook specifications. Tracepoint never assumes both tools share identical schemas, lifecycle hooks, or stdout contracts.

## Verification Status

| Provider | Official Specification Verified | Synthetic Fixture Tests | Live Installed Provider Binary Test |
|---|---|---|---|
| Claude Code | Verified against `https://code.claude.com/docs/en/hooks` | Covered by `tests/provider_integration_tests.rs`, `tests/privacy_tests.rs`, `tests/setup_safety_tests.rs` | **Not yet manually verified** in this automated build environment; validate with `tracepoint doctor` after installing locally |
| Gemini CLI | Verified against `https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md` | Covered by `tests/provider_integration_tests.rs`, `tests/privacy_tests.rs`, `tests/setup_safety_tests.rs` | **Not yet manually verified** in this automated build environment; validate with `tracepoint doctor` after installing locally |

---

## 1. Claude Code Integration

- **Default config location:** `~/.claude/settings.json`
- **Stdout contract:** **Empty stdout (0 bytes)** with exit code `0`. Claude Code injects stdout text from `SessionStart` and `UserPromptSubmit` into conversation context, so Tracepoint never writes to stdout for Claude Code hooks.
- **Stderr contract:** Structured diagnostics only when `--verbose` or `TRACEPOINT_LOG` is set.
- **Exit code:** Always `0` (fail-open; never emits exit code `2` which would block tool execution or stop hooks).

### Supported Events

| Claude Event | Normalized Event | Extracted Signals (Closed Vocabulary Only) |
|---|---|---|
| `SessionStart` | `session_start` | `source` (`startup`, `resume`, `clear`, `compact`, `other`), `permission_mode` |
| `SessionEnd` | `session_end` | `reason` (`clear`, `logout`, `prompt_input_exit`, `exit`, `other`), `ended_at` |
| `UserPromptSubmit` | `prompt_submitted` | Transient `task_category`, `correction_signal`, `intent_fingerprint`, `length_bucket` |
| `PreToolUse` | `tool_started` | `tool_category`, hashed `tool_use_id`, transient `command_family` or `file_group` |
| `PostToolUse` | `tool_succeeded` | `tool_category`, hashed `tool_use_id`, transient `command_family` or `file_group` |
| `PostToolUseFailure` | `tool_failed` | `tool_category`, hashed `tool_use_id`, transient `error_class`, `is_interrupt` |
| `Stop` | `turn_completed` | `stop_hook_active` |
| `StopFailure` | `turn_failed` | Transient API `error_class` (`rate_limit_or_api_error`, etc.) |

### Directly Observable vs. Unavailable (Claude Code)

- **Directly observable:** Session start/end (on normal exits), prompt submission cadence, pre/post tool invocations with `tool_use_id`, tool failures vs. user interrupts (`is_interrupt`), and API turn failures (`StopFailure`).
- **Inferred:** Post-failure retry loops, correction cycles, and fallback tool workarounds.
- **Unavailable / Unknown:** Internal reasoning, token usage, manual edits outside Claude Code, and exact task duration.

---

## 2. Gemini CLI Integration

- **Default config location:** `~/.gemini/settings.json`
- **Stdout contract:** **Valid JSON object (`{}\n`)** with exit code `0`. Gemini CLI strictly parses hook stdout as JSON; printing plain text or diagnostics to stdout causes parse errors.
- **Stderr contract:** Diagnostics only when verbose logging is enabled.
- **Exit code:** Always `0` (fail-open; never returns `decision: "deny"` or exit code `2`).
- **Config note:** Tracepoint preserves `hooksConfig` verbatim. If `hooksConfig.enabled` is explicitly `false`, `tracepoint setup gemini` and `tracepoint doctor` warn you rather than silently overriding your setting.

### Supported Events

| Gemini Event | Normalized Event | Extracted Signals (Closed Vocabulary Only) |
|---|---|---|
| `SessionStart` | `session_start` | ISO 8601 `timestamp`, `source` (`startup`, `resume`, `clear`, `other`) |
| `SessionEnd` | `session_end` | ISO 8601 `timestamp`, `reason` (`exit`, `clear`, `logout`, `prompt_input_exit`, `other`) |
| `BeforeAgent` | `prompt_submitted` | Transient `task_category`, `correction_signal`, `intent_fingerprint`, `length_bucket` |
| `AfterAgent` | `turn_completed` | `stop_hook_active` (`prompt_response` is never deserialized or stored) |
| `BeforeTool` | `tool_started` | `tool_category`, `is_mcp_tool`, transient `command_family` or `file_group` |
| `AfterTool` | `tool_succeeded` or `tool_failed` | Failure inferred directly from `tool_response.error`; `llmContent` and `returnDisplay` are never deserialized |

### Directly Observable vs. Unavailable (Gemini CLI)

- **Directly observable:** Session start/end with provider-supplied ISO 8601 timestamps, `BeforeAgent`/`AfterAgent` turn boundaries, tool category and MCP tool usage, and `AfterTool` errors when `tool_response.error` is populated.
- **Inferred:** Tool failure status (derived from `tool_response.error` rather than a dedicated failure event), retry loops, correction cycles, and fallback tool workarounds.
- **Unavailable / Unknown:** Dedicated per-call `tool_use_id` join keys, dedicated API turn-failure hook events (no `StopFailure` equivalent), manual edits outside Gemini CLI, and exact task duration.

---

## Managed Hook Identification & Safe Setup

Tracepoint marks every installed hook command with `--managed-by tracepoint` (and names Gemini hooks `tracepoint-<event>`). During `setup` and `uninstall`:

1. Existing configuration files are validated as JSON objects first; malformed files are **never** overwritten.
2. Timestamped backups are created in `~/.tracepoint/backups/` before any edit.
3. All unrelated settings and user-authored hooks remain untouched.
4. Both `setup` and `uninstall` are idempotent and support `--dry-run`.
