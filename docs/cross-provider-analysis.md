# Cross-Provider Friction & Pattern Analysis

The primary purpose of Tracepoint's multi-agent expansion is to detect recurring developer friction **across the tools a developer actually uses**, rather than counting isolated activity inside one agent.

## 1. How Equivalent Events Align Across Providers

Different agents use different event names, tool names, and JSON schemas for the same underlying developer action. For example, running `cargo test` and hitting a test failure looks different in every agent:

| Provider | Raw Event | Raw Tool / Payload | Canonical Normalization |
|---|---|---|---|
| Claude Code | `PostToolUseFailure` | `tool_name: "Bash"`, `command: "cargo test"` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| OpenAI Codex | `PostToolUse` | `tool_name: "Bash"`, `exit_code: 1` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| Google Antigravity | `PostToolUse` | `toolCall.name: "run_command"`, `toolResult.error` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| Gemini CLI | `AfterTool` | `tool_name: "run_shell_command"`, `tool_response.error` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| Cursor | `afterShellExecution` | `command: "cargo test"`, `exit_code: 1` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| Windsurf Cascade | `post_run_command` | `command_line: "cargo test"`, `exit_code: 1` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |
| Cline | `PostToolUse` | `toolName: "execute_command"`, `success: false` | `tool_failed`, `test_execution:cargo_test`, `test_failure` |

Because every adapter maps into the same canonical `EventEnvelope` and `CanonicalToolCategory`, all of these produce the **exact same observation fingerprint** (`repeated_failure` on `test_execution:cargo_test:test_failure`).

## 2. Preserving Provider Attribution

When Tracepoint aggregates observations into `patterns`, it records both:

- `providers`: list of distinct providers contributing observations
- `provider_counts`: exact per-provider observation counts (persisted in `patterns.provider_counts_json`), surfaced in `tracepoint patterns` and `tracepoint report weekly`:

```text
Repeated failure: test_execution:cargo_test:test_failure
  claude-code: 4, codex: 7, antigravity: 3
  Total: 14 observations across 6 sessions, 4 days, 2 projects
```

## 3. Distinguishing Signal Quality & Uncertainty

Tracepoint never inflates confidence when a provider exposes fewer signals:

- **Directly observed vs. Inferred:** Every observation and pattern records whether its evidence was `directly_observed` (e.g., explicit tool failure events) or `inferred` (e.g., retry loops, prompt correction signals, fallback workarounds).
- **Task vs. Failure separation:** Repeated `recurring_workflow` observations are never conflated with `repeated_failure` or `retry_loop` friction.
- **Cross-provider & cross-project scope:** Patterns distinguish `personal_workflow`, `project_specific_issue`, `reusable_tool_candidate`, and `market_opportunity_hypothesis`—and every opportunity hypothesis explicitly states: **External market demand has not been validated.**
- **Double-count prevention:** Deduplication guards prevent a single session or overlapping host/runtime pair (e.g., Antigravity + Gemini CLI or Zed + Codex) from being counted twice.
