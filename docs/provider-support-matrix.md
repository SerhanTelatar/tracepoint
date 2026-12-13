# Provider Support Matrix

**Last verified:** 2026-12-13  
**Legend — Allowed Status Values:**
- `native-stable`: Verified native hook schema, adapter implemented, synthetic test suite passing.
- `native-preview`: Verified native hook schema, adapter implemented, synthetic test suite passing; awaiting broader live-binary verification across OS/versions.
- `plugin-api`: Event-driven native JS/TS plugin or extension forwarding sanitized metadata to local `tracepoint`.
- `cli-wrapper`: Limited process-level wrapper fallback only (no native hook/plugin API).
- `git-fallback`: Limited Git metadata fallback only (never reads conversation history or diffs).
- `research`: Documented hooks/extensions exist or are evolving; pending schema verification and adapter implementation.
- `unsupported`: No safe, documented local hook/event mechanism (or remote cloud runtime outside local workstation).

> **Important Honesty Note:** No provider is advertised as live-verified without running against an actual installed provider binary. All implemented adapters below have passed **synthetic verified-schema tests**; live-binary manual testing status is recorded explicitly per row.

---

## Group A — Primary Local Integrations

| Provider | Surface | Integration Method | Session Events | Prompt Events | Tool Events | Failure Events | Status | Manual Test Status |
|---|---|---|---|---|---|---|---|---|
| **Claude Code** (`claude-code`) | CLI, Subagents | Native hooks (`~/.claude/settings.json`) | Directly observed (`SessionStart`, `SessionEnd`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse`) | Directly observed (`PostToolUseFailure`, `StopFailure`) | `native-stable` | Synthetic passed; live binary pending local verification |
| **OpenAI Codex** (`codex`) | Local CLI, Local subagents | Native hooks (`$CODEX_HOME/hooks.json` or `~/.codex/hooks.json`) | Directly observed (`SessionStart`, `SessionEnd`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse`) | Inferred (`PostToolUse` exit code / error) | `native-preview` | Synthetic passed; live binary pending local verification |
| **Google Antigravity** (`antigravity`) | IDE, CLI, ACP | Native hooks (`~/.gemini/config/hooks.json`, named group `tracepoint`) | Inferred (via `conversationId`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse`) | Inferred (`PostToolUse` error / `toolResult.error`) | `native-preview` | Synthetic passed; live runtime pending local verification |
| **Gemini CLI** (`gemini-cli`) | CLI | Native hooks (`~/.gemini/settings.json`) | Directly observed (`SessionStart`, `SessionEnd`) | Directly observed (`BeforeAgent`) | Directly observed (`BeforeTool`, `AfterTool`) | Inferred (`AfterTool` `tool_response.error`) | `native-stable` | Synthetic passed; live binary pending local verification |
| **Cursor** (`cursor`) | Local Agent, CLI | Native hooks (`~/.cursor/hooks.json`, schema v1) | Directly observed (`sessionStart`) | Directly observed (`beforeSubmitPrompt`) | Directly observed (`beforeShellExecution`, `afterShellExecution`, `afterFileEdit`) | Inferred (`afterShellExecution` exit code / `stop` status) | `native-preview` | Synthetic passed; live IDE pending local verification |
| **Windsurf / Devin Local** (`windsurf`) | Devin Local (`~/.config/devin/config.json`) & Windsurf Cascade (`~/.codeium/windsurf/hooks.json`) | Versioned native hooks (auto-selects Devin Local v1 vs Cascade schema) | Directly observed (Devin Local) / Inferred (Cascade) | Directly observed (`UserPromptSubmit` / `pre_user_prompt`) | Directly observed (`PreToolUse`/`PostToolUse` or `pre_*`/`post_*`) | Inferred (`exit_code` / `error`) | `native-preview` | Synthetic passed; live IDE/CLI pending local verification |

---

## Group B — Additional Native & Plugin Integrations

| Provider | Surface | Integration Method | Session Events | Prompt Events | Tool Events | Failure Events | Status | Manual Test Status |
|---|---|---|---|---|---|---|---|---|
| **GitHub Copilot** (`copilot`) | Copilot CLI only | Native hooks (`~/.copilot/hooks.json`, v1 `bash`/`powershell`) | Directly observed (`sessionStart`) | Directly observed (`userPromptSubmitted`) | Directly observed (`preToolUse`, `postToolUse`) | Inferred (`postToolUse` `toolResult.error`) | `native-preview` | Synthetic passed; live CLI pending local verification |
| **Kiro** (`kiro`) | IDE, CLI V3 | Standalone V3 hook manifest (`~/.kiro/hooks/tracepoint.json`) | Directly observed (`SessionStart` / legacy `agentSpawn`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse`) | Inferred (`PostToolUse` exit code / error) | `native-preview` | Synthetic passed; live CLI/IDE pending local verification |
| **OpenCode** (`opencode`) | CLI, Desktop | Plugin API (`~/.config/opencode/plugins/tracepoint.js`) | Directly observed (`session.created`, `session.deleted`) | Unavailable (not captured by plugin) | Directly observed (`tool.execute.before`, `tool.execute.after`) | Directly observed (`session.error`, `tool.execute.after` error) | `plugin-api` | Synthetic passed; live OpenCode pending local verification |
| **Cline** (`cline`) | VS Code Extension (v3.36+) | Executable hook scripts (`~/Documents/Cline/Hooks/<Event>`) | Directly observed (`TaskStart`, `TaskComplete`, `TaskCancel`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse` + `durationMs`) | Directly observed (`PostToolUse` `success: false` / `error`) | `native-preview` | Synthetic passed; live VS Code extension pending local verification |
| **Continue** (`continue`) | Continue CLI (`cn`) only | Native hooks (`~/.continue/settings.json`) | Directly observed (`SessionStart`, `SessionEnd`) | Directly observed (`UserPromptSubmit`) | Directly observed (`PreToolUse`, `PostToolUse`) | Inferred (`PostToolUse` error) | `native-preview` | Synthetic passed; live `cn` binary pending local verification |
| **Pi Coding Agent** (`pi`) | CLI | Extension API (`~/.pi/agent/extensions/tracepoint.ts`) | Directly observed (`session_start`) | Inferred (`agent_start`) | Directly observed (`tool_call`, `tool_result`) | Directly observed (`tool_result` `isError`) | `plugin-api` | Synthetic passed; live Pi runtime pending local verification |

---

## Group C — Evaluated Ecosystem Tools (Research / Fallback / Unsupported)

| Tool | Surface | Native Hook / Plugin API? | Session / Tool / Failure Events | Can Run Without Reading Transcripts? | Safe Install/Uninstall? | Status | Assessment Summary |
|---|---|---|---|---|---|---|---|
| **Aider** | Local CLI | Lint/test command hooks only (no general lifecycle hook API) | No general session/tool failure hook | Yes (via CLI wrapper / Git) | N/A | `git-fallback` | Not natively integrated; do not scrape `.aider.chat.history.md`. Evaluate opt-in CLI wrapper or Git metadata fallback only. |
| **JetBrains Junie** | JetBrains IDE / Junie CLI | Yes (`~/.junie/config.json` hooks & Claude-compatible plugins) | Partial lifecycle hooks | Yes | Likely (JSON config) | `research` | Strong candidate once exact CLI/IDE payload schemas and version stability are verified against a live build. |
| **Zed Native Agent / ACP** | Zed Editor / External ACP Host | ACP JSON-RPC proxy layer; hosts external agents (Codex, Claude) | Host-level; overlaps underlying agent | Yes | Prefer runtime hooks | `research` | Treat Zed as `host_application` via `--host zed`; observe the underlying runtime (e.g., Codex/Claude) to avoid duplicate events. |
| **Amazon Q Developer CLI** | CLI | Yes (`agentSpawn`, `preToolUse`, `postToolUse` in agent JSON) | Yes (session & tool hooks) | Yes | Requires per-agent JSON edits | `research` | Overlaps heavily with Kiro CLI evolution; evaluate once Q CLI vs Kiro CLI convergence stabilizes. |
| **Sourcegraph Amp** | CLI / IDE | Settings JSON (`~/.config/amp/settings.json`) covers permissions/MCP only | No documented lifecycle command hooks | N/A | N/A | `unsupported` | No documented local command-hook or extension event API as of 2026-12-13. |
| **OpenHands** | Local CLI / Repo | Claude-compatible `.openhands/hooks.json` | Stop & tool hooks | Yes | Yes (JSON) | `research` | Candidate for future adapter once global vs per-repo hook loading rules are verified. |
| **Block Goose** | CLI / Desktop | Extension/plugin `hooks/hooks.json` (`PreToolUse`) | Partial (`PreToolUse`) | Yes | Pending verification | `research` | Needs verification of post-tool failure and session lifecycle events before adding an adapter. |
| **Qwen Code** | CLI | JSON settings (`~/.qwen/settings.json`) with folder trust | Partial | Yes | Pending verification | `research` | Needs direct verification of event payload schema and trust requirements. |

---

## Remote / Cloud-Hosted Agent Surfaces (Explicitly Separate)

| Surface | Status | Reason |
|---|---|---|
| **OpenAI Codex (Cloud)** | `unsupported` | Remote hosted sessions cannot invoke local `tracepoint`; Tracepoint never polls private cloud endpoints or reads remote transcripts. |
| **Devin Cloud** | `unsupported` | Remote cloud runtime; separate from Devin Local (`~/.config/devin/config.json`). |
| **GitHub Copilot Coding Agent (Cloud)** | `unsupported` | Executes inside remote GitHub infrastructure; separate from local Copilot CLI. |
| **GitHub Copilot (VS Code Inline Agent)** | `research` | Distinct extension surface from Copilot CLI hooks. |
| **Cursor Cloud Agent** | `unsupported` | Remote background worker cannot deliver events directly to a local binary. |
| **Continue IDE Extension** | `research` | Does not automatically expose the same hook system as Continue CLI (`cn`). |

---

## Detailed Adapter Specifications

| Provider ID | Official Docs | Config Location | Payload & Stdout Contract | Key Limitations |
|---|---|---|---|---|
| `claude-code` | https://code.claude.com/docs/en/hooks | `~/.claude/settings.json` | JSON on stdin; **empty stdout** (0 bytes) | No internal reasoning or external editor edits |
| `codex` | https://developers.openai.com/codex/hooks | `$CODEX_HOME/hooks.json` (`~/.codex/hooks.json`) | JSON on stdin; **empty stdout** | Requires `/hooks` user trust approval (`trusted_hash`) |
| `antigravity` | https://antigravity.google/docs/hooks/ | `~/.gemini/config/hooks.json` | JSON on stdin (`conversationId`, `toolCall`); **`{"decision":"allow"}\n`** on stdout | Plain text on stdout surfaces in UI; strictly separate from Gemini CLI |
| `gemini-cli` | https://github.com/google-gemini/gemini-cli/blob/main/docs/hooks/reference.md | `~/.gemini/settings.json` | JSON on stdin; **`{}\n`** JSON on stdout | Preserves `hooksConfig.enabled`; warns if disabled |
| `cursor` | https://cursor.com/docs/hooks | `~/.cursor/hooks.json` | JSON on stdin (`conversation_id`, `generation_id`); **`{}\n`** on stdout | Local Agent/CLI only; no separate file-edit failure event |
| `windsurf` | https://docs.windsurf.com/windsurf/cascade/hooks & https://docs.devin.ai/desktop/devin-local/customizations | `~/.config/devin/config.json` (Devin Local) or `~/.codeium/windsurf/hooks.json` (Cascade) | JSON on stdin; **empty stdout** (`show_output: false` on Cascade) | Selects Devin Local format if `~/.config/devin` exists, else Cascade |
| `copilot` | https://docs.github.com/en/copilot/how-tos/copilot-cli/customize-copilot/use-hooks | `~/.copilot/hooks.json` | JSON on stdin (`sessionId`, `toolName`, `toolArgs`); **`{}\n`** on stdout | CLI only; use `--config-path .github/hooks/tracepoint.json` for repo scope |
| `kiro` | https://kiro.dev/docs/hooks/ | `~/.kiro/hooks/tracepoint.json` | JSON on stdin (V3 PascalCase & 2.x camelCase); **empty stdout** | Writes standalone `tracepoint.json` manifest |
| `opencode` | https://opencode.ai/docs/build/plugins/ | `~/.config/opencode/plugins/tracepoint.js` | Async JS plugin invoking `tracepoint ingest opencode`; **empty stdout** | No prompt text captured; zero npm dependencies |
| `cline` | https://github.com/cline/cline/blob/main/.clinerules/hooks/README.md | `~/Documents/Cline/Hooks/<Event>` | Extensionless POSIX scripts; JSON stdin; **`{"cancel":false}\n`** stdout | Requires Cline v3.36+; never overwrites user scripts |
| `continue` | https://docs.continue.dev/cli/quickstart | `~/.continue/settings.json` | Claude-compatible JSON stdin; **empty stdout** | CLI (`cn`) only; deduplicated against `~/.claude/settings.json` |
| `pi` | https://docs.pi.dev/latest/extensions | `~/.pi/agent/extensions/tracepoint.ts` | Async TS extension invoking `tracepoint ingest pi`; **empty stdout** | Zero external runtime packages |
