# Tracepoint

**Find the friction. Discover the opportunity.**

Tracepoint is a **provider-agnostic, local-first, privacy-preserving** development intelligence CLI written in Rust. It observes supported lifecycle and tool events across your local AI coding agents, strips sensitive payloads before storage, deduplicates overlapping surfaces, and turns recurring cross-tool workflow evidence into weekly Markdown reports.

## Supported Coding-Agent Ecosystem

Tracepoint separates native hook adapters, plugin/extension adapters, fallback candidates, and unsupported/cloud surfaces clearly (see [docs/provider-support-matrix.md](docs/provider-support-matrix.md) for verified schemas, config locations, limitations, and live test status):

### Native Hook Integrations (Group A — Primary)
- **Claude Code** (`claude-code`, alias `claude`) — `native-stable` (`~/.claude/settings.json`)
- **Gemini CLI** (`gemini-cli`, alias `gemini`) — `native-stable` (`~/.gemini/settings.json`)
- **OpenAI Codex CLI** (`codex`, local CLI only) — `native-preview` (`$CODEX_HOME/hooks.json` / `~/.codex/hooks.json`)
- **Google Antigravity** (`antigravity`, IDE/CLI) — `native-preview` (`~/.gemini/config/hooks.json`, strictly separate from Gemini CLI)
- **Cursor** (`cursor`, local Agent/CLI) — `native-preview` (`~/.cursor/hooks.json`)
- **Windsurf / Devin Local** (`windsurf`, alias `devin-local`) — `native-preview` (`~/.config/devin/config.json` or `~/.codeium/windsurf/hooks.json`)

### Additional Native & Plugin Integrations (Group B)
- **GitHub Copilot CLI** (`copilot`, CLI only) — `native-preview` (`~/.copilot/hooks.json`)
- **Kiro** (`kiro`, IDE & CLI V3) — `native-preview` (`~/.kiro/hooks/tracepoint.json`)
- **OpenCode** (`opencode`, CLI/Desktop) — `plugin-api` (`~/.config/opencode/plugins/tracepoint.js`)
- **Cline** (`cline`, VS Code v3.36+) — `native-preview` (`~/Documents/Cline/Hooks/<Event>`)
- **Continue CLI** (`continue`, `cn` CLI only) — `native-preview` (`~/.continue/settings.json`)
- **Pi Coding Agent** (`pi`, CLI) — `plugin-api` (`~/.pi/agent/extensions/tracepoint.ts`)

### Fallback, Research & Unsupported Tools
- **Limited fallback candidates:** Aider (`git-fallback` — no general lifecycle hook API; never reads `.aider.chat.history.md`).
- **Under research:** JetBrains Junie, Zed ACP host (prefer observing underlying runtime via `--host zed`), Amazon Q Developer CLI, OpenHands, Block Goose, Qwen Code, Copilot VS Code inline agent, Continue IDE extension.
- **Unsupported (cloud / no hook API):** Sourcegraph Amp, OpenAI Codex Cloud, Devin Cloud, GitHub Copilot Coding Agent (Cloud), Cursor Cloud Agent. See [docs/cloud-agent-limitations.md](docs/cloud-agent-limitations.md).

> **Verification Transparency:** All 12 implemented adapters pass automated synthetic schema, privacy, stdout-contract, fail-open, deduplication, and safe-installation tests. Live manual testing against each installed vendor binary is tracked explicitly in [docs/provider-support-matrix.md](docs/provider-support-matrix.md).

## What Tracepoint Observes vs. Never Stores

- **Observes (closed-vocabulary metadata only):** Session boundaries, normalized tool categories (`file_read`, `file_write`, `shell_execution`, `test_execution`, `build_execution`, `search`, `browser_interaction`, `git_operation`, `mcp_execution`, `subagent_delegation`, `planning`, `model_request`), closed command families & error classes, salted project/session IDs, provider & host/runtime attribution, and provider-supplied durations (never manufactured).
- **Never stores:** Full user prompts, assistant responses, source code, complete tool arguments or outputs, raw error stack traces, environment variables, API keys/tokens/credentials, provider transcript files (`transcript_path` is never read), or raw filesystem paths.
- **Never calls LLMs or cloud APIs:** Zero network requests, zero telemetry, zero background daemons, deterministic rule-based analysis only.

## Installation

Requires Rust (Edition 2021):

```bash
git clone https://github.com/tracepoint/tracepoint.git
cd tracepoint
cargo build --release
cargo install --path .
```

## Quick Start

### 1. Initialize local storage

```bash
tracepoint init
```

### 2. Discover installed coding agents

```bash
tracepoint providers list
tracepoint providers detect
tracepoint providers status
```

### 3. Install integrations safely (backup-first, dry-run supported)

Preview detected providers first:

```bash
tracepoint setup all --detected --dry-run
```

Enable specific providers or approve detected ones interactively:

```bash
tracepoint setup claude-code
tracepoint setup codex
tracepoint setup antigravity
tracepoint setup gemini-cli
tracepoint setup all --detected
```

### 4. Self-test adapters and verify health

```bash
tracepoint test codex
tracepoint test antigravity
tracepoint doctor
tracepoint status
```

### 5. Review cross-provider patterns, opportunities, and weekly reports

```bash
tracepoint report weekly
tracepoint report latest
tracepoint patterns
tracepoint opportunities
tracepoint opportunities investigate <OPPORTUNITY_ID>
tracepoint opportunities confirm <OPPORTUNITY_ID>
tracepoint opportunities dismiss <OPPORTUNITY_ID>
```

## Retention, Uninstall, and Local Data Deletion

```bash
# Enforce retention (default: 30d events, 90d observations, patterns & opportunities retained)
tracepoint cleanup --dry-run
tracepoint cleanup

# Remove ONLY Tracepoint-managed hooks/plugins (preserves user config & local DB)
tracepoint uninstall codex
tracepoint uninstall antigravity

# Permanently erase all local Tracepoint database files, reports, and config
tracepoint purge --confirm-delete-all-data
```

## Documentation

- [Provider Support Matrix](docs/provider-support-matrix.md)
- [Provider-Agnostic Architecture](docs/provider-architecture.md)
- [Integration Discovery & Safe Installation](docs/integration-installation.md)
- [Cross-Provider Friction Analysis](docs/cross-provider-analysis.md)
- [Cloud Agent Limitations & Fallbacks](docs/cloud-agent-limitations.md)
- [Provider Testing & Verification](docs/provider-testing.md)
- [Core Architecture](docs/architecture.md)
- [Data Model](docs/data-model.md)
- [Privacy & Retention](docs/privacy-and-retention.md)
- [Privacy Policy](PRIVACY.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
