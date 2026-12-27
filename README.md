# Tracepoint

**Turn your recurring AI-assisted work and friction into better tools.**

Tracepoint is a **provider-agnostic, local-first, privacy-preserving** development intelligence CLI written in Rust. It observes your real workflow across AI coding agents, extracts privacy-safe task intents and recurring friction patterns *transiently in memory*, and helps you turn repeated problems into concrete CLI tools, reusable `SKILL.md` instructions, automation scripts, or mini-projects.

## Why Tracepoint Exists

When building software with AI coding agents, the same problems and chores repeat across sessions and projects:

- Repeatedly asking agents to generate or sync API docs and request examples
- Repeatedly verifying UI changes manually after edits
- Repeatedly fighting the same test failures, local environment setup, or dependency conflicts
- Repeating the exact same corrective instructions across Claude Code, Codex, Antigravity, Gemini CLI, and Cursor

Tracepoint is **not** a passive dashboard just counting tool calls—and it is **not** an LLM startup-idea generator. It turns your recurring development evidence into concrete recommendations to **speed up your own work first** (a CLI tool, reusable skill, preflight script, or MCP helper), and optionally helps you evaluate whether a proven personal tool could become an open-source or commercial project later.

## How It Works (Zero-LLM, Privacy-First)

1. **Observe across agents:** Native hooks and zero-dependency plugins capture lifecycle, prompt-submission, tool-execution, and failure events locally.
2. **Extract semantic signals transiently (never store raw text):** Prompts are processed briefly in memory to classify **Action × Subject** task intents (e.g., `verify_ui_layout`, `generate_api_docs`, `fix_integration_tests`, `configure_local_env`, `collect_analyze_data_pipeline`) and correction signals, then **immediately discarded**.
3. **Deduplicate & store locally in SQLite:** Only sanitized closed-vocabulary metadata and salted hashes (`proj_*`, `sess_*`) are persisted in `~/.tracepoint/tracepoint.db`.
4. **Detect recurring friction & workflow loops:** Deterministic rules aggregate repeated failures, retry loops, edit-test-fix cycles, UI edit-verify loops, repeated corrections, and cross-provider/cross-project patterns.
5. **Recommend tools & hand off to your coding agent:** Run `tracepoint opportunities` or `tracepoint blueprint <id>`—or use the included [skills/tracepoint/SKILL.md](skills/tracepoint/SKILL.md) inside Claude Code, Gemini CLI, Codex, or Antigravity—to build the smallest working tool with your existing coding agent.

## Supported Coding-Agent Ecosystem

Tracepoint strictly separates **schema/synthetic verification** from **live binary verification** (see [docs/provider-support-matrix.md](docs/provider-support-matrix.md)):

### Group A — Primary Local Hook Integrations
- **Claude Code** (`claude-code`, alias `claude`) — `native-preview` (synthetic passed; live test pending) — `~/.claude/settings.json`
- **OpenAI Codex CLI** (`codex`, local CLI only) — `native-preview` (synthetic passed; live test pending) — `$CODEX_HOME/hooks.json` / `~/.codex/hooks.json`
- **Google Antigravity** (`antigravity`, IDE/CLI) — `native-stable` (synthetic + live macOS verified) — `~/.gemini/config/hooks.json`
- **Gemini CLI** (`gemini-cli`, alias `gemini`) — `native-preview` (synthetic passed; live test pending) — `~/.gemini/settings.json`
- **Cursor** (`cursor`, local Agent/CLI) — `native-preview` (synthetic passed; live test pending) — `~/.cursor/hooks.json`
- **Windsurf / Devin Local** (`windsurf`, alias `devin-local`) — `native-preview` (synthetic passed; live test pending) — `~/.config/devin/config.json` or `~/.codeium/windsurf/hooks.json`

### Group B — Additional Native & Plugin Integrations
- **GitHub Copilot CLI** (`copilot`, CLI only) — `native-preview` — `~/.copilot/hooks.json`
- **Kiro** (`kiro`, IDE & CLI V3) — `native-preview` — `~/.kiro/hooks/tracepoint.json`
- **OpenCode** (`opencode`, CLI/Desktop) — `plugin-api` — `~/.config/opencode/plugins/tracepoint.js`
- **Cline** (`cline`, VS Code v3.36+) — `native-preview` — `~/Documents/Cline/Hooks/<Event>`
- **Continue CLI** (`continue`, `cn` CLI only) — `native-preview` — `~/.continue/settings.json`
- **Pi Coding Agent** (`pi`, CLI) — `plugin-api` — `~/.pi/agent/extensions/tracepoint.ts`

### Fallback, Research & Unsupported Tools
- **Limited fallback candidate:** Aider (`git-fallback`; never scrapes `.aider.chat.history.md`).
- **Under research:** JetBrains Junie, Zed ACP host (prefer observing the underlying runtime via `--host zed`), Amazon Q Developer CLI, OpenHands, Block Goose, Qwen Code, Copilot VS Code inline agent, Continue IDE extension.
- **Unsupported (cloud / no hook API):** Sourcegraph Amp, OpenAI Codex Cloud, Devin Cloud, GitHub Copilot Coding Agent (Cloud), Cursor Cloud Agent. See [docs/cloud-agent-limitations.md](docs/cloud-agent-limitations.md).

## Privacy Guarantees

- **Transiently extracted in memory, then discarded:** Closed-vocabulary `task_action`, `task_subject`, `workflow_signature`, `correction_signal`, `command_family`, `file_group`, and `error_class`.
- **Never persisted:** Full user prompts, assistant responses, source code, tool arguments/outputs, raw error stack traces, environment variables, API keys/tokens/credentials, provider transcripts (`transcript_path` is never read), or full local filesystem paths.
- **Zero network / zero LLM calls:** Runs 100% offline with zero telemetry and no background daemon.

## Supported Platforms & Installation

Tracepoint is a **desktop/workstation CLI** built in Rust (with bundled SQLite, so no external `sqlite3` library is required).

| Platform | Status | Local Data Directory | Notes |
|---|---|---|---|
| **macOS** (Apple Silicon & Intel) | Supported (live verified) | `~/.tracepoint/` | Full support across all 12 adapters |
| **Linux** (x86_64 & ARM64) | Supported | `~/.tracepoint/` | Requires a C toolchain (`gcc`/`cc`) to build bundled SQLite |
| **Windows** (10/11, PowerShell) | Supported | `%USERPROFILE%\.tracepoint\` | Requires Rust + Visual Studio C++ Build Tools; Cline POSIX shell hooks are macOS/Linux only |
| **iOS / Android (Mobile)** | Not supported | N/A | Local CLI/IDE shell hooks require a desktop OS |

### macOS

1. Install Rust (if not already installed):
   ```bash
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source "$HOME/.cargo/env"
   ```
   *(Xcode Command Line Tools are required if not installed: `xcode-select --install`)*
2. Clone and install Tracepoint onto your `PATH` (`~/.cargo/bin/tracepoint`):
   ```bash
   git clone https://github.com/SerhanTelatar/tracepoint.git
   cd tracepoint
   cargo install --path .
   tracepoint --version
   ```

### Linux (Ubuntu / Debian / Fedora / Arch)

1. Install a C compiler and Rust:
   ```bash
   # Debian / Ubuntu:
   sudo apt update && sudo apt install -y build-essential git curl

   # Install Rust via rustup:
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   source "$HOME/.cargo/env"
   ```
2. Clone and install Tracepoint:
   ```bash
   git clone https://github.com/SerhanTelatar/tracepoint.git
   cd tracepoint
   cargo install --path .
   tracepoint --version
   ```
   *(Ensure `~/.cargo/bin` is on your `PATH` in `~/.bashrc` or `~/.zshrc`.)*

### Windows (PowerShell)

1. Install prerequisites:
   - [Visual Studio Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/) with the **Desktop development with C++** workload (needed to compile bundled SQLite).
   - [Rust via rustup-init.exe](https://rustup.rs/) (or `winget install Rustlang.Rustup`).
2. Reopen PowerShell, clone, and install Tracepoint (`%USERPROFILE%\.cargo\bin\tracepoint.exe`):
   ```powershell
   git clone https://github.com/SerhanTelatar/tracepoint.git
   cd tracepoint
   cargo install --path .
   tracepoint --version
   ```
   *(If `tracepoint` is not recognized, ensure `%USERPROFILE%\.cargo\bin` is in your User `PATH` and restart your terminal.)*

## Quick Start

### 1. Initialize local storage

```bash
tracepoint init
```

### 2. Discover and configure your coding agents

```bash
tracepoint providers list
tracepoint providers detect
tracepoint setup all --detected --dry-run
tracepoint setup all --detected
```

Or install individual providers safely (creates timestamped backups in `~/.tracepoint/backups/`):

```bash
tracepoint setup claude-code
tracepoint setup codex
tracepoint setup antigravity
tracepoint setup gemini-cli
```

### 3. Self-test adapters and verify health

```bash
tracepoint test claude-code
tracepoint test codex
tracepoint doctor
tracepoint status
```

### 4. Inspect patterns, tool recommendations, and build blueprints

```bash
tracepoint report weekly
tracepoint patterns
tracepoint opportunities
tracepoint blueprint <OPPORTUNITY_ID>
tracepoint opportunities investigate <OPPORTUNITY_ID>
tracepoint opportunities confirm <OPPORTUNITY_ID>
tracepoint opportunities dismiss <OPPORTUNITY_ID>

# Before adding a skill for an observed workflow, record how it goes today
tracepoint opportunities adopt <OPPORTUNITY_ID>
# After a week or two, compare runs with the skill loaded and without it, and get
# advice to keep, simplify, or remove it (also in the weekly report)
tracepoint impact
```

### 5. Use the portable Agent Skill (`SKILL.md`)

Install or copy [skills/tracepoint/SKILL.md](skills/tracepoint/SKILL.md) into your Claude Code, Gemini CLI, Codex, or Antigravity skills directory so your active agent can review your local Tracepoint evidence on demand, ask which recurring problem to solve, and build the approved tool from `tracepoint blueprint <id>`.

## Local Data Control, Retention & Uninstall

```bash
# Inspect where your data lives and export sanitized summary JSON
tracepoint data location
tracepoint data stats
tracepoint data export

# Enforce retention (default: 30d event metadata, 90d observations, patterns & opportunities retained)
tracepoint cleanup --dry-run
tracepoint cleanup

# Remove ONLY Tracepoint-managed hooks/plugins (preserves user config & local DB)
tracepoint uninstall codex
tracepoint uninstall all --dry-run

# Permanently delete all local Tracepoint database files, reports, and config
tracepoint data delete --confirm-delete-all-data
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
- [Agent Interface Skill](skills/tracepoint/SKILL.md)
- [Privacy Policy](PRIVACY.md)
- [Security Policy](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
