# Integration Discovery, Installation, and Removal

Tracepoint treats every coding agent's configuration file as user-owned data.

## 0. Platform Requirements & Paths

Tracepoint runs on **macOS, Linux, and Windows** (desktop/workstation environments only; mobile platforms such as iOS and Android are not supported because coding-agent shell hooks require a local desktop OS).

| OS | Tracepoint Home | Default Binary Location | Platform Notes |
|---|---|---|---|
| **macOS** | `~/.tracepoint/` (`0700`) | `~/.cargo/bin/tracepoint` | Requires Xcode CLI tools (`xcode-select --install`) + Rust |
| **Linux** | `~/.tracepoint/` (`0700`) | `~/.cargo/bin/tracepoint` | Requires `build-essential` / `gcc` + Rust |
| **Windows** | `%USERPROFILE%\.tracepoint\` | `%USERPROFILE%\.cargo\bin\tracepoint.exe` | Requires Visual Studio C++ Build Tools + Rust; Devin Local uses `%APPDATA%\devin\config.json`; Cline POSIX shell hooks (`sh`) apply to macOS/Linux only |

You can override the local data directory on any OS with the `TRACEPOINT_HOME` environment variable.

## 1. Discovering Installed Providers

```bash
# List all supported providers plus researched / unsupported tools
tracepoint providers list

# Detect which supported coding agents are installed on this machine
tracepoint providers detect

# Inspect current hook/plugin installation status for every provider
tracepoint providers status
```

## 2. Installing Integrations Safely

### Preview first (no disk changes)

```bash
tracepoint setup all --detected --dry-run
tracepoint setup codex --dry-run
```

### Batch installation with explicit approval

`tracepoint setup all --detected` **never silently enables integrations**. It prints the exact configuration file path, action summary, events to configure, and provider-specific warnings, then asks for interactive `[y/N]` approval (or requires `--yes` in non-interactive scripts):

```bash
tracepoint setup all --detected
```

### Single-provider installation

```bash
tracepoint setup claude-code
tracepoint setup codex
tracepoint setup antigravity
tracepoint setup gemini-cli
tracepoint setup cursor
tracepoint setup windsurf
tracepoint setup copilot
tracepoint setup kiro
tracepoint setup opencode
tracepoint setup cline
tracepoint setup continue
tracepoint setup pi
```

Backward-compatible aliases also work (`claude`, `gemini`, `devin-local`, `cn`).

To target a project-local config file (only with explicit user intent):

```bash
tracepoint setup copilot --config-path .github/hooks/tracepoint.json
```

## 3. Configuration Safety Guarantees

Every adapter enforces:

1. **Malformed file protection:** Invalid JSON files are never overwritten or truncated.
2. **Timestamped backups:** Before modifying any existing file, Tracepoint copies the original into `~/.tracepoint/backups/`.
3. **Preservation of unrelated settings:** Existing keys, user hooks, `hooksConfig`, permissions, and other hook groups are preserved verbatim.
4. **Idempotency:** Re-running `setup` never creates duplicate hook entries or duplicate scripts.
5. **Non-destructive ownership checks:** File-based adapters (OpenCode `tracepoint.js`, Cline hook scripts, Pi `tracepoint.ts`) embed a `Managed by Tracepoint` header and refuse to overwrite or delete any user-created file that lacks it.

## 4. Provider-Specific Trust & Caveats

- **OpenAI Codex (`codex`):** Codex verifies hook configuration hashes (`trusted_hash` in `config.toml`) and skips untrusted hooks until approved. After running `tracepoint setup codex`, approve the hooks inside Codex via `/hooks`.
- **Gemini CLI (`gemini-cli`):** If your `~/.gemini/settings.json` has `hooksConfig.enabled: false`, Tracepoint preserves that setting and prints a warning rather than silently flipping it.
- **Google Antigravity (`antigravity`):** Writes only the named `"tracepoint"` group inside `~/.gemini/config/hooks.json`, keeping `~/.gemini/settings.json` (Gemini CLI) untouched.
- **Windsurf / Devin Local (`windsurf`):** Automatically selects `~/.config/devin/config.json` (Devin Local v1 format) if `~/.config/devin` exists, otherwise `~/.codeium/windsurf/hooks.json` (Cascade format with `show_output: false`).
- **Cline (`cline`):** Creates extensionless POSIX executable scripts (`chmod 0755`) in `~/Documents/Cline/Hooks/`. Existing user hook scripts are skipped with a warning.

## 5. Safe Uninstallation

```bash
tracepoint uninstall codex
tracepoint uninstall antigravity
tracepoint uninstall all --dry-run
```

Uninstalling removes **only** Tracepoint-managed entries/scripts/plugins and creates a backup before editing. Your local SQLite database is preserved unless you explicitly run:

```bash
tracepoint purge --confirm-delete-all-data
```
