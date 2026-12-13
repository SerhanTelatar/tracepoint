# Provider Integrations Overview

Tracepoint uses a **provider-agnostic adapter architecture** (`ProviderAdapter` trait + `ProviderRegistry`) supporting 12 local AI coding agents across native hooks, executable hook scripts, and JS/TS plugin APIs—while transparently labeling researched, fallback, and unsupported cloud tools.

For complete details, see:

- **[Provider Support Matrix](provider-support-matrix.md)** — Verified event coverage, config locations, stdout contracts, limitations, and separate synthetic vs. live-binary verification status for all Group A, Group B, Group C, and Cloud surfaces.
- **[Provider-Agnostic Architecture](provider-architecture.md)** — `ProviderAdapter` v2 trait, canonical `EventEnvelope`, 12 canonical tool categories, host/runtime separation (`runtime_provider` vs `host_application`), and cross-surface deduplication.
- **[Integration Discovery & Safe Installation](integration-installation.md)** — `tracepoint providers list|detect|status`, preview-and-approval batch setup, timestamped backups, malformed-file safety, and provider-specific trust caveats (such as Codex `trusted_hash`).
- **[Cross-Provider Analysis](cross-provider-analysis.md)** — How equivalent events across different agents normalize into shared fingerprints with preserved per-provider attribution.
- **[Cloud Agent Limitations & Fallbacks](cloud-agent-limitations.md)** — Why remote cloud agents (Codex Cloud, Devin Cloud, Copilot Cloud, Cursor Cloud) are `unsupported` locally and why transcript scraping is prohibited.
- **[Provider Testing & Verification](provider-testing.md)** — Automated test suites, `tracepoint test <provider>`, and per-adapter release latency benchmarks.

## Summary of Implemented Local Adapters

| Group | Provider IDs | Integration Mechanisms |
|---|---|---|
| **Group A (Primary)** | `claude-code`, `codex`, `antigravity`, `gemini-cli`, `cursor`, `windsurf` (Cascade + Devin Local) | Provider-specific JSON hooks (`settings.json`, `hooks.json`, `config.json`) with exact per-provider stdout contracts |
| **Group B (Native & Plugin)** | `copilot` (CLI), `kiro` (V3), `opencode` (JS plugin), `cline` (POSIX hook scripts), `continue` (CLI), `pi` (TS extension) | Standalone JSON manifests, executable POSIX scripts, and zero-dependency async JS/TS plugins |
| **Group C & Cloud** | `aider`, `jetbrains-junie`, `zed-acp`, `amazon-q`, `sourcegraph-amp`, `openhands`, `goose`, `qwen-code`, `codex-cloud`, `devin-cloud`, `copilot-cloud`, `cursor-cloud` | Inventoried transparently as `git-fallback`, `research`, or `unsupported` (never misrepresented as integrated) |
