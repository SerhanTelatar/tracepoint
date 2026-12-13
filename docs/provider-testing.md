# Provider Integration Testing & Verification

Tracepoint distinguishes strictly between **synthetic test verification** and **manual live-binary verification**. A passing JSON unit test is never misrepresented as a verified live integration.

## Verification Classification

| Label | Meaning |
|---|---|
| **Synthetic test passed** | Verified against official schema fixtures: payload parsing, canonical normalization, privacy guard, stdout contract, fail-open behavior, safe setup, idempotency, backup, and uninstall all passed in automated Rust tests. |
| **Manual integration test passed** | Verified end-to-end against a real, locally installed provider binary on a target OS, confirming live hook firing, trust flow, and zero interference with normal agent execution. |
| **Not manually tested** | Synthetic tests pass, but live execution against an installed provider binary has not yet been run in this environment. |
| **Unsupported** | No adapter implemented; clearly labeled in `tracepoint providers list` and `docs/provider-support-matrix.md`. |

## Automated Test Suites

Run the entire offline test suite:

```bash
cargo test --offline
```

Key test files:
- `tests/multi_provider_ecosystem_tests.rs` — Tests all 12 Group A + B adapters (parsing, privacy guard, exact stdout contracts, fail-open malformed JSON, dry-run/install/idempotent/uninstall, dual Windsurf Cascade + Devin Local surfaces, cross-provider aggregation across 4 providers, exact & Antigravity/Gemini overlap deduplication, Zed + Codex host/runtime separation, v1 → v2 SQLite migration, and CLI commands).
- `tests/provider_integration_tests.rs` — Detailed Claude Code & Gemini CLI event lifecycle, optional/unexpected fields, and unwritable DB fail-open checks.
- `tests/privacy_tests.rs` — Verifies raw prompts, responses, source code, secrets, JWTs, API keys, DB credentials, and filesystem paths never appear in SQLite or stderr logs.
- `tests/setup_safety_tests.rs` — Verifies backup creation, preservation of unrelated settings & user hooks, malformed JSON refusal, and `hooksConfig.enabled` preservation.
- `tests/analysis_and_reports_tests.rs` — Verifies deterministic friction detection, non-mislabeled successful tool loops, retention enforcement, dismissal resurfacing protection, and Weekly Markdown Report formatting.
- `tests/performance_and_concurrency_tests.rs` — Verifies concurrent SQLite writes across threads and measures CLI hook invocation latency.

## Per-Provider CLI Self-Test

Developers can run a zero-side-effect self-test for any registered provider at any time:

```bash
tracepoint test claude-code
tracepoint test codex
tracepoint test antigravity
tracepoint test gemini-cli
tracepoint test cursor
tracepoint test windsurf
tracepoint test copilot
tracepoint test kiro
tracepoint test opencode
tracepoint test cline
tracepoint test continue
tracepoint test pi
```

## Benchmarking Each Adapter

Never assume one provider's measured latency applies to every adapter. Benchmark the release binary independently across adapters:

```bash
cargo build --release
```

Then run timed `tracepoint ingest <provider>` invocations with each adapter's fixture and record min/median/p95/max wall-clock latency alongside stdout contract verification.
