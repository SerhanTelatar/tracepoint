# Contributing to Tracepoint

Thank you for your interest in contributing to Tracepoint!

## Guiding Principles

Before proposing changes, keep Tracepoint's core constraints in mind:

1. **Local-first and offline:** No network requests, telemetry, or cloud dependencies.
2. **Privacy by default:** Never persist raw prompts, responses, source code, complete tool inputs/outputs, file paths, or secrets. Never read provider transcripts.
3. **Deterministic and explainable:** Analysis rules must remain transparent and deterministic—no LLM or embedding dependencies in the MVP.
4. **Fail-open hooks:** Hook ingestion must remain fast (<100ms target) and must never block or break Claude Code or Gemini CLI.
5. **Configuration safety:** Any change to provider setup/uninstall must preserve existing user configuration, support `--dry-run`, create backups, and be idempotent.

## Development Workflow

```bash
# Run all unit and integration tests
cargo test

# Format code
cargo fmt

# Run linter
cargo clippy --all-targets

# Build optimized release binary
cargo build --release
```

## Adding or Updating a Provider Integration

1. Verify the exact event names, JSON input fields, and stdin/stdout contract against the provider's official documentation.
2. Do not assume different providers share identical schemas or observability capabilities.
3. Add synthetic JSON fixtures under `tests/fixtures/` representing verified payloads—including secret-like values to verify the privacy tests reject them.
4. Update `docs/provider-integrations.md` to document what is directly observable vs. inferred or unavailable, and clearly note whether the integration has been manually verified against a live installed provider binary.

## Reporting Issues

When opening an issue, include:

- Your OS and Rust version (`rustc --version`)
- The output of `tracepoint doctor` (with any personal paths redacted)
- Steps to reproduce with synthetic (non-sensitive) input
