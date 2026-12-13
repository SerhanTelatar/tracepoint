# Cloud & Remote Agent Limitations (and Fallback Strategies)

Tracepoint is strictly **local-first, offline, and privacy-preserving**. Remote cloud coding agents operate outside the developer's local workstation and therefore require explicit architectural boundaries.

## 1. Why Cloud Agents Are Marked `unsupported` Locally

The following remote surfaces are tracked separately from their local CLI/IDE counterparts and are marked `unsupported` in `docs/provider-support-matrix.md`:

- **OpenAI Codex (Cloud-hosted sessions)** — distinct from local Codex CLI (`codex`).
- **Devin Cloud** — distinct from local Devin Desktop / Devin Local (`windsurf` / `devin-local`).
- **GitHub Copilot Coding Agent (Cloud / GitHub Actions)** — distinct from local Copilot CLI (`copilot`).
- **Cursor Cloud Agent** — distinct from local Cursor Agent / CLI (`cursor`).

### Technical and Privacy Reasons

1. **No local executable delivery:** A remote cloud worker cannot invoke the local `tracepoint` binary on the developer's machine without exposing a network tunnel or cloud relay.
2. **No Tracepoint cloud backend:** Tracepoint will not upload developer activity to a hosted service merely to claim broad provider coverage.
3. **No credentialed scraping or polling:** Tracepoint never scrapes authenticated web dashboards, never polls private vendor APIs, and never downloads or reads remote conversation transcripts.

## 2. Acceptable Future Mechanism for Remote Agents

A cloud agent integration will only be considered if the provider offers an officially documented, **opt-in, user-authorized** mechanism such as:

- A user-exported sanitized metadata bundle (`tracepoint import`), or
- A documented, user-configured event export delivering strictly non-sensitive lifecycle metadata (no prompts, responses, diffs, or source code) to a local sink controlled solely by the user.

Until such mechanisms are verified and safe, cloud surfaces remain explicitly marked `unsupported`.

## 3. Fallback Strategies for Local Tools Without Lifecycle Hooks

Some local tools (such as **Aider**) do not expose general lifecycle or tool-failure hook APIs. Tracepoint evaluates three strict fallback rules:

1. **CLI Wrapper (`cli-wrapper`, opt-in only):** Captures coarse process-level metadata (start/exit timestamp, exit code, hashed project ID) only when the user explicitly runs the tool through a wrapper. Does not claim tool-level or prompt-level observability.
2. **Git-Based Observation (`git-fallback`, opt-in only):** Observes sanitized Git commit metadata (timestamps, changed file count, coarse extension groups). Never stores diffs, commit messages containing secrets, or source code, and never equates commits with agent sessions.
3. **Never Transcript Scraping:** If a tool can only be observed by parsing private chat history files (e.g., `.aider.chat.history.md` or vendor JSONL transcripts), Tracepoint **will not implement it**.
