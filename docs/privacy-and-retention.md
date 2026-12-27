# Privacy and Retention Design

Tracepoint is built around a single principle: **discover meaningful recurring workflow friction with the smallest possible amount of data.**

## 1. Non-Persistence Guarantees

The following classes of data are **never** persisted to SQLite, Markdown reports, or stderr logs:

- Full user prompts
- Full assistant responses (`last_assistant_message`, `prompt_response`)
- Source code and file contents
- Complete tool inputs (`tool_input`) and tool outputs (`tool_response.llmContent`, `tool_response.returnDisplay`)
- Raw error strings and stack traces
- Environment variables, API keys, passwords, JWTs, access tokens, private keys, and database credentials
- Provider transcript files (`transcript_path` is ignored and never opened)
- Full local filesystem paths (`cwd`, `file_path`)

## 2. Transient In-Memory Processing

When a prompt or tool event arrives on `stdin`:

1. **Code and literal stripping:** Fenced code blocks, inline code spans, URLs, and absolute paths are stripped from prompt text before scanning.
2. **Closed-vocabulary classification:** Only fixed enum strings (such as `debugging`, `testing`, `cargo_test`, `compile_or_type_error`, `retry_after_failure`) are emitted.
3. **Salted hashing:** `cwd` and `session_id` are hashed with SHA-256 using a per-installation random `local_salt` stored in `~/.tracepoint/config.toml` (mode `0600`). Intent fingerprints hash only closed-vocabulary tags + `local_salt`, making prompt reconstruction infeasible.
4. **Final Metadata Guard:** `privacy::sanitize_metadata_map` filters every stored metadata map against an explicit key allowlist (`ALLOWED_METADATA_KEYS`), drops nested values, caps string lengths at 64 ASCII identifier characters (`action_seq` is instead validated token by token against the fixed action vocabulary), and rejects any value matching secret or path patterns.

## 3. Retention Policy

Configured under `[retention]` in `~/.tracepoint/config.toml`:

| Data Class | Default Retention | Configurable? |
|---|---|---|
| Raw prompts, responses, tool I/O | Never persisted | No (hard invariant) |
| Tool & lifecycle event metadata (`events`) | 30 days | Yes (`event_metadata_days`) |
| Compact analytical observations (`observations`) | 90 days | Yes (`observations_days`) |
| Aggregate patterns (`patterns`) | Retained | Removed only on `purge` |
| Opportunities (`opportunities`) | Retained until deleted | Removed only on `purge` |
| Adoptions and their baseline (`adoptions`) | Retained until deleted | Removed only on `purge` |

### Running Retention Cleanup

```bash
# Preview records eligible for deletion
tracepoint cleanup --dry-run

# Apply retention rules and checkpoint SQLite WAL
tracepoint cleanup
```

Because observations are retained for 90 days and patterns are retained across cleanups, aging out 30-day raw event metadata does not erase long-term pattern counts.

### Permanent Data Deletion

`tracepoint uninstall` removes only provider hook entries and intentionally leaves your local database intact so you can still read past reports. To permanently erase the SQLite database, WAL/SHM files, reports directory, and `config.toml`:

```bash
tracepoint purge --confirm-delete-all-data
```
