# Privacy Policy & Data Handling

Privacy is a core design invariant of Tracepoint, not an optional setting.

## Summary

- **100% Local:** Tracepoint makes zero network requests and sends zero telemetry. All data remains on your machine under `~/.tracepoint/` (or `$TRACEPOINT_HOME`).
- **No Transcript Access:** Tracepoint ignores `transcript_path` fields and never opens or reads provider transcript files.
- **No Raw Content Storage:** Complete prompts, assistant responses, source code, tool arguments, tool outputs, and raw error stack traces are never stored.

## What Is Processed Transiently (In-Memory Only)

During hook execution, Tracepoint briefly inspects select fields in memory and immediately discards the raw text:

| Hook Field | Transient Extraction | What Is Discarded Immediately |
|---|---|---|
| `cwd` | Salted SHA-256 hash (`proj_<12-hex>`) | Full local path and directory names |
| `session_id` | Salted SHA-256 hash (`sess_<16-hex>`) | Raw provider session identifier |
| `prompt` | Closed-vocabulary `task_category`, `correction_signal`, length bucket, and salted hash of closed tags | Raw prompt text, code blocks, URLs, paths, literals |
| `tool_input` | Closed-vocabulary `command_family` and `action_seq` (shell, e.g. `git_add.git_commit`) or `file_group` (file ops) | Arguments, flags, env vars, filenames, file contents |
| `error` / `tool_response.error` | Closed-vocabulary `error_class` | Raw error text, stack traces, file paths, output |

## Defense-in-Depth Privacy Guard

Before any metadata JSON is persisted to SQLite, `sanitize_metadata_map` enforces:

1. Strict key allowlist (`ALLOWED_METADATA_KEYS`).
2. Flat scalar values only (nested objects/arrays are dropped).
3. Maximum string length of 64 ASCII identifier characters. The one longer value, `action_seq`, is checked token by token: only names from the fixed list in `src/privacy/actions.rs` survive. Unknown programs and project scripts are stored as `other_program` and `local_script`, never by name.
4. Secret & path rejection scanner blocking API key prefixes (`sk-`, `AIza`, `ghp_`, `AKIA`, `xox`), JWTs (`eyJ...`), PEM private keys, `Bearer` tokens, credential assignments (`password=`, `api_key=`), authenticated URLs, and absolute filesystem paths.

## Retention and Deletion

- **Events metadata:** 30 days (configurable in `config.toml`)
- **Compact observations:** 90 days (configurable in `config.toml`)
- **Aggregate patterns:** Retained
- **Opportunities:** Retained until deleted

Enforce retention at any time with `tracepoint cleanup`, or permanently delete all local Tracepoint data with `tracepoint purge --confirm-delete-all-data`.
