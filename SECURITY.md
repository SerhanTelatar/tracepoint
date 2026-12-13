# Security Policy

## Scope

Tracepoint is an offline, local-first CLI tool that processes developer hook events from Claude Code and Gemini CLI. Its primary security properties are:

1. **No sensitive data persistence:** Raw prompts, model responses, source code, tool I/O, credentials, tokens, and raw local paths must never be written to SQLite, logs, or reports.
2. **Safe configuration handling:** Installing or uninstalling hooks must never clobber user settings, overwrite malformed JSON files, or inject unintended shell commands.
3. **Fail-open execution:** Malformed inputs, oversized stdin payloads, or database contention must never disrupt or execute unintended actions inside host developer CLIs.
4. **Local file permissions:** On Unix systems, `~/.tracepoint` is created with mode `0700` and `config.toml` / `tracepoint.db` with mode `0600`.

## Reporting a Vulnerability

If you discover a security or privacy issue—especially any case where sensitive data could be persisted to SQLite, leaked to logs/stdout, or where hook configuration parsing behaves unsafely—please report it responsibly:

- **Do not** include real secrets, tokens, or private prompts in public issues.
- Open a private security advisory in the repository (or contact the maintainers directly) with:
  - A minimal synthetic reproduction payload
  - The affected Tracepoint version
  - The observed vs. expected behavior

We prioritize privacy-leak fixes above all other work.
