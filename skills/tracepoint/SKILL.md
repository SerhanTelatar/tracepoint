---
name: tracepoint
description: Use when the developer asks what tasks or friction they repeatedly encounter across coding agents, wants Tracepoint to recommend a helper CLI, skill, automation, or mini-project to speed up their workflow, or wants to turn an approved Tracepoint blueprint into a working tool.
---

# Tracepoint — Agent Interface Skill

Tracepoint is a **local-first, privacy-preserving development intelligence CLI** that observes workflow events and transient prompt intents across local coding agents (Claude Code, OpenAI Codex CLI, Google Antigravity, Gemini CLI, Cursor, Windsurf / Devin Local, Copilot CLI, Kiro, OpenCode, Cline, Continue CLI, Pi) and stores only sanitized metadata in `~/.tracepoint/tracepoint.db`.

Tracepoint itself does **not** run an LLM. This skill lets **you** (the user's active coding agent) inspect Tracepoint's local evidence, surface recurring workflow problems clearly, and — **only with explicit user approval** — help build a concrete tool, skill, script, or mini-project that solves them.

---

## Core Rules (Non-Negotiable)

1. **Never read raw provider transcript files** (`transcript_path`, `.jsonl`, `.aider.chat.history.md`, etc.). Rely only on Tracepoint CLI outputs and the developer's explicit answers.
2. **Never build a new tool, script, skill, or repository without explicit developer approval.** Always propose options first and wait for confirmation.
3. **Prioritize personal workflow speedup over speculative startup ideas.** Treat commercial/product potential as a secondary hypothesis and always remind the developer: *External market demand has not been validated.*
4. **Be honest about uncertainty.** Tracepoint does not store raw prompts, responses, or source code. Before implementing any tool from a blueprint, ask the developer to confirm the exact repository, files, and concrete failure or manual step.
5. **Do not nag or spam.** Only run a workflow review when the user asks (or during an explicit weekly check-in).

---

## Procedure

### Step 1 — Check Tracepoint Local Evidence

Run read-only local CLI commands:

```bash
tracepoint status
tracepoint patterns
tracepoint opportunities
```

If there are no qualifying patterns or opportunities yet, tell the developer plainly that Tracepoint needs more sessions across multiple days before making evidence-backed recommendations. Do not invent patterns.

### Step 2 — Present Concrete Findings & Tool Recommendations

For the top 1–3 evidence-backed findings, summarize concisely:

1. **What keeps repeating:** The recurring task intent, workflow loop, or failure category (`verify_ui_layout`, `generate_api_docs`, `edit_test_fix_loop`, `env_dependency_troubleshoot_loop`, etc.).
2. **Evidence & cross-tool spread:** Number of observations, distinct sessions, days, projects, and which coding agents observed it (`claude-code`, `codex`, `antigravity`, `gemini-cli`, etc.).
3. **Recommended artifact to speed up work (Solution Ladder):** Follow the simplest effective fix first:
   - `agent_rule` (e.g., adding a concise-response or edit-scope rule to `CLAUDE.md` / `GEMINI.md` / `AGENTS.md`)
   - `plugin_or_skill` (suggesting a verified plugin/MCP to consider installing, or drafting a focused `SKILL.md`—never installing third-party plugins silently)
   - `cli_tool` / `automation_script` / `mcp_tool` / `mini_project` (only when a rule, plugin, or skill is not enough)
4. **Ask the developer what to do next:**
   - **Investigate / Build now:** Generate the blueprint and design the smallest working tool together.
   - **Keep observing:** Mark as `investigating` (`tracepoint opportunities investigate <id>`) or wait for more evidence.
   - **Dismiss:** Run `tracepoint opportunities dismiss <id>` so it does not resurface unless materially new evidence emerges.

### Step 3 — Generate & Review the Tool Blueprint (Only After User Picks One)

When the developer chooses an opportunity ID to act on:

```bash
tracepoint blueprint <OPPORTUNITY_ID>
```

Review the blueprint with the developer and clarify the missing concrete details (exact repo, stack, inputs/outputs, and acceptance criteria) before writing any code.

### Step 4 — Build Small, Verify, and Re-Measure

If the blueprint has an **Observed Steps** section, its effect can be measured. After approval and **before** writing the skill:
1. Run `tracepoint opportunities adopt <OPPORTUNITY_ID>`. It records how the workflow goes today; that baseline cannot be recovered later.
2. Read the project's scripts and docs, and ask the developer, until you know the exact procedure. The blueprint holds only action names.
3. Write the skill under the exact name the blueprint gives (`tp-<id>`). Tracepoint recognizes no other name.
4. After a week or two, run `tracepoint impact`. Report the verdict and its advice as they stand: `insufficient` means there is no result yet, and `unused` usually means the description does not match how the developer asks. It is a comparison of observed runs, not proof of time saved. Never remove a skill without the developer's approval; once it is removed, run `tracepoint opportunities dismiss <OPPORTUNITY_ID>` to stop tracking it.

For any other approved blueprint:
1. Build the smallest working version of the recommended tool, skill, or automation.
2. Add local deterministic tests so the tool is reliable.
3. Remind the developer to review `tracepoint report weekly` over the next 1–2 weeks to verify whether the recurring friction actually decreased.
4. Only after the tool proves genuinely useful in the developer's own workflow, discuss whether it makes sense to open-source or validate external demand.

---

## Useful Local Data Transparency Commands

```bash
tracepoint data location
tracepoint data stats
tracepoint data export
tracepoint report weekly
tracepoint doctor
```
