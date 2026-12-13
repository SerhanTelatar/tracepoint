//! Privacy-preserving transient extraction and defense-in-depth sanitization.
//!
//! Core guarantees:
//! - Never persist raw prompts, responses, source code, tool inputs/outputs,
//!   credentials, tokens, file paths, or raw error messages.
//! - Transient text classification returns ONLY closed-vocabulary enums and
//!   salted hashes over closed-vocabulary tags so original text cannot be
//!   reconstructed.
//! - Final metadata guard inspects every key/value before SQLite insertion.

use regex_lite::Regex;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::sync::OnceLock;

use crate::config::hex_encode;

/// Privacy-preserving signals derived transiently in memory from a user prompt.
/// Contains zero raw prompt substrings — only closed-vocabulary enums and salted hashes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PromptSignals {
    pub task_category: &'static str,
    pub task_action: &'static str,
    pub task_subject: &'static str,
    pub workflow_signature: String,
    pub style_preference: &'static str,
    pub correction_signal: &'static str,
    pub intent_fingerprint: String,
    pub length_bucket: &'static str,
}

/// Computes a stable, non-reversible project identifier from a working directory.
pub fn hash_project_id(cwd: Option<&str>, salt: &str) -> String {
    let normalized = cwd
        .map(|p| p.trim().trim_end_matches(['/', '\\']))
        .filter(|p| !p.is_empty())
        .unwrap_or("unknown_project");
    if normalized == "unknown_project" {
        return "proj_unknown".to_string();
    }
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:project:v1:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(normalized.as_bytes());
    let digest = hasher.finalize();
    format!("proj_{}", hex_encode(&digest[..6]))
}

/// Computes a stable, non-reversible internal session ID from provider + session_id.
pub fn hash_session_id(provider: &str, raw_session_id: Option<&str>, salt: &str) -> String {
    let raw = raw_session_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("anonymous");
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:session:v1:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(provider.as_bytes());
    hasher.update(b":");
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    format!("sess_{}", hex_encode(&digest[..8]))
}

/// Computes a non-reversible hash for joining PreToolUse / PostToolUse events.
pub fn hash_tool_use_id(raw_tool_use_id: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:tool_use:v1:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(raw_tool_use_id.as_bytes());
    let digest = hasher.finalize();
    format!("tc_{}", hex_encode(&digest[..6]))
}

/// Computes a non-reversible hash for provider turn / generation IDs.
pub fn hash_turn_id(raw_turn_id: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:turn:v2:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(raw_turn_id.as_bytes());
    let digest = hasher.finalize();
    format!("turn_{}", hex_encode(&digest[..6]))
}

/// Computes a non-reversible hash for provider event / call IDs used in deduplication.
pub fn hash_provider_event_id(raw_event_id: &str, salt: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:pevt:v2:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(raw_event_id.as_bytes());
    let digest = hasher.finalize();
    format!("pevt_{}", hex_encode(&digest[..6]))
}

/// Computes a deterministic event ID from non-sensitive fields + counter/timestamp.
pub fn generate_event_id(
    provider: &str,
    session_id: &str,
    event_type: &str,
    timestamp: &str,
    discriminator: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:event:v1:");
    hasher.update(provider.as_bytes());
    hasher.update(b":");
    hasher.update(session_id.as_bytes());
    hasher.update(b":");
    hasher.update(event_type.as_bytes());
    hasher.update(b":");
    hasher.update(timestamp.as_bytes());
    hasher.update(b":");
    hasher.update(discriminator.as_bytes());
    let digest = hasher.finalize();
    format!("evt_{}", hex_encode(&digest[..10]))
}

/// Transiently classifies a raw user prompt in memory and immediately discards it.
///
/// Code blocks, URLs, file paths, and secret-like tokens are stripped before
/// keyword matching. The returned `intent_fingerprint` hashes ONLY closed-vocabulary
/// domain tags + task category + local salt — never raw user words.
pub fn classify_prompt_transient(prompt: &str, salt: &str) -> PromptSignals {
    let length_bucket = match prompt.chars().count() {
        0..=80 => "short",
        81..=400 => "medium",
        _ => "long",
    };

    let scrubbed = strip_code_and_literals(prompt).to_ascii_lowercase();

    let correction_signal = detect_correction_signal(&scrubbed);
    let style_preference = detect_style_preference(&scrubbed);
    let (task_category, domain_tags) = detect_task_and_tags(&scrubbed);
    let task_action = detect_task_action(&scrubbed);
    let task_subject = detect_task_subject(&scrubbed);
    let workflow_signature = if task_action != "unknown" && task_subject != "general" {
        format!("{}_{}", task_action, task_subject)
    } else if task_subject != "general" {
        format!("work_{}", task_subject)
    } else {
        "none".to_string()
    };

    let mut hasher = Sha256::new();
    hasher.update(b"tracepoint:intent:v2:");
    hasher.update(salt.as_bytes());
    hasher.update(b":");
    hasher.update(task_category.as_bytes());
    hasher.update(b":");
    hasher.update(task_action.as_bytes());
    hasher.update(b":");
    hasher.update(task_subject.as_bytes());
    hasher.update(b":");
    hasher.update(style_preference.as_bytes());
    hasher.update(b":");
    hasher.update(correction_signal.as_bytes());
    for tag in domain_tags.iter().take(4) {
        hasher.update(b":");
        hasher.update(tag.as_bytes());
    }
    let digest = hasher.finalize();
    let intent_fingerprint = format!("int_{}", hex_encode(&digest[..6]));

    PromptSignals {
        task_category,
        task_action,
        task_subject,
        workflow_signature,
        style_preference,
        correction_signal,
        intent_fingerprint,
        length_bucket,
    }
}

/// Detects recurring developer communication or agent-behavior instructions
/// (e.g., asking an agent to keep responses concise or avoid unrelated edits)
/// using a strictly closed vocabulary. Raw prompt text is discarded immediately.
fn detect_style_preference(text: &str) -> &'static str {
    const CONCISE_PHRASES: &[&str] = &[
        "kısa cevap",
        "kisa cevap",
        "kısa yaz",
        "kisa yaz",
        "kısa tut",
        "kisa tut",
        "özet yaz",
        "ozet yaz",
        "uzun yazma",
        "uzatma",
        "be concise",
        "keep it short",
        "keep it brief",
        "shorter response",
        "too verbose",
        "too long",
        "reply briefly",
        "concise answer",
    ];
    const CODE_ONLY_PHRASES: &[&str] = &[
        "sadece kod",
        "sadece diff",
        "açıklama yapma",
        "aciklama yapma",
        "code only",
        "only code",
        "just the code",
        "no explanation",
        "skip explanation",
    ];
    const RESTRICT_SCOPE_PHRASES: &[&str] = &[
        "başka yere dokunma",
        "baska yere dokunma",
        "ilgisiz yerleri değiştirme",
        "ilgisiz yerleri degistirme",
        "sadece bu dosyayı",
        "sadece bu dosyayi",
        "fazla dokunma",
        "don't touch other",
        "do not touch other",
        "only change",
        "minimal diff",
        "stop refactoring",
        "do not modify unrelated",
    ];
    const ASK_FIRST_PHRASES: &[&str] = &[
        "önce sor",
        "once sor",
        "onay al",
        "önce plan",
        "once plan",
        "ask before",
        "plan first",
        "don't edit yet",
        "confirm first",
    ];
    const TURKISH_PREF_PHRASES: &[&str] = &[
        "türkçe cevap",
        "turkce cevap",
        "türkçe yaz",
        "turkce yaz",
        "reply in turkish",
        "respond in turkish",
        "answer in turkish",
    ];

    if CONCISE_PHRASES.iter().any(|p| text.contains(p)) {
        return "prefer_concise_output";
    }
    if CODE_ONLY_PHRASES.iter().any(|p| text.contains(p)) {
        return "prefer_code_only";
    }
    if RESTRICT_SCOPE_PHRASES.iter().any(|p| text.contains(p)) {
        return "restrict_unrelated_edits";
    }
    if ASK_FIRST_PHRASES.iter().any(|p| text.contains(p)) {
        return "prefer_ask_before_edit";
    }
    if TURKISH_PREF_PHRASES.iter().any(|p| text.contains(p)) {
        return "prefer_turkish_response";
    }
    "none"
}

/// Detects the developer's high-level action verb from a scrubbed prompt (closed vocabulary).
/// Supports both English and common Turkish developer phrasing transiently in memory.
fn detect_task_action(text: &str) -> &'static str {
    let rules: &[(&'static str, &[&str])] = &[
        (
            "verify",
            &[
                "verify", "check ", "inspect", "validate", "audit", "regression", "screenshot",
                "visual check", "review ", "kontrol et", "doğrula", "dogrula", "incele",
                "karşılaştır", "karsilastir",
            ],
        ),
        (
            "fix",
            &[
                "fix", "resolve", "solve", "repair", "debug", "broken", "failing", "still fail",
                "troubleshoot", "düzelt", "duzelt", "çöz", "coz", "hata", "bozuk",
            ],
        ),
        (
            "generate",
            &[
                "generate", "scaffold", "create ", "write tests", "add tests", "boilerplate",
                "template", "örnek", "ornek", "üret", "uret", "oluştur", "olustur",
            ],
        ),
        (
            "document",
            &[
                "document", "documentation", "readme", "openapi", "swagger", "changelog",
                "api docs", "doküman", "dokuman", "belgele",
            ],
        ),
        (
            "configure",
            &[
                "configure", "config", "setup", "set up", "install", "env ", "environment",
                "ayar", "yapılandır", "yapilandir", "kurulum",
            ],
        ),
        (
            "automate",
            &[
                "automate", "automation", "pipeline", "workflow", "ci/cd", "github actions",
                "script", "cron", "otomatik", "otomasyon",
            ],
        ),
        (
            "migrate",
            &[
                "migrate", "migration", "upgrade", "schema change", "convert", "port ",
                "taşı", "tasi", "geçiş", "gecis",
            ],
        ),
        (
            "collect_analyze",
            &[
                "scrape", "collect", "ingest", "extract", "parse", "dataset", "etl",
                "veri topla", "analiz et",
            ],
        ),
        (
            "refactor",
            &[
                "refactor", "clean up", "cleanup", "restructure", "simplify", "deduplicate",
                "yeniden düzenle", "sadeleştir",
            ],
        ),
        (
            "compare",
            &[
                "compare", "alternative", "benchmark", "versus", " vs ", "fark", "kıyasla",
            ],
        ),
    ];

    let mut best = "unknown";
    let mut best_score = 0usize;
    for (action, keywords) in rules {
        let score = keywords.iter().filter(|kw| text.contains(**kw)).count();
        if score > best_score {
            best_score = score;
            best = *action;
        }
    }
    best
}

/// Detects the concrete technical subject/domain from a scrubbed prompt (closed vocabulary).
fn detect_task_subject(text: &str) -> &'static str {
    let rules: &[(&'static str, &[&str])] = &[
        (
            "ui_layout",
            &[
                "ui ", " ui", "screen", "layout", "css", "responsive", "viewport", "mobile ui",
                "frontend", "component", "design", "ekran", "tasarım", "tasarim", "arayüz",
                "arayuz",
            ],
        ),
        (
            "api_docs",
            &[
                "api doc", "openapi", "swagger", "endpoint doc", "postman", "request example",
                "api doküman", "api dokuman",
            ],
        ),
        (
            "api_client",
            &[
                "endpoint", "webhook", "graphql", "rest api", "http client", "api integration",
                "api entegrasyon",
            ],
        ),
        (
            "integration_tests",
            &[
                "integration test", "e2e", "end-to-end", "playwright", "cypress", "qa ",
                " qa", "regression test", "entegrasyon test",
            ],
        ),
        (
            "unit_tests",
            &[
                "unit test", "pytest", "jest", "vitest", "cargo test", "go test", "test suite",
                "failing test", "testler", "birim test",
            ],
        ),
        (
            "dependency_conflict",
            &[
                "dependency", "dependencies", "lockfile", "package.json", "cargo.toml",
                "version conflict", "peer dep", "npm install", "pip install", "bağımlılık",
                "bagimlilik",
            ],
        ),
        (
            "local_env",
            &[
                "local env", ".env", "docker compose", "localhost", "port ", "environment variable",
                "setup local", "ortam", "yerel kurulum",
            ],
        ),
        (
            "db_schema",
            &[
                "migration", "schema", "sqlite", "postgres", "mysql", "prisma", "sql ",
                "database", "veritabanı", "veritabani",
            ],
        ),
        (
            "ci_deploy",
            &[
                "deploy", "deployment", "github actions", "ci ", "docker", "kubernetes", "k8s",
                "terraform", "release", "yayınla", "yayinla",
            ],
        ),
        (
            "auth_security",
            &[
                "oauth", "jwt", "auth", "rbac", "cors", "csrf", "permission", "security",
                "güvenlik", "guvenlik", "yetki",
            ],
        ),
        (
            "data_pipeline",
            &[
                "data pipeline", "dataset", "etl", "scraping", "crawler", "data source",
                "veri toplama", "veri kaynağı", "veri kaynagi",
            ],
        ),
        (
            "mcp_plugin",
            &[
                "mcp", "skill.md", "plugin", "extension", "hook", "agent architecture",
                "subagent",
            ],
        ),
        (
            "git_workflow",
            &[
                "rebase", "merge conflict", "cherry-pick", "pull request", "git branch",
                "git hook",
            ],
        ),
        (
            "performance_profiling",
            &[
                "latency", "benchmark", "memory leak", "slow query", "bottleneck", "profil",
                "performans", "yavaş", "yavas",
            ],
        ),
    ];

    let mut best = "general";
    let mut best_score = 0usize;
    for (subject, keywords) in rules {
        let score = keywords.iter().filter(|kw| text.contains(**kw)).count();
        if score > best_score {
            best_score = score;
            best = *subject;
        }
    }
    best
}

fn strip_code_and_literals(input: &str) -> String {
    static FENCED_CODE: OnceLock<Regex> = OnceLock::new();
    static INLINE_CODE: OnceLock<Regex> = OnceLock::new();
    static URL_RE: OnceLock<Regex> = OnceLock::new();
    static PATH_RE: OnceLock<Regex> = OnceLock::new();

    let fenced = FENCED_CODE.get_or_init(|| Regex::new(r"(?s)```.*?```").expect("valid regex"));
    let inline = INLINE_CODE.get_or_init(|| Regex::new(r"`[^`]*`").expect("valid regex"));
    let url = URL_RE.get_or_init(|| Regex::new(r"https?://\S+").expect("valid regex"));
    let path = PATH_RE
        .get_or_init(|| Regex::new(r"(?:[A-Za-z]:\\|/(?:Users|home|var|etc|opt|tmp|src)/)\S+")
            .expect("valid regex"));

    let s = fenced.replace_all(input, " ");
    let s = inline.replace_all(&s, " ");
    let s = url.replace_all(&s, " ");
    let s = path.replace_all(&s, " ");
    // Limit transient inspection length to keep hook latency low.
    s.chars().take(2048).collect()
}

fn detect_correction_signal(text: &str) -> &'static str {
    const RETRY_PHRASES: &[&str] = &[
        "still failing",
        "still broken",
        "same error",
        "didn't work",
        "did not work",
        "doesn't work",
        "does not work",
        "try again",
        "not working",
        "failed again",
        "still getting",
        "still fails",
        "hala hata",
        "hâlâ hata",
        "aynı hata",
        "ayni hata",
        "çalışmıyor",
        "calismiyor",
        "olmadı",
        "olmadi",
        "yine patladı",
        "yine patladi",
        "yine hata",
        "tekrar dene",
    ];
    const CORRECTION_PHRASES: &[&str] = &[
        "not quite",
        "that's wrong",
        "thats wrong",
        "wrong file",
        "revert",
        "undo",
        "instead of",
        "don't do",
        "do not change",
        "you broke",
        "broke the",
        "fix what you",
        "actually,",
        "wait,",
        "no, ",
        "bozuldu",
        "bozmuşsun",
        "bozmussun",
        "bozup dur",
        "tekrar boz",
        "geri al",
        "eski haline",
        "kaymış",
        "kaymis",
        "yanlış dosya",
        "yanlis dosya",
        "bunu istemedim",
        "istikrar",
    ];
    const ERROR_FOLLOWUP_PHRASES: &[&str] = &[
        "fix this error",
        "fix the error",
        "got an error",
        "throws an error",
        "stack trace",
        "traceback",
        "panic",
        "compilation error",
        "compile error",
        "type error",
        "test failed",
        "tests failed",
        "hata veriyor",
        "hata aldım",
        "hata aldim",
        "derleme hatası",
        "derleme hatasi",
        "test patladı",
        "testler geçmiyor",
    ];

    if RETRY_PHRASES.iter().any(|p| text.contains(p)) {
        return "retry_after_failure";
    }
    if CORRECTION_PHRASES.iter().any(|p| text.contains(p)) {
        return "output_correction";
    }
    if ERROR_FOLLOWUP_PHRASES.iter().any(|p| text.contains(p)) {
        return "error_followup";
    }
    "none"
}

fn detect_task_and_tags(text: &str) -> (&'static str, BTreeSet<&'static str>) {
    let rules: &[(&'static str, &[&str])] = &[
        (
            "debugging",
            &[
                "debug", "bug", "error", "exception", "crash", "panic", "broken", "fail",
                "failing", "traceback", "stack trace", "investigate", "diagnose",
            ],
        ),
        (
            "testing",
            &[
                "test", "tests", "unit test", "integration test", "pytest", "jest", "vitest",
                "cargo test", "coverage", "mock", "fixture", "assert",
            ],
        ),
        (
            "build_compile",
            &[
                "build", "compile", "compiler", "linker", "bundle", "webpack", "vite", "tsc",
                "cargo check", "cargo build", "typecheck",
            ],
        ),
        (
            "dependency_management",
            &[
                "dependency", "dependencies", "package", "cargo.toml", "package.json", "npm",
                "yarn", "pnpm", "pip", "poetry", "upgrade", "downgrade", "lockfile", "version",
            ],
        ),
        (
            "git_vcs",
            &[
                "git ", "rebase", "merge conflict", "cherry-pick", "branch", "commit",
                "pull request", "pr ", "stash", "diff",
            ],
        ),
        (
            "database_migration",
            &[
                "sql", "sqlite", "postgres", "mysql", "migration", "schema", "query", "index",
                "database", "prisma", "diesel",
            ],
        ),
        (
            "deployment_ci",
            &[
                "deploy", "docker", "kubernetes", "k8s", "ci", "github actions", "workflow",
                "pipeline", "dockerfile", "terraform", "helm", "release",
            ],
        ),
        (
            "configuration",
            &[
                "config", "configuration", "settings", "env", "tsconfig", "eslint", "prettier",
                "clippy", "setup", "install", "hook",
            ],
        ),
        (
            "api_integration",
            &[
                "api", "endpoint", "http", "rest", "graphql", "webhook", "grpc", "client",
                "request", "response", "json schema",
            ],
        ),
        (
            "security_auth",
            &[
                "auth", "oauth", "jwt", "token", "permission", "rbac", "cors", "csrf", "tls",
                "certificate", "encrypt", "sanitize", "security",
            ],
        ),
        (
            "performance",
            &[
                "performance", "slow", "latency", "benchmark", "profile", "memory", "optimize",
                "cache", "bottleneck",
            ],
        ),
        (
            "refactoring",
            &[
                "refactor", "rename", "extract", "clean up", "cleanup", "simplify", "restructure",
                "split", "deduplicate",
            ],
        ),
        (
            "documentation",
            &[
                "readme", "docs", "documentation", "comment", "docstring", "changelog", "guide",
                "markdown",
            ],
        ),
        (
            "implementation",
            &[
                "implement", "create", "add ", "build a", "write a", "feature", "support for",
                "new command", "endpoint",
            ],
        ),
    ];

    let mut best_category = "general_exploration";
    let mut best_score = 0usize;
    let mut tags = BTreeSet::new();

    for (category, keywords) in rules {
        let mut score = 0usize;
        for kw in *keywords {
            if text.contains(kw) {
                score += 1;
            }
        }
        if score > 0 {
            tags.insert(*category);
            if score > best_score {
                best_score = score;
                best_category = *category;
            }
        }
    }

    (best_category, tags)
}

/// Refines a shell command family into a canonical tool category (e.g. test/build/git).
pub fn canonical_category_for_command_family(
    family: &str,
) -> crate::database::models::CanonicalToolCategory {
    use crate::database::models::CanonicalToolCategory;
    match family {
        "cargo_test" | "js_test" | "python_test" | "go_test" | "test_runner" => {
            CanonicalToolCategory::TestExecution
        }
        "cargo_build" | "js_build" | "go_build" | "build_tool" => {
            CanonicalToolCategory::BuildExecution
        }
        "git_ops" => CanonicalToolCategory::GitOperation,
        _ => CanonicalToolCategory::ShellExecution,
    }
}

/// Maps documented provider tool names into canonical v2 tool categories.
pub fn classify_canonical_tool(
    tool_name: &str,
) -> crate::database::models::CanonicalToolCategory {
    use crate::database::models::CanonicalToolCategory;
    let lower = tool_name.trim().to_ascii_lowercase();
    if lower.starts_with("mcp__") || lower.starts_with("mcp_") || lower.contains("mcp_tool") {
        return CanonicalToolCategory::McpExecution;
    }
    match lower.as_str() {
        // Shell execution tools across providers
        "bash"
        | "run_shell_command"
        | "shell"
        | "terminal"
        | "exec"
        | "execute_bash"
        | "execute_pwsh"
        | "execute_command"
        | "run_command"
        | "command_status"
        | "code_execution"
        | "run_terminal_cmd" => CanonicalToolCategory::ShellExecution,

        // File read tools across providers
        "read"
        | "read_file"
        | "read_many_files"
        | "view_file"
        | "view_file_outline"
        | "view_code_item"
        | "view"
        | "fs_read"
        | "glob"
        | "list_dir"
        | "list_directory"
        | "ls"
        | "read_code" => CanonicalToolCategory::FileRead,

        // File write / edit tools across providers
        "write"
        | "edit"
        | "multiedit"
        | "notebookedit"
        | "write_file"
        | "write_to_file"
        | "replace"
        | "replace_file_content"
        | "multi_replace_file_content"
        | "replace_in_file"
        | "edit_file"
        | "fs_write"
        | "patch"
        | "apply_patch"
        | "write_code" => CanonicalToolCategory::FileWrite,

        // Search tools across providers
        "grep"
        | "grep_search"
        | "search_file_content"
        | "search_files"
        | "find_files"
        | "find_by_name"
        | "ripgrep"
        | "websearch"
        | "search_web"
        | "google_web_search" => CanonicalToolCategory::Search,

        // Browser / web interaction tools
        "webfetch"
        | "web_fetch"
        | "fetch_url"
        | "read_url_content"
        | "browser_action"
        | "browser_subagent"
        | "browser"
        | "playwright" => CanonicalToolCategory::BrowserInteraction,

        // Git tools
        "git" | "git_diff" | "git_status" | "git_commit" => CanonicalToolCategory::GitOperation,

        // Subagent / delegation tools
        "task"
        | "agent"
        | "subagent"
        | "invoke_subagent"
        | "new_task"
        | "delegate" => CanonicalToolCategory::SubagentDelegation,

        // Planning / task management tools
        "todowrite"
        | "todoread"
        | "update_steps"
        | "plan"
        | "plan_mode_respond"
        | "write_plan" => CanonicalToolCategory::Planning,

        // Explicit model request tools
        "model_request" | "llm_call" | "before_model" | "after_model" => {
            CanonicalToolCategory::ModelRequest
        }

        _ => CanonicalToolCategory::Other,
    }
}

/// Maps provider-specific tool names into a closed tool category vocabulary.
pub fn classify_tool_name(tool_name: &str) -> &'static str {
    classify_canonical_tool(tool_name).as_str()
}

/// Classifies a shell command transiently into a closed command family without
/// retaining any arguments, paths, flags, or environment variables.
pub fn classify_shell_command_transient(command: &str) -> &'static str {
    // Take only the leading command segment before pipes/chains, skipping leading env assignments.
    let first_segment = command
        .split(['\n', ';', '|'])
        .next()
        .unwrap_or("")
        .split("&&")
        .next()
        .unwrap_or("")
        .trim();

    let mut tokens = first_segment
        .split_whitespace()
        .skip_while(|t| t.contains('=') && !t.starts_with('-'));

    let bin_raw = tokens.next().unwrap_or("");
    let bin = bin_raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(bin_raw)
        .to_ascii_lowercase();
    let sub1 = tokens.next().unwrap_or("").to_ascii_lowercase();
    let sub2 = tokens.next().unwrap_or("").to_ascii_lowercase();

    match bin.as_str() {
        "cargo" => match sub1.as_str() {
            "test" | "nextest" => "cargo_test",
            "build" | "check" | "run" => "cargo_build",
            "clippy" | "fmt" => "lint_format",
            "add" | "update" | "fetch" | "install" => "package_manager",
            _ => "cargo_other",
        },
        "npm" | "pnpm" | "yarn" | "bun" => match sub1.as_str() {
            "test" => "js_test",
            "build" => "js_build",
            "install" | "ci" | "add" | "remove" | "update" => "package_manager",
            "lint" | "format" => "lint_format",
            "run" => match sub2.as_str() {
                s if s.contains("test") => "js_test",
                s if s.contains("build") || s.contains("typecheck") => "js_build",
                s if s.contains("lint") || s.contains("fmt") || s.contains("format") => {
                    "lint_format"
                }
                s if s.contains("migrat") => "db_migrate",
                _ => "js_script",
            },
            _ => "js_script",
        },
        "npx" => match sub1.as_str() {
            "jest" | "vitest" | "playwright" | "mocha" => "js_test",
            "tsc" | "vite" | "next" | "webpack" => "js_build",
            "eslint" | "prettier" | "biome" => "lint_format",
            "prisma" => "db_migrate",
            _ => "js_script",
        },
        "pytest" | "jest" | "vitest" | "rspec" | "phpunit" => "test_runner",
        "python" | "python3" | "uv" | "poetry" => {
            if first_segment.contains("pytest") || sub2 == "pytest" || sub2 == "unittest" {
                "python_test"
            } else if sub1 == "pip" || sub2 == "pip" || sub1 == "add" || sub1 == "install" {
                "package_manager"
            } else if first_segment.contains("ruff")
                || first_segment.contains("mypy")
                || first_segment.contains("flake8")
                || first_segment.contains("black")
            {
                "lint_format"
            } else {
                "python_run"
            }
        }
        "pip" | "pip3" | "brew" | "apt" | "apt-get" => "package_manager",
        "go" => match sub1.as_str() {
            "test" => "go_test",
            "build" | "run" | "vet" => "go_build",
            "mod" | "get" => "package_manager",
            "fmt" => "lint_format",
            _ => "go_other",
        },
        "git" => "git_ops",
        "docker" | "docker-compose" | "podman" | "kubectl" | "helm" => "container_ops",
        "make" | "just" | "cmake" | "ninja" | "gradle" | "mvn" => "build_tool",
        "ruff" | "eslint" | "prettier" | "biome" | "rustfmt" | "gofmt" | "shellcheck" => {
            "lint_format"
        }
        "psql" | "sqlite3" | "mysql" | "alembic" | "prisma" | "sqlx" | "diesel" => "db_migrate",
        "curl" | "wget" | "http" => "http_client",
        "rg" | "grep" | "find" | "fd" | "ls" | "cat" | "head" | "tail" | "wc" => "file_inspect",
        _ => "shell_other",
    }
}

/// Classifies a file path transiently into a coarse extension/role group.
/// Never stores filenames or directory names.
pub fn classify_file_group_transient(path: &str) -> &'static str {
    let lower = path.to_ascii_lowercase();
    let basename = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    if basename.contains("test") || basename.contains("spec") {
        return "test_file";
    }
    let ext = basename.rsplit('.').next().unwrap_or("");
    match ext {
        "rs" => "rust",
        "ts" | "tsx" => "typescript",
        "js" | "jsx" | "mjs" | "cjs" => "javascript",
        "py" => "python",
        "go" => "go",
        "java" | "kt" | "kts" => "jvm",
        "c" | "cc" | "cpp" | "h" | "hpp" => "c_cpp",
        "sql" => "sql",
        "json" | "yaml" | "yml" | "toml" | "ini" | "conf" | "cfg" => "config",
        "md" | "mdx" | "txt" | "rst" => "markdown",
        "sh" | "bash" | "zsh" => "shell_script",
        "html" | "css" | "scss" => "web_markup",
        _ => "other",
    }
}

/// Classifies an error string transiently into a closed error class.
/// Never persists the raw error text.
pub fn classify_error_transient(error_text: Option<&str>, is_interrupt: bool) -> &'static str {
    if is_interrupt {
        return "user_interrupt";
    }
    let Some(raw) = error_text else {
        return "unknown_error";
    };
    let lower = raw.chars().take(1024).collect::<String>().to_ascii_lowercase();

    if lower.contains("rate_limit")
        || lower.contains("rate limit")
        || lower.contains("429")
        || lower.contains("overloaded")
        || lower.contains("billing_error")
        || lower.contains("authentication_failed")
        || lower.contains("max_output_tokens")
        || lower.contains("server_error")
    {
        return "rate_limit_or_api_error";
    }
    if lower.contains("test failed")
        || lower.contains("tests failed")
        || lower.contains("assertion failed")
        || lower.contains("assertionerror")
        || lower.contains("failed; 0 ignored")
        || lower.contains("fail ")
    {
        return "test_failure";
    }
    if lower.contains("cannot compile")
        || lower.contains("could not compile")
        || lower.contains("error[e")
        || lower.contains("typeerror")
        || lower.contains("type error")
        || lower.contains("ts2")
        || lower.contains("undefined reference")
        || lower.contains("mismatched types")
        || lower.contains("cannot find type")
    {
        return "compile_or_type_error";
    }
    if lower.contains("clippy")
        || lower.contains("eslint")
        || lower.contains("prettier")
        || lower.contains("ruff")
        || lower.contains("formatting")
        || lower.contains("lint")
    {
        return "lint_or_format_error";
    }
    if lower.contains("permission denied")
        || lower.contains("eacces")
        || lower.contains("unauthorized")
        || lower.contains("forbidden")
        || lower.contains("403")
        || lower.contains("401")
    {
        return "permission_or_auth_error";
    }
    if lower.contains("module not found")
        || lower.contains("modulenotfounderror")
        || lower.contains("cannot find module")
        || lower.contains("unresolved import")
        || lower.contains("no matching package")
        || lower.contains("dependency")
        || lower.contains("command not found")
    {
        return "dependency_or_module_error";
    }
    if lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("econnrefused")
        || lower.contains("connection refused")
        || lower.contains("dns")
        || lower.contains("network")
    {
        return "network_or_timeout_error";
    }
    if lower.contains("no such file")
        || lower.contains("enoent")
        || lower.contains("file not found")
        || lower.contains("not found")
    {
        return "file_not_found_error";
    }
    if lower.contains("syntaxerror")
        || lower.contains("syntax error")
        || lower.contains("parse error")
        || lower.contains("unexpected token")
        || lower.contains("invalid json")
    {
        return "syntax_or_parse_error";
    }
    if lower.contains("exit code")
        || lower.contains("non-zero")
        || lower.contains("exited with")
        || lower.contains("status code")
    {
        return "command_nonzero_exit";
    }
    "unknown_error"
}

/// Checks if a string contains secret-like material, filesystem paths, or URLs.
pub fn contains_sensitive_material(text: &str) -> bool {
    static SECRET_PATTERNS: OnceLock<Vec<Regex>> = OnceLock::new();
    let patterns = SECRET_PATTERNS.get_or_init(|| {
        vec![
            // API keys & cloud tokens
            Regex::new(r"(?i)(?:sk-[a-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})").expect("regex"),
            // JWTs
            Regex::new(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}").expect("regex"),
            // Private key PEM headers
            Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").expect("regex"),
            // Bearer tokens or credential assignments
            Regex::new(r"(?i)(?:bearer\s+[A-Za-z0-9._-]{10,}|(?:password|passwd|secret|api_key|apikey|access_token|private_key)\s*[:=]\s*\S+)").expect("regex"),
            // Database or authenticated URLs
            Regex::new(r"(?i)(?:postgres|postgresql|mysql|mongodb|redis|amqp|https?)://[^\s:@]+:[^\s@]+@").expect("regex"),
            // Local filesystem paths
            Regex::new(r"(?:/Users/|/home/|/var/|/etc/|/private/|C:\\Users\\)").expect("regex"),
        ]
    });
    patterns.iter().any(|re| re.is_match(text))
}

/// Allowed metadata keys that Tracepoint may persist inside `events.metadata_json`
/// and `sessions.metadata_json`. Any unknown key is dropped conservatively.
const ALLOWED_METADATA_KEYS: &[&str] = &[
    "source",
    "reason",
    "permission_mode",
    "task_category",
    "task_action",
    "task_subject",
    "workflow_signature",
    "style_preference",
    "correction_signal",
    "intent_fingerprint",
    "length_bucket",
    "command_family",
    "file_group",
    "error_class",
    "tool_use_hash",
    "is_interrupt",
    "stop_hook_active",
    "is_mcp_tool",
    "provider_event",
    "basis",
];

/// Defense-in-depth metadata sanitizer applied immediately before persistence.
///
/// Drops any disallowed keys, strips nested objects/arrays, rejects long
/// arbitrary strings (> 64 chars), and discards any value matching secret or
/// path heuristics.
pub fn sanitize_metadata_map(input: Map<String, Value>) -> Map<String, Value> {
    let mut clean = Map::new();
    for (k, v) in input {
        if !ALLOWED_METADATA_KEYS.contains(&k.as_str()) {
            continue;
        }
        match v {
            Value::Bool(b) => {
                clean.insert(k, Value::Bool(b));
            }
            Value::Number(n) => {
                clean.insert(k, Value::Number(n));
            }
            Value::String(s) => {
                let trimmed = s.trim();
                if trimmed.is_empty()
                    || trimmed.len() > 64
                    || trimmed.contains('\n')
                    || trimmed.contains('\r')
                    || contains_sensitive_material(trimmed)
                {
                    continue;
                }
                // Only permit safe identifier-like characters in persisted metadata values.
                if trimmed
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
                {
                    clean.insert(k, Value::String(trimmed.to_string()));
                }
            }
            // Conservatively drop nested objects, arrays, and nulls.
            _ => {}
        }
    }
    clean
}

/// Restricts a short closed-vocabulary enum value (e.g., session `source` or `reason`).
pub fn sanitize_closed_token(raw: Option<&str>, allowed: &[&str]) -> Option<String> {
    let val = raw?.trim().to_ascii_lowercase();
    if allowed.contains(&val.as_str()) {
        Some(val)
    } else {
        Some("other".to_string())
    }
}
