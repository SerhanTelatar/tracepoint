//! Transient shell-command parsing into closed-vocabulary action tokens.
//!
//! `cd app && git add . && git commit -m "…"` becomes `git_add`, `git_commit`.
//! Every emitted token comes from `VOCABULARY` or `STANDALONE`. Program names,
//! script names, arguments and paths outside that vocabulary are never emitted:
//! they collapse into `other_program` or `local_script`.

use regex_lite::Regex;
use std::sync::OnceLock;

/// A program Tracepoint does not know. Its name is discarded.
pub const OTHER_PROGRAM: &str = "other_program";
/// A project script (`./deploy.sh`, `bash tools/x.sh`). Its name is discarded.
pub const LOCAL_SCRIPT: &str = "local_script";

pub const ACTION_SEPARATOR: char = '.';
const MAX_ACTIONS: usize = 12;
/// Bounds hook latency on commands that embed whole files.
const MAX_COMMAND_CHARS: usize = 16 * 1024;

const JS_SCRIPTS: &[&str] = &[
    "install", "ci", "add", "remove", "update", "test", "build", "dev", "start", "lint", "format",
    "typecheck", "check", "migrate", "deploy", "e2e", "preview", "publish", "generate", "audit",
    "script",
];
const COMPOSE: &[&str] = &["up", "down", "build", "logs", "ps", "exec", "run", "restart", "pull"];
const BUILD_TARGETS: &[&str] = &[
    "build", "test", "clean", "install", "lint", "format", "run", "deploy", "check", "dev",
];

/// Programs and the subcommands that may be kept. A subcommand of two words
/// (`simctl boot`) is matched before a subcommand of one word.
const VOCABULARY: &[(&str, &[&str])] = &[
    ("git", &[
        "add", "commit", "push", "pull", "status", "log", "diff", "show", "branch", "fetch",
        "checkout", "switch", "merge", "rebase", "stash", "reset", "restore", "clone", "tag",
        "cherry-pick", "revert", "worktree", "rev-parse", "remote", "rm", "mv", "init", "config",
        "ls-files", "grep", "blame", "clean", "apply", "submodule", "bisect", "reflog",
    ]),
    ("npm", JS_SCRIPTS),
    ("pnpm", JS_SCRIPTS),
    ("yarn", JS_SCRIPTS),
    ("bun", JS_SCRIPTS),
    ("cargo", &[
        "test", "nextest", "build", "check", "run", "clippy", "fmt", "add", "update", "fetch",
        "install", "publish", "bench", "doc", "clean",
    ]),
    ("go", &["test", "build", "run", "vet", "mod", "get", "fmt", "generate", "install"]),
    ("docker", &[
        "compose up", "compose down", "compose build", "compose logs", "compose ps",
        "compose exec", "compose run", "compose restart", "compose pull", "compose", "build",
        "run", "ps", "exec", "logs", "push", "pull", "images", "stop", "start", "rm", "rmi",
        "inspect", "info", "tag", "login", "buildx", "volume", "network", "system",
    ]),
    ("docker-compose", COMPOSE),
    ("podman", &["build", "run", "ps", "exec", "logs", "push", "pull", "stop", "rm"]),
    ("kubectl", &[
        "apply", "get", "describe", "logs", "delete", "exec", "rollout", "scale", "port-forward",
        "config",
    ]),
    ("helm", &["install", "upgrade", "uninstall", "template", "lint", "list", "rollback"]),
    ("terraform", &["init", "plan", "apply", "destroy", "validate", "fmt", "output", "import"]),
    ("gcloud", &[
        "run deploy", "run services", "run jobs", "run revisions", "run", "builds submit",
        "builds list", "builds log", "builds describe", "builds", "logging read", "logging",
        "auth", "config", "compute", "sql", "secrets", "storage", "artifacts", "functions",
        "projects", "iam", "scheduler", "tasks", "pubsub",
    ]),
    ("aws", &[
        "s3", "ec2", "ecs", "ecr", "eks", "lambda", "cloudformation", "logs", "ssm", "sts", "iam",
        "rds", "secretsmanager", "cloudfront",
    ]),
    ("az", &["login", "webapp", "acr", "aks", "group", "storage", "containerapp"]),
    ("gh", &[
        "pr create", "pr view", "pr list", "pr checks", "pr merge", "pr diff", "pr checkout",
        "pr comment", "pr edit", "pr", "run view", "run list", "run watch", "run rerun", "run",
        "issue create", "issue view", "issue list", "issue", "workflow run", "workflow",
        "release create", "release", "api", "repo", "auth",
    ]),
    ("xcrun", &[
        "simctl boot", "simctl shutdown", "simctl delete", "simctl list", "simctl create",
        "simctl install", "simctl launch", "simctl terminate", "simctl erase", "simctl io",
        "simctl spawn", "simctl openurl", "simctl clone", "simctl", "devicectl", "altool",
        "notarytool", "xcresulttool",
    ]),
    ("xcodebuild", &[
        "build", "test", "clean", "archive", "analyze", "build-for-testing",
        "test-without-building",
    ]),
    ("swift", &["build", "test", "run", "package"]),
    ("pod", &["install", "update"]),
    ("fastlane", &[]),
    ("xcodegen", &["generate"]),
    ("flutter", &["build", "test", "run", "pub", "analyze", "clean"]),
    ("dart", &["test", "run", "pub", "analyze", "format"]),
    ("gradle", BUILD_TARGETS),
    ("mvn", &["test", "package", "install", "clean", "verify", "deploy", "compile"]),
    ("adb", &["devices", "install", "shell", "logcat", "reverse", "uninstall"]),
    ("make", BUILD_TARGETS),
    ("just", BUILD_TARGETS),
    ("cmake", &[]),
    ("ninja", &[]),
    ("turbo", BUILD_TARGETS),
    ("nx", BUILD_TARGETS),
    ("dotnet", &["build", "test", "run", "restore", "publish", "ef"]),
    ("python", &["script", "inline"]),
    ("node", &["script", "inline"]),
    ("ruby", &["script", "inline"]),
    ("php", &["script", "inline"]),
    ("deno", &["test", "run", "task", "check", "fmt", "lint"]),
    ("pip", &["install", "uninstall", "list", "freeze", "show"]),
    ("uv", &["sync", "add", "remove", "lock", "venv", "pip"]),
    ("poetry", &["install", "add", "remove", "update", "lock", "build"]),
    ("brew", &["install", "uninstall", "update", "upgrade", "services", "list"]),
    ("apt", &["install", "update", "upgrade", "remove"]),
    ("rails", &["test", "server", "console", "generate"]),
    ("composer", &["install", "update", "require"]),
    ("prisma", &["migrate", "generate", "db", "studio", "validate", "format"]),
    ("alembic", &["upgrade", "downgrade", "revision", "current", "history"]),
    ("sqlx", &["migrate", "database", "prepare"]),
    ("diesel", &["migration", "setup"]),
    ("supabase", &["start", "stop", "db", "functions", "migration", "login"]),
    ("firebase", &["deploy", "emulators", "login", "use"]),
    ("vercel", &["deploy", "env", "logs", "link", "pull"]),
    ("wrangler", &["deploy", "dev", "tail", "secret"]),
    ("netlify", &["deploy", "dev", "build"]),
    ("fly", &["deploy", "logs", "status", "secrets", "ssh"]),
    ("expo", &["start", "prebuild", "install", "export"]),
    ("eas", &["build", "submit", "update"]),
    ("next", &["build", "dev", "start", "lint"]),
    ("vite", &["build", "dev", "preview"]),
    ("playwright", &["test", "install", "codegen", "show-report"]),
    ("cypress", &["run", "open"]),
];

/// Programs whose name alone is the action.
const STANDALONE: &[&str] = &[
    OTHER_PROGRAM, LOCAL_SCRIPT, "shell_inline", "jest", "vitest", "mocha", "pytest", "unittest",
    "rspec", "phpunit", "tsc", "webpack", "esbuild", "eslint", "prettier", "biome", "ruff",
    "mypy", "flake8", "black", "rustfmt", "gofmt", "shellcheck", "swiftlint", "psql", "sqlite3",
    "mysql", "redis-cli", "curl", "wget", "ssh", "scp", "rsync", "ps", "pgrep", "lsof", "kill",
    "tar", "zip", "unzip", "openssl", "ffmpeg", "rustup", "rustc", "gcc", "clang", "java",
    "javac",
];

/// Programs that navigate, print or plumb. They are dropped from sequences.
const PLUMBING: &[&str] = &[
    "cd", "pushd", "popd", "export", "set", "unset", "echo", "printf", "true", "false", "sleep",
    "source", ".", ":", "tee", "mkdir", "rm", "cp", "mv", "touch", "type", "date", "clear",
    "chmod", "ln", "open", "read", "wait", "exit", "return", "fi", "done", "esac", "local",
    "declare", "break", "continue", "for", "case", "trap", "shift", "eval", "alias", "ulimit",
    "disown", "in",
];

/// Read-only inspection. Dropped from sequences, but still a known family.
const INSPECTION: &[&str] = &[
    "rg", "grep", "egrep", "fgrep", "find", "fd", "ls", "cat", "head", "tail", "wc", "sed", "awk",
    "sort", "uniq", "cut", "tr", "xargs", "less", "more", "stat", "file", "du", "df", "jq", "yq",
    "tree", "pwd", "which", "basename", "dirname", "realpath", "readlink", "test", "[", "[[",
    "column", "nl", "diff", "cmp", "md5", "shasum", "whoami", "uname",
];

const KEYWORDS: &[&str] = &["do", "then", "else", "elif", "if", "while", "until", "!", "{", "("];
const WRAPPERS: &[&str] = &[
    "sudo", "time", "nohup", "exec", "npx", "bunx", "pnpx", "uvx", "caffeinate", "env", "nice",
    "stdbuf",
];

/// Actions every agent already knows how to run and that never characterize a
/// workflow on their own.
const GENERIC: &[&str] = &[
    OTHER_PROGRAM, LOCAL_SCRIPT, "shell_inline", "git_status", "git_log", "git_diff", "git_show",
    "git_branch", "git_fetch", "git_rev-parse", "git_remote", "git_ls-files", "git_grep",
    "git_blame", "git", "git_config", "python", "python_inline", "python_script", "node",
    "node_inline", "node_script", "ruby_inline", "php_inline", "ps", "pgrep", "lsof", "kill",
];

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellActions {
    pub actions: Vec<String>,
    /// The last command in the line is the last action. When a `grep` or `rm`
    /// follows it, a non-zero exit says nothing about the action.
    pub ends_with_action: bool,
    pub inspects_files: bool,
}

impl ShellActions {
    /// The storable form, or `None` when the line holds no action.
    pub fn encode(&self) -> Option<String> {
        if self.actions.is_empty() {
            return None;
        }
        Some(self.actions.join(&ACTION_SEPARATOR.to_string()))
    }

    /// The closed command family of the first characteristic action.
    pub fn family(&self) -> &'static str {
        let lead = self
            .actions
            .iter()
            .find(|a| is_specific_action(a))
            .or_else(|| self.actions.iter().find(|a| !is_opaque_action(a)))
            .or_else(|| self.actions.first());
        match lead {
            Some(action) => family_for_action(action),
            None if self.inspects_files => "file_inspect",
            None => "shell_other",
        }
    }
}

pub fn parse_shell_actions(command: &str) -> ShellActions {
    let mut out = ShellActions::default();
    for segment in split_commands(command) {
        let words = unwrap_command(&segment);
        let Some(first) = words.first() else {
            continue;
        };
        let program = program_name(first);
        if first.starts_with(['<', '>', '#']) {
            continue;
        }
        if INSPECTION.contains(&program.as_str()) {
            out.inspects_files = true;
            out.ends_with_action = false;
            continue;
        }
        if PLUMBING.contains(&program.as_str()) {
            out.ends_with_action = false;
            continue;
        }
        let action = action_token(first, &program, &words[1..]);
        if out.actions.last() != Some(&action) {
            out.actions.push(action);
        }
        out.ends_with_action = true;
    }
    if out.actions.len() > MAX_ACTIONS {
        // The last action is the one a failure is attributed to, so it always stays.
        let last = out.actions.pop();
        out.actions.truncate(MAX_ACTIONS - 1);
        out.actions.extend(last);
    }
    out
}

pub fn is_known_action(token: &str) -> bool {
    if STANDALONE.contains(&token) {
        return true;
    }
    VOCABULARY.iter().any(|(program, subs)| {
        token.strip_prefix(program).is_some_and(|rest| {
            rest.is_empty()
                || rest
                    .strip_prefix('_')
                    .is_some_and(|sub| subs.iter().any(|s| s.replace(' ', "_") == sub))
        })
    })
}

/// Keeps only vocabulary tokens of an encoded sequence.
pub fn sanitize_action_sequence(raw: &str) -> Option<String> {
    let kept: Vec<&str> = raw
        .split(ACTION_SEPARATOR)
        .filter(|t| is_known_action(t))
        .take(MAX_ACTIONS)
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join(&ACTION_SEPARATOR.to_string()))
    }
}

/// Says nothing about what ran: two of them need not be the same command.
pub fn is_opaque_action(token: &str) -> bool {
    matches!(
        token,
        OTHER_PROGRAM
            | LOCAL_SCRIPT
            | "shell_inline"
            | "python"
            | "python_script"
            | "python_inline"
            | "node"
            | "node_script"
            | "node_inline"
            | "ruby"
            | "ruby_script"
            | "ruby_inline"
            | "php"
            | "php_script"
            | "php_inline"
            | "npm_script"
            | "pnpm_script"
            | "yarn_script"
            | "bun_script"
    )
}

/// A shell action concrete enough to characterize a workflow.
pub fn is_specific_action(token: &str) -> bool {
    is_known_action(token) && !GENERIC.contains(&token) && !is_opaque_action(token)
}

/// Extracts a Tracepoint-issued skill name (`tp-` + 12 hex digits). Any other
/// skill name yields `None` and is never stored.
pub fn tracepoint_skill_name(raw: &str) -> Option<String> {
    // Plugin and directory scopes prefix the name: `scope:tp-…`.
    let name = raw.trim().trim_start_matches('/').rsplit(':').next()?;
    let hex = name.strip_prefix("tp-")?;
    let valid = hex.len() == 12
        && hex
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, 'a'..='f'));
    valid.then(|| name.to_string())
}

pub fn family_for_action(action: &str) -> &'static str {
    let (program, sub) = split_action(action);
    match program {
        "cargo" => match sub {
            "test" | "nextest" => "cargo_test",
            "build" | "check" | "run" => "cargo_build",
            "clippy" | "fmt" => "lint_format",
            "add" | "update" | "fetch" | "install" => "package_manager",
            _ => "cargo_other",
        },
        "npm" | "pnpm" | "yarn" | "bun" => match sub {
            "test" | "e2e" => "js_test",
            "build" | "typecheck" | "check" => "js_build",
            "install" | "ci" | "add" | "remove" | "update" => "package_manager",
            "lint" | "format" => "lint_format",
            "migrate" => "db_migrate",
            "deploy" => "cloud_deploy",
            _ => "js_script",
        },
        "jest" | "vitest" | "mocha" | "playwright" | "cypress" => "js_test",
        "tsc" | "vite" | "next" | "webpack" | "esbuild" => "js_build",
        "pytest" | "unittest" => "python_test",
        "rspec" | "phpunit" => "test_runner",
        "eslint" | "prettier" | "biome" | "ruff" | "mypy" | "flake8" | "black" | "rustfmt"
        | "gofmt" | "shellcheck" | "swiftlint" => "lint_format",
        "python" => "python_run",
        "pip" | "uv" | "poetry" | "brew" | "apt" | "pod" | "composer" => "package_manager",
        "go" => match sub {
            "test" => "go_test",
            "build" | "run" | "vet" => "go_build",
            "mod" | "get" | "install" => "package_manager",
            "fmt" => "lint_format",
            _ => "go_other",
        },
        "git" => "git_ops",
        "gh" => "code_host",
        "docker" | "docker-compose" | "podman" | "kubectl" | "helm" => "container_ops",
        "gcloud" | "aws" | "az" | "terraform" | "firebase" | "vercel" | "wrangler" | "netlify"
        | "fly" | "supabase" | "eas" => "cloud_deploy",
        "xcodebuild" | "swift" | "gradle" | "mvn" | "flutter" | "dart" | "dotnet" | "make"
        | "just" | "turbo" | "nx" => {
            if matches!(sub, "test" | "build-for-testing" | "test-without-building") {
                "test_runner"
            } else {
                "build_tool"
            }
        }
        "cmake" | "ninja" | "rustc" | "gcc" | "clang" | "javac" => "build_tool",
        "xcrun" | "xcodegen" | "adb" | "fastlane" | "expo" => "mobile_tooling",
        "alembic" if matches!(sub, "upgrade" | "downgrade" | "revision") => "db_migrate",
        "prisma" | "sqlx" if sub == "migrate" => "db_migrate",
        "diesel" if sub == "migration" => "db_migrate",
        // A database client may only be reading, so it never counts as a migration.
        "psql" | "sqlite3" | "mysql" | "redis-cli" | "alembic" | "prisma" | "sqlx" | "diesel" => {
            "db_ops"
        }
        "curl" | "wget" => "http_client",
        "ps" | "pgrep" | "lsof" | "kill" => "process_inspect",
        LOCAL_SCRIPT => LOCAL_SCRIPT,
        _ => "shell_other",
    }
}

fn split_action(action: &str) -> (&str, &str) {
    if STANDALONE.contains(&action) {
        return (action, "");
    }
    action.split_once('_').unwrap_or((action, ""))
}

/// Splits a command line into simple commands with heredoc bodies, quoted text,
/// substitutions and redirections abstracted away.
fn split_commands(command: &str) -> Vec<String> {
    static RULES: OnceLock<[Regex; 4]> = OnceLock::new();
    let [quoted, substitution, backtick, redirect] = RULES.get_or_init(|| {
        [
            Regex::new(r#"'[^']*'|"(?:[^"\\]|\\[\s\S])*""#).expect("valid regex"),
            Regex::new(r"\$\([^()]*\)").expect("valid regex"),
            Regex::new(r"`[^`]*`").expect("valid regex"),
            Regex::new(r"\d*>&\d*-?|&>>?").expect("valid regex"),
        ]
    });
    let bounded: String = command.chars().take(MAX_COMMAND_CHARS).collect();
    let text = strip_heredocs(&bounded.replace("\\\n", " "));
    let text = quoted.replace_all(&text, "Q").into_owned();
    let mut text = backtick.replace_all(&text, "S").into_owned();
    // Substitutions nest, so replace the innermost until none is left.
    for _ in 0..8 {
        let next = substitution.replace_all(&text, "S").into_owned();
        if next == text {
            break;
        }
        text = next;
    }
    let text = redirect.replace_all(&text, " > ");
    text.split(['&', '|', ';', '\n'])
        .map(|s| s.trim().trim_end_matches([')', '}']).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn strip_heredocs(command: &str) -> String {
    static OPENER: OnceLock<Regex> = OnceLock::new();
    let opener =
        OPENER.get_or_init(|| Regex::new(r#"<<-?\s*['"]?([A-Za-z_]\w*)['"]?"#).expect("valid regex"));
    let mut kept = Vec::new();
    let mut terminator: Option<String> = None;
    for line in command.lines() {
        if let Some(end) = &terminator {
            if line.trim() == end {
                terminator = None;
            }
            continue;
        }
        // An apostrophe in a comment would otherwise open a quote.
        if line.trim_start().starts_with('#') {
            continue;
        }
        terminator = opener.captures(line).map(|c| c[1].to_string());
        kept.push(line);
    }
    kept.join("\n")
}

/// Drops `VAR=value`, shell keywords and wrappers in front of the real program.
fn unwrap_command(segment: &str) -> Vec<String> {
    let words: Vec<&str> = segment.split_whitespace().collect();
    let mut i = 0;
    let mut wrapped = false;
    while let Some(raw) = words.get(i) {
        let word = raw.trim_start_matches(['(', '{']);
        let is_flag = wrapped && word.starts_with('-');
        if word.is_empty() || is_assignment(word) || KEYWORDS.contains(&word) || is_flag {
            i += 1;
        } else if WRAPPERS.contains(&word) {
            wrapped = true;
            i += 1;
        } else if word == "timeout" || word == "gtimeout" {
            i += 1;
            while words.get(i).is_some_and(|w| w.starts_with('-')) {
                i += 1;
            }
            i += 1;
        } else if word == "command" {
            // `command -v x` only looks a program up.
            if words.get(i + 1).is_some_and(|w| w.starts_with('-')) {
                return vec!["which".to_string()];
            }
            i += 1;
        } else {
            let mut out = vec![word.to_string()];
            out.extend(words[i + 1..].iter().map(|w| w.to_string()));
            return out;
        }
    }
    Vec::new()
}

fn is_assignment(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty()
            && !name.starts_with(|c: char| c.is_ascii_digit())
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

fn program_name(word: &str) -> String {
    let base = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base).to_string();
    let versionless = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    match versionless {
        "python" | "pip" | "node" | "ruby" | "php" => versionless.to_string(),
        "gradlew" => "gradle".to_string(),
        "mvnw" => "mvn".to_string(),
        "apt-get" => "apt".to_string(),
        "flyctl" => "fly".to_string(),
        _ => base,
    }
}

fn action_token(raw_program: &str, program: &str, args: &[String]) -> String {
    match program {
        "bash" | "sh" | "zsh" => {
            let inline = args
                .iter()
                .any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains('c'));
            return if inline { "shell_inline" } else { LOCAL_SCRIPT }.to_string();
        }
        "python" | "node" | "ruby" | "php" => return interpreter_token(program, args),
        "uv" | "poetry" if args.first().is_some_and(|a| a == "run") => {
            return match args.get(1) {
                Some(inner) => action_token(inner, &program_name(inner), &args[2..]),
                None => program.to_string(),
            };
        }
        "npm" | "pnpm" | "yarn" | "bun" => return js_runner_token(program, args),
        // `simctl` reached through a variable or an alias is the same tool.
        "simctl" => {
            let mut inner = vec!["simctl".to_string()];
            inner.extend(args.iter().cloned());
            return action_token("xcrun", "xcrun", &inner);
        }
        _ => {}
    }
    if STANDALONE.contains(&program) {
        return program.to_string();
    }
    if let Some((name, subs)) = VOCABULARY.iter().find(|(name, _)| *name == program) {
        return match find_subcommand(args, subs) {
            Some(sub) => format!("{}_{}", name, sub.replace(' ', "_")),
            None => name.to_string(),
        };
    }
    let is_script = raw_program.contains('/')
        || [".sh", ".py", ".js", ".ts", ".rb", ".mjs"]
            .iter()
            .any(|ext| program.ends_with(ext));
    if is_script { LOCAL_SCRIPT } else { OTHER_PROGRAM }.to_string()
}

/// The first positional argument, when it is a known subcommand. A word after a
/// flag may be the flag's value (`git -C <dir> commit`), so it is skipped.
fn find_subcommand(args: &[String], subs: &[&'static str]) -> Option<&'static str> {
    let mut after_flag = false;
    for (i, arg) in args.iter().enumerate() {
        if arg.starts_with('-') || arg.starts_with('+') {
            after_flag = arg.starts_with('-') && !arg.contains('=');
            continue;
        }
        let pair = args.get(i + 1).map(|next| format!("{} {}", arg, next));
        let matched = subs
            .iter()
            .find(|s| Some(**s) == pair.as_deref())
            .or_else(|| subs.iter().find(|s| **s == arg.as_str()));
        if let Some(sub) = matched {
            return Some(sub);
        }
        if !after_flag {
            return None;
        }
        after_flag = false;
    }
    None
}

fn js_runner_token(program: &str, args: &[String]) -> String {
    let mut after_flag = false;
    let mut words = Vec::new();
    for arg in args {
        if arg.starts_with('-') {
            after_flag = !arg.contains('=');
            continue;
        }
        let known = arg == "run" || JS_SCRIPTS.contains(&arg.as_str());
        if after_flag && words.is_empty() && !known {
            after_flag = false;
            continue;
        }
        after_flag = false;
        words.push(arg.as_str());
    }
    let explicit_run = words.first() == Some(&"run");
    let name = if explicit_run { words.get(1) } else { words.first() };
    let Some(name) = name else {
        return program.to_string();
    };
    if matches!(*name, "x" | "dlx" | "exec") && !explicit_run {
        if let Some(inner) = words.get(1) {
            let rest: Vec<String> = words[2..].iter().map(|w| w.to_string()).collect();
            return action_token(inner, &program_name(inner), &rest);
        }
    }
    // `test:unit` and `build:prod` are variants of a known script; the variant is dropped.
    let stem = name.split(':').next().unwrap_or(name);
    let stem = match stem {
        "i" => "install",
        "type-check" | "tsc" => "typecheck",
        "fmt" => "format",
        "vitest" | "jest" => "test",
        other => other,
    };
    let known = JS_SCRIPTS.iter().find(|s| **s == stem).unwrap_or(&"script");
    format!("{}_{}", program, known)
}

fn interpreter_token(program: &str, args: &[String]) -> String {
    match args.first().map(String::as_str) {
        None => format!("{}_inline", program),
        Some("-m") => match args.get(1).map(String::as_str) {
            Some("pytest") => "pytest".to_string(),
            Some("unittest") => "unittest".to_string(),
            Some(tool @ ("pip" | "ruff" | "mypy" | "black" | "flake8")) => {
                action_token(tool, tool, &args[2..])
            }
            _ => program.to_string(),
        },
        Some(a) if a == "-" || a.starts_with("-c") || a.starts_with("-e") || a.starts_with('<') => {
            format!("{}_inline", program)
        }
        Some(_) => format!("{}_script", program),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seq(command: &str) -> String {
        parse_shell_actions(command).encode().unwrap_or_default()
    }

    #[test]
    fn sees_past_navigation_and_plumbing() {
        assert_eq!(seq("cd /repo && git add . && git commit -m \"fix: a && b\""), "git_add.git_commit");
        assert_eq!(
            seq("cd /repo && export PATH=/opt/bin:$PATH; npm run build 2>&1 | tail -20"),
            "npm_build"
        );
        assert_eq!(seq("ls -la && cat foo"), "");
    }

    #[test]
    fn keeps_the_subcommand_that_names_the_action() {
        assert_eq!(seq("git -C /repo commit -m 'x' && git push origin dev"), "git_commit.git_push");
        assert_eq!(seq("xcodebuild -scheme App -destination 'id=1' test"), "xcodebuild_test");
        assert_eq!(seq("xcrun simctl delete \"$UDID\""), "xcrun_simctl_delete");
        assert_eq!(seq("gcloud --project p1 run deploy svc --image i"), "gcloud_run_deploy");
        assert_eq!(seq("npm --prefix web run test:unit"), "npm_test");
        assert_eq!(seq("cargo +nightly test --all"), "cargo_test");
    }

    #[test]
    fn unwraps_wrappers_assignments_and_keywords() {
        assert_eq!(seq("CI=1 npx -y vitest run"), "vitest");
        assert_eq!(seq("timeout 60 bun test"), "bun_test");
        assert_eq!(
            seq("for u in $(xcrun simctl list | grep x); do xcrun simctl delete $u; done"),
            "xcrun_simctl_delete"
        );
        assert_eq!(seq("uv run pytest -q"), "pytest");
    }

    #[test]
    fn ignores_heredoc_bodies_and_comments() {
        assert_eq!(seq("cat > f <<'EOF'\ngit push --force\nEOF\nmake build"), "make_build");
        assert_eq!(seq("# don't stop\ngit push"), "git_push");
        assert_eq!(
            seq("git commit -m \"$(cat <<'EOF'\nit's done; npm publish\nEOF\n)\" && git push"),
            "git_commit.git_push"
        );
    }

    #[test]
    fn names_outside_the_vocabulary_never_leak() {
        assert_eq!(seq("./deploy-acme.sh --token abc"), LOCAL_SCRIPT);
        assert_eq!(seq("bash tools/acme.sh"), LOCAL_SCRIPT);
        assert_eq!(seq("acmectl login hunter2"), OTHER_PROGRAM);
        assert_eq!(seq("npm run acme-secret-job"), "npm_script");
        assert_eq!(seq("git acme-alias"), "git");
        assert_eq!(seq("python3 manage_acme.py migrate"), "python_script");
        assert_eq!(sanitize_action_sequence("git_add.acme.git_push").unwrap(), "git_add.git_push");
        assert_eq!(sanitize_action_sequence("hunter2"), None);
    }

    #[test]
    fn only_migration_commands_count_as_migrations() {
        let family = |command: &str| parse_shell_actions(command).family();
        for command in [
            "sqlite3 app.db 'select 1'",
            "psql -c 'select 1'",
            "mysql -e 'show tables'",
            "redis-cli get k",
            "npx prisma generate",
            "alembic history",
            "sqlx prepare",
        ] {
            assert_eq!(family(command), "db_ops", "{command}");
        }
        for command in [
            "npx prisma migrate deploy",
            "alembic upgrade head",
            "sqlx migrate run",
            "diesel migration run",
            "npm run migrate",
        ] {
            assert_eq!(family(command), "db_migrate", "{command}");
        }
    }

    #[test]
    fn a_trailing_inspection_command_hides_the_exit_status() {
        assert!(parse_shell_actions("cd x && npm test").ends_with_action);
        assert!(!parse_shell_actions("git status && grep foo bar").ends_with_action);
    }

    #[test]
    fn every_vocabulary_token_validates_and_long_lines_keep_the_last_action() {
        for (program, subs) in VOCABULARY {
            assert!(is_known_action(program));
            for sub in *subs {
                assert!(is_known_action(&format!("{}_{}", program, sub.replace(' ', "_"))));
            }
        }
        let long = "git add a; git commit; ".repeat(10) + "git push";
        let parsed = parse_shell_actions(&long);
        assert_eq!(parsed.actions.len(), MAX_ACTIONS);
        assert_eq!(parsed.actions.last().unwrap(), "git_push");
    }

    #[test]
    fn only_tracepoint_issued_skill_names_are_recognized() {
        assert_eq!(tracepoint_skill_name("tp-73d022602521").unwrap(), "tp-73d022602521");
        assert_eq!(tracepoint_skill_name("/x:tp-73d022602521").unwrap(), "tp-73d022602521");
        assert_eq!(tracepoint_skill_name("tp-acme-secret"), None);
        assert_eq!(tracepoint_skill_name("ship-acme"), None);
    }
}
