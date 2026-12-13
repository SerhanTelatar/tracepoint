//! Lightweight structured stderr-only logger.
//!
//! Tracepoint hook commands communicate with host CLIs over stdout (empty for
//! Claude Code, `{}` JSON for Gemini CLI). All diagnostics MUST go to stderr
//! and MUST never include raw prompts, responses, file contents, or secrets.

use chrono::Utc;
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn log_debug(component: &str, message: &str) {
    if is_verbose() {
        eprintln!(
            "{{\"ts\":\"{}\",\"level\":\"debug\",\"component\":\"{}\",\"msg\":{}}}",
            Utc::now().to_rfc3339(),
            escape_ident(component),
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
    }
}

pub fn log_warn(component: &str, message: &str) {
    if is_verbose() || std::env::var_os("TRACEPOINT_LOG").is_some() {
        eprintln!(
            "{{\"ts\":\"{}\",\"level\":\"warn\",\"component\":\"{}\",\"msg\":{}}}",
            Utc::now().to_rfc3339(),
            escape_ident(component),
            serde_json::to_string(message).unwrap_or_else(|_| "\"\"".to_string())
        );
    }
}

fn escape_ident(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.')
        .collect()
}
