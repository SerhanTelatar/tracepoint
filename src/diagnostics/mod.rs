//! Local diagnostics (`tracepoint doctor`) verifying DB integrity, provider
//! hook/plugin configuration across the registry, executable availability,
//! permissions, and privacy hygiene.

use std::fs;
use std::path::Path;

use crate::config::{AppConfig, TracepointPaths};
use crate::database::Database;
use crate::privacy::contains_sensitive_material;
use crate::providers::common::{binary_in_path, is_executable_file};
use crate::providers::registry::ProviderRegistry;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckSeverity {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone)]
pub struct DiagnosticCheck {
    pub name: String,
    pub severity: CheckSeverity,
    pub detail: String,
}

#[derive(Debug, Clone)]
pub struct DoctorReport {
    pub checks: Vec<DiagnosticCheck>,
}

impl DoctorReport {
    pub fn has_failures(&self) -> bool {
        self.checks.iter().any(|c| c.severity == CheckSeverity::Fail)
    }

    pub fn has_warnings(&self) -> bool {
        self.checks.iter().any(|c| c.severity == CheckSeverity::Warn)
    }
}

pub fn run_doctor(
    paths: &TracepointPaths,
    claude_config_override: Option<&Path>,
    gemini_config_override: Option<&Path>,
) -> DoctorReport {
    let mut checks = Vec::new();

    // 1. Config directory and config.toml
    if paths.root_dir.exists() {
        checks.push(DiagnosticCheck {
            name: "Tracepoint directory".to_string(),
            severity: CheckSeverity::Pass,
            detail: format!("Exists at {}", paths.root_dir.display()),
        });
    } else {
        checks.push(DiagnosticCheck {
            name: "Tracepoint directory".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!(
                "Missing at {} — run `tracepoint init`",
                paths.root_dir.display()
            ),
        });
    }

    match AppConfig::load_or_default(paths) {
        Ok(_) if paths.config_file.exists() => checks.push(DiagnosticCheck {
            name: "Configuration file".to_string(),
            severity: CheckSeverity::Pass,
            detail: format!("Valid TOML at {}", paths.config_file.display()),
        }),
        Ok(_) => checks.push(DiagnosticCheck {
            name: "Configuration file".to_string(),
            severity: CheckSeverity::Warn,
            detail: format!(
                "Not initialized yet at {} (using defaults; run `tracepoint init`)",
                paths.config_file.display()
            ),
        }),
        Err(e) => checks.push(DiagnosticCheck {
            name: "Configuration file".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!("Failed to parse {}: {}", paths.config_file.display(), e),
        }),
    }

    // 2. Database integrity & permissions
    if !paths.db_file.exists() {
        checks.push(DiagnosticCheck {
            name: "SQLite database".to_string(),
            severity: CheckSeverity::Fail,
            detail: format!(
                "Database not found at {} — run `tracepoint init`",
                paths.db_file.display()
            ),
        });
    } else {
        match Database::open(&paths.db_file) {
            Ok(db) => {
                match db.integrity_check() {
                    Ok(()) => checks.push(DiagnosticCheck {
                        name: "SQLite integrity".to_string(),
                        severity: CheckSeverity::Pass,
                        detail: format!("Integrity check passed ({})", paths.db_file.display()),
                    }),
                    Err(e) => checks.push(DiagnosticCheck {
                        name: "SQLite integrity".to_string(),
                        severity: CheckSeverity::Fail,
                        detail: format!("{}", e),
                    }),
                }

                match check_stored_privacy_hygiene(&db) {
                    Ok(0) => checks.push(DiagnosticCheck {
                        name: "Privacy hygiene scan".to_string(),
                        severity: CheckSeverity::Pass,
                        detail: "No secret patterns or raw filesystem paths found in stored metadata".to_string(),
                    }),
                    Ok(n) => checks.push(DiagnosticCheck {
                        name: "Privacy hygiene scan".to_string(),
                        severity: CheckSeverity::Fail,
                        detail: format!(
                            "{} stored metadata record(s) matched sensitive pattern heuristics",
                            n
                        ),
                    }),
                    Err(e) => checks.push(DiagnosticCheck {
                        name: "Privacy hygiene scan".to_string(),
                        severity: CheckSeverity::Warn,
                        detail: format!("Could not complete scan: {}", e),
                    }),
                }
            }
            Err(e) => checks.push(DiagnosticCheck {
                name: "SQLite database".to_string(),
                severity: CheckSeverity::Fail,
                detail: format!("Cannot open database: {}", e),
            }),
        }

        checks.push(check_file_permissions_diagnostic(&paths.db_file));
    }

    // 3. Current hook executable check
    match std::env::current_exe() {
        Ok(exe) => {
            let executable = is_executable_file(&exe);
            checks.push(DiagnosticCheck {
                name: "Tracepoint binary".to_string(),
                severity: if executable {
                    CheckSeverity::Pass
                } else {
                    CheckSeverity::Fail
                },
                detail: format!("{} (executable={})", exe.display(), executable),
            });
        }
        Err(e) => checks.push(DiagnosticCheck {
            name: "Tracepoint binary".to_string(),
            severity: CheckSeverity::Warn,
            detail: format!("Could not resolve current_exe: {}", e),
        }),
    }

    // 4. Provider checks across registry (always inspect Claude/Gemini + any detected/configured provider)
    let registry = ProviderRegistry::new();
    for adapter in registry.all() {
        let override_path = match adapter.id() {
            "claude-code" => claude_config_override,
            "gemini-cli" => gemini_config_override,
            _ => None,
        };
        let resolved_path = match override_path {
            Some(p) => Ok(p.to_path_buf()),
            None => adapter.default_config_path(),
        };
        let detection = adapter.detect();

        // Always report explicitly overridden providers + Claude/Gemini + any detected/installed provider.
        let should_report = override_path.is_some()
            || matches!(adapter.id(), "claude-code" | "gemini-cli")
            || detection.detected
            || resolved_path.as_ref().is_ok_and(|p| p.exists());
        if !should_report {
            continue;
        }

        if let Ok(path) = resolved_path {
            let status = adapter.inspect_status(&path);
            let total = status.installed_events.len() + status.missing_events.len();
            if !status.config_exists {
                checks.push(DiagnosticCheck {
                    name: format!("{} hooks", adapter.display_name()),
                    severity: CheckSeverity::Warn,
                    detail: format!(
                        "Not configured ({} not found). Run `tracepoint setup {}`.",
                        path.display(),
                        adapter.id()
                    ),
                });
            } else if !status.valid_config {
                checks.push(DiagnosticCheck {
                    name: format!("{} hooks", adapter.display_name()),
                    severity: CheckSeverity::Fail,
                    detail: status.warnings.join("; "),
                });
            } else if status.installed_events.is_empty() {
                checks.push(DiagnosticCheck {
                    name: format!("{} hooks", adapter.display_name()),
                    severity: CheckSeverity::Warn,
                    detail: format!(
                        "No Tracepoint hooks found in {}. Run `tracepoint setup {}`.",
                        path.display(),
                        adapter.id()
                    ),
                });
            } else if !status.missing_events.is_empty() || !status.warnings.is_empty() {
                let mut msg = format!("{}/{} events configured", status.installed_events.len(), total);
                if !status.missing_events.is_empty() {
                    msg.push_str(&format!(" (missing: {})", status.missing_events.join(", ")));
                }
                if !status.warnings.is_empty() {
                    msg.push_str(&format!("; {}", status.warnings.join("; ")));
                }
                checks.push(DiagnosticCheck {
                    name: format!("{} hooks", adapter.display_name()),
                    severity: CheckSeverity::Warn,
                    detail: msg,
                });
            } else {
                checks.push(DiagnosticCheck {
                    name: format!("{} hooks", adapter.display_name()),
                    severity: CheckSeverity::Pass,
                    detail: format!(
                        "All {} supported events configured in {}",
                        status.installed_events.len(),
                        path.display()
                    ),
                });
            }

            for bin in &status.referenced_binaries {
                let bin_path = Path::new(bin);
                let exists_and_exec = if bin_path.is_absolute() {
                    bin_path.exists() && is_executable_file(bin_path)
                } else {
                    binary_in_path(bin).is_some()
                };
                if !exists_and_exec {
                    checks.push(DiagnosticCheck {
                        name: format!("{} hook binary", adapter.display_name()),
                        severity: CheckSeverity::Fail,
                        detail: format!(
                            "Hook references '{}' which is missing or not executable",
                            bin
                        ),
                    });
                }
            }
        }
    }

    DoctorReport { checks }
}

fn check_stored_privacy_hygiene(db: &Database) -> anyhow::Result<usize> {
    let mut stmt = db
        .connection()
        .prepare("SELECT metadata_json FROM events ORDER BY timestamp DESC LIMIT 500")?;
    let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
    let mut flagged = 0usize;
    for row in rows {
        let meta = row?;
        if contains_sensitive_material(&meta) {
            flagged += 1;
        }
    }
    Ok(flagged)
}

#[cfg(unix)]
fn check_file_permissions_diagnostic(path: &Path) -> DiagnosticCheck {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(meta) => {
            let mode = meta.permissions().mode() & 0o777;
            if mode & 0o077 == 0 {
                DiagnosticCheck {
                    name: "Database permissions".to_string(),
                    severity: CheckSeverity::Pass,
                    detail: format!("Mode {:04o} (owner-only access)", mode),
                }
            } else {
                DiagnosticCheck {
                    name: "Database permissions".to_string(),
                    severity: CheckSeverity::Warn,
                    detail: format!(
                        "Mode {:04o} is readable by group/others; recommended 0600",
                        mode
                    ),
                }
            }
        }
        Err(e) => DiagnosticCheck {
            name: "Database permissions".to_string(),
            severity: CheckSeverity::Warn,
            detail: format!("Unable to inspect permissions: {}", e),
        },
    }
}

#[cfg(not(unix))]
fn check_file_permissions_diagnostic(_path: &Path) -> DiagnosticCheck {
    DiagnosticCheck {
        name: "Database permissions".to_string(),
        severity: CheckSeverity::Pass,
        detail: "Permission mode check skipped on non-Unix platform".to_string(),
    }
}
