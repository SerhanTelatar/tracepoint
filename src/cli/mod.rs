//! Command-line interface definition and command execution handlers.

use anyhow::{bail, Context, Result};
use chrono::Utc;
use clap::{Args, Parser, Subcommand};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use crate::analysis::{mining, run_full_analysis};
use crate::config::{AppConfig, TracepointPaths};
use crate::database::models::{AdoptionRecord, OpportunityStatus};
use crate::database::Database;
use crate::diagnostics::{run_doctor, CheckSeverity};
use crate::ingestion::run_fail_open_ingest;
use crate::logging;
use crate::opportunities::{list_visible_opportunities, render_tool_blueprint, skill_name_for};
use crate::privacy::contains_sensitive_material;
use crate::providers::common::resolve_binary_path;
use crate::providers::registry::ProviderRegistry;
use crate::providers::traits::ProviderAdapter;
use crate::reports::{find_latest_report, generate_weekly_report, save_report};
use crate::retention::{purge_local_data, run_cleanup};

#[derive(Debug, Parser)]
#[command(
    name = "tracepoint",
    version,
    about = "Find the friction. Discover the opportunity. Local-first multi-agent development intelligence CLI."
)]
pub struct Cli {
    /// Enable structured debug logs on stderr (never prints to stdout).
    #[arg(long, global = true)]
    pub verbose: bool,

    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Initialize the local Tracepoint directory, config.toml, and SQLite database.
    Init {
        /// Overwrite config.toml with fresh defaults (preserves existing database data).
        #[arg(long)]
        force: bool,
    },

    /// Inspect supported, detected, and configured coding-agent providers.
    Providers {
        #[command(subcommand)]
        action: ProvidersAction,
    },

    /// Safely install Tracepoint-managed hooks or plugins for a provider (or `all`).
    Setup {
        /// Provider ID or alias (e.g. claude-code, codex, antigravity, gemini-cli, cursor, windsurf, copilot, kiro, opencode, cline, continue, pi, or `all`).
        target: String,

        /// With `all`, target only locally detected coding agents.
        #[arg(long)]
        detected: bool,

        /// Preview changes without modifying any files or writing backups.
        #[arg(long)]
        dry_run: bool,

        /// Confirm batch installation (`setup all` / `setup all --detected`) without interactive prompt.
        #[arg(long, short = 'y')]
        yes: bool,

        /// Override the provider configuration path (only valid for single-provider setup).
        #[arg(long)]
        config_path: Option<PathBuf>,

        /// Override the tracepoint binary path written into hook/plugin commands.
        #[arg(long)]
        binary_path: Option<PathBuf>,
    },

    /// Remove only Tracepoint-managed hook/plugin entries while preserving user configuration.
    Uninstall {
        /// Provider ID, alias, or `all`.
        target: String,

        /// Preview removals without modifying any files.
        #[arg(long)]
        dry_run: bool,

        /// Override the provider configuration path (only valid for single-provider uninstall).
        #[arg(long)]
        config_path: Option<PathBuf>,
    },

    /// Run a safe synthetic self-test for a provider adapter (schema, privacy, stdout contract, fail-open).
    Test {
        /// Provider ID or alias (e.g. codex, antigravity, claude-code, cursor, opencode).
        provider: String,
    },

    /// Show local database status, active integrations, last event, retention, and storage.
    Status,

    /// Validate database integrity, provider hook configurations, binaries, permissions, and privacy.
    Doctor {
        #[arg(long)]
        claude_config: Option<PathBuf>,

        #[arg(long)]
        gemini_config: Option<PathBuf>,
    },

    /// Generate or inspect Markdown reports.
    Report {
        #[command(subcommand)]
        action: ReportAction,
    },

    /// List detected recurring patterns with cross-provider evidence.
    Patterns {
        /// Include patterns flagged as likely noise or isolated incidents.
        #[arg(long)]
        include_noise: bool,

        /// Filter by observation type (repeated_failure, retry_loop, recurring_workflow, etc.).
        #[arg(long = "type")]
        observation_type: Option<String>,

        /// Skip refreshing pattern aggregation from current events before listing.
        #[arg(long)]
        no_refresh: bool,
    },

    /// List or update recommended tools and opportunity hypotheses.
    Opportunities(OpportunitiesArgs),

    /// Generate an agent-ready Markdown tool blueprint for a recommended opportunity.
    Blueprint {
        /// Opportunity ID from `tracepoint opportunities` (e.g. opp_...).
        id: String,

        /// Optional file path to save the Markdown blueprint.
        #[arg(long)]
        output: Option<PathBuf>,
    },

    /// Compare how adopted workflows go with their skill loaded and without it.
    Impact {
        /// Only this opportunity ID.
        id: Option<String>,
    },

    /// Inspect, export, or delete local Tracepoint data (`location`, `stats`, `export`, `delete`).
    Data {
        #[command(subcommand)]
        action: DataAction,
    },

    /// Run deterministic observation, pattern, and opportunity analysis on stored events.
    Analyze,

    /// Enforce configured retention policies and report removed records.
    Cleanup {
        /// Show how many records would be removed without deleting them.
        #[arg(long)]
        dry_run: bool,
    },

    /// Permanently delete all local Tracepoint database files, reports, and configuration.
    Purge {
        /// Required explicit confirmation flag to permanently delete all local Tracepoint data.
        #[arg(long)]
        confirm_delete_all_data: bool,
    },

    /// Hook/plugin event receiver invoked by coding agents (reads stdin JSON, fail-open).
    Ingest {
        /// Provider ID or alias (e.g. claude-code, codex, antigravity, gemini-cli, cursor, ...).
        provider: String,

        /// Optional hook event name hint when not included in the payload.
        #[arg(long)]
        event: Option<String>,

        /// Optional host application identifier when agent runs inside another host (e.g. zed, vscode).
        #[arg(long)]
        host: Option<String>,

        /// Optional execution surface label (e.g. external_agent, ide_terminal, local_cli).
        #[arg(long)]
        surface: Option<String>,

        /// Marker flag identifying Tracepoint-managed hook commands.
        #[arg(long, hide = true)]
        managed_by: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum DataAction {
    /// Print exact local file and directory paths used by Tracepoint.
    Location,
    /// Show record counts, storage size, and per-provider statistics.
    Stats,
    /// Export privacy-safe aggregated patterns, opportunities, and stats as JSON (no raw prompts/events).
    Export {
        /// Optional output file path (prints JSON to stdout when omitted).
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Permanently delete all local Tracepoint database files, reports, and configuration.
    Delete {
        /// Required explicit confirmation flag to permanently delete all local Tracepoint data.
        #[arg(long)]
        confirm_delete_all_data: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum ProvidersAction {
    /// List all implemented provider adapters plus researched / unsupported ecosystem tools.
    List,
    /// Automatically detect which supported coding agents are installed locally.
    Detect,
    /// Show hook/plugin installation status for detected and configured providers.
    Status,
}

#[derive(Debug, Subcommand)]
pub enum ReportAction {
    /// Generate a Markdown report for the previous 7 days (configurable with --days).
    Weekly {
        #[arg(long, default_value_t = 7)]
        days: i64,

        /// Write report to a specific file path instead of ~/.tracepoint/reports/.
        #[arg(long)]
        output: Option<PathBuf>,

        /// Print to stdout without saving to disk.
        #[arg(long)]
        no_save: bool,
    },

    /// Display the latest saved report, or regenerate one if none exists yet.
    Latest {
        /// Force regeneration of the weekly report instead of displaying the saved file.
        #[arg(long)]
        regenerate: bool,
    },
}

#[derive(Debug, Args)]
pub struct OpportunitiesArgs {
    /// Filter listed opportunities by status (suggested, investigating, confirmed, adopted, dismissed).
    #[arg(long)]
    pub status: Option<String>,

    /// Skip refreshing analysis before listing.
    #[arg(long)]
    pub no_refresh: bool,

    #[command(subcommand)]
    pub action: Option<OpportunityAction>,
}

#[derive(Debug, Subcommand)]
pub enum OpportunityAction {
    /// Dismiss an opportunity so it does not reappear unless materially new evidence emerges.
    Dismiss { id: String },
    /// Mark an opportunity as under active investigation.
    Investigate { id: String },
    /// Confirm an opportunity hypothesis (retained until manually deleted).
    Confirm { id: String },
    /// Record how the workflow goes today, before you add a skill for it (see `tracepoint impact`).
    Adopt { id: String },
    /// Reset an opportunity back to suggested status.
    Reset { id: String },
}

pub fn execute(cli: Cli) -> Result<()> {
    logging::set_verbose(cli.verbose);
    let paths = TracepointPaths::resolve()?;

    match cli.command {
        Commands::Ingest {
            provider,
            event,
            host,
            surface,
            managed_by: _,
        } => {
            run_fail_open_ingest(&paths, &provider, event.as_deref(), host, surface);
            Ok(())
        }
        Commands::Init { force } => cmd_init(&paths, force),
        Commands::Providers { action } => cmd_providers(action),
        Commands::Setup {
            target,
            detected,
            dry_run,
            yes,
            config_path,
            binary_path,
        } => cmd_setup(&paths, &target, detected, dry_run, yes, config_path, binary_path),
        Commands::Uninstall {
            target,
            dry_run,
            config_path,
        } => cmd_uninstall(&paths, &target, dry_run, config_path),
        Commands::Test { provider } => cmd_test_provider(&provider),
        Commands::Status => cmd_status(&paths),
        Commands::Doctor {
            claude_config,
            gemini_config,
        } => cmd_doctor(&paths, claude_config.as_deref(), gemini_config.as_deref()),
        Commands::Report { action } => cmd_report(&paths, action),
        Commands::Patterns {
            include_noise,
            observation_type,
            no_refresh,
        } => cmd_patterns(&paths, include_noise, observation_type, no_refresh),
        Commands::Opportunities(args) => cmd_opportunities(&paths, args),
        Commands::Blueprint { id, output } => cmd_blueprint(&paths, &id, output.as_deref()),
        Commands::Impact { id } => cmd_impact(&paths, id.as_deref()),
        Commands::Data { action } => cmd_data(&paths, action),
        Commands::Analyze => cmd_analyze(&paths),
        Commands::Cleanup { dry_run } => cmd_cleanup(&paths, dry_run),
        Commands::Purge {
            confirm_delete_all_data,
        } => cmd_purge(&paths, confirm_delete_all_data),
    }
}

fn cmd_init(paths: &TracepointPaths, force: bool) -> Result<()> {
    paths.ensure_dirs()?;
    if force || !paths.config_file.exists() {
        let cfg = AppConfig::default();
        cfg.save(paths)?;
    }
    let db = Database::open(&paths.db_file)?;
    db.integrity_check()?;
    let stats = db.stats()?;

    println!("Tracepoint initialized locally.");
    println!("  Directory:      {}", paths.root_dir.display());
    println!("  Configuration:  {}", paths.config_file.display());
    println!(
        "  Database:       {} (schema v{})",
        paths.db_file.display(),
        stats.schema_version
    );
    println!();
    println!("Next steps:");
    println!("  1. Detect installed agents:    tracepoint providers detect");
    println!("  2. Preview hook installation:  tracepoint setup all --detected --dry-run");
    println!("  3. Install a specific agent:   tracepoint setup claude-code  (or codex, antigravity, gemini-cli, cursor, ...)");
    println!("  4. Self-test an adapter:       tracepoint test codex");
    println!("  5. Verify your installation:   tracepoint doctor");
    println!("  6. Generate weekly report:     tracepoint report weekly");
    Ok(())
}

fn cmd_providers(action: ProvidersAction) -> Result<()> {
    let registry = ProviderRegistry::new();
    match action {
        ProvidersAction::List => {
            println!("Supported Local Provider Adapters (Group A & B)");
            println!("-----------------------------------------------");
            println!(
                "{:<14} {:<24} {:<15} {:<16} {}",
                "ID", "NAME", "STATUS", "VERIFICATION", "INTEGRATION"
            );
            for adapter in registry.all() {
                let cap = adapter.capabilities();
                let verification = if cap.manual_test_status.starts_with("Live verified") {
                    "live-verified"
                } else {
                    "synthetic-only"
                };
                println!(
                    "{:<14} {:<24} {:<15} {:<16} {}",
                    cap.provider_id,
                    cap.display_name,
                    cap.status.as_str(),
                    verification,
                    cap.integration_method
                );
            }
            println!();
            println!("Researched / Unsupported / Cloud Tools (Not Installed as Native Adapters)");
            println!("------------------------------------------------------------------------");
            println!(
                "{:<16} {:<30} {:<14} {}",
                "ID", "NAME", "STATUS", "NOTES"
            );
            for item in registry.research_and_unsupported() {
                println!(
                    "{:<16} {:<30} {:<14} {}",
                    item.id,
                    item.display_name,
                    item.status.as_str(),
                    item.reason
                );
            }
        }
        ProvidersAction::Detect => {
            println!("Local Coding-Agent Detection");
            println!("----------------------------");
            let mut found_count = 0usize;
            for adapter in registry.all() {
                let det = adapter.detect();
                let cap = adapter.capabilities();
                let marker = if det.detected {
                    found_count += 1;
                    "[FOUND]"
                } else {
                    "[  -  ]"
                };
                println!(
                    "{} {:<14} ({:<14}) — {}",
                    marker,
                    cap.provider_id,
                    cap.status.as_str(),
                    det.evidence
                );
            }
            println!();
            println!(
                "Detected {} supported provider(s). Preview setup with: tracepoint setup all --detected --dry-run",
                found_count
            );
        }
        ProvidersAction::Status => {
            println!("Provider Integration Status");
            println!("---------------------------");
            for adapter in registry.all() {
                let det = adapter.detect();
                let Ok(path) = adapter.default_config_path() else {
                    continue;
                };
                let status = adapter.inspect_status(&path);
                let total = status.installed_events.len() + status.missing_events.len();
                let state = if !status.config_exists {
                    if det.detected {
                        "detected, not configured".to_string()
                    } else {
                        "not installed".to_string()
                    }
                } else if !status.valid_config {
                    "error (invalid config)".to_string()
                } else if status.installed_events.is_empty() {
                    "config present, hooks not installed".to_string()
                } else if status.missing_events.is_empty() {
                    format!("installed ({}/{} events)", status.installed_events.len(), total)
                } else {
                    format!("partial ({}/{} events)", status.installed_events.len(), total)
                };
                println!(
                    "{:<14} {:<36} [{}]",
                    adapter.id(),
                    state,
                    path.display()
                );
                for warn in &status.warnings {
                    println!("               warning: {}", warn);
                }
            }
        }
    }
    Ok(())
}

fn resolve_setup_targets<'a>(
    registry: &'a ProviderRegistry,
    target: &str,
    detected_only: bool,
) -> Result<(Vec<&'a dyn ProviderAdapter>, bool)> {
    let lower = target.trim().to_ascii_lowercase();
    if lower == "all" {
        let mut selected = Vec::new();
        for adapter in registry.all() {
            if detected_only {
                if adapter.detect().detected {
                    selected.push(adapter.as_ref());
                }
            } else {
                // Default `setup all` targets Group A primary integrations unless `--detected` is passed.
                if adapter.capabilities().group == "A" {
                    selected.push(adapter.as_ref());
                }
            }
        }
        return Ok((selected, true));
    }

    if let Some(adapter) = registry.find(&lower) {
        return Ok((vec![adapter], false));
    }

    if let Some(research) = registry
        .research_and_unsupported()
        .iter()
        .find(|r| r.id == lower)
    {
        bail!(
            "Provider '{}' ({}) is currently '{}' and not supported for automatic hook installation: {}",
            research.id,
            research.display_name,
            research.status.as_str(),
            research.reason
        );
    }

    bail!(
        "Unknown provider '{}'. Run `tracepoint providers list` to view supported providers.",
        target
    );
}

fn cmd_setup(
    paths: &TracepointPaths,
    target: &str,
    detected_only: bool,
    dry_run: bool,
    auto_approve: bool,
    config_path: Option<PathBuf>,
    binary_path: Option<PathBuf>,
) -> Result<()> {
    let registry = ProviderRegistry::new();
    let (adapters, is_batch) = resolve_setup_targets(&registry, target, detected_only)?;

    if adapters.is_empty() {
        println!("No matching locally installed providers detected. Run `tracepoint providers detect` or specify a provider name directly.");
        return Ok(());
    }
    if is_batch && config_path.is_some() {
        bail!("--config-path can only be used with a single provider");
    }

    let bin = resolve_binary_path(binary_path.as_deref())?;

    // For batch installations (`setup all` / `setup all --detected`), always display
    // a clear preview first and require explicit approval before writing files.
    if is_batch {
        println!("Planned Provider Setup Preview:");
        println!("-------------------------------");
        for adapter in &adapters {
            let cfg = adapter.default_config_path()?;
            let plan = adapter.plan_install(&cfg, &bin)?;
            println!("- {} ({})", plan.display_name, plan.target_path.display());
            println!("  Action: {}", plan.action_summary);
            if plan.events_to_configure.is_empty() {
                println!("  Status: Already fully configured");
            } else {
                println!("  Events: {}", plan.events_to_configure.join(", "));
            }
            for w in &plan.warnings {
                println!("  Warning: {}", w);
            }
        }
        println!();

        if dry_run {
            println!("[dry-run] No files were modified.");
            return Ok(());
        }

        if !auto_approve {
            if !io::stdin().is_terminal() {
                println!(
                    "Batch setup requires explicit approval. Re-run interactively or pass `--yes` after reviewing the preview above."
                );
                return Ok(());
            }
            print!("Proceed with installing the hooks/plugins listed above? [y/N]: ");
            io::stdout().flush()?;
            let mut answer = String::new();
            io::stdin().read_line(&mut answer)?;
            let trimmed = answer.trim().to_ascii_lowercase();
            if trimmed != "y" && trimmed != "yes" {
                println!("Cancelled. No files were modified.");
                return Ok(());
            }
        }
    }

    for adapter in adapters {
        let cfg_path = match &config_path {
            Some(p) => p.clone(),
            None => adapter.default_config_path()?,
        };
        let report = adapter.install(paths, &cfg_path, &bin, dry_run)?;
        let prefix = if dry_run { "[dry-run] " } else { "" };
        println!(
            "{}{} ({})",
            prefix,
            report.display_name,
            report.config_path.display()
        );
        if !report.added_events.is_empty() {
            let verb = if dry_run { "Would add" } else { "Added" };
            println!("  {} events: {}", verb, report.added_events.join(", "));
        }
        if !report.already_installed_events.is_empty() {
            println!(
                "  Already configured: {}",
                report.already_installed_events.join(", ")
            );
        }
        if let Some(backup) = &report.backup_path {
            println!("  Backup created: {}", backup.display());
        }
        if !report.modified {
            println!("  No configuration changes required.");
        }
        for warn in &report.warnings {
            println!("  Warning: {}", warn);
        }
    }

    Ok(())
}

fn cmd_uninstall(
    paths: &TracepointPaths,
    target: &str,
    dry_run: bool,
    config_path: Option<PathBuf>,
) -> Result<()> {
    let registry = ProviderRegistry::new();
    let lower = target.trim().to_ascii_lowercase();
    let adapters: Vec<&dyn ProviderAdapter> = if lower == "all" {
        if config_path.is_some() {
            bail!("--config-path can only be used with a single provider");
        }
        registry.all().iter().map(|a| a.as_ref()).collect()
    } else if let Some(a) = registry.find(&lower) {
        vec![a]
    } else {
        bail!(
            "Unknown provider '{}'. Run `tracepoint providers list` to view supported providers.",
            target
        );
    };

    for adapter in adapters {
        let cfg_path = match &config_path {
            Some(p) => p.clone(),
            None => adapter.default_config_path()?,
        };
        // Skip absent configs when running `uninstall all`.
        if lower == "all" && !cfg_path.exists() {
            continue;
        }
        let report = adapter.uninstall(paths, &cfg_path, dry_run)?;
        let prefix = if dry_run { "[dry-run] " } else { "" };
        println!(
            "{}{} ({})",
            prefix,
            report.display_name,
            report.config_path.display()
        );
        if !report.removed_events.is_empty() {
            let verb = if dry_run { "Would remove" } else { "Removed" };
            println!(
                "  {} Tracepoint-managed hooks/plugins for: {}",
                verb,
                report.removed_events.join(", ")
            );
        } else {
            println!("  No Tracepoint-managed hooks found.");
        }
        if let Some(backup) = &report.backup_path {
            println!("  Backup created: {}", backup.display());
        }
        for warn in &report.warnings {
            println!("  Note: {}", warn);
        }
    }

    println!();
    println!(
        "Local database at {} was preserved. To delete all local data permanently, run:",
        paths.db_file.display()
    );
    println!("  tracepoint purge --confirm-delete-all-data");
    Ok(())
}

fn cmd_test_provider(provider_name: &str) -> Result<()> {
    let registry = ProviderRegistry::new();
    let Some(adapter) = registry.find(provider_name) else {
        bail!(
            "Unknown provider '{}'. Run `tracepoint providers list` to view supported providers.",
            provider_name
        );
    };

    let cap = adapter.capabilities();
    let (event_name, fixture) = adapter.synthetic_test_fixture();

    // 1. Parse synthetic fixture into canonical EventEnvelope
    let env = adapter
        .parse_event(fixture, Some(event_name), "synthetic-test-salt")
        .with_context(|| format!("Adapter '{}' failed to parse synthetic fixture", adapter.id()))?;

    // 2. Verify privacy guard on metadata
    let meta_json = serde_json::Value::Object(env.metadata.clone()).to_string();
    if contains_sensitive_material(&meta_json) {
        bail!(
            "Privacy check FAILED for '{}': metadata contained sensitive material",
            adapter.id()
        );
    }

    // 3. Verify malformed JSON returns Err (so ingestion fails open safely)
    if adapter
        .parse_event("{broken json", Some(event_name), "synthetic-test-salt")
        .is_ok()
    {
        bail!(
            "Validation check FAILED for '{}': malformed JSON unexpectedly succeeded",
            adapter.id()
        );
    }

    // 4. Verify in-memory persistence round-trip
    let mut mem_db = Database::open_in_memory()?;
    let outcome = crate::ingestion::persist_event_envelope(&mut mem_db, env.clone())?;
    let stored_ok = matches!(outcome, crate::ingestion::IngestOutcome::Stored(_));
    if !stored_ok {
        bail!("In-memory persistence check failed for '{}'", adapter.id());
    }

    let stdout_desc = match cap.stdout_contract {
        crate::providers::capabilities::StdoutContract::Empty => "empty (0 bytes)",
        crate::providers::capabilities::StdoutContract::EmptyJsonObject => "`{}` JSON",
        crate::providers::capabilities::StdoutContract::AllowJsonObject => {
            "`{\"decision\":\"allow\"}` JSON"
        }
        crate::providers::capabilities::StdoutContract::ClineContinueJson => {
            "`{\"cancel\":false}` JSON"
        }
    };

    println!("Synthetic Adapter Test: {} ({})", cap.display_name, cap.provider_id);
    println!("---------------------------------------------------");
    println!("  [OK] Status:           {} (Group {})", cap.status.as_str(), cap.group);
    println!("  [OK] Fixture parsed:   {} -> {}", env.event_type, env.normalized_event_type.as_str());
    println!(
        "  [OK] Tool category:    {}",
        env.tool_category.map(|c| c.as_str()).unwrap_or("none")
    );
    println!("  [OK] Outcome:          {}", env.outcome.as_str());
    println!("  [OK] Privacy guard:    passed (0 leaks, metadata={})", meta_json);
    println!("  [OK] Stdout contract:  {}", stdout_desc);
    println!("  [OK] Malformed JSON:   rejected safely (fail-open ready)");
    println!("  [OK] SQLite roundtrip: passed (in-memory DB)");
    println!("  Note: {}", cap.manual_test_status);
    Ok(())
}

fn cmd_status(paths: &TracepointPaths) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    println!("Tracepoint Status");
    println!("-----------------");
    println!("Home directory:   {}", paths.root_dir.display());
    println!("Config file:      {}", paths.config_file.display());

    if paths.db_file.exists() {
        let db = Database::open(&paths.db_file)?;
        let stats = db.stats()?;
        let db_size = file_size_bytes(&paths.db_file);
        println!(
            "Database:         {} (schema v{}, {})",
            paths.db_file.display(),
            stats.schema_version,
            format_bytes(db_size)
        );
        println!(
            "Stored records:   {} sessions, {} events, {} observations, {} patterns, {} opportunities",
            stats.sessions_count,
            stats.events_count,
            stats.observations_count,
            stats.patterns_count,
            stats.opportunities_count
        );
        match (
            stats.last_event_timestamp,
            stats.last_event_provider,
            stats.last_event_type,
        ) {
            (Some(ts), Some(prov), Some(ev)) => {
                println!("Last event:       {} ({} / {})", ts, prov, ev);
            }
            _ => println!("Last event:       None recorded yet"),
        }
    } else {
        println!(
            "Database:         Not initialized ({}) — run `tracepoint init`",
            paths.db_file.display()
        );
    }

    println!();
    println!("Retention policy:");
    println!("  Raw prompts / responses / tool I/O: Never persisted");
    println!(
        "  Tool & lifecycle event metadata:    {} days",
        config.retention.event_metadata_days
    );
    println!(
        "  Compact observations:               {} days",
        config.retention.observations_days
    );
    println!("  Aggregate patterns:                 Retained");
    println!("  Confirmed opportunities:            Retained until deleted");

    println!();
    println!("Integrations (detected or configured):");
    let registry = ProviderRegistry::new();
    let mut shown = 0usize;
    for adapter in registry.all() {
        let Ok(path) = adapter.default_config_path() else {
            continue;
        };
        let det = adapter.detect();
        let status = adapter.inspect_status(&path);
        if !det.detected
            && !status.config_exists
            && !matches!(adapter.id(), "claude-code" | "gemini-cli")
        {
            continue;
        }
        shown += 1;
        let total = status.installed_events.len() + status.missing_events.len();
        let state = if !status.config_exists {
            "not configured (settings file absent)".to_string()
        } else if !status.valid_config {
            "error (invalid config)".to_string()
        } else if status.installed_events.is_empty() {
            "not installed".to_string()
        } else if status.missing_events.is_empty() {
            format!("installed ({}/{} events)", status.installed_events.len(), total)
        } else {
            format!(
                "partial ({}/{} events)",
                status.installed_events.len(),
                total
            )
        };
        println!(
            "  {:<22} {} [{}]",
            adapter.display_name(),
            state,
            path.display()
        );
    }
    if shown == 0 {
        println!("  None detected yet. Run `tracepoint providers list` to see all supported agents.");
    }

    Ok(())
}

fn cmd_doctor(
    paths: &TracepointPaths,
    claude_config: Option<&Path>,
    gemini_config: Option<&Path>,
) -> Result<()> {
    let report = run_doctor(paths, claude_config, gemini_config);
    println!("Tracepoint Doctor");
    println!("-----------------");
    for check in &report.checks {
        let tag = match check.severity {
            CheckSeverity::Pass => "[OK]  ",
            CheckSeverity::Warn => "[WARN]",
            CheckSeverity::Fail => "[FAIL]",
        };
        println!("{} {:<26} {}", tag, check.name, check.detail);
    }

    if report.has_failures() {
        bail!("Doctor detected one or more failures.");
    }
    Ok(())
}

fn cmd_analyze(paths: &TracepointPaths) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    let mut db = Database::open(&paths.db_file)?;
    let summary = run_full_analysis(&mut db, &config)?;
    println!("Analysis complete.");
    println!("  Observations processed:  {}", summary.observations_upserted);
    println!("  Patterns updated:        {}", summary.patterns_upserted);
    println!("  Opportunities evaluated: {}", summary.opportunities_evaluated);
    Ok(())
}

fn cmd_report(paths: &TracepointPaths, action: ReportAction) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    match action {
        ReportAction::Weekly {
            days,
            output,
            no_save,
        } => {
            if days <= 0 {
                bail!("--days must be a positive integer");
            }
            let mut db = Database::open(&paths.db_file)?;
            let _ = run_full_analysis(&mut db, &config)?;
            let now = Utc::now();
            let markdown = generate_weekly_report(&db, &config, now, days)?;
            if !no_save {
                let saved = save_report(paths, &markdown, now, output.as_deref())?;
                eprintln!("Saved report to {}", saved.display());
            }
            print!("{}", markdown);
            Ok(())
        }
        ReportAction::Latest { regenerate } => {
            if !regenerate {
                if let Some((path, content)) = find_latest_report(paths)? {
                    eprintln!("Showing latest report: {}", path.display());
                    print!("{}", content);
                    return Ok(());
                }
            }
            let mut db = Database::open(&paths.db_file)?;
            let _ = run_full_analysis(&mut db, &config)?;
            let now = Utc::now();
            let markdown = generate_weekly_report(&db, &config, now, 7)?;
            let saved = save_report(paths, &markdown, now, None)?;
            eprintln!("Generated latest report: {}", saved.display());
            print!("{}", markdown);
            Ok(())
        }
    }
}

fn cmd_patterns(
    paths: &TracepointPaths,
    include_noise: bool,
    observation_type: Option<String>,
    no_refresh: bool,
) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    let mut db = Database::open(&paths.db_file)?;
    if !no_refresh {
        let _ = run_full_analysis(&mut db, &config)?;
    }

    let mut patterns = db.list_patterns(include_noise)?;
    if let Some(filter) = observation_type {
        patterns.retain(|p| p.observation_type == filter);
    }

    if patterns.is_empty() {
        println!("No recurring patterns detected yet.");
        return Ok(());
    }

    println!("Detected Patterns ({})", patterns.len());
    println!("---------------------");
    for pat in patterns {
        let noise_tag = if pat.is_noise { " [noise]" } else { "" };
        println!(
            "{} | {} | {} | scope={} | conf={} | basis={}{}",
            pat.id,
            pat.observation_type,
            pat.category,
            pat.scope_classification,
            pat.confidence,
            pat.basis,
            noise_tag
        );
        println!("  Evidence: {}", pat.evidence_summary);
        if let Some(reason) = pat.noise_reason {
            println!("  Noise rationale: {}", reason);
        }
    }

    Ok(())
}

fn cmd_opportunities(paths: &TracepointPaths, args: OpportunitiesArgs) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    let mut db = Database::open(&paths.db_file)?;

    if let Some(OpportunityAction::Adopt { id }) = &args.action {
        return cmd_adopt(&mut db, &config, id);
    }
    if let Some(action) = args.action {
        let (id, new_status) = match action {
            OpportunityAction::Dismiss { id } => (id, OpportunityStatus::Dismissed),
            OpportunityAction::Investigate { id } => (id, OpportunityStatus::Investigating),
            OpportunityAction::Confirm { id } => (id, OpportunityStatus::Confirmed),
            OpportunityAction::Adopt { id } => (id, OpportunityStatus::Adopted),
            OpportunityAction::Reset { id } => (id, OpportunityStatus::Suggested),
        };
        let updated = db.update_opportunity_status(&id, new_status, &Utc::now().to_rfc3339())?;
        if !updated {
            bail!("Opportunity '{}' not found.", id);
        }
        println!(
            "Updated opportunity '{}' status to '{}'.",
            id,
            new_status.as_str()
        );
        return Ok(());
    }

    if !args.no_refresh {
        let _ = run_full_analysis(&mut db, &config)?;
    }

    if let Some(ref status_str) = args.status {
        if OpportunityStatus::parse(status_str).is_none() {
            bail!(
                "Invalid status '{}'. Expected: suggested, investigating, confirmed, adopted, or dismissed.",
                status_str
            );
        }
    }

    let opportunities = list_visible_opportunities(&db, &config.opportunities, args.status.as_deref())?;
    if opportunities.is_empty() {
        println!(
            "No candidate opportunities currently meet thresholds (>= {} observations, >= {} sessions, >= {} days).",
            config.opportunities.min_observations,
            config.opportunities.min_sessions,
            config.opportunities.min_days
        );
        return Ok(());
    }

    println!("Candidate Opportunities ({})", opportunities.len());
    println!("---------------------------");
    for opp in opportunities {
        let ev = &opp.supporting_evidence;
        println!(
            "\n{} [{}] (confidence: {}) — {}",
            opp.id, opp.status, opp.confidence, opp.title
        );
        println!("  Problem:                 {}", ev.recurring_problem);
        if !ev.recommended_tool_proposal.is_empty() {
            let kind = if ev.recommended_tool_kind.is_empty() {
                "tool"
            } else {
                ev.recommended_tool_kind.as_str()
            };
            println!(
                "  Recommended tool ({}): {}",
                kind, ev.recommended_tool_proposal
            );
        }
        if !ev.personal_workflow_benefit.is_empty() {
            println!("  Workflow speedup:        {}", ev.personal_workflow_benefit);
        }
        println!(
            "  Frequency:               {} obs | {} sessions | {} days | {} project(s)",
            ev.observation_count, ev.session_count, ev.day_count, ev.project_count
        );
        println!("  Supporting evidence:     {}", ev.supporting_evidence);
        println!("  Why worth solving:       {}", ev.why_worth_solving);
        println!("  What remains uncertain:  {}", ev.what_remains_uncertain);
        println!("  Why not worth building:  {}", ev.why_not_worth_building);
        println!("  Market demand:           {}", ev.market_demand_notice);
        println!("  Build brief:             tracepoint blueprint {}", opp.id);
    }

    Ok(())
}

fn cmd_adopt(db: &mut Database, config: &AppConfig, id: &str) -> Result<()> {
    let _ = run_full_analysis(db, config)?;
    let Some(opp) = db.get_opportunity(id)? else {
        bail!("Opportunity '{}' not found.", id);
    };
    let Some(workflow) = opp.supporting_evidence.workflow else {
        bail!(
            "Opportunity '{}' does not rest on observed command steps, so its effect cannot be measured. Use `tracepoint opportunities confirm {}` to keep it.",
            id,
            id
        );
    };
    let traces = mining::build_traces(&db.list_sessions(None)?, &db.list_events(None)?);
    let adoption = AdoptionRecord {
        opportunity_id: id.to_string(),
        skill_name: skill_name_for(id),
        baseline: mining::baseline_runs(&traces, &workflow.actions),
        actions: workflow.actions,
        adopted_at: Utc::now().to_rfc3339(),
    };
    let is_new = db.insert_adoption(&adoption)?;
    db.update_opportunity_status(id, OpportunityStatus::Adopted, &Utc::now().to_rfc3339())?;
    if is_new {
        println!(
            "Adopted '{}' with a baseline of {} run(s).",
            id,
            adoption.baseline.len()
        );
    } else {
        println!("'{}' was adopted before; its original baseline is kept.", id);
    }
    println!("Name the skill exactly `{}`, then check `tracepoint impact` after a week or two.", adoption.skill_name);
    Ok(())
}

fn cmd_impact(paths: &TracepointPaths, id: Option<&str>) -> Result<()> {
    let db = Database::open(&paths.db_file)?;
    let mut adoptions = db.list_adoptions()?;
    adoptions.retain(|a| id.is_none_or(|id| a.opportunity_id == id));
    if adoptions.is_empty() {
        println!("Nothing adopted yet. Pick one with `tracepoint opportunities`, then run `tracepoint opportunities adopt <id>`.");
        return Ok(());
    }
    let traces = mining::build_traces(&db.list_sessions(None)?, &db.list_events(None)?);
    for adoption in adoptions {
        let adopted_at = chrono::DateTime::parse_from_rfc3339(&adoption.adopted_at)?.timestamp();
        let impact = mining::measure_impact(
            &traces,
            &adoption.actions,
            &adoption.skill_name,
            adopted_at,
            &adoption.baseline,
        );
        println!("{} ({})", adoption.skill_name, adoption.actions.join(" → "));
        println!("  Verdict: {}", impact.verdict.as_str());
        for (label, side) in [("With skill", &impact.loaded), ("Without", &impact.without)] {
            if side.runs == 0 {
                println!("  {:<11} no runs", label);
                continue;
            }
            println!(
                "  {:<11} {} run(s) | median {} steps, {} steps before starting, {:.1} min elapsed | {:.2} failed steps per run",
                label, side.runs, side.span, side.discovery, side.seconds / 60.0, side.failures
            );
        }
        println!("  Since adoption, {} run(s) did not load the skill.", impact.not_loaded);
        if !impact.compares_with_before {
            println!("  Few runs predate adoption, so \"without\" includes later runs that skipped the skill; those tend to be easier.");
        }
        if impact.verdict == mining::Verdict::Insufficient {
            println!("  Each side needs at least {} runs.", mining::MIN_RUNS);
        }
        println!();
    }
    println!("This compares observed runs; other changes in the same period can also explain a difference. Elapsed time includes waiting for you. Runs since adoption cover only events still retained.");
    Ok(())
}

fn cmd_blueprint(paths: &TracepointPaths, id: &str, output: Option<&Path>) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    let mut db = Database::open(&paths.db_file)?;
    let _ = run_full_analysis(&mut db, &config)?;
    let Some(opp) = db.get_opportunity(id)? else {
        bail!(
            "Opportunity '{}' not found. Run `tracepoint opportunities` to list available IDs.",
            id
        );
    };
    let md = render_tool_blueprint(&opp);
    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        fs::write(out_path, &md)
            .with_context(|| format!("Failed to write blueprint to {}", out_path.display()))?;
        eprintln!("Saved tool blueprint to {}", out_path.display());
    }
    print!("{}", md);
    Ok(())
}

fn cmd_data(paths: &TracepointPaths, action: DataAction) -> Result<()> {
    match action {
        DataAction::Location => {
            println!("Tracepoint Local Data Locations");
            println!("-------------------------------");
            println!("Home directory: {}", paths.root_dir.display());
            println!("Config file:    {}", paths.config_file.display());
            println!("SQLite DB:      {}", paths.db_file.display());
            println!("Reports dir:    {}", paths.reports_dir.display());
            println!("Backups dir:    {}", paths.backups_dir.display());
            Ok(())
        }
        DataAction::Stats => {
            if !paths.db_file.exists() {
                println!(
                    "Database not initialized yet ({}). Run `tracepoint init`.",
                    paths.db_file.display()
                );
                return Ok(());
            }
            let db = Database::open(&paths.db_file)?;
            let stats = db.stats()?;
            let events = db.list_events(None)?;
            let mut by_provider: std::collections::BTreeMap<String, usize> =
                std::collections::BTreeMap::new();
            for ev in &events {
                *by_provider.entry(ev.provider.clone()).or_default() += 1;
            }
            println!("Tracepoint Local Data Stats");
            println!("---------------------------");
            println!(
                "Database file: {} ({}, schema v{})",
                paths.db_file.display(),
                format_bytes(file_size_bytes(&paths.db_file)),
                stats.schema_version
            );
            println!("Sessions:      {}", stats.sessions_count);
            println!("Events:        {}", stats.events_count);
            println!("Observations:  {}", stats.observations_count);
            println!("Patterns:      {}", stats.patterns_count);
            println!("Opportunities: {}", stats.opportunities_count);
            if !by_provider.is_empty() {
                println!("By provider:");
                for (prov, cnt) in by_provider {
                    println!("  - {:<14} {} event(s)", prov, cnt);
                }
            }
            Ok(())
        }
        DataAction::Export { output } => {
            let config = AppConfig::load_or_default(paths)?;
            let mut db = Database::open(&paths.db_file)?;
            let _ = run_full_analysis(&mut db, &config)?;
            let stats = db.stats()?;
            let patterns = db.list_patterns(false)?;
            let opportunities = db.list_opportunities(None)?;

            let payload = serde_json::json!({
                "export_version": 1,
                "exported_at": Utc::now().to_rfc3339(),
                "privacy_notice": "Contains only sanitized aggregate patterns and tool/opportunity summaries. Zero raw prompts, responses, source code, or file paths.",
                "stats": {
                    "schema_version": stats.schema_version,
                    "sessions": stats.sessions_count,
                    "events": stats.events_count,
                    "observations": stats.observations_count,
                    "patterns": stats.patterns_count,
                    "opportunities": stats.opportunities_count,
                },
                "patterns": patterns,
                "opportunities": opportunities,
            });
            let json_text = format!("{}\n", serde_json::to_string_pretty(&payload)?);
            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        fs::create_dir_all(parent)?;
                    }
                }
                fs::write(&out_path, &json_text)
                    .with_context(|| format!("Failed to write export to {}", out_path.display()))?;
                println!("Exported sanitized summary JSON to {}", out_path.display());
            } else {
                print!("{}", json_text);
            }
            Ok(())
        }
        DataAction::Delete {
            confirm_delete_all_data,
        } => cmd_purge(paths, confirm_delete_all_data),
    }
}

fn cmd_cleanup(paths: &TracepointPaths, dry_run: bool) -> Result<()> {
    let config = AppConfig::load_or_default(paths)?;
    let mut db = Database::open(&paths.db_file)
        .with_context(|| format!("Failed to open database at {}", paths.db_file.display()))?;
    let report = run_cleanup(&mut db, &config.retention, Utc::now(), dry_run)?;
    let prefix = if dry_run { "[dry-run] " } else { "" };
    println!("{}Tracepoint Retention Cleanup", prefix);
    println!(
        "  Events cutoff ({}d):       {}",
        config.retention.event_metadata_days, report.events_cutoff
    );
    println!(
        "  Observations cutoff ({}d): {}",
        config.retention.observations_days, report.observations_cutoff
    );
    println!("  Events removed:            {}", report.events_removed);
    println!("  Observations removed:      {}", report.observations_removed);
    println!(
        "  Orphaned sessions removed: {}",
        report.orphaned_sessions_removed
    );
    println!("  Aggregate patterns kept:   {}", report.patterns_retained);
    println!("  Opportunities kept:        {}", report.opportunities_retained);
    Ok(())
}

fn cmd_purge(paths: &TracepointPaths, confirmed: bool) -> Result<()> {
    if !confirmed {
        bail!(
            "Refusing to delete local data without explicit confirmation. Re-run with `--confirm-delete-all-data`."
        );
    }
    let removed = purge_local_data(paths)?;
    if removed.is_empty() {
        println!("No local Tracepoint data files found to remove.");
    } else {
        println!("Permanently deleted local Tracepoint data:");
        for item in removed {
            println!("  - {}", item);
        }
    }
    Ok(())
}

fn file_size_bytes(path: &Path) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

fn format_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{} B", bytes)
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KiB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MiB", bytes as f64 / (1024.0 * 1024.0))
    }
}
