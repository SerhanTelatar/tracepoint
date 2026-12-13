//! Versioned provider adapter interface (`ProviderAdapter`).
//!
//! Every supported coding agent implements this trait independently without
//! forcing uniform configuration formats or identical event schemas.

use anyhow::Result;
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::ingestion::envelope::EventEnvelope;
use crate::providers::capabilities::ProviderCapabilities;

pub const PROVIDER_ADAPTER_API_VERSION: u32 = 2;

#[derive(Debug, Clone)]
pub struct DetectionResult {
    pub provider_id: &'static str,
    pub detected: bool,
    pub detected_version: Option<String>,
    pub detected_surface: Option<String>,
    pub evidence: String,
    pub config_path: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct InstallPlan {
    pub provider_id: String,
    pub display_name: String,
    pub target_path: PathBuf,
    pub action_summary: String,
    pub events_to_configure: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SetupReport {
    pub provider_id: String,
    pub display_name: String,
    pub config_path: PathBuf,
    pub dry_run: bool,
    pub backup_path: Option<PathBuf>,
    pub added_events: Vec<String>,
    pub already_installed_events: Vec<String>,
    pub removed_events: Vec<String>,
    pub warnings: Vec<String>,
    pub modified: bool,
}

#[derive(Debug, Clone)]
pub struct ProviderInstallStatus {
    pub provider_id: String,
    pub display_name: String,
    pub config_path: PathBuf,
    pub config_exists: bool,
    pub valid_config: bool,
    pub installed_events: Vec<String>,
    pub missing_events: Vec<String>,
    pub referenced_binaries: Vec<String>,
    pub warnings: Vec<String>,
}

/// Core versioned trait implemented by every coding-agent adapter.
pub trait ProviderAdapter: Send + Sync {
    fn id(&self) -> &'static str;

    fn aliases(&self) -> &'static [&'static str] {
        &[]
    }

    fn display_name(&self) -> &'static str {
        self.capabilities().display_name
    }

    fn schema_version(&self) -> u32 {
        PROVIDER_ADAPTER_API_VERSION
    }

    fn capabilities(&self) -> ProviderCapabilities;

    /// Detects whether this provider appears to be installed locally (binary or config dir).
    fn detect(&self) -> DetectionResult;

    /// Default user-level configuration file or directory for this provider.
    fn default_config_path(&self) -> Result<PathBuf>;

    /// Inspects current hook/plugin installation status without modifying disk.
    fn inspect_status(&self, config_path: &Path) -> ProviderInstallStatus;

    /// Produces a preview plan describing what installation will change.
    fn plan_install(&self, config_path: &Path, binary_path: &Path) -> Result<InstallPlan>;

    /// Installs Tracepoint-managed hooks/plugins safely (backup-first, idempotent).
    fn install(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        binary_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport>;

    /// Removes ONLY Tracepoint-managed hooks/plugins while preserving user config.
    fn uninstall(
        &self,
        paths: &TracepointPaths,
        config_path: &Path,
        dry_run: bool,
    ) -> Result<SetupReport>;

    /// Parses and normalizes a raw hook/plugin JSON payload into a privacy-safe `EventEnvelope`.
    fn parse_event(
        &self,
        raw_json: &str,
        event_hint: Option<&str>,
        salt: &str,
    ) -> Result<EventEnvelope>;

    /// Returns a verified synthetic `(event_name, json_payload)` pair for `tracepoint test <provider>`.
    fn synthetic_test_fixture(&self) -> (&'static str, &'static str);
}
