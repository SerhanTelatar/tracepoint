//! Local configuration management for Tracepoint.
//!
//! Configuration lives in `~/.tracepoint` by default (or `$TRACEPOINT_HOME`
//! when set). Stores retention policies, opportunity thresholds, and a
//! locally generated non-exported salt used to hash project and session IDs.

use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub const DEFAULT_EVENT_RETENTION_DAYS: u32 = 30;
pub const DEFAULT_OBSERVATION_RETENTION_DAYS: u32 = 90;
pub const DEFAULT_MIN_OBSERVATIONS: usize = 5;
pub const DEFAULT_MIN_SESSIONS: usize = 3;
pub const DEFAULT_MIN_DAYS: usize = 2;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default = "generate_local_salt")]
    pub local_salt: String,
    #[serde(default)]
    pub retention: RetentionConfig,
    #[serde(default)]
    pub opportunities: OpportunityThresholdConfig,
    #[serde(default)]
    pub analysis: AnalysisConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetentionConfig {
    /// Retention for tool & lifecycle event metadata in days (default: 30).
    #[serde(default = "default_event_retention_days")]
    pub event_metadata_days: u32,
    /// Retention for compact analytical observations in days (default: 90).
    #[serde(default = "default_observation_retention_days")]
    pub observations_days: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OpportunityThresholdConfig {
    /// Minimum relevant observations before proposing an opportunity (default: 5).
    #[serde(default = "default_min_observations")]
    pub min_observations: usize,
    /// Minimum distinct sessions required (default: 3).
    #[serde(default = "default_min_sessions")]
    pub min_sessions: usize,
    /// Minimum separate calendar days required (default: 2).
    #[serde(default = "default_min_days")]
    pub min_days: usize,
    /// Additional observation growth ratio required before a dismissed opportunity can resurface.
    #[serde(default = "default_resurface_growth_ratio")]
    pub dismissed_resurface_growth_ratio: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnalysisConfig {
    /// Time window in seconds for clustering retry loops inside a session.
    #[serde(default = "default_retry_window_secs")]
    pub retry_window_seconds: i64,
    /// Minimum rapid same-tool or failure-followed retries to flag a retry loop.
    #[serde(default = "default_retry_min_attempts")]
    pub retry_min_attempts: usize,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: default_version(),
            local_salt: generate_local_salt(),
            retention: RetentionConfig::default(),
            opportunities: OpportunityThresholdConfig::default(),
            analysis: AnalysisConfig::default(),
        }
    }
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            event_metadata_days: DEFAULT_EVENT_RETENTION_DAYS,
            observations_days: DEFAULT_OBSERVATION_RETENTION_DAYS,
        }
    }
}

impl Default for OpportunityThresholdConfig {
    fn default() -> Self {
        Self {
            min_observations: DEFAULT_MIN_OBSERVATIONS,
            min_sessions: DEFAULT_MIN_SESSIONS,
            min_days: DEFAULT_MIN_DAYS,
            dismissed_resurface_growth_ratio: default_resurface_growth_ratio(),
        }
    }
}

impl Default for AnalysisConfig {
    fn default() -> Self {
        Self {
            retry_window_seconds: default_retry_window_secs(),
            retry_min_attempts: default_retry_min_attempts(),
        }
    }
}

fn default_version() -> u32 {
    1
}
fn default_event_retention_days() -> u32 {
    DEFAULT_EVENT_RETENTION_DAYS
}
fn default_observation_retention_days() -> u32 {
    DEFAULT_OBSERVATION_RETENTION_DAYS
}
fn default_min_observations() -> usize {
    DEFAULT_MIN_OBSERVATIONS
}
fn default_min_sessions() -> usize {
    DEFAULT_MIN_SESSIONS
}
fn default_min_days() -> usize {
    DEFAULT_MIN_DAYS
}
fn default_resurface_growth_ratio() -> f64 {
    0.5
}
fn default_retry_window_secs() -> i64 {
    300
}
fn default_retry_min_attempts() -> usize {
    3
}

/// Generates a local salt without external RNG dependencies using high-resolution
/// time, PID, and stack address entropy hashed with SHA-256.
pub fn generate_local_salt() -> String {
    let mut hasher = Sha256::new();
    let now = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let pid = std::process::id();
    let addr = &now as *const i64 as usize;
    hasher.update(now.to_le_bytes());
    hasher.update(pid.to_le_bytes());
    hasher.update(addr.to_le_bytes());
    let digest = hasher.finalize();
    hex_encode(&digest[..16])
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{:02x}", b);
    }
    out
}

/// Resolved filesystem layout for a Tracepoint installation.
#[derive(Debug, Clone)]
pub struct TracepointPaths {
    pub root_dir: PathBuf,
    pub config_file: PathBuf,
    pub db_file: PathBuf,
    pub reports_dir: PathBuf,
    pub backups_dir: PathBuf,
}

impl TracepointPaths {
    pub fn resolve() -> Result<Self> {
        let root_dir = if let Some(custom) = std::env::var_os("TRACEPOINT_HOME") {
            PathBuf::from(custom)
        } else {
            let home = dirs::home_dir()
                .context("Unable to determine user home directory; set TRACEPOINT_HOME")?;
            home.join(".tracepoint")
        };
        Ok(Self::from_root(root_dir))
    }

    pub fn from_root(root_dir: PathBuf) -> Self {
        let db_file = if let Some(custom_db) = std::env::var_os("TRACEPOINT_DB") {
            PathBuf::from(custom_db)
        } else {
            root_dir.join("tracepoint.db")
        };
        Self {
            config_file: root_dir.join("config.toml"),
            db_file,
            reports_dir: root_dir.join("reports"),
            backups_dir: root_dir.join("backups"),
            root_dir,
        }
    }

    pub fn from_root_isolated(root_dir: PathBuf) -> Self {
        Self {
            config_file: root_dir.join("config.toml"),
            db_file: root_dir.join("tracepoint.db"),
            reports_dir: root_dir.join("reports"),
            backups_dir: root_dir.join("backups"),
            root_dir,
        }
    }

    pub fn ensure_dirs(&self) -> Result<()> {
        fs::create_dir_all(&self.root_dir)
            .with_context(|| format!("Failed to create {}", self.root_dir.display()))?;
        fs::create_dir_all(&self.reports_dir)
            .with_context(|| format!("Failed to create {}", self.reports_dir.display()))?;
        fs::create_dir_all(&self.backups_dir)
            .with_context(|| format!("Failed to create {}", self.backups_dir.display()))?;
        restrict_dir_permissions(&self.root_dir);
        Ok(())
    }
}

#[cfg(unix)]
fn restrict_dir_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir_permissions(_path: &Path) {}

#[cfg(unix)]
pub fn restrict_file_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
pub fn restrict_file_permissions(_path: &Path) {}

impl AppConfig {
    pub fn load_or_default(paths: &TracepointPaths) -> Result<Self> {
        if !paths.config_file.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&paths.config_file)
            .with_context(|| format!("Failed to read {}", paths.config_file.display()))?;
        let cfg: AppConfig = toml::from_str(&raw)
            .with_context(|| format!("Failed to parse {}", paths.config_file.display()))?;
        Ok(cfg)
    }

    pub fn save(&self, paths: &TracepointPaths) -> Result<()> {
        paths.ensure_dirs()?;
        let serialized = toml::to_string_pretty(self).context("Failed to serialize config.toml")?;
        fs::write(&paths.config_file, serialized)
            .with_context(|| format!("Failed to write {}", paths.config_file.display()))?;
        restrict_file_permissions(&paths.config_file);
        Ok(())
    }
}
