//! Backward-compatible setup facade delegating to the provider registry.

use anyhow::Result;
use std::path::{Path, PathBuf};

use crate::config::TracepointPaths;
use crate::database::models::ProviderKind;
use crate::providers::claude::ClaudeCodeAdapter;
use crate::providers::gemini::GeminiCliAdapter;
use crate::providers::traits::{ProviderAdapter, ProviderInstallStatus, SetupReport};

pub use crate::providers::common::{resolve_binary_path, MANAGED_FLAG};

fn adapter_for_kind(provider: ProviderKind) -> &'static dyn ProviderAdapter {
    match provider {
        ProviderKind::Claude => &ClaudeCodeAdapter,
        ProviderKind::Gemini => &GeminiCliAdapter,
    }
}

pub fn default_provider_config_path(provider: ProviderKind) -> Result<PathBuf> {
    adapter_for_kind(provider).default_config_path()
}

pub fn install_provider_hooks(
    paths: &TracepointPaths,
    provider: ProviderKind,
    config_path: &Path,
    binary_path: &Path,
    dry_run: bool,
) -> Result<SetupReport> {
    adapter_for_kind(provider).install(paths, config_path, binary_path, dry_run)
}

pub fn uninstall_provider_hooks(
    paths: &TracepointPaths,
    provider: ProviderKind,
    config_path: &Path,
    dry_run: bool,
) -> Result<SetupReport> {
    adapter_for_kind(provider).uninstall(paths, config_path, dry_run)
}

pub fn inspect_provider_status(provider: ProviderKind, config_path: &Path) -> ProviderInstallStatus {
    adapter_for_kind(provider).inspect_status(config_path)
}
