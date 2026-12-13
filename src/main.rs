//! Tracepoint CLI entry point with provider-aware fail-open handling.

use clap::Parser;
use std::io::{self, Write};
use std::process::ExitCode;

use tracepoint::cli::{execute, Cli, Commands};
use tracepoint::providers::registry::ProviderRegistry;

fn emit_provider_fail_open_stdout(provider_name: &str) {
    let registry = ProviderRegistry::new();
    if let Some(adapter) = registry.find(provider_name) {
        let bytes = adapter.capabilities().stdout_contract.response_bytes();
        if !bytes.is_empty() {
            let mut stdout = io::stdout().lock();
            let _ = stdout.write_all(bytes);
            let _ = stdout.flush();
        }
    }
}

fn main() -> ExitCode {
    let is_ingest = std::env::args().nth(1).as_deref() == Some("ingest");

    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            if is_ingest {
                eprintln!("tracepoint ingest parse warning: {}", err);
                if let Some(prov) = std::env::args().nth(2) {
                    emit_provider_fail_open_stdout(&prov);
                }
                return ExitCode::SUCCESS;
            }
            let _ = err.print();
            return ExitCode::from(err.exit_code() as u8);
        }
    };

    let ingest_provider = match &cli.command {
        Commands::Ingest { provider, .. } => Some(provider.clone()),
        _ => None,
    };

    match execute(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            if let Some(prov) = ingest_provider {
                eprintln!("tracepoint ingest fail-open error: {:#}", err);
                emit_provider_fail_open_stdout(&prov);
                return ExitCode::SUCCESS;
            }
            eprintln!("Error: {:#}", err);
            ExitCode::FAILURE
        }
    }
}
