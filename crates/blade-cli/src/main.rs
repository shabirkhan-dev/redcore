use std::fs::File;
use std::io::{self, Read};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use blade_core::contracts::{
    BLADEFILE_V1, LAB_SPEC_V1, MAX_BLADEFILE_BYTES, MAX_LAB_SPEC_BYTES,
    ValidationOutcome, decode_json, validate_bladefile_v1, validate_lab_spec_v1,
};
use blade_core::doctor::{CheckStatus, DoctorReport, inspect_host};
use clap::{Parser, Subcommand, ValueEnum};
use serde_json::json;

const EXIT_INVALID: u8 = 1;
const EXIT_INPUT: u8 = 3;
const EXIT_ENGINE: u8 = 4;

#[derive(Debug, Parser)]
#[command(
    name = "blade",
    version = blade_core::VERSION,
    about = "Standalone, evidence-first Blade controller",
    long_about = None
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Print the Blade version.
    Version,
    /// Probe this host without installing or configuring prerequisites.
    Doctor {
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
    /// Work with reproducible Blade environment definitions.
    Build {
        #[command(subcommand)]
        command: BuildCommand,
    },
    /// Work with disposable lab definitions.
    Lab {
        #[command(subcommand)]
        command: LabCommand,
    },
}

#[derive(Debug, Subcommand)]
enum BuildCommand {
    /// Validate a Bladefile without downloading or building artifacts.
    Validate {
        /// Bladefile path, or '-' for standard input.
        path: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
}

#[derive(Debug, Subcommand)]
enum LabCommand {
    /// Validate a LabSpec without creating containers or networks.
    Validate {
        /// LabSpec path, or '-' for standard input.
        path: String,
        #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
        output: OutputFormat,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, ValueEnum)]
enum OutputFormat {
    Text,
    Json,
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Version => {
            println!("blade {}", blade_core::VERSION);
            ExitCode::SUCCESS
        }
        Command::Doctor { output } => render_doctor(inspect_host(), output),
        Command::Build {
            command: BuildCommand::Validate { path, output },
        } => validate_bladefile(&path, output),
        Command::Lab {
            command: LabCommand::Validate { path, output },
        } => validate_lab_spec(&path, output),
    }
}

fn validate_bladefile(path: &str, output: OutputFormat) -> ExitCode {
    let document = match read_document(path, MAX_BLADEFILE_BYTES) {
        Ok(bytes) => match decode_json(&bytes, MAX_BLADEFILE_BYTES) {
            Ok(document) => document,
            Err(error) => return render_input_error(BLADEFILE_V1, error.to_string(), output),
        },
        Err(error) => return render_input_error(BLADEFILE_V1, error, output),
    };
    match validate_bladefile_v1(&document) {
        Ok(result) => render_validation(BLADEFILE_V1, result, output),
        Err(error) => render_engine_error(BLADEFILE_V1, error, output),
    }
}

fn validate_lab_spec(path: &str, output: OutputFormat) -> ExitCode {
    let document = match read_document(path, MAX_LAB_SPEC_BYTES) {
        Ok(bytes) => match decode_json(&bytes, MAX_LAB_SPEC_BYTES) {
            Ok(document) => document,
            Err(error) => return render_input_error(LAB_SPEC_V1, error.to_string(), output),
        },
        Err(error) => return render_input_error(LAB_SPEC_V1, error, output),
    };
    match validate_lab_spec_v1(&document, now_unix_ms()) {
        Ok(result) => render_validation(LAB_SPEC_V1, result, output),
        Err(error) => render_engine_error(LAB_SPEC_V1, error, output),
    }
}

fn read_document(path: &str, maximum_bytes: usize) -> Result<Vec<u8>, String> {
    if path == "-" {
        read_limited(io::stdin().lock(), maximum_bytes)
            .map_err(|error| format!("could not read standard input: {error}"))
    } else {
        let file = File::open(PathBuf::from(path))
            .map_err(|error| format!("could not open '{path}': {error}"))?;
        read_limited(file, maximum_bytes)
            .map_err(|error| format!("could not read '{path}': {error}"))
    }
}

fn read_limited(mut reader: impl Read, maximum_bytes: usize) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    reader
        .by_ref()
        .take(maximum_bytes as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| error.to_string())?;
    if bytes.len() > maximum_bytes {
        return Err(format!("input exceeds the {maximum_bytes}-byte limit"));
    }
    Ok(bytes)
}

fn render_validation<T>(
    contract: &str,
    result: ValidationOutcome<T>,
    output: OutputFormat,
) -> ExitCode {
    match result {
        ValidationOutcome::Valid(validated) => {
            match output {
                OutputFormat::Text => {
                    println!("VALID {contract}");
                    println!("digest {}", validated.digest);
                }
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": true,
                        "contract": contract,
                        "digest": validated.digest,
                        "issues": [],
                    }))
                    .expect("validation report is serializable")
                ),
            }
            ExitCode::SUCCESS
        }
        ValidationOutcome::Invalid(issues) => {
            match output {
                OutputFormat::Text => {
                    eprintln!("INVALID {contract}");
                    for issue in &issues {
                        eprintln!("{} [{}] {}", issue.path, issue.keyword, issue.message);
                    }
                }
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "valid": false,
                        "contract": contract,
                        "issues": issues,
                    }))
                    .expect("validation report is serializable")
                ),
            }
            ExitCode::from(EXIT_INVALID)
        }
    }
}

fn render_input_error(contract: &str, message: String, output: OutputFormat) -> ExitCode {
    match output {
        OutputFormat::Text => eprintln!("INPUT ERROR {contract}: {message}"),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": false,
                "contract": contract,
                "inputError": message,
            }))
            .expect("input error is serializable")
        ),
    }
    ExitCode::from(EXIT_INPUT)
}

fn render_engine_error(contract: &str, message: String, output: OutputFormat) -> ExitCode {
    match output {
        OutputFormat::Text => eprintln!("ENGINE ERROR {contract}: {message}"),
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "valid": false,
                "contract": contract,
                "engineError": message,
            }))
            .expect("engine error is serializable")
        ),
    }
    ExitCode::from(EXIT_ENGINE)
}

fn render_doctor(report: DoctorReport, output: OutputFormat) -> ExitCode {
    match output {
        OutputFormat::Json => println!(
            "{}",
            serde_json::to_string_pretty(&report).expect("doctor report is serializable")
        ),
        OutputFormat::Text => {
            println!("Blade {} doctor", report.blade_version);
            println!("host: {} {}", report.host_os, report.host_architecture);
            println!(
                "validation: {}",
                if report.validation_ready {
                    "ready"
                } else {
                    "not ready"
                }
            );
            println!(
                "podman prerequisites: {}",
                if report.podman_prerequisites_detected {
                    "detected"
                } else {
                    "not detected"
                }
            );
            for check in &report.checks {
                println!(
                    "[{}] {}: {}",
                    status_label(&check.status),
                    check.name,
                    check.detail
                );
            }
            println!("next: {}", report.guidance);
        }
    }
    if report.podman_prerequisites_detected {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_INVALID)
    }
}

fn status_label(status: &CheckStatus) -> &'static str {
    match status {
        CheckStatus::Ready => "ready",
        CheckStatus::Unavailable => "missing",
        CheckStatus::Unsupported => "unsupported",
        CheckStatus::Error => "error",
    }
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(i64::MIN)
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }
}
