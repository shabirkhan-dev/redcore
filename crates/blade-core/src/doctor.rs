use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::VERSION;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    Ready,
    Unavailable,
    Unsupported,
    Error,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DoctorReport {
    pub blade_version: String,
    pub host_os: String,
    pub host_architecture: String,
    pub validation_ready: bool,
    pub podman_prerequisites_detected: bool,
    pub checks: Vec<DoctorCheck>,
    pub guidance: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CommandProbe {
    Available(String),
    Missing,
    Failed(String),
    TimedOut,
}

pub trait DoctorProbe {
    fn host_os(&self) -> &str;
    fn host_architecture(&self) -> &str;
    fn command(&self, program: &str, arguments: &[&str]) -> CommandProbe;
    fn path_exists(&self, path: &Path) -> bool;
}

pub struct SystemDoctorProbe;

impl DoctorProbe for SystemDoctorProbe {
    fn host_os(&self) -> &str {
        std::env::consts::OS
    }

    fn host_architecture(&self) -> &str {
        std::env::consts::ARCH
    }

    fn command(&self, program: &str, arguments: &[&str]) -> CommandProbe {
        run_command(program, arguments, PROBE_TIMEOUT)
    }

    fn path_exists(&self, path: &Path) -> bool {
        path.exists()
    }
}

pub fn inspect_host() -> DoctorReport {
    create_doctor_report(&SystemDoctorProbe)
}

pub fn create_doctor_report(probe: &impl DoctorProbe) -> DoctorReport {
    let host_os = probe.host_os().to_owned();
    let host_architecture = probe.host_architecture().to_owned();
    let supported_execution_host = host_os == "linux" && host_architecture == "x86_64";
    let podman = probe.command("podman", &["--version"]);
    let podman_ready = matches!(podman, CommandProbe::Available(_));
    let rootless = if podman_ready && host_os == "linux" {
        probe.command("podman", &["info", "--format", "{{.Host.Security.Rootless}}"])
    } else {
        CommandProbe::Missing
    };
    let rootless_ready = matches!(&rootless, CommandProbe::Available(value) if value.trim() == "true");
    let cgroups_v2 = host_os == "linux"
        && probe.path_exists(Path::new("/sys/fs/cgroup/cgroup.controllers"));
    let wsl = if host_os == "windows" {
        Some(probe.command("wsl.exe", &["--status"]))
    } else {
        None
    };

    let mut checks = vec![
        DoctorCheck {
            name: "validation".to_owned(),
            status: CheckStatus::Ready,
            detail: "local contract validation is available".to_owned(),
        },
        execution_platform_check(&host_os, &host_architecture),
        command_check("podman", &podman),
    ];
    checks.push(if host_os == "linux" {
        command_check_with_expectation("rootless-podman", &rootless, "true")
    } else {
        DoctorCheck {
            name: "rootless-podman".to_owned(),
            status: CheckStatus::Unsupported,
            detail: "execution requires Blade inside a Linux host or managed Linux VM"
                .to_owned(),
        }
    });
    checks.push(if host_os == "linux" {
        DoctorCheck {
            name: "cgroups-v2-present".to_owned(),
            status: if cgroups_v2 {
                CheckStatus::Ready
            } else {
                CheckStatus::Unavailable
            },
            detail: if cgroups_v2 {
                "cgroups v2 controllers are present".to_owned()
            } else {
                "cgroups v2 controllers were not found".to_owned()
            },
        }
    } else {
        DoctorCheck {
            name: "cgroups-v2-present".to_owned(),
            status: CheckStatus::Unsupported,
            detail: "cgroups v2 is checked inside the Linux execution host".to_owned(),
        }
    });
    if let Some(wsl) = &wsl {
        checks.push(command_check("wsl", wsl));
    }

    let podman_prerequisites_detected =
        supported_execution_host && podman_ready && rootless_ready && cgroups_v2;
    DoctorReport {
        blade_version: VERSION.to_owned(),
        host_os: host_os.clone(),
        host_architecture: host_architecture.clone(),
        validation_ready: true,
        podman_prerequisites_detected,
        checks,
        guidance: guidance(
            &host_os,
            &host_architecture,
            podman_prerequisites_detected,
        ),
    }
}

fn execution_platform_check(host_os: &str, host_architecture: &str) -> DoctorCheck {
    let supported = host_os == "linux" && host_architecture == "x86_64";
    DoctorCheck {
        name: "execution-platform".to_owned(),
        status: if supported {
            CheckStatus::Ready
        } else {
            CheckStatus::Unsupported
        },
        detail: if supported {
            "Linux x86_64 is supported by the current contract".to_owned()
        } else {
            format!(
                "{host_os} {host_architecture} can be a Blade client; execution currently requires Linux x86_64"
            )
        },
    }
}

fn command_check(name: &str, probe: &CommandProbe) -> DoctorCheck {
    match probe {
        CommandProbe::Available(detail) => DoctorCheck {
            name: name.to_owned(),
            status: CheckStatus::Ready,
            detail: detail.clone(),
        },
        CommandProbe::Missing => DoctorCheck {
            name: name.to_owned(),
            status: CheckStatus::Unavailable,
            detail: format!("{name} was not found"),
        },
        CommandProbe::Failed(detail) => DoctorCheck {
            name: name.to_owned(),
            status: CheckStatus::Error,
            detail: detail.clone(),
        },
        CommandProbe::TimedOut => DoctorCheck {
            name: name.to_owned(),
            status: CheckStatus::Error,
            detail: format!("{name} probe timed out"),
        },
    }
}

fn command_check_with_expectation(
    name: &str,
    probe: &CommandProbe,
    expected: &str,
) -> DoctorCheck {
    let mut check = command_check(name, probe);
    if matches!(probe, CommandProbe::Available(value) if value.trim() != expected) {
        check.status = CheckStatus::Unavailable;
        check.detail = "Podman is available but is not running rootless".to_owned();
    }
    check
}

fn guidance(
    host_os: &str,
    host_architecture: &str,
    podman_prerequisites_detected: bool,
) -> String {
    if podman_prerequisites_detected {
        return "baseline Podman prerequisites were detected; the runtime is not implemented yet"
            .to_owned();
    }
    match host_os {
        "windows" => {
            "validation works here; lab execution will run inside WSL2 or a managed Linux VM"
                .to_owned()
        }
        "macos" => {
            "validation works here; lab execution will run inside a managed Linux VM"
                .to_owned()
        }
        "linux" if host_architecture == "x86_64" => {
            "install and configure rootless Podman with cgroups v2 before runtime work"
                .to_owned()
        }
        "linux" => "the current execution contract requires a Linux x86_64 host".to_owned(),
        _ => "validation works, but this host is not a supported execution platform".to_owned(),
    }
}

fn run_command(program: &str, arguments: &[&str], timeout: Duration) -> CommandProbe {
    let child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return CommandProbe::Missing;
        }
        Err(error) => return CommandProbe::Failed(error.to_string()),
    };

    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(25)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return CommandProbe::TimedOut;
            }
            Err(error) => return CommandProbe::Failed(error.to_string()),
        }
    }

    match child.wait_with_output() {
        Ok(output) => {
            let stdout = sanitize_output(&output.stdout);
            let stderr = sanitize_output(&output.stderr);
            if output.status.success() {
                CommandProbe::Available(if stdout.is_empty() { stderr } else { stdout })
            } else {
                CommandProbe::Failed(if stderr.is_empty() { stdout } else { stderr })
            }
        }
        Err(error) => CommandProbe::Failed(error.to_string()),
    }
}

fn sanitize_output(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes)
        .replace('\0', "")
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    struct FakeProbe {
        os: &'static str,
        architecture: &'static str,
        podman: CommandProbe,
        rootless: CommandProbe,
        wsl: CommandProbe,
        cgroups_v2: bool,
    }

    impl DoctorProbe for FakeProbe {
        fn host_os(&self) -> &str {
            self.os
        }

        fn host_architecture(&self) -> &str {
            self.architecture
        }

        fn command(&self, program: &str, arguments: &[&str]) -> CommandProbe {
            match (program, arguments.first().copied()) {
                ("podman", Some("--version")) => self.podman.clone(),
                ("podman", Some("info")) => self.rootless.clone(),
                ("wsl.exe", _) => self.wsl.clone(),
                _ => CommandProbe::Missing,
            }
        }

        fn path_exists(&self, _path: &Path) -> bool {
            self.cgroups_v2
        }
    }

    #[test]
    fn reports_a_ready_rootless_linux_host() {
        let report = create_doctor_report(&FakeProbe {
            os: "linux",
            architecture: "x86_64",
            podman: CommandProbe::Available("podman version 5".to_owned()),
            rootless: CommandProbe::Available("true".to_owned()),
            wsl: CommandProbe::Missing,
            cgroups_v2: true,
        });

        assert!(report.validation_ready);
        assert!(report.podman_prerequisites_detected);
    }

    #[test]
    fn keeps_windows_validation_ready_without_claiming_runtime_support() {
        let report = create_doctor_report(&FakeProbe {
            os: "windows",
            architecture: "x86_64",
            podman: CommandProbe::Missing,
            rootless: CommandProbe::Missing,
            wsl: CommandProbe::Available("WSL 2".to_owned()),
            cgroups_v2: false,
        });

        assert!(report.validation_ready);
        assert!(!report.podman_prerequisites_detected);
        assert!(report.guidance.contains("WSL2"));
    }

    #[test]
    fn does_not_accept_an_unsupported_execution_architecture() {
        let report = create_doctor_report(&FakeProbe {
            os: "linux",
            architecture: "aarch64",
            podman: CommandProbe::Available("podman version 5".to_owned()),
            rootless: CommandProbe::Available("true".to_owned()),
            wsl: CommandProbe::Missing,
            cgroups_v2: true,
        });

        assert!(!report.podman_prerequisites_detected);
        assert!(report.guidance.contains("x86_64"));
    }

    #[test]
    fn does_not_accept_rootful_podman() {
        let report = create_doctor_report(&FakeProbe {
            os: "linux",
            architecture: "x86_64",
            podman: CommandProbe::Available("podman version 5".to_owned()),
            rootless: CommandProbe::Available("false".to_owned()),
            wsl: CommandProbe::Missing,
            cgroups_v2: true,
        });

        assert!(!report.podman_prerequisites_detected);
        assert!(report.checks.iter().any(|check| {
            check.name == "rootless-podman" && check.status == CheckStatus::Unavailable
        }));
    }
}
