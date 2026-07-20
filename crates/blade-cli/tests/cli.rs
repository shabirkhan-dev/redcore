use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

fn blade() -> Command {
    Command::new(env!("CARGO_BIN_EXE_blade"))
}

#[test]
fn prints_the_standalone_version() {
    let output = blade().arg("version").output().expect("blade must run");

    assert!(output.status.success());
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "blade 0.1.0");
}

#[test]
fn validates_the_checked_in_bladefile_as_json() {
    let bladefile = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/operator/Bladefile.json");
    let output = blade()
        .args(["build", "validate"])
        .arg(&bladefile)
        .args(["--output", "json"])
        .output()
        .expect("blade must run");

    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("report must be JSON");
    assert_eq!(report["valid"], true);
    assert_eq!(report["contract"], "redcore.blade/bladefile/v1");
}

#[test]
fn validates_the_checked_in_lab_spec_as_json() {
    let lab_spec = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/labs/web-pentest.lab.json");
    let output = blade()
        .args(["lab", "validate"])
        .arg(&lab_spec)
        .args(["--output", "json"])
        .output()
        .expect("blade must run");

    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("report must be JSON");
    assert_eq!(report["valid"], true);
    assert_eq!(report["contract"], "redcore.blade/lab-spec/v1");
}

#[test]
fn rejects_duplicate_json_from_standard_input_with_exit_three() {
    let mut child = blade()
        .args(["build", "validate", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("blade must start");
    child
        .stdin
        .take()
        .expect("stdin must be piped")
        .write_all(br#"{"schemaVersion":"one","schemaVersion":"two"}"#)
        .expect("stdin write must succeed");
    let output = child.wait_with_output().expect("blade must exit");

    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate object property"));
}

#[test]
fn emits_json_input_failures_on_standard_output() {
    let mut child = blade()
        .args(["build", "validate", "-", "--output", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("blade must start");
    child
        .stdin
        .take()
        .expect("stdin must be piped")
        .write_all(br#"{"schemaVersion":"one","schemaVersion":"two"}"#)
        .expect("stdin write must succeed");
    let output = child.wait_with_output().expect("blade must exit");

    assert_eq!(output.status.code(), Some(3));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("report must be JSON");
    assert!(report["inputError"].as_str().is_some_and(|message| {
        message.contains("duplicate object property")
    }));
}

#[test]
fn distinguishes_contract_rejection_from_input_failure() {
    let mut child = blade()
        .args(["build", "validate", "-", "--output", "json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("blade must start");
    child
        .stdin
        .take()
        .expect("stdin must be piped")
        .write_all(br#"{}"#)
        .expect("stdin write must succeed");
    let output = child.wait_with_output().expect("blade must exit");

    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value =
        serde_json::from_slice(&output.stdout).expect("report must be JSON");
    assert_eq!(report["valid"], false);
    assert!(report["issues"].as_array().is_some_and(|issues| {
        issues.iter().any(|issue| issue["keyword"] == "required")
    }));
}

#[test]
fn reports_the_missing_input_path_with_exit_three() {
    let missing = "definitely-missing-Bladefile.json";
    let output = blade()
        .args(["build", "validate", missing])
        .output()
        .expect("blade must run");

    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stderr).contains(missing));
}
