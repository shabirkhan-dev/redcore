use serde::Deserialize;
use serde_json::Value;

use super::diagnostic::{
    ValidatedContract, ValidationIssue, ValidationOutcome, sort_issues,
};
use super::digest::compute_jcs_sha256;
use super::schema::{ContractSchema, validate_schema};

pub const BLADEFILE_V1: &str = "redcore.blade/bladefile/v1";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BladefileV1 {
    pub schema_version: String,
    pub artifact: BladeArtifactV1,
    pub target: BladeTargetV1,
    pub source: BladeSourceV1,
    pub packages: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BladeArtifactV1 {
    pub kind: BladeArtifactKindV1,
    pub name: String,
    pub version: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BladeArtifactKindV1 {
    EnvironmentImage,
    ToolPack,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BladeTargetV1 {
    pub os: BladeOperatingSystemV1,
    pub architecture: BladeArchitectureV1,
    pub format: BladeImageFormatV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BladeOperatingSystemV1 {
    Linux,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub enum BladeArchitectureV1 {
    #[serde(rename = "x86_64")]
    X86_64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub enum BladeImageFormatV1 {
    #[serde(rename = "oci-image")]
    OciImage,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct BladeSourceV1 {
    pub distribution: BladeDistributionV1,
    pub snapshot: String,
    pub repositories: Vec<BladeRepositoryNameV1>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BladeDistributionV1 {
    Archlinux,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BladeRepositoryNameV1 {
    Core,
    Extra,
    Multilib,
}

pub fn validate_bladefile_v1(
    document: &Value,
) -> Result<ValidationOutcome<BladefileV1>, String> {
    let mut issues = validate_schema(document, ContractSchema::Bladefile)?;
    if !issues.is_empty() {
        return Ok(ValidationOutcome::Invalid(issues));
    }

    let bladefile: BladefileV1 = serde_json::from_value(document.clone())
        .map_err(|error| format!("Bladefile schema and Rust type disagree: {error}"))?;
    if !is_valid_calendar_date(&bladefile.source.snapshot) {
        issues.push(ValidationIssue::new(
            "/source/snapshot",
            "must be a real calendar date",
            "calendarDate",
        ));
    }
    validate_canonical_order(
        bladefile
            .source
            .repositories
            .iter()
            .map(repository_name),
        "/source/repositories",
        &mut issues,
    );
    validate_canonical_order(
        bladefile.packages.iter().map(String::as_str),
        "/packages",
        &mut issues,
    );

    if !issues.is_empty() {
        sort_issues(&mut issues);
        return Ok(ValidationOutcome::Invalid(issues));
    }

    let digest = compute_jcs_sha256(document)
        .map_err(|error| format!("Bladefile canonicalization failed: {error}"))?;
    Ok(ValidationOutcome::Valid(ValidatedContract {
        value: bladefile,
        digest,
    }))
}

fn repository_name(repository: &BladeRepositoryNameV1) -> &'static str {
    match repository {
        BladeRepositoryNameV1::Core => "core",
        BladeRepositoryNameV1::Extra => "extra",
        BladeRepositoryNameV1::Multilib => "multilib",
    }
}

fn validate_canonical_order<'a>(
    values: impl Iterator<Item = &'a str>,
    path: &str,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut previous: Option<&str> = None;
    for value in values {
        if previous.is_some_and(|prior| prior >= value) {
            issues.push(ValidationIssue::new(
                path,
                "must be unique and in strictly increasing ASCII order",
                "canonicalOrder",
            ));
            return;
        }
        previous = Some(value);
    }
}

pub(crate) fn is_valid_calendar_date(value: &str) -> bool {
    let mut parts = value.split('-');
    let (Some(year), Some(month), Some(day), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day)) = (
        year.parse::<i32>(),
        month.parse::<u32>(),
        day.parse::<u32>(),
    ) else {
        return false;
    };
    day >= 1 && day <= days_in_month(year, month)
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

fn is_leap_year(year: i32) -> bool {
    year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::decode_json;

    const EXAMPLE: &[u8] = include_bytes!(
        "../../../../examples/operator/Bladefile.json"
    );

    #[test]
    fn validates_the_shared_example_and_digest_vector() {
        let document = decode_json(EXAMPLE, super::super::MAX_BLADEFILE_BYTES)
            .expect("example must decode");
        let result = validate_bladefile_v1(&document).expect("engine must work");
        let ValidationOutcome::Valid(validated) = result else {
            panic!("example must validate");
        };

        assert_eq!(
            validated.digest,
            "sha256:2b62927f491fe6d025c65ade6ff9d45fe28216062281b666cbe45d23706e5897"
        );
    }

    #[test]
    fn preserves_the_typescript_compatibility_digest_vector() {
        let document = serde_json::json!({
            "schemaVersion": BLADEFILE_V1,
            "artifact": {
                "kind": "environment-image",
                "name": "blade-operator",
                "version": "1.0.0"
            },
            "target": {
                "os": "linux",
                "architecture": "x86_64",
                "format": "oci-image"
            },
            "source": {
                "distribution": "archlinux",
                "snapshot": "2030-01-01",
                "repositories": ["core", "extra"]
            },
            "packages": ["base", "ca-certificates", "curl", "openssh"]
        });
        let ValidationOutcome::Valid(validated) =
            validate_bladefile_v1(&document).expect("engine must work")
        else {
            panic!("compatibility vector must validate");
        };

        assert_eq!(
            validated.digest,
            "sha256:9b3c406d24105a9f90036beb7cfe409022b750aed428bd6129a3c04147254611"
        );
    }

    #[test]
    fn rejects_impossible_dates_and_noncanonical_packages() {
        let mut document = decode_json(EXAMPLE, super::super::MAX_BLADEFILE_BYTES)
            .expect("example must decode");
        document["source"]["snapshot"] = Value::String("2026-02-31".to_owned());
        document["packages"] = serde_json::json!(["curl", "base"]);

        let ValidationOutcome::Invalid(issues) =
            validate_bladefile_v1(&document).expect("engine must work")
        else {
            panic!("document must be invalid");
        };
        assert!(issues.iter().any(|issue| issue.keyword == "calendarDate"));
        assert!(issues.iter().any(|issue| issue.keyword == "canonicalOrder"));
    }

    #[test]
    fn preserves_structural_schema_keywords() {
        let mut document = decode_json(EXAMPLE, super::super::MAX_BLADEFILE_BYTES)
            .expect("example must decode");
        document["unexpected"] = Value::Bool(true);

        let ValidationOutcome::Invalid(issues) =
            validate_bladefile_v1(&document).expect("engine must work")
        else {
            panic!("document must be invalid");
        };
        assert!(
            issues
                .iter()
                .any(|issue| issue.keyword == "additionalProperties")
        );
    }
}
