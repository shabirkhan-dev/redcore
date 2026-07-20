use jsonschema::{Draft, PatternOptions};
use serde_json::Value;

use super::diagnostic::{ValidationIssue, sort_issues};

pub(crate) enum ContractSchema {
    Bladefile,
    LabSpec,
}

pub(crate) fn validate_schema(
    value: &Value,
    schema: ContractSchema,
) -> Result<Vec<ValidationIssue>, String> {
    let schema_text = match schema {
        ContractSchema::Bladefile => include_str!(
            "../../../../packages/contracts/schemas/bladefile.v1.schema.json"
        ),
        ContractSchema::LabSpec => include_str!(
            "../../../../packages/contracts/schemas/lab-spec.v1.schema.json"
        ),
    };
    let schema_value: Value = serde_json::from_str(schema_text)
        .map_err(|error| format!("embedded contract schema is invalid: {error}"))?;
    let validator = jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_pattern_options(PatternOptions::regex())
        .should_validate_formats(true)
        .build(&schema_value)
        .map_err(|error| format!("contract schema could not compile: {error}"))?;

    let mut issues = validator
        .iter_errors(value)
        .map(|error| {
            let path = error.instance_path().to_string();
            let keyword = error.kind().keyword().to_owned();
            ValidationIssue::new(
                if path.is_empty() { "/".to_owned() } else { path },
                error.to_string(),
                keyword,
            )
        })
        .collect::<Vec<_>>();
    sort_issues(&mut issues);
    Ok(issues)
}
