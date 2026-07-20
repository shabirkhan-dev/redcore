use std::collections::HashSet;

use serde::Deserialize;
use serde_json::Value;

use super::bladefile::is_valid_calendar_date;
use super::diagnostic::{
    ValidatedContract, ValidationIssue, ValidationOutcome, sort_issues,
};
use super::digest::compute_jcs_sha256;
use super::schema::{ContractSchema, validate_schema};

pub const LAB_SPEC_V1: &str = "redcore.blade/lab-spec/v1";

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabSpecV1 {
    pub schema_version: String,
    pub lab_id: String,
    pub engagement: LabEngagementV1,
    pub requested_by: LabActorV1,
    pub idempotency_key: String,
    pub expires_at: String,
    pub nodes: Vec<LabNodeV1>,
    pub networks: Vec<LabNetworkV1>,
    pub network_policy: LabNetworkPolicyV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabEngagementV1 {
    pub engagement_id: String,
    pub authorization_id: String,
    pub authorization_expires_at: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabActorV1 {
    pub actor_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ArtifactReferenceV1 {
    pub reference: String,
    pub digest: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabNodeResourcesV1 {
    pub cpu_count: u32,
    pub memory_mi_b: u64,
    pub workspace_mi_b: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabNodeV1 {
    pub name: String,
    pub role: LabNodeRoleV1,
    pub runtime: LabRuntimeV1,
    pub image: ArtifactReferenceV1,
    pub tool_packs: Vec<ArtifactReferenceV1>,
    pub networks: Vec<String>,
    pub resources: LabNodeResourcesV1,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LabNodeRoleV1 {
    Operator,
    Target,
    Service,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
pub enum LabRuntimeV1 {
    #[serde(rename = "rootless-container")]
    RootlessContainer,
    #[serde(rename = "libvirt-vm")]
    LibvirtVm,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabNetworkV1 {
    pub name: String,
    pub ipv4_cidr: String,
    pub internet_access: InternetAccessV1,
    pub host_packet_capture: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InternetAccessV1 {
    Denied,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PortRangeV1 {
    pub from: u16,
    pub to: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(tag = "protocol")]
pub enum LabNetworkRuleV1 {
    #[serde(rename = "tcp")]
    Tcp {
        #[serde(rename = "fromNode")]
        from_node: String,
        #[serde(rename = "toNode")]
        to_node: String,
        ports: Vec<PortRangeV1>,
    },
    #[serde(rename = "udp")]
    Udp {
        #[serde(rename = "fromNode")]
        from_node: String,
        #[serde(rename = "toNode")]
        to_node: String,
        ports: Vec<PortRangeV1>,
    },
    #[serde(rename = "icmp")]
    Icmp {
        #[serde(rename = "fromNode")]
        from_node: String,
        #[serde(rename = "toNode")]
        to_node: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabNetworkPolicyV1 {
    pub default_deny: bool,
    pub rules: Vec<LabNetworkRuleV1>,
}

pub fn validate_lab_spec_v1(
    document: &Value,
    now_unix_ms: i64,
) -> Result<ValidationOutcome<LabSpecV1>, String> {
    let mut issues = validate_schema(document, ContractSchema::LabSpec)?;
    if !issues.is_empty() {
        return Ok(ValidationOutcome::Invalid(issues));
    }

    let lab: LabSpecV1 = serde_json::from_value(document.clone())
        .map_err(|error| format!("LabSpec schema and Rust type disagree: {error}"))?;
    validate_lab_semantics(&lab, now_unix_ms, &mut issues);
    if !issues.is_empty() {
        sort_issues(&mut issues);
        return Ok(ValidationOutcome::Invalid(issues));
    }

    let digest = compute_jcs_sha256(document)
        .map_err(|error| format!("LabSpec canonicalization failed: {error}"))?;
    Ok(ValidationOutcome::Valid(ValidatedContract {
        value: lab,
        digest,
    }))
}

fn validate_lab_semantics(
    lab: &LabSpecV1,
    now_unix_ms: i64,
    issues: &mut Vec<ValidationIssue>,
) {
    let mut network_names = HashSet::new();
    for (index, network) in lab.networks.iter().enumerate() {
        if !network_names.insert(network.name.as_str()) {
            issues.push(ValidationIssue::new(
                format!("/networks/{index}/name"),
                "network names must be unique",
                "uniqueName",
            ));
        }
        if !is_valid_ipv4_cidr(&network.ipv4_cidr) {
            issues.push(ValidationIssue::new(
                format!("/networks/{index}/ipv4Cidr"),
                "must be a valid IPv4 CIDR",
                "ipv4Cidr",
            ));
        }
    }

    let mut node_names = HashSet::new();
    for (index, node) in lab.nodes.iter().enumerate() {
        if !node_names.insert(node.name.as_str()) {
            issues.push(ValidationIssue::new(
                format!("/nodes/{index}/name"),
                "node names must be unique",
                "uniqueName",
            ));
        }
        let mut attachments = HashSet::new();
        for (network_index, network_name) in node.networks.iter().enumerate() {
            if !network_names.contains(network_name.as_str()) {
                issues.push(ValidationIssue::new(
                    format!("/nodes/{index}/networks/{network_index}"),
                    format!("references unknown network '{network_name}'"),
                    "reference",
                ));
            }
            if !attachments.insert(network_name.as_str()) {
                issues.push(ValidationIssue::new(
                    format!("/nodes/{index}/networks/{network_index}"),
                    "node network references must be unique",
                    "uniqueReference",
                ));
            }
        }
    }

    for (index, rule) in lab.network_policy.rules.iter().enumerate() {
        let (from_node, to_node, ports) = rule_parts(rule);
        if !node_names.contains(from_node) {
            issues.push(ValidationIssue::new(
                format!("/networkPolicy/rules/{index}/fromNode"),
                format!("references unknown node '{from_node}'"),
                "reference",
            ));
        }
        if !node_names.contains(to_node) {
            issues.push(ValidationIssue::new(
                format!("/networkPolicy/rules/{index}/toNode"),
                format!("references unknown node '{to_node}'"),
                "reference",
            ));
        }
        if from_node == to_node {
            issues.push(ValidationIssue::new(
                format!("/networkPolicy/rules/{index}"),
                "fromNode and toNode must be different",
                "distinctEndpoints",
            ));
        }
        for (port_index, port) in ports.iter().enumerate() {
            if port.from > port.to {
                issues.push(ValidationIssue::new(
                    format!("/networkPolicy/rules/{index}/ports/{port_index}"),
                    "port range 'from' must not exceed 'to'",
                    "portRange",
                ));
            }
        }
    }

    let expires_at = parse_date_time_ms(&lab.expires_at);
    let authorization_expires_at =
        parse_date_time_ms(&lab.engagement.authorization_expires_at);
    match (expires_at, authorization_expires_at) {
        (Some(expires_at), Some(authorization_expires_at)) => {
            if expires_at <= now_unix_ms {
                issues.push(ValidationIssue::new(
                    "/expiresAt",
                    "lab expiry must be in the future",
                    "futureExpiry",
                ));
            }
            if expires_at > authorization_expires_at {
                issues.push(ValidationIssue::new(
                    "/expiresAt",
                    "lab expiry must not exceed authorization expiry",
                    "authorizationWindow",
                ));
            }
        }
        _ => issues.push(ValidationIssue::new(
            "/expiresAt",
            "date-time could not be compared safely",
            "dateTimeComparison",
        )),
    }
}

fn rule_parts(rule: &LabNetworkRuleV1) -> (&str, &str, &[PortRangeV1]) {
    match rule {
        LabNetworkRuleV1::Tcp {
            from_node,
            to_node,
            ports,
        }
        | LabNetworkRuleV1::Udp {
            from_node,
            to_node,
            ports,
        } => (from_node, to_node, ports),
        LabNetworkRuleV1::Icmp { from_node, to_node } => (from_node, to_node, &[]),
    }
}

fn is_valid_ipv4_cidr(value: &str) -> bool {
    let Some((address, prefix_text)) = value.split_once('/') else {
        return false;
    };
    if prefix_text.contains('/') {
        return false;
    }
    let Ok(prefix) = prefix_text.parse::<u8>() else {
        return false;
    };
    if prefix > 32 || prefix.to_string() != prefix_text {
        return false;
    }
    let octets = address.split('.').collect::<Vec<_>>();
    octets.len() == 4
        && octets.iter().all(|octet| {
            !octet.is_empty()
                && octet.len() <= 3
                && octet.bytes().all(|byte| byte.is_ascii_digit())
                && octet.parse::<u8>().is_ok_and(|number| number.to_string() == *octet)
        })
}

fn parse_date_time_ms(value: &str) -> Option<i64> {
    if value.len() < 20 {
        return None;
    }
    let date = value.get(..10)?;
    if !is_valid_calendar_date(date) {
        return None;
    }
    let separator = value.as_bytes().get(10)?;
    if !matches!(*separator, b'T' | b't' | b' ') {
        return None;
    }

    let (time, offset_minutes) = split_time_and_offset(value.get(11..)?)?;
    let mut time_parts = time.split(':');
    let (Some(hour), Some(minute), Some(second), None) = (
        time_parts.next(),
        time_parts.next(),
        time_parts.next(),
        time_parts.next(),
    ) else {
        return None;
    };
    let (second, fraction) = second.split_once('.').unwrap_or((second, ""));
    if hour.len() != 2 || minute.len() != 2 || second.len() != 2 {
        return None;
    }
    let (Ok(hour), Ok(minute), Ok(second)) = (
        hour.parse::<i64>(),
        minute.parse::<i64>(),
        second.parse::<i64>(),
    ) else {
        return None;
    };
    if hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    if !fraction.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let milliseconds = fraction
        .bytes()
        .take(3)
        .fold(0_i64, |value, digit| value * 10 + i64::from(digit - b'0'))
        * match fraction.len() {
            0 | 3.. => 1,
            1 => 100,
            2 => 10,
        };

    let mut date_parts = date.split('-');
    let year = date_parts.next()?.parse::<i64>().ok()?;
    let month = date_parts.next()?.parse::<i64>().ok()?;
    let day = date_parts.next()?.parse::<i64>().ok()?;
    let local_ms = days_from_civil(year, month, day)
        .checked_mul(86_400_000)?
        .checked_add(hour * 3_600_000 + minute * 60_000 + second * 1_000)?
        .checked_add(milliseconds)?;
    local_ms.checked_sub(offset_minutes * 60_000)
}

fn split_time_and_offset(value: &str) -> Option<(&str, i64)> {
    if value.ends_with('Z') || value.ends_with('z') {
        return Some((value.get(..value.len() - 1)?, 0));
    }
    let offset_index = value
        .char_indices()
        .rev()
        .find(|(index, character)| *index > 0 && matches!(*character, '+' | '-'))?
        .0;
    let (time, offset) = value.split_at(offset_index);
    if offset.len() != 6 || offset.as_bytes().get(3) != Some(&b':') {
        return None;
    }
    let sign = if offset.starts_with('+') { 1 } else { -1 };
    let hours = offset.get(1..3)?.parse::<i64>().ok()?;
    let minutes = offset.get(4..6)?.parse::<i64>().ok()?;
    if hours > 23 || minutes > 59 {
        return None;
    }
    Some((time, sign * (hours * 60 + minutes)))
}

fn days_from_civil(mut year: i64, month: i64, day: i64) -> i64 {
    year -= if month <= 2 { 1 } else { 0 };
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let year_of_era = year - era * 400;
    let adjusted_month = month + if month > 2 { -3 } else { 9 };
    let day_of_year = (153 * adjusted_month + 2) / 5 + day - 1;
    let day_of_era =
        year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::{MAX_LAB_SPEC_BYTES, decode_json};

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct DateTimeVector {
        expires_at: String,
        authorization_expires_at: String,
    }

    const EXAMPLE: &[u8] = include_bytes!(
        "../../../../examples/labs/web-pentest.lab.json"
    );

    #[test]
    fn validates_the_shared_example_and_digest_vector() {
        let document = decode_json(EXAMPLE, MAX_LAB_SPEC_BYTES).expect("example must decode");
        let result = validate_lab_spec_v1(&document, 1_861_920_000_000)
            .expect("engine must work");
        let ValidationOutcome::Valid(validated) = result else {
            panic!("example must validate");
        };

        assert_eq!(
            validated.digest,
            "sha256:bef7c2af2ecf4ea136722baa43fdcd0380c5b31ac68f3e4833a82286a7aeabe6"
        );
    }

    #[test]
    fn rejects_unknown_references_and_invalid_port_ranges() {
        let mut document = decode_json(EXAMPLE, MAX_LAB_SPEC_BYTES).expect("example must decode");
        document["nodes"][0]["networks"] = serde_json::json!(["missing-net"]);
        document["networkPolicy"]["rules"][0]["ports"] =
            serde_json::json!([{ "from": 443, "to": 80 }]);

        let ValidationOutcome::Invalid(issues) =
            validate_lab_spec_v1(&document, 1_861_920_000_000)
                .expect("engine must work")
        else {
            panic!("document must be invalid");
        };
        assert!(issues.iter().any(|issue| issue.keyword == "reference"));
        assert!(issues.iter().any(|issue| issue.keyword == "portRange"));
    }

    #[test]
    fn accepts_shared_date_time_vectors_end_to_end() {
        let vectors: Vec<DateTimeVector> = serde_json::from_slice(include_bytes!(
            "../../../../packages/contracts/test-vectors/lab-spec-date-times.v1.json"
        ))
        .expect("date-time vectors must decode");

        for vector in vectors {
            let mut document =
                decode_json(EXAMPLE, MAX_LAB_SPEC_BYTES).expect("example must decode");
            document["expiresAt"] = Value::String(vector.expires_at);
            document["engagement"]["authorizationExpiresAt"] =
                Value::String(vector.authorization_expires_at);

            let ValidationOutcome::Valid(_) =
                validate_lab_spec_v1(&document, 1_861_920_000_000)
                    .expect("engine must work")
            else {
                panic!("shared date-time vector must validate");
            };
        }
    }

    #[test]
    fn matches_javascript_millisecond_truncation_and_offsets() {
        assert_eq!(
            parse_date_time_ms("2030-01-01T00:00:00.0009Z"),
            parse_date_time_ms("2030-01-01T00:00:00.000Z")
        );
        assert_eq!(
            parse_date_time_ms("2029-12-31T16:00:00-08:00"),
            parse_date_time_ms("2030-01-01T00:00:00Z")
        );
        assert_eq!(
            parse_date_time_ms("2030-01-01 00:00:00Z"),
            parse_date_time_ms("2030-01-01T00:00:00Z")
        );
    }

    #[test]
    fn preserves_lab_spec_cidr_compatibility() {
        assert!(is_valid_ipv4_cidr("10.44.0.1/24"));
        assert!(!is_valid_ipv4_cidr("10.044.0.1/24"));
        assert!(!is_valid_ipv4_cidr("999.44.0.1/24"));
    }
}
