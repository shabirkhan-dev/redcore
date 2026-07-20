use serde::Serialize;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ValidationIssue {
    pub path: String,
    pub message: String,
    pub keyword: String,
}

impl ValidationIssue {
    pub(crate) fn new(
        path: impl Into<String>,
        message: impl Into<String>,
        keyword: impl Into<String>,
    ) -> Self {
        Self {
            path: path.into(),
            message: message.into(),
            keyword: keyword.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ValidatedContract<T> {
    pub value: T,
    pub digest: String,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ValidationOutcome<T> {
    Valid(ValidatedContract<T>),
    Invalid(Vec<ValidationIssue>),
}

pub(crate) fn sort_issues(issues: &mut [ValidationIssue]) {
    issues.sort_by(|left, right| {
        (&left.path, &left.keyword, &left.message).cmp(&(
            &right.path,
            &right.keyword,
            &right.message,
        ))
    });
}
