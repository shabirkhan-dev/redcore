mod bladefile;
mod decode;
mod diagnostic;
mod digest;
mod lab_spec;
mod schema;

pub use bladefile::{BLADEFILE_V1, BladefileV1, validate_bladefile_v1};
pub use decode::{DecodeError, decode_json};
pub use diagnostic::{ValidatedContract, ValidationIssue, ValidationOutcome};
pub use lab_spec::{LAB_SPEC_V1, LabSpecV1, validate_lab_spec_v1};

pub const MAX_BLADEFILE_BYTES: usize = 1024 * 1024;
pub const MAX_LAB_SPEC_BYTES: usize = 4 * 1024 * 1024;
