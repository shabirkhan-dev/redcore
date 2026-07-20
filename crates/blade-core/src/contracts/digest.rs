use serde_json::Value;
use sha2::{Digest, Sha256};

pub(crate) fn compute_jcs_sha256(value: &Value) -> Result<String, serde_json::Error> {
    let canonical = serde_json_canonicalizer::to_vec(value)?;
    let digest = Sha256::digest(canonical);
    let digest_bytes: &[u8] = digest.as_ref();
    let mut encoded = String::with_capacity("sha256:".len() + digest_bytes.len() * 2);
    encoded.push_str("sha256:");
    for &byte in digest_bytes {
        encoded.push(char::from(HEX_DIGITS[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX_DIGITS[usize::from(byte & 0x0f)]));
    }
    Ok(encoded)
}

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";
