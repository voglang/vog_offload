use serde_json::Value;
use std::num::NonZeroU64;

pub(crate) const FIELD: &str = "timeout_seconds";

pub(crate) fn parse(dispatch: &Value) -> Result<Option<NonZeroU64>, String> {
    dispatch
        .get(FIELD)
        .map(|value| {
            value
                .as_u64()
                .and_then(NonZeroU64::new)
                .ok_or_else(|| format!("{FIELD} must be a positive integer"))
        })
        .transpose()
}

pub(crate) fn parse_cli(value: &str) -> Result<Option<NonZeroU64>, String> {
    if value == "none" {
        return Ok(None);
    }
    value
        .parse::<NonZeroU64>()
        .ok()
        .filter(|_| value.bytes().all(|byte| byte.is_ascii_digit()))
        .map(Some)
        .ok_or_else(|| "--timeout-seconds must be a positive integer or none".into())
}
