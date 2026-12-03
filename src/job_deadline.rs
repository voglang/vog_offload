use serde_json::Value;
use std::num::NonZeroU64;

pub(crate) const FIELD: &str = "timeout_seconds";
const EXPIRED_MS: &str = "timeout_expired_ms";

pub(crate) fn has_stop_evidence(receipt: &Value) -> bool {
    receipt["stop_reason"] == "timeout" || receipt.get(EXPIRED_MS).is_some()
}

pub(crate) fn verified_stop(receipt: &Value) -> bool {
    receipt["kind"] == "snapshot"
        && matches!(
            receipt["state"].as_str(),
            Some("cancelled" | "cleaning" | "cleaned")
        )
        && receipt["stop_reason"] == "timeout"
        && parse(receipt).is_ok_and(|limit| limit.is_some())
        && receipt[EXPIRED_MS].is_u64()
        && receipt["started_ms"].is_u64()
        && receipt["finished_ms"].is_u64()
        && receipt["cancel_requested_ms"].is_null()
        && receipt[crate::proof_room_dispatch::PROVER_TIMEOUT].is_null()
        && !crate::prover_status::has_timeout_handback(receipt)
        && receipt[crate::not_started::FIELD].is_null()
        && receipt[crate::uncertainty::FIELD].is_null()
        && (crate::snapshot::known_failed_outcome(receipt)
            || (receipt["exit_code"].as_u64() == Some(0) && receipt["signal"].is_null()))
}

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
