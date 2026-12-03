use crate::proof_room_dispatch::{self, PROVER_TIMEOUT};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::num::NonZeroU64;

pub(crate) const STOP_VERIFIED_MS: &str = "prover_stop_verified_ms";
pub(crate) const OUTPUTS_SEALED_MS: &str = "prover_outputs_sealed_ms";
pub(crate) const OUTPUTS_SEAL_FAILED: &str = "prover_outputs_seal_failed";
pub(crate) const OUTPUTS_RECOVERY_STARTED_MS: &str = "prover_outputs_recovery_started_ms";

pub(crate) fn has_timeout_handback(receipt: &Value) -> bool {
    receipt["stop_reason"] == "prover_timeout"
        || !receipt[STOP_VERIFIED_MS].is_null()
        || !receipt[OUTPUTS_SEALED_MS].is_null()
        || !receipt[OUTPUTS_SEAL_FAILED].is_null()
        || !receipt[OUTPUTS_RECOVERY_STARTED_MS].is_null()
}

pub(crate) fn verified_timeout(receipt: &Value) -> bool {
    receipt["kind"] == "snapshot"
        && receipt["stop_reason"] == "prover_timeout"
        && !crate::job_deadline::has_stop_evidence(receipt)
        && proof_room_dispatch::prover_timeout(receipt).is_ok_and(|timeout| timeout.is_some())
        && receipt[STOP_VERIFIED_MS].is_u64()
        && receipt[crate::uncertainty::FIELD].is_null()
}

pub(crate) fn failed_unsealed_timeout(receipt: &Value) -> bool {
    verified_timeout(receipt)
        && receipt[crate::not_started::FIELD].is_null()
        && receipt[OUTPUTS_SEAL_FAILED] == true
        && receipt[OUTPUTS_SEALED_MS].is_null()
}

#[derive(Default, PartialEq, Serialize, Deserialize)]
pub(crate) struct ProverStatus {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_timeout_seconds: Option<NonZeroU64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_started_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_timeout_expired_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_stop_verified_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_outputs_sealed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_outputs_seal_failed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prover_outputs_recovery_started_ms: Option<u64>,
}

impl ProverStatus {
    pub(crate) fn read(value: &Value) -> Result<Self, String> {
        let status = Self::deserialize(value)
            .map_err(|error| format!("invalid prover status fields: {error}"))?;
        if status.prover_timeout_seconds.is_none()
            && (value.get(PROVER_TIMEOUT).is_some()
                || status != Self::default()
                || value["stop_reason"] == "prover_timeout")
        {
            return Err(format!(
                "prover status requires a positive {PROVER_TIMEOUT}"
            ));
        }
        Ok(status)
    }

    pub(crate) fn expose(&self, view: &mut Value) {
        if self.prover_timeout_seconds.is_some() {
            let Value::Object(fields) = json!(self) else {
                unreachable!("prover status serializes as an object")
            };
            view.as_object_mut()
                .expect("public view is an object")
                .extend(fields);
        }
    }

    pub(crate) fn stop_verified(&self) -> bool {
        self.prover_stop_verified_ms.is_some()
    }
}
