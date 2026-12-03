use crate::proof_room_dispatch::PROVER_TIMEOUT;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::num::NonZeroU64;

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
