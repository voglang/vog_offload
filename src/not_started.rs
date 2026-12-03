use crate::uncertainty::Reason as Uncertainty;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const FIELD: &str = "not_started_reason";
pub(crate) const STAGE: &str = "launch_stage";
const BEFORE_SPAWN: &str = "before_spawn";
const SPAWN_CLAIMED: &str = "spawn_claimed";

pub(crate) fn admit(receipt: &mut Value) {
    receipt[STAGE] = json!(BEFORE_SPAWN);
    receipt["claimed"] = json!(false);
}

pub(crate) fn before_claim(receipt: &Value) -> bool {
    let request_matches = match receipt["state"].as_str() {
        Some("running") => receipt["cancel_requested_ms"].is_null(),
        Some("cancelling") => receipt["cancel_requested_ms"].as_u64().is_some(),
        _ => false,
    };
    request_matches
        && receipt[STAGE] == BEFORE_SPAWN
        && receipt["accepted_ms"].as_u64().is_some()
        && receipt["claimed"] == false
        && receipt["claimed_ms"].is_null()
        && receipt["invocations"] == 0
        && receipt["execution_tracking"].is_null()
        && receipt[FIELD].is_null()
        && receipt["finished_ms"].is_null()
        && no_process_outcome(receipt)
}

pub(crate) fn claim(receipt: &mut Value, claimed_ms: u64) {
    if receipt[STAGE] == BEFORE_SPAWN {
        receipt[STAGE] = json!(SPAWN_CLAIMED);
    }
    receipt["claimed"] = json!(true);
    receipt["claimed_ms"] = json!(claimed_ms);
}

fn no_process_outcome(receipt: &Value) -> bool {
    [
        "started_ms",
        "prover_started_ms",
        "prover_elapsed_ms",
        "prover_timeout_expired_ms",
        "exit_code",
        "signal",
        "launcher_outcome",
        "stop_reason",
        "timeout_expired_ms",
        crate::uncertainty::FIELD,
    ]
    .into_iter()
    .all(|field| receipt[field].is_null())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Reason {
    ControllerLeaseLost,
    ControllerStartFailed,
    ExecutionPreparationFailed,
    BrokerCheckFailed,
    BrokerCheckTimedOut,
    LauncherChanged,
    LauncherStartFailed,
    IsolationPreparationFailed,
}

impl Reason {
    pub(crate) fn read(record: &Value) -> Option<Self> {
        let state = record["state"].as_str()?;
        let terminal = state == "not_started"
            || (matches!(state, "cleaning" | "cleaned") && record["discarded_failed"] == true);
        if !terminal
            || record["finished_ms"].as_u64().is_none()
            || record.get("exit_code") != Some(&Value::Null)
            || record.get("signal") != Some(&Value::Null)
            || !no_process_outcome(record)
            || !(record["invocations"].is_null() || record["invocations"] == 0)
        {
            return None;
        }
        Self::deserialize(record.get(FIELD)?).ok()
    }

    pub(crate) fn verified_receipt(receipt: &Value) -> Option<Self> {
        let reason = Self::read(receipt)?;
        let claim_matches = match reason {
            Self::LauncherStartFailed => {
                receipt[STAGE] == SPAWN_CLAIMED
                    && receipt["claimed"] == true
                    && receipt["claimed_ms"].as_u64().is_some()
                    && (receipt["execution_tracking"].is_null()
                        || receipt["execution_tracking"]["phase"]["phase"] == "rejected")
            }
            _ => {
                receipt[STAGE] == BEFORE_SPAWN
                    && receipt["claimed"] == false
                    && receipt["claimed_ms"].is_null()
                    && receipt["execution_tracking"].is_null()
            }
        };
        (claim_matches
            && receipt["accepted_ms"].as_u64().is_some()
            && receipt["cancel_requested_ms"].is_null()
            && receipt["invocations"] == 0)
            .then_some(reason)
    }

    pub(crate) fn record(self, receipt: &mut Value, finished_ms: u64, detail: Option<&str>) {
        receipt["state"] = json!("not_started");
        receipt["finished_ms"] = json!(finished_ms);
        receipt["exit_code"] = Value::Null;
        receipt["signal"] = Value::Null;
        receipt[FIELD] = json!(self);
        receipt["diagnostic"] = json!(detail.unwrap_or_else(|| self.description()));
    }

    pub(crate) fn uncertainty(self) -> Uncertainty {
        match self {
            Self::ControllerLeaseLost => Uncertainty::ControllerLeaseLost,
            Self::ControllerStartFailed => Uncertainty::ControllerStartFailed,
            Self::ExecutionPreparationFailed => Uncertainty::ExecutionPreparationFailed,
            Self::BrokerCheckFailed => Uncertainty::BrokerCheckFailed,
            Self::BrokerCheckTimedOut => Uncertainty::BrokerCheckTimedOut,
            Self::LauncherChanged => Uncertainty::LauncherChanged,
            Self::LauncherStartFailed => Uncertainty::LauncherStartFailed,
            Self::IsolationPreparationFailed => Uncertainty::IsolationPreparationFailed,
        }
    }

    pub(crate) fn description(self) -> &'static str {
        self.uncertainty().description()
    }

    pub(crate) fn expose(self, view: &mut Value) {
        view[FIELD] = json!(self);
        view["diagnostic"] = json!(self.description());
        view["exit_code"] = Value::Null;
        view["signal"] = Value::Null;
    }
}
