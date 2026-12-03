use serde_json::{json, Value};
use std::num::NonZeroU64;

pub(crate) const FIELD: &str = "proof_room";
pub(crate) const DEADLINE_CONTRACT: &str = "submitter_deadline";
pub(crate) const PROVER_TIMEOUT: &str = "prover_timeout_seconds";
pub(crate) const PROGRAM: &str = "__proof-room";
pub(crate) const TRACE_PATH: &str = "harness/events.jsonl";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ProofRoom {
    Run,
    Qualification,
}

impl ProofRoom {
    pub(crate) fn wire_value(self) -> Value {
        match self {
            Self::Run => Value::Bool(true),
            Self::Qualification => json!("qualification"),
        }
    }

    pub(crate) fn selection(dispatch: &Value) -> Result<Option<Self>, String> {
        if let Some(value) = dispatch.get(DEADLINE_CONTRACT) {
            if value != true || dispatch.get(FIELD).is_none() {
                return Err(format!(
                    "{DEADLINE_CONTRACT} must be true on a proof-room execution"
                ));
            }
        }
        let selection = match dispatch.get(FIELD) {
            None => return Ok(None),
            Some(Value::Bool(true)) => Self::Run,
            Some(Value::String(value)) if value == "qualification" => Self::Qualification,
            Some(_) => return Err("proof_room must be true or \"qualification\"".into()),
        };
        if dispatch["mode"] != "llm" || dispatch["provider"] != "claude" {
            return Err("proof-room execution requires --mode llm --provider claude".into());
        }
        Ok(Some(selection))
    }

    pub(crate) fn parse(dispatch: &Value) -> Result<Option<Self>, String> {
        let Some(selection) = Self::selection(dispatch)? else {
            if dispatch["argv"].get(0).and_then(Value::as_str) == Some(PROGRAM) {
                return Err("the proof-room command requires a proof_room selection".into());
            }
            return Ok(None);
        };
        if dispatch["argv"] != json!([PROGRAM]) {
            return Err("proof-room execution requires the fixed internal command".into());
        }
        let outputs = dispatch["outputs"]
            .as_array()
            .filter(|outputs| !outputs.is_empty())
            .ok_or("proof-room execution requires at least one --output")?;
        for output in outputs {
            let path = output.as_str().ok_or("proof-room output must be a path")?;
            if path.starts_with("room/") || path == TRACE_PATH {
                continue;
            }
            if selection == Self::Qualification && path == "harness/qualification.json" {
                continue;
            }
            return Err(format!(
                "path {path:?} is not a collectable proof-room output"
            ));
        }
        Ok(Some(selection))
    }
}

pub(crate) fn parse_prover_timeout_cli(value: &str) -> Result<NonZeroU64, String> {
    value
        .parse::<NonZeroU64>()
        .ok()
        .filter(|_| value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| "--prover-timeout-seconds must be a positive integer".into())
}

pub(crate) fn prover_timeout(dispatch: &Value) -> Result<Option<NonZeroU64>, String> {
    let Some(value) = dispatch.get(PROVER_TIMEOUT) else {
        return Ok(None);
    };
    let timeout = value
        .as_u64()
        .and_then(NonZeroU64::new)
        .ok_or_else(|| format!("{PROVER_TIMEOUT} must be a positive integer"))?;
    if ProofRoom::selection(dispatch)? != Some(ProofRoom::Run) {
        return Err("--prover-timeout-seconds requires a measured Claude --proof-room".into());
    }
    if dispatch.get(crate::job_deadline::FIELD).is_some() {
        return Err(
            "--prover-timeout-seconds cannot be combined with a finite --timeout-seconds".into(),
        );
    }
    Ok(Some(timeout))
}

pub(crate) fn same_deadline_contract(receipt: &Value, request: &Value) -> bool {
    receipt.get(DEADLINE_CONTRACT) == request.get(DEADLINE_CONTRACT)
        // A new submitter may retry a proof room admitted before the contract existed.
        || (receipt.get(DEADLINE_CONTRACT).is_none()
            && request.get(DEADLINE_CONTRACT) == Some(&Value::Bool(true))
            && receipt.get(FIELD).is_some()
            && receipt.get(crate::job_deadline::FIELD).is_none())
}
