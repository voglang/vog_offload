use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const FIELD: &str = "timing_sensitive";
pub(crate) const EVIDENCE: &str = "timing";

pub(crate) fn requested(value: &Value) -> Result<bool, String> {
    match value.get(FIELD) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| format!("{FIELD} must be a boolean")),
    }
}

#[derive(Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Evidence {
    pub(crate) admission_wait_ms: Option<u64>,
    pub(crate) execution_ms: Option<u64>,
    pub(crate) other_executions_at_start: Option<u64>,
    pub(crate) later_overlap: Option<bool>,
}

pub(crate) fn read(value: &Value) -> Result<Option<Evidence>, String> {
    match (requested(value)?, value.get(EVIDENCE)) {
        (true, Some(fields)) if fields.is_object() => Evidence::deserialize(fields)
            .map(Some)
            .map_err(|error| format!("invalid job timing: {error}")),
        (true, None) => Ok(Some(Evidence::default())),
        (false, None) => Ok(None),
        _ => Err("invalid timing evidence for the job's timing-sensitive setting".into()),
    }
}

pub(crate) fn expose(evidence: Option<Evidence>, view: &mut Value) {
    if let Some(evidence) = evidence {
        view[FIELD] = json!(true);
        view[EVIDENCE] = json!(evidence);
    }
}
