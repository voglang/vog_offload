use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const FIELD: &str = "uncertainty_reason";
pub(crate) const ISOLATION_MARKER_REPLACED: &str =
    "an isolation marker was replaced during execution";
const ISOLATION_VERIFICATION_PREFIX: &str = "isolation fixture verification failed: ";
const EVIDENCE_INCOMPLETE: &str = "Private execution evidence is incomplete.";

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
    LauncherExitObservationFailed,
    LauncherReapFailed,
    IsolationPreparationFailed,
    IsolationVerificationFailed,
    IsolationMarkerReplaced,
    ProcessGroupStopFailed,
    ProcessGroupVerificationFailed,
    CancellationLogsOpen,
    CancellationDeadlineExceeded,
    #[serde(other)]
    Unrecorded,
}

impl Reason {
    pub(crate) fn isolation_verification(detail: &str) -> Self {
        if detail == ISOLATION_MARKER_REPLACED {
            Self::IsolationMarkerReplaced
        } else {
            Self::IsolationVerificationFailed
        }
    }

    pub(crate) fn read(record: &Value) -> Option<Self> {
        if record["state"] != "uncertain" {
            return None;
        }
        Some(match Self::deserialize(&record[FIELD]) {
            Ok(reason) if reason != Self::Unrecorded => reason,
            _ => Self::legacy(record["diagnostic"].as_str().unwrap_or_default()),
        })
    }

    fn legacy(detail: &str) -> Self {
        // Classify old receipts without copying their private diagnostic.
        match detail {
            "accepted execution has no live controller lease" => Self::ControllerLeaseLost,
            "could not start detached controller" => Self::ControllerStartFailed,
            "configured launcher changed after launch" => Self::LauncherChanged,
            "could not execute the configured launcher" => Self::LauncherStartFailed,
            "execution logs did not close after stopping the job process group" => {
                Self::CancellationLogsOpen
            }
            "job process group did not stop within the cancellation deadline" => {
                Self::CancellationDeadlineExceeded
            }
            detail if detail.starts_with("could not observe launcher exit: ") => {
                Self::LauncherExitObservationFailed
            }
            detail if detail.starts_with("could not reap launcher: ") => Self::LauncherReapFailed,
            detail
                if detail.starts_with("could not stop job process group: ")
                    || detail.starts_with("could not force job process group to stop: ") =>
            {
                Self::ProcessGroupStopFailed
            }
            detail if detail.starts_with("could not verify job process group stopped: ") => {
                Self::ProcessGroupVerificationFailed
            }
            _ => detail
                .strip_prefix(ISOLATION_VERIFICATION_PREFIX)
                .map(Self::isolation_verification)
                .unwrap_or(Self::Unrecorded),
        }
    }

    pub(crate) fn description(self) -> &'static str {
        match self {
            Self::ControllerLeaseLost => "The accepted execution has no live controller lease.",
            Self::ControllerStartFailed => "The worker could not start the detached controller.",
            Self::ExecutionPreparationFailed => {
                "The worker could not prepare the accepted execution."
            }
            Self::BrokerCheckFailed => {
                "The worker could not verify the configured broker launcher."
            }
            Self::BrokerCheckTimedOut => "The configured broker launcher check timed out.",
            Self::LauncherChanged => "The configured launcher or execution policy changed.",
            Self::LauncherStartFailed => "The worker could not start the configured launcher.",
            Self::LauncherExitObservationFailed => {
                "The worker could not observe the launcher exit."
            }
            Self::LauncherReapFailed => "The worker could not reap the launcher.",
            Self::IsolationPreparationFailed => {
                "The worker could not prepare the isolation fixtures."
            }
            Self::IsolationVerificationFailed => {
                "The worker could not verify the isolation fixtures."
            }
            Self::IsolationMarkerReplaced => "An isolation marker was replaced during execution.",
            Self::ProcessGroupStopFailed => "The worker could not stop the job process group.",
            Self::ProcessGroupVerificationFailed => {
                "The worker could not verify that the job process group stopped."
            }
            Self::CancellationLogsOpen => {
                "The job output pipes stayed open after the process group stopped."
            }
            Self::CancellationDeadlineExceeded => {
                "The process group did not stop within the cancellation deadline."
            }
            Self::Unrecorded => "No verified reason was recorded for the uncertain outcome.",
        }
    }

    pub(crate) fn expose(self, view: &mut Value) {
        view[FIELD] = json!(self);
        view["diagnostic"] = json!(self.description());
        view["exit_code"] = Value::Null;
        view["signal"] = Value::Null;
    }
}

pub(crate) fn diagnostic(record: &Value) -> Option<&'static str> {
    if let Some(reason) = Reason::read(record) {
        return Some(reason.description());
    }
    match record["diagnostic"].as_str()? {
        "private execution evidence is incomplete" | EVIDENCE_INCOMPLETE => {
            Some(EVIDENCE_INCOMPLETE)
        }
        detail if record["state"] == "cancelled" => {
            for reason in [
                Reason::IsolationVerificationFailed,
                Reason::IsolationMarkerReplaced,
            ] {
                if detail == reason.description() {
                    return Some(reason.description());
                }
            }
            detail
                .strip_prefix(ISOLATION_VERIFICATION_PREFIX)
                .map(|detail| Reason::isolation_verification(detail).description())
        }
        _ => None,
    }
}
