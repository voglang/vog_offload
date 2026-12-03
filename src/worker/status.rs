use super::{
    cancel, display, err, field, hex, logs, millis, private_dir, probe_lease, read_receipt, timing,
    verified_before_launch, Config, LeaseStatus,
};
use crate::job_deadline;
use crate::job_timing::Evidence;
use crate::not_started::Reason as NotStarted;
use crate::proof_room_dispatch;
use crate::uncertainty::Reason as Uncertainty;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

pub(super) fn with_activity(control: &Path, mut view: Value) -> Value {
    // The registry has already reconciled published receipts. Running or
    // cancelling requires a live execution lease at that check.
    let live = matches!(view["state"].as_str(), Some("running" | "cancelling"));
    let (stdout_bytes, stdout_ms) = logs::observation(control, &view, logs::STDOUT);
    let (stderr_bytes, stderr_ms) = logs::observation(control, &view, logs::STDERR);
    let observed_ms = millis();
    let end_ms = if live {
        Some(observed_ms)
    } else {
        view["finished_ms"].as_u64()
    };
    let elapsed_ms = view["started_ms"]
        .as_u64()
        .zip(end_ms)
        .and_then(|(start, end)| end.checked_sub(start));
    view["activity"] = json!({
        "observed_ms": observed_ms,
        "elapsed_ms": elapsed_ms,
        "stdout_bytes": stdout_bytes,
        "stderr_bytes": stderr_bytes,
        "last_output_ms": stdout_ms.max(stderr_ms),
        "live": live,
    });
    view
}

pub(crate) fn local_status() -> Result<(), String> {
    let install = Path::new(crate::WORKER_INSTALL_DIR);
    let policy = install.join("worker.json");
    for path in policy.ancestors() {
        let metadata = fs::symlink_metadata(path).map_err(err)?;
        if metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err(format!("unsafe worker installation path: {path:?}"));
        }
        if (path != policy && !metadata.is_dir()) || (path == policy && !metadata.is_file()) {
            return Err(format!(
                "unexpected worker installation path type: {path:?}"
            ));
        }
        crate::access::no_acl(path)?;
    }
    let config = Config::load_layout(&policy, false)?;
    let report = report(&config, Some(install));
    io::stdout()
        .lock()
        .write_all(report.as_bytes())
        .map_err(err)
}

fn exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(format!("cannot inspect {path:?}: {error}")),
    }
}

fn entries(path: &Path) -> Result<BTreeSet<OsString>, String> {
    if !exists(path)? {
        return Ok(BTreeSet::new());
    }
    private_dir(path, false)?;
    fs::read_dir(path)
        .map_err(err)?
        .map(|entry| entry.map(|entry| entry.file_name()).map_err(err))
        .collect()
}

fn allocated_kib(path: &Path) -> Result<u64, String> {
    // BSD and GNU du both report allocated blocks with -k and do not
    // follow symlinks with -P. -x keeps the measurement on its filesystem.
    let output = Command::new("/usr/bin/du")
        .args(["-k", "-P", "-s", "-x"])
        .arg(path)
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|error| format!("cannot measure {path:?}: {error}"))?;
    if !output.status.success() {
        return Err(format!("cannot measure {path:?}: du {}", output.status));
    }
    // Only parse the count. The pathname in du's output can contain arbitrary bytes.
    let Some(tab) = output.stdout.iter().position(|&byte| byte == b'\t') else {
        return Err(format!("invalid disk usage result for {path:?}"));
    };
    std::str::from_utf8(&output.stdout[..tab])
        .ok()
        .and_then(|count| count.parse().ok())
        .ok_or_else(|| format!("invalid disk usage result for {path:?}"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Activity {
    Active,
    Inactive,
    Uncertain,
}

impl Activity {
    fn heading(self) -> &'static str {
        match self {
            Self::Active => "Active",
            Self::Inactive => "Inactive",
            Self::Uncertain => "Uncertain",
        }
    }
}

struct Job {
    id: String,
    submitter: String,
    requested_by: Option<String>,
    topic: String,
    reason: String,
    state: &'static str,
    activity: Activity,
    timeout_seconds: Option<u64>,
    timing: Option<Evidence>,
    prover_timeout_seconds: Option<u64>,
    stop_reason: Option<cancel::StopReason>,
    uncertainty_reason: Option<Uncertainty>,
    not_started_reason: Option<NotStarted>,
    control_kib: Result<u64, String>,
    workspace_kib: Result<Option<u64>, String>,
}

fn usage(result: &Result<u64, String>) -> String {
    match result {
        Ok(kib) => format!("{kib} KiB allocated"),
        Err(error) => format!("unavailable ({error})"),
    }
}

fn read_job(
    config: &Config,
    id: &str,
    has_workspace: Result<bool, &String>,
) -> Result<Job, String> {
    let mut receipt = read_receipt(config, id)?;
    let mut lease = Ok(LeaseStatus::Missing);
    if matches!(receipt["state"].as_str(), Some("running" | "cancelling")) {
        lease = probe_lease(config, id);
        if !matches!(lease, Ok(LeaseStatus::Live)) {
            // Completion may have been published between the first read and the probe.
            receipt = read_receipt(config, id)?;
        }
    }
    let before_launch = matches!(lease, Ok(LeaseStatus::Dead))
        && verified_before_launch(config, id, &receipt).unwrap_or(false);
    let mut not_started_reason = NotStarted::verified_receipt(&receipt);
    let (state, activity) = match field(&receipt, "state")? {
        "running" => match lease {
            Ok(LeaseStatus::Live) => ("running", Activity::Active),
            _ if before_launch => {
                not_started_reason = Some(NotStarted::ControllerLeaseLost);
                ("not_started (receipt update pending)", Activity::Inactive)
            }
            Ok(_) => ("running (no live lease)", Activity::Uncertain),
            Err(_) => ("running (lease could not be verified)", Activity::Uncertain),
        },
        "cancelling" => match lease {
            Ok(LeaseStatus::Live) => ("cancelling", Activity::Active),
            _ if before_launch => ("cancelled (receipt update pending)", Activity::Inactive),
            Ok(_) => ("cancelling (no live lease)", Activity::Uncertain),
            Err(_) => (
                "cancelling (lease could not be verified)",
                Activity::Uncertain,
            ),
        },
        "cancelled" => ("cancelled", Activity::Inactive),
        "uncertain" => ("uncertain", Activity::Uncertain),
        "not_started" if not_started_reason.is_some() => ("not_started", Activity::Inactive),
        "not_started" => (
            "uncertain (unverified pre-launch evidence)",
            Activity::Uncertain,
        ),
        "staged" => ("staged", Activity::Inactive),
        "completed" => ("completed", Activity::Inactive),
        "cleaning" => ("cleaning", Activity::Inactive),
        "cleaned" => ("cleaned", Activity::Inactive),
        _ => return Err("unknown receipt state".into()),
    };
    let submitter = display(&receipt, "submitter", 120)?.to_owned();
    let topic = display(&receipt, "topic", 120)?.to_owned();
    let reason = display(&receipt, "reason", 480)?.to_owned();
    let requested_by = match receipt.get("requested_by") {
        Some(value) if !value.is_null() => Some(display(&receipt, "requested_by", 120)?.to_owned()),
        _ => None,
    };
    let workspace_kib = has_workspace.map_err(Clone::clone).and_then(|present| {
        if !present {
            return Ok(None);
        }
        let workspace = config.workspace(id);
        private_dir(&workspace, false).and_then(|()| allocated_kib(&workspace).map(Some))
    });
    Ok(Job {
        id: id.to_owned(),
        submitter,
        requested_by,
        topic,
        reason,
        state,
        activity,
        timeout_seconds: receipt[job_deadline::FIELD].as_u64(),
        timing: timing::evidence(&receipt),
        prover_timeout_seconds: receipt[proof_room_dispatch::PROVER_TIMEOUT].as_u64(),
        stop_reason: cancel::StopReason::read(&receipt),
        uncertainty_reason: Uncertainty::read(&receipt),
        not_started_reason,
        control_kib: allocated_kib(&config.control(id)),
        workspace_kib,
    })
}

pub(super) fn report(config: &Config, install: Option<&Path>) -> String {
    let control_root = config.root.join("control");
    let workspace_root = config.root.join("workspaces");
    let controls = entries(&control_root);
    let mut workspaces = entries(&workspace_root);
    let mut unmatched_controls = Vec::new();
    let mut jobs = Vec::new();
    if let Ok(controls) = &controls {
        for entry in controls {
            let control = control_root.join(entry);
            let Some(id) = entry.to_str().filter(|id| hex(id, 32)) else {
                unmatched_controls.push((control, "entry has no job ID".into()));
                continue;
            };
            let job = private_dir(&control, false).and_then(|()| {
                if !exists(&control.join("receipt.json"))? {
                    return Err("receipt absent".into());
                }
                let workspace = workspaces.as_ref().map(|entries| entries.contains(entry));
                read_job(config, id, workspace)
            });
            match job {
                Ok(job) => {
                    if let Ok(workspaces) = &mut workspaces {
                        workspaces.remove(entry);
                    }
                    jobs.push(job);
                }
                Err(error) => unmatched_controls.push((control, error)),
            }
        }
    }
    jobs.sort_unstable_by(|left, right| {
        let size = |job: &Job| {
            job.control_kib
                .as_ref()
                .copied()
                .unwrap_or(0)
                .saturating_add(
                    job.workspace_kib
                        .as_ref()
                        .ok()
                        .copied()
                        .flatten()
                        .unwrap_or(0),
                )
        };
        size(right)
            .cmp(&size(left))
            .then_with(|| left.id.cmp(&right.id))
    });

    // Measure the entire state directory independently so it includes orphans,
    // registry files, and entries that cannot be attributed to a job.
    let total = match (&controls, &workspaces) {
        (Err(error), _) | (_, Err(error)) => Err(error.clone()),
        _ => allocated_kib(&config.root),
    };
    let mut output = String::new();
    writeln!(output, "Worker {:?}", config.worker).unwrap();
    writeln!(
        output,
        "Job state at {:?}: {} (includes unmatched entries)",
        config.root,
        usage(&total)
    )
    .unwrap();
    writeln!(output, "  Control root: {control_root:?}").unwrap();
    writeln!(output, "  Workspace root: {workspace_root:?}").unwrap();
    if let Some(path) = install {
        writeln!(
            output,
            "Worker installation at {path:?}: {}",
            usage(&allocated_kib(path))
        )
        .unwrap();
    }
    writeln!(
        output,
        "Measurements are independent, stay on each filesystem, and do not follow symlinks."
    )
    .unwrap();

    for activity in [Activity::Active, Activity::Inactive, Activity::Uncertain] {
        let group: Vec<_> = jobs.iter().filter(|job| job.activity == activity).collect();
        writeln!(output, "\n{} jobs ({})", activity.heading(), group.len()).unwrap();
        for job in group {
            let workspace = match &job.workspace_kib {
                Ok(None) => "absent".into(),
                Ok(Some(kib)) => usage(&Ok(*kib)),
                Err(error) => format!("unavailable ({error})"),
            };
            writeln!(
                output,
                "  {}  {}  control {}, workspace {workspace}",
                job.id,
                job.state,
                usage(&job.control_kib)
            )
            .unwrap();
            writeln!(
                output,
                "    Submitter {:?}  Topic {:?}",
                job.submitter, job.topic
            )
            .unwrap();
            if let Some(requested_by) = &job.requested_by {
                writeln!(output, "    Requested by {requested_by:?}").unwrap();
            }
            writeln!(output, "    Reason {:?}", job.reason).unwrap();
            if let Some(timing) = job.timing {
                let number = |value: Option<u64>| {
                    value.map_or_else(|| "unknown".into(), |value| value.to_string())
                };
                let overlap =
                    timing.later_overlap.map_or(
                        "unknown",
                        |overlap| {
                            if overlap {
                                "yes"
                            } else {
                                "no"
                            }
                        },
                    );
                writeln!(
                    output,
                    "    Timing-sensitive (admission wait ms {}, execution ms {}, other executions at start {}, later overlap {overlap})",
                    number(timing.admission_wait_ms),
                    number(timing.execution_ms),
                    number(timing.other_executions_at_start),
                ).unwrap();
            }
            if let Some(seconds) = job.timeout_seconds {
                if job.stop_reason == Some(cancel::StopReason::Timeout) {
                    writeln!(output, "    Execution time limit reached ({seconds}s)").unwrap();
                } else {
                    writeln!(output, "    Execution time limit ({seconds}s)").unwrap();
                }
            }
            if let Some(seconds) = job.prover_timeout_seconds {
                if job.stop_reason == Some(cancel::StopReason::ProverTimeout) {
                    writeln!(output, "    Prover time limit reached ({seconds}s)").unwrap();
                } else {
                    writeln!(output, "    Prover time limit ({seconds}s)").unwrap();
                }
            }
            if let Some(reason) = job.uncertainty_reason {
                writeln!(output, "    {}", reason.description()).unwrap();
            }
            if let Some(reason) = job.not_started_reason {
                writeln!(output, "    {}", reason.description()).unwrap();
            }
        }
    }
    writeln!(output, "\nUnmatched or unverified entries").unwrap();
    match controls {
        Ok(_) => {
            writeln!(output, "  Control ({})", unmatched_controls.len()).unwrap();
            for (path, reason) in unmatched_controls {
                writeln!(
                    output,
                    "    {path:?}: {} ({reason:?})",
                    usage(&allocated_kib(&path))
                )
                .unwrap();
            }
        }
        Err(error) => writeln!(output, "  Control entries unavailable: {error:?}").unwrap(),
    }
    match workspaces {
        Ok(workspaces) => {
            writeln!(output, "  Workspace ({})", workspaces.len()).unwrap();
            for entry in workspaces {
                let path = workspace_root.join(entry);
                writeln!(output, "    {path:?}: {}", usage(&allocated_kib(&path))).unwrap();
            }
        }
        Err(error) => writeln!(output, "  Workspace entries unavailable: {error:?}").unwrap(),
    }
    output
}
