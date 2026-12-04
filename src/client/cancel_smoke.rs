use super::{
    atomic_write, create_run,
    execution::{self, Destination, ExecOptions, VIEW_LIMIT},
    io_error, job_command, logs, prepare_artifacts,
    provider_smoke::{self, Provider},
    public_job, random_id, read_record, save,
    snapshot::{self, StageRequest},
    ssh_command, storage_root, watch, Configured, Route, DEADLINE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    num::NonZeroU64,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TOPIC: &str = "cancel-smoke";
const REQUESTED_BY: &str = "cancel smoke";
const OUTPUT: &str = "result.txt";
const PROGRESS: &str = "progress.txt";
const READY: &str = "voff cancellation child ready\n";
const DIAGNOSTIC: &str = "voff cancellation child diagnostic\n";
const LATE: &str = "voff cancellation child reached its deadline\n";
const MARKER_DELAY: Duration = Duration::from_secs(12);
const POLL: Duration = Duration::from_millis(150);

fn fixture_script() -> String {
    format!(
        r#"set -eu
(
    trap '' TERM
    printf '%s\n' '{}'
    printf '%s\n' '{}' >&2
    /bin/sleep "$1"
    printf '%s\n' '{}'
    /bin/cp input.txt {OUTPUT}
) &
wait "$!"
"#,
        READY.trim_end(),
        DIAGNOSTIC.trim_end(),
        LATE.trim_end(),
    )
}

#[derive(Serialize, Deserialize)]
struct Job {
    id: String,
    reason: String,
    staged: Option<Value>,
    dispatch: Option<Value>,
    live: Option<Value>,
    live_logs: Option<Value>,
    terminal: Option<Value>,
    terminal_logs: Option<Value>,
    collection: Option<Value>,
    cleaned: Option<Value>,
    cleaned_status: Option<Value>,
    retained_logs: Option<Value>,
    diagnostic_logs: Option<Value>,
    log_error: Option<String>,
}

impl Job {
    fn new(reason: &str) -> Result<Self, String> {
        Ok(Self {
            id: random_id()?,
            reason: reason.into(),
            staged: None,
            dispatch: None,
            live: None,
            live_logs: None,
            terminal: None,
            terminal_logs: None,
            collection: None,
            cleaned: None,
            cleaned_status: None,
            retained_logs: None,
            diagnostic_logs: None,
            log_error: None,
        })
    }

    fn expected_output(&self) -> String {
        format!("voff cancellation fixture {}\n", self.id)
    }

    fn public_view(&self, value: &Value, route: &Route, submitter: &str) -> Result<Value, String> {
        let view = public_job(value, route, submitter, Some(&self.id))?;
        self.verify_binding(&view)?;
        Ok(view)
    }

    fn verify_binding(&self, value: &Value) -> Result<(), String> {
        let dispatch = self
            .dispatch
            .as_ref()
            .expect("dispatched cancellation fixture");
        if [
            "kind",
            "mode",
            "provider",
            "policy_sha256",
            "outputs",
            crate::job_deadline::FIELD,
        ]
        .iter()
        .any(|field| value[*field] != dispatch[*field])
        {
            return Err(format!(
                "Cancellation job {} changed its dispatch binding: {value}",
                self.id
            ));
        }
        self.verify_staging(value)
    }

    fn verify_staging(&self, value: &Value) -> Result<(), String> {
        let staged = self.staged.as_ref().expect("staged cancellation fixture");
        if ["manifest_sha256", "topic", "reason", "requested_by"]
            .iter()
            .any(|field| value[*field] != staged[*field])
        {
            return Err(format!(
                "Cancellation job {} changed its staging binding: {value}",
                self.id
            ));
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    v: u8,
    selection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_child: Option<ProviderChild>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_progress: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_recovery_error: Option<String>,
    host: String,
    route: Route,
    submitter: Option<String>,
    artifact_dir: PathBuf,
    started_ms: u128,
    elapsed_ms: Option<u128>,
    outcome: String,
    error: Option<String>,
    marker_delay_ms: u64,
    marker_deadline_ms: Option<u64>,
    before_cursor: Option<String>,
    events: Vec<Value>,
    replay_verified: bool,
    cancel_attempts: Vec<CancelAttempt>,
    jobs: [Job; 2],
}

#[derive(Clone, Serialize, Deserialize)]
struct CancelAttempt {
    reply: Option<Value>,
    error: Option<String>,
    retryable: bool,
}

#[derive(Serialize, Deserialize)]
struct ProviderChild {
    pid: u32,
    ready_ms: u64,
}

impl CancelAttempt {
    fn into_reply(self) -> Result<Value, String> {
        match self.reply {
            Some(reply) => Ok(reply),
            None => Err(self.error.expect("unresolved cancellation request")),
        }
    }
}

pub(super) fn smoke(settings: Configured, config: Option<&Path>) -> Result<(), String> {
    let (path, artifacts) = run_with(settings, config, MARKER_DELAY, None, ssh_command)?;
    println!(
        "Cancellation smoke passed. The cancelled child stopped, the sibling finished, and both cleanup receipts were verified. Receipt saved at {}",
        path.display()
    );
    println!("Verified sibling artifact saved at {}", artifacts.display());
    Ok(())
}

pub(super) fn smoke_provider(
    provider: Provider,
    settings: Configured,
    config: Option<&Path>,
    requested: bool,
) -> Result<(), String> {
    let Some(submitter) =
        provider_smoke::check_available(provider, &settings.route, requested, &mut ssh_command)?
    else {
        println!(
            "{} cancellation smoke skipped. This submitter has no configured route on the selected worker.",
            provider.name
        );
        return Ok(());
    };
    let (path, artifacts) = run_with(
        settings,
        config,
        MARKER_DELAY,
        Some((provider, submitter)),
        ssh_command,
    )?;
    println!(
        "{} cancellation smoke passed. The model-invoked child stopped, the sibling finished, and both cleanup receipts were verified. Receipt saved at {}",
        provider.name, path.display()
    );
    println!("Verified artifacts saved at {}", artifacts.display());
    Ok(())
}

fn run_with(
    settings: Configured,
    config: Option<&Path>,
    marker_delay: Duration,
    target: Option<(Provider, String)>,
    mut command: impl FnMut(&Route) -> Command,
) -> Result<(PathBuf, PathBuf), String> {
    let start = Instant::now();
    let run_id = random_id()?;
    let state = storage_root(&settings.state_dir, "smoke", true)?
        .ok_or("configured smoke state directory is missing")?
        .join(&run_id);
    create_run(&state)?;
    let path = state.join("receipt.json");
    let artifacts = settings.artifact_dir.join("artifacts").join(run_id);
    let (provider, submitter) = match target {
        Some((provider, submitter)) => (Some(provider), Some(submitter)),
        None => (None, None),
    };
    let mut receipt = Receipt {
        v: 2,
        selection: "cancel".into(),
        provider: provider.map(|provider| provider.id.to_owned()),
        provider_child: None,
        provider_progress: None,
        provider_recovery_error: None,
        host: settings.host,
        route: settings.route,
        submitter,
        artifact_dir: artifacts.clone(),
        started_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
        elapsed_ms: None,
        outcome: "running".into(),
        error: None,
        marker_delay_ms: marker_delay
            .as_millis()
            .try_into()
            .map_err(|error| format!("invalid cancellation smoke fixture duration: {error}"))?,
        marker_deadline_ms: None,
        before_cursor: None,
        events: Vec::new(),
        replay_verified: false,
        cancel_attempts: Vec::new(),
        jobs: [
            Job::new("Verify cancellation stops a running child")?,
            Job::new("Verify a sibling child finishes while another job is cancelled")?,
        ],
    };
    if receipt.jobs[0].id == receipt.jobs[1].id {
        return Err("cancellation fixtures require distinct job IDs".into());
    }
    save(&path, &receipt)?;
    println!("Cancel receipt: {}", path.display());
    println!("Cancel target job: {}", receipt.jobs[0].id);
    println!("Cancel sibling job: {}", receipt.jobs[1].id);
    let result = io::stdout()
        .flush()
        .map_err(|error| io_error("publish cancellation receipt path", error))
        .and_then(|()| {
            receipt.run(
                &settings.state_dir,
                &path,
                marker_delay,
                provider,
                &mut command,
            )
        });
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" }.into();
    if let Err(error) = result {
        receipt.error = Some(error.clone());
        save(&path, &receipt).map_err(|save_error| {
            format!(
                "{error}\nCould not save cancellation failure at {}: {save_error}",
                path.display()
            )
        })?;
        if provider.is_some() {
            let stop = receipt.stop_failed_target(&path, &mut command);
            let discard = receipt.discard_staged_sibling(&path, &mut command);
            let recovery_errors: Vec<_> = [stop, discard]
                .into_iter()
                .filter_map(Result::err)
                .collect();
            if !recovery_errors.is_empty() {
                receipt.provider_recovery_error = Some(recovery_errors.join("\n"));
            }
        }
        let diagnostic = receipt.diagnose(config, &mut command);
        let recovery_diagnostic = receipt
            .provider_recovery_error
            .as_ref()
            .map(|error| format!("Could not settle the failed provider fixture: {error}\n"))
            .unwrap_or_default();
        let save_error = save(&path, &receipt)
            .err()
            .map(|error| format!("\nCould not save cancellation diagnosis: {error}"))
            .unwrap_or_default();
        return Err(format!(
            "{error}\n{recovery_diagnostic}{diagnostic}Cancel receipt at {}{save_error}",
            path.display()
        ));
    }
    save(&path, &receipt)?;
    Ok((path, artifacts))
}

impl Receipt {
    fn run(
        &mut self,
        state_dir: &Path,
        path: &Path,
        marker_delay: Duration,
        provider: Option<Provider>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let submitter = match &self.submitter {
            Some(submitter) => submitter.clone(),
            None => snapshot::authenticated_submitter(&self.route, command)?,
        };
        self.submitter = Some(submitter.clone());
        let state = path.parent().expect("cancellation receipt directory");
        prepare_artifacts(&self.artifact_dir, state, true)?;
        for index in 0..self.jobs.len() {
            let job = &self.jobs[index];
            let source = state.join(&job.id);
            create_run(&source)?;
            atomic_write(&source.join("input.txt"), job.expected_output().as_bytes())?;
            if let Some(provider) = provider.filter(|_| index == 0) {
                atomic_write(
                    &source.join("job.sh"),
                    provider_smoke::cancellation_script(provider).as_bytes(),
                )?;
                atomic_write(
                    &source.join("child.sh"),
                    provider_smoke::CANCELLATION_CHILD.as_bytes(),
                )?;
                if provider.id == "codex" {
                    atomic_write(
                        &source.join("codex-tool.pl"),
                        provider_smoke::CANCELLATION_CODEX_TOOL.as_bytes(),
                    )?;
                }
            }
            let stage = StageRequest {
                id: &job.id,
                topic: TOPIC,
                reason: &job.reason,
                requested_by: REQUESTED_BY,
            };
            self.jobs[index].staged = Some(snapshot::stage_on(
                &self.route,
                &submitter,
                &source,
                &stage,
                command,
            )?);
            save(path, self)?;
        }
        self.before_cursor = Some(self.events_after(&submitter, None, command)?.0);
        save(path, self)?;
        let argv = [
            "/bin/bash".into(),
            "--noprofile".into(),
            "--norc".into(),
            "-c".into(),
            fixture_script(),
            "voff-cancel-smoke".into(),
            marker_delay.as_secs().to_string(),
        ];
        // Observe the target's child before launching the sibling. The sibling's
        // late marker then provides a lower bound on how long we observed the target.
        for index in 0..self.jobs.len() {
            let id = &self.jobs[index].id;
            let target_provider = provider.filter(|_| index == 0);
            let request = if let Some(provider) = target_provider {
                let argv = [
                    "/bin/sh".into(),
                    "job.sh".into(),
                    id.clone(),
                    marker_delay.as_secs().to_string(),
                ];
                // Bound recovery even if the submitter disappears before cancellation.
                let timeout =
                    NonZeroU64::new(provider.deadline.as_secs() + marker_delay.as_secs() + 30);
                execution::exec_request_with_options(
                    id,
                    "llm",
                    Some(provider.id),
                    &[PROGRESS],
                    &argv,
                    ExecOptions {
                        timeout,
                        ..ExecOptions::default()
                    },
                )?
            } else {
                execution::exec_request(id, "standard", None, &[OUTPUT], &argv)?
            };
            self.jobs[index].dispatch = Some(execution::execute_on(
                &self.route,
                &submitter,
                state_dir,
                request,
                command,
            )?);
            save(path, self)?;
            self.wait_for_ready(index, target_provider, &submitter, path, command)?;
        }

        let accepted = self.cancel_with_retry(&submitter, path, command)?;
        if !matches!(accepted["state"].as_str(), Some("cancelling" | "cancelled")) {
            return Err(format!("Worker did not accept cancellation: {accepted}"));
        }
        self.wait_for_exit(0, "cancelled", &submitter, path, command)?;
        let retry = self
            .request_cancel(&submitter, path, command)?
            .into_reply()?;
        let repeated = self
            .request_cancel(&submitter, path, command)?
            .into_reply()?;
        let target = self.jobs[0]
            .terminal
            .as_ref()
            .expect("cancelled fixture status");
        if stable_receipt(retry) != stable_receipt(target.clone())
            || stable_receipt(repeated) != stable_receipt(target.clone())
            || accepted["cancel_requested_ms"] != target["cancel_requested_ms"]
        {
            return Err("Retried cancellation changed the recorded outcome".into());
        }

        self.wait_for_exit(1, "completed", &submitter, path, command)?;
        self.marker_deadline_ms = Some(self.verify_timing()?);
        // Inspect the cancelled log after the sibling has passed the target's
        // marker deadline. A surviving child would have appended its marker.
        for index in 0..self.jobs.len() {
            self.jobs[index].terminal_logs = Some(self.fetch_logs(index, &submitter, command)?);
            save(path, self)?;
            let logs = self.jobs[index].terminal_logs.as_ref().unwrap();
            if index == 0 && provider.is_some() {
                let ready = self.jobs[index]
                    .live_logs
                    .as_ref()
                    .expect("provider readiness");
                self.verify_provider_log(logs, ready["stdout"]["text"].as_str().unwrap())?;
                continue;
            }
            let expected = if index == 0 {
                READY.to_owned()
            } else {
                format!("{READY}{LATE}")
            };
            self.verify_logs(index, logs, &expected)?;
        }
        if provider.is_some() {
            self.verify_provider_progress(&submitter, path, command)?;
        }

        let saved: Self = read_record(path)?;
        let after = saved
            .before_cursor
            .as_deref()
            .ok_or("missing saved cancellation watch cursor")?;
        let (_, events) = self.events_after(&submitter, Some(after), command)?;
        self.events = events;
        save(path, self)?;
        self.verify_events()?;
        let (_, replay) = self.events_after(&submitter, Some(after), command)?;
        if self.events != replay {
            return Err(
                "Reconnecting with the cancellation watch cursor changed fixture events".into(),
            );
        }
        self.replay_verified = true;
        save(path, self)?;
        self.cleanup(&submitter, path, command)
    }

    fn job_request(
        &self,
        index: usize,
        submitter: &str,
        op: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        let job = &self.jobs[index];
        let value = execution::control(
            &self.route,
            json!({"v": 1, "op": op, "id": job.id}),
            VIEW_LIMIT,
            command,
        )
        .map_err(|error| format!("Cancellation job {} {op} failed: {error}", job.id))?;
        job.public_view(&value, &self.route, submitter)
    }

    fn request_cancel(
        &mut self,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<CancelAttempt, String> {
        let job = &self.jobs[0];
        let result = execution::control(
            &self.route,
            json!({"v": 1, "op": "cancel", "id": job.id}),
            VIEW_LIMIT,
            command,
        );
        let retryable = result.as_ref().is_err_and(|error| lost_cancel_reply(error));
        let result = result.and_then(|value| job.public_view(&value, &self.route, submitter));
        let (reply, error) = match result {
            Ok(reply) => (Some(reply), None),
            Err(error) => (
                None,
                Some(format!(
                    "Cancellation job {} cancel failed: {error}",
                    job.id
                )),
            ),
        };
        let attempt = CancelAttempt {
            reply,
            error,
            retryable,
        };
        self.cancel_attempts.push(attempt.clone());
        save(path, self)?;
        Ok(attempt)
    }

    fn cancel_with_retry(
        &mut self,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        let first = self.request_cancel(submitter, path, command)?;
        if first.retryable {
            self.request_cancel(submitter, path, command)?.into_reply()
        } else {
            first.into_reply()
        }
    }

    fn stop_failed_target(
        &mut self,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let target = &self.jobs[0];
        if target.dispatch.is_none()
            || target.terminal.as_ref().is_some_and(|view| {
                matches!(
                    view["state"].as_str(),
                    Some("cancelled" | "completed" | "uncertain" | "not_started")
                )
            })
        {
            return Ok(());
        }
        let submitter = self
            .submitter
            .as_ref()
            .expect("dispatched provider job")
            .clone();
        let view = self.job_request(0, &submitter, "status", command)?;
        if matches!(view["state"].as_str(), Some("running" | "cancelling")) {
            let accepted = self.cancel_with_retry(&submitter, path, command)?;
            match accepted["state"].as_str() {
                Some("cancelling") => {
                    return self.wait_for_exit(0, "cancelled", &submitter, path, command);
                }
                Some("cancelled" | "completed" | "uncertain" | "not_started") => {
                    self.jobs[0].terminal = Some(accepted);
                }
                _ => {
                    return Err(format!(
                        "Worker did not stop the failed cancellation fixture: {accepted}"
                    ))
                }
            }
        } else {
            self.jobs[0].terminal = Some(view);
        }
        save(path, self)
    }

    fn discard_staged_sibling(
        &mut self,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let sibling = &self.jobs[1];
        if sibling.staged.is_none() || sibling.dispatch.is_some() {
            return Ok(());
        }
        let submitter = self.submitter.as_deref().expect("staged sibling");
        let mut request = |op| {
            let value = execution::control(
                &self.route,
                json!({"v": 1, "op": op, "id": sibling.id}),
                VIEW_LIMIT,
                command,
            )?;
            let view = public_job(&value, &self.route, submitter, Some(&sibling.id))?;
            sibling.verify_staging(&view)?;
            Ok::<_, String>(view)
        };
        let staged = request("status")?;
        if staged["state"] != "staged" {
            return Ok(());
        }
        let discarded = request("discard-snapshot")?;
        let status = request("status")?;
        self.jobs[1].cleaned = Some(discarded.clone());
        self.jobs[1].cleaned_status = Some(status.clone());
        save(path, self)?;
        if discarded["state"] != "cleaned"
            || discarded["cleaned_ms"].as_u64().is_none()
            || discarded["invocations"] != 0
            || stable_receipt(discarded) != stable_receipt(status)
        {
            return Err(
                "Could not verify the unlaunched cancellation sibling was discarded".into(),
            );
        }
        Ok(())
    }

    fn wait_for_ready(
        &mut self,
        index: usize,
        provider: Option<Provider>,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let start = Instant::now();
        let deadline = provider.map_or(DEADLINE, |provider| provider.deadline);
        loop {
            let view = self.job_request(index, submitter, "status", command)?;
            let job = &mut self.jobs[index];
            let activity = &view["activity"];
            if view["state"] != "running" || start.elapsed() >= deadline {
                job.terminal = Some(view.clone());
                return Err(format!(
                    "Cancellation job {} did not reach child readiness: {view}",
                    job.id
                ));
            }
            if activity["live"] != true || activity["observed_ms"].as_u64().is_none() {
                job.live = Some(view.clone());
                return Err(format!(
                    "Cannot observe live activity for cancellation job {}: {view}",
                    job.id
                ));
            }
            if provider.is_some() {
                if activity["stdout_bytes"]
                    .as_u64()
                    .is_some_and(|bytes| bytes > 0)
                    && view["invocations"] == 1
                {
                    job.live = Some(view);
                    let logs = self.fetch_logs(index, submitter, command)?;
                    self.jobs[index].live_logs = Some(logs);
                    save(path, self)?;
                    let logs = self.jobs[index].live_logs.as_ref().unwrap();
                    let line = logs["stdout"]["text"].as_str().unwrap();
                    self.verify_provider_log(logs, line)?;
                    self.provider_child = Some(parse_provider_child(line, &self.jobs[index].id)?);
                    return save(path, self);
                }
                thread::sleep(POLL);
                continue;
            }
            if activity["stdout_bytes"] == READY.len()
                && activity["stderr_bytes"] == DIAGNOSTIC.len()
                && view["invocations"] == 1
            {
                job.live = Some(view);
                self.jobs[index].live_logs = Some(self.fetch_logs(index, submitter, command)?);
                save(path, self)?;
                return self.verify_logs(
                    index,
                    self.jobs[index].live_logs.as_ref().unwrap(),
                    READY,
                );
            }
            thread::sleep(POLL);
        }
    }

    fn wait_for_exit(
        &mut self,
        index: usize,
        expected: &str,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let start = Instant::now();
        loop {
            let view = self.job_request(index, submitter, "status", command)?;
            if matches!(view["state"].as_str(), Some("running" | "cancelling"))
                && start.elapsed() < DEADLINE
            {
                thread::sleep(POLL);
                continue;
            }
            self.jobs[index].terminal = Some(view.clone());
            save(path, self)?;
            if view["state"] != expected
                || view["activity"]["live"] != false
                || view["invocations"] != 1
            {
                return Err(format!(
                    "Cancellation job {} did not finish as {expected}: {view}",
                    self.jobs[index].id
                ));
            }
            return Ok(());
        }
    }

    fn verify_timing(&self) -> Result<u64, String> {
        let [target, sibling] = &self.jobs;
        let target_live = target.live.as_ref().expect("target readiness");
        let sibling_live = sibling.live.as_ref().expect("sibling readiness");
        let cancelled = target.terminal.as_ref().expect("cancelled status");
        let completed = sibling.terminal.as_ref().expect("sibling terminal status");
        let (
            Some(started),
            Some(ready),
            Some(requested),
            Some(finished),
            Some(sibling_started),
            Some(sibling_ready),
            Some(sibling_finished),
        ) = (
            cancelled["started_ms"].as_u64(),
            target_live["activity"]["observed_ms"].as_u64(),
            cancelled["cancel_requested_ms"].as_u64(),
            cancelled["finished_ms"].as_u64(),
            completed["started_ms"].as_u64(),
            sibling_live["activity"]["observed_ms"].as_u64(),
            completed["finished_ms"].as_u64(),
        )
        else {
            return Err("Cancellation smoke is missing a fixture execution time".into());
        };
        let earliest_marker = if let Some(child) = &self.provider_child {
            if !(started <= child.ready_ms && child.ready_ms <= ready)
                || !cancelled["stop_reason"].is_null()
                || !has_native_outcome(cancelled)
            {
                return Err(format!(
                    "Provider cancellation did not record a live child and a native cancellation outcome: {cancelled}"
                ));
            }
            child.ready_ms.saturating_add(self.marker_delay_ms)
        } else {
            started.saturating_add(self.marker_delay_ms)
        };
        let marker_deadline = ready.saturating_add(self.marker_delay_ms);
        if cancelled["started_ms"] != target_live["started_ms"]
            || completed["started_ms"] != sibling_live["started_ms"]
            || started > ready
            || ready > sibling_started
            || sibling_started > sibling_ready
            || sibling_ready > requested
            || requested > finished
            || finished >= earliest_marker
            || sibling_finished < marker_deadline
            || sibling_finished <= finished
            || completed["exit_code"] != 0
            || !completed["signal"].is_null()
            || !completed["cancel_requested_ms"].is_null()
        {
            return Err(format!(
                "Cancellation or sibling timing did not establish that the target child stopped before its marker. Target started at {started}, ready by {ready}, cancellation requested at {requested}, finished at {finished}, earliest marker at {earliest_marker}. Sibling started at {sibling_started}, ready by {sibling_ready}, finished at {sibling_finished}.",
            ));
        }
        Ok(marker_deadline)
    }

    fn fetch_logs(
        &self,
        index: usize,
        submitter: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        logs::fetch(
            &mut |route, request| snapshot::control_request(route, request, 256 * 1024, command),
            &self.route,
            submitter,
            &self.jobs[index].id,
        )
    }

    fn verify_logs(&self, index: usize, value: &Value, stdout: &str) -> Result<(), String> {
        for (name, expected) in [("stdout", stdout), ("stderr", DIAGNOSTIC)] {
            let stream = &value[name];
            if stream["text"] != expected
                || stream["bytes"] != expected.len()
                || stream["total_bytes"] != expected.len()
                || stream["available"] != true
            {
                return Err(format!(
                    "Cancellation job {} returned unexpected {name}: {stream}",
                    self.jobs[index].id
                ));
            }
        }
        Ok(())
    }

    fn verify_provider_log(&self, value: &Value, ready: &str) -> Result<(), String> {
        let stream = &value["stdout"];
        if stream["text"] != ready
            || stream["bytes"] != ready.len()
            || stream["total_bytes"] != ready.len()
            || stream["available"] != true
        {
            return Err(format!(
                "Cancellation job {} returned unexpected provider child output: {stream}",
                self.jobs[0].id
            ));
        }
        Ok(())
    }

    fn verify_provider_progress(
        &mut self,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let target = &self.jobs[0];
        let artifact_path = self.artifact_dir.join(&target.id);
        let destination = Destination::open(&artifact_path)?;
        let retrieved = execution::retrieve_on(
            &self.route,
            submitter,
            &target.id,
            PROGRESS,
            &destination,
            false,
            command,
        )?;
        self.provider_progress = Some(retrieved);
        save(path, self)?;
        let retrieval = self.provider_progress.as_ref().unwrap();
        let terminal = target.terminal.as_ref().expect("verified cancellation");
        let ready = target.live_logs.as_ref().expect("provider readiness")["stdout"]["text"]
            .as_str()
            .unwrap();
        let progress = fs::read(artifact_path.join(PROGRESS))
            .map_err(|error| io_error("read verified provider child progress", error))?;
        if !verified_provider_progress(retrieval, terminal, &progress, ready) {
            return Err(format!(
                "Cancellation job {} did not retain exactly its readiness marker after the child deadline. Inspect {}.",
                target.id,
                artifact_path.join(PROGRESS).display()
            ));
        }
        Ok(())
    }

    fn events_after(
        &self,
        submitter: &str,
        after: Option<&str>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(String, Vec<Value>), String> {
        let start = Instant::now();
        let mut cursor = after.map(str::to_owned);
        let mut events = Vec::new();
        loop {
            let page = watch::page_on(&self.route, submitter, cursor.as_deref(), command)?;
            events.extend(
                page["events"]
                    .as_array()
                    .expect("validated watch page")
                    .iter()
                    .filter(|event| self.jobs.iter().any(|job| event["job_id"] == job.id))
                    .cloned(),
            );
            let next = page["next_cursor"]
                .as_str()
                .expect("validated watch cursor")
                .to_owned();
            if page["has_more"] == false {
                return Ok((next, events));
            }
            if start.elapsed() >= DEADLINE {
                return Err("Timed out reading cancellation watch history".into());
            }
            cursor = Some(next);
        }
    }

    fn verify_events(&self) -> Result<(), String> {
        for (job, expected) in [
            (&self.jobs[0], &["running", "cancelling", "cancelled"][..]),
            (&self.jobs[1], &["running", "completed"][..]),
        ] {
            let terminal = job.terminal.as_ref().expect("verified terminal status");
            let events: Vec<_> = self
                .events
                .iter()
                .filter(|event| event["job_id"] == job.id)
                .collect();
            let kinds: Vec<_> = events
                .iter()
                .filter_map(|event| event["kind"].as_str())
                .collect();
            if kinds != expected
                || events.iter().any(|event| {
                    event["topic"] != TOPIC
                        || event["reason"] != job.reason
                        || event["requested_by"] != REQUESTED_BY
                })
            {
                return Err(format!(
                    "Cancellation job {} returned unexpected watch events: {events:?}",
                    job.id
                ));
            }
            let last = events.last().expect("terminal watch event");
            if last["exit_code"] != terminal["exit_code"]
                || last["signal"] != terminal["signal"]
                || last["stop_reason"] != terminal["stop_reason"]
                || last["observed_ms"].as_u64() < terminal["finished_ms"].as_u64()
                || (terminal["state"] == "cancelled"
                    && events[1..]
                        .iter()
                        .any(|event| event["started_ms"] != terminal["started_ms"]))
            {
                return Err(format!(
                    "Cancellation job {} returned inconsistent terminal watch evidence: {last}",
                    job.id
                ));
            }
        }
        Ok(())
    }

    fn cleanup(
        &mut self,
        submitter: &str,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let sibling = &self.jobs[1];
        let artifact_path = self.artifact_dir.join(&sibling.id);
        let destination = Destination::open(&artifact_path)?;
        let collection =
            execution::collect_on(&self.route, submitter, &sibling.id, &destination, command)?;
        let output = fs::read(artifact_path.join(OUTPUT))
            .map_err(|error| io_error("read verified sibling artifact", error))?;
        if output != sibling.expected_output().as_bytes()
            || !collection["files"]
                .as_array()
                .is_some_and(|files| matches!(files.as_slice(), [file] if file["path"] == OUTPUT))
        {
            return Err(format!(
                "Cancellation sibling {} produced unexpected artifact bytes",
                sibling.id
            ));
        }
        let hash = collection["manifest_sha256"]
            .as_str()
            .expect("verified manifest digest")
            .to_owned();
        self.jobs[1].collection = Some(collection);
        save(path, self)?;

        self.jobs[0].cleaned = Some(self.job_request(0, submitter, "discard-snapshot", command)?);
        save(path, self)?;
        self.jobs[1].cleaned = Some(execution::clean_on(
            &self.route,
            submitter,
            &self.jobs[1].id,
            &hash,
            command,
        )?);
        save(path, self)?;
        for index in 0..self.jobs.len() {
            self.jobs[index].cleaned_status =
                Some(self.job_request(index, submitter, "status", command)?);
            save(path, self)?;
            let job = &self.jobs[index];
            let cleaned = job.cleaned.as_ref().unwrap();
            let status = job.cleaned_status.as_ref().unwrap();
            let terminal = job.terminal.as_ref().unwrap();
            if cleaned["state"] != "cleaned"
                || cleaned["cleaned_ms"].as_u64().is_none()
                || cleaned["cleaned_ms"].as_u64() < terminal["finished_ms"].as_u64()
                || stable_receipt(cleaned.clone()) != stable_receipt(status.clone())
                || [
                    "started_ms",
                    "finished_ms",
                    "cancel_requested_ms",
                    "invocations",
                    "exit_code",
                    "signal",
                    "stop_reason",
                ]
                .iter()
                .any(|field| cleaned[*field] != terminal[*field])
            {
                return Err(format!(
                    "Cancellation job {} returned inconsistent cleanup evidence: {status}",
                    job.id
                ));
            }
            self.jobs[index].retained_logs = Some(self.fetch_logs(index, submitter, command)?);
            save(path, self)?;
            let job = &self.jobs[index];
            if job.retained_logs != job.terminal_logs {
                return Err(format!(
                    "Cancellation job {} lost retained logs after cleanup",
                    job.id
                ));
            }
        }
        Ok(())
    }

    fn diagnose(
        &mut self,
        config: Option<&Path>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> String {
        let mut diagnostic = String::new();
        for index in 0..self.jobs.len() {
            let job = &self.jobs[index];
            if job.staged.is_none() {
                continue;
            }
            let retry = job_command("logs", &job.id, &self.host, config, &self.route);
            if let Some(submitter) = &self.submitter {
                match self.fetch_logs(index, submitter, command) {
                    Ok(value) => {
                        diagnostic.push_str(&format!(
                            "Job {} {}",
                            job.id,
                            logs::render_stream("stderr", &value["stderr"])
                        ));
                        self.jobs[index].diagnostic_logs = Some(value);
                    }
                    Err(error) => {
                        diagnostic.push_str(&format!(
                            "Could not retrieve stderr for {}: {error}\n",
                            job.id
                        ));
                        self.jobs[index].log_error = Some(error);
                    }
                }
            }
            diagnostic.push_str(&format!("Inspect fixture logs with {retry}\n"));
        }
        diagnostic
    }
}

fn lost_cancel_reply(error: &str) -> bool {
    let Some(error) = error.strip_prefix("cancel reply unresolved: ") else {
        return false;
    };
    // The transport helpers currently report failures as strings. Protocol
    // errors and explicit worker rejections must fail the check immediately.
    [
        "SSH transport failed (",
        "start SSH: ",
        "wait for SSH: ",
        "read SSH reply: ",
        "send SSH request: ",
        "relay SSH transport failed (",
        "start relay SSH: ",
        "wait for relay SSH: ",
        "read relay SSH reply: ",
        "send relay request to SSH: ",
        "connect to relay socket ",
        "write relay frame: ",
        "read relay frame length: ",
        "read relay frame: ",
    ]
    .iter()
    .any(|prefix| error.starts_with(prefix))
}

fn parse_provider_child(line: &str, expected_id: &str) -> Result<ProviderChild, String> {
    let invalid = || format!("Cancellation job {expected_id} returned invalid child readiness");
    let fields: Vec<_> = line
        .strip_suffix('\n')
        .ok_or_else(invalid)?
        .split(' ')
        .collect();
    let ["ready", id, pid, ready_ms] = fields.as_slice() else {
        return Err(invalid());
    };
    let pid = pid
        .parse::<u32>()
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or_else(invalid)?;
    let ready_ms = ready_ms.parse::<u64>().map_err(|_| invalid())?;
    if *id != expected_id || line != format!("ready {id} {pid} {ready_ms}\n") {
        return Err(invalid());
    }
    Ok(ProviderChild { pid, ready_ms })
}

fn has_native_outcome(receipt: &Value) -> bool {
    match (&receipt["exit_code"], &receipt["signal"]) {
        (code, Value::Null) => code.as_u64().is_some_and(|code| code <= 255),
        (Value::Null, signal) => signal
            .as_u64()
            .is_some_and(|signal| (1..=127).contains(&signal)),
        _ => false,
    }
}

fn verified_provider_progress(
    retrieval: &Value,
    terminal: &Value,
    progress: &[u8],
    ready: &str,
) -> bool {
    retrieval["state"] == "cancelled"
        && retrieval["stop_reason"].is_null()
        && retrieval["exit_code"] == terminal["exit_code"]
        && retrieval["signal"] == terminal["signal"]
        && progress == ready.as_bytes()
}

fn stable_receipt(mut value: Value) -> Value {
    // Status samples activity anew at each request. Compare the durable fields.
    value
        .as_object_mut()
        .expect("public job receipt")
        .remove("activity");
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{fixture_worker_binary, Temp};
    use std::{os::unix::fs::PermissionsExt, process::Stdio};

    #[test]
    fn cancellation_retries_transport_errors_only() {
        for error in [
            "cancel reply unresolved: SSH transport failed (exit status: 255): \"disconnected\"",
            "cancel reply unresolved: read relay frame length: failed to fill whole buffer",
        ] {
            assert!(lost_cancel_reply(error), "{error}");
        }
        for error in [
            "worker rejected request: \"the running controller predates job cancellation\"",
            "cancel: invalid worker protocol version",
            "cancel reply unresolved: invalid SSH worker reply: expected value at line 1 column 1",
            "cancel reply unresolved: invalid relay SSH reply: expected value at line 1 column 1",
            "worker returned a different job ID",
        ] {
            assert!(!lost_cancel_reply(error), "{error}");
        }
    }

    #[test]
    fn provider_child_evidence_binds_readiness_to_the_job_and_rejects_survival() {
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let ready = format!("ready {id} 23 1000\n");
        let child = parse_provider_child(&ready, id).unwrap();
        assert_eq!(child.pid, 23);
        assert_eq!(child.ready_ms, 1000);
        assert!(parse_provider_child(&ready, "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb").is_err());
        for invalid in [
            format!("ready {id} 1 1000\n"),
            format!("ready {id} 023 1000\n"),
            format!("ready {id} 23 1000\nready {id} 24 1001\n"),
        ] {
            assert!(parse_provider_child(&invalid, id).is_err());
        }
        let terminal = json!({"state":"cancelled", "signal":15, "exit_code":null});
        assert!(verified_provider_progress(
            &terminal,
            &terminal,
            ready.as_bytes(),
            &ready
        ));
        let survived = format!("{ready}late {id} 23 13000\n");
        assert!(!verified_provider_progress(
            &terminal,
            &terminal,
            survived.as_bytes(),
            &ready
        ));
        let timeout =
            json!({"state":"cancelled", "signal":15, "exit_code":null, "stop_reason":"timeout"});
        assert!(!verified_provider_progress(
            &timeout,
            &terminal,
            ready.as_bytes(),
            &ready
        ));
        let changed = json!({"state":"cancelled", "signal":9, "exit_code":null});
        assert!(!verified_provider_progress(
            &changed,
            &terminal,
            ready.as_bytes(),
            &ready
        ));
    }

    #[test]
    fn smoke_recovers_a_lost_cancel_reply_and_preserves_unrelated_jobs() {
        let temp = Temp::new();
        let worker_state = temp.0.join("worker-state");
        let worker_config = temp.0.join("worker.json");
        let dropped_reply = temp.0.join("dropped-reply.json");
        for (name, script) in [
            ("launch-standard", "#!/bin/sh\nshift 2\nexec \"$@\"\n"),
            ("launch-lifecycle", "#!/bin/sh\nexit 99\n"),
            ("nono", "#!/bin/sh\nexit 99\n"),
        ] {
            let path = temp.0.join(name);
            fs::write(&path, script).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        assert!(account.status.success());
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        let submitter = "test-submitter";
        fs::write(
            &worker_config,
            json!({
                "state_dir": worker_state, "worker": "fixture-worker", "account": account,
                "submitter": submitter, "launcher": temp.0.join("launch-lifecycle"),
            })
            .to_string(),
        )
        .unwrap();
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "fixture-worker".into(),
            account: account.into(),
            relay: None,
            nono: None,
        };
        let settings = Configured {
            host: "synthetic".into(),
            state_dir: temp.0.join("client-state"),
            artifact_dir: temp.0.join("artifacts"),
            route: route.clone(),
        };
        let binary = fixture_worker_binary();
        let proxy = r#"
set -eu
IFS= read -r request
case "$request" in
    *'"op":"cancel"'*)
        if [ ! -e "$3" ]; then
            printf '%s\n' "$request" | "$1" worker "$2" > "$3"
            printf 'fixture transport lost the first cancellation reply\n' >&2
            exit 255
        fi
        ;;
esac
{ printf '%s\n' "$request"; /bin/cat; } | "$1" worker "$2"
"#;
        let mut command = |_: &Route| {
            let mut command = Command::new("/bin/bash");
            command
                .args(["-c", proxy, "cancel-fixture"])
                .arg(&binary)
                .arg(&worker_config)
                .arg(&dropped_reply)
                .env_remove("SSH_USER_AUTH")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        };
        let unrelated = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let unrelated_source = temp.0.join("unrelated");
        create_run(&unrelated_source).unwrap();
        fs::write(unrelated_source.join("untouched.txt"), b"unrelated bytes\n").unwrap();
        snapshot::stage_on(
            &route,
            submitter,
            &unrelated_source,
            &StageRequest {
                id: unrelated,
                topic: "unrelated fixture",
                reason: "Verify the cancellation smoke touches only its own jobs",
                requested_by: submitter,
            },
            &mut command,
        )
        .unwrap();

        let (path, artifacts) =
            run_with(settings, None, Duration::from_secs(6), None, &mut command).unwrap();
        let mut receipt: Receipt = read_record(&path).unwrap();
        assert_eq!(receipt.selection, "cancel");
        assert_eq!(receipt.outcome, "passed");
        assert!(receipt.replay_verified);
        assert_eq!(receipt.cancel_attempts.len(), 4);
        assert!(receipt.cancel_attempts[0].retryable);
        assert!(receipt.cancel_attempts[0]
            .error
            .as_deref()
            .unwrap()
            .contains("fixture transport lost the first cancellation reply"));
        let lost: Value = serde_json::from_slice(&fs::read(&dropped_reply).unwrap()).unwrap();
        assert_eq!(lost["ok"], true);
        assert_eq!(lost["result"]["state"], "cancelling");
        let [target, sibling] = &receipt.jobs;
        assert_eq!(target.terminal.as_ref().unwrap()["state"], "cancelled");
        assert_eq!(sibling.terminal.as_ref().unwrap()["state"], "completed");
        assert_eq!(
            target.terminal.as_ref().unwrap()["cancel_requested_ms"],
            lost["result"]["cancel_requested_ms"],
        );
        assert_eq!(
            fs::read_to_string(artifacts.join(&sibling.id).join(OUTPUT)).unwrap(),
            sibling.expected_output(),
        );
        let workspaces = worker_state.join("workspaces");
        for job in &receipt.jobs {
            assert_eq!(job.cleaned_status.as_ref().unwrap()["state"], "cleaned");
            assert_eq!(job.retained_logs, job.terminal_logs);
            assert!(!workspaces.join(&job.id).exists());
        }
        assert_eq!(
            fs::read(workspaces.join(unrelated).join("untouched.txt")).unwrap(),
            b"unrelated bytes\n",
        );

        let late_logs = sibling.terminal_logs.as_ref().unwrap();
        assert!(receipt.verify_logs(0, late_logs, READY).is_err());
        let early_finish = receipt.marker_deadline_ms.unwrap() - 1;
        receipt.jobs[1].terminal.as_mut().unwrap()["finished_ms"] = json!(early_finish);
        assert!(receipt.verify_timing().is_err());

        let mut unlaunched =
            Job::new("Verify an undispatched sibling is discarded on failure").unwrap();
        unlaunched.staged = Some(
            snapshot::stage_on(
                &route,
                submitter,
                &unrelated_source,
                &StageRequest {
                    id: &unlaunched.id,
                    topic: TOPIC,
                    reason: &unlaunched.reason,
                    requested_by: REQUESTED_BY,
                },
                &mut command,
            )
            .unwrap(),
        );
        receipt.jobs[1] = unlaunched;
        receipt.provider = Some("claude".into());
        receipt.outcome = "failed".into();
        let failure = path.with_file_name("failed-receipt.json");
        receipt
            .discard_staged_sibling(&failure, &mut command)
            .unwrap();
        let saved: Receipt = read_record(&failure).unwrap();
        let sibling = &saved.jobs[1];
        assert_eq!(sibling.cleaned_status.as_ref().unwrap()["state"], "cleaned");
        assert_eq!(sibling.cleaned.as_ref().unwrap()["invocations"], 0);
        assert!(!workspaces.join(&sibling.id).exists());
        assert!(workspaces.join(unrelated).join("untouched.txt").exists());
    }
}
