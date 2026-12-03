use super::{
    atomic_write, create_run,
    execution::{self, Destination, VIEW_LIMIT},
    io_error, job_command, logs, prepare_artifacts, public_job, random_id, read_record, save,
    snapshot::{self, StageRequest},
    ssh_command, storage_root, watch, Configured, Diagnosis, Route, SmokePaths, DEADLINE,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OUTPUT: &str = "result.txt";
const TOPIC: &str = "watch-smoke";
const REQUESTED_BY: &str = "watch smoke";
const FIXTURE_HOLD: Duration = Duration::from_secs(8);
const OFFLINE_INTERVAL: Duration = Duration::from_secs(FIXTURE_HOLD.as_secs() + 1);
const FAILURE_EXIT: u8 = 7;
const NOISY_STDOUT: &str = "voff watch stdout fixture\n";
const NOISY_STDERR: &str = "voff watch stderr fixture diagnostic\n";

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Fixture {
    Quiet,
    Noisy,
}

impl Fixture {
    fn reason(self) -> &'static str {
        match self {
            Self::Quiet => "Verify a quiet live job and recover its successful exit",
            Self::Noisy => "Verify live output attribution and recover a nonzero exit",
        }
    }

    fn exit_code(self) -> u8 {
        match self {
            Self::Quiet => 0,
            Self::Noisy => FAILURE_EXIT,
        }
    }

    fn script(self) -> String {
        let mut script = format!("set -eu\n/bin/cp input.txt {OUTPUT}\n");
        if matches!(self, Self::Noisy) {
            script.push_str(&format!(
                "printf '%s\\n' '{}'\nprintf '%s\\n' '{}' >&2\n",
                NOISY_STDOUT.trim_end(),
                NOISY_STDERR.trim_end(),
            ));
        }
        script.push_str(&format!(
            "/bin/sleep {}\nexit {}\n",
            FIXTURE_HOLD.as_secs(),
            self.exit_code()
        ));
        script
    }

    fn activity_matches(self, status: &Value) -> bool {
        let activity = &status["activity"];
        let (Some(started), Some(observed)) = (
            status["started_ms"].as_u64(),
            activity["observed_ms"].as_u64(),
        ) else {
            return false;
        };
        if activity["live"] != true
            || observed < started
            || activity["elapsed_ms"] != observed - started
        {
            return false;
        }
        let (stdout, stderr) = self.expected_stream_bytes();
        if activity["stdout_bytes"] != stdout || activity["stderr_bytes"] != stderr {
            return false;
        }
        match self {
            Self::Quiet => activity.get("last_output_ms") == Some(&Value::Null),
            Self::Noisy => activity["last_output_ms"]
                .as_u64()
                .is_some_and(|output| started <= output && output <= observed),
        }
    }

    fn expected_stream_bytes(self) -> (usize, usize) {
        match self {
            Self::Quiet => (0, 0),
            Self::Noisy => (NOISY_STDOUT.len(), NOISY_STDERR.len()),
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Job {
    id: String,
    fixture: Fixture,
    dispatch: Option<Value>,
    last_observation: Option<Value>,
    terminal_event: Option<Value>,
    terminal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    diagnosis: Option<Diagnosis>,
    verified_collection: Option<Value>,
    cleaned: Option<Value>,
}

impl Job {
    fn new(fixture: Fixture) -> Result<Self, String> {
        Ok(Self {
            id: random_id()?,
            fixture,
            dispatch: None,
            last_observation: None,
            terminal_event: None,
            terminal: None,
            diagnosis: None,
            verified_collection: None,
            cleaned: None,
        })
    }

    fn expected_output(&self) -> String {
        format!("voff watch fixture {}\n", self.id)
    }
}

enum Failure {
    Check(String),
    Job { index: usize, outcome: String },
}

impl From<String> for Failure {
    fn from(outcome: String) -> Self {
        Self::Check(outcome)
    }
}

#[derive(Serialize, Deserialize)]
struct Receipt {
    v: u8,
    selection: String,
    host: String,
    route: Route,
    submitter: Option<String>,
    artifact_dir: PathBuf,
    started_ms: u128,
    elapsed_ms: Option<u128>,
    outcome: String,
    error: Option<String>,
    before_cursor: Option<String>,
    replayed: bool,
    jobs: [Job; 2],
}

pub(super) fn smoke(settings: Configured, config: Option<&Path>) -> Result<(), String> {
    let (receipt, artifacts) = run_with(settings, config, ssh_command)?;
    println!(
        "Watch smoke passed. Verified live activity and replayed both exits. Receipt saved at {}",
        receipt.display()
    );
    println!("Verified artifacts saved at {}", artifacts.display());
    Ok(())
}

fn run_with(
    settings: Configured,
    config: Option<&Path>,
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
    let mut receipt = Receipt {
        v: 2,
        selection: "watch".into(),
        host: settings.host,
        route: settings.route,
        submitter: None,
        artifact_dir: artifacts.clone(),
        started_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
        elapsed_ms: None,
        outcome: "running".into(),
        error: None,
        before_cursor: None,
        replayed: false,
        jobs: [Job::new(Fixture::Quiet)?, Job::new(Fixture::Noisy)?],
    };
    save(&path, &receipt)?;
    println!("Watch receipt: {}", path.display());
    for job in &receipt.jobs {
        println!("Watch job: {}", job.id);
    }
    let paths = SmokePaths {
        receipt: &path,
        config,
    };
    let result = io::stdout()
        .flush()
        .map_err(|error| Failure::Check(io_error("publish watch receipt path", error)))
        .and_then(|()| receipt.run(&settings.state_dir, &state, &path, &mut command));
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" }.into();
    receipt.error = result.err().map(|failure| match failure {
        Failure::Check(outcome) => outcome,
        Failure::Job { index, outcome } => {
            receipt.record_failure(index, outcome, paths, &mut command)
        }
    });
    let saved = save(&path, &receipt);
    if let Some(error) = receipt.error {
        let save_error = saved
            .err()
            .map(|error| format!("\nCould not save watch failure: {error}"))
            .unwrap_or_default();
        let statuses: Vec<_> = receipt
            .jobs
            .iter()
            .map(|job| job_command("status", &job.id, &receipt.host, config, &receipt.route))
            .collect();
        return Err(format!(
            "{error}\nInspect the fixture jobs with {}\nWatch receipt at {}{save_error}",
            statuses.join(" and "),
            path.display()
        ));
    }
    saved?;
    Ok((path, artifacts))
}

impl Receipt {
    fn run(
        &mut self,
        state_dir: &Path,
        state: &Path,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), Failure> {
        let submitter = snapshot::authenticated_submitter(&self.route, command)?;
        self.submitter = Some(submitter.clone());
        prepare_artifacts(&self.artifact_dir, state, true)?;
        for job in &self.jobs {
            let source = state.join(&job.id);
            create_run(&source)?;
            atomic_write(&source.join("input.txt"), job.expected_output().as_bytes())?;
            let stage = StageRequest {
                id: &job.id,
                topic: TOPIC,
                reason: job.fixture.reason(),
                requested_by: REQUESTED_BY,
            };
            snapshot::stage_on(&self.route, &submitter, &source, &stage, command)?;
        }

        let (cursor, _) = self.catch_up(&submitter, None, command)?;
        self.before_cursor = Some(cursor);
        save(path, self)?;
        for index in 0..self.jobs.len() {
            let job = &mut self.jobs[index];
            let argv = [
                "/bin/bash".into(),
                "--noprofile".into(),
                "--norc".into(),
                "-c".into(),
                job.fixture.script(),
            ];
            let request = execution::exec_request(&job.id, "standard", None, &[OUTPUT], &argv)?;
            job.dispatch = Some(execution::execute_on(
                &self.route,
                &submitter,
                state_dir,
                request,
                command,
            )?);
            save(path, self)?;
        }
        for index in 0..self.jobs.len() {
            self.observe_live(index, &submitter, command)
                .map_err(|outcome| Failure::Job { index, outcome })?;
            save(path, self)?;
        }

        // The status requests have closed. Leave the jobs enough time to
        // finish without any transport requests, then reload the saved cursor.
        thread::sleep(OFFLINE_INTERVAL);
        let saved: Self = read_record(path)?;
        let after = saved
            .before_cursor
            .as_deref()
            .ok_or_else(|| "missing saved watch cursor".to_owned())?;
        let (_, events) = self.catch_up(&submitter, Some(after), command)?;
        for job in &mut self.jobs {
            job.terminal_event = events
                .iter()
                .find(|event| event["job_id"] == job.id)
                .cloned();
        }
        save(path, self)?;
        for (index, job) in self.jobs.iter().enumerate() {
            let event = job.terminal_event.as_ref().ok_or_else(|| Failure::Job {
                index,
                outcome: format!(
                    "Watch did not recover the terminal event for job {}",
                    job.id
                ),
            })?;
            if event["kind"] != "completed"
                || event["exit_code"] != job.fixture.exit_code()
                || event["signal"] != Value::Null
                || event["topic"] != TOPIC
                || event["reason"] != job.fixture.reason()
                || event["requested_by"] != REQUESTED_BY
            {
                return Err(Failure::Job {
                    index,
                    outcome: format!(
                        "Watch job {} returned an unexpected terminal event: {event}",
                        job.id
                    ),
                });
            }
        }
        let (_, replay) = self.catch_up(&submitter, Some(after), command)?;
        if replay != events {
            return Err(Failure::Check(
                "Watch replay returned different terminal events".into(),
            ));
        }
        self.replayed = true;
        save(path, self)?;

        for index in 0..self.jobs.len() {
            let terminal = self.status(index, &submitter, command)?;
            self.jobs[index].terminal = Some(terminal);
            save(path, self)?;
        }
        self.verify_exits()?;

        for index in 0..self.jobs.len() {
            let job = &mut self.jobs[index];
            let artifact_path = self.artifact_dir.join(&job.id);
            let destination = Destination::open(&artifact_path)?;
            let collection =
                execution::collect_on(&self.route, &submitter, &job.id, &destination, command)
                    .map_err(|error| Failure::Job {
                        index,
                        outcome: format!("Could not collect watch job {}: {error}", job.id),
                    })?;
            let output = fs::read(artifact_path.join(OUTPUT))
                .map_err(|error| io_error("read verified watch artifact", error))?;
            let expected = job.expected_output();
            if output != expected.as_bytes() {
                return Err(Failure::Job {
                    index,
                    outcome: format!(
                        "Watch job {} did not produce its expected artifact bytes (expected {} bytes, observed {})",
                        job.id, expected.len(), output.len()
                    ),
                });
            }
            job.verified_collection = Some(collection);
            save(path, self)?;
        }
        for index in 0..self.jobs.len() {
            let job = &mut self.jobs[index];
            let hash = job.verified_collection.as_ref().unwrap()["manifest_sha256"]
                .as_str()
                .expect("verified output manifest digest");
            job.cleaned = Some(execution::clean_on(
                &self.route,
                &submitter,
                &job.id,
                hash,
                command,
            )?);
            save(path, self)?;
        }
        Ok(())
    }

    fn record_failure(
        &mut self,
        index: usize,
        outcome: String,
        paths: SmokePaths<'_>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> String {
        let job = &self.jobs[index];
        let retry = job_command("logs", &job.id, &self.host, paths.config, &self.route);
        self.error = Some(outcome.clone());
        self.jobs[index].diagnosis = Some(Diagnosis {
            outcome: outcome.clone(),
            retry: retry.clone(),
            stderr: None,
            log_error: None,
        });
        // Preserve the failed observation and retry command before contacting the worker.
        if let Err(error) = save(paths.receipt, self) {
            return format!(
                "{outcome}\nCould not save the watch failure diagnosis: {error}\nInspect logs with {retry}"
            );
        }
        let job = &mut self.jobs[index];
        let diagnosis = job.diagnosis.as_mut().expect("watch diagnosis recorded");
        let submitter = self.submitter.as_deref().expect("authenticated submitter");
        let diagnostic = match logs::fetch(
            &mut |route, request| snapshot::control_request(route, request, 256 * 1024, command),
            &self.route,
            submitter,
            &job.id,
        ) {
            Ok(logs) => {
                let stderr = &logs["stderr"];
                diagnosis.stderr = Some(stderr.clone());
                logs::render_stream("stderr", stderr)
            }
            Err(error) => {
                let diagnostic = format!("Could not retrieve stderr: {error}\n");
                diagnosis.log_error = Some(error);
                diagnostic
            }
        };
        format!("{outcome}\n{diagnostic}Inspect logs with {retry}")
    }

    fn status(
        &self,
        index: usize,
        submitter: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        let id = &self.jobs[index].id;
        let value = execution::control(
            &self.route,
            json!({"v": 1, "op": "status", "id": id}),
            VIEW_LIMIT,
            command,
        )?;
        public_job(&value, &self.route, submitter, Some(id))
    }

    fn observe_live(
        &mut self,
        index: usize,
        submitter: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let started = Instant::now();
        loop {
            let view = self.status(index, submitter, command).map_err(|error| {
                format!(
                    "Could not observe watch job {}: {error}",
                    self.jobs[index].id
                )
            })?;
            let job = &mut self.jobs[index];
            if matches!(
                view["state"].as_str(),
                Some("cancelled" | "completed" | "uncertain" | "not_started")
            ) {
                job.terminal = Some(view.clone());
            }
            let view = job.last_observation.insert(view);
            let activity = &view["activity"];
            if activity["observed_ms"].as_u64().is_none() {
                return Err(format!(
                    "Worker {} returned no activity for watch job {}. Install the current voff release on the worker and run sudo voff worker provision there.",
                    self.host, job.id
                ));
            }
            if view["state"] != "running" || started.elapsed() >= DEADLINE {
                let (stdout, stderr) = job.fixture.expected_stream_bytes();
                return Err(format!(
                    "Watch job {} did not show the expected live activity. Expected stdout {stdout} bytes and stderr {stderr} bytes, observed stdout {} bytes and stderr {} bytes.\nWorker status: {view}",
                    job.id, activity["stdout_bytes"], activity["stderr_bytes"]
                ));
            }
            if job.fixture.activity_matches(view) {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(150));
        }
    }

    fn verify_exits(&self) -> Result<(), Failure> {
        let mut latest_observation = 0;
        let mut earliest_finish = u64::MAX;
        for (index, job) in self.jobs.iter().enumerate() {
            let terminal = job.terminal.as_ref().expect("fixture terminal status");
            let dispatch = job.dispatch.as_ref().expect("fixture dispatch");
            let event = job.terminal_event.as_ref().expect("fixture terminal event");
            let observation = job
                .last_observation
                .as_ref()
                .expect("fixture live activity");
            let (Some(started), Some(finished), Some(observed)) = (
                terminal["started_ms"].as_u64(),
                terminal["finished_ms"].as_u64(),
                observation["activity"]["observed_ms"].as_u64(),
            ) else {
                return Err(Failure::Job {
                    index,
                    outcome: format!(
                        "Watch job {} is missing execution times: {terminal}",
                        job.id
                    ),
                });
            };
            if terminal["state"] != "completed"
                || terminal["exit_code"] != job.fixture.exit_code()
                || terminal.get("signal") != Some(&Value::Null)
                || terminal["invocations"] != 1
                || !event["observed_ms"]
                    .as_u64()
                    .is_some_and(|when| when >= finished)
                || observation["started_ms"] != started
                || ["kind", "mode", "policy_sha256", "outputs"]
                    .iter()
                    .any(|field| terminal[*field] != dispatch[*field])
            {
                return Err(Failure::Job {
                    index,
                    outcome: format!(
                        "Watch job {} on worker {} returned an unexpected terminal status: {terminal}",
                        job.id, self.host
                    ),
                });
            }
            latest_observation = latest_observation.max(observed);
            earliest_finish = earliest_finish.min(finished);
        }
        if latest_observation >= earliest_finish {
            return Err(Failure::Check(
                "Both watch fixtures must still be running at the last live observation".into(),
            ));
        }
        Ok(())
    }

    fn catch_up(
        &self,
        submitter: &str,
        after: Option<&str>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(String, Vec<Value>), String> {
        let started = Instant::now();
        let mut cursor = after.map(str::to_owned);
        let mut matching: Vec<Value> = Vec::new();
        loop {
            let page = watch::page_on(&self.route, submitter, cursor.as_deref(), command)?;
            for event in page["events"].as_array().expect("validated watch events") {
                if self.jobs.iter().any(|job| event["job_id"] == job.id)
                    && matches!(
                        event["kind"].as_str(),
                        Some("completed" | "uncertain" | "not_started" | "cancelled")
                    )
                {
                    if matching
                        .iter()
                        .any(|prior| prior["job_id"] == event["job_id"])
                    {
                        return Err(format!(
                            "Watch returned more than one terminal event for job {}",
                            event["job_id"]
                        ));
                    }
                    matching.push(event.clone());
                }
            }
            let next = page["next_cursor"]
                .as_str()
                .expect("validated watch cursor")
                .to_owned();
            if page["has_more"] == false {
                return Ok((next, matching));
            }
            if started.elapsed() >= DEADLINE {
                return Err("Timed out catching up with worker events".into());
            }
            cursor = Some(next);
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{fixture_worker_binary, Temp};
    use std::{os::unix::fs::PermissionsExt, process::Stdio};

    fn synthetic_worker(standard: &str) -> (Temp, PathBuf, PathBuf, Configured) {
        let temp = Temp::new();
        let worker_state = temp.0.join("worker-state");
        for (file, script) in [
            ("launch-standard", standard),
            ("launch-lifecycle", "#!/bin/sh\nexit 99\n"),
            ("nono", "#!/bin/sh\nexit 99\n"),
        ] {
            let path = temp.0.join(file);
            fs::write(&path, script).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        let worker = temp.0.join("worker.json");
        fs::write(
            &worker,
            json!({
                "state_dir": worker_state, "worker": "fixture-worker", "account": account,
                "submitter": "test-submitter", "launcher": temp.0.join("launch-lifecycle"),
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
            route,
        };
        (temp, worker_state, worker, settings)
    }

    fn worker_command(binary: &Path, worker: &Path) -> Command {
        let mut command = Command::new(binary);
        command
            .arg("worker")
            .arg(worker)
            .env_remove("SSH_USER_AUTH");
        command
    }

    fn piped(mut command: Command) -> Command {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    #[test]
    fn smoke_recovers_both_exits_and_cleans_only_the_verified_fixtures() {
        let (temp, worker_state, worker, settings) =
            synthetic_worker("#!/bin/sh\nshift 2\nexec \"$@\"\n");
        let binary = fixture_worker_binary();
        let route = settings.route.clone();
        let mut connections = Vec::new();
        let mut command = |_: &Route| {
            connections.push(Instant::now());
            piped(worker_command(&binary, &worker))
        };
        let sibling_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let sibling = temp.0.join("sibling");
        create_run(&sibling).unwrap();
        fs::write(sibling.join("untouched.txt"), b"sibling\n").unwrap();
        snapshot::stage_on(
            &route,
            "test-submitter",
            &sibling,
            &StageRequest {
                id: sibling_id,
                topic: "unrelated fixture",
                reason: "check the watch smoke leaves other jobs alone",
                requested_by: "test-submitter",
            },
            &mut command,
        )
        .unwrap();
        let (path, artifacts) = run_with(settings, None, command).unwrap();

        let receipt: Receipt = read_record(&path).unwrap();
        assert_eq!(receipt.selection, "watch");
        assert_eq!(receipt.outcome, "passed");
        assert!(receipt.before_cursor.is_some());
        assert!(receipt.replayed);
        assert!(connections
            .windows(2)
            .any(|times| times[1].duration_since(times[0]) >= OFFLINE_INTERVAL));
        let mut event_ids = Vec::new();
        let mut observations = Vec::new();
        let mut finishes = Vec::new();
        for (job, code, stdout, stderr) in [
            (&receipt.jobs[0], 0, 0, 0),
            (
                &receipt.jobs[1],
                FAILURE_EXIT,
                NOISY_STDOUT.len(),
                NOISY_STDERR.len(),
            ),
        ] {
            assert!(job.diagnosis.is_none());
            let status = job.last_observation.as_ref().unwrap();
            assert_eq!(status["id"], job.id);
            assert_eq!(status["state"], "running");
            assert_eq!(status["mode"], "standard");
            let activity = &status["activity"];
            assert_eq!(activity["live"], true);
            assert_eq!(activity["stdout_bytes"], stdout);
            assert_eq!(activity["stderr_bytes"], stderr);
            let observed = activity["observed_ms"].as_u64().unwrap();
            if stdout == 0 {
                assert_eq!(activity["last_output_ms"], Value::Null);
            } else {
                assert!(activity["last_output_ms"].as_u64().unwrap() <= observed);
            }
            observations.push(observed);
            let terminal = job.terminal.as_ref().unwrap();
            assert_eq!(terminal["exit_code"], code);
            finishes.push(terminal["finished_ms"].as_u64().unwrap());
            let event = job.terminal_event.as_ref().unwrap();
            assert_eq!(event["job_id"], job.id);
            assert_eq!(event["exit_code"], code);
            event_ids.push(event["event_id"].as_str().unwrap());
            let collection = job.verified_collection.as_ref().unwrap();
            assert_eq!(
                job.cleaned.as_ref().unwrap()["output_manifest_sha256"],
                collection["manifest_sha256"]
            );
            assert_eq!(
                fs::read_to_string(artifacts.join(&job.id).join(OUTPUT)).unwrap(),
                format!("voff watch fixture {}\n", job.id)
            );
            assert!(!worker_state.join("workspaces").join(&job.id).exists());
        }
        assert_ne!(event_ids[0], event_ids[1]);
        assert!(observations.iter().max() < finishes.iter().min());
        let sibling_file = worker_state
            .join("workspaces")
            .join(sibling_id)
            .join("untouched.txt");
        assert_eq!(fs::read(sibling_file).unwrap(), b"sibling\n");
    }

    #[test]
    fn smoke_saves_live_mismatch_before_fetching_bounded_stderr() {
        let launcher = r#"#!/bin/sh
shift 2
case "$5" in
    *'voff watch stdout fixture'*)
        printf 'launcher refused watch fixture\n' >&2
        exit 23
        ;;
esac
exec "$@"
"#;
        let binary = fixture_worker_binary();
        for disconnect in [false, true] {
            let (temp, _, worker, settings) = synthetic_worker(launcher);
            let receipts = settings.state_dir.join("smoke");
            let configuration = temp.0.join("operator's config.json");
            let receipt_path = || {
                fs::read_dir(&receipts)
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path()
                    .join("receipt.json")
            };
            let mut fetched = false;
            let error = run_with(settings, Some(&configuration), |_| {
                let receipt: Receipt = read_record(&receipt_path()).unwrap();
                if receipt.outcome == "failed" {
                    assert!(!fetched, "unexpected request after log retrieval");
                    fetched = true;
                    let noisy = &receipt.jobs[1];
                    assert_eq!(noisy.terminal.as_ref().unwrap()["exit_code"], 23);
                    let diagnosis = noisy.diagnosis.as_ref().unwrap();
                    assert_eq!(receipt.error.as_deref(), Some(diagnosis.outcome.as_str()));
                    assert!(diagnosis
                        .outcome
                        .contains("did not show the expected live activity"));
                    assert!(diagnosis.stderr.is_none());
                    if disconnect {
                        let mut command = Command::new("/bin/sh");
                        command.args(["-c", "printf 'synthetic log disconnect\\n' >&2; exit 255"]);
                        return piped(command);
                    }
                }
                piped(worker_command(&binary, &worker))
            })
            .unwrap_err();
            assert!(fetched, "{error}");
            let receipt: Receipt = read_record(&receipt_path()).unwrap();
            let noisy = &receipt.jobs[1];
            let diagnosis = noisy.diagnosis.as_ref().unwrap();
            assert!(receipt.jobs[0].diagnosis.is_none());
            assert!(error.contains(&noisy.id), "{error}");
            assert!(
                error.contains(&format!(
                    "Expected stdout {} bytes and stderr {} bytes",
                    NOISY_STDOUT.len(),
                    NOISY_STDERR.len()
                )),
                "{error}"
            );
            assert!(
                error.contains("observed stdout 0 bytes and stderr 31 bytes"),
                "{error}"
            );
            assert_eq!(receipt.outcome, "failed");
            assert!(receipt
                .error
                .as_deref()
                .unwrap()
                .contains(&diagnosis.outcome));
            assert_eq!(
                diagnosis.retry,
                format!(
                    "voff logs {} --host synthetic --config '{}/operator'\\''s config.json'",
                    noisy.id,
                    temp.0.display()
                )
            );
            assert!(error.contains(&diagnosis.retry), "{error}");
            if disconnect {
                assert!(error.contains("Could not retrieve stderr"), "{error}");
                assert!(error.contains("synthetic log disconnect"), "{error}");
                assert!(diagnosis.stderr.is_none());
                assert!(diagnosis
                    .log_error
                    .as_deref()
                    .unwrap()
                    .contains("synthetic log disconnect"));
            } else {
                assert!(
                    error.contains("launcher refused watch fixture\n"),
                    "{error}"
                );
                assert_eq!(
                    diagnosis.stderr.as_ref().unwrap()["text"],
                    "launcher refused watch fixture\n"
                );
                assert!(diagnosis.log_error.is_none());
            }
        }
    }
}
