use super::{
    atomic_write, create_run,
    execution::{self, Destination, VIEW_LIMIT},
    io_error, job_command, prepare_artifacts, public_job, random_id, read_record, save,
    snapshot::{self, StageRequest},
    ssh_command, storage_root, watch, Configured, Route, DEADLINE,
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
const EXIT_CODE: u8 = 7;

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
    job_id: String,
    before_cursor: Option<String>,
    terminal: Option<Value>,
    terminal_event: Option<Value>,
    replayed: bool,
    verified_collection: Option<Value>,
    cleaned: Option<Value>,
}

pub(super) fn smoke(settings: Configured, config: Option<&Path>) -> Result<(), String> {
    let (receipt, artifacts) = run_with(settings, config, ssh_command)?;
    println!(
        "Watch smoke passed. Recovered and replayed the synthetic job's exit. Receipt saved at {}",
        receipt.display()
    );
    println!(
        "Verified artifact saved at {}",
        artifacts.join(OUTPUT).display()
    );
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
        v: 1,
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
        job_id: random_id()?,
        before_cursor: None,
        terminal: None,
        terminal_event: None,
        replayed: false,
        verified_collection: None,
        cleaned: None,
    };
    save(&path, &receipt)?;
    println!("Watch receipt: {}", path.display());
    println!("Watch job: {}", receipt.job_id);
    let result = io::stdout()
        .flush()
        .map_err(|error| io_error("publish watch receipt path", error))
        .and_then(|()| receipt.run(&settings.state_dir, &state, &path, &mut command));
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" }.into();
    receipt.error = result.err();
    let saved = save(&path, &receipt);
    if let Some(error) = receipt.error {
        let save_error = saved
            .err()
            .map(|error| format!("\nCould not save watch failure: {error}"))
            .unwrap_or_default();
        let status = job_command(
            "status",
            &receipt.job_id,
            &receipt.host,
            config,
            &receipt.route,
        );
        return Err(format!(
            "{error}\nInspect the fixture job with {status}\nWatch receipt at {}{save_error}",
            path.display()
        ));
    }
    saved?;
    Ok((path, artifacts.join(receipt.job_id)))
}

impl Receipt {
    fn run(
        &mut self,
        state_dir: &Path,
        state: &Path,
        path: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let submitter = snapshot::authenticated_submitter(&self.route, command)?;
        self.submitter = Some(submitter.clone());
        let (cursor, _) = self.catch_up(&submitter, None, command)?;
        self.before_cursor = Some(cursor);
        save(path, self)?;

        prepare_artifacts(&self.artifact_dir, state, true)?;
        let source = state.join(&self.job_id);
        create_run(&source)?;
        let expected = format!("voff watch fixture {}\n", self.job_id);
        atomic_write(&source.join("input.txt"), expected.as_bytes())?;
        let stage = StageRequest {
            id: &self.job_id,
            topic: "watch-smoke",
            reason: "Verify catch-up of a synthetic nonzero exit",
            requested_by: "watch smoke",
        };
        snapshot::stage_on(&self.route, &submitter, &source, &stage, command)?;
        let script = format!("/bin/cp input.txt {OUTPUT} || exit 1\nexit {EXIT_CODE}");
        let argv = ["/bin/sh".into(), "-c".into(), script];
        let request = execution::exec_request(&self.job_id, "standard", None, &[OUTPUT], &argv)?;
        let dispatch =
            execution::execute_standard_on(&self.route, &submitter, state_dir, request, command)?;
        let terminal = self.wait_terminal(&submitter, command)?;
        let expected_exit = terminal["state"] == "completed"
            && terminal["exit_code"] == EXIT_CODE
            && terminal.get("signal") == Some(&Value::Null)
            && terminal["invocations"] == 1
            && ["kind", "mode", "policy_sha256", "outputs"]
                .iter()
                .all(|field| terminal[*field] == dispatch[*field]);
        self.terminal = Some(terminal);
        save(path, self)?;
        if !expected_exit {
            return Err(format!(
                "Watch job {} on worker {} did not record the expected exit {EXIT_CODE}: {}",
                self.job_id,
                self.host,
                self.terminal.as_ref().unwrap()
            ));
        }

        let saved: Self = read_record(path)?;
        let after = saved
            .before_cursor
            .as_deref()
            .ok_or("missing saved watch cursor")?;
        let (_, event) = self.catch_up(&submitter, Some(after), command)?;
        let event = event.ok_or("Watch did not recover the fixture's terminal event")?;
        if event["kind"] != "completed"
            || event["exit_code"] != EXIT_CODE
            || event["signal"] != Value::Null
            || event["topic"] != stage.topic
            || event["reason"] != stage.reason
            || event["requested_by"] != stage.requested_by
        {
            return Err(format!(
                "Watch returned an unexpected terminal event: {event}"
            ));
        }
        self.terminal_event = Some(event);
        save(path, self)?;
        let (_, replay) = self.catch_up(&submitter, Some(after), command)?;
        if replay != self.terminal_event {
            return Err("Watch replay returned a different terminal event".into());
        }
        self.replayed = true;
        save(path, self)?;

        let destination = self.artifact_dir.join(&self.job_id);
        let collection = execution::collect_on(
            &self.route,
            &submitter,
            &self.job_id,
            &Destination::open(&destination)?,
            command,
        )?;
        let output = fs::read(destination.join(OUTPUT))
            .map_err(|error| io_error("read verified watch artifact", error))?;
        if output != expected.as_bytes() {
            return Err("Watch job did not produce its expected bytes".into());
        }
        let hash = collection["manifest_sha256"]
            .as_str()
            .expect("verified output manifest digest")
            .to_owned();
        self.verified_collection = Some(collection);
        save(path, self)?;
        self.cleaned = Some(execution::clean_on(
            &self.route,
            &submitter,
            &self.job_id,
            &hash,
            command,
        )?);
        Ok(())
    }

    fn wait_terminal(
        &self,
        submitter: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        let started = Instant::now();
        loop {
            let value = execution::control(
                &self.route,
                json!({"v": 1, "op": "status", "id": self.job_id}),
                VIEW_LIMIT,
                command,
            )?;
            let view = public_job(&value, &self.route, submitter, Some(&self.job_id))?;
            match view["state"].as_str() {
                Some("completed" | "uncertain" | "cancelled") => return Ok(view),
                Some("running" | "cancelling") if started.elapsed() < DEADLINE => {
                    thread::sleep(Duration::from_millis(150));
                }
                Some("running" | "cancelling") => {
                    return Err("Timed out observing the watch fixture job".into());
                }
                _ => return Err("Unexpected state while observing the watch fixture job".into()),
            }
        }
    }

    fn catch_up(
        &self,
        submitter: &str,
        after: Option<&str>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(String, Option<Value>), String> {
        let started = Instant::now();
        let mut cursor = after.map(str::to_owned);
        let mut matching = None;
        loop {
            let page = watch::page_on(&self.route, submitter, cursor.as_deref(), command)?;
            for event in page["events"].as_array().expect("validated watch events") {
                if event["job_id"] == self.job_id
                    && matches!(
                        event["kind"].as_str(),
                        Some("completed" | "uncertain" | "cancelled")
                    )
                    && matching.replace(event.clone()).is_some()
                {
                    return Err(
                        "Watch returned more than one terminal event for the fixture".into(),
                    );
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

    #[test]
    fn smoke_recovers_the_nonzero_exit_and_cleans_only_the_verified_fixture() {
        let temp = Temp::new();
        let worker_state = temp.0.join("worker-state");
        for (file, script) in [
            ("launch-standard", "#!/bin/sh\nshift 2\nexec \"$@\"\n"),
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
            route: route.clone(),
        };
        let binary = fixture_worker_binary();
        let mut command = |_: &Route| {
            let mut command = Command::new(&binary);
            command
                .arg("worker")
                .arg(&worker)
                .env_remove("SSH_USER_AUTH")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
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
        assert_eq!(receipt.terminal.unwrap()["exit_code"], EXIT_CODE);
        let event = receipt.terminal_event.unwrap();
        assert_eq!(event["job_id"], receipt.job_id);
        assert_eq!(event["exit_code"], EXIT_CODE);
        assert!(receipt.replayed);
        let collection = receipt.verified_collection.unwrap();
        assert_eq!(
            receipt.cleaned.unwrap()["output_manifest_sha256"],
            collection["manifest_sha256"]
        );
        assert_eq!(
            fs::read_to_string(artifacts.join(OUTPUT)).unwrap(),
            format!("voff watch fixture {}\n", receipt.job_id)
        );
        assert!(!worker_state
            .join("workspaces")
            .join(receipt.job_id)
            .exists());
        let sibling_file = worker_state
            .join("workspaces")
            .join(sibling_id)
            .join("untouched.txt");
        assert_eq!(fs::read(sibling_file).unwrap(), b"sibling\n");
    }
}
