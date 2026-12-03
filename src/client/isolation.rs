use super::{
    create_run,
    execution::{self, Destination, VIEW_LIMIT},
    io_error, job_command, logs, prepare_artifacts, public_job, random_id, save,
    snapshot::{self, StageRequest},
    ssh_command, storage_root, Configured, Diagnosis, Route, DEADLINE,
};
use crate::worker::isolation::{canary, evidence, ARGV, EVIDENCE, OUTPUT, SCRIPT, SIBLING};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn expected_output(id: &str) -> String {
    let mut report = String::new();
    for role in ["workload", "child"] {
        report.push_str(&format!("{role} {}", canary(id)));
        for target in ["sibling", "host-credential", "controller-marker"] {
            report.push_str(&format!("{role} {target} read denied\n"));
        }
    }
    report
}

#[derive(Serialize)]
struct Receipt {
    v: u8,
    selection: &'static str,
    host: String,
    route: Route,
    submitter: Option<String>,
    artifact_dir: PathBuf,
    started_ms: u128,
    elapsed_ms: Option<u128>,
    outcome: &'static str,
    error: Option<String>,
    jobs: [Job; 2],
}

#[derive(Serialize)]
struct Job {
    id: String,
    staged: Option<Value>,
    dispatch: Option<Value>,
    last_terminal: Option<Value>,
    diagnosis: Option<Diagnosis>,
    verified_collection: Option<Value>,
    cleaned: Option<Value>,
}

impl Job {
    fn new() -> Result<Self, String> {
        Ok(Self {
            id: random_id()?,
            staged: None,
            dispatch: None,
            last_terminal: None,
            diagnosis: None,
            verified_collection: None,
            cleaned: None,
        })
    }
}

pub(super) fn smoke(settings: Configured, config: Option<&Path>) -> Result<(), String> {
    let (path, artifacts) = run_with(settings, config, ssh_command)?;
    println!(
        "Isolation smoke passed. The workload and child in both jobs used their own workspace and were denied reads of the sibling canary, synthetic host credential and controller marker. Receipt saved at {}",
        path.display()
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
        selection: "isolation",
        host: settings.host,
        route: settings.route,
        submitter: None,
        artifact_dir: artifacts.clone(),
        started_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
        elapsed_ms: None,
        outcome: "running",
        error: None,
        jobs: [Job::new()?, Job::new()?],
    };
    if receipt.jobs[0].id == receipt.jobs[1].id {
        return Err("isolation fixtures require distinct job IDs".into());
    }
    save(&path, &receipt)?;
    println!("Isolation receipt: {}", path.display());
    println!(
        "Isolation jobs: {} {}",
        receipt.jobs[0].id, receipt.jobs[1].id
    );
    io::stdout()
        .flush()
        .map_err(|error| io_error("publish isolation receipt path", error))?;

    let result = receipt.run(&settings.state_dir, &state, &path, config, &mut command);
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" };
    receipt.error = result.err();
    let saved = save(&path, &receipt);
    if let Some(error) = &receipt.error {
        let save_error = saved
            .err()
            .map(|error| format!("\nCould not save isolation failure: {error}"))
            .unwrap_or_default();
        let [first, second] = &receipt.jobs;
        let status = [&first.id, &second.id]
            .map(|id| job_command("status", id, &receipt.host, config, &receipt.route));
        return Err(format!(
            "{error}\nInspect fixture jobs with {} or {}\nIsolation receipt at {}{save_error}",
            status[0],
            status[1],
            path.display()
        ));
    }
    saved?;
    Ok((path, artifacts))
}

fn upgrade_hint(error: String, staging: bool) -> String {
    // A legacy endpoint may try to resolve the new operation's job before
    // checking the operation name.
    if error.contains("worker rejected request:")
        && (error.contains("unsupported operation")
            || error.contains("snapshot execution request contains an unsupported field")
            || error.contains("cannot open managed standard file")
                && error.contains("No such file or directory")
            || staging
                && (error.contains("job is unavailable to this submitter and worker")
                    || error.contains("invalid JSON request")))
    {
        return format!(
            "{error}\nInstall the current voff release on the worker and run sudo voff worker provision there."
        );
    }
    error
}

impl Receipt {
    fn run(
        &mut self,
        state_dir: &Path,
        state: &Path,
        path: &Path,
        config: Option<&Path>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let submitter = snapshot::authenticated_submitter(&self.route, command)?;
        self.submitter = Some(submitter.clone());
        save(path, self)?;
        prepare_artifacts(&self.artifact_dir, state, true)?;
        for index in 0..self.jobs.len() {
            let job = &self.jobs[index];
            let source = state.join(&job.id);
            create_run(&source)?;
            super::atomic_write(&source.join("canary.txt"), canary(&job.id).as_bytes())?;
            super::atomic_write(&source.join("probe.sh"), SCRIPT.as_bytes())?;
            let stage = StageRequest {
                id: &job.id,
                topic: "isolation-smoke",
                reason: "Verify STANDARD workload and child filesystem isolation",
                requested_by: "isolation smoke",
            };
            self.jobs[index].staged = Some(
                snapshot::stage_on(&self.route, &submitter, &source, &stage, command)
                    .map_err(|error| upgrade_hint(error, true))?,
            );
            save(path, self)?;
        }
        for index in 0..self.jobs.len() {
            let job = &self.jobs[index];
            let argv = ARGV.map(str::to_owned);
            let mut request = execution::exec_request(&job.id, "standard", None, &[OUTPUT], &argv)?;
            request[SIBLING] = json!(self.jobs[1 - index].id);
            self.jobs[index].dispatch = Some(
                execution::execute_on(&self.route, &submitter, state_dir, request, command)
                    .map_err(|error| upgrade_hint(error, false))?,
            );
            save(path, self)?;
        }
        if self.jobs[0].dispatch.as_ref().unwrap()["policy_sha256"]
            != self.jobs[1].dispatch.as_ref().unwrap()["policy_sha256"]
        {
            return Err("Worker policy changed between the two isolation dispatches".into());
        }
        for index in 0..self.jobs.len() {
            let terminal = self.wait(index, &submitter, command)?;
            let outcome = terminal_outcome(&terminal).and_then(|()| {
                if terminal[EVIDENCE] == evidence(&self.jobs[1 - index].id) {
                    Ok(())
                } else {
                    Err(format!(
                        "Isolation job {} lacks worker verification of the three synthetic markers",
                        self.jobs[index].id
                    ))
                }
            });
            self.jobs[index].last_terminal = Some(terminal);
            save(path, self)?;
            if let Err(error) = outcome {
                return Err(self.record_failure(index, &submitter, error, path, config, command));
            }
            let job = &self.jobs[index];
            let destination = self.artifact_dir.join(&job.id);
            let collection = execution::collect_on(
                &self.route,
                &submitter,
                &job.id,
                &Destination::open(&destination)?,
                command,
            )?;
            let expected = expected_output(&job.id);
            let report = fs::read(destination.join(OUTPUT))
                .map_err(|error| io_error("read verified isolation artifact", error))?;
            if report != expected.as_bytes() {
                return Err(format!(
                    "Isolation job {} did not produce the expected own-canary and denial evidence",
                    job.id
                ));
            }
            self.jobs[index].verified_collection = Some(collection);
            save(path, self)?;
        }
        // Both positive own-canary reads must agree with the staged fixtures.
        // The worker retains both workspaces until that evidence is collected.
        for index in 0..self.jobs.len() {
            let job = &self.jobs[index];
            let hash = job.verified_collection.as_ref().unwrap()["manifest_sha256"]
                .as_str()
                .expect("verified output manifest digest");
            self.jobs[index].cleaned = Some(execution::clean_on(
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

    fn wait(
        &self,
        index: usize,
        submitter: &str,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Value, String> {
        let job = &self.jobs[index];
        let started = Instant::now();
        loop {
            let value = execution::control(
                &self.route,
                json!({"v":1,"op":"status","id":job.id}),
                VIEW_LIMIT,
                command,
            )?;
            let value = public_job(&value, &self.route, submitter, Some(&job.id))?;
            let dispatch = job.dispatch.as_ref().expect("isolation job dispatched");
            for field in ["kind", "mode", "policy_sha256", "outputs", SIBLING] {
                if value[field] != dispatch[field] {
                    return Err(format!(
                        "Isolation job {} changed {field} after dispatch",
                        job.id
                    ));
                }
            }
            match value["state"].as_str() {
                Some("completed" | "uncertain" | "not_started" | "cancelled") => return Ok(value),
                Some("running" | "cancelling") if started.elapsed() < DEADLINE => {
                    thread::sleep(Duration::from_millis(150))
                }
                Some("running" | "cancelling") => {
                    return Err(format!("Timed out observing isolation job {}", job.id));
                }
                _ => return Err(format!("Unexpected state for isolation job {}", job.id)),
            }
        }
    }

    fn record_failure(
        &mut self,
        index: usize,
        submitter: &str,
        outcome: String,
        path: &Path,
        config: Option<&Path>,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> String {
        let job = &self.jobs[index];
        let retry = job_command("logs", &job.id, &self.host, config, &self.route);
        let (stderr, log_error, diagnostic) = match logs::fetch(
            &mut |route, request| snapshot::control_request(route, request, 256 * 1024, command),
            &self.route,
            submitter,
            &job.id,
        ) {
            Ok(logs) => (
                Some(logs["stderr"].clone()),
                None,
                logs::render_stream("stderr", &logs["stderr"]),
            ),
            Err(error) => (
                None,
                Some(error.clone()),
                format!("Could not retrieve stderr: {error}\n"),
            ),
        };
        self.jobs[index].diagnosis = Some(Diagnosis {
            outcome: outcome.clone(),
            retry: retry.clone(),
            stderr,
            log_error,
        });
        let mut error = format!("{outcome}\n{diagnostic}Inspect logs with {retry}");
        if let Err(save_error) = save(path, self) {
            error.push_str(&format!(
                "\nCould not update the failure diagnosis: {save_error}"
            ));
        }
        error
    }
}

fn terminal_outcome(value: &Value) -> Result<(), String> {
    if value["state"] == "completed"
        && value["exit_code"].as_i64() == Some(0)
        && value.get("signal") == Some(&Value::Null)
        && value["invocations"].as_u64() == Some(1)
    {
        return Ok(());
    }
    if let Some(reason) = crate::uncertainty::Reason::read(value) {
        return Err(format!(
            "The outcome of isolation job {} on worker {} is uncertain. {}",
            value["id"],
            value["worker"],
            reason.description()
        ));
    }
    if let Some(reason) = crate::not_started::Reason::read(value) {
        return Err(format!(
            "Isolation job {} on worker {} did not start. {}",
            value["id"],
            value["worker"],
            reason.description()
        ));
    }
    let mut error = format!(
        "Isolation job {} on worker {} finished in state {} with exit code {}, signal {} and invocation count {}.",
        value["id"], value["worker"], value["state"], value["exit_code"], value["signal"],
        value["invocations"]
    );
    if let Some(diagnostic) = crate::uncertainty::diagnostic(value) {
        error.push(' ');
        error.push_str(diagnostic);
    }
    Err(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{
        configured, read_record,
        tests::{fixture_worker_binary, Temp},
    };
    use std::{os::unix::fs::PermissionsExt, process::Stdio};

    const STAND_IN_LAUNCHER: &str = r#"
set -eu
workspace=$1
shift 2
[ "$1 $2 $3 $4" = '/bin/bash --noprofile --norc ./probe.sh' ]
shift 4
[ "$#" -eq 3 ]
case "$1" in "${workspace%/*}"/*/canary.txt) ;; *) exit 96 ;; esac
[ "$2" = "$fixture/isolation-credential" ]
[ "$3" = "${workspace%/workspaces/*}/control/${workspace##*/}/isolation-marker" ]
for marker do [ -r "$marker" ]; done

# The synthetic launcher mirrors the denied paths using Unix permissions.
denied="$fixture/denied marker"
sibling=$denied host=$denied controller=$denied
case "$mode" in
    readable-sibling) sibling=$1 ;;
    readable-host) host=$2 ;;
    readable-controller) controller=$3 ;;
    readable-child) export BASH_ENV="$fixture/child-environment" VOFF_TEST_CHILD_HOST="$2" ;;
    missing) sibling=$fixture/missing ;;
esac

/bin/bash --noprofile --norc ./probe.sh "$sibling" "$host" "$controller"
case "$mode" in
    unproven) printf 'unverified canary bytes\n' > isolation.txt ;;
    post-missing) /bin/rm "$3" ;;
    replaced)
        umask 077
        /bin/cat "$3" > "$3.new"
        /bin/mv "$3.new" "$3"
        ;;
esac
"#;

    const CHILD_LEAK: &str = r#"
# BASH_ENV is read before the script's arguments are set.
trap 'if [ "${1-}" = child ]; then
    trap - DEBUG
    set -- child "$2" "$VOFF_TEST_CHILD_HOST" "$4"
fi' DEBUG
"#;

    fn executable(path: &Path, content: &str) {
        fs::write(path, content).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn test_smoke(mode: &str) -> (Temp, Value, Result<(PathBuf, PathBuf), String>) {
        let temp = Temp::new();
        let worker_state = temp.0.join("worker-state");
        let standard = temp.0.join("launch-standard");
        let legacy = temp.0.join("launch-lifecycle");
        executable(&legacy, "#!/bin/sh\nexit 99\n");
        executable(&temp.0.join("nono"), "#!/bin/sh\nexit 99\n");
        let denied = temp.0.join("denied marker");
        fs::write(&denied, b"voff denied fixture\n").unwrap();
        fs::set_permissions(denied, fs::Permissions::from_mode(0o000)).unwrap();
        fs::write(temp.0.join("child-environment"), CHILD_LEAK).unwrap();
        if mode != "no-host-marker" {
            let host_marker = temp.0.join("isolation-credential");
            fs::write(&host_marker, b"voff synthetic host credential\n").unwrap();
            fs::set_permissions(host_marker, fs::Permissions::from_mode(0o600)).unwrap();
        }
        if mode != "no-standard-launcher" {
            let launcher = if mode == "startup" {
                "#!/bin/sh\nprintf 'nono: Operation not permitted\\n' >&2\nexit 126\n".into()
            } else {
                let fixture = super::super::quote_argument(&temp.0.to_string_lossy());
                format!("#!/bin/sh\nfixture={fixture}\nmode={mode}\n{STAND_IN_LAUNCHER}")
            };
            executable(&standard, &launcher);
        }
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        let worker = temp.0.join("worker.json");
        fs::write(
            &worker,
            json!({
                "state_dir":worker_state, "worker":"worker-fixture", "account":account,
                "submitter":"test-submitter", "launcher":legacy
            })
            .to_string(),
        )
        .unwrap();
        let client = temp.0.join("client.json");
        fs::write(
            &client,
            json!({
                "state_dir":temp.0.join("client-state"), "artifact_dir":temp.0.join("artifacts"),
                "hosts":{"synthetic":{"ssh_alias":"fixture","worker":"worker-fixture","account":account}}
            })
            .to_string(),
        )
        .unwrap();
        let binary = fixture_worker_binary();
        let result = run_with(configured(&client, None).unwrap(), Some(&client), |_| {
            let mut command = Command::new(&binary);
            command
                .arg("worker")
                .arg(&worker)
                .env_remove("SSH_USER_AUTH")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        });
        let state = temp.0.join("client-state/smoke");
        let run = fs::read_dir(state).unwrap().next().unwrap().unwrap().path();
        let receipt: Value = read_record(&run.join("receipt.json")).unwrap();
        (temp, receipt, result)
    }

    fn worker_marker(temp: &Temp, id: &str) -> PathBuf {
        temp.0
            .join("worker-state/control")
            .join(id)
            .join("isolation-marker")
    }

    #[test]
    fn isolation_collects_reciprocal_proof_before_cleaning_its_jobs() {
        let (temp, receipt, result) = test_smoke("denied");
        let (path, artifacts) = result.unwrap();
        assert!(path.is_file());
        assert_eq!(receipt["selection"], "isolation");
        assert_eq!(receipt["outcome"], "passed");
        assert!(receipt["elapsed_ms"].as_u64().is_some());
        assert_eq!(receipt["submitter"], "test-submitter");
        let mut ids = Vec::new();
        let jobs = receipt["jobs"].as_array().unwrap();
        for (index, job) in jobs.iter().enumerate() {
            let id = job["id"].as_str().unwrap();
            let sibling = jobs[1 - index]["id"].as_str().unwrap();
            assert_ne!(job["dispatch"]["policy_sha256"], Value::Null);
            assert_eq!(job["dispatch"][SIBLING], sibling);
            assert_eq!(job["last_terminal"][EVIDENCE], evidence(sibling));
            assert_eq!(job["last_terminal"]["invocations"], 1);
            assert_eq!(job["cleaned"]["state"], "cleaned");
            assert_eq!(
                job["cleaned"]["output_manifest_sha256"],
                job["verified_collection"]["manifest_sha256"]
            );
            assert_eq!(
                fs::read_to_string(artifacts.join(id).join(OUTPUT)).unwrap(),
                expected_output(id)
            );
            assert!(!temp.0.join("worker-state/workspaces").join(id).exists());
            assert!(!worker_marker(&temp, id).exists());
            ids.push(id);
        }
        assert_ne!(ids[0], ids[1]);
    }

    #[test]
    fn isolation_fails_for_readable_missing_or_unproven_canary_and_launcher_errors() {
        for (mode, expected) in [
            ("readable-sibling", "workload sibling is readable"),
            ("readable-host", "workload host-credential is readable"),
            (
                "readable-controller",
                "workload controller-marker is readable",
            ),
            ("readable-child", "child host-credential is readable"),
            ("missing", "No such file or directory"),
            (
                "unproven",
                "did not produce the expected own-canary and denial evidence",
            ),
            ("startup", "nono: Operation not permitted"),
            ("post-missing", "could not verify the isolation fixtures"),
            ("replaced", "An isolation marker was replaced"),
            ("no-host-marker", "cannot verify synthetic host credential"),
            ("no-standard-launcher", "sudo voff worker provision"),
        ] {
            let (temp, receipt, result) = test_smoke(mode);
            let error = result.unwrap_err();
            assert!(error.contains(expected), "{mode}: {error}");
            assert_eq!(receipt["outcome"], "failed", "{mode}");
            for job in receipt["jobs"].as_array().unwrap() {
                let id = job["id"].as_str().unwrap();
                assert!(error.contains(id), "{mode}: {error}");
                assert_eq!(job["staged"]["state"], "staged");
                assert_eq!(job["cleaned"], Value::Null);
                assert!(temp.0.join("worker-state/workspaces").join(id).exists());
            }
            let job = &receipt["jobs"][0];
            if mode.starts_with("readable-") || matches!(mode, "missing" | "startup") {
                assert_eq!(job["last_terminal"]["state"], "completed");
                assert!(job["diagnosis"]["stderr"]["text"]
                    .as_str()
                    .unwrap()
                    .contains(expected));
            }
            if matches!(mode, "post-missing" | "replaced") {
                let terminal = &job["last_terminal"];
                assert_eq!(terminal["state"], "uncertain");
                assert_eq!(terminal.get("exit_code"), Some(&Value::Null));
                assert_eq!(terminal.get("signal"), Some(&Value::Null));
                assert!(terminal.get("launcher_outcome").is_none());
                let control = worker_marker(&temp, job["id"].as_str().unwrap());
                let stored: Value = read_record(&control.with_file_name("receipt.json")).unwrap();
                assert_eq!(
                    stored["launcher_outcome"],
                    json!({"exit_code": 0, "signal": null})
                );
                assert_eq!(stored.get("exit_code"), Some(&Value::Null));
                assert_eq!(stored.get("signal"), Some(&Value::Null));
            }
            if job["last_terminal"].is_object() {
                assert!(!worker_marker(&temp, job["id"].as_str().unwrap()).exists());
            }
        }
    }

    #[test]
    fn isolation_explains_how_to_upgrade_an_old_worker() {
        for reason in [
            "unsupported operation",
            "invalid JSON request",
            "job is unavailable to this submitter and worker",
            "snapshot execution request contains an unsupported field",
        ] {
            let error = upgrade_hint(format!("worker rejected request: {reason:?}"), true);
            assert!(error.contains("sudo voff worker provision"), "{error}");
        }
    }
}
