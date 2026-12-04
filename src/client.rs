use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

mod cancel_smoke;
pub(super) mod execution;
mod isolation;
pub(super) mod logs;
mod nono;
mod provider_smoke;
mod relay;
pub(super) mod snapshot;
mod status;
pub(super) mod watch;
mod watch_smoke;

const DEADLINE: Duration = Duration::from_secs(120);
const RECEIPT_VERSION: u8 = 2;
const DISCOVERY_ALIAS: &str = "voff-discovery";
const WORKER_ACCOUNT: &str = "voffworker";
const SUBMITTER_SOCKET_ENV: &str = "VOFF_SUBMITTER_SOCKET";

struct Fixture {
    topic: &'static str,
    reason: &'static str,
    requested_by: &'static str,
    input: &'static str,
    digest: &'static str,
}

const FIXTURES: [Fixture; 2] = [
    Fixture {
        topic: "lifecycle-smoke",
        reason: "Verify reconnect, collection and cleanup",
        requested_by: "lifecycle smoke",
        input: "alpha\n",
        digest: "1921b918b15842c7fdb115078e610263fac85f159c1d8e0ecec3d89a0faa4005",
    },
    Fixture {
        topic: "lifecycle-smoke",
        reason: "Verify a sibling survives cleanup",
        requested_by: "lifecycle sibling",
        input: "beta\n",
        digest: "a0d89cbe67e84a23d7de399463e2e9a6fb702a6c8acaab0dcdf36b32c2656d82",
    },
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    ssh_alias: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ssh_config: Option<PathBuf>,
    worker: String,
    account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay: Option<RelayRoute>,
    #[serde(skip)]
    nono: Option<nono::Proxy>,
}

impl PartialEq for Route {
    fn eq(&self, other: &Self) -> bool {
        // A receipt identifies the paired endpoint independently of how the
        // current session transports SSH to it.
        self.ssh_alias == other.ssh_alias
            && self.ssh_config == other.ssh_config
            && self.worker == other.worker
            && self.account == other.account
            && self.relay == other.relay
    }
}

impl Eq for Route {}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RelayRoute {
    socket: PathBuf,
    host: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    state_dir: PathBuf,
    artifact_dir: PathBuf,
    hosts: BTreeMap<String, Route>,
}

#[derive(Clone)]
struct Configured {
    host: String,
    state_dir: PathBuf,
    artifact_dir: PathBuf,
    route: Route,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    v: u8,
    selection: String,
    host: String,
    route: Route,
    artifact_dir: PathBuf,
    submitter: Option<String>,
    sibling_release: Option<Value>,
    overlap: Option<String>,
    jobs: [Job; 2],
}

#[derive(Serialize, Deserialize)]
struct Job {
    id: String,
    token: String,
    topic: String,
    reason: String,
    requested_by: String,
    input: String,
    expected_digest: String,
    staged: bool,
    replay_checked: bool,
    last_terminal: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    diagnosis: Option<Diagnosis>,
    verified_digest: Option<String>,
    cleaned: Option<Value>,
}

#[derive(Serialize, Deserialize)]
struct Diagnosis {
    outcome: String,
    retry: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    log_error: Option<String>,
}

#[derive(Clone, Copy)]
struct SmokePaths<'a> {
    receipt: &'a Path,
    config: Option<&'a Path>,
}

fn io_error(context: &str, err: io::Error) -> String {
    format!("{context}: {err}")
}

fn require_private(metadata: &fs::Metadata, directory: bool) -> Result<(), String> {
    let correct_type = if directory {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    // geteuid does not access memory or require setup.
    if !correct_type || metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0
    {
        return Err(
            "smoke state and artifacts must use private regular files and directories owned by the submitter".into(),
        );
    }
    Ok(())
}

fn private_dir(path: &Path) -> Result<(), String> {
    let metadata =
        fs::symlink_metadata(path).map_err(|e| io_error(&path.display().to_string(), e))?;
    require_private(&metadata, true).map_err(|error| format!("{}: {error}", path.display()))
}

#[derive(Clone, Copy)]
enum StorageAccess {
    Private,
    PairedPrivate,
    PairedParent,
}

impl StorageAccess {
    fn check(self, path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
        let unsafe_path = || format!("unsafe submitter storage directory {}", path.display());
        match self {
            Self::Private => {
                return require_private(metadata, true)
                    .map_err(|error| format!("{}: {error}", path.display()));
            }
            Self::PairedPrivate => {
                require_private(metadata, true).map_err(|_| unsafe_path())?;
                if metadata.mode() & 0o7777 != 0o700 {
                    return Err(unsafe_path());
                }
            }
            Self::PairedParent => {
                if !metadata.is_dir()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o022 != 0
                {
                    return Err(unsafe_path());
                }
            }
        }
        let private = matches!(self, Self::PairedPrivate);
        if cfg!(target_os = "macos") || private {
            let listing = Command::new("/bin/ls")
                .env_clear()
                .env("LC_ALL", "C")
                .arg(if cfg!(target_os = "macos") {
                    "-lde"
                } else {
                    "-ld"
                })
                .arg("--")
                .arg(path)
                .output()
                .map_err(|error| io_error("inspect submitter storage permissions", error))?;
            let has_acl = if cfg!(target_os = "macos") {
                let listing = String::from_utf8_lossy(&listing.stdout);
                listing.lines().skip(1).any(|line| {
                    private || line.split_ascii_whitespace().any(|word| word == "allow")
                })
            } else {
                listing.stdout.get(10) == Some(&b'+')
            };
            if !listing.status.success() || has_acl {
                return Err(unsafe_path());
            }
        }
        Ok(())
    }
}

fn paired_storage_parent(base: &Path) -> Option<&Path> {
    base.parent()
        .filter(|path| path.file_name().is_some_and(|name| name == "voff"))
}

fn private_storage_access(base: &Path) -> StorageAccess {
    if paired_storage_parent(base).is_some() {
        StorageAccess::PairedPrivate
    } else {
        StorageAccess::Private
    }
}

fn storage_dir(
    path: &Path,
    access: StorageAccess,
    create: bool,
    recursive: bool,
) -> Result<bool, String> {
    let inspect = || fs::symlink_metadata(path);
    let metadata = match inspect() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound && !create => return Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match DirBuilder::new()
                .mode(0o700)
                .recursive(recursive)
                .create(path)
            {
                Ok(()) => sync_parent(path)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(io_error(&path.display().to_string(), error)),
            }
            inspect().map_err(|error| io_error(&path.display().to_string(), error))?
        }
        Err(error) => return Err(io_error(&path.display().to_string(), error)),
    };
    access.check(path, &metadata)?;
    Ok(true)
}

fn storage_root(base: &Path, subdir: &str, create: bool) -> Result<Option<PathBuf>, String> {
    if let Some(namespace) = paired_storage_parent(base) {
        let xdg_base = namespace.parent().ok_or("missing submitter XDG base")?;
        if !storage_dir(xdg_base, StorageAccess::PairedParent, create, true)?
            || !storage_dir(namespace, StorageAccess::PairedParent, create, false)?
        {
            return Ok(None);
        }
    }
    let access = private_storage_access(base);
    if !storage_dir(base, access, create, paired_storage_parent(base).is_none())? {
        return Ok(None);
    }
    let root = base.join(subdir);
    Ok(storage_dir(&root, access, create, false)?.then_some(root))
}

fn create_run(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| io_error(&path.display().to_string(), error))?;
    sync_parent(path)?;
    private_dir(path)
}

fn sync_parent(path: &Path) -> Result<(), String> {
    let parent = path.parent().ok_or("missing smoke directory parent")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|e| io_error(&parent.display().to_string(), e))
}

fn read_record<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, String> {
    let content = fs::read(path).map_err(|e| io_error(&path.display().to_string(), e))?;
    serde_json::from_slice(&content).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn random_id() -> Result<String, String> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|e| io_error("generate identifier", e))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn valid_alias(alias: &str) -> bool {
    let mut bytes = alias.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphanumeric())
        && alias.len() <= 253
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("missing receipt directory")?;
    let temp = parent.join(format!(".write-{}", random_id()?));
    let result = (|| {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|e| io_error(&path.display().to_string(), e))
}

fn save(path: &Path, receipt: &impl Serialize) -> Result<(), String> {
    let mut bytes = serde_json::to_vec_pretty(receipt).map_err(|e| e.to_string())?;
    bytes.push(b'\n');
    atomic_write(path, &bytes)
}

fn new_job(fixture: &Fixture) -> Result<Job, String> {
    Ok(Job {
        id: random_id()?,
        token: random_id()?,
        topic: fixture.topic.into(),
        reason: fixture.reason.into(),
        requested_by: fixture.requested_by.into(),
        input: fixture.input.into(),
        expected_digest: fixture.digest.into(),
        staged: false,
        replay_checked: false,
        last_terminal: None,
        diagnosis: None,
        verified_digest: None,
        cleaned: None,
    })
}

fn validate_saved(
    receipt: &Receipt,
    host: &str,
    route: &Route,
    artifact_dir: &Path,
) -> Result<(), String> {
    if receipt.v != RECEIPT_VERSION
        || receipt.selection != "lifecycle"
        || receipt.host != host
        || &receipt.route != route
    {
        return Err("receipt does not match the selected lifecycle worker route".into());
    }
    if receipt.artifact_dir != artifact_dir {
        return Err("receipt does not match the configured lifecycle artifact directory".into());
    }
    if receipt.jobs[0].id == receipt.jobs[1].id {
        return Err("saved lifecycle job IDs must be distinct".into());
    }
    for (job, fixture) in receipt.jobs.iter().zip(&FIXTURES) {
        if !valid_id(&job.id)
            || !valid_id(&job.token)
            || job.topic != fixture.topic
            || job.reason != fixture.reason
            || job.requested_by != fixture.requested_by
            || job.input != fixture.input
            || job.expected_digest != fixture.digest
            || job
                .verified_digest
                .as_deref()
                .is_some_and(|digest| digest != fixture.digest)
        {
            return Err("receipt does not match the fixed lifecycle fixture".into());
        }
    }
    Ok(())
}

fn ssh_command(route: &Route) -> Command {
    let mut command = Command::new("/usr/bin/ssh");
    if let Some(config) = &route.ssh_config {
        command.arg("-F").arg(config);
    }
    if let Some(proxy) = &route.nono {
        proxy.apply(&mut command);
    }
    command
        .args([
            "-T",
            "-a",
            "-x",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=15",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            "--",
            &route.ssh_alias,
            "voff-worker",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

fn ssh(route: &Route, request: &Value) -> Result<Value, String> {
    ssh_reply(route, request).map_err(|error| error.message)
}

fn ssh_reply(route: &Route, request: &Value) -> Result<Value, status::TransportError> {
    ssh_exchange(
        route,
        ssh_command(route).env("LC_ALL", "C"),
        request,
        crate::enrollment_network::tailnet_ssh_hint,
    )
}

fn ssh_failure(
    route: Option<&Route>,
    exit: ExitStatus,
    no_reply: bool,
    stderr: &[u8],
    send_error: Option<String>,
    probe: impl FnOnce() -> String,
) -> status::TransportError {
    let diagnostic = std::str::from_utf8(stderr).ok().map(str::trim);
    let connection_failure = diagnostic.filter(|_| exit.code() == Some(255) && no_reply);
    let unavailable_host = connection_failure.and_then(status::unavailable_host);
    let proxy_host = connection_failure
        .and_then(|diagnostic| route?.nono.as_ref()?.unavailable_host(diagnostic));
    let tailnet_failure =
        route.is_some() && unavailable_host.or(proxy_host).is_some_and(tailnet_name);
    let mut message = send_error.filter(|_| !tailnet_failure).unwrap_or_else(|| {
        let rendered: String = String::from_utf8_lossy(stderr).chars().take(500).collect();
        format!("SSH transport failed ({exit}): {:?}", rendered.trim())
    });
    if tailnet_failure {
        message.push_str(". ");
        message.push_str(probe().trim_end_matches('.'));
    }
    status::TransportError {
        message,
        unreachable: unavailable_host.is_some(),
    }
}

fn tailnet_name(host: &str) -> bool {
    const TAILNET_SUFFIX: &str = ".ts.net";
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() > TAILNET_SUFFIX.len()
        && host
            .get(host.len() - TAILNET_SUFFIX.len()..)
            .is_some_and(|suffix| suffix.eq_ignore_ascii_case(TAILNET_SUFFIX))
}

fn ssh_exchange(
    route: &Route,
    command: &mut Command,
    request: &Value,
    probe: impl FnOnce() -> String,
) -> Result<Value, status::TransportError> {
    let mut child = command.spawn().map_err(|e| io_error("start SSH", e))?;
    let request = format!("{request}\n");
    let written = child
        .stdin
        .take()
        .expect("piped stdin")
        .write_all(request.as_bytes());
    let response = child
        .wait_with_output()
        .map_err(|e| io_error("wait for SSH", e))?;
    if !response.status.success() {
        return Err(ssh_failure(
            Some(route),
            response.status,
            response.stdout.is_empty(),
            &response.stderr,
            None,
            probe,
        ));
    }
    written.map_err(|e| io_error("send SSH request", e))?;
    serde_json::from_slice(&response.stdout)
        .map_err(|e| status::TransportError::from(format!("invalid SSH worker reply: {e}")))
}

fn request(route: &Route, request: &Value) -> Result<Value, String> {
    match &route.relay {
        Some(target) => relay::request(&target.socket, &target.host, request),
        None => ssh(route, request),
    }
}

fn rpc(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    route: &Route,
    request: Value,
) -> Result<Value, String> {
    let operation = request["op"].as_str().unwrap_or("request");
    let response =
        transport(route, &request).map_err(|e| format!("{operation} reply unresolved: {e}"))?;
    versioned_reply(response, operation)
}

fn versioned_reply(response: Value, operation: &str) -> Result<Value, String> {
    if response["v"].as_u64() != Some(1) {
        return Err(format!("{operation}: invalid worker protocol version"));
    }
    Ok(response)
}

fn result(response: Value) -> Result<Value, String> {
    if response["ok"].as_bool() == Some(true) && response["result"].is_object() {
        return Ok(response["result"].clone());
    }
    if response["ok"].as_bool() == Some(false) && response["error"].is_string() {
        return Err(format!(
            "worker rejected request: {:?}",
            response["error"].as_str().unwrap()
        ));
    }
    Err("invalid worker response".into())
}

fn check_identity(value: &Value, route: &Route, submitter: Option<&str>) -> Result<(), String> {
    if value["worker"].as_str() != Some(route.worker.as_str())
        || value["account"].as_str() != Some(route.account.as_str())
        || value["submitter"]
            .as_str()
            .is_none_or(|submitter| submitter.trim().is_empty())
        || submitter.is_some_and(|name| value["submitter"].as_str() != Some(name))
    {
        return Err(
            "worker, execution account or authenticated submitter does not match the receipt"
                .into(),
        );
    }
    Ok(())
}

fn job_result(response: Value, receipt: &Receipt, index: usize) -> Result<Value, String> {
    let value = result(response)?;
    check_identity(&value, &receipt.route, receipt.submitter.as_deref())?;
    let job = &receipt.jobs[index];
    if value["id"].as_str() != Some(&job.id)
        || value["topic"].as_str() != Some(&job.topic)
        || value["reason"].as_str() != Some(&job.reason)
        || value["requested_by"].as_str() != Some(&job.requested_by)
    {
        return Err("job identity or attribution does not match the receipt".into());
    }
    if value["state"] == "not_started" {
        let submitter = value["submitter"].as_str().expect("checked submitter");
        return public_job(&value, &receipt.route, submitter, Some(&job.id));
    }
    Ok(value)
}

fn stage(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    path: &Path,
    index: usize,
) -> Result<(), String> {
    if receipt.jobs[index].staged {
        return Ok(());
    }
    let job = &receipt.jobs[index];
    let response = rpc(
        transport,
        &receipt.route,
        json!({"v":1, "op":"stage", "id":job.id, "topic":job.topic, "reason":job.reason,
               "requested_by":job.requested_by, "input":job.input}),
    )?;
    let value = job_result(response, receipt, index)?;
    if value["state"] != "staged" {
        return Err("stage did not return the staged job".into());
    }
    receipt.jobs[index].staged = true;
    save(path, receipt)
}

fn launch(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
    index: usize,
) -> Result<(), String> {
    let job = &receipt.jobs[index];
    if job.replay_checked {
        return Ok(());
    }
    let request = launch_request(job);
    // Reissue without recording acceptance. An actual lost reply leaves exactly
    // this same local state for a fresh invocation of smoke --resume.
    let first = job_result(
        rpc(transport, &receipt.route, request.clone())?,
        receipt,
        index,
    )?;
    check_dispatched(transport, receipt, paths, index, first)?;
    let replay = job_result(
        rpc(transport, &receipt.route, request.clone())?,
        receipt,
        index,
    )?;
    check_dispatched(transport, receipt, paths, index, replay)?;
    let mut conflict = request;
    conflict["target"] = json!("conflicting-artifact");
    let rejected = rpc(transport, &receipt.route, conflict)?;
    if rejected["ok"].as_bool() != Some(false) || rejected["code"] != "conflict" {
        return Err("worker did not reject conflicting launch arguments".into());
    }
    receipt.jobs[index].replay_checked = true;
    save(paths.receipt, receipt)
}

fn check_dispatched(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
    index: usize,
    value: Value,
) -> Result<(), String> {
    match value["state"].as_str() {
        Some("running" | "cancelling") => Ok(()),
        Some("completed" | "uncertain" | "not_started" | "cancelled") => {
            let outcome = terminal_outcome(&value);
            if outcome.is_ok() {
                return Ok(());
            }
            record_terminal(transport, receipt, paths, index, value, outcome)
        }
        _ => Err("launch did not return an accepted execution".into()),
    }
}

fn launch_request(job: &Job) -> Value {
    json!({"v":1, "op":"launch", "id":job.id, "token":job.token, "target":"artifact"})
}

fn check_exit(value: &Value) -> Result<(), String> {
    let outcome = match value["exit_code"].as_i64() {
        Some(0) if value["invocations"].as_u64() == Some(1) => return Ok(()),
        Some(0) => return Err("synthetic build did not run exactly once".into()),
        Some(code) => format!("exited with code {code}"),
        None => match value["signal"].as_u64().filter(|signal| *signal > 0) {
            Some(signal) => {
                // These signal numbers agree on macOS workers and Linux clients.
                let name = match signal {
                    6 => Some("SIGABRT"),
                    9 => Some("SIGKILL"),
                    11 => Some("SIGSEGV"),
                    15 => Some("SIGTERM"),
                    _ => None,
                };
                match name {
                    Some(name) => format!("was terminated by signal {signal} ({name})"),
                    None => format!("was terminated by signal {signal}"),
                }
            }
            None => "has no recorded exit code or termination signal".into(),
        },
    };
    let job = value["id"].as_str().unwrap_or("unknown");
    let worker = value["worker"].as_str().unwrap_or("unknown");
    Err(format!(
        "synthetic build job {job} on worker {worker:?} {outcome}."
    ))
}

fn terminal_outcome(value: &Value) -> Result<(), String> {
    if let Some(reason) = crate::not_started::Reason::read(value) {
        let job = value["id"].as_str().unwrap_or("unknown");
        let worker = value["worker"].as_str().unwrap_or("unknown");
        return Err(format!(
            "Synthetic build job {job} on worker {worker:?} did not start. {}",
            reason.description()
        ));
    }
    if value["state"] == "cancelled" {
        let job = value["id"].as_str().unwrap_or("unknown");
        let worker = value["worker"].as_str().unwrap_or("unknown");
        return Err(format!(
            "synthetic build job {job} on worker {worker:?} was cancelled."
        ));
    }
    if value["state"] == "uncertain" {
        let job = value["id"].as_str().unwrap_or("unknown");
        let worker = value["worker"].as_str().unwrap_or("unknown");
        return Err(format!("worker {worker:?} could not establish the execution outcome of synthetic build job {job}."));
    }
    check_exit(value)
}

fn quote_argument(value: &str) -> String {
    if !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._/".contains(&byte))
    {
        value.into()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

fn log_retry(receipt: &Receipt, index: usize, config: Option<&Path>) -> String {
    let id = &receipt.jobs[index].id;
    job_command("logs", id, &receipt.host, config, &receipt.route)
}

fn job_command(
    operation: &str,
    id: &str,
    host: &str,
    config: Option<&Path>,
    route: &Route,
) -> String {
    let mut command = String::new();
    if let Some(target) = &route.relay {
        command.push_str(&format!(
            "{SUBMITTER_SOCKET_ENV}={} ",
            quote_argument(&target.socket.to_string_lossy())
        ));
    }
    command.push_str(&format!("voff {operation} {id}"));
    if !host.is_empty() {
        command.push_str(&format!(" --host {}", quote_argument(host)));
    }
    if let Some(config) = config {
        let absolute = std::path::absolute(config).ok();
        let config = absolute.as_deref().unwrap_or(config);
        command.push_str(&format!(
            " --config {}",
            quote_argument(&config.to_string_lossy())
        ));
    }
    command
}

fn record_terminal(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
    index: usize,
    value: Value,
    outcome: Result<(), String>,
) -> Result<(), String> {
    receipt.jobs[index].last_terminal = Some(value);
    let Err(outcome) = outcome else {
        return save(paths.receipt, receipt);
    };

    let retry = log_retry(receipt, index, paths.config);
    let previous_stderr = receipt.jobs[index]
        .diagnosis
        .take()
        .filter(|diagnosis| diagnosis.outcome == outcome)
        .and_then(|diagnosis| diagnosis.stderr)
        .filter(|stderr| stderr["available"] == true);
    receipt.jobs[index].diagnosis = Some(Diagnosis {
        outcome: outcome.clone(),
        retry: retry.clone(),
        stderr: previous_stderr,
        log_error: None,
    });
    // Keep the terminal outcome and retry command even if log retrieval disconnects.
    if let Err(error) = save(paths.receipt, receipt) {
        return Err(format!(
            "{outcome}\nCould not save the failure diagnosis: {error}\nInspect logs with {retry}"
        ));
    }

    let job = &mut receipt.jobs[index];
    let diagnosis = job
        .diagnosis
        .as_mut()
        .expect("terminal diagnosis initialized");
    if diagnosis.stderr.is_none() {
        let logs = receipt
            .submitter
            .as_deref()
            .ok_or_else(|| "missing authenticated submitter".to_owned())
            .and_then(|submitter| logs::fetch(transport, &receipt.route, submitter, &job.id));
        match logs {
            Ok(logs) => diagnosis.stderr = Some(logs["stderr"].clone()),
            Err(error) => diagnosis.log_error = Some(error),
        }
    }
    let diagnostic = match (&diagnosis.stderr, &diagnosis.log_error) {
        (Some(stderr), _) => logs::render_stream("stderr", stderr),
        (None, Some(error)) => format!("Could not retrieve stderr: {error}\n"),
        (None, None) => "Stderr is unavailable\n".into(),
    };
    let mut error = format!("{outcome}\n{diagnostic}Inspect logs with {retry}");
    if let Err(save_error) = save(paths.receipt, receipt) {
        error.push_str(&format!(
            "\nCould not update the failure diagnosis: {save_error}"
        ));
    }
    Err(error)
}

fn status(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &Receipt,
    index: usize,
) -> Result<Value, String> {
    let response = rpc(
        transport,
        &receipt.route,
        json!({
            "v":1, "op":"status", "id":receipt.jobs[index].id,
        }),
    )?;
    job_result(response, receipt, index)
}

fn wait_completed(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
    index: usize,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let value = status(transport, receipt, index)?;
        match value["state"].as_str() {
            Some("completed" | "uncertain" | "not_started" | "cancelled") => {
                let outcome = terminal_outcome(&value);
                return record_terminal(transport, receipt, paths, index, value, outcome);
            }
            Some("running" | "cancelling") if started.elapsed() < DEADLINE => {
                thread::sleep(Duration::from_millis(150))
            }
            Some("running" | "cancelling") => {
                return Err("timed out observing synthetic build; resume the receipt".into())
            }
            _ => return Err("unexpected state while observing synthetic build".into()),
        }
    }
}

fn wait_sibling_started(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
) -> Result<(), String> {
    let started = Instant::now();
    loop {
        let value = status(transport, receipt, 1)?;
        match value["state"].as_str() {
            Some("running")
                if value["started_ms"].as_u64().is_some() && value["invocations"] == 1 =>
            {
                return Ok(())
            }
            Some("running" | "cancelling") if started.elapsed() < DEADLINE => {
                thread::sleep(Duration::from_millis(150))
            }
            Some("running" | "cancelling") => {
                return Err("timed out waiting for sibling fixture to start".into());
            }
            Some("completed" | "uncertain" | "not_started" | "cancelled") => {
                let outcome = terminal_outcome(&value).and(Err(
                    "sibling fixture did not stay running before primary dispatch".into(),
                ));
                return record_terminal(transport, receipt, paths, 1, value, outcome);
            }
            _ => return Err("sibling fixture did not stay running before primary dispatch".into()),
        }
    }
}

fn release_sibling(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
) -> Result<(), String> {
    if receipt.sibling_release.is_none() {
        let request =
            json!({"v":1, "op":"release", "id":receipt.jobs[1].id, "primary":receipt.jobs[0].id});
        let release = job_result(rpc(transport, &receipt.route, request)?, receipt, 1)?;
        check_dispatched(transport, receipt, paths, 1, release.clone())?;
        receipt.sibling_release = Some(release);
        save(paths.receipt, receipt)?;
    }
    Ok(())
}

fn execution_overlap(receipt: &Receipt) -> bool {
    let interval = |job: &Job| -> Option<(u64, u64)> {
        let value = job.last_terminal.as_ref()?;
        Some((
            value["started_ms"].as_u64()?,
            value["finished_ms"].as_u64()?,
        ))
    };
    match (interval(&receipt.jobs[0]), interval(&receipt.jobs[1])) {
        (Some((primary_start, primary_end)), Some((sibling_start, sibling_end))) => {
            sibling_start <= primary_start
                && primary_start <= primary_end
                && primary_end <= sibling_end
        }
        _ => false,
    }
}

fn verify_local(path: &Path, expected: &str) -> Result<(), String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| io_error("open local artifact", e))?;
    require_private(
        &file
            .metadata()
            .map_err(|e| io_error("inspect local artifact", e))?,
        false,
    )?;
    let mut bytes = Vec::new();
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|e| io_error("read local artifact", e))?;
    if crate::digest(&bytes)? != expected {
        return Err("local artifact digest does not match the fixed fixture".into());
    }
    Ok(())
}

fn collect_and_clean(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    receipt: &mut Receipt,
    paths: SmokePaths<'_>,
    index: usize,
) -> Result<(), String> {
    let path = paths.receipt;
    let state = path.parent().ok_or("missing smoke state directory")?;
    let artifact_path = receipt
        .artifact_dir
        .join(format!("{}.artifact", receipt.jobs[index].id));
    if receipt.jobs[index].verified_digest.is_none() {
        wait_completed(transport, receipt, paths, index)?;
        let job = &receipt.jobs[index];
        let request = json!({"v":1, "op":"collect", "id":job.id});
        // Interrupt local collection before committing any bytes or verification.
        let interrupted = job_result(
            rpc(transport, &receipt.route, request.clone())?,
            receipt,
            index,
        )?;
        check_exit(&interrupted)?;
        let collected = job_result(rpc(transport, &receipt.route, request)?, receipt, index)?;
        check_exit(&collected)?;
        let artifact = collected["artifact"]
            .as_str()
            .ok_or("missing artifact")?
            .as_bytes();
        let expected = &job.expected_digest;
        if collected["state"] != "completed"
            || collected["digest"].as_str() != Some(expected)
            || &crate::digest(artifact)? != expected
        {
            return Err("collected artifact digest does not match the fixed fixture".into());
        }
        prepare_artifacts(&receipt.artifact_dir, state, true)?;
        match fs::symlink_metadata(&artifact_path) {
            Ok(_) => verify_local(&artifact_path, expected)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                atomic_write(&artifact_path, artifact)?
            }
            Err(e) => return Err(io_error("inspect local artifact", e)),
        }
        verify_local(&artifact_path, expected)?;
        receipt.jobs[index].verified_digest = Some(expected.clone());
        save(path, receipt)?;
    }
    let job = &receipt.jobs[index];
    if !prepare_artifacts(&receipt.artifact_dir, state, false)? {
        return Err("verified smoke artifact directory is missing".into());
    }
    verify_local(&artifact_path, &job.expected_digest)?;
    if job.cleaned.is_none() {
        let cleaned = job_result(
            rpc(
                transport,
                &receipt.route,
                json!({
                    "v":1, "op":"clean", "id":job.id, "digest":job.verified_digest,
                }),
            )?,
            receipt,
            index,
        )?;
        if cleaned["state"] != "cleaned" {
            return Err("cleanup did not return a cleaned receipt".into());
        }
        check_exit(&cleaned)?;
        receipt.jobs[index].cleaned = Some(cleaned);
        save(path, receipt)?;
    }
    let refreshed = status(transport, receipt, index)?;
    if refreshed["state"] != "cleaned" {
        return Err("worker did not retain the cleaned receipt".into());
    }
    check_exit(&refreshed)
}

fn configured(config: &Path, host: Option<&str>) -> Result<Configured, String> {
    select_configured(read_record(config)?, host)
}

fn select_configured(mut config: Config, host: Option<&str>) -> Result<Configured, String> {
    let (host, route) = match host {
        Some(host) => config
            .hosts
            .remove_entry(host)
            .ok_or("unknown configured worker")?,
        None if config.hosts.len() == 1 => config.hosts.into_iter().next().unwrap(),
        None if config.hosts.is_empty() => return Err("client config has no workers".into()),
        None => {
            return Err("client config has multiple workers. Select one with --host NAME".into())
        }
    };
    let state_dir = storage_path(&config.state_dir, "state_dir")?;
    let artifact_dir = storage_path(&config.artifact_dir, "artifact_dir")?;
    if route.relay.is_some()
        || !valid_alias(&route.ssh_alias)
        || route
            .ssh_config
            .as_ref()
            .is_some_and(|config| !config.is_absolute())
        || route.worker.trim().is_empty()
        || route.account.trim().is_empty()
    {
        return Err("invalid client worker route".into());
    }
    Ok(Configured {
        host,
        state_dir,
        artifact_dir,
        route,
    })
}

fn storage_path(path: &Path, field: &str) -> Result<PathBuf, String> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err(format!(
            "client {field} must be an absolute path without '..'"
        ));
    }
    Ok(path.components().collect())
}

fn resume_path(path: &Path, root: &Path) -> Result<PathBuf, String> {
    let outside = "resume path is outside the configured smoke state directory";
    let run = path
        .parent()
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .filter(|name| valid_id(name))
        .ok_or(outside)?;
    if path.file_name().and_then(|name| name.to_str()) != Some("receipt.json") {
        return Err(outside.into());
    }
    let directory = root.join(run);
    private_dir(&directory)?;
    let expected = directory.join("receipt.json");
    require_private(
        &fs::symlink_metadata(&expected).map_err(|e| io_error("inspect smoke receipt", e))?,
        false,
    )?;
    require_private(
        &fs::symlink_metadata(path).map_err(|e| io_error("inspect resume path", e))?,
        false,
    )?;
    if path
        .canonicalize()
        .map_err(|e| io_error("resolve resume path", e))?
        != expected
            .canonicalize()
            .map_err(|e| io_error("resolve smoke receipt", e))?
    {
        return Err(outside.into());
    }
    Ok(expected)
}

fn check_distinct_dirs(state: &Path, artifacts: &Path) -> Result<(), String> {
    let state = fs::metadata(state).map_err(|e| io_error("inspect smoke state directory", e))?;
    let artifacts =
        fs::metadata(artifacts).map_err(|e| io_error("inspect smoke artifact directory", e))?;
    if state.dev() == artifacts.dev() && state.ino() == artifacts.ino() {
        return Err("smoke state and artifacts resolve to the same directory".into());
    }
    Ok(())
}

fn prepare_artifacts(artifacts: &Path, state: &Path, create: bool) -> Result<bool, String> {
    let base = artifacts
        .parent()
        .and_then(Path::parent)
        .ok_or("missing smoke artifact base directory")?;
    let state_root = state.parent().ok_or("missing smoke state root directory")?;
    let Some(root) = storage_root(base, "artifacts", create)? else {
        return Ok(false);
    };
    check_distinct_dirs(state_root, &root)?;
    if !storage_dir(artifacts, private_storage_access(base), create, false)? {
        return Ok(false);
    }
    check_distinct_dirs(state, artifacts)?;
    Ok(true)
}

fn smoke_with(
    configured: Configured,
    config: Option<&Path>,
    resume: Option<&Path>,
    handoff: bool,
    mut transport: impl FnMut(&Route, &Value) -> Result<Value, String>,
) -> Result<(PathBuf, PathBuf), String> {
    let Configured {
        host,
        state_dir,
        artifact_dir,
        route,
    } = configured;
    let root = storage_root(&state_dir, "smoke", resume.is_none())?
        .ok_or("configured smoke state directory is missing")?;
    let path = if let Some(path) = resume {
        resume_path(path, &root)?
    } else {
        let directory = root.join(random_id()?);
        create_run(&directory)?;
        directory.join("receipt.json")
    };
    let paths = SmokePaths {
        receipt: &path,
        config,
    };
    let state = path.parent().ok_or("missing smoke state directory")?;
    if !storage_dir(state, private_storage_access(&state_dir), false, false)? {
        return Err("smoke state directory is missing".into());
    }
    let run = state.file_name().ok_or("missing smoke run ID")?;
    let artifacts = artifact_dir.join("artifacts").join(run);
    let _lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.with_file_name("lock"))
        .map_err(|e| io_error("open smoke receipt lock", e))?;
    require_private(
        &_lock
            .metadata()
            .map_err(|e| io_error("inspect smoke receipt lock", e))?,
        false,
    )?;
    _lock
        .lock()
        .map_err(|e| io_error("lock smoke receipt", e))?;
    let mut receipt = if resume.is_some() {
        let mut receipt: Receipt = read_record(&path)?;
        validate_saved(&receipt, &host, &route, &artifacts)?;
        receipt.route = route;
        receipt
    } else {
        let receipt = Receipt {
            v: RECEIPT_VERSION,
            selection: "lifecycle".into(),
            host,
            route,
            artifact_dir: artifacts.clone(),
            submitter: None,
            sibling_release: None,
            overlap: None,
            jobs: [new_job(&FIXTURES[0])?, new_job(&FIXTURES[1])?],
        };
        save(&path, &receipt)?;
        receipt
    };
    let artifact_storage_exists = prepare_artifacts(&artifacts, state, false)?;
    if !artifact_storage_exists && receipt.jobs.iter().any(|job| job.verified_digest.is_some()) {
        return Err("verified smoke artifact directory is missing".into());
    }
    println!("Lifecycle receipt: {}", path.display());
    io::stdout()
        .flush()
        .map_err(|e| io_error("publish smoke receipt path", e))?;
    let identity = result(rpc(
        &mut transport,
        &receipt.route,
        json!({"v":1, "op":"check"}),
    )?)?;
    check_identity(&identity, &receipt.route, receipt.submitter.as_deref())?;
    if receipt.submitter.is_none() {
        receipt.submitter = identity["submitter"].as_str().map(str::to_owned);
        save(&path, &receipt)?;
    }
    for index in 0..receipt.jobs.len() {
        stage(&mut transport, &mut receipt, &path, index)?;
    }
    launch(&mut transport, &mut receipt, paths, 1)?;
    if !receipt.jobs[0].replay_checked {
        wait_sibling_started(&mut transport, &mut receipt, paths)?;
    }
    if handoff {
        let first = rpc(
            &mut transport,
            &receipt.route,
            launch_request(&receipt.jobs[0]),
        )?;
        let first = job_result(first, &receipt, 0)?;
        check_dispatched(&mut transport, &mut receipt, paths, 0, first)?;
        return Ok((path, artifacts));
    }
    launch(&mut transport, &mut receipt, paths, 0)?;
    collect_and_clean(&mut transport, &mut receipt, paths, 0)?;
    release_sibling(&mut transport, &mut receipt, paths)?;
    collect_and_clean(&mut transport, &mut receipt, paths, 1)?;
    let overlap = execution_overlap(&receipt);
    receipt.overlap = Some(if overlap { "observed" } else { "unverified" }.into());
    save(&path, &receipt)?;
    if !overlap {
        return Err(
            "both fixtures completed and were cleaned, but the execution overlap is unverified"
                .into(),
        );
    }
    Ok((path, artifacts))
}

pub fn smoke(
    config: Option<&Path>,
    host: Option<&str>,
    resume: Option<&Path>,
    group: Option<&str>,
    provider: Option<&str>,
) -> Result<(), String> {
    let settings = resolve_config(config, host)?;
    let providers = [
        provider_smoke::CLAUDE,
        provider_smoke::GLM,
        provider_smoke::CODEX,
    ];
    match group {
        Some("isolation") => isolation::smoke(settings, config),
        Some("watch") => watch_smoke::smoke(settings, config),
        Some("cancel") => match provider {
            Some(id) => {
                let provider = providers
                    .into_iter()
                    .find(|provider| provider.id == id)
                    .ok_or("cancellation smoke provider must be claude, glm or codex")?;
                cancel_smoke::smoke_provider(provider, settings, config, true)
            }
            None => cancel_smoke::smoke(settings, config),
        },
        Some("claude") => provider_smoke::smoke(provider_smoke::CLAUDE, settings, config, true),
        Some("glm") => provider_smoke::smoke(provider_smoke::GLM, settings, config, true),
        Some("codex") => provider_smoke::smoke(provider_smoke::CODEX, settings, config, true),
        Some("lifecycle") => smoke_lifecycle(settings, config, resume),
        None if resume.is_some() => smoke_lifecycle(settings, config, resume),
        None => {
            let lifecycle = smoke_lifecycle(settings.clone(), config, None);
            let isolation = isolation::smoke(settings.clone(), config);
            let watch = watch_smoke::smoke(settings.clone(), config);
            let cancel = cancel_smoke::smoke(settings.clone(), config);
            let claude =
                provider_smoke::smoke(provider_smoke::CLAUDE, settings.clone(), config, false);
            let glm = provider_smoke::smoke(provider_smoke::GLM, settings.clone(), config, false);
            let codex =
                provider_smoke::smoke(provider_smoke::CODEX, settings.clone(), config, false);
            let mut errors: Vec<_> = [
                ("Lifecycle", lifecycle),
                ("Isolation", isolation),
                ("Watch", watch),
                ("Cancel", cancel),
                ("Claude", claude),
                ("GLM", glm),
                ("Codex", codex),
            ]
            .into_iter()
            .filter_map(|(check, result)| {
                result
                    .err()
                    .map(|error| format!("{check} smoke failed. {error}"))
            })
            .collect();
            for provider in providers {
                if let Err(error) =
                    cancel_smoke::smoke_provider(provider, settings.clone(), config, false)
                {
                    errors.push(format!(
                        "{} cancellation smoke failed. {error}",
                        provider.name
                    ));
                }
            }
            if errors.is_empty() {
                Ok(())
            } else {
                Err(errors.join("\n"))
            }
        }
        _ => unreachable!("validated smoke group"),
    }
}

fn smoke_lifecycle(
    settings: Configured,
    config: Option<&Path>,
    resume: Option<&Path>,
) -> Result<(), String> {
    let host = settings.host.clone();
    let (path, artifacts) = smoke_with(settings, config, resume, resume.is_none(), request)?;
    if resume.is_none() {
        // Start a new submitter process after accepting the launch without
        // recording its acknowledgement. It can use only the durable request.
        let binary =
            std::env::current_exe().map_err(|e| io_error("find submitter executable", e))?;
        let mut command = Command::new(binary);
        command.args(["smoke", "lifecycle"]);
        if !host.is_empty() {
            command.arg("--host").arg(host);
        }
        if let Some(config) = config {
            command.arg("--config").arg(config);
        }
        let status = command
            .arg("--resume")
            .arg(&path)
            .status()
            .map_err(|e| io_error("restart submitter", e))?;
        if !status.success() {
            return Err(format!(
                "reconnected submitter exited with {status}; receipt at {}",
                path.display()
            ));
        }
        return Ok(());
    }
    println!(
        "Lifecycle smoke passed with overlapping execution. Cleaned job receipts saved at {}",
        path.display()
    );
    println!("Verified artifacts saved at {}", artifacts.display());
    Ok(())
}

fn public_job(
    value: &Value,
    route: &Route,
    submitter: &str,
    id: Option<&str>,
) -> Result<Value, String> {
    check_identity(value, route, Some(submitter))?;
    let actual = value["id"]
        .as_str()
        .filter(|value| valid_id(value))
        .ok_or("invalid job ID from worker")?;
    if id.is_some_and(|expected| actual != expected) {
        return Err("worker returned a different job ID".into());
    }
    crate::proof_room_dispatch::ProofRoom::selection(value)?;
    crate::job_deadline::parse(value)?;
    crate::proof_room_dispatch::prover_timeout(value)?;
    let prover_status = crate::prover_status::ProverStatus::read(value)?;
    let mut view = serde_json::Map::new();
    for field in [
        "id",
        "worker",
        "account",
        "submitter",
        "requested_by",
        "topic",
        "reason",
        "state",
        "staged_ms",
        "started_ms",
        "cancel_requested_ms",
        "finished_ms",
        "exit_code",
        "signal",
        "invocations",
        "digest",
        "kind",
        "manifest_sha256",
        "file_count",
        "snapshot_bytes",
        "cleaned_ms",
        "mode",
        "provider",
        crate::proof_room_dispatch::FIELD,
        crate::proof_room_dispatch::DEADLINE_CONTRACT,
        crate::job_deadline::FIELD,
        "policy_sha256",
        crate::worker::isolation::SIBLING,
        crate::worker::isolation::EVIDENCE,
        "outputs",
        "collected_ms",
        "output_manifest_sha256",
        crate::snapshot::COLLECTION_VERIFIED_MS,
    ] {
        if let Some(value) = value.get(field) {
            view.insert(field.into(), value.clone());
        }
    }
    if value["kind"] == "snapshot"
        && matches!(value["state"].as_str(), Some("cleaning" | "cleaned"))
        && value["discarded_failed"] == true
    {
        view.insert("discarded_failed".into(), Value::Bool(true));
    }
    if snapshot::incomplete_discard_evidence(value)? {
        for field in [
            crate::snapshot::DISCARDED_INCOMPLETE,
            crate::snapshot::INCOMPLETE_PRESENT,
            crate::snapshot::INCOMPLETE_ABSENT,
        ] {
            view.insert(field.into(), value[field].clone());
        }
    }
    if value["stop_reason"] == "timeout" {
        view.insert("stop_reason".into(), json!("timeout"));
        if let Some(expired_ms) = value["timeout_expired_ms"].as_u64() {
            view.insert("timeout_expired_ms".into(), json!(expired_ms));
        }
    }
    view.insert("activity".into(), status::public_activity(value)?);
    let mut view = Value::Object(view);
    if let Some(sealed_ms) = crate::snapshot::output_sealed_ms(value) {
        view[crate::snapshot::OUTPUT_SEALED_MS] = json!(sealed_ms);
    }
    prover_status.expose(&mut view);
    crate::job_timing::expose(crate::job_timing::read(value)?, &mut view);
    if value["stop_reason"] == "prover_timeout" {
        view["stop_reason"] = json!("prover_timeout");
    }
    if let Some(reason) = crate::uncertainty::Reason::read(value) {
        reason.expose(&mut view);
    }
    if let Some(reason) = crate::not_started::Reason::read(value) {
        reason.expose(&mut view);
    } else if value["state"] == "not_started" {
        view["state"] = json!("uncertain");
        crate::uncertainty::Reason::Unrecorded.expose(&mut view);
    }
    Ok(view)
}

pub(crate) fn provisioned_name(name: &str) -> bool {
    // Match the worker directory names accepted by provision-submitter.
    let mut bytes = name.bytes();
    name.len() <= 120
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn discover_worker_with(
    config: &Path,
    submitter: &str,
    mut transport: impl FnMut(&Route, &Value) -> Result<Value, String>,
) -> Result<String, String> {
    if !provisioned_name(submitter) {
        return Err("invalid local submitter name".into());
    }
    if !config.is_absolute() || !provisioned_path(config, false)? {
        return Err("worker discovery requires an absolute SSH configuration file".into());
    }
    let mut route = Route {
        ssh_alias: DISCOVERY_ALIAS.into(),
        ssh_config: Some(config.to_owned()),
        worker: String::new(),
        account: WORKER_ACCOUNT.into(),
        relay: None,
        nono: None,
    };
    let identity = result(rpc(&mut transport, &route, json!({"v":1, "op":"check"}))?)?;
    route.worker = identity["worker"]
        .as_str()
        .filter(|name| provisioned_name(name))
        .ok_or("worker returned an invalid name for a local pairing")?
        .to_owned();
    check_identity(&identity, &route, Some(submitter)).map_err(|_| {
        format!("worker discovery expected execution account {WORKER_ACCOUNT} and authenticated submitter {submitter}")
    })?;
    Ok(route.worker)
}

pub(crate) fn discover_worker(config: &Path, submitter: &str) -> Result<String, String> {
    discover_worker_with(config, submitter, ssh)
}

fn provisioned_path(path: &Path, directory: bool) -> Result<bool, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(io_error(&path.display().to_string(), error)),
    };
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(format!("unexpected file type at {}", path.display()));
    }
    // Discovered client files can select an OpenSSH configuration.
    if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
        return Err(format!(
            "expected {} to be owned and writable only by the submitter",
            path.display()
        ));
    }
    Ok(true)
}

fn provisioned_config(config_dir: &Path, host: Option<&str>) -> Result<(String, PathBuf), String> {
    if let Some(name) = host {
        if !provisioned_name(name) {
            return Err("invalid worker name. Use --config for a custom client file".into());
        }
    }
    let root = config_dir.join("voff");
    let missing = || {
        match host {
        Some(name) => format!(
            "no local pairing for worker {name}. Expected {}. Run voff submitter pair worker --worker {name} or pass --config",
            root.join(name).join("client.json").display()
        ),
        None => format!(
            "no paired workers found in {}. Run voff submitter pair worker or pass --config",
            root.display()
        ),
    }
    };
    if !provisioned_path(config_dir, true)? || !provisioned_path(&root, true)? {
        return Err(missing());
    }
    if let Some(name) = host {
        let worker = root.join(name);
        let config = worker.join("client.json");
        if provisioned_path(&worker, true)? && provisioned_path(&config, false)? {
            return Ok((name.into(), config));
        }
        return Err(missing());
    }

    let entries = fs::read_dir(&root).map_err(|e| io_error(&root.display().to_string(), e))?;
    let mut workers = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| io_error(&root.display().to_string(), e))?;
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|name| provisioned_name(name)) else {
            continue;
        };
        if !entry
            .file_type()
            .map_err(|e| io_error(&entry.path().display().to_string(), e))?
            .is_dir()
        {
            continue;
        }
        let worker = entry.path();
        let config = worker.join("client.json");
        if provisioned_path(&worker, true)? && provisioned_path(&config, false)? {
            workers.push((name.to_owned(), config));
        }
    }
    match workers.len() {
        0 => Err(missing()),
        1 => Ok(workers.pop().unwrap()),
        _ => {
            let mut names: Vec<_> = workers.iter().map(|(name, _)| name.as_str()).collect();
            names.sort_unstable();
            Err(format!(
                "multiple paired workers ({}). Select one with --host NAME",
                names.join(", ")
            ))
        }
    }
}

fn discover_config_dir() -> Result<PathBuf, String> {
    if let Some(base) = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
    {
        if base.components().any(|part| part == Component::ParentDir) {
            return Err("XDG_CONFIG_HOME must not contain '..'. Pass --config".into());
        }
        return Ok(base.components().collect());
    }
    let home = env::home_dir()
        .filter(|path| path.is_absolute())
        .ok_or("could not resolve an absolute home directory. Pass --config")?;
    if !provisioned_path(&home, true)? {
        return Err("could not find the home directory. Pass --config".into());
    }
    Ok(home.join(".config"))
}

fn paired_config(host: Option<&str>) -> Result<Configured, String> {
    let (name, path) = provisioned_config(&discover_config_dir()?, host)?;
    configured(&path, Some(&name))
}

fn relay_target(
    socket: OsString,
    config: Option<&Path>,
    host: Option<&str>,
) -> Result<RelayRoute, String> {
    if config.is_some() {
        return Err(format!(
            "--config cannot be used with {SUBMITTER_SOCKET_ENV}"
        ));
    }
    let host = host.ok_or_else(|| format!("{SUBMITTER_SOCKET_ENV} requires --host NAME"))?;
    relay_address(host, Path::new(&socket), SUBMITTER_SOCKET_ENV)
}

fn relay_address(host: &str, socket: &Path, option: &str) -> Result<RelayRoute, String> {
    if !provisioned_name(host) {
        return Err(format!("invalid --host NAME for {option}"));
    }
    if !socket.is_absolute() || socket.components().any(|part| part == Component::ParentDir) {
        return Err(format!(
            "{option} must be an absolute socket path without '..'"
        ));
    }
    // The path is saved in JSON receipts and shown in reconnect commands.
    if socket.to_str().is_none() {
        return Err(format!("{option} must be a UTF-8 socket path"));
    }
    Ok(RelayRoute {
        host: host.to_owned(),
        socket: socket.components().collect(),
    })
}

pub(super) fn serve_submitter(host: &str, socket: &Path) -> Result<(), String> {
    let target = relay_address(host, socket, "--socket")?;
    relay::serve(&target.host, &target.socket)
}

fn relay_storage(env_var: &str, default: &str, host: &str) -> Result<PathBuf, String> {
    let base = match env::var_os(env_var)
        .map(PathBuf::from)
        .filter(|base| base.is_absolute())
    {
        Some(base) => base,
        None => env::home_dir()
            .filter(|path| path.is_absolute())
            .ok_or_else(|| format!("set {env_var} or an absolute home directory"))?
            .join(default),
    };
    Ok(storage_path(&base, env_var)?.join("voff").join(host))
}

fn relayed(target: RelayRoute) -> Result<Configured, String> {
    let state_dir = relay_storage("XDG_STATE_HOME", ".local/state", &target.host)?;
    let artifact_dir = relay_storage("XDG_DATA_HOME", ".local/share", &target.host)?;
    let reply = relay::request(
        &target.socket,
        &target.host,
        &json!({"v":1,"op":"relay-info"}),
    )?;
    let identity = result(versioned_reply(reply, "relay-info")?)?;
    let worker = identity["worker"]
        .as_str()
        .filter(|name| provisioned_name(name))
        .ok_or("submitter relay returned an invalid worker name")?;
    let account = identity["account"]
        .as_str()
        .filter(|account| !account.trim().is_empty())
        .ok_or("submitter relay returned an invalid worker account")?;
    if identity["host"].as_str() != Some(target.host.as_str()) {
        return Err("submitter relay returned a different host".into());
    }
    Ok(Configured {
        host: target.host.clone(),
        state_dir,
        artifact_dir,
        route: Route {
            ssh_alias: String::new(),
            ssh_config: None,
            worker: worker.to_owned(),
            account: account.to_owned(),
            relay: Some(target),
            nono: None,
        },
    })
}

fn resolve_config(config: Option<&Path>, host: Option<&str>) -> Result<Configured, String> {
    if let Some(socket) = env::var_os(SUBMITTER_SOCKET_ENV) {
        return relayed(relay_target(socket, config, host)?);
    }
    if let Some(pinned) = nono::paired_client(config, host)? {
        return nono::configure(&pinned, host);
    }
    if let Some(path) = config {
        configured(path, host)
    } else {
        paired_config(host)
    }
}

pub fn inspect(config: Option<&Path>, host: Option<&str>, job: Option<&str>) -> Result<(), String> {
    if job.is_some_and(|id| !valid_id(id)) {
        return Err("job ID must be 32 lowercase hexadecimal characters".into());
    }
    status::inspect(&resolve_config(config, host)?, job)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        env,
        os::unix::fs::{symlink, PermissionsExt},
    };

    #[test]
    fn smoke_exit_failure_identifies_the_job_worker_and_recorded_outcome() {
        let job = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for (code, signal, outcome) in [
            (json!(75), Value::Null, "exited with code 75"),
            (
                Value::Null,
                json!(6),
                "was terminated by signal 6 (SIGABRT)",
            ),
            (
                Value::Null,
                Value::Null,
                "has no recorded exit code or termination signal",
            ),
        ] {
            let value =
                json!({"id": job, "worker": "fixture-worker", "exit_code": code, "signal": signal});
            let error = check_exit(&value).unwrap_err();
            assert!(error.contains(job), "{error}");
            assert!(error.contains("fixture-worker"), "{error}");
            assert!(error.contains(outcome), "{error}");
        }
    }

    #[test]
    fn smoke_exit_success_still_requires_one_invocation() {
        assert!(check_exit(&json!({"exit_code": 0, "invocations": 1})).is_ok());
        let error = check_exit(&json!({"exit_code": 0, "invocations": 2})).unwrap_err();
        assert_eq!(error, "synthetic build did not run exactly once");
    }

    #[test]
    fn direct_ssh_probes_only_an_unanswered_tailnet_connect_failure() {
        let route: Route = serde_json::from_value(json!({
            "ssh_alias": "worker.fixture.ts.net",
            "worker": "fixture",
            "account": "voffworker"
        }))
        .unwrap();
        let command = |diagnostic: &str, stdout: &str, code: &str| {
            let mut command = Command::new("/bin/sh");
            command
                .args([
                    "-c",
                    r#"read -r line; printf '%s' "$1" >&2; printf '%s' "$2"; exit "$3""#,
                    "sh",
                    diagnostic,
                    stdout,
                    code,
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        };
        let timeout = "ssh: connect to host worker.fixture.ts.net port 22: Operation timed out";
        for (stderr, stdout, code, expected_probe) in [
            (timeout, "", "255", true),
            (
                "ssh: Could not resolve hostname worker.fixture.ts.net: Name or service not known",
                "",
                "255",
                true,
            ),
            (
                "ssh: connect to host worker.fixture.net port 22: Connection refused",
                "",
                "255",
                false,
            ),
            (
                "worker.fixture.ts.net: Permission denied (publickey).",
                "",
                "255",
                false,
            ),
            ("Host key verification failed.", "", "255", false),
            (timeout, "partial reply", "255", false),
            (timeout, "", "1", false),
        ] {
            let error = ssh_exchange(
                &route,
                &mut command(stderr, stdout, code),
                &json!({}),
                || {
                    assert!(expected_probe, "unexpected probe for {stderr}");
                    "synthetic status hint".into()
                },
            )
            .unwrap_err();
            assert!(error.message.contains(stderr), "{error:?}");
            assert_eq!(
                error.message.contains("synthetic status hint"),
                expected_probe
            );
        }
        assert_eq!(
            ssh_exchange(&route, &mut command(timeout, "{}", "0"), &json!({}), || {
                panic!("successful SSH probed Tailscale")
            })
            .unwrap(),
            json!({})
        );
    }

    pub(super) struct Temp(pub(super) PathBuf);

    impl Temp {
        pub(super) fn new() -> Self {
            let path = env::temp_dir()
                .canonicalize()
                .unwrap()
                .join(format!("vog-client-{}", random_id().unwrap()));
            DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn client_config(root: &Path, account: &str) -> PathBuf {
        client_config_with_artifacts(root, account, &root.join("data"))
    }

    fn client_config_with_artifacts(root: &Path, account: &str, artifact_dir: &Path) -> PathBuf {
        client_config_for_storage(root, account, &root.join("client"), artifact_dir)
    }

    fn client_config_for_storage(
        root: &Path,
        account: &str,
        state_dir: &Path,
        artifact_dir: &Path,
    ) -> PathBuf {
        let path = root.join("client.json");
        atomic_write(&path, json!({
            "state_dir": state_dir,
            "artifact_dir": artifact_dir,
            "hosts": {"synthetic":{"ssh_alias":"synthetic","worker":"worker-fixture","account":account}}
        }).to_string().as_bytes()).unwrap();
        path
    }

    #[test]
    fn worker_discovery_checks_the_pinned_route_and_returns_its_worker_name() {
        let temp = Temp::new();
        let config = temp.0.join("ssh_config");
        atomic_write(&config, b"synthetic SSH config\n").unwrap();
        let mut calls = 0;
        let name = discover_worker_with(&config, "local-submit", |route, request| {
            calls += 1;
            assert_eq!(route.ssh_alias, "voff-discovery");
            assert_eq!(route.ssh_config.as_deref(), Some(config.as_path()));
            assert_eq!(request, &json!({"v":1, "op":"check"}));
            Ok(json!({"v":1, "ok":true, "result": {
                "worker":"_Worker.lab-1", "account":"voffworker", "submitter":"local-submit"
            }}))
        })
        .unwrap();
        assert_eq!(calls, 1);
        assert_eq!(name, "_Worker.lab-1");
    }

    #[test]
    fn worker_discovery_rejects_unsafe_names_and_mismatched_identity() {
        let temp = Temp::new();
        let config = temp.0.join("ssh_config");
        atomic_write(&config, b"synthetic SSH config\n").unwrap();
        let response = json!({"v":1, "ok":true, "result": {
            "worker":"worker.lab", "account":"voffworker", "submitter":"local-submit"
        }});
        for (field, value, expected) in [
            ("worker", json!(".submitter"), "invalid name"),
            ("worker", json!("../worker"), "invalid name"),
            ("worker", json!("worker\n2"), "invalid name"),
            ("worker", json!("a".repeat(121)), "invalid name"),
            ("worker", json!(null), "invalid name"),
            ("account", json!("other"), "execution account voffworker"),
            (
                "submitter",
                json!("other"),
                "authenticated submitter local-submit",
            ),
            (
                "submitter",
                json!(null),
                "authenticated submitter local-submit",
            ),
        ] {
            let mut reply = response.clone();
            reply["result"][field] = value;
            let error = discover_worker_with(&config, "local-submit", |_, _| Ok(reply.clone()))
                .unwrap_err();
            assert!(error.contains(expected), "{field}: {error}");
        }
    }

    #[test]
    fn worker_discovery_propagates_version_transport_and_worker_errors() {
        let temp = Temp::new();
        let config = temp.0.join("ssh_config");
        atomic_write(&config, b"synthetic SSH config\n").unwrap();
        for (reply, expected) in [
            (
                Ok(json!({"v":2, "ok":true})),
                "invalid worker protocol version",
            ),
            (
                Ok(json!({"v":1, "ok":false, "error":"unauthorized"})),
                "unauthorized",
            ),
            (
                Err("SSH connection refused".into()),
                "SSH connection refused",
            ),
        ] {
            let error =
                discover_worker_with(&config, "local-submit", |_, _| reply.clone()).unwrap_err();
            assert!(error.contains(expected), "{error}");
        }
        let symlink_path = temp.0.join("linked_config");
        symlink(&config, &symlink_path).unwrap();
        for path in [Path::new("relative-config"), symlink_path.as_path()] {
            let error = discover_worker_with(path, "local-submit", |_, _| {
                panic!("unsafe config reached SSH transport")
            })
            .unwrap_err();
            assert!(
                error.contains("SSH configuration file") || error.contains("unexpected file type"),
                "{error}"
            );
        }
    }

    #[test]
    fn status_requires_an_unambiguous_worker_pairing() {
        let temp = Temp::new();
        let base = temp.0.join("nested/config");
        let root = base.join("voff");
        assert!(provisioned_config(&base, None)
            .unwrap_err()
            .contains("voff submitter pair worker"));
        assert!(provisioned_config(&base, Some("FGX"))
            .unwrap_err()
            .contains("voff submitter pair worker --worker FGX"));

        let first = root.join("FGX");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&first)
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(root.join("unfinished"))
            .unwrap();
        atomic_write(&first.join("client.json"), b"{}").unwrap();
        assert!(provisioned_config(&base, Some("unfinished"))
            .unwrap_err()
            .contains("voff submitter pair worker --worker unfinished"));
        assert_eq!(
            provisioned_config(&base, None).unwrap(),
            ("FGX".into(), first.join("client.json"))
        );

        let second = root.join("backup");
        DirBuilder::new().mode(0o700).create(&second).unwrap();
        atomic_write(&second.join("client.json"), b"{}").unwrap();
        assert!(provisioned_config(&base, None)
            .unwrap_err()
            .contains("multiple paired workers (FGX, backup)"));
        assert_eq!(
            provisioned_config(&base, Some("backup")).unwrap(),
            ("backup".into(), second.join("client.json"))
        );
        assert!(provisioned_config(&base, Some("../FGX"))
            .unwrap_err()
            .contains("invalid worker name"));
        symlink(first, root.join("linked")).unwrap();
        assert!(provisioned_config(&base, Some("linked"))
            .unwrap_err()
            .contains("unexpected file type"));

        fs::set_permissions(&second, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(provisioned_config(&base, None)
            .unwrap_err()
            .contains("owned and writable only by the submitter"));
        fs::set_permissions(&second, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            second.join("client.json"),
            fs::Permissions::from_mode(0o602),
        )
        .unwrap();
        assert!(provisioned_config(&base, Some("backup"))
            .unwrap_err()
            .contains("owned and writable only by the submitter"));
    }

    #[test]
    fn explicit_config_can_supply_the_worker_when_it_has_only_one() {
        let temp = Temp::new();
        let path = client_config(&temp.0, "test-account");
        assert_eq!(
            configured(&path, None).unwrap().route.ssh_alias,
            "synthetic"
        );

        let mut config: Value = read_record(&path).unwrap();
        config["hosts"]["other"] = config["hosts"]["synthetic"].clone();
        config["hosts"]["other"]["account"] = json!("other-account");
        fs::write(&path, config.to_string()).unwrap();
        assert!(
            matches!(configured(&path, None), Err(error) if error.contains("multiple workers"))
        );
        assert_eq!(
            configured(&path, Some("other")).unwrap().route.account,
            "other-account"
        );
    }

    #[test]
    fn relay_selection_rejects_an_explicit_config_unsafe_path_or_missing_name() {
        let socket = "/private/tmp/voff/FGX.sock";
        let target = relay_target(socket.into(), None, Some("FGX")).unwrap();
        assert_eq!(target.host, "FGX");
        assert_eq!(target.socket, Path::new(socket));
        let error =
            relay_target(socket.into(), Some(Path::new("unreadable")), Some("FGX")).unwrap_err();
        assert!(error.contains("--config cannot be used"));
        assert!(relay_target(socket.into(), None, None)
            .unwrap_err()
            .contains("requires --host NAME"));
        assert!(relay_target(socket.into(), None, Some("../FGX"))
            .unwrap_err()
            .contains("invalid --host NAME"));
        for invalid in ["", "FGX.sock", "/private/tmp/../FGX.sock"] {
            assert!(relay_target(invalid.into(), None, Some("FGX"))
                .unwrap_err()
                .contains("absolute socket path"));
        }
    }

    #[test]
    fn an_unreachable_relay_never_uses_the_ssh_command() {
        let temp = Temp::new();
        let target = relay_address("synthetic", &temp.0.join("missing.sock"), "--socket").unwrap();
        let mut route = configured(&client_config(&temp.0, "account"), None)
            .unwrap()
            .route;
        route.relay = Some(target);
        let result =
            snapshot::authenticated_submitter(&route, &mut |_| panic!("relay failure reached SSH"));
        assert!(result.unwrap_err().contains("relay socket"));
    }

    #[test]
    fn direct_client_file_cannot_select_a_relay_and_resume_checks_the_transport() {
        let temp = Temp::new();
        let path = client_config(&temp.0, "account");
        let direct = configured(&path, Some("synthetic")).unwrap();
        let target = relay_address("synthetic", &temp.0.join("worker.sock"), "--socket").unwrap();
        let mut config: Value = read_record(&path).unwrap();
        config["hosts"]["synthetic"]["relay"] = json!(target);
        fs::write(&path, config.to_string()).unwrap();
        assert!(
            matches!(configured(&path, None), Err(error) if error.contains("invalid client worker route"))
        );

        let mut relayed = direct.clone();
        relayed.route.ssh_alias.clear();
        relayed.route.relay = Some(target);
        let err = smoke_with(relayed, None, None, false, |_, _| {
            Err("offline fixture".into())
        })
        .unwrap_err();
        assert!(err.contains("offline fixture"));
        let receipt = only_receipt(&temp.0);
        let err = smoke_with(direct, None, Some(&receipt), false, |_, _| {
            panic!("relay receipt resumed over SSH")
        })
        .unwrap_err();
        assert!(err.contains("does not match the selected lifecycle worker route"));
    }

    fn smoke_fixture_with(
        config: &Path,
        host: &str,
        resume: Option<&Path>,
        handoff: bool,
        transport: impl FnMut(&Route, &Value) -> Result<Value, String>,
    ) -> Result<(PathBuf, PathBuf), String> {
        smoke_with(
            configured(config, Some(host))?,
            Some(config),
            resume,
            handoff,
            transport,
        )
    }

    fn only_receipt(root: &Path) -> PathBuf {
        let config: Config = read_record(&root.join("client.json")).unwrap();
        let receipts: Vec<_> = fs::read_dir(config.state_dir.join("smoke"))
            .unwrap()
            .map(|entry| entry.unwrap().path().join("receipt.json"))
            .collect();
        assert_eq!(receipts.len(), 1);
        receipts.into_iter().next().unwrap()
    }

    fn local_worker(binary: &Path, config: &Path, request: &Value) -> Result<Value, String> {
        let mut worker = Command::new(binary)
            .arg("worker")
            .arg(config)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| io_error("start synthetic worker", e))?;
        writeln!(worker.stdin.take().unwrap(), "{request}").unwrap();
        let output = worker.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
        Ok(serde_json::from_slice(&output.stdout).unwrap())
    }

    pub(super) fn fixture_worker_binary() -> PathBuf {
        env::var_os("VOG_TEST_BINARY")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                env::current_exe()
                    .unwrap()
                    .ancestors()
                    .skip(1)
                    .map(|dir| dir.join("voff"))
                    .find(|candidate| candidate.is_file())
                    .expect("build the worker binary alongside the client test")
            })
    }

    #[test]
    fn failed_smoke_persists_outcome_before_fetching_worker_stderr() {
        let binary = fixture_worker_binary();
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        assert!(account.status.success());
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        for interrupt_logs in [false, true] {
            let temp = Temp::new();
            let config = client_config(&temp.0, account);
            let explicit = temp.0.join("operator's client.json");
            fs::copy(&config, &explicit).unwrap();
            let launcher = temp.0.join("fail-fixture");
            fs::write(
                &launcher,
                b"#!/bin/sh\nprintf 'synthetic launcher stderr\\n' >&2\nexit 23\n",
            )
            .unwrap();
            fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
            let worker_config = temp.0.join("worker.json");
            fs::write(
                &worker_config,
                json!({
                    "state_dir": temp.0.join("worker"), "worker": "worker-fixture",
                    "submitter": "fixture-identity", "account": account, "launcher": launcher,
                })
                .to_string(),
            )
            .unwrap();
            let mut fetched = false;
            let explicit_config = (!interrupt_logs).then_some(explicit.as_path());
            let configuration = configured(&explicit, Some("synthetic")).unwrap();
            let error = smoke_with(configuration, explicit_config, None, false, |_, request| {
                if request["op"] == "logs" {
                    fetched = true;
                    let receipt: Receipt = read_record(&only_receipt(&temp.0)).unwrap();
                    let sibling = &receipt.jobs[1];
                    assert_eq!(request["id"], sibling.id);
                    assert_eq!(sibling.last_terminal.as_ref().unwrap()["exit_code"], 23);
                    let diagnosis = sibling.diagnosis.as_ref().unwrap();
                    assert!(diagnosis.outcome.contains("exited with code 23"));
                    assert!(diagnosis.stderr.is_none());
                    if interrupt_logs {
                        return Err("test disconnect during log fetch".into());
                    }
                }
                if request["op"] == "status" {
                    let receipt: Receipt = read_record(&only_receipt(&temp.0)).unwrap();
                    assert_eq!(request["id"], receipt.jobs[1].id);
                    let deadline = Instant::now() + Duration::from_secs(4);
                    loop {
                        let response = local_worker(&binary, &worker_config, request)?;
                        if response["result"]["state"] != "running" {
                            return Ok(response);
                        }
                        assert!(Instant::now() < deadline, "failing fixture did not exit");
                        thread::sleep(Duration::from_millis(20));
                    }
                }
                local_worker(&binary, &worker_config, request)
            })
            .unwrap_err();
            assert!(fetched, "{error}");
            let receipt: Receipt = read_record(&only_receipt(&temp.0)).unwrap();
            let sibling = &receipt.jobs[1];
            let diagnosis = sibling.diagnosis.as_ref().unwrap();
            assert!(receipt.jobs[0].last_terminal.is_none());
            assert!(receipt.jobs[0].diagnosis.is_none());
            assert!(error.contains(&sibling.id), "{error}");
            assert!(error.contains("worker-fixture"), "{error}");
            assert!(error.contains("exited with code 23"), "{error}");
            let mut retry = format!("voff logs {} --host synthetic", sibling.id);
            if explicit_config.is_some() {
                retry.push_str(&format!(
                    " --config '{}/operator'\\''s client.json'",
                    temp.0.display()
                ));
            }
            assert_eq!(diagnosis.retry, retry);
            assert!(error.contains(&retry), "{error}");
            if interrupt_logs {
                assert!(error.contains("Could not retrieve stderr"), "{error}");
                assert!(
                    error.contains("test disconnect during log fetch"),
                    "{error}"
                );
                assert!(diagnosis.stderr.is_none());
                assert!(diagnosis
                    .log_error
                    .as_deref()
                    .unwrap()
                    .contains("test disconnect during log fetch"));
            } else {
                assert!(error.contains("synthetic launcher stderr\n"), "{error}");
                assert_eq!(
                    diagnosis.stderr.as_ref().unwrap()["text"],
                    "synthetic launcher stderr\n"
                );
                assert!(diagnosis.log_error.is_none());
            }
        }
    }

    #[test]
    #[ignore = "subprocess used by real worker reconnect test"]
    fn resume_child() {
        let root = PathBuf::from(env::var_os("VOG_CLIENT_TEST_ROOT").unwrap());
        let binary = PathBuf::from(env::var_os("VOG_TEST_BINARY").unwrap());
        let mode = env::var("VOG_CLIENT_TEST_INTERRUPT").unwrap();
        let path = only_receipt(&root);
        let artifact_dir = read_record::<Receipt>(&path).unwrap().artifact_dir;
        let result = smoke_fixture_with(
            &root.join("client.json"),
            "synthetic",
            Some(&path),
            false,
            |_, req| {
                if req["op"] == "clean" {
                    if mode == "no_remote_clean" {
                        panic!("cleanup reached the worker with damaged local verification");
                    }
                    if mode == "clean" {
                        return Err("injected transport interruption before cleanup".into());
                    }
                }
                let mut reply = local_worker(&binary, &root.join("worker.json"), req)?;
                if req["op"] == "collect" && mode == "collect" && reply["ok"] == true {
                    return Err("injected transport interruption after collection".into());
                }
                if req["op"] == "collect" && mode == "bad_digest" && reply["ok"] == true {
                    reply["result"]["artifact"] = json!("incorrect artifact bytes");
                }
                Ok(reply)
            },
        );
        match mode.as_str() {
            "collect" => assert!(result
                .unwrap_err()
                .contains("injected transport interruption")),
            "bad_digest" => assert!(result.unwrap_err().contains("collected artifact digest")),
            "clean" => assert!(result
                .unwrap_err()
                .contains("injected transport interruption before cleanup")),
            "no_remote_clean" => assert!(result.unwrap_err().contains("local artifact digest")),
            _ => assert_eq!(result.unwrap(), (path, artifact_dir)),
        }
    }

    fn run_child(root: &Path, binary: &Path, mode: &str) {
        let child = Command::new(env::current_exe().unwrap())
            .args([
                "--exact",
                "client::tests::resume_child",
                "--ignored",
                "--nocapture",
            ])
            .env("VOG_CLIENT_TEST_ROOT", root)
            .env("VOG_CLIENT_TEST_INTERRUPT", mode)
            .env("VOG_TEST_BINARY", binary)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "{}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(
            String::from_utf8_lossy(&child.stdout).contains("1 passed"),
            "{child:?}"
        );
    }

    #[test]
    fn real_worker_recovers_in_fresh_submitters() {
        let temp = Temp::new();
        let binary = fixture_worker_binary();
        let account_query = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        assert!(account_query.status.success());
        let account = std::str::from_utf8(&account_query.stdout).unwrap().trim();
        let state_base = temp.0.join("client-state/voff/synthetic");
        let artifact_base = temp.0.join("data/voff/synthetic");
        let config = client_config_for_storage(&temp.0, account, &state_base, &artifact_base);
        let launcher = temp.0.join("fixture");
        fs::write(&launcher, b"#!/bin/sh\nset -eu\nif [ \"$(/bin/cat input.txt)\" = beta ]; then\n    n=0; while [ ! -f release-beta ]; do\n        n=$((n+1)); [ \"$n\" -lt 300 ] || exit 9; /bin/sleep 0.1\n    done\nfi\nprintf 'called\\n' >> invocation.log\n/usr/bin/tr '[:lower:]' '[:upper:]' < input.txt > artifact.txt\n").unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        let worker_config = temp.0.join("worker.json");
        let worker_state = temp.0.join("worker");
        fs::write(
            &worker_config,
            json!({
                "state_dir":worker_state,"worker":"worker-fixture","submitter":"fixture-identity",
                "launcher":launcher,"account":account
            })
            .to_string(),
        )
        .unwrap();

        let err = smoke_fixture_with(&config, "synthetic", None, true, |_, req| {
            let response = local_worker(&binary, &worker_config, req)?;
            let local: Receipt = read_record(&only_receipt(&temp.0)).unwrap();
            if req["op"] == "launch" && req["id"] == local.jobs[0].id {
                assert_eq!(response["result"]["state"], "running");
                return Err("injected lost launch acknowledgement".into());
            }
            Ok(response)
        })
        .unwrap_err();
        assert!(
            err.contains("injected lost launch acknowledgement"),
            "{err}"
        );

        let path = only_receipt(&temp.0);
        let before: Receipt = read_record(&path).unwrap();
        let run = path.parent().unwrap().file_name().unwrap();
        let artifacts = artifact_base.join("artifacts").join(run);
        assert_eq!(before.artifact_dir, artifacts);
        assert_eq!(before.submitter.as_deref(), Some("fixture-identity"));
        assert!(before.jobs.iter().all(|job| job.staged));
        assert!(!before.jobs[0].replay_checked);
        assert!(before.jobs[1].replay_checked);
        assert!(!temp.0.join("data").exists());
        run_child(&temp.0, &binary, "collect");
        let interrupted: Receipt = read_record(&path).unwrap();
        assert!(interrupted
            .jobs
            .iter()
            .all(|job| job.replay_checked && job.verified_digest.is_none()));
        let artifact = artifacts.join(format!("{}.artifact", before.jobs[0].id));
        assert!(!artifact.exists());
        assert!(!temp.0.join("data").exists());

        run_child(&temp.0, &binary, "bad_digest");
        assert!(!temp.0.join("data").exists());

        run_child(&temp.0, &binary, "clean");
        for path in [
            temp.0.join("data"),
            temp.0.join("data/voff"),
            artifact_base,
            artifacts.parent().unwrap().to_owned(),
            artifacts.clone(),
        ] {
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
        }
        let interrupted: Receipt = read_record(&path).unwrap();
        assert_eq!(
            interrupted.jobs[0].verified_digest.as_deref(),
            Some(FIXTURES[0].digest)
        );
        assert!(interrupted.jobs[0].cleaned.is_none());
        let original = fs::read(&artifact).unwrap();
        fs::write(&artifact, b"changed").unwrap();
        run_child(&temp.0, &binary, "no_remote_clean");
        fs::write(&artifact, original).unwrap();
        run_child(&temp.0, &binary, "success");
        let final_receipt: Receipt = read_record(&path).unwrap();
        for (index, job) in final_receipt.jobs.iter().enumerate() {
            assert_eq!(job.id, before.jobs[index].id);
            assert_eq!(job.token, before.jobs[index].token);
            assert_eq!(job.verified_digest.as_deref(), Some(FIXTURES[index].digest));
            let name = format!("{}.artifact", job.id);
            verify_local(&artifacts.join(&name), FIXTURES[index].digest).unwrap();
            assert!(!path.with_file_name(&name).exists());
            let cleaned = job.cleaned.as_ref().unwrap();
            assert_eq!(cleaned["worker"], "worker-fixture");
            assert_eq!(cleaned["account"], account);
            assert_eq!(cleaned["submitter"], "fixture-identity");
            assert_eq!(cleaned["topic"], job.topic);
            assert_eq!(cleaned["reason"], job.reason);
            assert_eq!(cleaned["state"], "cleaned");
            assert_eq!(cleaned["exit_code"], 0);
            assert_eq!(cleaned["invocations"], 1);
            assert_eq!(
                fs::read_to_string(
                    worker_state
                        .join("control")
                        .join(&job.id)
                        .join("invocations.log")
                )
                .unwrap()
                .lines()
                .count(),
                1
            );
            assert!(!worker_state.join("workspaces").join(&job.id).exists());
        }
        assert_eq!(final_receipt.overlap.as_deref(), Some("observed"));
        assert!(final_receipt.sibling_release.is_some());
        if let Some(export) = env::var_os("VOG_TEST_RECEIPT_EXPORT") {
            atomic_write(Path::new(&export), &fs::read(&path).unwrap()).unwrap();
        }
    }

    #[test]
    fn resume_rejects_changed_route_artifact_directory_and_symlink_lock_before_network() {
        let temp = Temp::new();
        let config = client_config(&temp.0, "account");
        smoke_fixture_with(&config, "synthetic", None, true, |_, _| {
            Err("offline".into())
        })
        .unwrap_err();
        let path = only_receipt(&temp.0);
        client_config(&temp.0, "different-account");
        let err = smoke_fixture_with(&config, "synthetic", Some(&path), false, |_, _| {
            panic!("unexpected connection")
        })
        .unwrap_err();
        assert!(err.contains("does not match the selected lifecycle worker route"));
        let changed = temp.0.join("changed-artifacts");
        client_config_with_artifacts(&temp.0, "account", &changed);
        let err = smoke_fixture_with(&config, "synthetic", Some(&path), false, |_, _| {
            panic!("unexpected connection")
        })
        .unwrap_err();
        assert!(err.contains("does not match the configured lifecycle artifact directory"));
        assert!(!changed.exists());
        client_config(&temp.0, "account");
        let lock = path.with_file_name("lock");
        fs::remove_file(&lock).unwrap();
        symlink(&config, &lock).unwrap();
        let err = smoke_fixture_with(&config, "synthetic", Some(&path), false, |_, _| {
            panic!("unexpected connection")
        })
        .unwrap_err();
        assert!(err.contains("open smoke receipt lock"));
    }

    #[test]
    fn resume_leaves_unverified_artifacts_absent_and_rejects_symlinks() {
        let temp = Temp::new();
        let base = temp.0.join("client");
        let config = client_config_with_artifacts(&temp.0, "account", &base);
        let offline = |_: &Route, _: &Value| Err("offline".into());
        assert!(
            smoke_fixture_with(&config, "synthetic", None, false, offline)
                .unwrap_err()
                .contains("offline")
        );
        let path = only_receipt(&temp.0);
        let receipt: Receipt = read_record(&path).unwrap();
        assert_eq!(
            receipt.artifact_dir,
            base.join("artifacts")
                .join(path.parent().unwrap().file_name().unwrap())
        );
        assert!(!base.join("artifacts").exists());
        assert!(
            smoke_fixture_with(&config, "synthetic", Some(&path), false, offline)
                .unwrap_err()
                .contains("offline")
        );
        assert!(!base.join("artifacts").exists());
        DirBuilder::new()
            .mode(0o700)
            .create(base.join("artifacts"))
            .unwrap();
        symlink(path.parent().unwrap(), &receipt.artifact_dir).unwrap();
        let error = smoke_fixture_with(&config, "synthetic", Some(&path), false, |_, _| {
            panic!("unexpected connection")
        })
        .unwrap_err();
        assert!(error.contains("private regular files and directories"));
    }

    #[test]
    fn paired_storage_allows_trusted_ancestors_and_shared_xdg_bases() {
        let temp = Temp::new();
        let actual_home = temp.0.join("physical-home");
        fs::create_dir(&actual_home).unwrap();
        let home_alias = temp.0.join("home-alias");
        symlink(&actual_home, &home_alias).unwrap();
        let xdg_base = home_alias.join("local/state");
        let worker_dir = xdg_base.join("voff/synthetic");
        let config = client_config_for_storage(&temp.0, "account", &worker_dir, &worker_dir);
        let offline = |_: &Route, _: &Value| Err("offline".into());
        let error = smoke_fixture_with(&config, "synthetic", None, false, offline).unwrap_err();
        assert!(error.contains("offline"), "{error}");
        let path = only_receipt(&temp.0);
        let receipt: Receipt = read_record(&path).unwrap();
        assert_eq!(
            receipt.artifact_dir,
            worker_dir
                .join("artifacts")
                .join(path.parent().unwrap().file_name().unwrap())
        );
        assert!(!worker_dir.join("artifacts").exists());
        for directory in [xdg_base, worker_dir.parent().unwrap().into(), worker_dir] {
            assert_eq!(fs::metadata(directory).unwrap().mode() & 0o777, 0o700);
        }
    }

    #[test]
    fn unsafe_paired_storage_cannot_reach_network_or_follow_symlinks() {
        for (component, symlink_component) in [
            (0, true),
            (1, true),
            (2, true),
            (0, false),
            (1, false),
            (2, false),
        ] {
            let temp = Temp::new();
            let xdg_base = temp.0.join("xdg-data");
            let namespace = xdg_base.join("voff");
            let worker_dir = namespace.join("synthetic");
            let directories = [&xdg_base, &namespace, &worker_dir];
            for directory in &directories[..component] {
                DirBuilder::new().mode(0o700).create(directory).unwrap();
            }
            let unsafe_directory = directories[component];
            let symlink_target = temp.0.join("other");
            if symlink_component {
                DirBuilder::new()
                    .mode(0o700)
                    .create(&symlink_target)
                    .unwrap();
                symlink(&symlink_target, unsafe_directory).unwrap();
            } else {
                fs::create_dir(unsafe_directory).unwrap();
                let mode = if component == 2 { 0o750 } else { 0o770 };
                fs::set_permissions(unsafe_directory, fs::Permissions::from_mode(mode)).unwrap();
            }
            let config = client_config_with_artifacts(&temp.0, "account", &worker_dir);
            let error = smoke_fixture_with(&config, "synthetic", None, false, |_, _| {
                panic!("unexpected connection")
            })
            .unwrap_err();
            assert!(
                error.contains("unsafe submitter storage directory"),
                "{error}"
            );
            assert!(
                error.contains(unsafe_directory.to_str().unwrap()),
                "{error}"
            );
            if symlink_component {
                assert!(fs::read_dir(symlink_target).unwrap().next().is_none());
            }
        }
    }

    #[test]
    fn inspection_only_shows_allowlisted_fields_for_authenticated_submitter() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker".into(),
            account: "account".into(),
            relay: None,
            nono: None,
        };
        let id = "00112233445566778899aabbccddeeff";
        let record = json!({"id":id,"worker":"worker","account":"account","submitter":"alice",
            "topic":"review","reason":"verify fix","state":"running","artifact":"private","input":"private",
            "token":"private","diagnostic":"private","argv":["private"]});
        let view = public_job(&record, &route, "alice", Some(id)).unwrap();
        assert_eq!(view["reason"], "verify fix");
        assert!(!view.to_string().contains("private"));
        assert!(public_job(&record, &route, "eve", None).is_err());
        assert!(public_job(&record, &route, "alice", Some("unexpected")).is_err());

        let mut uncertain = record;
        uncertain["state"] = json!("uncertain");
        uncertain["exit_code"] = json!(0);
        uncertain["uncertainty_reason"] = json!("private\nunknown diagnostic code");
        let view = public_job(&uncertain, &route, "alice", Some(id)).unwrap();
        assert_eq!(view["uncertainty_reason"], "unrecorded");
        assert_eq!(view.get("exit_code"), Some(&Value::Null));
        assert_eq!(view.get("signal"), Some(&Value::Null));
        assert!(!view.to_string().contains("private"));

        uncertain["uncertainty_reason"] = json!("controller_lease_lost");
        let view = public_job(&uncertain, &route, "alice", Some(id)).unwrap();
        assert_eq!(view["uncertainty_reason"], "controller_lease_lost");
        assert_eq!(
            view["diagnostic"],
            "The accepted execution has no live controller lease."
        );
    }

    #[test]
    fn inspection_keeps_verified_not_started_reason_without_private_diagnostic() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker".into(),
            account: "account".into(),
            relay: None,
            nono: None,
        };
        let id = "00112233445566778899aabbccddeeff";
        let mut receipt = json!({
            "id":id,"worker":"worker","account":"account","submitter":"alice",
            "kind":"snapshot","state":"not_started","not_started_reason":"launcher_changed",
            "finished_ms":122,"exit_code":null,"signal":null,"diagnostic":"synthetic-private path"
        });
        let view = public_job(&receipt, &route, "alice", Some(id)).unwrap();
        assert_eq!(view["not_started_reason"], "launcher_changed");
        assert_eq!(
            view["diagnostic"],
            "The configured launcher or execution policy changed."
        );
        assert_eq!(view["finished_ms"], 122);
        assert_eq!(view.get("exit_code"), Some(&Value::Null));
        assert_eq!(view.get("signal"), Some(&Value::Null));
        assert!(!view.to_string().contains("synthetic-private"));

        receipt["not_started_reason"] = json!("synthetic-private code");
        receipt["exit_code"] = json!(7);
        let view = public_job(&receipt, &route, "alice", Some(id)).unwrap();
        assert!(view.get("not_started_reason").is_none());
        assert_eq!(view["state"], "uncertain");
        assert_eq!(view.get("exit_code"), Some(&Value::Null));
        assert!(!view.to_string().contains("synthetic-private"));
    }
}
