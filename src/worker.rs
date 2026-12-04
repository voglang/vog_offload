use crate::access;
use crate::not_started::{self, Reason as NotStarted};
use crate::uncertainty::{self, Reason as Uncertainty};
use serde_json::{json, Value};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

mod broker_profile;
mod cancel;
mod claude_profile;
mod codex_profile;
mod events;
mod execution;
mod glm_profile;
pub(crate) mod isolation;
mod logs;
mod outputs;
mod pinned_profile;
mod snapshot;
mod standard_profile;
mod status;
mod timing;
pub(crate) use status::local_status;

const REQUEST_LIMIT: u64 = crate::WORKER_REQUEST_LIMIT as u64;
const ARTIFACT_LIMIT: u64 = 4096;
const LEASE_ENV: &str = "VOFF_EXECUTION_LEASE";
const STAGE_LOCK: &str = "stage.lock";
const JOB_UNAVAILABLE: &str = "job is unavailable to this submitter and worker";

struct Config {
    path: PathBuf,
    root: PathBuf,
    worker: String,
    configured_submitter: Option<String>,
    account: String,
    launcher: PathBuf,
}

fn err(error: io::Error) -> String {
    error.to_string()
}

fn millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or_default()
}

fn field<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value[name]
        .as_str()
        .ok_or_else(|| format!("missing or invalid {name}"))
}

fn display<'a>(value: &'a Value, name: &str, limit: usize) -> Result<&'a str, String> {
    let text = field(value, name)?;
    if text.trim().is_empty() || text.len() > limit || text.chars().any(char::is_control) {
        return Err(format!("invalid {name}"));
    }
    Ok(text)
}

fn hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn job_id(value: &Value) -> Result<&str, String> {
    let id = field(value, "id")?;
    if hex(id, 32) {
        Ok(id)
    } else {
        Err("invalid job id".into())
    }
}

fn effective_uid() -> u32 {
    // getuid-like calls have no preconditions.
    unsafe { libc::geteuid() }
}

fn account() -> Result<String, String> {
    let result = Command::new("/usr/bin/id")
        .args(["-un"])
        .env_clear()
        .output()
        .map_err(err)?;
    if !result.status.success() {
        return Err("cannot establish execution account".into());
    }
    let name = String::from_utf8(result.stdout).map_err(|_| "invalid effective account")?;
    Ok(name.trim_end_matches('\n').to_owned())
}

fn private_dir(path: &Path, create: bool) -> Result<(), String> {
    if create {
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        match builder.create(path) {
            Ok(()) => sync_dir(path.parent().ok_or("directory has no parent")?)?,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(err(e)),
        }
    }
    let metadata = fs::symlink_metadata(path).map_err(err)?;
    validate_private_dir(path, &metadata)
}

fn validate_private_dir(path: &Path, metadata: &fs::Metadata) -> Result<(), String> {
    if !metadata.is_dir() || metadata.uid() != effective_uid() || metadata.mode() & 0o077 != 0 {
        return Err(format!("unsafe private directory: {}", path.display()));
    }
    Ok(())
}

impl Config {
    fn load(path: &Path) -> Result<Self, String> {
        Self::load_layout(path, true)
    }

    fn load_layout(path: &Path, create_layout: bool) -> Result<Self, String> {
        let path = path.canonicalize().map_err(err)?;
        let policy = fs::metadata(&path).map_err(err)?;
        if !policy.is_file() || policy.mode() & 0o022 != 0 {
            return Err(
                "worker config must be a regular file without shared write permission".into(),
            );
        }
        if effective_uid() == 0 {
            return Err("worker controller requires an unprivileged account".into());
        }
        let raw: Value = serde_json::from_reader(File::open(&path).map_err(err)?)
            .map_err(|e| format!("invalid worker config: {e}"))?;
        let root = PathBuf::from(field(&raw, "state_dir")?);
        let launcher = PathBuf::from(field(&raw, "launcher")?);
        if !root.is_absolute() || !launcher.is_absolute() {
            return Err("worker state_dir and launcher must be absolute".into());
        }
        let expected = display(&raw, "account", 120)?;
        if account()? != expected {
            return Err("effective account does not match worker config".into());
        }
        // The operator supplies the state parent and the trusted launcher out of band.
        let parent = root.parent().ok_or("invalid worker state directory")?;
        if root.file_name().is_none() || parent.canonicalize().map_err(err)? != parent {
            return Err("worker state_dir parent must be canonical".into());
        }
        private_dir(&root, create_layout)?;
        if root.canonicalize().map_err(err)? != root {
            return Err("worker state_dir must be canonical".into());
        }
        let launcher = launcher.canonicalize().map_err(err)?;
        let metadata = fs::metadata(&launcher).map_err(err)?;
        if !metadata.is_file()
            || metadata.permissions().mode() & 0o111 == 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(
                "configured launcher must be executable without shared write permission".into(),
            );
        }
        if create_layout {
            private_dir(&root.join("control"), true)?;
            private_dir(&root.join("workspaces"), true)?;
        }
        Ok(Self {
            path,
            root,
            worker: display(&raw, "worker", 120)?.to_owned(),
            configured_submitter: raw
                .get("submitter")
                .map(|_| display(&raw, "submitter", 120).map(str::to_owned))
                .transpose()?,
            account: expected.to_owned(),
            launcher,
        })
    }

    fn control(&self, id: &str) -> PathBuf {
        self.root.join("control").join(id)
    }
    fn workspace(&self, id: &str) -> PathBuf {
        self.root.join("workspaces").join(id)
    }
}

fn controlled_file(path: &Path, create: bool) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .write(create)
        .create(create)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(err)?;
    let info = file.metadata().map_err(err)?;
    if !info.is_file() || info.uid() != effective_uid() || info.mode() & 0o077 != 0 {
        return Err("unsafe control file".into());
    }
    Ok(file)
}

fn lock(file: &File, nonblocking: bool) -> io::Result<()> {
    flock(
        file,
        libc::LOCK_EX | if nonblocking { libc::LOCK_NB } else { 0 },
    )
}

fn flock(file: &File, flags: libc::c_int) -> io::Result<()> {
    loop {
        // The descriptor stays open for the duration of this operation.
        if unsafe { libc::flock(file.as_raw_fd(), flags) } == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn lease_is_live(file: &File) -> io::Result<bool> {
    // Execution holds an exclusive lease. Observers can share their probes.
    match flock(file, libc::LOCK_SH | libc::LOCK_NB) {
        Ok(()) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(true),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LeaseStatus {
    Live,
    Dead,
    Missing,
}

fn probe_lease(config: &Config, id: &str) -> Result<LeaseStatus, String> {
    let path = config.control(id).join("lease.lock");
    if !snapshot::exists(&path)? {
        return Ok(LeaseStatus::Missing);
    }
    let lease = controlled_file(&path, false)?;
    if lease.metadata().map_err(err)?.nlink() != 1 {
        return Err("unsafe execution lease".into());
    }
    if lease_is_live(&lease).map_err(err)? {
        Ok(LeaseStatus::Live)
    } else {
        Ok(LeaseStatus::Dead)
    }
}

struct Registry<'a> {
    config: &'a Config,
    _lock: File,
}

impl Registry<'_> {
    fn publish(&self, id: &str, receipt: &Value) -> Result<(), String> {
        events::publish(self, id, receipt)
    }

    fn uncertain(
        &self,
        id: &str,
        receipt: &mut Value,
        reason: Uncertainty,
        detail: Option<&str>,
    ) -> Result<(), String> {
        mark_uncertain(receipt, reason, detail);
        self.publish(id, receipt)
    }

    fn launch_failed(
        &self,
        id: &str,
        receipt: &mut Value,
        reason: NotStarted,
        detail: Option<&str>,
    ) -> Result<(), String> {
        let mut terminal = receipt.clone();
        reason.record(&mut terminal, millis(), detail);
        if NotStarted::verified_receipt(&terminal).is_some()
            && !snapshot::exists(&self.config.control(id).join("invocations.log"))?
        {
            *receipt = terminal;
            self.publish(id, receipt)
        } else {
            self.uncertain(id, receipt, reason.uncertainty(), detail)
        }
    }

    fn claim_launch(&self, id: &str, receipt: &mut Value) -> Result<(), String> {
        // Only a durable claim can authorize a workload spawn. A later
        // observer cannot infer its outcome from a missing start record.
        not_started::claim(receipt, millis());
        timing::claim(self, receipt);
        self.publish(id, receipt)
    }

    fn observe(&self, submitter: &str, id: &str) -> Result<Value, String> {
        let mut receipt = owned_receipt(self.config, submitter, id)?;
        if reconcile(self.config, submitter, id, &mut receipt)? {
            self.publish(id, &receipt)?;
        }
        Ok(receipt)
    }
}

fn registry(config: &Config) -> Result<Registry<'_>, String> {
    let file = controlled_file(&config.root.join("registry.lock"), true)?;
    lock(&file, false).map_err(err)?;
    Ok(Registry {
        config,
        _lock: file,
    })
}

fn sync_dir(path: &Path) -> Result<(), String> {
    File::open(path).and_then(|dir| dir.sync_all()).map_err(err)
}

fn write_receipt(control: &Path, receipt: &Value) -> Result<(), String> {
    publish_json(control, "receipt.json", "receipt.new", receipt)
}

fn publish_json(
    control: &Path,
    name: &str,
    staging: &str,
    value: &impl serde::Serialize,
) -> Result<(), String> {
    let temporary = control.join(staging);
    match fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(err(e)),
    }
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .map_err(err)?;
    serde_json::to_writer(&mut out, value).map_err(|e| e.to_string())?;
    out.sync_all().map_err(err)?;
    fs::rename(temporary, control.join(name)).map_err(err)?;
    sync_dir(control)
}

fn stage_lock(control: &Path, create: bool) -> Result<File, String> {
    lock_stage(control, create, libc::LOCK_EX | libc::LOCK_NB)
}

fn stage_lock_wait(control: &Path) -> Result<File, String> {
    lock_stage(control, false, libc::LOCK_EX)
}

fn stage_read_lock(control: &Path) -> Result<File, String> {
    lock_stage(control, false, libc::LOCK_SH | libc::LOCK_NB)
}

fn lock_stage(control: &Path, create: bool, operation: libc::c_int) -> Result<File, String> {
    private_dir(control, create)?;
    let exclusive = operation & libc::LOCK_EX != 0;
    let file = controlled_file(&control.join(STAGE_LOCK), exclusive)?;
    if file.metadata().map_err(err)?.nlink() != 1 {
        return Err("unsafe job staging lock".into());
    }
    match flock(&file, operation) {
        Ok(()) => Ok(file),
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
            Err("conflict: another workspace operation is in progress for this job ID".into())
        }
        Err(error) => Err(err(error)),
    }
}

fn read_stored_receipt(config: &Config, id: &str) -> Result<Option<Value>, String> {
    let control = config.control(id);
    let metadata = match fs::symlink_metadata(&control) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(err(error)),
    };
    validate_private_dir(&control, &metadata)?;
    let path = control.join("receipt.json");
    if !snapshot::exists(&path)? {
        return Ok(None);
    }
    let file = controlled_file(&path, false)?;
    serde_json::from_reader(file)
        .map(Some)
        .map_err(|e| format!("invalid receipt: {e}"))
}

fn read_receipt(config: &Config, id: &str) -> Result<Value, String> {
    let value = read_stored_receipt(config, id)?.ok_or(JOB_UNAVAILABLE)?;
    if value["id"] != id
        || value["worker"] != config.worker
        || value["account"] != config.account
        || display(&value, "submitter", 120).is_err()
    {
        return Err(JOB_UNAVAILABLE.into());
    }
    Ok(value)
}

fn owned_receipt(config: &Config, submitter: &str, id: &str) -> Result<Value, String> {
    let receipt = read_receipt(config, id)?;
    if receipt["submitter"] != submitter {
        return Err(JOB_UNAVAILABLE.into());
    }
    Ok(receipt)
}

fn result(receipt: &Value) -> Value {
    let mut visible = receipt.clone();
    let fields = visible
        .as_object_mut()
        .expect("worker receipts are objects");
    for private in [
        "input",
        "token",
        "target",
        "claimed",
        not_started::STAGE,
        not_started::FIELD,
        "launcher",
        "launcher_sha256",
        "launcher_outcome",
        "diagnostic",
        uncertainty::FIELD,
        standard_profile::PINNED.receipt_field,
        claude_profile::PINNED.receipt_field,
        glm_profile::PINNED.receipt_field,
        codex_profile::PINNED.receipt_field,
        cancel::CONTROLLER_CAPABILITY,
        cancel::COMPLETION_VERIFIED_MS,
        timing::CAPABILITY,
        timing::ADMITTED_NS,
        timing::TRACKING,
        crate::job_timing::FIELD,
        crate::job_timing::EVIDENCE,
        events::HISTORY,
    ] {
        fields.remove(private);
    }
    if let Some(reason) = Uncertainty::read(receipt) {
        reason.expose(&mut visible);
    } else if let Some(reason) = NotStarted::verified_receipt(receipt) {
        reason.expose(&mut visible);
    } else if receipt["state"] == "not_started" {
        visible["state"] = json!("uncertain");
        Uncertainty::Unrecorded.expose(&mut visible);
    } else if let Some(diagnostic) = uncertainty::diagnostic(receipt) {
        visible["diagnostic"] = json!(diagnostic);
    }
    crate::job_timing::expose(timing::evidence(receipt), &mut visible);
    if let Some(sealed_ms) = crate::snapshot::output_sealed_ms(receipt) {
        visible[crate::snapshot::OUTPUT_SEALED_MS] = json!(sealed_ms);
    }
    visible
}

fn mark_uncertain(receipt: &mut Value, reason: Uncertainty, detail: Option<&str>) {
    if !receipt["exit_code"].is_null() || !receipt["signal"].is_null() {
        receipt["launcher_outcome"] = json!({
            "exit_code": receipt["exit_code"], "signal": receipt["signal"],
        });
    }
    receipt["state"] = json!("uncertain");
    receipt["exit_code"] = Value::Null;
    receipt["signal"] = Value::Null;
    receipt[uncertainty::FIELD] = json!(reason);
    receipt["diagnostic"] = json!(detail.unwrap_or_else(|| reason.description()));
}

fn collected(receipt: &Value) -> bool {
    !receipt["digest"].is_null() || !receipt["output_manifest_sha256"].is_null()
}

fn verified_before_launch(config: &Config, id: &str, receipt: &Value) -> Result<bool, String> {
    Ok(not_started::before_claim(receipt)
        && !snapshot::exists(&config.control(id).join("invocations.log"))?)
}

fn reconcile(
    config: &Config,
    submitter: &str,
    id: &str,
    value: &mut Value,
) -> Result<bool, String> {
    if value["kind"] == "snapshot"
        && value["state"] == "staged"
        && snapshot::discard_pending(config, submitter, id)?
    {
        value["state"] = json!("cleaning");
        return Ok(true);
    }
    let active = matches!(value["state"].as_str(), Some("running" | "cancelling"));
    let marker = value[isolation::SIBLING].is_string();
    if active || (marker && value["state"] == "uncertain") {
        let lease = probe_lease(config, id)?;
        if lease == LeaseStatus::Live {
            return Ok(false);
        }
        if active && lease == LeaseStatus::Dead && verified_before_launch(config, id, value)? {
            let cleanup_error = marker
                .then(|| isolation::clean_abandoned_marker(config, id).err())
                .flatten();
            if value["state"] == "cancelling" {
                cancel::record_cancelled(value);
                if let Some(detail) = cleanup_error {
                    value["diagnostic"] = json!(detail);
                }
            } else {
                NotStarted::ControllerLeaseLost.record(value, millis(), cleanup_error.as_deref());
            }
            return Ok(true);
        }
        if marker {
            isolation::clean_abandoned_marker(config, id)?;
        }
        if active {
            mark_uncertain(value, Uncertainty::ControllerLeaseLost, None);
            return Ok(true);
        }
    }
    Ok(false)
}

fn remove_workspace(path: &Path) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(_) => {
            private_dir(path, false)?;
            fs::remove_dir_all(path).map_err(err)?;
            sync_dir(path.parent().ok_or("workspace has no parent")?)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(err(e)),
    }
}

fn stage(config: &Config, submitter: &str, id: &str, request: &Value) -> Result<Value, String> {
    let topic = display(request, "topic", 120)?;
    let reason = display(request, "reason", 480)?;
    let requested = if request.get("requested_by").is_some() {
        Some(display(request, "requested_by", 120)?)
    } else {
        None
    };
    let input = field(request, "input")?;
    if !matches!(input, "alpha\n" | "beta\n") {
        return Err("input must be an approved synthetic fixture".into());
    }
    let control = config.control(id);
    let _stage = stage_lock(&control, true)?;
    let registry = registry(config)?;
    snapshot::check_legacy_stage(&control, submitter)?;
    match fs::symlink_metadata(control.join("receipt.json")) {
        Ok(_) => {
            let existing = registry.observe(submitter, id)?;
            if existing["kind"] != "snapshot"
                && existing["topic"] == topic
                && existing["reason"] == reason
                && existing["requested_by"] == json!(requested)
                && existing["input"] == input
            {
                return Ok(result(&existing));
            }
            return Err("conflict: staged input or attribution changed".into());
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(err(e)),
    }
    let workspace = config.workspace(id);
    // A pre-receipt interruption cannot have accepted an execution.
    remove_workspace(&workspace)?;
    private_dir(&workspace, true)?;
    let mut staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(workspace.join("input.txt"))
        .map_err(err)?;
    staged
        .write_all(input.as_bytes())
        .and_then(|()| staged.sync_all())
        .map_err(err)?;
    sync_dir(&workspace)?;
    sync_dir(&config.root.join("workspaces"))?;
    let value = json!({
        "id": id, "worker": config.worker, "submitter": submitter, "account": config.account,
        "topic": topic, "reason": reason, "requested_by": requested, "input": input,
        "state": "staged", "staged_ms": millis(), "exit_code": null, "invocations": 0
    });
    registry.publish(id, &value)?;
    sync_dir(&config.root.join("control"))?;
    Ok(result(&value))
}

fn launch(
    registry: &Registry<'_>,
    id: &str,
    request: &Value,
    mut receipt: Value,
) -> Result<Value, String> {
    let token = field(request, "token")?;
    let target = field(request, "target")?;
    if !hex(token, 32) {
        return Err("invalid launch token".into());
    }
    if receipt["state"] != "staged" {
        if receipt["token"] != token || receipt["target"] != target {
            return Err("conflict: launch token or target changed".into());
        }
        return Ok(result(&receipt));
    }
    if target != "artifact" {
        return Err("only the fixed artifact target is available".into());
    }
    receipt["token"] = json!(token);
    receipt["target"] = json!(target);
    receipt["launcher"] = json!(registry.config.launcher);
    accept_launch(registry, id, receipt)
}

fn accept_launch(registry: &Registry<'_>, id: &str, mut receipt: Value) -> Result<Value, String> {
    let config = registry.config;
    let control = config.control(id);
    let lease = controlled_file(&control.join("lease.lock"), true)?;
    lock(&lease, true).map_err(err)?;
    let fd = lease.as_raw_fd();
    let binary = std::env::current_exe().map_err(err)?;
    receipt["state"] = json!("running");
    receipt["accepted_ms"] = json!(millis());
    not_started::admit(&mut receipt);
    receipt[cancel::CONTROLLER_CAPABILITY] = json!(true);
    timing::admit(&mut receipt);
    registry.publish(id, &receipt)?;

    let mut child = Command::new(binary);
    child
        .arg("execute")
        .arg(&config.path)
        .arg(id)
        .env_clear()
        .env(LEASE_ENV, fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    // Only async-signal-safe syscalls are used between fork and exec. The
    // inherited open-file description keeps the lease held across disconnect.
    unsafe {
        child.pre_exec(move || {
            if libc::setsid() < 0 || libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    if child.spawn().is_err() {
        registry.launch_failed(id, &mut receipt, NotStarted::ControllerStartFailed, None)?;
    }
    Ok(result(&receipt))
}

fn inherited_lease(config: &Config, id: &str) -> Result<File, String> {
    let fd: RawFd = std::env::var(LEASE_ENV)
        .map_err(|_| "missing execution lease")?
        .parse()
        .map_err(|_| "invalid execution lease")?;
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } < 0 {
        return Err("invalid execution lease descriptor".into());
    }
    // The internal child inherits ownership of this open descriptor.
    let lease = unsafe { File::from_raw_fd(fd) };
    let expected = controlled_file(&config.control(id).join("lease.lock"), false)?;
    let (received, expected) = (
        lease.metadata().map_err(err)?,
        expected.metadata().map_err(err)?,
    );
    if received.dev() != expected.dev() || received.ino() != expected.ino() {
        return Err("execution lease belongs to a different job".into());
    }
    lock(&lease, true).map_err(err)?;
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(err(io::Error::last_os_error()));
    }
    Ok(lease)
}

fn output_log(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(err)
}

fn mark_invocation(control: &Path) -> Result<usize, String> {
    let path = control.join("invocations.log");
    let file = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&path)
        .map_err(err)?;
    let mut file = file;
    file.write_all(b"launcher started\n")
        .and_then(|()| file.sync_all())
        .map_err(err)?;
    sync_dir(control)?;
    let mut log = String::new();
    controlled_file(&path, false)?
        .take(logs::LIMIT as u64)
        .read_to_string(&mut log)
        .map_err(err)?;
    Ok(log.lines().count())
}

pub fn execute(config_path: &Path, id: &str) -> Result<(), String> {
    if !hex(id, 32) {
        return Err("invalid job id".into());
    }
    let config = Config::load(config_path)?;
    let lease = inherited_lease(&config, id)?;
    execute_accepted(&config, id, lease)
}

fn can_claim(config: &Config, id: &str, receipt: &Value) -> Result<bool, String> {
    if receipt.get(not_started::STAGE).is_some() {
        return verified_before_launch(config, id, receipt);
    }
    Ok(
        (receipt["claimed"].is_null() || receipt["claimed"] == false)
            && receipt["started_ms"].is_null()
            && receipt["claimed_ms"].is_null(),
    )
}

fn execute_accepted(config: &Config, id: &str, _lease: File) -> Result<(), String> {
    let control = config.control(id);
    let workspace = config.workspace(id);
    // The lease protects this accepted job while the broker check runs.
    // A cancel can still update the receipt before the controller claims it.
    let before = read_receipt(config, id)?;
    let prepare_snapshot = before["state"] == "running"
        && before["kind"] == "snapshot"
        && can_claim(config, id, &before)?;
    let prepared = prepare_snapshot.then(|| execution::command(config, id, &before));
    let (submitter, mut launcher, invocations, stdout, stderr, fixtures, deadline, timing) = {
        let registry = registry(config)?;
        // The lease and durable receipt authorize this detached execution.
        let mut receipt = read_receipt(config, id)?;
        if !can_claim(config, id, &receipt)? {
            return Err("execution already claimed or unavailable".into());
        }
        if receipt["state"] == "cancelling" {
            return cancel::publish_cancelled(&registry, id, &mut receipt);
        }
        if receipt["state"] != "running" {
            return Err("execution already claimed or unavailable".into());
        }
        if receipt != before {
            return Err("execution receipt changed before claim".into());
        }
        let inputs = (|| {
            let timeout = crate::job_deadline::parse(&receipt)?;
            let prover_timeout = crate::proof_room_dispatch::prover_timeout(&receipt)?;
            private_dir(&workspace, false)?;
            let submitter = field(&receipt, "submitter")?.to_owned();
            Ok::<_, String>((timeout, prover_timeout, submitter))
        })();
        let (timeout_seconds, prover_timeout_seconds, submitter) = match inputs {
            Ok(inputs) => inputs,
            Err(error) => {
                return registry.launch_failed(
                    id,
                    &mut receipt,
                    NotStarted::ExecutionPreparationFailed,
                    Some(&error),
                );
            }
        };
        let mut command = if receipt["kind"] == "snapshot" {
            match prepared.ok_or("snapshot execution was not prepared")? {
                Ok(command) => command,
                Err(failure) => {
                    return registry.launch_failed(
                        id,
                        &mut receipt,
                        failure.reason,
                        Some(&failure.detail),
                    );
                }
            }
        } else {
            if receipt["launcher"] != json!(config.launcher) {
                return registry.launch_failed(id, &mut receipt, NotStarted::LauncherChanged, None);
            }
            let mut command = Command::new(&config.launcher);
            command.arg(&workspace);
            command
        };
        let fixtures = match isolation::Fixtures::start(config, id, &receipt, &mut command) {
            Ok(fixtures) => fixtures,
            Err(why) => {
                return registry.launch_failed(
                    id,
                    &mut receipt,
                    NotStarted::IsolationPreparationFailed,
                    Some(&why),
                );
            }
        };
        command
            .current_dir(&workspace)
            .env_clear()
            .env("TMPDIR", &workspace)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let prepare_io = (|| {
            let stdout = logs::Capture::init(&control, logs::STDOUT)?;
            let stderr = logs::Capture::init(&control, logs::STDERR)?;
            let prover_timer = prover_timeout_seconds
                .map(|limit| cancel::ProverTimer::attach(&mut command, limit))
                .transpose()?;
            Ok::<_, io::Error>((stdout, stderr, prover_timer))
        })();
        let (stdout_log, stderr_log, prover_timer) = match prepare_io {
            Ok(io) => io,
            Err(error) => {
                drop(fixtures);
                return registry.launch_failed(
                    id,
                    &mut receipt,
                    NotStarted::ExecutionPreparationFailed,
                    Some(&error.to_string()),
                );
            }
        };

        registry.claim_launch(id, &mut receipt)?;

        let mut measurement = timing::Measurement::before_spawn(&registry, id, &receipt);
        let deadline = match prover_timer {
            Some(timer) => Some(cancel::ExecutionDeadline::Prover(timer)),
            None => timeout_seconds
                .map(|limit| cancel::ExecutionDeadline::Job(cancel::Deadline::start(limit))),
        };
        let mut launcher = match cancel::spawn(&mut command) {
            Ok(child) => child,
            Err(error) => {
                timing::reject(&mut receipt);
                drop(fixtures);
                return registry.launch_failed(
                    id,
                    &mut receipt,
                    NotStarted::LauncherStartFailed,
                    Some(&error.to_string()),
                );
            }
        };
        let started_ns = timing::monotonic_ns();
        timing::started(&mut receipt, measurement.as_mut(), started_ns);
        receipt["started_ms"] = json!(millis());
        let stdout = launcher
            .stdout
            .take()
            .ok_or("missing launcher stdout pipe")?;
        let stderr = launcher
            .stderr
            .take()
            .ok_or("missing launcher stderr pipe")?;
        let stdout = std::thread::spawn(move || stdout_log.run(stdout));
        let stderr = std::thread::spawn(move || stderr_log.run(stderr));
        let invocations = mark_invocation(&control);
        receipt["invocations"] = json!(invocations.as_ref().ok());
        registry.publish(id, &receipt)?;
        (
            submitter,
            launcher,
            invocations,
            stdout,
            stderr,
            fixtures,
            deadline,
            (measurement, started_ns),
        )
    };
    let proof_room = before.get(crate::proof_room_dispatch::FIELD).is_some();
    let ready = cancel::monitor(
        config,
        id,
        &submitter,
        &mut launcher,
        proof_room,
        deadline,
        || stdout.is_finished() && stderr.is_finished(),
    )?;
    let Some(cancel::ObservedExit {
        registry,
        mut receipt,
        finished,
        finished_ns,
        native,
    }) = ready
    else {
        // Reap if the launcher exited before we lost evidence of the
        // process group or the log streams.
        let _ = launcher.try_wait();
        return Ok(());
    };
    let (measurement, started_ns) = timing;
    timing::stopped(&mut receipt, started_ns);
    if let Some(measurement) = measurement {
        measurement.finish(&registry, id, &mut receipt, started_ns, finished_ns);
    }
    let counts = [
        stdout.join().ok().and_then(Result::ok),
        stderr.join().ok().and_then(Result::ok),
    ];
    receipt["invocations"] = json!(invocations.ok());
    receipt["exit_code"] = json!(native.code());
    receipt["signal"] = json!(native.signal());
    receipt["stdout_bytes"] = json!(counts[0]);
    receipt["stderr_bytes"] = json!(counts[1]);
    if counts.iter().any(Option::is_none) || receipt["invocations"].is_null() {
        receipt["diagnostic"] = json!("private execution evidence is incomplete");
    }
    if let Some(fixtures) = fixtures {
        match fixtures.finish(config, &submitter, id) {
            Ok(evidence) => receipt[isolation::EVIDENCE] = evidence,
            Err(why) => {
                if receipt["state"] == "cancelling" {
                    receipt["diagnostic"] =
                        json!(format!("isolation fixture verification failed: {why}"));
                } else {
                    return registry.uncertain(
                        id,
                        &mut receipt,
                        Uncertainty::isolation_verification(&why),
                        Some(&why),
                    );
                }
            }
        }
    }
    if receipt["state"] == "cancelling" {
        if cancel::StopReason::read(&receipt) == Some(cancel::StopReason::ProverTimeout) {
            receipt[outputs::PROVER_STOP_VERIFIED_MS] = json!(finished);
            cancel::publish_cancelled(&registry, id, &mut receipt)?;
            // Workspace operations acquire the job lock before the registry.
            drop(registry);
            return outputs::seal_prover_timeout(config, &submitter, id);
        }
        cancel::publish_cancelled(&registry, id, &mut receipt)
    } else {
        receipt["state"] = json!("completed");
        receipt["finished_ms"] = json!(finished);
        if receipt["kind"] == "snapshot" && receipt["mode"] == "standard" && native.success() {
            // This monitor verified process shutdown and drained the logs
            // before reaping. Older completion records cannot establish that.
            receipt[cancel::COMPLETION_VERIFIED_MS] = json!(finished);
        }
        registry.publish(id, &receipt)
    }
}

fn artifact(config: &Config, id: &str) -> Result<(String, String), String> {
    let workspace = config.workspace(id);
    private_dir(&workspace, false)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(workspace.join("artifact.txt"))
        .map_err(err)?;
    let meta = file.metadata().map_err(err)?;
    if !meta.is_file() || meta.len() > ARTIFACT_LIMIT || meta.nlink() != 1 {
        return Err("artifact must be a bounded regular file".into());
    }
    let mut bytes = Vec::new();
    file.take(ARTIFACT_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > ARTIFACT_LIMIT {
        return Err("artifact exceeds collection limit".into());
    }
    let checksum = crate::digest(&bytes)?;
    let content = String::from_utf8(bytes).map_err(|_| "artifact must be UTF-8")?;
    Ok((content, checksum))
}

fn collect(registry: &Registry<'_>, id: &str, mut receipt: Value) -> Result<Value, String> {
    if receipt["state"] != "completed" {
        return Err("job has no collectable terminal artifact".into());
    }
    let (content, digest) = artifact(registry.config, id)?;
    if !receipt["digest"].is_null() && receipt["digest"] != digest {
        return Err("artifact changed after collection".into());
    }
    if receipt["digest"].is_null() {
        receipt["digest"] = json!(digest);
        receipt["collected_ms"] = json!(millis());
        registry.publish(id, &receipt)?;
    }
    let mut visible = result(&receipt);
    visible["artifact"] = json!(content);
    Ok(visible)
}

fn clean(
    registry: &Registry<'_>,
    id: &str,
    request: &Value,
    mut receipt: Value,
) -> Result<Value, String> {
    let config = registry.config;
    let digest = field(request, "digest")?;
    if !hex(digest, 64) || receipt["digest"] != digest {
        return Err("cleanup requires the digest of the collected artifact".into());
    }
    match field(&receipt, "state")? {
        "cleaned" => return Ok(result(&receipt)),
        "completed" => {
            if artifact(config, id)?.1 != digest {
                return Err("artifact changed after collection".into());
            }
            receipt["state"] = json!("cleaning");
            registry.publish(id, &receipt)?;
        }
        "cleaning" => {}
        _ => return Err("cleanup requires a collectable terminal job".into()),
    }
    remove_workspace(&config.workspace(id))?;
    receipt["state"] = json!("cleaned");
    receipt["cleaned_ms"] = json!(millis());
    registry.publish(id, &receipt)?;
    Ok(result(&receipt))
}

fn release(
    registry: &Registry<'_>,
    submitter: &str,
    id: &str,
    request: &Value,
    mut beta: Value,
) -> Result<Value, String> {
    let config = registry.config;
    let primary = field(request, "primary")?;
    if !hex(primary, 32) || primary == id || beta["input"] != "beta\n" {
        return Err("release requires distinct alpha and beta jobs".into());
    }
    let alpha = owned_receipt(config, submitter, primary)?;
    if alpha["kind"] == "snapshot" || alpha["input"] != "alpha\n" || alpha["state"] != "cleaned" {
        return Err("release requires a verified, cleaned alpha job".into());
    }
    let state = field(&beta, "state")?;
    if !matches!(state, "running" | "completed" | "cleaned") {
        return Err("beta execution is unavailable for release".into());
    }
    if !beta["release_primary"].is_null() && beta["release_primary"] != primary {
        return Err("conflict: release primary changed".into());
    }
    if !beta["released_ms"].is_null() {
        return Ok(result(&beta));
    }
    let workspace = config.workspace(id);
    private_dir(&workspace, false)?;
    let marker = workspace.join("release-beta");
    let prepared = !beta["release_primary"].is_null();
    match fs::symlink_metadata(&marker) {
        Ok(_) if prepared => {
            let mut bytes = Vec::new();
            controlled_file(&marker, false)?
                .take(33)
                .read_to_end(&mut bytes)
                .map_err(err)?;
            if bytes != primary.as_bytes() {
                return Err("beta release marker differs from the receipt".into());
            }
        }
        Ok(_) => return Err("unexpected beta release marker".into()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if state != "running" || beta["invocations"] != 1 {
                return Err("first release requires a running beta launcher".into());
            }
            beta["release_primary"] = json!(primary);
            registry.publish(id, &beta)?;
            let temporary = workspace.join("release-beta.new");
            match fs::remove_file(&temporary) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(err(e)),
            }
            let mut file = output_log(&temporary)?;
            file.write_all(primary.as_bytes())
                .and_then(|()| file.sync_all())
                .map_err(err)?;
            fs::rename(&temporary, &marker).map_err(err)?;
        }
        Err(e) => return Err(err(e)),
    }
    sync_dir(&workspace)?;
    beta["released_ms"] = json!(millis());
    registry.publish(id, &beta)?;
    Ok(result(&beta))
}

fn list(registry: &Registry<'_>, submitter: &str) -> Result<Value, String> {
    let config = registry.config;
    let mut jobs = Vec::new();
    for entry in fs::read_dir(config.root.join("control")).map_err(err)? {
        let name = entry.map_err(err)?.file_name();
        let Some(id) = name.to_str().filter(|id| hex(id, 32)) else {
            continue;
        };
        let control = config.control(id);
        private_dir(&control, false)?;
        let path = control.join("receipt.json");
        if !snapshot::exists(&path)? {
            if let Some(reservation) = snapshot::unpublished(config, submitter, id)? {
                jobs.push(status::with_activity(&control, reservation));
            }
            continue;
        }
        let value: Value = serde_json::from_reader(controlled_file(&path, false)?)
            .map_err(|e| format!("invalid receipt: {e}"))?;
        if value["submitter"] == submitter && value["worker"] == config.worker {
            let receipt = registry.observe(submitter, id)?;
            jobs.push(status::with_activity(&control, result(&receipt)));
        }
    }
    jobs.sort_unstable_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
    Ok(json!({"jobs": jobs}))
}

fn validate_version(request: &Value) -> Result<(), String> {
    if request["v"].as_u64() != Some(1) {
        return Err("unsupported protocol version".into());
    }
    Ok(())
}

fn submitter(config: &Config) -> Result<access::Submitter, String> {
    match &config.configured_submitter {
        Some(name) => Ok(access::Submitter {
            name: name.clone(),
            llm: false,
        }),
        None => access::authenticated_submitter(),
    }
}

fn dispatch(config: &Config, request: &Value) -> Result<Value, String> {
    validate_version(request)?;
    let op = field(request, "op")?;
    let authenticated = submitter(config)?;
    let submitter = &authenticated.name;
    if op == "check" {
        return Ok(json!({
            "worker": config.worker, "submitter": submitter, "account": config.account,
            "providers": execution::providers(config, &authenticated),
        }));
    }
    if op == "logs" {
        return logs::inspect(config, submitter, job_id(request)?);
    }
    if op == "stage" {
        return stage(config, submitter, job_id(request)?, request);
    }
    if op == "discard-snapshot" {
        return snapshot::discard(config, submitter, job_id(request)?);
    }
    if op == "exec-snapshot" {
        return execution::launch(config, &authenticated, job_id(request)?, request);
    }
    if op == "cancel" {
        return cancel::request(config, submitter, job_id(request)?);
    }
    if matches!(
        op,
        "collect-snapshot"
            | "verify-collection"
            | "read-output"
            | "inspect-output"
            | "read-output-file"
            | "inspect-diagnostic-output"
            | "read-diagnostic-output-file"
            | "clean-snapshot"
            | "discard-failed-snapshot"
            | "discard-incomplete-snapshot"
    ) {
        return outputs::request(config, submitter, job_id(request)?, request);
    }
    let registry = registry(config)?;
    if op == "list" {
        return list(&registry, submitter);
    }
    if op == "watch" {
        return events::watch(&registry, submitter, request);
    }
    let id = job_id(request)?;
    if op == "status" && !snapshot::exists(&config.control(id).join("receipt.json"))? {
        return snapshot::unpublished(config, submitter, id)?
            .map(|reservation| status::with_activity(&config.control(id), reservation))
            .ok_or_else(|| JOB_UNAVAILABLE.into());
    }
    let receipt = registry.observe(submitter, id)?;
    if receipt["kind"] == "snapshot" && op != "status" {
        return Err("operation is unavailable for snapshot jobs".into());
    }
    match op {
        "launch" => launch(&registry, id, request, receipt),
        "status" => Ok(status::with_activity(&config.control(id), result(&receipt))),
        "collect" => collect(&registry, id, receipt),
        "clean" => clean(&registry, id, request, receipt),
        "release" => release(&registry, submitter, id, request, receipt),
        _ => Err("unsupported operation".into()),
    }
}

fn request(config_path: &Path, input: impl Read) -> Result<Value, String> {
    let mut input = BufReader::new(input);
    let mut bytes = Vec::new();
    (&mut input)
        .take(REQUEST_LIMIT + 1)
        .read_until(b'\n', &mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > REQUEST_LIMIT {
        return Err("request exceeds size limit".into());
    }
    if let Ok(header) = serde_json::from_slice::<Value>(&bytes) {
        if header["op"] == "stage-snapshot" {
            if !bytes.ends_with(b"\n") {
                return Err("snapshot header must end with a newline".into());
            }
            validate_version(&header)?;
            let config = Config::load(config_path)?;
            let submitter = submitter(&config)?;
            return snapshot::stage(&config, &submitter.name, &header, input);
        }
    }
    input
        .take(REQUEST_LIMIT + 1 - bytes.len() as u64)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > REQUEST_LIMIT {
        return Err("request exceeds size limit".into());
    }
    let request = serde_json::from_slice(&bytes).map_err(|_| "invalid JSON request")?;
    dispatch(&Config::load(config_path)?, &request)
}

pub fn serve(config_path: &Path) -> Result<(), String> {
    let response = match request(config_path, io::stdin().lock()) {
        Ok(result) => json!({"v": 1, "ok": true, "result": result}),
        Err(error) => {
            let code = if error.starts_with("conflict:") {
                "conflict"
            } else {
                "rejected"
            };
            json!({"v": 1, "ok": false, "error": error, "code": code})
        }
    };
    let mut out = io::stdout().lock();
    serde_json::to_writer(&mut out, &response).map_err(|e| e.to_string())?;
    out.write_all(b"\n").and_then(|()| out.flush()).map_err(err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    const ID: &str = "11111111111111111111111111111111";
    const TOKEN: &str = "22222222222222222222222222222222";
    static NEXT: AtomicU64 = AtomicU64::new(0);

    struct Fixture {
        directory: PathBuf,
        policy: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "voff-worker-{}-{}-{}",
                std::process::id(),
                millis(),
                NEXT.fetch_add(1, Ordering::Relaxed),
            ));
            private_dir(&directory, true).unwrap();
            let launcher = directory.join("fixture");
            fs::write(&launcher, "#!/bin/sh\nexit 9\n").unwrap();
            fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
            let policy = directory.join("worker.json");
            fs::write(
                &policy,
                json!({
                    "state_dir": directory.join("state"),
                    "worker": "fixture-worker", "submitter": "fixture-user",
                    "account": account().unwrap(), "launcher": launcher,
                })
                .to_string(),
            )
            .unwrap();
            Self { directory, policy }
        }

        fn config(&self) -> Config {
            Config::load(&self.policy).unwrap()
        }

        fn stage(&self) -> Config {
            let config = self.config();
            let staged = dispatch(&config, &json!({
                "v":1, "op":"stage", "id":ID, "topic":"sample", "reason":"test", "input":"alpha\n"
            })).unwrap();
            assert_eq!(staged["state"], "staged");
            assert!(staged.get("input").is_none());
            config
        }

        fn completed(&self) -> Config {
            let config = self.stage();
            let mut receipt = read_receipt(&config, ID).unwrap();
            receipt["state"] = json!("completed");
            receipt["exit_code"] = json!(0);
            write_receipt(&config.control(ID), &receipt).unwrap();
            config
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.directory).unwrap();
        }
    }

    fn snapshot_payload(files: &[(&str, &[u8], bool)]) -> (Value, Vec<u8>) {
        let entries: Vec<Value> = files
            .iter()
            .map(|(path, bytes, executable)| {
                json!({
                    "path": path, "size": bytes.len(), "sha256": crate::digest(bytes).unwrap(),
                    "executable": executable,
                })
            })
            .collect();
        let mut body = serde_json::to_vec(&json!({"files": entries})).unwrap();
        let header = json!({
            "v": 1, "op": "stage-snapshot", "id": ID, "topic": "sample snapshot", "reason": "fixture",
            "requested_by": "operator", "manifest_bytes": body.len(),
            "manifest_sha256": crate::digest(&body).unwrap(), "submitter": "untrusted field",
        });
        for (_, bytes, _) in files {
            body.extend_from_slice(bytes);
        }
        (header, body)
    }

    fn snapshot_frame(header: &Value, body: &[u8]) -> Vec<u8> {
        let mut wire = serde_json::to_vec(header).unwrap();
        wire.push(b'\n');
        wire.extend_from_slice(body);
        wire
    }

    #[test]
    fn isolation_rejects_unowned_siblings_and_arbitrary_workloads() {
        const PEER: &str = "12121212121212121212121212121212";
        let fixture = Fixture::new();
        let config = fixture.config();
        for (id, submitter) in [(ID, "fixture-user"), (PEER, "other-user")] {
            let canary = isolation::canary(id);
            let (mut header, body) = snapshot_payload(&[
                ("canary.txt", canary.as_bytes(), false),
                ("probe.sh", isolation::SCRIPT.as_bytes(), false),
            ]);
            header["id"] = json!(id);
            snapshot::stage(&config, submitter, &header, body.as_slice()).unwrap();
        }
        let request = json!({
            "mode": "standard", "argv": isolation::ARGV, "outputs": [isolation::OUTPUT],
            (isolation::SIBLING): PEER,
        });
        assert!(isolation::admit(&config, "fixture-user", ID, &request)
            .unwrap_err()
            .contains("job is unavailable to this submitter"));
        for (key, value) in [
            (isolation::SIBLING, json!("../../relative/path")),
            (isolation::SIBLING, json!(ID)),
            ("argv", json!(["/bin/cat", "/some/file"])),
            ("mode", json!("llm")),
        ] {
            let mut invalid = request.clone();
            invalid[key] = value;
            assert!(isolation::admit(&config, "fixture-user", ID, &invalid)
                .unwrap_err()
                .contains("fixed STANDARD smoke"));
        }
    }

    #[test]
    fn isolation_keeps_live_markers_and_removes_abandoned_links_without_following_them() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let control = config.control(ID);
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["state"] = json!("running");
        receipt[isolation::SIBLING] = json!("12121212121212121212121212121212");
        write_receipt(&control, &receipt).unwrap();
        let synthetic = fixture.directory.join("synthetic-target");
        fs::write(&synthetic, b"contents remain in place\n").unwrap();
        let marker = control.join("isolation-marker");
        std::os::unix::fs::symlink(&synthetic, &marker).unwrap();
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();
        let status = json!({"v":1, "id":ID, "op":"status"});
        assert_eq!(dispatch(&config, &status).unwrap()["state"], "running");
        assert!(marker.is_symlink());
        drop(lease);
        assert_eq!(dispatch(&config, &status).unwrap()["state"], "uncertain");
        assert!(!marker.is_symlink());
        assert_eq!(fs::read(synthetic).unwrap(), b"contents remain in place\n");
        assert_eq!(dispatch(&config, &status).unwrap()["state"], "uncertain");
    }

    #[test]
    fn standard_dispatch_admits_pins_and_replays_only_the_exact_profile() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        let launcher = fixture.directory.join("launch-standard");
        fs::write(
            &launcher,
            r#"#!/bin/sh
set -eu
[ "$PWD" = "$1" ]
/bin/cat "$2" > received-profile
shift 2
printf 'standard launched\n' >> .launches
exec "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
        let mut execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "standard",
            "argv": ["/bin/sh", "-c", "printf '%s\n' \"$1\" > output", "test", "two words"],
            "outputs": ["output"],
        });
        assert!(dispatch(&config, &execute)
            .unwrap_err()
            .contains("requires profile as a JSON string"));
        let default = include_str!("../scripts/standard-profile.json");
        let mut forbidden: Value = serde_json::from_str(default).unwrap();
        forbidden["filesystem"]["read"] = json!(["/opt/homebrew"]);
        execute["profile"] = json!(forbidden.to_string());
        assert!(dispatch(&config, &execute)
            .unwrap_err()
            .contains("filesystem.read disallows \"/opt/homebrew\""));
        let pinned = config.control(ID).join("standard-profile.json");
        assert!(!pinned.exists());
        assert!(!config.workspace(ID).join(".launches").exists());
        assert_eq!(read_receipt(&config, ID).unwrap()["state"], "staged");

        let exact = format!("{default}\n");
        execute["profile"] = json!(exact);
        execute["timing_sensitive"] = json!("true");
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "timing_sensitive must be a boolean"
        );
        execute["timing_sensitive"] = json!(true);
        let accepted = dispatch(&config, &execute).unwrap();
        assert_eq!(accepted["state"], "running");
        assert_eq!(accepted["timing_sensitive"], true);
        assert!(accepted["timing"]["admission_wait_ms"].is_null());
        assert_eq!(
            accepted["policy_sha256"],
            crate::digest(exact.as_bytes()).unwrap()
        );
        assert!(accepted.get("profile").is_none());
        assert!(accepted
            .get(standard_profile::PINNED.receipt_field)
            .is_none());
        assert_eq!(fs::read(&pinned).unwrap(), exact.as_bytes());
        assert_eq!(fs::metadata(&pinned).unwrap().mode() & 0o777, 0o600);

        let stored = read_receipt(&config, ID).unwrap();
        fs::write(&pinned, default).unwrap();
        assert_eq!(
            execution::command(&config, ID, &stored).unwrap_err().detail,
            "pinned standard profile failed its integrity check"
        );
        fs::write(&pinned, &exact).unwrap();

        let lease = controlled_file(&config.control(ID).join("lease.lock"), false).unwrap();
        lock(&lease, false).unwrap();
        execute_accepted(&config, ID, lease).unwrap();
        let completed = result(&read_receipt(&config, ID).unwrap());
        assert_eq!(completed["exit_code"], 0);
        assert_eq!(completed["invocations"], 1);
        assert_eq!(
            fs::read(config.workspace(ID).join("received-profile")).unwrap(),
            exact.as_bytes()
        );
        assert_eq!(
            fs::read(config.workspace(ID).join("output")).unwrap(),
            b"two words\n"
        );
        assert_eq!(dispatch(&config, &execute).unwrap(), completed);
        execute.as_object_mut().unwrap().remove("timing_sensitive");
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "conflict: snapshot timing-sensitive setting changed"
        );
        execute["timing_sensitive"] = json!(true);
        execute["profile"] = json!(default);
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "conflict: snapshot execution profile changed"
        );
        execute.as_object_mut().unwrap().remove("profile");
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "conflict: snapshot execution profile changed"
        );
        assert_eq!(
            fs::read(config.workspace(ID).join(".launches")).unwrap(),
            b"standard launched\n"
        );
        let collected = dispatch(&config, &json!({"v":1,"op":"collect-snapshot","id":ID})).unwrap();
        dispatch(
            &config,
            &json!({
                "v":1,"op":"verify-collection","id":ID,"manifest_sha256":collected["manifest_sha256"],
            }),
        )
        .unwrap();
        let cleaned = dispatch(
            &config,
            &json!({
                "v":1,"op":"clean-snapshot","id":ID,"manifest_sha256":collected["manifest_sha256"],
            }),
        )
        .unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["timing"], completed["timing"]);
    }

    #[test]
    fn legacy_standard_attempt_replays_historical_receipt_but_cannot_launch() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        let mut execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "standard",
            "argv": ["/bin/true"], "outputs": [],
        });
        let default = include_str!("../scripts/standard-profile.json");
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["mode"] = json!("standard");
        receipt["argv"] = execute["argv"].clone();
        receipt["outputs"] = execute["outputs"].clone();
        receipt["policy_sha256"] = json!(crate::digest(default.as_bytes()).unwrap());
        receipt["state"] = json!("completed");
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert_eq!(dispatch(&config, &execute).unwrap(), result(&receipt));
        execute["timing_sensitive"] = json!(false);
        assert_eq!(dispatch(&config, &execute).unwrap(), result(&receipt));
        execute["timing_sensitive"] = json!(true);
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "conflict: snapshot timing-sensitive setting changed"
        );
        execute.as_object_mut().unwrap().remove("timing_sensitive");
        execute["profile"] = json!(default);
        assert_eq!(
            dispatch(&config, &execute).unwrap_err(),
            "conflict: snapshot execution profile changed"
        );
        assert_eq!(read_receipt(&config, ID).unwrap(), receipt);
        assert_eq!(
            execution::command(&config, ID, &receipt)
                .unwrap_err()
                .detail,
            "legacy standard dispatch has no pinned submitter profile"
        );
    }

    #[test]
    fn proof_room_dispatch_pins_the_choice_and_cannot_replay_as_legacy_claude() {
        use crate::proof_room_dispatch::{
            ProofRoom, DEADLINE_CONTRACT, FIELD, PROGRAM, PROVER_TIMEOUT,
        };

        for (selection, operation, other, prover_timeout) in [
            (ProofRoom::Run, "run", ProofRoom::Qualification, None),
            (
                ProofRoom::Run,
                "run",
                ProofRoom::Qualification,
                Some(u64::MAX),
            ),
            (ProofRoom::Qualification, "qualify", ProofRoom::Run, None),
        ] {
            let fixture = Fixture::new();
            let config = fixture.config();
            let (header, body) = snapshot_payload(&[
                ("lean-runtime/bin/lean", b"#!/bin/sh\nexit 0\n", true),
                ("prompt.txt", b"Fixture proof prompt.\n", false),
                ("room/input.txt", b"Fixture proof input.\n", false),
            ]);
            assert_eq!(
                request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap()
                    ["state"],
                "staged"
            );
            let granted = access::Submitter {
                name: "fixture-user".into(),
                llm: true,
            };
            let basic = access::Submitter {
                name: granted.name.clone(),
                llm: false,
            };
            let launcher = fixture.directory.join("launch-claude");
            fs::write(
                &launcher,
                "#!/bin/sh\n[ \"$1\" = --check ] && printf 'voff-claude-profile-v1\\n'\n",
            )
            .unwrap();
            fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
            fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
            let token = fixture.directory.join("claude-token");
            fs::write(&token, "synthetic credential marker\n").unwrap();
            fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
            let mut dispatch = json!({
                "v":1,"op":"exec-snapshot","id":ID,"mode":"llm","provider":"claude",
                "argv":[PROGRAM],"outputs":["room/result.txt"],
                "profile":include_str!("../scripts/claude-profile.json"),
            });
            dispatch[FIELD] = selection.wire_value();
            if selection == ProofRoom::Qualification {
                dispatch[DEADLINE_CONTRACT] = json!(true);
                dispatch["timeout_seconds"] = json!(30);
            }
            if let Some(timeout) = prover_timeout {
                dispatch[DEADLINE_CONTRACT] = json!(true);
                dispatch[PROVER_TIMEOUT] = json!(timeout);
            }
            assert!(execution::launch(&config, &basic, ID, &dispatch)
                .unwrap_err()
                .contains("administrator must grant llm mode"));
            let mut malformed = dispatch.clone();
            malformed["argv"] = json!([PROGRAM, "/bin/sh"]);
            assert!(execution::launch(&config, &granted, ID, &malformed)
                .unwrap_err()
                .contains("fixed internal command"));
            malformed["argv"] = dispatch["argv"].clone();
            malformed[FIELD] = json!(null);
            assert!(execution::launch(&config, &granted, ID, &malformed)
                .unwrap_err()
                .contains("must be true"));
            assert_eq!(read_receipt(&config, ID).unwrap()["state"], "staged");
            let accepted = execution::launch(&config, &granted, ID, &dispatch).unwrap();
            assert_eq!(accepted[FIELD], dispatch[FIELD]);
            assert_eq!(
                accepted.get(DEADLINE_CONTRACT),
                dispatch.get(DEADLINE_CONTRACT)
            );
            assert_eq!(
                accepted.get("timeout_seconds"),
                dispatch.get("timeout_seconds")
            );
            assert_eq!(accepted.get(PROVER_TIMEOUT), dispatch.get(PROVER_TIMEOUT));
            let stored = read_receipt(&config, ID).unwrap();
            let command = execution::command(&config, ID, &stored).unwrap();
            let args: Vec<_> = command.get_args().collect();
            assert_eq!(args.first().unwrap(), &PROGRAM);
            assert_eq!(args.last().unwrap(), &operation);

            let mut legacy = stored.clone();
            legacy
                .as_object_mut()
                .unwrap()
                .remove(claude_profile::PINNED.receipt_field);
            assert!(execution::command(&config, ID, &legacy)
                .unwrap_err()
                .detail
                .contains("invalid pinned profile"));

            let retry = execution::launch(&config, &granted, ID, &dispatch).unwrap();
            assert_eq!(retry[FIELD], dispatch[FIELD]);
            assert_eq!(retry["accepted_ms"], accepted["accepted_ms"]);
            let mut switched_contract = dispatch.clone();
            if selection == ProofRoom::Run && prover_timeout.is_none() {
                switched_contract[DEADLINE_CONTRACT] = json!(true);
                let historical_retry =
                    execution::launch(&config, &granted, ID, &switched_contract).unwrap();
                assert_eq!(historical_retry["accepted_ms"], accepted["accepted_ms"]);
                assert!(historical_retry.get(DEADLINE_CONTRACT).is_none());
                assert!(historical_retry.get("timeout_seconds").is_none());
                switched_contract["timeout_seconds"] = json!(30);
                assert_eq!(
                    execution::launch(&config, &granted, ID, &switched_contract).unwrap_err(),
                    "conflict: snapshot execution timeout changed"
                );
            } else {
                switched_contract
                    .as_object_mut()
                    .unwrap()
                    .remove(DEADLINE_CONTRACT);
                assert_eq!(
                    execution::launch(&config, &granted, ID, &switched_contract).unwrap_err(),
                    "conflict: snapshot proof-room deadline contract changed"
                );
            }
            let status = super::dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
            assert_eq!(status[FIELD], dispatch[FIELD]);
            assert_eq!(
                status.get(DEADLINE_CONTRACT),
                dispatch.get(DEADLINE_CONTRACT)
            );
            assert_eq!(
                status.get("timeout_seconds"),
                dispatch.get("timeout_seconds")
            );
            assert_eq!(status.get(PROVER_TIMEOUT), dispatch.get(PROVER_TIMEOUT));
            if selection == ProofRoom::Run {
                for change in [Some(30), None] {
                    if change == prover_timeout {
                        continue;
                    }
                    let mut changed = dispatch.clone();
                    if let Some(timeout) = change {
                        changed[PROVER_TIMEOUT] = json!(timeout);
                    } else {
                        changed.as_object_mut().unwrap().remove(PROVER_TIMEOUT);
                    }
                    assert_eq!(
                        execution::launch(&config, &granted, ID, &changed).unwrap_err(),
                        "conflict: snapshot prover timeout changed"
                    );
                }
            }
            let watch = super::dispatch(&config, &json!({"v":1,"op":"watch"})).unwrap();
            let events = watch["events"].as_array().unwrap();
            let staged = events
                .iter()
                .find(|event| event["state"] == "staged")
                .unwrap();
            assert!(staged.get(PROVER_TIMEOUT).is_none());
            let running = events
                .iter()
                .find(|event| event["state"] == "running")
                .unwrap();
            assert_eq!(running.get(PROVER_TIMEOUT), dispatch.get(PROVER_TIMEOUT));
            let mut changed = dispatch.clone();
            changed.as_object_mut().unwrap().remove(PROVER_TIMEOUT);
            changed[FIELD] = other.wire_value();
            assert_eq!(
                execution::launch(&config, &granted, ID, &changed).unwrap_err(),
                "conflict: snapshot proof-room option changed"
            );
            changed.as_object_mut().unwrap().remove(FIELD);
            changed.as_object_mut().unwrap().remove(DEADLINE_CONTRACT);
            changed["argv"] = json!(["/bin/true"]);
            assert!(execution::launch(&config, &granted, ID, &changed)
                .unwrap_err()
                .starts_with("conflict:"));
        }
    }

    #[test]
    fn claude_dispatch_requires_the_authenticated_grant_and_pins_the_execution() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        assert_eq!(
            request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap()["state"],
            "staged"
        );
        let key =
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let auth = format!("publickey {key}\n");
        let now = "20260101000000Z";
        let basic =
            access::fixture_submitter(&format!("restrict {key} fixture-user\n"), &auth, now)
                .unwrap();
        let granted =
            access::fixture_submitter(&format!("restrict {key} fixture-user llm\n"), &auth, now)
                .unwrap();
        let default = include_str!("../scripts/claude-profile.json");
        let mut narrower: Value = serde_json::from_str(default).unwrap();
        narrower["filesystem"]["read"] = json!(["/usr/bin", "/bin"]);
        narrower["filesystem"]["read_file"] = json!([]);
        let exact = format!("{}\n", serde_json::to_string(&narrower).unwrap());
        let execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "llm", "provider": "claude",
            "argv": ["/bin/sh", "-c", "printf '[%s][%s]\\n' \"$1\" \"$2\" > output", "fixture", "with ;spaces", ""],
            "outputs": ["output"],
            "profile": exact,
        });
        assert!(execution::providers(&config, &granted).is_empty());
        assert!(execution::launch(&config, &granted, ID, &execute)
            .unwrap_err()
            .contains("broker is not configured"));
        let token = fixture.directory.join("claude-token");
        fs::write(&token, "synthetic credential marker\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(execution::providers(&config, &basic).is_empty());
        assert_eq!(execution::providers(&config, &granted), ["claude"]);
        assert!(execution::launch(&config, &basic, ID, &execute)
            .unwrap_err()
            .contains("administrator must grant llm mode"));
        assert!(execution::launch(&config, &granted, ID, &execute)
            .unwrap_err()
            .contains("launch-claude"));
        for other in ["fable", "pi"] {
            let mut unsupported = execute.clone();
            unsupported["provider"] = json!(other);
            assert_eq!(
                execution::launch(&config, &granted, ID, &unsupported).unwrap_err(),
                "unsupported llm provider"
            );
        }
        let mut standard = execute.clone();
        standard["mode"] = json!("standard");
        assert_eq!(
            execution::launch(&config, &granted, ID, &standard).unwrap_err(),
            "standard execution does not accept a provider"
        );
        let mut implicit = execute.clone();
        implicit.as_object_mut().unwrap().remove("provider");
        assert_eq!(
            execution::launch(&config, &granted, ID, &implicit).unwrap_err(),
            "llm execution requires provider claude, glm or codex"
        );
        let launcher = fixture.directory.join("launch-claude");
        fs::write(
            &launcher,
            r#"#!/bin/sh
set -eu
if [ "$1" = --check ]; then
    [ "$#" -eq 2 ]
    /bin/cat "$2" > "${0%/*}/preflight-profile"
    [ ! -e "${0%/*}/reject-profile" ] || exit 1
    [ ! -e "${0%/*}/old-launcher-marker" ] || exit 0
    printf 'voff-claude-profile-v1\n'
    exit
fi
[ "$PWD" = "$1" ]
[ "$TMPDIR" = "$1" ]
[ -z "${SSH_USER_AUTH-}" ]
/bin/cat "$2" > received-profile
shift 2
printf 'claude launched\n' >> .launches
exec "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(execution::launch(&config, &granted, ID, &execute)
            .unwrap_err()
            .contains("token file is unsafe or unreadable"));
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
        let mut missing = execute.clone();
        missing.as_object_mut().unwrap().remove("profile");
        assert!(execution::launch(&config, &granted, ID, &missing)
            .unwrap_err()
            .contains("requires profile as a JSON string"));
        let mut forbidden = execute.clone();
        let mut foreign_network = narrower;
        foreign_network["network"]["allow_domain"] = json!([{"domain": "example.com"}]);
        forbidden["profile"] = json!(foreign_network.to_string());
        assert!(execution::launch(&config, &granted, ID, &forbidden)
            .unwrap_err()
            .contains("network.allow_domain must match the worker policy"));
        let pinned = config.control(ID).join("claude-profile.json");
        let checked = fixture.directory.join("preflight-profile");
        assert!(!pinned.exists());
        assert!(!checked.exists());

        for (switch, error) in [
            ("reject-profile", "managed Claude launcher check failed"),
            ("old-launcher-marker", "does not support submitter profiles"),
        ] {
            let fault = fixture.directory.join(switch);
            fs::write(&fault, []).unwrap();
            assert!(execution::launch(&config, &granted, ID, &execute)
                .unwrap_err()
                .contains(error));
            assert_eq!(fs::read(&checked).unwrap(), exact.as_bytes());
            assert!(!pinned.exists());
            fs::remove_file(fault).unwrap();
        }
        assert_eq!(read_receipt(&config, ID).unwrap()["state"], "staged");
        assert!(!config.workspace(ID).join(".launches").exists());

        let accepted = execution::launch(&config, &granted, ID, &execute).unwrap();
        assert_eq!(accepted["state"], "running");
        assert_eq!(accepted["provider"], "claude");
        assert_eq!(accepted["argv"], execute["argv"]);
        assert_eq!(accepted["outputs"], execute["outputs"]);
        assert_eq!(
            accepted["policy_sha256"],
            crate::digest(exact.as_bytes()).unwrap()
        );
        assert!(accepted.get("profile").is_none());
        assert!(accepted.get(claude_profile::PINNED.receipt_field).is_none());
        assert_eq!(fs::read(&pinned).unwrap(), exact.as_bytes());
        assert_eq!(fs::metadata(&pinned).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&checked).unwrap(), exact.as_bytes());

        let stored = read_receipt(&config, ID).unwrap();
        fs::write(&pinned, default).unwrap();
        assert_eq!(
            execution::command(&config, ID, &stored).unwrap_err().detail,
            "pinned claude profile failed its integrity check"
        );
        fs::write(&pinned, &exact).unwrap();
        let launcher_bytes = fs::read(&launcher).unwrap();
        fs::write(&launcher, "#!/bin/sh\nexit 0\n").unwrap();
        assert_eq!(
            execution::command(&config, ID, &stored).unwrap_err().detail,
            "configured claude launcher or policy changed after dispatch"
        );
        fs::write(&launcher, launcher_bytes).unwrap();

        // This unit test executable cannot serve the detached binary's CLI.
        // Take the persisted lease when it exits and drive the same controller.
        let lease = controlled_file(&config.control(ID).join("lease.lock"), false).unwrap();
        lock(&lease, false).unwrap();
        execute_accepted(&config, ID, lease).unwrap();
        let completed = result(&read_receipt(&config, ID).unwrap());
        assert_eq!(completed["exit_code"], 0);
        assert_eq!(completed["invocations"], 1);
        assert_eq!(
            fs::read_to_string(config.workspace(ID).join("output")).unwrap(),
            "[with ;spaces][]\n"
        );
        assert_eq!(
            fs::read(config.workspace(ID).join("received-profile")).unwrap(),
            exact.as_bytes()
        );

        fs::remove_file(token).unwrap();
        assert_eq!(
            execution::launch(&config, &basic, ID, &execute).unwrap(),
            completed
        );
        for (field, value) in [
            ("mode", json!("standard")),
            ("provider", json!("codex")),
            ("argv", json!(["/bin/true"])),
            ("outputs", json!([])),
            ("profile", json!(exact.trim_end())),
        ] {
            let mut changed = execute.clone();
            changed[field] = value;
            assert!(execution::launch(&config, &granted, ID, &changed)
                .unwrap_err()
                .starts_with("conflict:"));
        }
        assert_eq!(
            execution::launch(&config, &granted, ID, &missing).unwrap_err(),
            "conflict: snapshot execution profile changed"
        );
        assert_eq!(
            fs::read_to_string(config.workspace(ID).join(".launches")).unwrap(),
            "claude launched\n"
        );
    }

    #[test]
    fn glm_dispatch_uses_only_its_own_grant_policy_and_launcher() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        let basic = access::Submitter {
            name: "fixture-user".into(),
            llm: false,
        };
        let granted = access::Submitter {
            name: basic.name.clone(),
            llm: true,
        };
        let default = include_str!("../scripts/glm-profile.json");
        let execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "llm", "provider": "glm",
            "argv": ["/bin/sh", "-c", "printf 'glm ran\n' > output"],
            "outputs": ["output"],
            "profile": default,
        });

        let claude_token = fixture.directory.join("claude-token");
        fs::write(&claude_token, b"synthetic Claude credential\n").unwrap();
        fs::set_permissions(&claude_token, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(execution::providers(&config, &granted), ["claude"]);
        assert!(execution::launch(&config, &granted, ID, &execute)
            .unwrap_err()
            .contains("GLM credential broker is not configured"));
        let token = fixture.directory.join("glm-token");
        fs::write(&token, b"synthetic GLM credential\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(execution::providers(&config, &granted), ["claude", "glm"]);
        assert!(execution::providers(&config, &basic).is_empty());
        assert!(execution::launch(&config, &basic, ID, &execute)
            .unwrap_err()
            .contains("administrator must grant llm mode"));

        let mut claude_policy = execute.clone();
        claude_policy["profile"] = json!(include_str!("../scripts/claude-profile.json"));
        assert!(execution::launch(&config, &granted, ID, &claude_policy)
            .unwrap_err()
            .contains("GLM profile"));
        let launcher = fixture.directory.join("launch-glm");
        fs::write(
            &launcher,
            r#"#!/bin/sh
set -eu
if [ "$1" = --check ]; then
    [ "$#" -eq 2 ] && [ "${2##*/}" = "glm-profile.json" ]
    printf 'voff-glm-profile-v1\n'
    exit
fi
[ "$PWD" = "$1" ]
/bin/cat "$2" > received-profile
shift 2
printf 'glm launched\n' >> .launches
exec "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();

        let accepted = execution::launch(&config, &granted, ID, &execute).unwrap();
        assert_eq!(accepted["state"], "running");
        assert_eq!(accepted["provider"], "glm");
        assert_eq!(
            accepted["policy_sha256"],
            crate::digest(default.as_bytes()).unwrap()
        );
        assert!(accepted.get(glm_profile::PINNED.receipt_field).is_none());
        let pinned = config.control(ID).join("glm-profile.json");
        let stored = read_receipt(&config, ID).unwrap();
        assert_eq!(stored["launcher"], json!(launcher));
        fs::write(&pinned, b"{}").unwrap();
        assert_eq!(
            execution::command(&config, ID, &stored).unwrap_err().detail,
            "pinned glm profile failed its integrity check"
        );
        fs::write(&pinned, default).unwrap();

        let lease = controlled_file(&config.control(ID).join("lease.lock"), false).unwrap();
        lock(&lease, false).unwrap();
        execute_accepted(&config, ID, lease).unwrap();
        let completed = result(&read_receipt(&config, ID).unwrap());
        assert_eq!(completed["exit_code"], 0);
        assert_eq!(completed["invocations"], 1);
        assert_eq!(
            fs::read(config.workspace(ID).join("output")).unwrap(),
            b"glm ran\n"
        );
        assert_eq!(
            fs::read(config.workspace(ID).join("received-profile")).unwrap(),
            default.as_bytes()
        );
        fs::remove_file(token).unwrap();
        assert_eq!(
            execution::launch(&config, &basic, ID, &execute).unwrap(),
            completed
        );
        let mut changed = execute;
        changed["provider"] = json!("claude");
        assert!(execution::launch(&config, &granted, ID, &changed)
            .unwrap_err()
            .starts_with("conflict:"));
        assert_eq!(
            fs::read_to_string(config.workspace(ID).join(".launches")).unwrap(),
            "glm launched\n"
        );
    }

    #[test]
    fn codex_dispatch_requires_enrollment_and_pins_its_profile() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        let mut submitter = access::Submitter {
            name: "fixture-user".into(),
            llm: false,
        };
        let profile = include_str!("../scripts/codex-profile.json");
        let dispatch = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "llm", "provider": "codex",
            "argv": ["/bin/sh", "-c", "printf 'codex ran\n' > output"],
            "outputs": ["output"],
            "profile": profile,
        });
        assert!(execution::launch(&config, &submitter, ID, &dispatch)
            .unwrap_err()
            .contains("administrator must grant llm mode"));
        submitter.llm = true;
        assert!(execution::providers(&config, &submitter).is_empty());
        assert!(execution::launch(&config, &submitter, ID, &dispatch)
            .unwrap_err()
            .contains("Codex credential broker is not configured"));

        let marker = fixture.directory.join("codex-enrolled");
        fs::write(&marker, b"fake-codex-enrollment\n").unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(execution::providers(&config, &submitter), ["codex"]);
        assert!(execution::launch(&config, &submitter, ID, &dispatch)
            .unwrap_err()
            .contains("Codex enrollment marker"));
        fs::write(&marker, b"voff-codex-enrollment-v1\n").unwrap();

        let launcher = fixture.directory.join("launch-codex");
        fs::write(
            &launcher,
            r#"#!/bin/sh
set -eu
if [ "$1" = --check ]; then
    [ "$#" -eq 2 ] && [ "${2##*/}" = "codex-profile.json" ]
    [ ! -f "${0%/*}/login-unavailable" ]
    printf 'voff-codex-profile-v1\n'
    exit
fi
[ "$PWD" = "$1" ]
/bin/cat "$2" > received-profile
shift 2
exec "$@"
"#,
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
        fs::copy(&launcher, fixture.directory.join("voff")).unwrap();

        let pinned = config.control(ID).join("codex-profile.json");
        let unavailable = fixture.directory.join("login-unavailable");
        fs::write(&unavailable, []).unwrap();
        assert!(execution::launch(&config, &submitter, ID, &dispatch)
            .unwrap_err()
            .contains("managed Codex launcher check failed"));
        assert!(!pinned.exists());
        assert_eq!(read_receipt(&config, ID).unwrap()["state"], "staged");
        fs::remove_file(unavailable).unwrap();

        let accepted = execution::launch(&config, &submitter, ID, &dispatch).unwrap();
        assert_eq!(accepted["provider"], "codex");
        assert_eq!(
            accepted["policy_sha256"],
            crate::digest(profile.as_bytes()).unwrap()
        );
        assert!(accepted.get(codex_profile::PINNED.receipt_field).is_none());
        let stored = read_receipt(&config, ID).unwrap();
        assert_eq!(stored["launcher"], json!(launcher));
        fs::write(&pinned, b"{}").unwrap();
        assert_eq!(
            execution::command(&config, ID, &stored).unwrap_err().detail,
            "pinned codex profile failed its integrity check"
        );
        fs::write(&pinned, profile).unwrap();

        let lease = controlled_file(&config.control(ID).join("lease.lock"), false).unwrap();
        lock(&lease, false).unwrap();
        execute_accepted(&config, ID, lease).unwrap();
        let completed = result(&read_receipt(&config, ID).unwrap());
        assert_eq!(completed["exit_code"], 0);
        assert_eq!(completed["invocations"], 1);
        assert_eq!(
            fs::read(config.workspace(ID).join("output")).unwrap(),
            b"codex ran\n"
        );
        assert_eq!(
            fs::read(config.workspace(ID).join("received-profile")).unwrap(),
            profile.as_bytes()
        );
        fs::remove_file(marker).unwrap();
        assert_eq!(
            execution::launch(&config, &submitter, ID, &dispatch).unwrap(),
            completed
        );
    }

    #[test]
    fn historical_claude_receipt_retains_its_dispatch_and_launcher_checks() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        let submitter = access::Submitter {
            name: "fixture-user".into(),
            llm: false,
        };
        let execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "llm", "provider": "claude",
            "argv": ["/bin/true"], "outputs": [],
        });
        let launcher = fixture.directory.join("launch-claude");
        let launcher_bytes = b"#!/bin/sh\n[ \"$#\" = 1 ] && [ \"$1\" = --check ]\n";
        fs::write(&launcher, launcher_bytes).unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
        let token = fixture.directory.join("claude-token");
        fs::write(&token, b"synthetic credential\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();
        let profile = fixture.directory.join("claude-profile.json");
        let old_profile = b"{\"historical\":true}\n";
        fs::write(&profile, old_profile).unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        for field in ["mode", "provider", "argv", "outputs"] {
            receipt[field] = execute[field].clone();
        }
        receipt["launcher"] = json!(launcher);
        receipt["launcher_sha256"] = json!(crate::digest(launcher_bytes).unwrap());
        receipt["policy_sha256"] = json!(crate::digest(old_profile).unwrap());
        receipt["state"] = json!("completed");
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert_eq!(
            execution::launch(&config, &submitter, ID, &execute).unwrap(),
            result(&receipt)
        );
        let mut changed = execute;
        changed["profile"] = json!(include_str!("../scripts/claude-profile.json"));
        assert_eq!(
            execution::launch(&config, &submitter, ID, &changed).unwrap_err(),
            "conflict: snapshot execution profile changed"
        );
        let command = execution::command(&config, ID, &receipt).unwrap();
        let workspace = config.workspace(ID);
        assert_eq!(
            command.get_args().collect::<Vec<_>>(),
            [workspace.as_os_str(), std::ffi::OsStr::new("/bin/true")]
        );
        fs::write(profile, b"{}").unwrap();
        assert_eq!(
            execution::command(&config, ID, &receipt)
                .unwrap_err()
                .detail,
            "configured claude launcher or policy changed after dispatch"
        );
        assert_eq!(read_receipt(&config, ID).unwrap(), receipt);
    }

    #[test]
    fn waiting_for_broker_preflight_keeps_the_registry_available() {
        use std::sync::mpsc;
        use std::time::{Duration, Instant};

        const SIBLING: &str = "12121212121212121212121212121212";
        let fixture = Fixture::new();
        let config = &fixture.config();
        let (header, body) = snapshot_payload(&[("task", b"synthetic input", false)]);
        request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        dispatch(
            config,
            &json!({
                "v": 1, "op": "stage", "id": SIBLING, "topic": "sibling",
                "reason": "synthetic fixture", "input": "alpha\n",
            }),
        )
        .unwrap();

        let launcher = fixture.directory.join("launch-claude");
        fs::write(
            &launcher,
            r#"#!/bin/sh
set -eu
if [ "$1" != --check ]; then
    printf 'launched\n' >> "$1/.launches"
    exit
fi
dir=${0%/*}
: > "$dir/check-ready"
while [ ! -e "$dir/check-release" ]; do /bin/sleep 0.02; done
printf 'voff-claude-profile-v1\n'
"#,
        )
        .unwrap();
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::copy(&launcher, fixture.directory.join("nono")).unwrap();
        let token = fixture.directory.join("claude-token");
        fs::write(&token, b"synthetic credential\n").unwrap();
        fs::set_permissions(&token, fs::Permissions::from_mode(0o640)).unwrap();

        let submitter = access::Submitter {
            name: "fixture-user".into(),
            llm: true,
        };
        let execute = json!({
            "v": 1, "op": "exec-snapshot", "id": ID, "mode": "llm", "provider": "claude",
            "argv": ["/bin/true"], "outputs": [],
            "profile": include_str!("../scripts/claude-profile.json"),
        });
        let ready = fixture.directory.join("check-ready");
        let release = fixture.directory.join("check-release");
        let wait_until_ready = || {
            let deadline = Instant::now() + Duration::from_secs(3);
            while !ready.exists() {
                assert!(Instant::now() < deadline, "broker check did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
        };

        std::thread::scope(|scope| {
            let launch = scope.spawn(|| execution::launch(config, &submitter, ID, &execute));
            wait_until_ready();
            let (sender, receiver) = mpsc::channel();
            scope.spawn(move || {
                let status = dispatch(config, &json!({"v": 1, "op": "status", "id": ID}));
                let sibling = dispatch(config, &json!({"v": 1, "op": "cancel", "id": SIBLING}));
                sender.send((status, sibling)).unwrap();
            });
            let concurrent = receiver.recv_timeout(Duration::from_secs(2));
            fs::write(&release, []).unwrap();
            assert_eq!(launch.join().unwrap().unwrap()["state"], "running");
            let (status, sibling) = concurrent.expect("admission check blocked the registry");
            assert_eq!(status.unwrap()["state"], "staged");
            assert_eq!(sibling.unwrap()["state"], "cancelled");
        });

        fs::remove_file(&ready).unwrap();
        fs::remove_file(&release).unwrap();
        let control = config.control(ID);
        let lease = controlled_file(&control.join("lease.lock"), false).unwrap();
        lock(&lease, false).unwrap();
        std::thread::scope(|scope| {
            let controller = scope.spawn(move || execute_accepted(config, ID, lease));
            wait_until_ready();
            let (sender, receiver) = mpsc::channel();
            scope.spawn(move || {
                let cancel = dispatch(config, &json!({"v": 1, "op": "cancel", "id": ID}));
                sender.send(cancel).unwrap();
            });
            let concurrent = receiver.recv_timeout(Duration::from_secs(2));
            fs::write(&release, []).unwrap();
            controller.join().unwrap().unwrap();
            assert_eq!(
                concurrent
                    .expect("controller check blocked the registry")
                    .unwrap()["state"],
                "cancelling"
            );
        });
        let cancelled = read_receipt(config, ID).unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        assert_eq!(cancelled["invocations"], 0);
        assert!(cancelled["claimed_ms"].is_null());
        assert!(cancelled["started_ms"].is_null());
        assert!(!config.workspace(ID).join(".launches").exists());
    }

    fn watch(config: &Config, after: Option<&Value>) -> Value {
        let mut request = json!({"v": 1, "op": "watch"});
        if let Some(cursor) = after {
            request["after"] = cursor.clone();
        }
        dispatch(config, &request).unwrap()
    }

    fn watch_kinds(page: &Value) -> Vec<&str> {
        page["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["kind"].as_str().unwrap())
            .collect()
    }

    #[test]
    fn dead_prelaunch_status_and_watch_replay_keep_the_same_safe_reason() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let staged = watch(&config, None);
        let cursor = &staged["next_cursor"];

        let control = config.control(ID);
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();
        let mut running = read_receipt(&config, ID).unwrap();
        running["state"] = json!("running");
        running["accepted_ms"] = json!(millis());
        not_started::admit(&mut running);
        registry(&config).unwrap().publish(ID, &running).unwrap();
        let active = status::report(&config, None);
        assert!(active.contains("Active jobs (1)"), "{active}");
        drop(lease);

        let pending = status::report(&config, None);
        assert!(pending.contains("Inactive jobs (1)"), "{pending}");
        assert!(
            pending.contains("not_started (receipt update pending)"),
            "{pending}"
        );
        assert_eq!(read_receipt(&config, ID).unwrap()["state"], "running");

        let request = json!({"v":1,"op":"status","id":ID});
        let confirmed = dispatch(&config, &request).unwrap();
        assert_eq!(confirmed["state"], "not_started");
        assert_eq!(confirmed["activity"]["live"], false);
        let mut private = read_receipt(&config, ID).unwrap();
        private["diagnostic"] = json!("synthetic-private path and token");
        write_receipt(&control, &private).unwrap();

        let status = dispatch(&config, &request).unwrap();
        let list = dispatch(&config, &json!({"v":1,"op":"list"})).unwrap();
        let replay = watch(&config, Some(cursor));
        assert_eq!(watch_kinds(&replay), ["running", "not_started"]);
        let terminal = &replay["events"][1];
        for view in [&status, &list["jobs"][0], terminal] {
            assert_eq!(view["state"], "not_started");
            assert_eq!(view["not_started_reason"], "controller_lease_lost");
            assert_eq!(view["finished_ms"], confirmed["finished_ms"]);
            assert_eq!(view.get("exit_code"), Some(&Value::Null));
            assert_eq!(view.get("signal"), Some(&Value::Null));
            assert_eq!(
                view["diagnostic"],
                NotStarted::ControllerLeaseLost.description()
            );
            assert!(!view.to_string().contains("synthetic-private"));
            assert!(view.get(not_started::STAGE).is_none());
        }
        assert_eq!(watch(&config, Some(cursor)), replay);
        let terminal_cursor = &terminal["event_id"];
        assert_eq!(&replay["next_cursor"], terminal_cursor);
        let empty = watch(&config, Some(terminal_cursor));
        assert!(watch_kinds(&empty).is_empty());
        assert_eq!(&empty["next_cursor"], terminal_cursor);
        let administrative = status::report(&config, None);
        assert!(
            administrative.contains("Inactive jobs (1)"),
            "{administrative}"
        );
        assert!(administrative.contains(NotStarted::ControllerLeaseLost.description()));
        assert!(!administrative.contains("synthetic-private"));

        let mut malformed = read_receipt(&config, ID).unwrap();
        malformed[not_started::FIELD] = json!("synthetic-private reason");
        write_receipt(&control, &malformed).unwrap();
        let invalid_status = dispatch(&config, &request).unwrap();
        let after = watch(&config, Some(terminal_cursor));
        assert_eq!(watch_kinds(&after), ["baseline"]);
        for view in [&invalid_status, &after["events"][0]] {
            assert_eq!(view["state"], "uncertain");
            assert!(view.get(not_started::FIELD).is_none());
            assert_eq!(view["uncertainty_reason"], "unrecorded");
            assert!(!view.to_string().contains("synthetic-private"));
        }
        let replay_after = watch(&config, Some(cursor));
        assert_eq!(&replay_after["events"][1], terminal);
        let administrative = status::report(&config, None);
        assert!(
            administrative.contains("Uncertain jobs (1)"),
            "{administrative}"
        );
        assert!(!administrative.contains("synthetic-private"));
    }

    #[test]
    fn status_watch_and_admin_show_only_safe_uncertainty_for_a_legacy_receipt() {
        const PRIVATE_DETAIL: &str = "synthetic-private-path\nsynthetic-private-token";
        let fixture = Fixture::new();
        let config = fixture.stage();
        let mut old = read_receipt(&config, ID).unwrap();
        old["state"] = json!("uncertain");
        old["exit_code"] = json!(0);
        old["diagnostic"] = json!(format!(
            "isolation fixture verification failed: {PRIVATE_DETAIL}"
        ));
        write_receipt(&config.control(ID), &old).unwrap();

        let query = |op| dispatch(&config, &json!({"v": 1, "op": op, "id": ID})).unwrap();
        let status = query("status");
        let list = query("list");
        let page = watch(&config, None);
        let terminal = page["events"].as_array().unwrap().last().unwrap();
        let reason = Uncertainty::IsolationVerificationFailed;
        for view in [&status, &list["jobs"][0], terminal] {
            assert_eq!(view["state"], "uncertain");
            assert_eq!(view[uncertainty::FIELD], json!(reason));
            assert_eq!(view["diagnostic"], reason.description());
            assert_eq!(view.get("exit_code"), Some(&Value::Null));
            assert_eq!(view.get("signal"), Some(&Value::Null));
            assert!(!view.to_string().contains("synthetic-private"));
        }
        assert_eq!(watch(&config, None), page);
        let administrative = status::report(&config, None);
        assert!(
            administrative.contains(reason.description()),
            "{administrative}"
        );
        assert!(!administrative.contains("synthetic-private"));
        let stored = read_receipt(&config, ID).unwrap();
        assert_eq!(stored["diagnostic"], old["diagnostic"]);
        assert_eq!(stored["exit_code"], 0);
    }

    #[test]
    fn watch_resumes_a_serialized_0_1_36_uncertain_event_and_appends_new_events() {
        // Captured from f48541b with its original receipt writer and watch handler.
        // Its uncertain transition retained the launcher's successful exit code.
        let legacy: Value =
            serde_json::from_str(include_str!("../tests/fixtures/watch-history-0.1.36.json"))
                .unwrap();
        let fixture = Fixture::new();
        let mut config = fixture.config();
        config.account = legacy["receipt"]["account"].as_str().unwrap().into();
        let streams = config.root.join("event-streams");
        private_dir(&streams, true).unwrap();
        publish_json(
            &streams,
            legacy["stream_file"].as_str().unwrap(),
            "fixture.new",
            &legacy["stream_state"],
        )
        .unwrap();
        let control = config.control(ID);
        private_dir(&control, true).unwrap();
        write_receipt(&control, &legacy["receipt"]).unwrap();

        let staged_cursor = &legacy["staged_cursor"];
        let terminal_cursor = &legacy["terminal_cursor"];
        let page = watch(&config, Some(staged_cursor));
        assert_eq!(watch_kinds(&page), ["running", "uncertain"]);
        let terminal = &page["events"][1];
        assert_eq!(terminal["event_id"], legacy["uncertain_event_id"]);
        assert_eq!(terminal.get("exit_code"), Some(&Value::Null));
        assert_eq!(terminal.get("signal"), Some(&Value::Null));
        assert_eq!(terminal["uncertainty_reason"], "isolation_marker_replaced");
        assert_eq!(&page["next_cursor"], terminal_cursor);
        assert!(watch_kinds(&watch(&config, Some(terminal_cursor))).is_empty());
        assert_eq!(read_receipt(&config, ID).unwrap(), legacy["receipt"]);

        dispatch(
            &config,
            &json!({
                "v": 1, "op": "stage", "id": TOKEN, "topic": "after upgrade",
                "reason": "synthetic job", "input": "alpha\n",
            }),
        )
        .unwrap();
        let resumed = watch(&config, Some(terminal_cursor));
        assert_eq!(watch_kinds(&resumed), ["staged"]);
        assert_eq!(resumed["events"][0]["job_id"], TOKEN);
        assert_ne!(&resumed["next_cursor"], terminal_cursor);
        let replay = watch(&config, Some(staged_cursor));
        assert_eq!(watch_kinds(&replay), ["running", "uncertain", "staged"]);
        assert_eq!(&replay["events"][1], terminal);
    }

    #[test]
    fn watch_keeps_transitions_when_stale_receipt_values_are_republished() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let staged = watch(&config, None);
        let cursor = &staged["next_cursor"];
        assert_eq!(watch_kinds(&staged), ["staged"]);
        let mut stale = read_receipt(&config, ID).unwrap();
        {
            let registry = registry(&config).unwrap();
            let mut running = stale.clone();
            running["state"] = json!("running");
            registry.publish(ID, &running).unwrap();
            stale["state"] = json!("completed");
            stale["exit_code"] = json!(9);
            registry.publish(ID, &stale).unwrap();
        }
        fs::write(
            config.workspace(ID).join("artifact.txt"),
            "fixture output\n",
        )
        .unwrap();
        let request = json!({"v": 1, "op": "collect", "id": ID});
        let first = dispatch(&config, &request).unwrap();
        let second = dispatch(&fixture.config(), &request).unwrap();
        assert_eq!(first, second);
        assert!(first.get(events::HISTORY).is_none());
        let page = watch(&fixture.config(), Some(cursor));
        assert_eq!(watch_kinds(&page), ["running", "completed", "collected"]);
        let records = page["events"].as_array().unwrap();
        assert_eq!(records[1]["exit_code"], 9);
        assert_eq!(records[1]["collected"], false);
        assert_eq!(records[2]["state"], "completed");
        assert_eq!(records[2]["collected"], true);
        assert!(records[2].get("artifact").is_none());
        assert_eq!(records[2]["reason"], "test");
        assert_eq!(watch(&fixture.config(), Some(cursor)), page);
        let empty = watch(&config, Some(&page["next_cursor"]));
        assert!(watch_kinds(&empty).is_empty());
        assert_eq!(empty["next_cursor"], page["next_cursor"]);
        assert_eq!(empty["has_more"], false);
    }

    #[test]
    fn watch_seeds_legacy_receipts_and_waits_for_an_older_live_controller() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let control = config.control(ID);
        private_dir(&control, true).unwrap();
        let mut old = json!({
            "id": ID, "worker": config.worker, "account": config.account,
            "submitter": "fixture-user", "state": "running", "started_ms": 4,
            "token": TOKEN,
        });
        write_receipt(&control, &old).unwrap();
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();
        let original = watch(&config, None);
        assert!(watch_kinds(&original).is_empty());
        assert!(read_receipt(&config, ID)
            .unwrap()
            .get(events::HISTORY)
            .is_none());

        old["state"] = json!("completed");
        old["signal"] = json!(15);
        write_receipt(&control, &old).unwrap();
        drop(lease);
        let page = watch(&fixture.config(), Some(&original["next_cursor"]));
        assert_eq!(watch_kinds(&page), ["baseline"]);
        assert_eq!(page["events"][0]["state"], "completed");
        assert_eq!(page["events"][0]["signal"], 15);
        assert_eq!(page["events"][0]["topic"], Value::Null);
        assert!(page["events"][0].get("token").is_none());
        assert_eq!(watch(&fixture.config(), None), page);

        let control = config.control(TOKEN);
        private_dir(&control, true).unwrap();
        old["id"] = json!(TOKEN);
        old["state"] = json!("running");
        old["signal"] = Value::Null;
        write_receipt(&control, &old).unwrap();
        let lost = watch(&config, Some(&page["next_cursor"]));
        assert_eq!(watch_kinds(&lost), ["baseline", "uncertain"]);
        assert_eq!(read_receipt(&config, TOKEN).unwrap()["state"], "uncertain");
        assert_eq!(watch(&config, Some(&page["next_cursor"])), lost);
    }

    #[test]
    fn watch_pages_concurrent_receipts_and_rejects_unrelated_cursors() {
        let fixture = Fixture::new();
        let primary = fixture.config();
        let mut other = fixture.config();
        other.configured_submitter = Some("other-user".into());
        let empty = watch(&primary, None);
        let empty_other = watch(&other, None);
        assert_ne!(empty["next_cursor"], empty_other["next_cursor"]);
        stage(
            &other,
            "other-user",
            TOKEN,
            &json!({
                "topic": "other user's sample", "reason": "private", "input": "beta\n"
            }),
        )
        .unwrap();
        let total = crate::watch::MAX_EVENTS_PER_PAGE + 5;
        std::thread::scope(|scope| {
            for jobs in [(0..total).step_by(2), (1..total).step_by(2)] {
                let config = &primary;
                scope.spawn(move || {
                    for index in jobs {
                        stage(
                            config,
                            "fixture-user",
                            &format!("{index:032x}"),
                            &json!({
                                "topic": "private sample", "reason": "sample", "input": "alpha\n"
                            }),
                        )
                        .unwrap();
                    }
                });
            }
        });
        let first = watch(&primary, Some(&empty["next_cursor"]));
        let second = watch(&fixture.config(), Some(&first["next_cursor"]));
        assert_eq!(first["has_more"], true);
        assert_eq!(second["has_more"], false);
        assert_eq!(watch_kinds(&first).len(), crate::watch::MAX_EVENTS_PER_PAGE);
        assert_eq!(watch_kinds(&second).len(), 5);
        let mut ids = std::collections::HashSet::new();
        for page in [&first, &second] {
            let events = page["events"].as_array().unwrap();
            assert_eq!(events.last().unwrap()["event_id"], page["next_cursor"]);
            for event in events {
                assert!(ids.insert(event["job_id"].as_str().unwrap()));
            }
        }
        assert_eq!(ids.len(), total);
        let other_jobs = watch(&other, Some(&empty_other["next_cursor"]));
        assert_eq!(watch_kinds(&other_jobs), ["staged"]);
        assert_eq!(other_jobs["events"][0]["job_id"], TOKEN);
        assert!(!ids.contains(TOKEN));
        let independent = Fixture::new();
        for (config, cursor) in [
            (&other, first["next_cursor"].clone()),
            (&independent.config(), empty["next_cursor"].clone()),
            (&primary, json!("bad cursor")),
            (&primary, Value::Null),
            (&primary, json!("f".repeat(64))),
        ] {
            let request =
                json!({"v": 1, "op": "watch", "after": cursor, "submitter": "fixture-user"});
            assert!(dispatch(config, &request)
                .unwrap_err()
                .contains("invalid watch cursor"));
        }
    }

    #[test]
    fn watch_rejects_missing_or_corrupt_sequence_state_with_retained_events() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let original = watch(&config, None);
        let stream = fs::read_dir(config.root.join("event-streams"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let sequence = fs::read(&stream).unwrap();
        let mut changed: Value = serde_json::from_slice(&sequence).unwrap();
        changed["sequence"] = json!(0);
        fs::write(&stream, changed.to_string()).unwrap();
        let request = json!({"v": 1, "op": "watch"});
        assert!(dispatch(&config, &request)
            .unwrap_err()
            .contains("integrity check"));
        fs::remove_file(&stream).unwrap();
        assert!(dispatch(&config, &request).unwrap_err().contains("missing"));
        assert!(!stream.exists());
        output_log(&stream).unwrap().write_all(&sequence).unwrap();
        assert_eq!(watch(&fixture.config(), None), original);
    }

    #[test]
    fn existing_snapshot_with_an_optional_requester_remains_inspectable_and_discardable() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("fixture", b"payload", false)]);
        let frame = snapshot_frame(&header, &body);
        request(&fixture.policy, frame.as_slice()).unwrap();
        let control = config.control(ID);
        update_snapshot_reservation(&control, |reservation| {
            reservation["binding"]["requested_by"] = Value::Null;
        });
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["requested_by"] = Value::Null;
        write_receipt(&control, &receipt).unwrap();
        let status = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        assert_eq!(status["state"], "staged");
        assert!(status["requested_by"].is_null());
        snapshot::verify_workspace(&config, "fixture-user", ID, None).unwrap();
        let cleaned = dispatch(&config, &json!({"v":1,"op":"discard-snapshot","id":ID})).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert!(cleaned["requested_by"].is_null());
    }

    fn update_snapshot_reservation(control: &Path, change: impl FnOnce(&mut Value)) {
        let path = control.join("snapshot-reservation.json");
        let mut reservation = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        change(&mut reservation);
        fs::write(path, serde_json::to_vec(&reservation).unwrap()).unwrap();
    }

    #[test]
    fn snapshot_stream_publishes_a_verified_owner_receipt_and_replays() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[
            ("artifact.txt", b"not a lifecycle result", false),
            ("src/run", b"binary\0data", true),
        ]);
        let frame = snapshot_frame(&header, &body);
        let receipt = request(&fixture.policy, frame.as_slice()).unwrap();
        let workspace = config.workspace(ID);
        assert_eq!(receipt["kind"], "snapshot");
        assert_eq!(receipt["state"], "staged");
        assert_eq!(receipt["submitter"], "fixture-user");
        assert_eq!(receipt["requested_by"], "operator");
        assert_eq!(receipt["manifest_sha256"], header["manifest_sha256"]);
        assert_eq!(receipt["file_count"], 2);
        assert_eq!(receipt["snapshot_bytes"], 33);
        assert_eq!(
            fs::read(workspace.join("src/run")).unwrap(),
            b"binary\0data"
        );
        for (path, mode) in [("src/run", 0o700), ("src", 0o700), ("artifact.txt", 0o600)] {
            assert_eq!(
                fs::metadata(workspace.join(path)).unwrap().mode() & 0o777,
                mode
            );
        }
        assert_eq!(request(&fixture.policy, frame.as_slice()).unwrap(), receipt);
        let list = dispatch(&config, &json!({"v":1,"op":"list"})).unwrap();
        let status = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        for mut view in [list["jobs"][0].clone(), status] {
            let mut activity = view.as_object_mut().unwrap().remove("activity").unwrap();
            assert!(activity
                .as_object_mut()
                .unwrap()
                .remove("observed_ms")
                .unwrap()
                .is_u64());
            assert_eq!(
                activity,
                json!({
                    "elapsed_ms": null, "stdout_bytes": null, "stderr_bytes": null,
                    "last_output_ms": null, "live": false,
                })
            );
            assert_eq!(view, receipt);
        }
        for op in ["launch", "collect", "clean", "release", "stage"] {
            assert!(
                dispatch(
                    &config,
                    &json!({
                        "v":1,"op":op,"id":ID,"token":TOKEN,"target":"artifact",
                        "primary":TOKEN,"input":"alpha\n","topic":"fixture","reason":"test",
                    })
                )
                .is_err(),
                "{op} accepted for a snapshot"
            );
        }
        let mut modified = body.clone();
        *modified.last_mut().unwrap() = 0;
        let damaged_frame = snapshot_frame(&header, &modified);
        assert!(request(&fixture.policy, damaged_frame.as_slice())
            .unwrap_err()
            .contains("file SHA-256"));
        let mut conflict = header.clone();
        conflict["reason"] = json!("changed");
        assert!(
            request(&fixture.policy, snapshot_frame(&conflict, &body).as_slice())
                .unwrap_err()
                .starts_with("conflict:")
        );
        update_snapshot_reservation(&config.control(ID), |reservation| {
            reservation["discard_ms"] = json!(123);
        });
        let status = json!({"v":1,"op":"status","id":ID});
        assert_eq!(dispatch(&config, &status).unwrap()["state"], "cleaning");
        assert!(workspace.exists());
        let discard = json!({"v":1,"op":"discard-snapshot","id":ID});
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["cleaned_ms"], 123);
        assert_eq!(cleaned["snapshot_bytes"], receipt["snapshot_bytes"]);
        assert!(!workspace.exists());
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        assert!(request(&fixture.policy, frame.as_slice())
            .unwrap_err()
            .contains("discarded"));
    }

    #[test]
    fn interrupted_snapshot_is_private_and_only_its_owner_can_resume_or_discard() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let id = ID;
        let (header, body) = snapshot_payload(&[("part/data", b"known content", false)]);
        let short = &body[..body.len() - 1];
        assert!(request(&fixture.policy, snapshot_frame(&header, short).as_slice()).is_err());
        assert!(!config.workspace(id).exists());
        assert!(!config.control(id).join("receipt.json").exists());
        let status = json!({"v":1,"op":"status","id":id});
        let mut provisional = dispatch(&config, &status).unwrap();
        assert_eq!(provisional["state"], "stage_interrupted");
        assert_eq!(provisional["manifest_sha256"], header["manifest_sha256"]);
        assert!(provisional["file_count"].is_null());
        assert!(provisional["snapshot_bytes"].is_null());
        let list = json!({"v":1,"op":"list"});
        let mut jobs = dispatch(&config, &list).unwrap()["jobs"].clone();
        for view in [&mut provisional, &mut jobs[0]] {
            assert_eq!(view["activity"]["live"], false);
            assert!(view["activity"]
                .as_object_mut()
                .unwrap()
                .remove("observed_ms")
                .unwrap()
                .is_u64());
        }
        assert_eq!(jobs, json!([provisional]));

        let mut other = fixture.config();
        other.configured_submitter = Some("other".into());
        assert!(dispatch(&other, &status).is_err());
        assert_eq!(dispatch(&other, &list).unwrap()["jobs"], json!([]));
        assert!(snapshot::stage(&other, "other", &header, body.as_slice()).is_err());
        let discard = json!({"v":1,"op":"discard-snapshot","id":id});
        assert!(dispatch(&other, &discard).is_err());
        assert!(dispatch(
            &config,
            &json!({
                "v":1,"op":"stage","id":id,"topic":"sample","reason":"test","input":"alpha\n",
            })
        )
        .unwrap_err()
        .starts_with("conflict:"));

        let mut with_trailing = body.clone();
        with_trailing.push(b'x');
        assert!(request(
            &fixture.policy,
            snapshot_frame(&header, &with_trailing).as_slice()
        )
        .unwrap_err()
        .contains("unexpected bytes"));
        assert!(!config.workspace(id).exists());
        let retry = request(&fixture.policy, snapshot_frame(&header, &body).as_slice()).unwrap();
        assert_eq!(retry["state"], "staged");

        let mut interrupted = header.clone();
        interrupted["id"] = json!(TOKEN);
        assert!(request(
            &fixture.policy,
            snapshot_frame(&interrupted, short).as_slice()
        )
        .is_err());
        let partial_control = config.control(TOKEN);
        let promoted = config.workspace(TOKEN);
        private_dir(&promoted, true).unwrap();
        fs::write(
            promoted.join("verified-before-publication"),
            "recovery fixture",
        )
        .unwrap();
        let retry = snapshot_frame(&interrupted, &body);
        assert!(request(&fixture.policy, retry.as_slice())
            .unwrap_err()
            .contains("does not belong to the snapshot promotion"));
        assert!(promoted.join("verified-before-publication").exists());
        let metadata = fs::metadata(&promoted).unwrap();
        update_snapshot_reservation(&partial_control, |reservation| {
            reservation["promotion"] = json!({"device": metadata.dev(), "inode": metadata.ino()});
        });
        let incoming = partial_control.join("snapshot-incoming");
        std::os::unix::fs::symlink(&fixture.directory, &incoming).unwrap();
        let discard = json!({"v":1,"op":"discard-snapshot","id":TOKEN});
        assert!(dispatch(&config, &discard).is_err());
        let status = json!({"v":1,"op":"status","id":TOKEN});
        assert_eq!(dispatch(&config, &status).unwrap()["state"], "cleaning");
        assert!(
            snapshot::stage(&config, "fixture-user", &interrupted, body.as_slice())
                .unwrap_err()
                .contains("discarded")
        );
        fs::remove_file(&incoming).unwrap();
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert!(cleaned["file_count"].is_null());
        assert!(cleaned["snapshot_bytes"].is_null());
        assert!(!promoted.exists());
        assert!(!partial_control.join("snapshot-incoming").exists());
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
    }

    #[test]
    fn snapshot_rejects_manifest_hash_paths_and_preexisting_workspace() {
        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("ok", b"contents", false)]);
        let mut missing_requester = header.clone();
        for invalid in [Some(Value::Null), None] {
            if let Some(value) = invalid {
                missing_requester["requested_by"] = value;
            } else {
                missing_requester
                    .as_object_mut()
                    .unwrap()
                    .remove("requested_by");
            }
            let frame = snapshot_frame(&missing_requester, &body);
            assert!(request(&fixture.policy, frame.as_slice())
                .unwrap_err()
                .contains("requested_by"));
            assert!(!config.control(ID).exists());
        }
        let outside = fixture.directory.join("outside");
        private_dir(&outside, true).unwrap();
        fs::write(outside.join("sentinel"), "private").unwrap();
        std::os::unix::fs::symlink(&outside, config.workspace(ID)).unwrap();
        let attempt = request(&fixture.policy, snapshot_frame(&header, &body).as_slice());
        assert!(attempt.unwrap_err().contains("unverified state"));
        assert_eq!(
            fs::read_to_string(outside.join("sentinel")).unwrap(),
            "private"
        );
        fs::remove_file(config.workspace(ID)).unwrap();

        let mut damaged = body.clone();
        damaged[0] = b'!';
        assert!(request(
            &fixture.policy,
            snapshot_frame(&header, &damaged).as_slice()
        )
        .unwrap_err()
        .contains("manifest SHA-256"));
        let (mut bad_path, bad_body) = snapshot_payload(&[("../escape", b"contents", false)]);
        bad_path["id"] = json!(TOKEN);
        assert!(request(
            &fixture.policy,
            snapshot_frame(&bad_path, &bad_body).as_slice()
        )
        .is_err());
        assert!(!config.workspace(TOKEN).exists());
        assert!(!fixture.directory.join("escape").exists());
    }

    #[test]
    fn snapshot_rejects_distinct_directory_spellings_that_alias_on_the_volume() {
        let fixture = Fixture::new();
        let decomposed = "e\u{301}";
        let composed = "é";
        fs::create_dir(fixture.directory.join(decomposed)).unwrap();
        if !fixture.directory.join(composed).exists() {
            return;
        }
        let (header, body) = snapshot_payload(&[
            (&format!("{decomposed}/first"), b"one", false),
            (&format!("{composed}/second"), b"two", false),
        ]);
        let config = fixture.config();
        assert!(
            request(&fixture.policy, snapshot_frame(&header, &body).as_slice())
                .unwrap_err()
                .contains("cannot create snapshot parent")
        );
        assert!(!config.workspace(ID).exists());
        assert!(!config.control(ID).join("receipt.json").exists());
    }

    #[test]
    fn snapshot_transfer_serializes_its_id_without_locking_other_jobs() {
        use std::sync::mpsc;
        use std::time::Duration;

        struct PausedRead {
            header: io::Cursor<Vec<u8>>,
            body: io::Cursor<Vec<u8>>,
            pause: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
        }

        impl Read for PausedRead {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                let from_header = self.header.read(output)?;
                if from_header != 0 {
                    return Ok(from_header);
                }
                if let Some((ready, continue_with_body)) = self.pause.take() {
                    ready.send(()).unwrap();
                    continue_with_body.recv().unwrap();
                }
                self.body.read(output)
            }
        }

        let fixture = Fixture::new();
        let config = fixture.config();
        let (header, body) = snapshot_payload(&[("fixture", b"bytes", false)]);
        let (ready, paused) = mpsc::channel();
        let (resume, continue_with_body) = mpsc::channel();
        let policy = fixture.policy.clone();
        let uploader = std::thread::spawn(move || {
            request(
                &policy,
                PausedRead {
                    header: io::Cursor::new(snapshot_frame(&header, &[])),
                    body: io::Cursor::new(body),
                    pause: Some((ready, continue_with_body)),
                },
            )
        });
        paused.recv_timeout(Duration::from_secs(5)).unwrap();
        let global = controlled_file(&config.root.join("registry.lock"), true).unwrap();
        lock(&global, true).unwrap();
        drop(global);
        let mut legacy = json!({
            "v":1,"op":"stage","id":ID,"topic":"other","reason":"test","input":"alpha\n",
        });
        assert!(dispatch(&config, &legacy)
            .unwrap_err()
            .starts_with("conflict:"));
        let discard = json!({"v":1,"op":"discard-snapshot","id":ID});
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .starts_with("conflict:"));
        let staging = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        assert_eq!(staging["state"], "staging");
        assert!(staging["snapshot_bytes"].is_null());
        legacy["id"] = json!(TOKEN);
        assert_eq!(dispatch(&config, &legacy).unwrap()["state"], "staged");
        assert!(!config.control(ID).join("receipt.json").exists());
        resume.send(()).unwrap();
        assert_eq!(uploader.join().unwrap().unwrap()["state"], "staged");
    }

    #[test]
    fn local_status_reports_fresh_state_without_creating_layout() {
        let fixture = Fixture::new();
        let state = fixture.directory.join("state");
        private_dir(&state, true).unwrap();
        let config = Config::load_layout(&fixture.policy, false).unwrap();
        let output = status::report(&config, None);
        assert!(output.contains("Worker \"fixture-worker\""), "{output}");
        assert!(output.contains("Control (0)\n  Workspace (0)"), "{output}");
        for heading in ["Active jobs (0)", "Inactive jobs (0)", "Uncertain jobs (0)"] {
            assert!(output.contains(heading), "{output}");
        }
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    }

    #[test]
    fn local_status_lists_all_submitters_and_checks_leases_without_publishing() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let running = ID;
        let stale = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let cleaned = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        for (id, submitter) in [(stale, "second"), (cleaned, "third")] {
            stage(&config, submitter, id, &json!({
                "topic":"another \"sample\"", "reason":"synthetic job", "requested_by":"operator", "input":"alpha\n"
            })).unwrap();
        }
        fs::remove_file(config.root.join("registry.lock")).unwrap();
        let mut active = read_receipt(&config, running).unwrap();
        active["state"] = json!("running");
        write_receipt(&config.control(running), &active).unwrap();
        let lease = controlled_file(&config.control(running).join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();

        let mut uncertain = read_receipt(&config, stale).unwrap();
        uncertain["state"] = json!("running");
        write_receipt(&config.control(stale), &uncertain).unwrap();
        let shared_probe =
            controlled_file(&config.control(stale).join("lease.lock"), true).unwrap();
        flock(&shared_probe, libc::LOCK_SH | libc::LOCK_NB).unwrap();
        let receipt_path = config.control(stale).join("receipt.json");
        let receipt_before = fs::read(&receipt_path).unwrap();

        let mut inactive = read_receipt(&config, cleaned).unwrap();
        inactive["state"] = json!("cleaned");
        write_receipt(&config.control(cleaned), &inactive).unwrap();
        remove_workspace(&config.workspace(cleaned)).unwrap();

        let orphan = "cccccccccccccccccccccccccccccccc";
        private_dir(&config.control(orphan), true).unwrap();
        let unmatched_file = config.root.join("control").join("unexpected\npath");
        fs::write(&unmatched_file, b"outside the registry").unwrap();
        let orphan_workspace = config.workspace(orphan);
        private_dir(&orphan_workspace, true).unwrap();
        fs::write(orphan_workspace.join("orphan"), vec![1; 128 * 1024]).unwrap();
        let outside = fixture.directory.join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("outside"), vec![1; 1024 * 1024]).unwrap();
        std::os::unix::fs::symlink(&outside, config.workspace(running).join("outside-link"))
            .unwrap();
        let install = fixture.directory.join("install");
        fs::create_dir(&install).unwrap();

        let output = status::report(&config, Some(&install));
        let active_group = output.split_once("Active jobs (1)").unwrap().1;
        let (active_group, rest) = active_group.split_once("Inactive jobs (1)").unwrap();
        let (inactive_group, uncertain_group) = rest.split_once("Uncertain jobs (1)").unwrap();
        assert!(
            active_group.contains(running) && active_group.contains("fixture-user"),
            "{output}"
        );
        assert!(
            inactive_group.contains(cleaned) && inactive_group.contains("workspace absent"),
            "{output}"
        );
        assert!(
            uncertain_group.contains(stale) && uncertain_group.contains("no live lease"),
            "{output}"
        );
        assert!(
            uncertain_group.contains("Submitter \"second\"")
                && uncertain_group.contains("Requested by \"operator\""),
            "{output}"
        );
        assert!(
            uncertain_group.contains("Topic \"another \\\"sample\\\"\"")
                && uncertain_group.contains("Reason \"synthetic job\""),
            "{output}"
        );
        assert!(
            output.contains("Unmatched or unverified entries\n  Control (2)"),
            "{output}"
        );
        assert!(output.contains(&format!("{unmatched_file:?}")), "{output}");
        let orphan_kib: u64 = output
            .lines()
            .find_map(|line| {
                line.trim_start()
                    .strip_prefix(&format!("{orphan_workspace:?}: "))
            })
            .unwrap()
            .split_once(" KiB allocated")
            .unwrap()
            .0
            .parse()
            .unwrap();
        assert!(orphan_kib >= 128, "{output}");
        assert!(output.contains("Worker installation at "), "{output}");
        let usage: u64 = output
            .lines()
            .find(|line| line.starts_with("Job state at "))
            .unwrap()
            .split_once(": ")
            .unwrap()
            .1
            .split_once(' ')
            .unwrap()
            .0
            .parse()
            .unwrap();
        assert!((128..1024).contains(&usage), "{output}");
        assert_eq!(fs::read(receipt_path).unwrap(), receipt_before);
        assert!(!config.root.join("registry.lock").exists());
    }

    #[test]
    fn local_status_marks_malformed_receipts_and_job_symlinks_unverified() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let receipt_path = config.control(ID).join("receipt.json");
        let receipt = fs::read(&receipt_path).unwrap();
        fs::write(&receipt_path, b"{}").unwrap();
        let invalid = status::report(&config, None);
        assert!(invalid.contains("Inactive jobs (0)"), "{invalid}");
        assert!(
            invalid.contains(&format!("{:?}", config.control(ID))),
            "{invalid}"
        );
        assert!(invalid.contains("job is unavailable"), "{invalid}");
        fs::write(&receipt_path, receipt).unwrap();
        let workspace = config.workspace(ID);
        remove_workspace(&workspace).unwrap();
        std::os::unix::fs::symlink(&fixture.directory, &workspace).unwrap();
        let linked = status::report(&config, None);
        assert!(linked.contains("Inactive jobs (1)"), "{linked}");
        assert!(
            linked.contains("workspace unavailable (unsafe private directory"),
            "{linked}"
        );

        let workspace_root = config.root.join("workspaces");
        fs::rename(&workspace_root, fixture.directory.join("old-workspaces")).unwrap();
        std::os::unix::fs::symlink(&fixture.directory, &workspace_root).unwrap();
        let unsafe_root = status::report(&config, None);
        assert!(unsafe_root.contains("Inactive jobs (1)"), "{unsafe_root}");
        assert!(
            unsafe_root.contains(&format!("Job state at {:?}: unavailable", config.root)),
            "{unsafe_root}"
        );
        assert!(
            unsafe_root.contains("Workspace entries unavailable"),
            "{unsafe_root}"
        );
    }

    fn accept_runtime_fixture(
        fixture: &Fixture,
        script: &str,
        timeout_seconds: u64,
        timing_sensitive: bool,
    ) -> (Config, File) {
        let config = fixture.stage();
        fs::write(&config.launcher, script).unwrap();
        let control = config.control(ID);
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, false).unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["state"] = json!("running");
        receipt["launcher"] = json!(config.launcher);
        receipt[cancel::CONTROLLER_CAPABILITY] = json!(true);
        receipt[crate::job_deadline::FIELD] = json!(timeout_seconds);
        if timing_sensitive {
            receipt[crate::job_timing::FIELD] = json!(true);
            timing::admit(&mut receipt);
        }
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        (config, lease)
    }

    fn accept_timing_fixture(config: &Config, id: &str, owner: &str, marked: bool) -> File {
        stage(
            config,
            owner,
            id,
            &json!({"topic":"sample timing","reason":"fixture","input":"alpha\n"}),
        )
        .unwrap();
        let lease = controlled_file(&config.control(id).join("lease.lock"), true).unwrap();
        lock(&lease, false).unwrap();
        let mut receipt = read_receipt(config, id).unwrap();
        receipt["state"] = json!("running");
        receipt["launcher"] = json!(config.launcher);
        receipt["accepted_ms"] = json!(millis());
        receipt[cancel::CONTROLLER_CAPABILITY] = json!(true);
        receipt[crate::job_deadline::FIELD] = json!(5);
        if marked {
            receipt[crate::job_timing::FIELD] = json!(true);
        }
        timing::admit(&mut receipt);
        registry(config).unwrap().publish(id, &receipt).unwrap();
        lease
    }

    #[test]
    fn marked_jobs_observe_unmarked_launches_and_keep_receipts_private() {
        use std::time::{Duration, Instant};

        const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const LAST: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const HISTORY: &str = "cccccccccccccccccccccccccccccccc";
        const LATER: &str = "dddddddddddddddddddddddddddddddd";
        const OWNER: &str = "fixture-user";
        const PEER_OWNER: &str = "private-peer-owner";

        let fixture = Fixture::new();
        let config = fixture.config();
        fs::write(
            &config.launcher,
            "#!/bin/sh\n: > began\nif [ -f block ]; then until [ -f release ]; do /bin/sleep .02; done; fi\n",
        ).unwrap();
        stage(
            &config,
            PEER_OWNER,
            HISTORY,
            &json!({"topic":"historical","reason":"fixture","input":"beta\n"}),
        )
        .unwrap();
        let mut old = read_receipt(&config, HISTORY).unwrap();
        old["state"] = json!("cleaned");
        write_receipt(&config.control(HISTORY), &old).unwrap();

        let marked = accept_timing_fixture(&config, ID, OWNER, true);
        let peer = accept_timing_fixture(&config, PEER, PEER_OWNER, false);
        let later = accept_timing_fixture(&config, LATER, PEER_OWNER, false);
        let last = accept_timing_fixture(&config, LAST, OWNER, true);
        for id in [ID, PEER] {
            fs::write(config.workspace(id).join("block"), []).unwrap();
        }
        let await_start = |id| {
            let until = Instant::now() + Duration::from_secs(3);
            while !config.workspace(id).join("began").exists() {
                assert!(Instant::now() < until, "fixture did not start");
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        std::thread::scope(|scope| {
            let peer_run = scope.spawn(|| execute_accepted(&config, PEER, peer));
            await_start(PEER);
            let first_run = scope.spawn(|| execute_accepted(&config, ID, marked));
            await_start(ID);
            // A retained receipt from a now-disjoint job still proves that
            // an unmarked peer started during the first measured job.
            fs::write(config.workspace(PEER).join("release"), []).unwrap();
            peer_run.join().unwrap().unwrap();
            execute_accepted(&config, LATER, later).unwrap();
            fs::write(config.workspace(ID).join("release"), []).unwrap();
            first_run.join().unwrap().unwrap();
            execute_accepted(&config, LAST, last).unwrap();
        });

        let state = |id| dispatch(&config, &json!({"v":1,"op":"status","id":id})).unwrap();
        let first = state(ID);
        assert_eq!(first["timing_sensitive"], true);
        assert_eq!(first["timing"]["other_executions_at_start"], 1);
        assert_eq!(first["timing"]["later_overlap"], true);
        assert!(first["timing"]["admission_wait_ms"].is_u64());
        assert!(first["timing"]["execution_ms"].is_u64());
        assert!(first.get(timing::TRACKING).is_none());
        assert!(!first.to_string().contains(PEER_OWNER));
        assert!(!first.to_string().contains(PEER));
        let last = state(LAST);
        assert_eq!(last["timing"]["other_executions_at_start"], 0);
        assert_eq!(last["timing"]["later_overlap"], false);
        assert!(result(&read_receipt(&config, PEER).unwrap())
            .get("timing")
            .is_none());
        let listed = dispatch(&config, &json!({"v":1,"op":"list"})).unwrap();
        assert_eq!(listed["jobs"].as_array().unwrap().len(), 2);
        assert!(!listed.to_string().contains(PEER_OWNER));
        let page = watch(&config, None);
        assert!(!page.to_string().contains(PEER_OWNER));
        let terminal_event = page["events"]
            .as_array()
            .unwrap()
            .iter()
            .find(|event| event["job_id"] == ID && event["kind"] == "completed")
            .unwrap();
        assert_eq!(terminal_event["timing"], first["timing"]);
    }

    #[test]
    fn legacy_live_and_interrupted_launches_leave_timing_coverage_unknown() {
        const LEGACY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const INTERRUPTED: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
        const OWNER: &str = "fixture-user";
        let fixture = Fixture::new();
        let config = fixture.config();
        let legacy_lease = accept_timing_fixture(&config, LEGACY, OWNER, false);
        let mut legacy = read_receipt(&config, LEGACY).unwrap();
        legacy.as_object_mut().unwrap().remove(timing::CAPABILITY);
        legacy["started_ms"] = json!(millis());
        write_receipt(&config.control(LEGACY), &legacy).unwrap();

        let interrupted_lease = accept_timing_fixture(&config, INTERRUPTED, OWNER, true);
        let mut interrupted = read_receipt(&config, INTERRUPTED).unwrap();
        interrupted["claimed"] = json!(true);
        let registry_lock = registry(&config).unwrap();
        timing::claim(&registry_lock, &mut interrupted);
        registry_lock.publish(INTERRUPTED, &interrupted).unwrap();
        drop(registry_lock);
        drop(interrupted_lease);

        let measured = accept_timing_fixture(&config, ID, OWNER, true);
        execute_accepted(&config, ID, measured).unwrap();
        let state = |id| dispatch(&config, &json!({"v":1,"op":"status","id":id})).unwrap();
        assert_eq!(state(INTERRUPTED)["state"], "uncertain");
        assert_eq!(state(INTERRUPTED)["timing_sensitive"], true);
        assert!(state(INTERRUPTED)["timing"]["execution_ms"].is_null());
        let finished = state(ID);
        assert_eq!(finished["state"], "completed");
        assert_eq!(finished["exit_code"], 9);
        assert!(finished["timing"]["other_executions_at_start"].is_null());
        assert!(finished["timing"]["later_overlap"].is_null());
        assert!(finished["timing"]["execution_ms"].is_u64());
        drop(legacy_lease);
    }

    #[test]
    fn later_timing_distinguishes_a_post_stop_launch_from_an_unresolved_claim() {
        const PEER: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        const OWNER: &str = "fixture-user";
        for (started_ns, expected_overlap) in
            [(Some(40_000_000), json!(false)), (None, Value::Null)]
        {
            let fixture = Fixture::new();
            let config = fixture.config();
            let _measurement_lease = accept_timing_fixture(&config, ID, OWNER, true);
            let _peer_lease = accept_timing_fixture(&config, PEER, OWNER, false);
            let locked = registry(&config).unwrap();
            let claim = |id| {
                let mut receipt = read_receipt(&config, id).unwrap();
                receipt["claimed"] = json!(true);
                timing::claim(&locked, &mut receipt);
                locked.publish(id, &receipt).unwrap();
                receipt
            };
            let mut receipt = claim(ID);
            let mut measurement = timing::Measurement::before_spawn(&locked, ID, &receipt).unwrap();
            timing::started(&mut receipt, Some(&mut measurement), Some(10_000_000));
            receipt["started_ms"] = json!(10);
            locked.publish(ID, &receipt).unwrap();

            let mut peer = claim(PEER);
            if let Some(started) = started_ns {
                timing::started(&mut peer, None, Some(started));
                peer["started_ms"] = json!(40);
                locked.publish(PEER, &peer).unwrap();
            }
            measurement.finish(
                &locked,
                ID,
                &mut receipt,
                Some(10_000_000),
                Some(30_000_000),
            );
            assert_eq!(receipt["timing"]["other_executions_at_start"], 0);
            assert_eq!(receipt["timing"]["execution_ms"], 20);
            assert_eq!(receipt["timing"]["later_overlap"], expected_overlap);
        }
    }

    #[test]
    fn prover_deadline_excludes_setup_and_stops_writes_without_term_grace() {
        let fixture = Fixture::new();
        let (config, _lease) = accept_runtime_fixture(
            &fixture,
            r#"#!/usr/bin/perl
use strict;
use warnings;
sub write_marker {
    open(my $out, '>', $_[0]) or die "cannot write fixture marker";
    close($out) or die "cannot close fixture marker";
}
$SIG{TERM} = sub { write_marker('term-grace'); };
select(undef, undef, undef, 1.25);
open(my $timer, '+<&', 0) or die "cannot access fixture timing socket";
syswrite($timer, "\x01") == 1 or die "cannot arm fixture timer";
my $ack;
sysread($timer, $ack, 1) == 1 && $ack eq "\x02" or die "wrong timer acknowledgement";
my $child = fork();
defined($child) or die "cannot fork fixture writer";
if ($child) {
    waitpid($child, 0);
    exit;
}
select(undef, undef, undef, 0.6);
write_marker('in-budget-proof');
select(undef, undef, undef, 0.65);
write_marker('past-cutoff');
"#,
            1,
            false,
        );
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt
            .as_object_mut()
            .unwrap()
            .remove(crate::job_deadline::FIELD);
        receipt[crate::proof_room_dispatch::FIELD] = json!(true);
        receipt[crate::proof_room_dispatch::PROVER_TIMEOUT] = json!(1);
        receipt["mode"] = json!("llm");
        receipt["provider"] = json!("claude");
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        let workspace = config.workspace(ID);
        let mut command = Command::new(&config.launcher);
        command.current_dir(&workspace);
        let timer = cancel::ProverTimer::attach(&mut command, 1.try_into().unwrap()).unwrap();
        let setup = std::time::Instant::now();
        let mut launcher = cancel::spawn(&mut command).unwrap();
        let outcome = cancel::monitor(
            &config,
            ID,
            "fixture-user",
            &mut launcher,
            true,
            Some(cancel::ExecutionDeadline::Prover(timer)),
            || true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(outcome.native.signal(), Some(libc::SIGKILL));
        assert_eq!(outcome.receipt[cancel::STOP_REASON], "prover_timeout");
        assert!(outcome.receipt["prover_started_ms"].is_u64());
        assert!(outcome.receipt["prover_timeout_expired_ms"].is_u64());
        assert!(outcome.receipt["prover_elapsed_ms"].as_u64().unwrap() >= 1000);
        assert!(setup.elapsed() >= std::time::Duration::from_millis(2250));
        assert!(workspace.join("in-budget-proof").exists());
        assert!(!workspace.join("term-grace").exists());
        assert!(!workspace.join("past-cutoff").exists());
    }

    #[test]
    fn runtime_deadline_stops_descendants_after_the_launcher_exits() {
        let fixture = Fixture::new();
        let (config, lease) = accept_runtime_fixture(
            &fixture,
            r#"#!/bin/sh
trap '' TERM
(
    /bin/sleep 4
    printf orphan > orphan.txt
) >/dev/null 2>&1 &
printf 'work began\n'
exit 17
"#,
            1,
            true,
        );

        execute_accepted(&config, ID, lease).unwrap();

        let request = json!({"v":1,"op":"status","id":ID});
        let outcome = dispatch(&config, &request).unwrap();
        assert_eq!(outcome["state"], "cancelled");
        assert_eq!(outcome["stop_reason"], "timeout");
        assert_eq!(outcome["timeout_seconds"], 1);
        assert!(outcome["timeout_expired_ms"].is_number());
        assert!(outcome.get("cancel_requested_ms").is_none());
        assert_eq!(outcome["exit_code"], 17);
        assert!(outcome["signal"].is_null());
        assert_eq!(outcome["stdout_bytes"], 11);
        assert_eq!(outcome["timing"]["other_executions_at_start"], 0);
        assert_eq!(outcome["timing"]["later_overlap"], false);
        assert!(outcome["timing"]["execution_ms"].as_u64().unwrap() > 0);
        assert!(!config.workspace(ID).join("orphan.txt").exists());
        assert!(status::report(&config, None).contains("Execution time limit reached (1s)"));

        let watched = dispatch(&config, &json!({"v": 1, "op": "watch"})).unwrap();
        let events: Vec<_> = watched["events"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|event| event["kind"] != "baseline")
            .collect();
        assert_eq!(events.len(), 4);
        assert_eq!(events[1]["state"], "running");
        assert!(events[1].get("stop_reason").is_none());
        assert_eq!(events[2]["state"], "cancelling");
        assert_eq!(events[2]["stop_reason"], "timeout");
        assert_eq!(events[3]["state"], "cancelled");
        assert_eq!(events[3]["stop_reason"], "timeout");
        assert_eq!(events[3]["timeout_seconds"], 1);
        assert_eq!(events[3]["exit_code"], 17);
        assert_eq!(events[3]["timing"], outcome["timing"]);
    }

    #[test]
    fn native_exit_124_remains_completed_with_the_maximum_runtime_limit() {
        let fixture = Fixture::new();
        let (config, lease) =
            accept_runtime_fixture(&fixture, "#!/bin/sh\nexit 124\n", u64::MAX, false);

        execute_accepted(&config, ID, lease).unwrap();

        let outcome = read_receipt(&config, ID).unwrap();
        assert_eq!(outcome["state"], "completed");
        assert_eq!(outcome["exit_code"], 124);
        assert_eq!(outcome["timeout_seconds"], u64::MAX);
        assert!(outcome.get("stop_reason").is_none());
        assert!(outcome.get("timeout_expired_ms").is_none());
    }

    #[test]
    fn runtime_deadline_keeps_the_outcome_uncertain_if_logs_stay_open() {
        let fixture = Fixture::new();
        let (config, _lease) =
            accept_runtime_fixture(&fixture, "#!/bin/sh\nexec /bin/sleep 8\n", 1, false);
        let receipt = read_receipt(&config, ID).unwrap();
        let timeout = crate::job_deadline::parse(&receipt).unwrap().unwrap();
        let deadline = cancel::Deadline::start(timeout);
        let mut launcher = cancel::spawn(&mut Command::new(&config.launcher)).unwrap();

        // Simulate a log pipe that outlives the launcher and its group.
        let outcome = cancel::monitor(
            &config,
            ID,
            "fixture-user",
            &mut launcher,
            false,
            Some(cancel::ExecutionDeadline::Job(deadline)),
            || false,
        )
        .unwrap();
        let native = launcher.wait().unwrap();
        assert_eq!(native.signal(), Some(libc::SIGTERM));
        assert!(outcome.is_none());

        let status = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        assert_eq!(status["state"], "uncertain");
        assert_eq!(status["stop_reason"], "timeout");
        assert_eq!(status["uncertainty_reason"], "cancellation_logs_open");
        assert!(status["exit_code"].is_null());
        assert!(status["signal"].is_null());
    }

    #[test]
    fn cancellation_before_the_controller_claim_prevents_launch() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let control = config.control(ID);
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, false).unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["state"] = json!("running");
        receipt["launcher"] = json!(config.launcher);
        receipt[crate::job_deadline::FIELD] = json!(1);
        receipt[cancel::CONTROLLER_CAPABILITY] = json!(true);
        receipt[crate::job_timing::FIELD] = json!(true);
        timing::admit(&mut receipt);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();

        let request = json!({"v":1,"op":"cancel","id":ID});
        let accepted = dispatch(&config, &request).unwrap();
        assert_eq!(accepted["state"], "cancelling");
        assert_eq!(dispatch(&config, &request).unwrap(), accepted);
        assert!(accepted.get(cancel::CONTROLLER_CAPABILITY).is_none());
        execute_accepted(&config, ID, lease).unwrap();

        let cancelled = dispatch(&config, &request).unwrap();
        assert_eq!(cancelled["state"], "cancelled");
        assert_eq!(
            cancelled["cancel_requested_ms"],
            accepted["cancel_requested_ms"]
        );
        assert!(cancelled["started_ms"].is_null());
        assert!(cancelled["finished_ms"].is_number());
        assert!(cancelled.get("stop_reason").is_none());
        assert_eq!(cancelled["timing_sensitive"], true);
        assert!(cancelled["timing"]
            .as_object()
            .unwrap()
            .values()
            .all(Value::is_null));
        assert_eq!(cancelled["invocations"], 0);
        assert!(!control.join("invocations.log").exists());
    }

    #[test]
    fn cancellation_refuses_legacy_live_controller_and_preserves_lost_lease_uncertainty() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let lease = controlled_file(&config.control(ID).join("lease.lock"), true).unwrap();
        lock(&lease, false).unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["state"] = json!("running");
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        let request = json!({"v":1,"op":"cancel","id":ID});
        let why = dispatch(&config, &request).unwrap_err();
        assert!(why.contains("running controller predates"), "{why}");
        assert_eq!(read_receipt(&config, ID).unwrap()["state"], "running");

        receipt[cancel::CONTROLLER_CAPABILITY] = json!(true);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        let accepted = dispatch(&config, &request).unwrap();
        assert_eq!(accepted["state"], "cancelling");
        drop(lease);

        let lost = dispatch(&config, &request).unwrap();
        assert_eq!(lost["state"], "uncertain");
        assert_eq!(accepted["cancel_requested_ms"], lost["cancel_requested_ms"]);
        assert_eq!(dispatch(&config, &request).unwrap(), lost);
    }

    #[test]
    fn accepted_job_without_live_lease_is_uncertain_and_cannot_dispatch_again() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let mut receipt = read_receipt(&config, ID).unwrap();
        let control = config.control(ID);
        let shared_probe = controlled_file(&control.join("lease.lock"), true).unwrap();
        flock(&shared_probe, libc::LOCK_SH | libc::LOCK_NB).unwrap();
        receipt["state"] = json!("running");
        receipt["token"] = json!(TOKEN);
        receipt["target"] = json!("artifact");
        write_receipt(&control, &receipt).unwrap();
        let same = json!({"v":1,"op":"launch","id":ID,"token":TOKEN,"target":"artifact"});
        assert_eq!(dispatch(&config, &same).unwrap()["state"], "uncertain");
        let mut changed = same.clone();
        changed["target"] = json!("different");
        assert!(dispatch(&config, &changed)
            .unwrap_err()
            .starts_with("conflict:"));
        assert!(!control.join("invocations.log").exists());
        assert!(config.workspace(ID).is_dir());
    }

    fn accept_prelaunch_fixture(fixture: &Fixture) -> (Config, File) {
        let (config, lease) = accept_runtime_fixture(
            fixture,
            "#!/bin/sh\nprintf 'unexpected invocation\\n' >> began\n",
            10,
            false,
        );
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["accepted_ms"] = json!(millis());
        receipt["token"] = json!(TOKEN);
        receipt["target"] = json!("artifact");
        timing::admit(&mut receipt);
        not_started::admit(&mut receipt);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        (config, lease)
    }

    #[test]
    fn lease_loss_after_claim_is_uncertain_even_without_a_recorded_start() {
        for (claimed, expected) in [(false, "not_started"), (true, "uncertain")] {
            let fixture = Fixture::new();
            let (config, lease) = accept_prelaunch_fixture(&fixture);
            let control = config.control(ID);
            let request = json!({"v":1,"op":"launch","id":ID,"token":TOKEN,"target":"artifact"});
            assert_eq!(dispatch(&config, &request).unwrap()["state"], "running");
            if claimed {
                let mut receipt = read_receipt(&config, ID).unwrap();
                let registry = registry(&config).unwrap();
                registry.claim_launch(ID, &mut receipt).unwrap();
            }
            drop(lease);

            let terminal = dispatch(&config, &request).unwrap();
            assert_eq!(terminal["state"], expected);
            assert_eq!(terminal["invocations"], 0);
            assert!(terminal["started_ms"].is_null());
            assert_eq!(terminal["exit_code"], Value::Null);
            assert_eq!(terminal["signal"], Value::Null);
            assert!(terminal.get(not_started::STAGE).is_none());
            if claimed {
                assert_eq!(terminal[uncertainty::FIELD], "controller_lease_lost");
                assert!(terminal.get(not_started::FIELD).is_none());
            } else {
                assert_eq!(terminal[not_started::FIELD], "controller_lease_lost");
                assert!(terminal["finished_ms"].is_u64());
            }
            let retry = dispatch(&config, &request).unwrap();
            assert_eq!(terminal, retry);
            let mut changed = request;
            changed["token"] = json!(ID);
            assert!(dispatch(&config, &changed)
                .unwrap_err()
                .starts_with("conflict:"));

            let stale = controlled_file(&control.join("lease.lock"), true).unwrap();
            lock(&stale, true).unwrap();
            assert!(execute_accepted(&config, ID, stale).is_err());
            assert!(!config.workspace(ID).join("began").exists());
            assert!(!control.join("invocations.log").exists());
        }
    }

    #[test]
    fn missing_lease_or_contradictory_invocation_leaves_start_unknown() {
        for missing_lease in [true, false] {
            let fixture = Fixture::new();
            let (config, lease) = accept_prelaunch_fixture(&fixture);
            drop(lease);
            let control = config.control(ID);
            if missing_lease {
                fs::remove_file(control.join("lease.lock")).unwrap();
            } else {
                mark_invocation(&control).unwrap();
            }
            let outcome = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
            assert_eq!(outcome["state"], "uncertain");
            assert!(outcome.get(not_started::FIELD).is_none());
        }
    }

    #[test]
    fn interruption_preserves_cancellation_only_before_the_launch_claim() {
        for (claimed, expected) in [(false, "cancelled"), (true, "uncertain")] {
            let fixture = Fixture::new();
            let (config, lease) = accept_prelaunch_fixture(&fixture);
            if claimed {
                let mut receipt = read_receipt(&config, ID).unwrap();
                registry(&config)
                    .unwrap()
                    .claim_launch(ID, &mut receipt)
                    .unwrap();
            }
            let request = json!({"v":1,"op":"cancel","id":ID});
            let accepted = dispatch(&config, &request).unwrap();
            assert_eq!(accepted["state"], "cancelling");
            drop(lease);
            let outcome = dispatch(&config, &request).unwrap();
            assert_eq!(outcome["state"], expected);
            assert_eq!(
                outcome["cancel_requested_ms"],
                accepted["cancel_requested_ms"]
            );
            assert_eq!(outcome["finished_ms"].is_u64(), !claimed);
            assert!(outcome["started_ms"].is_null());
            assert!(outcome.get(not_started::FIELD).is_none());
        }
    }

    #[test]
    fn execution_preparation_failure_records_no_launch() {
        let fixture = Fixture::new();
        let (config, lease) = accept_prelaunch_fixture(&fixture);
        let control = config.control(ID);
        fs::create_dir(control.join("stdout.tail")).unwrap();
        execute_accepted(&config, ID, lease).unwrap();

        let stored = read_receipt(&config, ID).unwrap();
        assert_eq!(stored["claimed"], false);
        assert_eq!(stored["diagnostic"], "log already exists");
        let outcome = result(&stored);
        assert_eq!(outcome["state"], "not_started");
        assert_eq!(outcome[not_started::FIELD], "execution_preparation_failed");
        assert_eq!(
            outcome["diagnostic"],
            NotStarted::ExecutionPreparationFailed.description()
        );
        assert!(outcome["finished_ms"].is_u64());
        assert_eq!(outcome["invocations"], 0);
        assert!(!control.join("invocations.log").exists());
        assert!(!config.workspace(ID).join("began").exists());
    }

    #[test]
    fn collection_refuses_symlinks_and_cleanup_checks_original_digest() {
        let fixture = Fixture::new();
        let config = fixture.completed();
        let workspace = config.workspace(ID);
        let path = workspace.join("artifact.txt");
        let outside = fixture.directory.join("private");
        fs::write(&outside, "sentinel").unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();
        let collect = json!({"v":1,"op":"collect","id":ID});
        assert!(dispatch(&config, &collect).is_err());
        fs::remove_file(&path).unwrap();
        fs::write(&path, "ALPHA\n").unwrap();
        let accepted = dispatch(&config, &collect).unwrap();
        assert_eq!(dispatch(&config, &collect).unwrap(), accepted);
        let clean = json!({"v":1,"op":"clean","id":ID,"digest": accepted["digest"]});
        fs::write(&path, "modified\n").unwrap();
        assert!(dispatch(&config, &clean).is_err());
        assert!(workspace.exists());
        fs::write(&path, "ALPHA\n").unwrap();
        assert_eq!(dispatch(&config, &clean).unwrap()["state"], "cleaned");
        assert_eq!(dispatch(&config, &clean).unwrap()["state"], "cleaned");
        assert_eq!(fs::read_to_string(outside).unwrap(), "sentinel");
        assert!(!workspace.exists());
    }

    #[test]
    fn job_list_keeps_logs_private_and_counts_invocation_markers() {
        let fixture = Fixture::new();
        let config = fixture.stage();
        let control = config.control(ID);
        logs::Capture::init(&control, logs::STDOUT)
            .unwrap()
            .run(&b"private output"[..])
            .unwrap();
        assert_eq!(mark_invocation(&control).unwrap(), 1);
        assert_eq!(mark_invocation(&control).unwrap(), 2);
        let visible = dispatch(&config, &json!({"v":1,"op":"list"})).unwrap();
        assert!(visible["jobs"][0].get("stdout").is_none());
        assert!(visible["jobs"][0].get("input").is_none());
    }

    #[test]
    fn status_samples_quiet_and_busy_running_jobs_without_recording_activity() {
        use std::fs::FileTimes;
        use std::time::Duration;

        let fixture = Fixture::new();
        let config = fixture.stage();
        let control = config.control(ID);
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        let started = millis().saturating_sub(500);
        receipt["state"] = json!("running");
        receipt["started_ms"] = json!(started);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        let saved = fs::read(control.join("receipt.json")).unwrap();
        let events = watch(&config, None);
        let status = json!({"v":1,"op":"status","id":ID});
        let list = json!({"v":1,"op":"list"});

        let stdout = logs::Capture::init(&control, logs::STDOUT).unwrap();
        let stderr = logs::Capture::init(&control, logs::STDERR).unwrap();
        let quiet = dispatch(&config, &status).unwrap();
        let activity = &quiet["activity"];
        assert_eq!(quiet["state"], "running");
        assert_eq!(activity["live"], true);
        assert_eq!(
            activity["elapsed_ms"],
            activity["observed_ms"].as_u64().unwrap() - started
        );
        assert_eq!(activity["stdout_bytes"], 0);
        assert_eq!(activity["stderr_bytes"], 0);
        assert!(activity["last_output_ms"].is_null());

        let stderr_text = b"private stderr\n";
        let count = logs::LIMIT + 31;
        stdout.run(&vec![b'o'; count][..]).unwrap();
        stderr.run(&stderr_text[..]).unwrap();
        for (name, offset) in [("stdout.tail", 5), ("stderr.tail", 10)] {
            File::open(control.join(name))
                .unwrap()
                .set_times(
                    FileTimes::new()
                        .set_modified(UNIX_EPOCH + Duration::from_millis(started + offset)),
                )
                .unwrap();
        }
        let listed = dispatch(&config, &list).unwrap();
        let single = dispatch(&config, &status).unwrap();
        for view in [&listed["jobs"][0], &single] {
            assert_eq!(view["activity"]["live"], true);
            assert_eq!(view["activity"]["stdout_bytes"], count);
            assert_eq!(view["activity"]["stderr_bytes"], stderr_text.len());
            assert_eq!(view["activity"]["last_output_ms"], started + 10);
            assert!(!view.to_string().contains("private stderr"));
        }
        assert_eq!(read_receipt(&config, ID).unwrap().get("activity"), None);
        assert_eq!(fs::read(control.join("receipt.json")).unwrap(), saved);
        assert_eq!(watch(&config, None), events);
        assert!(events["events"]
            .as_array()
            .unwrap()
            .iter()
            .all(|event| event.get("activity").is_none()));

        drop(lease);
        let stale = dispatch(&config, &status).unwrap();
        assert_eq!(stale["state"], "uncertain");
        assert_eq!(stale["activity"]["live"], false);
        assert!(stale["activity"]["elapsed_ms"].is_null());
    }

    #[test]
    fn status_ignores_unsafe_logs_and_preserves_known_final_counts() {
        let fixture = Fixture::new();
        let config = fixture.completed();
        let control = config.control(ID);
        let status = json!({"v":1,"op":"status","id":ID});
        let legacy = control.join("stdout.log");
        let outside = fixture.directory.join("private");
        output_log(&outside).unwrap().write_all(b"private").unwrap();
        for linked in [false, true] {
            if linked {
                fs::hard_link(&outside, &legacy).unwrap();
            } else {
                std::os::unix::fs::symlink(&outside, &legacy).unwrap();
            }
            let view = dispatch(&config, &status).unwrap();
            assert!(view["activity"]["stdout_bytes"].is_null());
            assert!(view["activity"]["last_output_ms"].is_null());
            fs::remove_file(&legacy).unwrap();
        }

        let legacy_file = output_log(&legacy).unwrap();
        let count = logs::LIMIT as u64;
        legacy_file.set_len(count).unwrap();
        output_log(&control.join("stderr.tail"))
            .unwrap()
            .write_all(&7u64.to_be_bytes())
            .unwrap();
        let view = dispatch(&config, &status).unwrap();
        assert!(view["activity"]["stdout_bytes"].is_null());
        assert!(view["activity"]["stderr_bytes"].is_null());
        assert!(view["activity"]["last_output_ms"].is_u64());

        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["started_ms"] = json!(100);
        receipt["finished_ms"] = json!(500);
        receipt["stdout_bytes"] = json!(count + 20);
        write_receipt(&control, &receipt).unwrap();
        let final_status = dispatch(&config, &status).unwrap();
        assert_eq!(final_status["activity"]["live"], false);
        assert_eq!(final_status["activity"]["elapsed_ms"], 400);
        assert_eq!(final_status["activity"]["stdout_bytes"], count + 20);
        assert_eq!(fs::read(&outside).unwrap(), b"private");
    }

    #[test]
    fn logs_show_a_bounded_tail_during_capture_and_keep_open_snapshots_consistent() {
        use std::sync::mpsc::{self, Receiver, Sender};
        use std::time::Duration;

        struct ControlledRead {
            chunks: Receiver<Vec<u8>>,
            waiting: Sender<()>,
        }

        impl Read for ControlledRead {
            fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
                self.waiting.send(()).unwrap();
                let chunk = self.chunks.recv().unwrap_or_default();
                output[..chunk.len()].copy_from_slice(&chunk);
                Ok(chunk.len())
            }
        }

        let fixture = Fixture::new();
        let config = fixture.stage();
        let control = config.control(ID);
        let request = json!({"v":1,"op":"logs","id":ID});
        let absent = dispatch(&config, &request).unwrap();
        assert_eq!(
            absent["stdout"],
            json!({
                "text": "", "bytes": 0, "total_bytes": null, "retention": "tail", "available": false,
            })
        );
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["state"] = json!("running");
        write_receipt(&control, &receipt).unwrap();

        let capture = logs::Capture::init(&control, logs::STDOUT).unwrap();
        let log_file = control.join("stdout.tail");
        let prior = File::open(&log_file).unwrap();
        let (sender, chunks) = mpsc::channel();
        let (waiting, ready) = mpsc::channel();
        let writer = std::thread::spawn(move || capture.run(ControlledRead { chunks, waiting }));
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        for byte in b"abcde" {
            sender.send(vec![*byte; 4096]).unwrap();
            ready.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let final_output = "last line\n";
        sender.send(final_output.as_bytes().to_vec()).unwrap();
        ready.recv_timeout(Duration::from_secs(2)).unwrap();
        let total = 5 * 4096 + final_output.len();
        let logs = dispatch(&config, &request).unwrap();
        assert_eq!(logs["id"], ID);
        assert_eq!(logs["worker"], config.worker);
        assert_eq!(logs["account"], config.account);
        assert_eq!(logs["submitter"], "fixture-user");
        assert_eq!(
            logs["stdout"]["text"],
            "b".repeat(4096 - final_output.len())
                + &"c".repeat(4096)
                + &"d".repeat(4096)
                + &"e".repeat(4096)
                + final_output
        );
        assert_eq!(logs["stdout"]["bytes"], logs::LIMIT);
        assert_eq!(logs["stdout"]["total_bytes"], total);
        assert_eq!(logs["stdout"]["retention"], "tail");
        assert_eq!(logs["stdout"]["available"], true);
        assert_eq!(logs["stderr"], absent["stderr"]);
        assert_eq!(
            fs::metadata(&log_file).unwrap().len(),
            logs::LIMIT as u64 + 8
        );
        assert!(!control.join("stdout.tail.new").exists());
        assert_eq!(prior.metadata().unwrap().nlink(), 0);
        let mut earlier = Vec::new();
        (&prior).read_to_end(&mut earlier).unwrap();
        assert_eq!(earlier, 0u64.to_be_bytes());
        drop(sender);
        assert_eq!(writer.join().unwrap().unwrap(), total as u64);
        assert_eq!(dispatch(&config, &request).unwrap(), logs);

        receipt["state"] = json!("completed");
        receipt["stdout_bytes"] = Value::Null;
        write_receipt(&control, &receipt).unwrap();
        let incomplete = dispatch(&config, &request).unwrap();
        assert_eq!(incomplete["stdout"]["total_bytes"], Value::Null);
        assert_eq!(incomplete["stdout"]["text"], logs["stdout"]["text"]);

        receipt["state"] = json!("cleaned");
        receipt.as_object_mut().unwrap().remove("stdout_bytes");
        write_receipt(&control, &receipt).unwrap();
        assert_eq!(dispatch(&config, &request).unwrap(), incomplete);
    }

    #[test]
    fn logs_label_legacy_prefixes_and_refuse_unsafe_files() {
        let fixture = Fixture::new();
        let config = fixture.completed();
        let control = config.control(ID);
        let request = json!({"v":1,"op":"logs","id":ID});
        let legacy = control.join("stdout.log");
        let mut bytes = vec![b'o'; logs::LIMIT];
        bytes[logs::LIMIT - 1] = 0xff;
        output_log(&legacy).unwrap().write_all(&bytes).unwrap();
        logs::Capture::init(&control, logs::STDERR)
            .unwrap()
            .run(&b""[..])
            .unwrap();
        let mut receipt = read_receipt(&config, ID).unwrap();
        receipt["stderr_bytes"] = json!(0);
        write_receipt(&control, &receipt).unwrap();
        let logs = dispatch(&config, &request).unwrap();
        assert_eq!(
            logs["stdout"],
            json!({
                "text": "o".repeat(logs::LIMIT - 1) + "\u{fffd}", "bytes": logs::LIMIT,
                "total_bytes": null, "retention": "prefix", "available": true,
            })
        );
        assert_eq!(
            logs["stderr"],
            json!({
                "text": "", "bytes": 0, "total_bytes": 0, "retention": "tail", "available": true,
            })
        );
        receipt["stdout_bytes"] = json!(logs::LIMIT + 100);
        write_receipt(&control, &receipt).unwrap();
        assert_eq!(
            dispatch(&config, &request).unwrap()["stdout"]["total_bytes"],
            logs::LIMIT + 100
        );

        let outside = fixture.directory.join("outside");
        output_log(&outside)
            .unwrap()
            .write_all(b"private sentinel")
            .unwrap();
        fs::remove_file(&legacy).unwrap();
        for linked in [false, true] {
            if linked {
                fs::hard_link(&outside, &legacy).unwrap();
            } else {
                std::os::unix::fs::symlink(&outside, &legacy).unwrap();
            }
            assert!(dispatch(&config, &request).is_err());
            fs::remove_file(&legacy).unwrap();
        }
        let invalid_tail = control.join("stdout.tail");
        output_log(&invalid_tail)
            .unwrap()
            .write_all(&3u64.to_be_bytes())
            .unwrap();
        assert!(dispatch(&config, &request)
            .unwrap_err()
            .contains("does not match its byte count"));
        assert_eq!(fs::read(&outside).unwrap(), b"private sentinel");
    }

    #[test]
    fn submitters_only_see_and_modify_their_own_jobs() {
        const SECOND_ID: &str = "33333333333333333333333333333333";
        let fixture = Fixture::new();
        let first = fixture.completed();
        let mut second = fixture.config();
        second.configured_submitter = Some("other-user".into());
        dispatch(
            &second,
            &json!({
                "v": 1, "op": "stage", "id": SECOND_ID, "topic": "sample",
                "reason": "test", "input": "beta\n", "submitter": "fixture-user",
            }),
        )
        .unwrap();

        for (config, own_id, foreign_id, foreign_owner, own_owner) in [
            (&first, ID, SECOND_ID, "other-user", "fixture-user"),
            (&second, SECOND_ID, ID, "fixture-user", "other-user"),
        ] {
            let list = dispatch(
                config,
                &json!({"v": 1, "op": "list", "submitter": foreign_owner}),
            )
            .unwrap();
            let jobs = list["jobs"].as_array().unwrap();
            assert_eq!(jobs.len(), 1);
            assert_eq!(jobs[0]["id"], own_id);
            assert_eq!(jobs[0]["submitter"], own_owner);
            for op in ["status", "logs", "collect", "clean", "launch", "stage"] {
                let response = dispatch(
                    config,
                    &json!({
                        "v": 1, "op": op, "id": foreign_id, "submitter": foreign_owner,
                        "topic": "sample", "reason": "test", "input": "alpha\n",
                        "token": TOKEN, "target": "artifact",
                    }),
                );
                assert_eq!(
                    response.unwrap_err(),
                    "job is unavailable to this submitter and worker",
                    "{op}",
                );
            }
            assert!(config.workspace(foreign_id).exists());
        }
    }

    #[test]
    fn release_requires_clean_primary_and_can_resume_after_marker_write() {
        let fixture = Fixture::new();
        let config = fixture.completed();
        let beta_id = TOKEN;
        dispatch(
            &config,
            &json!({
                "v":1, "op":"stage", "id":beta_id, "topic":"sample",
                "reason":"sibling", "input":"beta\n"
            }),
        )
        .unwrap();
        let beta_control = config.control(beta_id);
        let lease = controlled_file(&beta_control.join("lease.lock"), true).unwrap();
        lock(&lease, true).unwrap();
        let mut beta = read_receipt(&config, beta_id).unwrap();
        beta["state"] = json!("running");
        beta["invocations"] = json!(1);
        write_receipt(&beta_control, &beta).unwrap();
        let release_args = json!({"v":1,"op":"release","id":beta_id,"primary":ID});
        assert!(dispatch(&config, &release_args).is_err());

        fs::write(config.workspace(ID).join("artifact.txt"), "ALPHA\n").unwrap();
        let collect = dispatch(&config, &json!({"v":1,"op":"collect","id":ID})).unwrap();
        dispatch(
            &config,
            &json!({"v":1,"op":"clean","id":ID,"digest":collect["digest"]}),
        )
        .unwrap();
        assert!(dispatch(&config, &release_args).unwrap()["released_ms"].is_number());
        assert_eq!(
            fs::read_to_string(config.workspace(beta_id).join("release-beta")).unwrap(),
            ID
        );

        // Reconstruct a crash after marker publication and before its receipt.
        let mut beta = read_receipt(&config, beta_id).unwrap();
        beta["state"] = json!("completed");
        beta["released_ms"] = Value::Null;
        write_receipt(&beta_control, &beta).unwrap();
        let recovered = dispatch(&config, &release_args).unwrap();
        assert_eq!(recovered["state"], "completed");
        assert!(recovered["released_ms"].is_number());
        assert_eq!(dispatch(&config, &release_args).unwrap(), recovered);
    }

    #[test]
    fn refuses_configuration_and_launchers_with_shared_write_permission() {
        let fixture = Fixture::new();
        fixture.config();
        let launcher = fixture.directory.join("fixture");
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o720)).unwrap();
        assert!(Config::load(&fixture.policy).is_err());
        fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&fixture.policy, fs::Permissions::from_mode(0o606)).unwrap();
        assert!(Config::load(&fixture.policy).is_err());
    }
}
