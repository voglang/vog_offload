use super::{
    accept_launch, cancel, claude_profile, codex_profile, effective_uid, err, field, glm_profile,
    isolation, owned_receipt, pinned_profile::PinnedProfile, registry, result, snapshot,
    stage_lock, standard_profile, sync_dir, Config,
};
use crate::job_deadline;
use crate::proof_room_dispatch::{self, ProofRoom};
use crate::uncertainty::Reason as Uncertainty;
use crate::{access::Submitter, snapshot::validate_paths};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const CONFIG_FILE_LIMIT: u64 = 1024 * 1024;
const DISPATCH_LIMIT: usize = 8192;
const CLAUDE_TOKEN: &str = "claude-token";
const GLM_TOKEN: &str = "glm-token";
const CODEX_ENROLLMENT: &str = "codex-enrolled";
const CODEX_ENROLLMENT_CONTENT: &[u8] = b"voff-codex-enrollment-v1\n";
const CHECK_TIMEOUT: Duration = Duration::from_secs(10);
const CHECK_REAP_TIMEOUT: Duration = Duration::from_secs(1);
const CHECK_POLL: Duration = Duration::from_millis(10);
const CHECK_OUTPUT_LIMIT: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Standard,
    Claude,
    Glm,
    Codex,
}

impl Route {
    fn parse(value: &Value) -> Result<Self, String> {
        match field(value, "mode")? {
            "standard" if value.get("provider").is_none() => Ok(Self::Standard),
            "standard" => Err("standard execution does not accept a provider".into()),
            "llm" => match value.get("provider").and_then(Value::as_str) {
                Some("claude") => Ok(Self::Claude),
                Some("glm") => Ok(Self::Glm),
                Some("codex") => Ok(Self::Codex),
                Some(_) => Err("unsupported llm provider".into()),
                None => Err("llm execution requires provider claude, glm or codex".into()),
            },
            _ => Err("unsupported snapshot execution mode".into()),
        }
    }

    fn label(self) -> &'static str {
        self.pinned().label
    }

    fn pinned(self) -> PinnedProfile {
        match self {
            Self::Standard => standard_profile::PINNED,
            Self::Claude => claude_profile::PINNED,
            Self::Glm => glm_profile::PINNED,
            Self::Codex => codex_profile::PINNED,
        }
    }

    fn admit(self, profile: &str) -> Result<String, String> {
        match self {
            Self::Standard => standard_profile::admit(profile),
            Self::Claude => claude_profile::admit(profile),
            Self::Glm => glm_profile::admit(profile),
            Self::Codex => codex_profile::admit(profile),
        }
    }

    fn broker(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Standard => None,
            Self::Claude => Some(("Claude", CLAUDE_TOKEN)),
            Self::Glm => Some(("GLM", GLM_TOKEN)),
            Self::Codex => Some(("Codex", CODEX_ENROLLMENT)),
        }
    }
}

struct Spec {
    argv: Vec<String>,
    outputs: Vec<String>,
}

impl Spec {
    fn parse(value: &Value) -> Result<Self, String> {
        fn strings(value: &Value, key: &str) -> Result<Vec<String>, String> {
            value[key]
                .as_array()
                .ok_or_else(|| format!("{key} must be an array of strings"))?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{key} must be an array of strings"))
                })
                .collect()
        }
        let argv = strings(value, "argv")?;
        if argv.first().is_none_or(|program| program.trim().is_empty())
            || argv.iter().any(|arg| arg.contains('\0'))
        {
            return Err("argv requires a nonempty program and NUL-free arguments".into());
        }
        let outputs = strings(value, "outputs")?;
        validate_paths(&outputs)?;
        Ok(Self { argv, outputs })
    }
}

pub(super) fn managed_directory(config: &Config) -> Result<&Path, String> {
    config
        .launcher
        .parent()
        .ok_or_else(|| "missing managed worker directory".into())
}

pub(super) fn providers(config: &Config, submitter: &Submitter) -> Vec<&'static str> {
    if !submitter.llm {
        return Vec::new();
    }
    // An installed credential or enrollment marker identifies a configured
    // route. Dispatch reports broken metadata, launcher or login separately.
    let Ok(directory) = managed_directory(config) else {
        return Vec::new();
    };
    [Route::Claude, Route::Glm, Route::Codex]
        .into_iter()
        .filter_map(|route| {
            let (_, marker) = route.broker()?;
            match fs::symlink_metadata(directory.join(marker)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                _ => Some(route.label()),
            }
        })
        .collect()
}

struct Installation {
    launcher: PathBuf,
    launcher_sha256: String,
}

#[derive(Debug)]
pub(super) struct CommandError {
    pub(super) reason: Uncertainty,
    pub(super) detail: String,
}

impl From<String> for CommandError {
    fn from(detail: String) -> Self {
        Self {
            reason: Uncertainty::ExecutionPreparationFailed,
            detail,
        }
    }
}

impl Installation {
    fn load(config: &Config, route: Route) -> Result<Self, String> {
        let directory = managed_directory(config)?;
        let fixture = config.configured_submitter.is_some();
        let owner = if fixture { effective_uid() } else { 0 };
        let label = route.label();
        protected_directory(directory, owner, fixture)?;
        if let Some((provider, marker)) = route.broker() {
            let group = worker_group(config, &format!("the {provider} broker"))?;
            if route == Route::Codex {
                codex_enrollment(directory, owner, fixture)?;
                protected_file(&directory.join("voff"), owner, fixture, true, label)?;
            } else {
                credential(&directory.join(marker), owner, group, fixture, provider)?;
            }
        }
        let launcher = directory.join(format!("launch-{label}"));
        let launcher_sha256 = checksum(protected_file(&launcher, owner, fixture, true, label)?)?;
        protected_file(&directory.join("nono"), owner, fixture, true, label)?;
        Ok(Self {
            launcher,
            launcher_sha256,
        })
    }

    fn preflight(&self, route: Route, profile: Option<&Path>) -> Result<(), CommandError> {
        let Some((provider, _)) = route.broker() else {
            return Ok(());
        };
        let mut check = Command::new(&self.launcher);
        check.arg("--check");
        if let Some(profile) = profile {
            check.arg(profile);
        }
        let (status, output) = run_preflight(&mut check, profile.is_some(), CHECK_TIMEOUT)
            .map_err(|error| match error.kind() {
                io::ErrorKind::TimedOut => CommandError {
                    reason: Uncertainty::BrokerCheckTimedOut,
                    detail: format!("managed {provider} launcher check timed out; ask the worker administrator to check its CLI and policy"),
                },
                _ => CommandError {
                    reason: Uncertainty::BrokerCheckFailed,
                    detail: format!("cannot check the managed {provider} launcher: {error}"),
                },
            })?;
        if !status.success() {
            return Err(CommandError {
                reason: Uncertainty::BrokerCheckFailed,
                detail: format!("managed {provider} launcher check failed; ask the worker administrator to check its CLI and policy"),
            });
        }
        let expected = format!("voff-{}-profile-v1\n", route.label());
        if profile.is_some() && output != expected.as_bytes() {
            return Err(CommandError {
                reason: Uncertainty::BrokerCheckFailed,
                detail: format!("managed {provider} launcher does not support submitter profiles; ask the worker administrator to upgrade it"),
            });
        }
        Ok(())
    }
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining)
}

fn check_output(stdout: &mut ChildStdout, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut descriptor = libc::pollfd {
        fd: stdout.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut bytes = [0; CHECK_OUTPUT_LIMIT + 1];
    let mut length = 0;
    loop {
        let millis = remaining(deadline)?.as_millis().max(1) as libc::c_int;
        // The pipe is open and this process is its only reader.
        let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if ready == 0 {
            continue;
        }
        match stdout.read(&mut bytes[length..]) {
            Ok(0) => return Ok(bytes[..length].to_vec()),
            Ok(count) => length += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
        if length > CHECK_OUTPUT_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "launcher check output exceeds its size limit",
            ));
        }
    }
}

fn wait_for_check(child: &mut Child, deadline: Instant) -> io::Result<ExitStatus> {
    loop {
        let remaining = remaining(deadline)?;
        if let Some(status) = child.try_wait()? {
            return Ok(status);
        }
        std::thread::sleep(remaining.min(CHECK_POLL));
    }
}

fn run_preflight(
    command: &mut Command,
    capture_profile_marker: bool,
    timeout: Duration,
) -> io::Result<(ExitStatus, Vec<u8>)> {
    command
        .env_clear()
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    command.stdout(if capture_profile_marker {
        Stdio::piped()
    } else {
        Stdio::null()
    });
    let deadline = Instant::now() + timeout;
    let mut child = cancel::spawn(command)?;
    let result = (|| {
        // Read to EOF before reaping. A descendant holding the pipe open
        // can time out even after the launcher has exited.
        let output = child
            .stdout
            .take()
            .map(|mut stdout| check_output(&mut stdout, deadline))
            .transpose()?
            .unwrap_or_default();
        let status = wait_for_check(&mut child, deadline)?;
        Ok((status, output))
    })();
    if result.is_err() {
        // Keep the group leader unreaped until after sending the last signal.
        let _ = cancel::request_stop(child.id() as libc::pid_t, libc::SIGKILL);
        let _ = wait_for_check(&mut child, Instant::now() + CHECK_REAP_TIMEOUT);
    }
    result
}

fn historical_claude_digest(config: &Config) -> Result<String, String> {
    let fixture = config.configured_submitter.is_some();
    let owner = if fixture { effective_uid() } else { 0 };
    let path = managed_directory(config)?.join("claude-profile.json");
    checksum(protected_file(&path, owner, fixture, false, "claude")?)
}

pub(super) fn protected_directory(
    directory: &Path,
    owner: u32,
    fixture: bool,
) -> Result<(), String> {
    if fixture {
        directory_metadata(directory, owner)?;
    } else {
        for directory in directory.ancestors() {
            directory_metadata(directory, owner)?;
            crate::access::no_acl(directory)?;
        }
    }
    Ok(())
}

fn directory_metadata(path: &Path, owner: u32) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(err)?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err("unsafe directory containing the managed worker execution policy".into());
    }
    Ok(())
}

fn nofollow_open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn protected_file(
    path: &Path,
    owner: u32,
    fixture: bool,
    executable: bool,
    label: &str,
) -> Result<File, String> {
    let file = nofollow_open(path).map_err(|error| {
        format!(
            "cannot open managed {label} file {}: {error}",
            path.display()
        )
    })?;
    let metadata = file.metadata().map_err(err)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7022 != 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || (executable && metadata.mode() & 0o111 == 0)
    {
        return Err(format!("unsafe managed {label} file {}", path.display()));
    }
    if !fixture {
        crate::access::no_acl(path)?;
    }
    Ok(file)
}

pub(super) fn worker_group(config: &Config, feature: &str) -> Result<u32, String> {
    #[cfg(test)]
    if config.configured_submitter.is_some() {
        return Ok(unsafe { libc::getegid() });
    }
    let uninstalled = || format!("{feature} requires the installed voffworker account");
    if config.configured_submitter.is_some() || config.account != "voffworker" {
        return Err(uninstalled());
    }
    crate::worker_account_ids()?
        .filter(|(uid, _)| *uid == effective_uid())
        .map(|(_, gid)| gid)
        .ok_or_else(uninstalled)
}

fn credential(
    path: &Path,
    owner: u32,
    group: u32,
    fixture: bool,
    provider: &str,
) -> Result<(), String> {
    // The controller establishes safety and readability without reading
    // credential bytes. The managed launcher owns the broker configuration.
    let unsafe_file = || format!("the installed {provider} token file is unsafe or unreadable");
    let file = nofollow_open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            format!("the {provider} credential broker is not configured on this worker")
        } else {
            unsafe_file()
        }
    })?;
    let metadata = file.metadata().map_err(err)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.gid() != group
        || metadata.mode() & 0o7777 != 0o640
        || metadata.nlink() != 1
        || metadata.len() == 0
    {
        return Err(unsafe_file());
    }
    if !fixture {
        crate::access::no_acl(path)?;
    }
    Ok(())
}

fn checksum(file: File) -> Result<String, String> {
    let mut bytes = Vec::new();
    file.take(CONFIG_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > CONFIG_FILE_LIMIT {
        return Err("managed execution policy or launcher exceeds its size limit".into());
    }
    crate::digest(&bytes)
}

fn codex_enrollment(directory: &Path, owner: u32, fixture: bool) -> Result<(), String> {
    let path = directory.join(CODEX_ENROLLMENT);
    if !snapshot::exists(&path)? {
        return Err("the Codex credential broker is not configured on this worker".into());
    }
    let file = protected_file(&path, owner, fixture, false, "Codex enrollment")?;
    let metadata = file.metadata().map_err(err)?;
    if metadata.mode() & 0o7777 != 0o644 || metadata.len() != CODEX_ENROLLMENT_CONTENT.len() as u64
    {
        return Err("unsafe managed Codex enrollment marker".into());
    }
    let mut content = Vec::new();
    file.take(CODEX_ENROLLMENT_CONTENT.len() as u64 + 1)
        .read_to_end(&mut content)
        .map_err(err)?;
    if content != CODEX_ENROLLMENT_CONTENT {
        return Err("invalid managed Codex enrollment marker".into());
    }
    Ok(())
}

pub(super) fn launch(
    config: &Config,
    submitter: &Submitter,
    id: &str,
    request: &Value,
) -> Result<Value, String> {
    let fields = [
        "v",
        "op",
        "id",
        "mode",
        "provider",
        "argv",
        "outputs",
        "profile",
        isolation::SIBLING,
        proof_room_dispatch::FIELD,
        proof_room_dispatch::DEADLINE_CONTRACT,
        proof_room_dispatch::PROVER_TIMEOUT,
        job_deadline::FIELD,
        crate::job_timing::FIELD,
    ];
    if request
        .as_object()
        .is_none_or(|request| request.keys().any(|key| !fields.contains(&key.as_str())))
    {
        return Err("snapshot execution request contains an unsupported field".into());
    }
    let mut dispatch = request.clone();
    dispatch.as_object_mut().unwrap().remove("profile");
    if dispatch.to_string().len() >= DISPATCH_LIMIT {
        return Err(format!(
            "snapshot execution request excluding profile exceeds {DISPATCH_LIMIT} bytes"
        ));
    }
    let proof_room = ProofRoom::parse(request)?;
    let timeout = job_deadline::parse(request)?;
    let timing_sensitive = crate::job_timing::requested(request)?;
    let prover_timeout = proof_room_dispatch::prover_timeout(request)?;
    if proof_room.is_some() && request.get(isolation::SIBLING).is_some() {
        return Err("proof-room execution cannot use isolation-smoke fixtures".into());
    }
    if owned_receipt(config, &submitter.name, id)?["kind"] != "snapshot" {
        return Err("dispatch requires an owned snapshot job".into());
    }
    let _workspace = stage_lock(&config.control(id), false)?;
    let locked = registry(config)?;
    let mut receipt = locked.observe(&submitter.name, id)?;
    let mode = field(request, "mode")?;
    if !receipt["mode"].is_null() {
        if receipt["mode"] != mode
            || receipt.get("provider") != request.get("provider")
            || receipt["argv"] != request["argv"]
            || receipt["outputs"] != request["outputs"]
        {
            return Err(
                "conflict: snapshot execution mode, provider, arguments, or outputs changed".into(),
            );
        }
        if receipt.get(isolation::SIBLING) != request.get(isolation::SIBLING) {
            return Err("conflict: snapshot isolation sibling changed".into());
        }
        if receipt.get(proof_room_dispatch::FIELD) != request.get(proof_room_dispatch::FIELD) {
            return Err("conflict: snapshot proof-room option changed".into());
        }
        if job_deadline::parse(&receipt)? != timeout {
            return Err("conflict: snapshot execution timeout changed".into());
        }
        if crate::job_timing::requested(&receipt)? != timing_sensitive {
            return Err("conflict: snapshot timing-sensitive setting changed".into());
        }
        if proof_room_dispatch::prover_timeout(&receipt)? != prover_timeout {
            return Err("conflict: snapshot prover timeout changed".into());
        }
        if !proof_room_dispatch::same_deadline_contract(&receipt, request) {
            return Err("conflict: snapshot proof-room deadline contract changed".into());
        }
        let pinned = Route::parse(&receipt)?.pinned();
        match (receipt.get(pinned.receipt_field), request.get("profile")) {
            (None, None) if proof_room.is_none() => {}
            (Some(pinned), Some(Value::String(profile)))
                if pinned == true
                    && receipt["policy_sha256"] == crate::digest(profile.as_bytes())? => {}
            _ => return Err("conflict: snapshot execution profile changed".into()),
        }
        return Ok(result(&receipt));
    }
    if receipt["state"] != "staged" {
        return Err("snapshot must be staged before execution".into());
    }
    if mode == "llm" && !submitter.llm {
        return Err("the worker administrator must grant llm mode to this submitter".into());
    }
    let route = Route::parse(request)?;
    let spec = Spec::parse(request)?;
    let pinned = route.pinned();
    let profile = field(request, "profile").map_err(|_| {
        format!(
            "{} execution requires profile as a JSON string",
            pinned.label
        )
    })?;
    let digest = route.admit(profile)?;
    snapshot::verify_workspace(config, &submitter.name, id, None)?;
    if proof_room.is_some() {
        crate::proof_room::validate(&config.workspace(id))?;
    }
    let installation = Installation::load(config, route)?;
    if request.get(isolation::SIBLING).is_some() {
        isolation::admit(config, &submitter.name, id, request)?;
    }
    let control = config.control(id);
    let profile_path = pinned.persist(&control, profile)?;
    let locked = if route.broker().is_some() {
        // The stage lock keeps this job's workspace and profile stable while
        // other jobs continue to use the registry during the broker check.
        drop(locked);
        if let Err(error) = installation.preflight(route, Some(&profile_path)) {
            fs::remove_file(&profile_path).map_err(err)?;
            sync_dir(&control)?;
            return Err(error.detail);
        }
        let locked = registry(config)?;
        if locked.observe(&submitter.name, id)? != receipt {
            return Err("conflict: staged snapshot changed during broker check".into());
        }
        locked
    } else {
        locked
    };
    if let Some(sibling) = request.get(isolation::SIBLING) {
        receipt[isolation::SIBLING] = sibling.clone();
    }
    if let Some(selection) = proof_room {
        receipt[proof_room_dispatch::FIELD] = selection.wire_value();
    }
    if let Some(contract) = request.get(proof_room_dispatch::DEADLINE_CONTRACT) {
        receipt[proof_room_dispatch::DEADLINE_CONTRACT] = contract.clone();
    }
    if let Some(timeout) = timeout {
        receipt[job_deadline::FIELD] = json!(timeout);
    }
    if timing_sensitive {
        receipt[crate::job_timing::FIELD] = json!(true);
    }
    if let Some(timeout) = prover_timeout {
        receipt[proof_room_dispatch::PROVER_TIMEOUT] = json!(timeout);
    }
    receipt["mode"] = json!(mode);
    receipt["argv"] = json!(spec.argv);
    receipt["outputs"] = json!(spec.outputs);
    receipt[pinned.receipt_field] = json!(true);
    receipt["policy_sha256"] = json!(digest);
    if route.broker().is_some() {
        receipt["provider"] = json!(route.label());
    }
    receipt["launcher"] = json!(installation.launcher);
    receipt["launcher_sha256"] = json!(installation.launcher_sha256);
    accept_launch(&locked, id, receipt)
}

pub(super) fn command(config: &Config, id: &str, receipt: &Value) -> Result<Command, CommandError> {
    let route = Route::parse(receipt)?;
    let spec = Spec::parse(receipt)?;
    let proof_room = ProofRoom::parse(receipt)?;
    if proof_room.is_some() && receipt.get(isolation::SIBLING).is_some() {
        return Err("proof-room execution cannot use isolation-smoke fixtures"
            .to_owned()
            .into());
    }
    let submitter = field(receipt, "submitter")?;
    snapshot::verify_workspace(config, submitter, id, None)?;
    let pinned = route.pinned();
    let profile = match receipt.get(pinned.receipt_field) {
        Some(value) if value == true => {
            Some(pinned.verify(&config.control(id), field(receipt, "policy_sha256")?)?)
        }
        None if route == Route::Claude && proof_room.is_none() => None,
        _ if route == Route::Standard => {
            return Err("legacy standard dispatch has no pinned submitter profile"
                .to_owned()
                .into());
        }
        _ => {
            let (provider, _) = route.broker().expect("an LLM route");
            return Err(format!("{provider} dispatch has an invalid pinned profile record").into());
        }
    };
    let installation = Installation::load(config, route)?;
    if receipt["launcher_sha256"] != installation.launcher_sha256
        || receipt["launcher"] != json!(installation.launcher)
        || (route == Route::Claude
            && profile.is_none()
            && receipt["policy_sha256"] != historical_claude_digest(config)?)
    {
        let label = route.label();
        return Err(CommandError {
            reason: Uncertainty::LauncherChanged,
            detail: format!("configured {label} launcher or policy changed after dispatch"),
        });
    }
    installation.preflight(route, profile.as_deref())?;
    if let Some(selection) = proof_room {
        let profile = profile
            .as_deref()
            .ok_or("missing pinned proof-room profile".to_owned())?;
        return Ok(crate::proof_room::command(
            &config.workspace(id),
            &installation.launcher,
            profile,
            selection == ProofRoom::Qualification,
        )?);
    }
    let mut command = Command::new(installation.launcher);
    command.arg(config.workspace(id));
    if let Some(profile) = profile {
        command.arg(profile);
    }
    command.args(spec.argv);
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preflight_bounds_output_and_process_wait() {
        let mut oversized = Command::new("/bin/sh");
        oversized.args(["-c", "printf '%065d' 0"]);
        let error = run_preflight(&mut oversized, true, Duration::from_secs(3)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);

        // A descendant can retain stdout after the launcher has exited.
        // A launcher can also close stdout and continue running indefinitely.
        for script in ["/bin/sleep 5 & exit", "exec 1>&-; exec /bin/sleep 5"] {
            let mut command = Command::new("/bin/sh");
            command.args(["-c", script]);
            let started = Instant::now();
            let error = run_preflight(&mut command, true, Duration::from_millis(200)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut);
            assert!(started.elapsed() < Duration::from_secs(3));
        }
    }
}
