use super::{
    check_identity, io_error, job_command, private_dir, public_job, random_id, require_private,
    resolve_config, result, rpc,
    snapshot::{authenticated_route, authenticated_submitter, control_request, validate_id},
    ssh_command, storage_root, Configured, Route,
};
use crate::job_deadline;
use crate::job_timing;
use crate::proof_room_dispatch::{self, ProofRoom};
use crate::prover_status::{OUTPUTS_RECOVERY_STARTED_MS, OUTPUTS_SEALED_MS, OUTPUTS_SEAL_FAILED};
use crate::snapshot::{
    open_optional_regular, open_regular, open_root, prepare, validate_manifest, validate_paths,
    Entry, Manifest, OutputManifest, COLLECTION_ACK_REQUIRED, COLLECTION_VERIFIED_MS,
    MAX_MANIFEST_BYTES, MAX_OUTPUT_CHUNK, OUTPUT_SEALED_MS,
};
use crate::{uncertainty, WORKER_REQUEST_LIMIT};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Read, Write},
    num::NonZeroU64,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    path::{Path, PathBuf},
    process::Command,
};

const EXEC_ARGUMENTS_LIMIT: usize = 8192;
const STANDARD_PROFILE: DispatchProfile<'static> = DispatchProfile {
    name: "STANDARD",
    suffix: "",
    contents: include_str!("../../scripts/standard-profile.json"),
};
const CLAUDE_PROFILE: DispatchProfile<'static> = DispatchProfile {
    name: "Claude LLM",
    suffix: "-llm-claude",
    contents: include_str!("../../scripts/claude-profile.json"),
};
const GLM_PROFILE: DispatchProfile<'static> = DispatchProfile {
    name: "GLM LLM",
    suffix: "-llm-glm",
    contents: include_str!("../../scripts/glm-profile.json"),
};
const CODEX_PROFILE: DispatchProfile<'static> = DispatchProfile {
    name: "Codex LLM",
    suffix: "-llm-codex",
    contents: include_str!("../../scripts/codex-profile.json"),
};
pub(super) const VIEW_LIMIT: usize = 16 * 1024;

struct DispatchProfile<'a> {
    name: &'static str,
    suffix: &'static str,
    contents: &'a str,
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub(super) fn control(
    route: &Route,
    request: Value,
    limit: usize,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    result(rpc(
        &mut |route, body| control_request(route, body, limit, command),
        route,
        request,
    )?)
}

pub(crate) fn execute(
    config: Option<&Path>,
    host: Option<&str>,
    request: Value,
) -> Result<(), String> {
    let Configured {
        route, state_dir, ..
    } = resolve_config(config, host)?;
    let submitter = authenticated_submitter(&route, &mut ssh_command)?;
    let view = execute_on(&route, &submitter, &state_dir, request, &mut ssh_command)?;
    println!("{view}");
    Ok(())
}

pub(super) fn exec_request(
    id: &str,
    mode: &str,
    provider: Option<&str>,
    outputs: &[&str],
    argv: &[String],
) -> Result<Value, String> {
    exec_request_with_options(id, mode, provider, outputs, argv, ExecOptions::default())
}

#[derive(Default)]
pub(crate) struct ExecOptions {
    pub(crate) proof_room: Option<ProofRoom>,
    pub(crate) timeout: Option<NonZeroU64>,
    pub(crate) prover_timeout: Option<NonZeroU64>,
    pub(crate) timing_sensitive: bool,
}

pub(crate) fn exec_request_with_options(
    id: &str,
    mode: &str,
    provider: Option<&str>,
    outputs: &[&str],
    argv: &[String],
    options: ExecOptions,
) -> Result<Value, String> {
    validate_id(id)?;
    match (mode, provider) {
        ("standard", None) | ("llm", Some("claude" | "glm" | "codex")) => {}
        ("standard", Some(_)) => return Err("--provider requires --mode llm".into()),
        ("llm", None) => return Err("--mode llm requires --provider claude, glm or codex".into()),
        ("llm", Some(_)) => return Err("--provider must be claude, glm or codex".into()),
        _ => return Err("--mode must be standard or llm".into()),
    }
    let mut request = json!({"v":1,"op":"exec-snapshot","id":id,"mode":mode,"outputs":outputs});
    if options.timing_sensitive {
        request[job_timing::FIELD] = json!(true);
    }
    if let Some(timeout) = options.timeout {
        request[job_deadline::FIELD] = json!(timeout);
    }
    if let Some(timeout) = options.prover_timeout {
        request[proof_room_dispatch::PROVER_TIMEOUT] = json!(timeout);
    }
    if let Some(selection) = options.proof_room {
        if !argv.is_empty() {
            return Err("proof-room execution takes no program arguments".into());
        }
        request[proof_room_dispatch::FIELD] = selection.wire_value();
        request[proof_room_dispatch::DEADLINE_CONTRACT] = json!(true);
        request["argv"] = json!([proof_room_dispatch::PROGRAM]);
    } else {
        if argv.first().is_none_or(|program| program.trim().is_empty())
            || argv.iter().any(|argument| argument.contains('\0'))
        {
            return Err("supply a program and arguments without NUL bytes after --".into());
        }
        request["argv"] = json!(argv);
    }
    if let Some(provider) = provider {
        request["provider"] = json!(provider);
    }
    ProofRoom::parse(&request)?;
    proof_room_dispatch::prover_timeout(&request)?;
    check_request_size(&request, EXEC_ARGUMENTS_LIMIT)?;
    validate_paths(
        &outputs
            .iter()
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>(),
    )?;
    Ok(request)
}

fn check_request_size(request: &Value, limit: usize) -> Result<(), String> {
    if request.to_string().len() >= limit {
        return Err("exec request exceeds the worker request size limit".into());
    }
    Ok(())
}

fn read_profile(path: &Path, name: &str) -> Result<Option<String>, String> {
    let path_error = |error| {
        io_error(
            &format!("read retained {name} profile {}", path.display()),
            error,
        )
    };
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(path_error(error)),
    };
    let metadata = file.metadata().map_err(path_error)?;
    require_private(&metadata, false)
        .map_err(|_| format!("unsafe retained {name} profile {}", path.display()))?;
    let mut profile = String::new();
    file.take(WORKER_REQUEST_LIMIT as u64)
        .read_to_string(&mut profile)
        .map_err(path_error)?;
    if profile.is_empty() || profile.len() == WORKER_REQUEST_LIMIT {
        return Err(format!(
            "invalid retained {name} profile length at {}",
            path.display()
        ));
    }
    Ok(Some(profile))
}

fn publish_profile(parent: &File, path: &Path, profile: &DispatchProfile) -> Result<bool, String> {
    let temp = path.with_file_name(format!(".write-{}", random_id()?));
    let path_error = |error| {
        io_error(
            &format!("retain {} profile {}", profile.name, path.display()),
            error,
        )
    };
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)
        .map_err(path_error)?;
    let result = file
        .write_all(profile.contents.as_bytes())
        .and_then(|()| file.sync_all())
        .and_then(|()| publish(parent, &temp, path));
    match result {
        Ok(()) => Ok(true),
        Err(error) => {
            let _ = fs::remove_file(&temp);
            if error.kind() == io::ErrorKind::AlreadyExists {
                Ok(false)
            } else {
                Err(path_error(error))
            }
        }
    }
}

fn bind_profile(
    route: &Route,
    submitter: &str,
    state_dir: &Path,
    request: &mut Value,
    default: &DispatchProfile,
) -> Result<(), String> {
    let root = storage_root(state_dir, "dispatches", true)?
        .ok_or("configured dispatch storage is missing")?;
    let parent = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&root)
        .map_err(|error| io_error("open dispatch storage", error))?;
    // Keep the key independent of changes to the serialized Route or its SSH proxy.
    let relay = route
        .relay
        .as_ref()
        .map(|relay| (&relay.host, &relay.socket));
    let route_bytes = serde_json::to_vec(&(
        &route.worker,
        &route.account,
        &route.ssh_alias,
        &route.ssh_config,
        relay,
        submitter,
    ))
    .map_err(|error| error.to_string())?;
    let route_digest = crate::digest(&route_bytes)?;
    let id = request["id"].as_str().expect("validated request ID");
    // STANDARD's empty suffix preserves the key used by earlier submitters.
    let path = root.join(format!("{id}-{route_digest}{}.json", default.suffix));
    if let Some(profile) = read_profile(&path, default.name)? {
        request["profile"] = json!(profile);
    } else {
        request["profile"] = json!(default.contents);
        check_request_size(request, WORKER_REQUEST_LIMIT)?;
        if !publish_profile(&parent, &path, default)? {
            // A different submitter process may have retained another version's default.
            let profile = read_profile(&path, default.name)?
                .ok_or_else(|| format!("retained {} profile disappeared", default.name))?;
            request["profile"] = json!(profile);
        }
    }
    check_request_size(request, WORKER_REQUEST_LIMIT)?;
    parent
        .sync_all()
        .map_err(|error| io_error(&format!("sync retained {} profile", default.name), error))
}

fn dispatch_profile(request: &Value) -> Result<DispatchProfile<'static>, String> {
    match (request["mode"].as_str(), request["provider"].as_str()) {
        (Some("standard"), None) => Ok(STANDARD_PROFILE),
        (Some("llm"), Some("claude")) => Ok(CLAUDE_PROFILE),
        (Some("llm"), Some("glm")) => Ok(GLM_PROFILE),
        (Some("llm"), Some("codex")) => Ok(CODEX_PROFILE),
        _ => Err("invalid mode or provider in exec request".into()),
    }
}

pub(super) fn execute_on(
    route: &Route,
    submitter: &str,
    state_dir: &Path,
    mut request: Value,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let profile = dispatch_profile(&request)?;
    bind_profile(route, submitter, state_dir, &mut request, &profile)?;
    let id = request["id"].as_str().expect("validated request ID");
    let value = control(route, request.clone(), VIEW_LIMIT, command).map_err(|error| {
        format!(
            "{error}. Check voff status {id} on the selected worker before changing the request"
        )
    })?;
    execution_view(&value, route, submitter, &request, profile.name)
}

fn execution_view(
    value: &Value,
    route: &Route,
    submitter: &str,
    request: &Value,
    profile_name: &str,
) -> Result<Value, String> {
    let id = request["id"].as_str().expect("validated request ID");
    let view = public_job(value, route, submitter, Some(id))?;
    let profile = request["profile"]
        .as_str()
        .ok_or_else(|| format!("missing dispatched {profile_name} profile"))?;
    let accepted_state = match view["state"].as_str() {
        Some(
            "running" | "cancelling" | "cancelled" | "completed" | "uncertain" | "not_started"
            | "cleaned",
        ) => true,
        Some("cleaning") => crate::not_started::Reason::read(&view).is_some(),
        _ => false,
    };
    if view["policy_sha256"] != crate::digest(profile.as_bytes())? {
        return Err(format!(
            "worker acknowledged a different {profile_name} profile digest"
        ));
    }
    if view["kind"] != "snapshot"
        || view["mode"] != request["mode"]
        || view["provider"] != request["provider"]
        || job_timing::requested(&view)? != job_timing::requested(request)?
        || value["argv"] != request["argv"]
        || view.get(proof_room_dispatch::FIELD) != request.get(proof_room_dispatch::FIELD)
        || view.get(job_deadline::FIELD) != request.get(job_deadline::FIELD)
        || view.get(proof_room_dispatch::PROVER_TIMEOUT)
            != request.get(proof_room_dispatch::PROVER_TIMEOUT)
        || !proof_room_dispatch::same_deadline_contract(&view, request)
        || value.get(crate::worker::isolation::SIBLING)
            != request.get(crate::worker::isolation::SIBLING)
        || view["outputs"] != request["outputs"]
        || !accepted_state
        || value["accepted_ms"].as_u64().is_none()
    {
        return Err("worker acknowledgment does not match the exec request".into());
    }
    Ok(view)
}

pub(crate) fn cancel(config: Option<&Path>, host: Option<&str>, id: &str) -> Result<(), String> {
    validate_id(id)?;
    let (route, submitter) = authenticated_route(config, host)?;
    let receipt = control(
        &route,
        json!({"v":1, "op":"cancel", "id":id}),
        VIEW_LIMIT,
        &mut super::ssh_command,
    )?;
    let view = cancellation_view(&receipt, &route, &submitter, id)?;
    writeln!(io::stdout().lock(), "{view}")
        .map_err(|error| format!("write cancellation receipt: {error}"))
}

fn cancellation_view(
    receipt: &Value,
    route: &Route,
    submitter: &str,
    id: &str,
) -> Result<Value, String> {
    let view = public_job(receipt, route, submitter, Some(id))?;
    if !matches!(
        view["state"].as_str(),
        Some(
            "cancelling"
                | "cancelled"
                | "completed"
                | "uncertain"
                | "not_started"
                | "cleaning"
                | "cleaned"
        )
    ) {
        return Err("worker returned an invalid state for cancellation".into());
    }
    Ok(view)
}

pub(crate) fn clean(
    config: Option<&Path>,
    host: Option<&str>,
    id: &str,
    hash: &str,
) -> Result<(), String> {
    validate_id(id)?;
    if !is_sha256(hash) {
        return Err(
            "--digest must be the 64 lowercase hexadecimal characters from verified collection"
                .into(),
        );
    }
    let (route, submitter) = authenticated_route(config, host)?;
    let view = clean_on(&route, &submitter, id, hash, &mut super::ssh_command)?;
    println!("{view}");
    Ok(())
}

pub(super) fn clean_on(
    route: &Route,
    submitter: &str,
    id: &str,
    hash: &str,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let value = control(
        route,
        json!({"v":1,"op":"clean-snapshot","id":id,"manifest_sha256":hash}),
        VIEW_LIMIT,
        command,
    )?;
    let view = public_job(&value, route, submitter, Some(id))?;
    if view["kind"] != "snapshot"
        || view["state"] != "cleaned"
        || view["output_manifest_sha256"] != hash
        || view["cleaned_ms"].as_u64().is_none()
    {
        return Err("worker acknowledgment does not match the requested cleanup".into());
    }
    Ok(view)
}

pub(super) fn output_manifest(
    value: &Value,
    route: &Route,
    submitter: &str,
    id: &str,
) -> Result<(OutputManifest, String), String> {
    check_identity(value, route, Some(submitter))?;
    if value["id"].as_str() != Some(id) {
        return Err("worker returned a different job ID".into());
    }
    let manifest = OutputManifest {
        files: Vec::<Entry>::deserialize(&value["files"])
            .map_err(|_| "invalid worker output manifest")?,
        absent: value
            .get("absent")
            .map(Vec::<String>::deserialize)
            .transpose()
            .map_err(|_| "invalid absent paths in worker output manifest")?,
    };
    match (
        value.get(proof_room_dispatch::FIELD),
        value.get("stop_reason"),
        manifest.absent.is_some(),
    ) {
        (None, None, false) => {}
        (None, Some(reason), true) if reason == "prover_timeout" => {}
        (Some(Value::Bool(true)), None, true) => {
            let paths = manifest.sorted_paths();
            if paths.is_empty()
                || paths.iter().any(|path| {
                    !path.starts_with("room/") && *path != proof_room_dispatch::TRACE_PATH
                })
            {
                return Err("invalid output paths in successful proof-room handback".into());
            }
        }
        _ => return Err("worker output manifest does not match the recorded handback".into()),
    }
    manifest.validate()?;
    let encoded = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    if encoded.len() > MAX_MANIFEST_BYTES {
        return Err("worker output manifest exceeds the size limit".into());
    }
    let hash = crate::digest(&encoded)?;
    if value["manifest_sha256"].as_str() != Some(&hash) {
        return Err("worker output manifest digest does not match".into());
    }
    Ok((manifest, hash))
}

pub(super) fn collection_ack_required(manifest: &Value) -> Result<bool, String> {
    match manifest.get(COLLECTION_ACK_REQUIRED) {
        None => Ok(false),
        Some(Value::Bool(true)) => Ok(true),
        Some(_) => Err("invalid worker collection confirmation capability".into()),
    }
}

pub(super) fn verify_collection_on(
    route: &Route,
    submitter: &str,
    id: &str,
    hash: &str,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<u64, String> {
    let reply = control(
        route,
        json!({"v":1,"op":"verify-collection","id":id,"manifest_sha256":hash}),
        VIEW_LIMIT,
        command,
    )
    .map_err(|error| {
        if route.relay.is_some()
            && error.contains("operation is not allowed through the submitter relay")
        {
            format!("{error}. Upgrade the submitter relay to the current voff release")
        } else {
            error
        }
    })?;
    check_identity(&reply, route, Some(submitter))?;
    if reply["id"] != id || reply["manifest_sha256"] != hash {
        return Err("worker confirmation does not match the collected job and manifest".into());
    }
    reply[COLLECTION_VERIFIED_MS]
        .as_u64()
        .ok_or_else(|| "worker confirmation is missing the collection verification time".into())
}

pub(super) fn output_chunk(
    value: &Value,
    route: &Route,
    submitter: &str,
    hash: &str,
    request: &Value,
    length: usize,
) -> Result<Vec<u8>, String> {
    check_identity(value, route, Some(submitter))?;
    if value["id"] != request["id"]
        || value["manifest_sha256"].as_str() != Some(hash)
        || value["path"] != request["path"]
        || value["offset"] != request["offset"]
    {
        return Err(
            "worker output chunk does not match the requested job, manifest, file, or offset"
                .into(),
        );
    }
    decode_output_chunk(value, length)
}

fn decode_output_chunk(value: &Value, length: usize) -> Result<Vec<u8>, String> {
    let data = value["data_hex"]
        .as_str()
        .filter(|data| !data.is_empty() && data.len() % 2 == 0 && data.len() <= length * 2)
        .ok_or("invalid worker output chunk size")?;
    let digit = |byte| -> Result<u8, String> {
        match byte {
            b'0'..=b'9' => Ok(byte - b'0'),
            b'a'..=b'f' => Ok(byte - b'a' + 10),
            _ => Err("invalid hexadecimal data in worker output chunk".into()),
        }
    };
    data.as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Ok((digit(pair[0])? << 4) | digit(pair[1])?))
        .collect()
}

fn protected_parent(path: &Path) -> Result<(), String> {
    for directory in path.ancestors() {
        let metadata = fs::symlink_metadata(directory)
            .map_err(|error| format!("inspect collection parent {directory:?}: {error}"))?;
        let uid = unsafe { libc::geteuid() };
        let root_sticky = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && !root_sticky)
        {
            return Err(format!(
                "collection requires a protected parent directory at {directory:?}"
            ));
        }
        if cfg!(target_os = "macos") {
            let listing = std::process::Command::new("/bin/ls")
                .env_clear()
                .env("LC_ALL", "C")
                .args(["-lde", "--"])
                .arg(directory)
                .output()
                .map_err(|error| format!("inspect collection parent permissions: {error}"))?;
            if !listing.status.success()
                || String::from_utf8_lossy(&listing.stdout)
                    .lines()
                    .skip(1)
                    .any(|line| line.split_ascii_whitespace().any(|word| word == "allow"))
            {
                return Err(format!(
                    "collection parent permits shared access at {directory:?}"
                ));
            }
        }
    }
    Ok(())
}

pub(super) struct Destination {
    path: PathBuf,
    parent: File,
}

impl Destination {
    pub(super) fn open(path: &Path) -> Result<Self, String> {
        let name = path
            .file_name()
            .ok_or("--dest requires a new destination directory name")?;
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let parent = parent
            .canonicalize()
            .map_err(|error| format!("open collection parent {parent:?}: {error}"))?;
        protected_parent(&parent)?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&parent)
            .map_err(|error| format!("open collection parent {parent:?}: {error}"))?;
        Ok(Self {
            path: parent.join(name),
            parent: directory,
        })
    }

    fn unchanged_parent(&self) -> Result<(), String> {
        let path = self.path.parent().expect("canonical parent");
        let current = fs::symlink_metadata(path)
            .map_err(|error| format!("inspect collection parent: {error}"))?;
        let opened = self
            .parent
            .metadata()
            .map_err(|error| format!("inspect open collection parent: {error}"))?;
        if !current.is_dir() || (current.dev(), current.ino()) != (opened.dev(), opened.ino()) {
            return Err("collection parent changed during transfer".into());
        }
        Ok(())
    }

    fn sync_publication(&self) -> Result<(), String> {
        self.unchanged_parent()?;
        self.parent
            .sync_all()
            .map_err(|error| format!("finish collection publication: {error}"))
    }
}

struct Staging(Option<PathBuf>);

impl Drop for Staging {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir_all(path);
        }
    }
}

fn publish(parent: &File, old: &Path, new: &Path) -> io::Result<()> {
    let name = |path: &Path| {
        CString::new(path.file_name().expect("file or directory name").as_bytes()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "NUL in file or directory name")
        })
    };
    let old = name(old)?;
    let new = name(new)?;
    let fd = parent.as_raw_fd();
    // Both names are relative to the pinned parent. Exclusive rename never replaces a destination.
    #[cfg(target_os = "macos")]
    let result =
        unsafe { libc::renameatx_np(fd, old.as_ptr(), fd, new.as_ptr(), libc::RENAME_EXCL) };
    #[cfg(target_os = "linux")]
    let result =
        unsafe { libc::renameat2(fd, old.as_ptr(), fd, new.as_ptr(), libc::RENAME_NOREPLACE) };
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    let result = {
        let _ = (fd, old, new);
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "exclusive rename unavailable",
        ));
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn output_directories(manifest: &Manifest) -> HashSet<&Path> {
    manifest
        .files
        .iter()
        .flat_map(|entry| {
            Path::new(&entry.path)
                .ancestors()
                .skip(1)
                .filter(|path| !path.as_os_str().is_empty())
        })
        .collect()
}

fn verify_absent(path: &Path, absent: &[String]) -> Result<(), String> {
    if absent.is_empty() {
        return Ok(());
    }
    let root = open_root(path)?;
    for missing in absent {
        if open_optional_regular(&root, missing)
            .map_err(|error| format!("cannot verify absent output {missing:?}: {error}"))?
            .is_some()
        {
            return Err(format!(
                "declared absent output {missing:?} exists at the collection destination"
            ));
        }
    }
    Ok(())
}

fn sync_output_directories(root: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut directories: Vec<_> = output_directories(manifest).into_iter().collect();
    directories.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
    for relative in directories
        .into_iter()
        .chain(std::iter::once(Path::new("")))
    {
        let path = root.join(relative);
        open_root(&path)?
            .sync_all()
            .map_err(|error| format!("finish collection directory {path:?}: {error}"))?;
    }
    Ok(())
}

fn verify_existing(
    destination: &Destination,
    manifest: &Manifest,
    absent: &[String],
) -> Result<(), String> {
    let path = &destination.path;
    private_dir(path)?;
    protected_parent(path)?;
    let directories = output_directories(manifest);
    let mut pending = vec![path.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)
            .map_err(|error| format!("read collection directory {directory:?}: {error}"))?
        {
            let entry = entry.map_err(|error| format!("read collection entry: {error}"))?;
            let candidate = entry.path();
            let relative = candidate
                .strip_prefix(path)
                .expect("child of collection directory");
            let metadata = fs::symlink_metadata(&candidate)
                .map_err(|error| format!("inspect collection entry {candidate:?}: {error}"))?;
            if metadata.is_dir() && directories.contains(relative) {
                require_private(&metadata, true)
                    .map_err(|_| format!("unsafe collection directory {candidate:?}"))?;
                pending.push(candidate);
            } else if metadata.is_file()
                && relative.to_str().is_some_and(|name| {
                    manifest
                        .files
                        .binary_search_by(|entry| entry.path.as_str().cmp(name))
                        .is_ok()
                })
            {
                require_private(&metadata, false)
                    .map_err(|_| format!("unsafe collected file {candidate:?}"))?;
                if metadata.nlink() != 1 {
                    return Err(format!("unexpected hard link at {candidate:?}"));
                }
            } else {
                return Err(format!("unexpected collection entry {candidate:?}"));
            }
        }
    }
    let (actual, _) = prepare(path)?;
    if actual != *manifest {
        return Err(format!(
            "existing collection at {path:?} differs from the worker manifest"
        ));
    }
    verify_absent(path, absent)?;
    let root = open_root(path)?;
    for entry in &manifest.files {
        open_regular(&root, &entry.path)
            .and_then(|(file, _)| file.sync_all())
            .map_err(|error| format!("finish existing output {:?}: {error}", entry.path))?;
    }
    sync_output_directories(path, manifest)?;
    destination.sync_publication()
}

fn verify_or_create(
    destination: &Destination,
    manifest: &Manifest,
    absent: &[String],
    mut read: impl FnMut(&Entry, u64, usize) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    destination.unchanged_parent()?;
    match fs::symlink_metadata(&destination.path) {
        Ok(_) => return verify_existing(destination, manifest, absent),
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(format!("inspect collection destination: {error}"))
        }
        Err(_) => {}
    }
    let parent = destination.path.parent().expect("canonical parent");
    let temp = parent.join(format!(".voff-collect-{}", random_id()?));
    DirBuilder::new()
        .mode(0o700)
        .create(&temp)
        .map_err(|error| format!("create private collection directory {temp:?}: {error}"))?;
    let mut staging = Staging(Some(temp.clone()));
    private_dir(&temp)?;
    for entry in &manifest.files {
        let path = temp.join(&entry.path);
        let parent = path.parent().expect("file under collection directory");
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(parent)
            .map_err(|error| format!("create output directory {parent:?}: {error}"))?;
        let mode = if entry.executable { 0o700 } else { 0o600 };
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .map_err(|error| format!("create private output {:?}: {error}", entry.path))?;
        let mut digest = Sha256::new();
        let mut offset = 0;
        while offset < entry.size {
            let length = (entry.size - offset).min(MAX_OUTPUT_CHUNK as u64) as usize;
            let bytes = read(entry, offset, length)?;
            if bytes.is_empty() || bytes.len() > length {
                return Err(format!("unexpected output length for {:?}", entry.path));
            }
            digest.update(&bytes);
            file.write_all(&bytes)
                .map_err(|error| format!("write output {:?}: {error}", entry.path))?;
            offset += bytes.len() as u64;
        }
        if format!("{:x}", digest.finalize()) != entry.sha256 {
            return Err(format!(
                "collected output digest differs for {:?}",
                entry.path
            ));
        }
        file.set_permissions(Permissions::from_mode(mode))
            .and_then(|()| file.sync_all())
            .map_err(|error| format!("finish private output {:?}: {error}", entry.path))?;
    }
    verify_absent(&temp, absent)?;
    sync_output_directories(&temp, manifest)?;
    destination.unchanged_parent()?;
    match publish(&destination.parent, &temp, &destination.path) {
        Ok(()) => staging.0 = None,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return verify_existing(destination, manifest, absent)
        }
        Err(error) => {
            return Err(format!(
                "publish collection at {:?}: {error}",
                destination.path
            ))
        }
    }
    destination.sync_publication()
}

pub(crate) fn collect(
    config: Option<&Path>,
    host: Option<&str>,
    id: &str,
    destination: &Path,
) -> Result<(), String> {
    validate_id(id)?;
    let destination = Destination::open(destination)?;
    let Configured { route, host, .. } = resolve_config(config, host)?;
    let submitter = authenticated_submitter(&route, &mut ssh_command)?;
    let view = collect_on(
        &route,
        &submitter,
        id,
        &destination,
        &mut super::ssh_command,
    )
    .map_err(|error| {
        if error.starts_with(
            "worker rejected request: \"declared outputs are missing from this completed STANDARD snapshot",
        ) {
            let status = job_command("status", id, &host, config, &route);
            let discard = job_command("discard", id, &host, config, &route);
            return format!(
                "{error}\nCheck the outcome with {status}. Use voff retrieve to save each declared output you need.\n\
                 To accept permanent loss of the uncollected workspace, run {discard} --incomplete."
            );
        }
        if !error.starts_with("worker rejected request: \"cannot open declared output ")
            && !error.starts_with("worker rejected request: \"cannot seal prover timeout handback:")
        {
            return error;
        }
        let status = job_command("status", id, &host, config, &route);
        let logs = job_command("logs", id, &host, config, &route);
        let discard = job_command("discard", id, &host, config, &route);
        format!(
            "{error}\nCheck status with {status} and read retained logs with {logs}.\n\
             Use voff retrieve to save one declared output for diagnosis.\n\
             Retry collection if you can resolve the error. If status confirms a failed job or a \
             verified prover timeout with a failed output seal, run {discard} --failed to accept \
             permanent loss of uncollected files."
        )
    })?;
    println!("{view}");
    Ok(())
}

pub(super) fn collect_on(
    route: &Route,
    submitter: &str,
    id: &str,
    destination: &Destination,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let value = control(
        route,
        json!({"v":1,"op":"collect-snapshot","id":id}),
        MAX_MANIFEST_BYTES + VIEW_LIMIT,
        command,
    )?;
    let (OutputManifest { files, absent }, hash) = output_manifest(&value, route, submitter, id)?;
    let ack_required = collection_ack_required(&value)?;
    let recovery = value.get(OUTPUTS_RECOVERY_STARTED_MS);
    let failure = value.get(OUTPUTS_SEAL_FAILED);
    let sealed = value.get(OUTPUTS_SEALED_MS);
    if (recovery.is_some() || failure.is_some() || sealed.is_some())
        && (value["stop_reason"] != "prover_timeout"
            || (recovery.is_none() && failure.is_none())
            || recovery.is_some_and(|value| !value.is_u64())
            || failure.is_some_and(|value| value != true)
            || sealed.and_then(Value::as_u64).is_none())
    {
        return Err("invalid recovered prover timeout seal evidence".into());
    }
    let manifest = Manifest { files };
    verify_or_create(
        destination,
        &manifest,
        absent.as_deref().unwrap_or_default(),
        |entry, offset, length| {
            let request = json!({"v":1,"op":"read-output","id":id,"path":entry.path,"offset":offset,"limit":MAX_OUTPUT_CHUNK});
            let value = control(
                route,
                request.clone(),
                MAX_OUTPUT_CHUNK * 2 + VIEW_LIMIT,
                command,
            )?;
            output_chunk(&value, route, submitter, &hash, &request, length)
        },
    )?;
    let verified_ms = if ack_required {
        Some(verify_collection_on(route, submitter, id, &hash, command).map_err(|error| {
            format!("Collection was saved at {:?}, but worker confirmation failed: {error}. Repeat the same voff collect command with that destination to confirm it", destination.path)
        })?)
    } else {
        None
    };
    let mut view = json!({
        "id":id, "worker":route.worker, "account":route.account, "submitter":submitter,
        "manifest_sha256":hash, "files":manifest.files, "destination":destination.path,
    });
    if let Some(verified_ms) = verified_ms {
        view[COLLECTION_VERIFIED_MS] = json!(verified_ms);
    }
    if let Some(absent) = absent {
        view["absent"] = json!(absent);
        if let Some(reason) = value.get("stop_reason") {
            view["stop_reason"] = reason.clone();
        } else {
            view[proof_room_dispatch::FIELD] = ProofRoom::Run.wire_value();
        }
    }
    for (field, evidence) in [
        (OUTPUTS_RECOVERY_STARTED_MS, recovery),
        (OUTPUTS_SEAL_FAILED, failure),
        (OUTPUTS_SEALED_MS, sealed),
    ] {
        if let Some(evidence) = evidence {
            view[field] = evidence.clone();
        }
    }
    Ok(view)
}

pub(crate) fn retrieve(
    config: Option<&Path>,
    host: Option<&str>,
    id: &str,
    path: &str,
    destination: &Path,
    diagnostic: bool,
) -> Result<(), String> {
    validate_id(id)?;
    validate_paths(&[path.to_owned()])?;
    let destination = Destination::open(destination)?;
    let (route, submitter) = authenticated_route(config, host)?;
    let view = retrieve_on(
        &route,
        &submitter,
        id,
        path,
        &destination,
        diagnostic,
        &mut ssh_command,
    )?;
    writeln!(io::stdout().lock(), "{view}")
        .map_err(|error| format!("write retrieval receipt: {error}"))
}

fn check_retrieval_provenance(value: &Value, diagnostic: bool) -> Result<(), String> {
    if diagnostic {
        if value["diagnostic_copy"] != true
            || value["state"] != "uncertain"
            || value[uncertainty::FIELD] != json!(uncertainty::Reason::ControllerLeaseLost)
            || value.get("exit_code") != Some(&Value::Null)
            || value.get("signal") != Some(&Value::Null)
            || [
                "stop_reason",
                "manifest_sha256",
                "output_manifest_sha256",
                OUTPUT_SEALED_MS,
                OUTPUTS_SEALED_MS,
                "collected_ms",
                COLLECTION_VERIFIED_MS,
                COLLECTION_ACK_REQUIRED,
            ]
            .iter()
            .any(|field| !value[*field].is_null())
        {
            return Err("worker returned invalid provenance for diagnostic retrieval".into());
        }
    } else if !value["diagnostic_copy"].is_null() || !value[uncertainty::FIELD].is_null() {
        return Err(
            "worker returned unexpected diagnostic provenance for ordinary retrieval".into(),
        );
    }
    Ok(())
}

fn retrieved_file(
    value: &Value,
    route: &Route,
    submitter: &str,
    id: &str,
    path: &str,
    diagnostic: bool,
) -> Result<Manifest, String> {
    check_identity(value, route, Some(submitter))?;
    if value["id"].as_str() != Some(id) {
        return Err("worker returned a different job ID".into());
    }
    check_retrieval_provenance(value, diagnostic)?;
    if !diagnostic {
        match (value["state"].as_str(), &value["stop_reason"]) {
            (Some("completed" | "cancelled"), Value::Null) => {}
            (Some("cancelled"), reason) if reason == "timeout" || reason == "prover_timeout" => {}
            _ => return Err("worker returned an invalid terminal state for retrieval".into()),
        }
        let code = &value["exit_code"];
        let signal = &value["signal"];
        if !(code.is_null() || code.as_u64().is_some_and(|code| code <= 255))
            || !(signal.is_null()
                || signal
                    .as_u64()
                    .is_some_and(|signal| (1..=127).contains(&signal)))
            || (!code.is_null() && !signal.is_null())
        {
            return Err("worker returned an invalid native outcome for retrieval".into());
        }
    }
    let file = Entry::deserialize(&value["file"]).map_err(|_| "invalid retrieved file entry")?;
    if file.path != path {
        return Err("worker returned a different output path".into());
    }
    let manifest = Manifest { files: vec![file] };
    validate_manifest(&manifest)?;
    Ok(manifest)
}

fn retrieved_chunk(
    value: &Value,
    route: &Route,
    submitter: &str,
    request: &Value,
    length: usize,
    diagnostic: bool,
) -> Result<Vec<u8>, String> {
    check_identity(value, route, Some(submitter))?;
    if value["id"] != request["id"]
        || value["path"] != request["path"]
        || value["offset"] != request["offset"]
    {
        return Err("worker output chunk does not match the requested job, file, or offset".into());
    }
    check_retrieval_provenance(value, diagnostic)?;
    decode_output_chunk(value, length)
}

pub(super) fn retrieve_on(
    route: &Route,
    submitter: &str,
    id: &str,
    path: &str,
    destination: &Destination,
    diagnostic: bool,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let (inspect, read) = if diagnostic {
        ("inspect-diagnostic-output", "read-diagnostic-output-file")
    } else {
        ("inspect-output", "read-output-file")
    };
    let value = control(
        route,
        json!({"v":1,"op":inspect,"id":id,"path":path}),
        VIEW_LIMIT,
        command,
    )?;
    let manifest = retrieved_file(&value, route, submitter, id, path, diagnostic)?;
    verify_or_create(destination, &manifest, &[], |entry, offset, length| {
        let request =
            json!({"v":1,"op":read,"id":id,"path":entry.path,"offset":offset,"limit":length});
        let value = control(
            route,
            request.clone(),
            MAX_OUTPUT_CHUNK * 2 + VIEW_LIMIT,
            command,
        )?;
        retrieved_chunk(&value, route, submitter, &request, length, diagnostic)
    })?;
    let entry = &manifest.files[0];
    let mut view = json!({
        "id":id, "worker":route.worker, "account":route.account, "submitter":submitter,
        "state":value["state"], "exit_code":value["exit_code"], "signal":value["signal"],
        "path":entry.path, "size":entry.size, "sha256":entry.sha256, "executable":entry.executable,
        "destination":destination.path,
    });
    if diagnostic {
        view["diagnostic_copy"] = value["diagnostic_copy"].clone();
        view[uncertainty::FIELD] = value[uncertainty::FIELD].clone();
    }
    if let Some(reason) = value["stop_reason"].as_str() {
        view["stop_reason"] = json!(reason);
    }
    Ok(view)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::Temp;
    use std::{os::unix::fs::symlink, sync::Barrier, thread};

    const ID: &str = "0123456789abcdef0123456789abcdef";

    fn manifest(data: &[u8]) -> Manifest {
        Manifest {
            files: vec![Entry {
                path: "nested/output".into(),
                size: data.len() as u64,
                sha256: crate::digest(data).unwrap(),
                executable: true,
            }],
        }
    }

    fn fixture_route() -> Route {
        Route {
            worker: "worker".into(),
            account: "account".into(),
            ssh_alias: "fixture".into(),
            ssh_config: None,
            relay: None,
            nono: None,
        }
    }

    fn worker_reply(op: &str, reply: Option<Value>) -> Command {
        let wire = reply.map(|result| json!({"v":1,"ok":true,"result":result}).to_string());
        let mut process = Command::new("/bin/sh");
        process
            .args([
                "-c",
                "read -r request && case \"$request\" in *\"$1\"*) printf '%s' \"$2\";; *) exit 81;; esac",
                "fixture",
                &format!("\"op\":\"{op}\""),
                wire.as_deref().unwrap_or_default(),
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        process
    }

    #[test]
    fn collection_rechecks_published_files_after_a_lost_confirmation_reply() {
        let temp = Temp::new();
        let route = fixture_route();
        let destination = Destination::open(&temp.0.join("results")).unwrap();
        let files = manifest(b"done").files;
        let output = OutputManifest {
            files,
            absent: None,
        };
        let hash = crate::digest(&serde_json::to_vec(&output).unwrap()).unwrap();
        let mut sealed = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "manifest_sha256":hash,
        });
        let mut confirmation = sealed.clone();
        confirmation[COLLECTION_VERIFIED_MS] = json!(123);
        let mut chunk = sealed.clone();
        chunk["path"] = json!("nested/output");
        chunk["offset"] = json!(0);
        chunk["data_hex"] = json!("646f6e65");
        sealed[COLLECTION_ACK_REQUIRED] = json!(true);
        sealed["files"] = json!(output.files);
        let mut calls = [
            ("collect-snapshot", Some(sealed.clone())),
            ("read-output", Some(chunk)),
            ("verify-collection", None),
            ("collect-snapshot", Some(sealed)),
            ("verify-collection", Some(confirmation)),
        ]
        .into_iter();
        let mut command = |_: &Route| {
            let (op, reply) = calls.next().expect("unexpected worker operation");
            if op == "verify-collection" {
                assert_eq!(
                    fs::read(destination.path.join("nested/output")).unwrap(),
                    b"done"
                );
            }
            worker_reply(op, reply)
        };
        let lost = collect_on(&route, "submitter", ID, &destination, &mut command).unwrap_err();
        assert!(
            lost.contains("Repeat the same voff collect command"),
            "{lost}"
        );
        let recovered = collect_on(&route, "submitter", ID, &destination, &mut command).unwrap();
        assert_eq!(recovered[COLLECTION_VERIFIED_MS], 123);
        assert_eq!(recovered["manifest_sha256"], hash);
        assert!(calls.next().is_none());
    }

    #[test]
    fn diagnostic_retrieval_verifies_the_inspected_bytes_before_publishing() {
        let temp = Temp::new();
        let route = fixture_route();
        let destination = Destination::open(&temp.0.join("diagnostic copy")).unwrap();
        let source = manifest(b"done");
        let file = &source.files[0];
        let path = &file.path;
        let provenance = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "diagnostic_copy":true,"state":"uncertain","uncertainty_reason":"controller_lease_lost",
            "exit_code":null,"signal":null,
        });
        let mut inspected = provenance.clone();
        inspected["file"] = json!(file);
        let mut chunk = provenance.clone();
        chunk["path"] = json!(path);
        chunk["offset"] = json!(0);
        chunk["data_hex"] = json!("646f6e65");
        let mut changed = chunk.clone();
        changed["data_hex"] = json!("6c617465");
        let mut calls = [
            ("inspect-diagnostic-output", inspected.clone()),
            ("read-diagnostic-output-file", changed),
            ("inspect-diagnostic-output", inspected.clone()),
            ("read-diagnostic-output-file", chunk),
            ("inspect-diagnostic-output", inspected),
        ]
        .into_iter();
        let mut transfer = || {
            retrieve_on(
                &route,
                "submitter",
                ID,
                path,
                &destination,
                true,
                &mut |_| {
                    let (operation, reply) = calls.next().expect("unexpected worker operation");
                    worker_reply(operation, Some(reply))
                },
            )
        };
        let error = transfer().unwrap_err();
        assert!(error.contains("collected output digest differs"), "{error}");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
        let receipt = transfer().unwrap();
        let mut expected = provenance;
        expected["path"] = json!(path);
        expected["size"] = json!(4);
        expected["sha256"] = json!(file.sha256);
        expected["executable"] = json!(true);
        expected["destination"] = json!(destination.path);
        assert_eq!(receipt, expected);
        assert_eq!(fs::read(destination.path.join(path)).unwrap(), b"done");
        assert_eq!(transfer().unwrap(), receipt);
        assert!(calls.next().is_none());
    }

    #[test]
    fn standard_retry_uses_exact_profile_retained_before_the_first_dispatch() {
        let temp = Temp::new();
        let route = fixture_route();
        let argv = ["/bin/true".into()];
        let request = exec_request(ID, "standard", None, &[], &argv).unwrap();
        let retained = temp.0.join("dispatches");
        let error = execute_on(&route, "submitter", &temp.0, request, &mut |_| {
            let path = fs::read_dir(&retained)
                .unwrap()
                .next()
                .unwrap()
                .unwrap()
                .path();
            let route_digest =
                crate::digest(br#"["worker","account","fixture",null,null,"submitter"]"#).unwrap();
            assert_eq!(path, retained.join(format!("{ID}-{route_digest}.json")));
            assert_eq!(
                fs::read(&path).unwrap(),
                STANDARD_PROFILE.contents.as_bytes()
            );
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o600);
            Command::new(temp.0.join("unavailable-transport"))
        })
        .unwrap_err();
        assert!(error.contains("start SSH"), "{error}");

        let mut retry = exec_request(ID, "standard", None, &[], &argv).unwrap();
        let oversized = " ".repeat(WORKER_REQUEST_LIMIT);
        let changed_default = DispatchProfile {
            contents: &oversized,
            ..STANDARD_PROFILE
        };
        bind_profile(&route, "submitter", &temp.0, &mut retry, &changed_default).unwrap();
        assert_eq!(
            retry["profile"].as_str().unwrap().as_bytes(),
            STANDARD_PROFILE.contents.as_bytes()
        );

        let updated = DispatchProfile {
            contents: "{\n  \"meta\": {\"name\": \"updated\"}\n}\n",
            ..STANDARD_PROFILE
        };
        let next_id = "123456789abcdef0123456789abcdef0";
        let mut next = exec_request(next_id, "standard", None, &[], &argv).unwrap();
        bind_profile(&route, "submitter", &temp.0, &mut next, &updated).unwrap();
        assert_eq!(next["profile"], updated.contents);
        bind_profile(&route, "another-submitter", &temp.0, &mut retry, &updated).unwrap();
        assert_eq!(retry["profile"], updated.contents);

        let relay = Route {
            ssh_alias: String::new(),
            relay: Some(super::super::RelayRoute {
                socket: temp.0.join("relay.sock"),
                host: "fixture".into(),
            }),
            ..route
        };
        bind_profile(&relay, "submitter", &temp.0, &mut retry, &updated).unwrap();
        assert_eq!(retry["profile"], updated.contents);
        bind_profile(&relay, "submitter", &temp.0, &mut retry, &STANDARD_PROFILE).unwrap();
        assert_eq!(retry["profile"], updated.contents);
    }

    #[test]
    fn claude_retry_keeps_its_exact_profile_across_default_changes_and_other_modes() {
        let temp = Temp::new();
        let route = fixture_route();
        let argv = ["/bin/true".into()];
        let mut standard = exec_request(ID, "standard", None, &[], &argv).unwrap();
        bind_profile(
            &route,
            "submitter",
            &temp.0,
            &mut standard,
            &STANDARD_PROFILE,
        )
        .unwrap();
        let submit_claude = |id| exec_request(id, "llm", Some("claude"), &[], &argv).unwrap();
        let previous = DispatchProfile {
            contents: include_str!("../../tests/fixtures/claude-profile-0.1.25.json"),
            ..CLAUDE_PROFILE
        };
        assert_ne!(previous.contents, CLAUDE_PROFILE.contents);
        let mut first = submit_claude(ID);
        bind_profile(&route, "submitter", &temp.0, &mut first, &previous).unwrap();
        assert_eq!(first["profile"], previous.contents);
        let mut glm = exec_request(ID, "llm", Some("glm"), &[], &argv).unwrap();
        let glm_profile = dispatch_profile(&glm).unwrap();
        bind_profile(&route, "submitter", &temp.0, &mut glm, &glm_profile).unwrap();
        assert_eq!(glm["profile"], GLM_PROFILE.contents);

        let mut retry = submit_claude(ID);
        bind_profile(&route, "submitter", &temp.0, &mut retry, &CLAUDE_PROFILE).unwrap();
        assert_eq!(first, retry);
        assert_eq!(retry["profile"], previous.contents);
        let mut standard_retry = exec_request(ID, "standard", None, &[], &argv).unwrap();
        bind_profile(
            &route,
            "submitter",
            &temp.0,
            &mut standard_retry,
            &STANDARD_PROFILE,
        )
        .unwrap();
        assert_eq!(standard_retry, standard);

        let mut next = submit_claude("123456789abcdef0123456789abcdef0");
        bind_profile(&route, "submitter", &temp.0, &mut next, &CLAUDE_PROFILE).unwrap();
        assert_eq!(next["profile"], CLAUDE_PROFILE.contents);
        let mut glm_retry = exec_request(ID, "llm", Some("glm"), &[], &argv).unwrap();
        bind_profile(&route, "submitter", &temp.0, &mut glm_retry, &GLM_PROFILE).unwrap();
        assert_eq!(glm_retry, glm);
    }

    #[test]
    fn concurrent_first_dispatches_use_one_retained_standard_profile() {
        let temp = Temp::new();
        let route = fixture_route();
        let barrier = Barrier::new(2);
        let bind = |contents| {
            let argv = ["/bin/true".into()];
            let mut request = exec_request(ID, "standard", None, &[], &argv).unwrap();
            barrier.wait();
            let profile = DispatchProfile {
                contents,
                ..STANDARD_PROFILE
            };
            bind_profile(&route, "submitter", &temp.0, &mut request, &profile).unwrap();
            request["profile"].as_str().unwrap().to_owned()
        };
        let updated = "{\"meta\":{\"name\":\"updated\"}}\n";
        let (first, second) = thread::scope(|scope| {
            let first = scope.spawn(|| bind(STANDARD_PROFILE.contents));
            let second = scope.spawn(|| bind(updated));
            (first.join().unwrap(), second.join().unwrap())
        });
        assert_eq!(first, second);
        assert!([STANDARD_PROFILE.contents, updated].contains(&first.as_str()));
        assert_eq!(fs::read_dir(temp.0.join("dispatches")).unwrap().count(), 1);
    }

    #[test]
    fn publishes_verified_outputs_and_replays_by_checking_existing_files_only() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("collected")).unwrap();
        let data = b"\x00\xffout\n";
        let manifest = manifest(data);
        let mut calls = 0;
        verify_or_create(&destination, &manifest, &[], |_, offset, _| {
            calls += 1;
            let offset = offset as usize;
            Ok(data[offset..(offset + 2).min(data.len())].to_vec())
        })
        .unwrap();
        assert_eq!(calls, 3);
        let file = destination.path.join("nested/output");
        assert_eq!(fs::read(&file).unwrap(), data);
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
        let no_download =
            |_: &Entry, _offset, _length| panic!("downloaded into an existing collection");
        verify_or_create(&destination, &manifest, &[], no_download).unwrap();

        fs::create_dir(destination.path.join("extra-empty")).unwrap();
        assert!(verify_or_create(&destination, &manifest, &[], no_download).is_err());
        fs::remove_dir(destination.path.join("extra-empty")).unwrap();
        let renamed = temp.0.join("symlink-target");
        fs::rename(&file, &renamed).unwrap();
        symlink(&renamed, &file).unwrap();
        assert!(verify_or_create(&destination, &manifest, &[], no_download).is_err());
        assert_eq!(fs::read(renamed).unwrap(), data);
    }

    #[test]
    fn proof_handback_checks_absence_on_the_destination_volume() {
        let temp = Temp::new();
        let probe = temp.0.join("Ä.lean");
        fs::write(&probe, b"").unwrap();
        let folds_case = temp.0.join("ä.lean").exists();
        fs::remove_file(probe).unwrap();

        let destination = Destination::open(&temp.0.join("collected")).unwrap();
        let data = b"partial proof";
        let mut manifest = manifest(data);
        manifest.files[0].path = "nested/Ä.lean".into();
        let absent = vec!["nested/ä.lean".into()];
        let read = |_: &Entry, _: u64, _: usize| Ok(data.to_vec());

        let initial = verify_or_create(&destination, &manifest, &absent, read);
        if folds_case {
            assert!(initial.unwrap_err().contains("declared absent output"));
            assert!(!destination.path.exists());
            verify_or_create(&destination, &manifest, &[], read).unwrap();
        } else {
            initial.unwrap();
            assert!(!destination.path.join(&absent[0]).exists());
        }
        let no_download =
            |_: &Entry, _: u64, _: usize| panic!("downloaded into an existing collection");
        let replay = verify_or_create(&destination, &manifest, &absent, no_download);
        if folds_case {
            assert!(replay.unwrap_err().contains("declared absent output"));
        } else {
            replay.unwrap();
        }
        assert_eq!(
            fs::read(destination.path.join(&manifest.files[0].path)).unwrap(),
            data
        );
    }

    #[test]
    fn failed_download_and_publication_race_preserve_the_destination() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("collected")).unwrap();
        let manifest = manifest(b"expected");
        let bad_digest = verify_or_create(&destination, &manifest, &[], |_, _, length| {
            Ok(vec![42; length])
        });
        assert!(bad_digest.unwrap_err().contains("digest differs"));
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
        let lost_reply = verify_or_create(&destination, &manifest, &[], |_, _, _| {
            Err("lost reply".into())
        });
        assert_eq!(lost_reply.unwrap_err(), "lost reply");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);

        let raced = verify_or_create(&destination, &manifest, &[], |_, _, _| {
            DirBuilder::new()
                .mode(0o700)
                .create(&destination.path)
                .unwrap();
            fs::write(destination.path.join("marker"), b"preserve me").unwrap();
            Ok(b"expected".to_vec())
        });
        assert!(raced.is_err());
        assert_eq!(
            fs::read(destination.path.join("marker")).unwrap(),
            b"preserve me"
        );
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 1);
    }

    #[test]
    fn authenticated_reply_checks_command_output_manifest_and_chunk_bindings() {
        let route = fixture_route();
        let request = json!({
            "id":ID,"mode":"standard","argv":["/bin/echo",""],"outputs":["nested/output"],
            "profile": STANDARD_PROFILE.contents,
        });
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "kind":"snapshot","state":"running","accepted_ms":0,"mode":"standard",
            "argv":request["argv"],"outputs":request["outputs"],"policy_sha256":"a".repeat(64)
        });
        assert_eq!(
            execution_view(&reply, &route, "submitter", &request, STANDARD_PROFILE.name)
                .unwrap_err(),
            "worker acknowledged a different STANDARD profile digest"
        );
        reply["policy_sha256"] =
            json!(crate::digest(STANDARD_PROFILE.contents.as_bytes()).unwrap());
        assert!(
            execution_view(&reply, &route, "submitter", &request, STANDARD_PROFILE.name).is_ok()
        );
        let mut rejected_launch = reply.clone();
        rejected_launch["state"] = json!("not_started");
        rejected_launch["not_started_reason"] = json!("launcher_changed");
        rejected_launch["finished_ms"] = json!(1);
        rejected_launch["exit_code"] = Value::Null;
        rejected_launch["signal"] = Value::Null;
        let ack = |reply: &Value| {
            execution_view(reply, &route, "submitter", &request, STANDARD_PROFILE.name)
        };
        assert_eq!(ack(&rejected_launch).unwrap()["state"], "not_started");
        rejected_launch["signal"] = json!(15);
        assert_eq!(ack(&rejected_launch).unwrap()["state"], "uncertain");
        reply["argv"] = json!(["/bin/echo"]);
        assert!(
            execution_view(&reply, &route, "submitter", &request, STANDARD_PROFILE.name).is_err()
        );

        let manifest = manifest(b"binary");
        let hash = crate::digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        reply["files"] = json!(manifest.files);
        reply["manifest_sha256"] = json!(hash);
        assert!(output_manifest(&reply, &route, "submitter", ID).is_ok());
        reply["files"][0]["size"] = json!(7);
        assert!(output_manifest(&reply, &route, "submitter", ID).is_err());

        let request = json!({"id":ID,"path":"nested/output","offset":1});
        reply["path"] = json!("nested/output");
        reply["offset"] = json!(1);
        reply["data_hex"] = json!("00ff");
        assert_eq!(
            output_chunk(&reply, &route, "submitter", &hash, &request, 4).unwrap(),
            [0, 255]
        );
        reply["offset"] = json!(2);
        assert!(output_chunk(&reply, &route, "submitter", &hash, &request, 4).is_err());
        reply["offset"] = json!(1);
        assert!(output_chunk(&reply, &route, "submitter", &hash, &request, 1).is_err());
    }

    #[test]
    fn retrieval_rejects_mismatched_metadata_and_chunk_replies() {
        let route = fixture_route();
        let source = manifest(b"\0\xff");
        let path = &source.files[0].path;
        let mut reply = json!({
            "id":ID, "worker":"worker", "account":"account", "submitter":"submitter",
            "state":"cancelled", "exit_code":null, "signal":15, "stop_reason":"timeout",
            "file":source.files[0],
        });
        let verify = |reply: &Value| retrieved_file(reply, &route, "submitter", ID, path, false);
        assert_eq!(verify(&reply).unwrap(), source);
        for (field, changed) in [
            ("id", json!("other")),
            ("worker", json!("other")),
            ("account", json!("other")),
            ("submitter", json!("other")),
            ("state", json!("uncertain")),
            ("stop_reason", json!("unrecognized")),
            ("exit_code", json!(1)),
        ] {
            let mut invalid = reply.clone();
            invalid[field] = changed;
            assert!(verify(&invalid).is_err(), "accepted changed {field}");
        }
        for (field, changed) in [
            ("path", json!("nested/sibling")),
            ("size", json!(crate::snapshot::MAX_TOTAL_BYTES + 1)),
            ("sha256", json!("g".repeat(64))),
            ("executable", json!(0)),
        ] {
            let mut invalid = reply.clone();
            invalid["file"][field] = changed;
            assert!(verify(&invalid).is_err(), "accepted changed {field}");
        }

        let request = json!({"id":ID,"path":path,"offset":1});
        reply["path"] = json!(path);
        reply["offset"] = json!(1);
        reply["data_hex"] = json!("ff");
        let read = |reply: &Value| retrieved_chunk(reply, &route, "submitter", &request, 1, false);
        assert_eq!(read(&reply).unwrap(), [255]);
        for (field, changed) in [
            ("id", json!("other")),
            ("submitter", json!("other")),
            ("path", json!("nested/sibling")),
            ("offset", json!(0)),
            ("data_hex", json!("ffff")),
            ("data_hex", json!("zz")),
        ] {
            let mut invalid = reply.clone();
            invalid[field] = changed;
            assert!(read(&invalid).is_err(), "accepted changed {field}");
        }
    }

    #[test]
    fn diagnostic_retrieval_requires_provenance_on_inspection_and_each_chunk() {
        let route = fixture_route();
        let source = manifest(b"\xff");
        let file = &source.files[0];
        let request = json!({"id":ID,"path":file.path,"offset":0});
        let reply = json!({
            "id":ID, "worker":"worker", "account":"account", "submitter":"submitter",
            "diagnostic_copy":true, "state":"uncertain", "uncertainty_reason":"controller_lease_lost",
            "exit_code":null, "signal":null, "file":file,
            "path":file.path, "offset":0, "data_hex":"ff",
        });
        let inspect =
            |reply: &Value| retrieved_file(reply, &route, "submitter", ID, &file.path, true);
        let read = |reply: &Value| retrieved_chunk(reply, &route, "submitter", &request, 1, true);
        assert_eq!(inspect(&reply).unwrap(), source);
        assert_eq!(read(&reply).unwrap(), [255]);
        for (field, replacement) in [
            ("worker", json!("another-worker")),
            ("account", json!("another-account")),
            ("submitter", json!("another-submitter")),
            ("id", json!("another-job")),
            ("diagnostic_copy", json!(false)),
            ("diagnostic_copy", json!("true")),
            ("state", json!("completed")),
            ("uncertainty_reason", json!("controller_start_failed")),
            ("exit_code", json!(0)),
            ("signal", json!(15)),
            ("stop_reason", json!("timeout")),
            ("manifest_sha256", json!("a".repeat(64))),
        ] {
            let mut invalid = reply.clone();
            invalid[field] = replacement;
            assert!(inspect(&invalid).is_err(), "inspection accepted {field}");
            assert!(read(&invalid).is_err(), "chunk accepted {field}");
        }
        for field in [
            "diagnostic_copy",
            "state",
            "uncertainty_reason",
            "exit_code",
            "signal",
        ] {
            let mut invalid = reply.clone();
            invalid.as_object_mut().unwrap().remove(field);
            assert!(inspect(&invalid).is_err(), "inspection omitted {field}");
            assert!(read(&invalid).is_err(), "chunk omitted {field}");
        }
        let mut ordinary = reply;
        ordinary["state"] = json!("completed");
        assert!(retrieved_file(&ordinary, &route, "submitter", ID, &file.path, false).is_err());
        assert!(retrieved_chunk(&ordinary, &route, "submitter", &request, 1, false).is_err());
    }

    #[test]
    fn proof_handback_digest_authenticates_absent_paths() {
        let route = fixture_route();
        let manifest = OutputManifest {
            files: manifest(b"binary").files,
            absent: Some(vec!["room/Proof.lean".into()]),
        };
        let hash = crate::digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "files":manifest.files,"absent":manifest.absent,"stop_reason":"prover_timeout",
            "manifest_sha256":hash,
        });
        assert_eq!(
            output_manifest(&reply, &route, "submitter", ID).unwrap().0,
            manifest
        );
        reply["absent"] = json!(["room/REPORT.md"]);
        assert!(output_manifest(&reply, &route, "submitter", ID).is_err());
        reply["absent"] = json!(["harness/events.jsonl"]);
        assert!(output_manifest(&reply, &route, "submitter", ID)
            .unwrap_err()
            .contains("trace"));
        reply["absent"] = json!(["room/Proof.lean"]);
        reply["stop_reason"] = json!("timeout");
        assert!(output_manifest(&reply, &route, "submitter", ID).is_err());
    }

    #[test]
    fn successful_proof_handback_requires_an_explicit_valid_manifest() {
        let route = fixture_route();
        let mut entry = manifest(b"counterexample").files.remove(0);
        entry.path = "room/REPORT.md".into();
        let mut manifest = OutputManifest {
            files: vec![entry],
            absent: Some(vec!["room/Proof.lean".into()]),
        };
        let reply_for = |manifest: &OutputManifest| {
            let hash = crate::digest(&serde_json::to_vec(manifest).unwrap()).unwrap();
            json!({
                "id":ID, "worker":"worker", "account":"account", "submitter":"submitter",
                "proof_room":true, "files":manifest.files, "absent":manifest.absent,
                "manifest_sha256":hash,
            })
        };
        let verify = |reply: &Value| output_manifest(reply, &route, "submitter", ID);
        let reply = reply_for(&manifest);
        assert_eq!(verify(&reply).unwrap().0, manifest);

        let mut malformed = reply.clone();
        malformed["absent"] = json!(["room/Changed.lean"]);
        assert!(verify(&malformed).unwrap_err().contains("digest"));
        malformed = reply.clone();
        malformed["stop_reason"] = json!("prover_timeout");
        assert!(verify(&malformed).is_err());
        malformed = reply.clone();
        malformed["proof_room"] = json!("qualification");
        assert!(verify(&malformed).is_err());
        malformed = reply.clone();
        malformed.as_object_mut().unwrap().remove("proof_room");
        assert!(verify(&malformed).is_err());
        malformed = reply.clone();
        malformed.as_object_mut().unwrap().remove("absent");
        assert!(verify(&malformed).is_err());

        for path in ["harness/events.jsonl", "run.log", "room/REPORT.md"] {
            manifest.absent = Some(vec![path.into()]);
            assert!(verify(&reply_for(&manifest)).is_err(), "{path}");
        }
        manifest.absent = Some(vec![]);
        assert_eq!(verify(&reply_for(&manifest)).unwrap().0, manifest);
        manifest.files[0].path = "harness/qualification.json".into();
        assert!(verify(&reply_for(&manifest)).is_err());
    }

    #[test]
    fn collection_keeps_normal_proof_room_handback_on_replay() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("outputs")).unwrap();
        let route = fixture_route();
        let mut report = manifest(b"report").files.remove(0);
        report.path = "room/REPORT.md".into();
        let mut trace = manifest(b"trace").files.remove(0);
        trace.path = proof_room_dispatch::TRACE_PATH.into();
        let manifest = OutputManifest {
            files: vec![trace, report],
            absent: Some(vec!["room/Proof.lean".into()]),
        };
        let hash = crate::digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        let identity =
            json!({"id":ID, "worker":"worker", "account":"account", "submitter":"submitter"});
        let mut collected = identity.clone();
        collected["proof_room"] = json!(true);
        collected["files"] = json!(manifest.files);
        collected["absent"] = json!(manifest.absent);
        collected["manifest_sha256"] = json!(hash);
        let chunk = |path: &str, data_hex: &str| {
            let mut response = identity.clone();
            response["manifest_sha256"] = json!(hash);
            response["path"] = json!(path);
            response["offset"] = json!(0);
            response["data_hex"] = json!(data_hex);
            response
        };
        let mut responses = [
            collected.clone(),
            chunk(proof_room_dispatch::TRACE_PATH, "7472616365"),
            chunk("room/REPORT.md", "7265706f7274"),
            collected,
        ]
        .into_iter();
        let mut command = |_: &Route| {
            let response = json!({"v":1,"ok":true,"result":responses.next().unwrap()});
            let mut process = Command::new("/bin/sh");
            process
                .args([
                    "-c",
                    "read -r request && printf '%s' \"$1\"",
                    "fixture",
                    &response.to_string(),
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            process
        };

        let view = collect_on(&route, "submitter", ID, &destination, &mut command).unwrap();
        assert_eq!(view["manifest_sha256"], hash);
        assert_eq!(view["proof_room"], true);
        assert!(view.get("stop_reason").is_none());
        assert_eq!(view["absent"], json!(["room/Proof.lean"]));
        assert!(!destination.path.join("room/Proof.lean").exists());
        assert_eq!(
            fs::read(destination.path.join("room/REPORT.md")).unwrap(),
            b"report"
        );
        assert_eq!(
            fs::read(destination.path.join(proof_room_dispatch::TRACE_PATH)).unwrap(),
            b"trace"
        );
        assert_eq!(
            collect_on(&route, "submitter", ID, &destination, &mut command).unwrap(),
            view
        );
        assert!(responses.next().is_none());
    }

    #[test]
    fn collection_exposes_a_successful_seal_after_the_cutoff_seal_failed() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("outputs")).unwrap();
        let route = fixture_route();
        let manifest = OutputManifest {
            files: vec![],
            absent: Some(vec!["room/Proof.lean".into()]),
        };
        let hash = crate::digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        let mut handback = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "files":manifest.files,"absent":manifest.absent,"manifest_sha256":hash,
            "stop_reason":"prover_timeout",
        });
        handback[OUTPUTS_SEAL_FAILED] = json!(true);
        handback[OUTPUTS_SEALED_MS] = json!(123);
        let collect = |result: &Value| {
            let response = json!({"v":1,"ok":true,"result":result});
            collect_on(&route, "submitter", ID, &destination, &mut |_| {
                let mut process = Command::new("/bin/sh");
                process
                    .args([
                        "-c",
                        "read -r request && printf '%s' \"$1\"",
                        "fixture",
                        &response.to_string(),
                    ])
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped())
                    .stderr(std::process::Stdio::piped());
                process
            })
        };
        let mut malformed = handback.clone();
        malformed[OUTPUTS_SEALED_MS] = json!("123");
        assert!(collect(&malformed).is_err());
        assert!(!destination.path.exists());
        let view = collect(&handback).unwrap();
        assert_eq!(view["stop_reason"], "prover_timeout");
        assert_eq!(view[OUTPUTS_SEAL_FAILED], true);
        assert_eq!(view[OUTPUTS_SEALED_MS], 123);
        assert_eq!(collect(&handback).unwrap(), view);

        handback
            .as_object_mut()
            .unwrap()
            .remove(OUTPUTS_SEAL_FAILED);
        handback[OUTPUTS_RECOVERY_STARTED_MS] = json!(122);
        let view = collect(&handback).unwrap();
        assert_eq!(view[OUTPUTS_RECOVERY_STARTED_MS], 122);
        assert_eq!(view[OUTPUTS_SEALED_MS], 123);
        assert!(view[OUTPUTS_SEAL_FAILED].is_null());
        assert_eq!(collect(&handback).unwrap(), view);
        handback[OUTPUTS_RECOVERY_STARTED_MS] = json!("122");
        assert!(collect(&handback).is_err());
    }

    #[test]
    fn provider_is_part_of_the_acknowledged_execution_request() {
        let route = Route {
            worker: "worker".into(),
            account: "account".into(),
            ssh_alias: "fixture".into(),
            ssh_config: None,
            relay: None,
            nono: None,
        };
        let argv = ["/bin/true".into()];
        let standard = exec_request(ID, "standard", None, &[], &argv).unwrap();
        assert!(standard.get("provider").is_none());
        let mut request = exec_request(ID, "llm", Some("claude"), &[], &argv).unwrap();
        assert_eq!(request["provider"], "claude");
        request["profile"] = json!(CLAUDE_PROFILE.contents);
        let expected = crate::digest(CLAUDE_PROFILE.contents.as_bytes()).unwrap();
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "kind":"snapshot","state":"running","accepted_ms":0,"mode":"llm",
            "argv":request["argv"],"outputs":request["outputs"],"policy_sha256":expected
        });
        let view = |reply: &Value| {
            execution_view(reply, &route, "submitter", &request, CLAUDE_PROFILE.name)
        };
        assert!(view(&reply).is_err());
        reply["provider"] = json!("codex");
        assert!(view(&reply).is_err());
        reply["provider"] = json!("claude");
        assert_eq!(view(&reply).unwrap()["provider"], "claude");
        let reformatted = CLAUDE_PROFILE.contents.trim_end();
        assert_ne!(reformatted, CLAUDE_PROFILE.contents);
        reply["policy_sha256"] = json!(crate::digest(reformatted.as_bytes()).unwrap());
        assert_eq!(
            view(&reply).unwrap_err(),
            "worker acknowledged a different Claude LLM profile digest"
        );
        reply["policy_sha256"] = json!(expected);
        for state in ["cancelling", "cancelled"] {
            reply["state"] = json!(state);
            assert!(view(&reply).is_ok());
        }
    }

    #[test]
    fn timeout_request_and_receipt_bind_the_exact_duration() {
        let route = fixture_route();
        let argv = ["/bin/true".into()];
        for (mode, provider) in [
            ("standard", None),
            ("llm", Some("claude")),
            ("llm", Some("glm")),
            ("llm", Some("codex")),
        ] {
            let unlimited = exec_request(ID, mode, provider, &[], &argv).unwrap();
            assert!(unlimited.get("timeout_seconds").is_none());
            assert_eq!(job_deadline::parse_cli("none").unwrap(), None);
            let timeout = job_deadline::parse_cli("18446744073709551615").unwrap();
            let mut request = exec_request_with_options(
                ID,
                mode,
                provider,
                &[],
                &argv,
                ExecOptions {
                    timeout,
                    ..ExecOptions::default()
                },
            )
            .unwrap();
            assert_eq!(request["timeout_seconds"], u64::MAX);
            let profile = dispatch_profile(&request).unwrap();
            request["profile"] = json!(profile.contents);
            let mut reply = json!({
                "id":ID,"worker":"worker","account":"account","submitter":"submitter",
                "kind":"snapshot","state":"running","accepted_ms":0,"mode":mode,
                "argv":request["argv"],"outputs":request["outputs"],
                "policy_sha256":crate::digest(profile.contents.as_bytes()).unwrap(),
            });
            if let Some(provider) = provider {
                reply["provider"] = json!(provider);
            }
            let view =
                |reply: &Value| execution_view(reply, &route, "submitter", &request, profile.name);
            assert!(view(&reply).is_err());
            for invalid in [Value::Null, json!(0), json!(u64::MAX - 1)] {
                reply["timeout_seconds"] = invalid;
                assert!(view(&reply).is_err());
            }
            reply["timeout_seconds"] = json!(u64::MAX);
            assert_eq!(view(&reply).unwrap()["timeout_seconds"], u64::MAX);
        }
    }

    #[test]
    fn timing_flag_requires_matching_worker_acknowledgment_for_each_route() {
        let route = fixture_route();
        for (mode, provider, proof_room) in [
            ("standard", None, None),
            ("llm", Some("claude"), None),
            ("llm", Some("glm"), None),
            ("llm", Some("codex"), None),
            ("llm", Some("claude"), Some(ProofRoom::Run)),
            ("llm", Some("claude"), Some(ProofRoom::Qualification)),
        ] {
            let argv = ["/bin/true".into()];
            let mut request = exec_request_with_options(
                ID,
                mode,
                provider,
                &["room/result.json"],
                if proof_room.is_some() { &[] } else { &argv },
                ExecOptions {
                    proof_room,
                    timing_sensitive: true,
                    ..ExecOptions::default()
                },
            )
            .unwrap();
            let profile = dispatch_profile(&request).unwrap();
            request["profile"] = json!(profile.contents);
            let mut reply = request.clone();
            let fields = reply.as_object_mut().unwrap();
            fields.remove("profile");
            fields.remove(job_timing::FIELD);
            reply["worker"] = json!("worker");
            reply["account"] = json!("account");
            reply["submitter"] = json!("submitter");
            reply["kind"] = json!("snapshot");
            reply["state"] = json!("running");
            reply["accepted_ms"] = json!(0);
            reply["policy_sha256"] = json!(crate::digest(profile.contents.as_bytes()).unwrap());
            let view =
                |reply: &Value| execution_view(reply, &route, "submitter", &request, profile.name);
            assert!(view(&reply).is_err());
            reply[job_timing::FIELD] = json!(true);
            assert_eq!(view(&reply).unwrap()[job_timing::FIELD], true);
            reply[job_timing::EVIDENCE] = json!({"later_overlap":"false"});
            assert!(view(&reply).is_err());
        }
    }

    #[test]
    fn proof_room_request_and_receipt_bind_the_exact_selection() {
        let route = Route {
            worker: "worker".into(),
            account: "account".into(),
            ssh_alias: "fixture".into(),
            ssh_config: None,
            relay: None,
            nono: None,
        };
        for (option, selection, other) in [
            (ProofRoom::Run, json!(true), json!("qualification")),
            (
                ProofRoom::Qualification,
                json!("qualification"),
                json!(true),
            ),
        ] {
            let mut request = exec_request_with_options(
                ID,
                "llm",
                Some("claude"),
                &["room/result.json"],
                &[],
                ExecOptions {
                    proof_room: Some(option),
                    ..ExecOptions::default()
                },
            )
            .unwrap();
            assert_eq!(
                request,
                json!({
                    "v":1,"op":"exec-snapshot","id":ID,"mode":"llm","provider":"claude",
                    "proof_room":selection,"submitter_deadline":true,
                    "argv":["__proof-room"],"outputs":["room/result.json"],
                }),
            );
            request["profile"] = json!(CLAUDE_PROFILE.contents);
            let mut reply = json!({
                "id":ID,"worker":"worker","account":"account","submitter":"submitter",
                "kind":"snapshot","state":"running","accepted_ms":0,"mode":"llm",
                "provider":"claude","argv":request["argv"],"outputs":request["outputs"],
                "policy_sha256":crate::digest(CLAUDE_PROFILE.contents.as_bytes()).unwrap(),
            });
            let view = |reply: &Value| {
                execution_view(reply, &route, "submitter", &request, CLAUDE_PROFILE.name)
            };
            assert!(view(&reply).is_err());
            reply["proof_room"] = other;
            assert!(view(&reply).is_err());
            reply["proof_room"] = selection.clone();
            assert!(view(&reply).unwrap().get("submitter_deadline").is_none());
            reply["submitter_deadline"] = json!(false);
            assert!(view(&reply).is_err());
            reply["submitter_deadline"] = json!(true);
            let view = view(&reply).unwrap();
            assert_eq!(view["proof_room"], selection);
            assert_eq!(view["submitter_deadline"], true);
            assert!(view.get("argv").is_none());
            assert_eq!(
                public_job(&view, &route, "submitter", Some(ID)).unwrap()["proof_room"],
                selection
            );
        }
    }

    #[test]
    fn prover_timeout_dispatch_requires_the_worker_to_acknowledge_the_exact_allowance() {
        let mut request = exec_request_with_options(
            ID,
            "llm",
            Some("claude"),
            &["room/result.json"],
            &[],
            ExecOptions {
                proof_room: Some(ProofRoom::Run),
                prover_timeout: NonZeroU64::new(u64::MAX),
                ..ExecOptions::default()
            },
        )
        .unwrap();
        assert_eq!(request[proof_room_dispatch::PROVER_TIMEOUT], u64::MAX);
        assert!(request.get(job_deadline::FIELD).is_none());
        request["profile"] = json!(CLAUDE_PROFILE.contents);
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "kind":"snapshot","state":"running","accepted_ms":0,"mode":"llm",
            "provider":"claude","proof_room":true,"submitter_deadline":true,
            "argv":request["argv"],"outputs":request["outputs"],
            "policy_sha256":crate::digest(CLAUDE_PROFILE.contents.as_bytes()).unwrap(),
        });
        let route = fixture_route();
        let view = |reply: &Value| {
            execution_view(reply, &route, "submitter", &request, CLAUDE_PROFILE.name)
        };
        assert!(view(&reply).is_err());
        for invalid in [json!(0), json!(null), json!(u64::MAX - 1)] {
            reply[proof_room_dispatch::PROVER_TIMEOUT] = invalid;
            assert!(view(&reply).is_err());
        }
        reply[proof_room_dispatch::PROVER_TIMEOUT] = json!(u64::MAX);
        assert_eq!(
            view(&reply).unwrap()[proof_room_dispatch::PROVER_TIMEOUT],
            u64::MAX
        );
        reply["state"] = json!("cancelled");
        reply["stop_reason"] = json!("prover_timeout");
        reply["prover_started_ms"] = json!(100);
        reply["prover_elapsed_ms"] = json!(u64::MAX);
        reply["prover_timeout_expired_ms"] = json!(u64::MAX);
        reply["prover_stop_verified_ms"] = json!(u64::MAX);
        reply["prover_outputs_seal_failed"] = json!(true);
        let view = view(&reply).unwrap();
        for field in [
            "stop_reason",
            "prover_started_ms",
            "prover_elapsed_ms",
            "prover_timeout_expired_ms",
            "prover_stop_verified_ms",
            "prover_outputs_seal_failed",
        ] {
            assert_eq!(view[field], reply[field], "{field}");
        }
    }

    #[test]
    fn cancellation_receipt_is_bound_to_the_job_and_can_report_a_prior_outcome() {
        let route = Route {
            worker: "worker".into(),
            account: "account".into(),
            ssh_alias: "fixture".into(),
            ssh_config: None,
            relay: None,
            nono: None,
        };
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "state":"cancelling","started_ms":12,"cancel_requested_ms":34,"argv":["private"]
        });
        let view = cancellation_view(&reply, &route, "submitter", ID).unwrap();
        assert_eq!(view["started_ms"], 12);
        assert_eq!(view["cancel_requested_ms"], 34);
        assert!(view.get("argv").is_none());
        for state in ["cancelled", "completed", "uncertain", "cleaning", "cleaned"] {
            reply["state"] = json!(state);
            assert!(cancellation_view(&reply, &route, "submitter", ID).is_ok());
        }
        let mut before_launch = reply.clone();
        before_launch["state"] = json!("not_started");
        before_launch["started_ms"] = Value::Null;
        before_launch["cancel_requested_ms"] = Value::Null;
        before_launch["finished_ms"] = json!(5);
        before_launch["exit_code"] = Value::Null;
        before_launch["signal"] = Value::Null;
        before_launch["not_started_reason"] = json!("launcher_changed");
        let before_launch = cancellation_view(&before_launch, &route, "submitter", ID).unwrap();
        assert_eq!(before_launch["state"], "not_started");
        assert_eq!(before_launch["not_started_reason"], "launcher_changed");
        reply["state"] = json!("cancelled");
        reply["stop_reason"] = json!("timeout");
        reply["timeout_seconds"] = json!(42);
        reply["timeout_expired_ms"] = json!(42012);
        let stopped = cancellation_view(&reply, &route, "submitter", ID).unwrap();
        assert_eq!(stopped["stop_reason"], "timeout");
        assert_eq!(stopped["timeout_seconds"], 42);
        assert_eq!(stopped["timeout_expired_ms"], 42012);
        for field in ["id", "account", "worker", "submitter"] {
            let mut wrong = reply.clone();
            wrong[field] = json!("ffffffffffffffffffffffffffffffff");
            assert!(cancellation_view(&wrong, &route, "submitter", ID).is_err());
        }
        for state in ["running", "staged", "unknown"] {
            reply["state"] = json!(state);
            assert!(cancellation_view(&reply, &route, "submitter", ID).is_err());
        }
    }
}
