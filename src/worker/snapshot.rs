use super::cancel::{StopReason, STOP_REASON};
use super::{
    controlled_file, display, effective_uid, err, field, hex, job_id, lease_is_live, millis,
    owned_receipt, private_dir, publish_json, registry, remove_workspace, result, stage_lock,
    sync_dir, Config, JOB_UNAVAILABLE, REQUEST_LIMIT, STAGE_LOCK,
};
use crate::job_deadline;
use crate::snapshot::{open_resolved_root, validate_manifest, Manifest, MAX_MANIFEST_BYTES};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const RESERVATION: &str = "snapshot-reservation.json";
const RESERVATION_NEW: &str = "snapshot-reservation.new";
const INCOMING: &str = "snapshot-incoming";

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct Binding {
    id: String,
    worker: String,
    account: String,
    submitter: String,
    topic: String,
    reason: String,
    requested_by: Option<String>,
    manifest_sha256: String,
    manifest_bytes: usize,
}

#[derive(Serialize, Deserialize)]
struct Reservation {
    binding: Binding,
    discard_ms: Option<u64>,
    promotion: Option<WorkspaceIdentity>,
}

#[derive(PartialEq, Eq, Serialize, Deserialize)]
struct WorkspaceIdentity {
    device: u64,
    inode: u64,
}

impl From<&fs::Metadata> for WorkspaceIdentity {
    fn from(metadata: &fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

impl Binding {
    fn from_header(config: &Config, submitter: &str, request: &Value) -> Result<Self, String> {
        let manifest_bytes = request["manifest_bytes"]
            .as_u64()
            .filter(|&bytes| (1..=MAX_MANIFEST_BYTES as u64).contains(&bytes))
            .ok_or("invalid manifest byte count")? as usize;
        let manifest_sha256 = field(request, "manifest_sha256")?;
        if !hex(manifest_sha256, 64) {
            return Err("invalid manifest SHA-256".into());
        }
        Ok(Self {
            id: job_id(request)?.to_owned(),
            worker: config.worker.clone(),
            account: config.account.clone(),
            submitter: submitter.to_owned(),
            topic: display(request, "topic", 120)?.to_owned(),
            reason: display(request, "reason", 480)?.to_owned(),
            requested_by: Some(display(request, "requested_by", 120)?.to_owned()),
            manifest_sha256: manifest_sha256.to_owned(),
            manifest_bytes,
        })
    }

    fn receipt(&self) -> Value {
        json!({
            "id": self.id, "worker": self.worker, "submitter": self.submitter, "account": self.account,
            "topic": self.topic, "reason": self.reason, "requested_by": self.requested_by,
            "kind": "snapshot", "manifest_sha256": self.manifest_sha256,
            "file_count": null, "snapshot_bytes": null, "exit_code": null, "invocations": 0
        })
    }

    fn check_worker(&self, config: &Config, id: &str) -> Result<(), String> {
        if self.id != id || self.worker != config.worker || self.account != config.account {
            return Err("invalid snapshot reservation identity".into());
        }
        Ok(())
    }
}

pub(super) fn exists(path: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(err(error)),
    }
}

fn load_reservation(control: &Path) -> Result<Option<Reservation>, String> {
    let path = control.join(RESERVATION);
    if !exists(&path)? {
        return Ok(None);
    }
    let file = controlled_file(&path, false)?;
    if file.metadata().map_err(err)?.nlink() > 1 {
        return Err("unsafe snapshot reservation".into());
    }
    let mut bytes = Vec::new();
    file.take(REQUEST_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > REQUEST_LIMIT {
        return Err("snapshot reservation exceeds its size limit".into());
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| "invalid snapshot reservation".into())
}

fn owned_reservation(control: &Path, submitter: &str) -> Result<Option<Reservation>, String> {
    let reservation = load_reservation(control)?;
    if reservation
        .as_ref()
        .is_some_and(|record| record.binding.submitter != submitter)
    {
        return Err(JOB_UNAVAILABLE.into());
    }
    Ok(reservation)
}

fn write_reservation(control: &Path, reservation: &Reservation) -> Result<(), String> {
    publish_json(control, RESERVATION, RESERVATION_NEW, reservation)
}

fn promoted_workspace_exists(path: &Path, reservation: &Reservation) -> Result<bool, String> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(err(error)),
    };
    let identity = WorkspaceIdentity::from(&metadata);
    if !metadata.is_dir() || reservation.promotion.as_ref() != Some(&identity) {
        return Err("conflict: workspace does not belong to the snapshot promotion".into());
    }
    Ok(true)
}

fn remove_promoted_workspace(path: &Path, reservation: &Reservation) -> Result<(), String> {
    if promoted_workspace_exists(path, reservation)? {
        remove_workspace(path)?;
    }
    Ok(())
}

fn open_promotion(
    path: &Path,
    reservation: &Reservation,
    repair_permissions: bool,
) -> Result<Option<File>, String> {
    let directory = match open_resolved_root(path) {
        Ok(directory) => directory,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot open snapshot workspace {path:?}: {error}")),
    };
    let metadata = directory.metadata().map_err(err)?;
    if !metadata.is_dir()
        || reservation.promotion.as_ref() != Some(&WorkspaceIdentity::from(&metadata))
    {
        return Err("conflict: workspace does not belong to the snapshot promotion".into());
    }
    let mode = metadata.mode() & 0o7777;
    let shared_access = mode & 0o077 != 0;
    // A job can add read/search access to its workspace root. Repair only
    // this ordinary mode change after verifying the opened directory itself.
    if metadata.uid() != effective_uid()
        || mode & 0o7000 != 0
        || (shared_access && mode & !0o055 != 0o700)
    {
        return Err(format!("unsafe private directory: {}", path.display()));
    }
    if repair_permissions && shared_access {
        directory
            .set_permissions(Permissions::from_mode(0o700))
            .map_err(err)?;
    }
    Ok(Some(directory))
}

fn remove_inactive_promotion(path: &Path, reservation: &Reservation) -> Result<(), String> {
    if let Some(_directory) = open_promotion(path, reservation, true)? {
        remove_promoted_workspace(path, reservation)?;
    }
    Ok(())
}

fn checked_reservation(config: &Config, submitter: &str, id: &str) -> Result<Reservation, String> {
    let reservation = owned_reservation(&config.control(id), submitter)?.ok_or(JOB_UNAVAILABLE)?;
    reservation.binding.check_worker(config, id)?;
    Ok(reservation)
}

pub(super) fn verify_workspace(
    config: &Config,
    submitter: &str,
    id: &str,
    pinned: Option<&fs::Metadata>,
) -> Result<(), String> {
    let reservation = checked_reservation(config, submitter, id)?;
    if reservation.discard_ms.is_some() {
        return Err("conflict: snapshot has been discarded".into());
    }
    let workspace = config.workspace(id);
    if !promoted_workspace_exists(&workspace, &reservation)? {
        return Err("snapshot workspace is missing".into());
    }
    if let Some(pinned) = pinned {
        if !pinned.is_dir()
            || reservation.promotion.as_ref() != Some(&WorkspaceIdentity::from(pinned))
        {
            return Err("opened workspace does not belong to the snapshot promotion".into());
        }
    }
    private_dir(&workspace, false)
}

// The caller holds the job lock and has checked handback eligibility.
pub(super) fn open_inactive_workspace(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &Value,
) -> Result<File, String> {
    let reservation = checked_reservation(config, submitter, id)?;
    if reservation.discard_ms.is_some() && !job_deadline::verified_stop(receipt) {
        return Err("conflict: snapshot has been discarded".into());
    }
    open_promotion(&config.workspace(id), &reservation, true)?
        .ok_or_else(|| "snapshot workspace is missing".into())
}

// A surviving workload may still use this workspace, so keep its mode as found.
pub(super) fn open_diagnostic_workspace(
    config: &Config,
    submitter: &str,
    id: &str,
) -> Result<File, String> {
    let reservation = checked_reservation(config, submitter, id)?;
    if reservation.discard_ms.is_some() {
        return Err("conflict: snapshot has been discarded".into());
    }
    open_promotion(&config.workspace(id), &reservation, false)?
        .ok_or_else(|| "snapshot workspace is missing".into())
}

pub(super) fn remove_owned_workspace(
    config: &Config,
    submitter: &str,
    id: &str,
) -> Result<(), String> {
    let reservation = checked_reservation(config, submitter, id)?;
    remove_inactive_promotion(&config.workspace(id), &reservation)
}

fn snapshot_receipt(
    config: &Config,
    submitter: &str,
    id: &str,
    control: &Path,
) -> Result<Option<Value>, String> {
    if !exists(&control.join("receipt.json"))? {
        return Ok(None);
    }
    let receipt = owned_receipt(config, submitter, id)?;
    if receipt["kind"] != "snapshot" {
        return Err("conflict: job ID is already bound to a lifecycle job".into());
    }
    Ok(Some(receipt))
}

pub(super) fn check_legacy_stage(control: &Path, submitter: &str) -> Result<(), String> {
    if owned_reservation(control, submitter)?.is_some() {
        return Err("conflict: job ID is reserved for a snapshot".into());
    }
    Ok(())
}

pub(super) fn unpublished(
    config: &Config,
    submitter: &str,
    id: &str,
) -> Result<Option<Value>, String> {
    let control = config.control(id);
    if !exists(&control)? {
        return Ok(None);
    }
    private_dir(&control, false)?;
    let Some(reservation) = load_reservation(&control)? else {
        return Ok(None);
    };
    let binding = &reservation.binding;
    if binding.submitter != submitter {
        return Ok(None);
    }
    binding.check_worker(config, id)?;
    let state = if reservation.discard_ms.is_some() {
        "cleaning"
    } else {
        let lock = controlled_file(&control.join(STAGE_LOCK), false)?;
        if lock.metadata().map_err(err)?.nlink() != 1 {
            return Err("unsafe job staging lock".into());
        }
        if lease_is_live(&lock).map_err(err)? {
            "staging"
        } else {
            "stage_interrupted"
        }
    };
    let mut receipt = binding.receipt();
    receipt["state"] = json!(state);
    Ok(Some(receipt))
}

pub(super) fn discard_pending(config: &Config, submitter: &str, id: &str) -> Result<bool, String> {
    let reservation = checked_reservation(config, submitter, id)?;
    Ok(reservation.discard_ms.is_some())
}

fn manifest(input: &mut impl Read, binding: &Binding) -> Result<Manifest, String> {
    let mut bytes = vec![0; binding.manifest_bytes];
    input
        .read_exact(&mut bytes)
        .map_err(|error| format!("cannot read snapshot manifest: {error}"))?;
    if crate::digest(&bytes)? != binding.manifest_sha256 {
        return Err("snapshot manifest SHA-256 does not match the header".into());
    }
    let manifest = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid snapshot manifest: {error}"))?;
    validate_manifest(&manifest)?;
    Ok(manifest)
}

struct Extraction<'a> {
    root: &'a Path,
    dirs: HashSet<PathBuf>,
    created: Vec<PathBuf>,
}

impl Extraction<'_> {
    fn create_file(&mut self, path: &str, executable: bool) -> Result<File, String> {
        let mut components = path.split('/').peekable();
        let mut destination = self.root.to_owned();
        while let Some(component) = components.next() {
            if component.is_empty() || matches!(component, "." | "..") {
                return Err("invalid snapshot path component".into());
            }
            destination.push(component);
            if components.peek().is_some() && self.dirs.insert(destination.clone()) {
                // The first use of every exact spelling must create a fresh
                // directory. EEXIST rejects aliases specific to this volume.
                DirBuilder::new()
                    .mode(0o700)
                    .create(&destination)
                    .map_err(|error| {
                        format!("cannot create snapshot parent for {path:?}: {error}")
                    })?;
                self.created.push(destination.clone());
            }
        }
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(if executable { 0o700 } else { 0o600 })
            .custom_flags(libc::O_NOFOLLOW)
            .open(destination)
            .map_err(|error| format!("cannot create snapshot file {path:?}: {error}"))
    }

    fn sync(&self) -> Result<(), String> {
        for path in self.created.iter().rev() {
            sync_dir(path)?;
        }
        sync_dir(self.root)
    }
}

fn receive(
    input: &mut impl Read,
    manifest: &Manifest,
    destination: Option<&Path>,
) -> Result<u64, String> {
    let mut extraction = destination.map(|root| Extraction {
        root,
        dirs: HashSet::new(),
        created: Vec::new(),
    });
    let mut buffer = [0u8; 64 * 1024];
    let mut total = 0u64;
    for entry in &manifest.files {
        let mut file = extraction
            .as_mut()
            .map(|paths| paths.create_file(&entry.path, entry.executable))
            .transpose()?;
        let mut hash = Sha256::new();
        let mut remaining = entry.size;
        while remaining != 0 {
            let length = remaining.min(buffer.len() as u64) as usize;
            let bytes = &mut buffer[..length];
            input
                .read_exact(bytes)
                .map_err(|error| format!("cannot read snapshot file {:?}: {error}", entry.path))?;
            hash.update(&*bytes);
            if let Some(file) = &mut file {
                file.write_all(bytes).map_err(err)?;
            }
            remaining -= length as u64;
        }
        if format!("{:x}", hash.finalize()) != entry.sha256 {
            return Err(format!(
                "snapshot file SHA-256 differs for {:?}",
                entry.path
            ));
        }
        if let Some(file) = file {
            file.sync_all().map_err(err)?;
        }
        total = total
            .checked_add(entry.size)
            .ok_or("snapshot byte count overflow")?;
    }
    match input.read_exact(&mut [0]) {
        Ok(()) => return Err("unexpected bytes after snapshot body".into()),
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
        Err(error) => return Err(err(error)),
    }
    if let Some(paths) = extraction {
        paths.sync()?;
    }
    Ok(total)
}

pub(super) fn stage(
    config: &Config,
    submitter: &str,
    header: &Value,
    mut input: impl Read,
) -> Result<Value, String> {
    let binding = Binding::from_header(config, submitter, header)?;
    let id = &binding.id;
    let control = config.control(id);
    let workspace = config.workspace(id);
    let incoming = control.join(INCOMING);
    let _stage = stage_lock(&control, true)?;
    let existing = snapshot_receipt(config, submitter, id, &control)?;
    let mut reservation = match owned_reservation(&control, submitter)? {
        Some(reservation) => {
            if reservation.binding != binding {
                return Err("conflict: snapshot manifest or attribution changed".into());
            }
            if reservation.discard_ms.is_some() {
                return Err("conflict: snapshot has been discarded".into());
            }
            reservation
        }
        None => {
            if existing.is_some() || exists(&workspace)? || exists(&incoming)? {
                return Err("conflict: snapshot job ID already has unverified state".into());
            }
            let reservation = Reservation {
                binding,
                discard_ms: None,
                promotion: None,
            };
            write_reservation(&control, &reservation)?;
            sync_dir(&config.root.join("control"))?;
            reservation
        }
    };
    let binding = &reservation.binding;
    if let Some(receipt) = existing {
        if receipt["state"] != "staged" {
            return Err("conflict: snapshot is no longer staged".into());
        }
        let manifest = manifest(&mut input, binding)?;
        let bytes = receive(&mut input, &manifest, None)?;
        if receipt["manifest_sha256"] != binding.manifest_sha256
            || receipt["file_count"] != manifest.files.len()
            || receipt["snapshot_bytes"] != bytes
        {
            return Err("snapshot receipt does not match the verified stream".into());
        }
        if !promoted_workspace_exists(&workspace, &reservation)? {
            return Err("staged snapshot workspace is missing".into());
        }
        private_dir(&workspace, false)?;
        return Ok(result(&receipt));
    }
    receive_reserved(config, &control, &mut reservation, input)
}

fn receive_reserved(
    config: &Config,
    control: &Path,
    reservation: &mut Reservation,
    mut input: impl Read,
) -> Result<Value, String> {
    let workspace = config.workspace(&reservation.binding.id);
    let incoming = control.join(INCOMING);
    let manifest = manifest(&mut input, &reservation.binding)?;
    // Retry rebuilds the verified manifest in fresh directories. A workspace
    // promoted just before interruption must first match its recorded identity.
    remove_promoted_workspace(&workspace, reservation)?;
    remove_workspace(&incoming)?;
    DirBuilder::new()
        .mode(0o700)
        .create(&incoming)
        .map_err(err)?;
    let bytes = match receive(&mut input, &manifest, Some(&incoming)) {
        Ok(bytes) => bytes,
        Err(error) => {
            remove_workspace(&incoming)?;
            return Err(error);
        }
    };
    let registry = registry(config)?;
    if exists(&workspace)? || exists(&control.join("receipt.json"))? {
        return Err("conflict: snapshot workspace appeared before publication".into());
    }
    let metadata = fs::symlink_metadata(&incoming).map_err(err)?;
    reservation.promotion = Some(WorkspaceIdentity::from(&metadata));
    write_reservation(control, reservation)?;
    fs::rename(&incoming, &workspace).map_err(err)?;
    sync_dir(&config.root.join("workspaces"))?;
    sync_dir(control)?;
    let mut receipt = reservation.binding.receipt();
    receipt["state"] = json!("staged");
    receipt["staged_ms"] = json!(millis());
    receipt["file_count"] = json!(manifest.files.len());
    receipt["snapshot_bytes"] = json!(bytes);
    registry.publish(&reservation.binding.id, &receipt)?;
    Ok(result(&receipt))
}

pub(super) fn discard(config: &Config, submitter: &str, id: &str) -> Result<Value, String> {
    let control = config.control(id);
    if !exists(&control)? {
        return Err(JOB_UNAVAILABLE.into());
    }
    let _stage = stage_lock(&control, false)?;
    let existing = snapshot_receipt(config, submitter, id, &control)?;
    let mut reservation = owned_reservation(&control, submitter)?.ok_or(JOB_UNAVAILABLE)?;
    let binding = &reservation.binding;
    binding.check_worker(config, id)?;
    let mut receipt = match existing {
        Some(entry) if super::outputs::has_incomplete_discard(&entry) => {
            return Err("incomplete snapshot discard requires voff discard JOB_ID --incomplete".into())
        }
        Some(entry) if entry[super::outputs::DISCARDED_FAILED] == true => {
            return Err("failed snapshot discard requires voff discard JOB_ID --failed".into())
        }
        Some(entry) if !entry["output_manifest_sha256"].is_null() => {
            return Err("collected snapshot outputs require voff clean --digest".into())
        }
        Some(entry) if crate::prover_status::failed_unsealed_timeout(&entry) => {
            return Err(
                "failed prover timeout seal requires voff discard JOB_ID --failed or a successful voff collect followed by voff clean --digest"
                    .into(),
            )
        }
        Some(entry) if StopReason::read(&entry) == Some(StopReason::ProverTimeout) => {
            return Err(
                "prover timeout handback requires verified shutdown before voff collect and voff clean --digest"
                    .into(),
            )
        }
        Some(entry) if job_deadline::has_stop_evidence(&entry) || !entry[STOP_REASON].is_null() => {
            if !job_deadline::verified_stop(&entry) {
                return Err("discard requires verified shutdown after a runtime deadline".into());
            }
            match (entry["state"].as_str(), reservation.discard_ms) {
                (Some("cleaned"), Some(discard_ms)) if entry["cleaned_ms"] == discard_ms => {
                    return Ok(result(&entry))
                }
                // An older worker had already recorded the ordinary cleanup.
                (Some("cleaning"), Some(_)) => entry,
                _ => return Err(
                    "the runtime deadline stopped this job. Use voff retrieve JOB_ID RELPATH --dest DIRECTORY to save a declared file, then voff discard JOB_ID --failed if you accept losing the remaining files"
                        .into(),
                ),
            }
        }
        Some(entry) if crate::not_started::Reason::verified_receipt(&entry).is_some() => {
            return Err("not_started snapshot discard requires voff discard JOB_ID --failed".into())
        }
        Some(entry) if entry["state"] == "cleaned" && reservation.discard_ms.is_some() => {
            return Ok(result(&entry))
        }
        Some(entry) if entry["state"] == "cleaning" && reservation.discard_ms.is_some() => entry,
        Some(entry) if matches!(entry["state"].as_str(), Some("staged" | "cancelled")) => entry,
        Some(_) => {
            return Err("discard requires an unlaunched snapshot or a cancelled snapshot".into())
        }
        None => binding.receipt(),
    };
    if reservation.discard_ms.is_none() {
        reservation.discard_ms = Some(millis());
        write_reservation(&control, &reservation)?;
    }
    if matches!(receipt["state"].as_str(), Some("staged" | "cancelled")) {
        let registry = registry(config)?;
        receipt["state"] = json!("cleaning");
        registry.publish(id, &receipt)?;
    }
    remove_inactive_promotion(&config.workspace(id), &reservation)?;
    remove_workspace(&control.join(INCOMING))?;
    let registry = registry(config)?;
    receipt["state"] = json!("cleaned");
    receipt["cleaned_ms"] = json!(reservation.discard_ms);
    registry.publish(id, &receipt)?;
    Ok(result(&receipt))
}
