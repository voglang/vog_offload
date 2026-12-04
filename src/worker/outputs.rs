use super::{
    cancel, collected, controlled_file, effective_uid, err, field, hex, lease_is_live, millis,
    owned_receipt, private_dir, probe_lease, registry, remove_workspace, result, snapshot,
    stage_lock, stage_lock_wait, stage_read_lock, sync_dir, Config, LeaseStatus,
};
use crate::not_started;
use crate::proof_room_dispatch::{self, ProofRoom};
pub(super) use crate::prover_status::STOP_VERIFIED_MS as PROVER_STOP_VERIFIED_MS;
use crate::prover_status::{
    self, verified_timeout as verified_prover_timeout,
    OUTPUTS_RECOVERY_STARTED_MS as PROVER_OUTPUTS_RECOVERY_STARTED_MS,
    OUTPUTS_SEALED_MS as PROVER_OUTPUTS_SEALED_MS,
    OUTPUTS_SEAL_FAILED as PROVER_OUTPUTS_SEAL_FAILED,
};
use crate::snapshot::{
    add_size, executable, incomplete_output_paths, known_failed_outcome, open_optional_regular,
    open_regular, open_root, read_file, successful_standard_outcome, validate_paths, Entry,
    OutputManifest, COLLECTION_ACK_REQUIRED, COLLECTION_VERIFIED_MS, DISCARDED_INCOMPLETE,
    INCOMPLETE_ABSENT, INCOMPLETE_PRESENT, MAX_MANIFEST_BYTES, MAX_OUTPUT_CHUNK, OUTPUT_SEALED_MS,
};
use crate::uncertainty::{self, Reason as Uncertainty};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const SEALED: &str = "snapshot-outputs";
const INCOMING: &str = "snapshot-outputs.new";
const MANIFEST: &str = "manifest.json";
const CHUNK_BYTES: usize = 64 * 1024;
pub(super) const DISCARDED_FAILED: &str = "discarded_failed";

pub(super) fn has_incomplete_discard(receipt: &Value) -> bool {
    [DISCARDED_INCOMPLETE, INCOMPLETE_PRESENT, INCOMPLETE_ABSENT]
        .into_iter()
        .any(|field| receipt.get(field).is_some())
}

fn verified_standard_completion(receipt: &Value) -> bool {
    successful_standard_outcome(receipt)
        && receipt[cancel::COMPLETION_VERIFIED_MS] == receipt["finished_ms"]
        && receipt["accepted_ms"].is_u64()
        && receipt["claimed"] == true
        && receipt["claimed_ms"].is_u64()
        && receipt["launcher_outcome"].is_null()
        && crate::job_deadline::parse(receipt).is_ok()
        && ProofRoom::parse(receipt) == Ok(None)
        && prover_status::ProverStatus::read(receipt).is_ok()
}

fn successful_proof_room(receipt: &Value) -> bool {
    receipt["state"] == "completed"
        && receipt["exit_code"].as_u64() == Some(0)
        && receipt["signal"].is_null()
        && receipt[cancel::STOP_REASON].is_null()
        && receipt[crate::uncertainty::FIELD].is_null()
        && ProofRoom::parse(receipt) == Ok(Some(ProofRoom::Run))
}

fn declared_paths(receipt: &Value) -> Result<Vec<String>, String> {
    let mut paths = receipt["outputs"]
        .as_array()
        .ok_or("snapshot receipt has no declared output paths")?
        .iter()
        .map(|path| {
            path.as_str()
                .map(str::to_owned)
                .ok_or("invalid declared output path")
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_paths(&paths)?;
    paths.sort_unstable();
    Ok(paths)
}

fn identity(receipt: &Value) -> Value {
    json!({
        "id": receipt["id"], "worker": receipt["worker"], "account": receipt["account"],
        "submitter": receipt["submitter"],
    })
}

fn payload(index: usize) -> String {
    format!("file-{index:05}")
}

fn create_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path)
        .map_err(err)
}

fn seal_file(file: File) -> Result<(), String> {
    file.set_permissions(Permissions::from_mode(0o400))
        .and_then(|()| file.sync_all())
        .map_err(err)
}

fn open_sealed(root: &File, path: &str) -> Result<(File, u64), String> {
    let (file, metadata) = open_regular(root, path).map_err(err)?;
    if metadata.mode() & 0o7777 != 0o400
        || metadata.uid() != effective_uid()
        || metadata.nlink() != 1
    {
        return Err("unsafe sealed snapshot output file".into());
    }
    Ok((file, metadata.len()))
}

fn check_output_link(
    path: &str,
    metadata: &Metadata,
    seen: &mut HashSet<(u64, u64)>,
) -> Result<(), String> {
    if metadata.nlink() != 1 || !seen.insert((metadata.dev(), metadata.ino())) {
        return Err(format!(
            "declared output {path:?} is a hard link or aliases another output"
        ));
    }
    Ok(())
}

#[derive(Default)]
struct InspectedPaths<'a> {
    present: Vec<&'a str>,
    absent: Vec<&'a str>,
}

fn inspect_declared_outputs<'a>(
    source: &File,
    paths: &'a [String],
) -> Result<InspectedPaths<'a>, String> {
    let mut seen = HashSet::new();
    let mut total = 0;
    let mut inspected = InspectedPaths::default();
    for path in paths {
        let opened = open_optional_regular(source, path)
            .map_err(|error| format!("cannot open declared output {path:?}: {error}"))?;
        if let Some((_, metadata)) = opened {
            check_output_link(path, &metadata, &mut seen)?;
            total = add_size(total, metadata.len())?;
            inspected.present.push(path);
        } else {
            inspected.absent.push(path);
        }
    }
    Ok(inspected)
}

#[derive(PartialEq, Eq)]
enum MissingOutput {
    Reject,
    Report,
    Seal,
}

fn capture(
    source: &File,
    paths: Vec<String>,
    incoming: &Path,
    missing: MissingOutput,
) -> Result<(OutputManifest, String), String> {
    let mut buffer = vec![0; CHUNK_BYTES];
    let mut total = 0;
    let mut files = Vec::with_capacity(paths.len());
    let mut absent = Vec::new();
    let mut seen = HashSet::new();
    for path in &paths {
        let opened = open_optional_regular(source, path)
            .map_err(|error| format!("cannot open declared output {path:?}: {error}"))?;
        let Some((source_file, metadata)) = opened else {
            match missing {
                MissingOutput::Reject => {
                    let error = io::Error::from_raw_os_error(libc::ENOENT);
                    return Err(format!("cannot open declared output {path:?}: {error}"));
                }
                MissingOutput::Report => {
                    let inspected = inspect_declared_outputs(source, &paths)?;
                    if inspected.absent.is_empty() {
                        return Err("declared outputs changed during collection".into());
                    }
                    return Err(format!(
                        "declared outputs are missing from this completed STANDARD snapshot. Present paths {:?}. Missing paths {:?}.",
                        inspected.present, inspected.absent,
                    ));
                }
                MissingOutput::Seal if path == proof_room_dispatch::TRACE_PATH => {
                    return Err(format!(
                        "declared native proof-room trace {path:?} is missing"
                    ));
                }
                MissingOutput::Seal => absent.push(path.clone()),
            }
            continue;
        };
        check_output_link(path, &metadata, &mut seen)?;
        total = add_size(total, metadata.len())?;
        let mut destination = create_file(&incoming.join(payload(files.len())))?;
        let sha256 = read_file(source_file, &metadata, &mut buffer, &mut destination)
            .map_err(|error| format!("cannot seal declared output {path:?}: {error}"))?;
        seal_file(destination)?;
        files.push(Entry {
            path: path.clone(),
            size: metadata.len(),
            sha256,
            executable: executable(&metadata),
        });
    }
    let manifest = OutputManifest {
        files,
        absent: (missing == MissingOutput::Seal).then_some(absent),
    };
    manifest.validate()?;
    let bytes = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err("output manifest exceeds its byte limit".into());
    }
    let mut record = create_file(&incoming.join(MANIFEST))?;
    record.write_all(&bytes).map_err(err)?;
    seal_file(record)?;
    sync_dir(incoming)?;
    Ok((manifest, crate::digest(&bytes)?))
}

fn sealed_manifest(root: &File, receipt: &Value) -> Result<(OutputManifest, String), String> {
    let (file, length) = open_sealed(root, MANIFEST)?;
    if length > MAX_MANIFEST_BYTES as u64 {
        return Err("output manifest exceeds its byte limit".into());
    }
    let mut bytes = Vec::with_capacity(length as usize);
    file.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 != length {
        return Err("sealed output manifest changed while reading".into());
    }
    let manifest: OutputManifest = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid sealed output manifest: {error}"))?;
    manifest.validate()?;
    let cutoff = verified_prover_timeout(receipt);
    let absence_matches_receipt = if manifest.absent.is_some() {
        cutoff || successful_proof_room(receipt)
    } else {
        // Before normal proof-room collection recorded absence, every declared
        // output had to exist. Preserve that seal even if its digest is unpublished.
        !cutoff
    };
    if !manifest
        .sorted_paths()
        .into_iter()
        .eq(declared_paths(receipt)?)
        || !absence_matches_receipt
    {
        return Err("sealed output manifest does not match the declared paths".into());
    }
    if serde_json::to_vec(&manifest).map_err(|error| error.to_string())? != bytes {
        return Err("sealed output manifest is not canonical".into());
    }
    Ok((manifest, crate::digest(&bytes)?))
}

fn sealed_root(control: &Path) -> Result<File, String> {
    let directory = control.join(SEALED);
    private_dir(&directory, false)?;
    open_root(&directory)
}

fn sealed_payload(root: &File, index: usize, entry: &Entry) -> Result<File, String> {
    let (file, size) = open_sealed(root, &payload(index))?;
    if size != entry.size {
        return Err(format!(
            "sealed output file {:?} does not match its manifest size",
            entry.path
        ));
    }
    Ok(file)
}

fn has_recorded_seal(receipt: &Value) -> bool {
    collected(receipt)
        || !receipt[PROVER_OUTPUTS_SEALED_MS].is_null()
        || !receipt[OUTPUT_SEALED_MS].is_null()
        || !receipt["collected_ms"].is_null()
        || !receipt[COLLECTION_VERIFIED_MS].is_null()
}

fn seal(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &Value,
) -> Result<(OutputManifest, String), String> {
    let control = config.control(id);
    let sealed = control.join(SEALED);
    if snapshot::exists(&sealed)? {
        // A prior attempt can finish the atomic seal before publishing the receipt.
        let root = sealed_root(&control)?;
        let (manifest, digest) = sealed_manifest(&root, receipt)?;
        for (index, entry) in manifest.files.iter().enumerate() {
            sealed_payload(&root, index, entry)?;
        }
        Ok((manifest, digest))
    } else {
        if has_recorded_seal(receipt) {
            return Err("sealed snapshot outputs are missing".into());
        }
        let paths = declared_paths(receipt)?;
        let source = snapshot::open_inactive_workspace(config, submitter, id, receipt)?;
        let incoming = control.join(INCOMING);
        remove_workspace(&incoming)?;
        DirBuilder::new()
            .mode(0o700)
            .create(&incoming)
            .map_err(err)?;
        let missing = if verified_prover_timeout(receipt) || successful_proof_room(receipt) {
            MissingOutput::Seal
        } else if verified_standard_completion(receipt) {
            MissingOutput::Report
        } else {
            MissingOutput::Reject
        };
        let verified = match capture(&source, paths, &incoming, missing) {
            Ok(verified) => verified,
            Err(error) => {
                if let Err(cleanup) = remove_workspace(&incoming) {
                    return Err(format!(
                        "{error}. Cannot remove incomplete output seal: {cleanup}"
                    ));
                }
                return Err(error);
            }
        };
        fs::rename(&incoming, &sealed).map_err(err)?;
        sync_dir(&control)?;
        Ok(verified)
    }
}

fn record_handback_seal(receipt: &mut Value) {
    if receipt[PROVER_OUTPUTS_SEALED_MS].is_null() {
        receipt[PROVER_OUTPUTS_SEALED_MS] = json!(millis());
    }
}

pub(super) fn seal_prover_timeout(
    config: &Config,
    submitter: &str,
    id: &str,
) -> Result<(), String> {
    let _job = stage_lock_wait(&config.control(id))?;
    let mut receipt = owned_receipt(config, submitter, id)?;
    if !verified_prover_timeout(&receipt) {
        return Err("prover timeout handback requires verified shutdown".into());
    }
    if receipt["state"] != "cancelled" || !receipt[PROVER_OUTPUTS_SEALED_MS].is_null() {
        // Collection can finish the seal while the controller waits on the job lock.
        return Ok(());
    }
    match seal(config, submitter, id, &receipt) {
        Ok(_) => record_handback_seal(&mut receipt),
        Err(_) => {
            receipt[PROVER_OUTPUTS_SEAL_FAILED] = json!(true);
        }
    }
    registry(config)?.publish(id, &receipt)
}

fn seal_for_collection(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
    prover_timeout: bool,
) -> Result<(OutputManifest, String), String> {
    if !prover_timeout
        || has_recorded_seal(receipt)
        || snapshot::exists(&config.control(id).join(SEALED))?
    {
        return seal(config, submitter, id, receipt);
    }

    // The job lock excludes the controller's cutoff seal. A marker published
    // before capture still identifies the bytes if capture commits and this
    // process exits before it can publish the resulting manifest digest.
    if receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_null() {
        receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS] = json!(millis());
        registry(config)?.publish(id, receipt)?;
    }
    match seal(config, submitter, id, receipt) {
        Err(error) if receipt[PROVER_OUTPUTS_SEAL_FAILED] != true => {
            receipt[PROVER_OUTPUTS_SEAL_FAILED] = json!(true);
            registry(config)
                .and_then(|registry| registry.publish(id, receipt))
                .map_err(|record_error| {
                    format!("{error}. Cannot record failed output seal: {record_error}")
                })?;
            Err(error)
        }
        result => result,
    }
}

fn collect(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
) -> Result<Value, String> {
    let prover_timeout = verified_prover_timeout(receipt);
    let (manifest, digest) = seal_for_collection(config, submitter, id, receipt, prover_timeout)
        .map_err(|error| {
            if prover_timeout {
                format!("cannot seal prover timeout handback: {error}")
            } else {
                error
            }
        })?;
    if receipt["output_manifest_sha256"].is_null() {
        let registry = registry(config)?;
        receipt["output_manifest_sha256"] = json!(digest);
        receipt[OUTPUT_SEALED_MS] = json!(millis());
        if prover_timeout {
            record_handback_seal(receipt);
        }
        registry.publish(id, receipt)?;
    } else if receipt["output_manifest_sha256"] != digest {
        return Err("sealed output digest does not match the job receipt".into());
    }
    let mut view = identity(receipt);
    view[COLLECTION_ACK_REQUIRED] = json!(true);
    view["manifest_sha256"] = json!(digest);
    view["files"] = json!(manifest.files);
    if let Some(absent) = manifest.absent {
        view["absent"] = json!(absent);
        if prover_timeout {
            view["stop_reason"] = json!(cancel::StopReason::ProverTimeout);
            let seal_failed = receipt[PROVER_OUTPUTS_SEAL_FAILED] == true;
            let recovery = receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_u64();
            if seal_failed || recovery {
                view[PROVER_OUTPUTS_SEALED_MS] = receipt[PROVER_OUTPUTS_SEALED_MS].clone();
            }
            if seal_failed {
                view[PROVER_OUTPUTS_SEAL_FAILED] = json!(true);
            }
            if recovery {
                view[PROVER_OUTPUTS_RECOVERY_STARTED_MS] =
                    receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS].clone();
            }
        } else {
            view[proof_room_dispatch::FIELD] = ProofRoom::Run.wire_value();
        }
    }
    Ok(view)
}

fn verify_collection(
    config: &Config,
    id: &str,
    receipt: &mut Value,
    request: &Value,
) -> Result<Value, String> {
    let digest = field(request, "manifest_sha256")?;
    if !hex(digest, 64) || receipt["output_manifest_sha256"] != digest {
        return Err("collection confirmation requires the sealed output manifest SHA-256".into());
    }
    if !receipt[COLLECTION_VERIFIED_MS].is_u64() {
        let (_, actual) = sealed_manifest(&sealed_root(&config.control(id))?, receipt)?;
        if actual != digest {
            return Err("sealed output digest does not match the job receipt".into());
        }
        let verified_ms = json!(millis());
        receipt[COLLECTION_VERIFIED_MS] = verified_ms.clone();
        if receipt["collected_ms"].is_null() {
            receipt["collected_ms"] = verified_ms;
        }
        registry(config)?.publish(id, receipt)?;
    }
    let mut view = identity(receipt);
    view["manifest_sha256"] = json!(digest);
    view[COLLECTION_VERIFIED_MS] = receipt[COLLECTION_VERIFIED_MS].clone();
    Ok(view)
}

fn read_chunk(control: &Path, receipt: &Value, request: &Value) -> Result<Value, String> {
    let expected = receipt["output_manifest_sha256"]
        .as_str()
        .ok_or("collect snapshot outputs before reading them")?;
    let root = sealed_root(control)?;
    let (manifest, digest) = sealed_manifest(&root, receipt)?;
    if expected != digest {
        return Err("sealed output digest does not match the job receipt".into());
    }
    let path = field(request, "path")?;
    let index = sealed_output_index(&manifest, receipt, path)?;
    let entry = &manifest.files[index];
    let mut view = file_chunk(receipt, request, path, entry.size, |offset, bytes| {
        read_file_chunk(&mut sealed_payload(&root, index, entry)?, offset, bytes)
    })?;
    view["manifest_sha256"] = json!(digest);
    Ok(view)
}

fn sealed_output_index(
    manifest: &OutputManifest,
    receipt: &Value,
    path: &str,
) -> Result<usize, String> {
    manifest
        .files
        .binary_search_by(|entry| entry.path.as_str().cmp(path))
        .map_err(|_| {
            if manifest.absent.as_ref().is_some_and(|absent| {
                absent
                    .binary_search_by(|entry| entry.as_str().cmp(path))
                    .is_ok()
            }) {
                if verified_prover_timeout(receipt) {
                    "declared output is absent from the prover timeout seal"
                } else {
                    "declared output was absent when the proof room completed"
                }
            } else {
                "output path is not declared for this job"
            }
            .into()
        })
}

fn file_chunk(
    receipt: &Value,
    request: &Value,
    path: &str,
    size: u64,
    read: impl FnOnce(u64, &mut [u8]) -> Result<(), String>,
) -> Result<Value, String> {
    let offset = request["offset"]
        .as_u64()
        .filter(|offset| *offset <= size)
        .ok_or("invalid output offset")?;
    let limit = match request.get("limit") {
        Some(limit) => limit
            .as_u64()
            .filter(|limit| (1..=MAX_OUTPUT_CHUNK as u64).contains(limit))
            .ok_or("invalid output chunk size limit")?,
        None => CHUNK_BYTES as u64,
    };
    let count = (size - offset).min(limit) as usize;
    let mut bytes = vec![0; count];
    read(offset, &mut bytes)?;
    let hex_digits = b"0123456789abcdef";
    let data_hex: String = bytes
        .into_iter()
        .flat_map(|byte| {
            [
                hex_digits[(byte >> 4) as usize] as char,
                hex_digits[(byte & 15) as usize] as char,
            ]
        })
        .collect();
    let mut view = identity(receipt);
    view["path"] = json!(path);
    view["offset"] = json!(offset);
    view["data_hex"] = json!(data_hex);
    Ok(view)
}

fn read_file_chunk(file: &mut File, offset: u64, bytes: &mut [u8]) -> Result<(), String> {
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(bytes))
        .map_err(err)
}

fn retrieve(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &Value,
    request: &Value,
    operation: &str,
) -> Result<Value, String> {
    let reason = &receipt[cancel::STOP_REASON];
    let terminal = match (receipt["state"].as_str(), cancel::StopReason::read(receipt)) {
        (Some("completed" | "cancelled"), None) => {
            reason.is_null() && !crate::job_deadline::has_stop_evidence(receipt)
        }
        (Some("cancelled"), Some(cancel::StopReason::Timeout)) => {
            crate::job_deadline::verified_stop(receipt)
        }
        (Some("cancelled"), Some(cancel::StopReason::ProverTimeout)) => {
            verified_prover_timeout(receipt)
        }
        _ => false,
    };
    if !terminal || !receipt[crate::uncertainty::FIELD].is_null() {
        if controller_lease_lost(receipt) {
            return Err("job outcome is uncertain after controller lease loss. Use voff retrieve JOB_ID RELPATH --diagnostic --dest DIRECTORY to request a diagnostic copy".into());
        }
        return Err("output retrieval requires a completed or cancelled snapshot with a known terminal state".into());
    }
    let path = field(request, "path")?;
    let control = config.control(id);
    let entry = if snapshot::exists(&control.join(SEALED))? {
        let root = sealed_root(&control)?;
        let (manifest, digest) = sealed_manifest(&root, receipt)?;
        if !receipt["output_manifest_sha256"].is_null()
            && receipt["output_manifest_sha256"] != digest
        {
            return Err("sealed output digest does not match the job receipt".into());
        }
        let index = sealed_output_index(&manifest, receipt, path)?;
        let entry = &manifest.files[index];
        if operation == "read-output-file" {
            return file_chunk(receipt, request, path, entry.size, |offset, bytes| {
                read_file_chunk(&mut sealed_payload(&root, index, entry)?, offset, bytes)
            });
        }
        sealed_payload(&root, index, entry)?;
        json!(entry)
    } else {
        if !receipt["output_manifest_sha256"].is_null()
            || !receipt["collected_ms"].is_null()
            || !receipt[PROVER_OUTPUTS_SEALED_MS].is_null()
        {
            return Err("sealed snapshot outputs are missing".into());
        }
        if declared_paths(receipt)?
            .binary_search_by(|entry| entry.as_str().cmp(path))
            .is_err()
        {
            return Err("output path is not declared for this job".into());
        }
        let source = snapshot::open_inactive_workspace(config, submitter, id, receipt)?;
        let (mut file, metadata) = open_optional_regular(&source, path)
            .map_err(|error| format!("cannot open declared output {path:?}: {error}"))?
            .ok_or_else(|| format!("declared output {path:?} is absent"))?;
        if metadata.nlink() != 1 {
            return Err(format!(
                "declared output {path:?} is a hard link or was removed"
            ));
        }
        let size = add_size(0, metadata.len())?;
        if operation == "read-output-file" {
            // The submitter verifies the assembled chunks against the inspected digest.
            return file_chunk(receipt, request, path, size, |offset, bytes| {
                read_file_chunk(&mut file, offset, bytes)
            });
        }
        let sha256 = read_file(file, &metadata, &mut [0; CHUNK_BYTES], &mut io::sink())
            .map_err(|error| format!("cannot inspect declared output {path:?}: {error}"))?;
        json!(Entry {
            path: path.into(),
            size,
            sha256,
            executable: executable(&metadata)
        })
    };
    let mut view = identity(receipt);
    view["state"] = receipt["state"].clone();
    view["exit_code"] = receipt["exit_code"].clone();
    view["signal"] = receipt["signal"].clone();
    if !reason.is_null() {
        view[cancel::STOP_REASON] = reason.clone();
    }
    view["file"] = entry;
    Ok(view)
}

fn controller_lease_lost(receipt: &Value) -> bool {
    // Legacy classification uses the exact historical text. An explicit but
    // unknown reason may be from a newer controller and must stay ineligible.
    (receipt.get(uncertainty::FIELD).is_none()
        || receipt[uncertainty::FIELD] == json!(Uncertainty::ControllerLeaseLost))
        && Uncertainty::read(receipt) == Some(Uncertainty::ControllerLeaseLost)
}

fn check_diagnostic_evidence(config: &Config, id: &str, receipt: &Value) -> Result<(), String> {
    if !controller_lease_lost(receipt) {
        return Err(
            "diagnostic copying requires an uncertain snapshot after controller lease loss".into(),
        );
    }
    if [
        "exit_code",
        "signal",
        "launcher_outcome",
        "finished_ms",
        "cleaned_ms",
        DISCARDED_FAILED,
        not_started::FIELD,
        cancel::COMPLETION_VERIFIED_MS,
        PROVER_STOP_VERIFIED_MS,
        PROVER_OUTPUTS_SEAL_FAILED,
        PROVER_OUTPUTS_RECOVERY_STARTED_MS,
    ]
    .into_iter()
    .any(|field| !receipt[field].is_null())
    {
        return Err(
            "diagnostic copying requires a snapshot with no recorded terminal outcome or disposal"
                .into(),
        );
    }
    let control = config.control(id);
    if has_recorded_seal(receipt)
        || snapshot::exists(&control.join(SEALED))?
        || snapshot::exists(&control.join(INCOMING))?
    {
        return Err(
            "diagnostic copying is unavailable when there is snapshot output seal evidence".into(),
        );
    }
    if probe_lease(config, id)? == LeaseStatus::Live {
        return Err("diagnostic copying is unavailable while the controller lease is live".into());
    }
    Ok(())
}

fn open_diagnostic_file(source: &File, path: &str) -> Result<(File, Metadata), String> {
    let (file, metadata) = open_optional_regular(source, path)
        .map_err(|error| format!("cannot open declared output {path:?}: {error}"))?
        .ok_or_else(|| format!("declared output {path:?} is absent"))?;
    if metadata.uid() != effective_uid() || metadata.nlink() != 1 {
        return Err(format!(
            "declared diagnostic output {path:?} has unsafe ownership or links"
        ));
    }
    Ok((file, metadata))
}

fn same_diagnostic_file(before: &Metadata, after: &Metadata) -> bool {
    after.is_file()
        && before.dev() == after.dev()
        && before.ino() == after.ino()
        && before.uid() == after.uid()
        && before.gid() == after.gid()
        && before.mode() == after.mode()
        && before.nlink() == after.nlink()
        && before.len() == after.len()
        && (before.mtime(), before.mtime_nsec()) == (after.mtime(), after.mtime_nsec())
        && (before.ctime(), before.ctime_nsec()) == (after.ctime(), after.ctime_nsec())
}

fn retrieve_diagnostic(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &Value,
    request: &Value,
    operation: &str,
) -> Result<Value, String> {
    check_diagnostic_evidence(config, id, receipt)?;
    let path = field(request, "path")?;
    if declared_paths(receipt)?
        .binary_search_by(|entry| entry.as_str().cmp(path))
        .is_err()
    {
        return Err("output path is not declared for this job".into());
    }
    let source = snapshot::open_diagnostic_workspace(config, submitter, id)?;
    let source_mode = source.metadata().map_err(err)?.mode();
    let (mut file, metadata) = open_diagnostic_file(&source, path)?;
    let size = add_size(0, metadata.len())?;
    let mut view = if operation == "read-diagnostic-output-file" {
        file_chunk(receipt, request, path, size, |offset, bytes| {
            read_file_chunk(&mut file, offset, bytes)
        })?
    } else {
        let sha256 = read_file(
            file.try_clone().map_err(err)?,
            &metadata,
            &mut [0; CHUNK_BYTES],
            &mut io::sink(),
        )
        .map_err(|error| format!("cannot inspect declared output {path:?}: {error}"))?;
        let mut view = identity(receipt);
        view["file"] = json!(Entry {
            path: path.into(),
            size,
            sha256,
            executable: executable(&metadata),
        });
        view
    };
    // A workload may outlive its controller. Verify the descriptor and walk
    // the path again before returning any bytes or a digest to the submitter.
    let reopened = snapshot::open_diagnostic_workspace(config, submitter, id)?;
    let (_, linked) = open_diagnostic_file(&reopened, path)?;
    if reopened.metadata().map_err(err)?.mode() != source_mode
        || !same_diagnostic_file(&metadata, &linked)
        || !same_diagnostic_file(&metadata, &file.metadata().map_err(err)?)
    {
        return Err(format!(
            "declared diagnostic output {path:?} changed while reading"
        ));
    }
    view["diagnostic_copy"] = json!(true);
    view["state"] = json!("uncertain");
    view[uncertainty::FIELD] = json!(Uncertainty::ControllerLeaseLost);
    view["exit_code"] = Value::Null;
    view["signal"] = Value::Null;
    Ok(view)
}

fn clean(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
    request: &Value,
) -> Result<Value, String> {
    let digest = field(request, "manifest_sha256")?;
    if !hex(digest, 64) || receipt["output_manifest_sha256"] != digest {
        return Err("cleanup requires the sealed output manifest SHA-256".into());
    }
    let control = config.control(id);
    match receipt["state"].as_str() {
        Some("cleaned") => {
            // Older workers could finish a verified clean via discard and leave the seal behind.
            remove_workspace(&control.join(SEALED))?;
            sync_dir(&control)?;
            return Ok(result(receipt));
        }
        Some("completed" | "cancelled")
            if receipt["state"] == "completed" || verified_prover_timeout(receipt) =>
        {
            if !receipt[COLLECTION_VERIFIED_MS].is_u64() {
                return Err("cleanup requires verified collection. Repeat voff collect JOB_ID --dest DIRECTORY before retrying clean. If the submitter or relay predates collection confirmation, upgrade it first".into());
            }
            let (_, actual) = sealed_manifest(&sealed_root(&control)?, receipt)?;
            if actual != digest {
                return Err("sealed output digest does not match the job receipt".into());
            }
            snapshot::open_inactive_workspace(config, submitter, id, receipt)?;
            let registry = registry(config)?;
            receipt["state"] = json!("cleaning");
            registry.publish(id, receipt)?;
        }
        Some("cleaning") => {}
        _ => {
            return Err(
                "cleanup requires a terminal completed snapshot or a verified prover timeout"
                    .into(),
            )
        }
    }
    snapshot::remove_owned_workspace(config, submitter, id)?;
    // A retry may observe an already removed workspace before its parent was synced.
    sync_dir(&config.root.join("workspaces"))?;
    remove_workspace(&control.join(SEALED))?;
    let registry = registry(config)?;
    receipt["state"] = json!("cleaned");
    receipt["cleaned_ms"] = json!(millis());
    registry.publish(id, receipt)?;
    Ok(result(receipt))
}

fn discard_failed(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
) -> Result<Value, String> {
    let required = "failed discard requires a verified not_started snapshot, a completed snapshot with a known failed outcome, a verified runtime deadline stop, or a verified prover timeout with a failed output seal";
    let control = config.control(id);
    if collected(receipt) {
        return Err("collected snapshot outputs require voff clean --digest".into());
    }
    // Collection can commit the seal before recording its digest in the receipt.
    if snapshot::exists(&control.join(SEALED))? {
        return Err(
            "sealed snapshot outputs require voff collect to recover the digest, then voff clean --digest"
                .into(),
        );
    }
    if !receipt["collected_ms"].is_null() || !receipt[COLLECTION_VERIFIED_MS].is_null() {
        return Err("snapshot receipt records collection without an output digest".into());
    }
    if !receipt[OUTPUT_SEALED_MS].is_null() {
        return Err("snapshot receipt records a seal without an output digest".into());
    }
    let state = receipt["state"].as_str();
    let no_stop_evidence = receipt[cancel::STOP_REASON].is_null()
        && !crate::job_deadline::has_stop_evidence(receipt)
        && !prover_status::has_timeout_handback(receipt);
    let not_started = no_stop_evidence && not_started::Reason::verified_receipt(receipt).is_some();
    let runtime_timeout = crate::job_deadline::verified_stop(receipt);
    let failed_timeout = runtime_timeout
        || (matches!(state, Some("cancelled" | "cleaning" | "cleaned"))
            && prover_status::failed_unsealed_timeout(receipt));
    let failed_execution = matches!(state, Some("completed" | "cleaning" | "cleaned"))
        && receipt[not_started::FIELD].is_null()
        && no_stop_evidence
        && known_failed_outcome(receipt);
    if !not_started && !failed_execution && !failed_timeout {
        return Err(required.into());
    }
    let replaces_staged_discard =
        runtime_timeout && (state == Some("cancelled") || receipt[DISCARDED_FAILED] == true);
    if snapshot::discard_pending(config, submitter, id)? && !replaces_staged_discard {
        return Err("resume ordinary snapshot discard with voff discard JOB_ID".into());
    }
    // The controller can still hold its lease after publishing a prelaunch
    // failure or verifying a deadline stop. Hold the idle probe through removal.
    let lease = control.join("lease.lock");
    let _lease = if state != Some("cleaned") && (failed_timeout || not_started) {
        if snapshot::exists(&lease)? {
            let lease = controlled_file(&lease, false)?;
            if lease.metadata().map_err(err)?.nlink() != 1 {
                return Err("unsafe execution lease".into());
            }
            if lease_is_live(&lease).map_err(err)? {
                return Err(
                    "conflict: the controller still holds the execution lease; retry discard"
                        .into(),
                );
            }
            Some(lease)
        } else if failed_timeout {
            return Err("verified deadline stop is missing its execution lease".into());
        } else {
            None
        }
    } else {
        None
    };
    if not_started && snapshot::exists(&control.join("invocations.log"))? {
        return Err("snapshot invocation record contradicts the not_started receipt".into());
    }
    match state {
        Some("completed" | "not_started" | "cancelled") if receipt[DISCARDED_FAILED].is_null() => {
            snapshot::open_inactive_workspace(config, submitter, id, receipt)?;
            receipt["state"] = json!("cleaning");
            receipt[DISCARDED_FAILED] = json!(true);
            registry(config)?.publish(id, receipt)?;
        }
        Some("cleaning") if receipt[DISCARDED_FAILED] == true => {}
        Some("cleaned") if receipt[DISCARDED_FAILED] == true => return Ok(result(receipt)),
        _ => return Err(required.into()),
    }
    remove_workspace(&control.join(INCOMING))?;
    snapshot::remove_owned_workspace(config, submitter, id)?;
    // An interrupted deletion can leave the workspace absent before the parent is synced.
    sync_dir(&config.root.join("workspaces"))?;
    receipt["state"] = json!("cleaned");
    receipt["cleaned_ms"] = json!(millis());
    registry(config)?.publish(id, receipt)?;
    Ok(result(receipt))
}

fn discard_incomplete(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
) -> Result<Value, String> {
    let control = config.control(id);
    if has_recorded_seal(receipt) || snapshot::exists(&control.join(SEALED))? {
        return Err(
            "snapshot seal or collection evidence requires voff collect followed by voff clean --digest"
                .into(),
        );
    }
    if receipt.get(DISCARDED_FAILED).is_some() || snapshot::discard_pending(config, submitter, id)?
    {
        return Err("snapshot has a different discard intent".into());
    }
    if !verified_standard_completion(receipt) {
        return Err(
            "incomplete discard requires a successful STANDARD snapshot with verified process shutdown"
                .into(),
        );
    }
    let lease_path = control.join("lease.lock");
    if !snapshot::exists(&lease_path)? {
        return Err("verified snapshot completion is missing its execution lease".into());
    }
    // Hold the idle lease probe through inspection and removal.
    let lease = controlled_file(&lease_path, false)?;
    if lease.metadata().map_err(err)?.nlink() != 1 {
        return Err("unsafe execution lease".into());
    }
    if lease_is_live(&lease).map_err(err)? {
        return Err(
            "conflict: the controller still holds the execution lease; retry discard".into(),
        );
    }
    match receipt["state"].as_str() {
        Some("completed") if !has_incomplete_discard(receipt) && receipt["cleaned_ms"].is_null() => {
            let paths = declared_paths(receipt)?;
            let source = snapshot::open_inactive_workspace(config, submitter, id, receipt)?;
            let inspected = inspect_declared_outputs(&source, &paths)?;
            if inspected.absent.is_empty() {
                return Err("incomplete discard requires at least one absent declared output".into());
            }
            receipt["state"] = json!("cleaning");
            receipt[DISCARDED_INCOMPLETE] = json!(true);
            receipt[INCOMPLETE_PRESENT] = json!(inspected.present);
            receipt[INCOMPLETE_ABSENT] = json!(inspected.absent);
            registry(config)?.publish(id, receipt)?;
        }
        Some("cleaning") if receipt[DISCARDED_INCOMPLETE] == true && receipt["cleaned_ms"].is_null() => {
            incomplete_output_paths(receipt)?;
        }
        Some("cleaned") if receipt[DISCARDED_INCOMPLETE] == true && receipt["cleaned_ms"].is_u64() => {
            incomplete_output_paths(receipt)?;
            return Ok(result(receipt));
        }
        _ => return Err("incomplete discard requires a completed snapshot or its recorded incomplete discard intent".into()),
    }
    remove_workspace(&control.join(INCOMING))?;
    snapshot::remove_owned_workspace(config, submitter, id)?;
    // A retry may start after the workspace was removed but before its parent was synced.
    sync_dir(&config.root.join("workspaces"))?;
    receipt["state"] = json!("cleaned");
    receipt["cleaned_ms"] = json!(millis());
    registry(config)?.publish(id, receipt)?;
    Ok(result(receipt))
}

pub(super) fn request(
    config: &Config,
    submitter: &str,
    id: &str,
    request: &Value,
) -> Result<Value, String> {
    if !hex(id, 32) {
        return Err("invalid job ID".into());
    }
    // Reject other submitters before they can take this job's private lock.
    owned_receipt(config, submitter, id)?;
    let control = config.control(id);
    let operation = field(request, "op")?;
    let diagnostic = matches!(
        operation,
        "inspect-diagnostic-output" | "read-diagnostic-output-file"
    );
    let read_only = diagnostic || matches!(operation, "inspect-output" | "read-output-file");
    let _job = if read_only {
        stage_read_lock(&control)?
    } else {
        stage_lock(&control, false)?
    };
    let mut receipt = owned_receipt(config, submitter, id)?;
    if receipt["kind"] != "snapshot" {
        return Err("operation requires a snapshot job".into());
    }
    if operation != "discard-incomplete-snapshot" && has_incomplete_discard(&receipt) {
        return Err("incomplete snapshot discard requires voff discard JOB_ID --incomplete".into());
    }
    if diagnostic {
        return retrieve_diagnostic(config, submitter, id, &receipt, request, operation);
    } else if read_only {
        return retrieve(config, submitter, id, &receipt, request, operation);
    }
    match operation {
        "clean-snapshot" => return clean(config, submitter, id, &mut receipt, request),
        "discard-failed-snapshot" => return discard_failed(config, submitter, id, &mut receipt),
        "discard-incomplete-snapshot" => {
            return discard_incomplete(config, submitter, id, &mut receipt)
        }
        _ => {}
    }
    match receipt["state"].as_str() {
        Some("completed") => {}
        Some("cancelled") if verified_prover_timeout(&receipt) => {}
        Some("cancelled") if crate::job_deadline::verified_stop(&receipt) => {
            return Err(
                "full collection is unavailable after a runtime deadline stop. Use voff retrieve JOB_ID RELPATH --dest DIRECTORY to save a declared file"
                    .into(),
            )
        }
        Some("cleaning" | "cleaned") => {
            return Err("snapshot outputs are being cleaned or have been cleaned".into())
        }
        _ => {
            return Err("output collection requires a terminal completed snapshot or a verified prover timeout".into());
        }
    }
    match operation {
        "collect-snapshot" => collect(config, submitter, id, &mut receipt),
        "verify-collection" => verify_collection(config, id, &mut receipt, request),
        "read-output" => read_chunk(&control, &receipt, request),
        _ => Err("invalid snapshot output operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{dispatch, logs, write_receipt};
    use super::*;
    use crate::snapshot::Manifest;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::process::Command;

    const ID: &str = "11111111111111111111111111111111";
    const OWNER: &str = "fixture-owner";

    struct Fixture(PathBuf);

    impl Fixture {
        fn completed(paths: &[&str]) -> (Self, Config) {
            let pattern = std::env::temp_dir().join("voff-outputs.XXXXXX");
            let made = Command::new("/usr/bin/mktemp")
                .arg("-d")
                .arg(pattern)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
            let path = Path::new(std::str::from_utf8(&made.stdout).unwrap().trim())
                .canonicalize()
                .unwrap();
            let fixture = Self(path);
            let config = Config {
                path: fixture.0.join("config.json"),
                root: fixture.0.clone(),
                worker: "fixture-worker".into(),
                configured_submitter: Some(OWNER.into()),
                account: "fixture-account".into(),
                launcher: fixture.0.join("launcher"),
            };
            private_dir(&config.root.join("control"), true).unwrap();
            private_dir(&config.root.join("workspaces"), true).unwrap();
            let input = br#"{"files":[]}"#;
            let expected = crate::digest(input).unwrap();
            let mut receipt = snapshot::stage(&config, OWNER, &json!({
                "v":1, "op":"stage-snapshot", "id":ID, "topic":"outputs", "reason":"test", "requested_by":OWNER,
                "manifest_sha256":expected,"manifest_bytes":input.len(),
            }), input.as_slice()).unwrap();
            receipt["state"] = json!("completed");
            receipt["signal"] = json!(6);
            receipt["outputs"] = json!(paths);
            write_receipt(&config.control(ID), &receipt).unwrap();
            (fixture, config)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn collect_request() -> Value {
        json!({"v":1,"op":"collect-snapshot","id":ID})
    }

    fn chunk_request(path: &str, offset: usize) -> Value {
        json!({"v":1,"op":"read-output","id":ID,"path":path,"offset":offset})
    }

    fn inspect_request(path: &str) -> Value {
        json!({"v":1,"op":"inspect-output","id":ID,"path":path})
    }

    fn output_file_request(path: &str, offset: u64, limit: u64) -> Value {
        json!({"v":1,"op":"read-output-file","id":ID,"path":path,"offset":offset,"limit":limit})
    }

    fn diagnostic_requests(path: &str) -> [Value; 2] {
        let mut inspect = inspect_request(path);
        inspect["op"] = json!("inspect-diagnostic-output");
        let mut chunk = output_file_request(path, 0, 8);
        chunk["op"] = json!("read-diagnostic-output-file");
        [inspect, chunk]
    }

    fn controller_loss_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["signal"] = Value::Null;
        super::super::mark_uncertain(&mut receipt, Uncertainty::ControllerLeaseLost, None);
        write_receipt(&config.control(ID), &receipt).unwrap();
        receipt
    }

    fn clean_request(manifest: &Value) -> Value {
        json!({"v":1,"op":"clean-snapshot","id":ID,"manifest_sha256":manifest["manifest_sha256"]})
    }

    fn ack_request(manifest: &Value) -> Value {
        json!({"v":1,"op":"verify-collection","id":ID,"manifest_sha256":manifest["manifest_sha256"]})
    }

    #[test]
    fn cleaning_a_seal_requires_verified_collection() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        fs::write(config.workspace(ID).join("output"), b"only worker copy").unwrap();
        let status = || dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        let watch = |after: &Value| {
            let mut request = json!({"v":1,"op":"watch"});
            if after.is_string() {
                request["after"] = after.clone();
            }
            dispatch(&config, &request).unwrap()
        };
        let completed = watch(&Value::Null);
        let collected = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(collected[COLLECTION_ACK_REQUIRED], true);
        let sealed = status();
        assert_eq!(
            sealed["output_manifest_sha256"],
            collected["manifest_sha256"]
        );
        assert!(sealed[OUTPUT_SEALED_MS].is_u64());
        assert!(sealed["collected_ms"].is_null());
        assert!(sealed[COLLECTION_VERIFIED_MS].is_null());
        let sealed_page = watch(&completed["next_cursor"]);
        assert_eq!(sealed_page["events"][0]["kind"], "baseline");
        assert_eq!(sealed_page["events"][0]["collected"], false);
        assert_eq!(
            sealed_page["events"][0][OUTPUT_SEALED_MS],
            sealed[OUTPUT_SEALED_MS]
        );
        let sealed_receipt = owned_receipt(&config, OWNER, ID).unwrap();
        let clean = clean_request(&collected);
        let error = dispatch(&config, &clean).unwrap_err();
        assert!(error.contains("voff collect"), "{error}");
        assert!(config.workspace(ID).is_dir());
        assert!(config.control(ID).join(SEALED).is_dir());
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), sealed_receipt);

        let ack = ack_request(&collected);
        let mut wrong_digest = ack.clone();
        wrong_digest["manifest_sha256"] = json!("0".repeat(64));
        assert!(dispatch(&config, &wrong_digest).is_err());
        assert!(request(&config, "other-owner", ID, &ack).is_err());
        let verified = dispatch(&config, &ack).unwrap();
        assert_eq!(dispatch(&config, &ack).unwrap(), verified);
        let verified_ms = &verified[COLLECTION_VERIFIED_MS];
        assert!(verified_ms.is_u64());
        assert_eq!(&status()["collected_ms"], verified_ms);
        assert_eq!(&status()[COLLECTION_VERIFIED_MS], verified_ms);
        let verified_page = watch(&sealed_page["next_cursor"]);
        let events = verified_page["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["kind"], "collected");
        assert_eq!(events[0]["collected"], true);
        assert_eq!(&events[0][COLLECTION_VERIFIED_MS], verified_ms);
        assert_eq!(
            watch(&completed["next_cursor"])["events"][0],
            sealed_page["events"][0]
        );
        assert!(config.workspace(ID).is_dir());
        assert!(config.control(ID).join(SEALED).is_dir());

        let cleaned = dispatch(&config, &clean).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(&cleaned[COLLECTION_VERIFIED_MS], verified_ms);
        assert_eq!(dispatch(&config, &clean).unwrap(), cleaned);
        assert!(!config.workspace(ID).exists());
        assert!(!config.control(ID).join(SEALED).exists());
    }

    fn failed_discard_request() -> Value {
        json!({"v":1,"op":"discard-failed-snapshot","id":ID})
    }

    fn incomplete_discard_request() -> Value {
        json!({"v":1,"op":"discard-incomplete-snapshot","id":ID})
    }

    fn successful_standard_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["mode"] = json!("standard");
        receipt["exit_code"] = json!(0);
        receipt["signal"] = Value::Null;
        receipt["accepted_ms"] = json!(100);
        receipt["claimed"] = json!(true);
        receipt["claimed_ms"] = json!(101);
        receipt["started_ms"] = json!(102);
        receipt["finished_ms"] = json!(103);
        receipt[cancel::COMPLETION_VERIFIED_MS] = json!(103);
        receipt["invocations"] = json!(1);
        let control = config.control(ID);
        write_receipt(&control, &receipt).unwrap();
        controlled_file(&control.join("lease.lock"), true).unwrap();
        receipt
    }

    #[test]
    fn incomplete_discard_keeps_the_original_path_inventory_across_retries() {
        let (fixture, config) = Fixture::completed(&["z", "missing-dir/report", "a", "missing"]);
        successful_standard_receipt(&config);
        let workspace = config.workspace(ID);
        for path in ["a", "z"] {
            fs::write(workspace.join(path), "partial result").unwrap();
        }
        let control = config.control(ID);
        let incoming = control.join(INCOMING);
        let diagnostic = dispatch(&config, &collect_request()).unwrap_err();
        assert!(
            diagnostic.contains("Present paths [\"a\", \"z\"]"),
            "{diagnostic}"
        );
        assert!(
            diagnostic.contains("Missing paths [\"missing\", \"missing-dir/report\"]"),
            "{diagnostic}"
        );
        assert!(!incoming.exists());
        assert!(!control.join(SEALED).exists());

        symlink(&fixture.0, &incoming).unwrap();
        let discard = incomplete_discard_request();
        assert!(dispatch(&config, &discard).is_err());
        let status = json!({"v":1,"op":"status","id":ID});
        let cleaning = dispatch(&config, &status).unwrap();
        assert_eq!(cleaning["state"], "cleaning");
        assert_eq!(cleaning[DISCARDED_INCOMPLETE], true);
        assert_eq!(cleaning[INCOMPLETE_PRESENT], json!(["a", "z"]));
        assert_eq!(
            cleaning[INCOMPLETE_ABSENT],
            json!(["missing", "missing-dir/report"])
        );
        assert!(workspace.is_dir());
        for alternative in [
            json!({"v":1,"op":"discard-snapshot","id":ID}),
            failed_discard_request(),
            clean_request(&json!({"manifest_sha256":"0".repeat(64)})),
            collect_request(),
        ] {
            assert!(dispatch(&config, &alternative)
                .unwrap_err()
                .contains("--incomplete"));
        }

        let mut damaged = owned_receipt(&config, OWNER, ID).unwrap();
        let original_intent = damaged.clone();
        damaged[INCOMPLETE_ABSENT] = json!(["a", "missing-dir/report"]);
        write_receipt(&control, &damaged).unwrap();
        assert!(dispatch(&config, &discard).is_err());
        assert!(workspace.is_dir());
        write_receipt(&control, &original_intent).unwrap();

        fs::remove_file(&incoming).unwrap();
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        for field in [
            DISCARDED_INCOMPLETE,
            INCOMPLETE_PRESENT,
            INCOMPLETE_ABSENT,
            "finished_ms",
            "exit_code",
            "signal",
        ] {
            assert_eq!(cleaned[field], cleaning[field]);
        }
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        assert_eq!(
            dispatch(&config, &status).unwrap()[INCOMPLETE_ABSENT],
            cleaned[INCOMPLETE_ABSENT]
        );
    }

    #[test]
    fn incomplete_discard_requires_verified_success_idle_lease_and_absent_outputs() {
        let (_fixture, config) = Fixture::completed(&["sole-output"]);
        let receipt = successful_standard_receipt(&config);
        let workspace = config.workspace(ID);
        let control = config.control(ID);
        let output = workspace.join("sole-output");
        let discard = incomplete_discard_request();
        for (field, value) in [
            (cancel::COMPLETION_VERIFIED_MS, Value::Null),
            ("exit_code", json!(1)),
            ("signal", json!(9)),
            ("mode", json!("llm")),
            ("cancel_requested_ms", json!(102)),
            ("timeout_expired_ms", json!(102)),
            ("state", json!("uncertain")),
            (OUTPUT_SEALED_MS, json!(104)),
        ] {
            let mut ineligible = receipt.clone();
            ineligible[field] = value;
            write_receipt(&control, &ineligible).unwrap();
            assert!(dispatch(&config, &discard).is_err(), "accepted {field}");
            assert!(workspace.is_dir());
        }
        write_receipt(&control, &receipt).unwrap();

        let lease_path = control.join("lease.lock");
        fs::remove_file(&lease_path).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("missing its execution lease"));
        let held = controlled_file(&lease_path, true).unwrap();
        super::super::lock(&held, true).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("still holds"));
        drop(held);

        fs::write(&output, "all outputs present").unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("at least one absent"));
        dispatch(&config, &collect_request()).unwrap();
        // An interrupted receipt publication can leave only the seal.
        write_receipt(&control, &receipt).unwrap();
        fs::remove_file(&output).unwrap();
        assert!(dispatch(&config, &discard).unwrap_err().contains("seal"));
        assert!(workspace.is_dir());
        remove_workspace(&control.join(SEALED)).unwrap();

        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned[INCOMPLETE_PRESENT], json!([]));
        assert_eq!(cleaned[INCOMPLETE_ABSENT], json!(["sole-output"]));
        assert!(!workspace.exists());
    }

    #[test]
    fn incomplete_discard_refuses_unsafe_declared_paths_even_when_another_path_is_absent() {
        let (_fixture, config) = Fixture::completed(&["a-missing", "z/unsafe"]);
        let receipt = successful_standard_receipt(&config);
        let workspace = config.workspace(ID);
        let control = config.control(ID);
        let parent = workspace.join("z");
        let discard = incomplete_discard_request();
        symlink(workspace.join("missing-target"), &parent).unwrap();
        for operation in [&discard, &collect_request()] {
            let error = dispatch(&config, operation).unwrap_err();
            assert!(error.contains("z/unsafe"), "{error}");
            assert!(!error.contains("Present paths"), "{error}");
        }
        fs::remove_file(&parent).unwrap();

        fs::create_dir(&parent).unwrap();
        let target = workspace.join("target");
        fs::write(&target, "hard-linked content").unwrap();
        fs::hard_link(&target, parent.join("unsafe")).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("hard link"));
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
        assert!(!control.join(SEALED).exists());
        assert!(workspace.is_dir());
    }

    fn not_started_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["state"] = json!("running");
        receipt["accepted_ms"] = json!(100);
        receipt["mode"] = json!("standard");
        receipt["signal"] = Value::Null;
        not_started::admit(&mut receipt);
        not_started::Reason::ControllerLeaseLost.record(&mut receipt, 123, None);
        assert!(not_started::Reason::verified_receipt(&receipt).is_some());
        receipt
    }

    fn runtime_timeout_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["state"] = json!("cancelled");
        receipt["mode"] = json!("standard");
        receipt[crate::job_deadline::FIELD] = json!(1);
        receipt[cancel::STOP_REASON] = json!("timeout");
        receipt["started_ms"] = json!(100);
        receipt["timeout_expired_ms"] = json!(1100);
        receipt["finished_ms"] = json!(1101);
        write_receipt(&config.control(ID), &receipt).unwrap();
        receipt
    }

    fn set_ordinary_discard_time(config: &Config, discard_ms: u64) {
        let path = config.control(ID).join("snapshot-reservation.json");
        let mut reservation: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        reservation["discard_ms"] = json!(discard_ms);
        fs::write(path, serde_json::to_vec(&reservation).unwrap()).unwrap();
    }

    fn timeout_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["state"] = json!("cancelled");
        receipt["mode"] = json!("llm");
        receipt["provider"] = json!("claude");
        receipt[proof_room_dispatch::FIELD] = json!(true);
        receipt[proof_room_dispatch::PROVER_TIMEOUT] = json!(1);
        receipt[cancel::STOP_REASON] = json!("prover_timeout");
        receipt[PROVER_STOP_VERIFIED_MS] = json!(123);
        write_receipt(&config.control(ID), &receipt).unwrap();
        receipt
    }

    fn successful_room_receipt(config: &Config) -> Value {
        let mut receipt = owned_receipt(config, OWNER, ID).unwrap();
        receipt["mode"] = json!("llm");
        receipt["provider"] = json!("claude");
        receipt["argv"] = json!([proof_room_dispatch::PROGRAM]);
        receipt[proof_room_dispatch::FIELD] = ProofRoom::Run.wire_value();
        receipt["exit_code"] = json!(0);
        receipt["signal"] = Value::Null;
        receipt
    }

    #[test]
    fn retrieve_partial_handback_replays_without_collecting_or_changing_state() {
        let (_fixture, config) = Fixture::completed(&["output", "z-missing"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let output = workspace.join("output");
        fs::write(&output, b"partial").unwrap();
        fs::set_permissions(&output, Permissions::from_mode(0o700)).unwrap();
        assert!(dispatch(&config, &collect_request()).is_err());
        let watch = json!({"v":1,"op":"watch"});
        let events = dispatch(&config, &watch).unwrap();
        let receipt = fs::read(control.join("receipt.json")).unwrap();

        let inspect = inspect_request("output");
        let expected = json!({
            "id":ID, "worker":config.worker, "account":config.account, "submitter":OWNER,
            "state":"completed", "exit_code":null, "signal":6,
            "file":{"path":"output", "size":7, "sha256":crate::digest(b"partial").unwrap(), "executable":true},
        });
        assert_eq!(dispatch(&config, &inspect).unwrap(), expected);
        let chunk = output_file_request("output", 2, 3);
        let bytes = json!({
            "id":ID, "worker":config.worker, "account":config.account, "submitter":OWNER,
            "path":"output", "offset":2, "data_hex":"727469",
        });
        for _ in 0..2 {
            assert_eq!(dispatch(&config, &inspect).unwrap(), expected);
            assert_eq!(dispatch(&config, &chunk).unwrap(), bytes);
        }
        assert_eq!(
            dispatch(&config, &output_file_request("output", 7, 1)).unwrap()["data_hex"],
            ""
        );
        for request in [
            output_file_request("output", 8, 1),
            output_file_request("output", 0, 0),
            output_file_request("output", 0, MAX_OUTPUT_CHUNK as u64 + 1),
            chunk_request("output", 0),
            clean_request(&json!({"manifest_sha256":expected["file"]["sha256"]})),
        ] {
            assert!(dispatch(&config, &request).is_err(), "{request}");
        }
        assert!(dispatch(&config, &collect_request()).is_err());
        assert_eq!(fs::read(control.join("receipt.json")).unwrap(), receipt);
        assert_eq!(dispatch(&config, &watch).unwrap(), events);
        assert!(!control.join(SEALED).exists());
        assert!(!control.join(INCOMING).exists());
        assert_eq!(fs::read(workspace.join("output")).unwrap(), b"partial");

        let lock = control.join(super::super::STAGE_LOCK);
        fs::remove_file(&lock).unwrap();
        assert!(dispatch(&config, &inspect).is_err());
        assert!(dispatch(&config, &chunk).is_err());
        assert!(!lock.exists());
    }

    #[test]
    fn retrieve_checks_ownership_and_requires_an_established_terminal_snapshot() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        fs::write(config.workspace(ID).join("output"), b"partial").unwrap();
        let original = owned_receipt(&config, OWNER, ID).unwrap();
        let held = stage_lock(&control, false).unwrap();
        for req in [
            inspect_request("output"),
            output_file_request("output", 0, 1),
        ] {
            assert!(request(&config, "other-owner", ID, &req)
                .unwrap_err()
                .contains("unavailable"));
            assert!(dispatch(&config, &req).unwrap_err().contains("conflict"));
        }
        drop(held);

        for state in [
            "staged",
            "running",
            "cancelling",
            "uncertain",
            "cleaning",
            "cleaned",
        ] {
            let mut receipt = original.clone();
            receipt["state"] = json!(state);
            write_receipt(&control, &receipt).unwrap();
            for req in [
                inspect_request("output"),
                output_file_request("output", 0, 1),
            ] {
                assert!(dispatch(&config, &req).is_err(), "{state} {req}");
            }
        }
        for (field, value) in [
            ("kind", json!("lifecycle")),
            (
                crate::uncertainty::FIELD,
                json!("process_group_verification_failed"),
            ),
            (cancel::STOP_REASON, json!("prover_timeout")),
        ] {
            let mut receipt = original.clone();
            receipt["state"] = json!("cancelled");
            receipt[field] = value;
            write_receipt(&control, &receipt).unwrap();
            assert!(
                dispatch(&config, &inspect_request("output")).is_err(),
                "{receipt}"
            );
        }

        let mut receipt = original;
        receipt["state"] = json!("cancelled");
        write_receipt(&control, &receipt).unwrap();
        let inspect = inspect_request("output");
        let manual = dispatch(&config, &inspect).unwrap();
        assert_eq!(manual["state"], "cancelled");
        assert!(manual.get(cancel::STOP_REASON).is_none());
        receipt[cancel::STOP_REASON] = json!("timeout");
        write_receipt(&control, &receipt).unwrap();
        assert!(dispatch(&config, &inspect).is_err());
        runtime_timeout_receipt(&config);
        let timed_out = dispatch(&config, &inspect).unwrap();
        assert_eq!(timed_out["state"], "cancelled");
        assert_eq!(timed_out[cancel::STOP_REASON], "timeout");
        assert!(dispatch(&config, &collect_request()).is_err());
    }

    #[test]
    fn retrieve_rejects_undeclared_absent_or_unsafe_workspace_outputs() {
        let (_fixture, config) = Fixture::completed(&["missing", "unsafe/output", "oversized"]);
        let workspace = config.workspace(ID);
        let private = config.control(ID).join("output");
        let parent = workspace.join("unsafe");
        let output = parent.join("output");
        fs::write(&private, b"synthetic private marker").unwrap();
        fs::write(workspace.join("undeclared"), b"scratch").unwrap();
        symlink(config.control(ID), &parent).unwrap();
        let denied = |path| {
            assert!(dispatch(&config, &inspect_request(path)).is_err(), "{path}");
            assert!(
                dispatch(&config, &output_file_request(path, 0, 1)).is_err(),
                "{path}"
            );
        };
        denied("../control");
        denied("undeclared");
        denied("missing");
        denied("unsafe/output");
        fs::remove_file(&parent).unwrap();
        fs::create_dir(&parent).unwrap();
        symlink(&private, &output).unwrap();
        denied("unsafe/output");
        fs::remove_file(&output).unwrap();
        fs::hard_link(&private, &output).unwrap();
        denied("unsafe/output");
        fs::remove_file(&output).unwrap();
        fs::create_dir(&output).unwrap();
        denied("unsafe/output");
        let oversized = fs::File::create(workspace.join("oversized")).unwrap();
        oversized
            .set_len(crate::snapshot::MAX_TOTAL_BYTES + 1)
            .unwrap();
        denied("oversized");

        fs::rename(&workspace, workspace.with_extension("original")).unwrap();
        private_dir(&workspace, true).unwrap();
        fs::write(workspace.join("missing"), b"replacement workspace").unwrap();
        denied("missing");
    }

    #[test]
    fn retrieve_uses_a_committed_seal_and_keeps_its_absent_paths_authoritative() {
        let (_fixture, config) = Fixture::completed(&["missing", "output"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let receipt = timeout_receipt(&config);
        fs::write(workspace.join("output"), b"at cutoff").unwrap();
        let (_, digest) = seal(&config, OWNER, ID, &receipt).unwrap();
        fs::write(workspace.join("output"), b"after cutoff").unwrap();
        fs::write(workspace.join("missing"), b"after cutoff").unwrap();

        let inspect = inspect_request("output");
        let file = dispatch(&config, &inspect).unwrap();
        assert_eq!(file["state"], "cancelled");
        assert_eq!(file[cancel::STOP_REASON], "prover_timeout");
        assert_eq!(file["file"]["sha256"], crate::digest(b"at cutoff").unwrap());
        assert_eq!(
            dispatch(&config, &output_file_request("output", 0, 64)).unwrap()["data_hex"],
            "6174206375746f6666"
        );
        assert!(dispatch(&config, &inspect_request("missing"))
            .unwrap_err()
            .contains("absent"));
        assert!(dispatch(&config, &output_file_request("missing", 0, 1))
            .unwrap_err()
            .contains("absent"));
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);

        let collected = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(collected["manifest_sha256"], digest);
        assert_eq!(dispatch(&config, &inspect).unwrap(), file);
        let published = owned_receipt(&config, OWNER, ID).unwrap();
        let mut inconsistent = published.clone();
        inconsistent["output_manifest_sha256"] = json!("0".repeat(64));
        write_receipt(&control, &inconsistent).unwrap();
        assert!(dispatch(&config, &inspect)
            .unwrap_err()
            .contains("does not match the job receipt"));
        write_receipt(&control, &published).unwrap();
        fs::remove_file(control.join(SEALED).join(payload(0))).unwrap();
        assert!(dispatch(&config, &inspect).is_err());
        assert!(dispatch(&config, &output_file_request("output", 0, 1)).is_err());
    }

    #[test]
    fn completed_proof_room_seals_and_cleans_report_only_or_proof_only_submissions() {
        let trace = proof_room_dispatch::TRACE_PATH;
        let proof = "room/Proof.lean";
        let report = "room/REPORT.md";
        for (present, absent, prover_timeout) in [(report, proof, Some(10)), (proof, report, None)]
        {
            let (_fixture, config) = Fixture::completed(&[report, proof, trace]);
            let control = config.control(ID);
            let workspace = config.workspace(ID);
            let mut receipt = successful_room_receipt(&config);
            if let Some(seconds) = prover_timeout {
                receipt[proof_room_dispatch::PROVER_TIMEOUT] = json!(seconds);
            }
            write_receipt(&control, &receipt).unwrap();
            fs::create_dir(workspace.join("room")).unwrap();
            fs::create_dir(workspace.join("harness")).unwrap();
            fs::write(workspace.join(trace), b"{}\n").unwrap();
            fs::write(workspace.join(present), b"answer").unwrap();
            fs::write(workspace.join("room/scratch"), b"undeclared").unwrap();
            let incoming = control.join(INCOMING);
            private_dir(&incoming, true).unwrap();
            fs::write(incoming.join(payload(0)), b"interrupted copy").unwrap();

            let collected = dispatch(&config, &collect_request()).unwrap();
            assert_eq!(collected[proof_room_dispatch::FIELD], true);
            assert!(collected.get(cancel::STOP_REASON).is_none());
            assert_eq!(collected["absent"], json!([absent]));
            let paths: Vec<_> = collected["files"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| entry["path"].as_str().unwrap())
                .collect();
            assert_eq!(paths, [trace, present]);
            assert!(!incoming.exists());
            let receipt = owned_receipt(&config, OWNER, ID).unwrap();
            assert_eq!(receipt["state"], "completed");
            assert_eq!(receipt["exit_code"], 0);
            assert!(receipt[PROVER_OUTPUTS_SEALED_MS].is_null());
            assert!(receipt[cancel::STOP_REASON].is_null());

            fs::write(workspace.join(absent), b"written after sealing").unwrap();
            fs::write(workspace.join(present), b"changed after sealing").unwrap();
            assert_eq!(dispatch(&config, &collect_request()).unwrap(), collected);
            let chunk = dispatch(&config, &chunk_request(present, 0)).unwrap();
            assert_eq!(chunk["manifest_sha256"], collected["manifest_sha256"]);
            assert_eq!(chunk["data_hex"], "616e73776572");
            assert!(dispatch(&config, &chunk_request(absent, 0))
                .unwrap_err()
                .contains("absent when the proof room completed"));
            assert!(dispatch(&config, &chunk_request("room/scratch", 0)).is_err());

            dispatch(&config, &ack_request(&collected)).unwrap();
            let clean = clean_request(&collected);
            let cleaned = dispatch(&config, &clean).unwrap();
            assert_eq!(cleaned["state"], "cleaned");
            assert_eq!(
                cleaned["output_manifest_sha256"],
                collected["manifest_sha256"]
            );
            assert_eq!(dispatch(&config, &clean).unwrap(), cleaned);
            assert!(!control.join(SEALED).exists());
            assert!(!workspace.exists());
        }
    }

    #[test]
    fn completed_proof_room_requires_the_declared_trace_and_rejects_unsafe_outputs() {
        let trace = proof_room_dispatch::TRACE_PATH;
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[trace, proof]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let receipt = successful_room_receipt(&config);
        write_receipt(&control, &receipt).unwrap();
        let collect = || dispatch(&config, &collect_request());
        assert!(collect().unwrap_err().contains("native proof-room trace"));

        fs::create_dir(workspace.join("harness")).unwrap();
        let trace_file = workspace.join(trace);
        let room = workspace.join("room");
        let proof_file = workspace.join(proof);
        let nonexistent = workspace.join("nonexistent");
        symlink(&nonexistent, &trace_file).unwrap();
        assert!(collect().unwrap_err().contains(trace));
        fs::remove_file(&trace_file).unwrap();
        fs::write(&trace_file, b"{}\n").unwrap();

        symlink(&nonexistent, &room).unwrap();
        assert!(collect().unwrap_err().contains(proof));
        fs::remove_file(&room).unwrap();
        fs::create_dir(&room).unwrap();
        fs::create_dir(&proof_file).unwrap();
        assert!(collect().unwrap_err().contains(proof));
        fs::remove_dir(&proof_file).unwrap();
        symlink(&nonexistent, &proof_file).unwrap();
        assert!(collect().unwrap_err().contains(proof));
        fs::remove_file(&proof_file).unwrap();
        fs::hard_link(&trace_file, &proof_file).unwrap();
        assert!(collect().unwrap_err().contains("hard link"));
        assert!(!control.join(SEALED).exists());
        assert!(!control.join(INCOMING).exists());
        assert!(owned_receipt(&config, OWNER, ID).unwrap()["output_manifest_sha256"].is_null());

        fs::remove_file(&proof_file).unwrap();
        fs::write(&proof_file, b"proof").unwrap();
        let collected = collect().unwrap();
        assert_eq!(collected["absent"], json!([]));
        assert_eq!(collected["files"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn only_successfully_completed_measured_rooms_allow_missing_outputs() {
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[proof]);
        let control = config.control(ID);
        let successful = successful_room_receipt(&config);
        for (field, value) in [
            (proof_room_dispatch::FIELD, Value::Null),
            (
                proof_room_dispatch::FIELD,
                ProofRoom::Qualification.wire_value(),
            ),
            ("exit_code", json!(1)),
            ("exit_code", Value::Null),
            ("signal", json!(6)),
            (crate::uncertainty::FIELD, json!("legacy_uncertain")),
            ("state", json!("uncertain")),
            ("state", json!("cancelled")),
            (cancel::STOP_REASON, json!("timeout")),
        ] {
            let mut receipt = successful.clone();
            if value.is_null() {
                receipt.as_object_mut().unwrap().remove(field);
            } else {
                receipt[field] = value;
            }
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &collect_request()).is_err(), "{receipt}");
            assert!(!control.join(SEALED).exists());
            assert!(!control.join(INCOMING).exists());
        }
    }

    #[test]
    fn completed_proof_room_replays_pre_upgrade_seals_with_or_without_recorded_digest() {
        let proof = "room/Proof.lean";
        for published in [false, true] {
            let (_fixture, config) = Fixture::completed(&[proof]);
            let control = config.control(ID);
            let workspace = config.workspace(ID);
            let mut receipt = successful_room_receipt(&config);
            fs::create_dir(workspace.join("room")).unwrap();
            let proof_file = workspace.join(proof);
            fs::write(&proof_file, b"pre-upgrade proof").unwrap();
            let incoming = control.join(INCOMING);
            private_dir(&incoming, true).unwrap();
            let (_, digest) = capture(
                &open_root(&workspace).unwrap(),
                vec![proof.into()],
                &incoming,
                MissingOutput::Reject,
            )
            .unwrap();
            let sealed = control.join(SEALED);
            fs::rename(incoming, &sealed).unwrap();
            let original = fs::read(sealed.join(MANIFEST)).unwrap();
            if published {
                receipt["output_manifest_sha256"] = json!(digest);
                receipt["collected_ms"] = json!(100);
                // A legacy worker used the collection event to report the seal.
                registry(&config).unwrap().publish(ID, &receipt).unwrap();
            } else {
                write_receipt(&control, &receipt).unwrap();
            }
            fs::remove_file(&proof_file).unwrap();
            let previous = dispatch(&config, &json!({"v":1,"op":"watch"})).unwrap();
            let previous_events = previous["events"].as_array().unwrap();
            if published {
                let legacy = previous_events.last().unwrap();
                assert_eq!(legacy["kind"], "collected");
                assert!(legacy[COLLECTION_VERIFIED_MS].is_null());
            }

            let collected = dispatch(&config, &collect_request()).unwrap();
            assert_eq!(collected["manifest_sha256"], digest);
            assert!(collected.get("absent").is_none());
            assert!(collected.get(proof_room_dispatch::FIELD).is_none());
            assert_eq!(fs::read(sealed.join(MANIFEST)).unwrap(), original);
            assert_eq!(
                dispatch(&config, &chunk_request(proof, 0)).unwrap()["data_hex"],
                "7072652d757067726164652070726f6f66"
            );
            let clean = clean_request(&collected);
            assert!(dispatch(&config, &clean)
                .unwrap_err()
                .contains("verified collection"));
            let verified = dispatch(&config, &ack_request(&collected)).unwrap();
            if published {
                let replay = dispatch(&config, &json!({"v":1,"op":"watch"})).unwrap();
                let replay_events = replay["events"].as_array().unwrap();
                assert_eq!(&replay_events[..previous_events.len()], previous_events);
                let evidence = replay_events.last().unwrap();
                assert_eq!(evidence["kind"], "baseline");
                assert_eq!(
                    evidence[COLLECTION_VERIFIED_MS],
                    verified[COLLECTION_VERIFIED_MS]
                );
            }
            let cleaned = dispatch(&config, &clean).unwrap();
            assert_eq!(cleaned["state"], "cleaned");
            assert_eq!(
                cleaned[COLLECTION_VERIFIED_MS],
                verified[COLLECTION_VERIFIED_MS]
            );
            if published {
                assert_eq!(cleaned["collected_ms"], 100);
                assert_eq!(cleaned[OUTPUT_SEALED_MS], 100);
            }
            assert_eq!(dispatch(&config, &clean).unwrap(), cleaned);
        }
    }

    #[test]
    fn stopped_proof_room_seals_present_bytes_and_absent_paths_before_collection() {
        let trace = proof_room_dispatch::TRACE_PATH;
        let proof = "room/Proof.lean";
        let report = "room/REPORT.md";
        let (_fixture, config) = Fixture::completed(&[report, proof, trace]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        timeout_receipt(&config);
        fs::create_dir(workspace.join("harness")).unwrap();
        fs::create_dir(workspace.join("room")).unwrap();
        fs::write(workspace.join(trace), b"{\"incomplete\":").unwrap();
        fs::write(workspace.join(report), b"partial report").unwrap();
        fs::write(workspace.join("room/undeclared"), b"private scratch").unwrap();

        seal_prover_timeout(&config, OWNER, ID).unwrap();
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert!(receipt[PROVER_OUTPUTS_SEALED_MS].is_u64());
        assert!(receipt["output_manifest_sha256"].is_null());
        assert!(receipt["collected_ms"].is_null());
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("voff collect"));
        assert!(dispatch(&config, &failed_discard_request()).is_err());

        fs::write(workspace.join(proof), b"written after the seal").unwrap();
        fs::write(workspace.join(trace), b"changed after the seal").unwrap();
        let collected = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(collected["stop_reason"], "prover_timeout");
        assert_eq!(collected["files"][0]["path"], trace);
        assert_eq!(
            collected["files"][0]["sha256"],
            crate::digest(b"{\"incomplete\":").unwrap()
        );
        assert_eq!(collected["files"][1]["path"], report);
        assert_eq!(collected["files"].as_array().unwrap().len(), 2);
        assert_eq!(collected["absent"], json!([proof]));
        assert_eq!(dispatch(&config, &collect_request()).unwrap(), collected);
        assert_eq!(
            dispatch(&config, &chunk_request(report, 0)).unwrap()["data_hex"],
            "7061727469616c207265706f7274"
        );
        assert!(dispatch(&config, &chunk_request(proof, 0))
            .unwrap_err()
            .contains("absent"));
        assert!(dispatch(&config, &chunk_request("room/undeclared", 0)).is_err());
        let wrong = clean_request(&json!({"manifest_sha256":"0".repeat(64)}));
        assert!(dispatch(&config, &wrong).is_err());
        dispatch(&config, &ack_request(&collected)).unwrap();
        let clean = clean_request(&collected);
        let cleaned = dispatch(&config, &clean).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["stop_reason"], "prover_timeout");
        assert_eq!(cleaned[PROVER_STOP_VERIFIED_MS], 123);
        assert_eq!(dispatch(&config, &clean).unwrap(), cleaned);
        assert!(!control.join(SEALED).exists());
        assert!(!workspace.exists());
    }

    #[test]
    fn proof_handback_requires_a_declared_trace_and_refuses_unsafe_paths() {
        let trace = proof_room_dispatch::TRACE_PATH;
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[trace, proof]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        timeout_receipt(&config);
        seal_prover_timeout(&config, OWNER, ID).unwrap();
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(receipt[PROVER_OUTPUTS_SEAL_FAILED], true);
        assert!(receipt[PROVER_OUTPUTS_SEALED_MS].is_null());
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains("trace"));
        assert!(!control.join(SEALED).exists());
        assert!(!control.join(INCOMING).exists());

        fs::create_dir(workspace.join("harness")).unwrap();
        fs::write(workspace.join(trace), b"").unwrap();
        symlink(workspace.join("does-not-exist"), workspace.join("room")).unwrap();
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains(proof));
        fs::remove_file(workspace.join("room")).unwrap();
        fs::create_dir(workspace.join("room")).unwrap();
        fs::create_dir(workspace.join(proof)).unwrap();
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains(proof));
        fs::remove_dir(workspace.join(proof)).unwrap();
        symlink(workspace.join("does-not-exist"), workspace.join(proof)).unwrap();
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains(proof));
        fs::remove_file(workspace.join(proof)).unwrap();
        assert!(!control.join(SEALED).exists());

        let handback = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(handback["files"][0]["size"], 0);
        assert_eq!(handback["absent"], json!([proof]));
        assert_eq!(handback[PROVER_OUTPUTS_SEAL_FAILED], true);
        assert!(handback[PROVER_OUTPUTS_SEALED_MS].is_u64());
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(receipt[PROVER_OUTPUTS_SEAL_FAILED], true);
        assert_eq!(
            receipt[PROVER_OUTPUTS_SEALED_MS],
            handback[PROVER_OUTPUTS_SEALED_MS]
        );
        assert_eq!(dispatch(&config, &collect_request()).unwrap(), handback);
        assert!(dispatch(&config, &failed_discard_request()).is_err());
        dispatch(&config, &ack_request(&handback)).unwrap();
        assert_eq!(
            dispatch(&config, &clean_request(&handback)).unwrap()["state"],
            "cleaned"
        );
    }

    #[test]
    fn staged_discard_intent_cannot_delete_a_later_runtime_timeout() {
        let (_fixture, config) = Fixture::completed(&["report"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let receipt = runtime_timeout_receipt(&config);
        set_ordinary_discard_time(&config, 99);
        fs::write(workspace.join("report"), b"recoverable report").unwrap();

        let ordinary = json!({"v":1,"op":"discard-snapshot","id":ID});
        assert!(dispatch(&config, &ordinary)
            .unwrap_err()
            .contains("--failed"));
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
        assert_eq!(
            dispatch(&config, &inspect_request("report")).unwrap()["file"]["sha256"],
            crate::digest(b"recoverable report").unwrap()
        );
        let discard = failed_discard_request();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("missing its execution lease"));
        let lease_path = control.join("lease.lock");
        let lease = controlled_file(&lease_path, true).unwrap();
        super::super::lock(&lease, true).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("still holds the execution lease"));
        drop(lease);
        let alias = control.join("lease-alias");
        fs::hard_link(&lease_path, &alias).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("unsafe execution lease"));
        fs::remove_file(alias).unwrap();
        assert!(workspace.is_dir());

        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert_eq!(cleaned["timeout_expired_ms"], receipt["timeout_expired_ms"]);
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        assert!(dispatch(&config, &ordinary)
            .unwrap_err()
            .contains("--failed"));
        assert!(!workspace.exists());
    }

    #[test]
    fn ordinary_discard_can_resume_a_preupgrade_confirmed_timeout_cleanup() {
        let (_fixture, config) = Fixture::completed(&["report"]);
        let mut confirmed = runtime_timeout_receipt(&config);
        confirmed["state"] = json!("cleaning");
        set_ordinary_discard_time(&config, 1102);
        write_receipt(&config.control(ID), &confirmed).unwrap();
        let ordinary = json!({"v":1,"op":"discard-snapshot","id":ID});
        let cleaned = dispatch(&config, &ordinary).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["cleaned_ms"], 1102);
        assert!(cleaned[DISCARDED_FAILED].is_null());
        assert!(!config.workspace(ID).exists());
        assert_eq!(dispatch(&config, &ordinary).unwrap(), cleaned);
    }

    #[test]
    fn malformed_runtime_deadline_receipts_do_not_authorize_discard() {
        let (_fixture, config) = Fixture::completed(&["report"]);
        let control = config.control(ID);
        let original = runtime_timeout_receipt(&config);
        controlled_file(&control.join("lease.lock"), true).unwrap();
        let ordinary = json!({"v":1,"op":"discard-snapshot","id":ID});
        let failed = failed_discard_request();
        for (field, invalid) in [
            (cancel::STOP_REASON, Value::Null),
            (cancel::STOP_REASON, json!("unknown")),
            (crate::job_deadline::FIELD, json!("1")),
            ("timeout_expired_ms", Value::Null),
            ("started_ms", Value::Null),
            ("finished_ms", Value::Null),
            ("cancel_requested_ms", json!(1100)),
            ("signal", Value::Null),
            (crate::uncertainty::FIELD, json!("controller_lease_lost")),
            ("state", json!("uncertain")),
        ] {
            let mut receipt = original.clone();
            receipt[field] = invalid;
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &ordinary).is_err(), "{field}");
            assert!(dispatch(&config, &failed).is_err(), "{field}");
            assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
            assert!(config.workspace(ID).is_dir());
        }
    }

    #[test]
    fn failed_prover_timeout_discard_requires_owner_and_idle_lease_and_can_resume() {
        let trace = proof_room_dispatch::TRACE_PATH;
        let report = "room/REPORT.md";
        let (fixture, config) = Fixture::completed(&[trace, report]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let mut receipt = timeout_receipt(&config);
        receipt["finished_ms"] = json!(123);
        receipt["stderr_bytes"] = json!(logs::Capture::init(&control, logs::STDERR)
            .unwrap()
            .run(b"retained prover log".as_slice())
            .unwrap());
        write_receipt(&control, &receipt).unwrap();
        fs::create_dir(workspace.join("room")).unwrap();
        fs::write(workspace.join(report), b"recoverable report").unwrap();
        seal_prover_timeout(&config, OWNER, ID).unwrap();
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains("trace"));
        assert!(snapshot::discard(&config, OWNER, ID).is_err());
        assert_eq!(
            dispatch(&config, &inspect_request(report)).unwrap()["file"]["sha256"],
            crate::digest(b"recoverable report").unwrap()
        );

        let discard = failed_discard_request();
        assert!(request(&config, "other-owner", ID, &discard)
            .unwrap_err()
            .contains("unavailable"));
        let wrong_digest = clean_request(&json!({"manifest_sha256":"0".repeat(64)}));
        assert!(dispatch(&config, &wrong_digest).is_err());
        let lease_path = control.join("lease.lock");
        assert!(dispatch(&config, &discard).is_err());
        let lease = controlled_file(&lease_path, true).unwrap();
        super::super::lock(&lease, true).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("still holds the execution lease"));
        drop(lease);
        let alias = control.join("lease-alias");
        fs::hard_link(&lease_path, &alias).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("unsafe execution lease"));
        fs::remove_file(alias).unwrap();
        assert!(workspace.is_dir());
        let watch = json!({"v":1,"op":"watch"});
        let before = dispatch(&config, &watch).unwrap();

        let incoming = control.join(INCOMING);
        symlink(&fixture.0, &incoming).unwrap();
        assert!(dispatch(&config, &discard).is_err());
        let cleaning = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(cleaning["state"], "cleaning");
        assert_eq!(cleaning[DISCARDED_FAILED], true);
        assert!(workspace.is_dir());
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));
        assert!(dispatch(&config, &wrong_digest).is_err());

        fs::remove_file(&incoming).unwrap();
        private_dir(&incoming, true).unwrap();
        fs::write(incoming.join(payload(0)), b"interrupted output seal").unwrap();
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert_eq!(cleaned[cancel::STOP_REASON], "prover_timeout");
        assert_eq!(cleaned[PROVER_STOP_VERIFIED_MS], 123);
        assert_eq!(cleaned[PROVER_OUTPUTS_SEAL_FAILED], true);
        assert_eq!(cleaned["finished_ms"], 123);
        assert_eq!(cleaned["signal"], 6);
        assert!(cleaned["output_manifest_sha256"].is_null());
        assert!(!workspace.exists());
        assert!(!incoming.exists());
        assert!(dispatch(&config, &inspect_request(report)).is_err());
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        let logs = dispatch(&config, &json!({"v":1,"op":"logs","id":ID})).unwrap();
        assert_eq!(logs["stderr"]["text"], "retained prover log");

        let after = dispatch(&config, &watch).unwrap();
        let before = before["events"].as_array().unwrap();
        let after = after["events"].as_array().unwrap();
        assert_eq!(&after[..before.len()], before);
        assert_eq!(after.len(), before.len() + 2);
        for (event, state) in after[before.len()..].iter().zip(["cleaning", "cleaned"]) {
            assert_eq!(event["state"], state);
            assert_eq!(event[cancel::STOP_REASON], "prover_timeout");
            assert_eq!(event[PROVER_OUTPUTS_SEAL_FAILED], true);
            assert_eq!(event["collected"], false);
        }
    }

    #[test]
    fn failed_prover_timeout_discard_refuses_unverified_and_committed_handback() {
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[proof]);
        let control = config.control(ID);
        let mut failed = timeout_receipt(&config);
        failed[PROVER_OUTPUTS_SEAL_FAILED] = json!(true);
        controlled_file(&control.join("lease.lock"), true).unwrap();
        let discard = failed_discard_request();
        for (field, value) in [
            (PROVER_OUTPUTS_SEAL_FAILED, Value::Null),
            (PROVER_OUTPUTS_SEAL_FAILED, json!("true")),
            (PROVER_STOP_VERIFIED_MS, Value::Null),
            (PROVER_OUTPUTS_SEALED_MS, json!(124)),
            (proof_room_dispatch::FIELD, json!("qualification")),
            (proof_room_dispatch::PROVER_TIMEOUT, json!(0)),
            ("collected_ms", json!(124)),
            (OUTPUT_SEALED_MS, json!(124)),
            (COLLECTION_VERIFIED_MS, json!(124)),
            ("digest", json!("0".repeat(64))),
            ("output_manifest_sha256", json!("0".repeat(64))),
            (cancel::STOP_REASON, json!("timeout")),
            (
                crate::uncertainty::FIELD,
                json!("process_group_verification_failed"),
            ),
            ("state", json!("completed")),
            ("state", json!("uncertain")),
        ] {
            let mut receipt = failed.clone();
            receipt[field] = value;
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &discard).is_err(), "{field}: {receipt}");
            assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
            assert!(config.workspace(ID).is_dir());
        }
        write_receipt(&control, &failed).unwrap();
        let (_, digest) = seal(&config, OWNER, ID, &failed).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("voff collect"));
        assert!(snapshot::discard(&config, OWNER, ID).is_err());
        let handback = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(handback["manifest_sha256"], digest);
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("voff clean --digest"));
        dispatch(&config, &ack_request(&handback)).unwrap();
        assert_eq!(
            dispatch(&config, &clean_request(&handback)).unwrap()["state"],
            "cleaned"
        );
    }

    #[test]
    fn proof_handback_replays_when_controller_stops_between_seal_and_receipt() {
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[proof]);
        let receipt = timeout_receipt(&config);
        let control = config.control(ID);
        private_dir(&control.join(INCOMING), true).unwrap();
        fs::write(control.join(INCOMING).join(payload(0)), b"interrupted copy").unwrap();
        let (_, digest) = seal(&config, OWNER, ID, &receipt).unwrap();
        assert!(!control.join(INCOMING).exists());
        assert!(owned_receipt(&config, OWNER, ID).unwrap()[PROVER_OUTPUTS_SEALED_MS].is_null());
        assert!(snapshot::discard(&config, OWNER, ID).is_err());

        let workspace = config.workspace(ID);
        fs::create_dir(workspace.join("room")).unwrap();
        fs::write(workspace.join(proof), b"written after the seal").unwrap();
        let handback = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(handback["manifest_sha256"], digest);
        assert_eq!(handback["files"], json!([]));
        assert_eq!(handback["absent"], json!([proof]));
        assert!(handback[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_null());
        assert!(handback[PROVER_OUTPUTS_SEAL_FAILED].is_null());
        seal_prover_timeout(&config, OWNER, ID).unwrap();
        assert_eq!(dispatch(&config, &collect_request()).unwrap(), handback);
    }

    #[test]
    fn collect_records_a_failed_prover_recovery_after_controller_loss() {
        let (_fixture, config) = Fixture::completed(&[proof_room_dispatch::TRACE_PATH]);
        let control = config.control(ID);
        let receipt = timeout_receipt(&config);
        controlled_file(&control.join("lease.lock"), true).unwrap();
        let discard = failed_discard_request();
        assert!(dispatch(&config, &discard).is_err());
        assert!(receipt[PROVER_OUTPUTS_SEAL_FAILED].is_null());
        assert!(receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_null());
        assert!(dispatch(&config, &collect_request())
            .unwrap_err()
            .contains("native proof-room trace"));
        let failed = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(failed["state"], "cancelled");
        assert_eq!(failed["signal"], receipt["signal"]);
        assert_eq!(
            failed[PROVER_STOP_VERIFIED_MS],
            receipt[PROVER_STOP_VERIFIED_MS]
        );
        assert_eq!(failed[PROVER_OUTPUTS_SEAL_FAILED], true);
        assert!(failed[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_u64());
        assert!(failed[PROVER_OUTPUTS_SEALED_MS].is_null());
        assert!(!control.join(SEALED).exists());
        assert!(dispatch(&config, &collect_request()).is_err());
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), failed);
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["stop_reason"], "prover_timeout");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
    }

    #[test]
    fn collect_marks_a_fresh_prover_recovery_without_claiming_an_attempt_failed() {
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[proof]);
        let workspace = config.workspace(ID);
        timeout_receipt(&config);
        fs::create_dir(workspace.join("room")).unwrap();
        let source = workspace.join(proof);
        fs::write(&source, b"later workspace contents").unwrap();
        let handback = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(
            handback["files"][0]["sha256"],
            crate::digest(b"later workspace contents").unwrap()
        );
        assert!(handback[PROVER_OUTPUTS_RECOVERY_STARTED_MS].is_u64());
        assert!(handback[PROVER_OUTPUTS_SEALED_MS].is_u64());
        assert!(handback[PROVER_OUTPUTS_SEAL_FAILED].is_null());
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(
            receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS],
            handback[PROVER_OUTPUTS_RECOVERY_STARTED_MS]
        );
        assert!(dispatch(&config, &failed_discard_request()).is_err());

        // The original controller can reach its seal step after collection won the lock.
        fs::write(&source, b"changed again").unwrap();
        seal_prover_timeout(&config, OWNER, ID).unwrap();
        assert_eq!(dispatch(&config, &collect_request()).unwrap(), handback);
    }

    #[test]
    fn collect_replays_a_committed_prover_recovery_after_receipt_interruption() {
        let proof = "room/Proof.lean";
        let (_fixture, config) = Fixture::completed(&[proof]);
        let workspace = config.workspace(ID);
        let mut receipt = timeout_receipt(&config);
        receipt[PROVER_OUTPUTS_RECOVERY_STARTED_MS] = json!(124);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        fs::create_dir(workspace.join("room")).unwrap();
        let source = workspace.join(proof);
        fs::write(&source, b"recovered").unwrap();
        let (_, digest) = seal(&config, OWNER, ID, &receipt).unwrap();
        fs::write(&source, b"changed again").unwrap();

        let handback = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(handback["manifest_sha256"], digest);
        assert_eq!(handback[PROVER_OUTPUTS_RECOVERY_STARTED_MS], 124);
        assert!(handback[PROVER_OUTPUTS_SEALED_MS].is_u64());
        assert!(handback[PROVER_OUTPUTS_SEAL_FAILED].is_null());
    }

    #[test]
    fn unverified_and_manual_cancellations_do_not_allow_proof_handback() {
        let (_fixture, config) = Fixture::completed(&["room/Proof.lean"]);
        let mut receipt = timeout_receipt(&config);
        receipt
            .as_object_mut()
            .unwrap()
            .remove(PROVER_STOP_VERIFIED_MS);
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert!(seal_prover_timeout(&config, OWNER, ID).is_err());
        assert!(dispatch(&config, &collect_request()).is_err());
        assert!(snapshot::discard(&config, OWNER, ID).is_err());

        receipt[PROVER_STOP_VERIFIED_MS] = json!(123);
        receipt["state"] = json!("uncertain");
        receipt[crate::uncertainty::FIELD] = json!("process_group_verification_failed");
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert!(seal_prover_timeout(&config, OWNER, ID).is_err());
        assert!(dispatch(&config, &collect_request()).is_err());

        receipt["state"] = json!("cancelled");
        receipt[crate::uncertainty::FIELD] = Value::Null;
        receipt[cancel::STOP_REASON] = Value::Null;
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert!(seal_prover_timeout(&config, OWNER, ID).is_err());
        assert!(dispatch(&config, &collect_request()).is_err());
        assert_eq!(
            snapshot::discard(&config, OWNER, ID).unwrap()["state"],
            "cleaned"
        );
    }

    #[test]
    fn failed_discard_removes_partial_outputs_and_retains_logs_and_watch_history() {
        let (_fixture, config) = Fixture::completed(&["partial", "z-missing"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["exit_code"] = json!(17);
        receipt["signal"] = Value::Null;
        receipt["finished_ms"] = json!(123);
        receipt["stdout_bytes"] = json!(logs::Capture::init(&control, logs::STDOUT)
            .unwrap()
            .run(b"partial progress".as_slice())
            .unwrap());
        receipt["stderr_bytes"] = json!(logs::Capture::init(&control, logs::STDERR)
            .unwrap()
            .run(b"command failed".as_slice())
            .unwrap());
        write_receipt(&control, &receipt).unwrap();
        fs::write(workspace.join("partial"), b"incomplete output").unwrap();
        assert!(dispatch(&config, &collect_request()).is_err());
        let incoming = control.join(INCOMING);
        private_dir(&incoming, true).unwrap();
        fs::write(incoming.join(payload(0)), b"interrupted output seal").unwrap();

        let watch = json!({"v":1,"op":"watch"});
        let before = dispatch(&config, &watch).unwrap();
        let discard = failed_discard_request();
        let held = stage_lock(&control, false).unwrap();
        assert!(request(&config, "other-owner", ID, &discard)
            .unwrap_err()
            .contains("unavailable"));
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("conflict"));
        drop(held);

        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert_eq!(cleaned["exit_code"], 17);
        assert_eq!(cleaned["finished_ms"], 123);
        assert!(cleaned["output_manifest_sha256"].is_null());
        assert!(cleaned["cleaned_ms"].is_u64());
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        let status = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        assert_eq!(status[DISCARDED_FAILED], true);
        assert_eq!(status["exit_code"], 17);
        assert!(!workspace.exists());
        assert!(!incoming.exists());
        assert!(!control.join(SEALED).exists());
        let logs = dispatch(&config, &json!({"v":1,"op":"logs","id":ID})).unwrap();
        assert_eq!(logs["stdout"]["text"], "partial progress");
        assert_eq!(logs["stderr"]["text"], "command failed");

        let after = dispatch(&config, &watch).unwrap();
        let before = before["events"].as_array().unwrap();
        let after = after["events"].as_array().unwrap();
        assert_eq!(&after[..before.len()], before);
        let cleanup = &after[before.len()..];
        assert_eq!(cleanup.len(), 2);
        assert_eq!(cleanup[0]["state"], "cleaning");
        assert_eq!(cleanup[1]["state"], "cleaned");
        for event in cleanup {
            assert_eq!(event["exit_code"], 17);
            assert_eq!(event["collected"], false);
        }
    }

    #[test]
    fn failed_discard_resumes_after_interruption_and_ordinary_discard_cannot_resume_it() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let incoming = control.join(INCOMING);
        symlink(&fixture.0, &incoming).unwrap();

        let discard = failed_discard_request();
        assert!(dispatch(&config, &discard).is_err());
        let status = json!({"v":1,"op":"status","id":ID});
        let cleaning = dispatch(&config, &status).unwrap();
        assert_eq!(cleaning["state"], "cleaning");
        assert_eq!(cleaning[DISCARDED_FAILED], true);
        assert_eq!(cleaning["signal"], 6);
        assert!(workspace.is_dir());
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));
        let fake_manifest = json!({"manifest_sha256":"0".repeat(64)});
        assert!(request(&config, OWNER, ID, &clean_request(&fake_manifest))
            .unwrap_err()
            .contains("sealed output manifest"));

        fs::remove_file(&incoming).unwrap();
        // The next retry can also start after the workspace has already been removed.
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert_eq!(cleaned["signal"], 6);
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
    }

    #[test]
    fn not_started_discard_requires_owner_confirmation_and_resumes_with_evidence() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let incoming = control.join(INCOMING);
        let mut receipt = not_started_receipt(&config);
        receipt["stderr_bytes"] = json!(logs::Capture::init(&control, logs::STDERR)
            .unwrap()
            .run(b"retained evidence".as_slice())
            .unwrap());
        registry(&config).unwrap().publish(ID, &receipt).unwrap();
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));
        let discard = failed_discard_request();
        assert!(request(&config, "other-owner", ID, &discard)
            .unwrap_err()
            .contains("unavailable"));
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        super::super::lock(&lease, true).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("still holds the execution lease"));
        drop(lease);
        let invocation = control.join("invocations.log");
        fs::write(&invocation, b"launcher started\n").unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("invocation record contradicts"));
        fs::remove_file(invocation).unwrap();
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()["state"],
            "not_started"
        );
        assert!(workspace.is_dir());

        let watch = json!({"v":1,"op":"watch"});
        let before = dispatch(&config, &watch).unwrap();
        assert_eq!(
            before["events"].as_array().unwrap().last().unwrap()["state"],
            "not_started"
        );
        symlink(&fixture.0, &incoming).unwrap();
        assert!(dispatch(&config, &discard).is_err());
        let status = json!({"v":1,"op":"status","id":ID});
        let cleaning = dispatch(&config, &status).unwrap();
        assert_eq!(cleaning["state"], "cleaning");
        assert_eq!(cleaning[DISCARDED_FAILED], true);
        assert!(workspace.is_dir());
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));

        fs::remove_file(&incoming).unwrap();
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert_eq!(cleaned[not_started::FIELD], receipt[not_started::FIELD]);
        assert_eq!(cleaned["finished_ms"], 123);
        assert_eq!(cleaned["invocations"], 0);
        assert!(cleaned["exit_code"].is_null());
        assert!(cleaned["signal"].is_null());
        assert!(cleaned["output_manifest_sha256"].is_null());
        assert!(cleaned["cleaned_ms"].is_u64());
        assert_eq!(dispatch(&config, &discard).unwrap(), cleaned);
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("--failed"));
        let logs = dispatch(&config, &json!({"v":1,"op":"logs","id":ID})).unwrap();
        assert_eq!(logs["stderr"]["text"], "retained evidence");
        assert!(!workspace.exists());

        let after = dispatch(&config, &watch).unwrap();
        let before = before["events"].as_array().unwrap();
        let after = after["events"].as_array().unwrap();
        assert_eq!(&after[..before.len()], before);
        let cleanup = &after[before.len()..];
        assert_eq!(cleanup.len(), 2);
        assert_eq!(cleanup[0]["state"], "cleaning");
        assert_eq!(cleanup[1]["state"], "cleaned");
    }

    #[test]
    fn failed_discard_refuses_unverified_or_contradictory_not_started_receipts() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let original = not_started_receipt(&config);
        let discard = failed_discard_request();
        for (field, value) in [
            (not_started::FIELD, Value::Null),
            (not_started::FIELD, json!("unrecorded")),
            ("accepted_ms", Value::Null),
            ("claimed", json!(true)),
            ("started_ms", json!(101)),
            ("invocations", json!(1)),
            ("exit_code", json!(7)),
            ("signal", json!(9)),
            ("timeout_expired_ms", json!(124)),
            (crate::uncertainty::FIELD, json!("controller_lease_lost")),
            ("state", json!("uncertain")),
        ] {
            let mut receipt = original.clone();
            receipt[field] = value;
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &discard).is_err(), "{field}: {receipt}");
            assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
            assert!(config.workspace(ID).is_dir());
        }
        let mut legacy = original;
        legacy[not_started::FIELD] = Value::Null;
        legacy["exit_code"] = json!(7);
        write_receipt(&control, &legacy).unwrap();
        assert!(dispatch(&config, &discard).is_err());
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), legacy);
        assert!(config.workspace(ID).is_dir());
    }

    #[test]
    fn failed_discard_cannot_resume_ordinary_discard() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("cancelled");
        write_receipt(&control, &receipt).unwrap();
        let incoming = control.join("snapshot-incoming");
        symlink(&fixture.0, &incoming).unwrap();
        assert!(snapshot::discard(&config, OWNER, ID).is_err());
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()["state"],
            "cleaning"
        );
        let discard = failed_discard_request();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("ordinary snapshot discard"));

        fs::remove_file(incoming).unwrap();
        let cleaned = snapshot::discard(&config, OWNER, ID).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert!(cleaned[DISCARDED_FAILED].is_null());
        assert!(dispatch(&config, &discard).is_err());
    }

    #[test]
    fn failed_discard_requires_a_completed_snapshot_with_one_known_failed_outcome() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let original = owned_receipt(&config, OWNER, ID).unwrap();
        let discard = failed_discard_request();
        for state in [
            "staged",
            "running",
            "cancelling",
            "cancelled",
            "uncertain",
            "cleaning",
            "cleaned",
        ] {
            let mut receipt = original.clone();
            receipt["state"] = json!(state);
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &discard).is_err(), "{state}");
            assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
            assert!(workspace.is_dir());
        }
        for (exit_code, signal) in [
            (json!(0), Value::Null),
            (Value::Null, Value::Null),
            (json!(7), json!(6)),
            (json!(-1), Value::Null),
            (json!(256), Value::Null),
            (json!("7"), Value::Null),
            (Value::Null, json!(0)),
            (Value::Null, json!(128)),
        ] {
            let mut receipt = original.clone();
            receipt["exit_code"] = exit_code;
            receipt["signal"] = signal;
            write_receipt(&control, &receipt).unwrap();
            assert!(dispatch(&config, &discard).is_err(), "{receipt}");
            assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
            assert!(workspace.is_dir());
        }
        let mut receipt = original;
        receipt["collected_ms"] = json!(123);
        write_receipt(&control, &receipt).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("records collection without an output digest"));
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
        assert!(workspace.is_dir());
    }

    #[test]
    fn failed_discard_requires_the_owned_workspace_before_publishing_cleanup() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        let moved = fixture.0.join("original-workspace");
        fs::rename(&workspace, &moved).unwrap();
        let discard = failed_discard_request();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("workspace is missing"));
        private_dir(&workspace, true).unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("snapshot promotion"));
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(receipt["state"], "completed");
        assert!(receipt[DISCARDED_FAILED].is_null());
        assert!(workspace.is_dir());
        assert!(moved.is_dir());
    }

    #[test]
    fn collection_seals_declared_binary_bytes_and_replays_after_workspace_edits() {
        let (fixture, config) = Fixture::completed(&["z.txt", "nested/data.bin"]);
        let workspace = config.workspace(ID);
        fs::create_dir(workspace.join("nested")).unwrap();
        let source = workspace.join("nested/data.bin");
        let bytes: Vec<u8> = (0..CHUNK_BYTES + 19).map(|index| index as u8).collect();
        fs::write(&source, &bytes).unwrap();
        fs::set_permissions(&source, Permissions::from_mode(0o700)).unwrap();
        fs::write(workspace.join("z.txt"), b"tail").unwrap();
        symlink(&fixture.0, workspace.join("scratch")).unwrap();

        let held = stage_lock(&config.control(ID), false).unwrap();
        assert!(request(&config, OWNER, ID, &collect_request())
            .unwrap_err()
            .contains("conflict"));
        assert!(request(&config, "other-owner", ID, &collect_request())
            .unwrap_err()
            .contains("unavailable"));
        drop(held);
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        let files: Manifest = serde_json::from_value(json!({"files":collected["files"]})).unwrap();
        let expected_digest = crate::digest(&serde_json::to_vec(&files).unwrap()).unwrap();
        assert_eq!(collected["manifest_sha256"], expected_digest);
        assert_eq!(files.files[0].path, "nested/data.bin");
        assert_eq!(files.files[0].sha256, crate::digest(&bytes).unwrap());
        assert!(files.files[0].executable);
        assert_eq!(files.files[1].path, "z.txt");
        let receipt = owned_receipt(&config, OWNER, ID).unwrap();
        assert_eq!(receipt["signal"], 6);
        assert_eq!(
            receipt["manifest_sha256"],
            crate::digest(br#"{"files":[]}"#).unwrap()
        );
        assert_eq!(
            receipt["output_manifest_sha256"],
            collected["manifest_sha256"]
        );

        fs::write(&source, b"later edits").unwrap();
        assert_eq!(
            request(&config, OWNER, ID, &collect_request()).unwrap(),
            collected
        );
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()[OUTPUT_SEALED_MS],
            receipt[OUTPUT_SEALED_MS]
        );
        for offset in [0, CHUNK_BYTES, bytes.len()] {
            let reply = request(
                &config,
                OWNER,
                ID,
                &chunk_request("nested/data.bin", offset),
            )
            .unwrap();
            let end = (offset + CHUNK_BYTES).min(bytes.len());
            let expected: String = bytes[offset..end]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            assert_eq!(reply["offset"], offset);
            assert_eq!(reply["manifest_sha256"], expected_digest);
            assert_eq!(reply["data_hex"], expected);
        }
        let mut bounded = chunk_request("nested/data.bin", 0);
        bounded["limit"] = json!(CHUNK_BYTES + 19);
        assert_eq!(
            request(&config, OWNER, ID, &bounded).unwrap()["data_hex"]
                .as_str()
                .unwrap()
                .len(),
            2 * bytes.len()
        );
        for invalid in [0, MAX_OUTPUT_CHUNK + 1] {
            bounded["limit"] = json!(invalid);
            assert!(request(&config, OWNER, ID, &bounded)
                .unwrap_err()
                .contains("chunk size limit"));
        }
        assert!(request(&config, OWNER, ID, &chunk_request("scratch", 0)).is_err());
        assert!(request(&config, "other-owner", ID, &collect_request()).is_err());
        assert!(request(
            &config,
            "other-owner",
            ID,
            &chunk_request("nested/data.bin", 0)
        )
        .is_err());

        let mut clean = clean_request(&collected);
        clean["manifest_sha256"] = json!("0".repeat(64));
        assert!(request(&config, OWNER, ID, &clean).is_err());
        assert!(workspace.exists());
        let clean = clean_request(&collected);
        assert!(request(&config, "other-owner", ID, &clean).is_err());
        dispatch(&config, &ack_request(&collected)).unwrap();
        let cleaned = request(&config, OWNER, ID, &clean).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned["output_manifest_sha256"], expected_digest);
        assert_eq!(request(&config, OWNER, ID, &clean).unwrap(), cleaned);
        assert!(!workspace.exists());
        assert!(!config.control(ID).join(SEALED).exists());
        assert!(
            request(&config, OWNER, ID, &chunk_request("nested/data.bin", 0))
                .unwrap_err()
                .contains("cleaned")
        );
    }

    #[test]
    fn declared_symlinks_hard_links_and_directories_do_not_publish_outputs() {
        for kind in ["symlink", "hard link", "directory", "parent link"] {
            let name = if kind == "parent link" {
                "output/file"
            } else {
                "output"
            };
            let (fixture, config) = Fixture::completed(&["first.txt", name]);
            let workspace = config.workspace(ID);
            let outside = fixture.0.join("external");
            fs::write(workspace.join("first.txt"), b"first safe output").unwrap();
            match kind {
                "symlink" => {
                    fs::write(&outside, b"private").unwrap();
                    symlink(&outside, workspace.join("output")).unwrap();
                }
                "hard link" => {
                    fs::write(&outside, b"private").unwrap();
                    fs::hard_link(&outside, workspace.join("output")).unwrap();
                }
                "directory" => fs::create_dir(workspace.join("output")).unwrap(),
                _ => {
                    fs::create_dir(&outside).unwrap();
                    fs::write(outside.join("file"), b"private").unwrap();
                    symlink(&outside, workspace.join("output")).unwrap();
                }
            }
            assert!(
                request(&config, OWNER, ID, &collect_request()).is_err(),
                "{kind}"
            );
            let control = config.control(ID);
            assert!(!control.join(SEALED).exists(), "{kind}");
            assert!(!control.join(INCOMING).exists(), "{kind}");
            assert!(owned_receipt(&config, OWNER, ID).unwrap()["output_manifest_sha256"].is_null());
        }
    }

    #[test]
    fn discard_refuses_to_finish_interrupted_verified_cleanup() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"verified output").unwrap();
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        let control = config.control(ID);
        let discard = failed_discard_request();
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("cleaning");
        registry(&config).unwrap().publish(ID, &receipt).unwrap();

        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("voff clean --digest"));
        assert!(snapshot::discard(&config, OWNER, ID)
            .unwrap_err()
            .contains("clean --digest"));
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()["state"],
            "cleaning"
        );
        assert!(!snapshot::discard_pending(&config, OWNER, ID).unwrap());
        assert!(workspace.is_dir());
        assert!(control.join(SEALED).is_dir());

        let clean = clean_request(&collected);
        let result = request(&config, OWNER, ID, &clean).unwrap();
        assert_eq!(result["state"], "cleaned");
        assert!(!workspace.exists());
        assert!(!control.join(SEALED).exists());
        assert_eq!(request(&config, OWNER, ID, &clean).unwrap(), result);
    }

    #[test]
    fn verified_cleanup_removes_outputs_left_by_an_old_discard() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        fs::write(config.workspace(ID).join("output"), b"verified output").unwrap();
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        let control = config.control(ID);
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("cleaned");
        receipt["cleaned_ms"] = json!(123);
        registry(&config).unwrap().publish(ID, &receipt).unwrap();

        let result = request(&config, OWNER, ID, &clean_request(&collected)).unwrap();
        assert_eq!(result["cleaned_ms"], 123);
        assert!(!control.join(SEALED).exists());
    }

    #[test]
    fn a_sealed_output_can_recover_receipt_publication_and_cleanup() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"verified output").unwrap();
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        let control = config.control(ID);
        let discard = failed_discard_request();
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt
            .as_object_mut()
            .unwrap()
            .remove("output_manifest_sha256");
        receipt.as_object_mut().unwrap().remove(OUTPUT_SEALED_MS);
        write_receipt(&control, &receipt).unwrap();
        fs::write(workspace.join("output"), b"edited after seal").unwrap();
        assert!(dispatch(&config, &discard)
            .unwrap_err()
            .contains("voff collect to recover the digest"));
        assert_eq!(owned_receipt(&config, OWNER, ID).unwrap(), receipt);
        assert!(workspace.is_dir());
        assert!(control.join(SEALED).is_dir());
        assert_eq!(
            request(&config, OWNER, ID, &collect_request()).unwrap(),
            collected
        );

        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("cleaning");
        write_receipt(&control, &receipt).unwrap();
        snapshot::remove_owned_workspace(&config, OWNER, ID).unwrap();
        let result = request(&config, OWNER, ID, &clean_request(&collected)).unwrap();
        assert_eq!(result["state"], "cleaned");
        assert!(!control.join(SEALED).exists());
    }

    #[test]
    fn an_uncertain_snapshot_never_seals_declared_outputs() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"not terminal").unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o755)).unwrap();
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("uncertain");
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert!(request(&config, OWNER, ID, &collect_request())
            .unwrap_err()
            .contains("terminal completed"));
        assert!(!config.control(ID).join(SEALED).exists());
        assert_eq!(workspace.metadata().unwrap().mode() & 0o7777, 0o755);
    }

    #[test]
    fn diagnostic_copy_accepts_only_recorded_controller_loss_and_preserves_permissions() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        let workspace = config.workspace(ID);
        let output = workspace.join("output");
        fs::write(&output, b"partial\0").unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o750)).unwrap();
        fs::set_permissions(&output, Permissions::from_mode(0o640)).unwrap();
        let [inspect, chunk] = diagnostic_requests("output");

        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("running");
        receipt["signal"] = Value::Null;
        write_receipt(&control, &receipt).unwrap();
        let original = fs::read(control.join("receipt.json")).unwrap();
        assert!(dispatch(&config, &inspect).is_err());
        assert_eq!(fs::read(control.join("receipt.json")).unwrap(), original);

        let status = dispatch(&config, &json!({"v":1,"op":"status","id":ID})).unwrap();
        assert_eq!(status["state"], "uncertain");
        assert_eq!(status[uncertainty::FIELD], "controller_lease_lost");
        let original = fs::read(control.join("receipt.json")).unwrap();
        let inspect_view = dispatch(&config, &inspect).unwrap();
        let chunk_view = dispatch(&config, &chunk).unwrap();
        for reply in [&inspect_view, &chunk_view] {
            assert_eq!(reply["diagnostic_copy"], true);
            assert_eq!(reply["state"], "uncertain");
            assert_eq!(reply[uncertainty::FIELD], "controller_lease_lost");
            assert_eq!(reply.get("exit_code"), Some(&Value::Null));
            assert_eq!(reply.get("signal"), Some(&Value::Null));
        }
        assert_eq!(
            inspect_view["file"]["sha256"],
            crate::digest(b"partial\0").unwrap()
        );
        assert_eq!(chunk_view["data_hex"], "7061727469616c00");
        assert_eq!(fs::read(control.join("receipt.json")).unwrap(), original);
        assert_eq!(workspace.metadata().unwrap().mode() & 0o7777, 0o750);
        assert_eq!(output.metadata().unwrap().mode() & 0o7777, 0o640);
        assert!(dispatch(&config, &inspect_request("output"))
            .unwrap_err()
            .contains("--diagnostic"));
    }

    #[test]
    fn diagnostic_copy_requires_unambiguous_receipt_and_no_seal_or_live_lease() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let control = config.control(ID);
        fs::write(config.workspace(ID).join("output"), b"partial").unwrap();
        let mut receipt = controller_loss_receipt(&config);
        receipt.as_object_mut().unwrap().remove(uncertainty::FIELD);
        receipt["diagnostic"] = json!("accepted execution has no live controller lease");
        write_receipt(&control, &receipt).unwrap();
        let [inspect, chunk] = diagnostic_requests("output");
        for request in [&inspect, &chunk] {
            assert!(dispatch(&config, request).is_ok());
        }

        for (field, value) in [
            (uncertainty::FIELD, json!("unknown_later_reason")),
            (uncertainty::FIELD, json!("cancellation_logs_open")),
            (uncertainty::FIELD, Value::Null),
            (
                "diagnostic",
                json!("accepted execution has no live controller lease: detail"),
            ),
            ("exit_code", json!(0)),
            ("signal", json!(9)),
            ("finished_ms", json!(123)),
            (cancel::COMPLETION_VERIFIED_MS, json!(123)),
            (not_started::FIELD, json!("launcher_start_failed")),
            (OUTPUT_SEALED_MS, json!(123)),
            ("output_manifest_sha256", json!("recorded-seal")),
            (DISCARDED_FAILED, json!(true)),
        ] {
            let mut contradictory = receipt.clone();
            contradictory[field] = value;
            write_receipt(&control, &contradictory).unwrap();
            for request in [&inspect, &chunk] {
                assert!(dispatch(&config, request).is_err(), "{contradictory}");
            }
        }

        write_receipt(&control, &receipt).unwrap();
        for seal in [SEALED, INCOMING] {
            fs::create_dir(control.join(seal)).unwrap();
            assert!(dispatch(&config, &inspect)
                .unwrap_err()
                .contains("seal evidence"));
            fs::remove_dir(control.join(seal)).unwrap();
        }
        let lease = controlled_file(&control.join("lease.lock"), true).unwrap();
        super::super::lock(&lease, false).unwrap();
        assert!(dispatch(&config, &chunk)
            .unwrap_err()
            .contains("lease is live"));
        drop(lease);
        assert!(dispatch(&config, &chunk).is_ok());
    }

    #[test]
    fn diagnostic_copy_refuses_unsafe_paths_and_unverified_workspaces() {
        let (_fixture, config) = Fixture::completed(&["nested/output", "oversized"]);
        controller_loss_receipt(&config);
        let workspace = config.workspace(ID);
        let nested = workspace.join("nested");
        let output = nested.join("output");
        let other = config.control(ID).join("output");
        fs::write(&other, b"synthetic private marker").unwrap();
        let denied = |path| {
            for request in diagnostic_requests(path) {
                assert!(dispatch(&config, &request).is_err(), "{request}");
            }
        };
        denied("nested/output");
        symlink(config.control(ID), &nested).unwrap();
        denied("nested/output");
        fs::remove_file(&nested).unwrap();
        fs::create_dir(&nested).unwrap();
        symlink(&other, &output).unwrap();
        denied("nested/output");
        fs::remove_file(&output).unwrap();
        fs::hard_link(&other, &output).unwrap();
        denied("nested/output");
        fs::remove_file(&output).unwrap();
        fs::create_dir(&output).unwrap();
        denied("nested/output");
        fs::remove_dir(&output).unwrap();

        let oversized = File::create(workspace.join("oversized")).unwrap();
        oversized
            .set_len(crate::snapshot::MAX_TOTAL_BYTES + 1)
            .unwrap();
        denied("oversized");
        fs::write(&output, b"partial").unwrap();
        fs::write(workspace.join("undeclared"), b"scratch").unwrap();
        denied("undeclared");
        denied("../control");

        fs::set_permissions(&workspace, Permissions::from_mode(0o770)).unwrap();
        denied("nested/output");
        assert_eq!(workspace.metadata().unwrap().mode() & 0o7777, 0o770);
        fs::set_permissions(&workspace, Permissions::from_mode(0o700)).unwrap();
        assert!(dispatch(&config, &diagnostic_requests("nested/output")[0]).is_ok());

        let original = workspace.with_extension("original");
        fs::rename(&workspace, &original).unwrap();
        symlink(&original, &workspace).unwrap();
        denied("nested/output");
        fs::remove_file(&workspace).unwrap();
        private_dir(&workspace, true).unwrap();
        fs::create_dir(&nested).unwrap();
        fs::write(&output, b"replacement workspace").unwrap();
        denied("nested/output");
    }

    #[test]
    fn output_operations_restore_the_owned_workspace_root_to_private_mode() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        let nested = workspace.join("nested");
        fs::create_dir(&nested).unwrap();
        fs::set_permissions(&nested, Permissions::from_mode(0o755)).unwrap();
        fs::write(workspace.join("output"), b"verified output").unwrap();
        let broaden_mode = |mode| {
            fs::set_permissions(&workspace, Permissions::from_mode(mode)).unwrap();
        };
        let mode = |path: &Path| fs::symlink_metadata(path).unwrap().mode() & 0o7777;

        broaden_mode(0o755);
        let inspected = dispatch(&config, &inspect_request("output")).unwrap();
        assert_eq!(
            inspected["file"]["sha256"],
            crate::digest(b"verified output").unwrap()
        );
        assert_eq!(mode(&workspace), 0o700);
        assert_eq!(mode(&nested), 0o755);

        broaden_mode(0o750);
        let collected = dispatch(&config, &collect_request()).unwrap();
        assert_eq!(collected["files"][0]["sha256"], inspected["file"]["sha256"]);
        assert_eq!(mode(&workspace), 0o700);
        assert_eq!(mode(&nested), 0o755);

        dispatch(&config, &ack_request(&collected)).unwrap();
        broaden_mode(0o711);
        let cleaned = dispatch(&config, &clean_request(&collected)).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert!(!workspace.exists());
    }

    #[test]
    fn ordinary_discard_removes_an_owned_workspace_with_broadened_mode() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("cancelled");
        receipt["cancel_requested_ms"] = json!(101);
        write_receipt(&config.control(ID), &receipt).unwrap();
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"cancelled output").unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o755)).unwrap();

        let discard = json!({"v":1,"op":"discard-snapshot","id":ID});
        let cleaned = dispatch(&config, &discard).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert!(!workspace.exists());
    }

    #[test]
    fn failed_discard_removes_an_owned_workspace_with_broadened_mode() {
        let (_fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"failed output").unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o750)).unwrap();

        let cleaned = dispatch(&config, &failed_discard_request()).unwrap();
        assert_eq!(cleaned["state"], "cleaned");
        assert_eq!(cleaned[DISCARDED_FAILED], true);
        assert!(!workspace.exists());
    }

    #[test]
    fn handback_refuses_shared_write_permissions_and_workspace_symlinks() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        let mode = |path: &Path| path.metadata().unwrap().mode() & 0o7777;
        fs::write(workspace.join("output"), b"verified output").unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o777)).unwrap();
        assert!(dispatch(&config, &inspect_request("output"))
            .unwrap_err()
            .contains("unsafe private directory"));
        assert_eq!(mode(&workspace), 0o777);

        let moved = fixture.0.join("original-workspace");
        fs::rename(&workspace, &moved).unwrap();
        fs::set_permissions(&moved, Permissions::from_mode(0o755)).unwrap();
        symlink(&moved, &workspace).unwrap();
        assert!(dispatch(&config, &collect_request()).is_err());
        assert_eq!(mode(&moved), 0o755);
        assert!(fs::symlink_metadata(&workspace).unwrap().is_symlink());
    }

    #[test]
    fn cleanup_refuses_a_workspace_replaced_after_collection() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"verified output").unwrap();
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        dispatch(&config, &ack_request(&collected)).unwrap();
        fs::rename(&workspace, fixture.0.join("original-workspace")).unwrap();
        private_dir(&workspace, true).unwrap();
        fs::set_permissions(&workspace, Permissions::from_mode(0o755)).unwrap();
        assert!(request(&config, OWNER, ID, &clean_request(&collected))
            .unwrap_err()
            .contains("snapshot promotion"));
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()["state"],
            "completed"
        );
        assert!(workspace.is_dir());
        assert_eq!(workspace.metadata().unwrap().mode() & 0o7777, 0o755);
        assert!(config.control(ID).join(SEALED).is_dir());
    }
}
