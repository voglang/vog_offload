use super::{
    collected, effective_uid, err, field, hex, millis, owned_receipt, private_dir, registry,
    remove_workspace, result, snapshot, stage_lock, sync_dir, Config,
};
use crate::snapshot::{
    add_size, executable, known_failed_outcome, open_regular, open_root, read_file,
    validate_manifest, validate_paths, Entry, Manifest, MAX_MANIFEST_BYTES, MAX_OUTPUT_CHUNK,
};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

const SEALED: &str = "snapshot-outputs";
const INCOMING: &str = "snapshot-outputs.new";
const MANIFEST: &str = "manifest.json";
const CHUNK_BYTES: usize = 64 * 1024;
pub(super) const DISCARDED_FAILED: &str = "discarded_failed";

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

fn capture(
    source: &File,
    paths: Vec<String>,
    incoming: &Path,
) -> Result<(Manifest, String), String> {
    let mut buffer = vec![0; CHUNK_BYTES];
    let mut total = 0;
    let mut files = Vec::with_capacity(paths.len());
    let mut seen = HashSet::new();
    for (index, path) in paths.into_iter().enumerate() {
        let (source_file, metadata) = open_regular(source, &path)
            .map_err(|error| format!("cannot open declared output {path:?}: {error}"))?;
        if metadata.nlink() != 1 || !seen.insert((metadata.dev(), metadata.ino())) {
            return Err(format!(
                "declared output {path:?} is a hard link or aliases another output"
            ));
        }
        total = add_size(total, metadata.len())?;
        let mut destination = create_file(&incoming.join(payload(index)))?;
        let sha256 = read_file(source_file, &metadata, &mut buffer, &mut destination)
            .map_err(|error| format!("cannot seal declared output {path:?}: {error}"))?;
        seal_file(destination)?;
        files.push(Entry {
            path,
            size: metadata.len(),
            sha256,
            executable: executable(&metadata),
        });
    }
    let manifest = Manifest { files };
    validate_manifest(&manifest)?;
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

fn sealed_manifest(root: &File, paths: &[String]) -> Result<(Manifest, String), String> {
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
    let manifest: Manifest = serde_json::from_slice(&bytes)
        .map_err(|error| format!("invalid sealed output manifest: {error}"))?;
    validate_manifest(&manifest)?;
    if !manifest.files.iter().map(|file| &file.path).eq(paths) {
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

fn collect(
    config: &Config,
    submitter: &str,
    id: &str,
    receipt: &mut Value,
) -> Result<Value, String> {
    let control = config.control(id);
    let sealed = control.join(SEALED);
    let paths = declared_paths(receipt)?;
    let (manifest, digest) = if snapshot::exists(&sealed)? {
        // A prior attempt can finish the atomic seal before publishing the receipt.
        let root = sealed_root(&control)?;
        let (manifest, digest) = sealed_manifest(&root, &paths)?;
        for (index, entry) in manifest.files.iter().enumerate() {
            sealed_payload(&root, index, entry)?;
        }
        (manifest, digest)
    } else {
        if !receipt["output_manifest_sha256"].is_null() {
            return Err("sealed snapshot outputs are missing".into());
        }
        let source = open_root(&config.workspace(id))?;
        snapshot::verify_workspace(
            config,
            submitter,
            id,
            Some(&source.metadata().map_err(err)?),
        )?;
        let incoming = control.join(INCOMING);
        remove_workspace(&incoming)?;
        DirBuilder::new()
            .mode(0o700)
            .create(&incoming)
            .map_err(err)?;
        let verified = match capture(&source, paths, &incoming) {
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
        verified
    };
    if receipt["output_manifest_sha256"].is_null() {
        let registry = registry(config)?;
        receipt["output_manifest_sha256"] = json!(digest);
        receipt["collected_ms"] = json!(millis());
        registry.publish(id, receipt)?;
    } else if receipt["output_manifest_sha256"] != digest {
        return Err("sealed output digest does not match the job receipt".into());
    }
    let mut view = identity(receipt);
    view["manifest_sha256"] = json!(digest);
    view["files"] = json!(manifest.files);
    Ok(view)
}

fn read_chunk(control: &Path, receipt: &Value, request: &Value) -> Result<Value, String> {
    let expected = receipt["output_manifest_sha256"]
        .as_str()
        .ok_or("collect snapshot outputs before reading them")?;
    let root = sealed_root(control)?;
    let (manifest, digest) = sealed_manifest(&root, &declared_paths(receipt)?)?;
    if expected != digest {
        return Err("sealed output digest does not match the job receipt".into());
    }
    let path = field(request, "path")?;
    let index = manifest
        .files
        .binary_search_by(|entry| entry.path.as_str().cmp(path))
        .map_err(|_| "output path is not declared for this job")?;
    let entry = &manifest.files[index];
    let offset = request["offset"]
        .as_u64()
        .filter(|offset| *offset <= entry.size)
        .ok_or("invalid output offset")?;
    let limit = match request.get("limit") {
        Some(limit) => limit
            .as_u64()
            .filter(|limit| (1..=MAX_OUTPUT_CHUNK as u64).contains(limit))
            .ok_or("invalid output chunk size limit")?,
        None => CHUNK_BYTES as u64,
    };
    let mut file = sealed_payload(&root, index, entry)?;
    let count = (entry.size - offset).min(limit) as usize;
    let mut bytes = vec![0; count];
    file.seek(SeekFrom::Start(offset))
        .and_then(|_| file.read_exact(&mut bytes))
        .map_err(err)?;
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
    view["manifest_sha256"] = json!(digest);
    view["data_hex"] = json!(data_hex);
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
        Some("completed") => {
            let (_, actual) = sealed_manifest(&sealed_root(&control)?, &declared_paths(receipt)?)?;
            if actual != digest {
                return Err("sealed output digest does not match the job receipt".into());
            }
            snapshot::verify_workspace(config, submitter, id, None)?;
            let registry = registry(config)?;
            receipt["state"] = json!("cleaning");
            registry.publish(id, receipt)?;
        }
        Some("cleaning") => {}
        _ => return Err("cleanup requires a terminal completed snapshot".into()),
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
    let required = "failed discard requires a completed snapshot with a known failed outcome";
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
    if !receipt["collected_ms"].is_null() {
        return Err("snapshot receipt records collection without an output digest".into());
    }
    if !known_failed_outcome(receipt) {
        return Err(required.into());
    }
    if snapshot::discard_pending(config, submitter, id)? {
        return Err("resume ordinary snapshot discard with voff discard JOB_ID".into());
    }
    match receipt["state"].as_str() {
        Some("completed") if receipt[DISCARDED_FAILED].is_null() => {
            snapshot::verify_workspace(config, submitter, id, None)?;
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
    let _job = stage_lock(&control, false)?;
    let mut receipt = owned_receipt(config, submitter, id)?;
    if receipt["kind"] != "snapshot" {
        return Err("operation requires a snapshot job".into());
    }
    let operation = field(request, "op")?;
    match operation {
        "clean-snapshot" => return clean(config, submitter, id, &mut receipt, request),
        "discard-failed-snapshot" => return discard_failed(config, submitter, id, &mut receipt),
        _ => {}
    }
    match receipt["state"].as_str() {
        Some("completed") => {}
        Some("cleaning" | "cleaned") => {
            return Err("snapshot outputs are being cleaned or have been cleaned".into())
        }
        _ => return Err("output collection requires a terminal completed snapshot".into()),
    }
    match operation {
        "collect-snapshot" => collect(config, submitter, id, &mut receipt),
        "read-output" => read_chunk(&control, &receipt, request),
        _ => Err("invalid snapshot output operation".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::{dispatch, logs, write_receipt};
    use super::*;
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

    fn clean_request(manifest: &Value) -> Value {
        json!({"v":1,"op":"clean-snapshot","id":ID,"manifest_sha256":manifest["manifest_sha256"]})
    }

    fn failed_discard_request() -> Value {
        json!({"v":1,"op":"discard-failed-snapshot","id":ID})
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
            owned_receipt(&config, OWNER, ID).unwrap()["collected_ms"],
            receipt["collected_ms"]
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
        receipt.as_object_mut().unwrap().remove("collected_ms");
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
        fs::write(config.workspace(ID).join("output"), b"not terminal").unwrap();
        let mut receipt = owned_receipt(&config, OWNER, ID).unwrap();
        receipt["state"] = json!("uncertain");
        write_receipt(&config.control(ID), &receipt).unwrap();
        assert!(request(&config, OWNER, ID, &collect_request())
            .unwrap_err()
            .contains("terminal completed"));
        assert!(!config.control(ID).join(SEALED).exists());
    }

    #[test]
    fn cleanup_refuses_a_workspace_replaced_after_collection() {
        let (fixture, config) = Fixture::completed(&["output"]);
        let workspace = config.workspace(ID);
        fs::write(workspace.join("output"), b"verified output").unwrap();
        let collected = request(&config, OWNER, ID, &collect_request()).unwrap();
        fs::rename(&workspace, fixture.0.join("original-workspace")).unwrap();
        private_dir(&workspace, true).unwrap();
        assert!(request(&config, OWNER, ID, &clean_request(&collected))
            .unwrap_err()
            .contains("snapshot promotion"));
        assert_eq!(
            owned_receipt(&config, OWNER, ID).unwrap()["state"],
            "completed"
        );
        assert!(workspace.is_dir());
        assert!(config.control(ID).join(SEALED).is_dir());
    }
}
