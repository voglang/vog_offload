use super::{
    check_identity, private_dir, public_job, random_id, require_private, result, rpc,
    snapshot::{authenticated_route, control_request, validate_id},
    Route,
};
use crate::snapshot::{
    prepare, validate_manifest, validate_paths, Entry, Manifest, MAX_MANIFEST_BYTES,
    MAX_OUTPUT_CHUNK,
};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::{self, DirBuilder, File, OpenOptions, Permissions},
    io::{self, Write},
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

const CONTROL_LIMIT: usize = 8192;
pub(super) const VIEW_LIMIT: usize = 16 * 1024;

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
    id: &str,
    mode: &str,
    provider: Option<&str>,
    outputs: &[&str],
    argv: &[String],
) -> Result<(), String> {
    let request = exec_request(id, mode, provider, outputs, argv)?;
    let (route, submitter) = authenticated_route(config, host)?;
    let view = execute_on(&route, &submitter, &request, &mut super::ssh_command)?;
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
    validate_id(id)?;
    match (mode, provider) {
        ("standard", None) | ("llm", Some("claude")) => {}
        ("standard", Some(_)) => return Err("--provider requires --mode llm".into()),
        ("llm", None) => return Err("--mode llm requires --provider claude".into()),
        ("llm", Some(_)) => return Err("--provider must be claude".into()),
        _ => return Err("--mode must be standard or llm".into()),
    }
    if argv.first().is_none_or(|program| program.trim().is_empty())
        || argv.iter().any(|argument| argument.contains('\0'))
    {
        return Err("supply a program and arguments without NUL bytes after --".into());
    }
    let mut request =
        json!({"v":1,"op":"exec-snapshot","id":id,"mode":mode,"argv":argv,"outputs":outputs});
    if let Some(provider) = provider {
        request["provider"] = json!(provider);
    }
    if request.to_string().len() >= CONTROL_LIMIT {
        return Err("exec request exceeds the worker request size limit".into());
    }
    validate_paths(
        &outputs
            .iter()
            .map(|path| (*path).to_owned())
            .collect::<Vec<_>>(),
    )?;
    Ok(request)
}

pub(super) fn execute_on(
    route: &Route,
    submitter: &str,
    request: &Value,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let id = request["id"].as_str().expect("validated request ID");
    let value = control(route, request.clone(), VIEW_LIMIT, command).map_err(|error| {
        format!(
            "{error}. Check voff status {id} on the selected worker before changing the request"
        )
    })?;
    execution_view(&value, route, submitter, request)
}

fn execution_view(
    value: &Value,
    route: &Route,
    submitter: &str,
    request: &Value,
) -> Result<Value, String> {
    let id = request["id"].as_str().expect("validated request ID");
    let view = public_job(value, route, submitter, Some(id))?;
    if view["kind"] != "snapshot"
        || view["mode"] != request["mode"]
        || view["provider"] != request["provider"]
        || value["argv"] != request["argv"]
        || view["outputs"] != request["outputs"]
        || !view["policy_sha256"].as_str().is_some_and(is_sha256)
        || !matches!(
            view["state"].as_str(),
            Some("running" | "cancelling" | "cancelled" | "completed" | "uncertain" | "cleaned")
        )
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
        Some("cancelling" | "cancelled" | "completed" | "uncertain" | "cleaning" | "cleaned")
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
) -> Result<(Manifest, String), String> {
    check_identity(value, route, Some(submitter))?;
    if value["id"].as_str() != Some(id) {
        return Err("worker returned a different job ID".into());
    }
    let manifest = Manifest {
        files: Vec::<Entry>::deserialize(&value["files"])
            .map_err(|_| "invalid worker output manifest")?,
    };
    validate_manifest(&manifest)?;
    let encoded = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    if encoded.len() > MAX_MANIFEST_BYTES {
        return Err("worker output manifest exceeds the size limit".into());
    }
    let hash = crate::digest(&encoded)?;
    if value["manifest_sha256"].as_str() != Some(&hash) {
        return Err("worker output manifest digest does not match its files".into());
    }
    Ok((manifest, hash))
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
        CString::new(
            path.file_name()
                .expect("collection directory name")
                .as_bytes(),
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "NUL in collection directory name",
            )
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
            "exclusive directory rename unavailable",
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

fn verify_existing(path: &Path, manifest: &Manifest) -> Result<(), String> {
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
    Ok(())
}

fn verify_or_create(
    destination: &Destination,
    manifest: &Manifest,
    mut read: impl FnMut(&Entry, u64, usize) -> Result<Vec<u8>, String>,
) -> Result<(), String> {
    destination.unchanged_parent()?;
    match fs::symlink_metadata(&destination.path) {
        Ok(_) => return verify_existing(&destination.path, manifest),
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
    let mut directories: Vec<_> = output_directories(manifest).into_iter().collect();
    directories.sort_unstable_by_key(|path| std::cmp::Reverse(path.components().count()));
    for directory in directories
        .into_iter()
        .map(|path| temp.join(path))
        .chain(std::iter::once(temp.clone()))
    {
        File::open(&directory)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("finish collection directory {directory:?}: {error}"))?;
    }
    destination.unchanged_parent()?;
    match publish(&destination.parent, &temp, &destination.path) {
        Ok(()) => staging.0 = None,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            return verify_existing(&destination.path, manifest)
        }
        Err(error) => {
            return Err(format!(
                "publish collection at {:?}: {error}",
                destination.path
            ))
        }
    }
    destination
        .parent
        .sync_all()
        .map_err(|error| format!("finish collection publication: {error}"))?;
    Ok(())
}

pub(crate) fn collect(
    config: Option<&Path>,
    host: Option<&str>,
    id: &str,
    destination: &Path,
) -> Result<(), String> {
    validate_id(id)?;
    let destination = Destination::open(destination)?;
    let (route, submitter) = authenticated_route(config, host)?;
    let view = collect_on(
        &route,
        &submitter,
        id,
        &destination,
        &mut super::ssh_command,
    )?;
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
    let (manifest, hash) = output_manifest(&value, route, submitter, id)?;
    verify_or_create(destination, &manifest, |entry, offset, length| {
        let request = json!({"v":1,"op":"read-output","id":id,"path":entry.path,"offset":offset,"limit":MAX_OUTPUT_CHUNK});
        let value = control(
            route,
            request.clone(),
            MAX_OUTPUT_CHUNK * 2 + VIEW_LIMIT,
            command,
        )?;
        output_chunk(&value, route, submitter, &hash, &request, length)
    })?;
    Ok(json!({
        "id":id, "worker":route.worker, "account":route.account, "submitter":submitter,
        "manifest_sha256":hash, "files":manifest.files, "destination":destination.path,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::Temp;
    use std::os::unix::fs::symlink;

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

    #[test]
    fn publishes_verified_outputs_and_replays_by_checking_existing_files_only() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("collected")).unwrap();
        let data = b"\x00\xffout\n";
        let manifest = manifest(data);
        let mut calls = 0;
        verify_or_create(&destination, &manifest, |_, offset, _| {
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
        verify_or_create(&destination, &manifest, no_download).unwrap();

        fs::create_dir(destination.path.join("extra-empty")).unwrap();
        assert!(verify_or_create(&destination, &manifest, no_download).is_err());
        fs::remove_dir(destination.path.join("extra-empty")).unwrap();
        let renamed = temp.0.join("symlink-target");
        fs::rename(&file, &renamed).unwrap();
        symlink(&renamed, &file).unwrap();
        assert!(verify_or_create(&destination, &manifest, no_download).is_err());
        assert_eq!(fs::read(renamed).unwrap(), data);
    }

    #[test]
    fn failed_download_and_publication_race_preserve_the_destination() {
        let temp = Temp::new();
        let destination = Destination::open(&temp.0.join("collected")).unwrap();
        let manifest = manifest(b"expected");
        let bad_digest =
            verify_or_create(&destination, &manifest, |_, _, length| Ok(vec![42; length]));
        assert!(bad_digest.unwrap_err().contains("digest differs"));
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);
        let lost_reply =
            verify_or_create(&destination, &manifest, |_, _, _| Err("lost reply".into()));
        assert_eq!(lost_reply.unwrap_err(), "lost reply");
        assert_eq!(fs::read_dir(&temp.0).unwrap().count(), 0);

        let raced = verify_or_create(&destination, &manifest, |_, _, _| {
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
        let route = Route {
            worker: "worker".into(),
            account: "account".into(),
            ssh_alias: "worker".into(),
            ssh_config: None,
            relay: None,
            nono: None,
        };
        let request =
            json!({"id":ID,"mode":"standard","argv":["/bin/echo",""],"outputs":["nested/output"]});
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "kind":"snapshot","state":"running","accepted_ms":0,"mode":"standard",
            "argv":request["argv"],"outputs":request["outputs"],"policy_sha256":"a".repeat(64)
        });
        assert!(execution_view(&reply, &route, "submitter", &request).is_ok());
        reply["argv"] = json!(["/bin/echo"]);
        assert!(execution_view(&reply, &route, "submitter", &request).is_err());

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
        let request = exec_request(ID, "llm", Some("claude"), &[], &argv).unwrap();
        assert_eq!(request["provider"], "claude");
        let mut reply = json!({
            "id":ID,"worker":"worker","account":"account","submitter":"submitter",
            "kind":"snapshot","state":"running","accepted_ms":0,"mode":"llm",
            "argv":request["argv"],"outputs":request["outputs"],"policy_sha256":"a".repeat(64)
        });
        assert!(execution_view(&reply, &route, "submitter", &request).is_err());
        reply["provider"] = json!("codex");
        assert!(execution_view(&reply, &route, "submitter", &request).is_err());
        reply["provider"] = json!("claude");
        let view = execution_view(&reply, &route, "submitter", &request).unwrap();
        assert_eq!(view["provider"], "claude");
        for state in ["cancelling", "cancelled"] {
            reply["state"] = json!(state);
            assert!(execution_view(&reply, &route, "submitter", &request).is_ok());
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
