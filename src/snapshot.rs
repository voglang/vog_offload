//! Canonical manifests and descriptor-relative reads of sealed source trees.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{hash_map::Entry as MapEntry, HashMap};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
#[cfg(not(target_os = "macos"))]
use std::path::Component;
use std::path::Path;

pub(crate) const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
pub(crate) const MAX_FILES: usize = 32_768;
pub(crate) const MAX_TOTAL_BYTES: u64 = 1024 * 1024 * 1024;
pub(crate) const MAX_OUTPUT_CHUNK: usize = 4 * 1024 * 1024;
pub(crate) const OUTPUT_SEALED_MS: &str = "output_sealed_ms";
pub(crate) const COLLECTION_VERIFIED_MS: &str = "collection_verified_ms";
pub(crate) const COLLECTION_ACK_REQUIRED: &str = "collection_ack_required";
pub(crate) const DISCARDED_INCOMPLETE: &str = "discarded_incomplete";
pub(crate) const INCOMPLETE_PRESENT: &str = "incomplete_present";
pub(crate) const INCOMPLETE_ABSENT: &str = "incomplete_absent";
const MAX_PATH_BYTES: usize = 4096;
const MAX_COMPONENTS: usize = 128;
const MAX_DIRECTORIES: usize = 32_768;

pub(crate) fn output_sealed_ms(receipt: &Value) -> Option<u64> {
    if receipt["kind"] != "snapshot" || !receipt["output_manifest_sha256"].is_string() {
        return None;
    }
    receipt[OUTPUT_SEALED_MS]
        .as_u64()
        .or_else(|| receipt["collected_ms"].as_u64())
}

pub(crate) fn known_failed_outcome(receipt: &Value) -> bool {
    if !receipt[crate::uncertainty::FIELD].is_null() {
        return false;
    }
    let code = &receipt["exit_code"];
    let signal = &receipt["signal"];
    (signal.is_null() && code.as_u64().is_some_and(|code| (1..=255).contains(&code)))
        || (code.is_null()
            && signal
                .as_u64()
                .is_some_and(|signal| (1..=127).contains(&signal)))
}

pub(crate) fn successful_standard_outcome(receipt: &Value) -> bool {
    receipt["kind"] == "snapshot"
        && receipt["mode"] == "standard"
        && receipt["exit_code"].as_u64() == Some(0)
        && receipt.get("signal") == Some(&Value::Null)
        && receipt["invocations"].as_u64() == Some(1)
        && receipt["started_ms"].is_u64()
        && receipt["finished_ms"].is_u64()
        && !crate::job_deadline::has_stop_evidence(receipt)
        && !crate::prover_status::has_timeout_handback(receipt)
        && [
            "provider",
            "stop_reason",
            "cancel_requested_ms",
            crate::not_started::FIELD,
            crate::uncertainty::FIELD,
            crate::proof_room_dispatch::FIELD,
            crate::proof_room_dispatch::PROVER_TIMEOUT,
        ]
        .iter()
        .all(|field| receipt[*field].is_null())
}

pub(crate) fn incomplete_output_paths(receipt: &Value) -> Result<(), String> {
    let paths = |field: &str| -> Result<Vec<String>, String> {
        serde_json::from_value(receipt[field].clone())
            .map_err(|_| format!("invalid {field} path list"))
    };
    let mut declared = paths("outputs")?;
    validate_paths(&declared)?;
    declared.sort_unstable();
    let present = paths(INCOMPLETE_PRESENT)?;
    let absent = paths(INCOMPLETE_ABSENT)?;
    if absent.is_empty() {
        return Err("incomplete discard requires a missing declared output".into());
    }
    if !present.windows(2).all(|pair| pair[0] < pair[1])
        || !absent.windows(2).all(|pair| pair[0] < pair[1])
    {
        return Err("incomplete discard path lists must be sorted and unique".into());
    }
    let mut observed: Vec<_> = present.into_iter().chain(absent).collect();
    observed.sort_unstable();
    if observed != declared {
        return Err("incomplete discard path lists must cover each declared output once".into());
    }
    Ok(())
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Manifest {
    pub(crate) files: Vec<Entry>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OutputManifest {
    pub(crate) files: Vec<Entry>,
    // Present on new successful measured room seals and verified prover cutoffs,
    // even if all declared outputs exist. Older successful seals omit this field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) absent: Option<Vec<String>>,
}

#[derive(Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) path: String,
    pub(crate) size: u64,
    pub(crate) sha256: String,
    pub(crate) executable: bool,
}

fn valid_component(name: &str) -> bool {
    !matches!(name, "" | "." | "..") && !name.contains('\\') && !name.chars().any(char::is_control)
}

pub(crate) fn validate_manifest(manifest: &Manifest) -> Result<(), String> {
    validate_entries(&manifest.files)
}

impl OutputManifest {
    pub(crate) fn validate(&self) -> Result<(), String> {
        validate_entries(&self.files)?;
        if let Some(absent) = &self.absent {
            if absent
                .iter()
                .any(|path| path == crate::proof_room_dispatch::TRACE_PATH)
            {
                return Err(
                    "a declared native proof-room trace is required in the handback".into(),
                );
            }
            validate_paths_in_order(absent.iter().map(String::as_str))?;
            let declared = self.sorted_paths();
            if declared.len() > MAX_FILES {
                return Err("snapshot contains too many files".into());
            }
            validate_paths_in_order(declared)?;
        }
        Ok(())
    }

    pub(crate) fn sorted_paths(&self) -> Vec<&str> {
        let mut paths: Vec<_> = self
            .files
            .iter()
            .map(|entry| entry.path.as_str())
            .chain(self.absent.iter().flatten().map(String::as_str))
            .collect();
        paths.sort_unstable();
        paths
    }
}

fn validate_entries(files: &[Entry]) -> Result<(), String> {
    if files.len() > MAX_FILES {
        return Err("snapshot contains too many files".into());
    }
    let mut total = 0;
    for file in files {
        if file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(format!("invalid SHA-256 for snapshot file {:?}", file.path));
        }
        total = add_size(total, file.size)?;
    }
    validate_paths_in_order(files.iter().map(|file| file.path.as_str()))
}

pub(crate) fn validate_paths(paths: &[String]) -> Result<(), String> {
    if paths.len() > MAX_FILES {
        return Err("snapshot contains too many files".into());
    }
    let mut paths: Vec<_> = paths.iter().map(String::as_str).collect();
    paths.sort_unstable();
    validate_paths_in_order(paths)
}

fn validate_path(path: &str) -> Result<(), String> {
    if path.len() > MAX_PATH_BYTES || path.split('/').count() > MAX_COMPONENTS {
        return Err("snapshot path exceeds the path length or component depth limit".into());
    }
    if !path.split('/').all(valid_component) {
        return Err(format!("invalid snapshot path {path:?}"));
    }
    Ok(())
}

fn validate_paths_in_order<'a>(paths: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let mut previous = None;
    let mut directory_count = 0;
    // Each node is keyed by its parent and folded component. Keeping original
    // spellings catches directory aliases even when no file paths match in full.
    let mut nodes: HashMap<(usize, String), (usize, &str, bool)> = HashMap::new();
    for path in paths {
        validate_path(path)?;
        if previous.is_some_and(|previous: &str| previous >= path) {
            return Err("snapshot paths must be sorted and unique".into());
        }
        previous = Some(path);
        let mut parent = 0;
        let mut parts = path.split('/').peekable();
        while let Some(name) = parts.next() {
            let next_node = nodes.len() + 1;
            let is_file = parts.peek().is_none();
            match nodes.entry((parent, name.to_ascii_lowercase())) {
                MapEntry::Vacant(node) => {
                    if !is_file {
                        directory_count += 1;
                        if directory_count > MAX_DIRECTORIES {
                            return Err("snapshot contains too many directories".into());
                        }
                    }
                    node.insert((next_node, name, is_file));
                    parent = next_node;
                }
                MapEntry::Occupied(node) => {
                    let &(id, spelling, existing_file) = node.get();
                    if existing_file || is_file || spelling != name {
                        return Err(format!(
                            "snapshot path conflicts with another entry: {path:?}"
                        ));
                    }
                    parent = id;
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn add_size(current: u64, additional: u64) -> Result<u64, String> {
    current
        .checked_add(additional)
        .filter(|size| *size <= MAX_TOTAL_BYTES)
        .ok_or_else(|| "snapshot exceeds the total file size limit".into())
}

const READ_FLAGS: libc::c_int = libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY;

fn open_at(parent: RawFd, path: &CStr, flags: libc::c_int) -> io::Result<File> {
    let flags = libc::O_CLOEXEC | flags;
    // The path is NUL-terminated and relative paths are opened from parent.
    let fd = unsafe { libc::openat(parent, path.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_fd(fd) })
}

fn directory_at(parent: RawFd, name: &OsStr) -> io::Result<File> {
    open_at(
        parent,
        &CString::new(name.as_bytes())?,
        READ_FLAGS | libc::O_DIRECTORY | libc::O_NOFOLLOW,
    )
}

#[cfg(target_os = "macos")]
pub(crate) fn open_resolved_root(path: &Path) -> io::Result<File> {
    // The kernel checks every component for symlinks while opening only the
    // source directory for reading. Ancestors need only traversal permission.
    open_at(
        libc::AT_FDCWD,
        &CString::new(path.as_os_str().as_bytes())?,
        READ_FLAGS | libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY,
    )
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn open_resolved_root(path: &Path) -> io::Result<File> {
    // On Linux, O_PATH anchors each step without requiring read permission on
    // ancestors. O_DIRECTORY and O_NOFOLLOW together refuse symlinks.
    #[cfg(target_os = "linux")]
    let ancestor_mode = libc::O_PATH;
    #[cfg(not(target_os = "linux"))]
    let ancestor_mode = READ_FLAGS;
    let ancestor_flags = ancestor_mode | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    let mut directory = open_at(libc::AT_FDCWD, c"/", ancestor_flags)?;
    if let Some(parent) = path.parent() {
        for component in parent.components() {
            if let Component::Normal(name) = component {
                directory = open_at(
                    directory.as_raw_fd(),
                    &CString::new(name.as_bytes())?,
                    ancestor_flags,
                )?;
            }
        }
    }
    directory_at(
        directory.as_raw_fd(),
        path.file_name().unwrap_or(OsStr::new(".")),
    )
}

pub(crate) fn open_root(root: &Path) -> Result<File, String> {
    let open = || -> io::Result<File> {
        // Resolve caller-selected parent aliases such as macOS /tmp. Every
        // subsequent open, including the source directory itself, refuses links.
        let resolved = if let Some(name) = root.file_name() {
            let parent = root.parent().filter(|path| !path.as_os_str().is_empty());
            fs::canonicalize(parent.unwrap_or(Path::new(".")))?.join(name)
        } else {
            fs::canonicalize(root)?
        };
        open_resolved_root(&resolved)
    };
    open().map_err(|error| format!("cannot open snapshot source {root:?}: {error}"))
}

struct Directory(*mut libc::DIR);

impl Directory {
    fn from_file(file: File) -> io::Result<Self> {
        let fd = file.into_raw_fd();
        // On success fdopendir takes ownership. On failure the caller closes fd.
        let directory = unsafe { libc::fdopendir(fd) };
        if directory.is_null() {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(error);
        }
        Ok(Self(directory))
    }

    fn fd(&self) -> RawFd {
        unsafe { libc::dirfd(self.0) }
    }

    fn next_name(&mut self) -> io::Result<Option<CString>> {
        loop {
            // readdir uses a null pointer to signal both end of stream and errors.
            // Reset this thread's errno before the call and copy the record before advancing.
            let entry = unsafe {
                #[cfg(target_os = "linux")]
                let errno = libc::__errno_location();
                #[cfg(not(target_os = "linux"))]
                let errno = libc::__error();
                *errno = 0;
                libc::readdir(self.0)
            };
            if entry.is_null() {
                let error = io::Error::last_os_error();
                return if error.raw_os_error() == Some(0) {
                    Ok(None)
                } else {
                    Err(error)
                };
            }
            let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) };
            if !matches!(name.to_bytes(), b"." | b"..") {
                return Ok(Some(name.to_owned()));
            }
        }
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        unsafe { libc::closedir(self.0) };
    }
}

fn inspect_at(parent: RawFd, name: &CStr) -> io::Result<libc::stat> {
    let mut metadata = MaybeUninit::uninit();
    // The descriptor is open, name is NUL-terminated, and the output is valid on success.
    if unsafe {
        libc::fstatat(
            parent,
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { metadata.assume_init() })
}

fn open_observed(
    parent: RawFd,
    name: &CStr,
    observed: &libc::stat,
) -> io::Result<(File, Metadata)> {
    let kind = observed.st_mode & libc::S_IFMT;
    let open_mode = match kind {
        libc::S_IFDIR => libc::O_DIRECTORY,
        libc::S_IFREG => 0,
        _ => {
            return Err(io::Error::other(
                "snapshot source entry is neither a regular file nor a directory",
            ))
        }
    };
    let file = open_at(parent, name, READ_FLAGS | libc::O_NOFOLLOW | open_mode)?;
    let metadata = file.metadata()?;
    let expected_kind = if kind == libc::S_IFDIR {
        metadata.is_dir()
    } else {
        metadata.is_file()
    };
    // libc uses platform-specific widths for these fields, while MetadataExt uses u64.
    #[allow(clippy::unnecessary_cast)]
    let identity = (observed.st_dev as u64, observed.st_ino as u64);
    if !expected_kind || (metadata.dev(), metadata.ino()) != identity {
        return Err(io::Error::other(
            "snapshot source entry changed before opening",
        ));
    }
    Ok((file, metadata))
}

pub(crate) fn executable(metadata: &Metadata) -> bool {
    metadata.mode() & 0o111 != 0
}

pub(crate) fn read_file(
    mut file: File,
    metadata: &Metadata,
    buffer: &mut [u8],
    output: &mut impl Write,
) -> io::Result<String> {
    let mut remaining = metadata.len();
    let mut hash = Sha256::new();
    while remaining > 0 {
        let count = remaining.min(buffer.len() as u64) as usize;
        let chunk = &mut buffer[..count];
        file.read_exact(chunk)?;
        hash.update(&*chunk);
        output.write_all(chunk)?;
        remaining -= count as u64;
    }
    let after = file.metadata()?;
    if after.len() != metadata.len()
        || after.mode() != metadata.mode()
        || after.nlink() != metadata.nlink()
        || (after.mtime(), after.mtime_nsec()) != (metadata.mtime(), metadata.mtime_nsec())
        || (after.ctime(), after.ctime_nsec()) != (metadata.ctime(), metadata.ctime_nsec())
    {
        return Err(io::Error::other(
            "snapshot source file changed while reading",
        ));
    }
    Ok(format!("{:x}", hash.finalize()))
}

pub(crate) fn prepare(root: &Path) -> Result<(Manifest, Vec<u8>), String> {
    let directory = Directory::from_file(open_root(root)?)
        .map_err(|error| format!("cannot list snapshot source {root:?}: {error}"))?;
    let mut directories = vec![(0, directory)];
    let mut path = String::new();
    let mut files = Vec::new();
    let mut total = 0;
    let mut directory_count = 0;
    let mut path_bytes = 0;
    let mut buffer = vec![0; 64 * 1024];
    while !directories.is_empty() {
        let depth = directories.len();
        let (prefix, directory) = directories.last_mut().expect("source directory");
        path.truncate(*prefix);
        let name = directory
            .next_name()
            .map_err(|error| format!("cannot list snapshot directory {path:?}: {error}"))?;
        let Some(name) = name else {
            directories.pop();
            continue;
        };
        let component = name
            .to_str()
            .map_err(|_| format!("snapshot name is not UTF-8 in {path:?}"))?;
        if !valid_component(component) {
            return Err(format!(
                "invalid snapshot path component {component:?} in {path:?}"
            ));
        }
        if !path.is_empty() {
            path.push('/');
        }
        path.push_str(component);
        if path.len() > MAX_PATH_BYTES || depth > MAX_COMPONENTS {
            return Err("snapshot path exceeds the path length or component depth limit".into());
        }
        let observed = inspect_at(directory.fd(), &name)
            .map_err(|error| format!("cannot inspect snapshot path {path:?}: {error}"))?;
        let (file, metadata) = open_observed(directory.fd(), &name, &observed)
            .map_err(|error| format!("cannot open snapshot path {path:?}: {error}"))?;
        if metadata.is_dir() {
            directory_count += 1;
            if directory_count > MAX_DIRECTORIES {
                return Err("snapshot contains too many directories".into());
            }
            let child = Directory::from_file(file)
                .map_err(|error| format!("cannot list snapshot directory {path:?}: {error}"))?;
            directories.push((path.len(), child));
        } else {
            if files.len() == MAX_FILES {
                return Err("snapshot contains too many files".into());
            }
            path_bytes += path.len();
            if path_bytes > MAX_MANIFEST_BYTES {
                return Err("snapshot manifest exceeds the byte limit".into());
            }
            total = add_size(total, metadata.len())?;
            let sha256 = read_file(file, &metadata, &mut buffer, &mut io::sink())
                .map_err(|error| format!("cannot hash snapshot file {path:?}: {error}"))?;
            files.push(Entry {
                path: path.clone(),
                size: metadata.len(),
                sha256,
                executable: executable(&metadata),
            });
        }
    }
    files.sort_unstable_by(|left, right| left.path.cmp(&right.path));
    let manifest = Manifest { files };
    validate_manifest(&manifest)?;
    let bytes = serde_json::to_vec(&manifest).map_err(|error| error.to_string())?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err("snapshot manifest exceeds the byte limit".into());
    }
    Ok((manifest, bytes))
}

pub(crate) fn open_regular(root: &File, path: &str) -> io::Result<(File, Metadata)> {
    open_optional_regular(root, path)?.ok_or_else(|| io::Error::from_raw_os_error(libc::ENOENT))
}

pub(crate) fn open_optional_regular(
    root: &File,
    path: &str,
) -> io::Result<Option<(File, Metadata)>> {
    validate_path(path).map_err(io::Error::other)?;
    let mut directory = None::<File>;
    let mut components = path.split('/').peekable();
    let filename = loop {
        let component = components.next().expect("validated manifest path");
        if components.peek().is_none() {
            break CString::new(component)?;
        }
        let parent = directory.as_ref().unwrap_or(root).as_raw_fd();
        match directory_at(parent, OsStr::new(component)) {
            Ok(opened) => directory = Some(opened),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        }
    };
    let parent = directory.as_ref().unwrap_or(root).as_raw_fd();
    let observed = match inspect_at(parent, &filename) {
        Ok(observed) => observed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if observed.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(io::Error::other(
            "snapshot source entry is not a regular file",
        ));
    }
    open_observed(parent, &filename, &observed).map(Some)
}

fn read_entry(
    root: &File,
    entry: &Entry,
    buffer: &mut [u8],
    output: &mut impl Write,
) -> io::Result<()> {
    let (file, metadata) = open_regular(root, &entry.path)?;
    if metadata.len() != entry.size || executable(&metadata) != entry.executable {
        return Err(io::Error::other(
            "snapshot source size or executable bit no longer matches the manifest",
        ));
    }
    if read_file(file, &metadata, buffer, output)? != entry.sha256 {
        return Err(io::Error::other(
            "snapshot source digest no longer matches the manifest",
        ));
    }
    Ok(())
}

pub(crate) fn write_files(
    root: &Path,
    manifest: &Manifest,
    output: &mut impl Write,
) -> Result<(), String> {
    validate_manifest(manifest)?;
    let root = open_root(root)?;
    let mut buffer = vec![0; 64 * 1024];
    for entry in &manifest.files {
        read_entry(&root, entry, &mut buffer, output)
            .map_err(|error| format!("cannot stream snapshot file {:?}: {error}", entry.path))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::process::Command;

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let pattern = std::env::temp_dir().join("voff-snapshot.XXXXXX");
            let output = Command::new("/usr/bin/mktemp")
                .arg("-d")
                .arg(pattern)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let path = Path::new(std::str::from_utf8(&output.stdout).unwrap().trim());
            Self(path.canonicalize().unwrap())
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn files(paths: &[&str]) -> Manifest {
        Manifest {
            files: paths
                .iter()
                .map(|path| Entry {
                    path: (*path).into(),
                    size: 0,
                    sha256: format!("{:x}", Sha256::digest([])),
                    executable: false,
                })
                .collect(),
        }
    }

    #[test]
    fn preparation_captures_sorted_exact_bytes_flags_and_utf8_paths() {
        let fixture = Fixture::new();
        fs::write(fixture.0.join("z.txt"), b"last").unwrap();
        fs::create_dir(fixture.0.join("empty")).unwrap();
        fs::create_dir(fixture.0.join("files here")).unwrap();
        let executable = fixture.0.join("files here/run");
        fs::write(&executable, b"first").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(fixture.0.join("files here/日本.txt"), [0, 250]).unwrap();

        let (manifest, bytes) = prepare(&fixture.0).unwrap();
        assert_eq!(prepare(&fixture.0).unwrap().1, bytes);
        assert_eq!(
            serde_json::from_slice::<Manifest>(&bytes).unwrap(),
            manifest
        );
        assert_eq!(
            manifest
                .files
                .iter()
                .map(|file| (file.path.as_str(), file.size, file.executable))
                .collect::<Vec<_>>(),
            [
                ("files here/run", 5, true),
                ("files here/日本.txt", 2, false),
                ("z.txt", 4, false)
            ]
        );
        assert_eq!(
            manifest.files[0].sha256,
            format!("{:x}", Sha256::digest(b"first"))
        );
        let mut payload = Vec::new();
        write_files(&fixture.0, &manifest, &mut payload).unwrap();
        assert_eq!(payload, b"first\x00\xfalast");
    }

    #[test]
    fn manifest_rejects_bad_paths_and_component_collisions() {
        for paths in [
            &["/a"][..],
            &["a/"],
            &["a//b"],
            &["a/./b"],
            &["a/../b"],
            &["a\\b"],
            &["a\0b"],
            &["a\nb"],
            &[""],
            &["b", "a"],
            &["a", "a"],
            &["a", "a/b"],
            &["A/a", "a/B"],
            &["Foo", "foo/bar"],
            &["Z", "z"],
        ] {
            assert!(validate_manifest(&files(paths)).is_err(), "{paths:?}");
        }
        assert!(validate_manifest(&files(&["bin/a", "bin/b", "日本語"])).is_ok());
        assert!(serde_json::from_str::<Manifest>(r#"{"files":[],"unknown":true}"#).is_err());
    }

    #[test]
    fn manifest_bounds_total_size_and_directory_shape() {
        let mut manifest = files(&["a", "b"]);
        manifest.files[0].size = MAX_TOTAL_BYTES;
        assert!(validate_manifest(&manifest).is_ok());
        manifest.files[1].size = 1;
        assert!(validate_manifest(&manifest)
            .unwrap_err()
            .contains("total file size"));
        let deep = vec!["d"; MAX_COMPONENTS + 1].join("/");
        let wide = "d".repeat(MAX_PATH_BYTES + 1);
        for path in [&deep, &wide] {
            assert!(validate_manifest(&files(&[path]))
                .unwrap_err()
                .contains("path length or component depth"));
        }
        let paths = (0..=MAX_DIRECTORIES / 2)
            .map(|index| format!("{index:05}/nested/file"))
            .collect::<Vec<_>>();
        let paths = paths.iter().map(String::as_str).collect::<Vec<_>>();
        assert!(validate_manifest(&files(&paths))
            .unwrap_err()
            .contains("too many directories"));
    }

    #[test]
    fn source_parent_aliases_are_allowed_but_root_and_child_links_are_refused() {
        let fixture = Fixture::new();
        let real = fixture.0.join("real");
        let alias = fixture.0.join("parent-alias");
        fs::create_dir(&real).unwrap();
        fs::create_dir(real.join("source")).unwrap();
        fs::create_dir(real.join("source/folder")).unwrap();
        fs::write(real.join("source/folder/file"), b"private fixture").unwrap();
        symlink(&real, &alias).unwrap();
        let source = alias.join("source");
        let (manifest, _) = prepare(&source).unwrap();
        assert!(prepare(&alias).is_err());
        fs::rename(source.join("folder"), real.join("original")).unwrap();
        symlink(real.join("original"), source.join("folder")).unwrap();
        assert!(prepare(&source).is_err());
        let mut bytes = Vec::new();
        assert!(write_files(&source, &manifest, &mut bytes).is_err());
        assert!(bytes.is_empty());
    }

    #[test]
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    fn snapshot_source_only_needs_search_permission_on_ancestors() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("parent");
        let source = parent.join("source");
        fs::create_dir_all(&source).unwrap();
        fs::write(source.join("entry"), b"payload").unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o100)).unwrap();

        let mut payload = Vec::new();
        let streamed = prepare(&source)
            .and_then(|(manifest, _)| write_files(&source, &manifest, &mut payload));

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        streamed.unwrap();
        assert_eq!(payload, b"payload");
    }

    #[test]
    fn source_open_refuses_an_ancestor_replaced_after_resolution() {
        let fixture = Fixture::new();
        let parent = fixture.0.join("parent");
        let source = parent.join("source");
        fs::create_dir_all(&source).unwrap();
        let resolved = source.canonicalize().unwrap();
        open_resolved_root(&resolved).unwrap();

        let renamed_parent = fixture.0.join("renamed-parent");
        fs::rename(&parent, &renamed_parent).unwrap();
        symlink(&renamed_parent, &parent).unwrap();

        assert!(open_resolved_root(&resolved).is_err());
        open_root(&source).unwrap();
    }

    #[test]
    fn opening_a_regular_entry_swapped_for_a_fifo_returns_without_reading() {
        let fixture = Fixture::new();
        let path = fixture.0.join("entry");
        fs::write(&path, b"regular").unwrap();
        let root = open_root(&fixture.0).unwrap();
        let name = c"entry";
        let before = inspect_at(root.as_raw_fd(), name).unwrap();
        fs::remove_file(&path).unwrap();
        let path = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
        assert!(open_observed(root.as_raw_fd(), name, &before).is_err());
        assert!(prepare(&fixture.0).is_err());
    }

    #[test]
    fn streaming_detects_changed_bytes_size_and_executable_bit() {
        let fixture = Fixture::new();
        let source = fixture.0.join("entry");
        fs::write(&source, b"original").unwrap();
        let (manifest, _) = prepare(&fixture.0).unwrap();
        fs::write(&source, b"modified").unwrap();
        let mut output = Vec::new();
        assert!(write_files(&fixture.0, &manifest, &mut output)
            .unwrap_err()
            .contains("digest"));
        assert_eq!(output, b"modified");
        output.clear();
        fs::write(&source, b"longer contents").unwrap();
        assert!(write_files(&fixture.0, &manifest, &mut output)
            .unwrap_err()
            .contains("size"));
        fs::write(&source, b"original").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(write_files(&fixture.0, &manifest, &mut output)
            .unwrap_err()
            .contains("executable"));
        assert!(output.is_empty());
    }
}
