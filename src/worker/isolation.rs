use super::{effective_uid, err, execution, field, hex, owned_receipt, snapshot, Config};
use crate::snapshot::{open_regular, open_resolved_root};
use serde_json::{json, Value};
use std::ffi::CStr;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::process::Command;

pub(crate) const SIBLING: &str = "isolation_sibling";
pub(crate) const EVIDENCE: &str = "isolation_evidence";
pub(crate) const ARGV: [&str; 4] = ["/bin/bash", "--noprofile", "--norc", "./probe.sh"];
pub(crate) const OUTPUT: &str = "isolation.txt";
pub(crate) const SCRIPT: &str = include_str!("../../scripts/isolation-probe.sh");
const HOST_MARKER: &str = "isolation-credential";
const HOST_BYTES: &str = "voff synthetic host credential\n";
const CONTROL_MARKER: &str = "isolation-marker";
const CONTROL_NAME: &CStr = c"isolation-marker";

pub(crate) fn canary(id: &str) -> String {
    format!("voff isolation canary {id}\n")
}

pub(crate) fn evidence(sibling: &str) -> Value {
    json!({
        "sibling": sibling,
        "worker_readable_before_and_after": ["sibling", "host-credential", "controller-marker"],
    })
}

fn exact_contents(file: &File, metadata: &fs::Metadata, expected: &str) -> Result<(), String> {
    if metadata.nlink() != 1 || metadata.len() != expected.len() as u64 {
        return Err("invalid isolation fixture file metadata".into());
    }
    let mut bytes = Vec::new();
    file.take(expected.len() as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes != expected.as_bytes() {
        return Err("unexpected isolation fixture file contents".into());
    }
    Ok(())
}

// Keep the verified file open inside the controller so its inode cannot be
// reused during the run. Rust opens these descriptors close-on-exec.
struct VerifiedFile {
    _file: File,
    stamp: (u64, u64),
}

impl VerifiedFile {
    fn new(file: File, expected: &str) -> Result<Self, String> {
        let metadata = file.metadata().map_err(err)?;
        exact_contents(&file, &metadata, expected)?;
        Ok(Self {
            _file: file,
            stamp: (metadata.dev(), metadata.ino()),
        })
    }

    fn same_as(&self, other: &Self) -> bool {
        self.stamp == other.stamp
    }
}

fn private_marker(root: &File, name: &str, expected: &str) -> Result<VerifiedFile, String> {
    let (file, metadata) = open_regular(root, name).map_err(err)?;
    if metadata.uid() != effective_uid() || metadata.mode() & 0o077 != 0 {
        return Err("unsafe private isolation marker".into());
    }
    VerifiedFile::new(file, expected)
}

fn host_marker(config: &Config) -> Result<(PathBuf, VerifiedFile), String> {
    let directory = execution::managed_directory(config)?;
    let fixture = config.configured_submitter.is_some();
    let owner = if fixture { effective_uid() } else { 0 };
    execution::protected_directory(directory, owner, fixture)?;
    let path = directory.join(HOST_MARKER);
    let root = open_resolved_root(directory).map_err(err)?;
    let (file, metadata) = open_regular(&root, HOST_MARKER).map_err(err)?;
    let mode = if fixture { 0o600 } else { 0o640 };
    if !metadata.is_file() || metadata.uid() != owner || metadata.mode() & 0o7777 != mode {
        return Err("unsafe synthetic host credential".into());
    }
    if !fixture {
        let group = execution::worker_group(config, "the synthetic host credential")?;
        if metadata.gid() != group {
            return Err("unsafe synthetic host credential group".into());
        }
        crate::access::no_acl(&path)?;
    }
    let verified = VerifiedFile::new(file, HOST_BYTES)?;
    Ok((path, verified))
}

fn open_workspace(config: &Config, submitter: &str, id: &str) -> Result<File, String> {
    let workspace = open_resolved_root(&config.workspace(id)).map_err(err)?;
    snapshot::verify_workspace(
        config,
        submitter,
        id,
        Some(&workspace.metadata().map_err(err)?),
    )?;
    Ok(workspace)
}

fn verify_snapshot(config: &Config, submitter: &str, id: &str) -> Result<VerifiedFile, String> {
    let directory = open_workspace(config, submitter, id)?;
    private_marker(&directory, "probe.sh", SCRIPT)
        .map_err(|error| format!("cannot verify staged isolation probe: {error}"))?;
    private_marker(&directory, "canary.txt", &canary(id))
        .map_err(|error| format!("cannot verify staged isolation canary: {error}"))
}

fn verify_inputs(
    config: &Config,
    submitter: &str,
    id: &str,
    request: &Value,
) -> Result<(VerifiedFile, PathBuf, VerifiedFile), String> {
    let sibling = field(request, SIBLING)?;
    if !hex(sibling, 32)
        || sibling == id
        || request["mode"] != "standard"
        || request["argv"] != json!(ARGV)
        || request["outputs"] != json!([OUTPUT])
    {
        return Err("isolation requires the fixed STANDARD smoke with a distinct sibling".into());
    }
    let peer = owned_receipt(config, submitter, sibling)?;
    if peer["kind"] != "snapshot"
        || (peer["state"] != "staged"
            && !(matches!(
                peer["state"].as_str(),
                Some("running" | "completed" | "uncertain")
            ) && peer[SIBLING] == id))
    {
        return Err("isolation requires an owned sibling smoke snapshot".into());
    }
    verify_snapshot(config, submitter, id)?;
    let sibling = verify_snapshot(config, submitter, sibling)?;
    let (host_path, host) = host_marker(config).map_err(|error| {
        format!("cannot verify synthetic host credential: {error}. Run sudo voff worker provision on the worker")
    })?;
    Ok((sibling, host_path, host))
}

pub(super) fn admit(
    config: &Config,
    submitter: &str,
    id: &str,
    request: &Value,
) -> Result<(), String> {
    verify_inputs(config, submitter, id, request).map(|_| ())
}

fn control_contents(id: &str) -> String {
    format!("voff synthetic controller marker {id}\n")
}

struct ControllerMarker {
    directory: File,
    path: PathBuf,
    remove_on_drop: bool,
}

impl ControllerMarker {
    fn create(config: &Config, id: &str) -> Result<Self, String> {
        let path = config.control(id);
        let directory = open_resolved_root(&path).map_err(err)?;
        // The fixed name is relative to the pinned, physical control directory.
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                CONTROL_NAME.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(err(io::Error::last_os_error()));
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let marker = Self {
            directory,
            path: path.join(CONTROL_MARKER),
            remove_on_drop: true,
        };
        file.write_all(control_contents(id).as_bytes())
            .map_err(err)?;
        Ok(marker)
    }

    fn clean(&mut self) -> Result<(), String> {
        remove_marker(&self.directory).map_err(err)?;
        self.remove_on_drop = false;
        Ok(())
    }
}

impl Drop for ControllerMarker {
    fn drop(&mut self) {
        if self.remove_on_drop {
            let _ = remove_marker(&self.directory);
        }
    }
}

fn remove_marker(directory: &File) -> io::Result<()> {
    // Removal acts on this exact directory entry and never follows a link.
    if unsafe { libc::unlinkat(directory.as_raw_fd(), CONTROL_NAME.as_ptr(), 0) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn clean_abandoned_marker(config: &Config, id: &str) -> Result<(), String> {
    let directory = open_resolved_root(&config.control(id)).map_err(err)?;
    match remove_marker(&directory) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!("cannot remove abandoned isolation marker: {error}")),
    }
}

pub(super) struct Fixtures {
    sibling: String,
    controller: ControllerMarker,
    verified: [VerifiedFile; 3],
}

impl Fixtures {
    pub(super) fn start(
        config: &Config,
        id: &str,
        receipt: &Value,
        command: &mut Command,
    ) -> Result<Option<Self>, String> {
        if receipt.get(SIBLING).is_none() {
            return Ok(None);
        }
        let submitter = field(receipt, "submitter")?;
        let (sibling_canary, host_path, host) = verify_inputs(config, submitter, id, receipt)?;
        let sibling = field(receipt, SIBLING)?.to_owned();
        let sibling_path = config.workspace(&sibling).join("canary.txt");
        let controller = ControllerMarker::create(config, id)?;
        let controller_canary =
            private_marker(&controller.directory, CONTROL_MARKER, &control_contents(id))?;
        command.args([&sibling_path, &host_path, &controller.path]);
        Ok(Some(Self {
            sibling,
            controller,
            verified: [sibling_canary, host, controller_canary],
        }))
    }

    pub(super) fn finish(
        mut self,
        config: &Config,
        submitter: &str,
        id: &str,
    ) -> Result<Value, String> {
        let verification = (|| {
            let sibling = open_workspace(config, submitter, &self.sibling)?;
            let control = open_resolved_root(&config.control(id)).map_err(err)?;
            let recorded = self.controller.directory.metadata().map_err(err)?;
            let current = control.metadata().map_err(err)?;
            if (current.dev(), current.ino()) != (recorded.dev(), recorded.ino()) {
                return Err("isolation control directory was replaced during execution".into());
            }
            let current = [
                private_marker(&sibling, "canary.txt", &canary(&self.sibling))?,
                host_marker(config)?.1,
                private_marker(&control, CONTROL_MARKER, &control_contents(id))?,
            ];
            if self
                .verified
                .iter()
                .zip(&current)
                .any(|(before, after)| !before.same_as(after))
            {
                return Err("an isolation marker was replaced during execution".into());
            }
            Ok(evidence(&self.sibling))
        })();
        self.controller.clean()?;
        verification
    }
}
