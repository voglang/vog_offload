use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const DIRECTORY: &str = "lean-runtime";
const ARCHIVE: &str = "lean-runtime.tar.gz";
const EXTRACTION_LIMIT: Duration = Duration::from_secs(180);
const PROFILE: &str = include_str!("proof_runtime_profile.json");
const UNPACK: &str = include_str!("proof_runtime_unpack.pl");

fn at(path: &Path, error: io::Error) -> String {
    format!("proof-room runtime {}: {error}", path.display())
}

fn metadata(path: &Path) -> Result<Option<fs::Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(at(path, error)),
    }
}

fn check_runtime(runtime: &Path) -> Result<(), String> {
    for directory in [runtime.to_owned(), runtime.join("bin")] {
        let physical = metadata(&directory)?.is_some_and(|metadata| metadata.is_dir())
            && fs::canonicalize(&directory).map_err(|error| at(&directory, error))? == directory;
        if !physical {
            return Err(format!(
                "proof-room runtime requires a physical directory at {}",
                directory.display()
            ));
        }
    }
    let lean = runtime.join("bin/lean");
    if !metadata(&lean)?
        .is_some_and(|file| file.is_file() && file.nlink() == 1 && file.mode() & 0o100 != 0)
    {
        return Err("proof-room runtime requires an executable regular file at bin/lean".into());
    }
    Ok(())
}

pub(crate) fn validate_inputs(workspace: &Path) -> Result<(), String> {
    let archive_path = workspace.join(ARCHIVE);
    let directory_path = workspace.join(DIRECTORY);
    match (metadata(&archive_path)?, metadata(&directory_path)?) {
        (None, Some(_)) => check_runtime(&directory_path),
        (Some(archive), None)
            if archive.is_file()
                && archive.nlink() == 1
                && (1..=crate::snapshot::MAX_TOTAL_BYTES).contains(&archive.len()) =>
        {
            Ok(())
        }
        (Some(_), None) => Err(format!(
            "proof-room {ARCHIVE} must be a nonempty regular file with one link"
        )),
        _ => Err(format!(
            "proof-room requires exactly one of {DIRECTORY}/ or {ARCHIVE}"
        )),
    }
}

fn private_file(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| at(path, error))
}

fn private_dir(path: &Path) -> Result<(), String> {
    DirBuilder::new()
        .mode(0o700)
        .create(path)
        .map_err(|error| at(path, error))
}

pub(crate) fn prepare(workspace: &Path, harness: &Path, nono: &Path) -> Result<PathBuf, String> {
    validate_inputs(workspace)?;
    let archive = workspace.join(ARCHIVE);
    if metadata(&archive)?.is_none() {
        return Ok(workspace.join(DIRECTORY));
    }
    let runtime = harness.join(DIRECTORY);
    let bootstrap = harness.join("runtime-bootstrap");
    let profile = harness.join("runtime-profile.json");
    private_dir(&runtime)?;
    private_dir(&bootstrap)?;
    private_file(&profile)?
        .write_all(PROFILE.as_bytes())
        .map_err(|error| at(&profile, error))?;

    let mut child = Command::new(nono)
        .current_dir(&runtime)
        .env_clear()
        .env("HOME", &bootstrap)
        .env("TMPDIR", &bootstrap)
        .env("PATH", "/usr/bin:/bin")
        .env("LC_ALL", "C")
        .args(["wrap", "--silent", "--no-diagnostics", "--profile"])
        .arg(&profile)
        .arg("--workdir")
        .arg(&runtime)
        .arg("--allow")
        .arg(&runtime)
        .arg("--read-file")
        .arg(&archive)
        .args(["--block-net", "--", "/usr/bin/env", "-i", "LC_ALL=C"])
        .args(["/usr/bin/perl", "-e", UNPACK, "--"])
        .arg(&archive)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(private_file(&harness.join("runtime.stderr"))?)
        .spawn()
        .map_err(|error| format!("cannot start isolated proof-room runtime setup: {error}"))?;

    // Keep the extraction in the worker job's process group. The parser
    // opens no subprocesses. The worker stops the group on cancellation.
    let deadline = Instant::now() + EXTRACTION_LIMIT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(status)) => {
                return Err(format!("proof-room runtime extraction failed ({status})"));
            }
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            result => {
                let _ = child.kill();
                // The worker will reap or stop the remaining group after
                // this supervisor exits, including an unresponsive child.
                let _ = child.try_wait();
                return Err(match result {
                    Err(error) => format!("cannot observe proof-room runtime extraction: {error}"),
                    _ => "proof-room runtime extraction exceeded 180 seconds".into(),
                });
            }
        }
    }
    check_runtime(&runtime)?;
    Ok(runtime)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct Fixture {
        root: PathBuf,
        workspace: PathBuf,
        harness: PathBuf,
        nono: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
                "voff-runtime-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let workspace = root.join("workspace");
            let harness = workspace.join("harness");
            let nono = root.join("fake-nono");
            fs::create_dir_all(&harness).unwrap();
            // Execute solely the trusted parser against archives made here.
            fs::write(
                &nono,
                "#!/bin/sh\nwhile [ \"$#\" -gt 0 ] && [ \"$1\" != -- ]; do shift; done\nshift\nexec \"$@\"\n",
            )
            .unwrap();
            fs::set_permissions(&nono, fs::Permissions::from_mode(0o700)).unwrap();
            Self {
                root,
                workspace,
                harness,
                nono,
            }
        }

        fn stage(&self, mut tar: Vec<u8>, truncate_gzip: bool) {
            tar.extend([0; 1024]);
            let path = self.root.join("synthetic.tar");
            fs::write(&path, tar).unwrap();
            let output = Command::new("/usr/bin/gzip")
                .arg("-c")
                .arg(path)
                .output()
                .unwrap();
            assert!(output.status.success());
            let mut gzip = output.stdout;
            if truncate_gzip {
                gzip.truncate(gzip.len() - 4);
            }
            fs::write(self.workspace.join(ARCHIVE), gzip).unwrap();
        }

        fn prepare(&self) -> Result<PathBuf, String> {
            prepare(&self.workspace, &self.harness, &self.nono)
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn entry(tar: &mut Vec<u8>, path: &str, mode: u32, kind: u8, bytes: &[u8]) {
        let mut header = [0u8; 512];
        header[..path.len()].copy_from_slice(path.as_bytes());
        header[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        header[124..136].copy_from_slice(format!("{:011o}\0", bytes.len()).as_bytes());
        header[148..156].fill(b' ');
        header[156] = kind;
        header[257..265].copy_from_slice(b"ustar\x0000");
        let checksum: u32 = header.iter().map(|&byte| u32::from(byte)).sum();
        header[148..156].copy_from_slice(format!("{checksum:06o}\0 ").as_bytes());
        tar.extend(header);
        tar.extend(bytes);
        tar.resize(tar.len().next_multiple_of(512), 0);
    }

    fn pax_record(key: &str, value: &str) -> String {
        let text = format!(" {key}={value}\n");
        let mut size = text.len() + 1;
        while size.to_string().len() + text.len() != size {
            size = size.to_string().len() + text.len();
        }
        format!("{size}{text}")
    }

    #[test]
    fn packed_runtime_resolves_an_executable_and_a_local_pax_path() {
        let fixture = Fixture::new();
        let mut tar = Vec::new();
        entry(&mut tar, "bin/lean", 0o4755, b'0', b"synthetic Lean");
        let long_name = format!("lib/lean/{}.olean", "x".repeat(150));
        let pax = pax_record("path", &long_name) + &pax_record("mtime", "1234.125");
        entry(&mut tar, "././@PaxHeader", 0, b'x', pax.as_bytes());
        entry(
            &mut tar,
            "truncated-name",
            0o644,
            b'0',
            b"synthetic library",
        );
        fixture.stage(tar, false);
        let runtime = fixture.prepare().unwrap();
        assert_eq!(runtime, fixture.harness.join(DIRECTORY));
        let lean = runtime.join("bin/lean");
        assert_eq!(fs::read(&lean).unwrap(), b"synthetic Lean");
        assert_eq!(fs::metadata(&lean).unwrap().mode() & 0o7777, 0o700);
        assert_eq!(
            fs::read(runtime.join(long_name)).unwrap(),
            b"synthetic library"
        );
    }

    #[test]
    fn packed_runtime_rejects_traversal_links_pax_size_and_truncation() {
        let pax_path = pax_record("path", "../outside");
        let pax_size = pax_record("size", "1");
        let cases = [
            ("../outside", b'0', &[][..], false),
            ("/outside", b'0', &[][..], false),
            ("./outside", b'0', &[][..], false),
            ("hidden\0name", b'0', &[][..], false),
            ("link", b'1', &[][..], false),
            ("symlink", b'2', &[][..], false),
            ("device", b'3', &[][..], false),
            ("././@PaxHeader", b'x', pax_path.as_bytes(), false),
            ("././@PaxHeader", b'x', pax_size.as_bytes(), false),
            ("safe", b'0', b"safe", true),
        ];
        for (path, kind, payload, truncate_gzip) in cases {
            let fixture = Fixture::new();
            let mut tar = Vec::new();
            entry(&mut tar, path, 0o644, kind, payload);
            entry(&mut tar, "bin/lean", 0o755, b'0', b"synthetic Lean");
            fixture.stage(tar, truncate_gzip);
            assert!(fixture.prepare().is_err(), "accepted {path} kind {kind}");
            assert!(!fixture.harness.join("outside").exists());
        }
    }

    #[test]
    fn runtime_inputs_require_exactly_one_regular_representation() {
        let fixture = Fixture::new();
        let archive = fixture.workspace.join(ARCHIVE);
        let runtime = fixture.workspace.join(DIRECTORY);
        assert!(validate_inputs(&fixture.workspace).is_err());
        fs::create_dir_all(runtime.join("bin")).unwrap();
        let lean = runtime.join("bin/lean");
        fs::write(&lean, b"synthetic Lean").unwrap();
        fs::set_permissions(&lean, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fixture.prepare().unwrap(), runtime);
        fixture.stage(Vec::new(), false);
        assert!(validate_inputs(&fixture.workspace).is_err());
        fs::remove_dir_all(runtime).unwrap();
        fs::remove_file(&archive).unwrap();
        symlink(&lean, archive).unwrap();
        assert!(validate_inputs(&fixture.workspace).is_err());
    }
}
