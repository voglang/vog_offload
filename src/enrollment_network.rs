use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::net::IpAddr;
use std::os::{
    fd::{AsFd, AsRawFd, BorrowedFd},
    unix::fs::MetadataExt,
};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub(crate) const ENROLLMENT_PORT: u16 = 41773;
pub(crate) const ENROLLMENT_FRAME_LIMIT: usize = 1024;
pub(crate) const ENROLLMENT_TIMEOUT: Duration = Duration::from_secs(5);
pub(crate) const ENROLLMENT_REJECTION: &str =
    r#"{"error":"worker could not record the pending request"}"#;

const STATUS_LIMIT: usize = 16 * 1024 * 1024;
#[cfg(target_os = "macos")]
const TAILSCALE_INSTALLS: &[&str] = &["/Applications/Tailscale.app/Contents/MacOS/Tailscale"];
#[cfg(not(target_os = "macos"))]
const TAILSCALE_INSTALLS: &[&str] = &["/usr/bin/tailscale", "/usr/local/bin/tailscale"];

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentRequest {
    pub(crate) name: String,
    pub(crate) public_key: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EnrollmentReceipt {
    pub(crate) fingerprint: String,
}

pub(crate) fn encode_frame(message: &impl Serialize) -> Result<Vec<u8>, String> {
    let mut bytes = serde_json::to_vec(message).map_err(|error| error.to_string())?;
    if bytes.len() >= ENROLLMENT_FRAME_LIMIT {
        return Err("enrollment message exceeds the size limit".into());
    }
    bytes.push(b'\n');
    Ok(bytes)
}

fn read_line(mut read: impl FnMut(&mut [u8]) -> io::Result<usize>) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; ENROLLMENT_FRAME_LIMIT];
    let mut length = 0;
    while length < bytes.len() {
        let count = read(&mut bytes[length..]).map_err(|error| error.to_string())?;
        if count == 0 {
            return Err("enrollment message ended before its newline".into());
        }
        if let Some(end) = bytes[length..length + count]
            .iter()
            .position(|byte| *byte == b'\n')
        {
            bytes.truncate(length + end);
            return Ok(bytes);
        }
        length += count;
    }
    Err("enrollment message exceeds the size limit".into())
}

fn wait_for_input(fd: BorrowedFd<'_>, deadline: Instant) -> io::Result<()> {
    let mut descriptor = libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // The borrowed descriptor is open and the initialized array has one element.
        let ready = unsafe {
            libc::poll(
                &mut descriptor,
                1,
                remaining.as_millis().max(1) as libc::c_int,
            )
        };
        if ready > 0 {
            return Ok(());
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

pub(crate) fn read_frame(stream: &mut (impl Read + AsFd)) -> Result<Vec<u8>, String> {
    let deadline = Instant::now() + ENROLLMENT_TIMEOUT;
    read_line(|buffer| {
        // A closed peer can leave buffered data readable after socket options become immutable.
        wait_for_input(stream.as_fd(), deadline)?;
        stream.read(buffer)
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TailnetStatus {
    backend_state: String,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<IpAddr>>,
    peer: Option<BTreeMap<String, PeerStatus>>,
}

#[derive(Deserialize)]
struct PeerStatus {
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<IpAddr>>,
}

fn parse_tailnet_status(bytes: &[u8]) -> Result<(Vec<IpAddr>, Vec<IpAddr>), String> {
    let status: TailnetStatus = serde_json::from_slice(bytes)
        .map_err(|error| format!("cannot read Tailscale status: {error}"))?;
    let self_ips = status.tailscale_ips.unwrap_or_default();
    if status.backend_state != "Running" || self_ips.is_empty() {
        return Err("Tailscale is not connected to a tailnet".into());
    }
    let peer_ips = status
        .peer
        .unwrap_or_default()
        .into_values()
        .flat_map(|peer| peer.tailscale_ips.unwrap_or_default());
    Ok((
        self_ips.into_iter().map(|ip| ip.to_canonical()).collect(),
        peer_ips.map(|ip| ip.to_canonical()).collect(),
    ))
}

fn trusted(path: &Path, metadata: &fs::Metadata) -> bool {
    // macOS permits its administrator group to install applications here.
    let applications_directory =
        cfg!(target_os = "macos") && path == Path::new("/Applications") && metadata.gid() == 80;
    metadata.uid() == 0
        && metadata.mode() & 0o002 == 0
        && (metadata.mode() & 0o020 == 0 || applications_directory)
        && crate::access::no_acl(path).is_ok()
}

fn trusted_parents(path: &Path) -> bool {
    path.ancestors().skip(1).all(|directory| {
        fs::symlink_metadata(directory)
            .is_ok_and(|metadata| metadata.is_dir() && trusted(directory, &metadata))
    })
}

fn installed_tailscale(path: &str) -> Option<&Path> {
    let executable = Path::new(path);
    let metadata = fs::symlink_metadata(executable).ok()?;
    (metadata.is_file()
        && metadata.mode() & 0o001 != 0
        && trusted_parents(executable)
        && trusted(executable, &metadata))
    .then_some(executable)
}

fn read_status(executable: &Path) -> Result<Vec<u8>, String> {
    let mut child = Command::new(executable)
        .env_clear()
        .env("TAILSCALE_BE_CLI", "1")
        .args(["status", "--json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot run Tailscale status: {error}"))?;
    let mut stdout = child.stdout.take().expect("piped status output");
    let deadline = Instant::now() + ENROLLMENT_TIMEOUT;
    let result = (|| {
        let mut output = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            wait_for_input(stdout.as_fd(), deadline)
                .map_err(|error| format!("cannot read Tailscale status: {error}"))?;
            let count = stdout
                .read(&mut buffer)
                .map_err(|error| error.to_string())?;
            if output.len() + count > STATUS_LIMIT {
                return Err("Tailscale status exceeds the size limit".into());
            }
            if count == 0 {
                break;
            }
            output.extend_from_slice(&buffer[..count]);
        }
        loop {
            if let Some(status) = child.try_wait().map_err(|error| error.to_string())? {
                return if status.success() {
                    Ok(output)
                } else {
                    Err("cannot obtain Tailscale status. Check that Tailscale is running.".into())
                };
            }
            if Instant::now() >= deadline {
                return Err("Tailscale status did not finish before the deadline".into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

pub(crate) fn tailnet_ips() -> Result<(Vec<IpAddr>, Vec<IpAddr>), String> {
    let executable = TAILSCALE_INSTALLS
        .iter()
        .find_map(|path| installed_tailscale(path))
        .ok_or("cannot find a trusted system installation of the Tailscale CLI")?;
    parse_tailnet_status(&read_status(executable)?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn tailnet_membership_uses_assigned_ips_and_excludes_advertised_subnets() {
        let status = br#"{
            "BackendState":"Running", "TailscaleIPs":["100.64.1.2"],
            "Peer":{"nodekey:test":{"TailscaleIPs":["100.64.1.3", "fd7a:115c:a1e0::4"],
                "AllowedIPs":["192.168.4.0/24"]}}
        }"#;
        let (local, peer) = parse_tailnet_status(status).unwrap();
        assert_eq!(local, ["100.64.1.2".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            peer,
            [
                "100.64.1.3".parse::<IpAddr>().unwrap(),
                "fd7a:115c:a1e0::4".parse().unwrap()
            ]
        );
        assert!(parse_tailnet_status(
            br#"{"BackendState":"Stopped","TailscaleIPs":["100.64.1.2"]}"#
        )
        .is_err());
    }

    #[test]
    fn newline_frame_is_bounded_and_requires_its_delimiter() {
        for (input, expected) in [
            (b"{}\n".to_vec(), Ok(b"{}".to_vec())),
            (
                b"{}".to_vec(),
                Err("enrollment message ended before its newline".into()),
            ),
            (
                vec![b'x'; ENROLLMENT_FRAME_LIMIT],
                Err("enrollment message exceeds the size limit".into()),
            ),
        ] {
            let mut input = input.as_slice();
            let actual = read_line(|buffer| input.read(buffer));
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn frame_is_readable_after_the_sender_closes_the_socket() {
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        sender.write_all(b"{}\n").unwrap();
        drop(sender);
        assert_eq!(read_frame(&mut receiver).unwrap(), b"{}");
    }
}
