use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Read};
use std::net::{IpAddr, ToSocketAddrs};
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
const STATUS_HINT_TIMEOUT: Duration = Duration::from_secs(1);
#[cfg(target_os = "macos")]
const TAILSCALE_INSTALLS: &[&str] = &["/Applications/Tailscale.app/Contents/MacOS/Tailscale"];
#[cfg(not(target_os = "macos"))]
const TAILSCALE_INSTALLS: &[&str] = &["/usr/bin/tailscale", "/usr/local/bin/tailscale"];
#[cfg(target_os = "macos")]
const TERMINAL_TAILSCALE_STATUS: &str =
    "TAILSCALE_BE_CLI=1 /Applications/Tailscale.app/Contents/MacOS/Tailscale status";
#[cfg(not(target_os = "macos"))]
const TERMINAL_TAILSCALE_STATUS: &str = "tailscale status";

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

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct HostKeyReply {
    pub(crate) host_key: String,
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
    #[serde(rename = "Self")]
    local_node: Option<PeerStatus>,
    peer: Option<BTreeMap<String, PeerStatus>>,
}

#[derive(Deserialize)]
struct PeerStatus {
    #[serde(rename = "DNSName")]
    dns_name: Option<String>,
    #[serde(rename = "TailscaleIPs")]
    tailscale_ips: Option<Vec<IpAddr>>,
}

impl PeerStatus {
    fn ips(&self) -> &[IpAddr] {
        self.tailscale_ips.as_deref().unwrap_or(&[])
    }

    fn matches_name(&self, address: &str) -> bool {
        self.dns_name.as_deref().is_some_and(|name| {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.eq_ignore_ascii_case(address)
                || name
                    .split_once('.')
                    .is_some_and(|(short, _)| short.eq_ignore_ascii_case(address))
        })
    }
}

impl TailnetStatus {
    fn local_ips(&self) -> &[IpAddr] {
        self.tailscale_ips.as_deref().unwrap_or(&[])
    }

    fn peers(&self) -> impl Iterator<Item = &PeerStatus> {
        self.peer.iter().flat_map(|peers| peers.values())
    }

    fn peer_destination(
        &self,
        address: &str,
        resolve: impl FnOnce(&str) -> Result<Vec<IpAddr>, String>,
    ) -> Result<IpAddr, String> {
        let numeric = address.parse::<IpAddr>().ok().map(|ip| ip.to_canonical());
        let name = address.strip_suffix('.').unwrap_or(address);
        let mut matches = self.peers().filter(|peer| match numeric {
            Some(ip) => peer.ips().contains(&ip),
            None => peer.matches_name(name),
        });
        let peer = matches.next().ok_or(
            "address does not name a Tailscale peer. Use its MagicDNS name, node IP, or --host-key FILE",
        )?;
        let matches_local_name = numeric.is_none()
            && self
                .local_node
                .as_ref()
                .is_some_and(|node| node.matches_name(name));
        if matches.next().is_some() || matches_local_name {
            return Err("address identifies multiple Tailscale nodes. Use the full MagicDNS name, node IP, or --host-key FILE".into());
        }

        let addresses = match numeric {
            Some(ip) => vec![ip],
            None => resolve(name)?,
        };
        if addresses.is_empty() {
            return Err("worker address has no IP address".into());
        }
        if addresses.iter().any(|ip| {
            let ip = ip.to_canonical();
            !peer.ips().contains(&ip)
                || self.local_ips().contains(&ip)
                || self
                    .peers()
                    .filter(|node| node.ips().contains(&ip))
                    .take(2)
                    .count()
                    != 1
        }) {
            return Err("worker address does not resolve exclusively to the selected Tailscale peer. Use its node IP or --host-key FILE".into());
        }
        let local_ips = self.local_ips();
        addresses
            .into_iter()
            .map(|ip| ip.to_canonical())
            .find(|ip| {
                local_ips
                    .iter()
                    .any(|local| local.is_ipv4() == ip.is_ipv4())
            })
            .ok_or_else(|| {
                "no worker Tailscale IP with a matching local address family. Use --host-key FILE"
                    .into()
            })
    }
}

fn parse_tailnet_status(bytes: &[u8]) -> Result<TailnetStatus, String> {
    let mut status: TailnetStatus = serde_json::from_slice(bytes)
        .map_err(|error| format!("cannot read Tailscale status: {error}"))?;
    if status.backend_state != "Running" || status.local_ips().is_empty() {
        return Err("Tailscale is not connected to a tailnet".into());
    }
    let local_ips = status.tailscale_ips.iter_mut().flatten();
    let peer_ips = status
        .peer
        .iter_mut()
        .flat_map(|peers| peers.values_mut())
        .flat_map(|peer| peer.tailscale_ips.iter_mut().flatten());
    for ip in local_ips.chain(peer_ips) {
        *ip = ip.to_canonical();
    }
    Ok(status)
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

fn read_status(executable: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    let mut child = Command::new(executable)
        .env_clear()
        .env("TAILSCALE_BE_CLI", "1")
        .arg("status")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|error| format!("cannot run Tailscale status: {error}"))?;
    let mut stdout = child.stdout.take().expect("piped status output");
    let deadline = Instant::now() + timeout;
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

fn tailscale_executable() -> Result<&'static Path, String> {
    TAILSCALE_INSTALLS
        .iter()
        .find_map(|path| installed_tailscale(path))
        .ok_or_else(|| "cannot find a trusted system installation of the Tailscale CLI".into())
}

fn tailnet_status() -> Result<TailnetStatus, String> {
    parse_tailnet_status(&read_status(
        tailscale_executable()?,
        &["--json"],
        ENROLLMENT_TIMEOUT,
    )?)
}

#[derive(Deserialize)]
struct BackendStatus {
    #[serde(rename = "BackendState")]
    state: String,
}

fn status_hint(output: Result<Vec<u8>, String>) -> String {
    let status = output
        .ok()
        .and_then(|bytes| serde_json::from_slice::<BackendStatus>(&bytes).ok());
    match status.as_ref().map(|status| status.state.as_str()) {
        Some("Running") => "Tailscale is running locally. SSH could not reach the worker.".into(),
        Some("Stopped") => "Tailscale is stopped locally. Connect it and retry.".into(),
        Some("NeedsLogin" | "NeedsMachineAuth") => format!(
            "Tailscale needs login or device approval. Run `{TERMINAL_TAILSCALE_STATUS}` in your Terminal."
        ),
        _ => format!(
            "Local Tailscale status is unavailable here. Run `{TERMINAL_TAILSCALE_STATUS}` in your Terminal."
        ),
    }
}

pub(crate) fn tailnet_ssh_hint() -> String {
    status_hint(tailscale_executable().and_then(|executable| {
        read_status(
            executable,
            &["--json", "--peers=false"],
            STATUS_HINT_TIMEOUT,
        )
    }))
}

pub(crate) fn tailnet_ips() -> Result<(Vec<IpAddr>, Vec<IpAddr>), String> {
    let status = tailnet_status()?;
    Ok((
        status.local_ips().to_vec(),
        status
            .peers()
            .flat_map(|peer| peer.ips().iter().copied())
            .collect(),
    ))
}

pub(crate) fn tailnet_host_target(address: &str) -> Result<(Vec<IpAddr>, IpAddr), String> {
    let status = tailnet_status()?;
    let selected = status.peer_destination(address, |name| {
        (name, ENROLLMENT_PORT)
            .to_socket_addrs()
            .map(|addresses| addresses.map(|socket| socket.ip()).collect())
            .map_err(|error| format!("cannot resolve worker address: {error}"))
    })?;
    Ok((status.local_ips().to_vec(), selected))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::os::unix::net::UnixStream;

    #[test]
    fn ssh_hint_reports_only_the_local_backend_state() {
        for (state, expected) in [
            (
                "Running",
                "Tailscale is running locally. SSH could not reach the worker.",
            ),
            (
                "Stopped",
                "Tailscale is stopped locally. Connect it and retry.",
            ),
            (
                "NeedsMachineAuth",
                "Tailscale needs login or device approval.",
            ),
            ("NeedsLogin", "Tailscale needs login or device approval."),
            (
                "private-unrecognized-state",
                "Local Tailscale status is unavailable here.",
            ),
        ] {
            let output = serde_json::json!({
                "BackendState": state,
                "Peer": {"private-peer": {"DNSName": "private-host.ts.net"}},
            });
            let hint = status_hint(Ok(output.to_string().into_bytes()));
            assert!(hint.starts_with(expected), "{hint}");
            assert!(!hint.contains("private"), "{hint}");
        }
        for output in [
            Err("private permission failure".into()),
            Ok(b"private non-JSON output".to_vec()),
        ] {
            let hint = status_hint(output);
            assert!(hint.contains(TERMINAL_TAILSCALE_STATUS), "{hint}");
            assert!(hint.contains("in your Terminal"), "{hint}");
            assert!(!hint.contains("private"), "{hint}");
        }
    }

    #[test]
    fn tailnet_membership_uses_assigned_ips_and_excludes_advertised_subnets() {
        let status = br#"{
            "BackendState":"Running", "TailscaleIPs":["100.64.1.2"],
            "Peer":{"nodekey:test":{"TailscaleIPs":["100.64.1.3", "fd7a:115c:a1e0::4"],
                "AllowedIPs":["192.168.4.0/24"]}}
        }"#;
        let status = parse_tailnet_status(status).unwrap();
        assert_eq!(
            status.local_ips(),
            ["100.64.1.2".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            status.peers().next().unwrap().ips(),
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

    fn host_key_topology() -> TailnetStatus {
        parse_tailnet_status(br#"{
            "BackendState":"Running", "TailscaleIPs":["100.64.1.2", "fd7a:115c:a1e0::2"],
            "Self":{"DNSName":"dev.main.ts.net."},
            "Peer":{
                "nodekey:fgx":{"DNSName":"fgx.main.ts.net.", "TailscaleIPs":["100.64.1.3", "fd7a:115c:a1e0::3"]},
                "nodekey:shared":{"DNSName":"fgx.shared.ts.net.", "TailscaleIPs":["100.64.1.4"]},
                "nodekey:lab":{"DNSName":"lab.main.ts.net.", "TailscaleIPs":["100.64.1.5"]},
                "nodekey:dev":{"DNSName":"dev.shared.ts.net.", "TailscaleIPs":["100.64.1.6"]}
            }
        }"#).unwrap()
    }

    #[test]
    fn host_key_target_accepts_exact_names_unique_short_names_and_peer_ips() {
        let status = host_key_topology();
        let fgx_v4 = "100.64.1.3".parse::<IpAddr>().unwrap();
        let fgx_v6 = "fd7a:115c:a1e0::3".parse::<IpAddr>().unwrap();
        let lab_v4 = "100.64.1.5".parse::<IpAddr>().unwrap();
        assert_eq!(
            status
                .peer_destination("FGX.Main.ts.net.", |name| {
                    assert_eq!(name, "FGX.Main.ts.net");
                    Ok(vec![fgx_v6, fgx_v4, fgx_v6])
                })
                .unwrap(),
            fgx_v6
        );
        assert_eq!(
            status
                .peer_destination("LaB.", |name| {
                    assert_eq!(name, "LaB");
                    Ok(vec![lab_v4])
                })
                .unwrap(),
            lab_v4
        );
        for numeric in ["100.64.1.3", "::ffff:100.64.1.3"] {
            assert_eq!(
                status
                    .peer_destination(numeric, |_| panic!("resolved numeric address"))
                    .unwrap(),
                fgx_v4
            );
        }
    }

    #[test]
    fn host_key_target_prefers_a_peer_ip_with_a_local_address_family() {
        let mut status = host_key_topology();
        status
            .tailscale_ips
            .as_mut()
            .unwrap()
            .retain(IpAddr::is_ipv4);
        let ipv4 = "100.64.1.3".parse::<IpAddr>().unwrap();
        let ipv6 = "fd7a:115c:a1e0::3".parse::<IpAddr>().unwrap();
        assert_eq!(
            status
                .peer_destination("fgx.main.ts.net", |_| Ok(vec![ipv6, ipv4]))
                .unwrap(),
            ipv4
        );
        assert!(status
            .peer_destination("fd7a:115c:a1e0::3", |_| panic!("resolved numeric address"))
            .is_err());
    }

    #[test]
    fn host_key_target_rejects_aliases_ambiguous_names_and_wrong_dns_answers() {
        let status = host_key_topology();
        for untrusted in [
            "alias.main.ts.net",
            "fgx",
            "dev",
            "100.64.1.2",
            "192.168.1.10",
        ] {
            assert!(status
                .peer_destination(untrusted, |_| panic!("resolved {untrusted}"))
                .is_err());
        }

        for addresses in [
            ["100.64.1.3", "100.64.1.4"].as_slice(),
            ["100.64.1.3", "192.168.1.10"].as_slice(),
            ["100.64.1.3", "100.64.1.2"].as_slice(),
            ["100.64.1.4"].as_slice(),
            [].as_slice(),
        ] {
            assert!(
                status
                    .peer_destination("fgx.main.ts.net", |_| {
                        Ok(addresses.iter().map(|ip| ip.parse().unwrap()).collect())
                    })
                    .is_err(),
                "{addresses:?}"
            );
        }
    }

    #[test]
    fn host_key_target_rejects_ips_with_multiple_reported_owners() {
        let mut status = host_key_topology();
        let fgx = "100.64.1.3".parse::<IpAddr>().unwrap();
        let status_peers = status.peer.as_mut().unwrap();
        status_peers
            .get_mut("nodekey:shared")
            .unwrap()
            .tailscale_ips
            .as_mut()
            .unwrap()
            .push(fgx);
        assert!(status
            .peer_destination("fgx.main.ts.net", |_| Ok(vec![fgx]))
            .is_err());
        assert!(status
            .peer_destination("100.64.1.3", |_| panic!("resolved numeric address"))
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
