//! Unprivileged intake for pending submitter requests.
use crate::enrollment_network::{EnrollmentReceipt, EnrollmentRequest};
use crate::{access, enrollment_interface, enrollment_network, worker_account_ids};
use std::{
    collections::HashMap,
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream},
    thread::{self, JoinHandle},
    time::Duration,
};

pub(super) fn record(
    frame: &[u8],
    persist: impl FnOnce(&str, &str) -> Result<String, String>,
) -> Result<String, String> {
    let req: EnrollmentRequest =
        serde_json::from_slice(frame).map_err(|_| "invalid enrollment request")?;
    let fingerprint = persist(&req.name, &req.public_key)?;
    serde_json::to_string(&EnrollmentReceipt { fingerprint }).map_err(|error| error.to_string())
}

fn handle(mut stream: TcpStream) {
    if stream.set_nonblocking(false).is_err() {
        return;
    }
    let reply = enrollment_network::read_frame(&mut stream)
        .and_then(|frame| record(&frame, access::record_enrollment_request))
        .unwrap_or_else(|_| enrollment_network::ENROLLMENT_REJECTION.into());
    if stream
        .set_write_timeout(Some(Duration::from_secs(3)))
        .is_ok()
    {
        let _ = writeln!(stream, "{reply}");
    }
}

fn allowed(local: IpAddr, remote: IpAddr, self_ips: &[IpAddr], peers: &[IpAddr]) -> bool {
    if local.is_loopback() {
        return remote.is_loopback();
    }
    self_ips.contains(&local) && peers.contains(&remote)
}

type Listeners = HashMap<IpAddr, TcpListener>;

fn update(listeners: &mut Listeners, self_ips: &[IpAddr]) -> Result<(), String> {
    let mut addresses = vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
    addresses.extend(
        self_ips
            .iter()
            .copied()
            .filter(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()),
    );
    listeners.retain(|address, _| addresses.contains(address));
    for ip in addresses {
        if let std::collections::hash_map::Entry::Vacant(entry) = listeners.entry(ip) {
            let addr = SocketAddr::new(ip, enrollment_network::ENROLLMENT_PORT);
            match enrollment_interface::listener(addr) {
                Ok(listener) => {
                    entry.insert(listener);
                }
                Err(err) if ip.is_loopback() => {
                    return Err(format!("bind enrollment listener at {addr}: {err}"))
                }
                Err(err) => eprintln!("bind enrollment listener at {addr}: {err}"),
            }
        }
    }
    Ok(())
}

pub(super) fn serve() -> Result<(), String> {
    let ids = worker_account_ids()?.ok_or("voffworker is unprovisioned")?;
    if unsafe { (libc::geteuid(), libc::getegid()) } != ids {
        return Err("enrollment service must run as the provisioned voffworker account".into());
    }
    let mut listeners = HashMap::new();
    let mut handlers: Vec<JoinHandle<()>> = Vec::new();
    let mut topology = (Vec::new(), Vec::new());
    update(&mut listeners, &[])?;
    // Looking up Tailscale can take several seconds when it is offline.
    // Keep accepting self-offload requests while that lookup is in progress.
    let (sender, changes) = std::sync::mpsc::sync_channel(1);
    thread::spawn(move || loop {
        if sender.send(enrollment_network::tailnet_ips()).is_err() {
            return;
        }
        thread::sleep(Duration::from_secs(15));
    });
    let mut last_error = None;
    loop {
        match changes.try_recv() {
            Ok(result) => {
                let error = result.as_ref().err().cloned();
                if error != last_error {
                    if let Some(message) = &error {
                        eprintln!("tailnet enrollment unavailable: {message}");
                    }
                    last_error = error;
                }
                topology = result.unwrap_or_default();
                update(&mut listeners, &topology.0)?;
            }
            Err(std::sync::mpsc::TryRecvError::Empty) => {}
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                return Err("enrollment network monitor stopped".into());
            }
        }
        handlers.retain(|handle| !handle.is_finished());
        for (local, listener) in &listeners {
            match listener.accept() {
                Ok((stream, remote))
                    if handlers.len() < 8
                        && allowed(*local, remote.ip(), &topology.0, &topology.1) =>
                {
                    handlers.push(thread::spawn(move || handle(stream)));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(format!("accept enrollment request: {e}")),
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn loopback_and_tailnet_each_require_a_matching_peer() {
        let local = IpAddr::from(Ipv4Addr::LOCALHOST);
        let worker = "100.64.1.2".parse().unwrap();
        let peer = "100.64.1.3".parse().unwrap();
        let unknown = "100.64.1.4".parse().unwrap();
        assert!(allowed(local, local, &[worker], &[peer]));
        assert!(allowed(worker, peer, &[worker], &[peer]));
        assert!(!allowed(local, peer, &[worker], &[peer]));
        assert!(!allowed(worker, unknown, &[worker], &[peer]));
        assert!(!allowed(unknown, peer, &[worker], &[peer]));
    }

    #[test]
    fn receipt_requires_persistence_and_accepts_only_the_two_intake_fields() {
        let raw = br#"{"name":"mac2","public_key":"example"}"#;
        assert_eq!(
            record(raw, |name, key| {
                assert_eq!((name, key), ("mac2", "example"));
                Ok("fp".into())
            })
            .unwrap(),
            r#"{"fingerprint":"fp"}"#
        );
        assert!(record(raw, |_, _| Err("full".into())).is_err());
        assert!(record(
            br#"{"name":"mac2","public_key":"example","approve":true}"#,
            |_, _| panic!()
        )
        .is_err());
    }
}
