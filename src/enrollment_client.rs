use crate::access;
use crate::enrollment_interface;
use crate::enrollment_network::{
    encode_frame, read_frame, tailnet_host_target, tailnet_ips, EnrollmentReceipt,
    EnrollmentRequest, HostKeyReply, ENROLLMENT_PORT, ENROLLMENT_REJECTION, ENROLLMENT_TIMEOUT,
};
use serde_json::json;
use std::io::{self, IsTerminal, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::fd::AsFd;

const USAGE: &str = "\
Usage: voff submitter share-key [--address HOST]

Send this machine's provisioned name and public key as a pending enrollment
request over Tailscale or loopback. In a terminal, omitting --address prompts
for the worker address.

The worker administrator approves the request with sudo voff worker authorize
submitter. After approval, use voff submitter pair worker to authenticate and
save the pairing.";

pub(crate) fn share_key(args: &[String]) -> Result<(), String> {
    let address = match args {
        [flag] if crate::is_help(flag) => {
            println!("{USAGE}");
            return Ok(());
        }
        [] => None,
        [flag] if flag == "--address" => return Err("missing --address HOST".into()),
        [flag, address] if flag == "--address" && !address.starts_with('-') => {
            Some(address.as_str())
        }
        _ => return Err(USAGE.into()),
    };
    let address = access::field(
        "--address HOST",
        "Worker address: ",
        address,
        io::stdin().is_terminal(),
    )?;
    if address.is_empty() {
        return Err("missing --address HOST".into());
    }
    if !valid_address(&address) {
        return Err(
            "use a DNS name, IPv4 address or unbracketed IPv6 address for --address".into(),
        );
    }

    let (name, public_key) = access::authorization_input(None, None, false).map_err(|_| {
        "cannot read the provisioned submitter name and public key. Run voff submitter provision."
    })?;
    let request = EnrollmentRequest { name, public_key };
    let blob = request
        .public_key
        .split_ascii_whitespace()
        .nth(1)
        .ok_or("missing provisioned public key data")?;
    let fingerprint = access::fingerprint(blob);
    let frame = encode_frame(&request)?;
    let stream = connect(&address)?;
    stream
        .set_write_timeout(Some(ENROLLMENT_TIMEOUT))
        .map_err(|error| format!("cannot set enrollment write timeout: {error}"))?;
    let receipt = send_request(stream, &frame)
        .map_err(|error| format!("cannot confirm enrollment request: {error}"))?;
    verify_receipt(&receipt, &fingerprint)?;
    println!(
        "Pending enrollment request recorded for {} with key {fingerprint}.",
        request.name
    );
    println!("Ask the worker administrator to approve this fingerprint, then pair the worker.");
    Ok(())
}

fn valid_address(address: &str) -> bool {
    address.parse::<IpAddr>().is_ok()
        || address.len() <= 253
            && address
                .as_bytes()
                .first()
                .is_some_and(u8::is_ascii_alphanumeric)
            && address
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".-".contains(&byte))
}

pub(crate) fn tailnet_host_key(address: &str) -> Result<(IpAddr, String), String> {
    if !valid_address(address) {
        return Err("use a Tailscale MagicDNS name or node IP for the worker address".into());
    }
    let (local_ips, peer_ip) = tailnet_host_target(address)?;
    let socket = SocketAddr::new(peer_ip, ENROLLMENT_PORT);
    let fetch = || {
        let stream = enrollment_interface::connect_peer(socket, &local_ips, ENROLLMENT_TIMEOUT)
            .map_err(|error| error.to_string())?;
        stream
            .set_write_timeout(Some(ENROLLMENT_TIMEOUT))
            .map_err(|error| error.to_string())?;
        fetch_host_key(stream)
    };
    let key = fetch().map_err(|error| format!("cannot fetch the worker SSH host key from {peer_ip}: {error}. Use --host-key FILE with a verified public key"))?;
    Ok((peer_ip, key))
}

fn fetch_host_key(stream: impl Read + Write + AsFd) -> Result<String, String> {
    let request = encode_frame(&json!({"op": "ssh-host-key"}))?;
    let reply = send_request(stream, &request)?;
    parse_host_key(&reply)
}

fn parse_host_key(reply: &[u8]) -> Result<String, String> {
    if reply.trim_ascii_start().first() != Some(&b'{') {
        return Err("worker did not return an SSH host key object".into());
    }
    let reply: HostKeyReply =
        serde_json::from_slice(reply).map_err(|_| "worker did not return an SSH host key")?;
    let key = access::normalize_key(&reply.host_key)
        .map_err(|_| "worker returned an invalid Ed25519 SSH host key")?;
    if key.strip_suffix('\n') != Some(reply.host_key.as_str()) {
        return Err("worker returned a noncanonical Ed25519 SSH host key".into());
    }
    Ok(reply.host_key)
}

fn connect(address: &str) -> Result<TcpStream, String> {
    let resolved: Vec<_> = (address, ENROLLMENT_PORT)
        .to_socket_addrs()
        .map_err(|error| format!("cannot resolve worker address: {error}"))?
        .map(|socket| socket.ip().to_canonical())
        .collect();
    let first = *resolved.first().ok_or("worker address has no IP address")?;
    let stream = if resolved.iter().all(IpAddr::is_loopback) {
        TcpStream::connect_timeout(&SocketAddr::new(first, ENROLLMENT_PORT), ENROLLMENT_TIMEOUT)
    } else {
        let (local, peers) = tailnet_ips()?;
        let destination = resolved
            .into_iter()
            .find(|ip| local.contains(ip) || peers.contains(ip))
            .ok_or("the worker address must resolve to loopback or a Tailscale node IP on your tailnet")?;
        if local.contains(&destination) {
            let socket = SocketAddr::from((Ipv4Addr::LOCALHOST, ENROLLMENT_PORT));
            TcpStream::connect_timeout(&socket, ENROLLMENT_TIMEOUT)
        } else {
            let socket = SocketAddr::new(destination, ENROLLMENT_PORT);
            enrollment_interface::connect_peer(socket, &local, ENROLLMENT_TIMEOUT)
        }
    };
    stream.map_err(|error| format!("cannot connect to worker enrollment at {address}: {error}"))
}

fn send_request(mut stream: impl Read + Write + AsFd, frame: &[u8]) -> Result<Vec<u8>, String> {
    stream
        .write_all(frame)
        .map_err(|error| format!("cannot send request: {error}"))?;
    read_frame(&mut stream).map_err(|error| format!("cannot read response: {error}"))
}

fn verify_receipt(frame: &[u8], expected: &str) -> Result<(), String> {
    if frame == ENROLLMENT_REJECTION.as_bytes() {
        return Err(
            "the worker could not record the pending request. Contact the worker administrator."
                .into(),
        );
    }
    let receipt: EnrollmentReceipt = serde_json::from_slice(frame)
        .map_err(|error| format!("invalid enrollment receipt: {error}"))?;
    if receipt.fingerprint != expected {
        return Err("worker enrollment receipt has a different key fingerprint".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn request_and_receipt_round_trip_over_synthetic_socket() {
        let (client, mut worker) = UnixStream::pair().unwrap();
        let server = std::thread::spawn(move || {
            let frame = read_frame(&mut worker).unwrap();
            let receipt = crate::enrollment_server::record(&frame, |name, public_key| {
                assert_eq!(name, "synthetic-laptop");
                assert_eq!(public_key, format!("ssh-ed25519 {TEST_BLOB}\n"));
                Ok(access::fingerprint(TEST_BLOB))
            })
            .unwrap();
            writeln!(worker, "{receipt}").unwrap();
        });

        let request = EnrollmentRequest {
            name: "synthetic-laptop".into(),
            public_key: format!("ssh-ed25519 {TEST_BLOB}\n"),
        };
        let frame = encode_frame(&request).unwrap();
        let receipt = send_request(client, &frame).unwrap();
        verify_receipt(&receipt, &access::fingerprint(TEST_BLOB)).unwrap();
        server.join().unwrap();
    }

    const TEST_BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn host_key_query_does_not_record_an_enrollment_request() {
        let (client, mut worker) = UnixStream::pair().unwrap();
        let host_key = format!("ssh-ed25519 {TEST_BLOB}");
        let sent_key = host_key.clone();
        let server = std::thread::spawn(move || {
            let frame = read_frame(&mut worker).unwrap();
            let reply = crate::enrollment_server::respond(
                &frame,
                |_, _| panic!("a host key lookup tried to record enrollment"),
                || Ok(sent_key),
            );
            writeln!(worker, "{reply}").unwrap();
        });
        assert_eq!(fetch_host_key(client).unwrap(), host_key);
        server.join().unwrap();
    }

    #[test]
    fn host_key_reply_requires_only_a_canonical_raw_ed25519_key() {
        let valid_key = format!("ssh-ed25519 {TEST_BLOB}");
        let good = serde_json::to_vec(&json!({"host_key": valid_key})).unwrap();
        assert_eq!(parse_host_key(&good).unwrap(), valid_key);

        for key in [
            format!("ssh-ed25519  {TEST_BLOB}"),
            format!("ssh-ed25519 {TEST_BLOB}\n"),
            format!("ssh-ed25519 {TEST_BLOB} comment"),
            format!("ssh-rsa {TEST_BLOB}"),
            format!("ssh-ed25519 {}", "A".repeat(68)),
            format!("restrict ssh-ed25519 {TEST_BLOB}"),
        ] {
            let reply = serde_json::to_vec(&json!({"host_key": key})).unwrap();
            assert!(parse_host_key(&reply).is_err(), "{key}");
        }
        for invalid in [
            json!([valid_key]),
            json!({"host_key": valid_key, "extra": "value"}),
            json!({"fingerprint": "wrong operation"}),
        ] {
            let reply = serde_json::to_vec(&invalid).unwrap();
            assert!(parse_host_key(&reply).is_err(), "{invalid}");
        }
    }

    #[test]
    fn receipt_must_acknowledge_the_exact_public_key_fingerprint() {
        let expected = access::fingerprint(TEST_BLOB);
        let good = serde_json::to_vec(&EnrollmentReceipt {
            fingerprint: expected.clone(),
        })
        .unwrap();
        assert!(verify_receipt(&good, &expected).is_ok());
        assert!(verify_receipt(br#"{"fingerprint":"SHA256:other-key"}"#, &expected).is_err());
        assert!(verify_receipt(br#"{"status":"ok"}"#, &expected).is_err());
        let rejected = verify_receipt(ENROLLMENT_REJECTION.as_bytes(), &expected).unwrap_err();
        assert!(rejected.contains("worker could not record the pending request"));
    }
}
