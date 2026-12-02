use socket2::Socket;
use std::{
    env,
    io::{self, Read, Write},
    net::{Ipv6Addr, Shutdown, SocketAddr, TcpStream},
    os::fd::AsRawFd,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 16 * 1024;
const WORKER_UNAVAILABLE: &str =
    "nono CONNECT returned HTTP 502: worker unavailable, unresolved, or SSH is refusing connections";
const WORKER_TIMEOUT: &str = "nono CONNECT returned HTTP 504: worker connection timed out";

pub(crate) fn worker_connect_failed(diagnostic: &str) -> bool {
    // The proxy helper reports CONNECT failures before forwarding SSH bytes.
    diagnostic.lines().any(|line| {
        matches!(
            line.strip_prefix("voff: "),
            Some(WORKER_UNAVAILABLE | WORKER_TIMEOUT)
        )
    })
}

pub(crate) fn worker_authority(host: &str, port: &str) -> Result<String, String> {
    if port != "22" {
        return Err("nono SSH transport only supports worker port 22".into());
    }
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|address| address.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ipv6) = unbracketed.parse::<Ipv6Addr>() {
        return Ok(format!("[{ipv6}]:22"));
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    if name.len() <= 253
        && name.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().is_some_and(u8::is_ascii_alphanumeric)
                && bytes.last().is_some_and(u8::is_ascii_alphanumeric)
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
    {
        return Ok(format!("{host}:22"));
    }
    Err("nono SSH transport requires a worker hostname or literal IP address".into())
}

fn proxy_address(raw: &str) -> Result<SocketAddr, String> {
    let invalid = || "expected the nono HTTP proxy at a literal loopback address".to_owned();
    let authority = raw.strip_prefix("http://").ok_or_else(invalid)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let endpoint = match authority.split_once('@') {
        Some((credentials, endpoint)) => {
            // Nono can embed userinfo in the URL. The request uses the separate Bearer token.
            if credentials.is_empty()
                || !credentials.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:%".contains(&byte)
                })
            {
                return Err(invalid());
            }
            endpoint
        }
        None => authority,
    };
    let address: SocketAddr = endpoint.parse().map_err(|_| invalid())?;
    if !address.ip().is_loopback() || address.port() == 0 {
        return Err(invalid());
    }
    Ok(address)
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.is_empty() {
        return Err("run inside a nono session with its proxy enabled".into());
    }
    if !token
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"._~+/=-".contains(&byte))
    {
        return Err("invalid nono proxy token format".into());
    }
    Ok(())
}

fn remaining(deadline: Instant) -> Result<Duration, String> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err("nono proxy handshake timed out".into());
    }
    Ok(remaining)
}

fn wait_ready(stream: &Socket, events: libc::c_short, deadline: Instant) -> Result<(), String> {
    let mut fd = libc::pollfd {
        fd: stream.as_raw_fd(),
        events,
        revents: 0,
    };
    loop {
        let timeout = remaining(deadline)?.as_millis().max(1) as libc::c_int;
        // The stream owns the descriptor and poll has one initialized element.
        let ready = unsafe { libc::poll(&mut fd, 1, timeout) };
        if ready > 0 {
            return Ok(());
        }
        if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return Err("could not wait for the nono proxy".into());
        }
    }
}

fn retry_io(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    )
}

fn write_request(stream: &mut Socket, mut request: &[u8], deadline: Instant) -> Result<(), String> {
    while !request.is_empty() {
        wait_ready(stream, libc::POLLOUT, deadline)?;
        match stream.write(request) {
            Ok(0) => return Err("nono proxy stopped accepting the CONNECT request".into()),
            Ok(count) => request = &request[count..],
            Err(error) if retry_io(&error) => {}
            Err(_) => return Err("could not send nono CONNECT request".into()),
        }
    }
    Ok(())
}

fn check_response(headers: &[u8]) -> Result<(), String> {
    let error = || "invalid HTTP CONNECT response from nono proxy".to_owned();
    let line_end = headers
        .windows(2)
        .position(|pair| pair == b"\r\n")
        .ok_or_else(error)?;
    let status = headers[..line_end]
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| headers[..line_end].strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(error)?;
    let (code, reason) = status.split_at_checked(3).ok_or_else(error)?;
    if !code.iter().all(u8::is_ascii_digit)
        || !(reason.is_empty()
            || reason[0] == b' ' && !reason.iter().any(|byte| b"\r\n".contains(byte)))
    {
        return Err(error());
    }
    let code = u16::from(code[0] - b'0') * 100
        + u16::from(code[1] - b'0') * 10
        + u16::from(code[2] - b'0');
    if code == 200 {
        return Ok(());
    }
    let message = match code {
        403 => "destination denied. Check the nono profile grant for this worker",
        407 => "proxy authentication rejected. Use the current nono session",
        502 => return Err(WORKER_UNAVAILABLE.into()),
        504 => return Err(WORKER_TIMEOUT.into()),
        _ => "proxy rejected the connection",
    };
    Err(format!("nono CONNECT returned HTTP {code}: {message}"))
}

fn read_response(stream: &mut Socket, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut response = Vec::new();
    let mut block = [0; 4096];
    loop {
        wait_ready(stream, libc::POLLIN, deadline)?;
        let count = match stream.read(&mut block) {
            Ok(0) => return Err("nono proxy closed before completing CONNECT".into()),
            Ok(count) => count,
            Err(error) if retry_io(&error) => continue,
            Err(_) => return Err("could not read nono CONNECT response".into()),
        };
        let start = response.len().saturating_sub(3);
        response.extend_from_slice(&block[..count]);
        if let Some(offset) = response[start..]
            .windows(4)
            .position(|part| part == b"\r\n\r\n")
        {
            let end = start + offset + 4;
            if end <= MAX_HEADERS {
                check_response(&response[..end])?;
                return Ok(response.split_off(end));
            }
        }
        if response.len() >= MAX_HEADERS {
            return Err("nono CONNECT response headers exceed size limit".into());
        }
    }
}

fn handshake(
    mut stream: Socket,
    authority: &str,
    token: &str,
    deadline: Instant,
) -> Result<(Socket, Vec<u8>), String> {
    stream
        .set_nonblocking(true)
        .map_err(|_| "could not configure nono CONNECT handshake")?;
    let request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Authorization: Bearer {token}\r\n\r\n"
    );
    write_request(&mut stream, request.as_bytes(), deadline)?;
    let initial = read_response(&mut stream, deadline)?;
    stream
        .set_nonblocking(false)
        .map_err(|_| "could not configure SSH tunnel")?;
    Ok((stream, initial))
}

fn receive(stream: &mut Socket, initial: &[u8], output: &mut impl Write) -> Result<(), String> {
    let mut input = initial.chain(stream);
    let mut block = [0; 64 * 1024];
    loop {
        let count = match input.read(&mut block) {
            Ok(0) => return Ok(()),
            Ok(count) => count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("could not read SSH tunnel data".into()),
        };
        output
            .write_all(&block[..count])
            .and_then(|_| output.flush())
            .map_err(|_| "could not write SSH tunnel output")?;
    }
}

fn relay(
    mut stream: Socket,
    initial: &[u8],
    mut input: impl Read + Send + 'static,
    mut output: impl Write,
) -> Result<(), String> {
    let mut outgoing = stream
        .try_clone()
        .map_err(|_| "could not open SSH tunnel writer")?;
    let failed = Arc::new(AtomicBool::new(false));
    let sender_failed = Arc::clone(&failed);
    thread::Builder::new()
        .spawn(move || {
            let result = io::copy(&mut input, &mut outgoing)
                .and_then(|_| outgoing.shutdown(Shutdown::Write));
            if result.is_err() {
                sender_failed.store(true, Ordering::Relaxed);
                let _ = outgoing.shutdown(Shutdown::Both);
            }
        })
        .map_err(|_| "could not start SSH tunnel writer")?;

    // This helper process ends when the remote closes, even if SSH still has stdin open.
    let result = receive(&mut stream, initial, &mut output);
    let sender_failed = failed.load(Ordering::Relaxed);
    let _ = stream.shutdown(Shutdown::Both);
    if sender_failed {
        return Err("could not write SSH tunnel data".into());
    }
    result
}

fn proxy_settings() -> Result<(SocketAddr, String), String> {
    let raw_proxy = ["HTTPS_PROXY", "HTTP_PROXY"]
        .iter()
        .filter_map(env::var_os)
        .find(|value| !value.is_empty())
        .ok_or("run inside a nono session with its proxy enabled")?;
    let address = proxy_address(
        raw_proxy
            .to_str()
            .ok_or("expected the nono HTTP proxy at a literal loopback address")?,
    )?;
    let token = env::var("NONO_PROXY_TOKEN").map_err(|error| match error {
        env::VarError::NotPresent => "run inside a nono session with its proxy enabled",
        env::VarError::NotUnicode(_) => "invalid nono proxy token format",
    })?;
    validate_token(&token)?;
    Ok((address, token))
}

pub(crate) fn proxy_available() -> Result<(), String> {
    proxy_settings().map(|_| ())
}

pub(crate) fn run(host: &str, port: &str) -> Result<(), String> {
    let authority = worker_authority(host, port)?;
    let (address, token) = proxy_settings()?;
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let stream =
        TcpStream::connect_timeout(&address, remaining(deadline)?).map_err(|error| match error
            .kind()
        {
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => "nono proxy handshake timed out",
            _ => "could not connect to the nono proxy",
        })?;
    let (stream, initial) = handshake(stream.into(), &authority, &token, deadline)?;
    relay(stream, &initial, io::stdin(), io::stdout().lock())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::net::UnixStream, sync::mpsc};

    const WORKER: &str = "worker.example.test:22";
    const TOKEN: &str = "fixture-bearer-token";

    fn accept_request(mut stream: UnixStream) -> UnixStream {
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let expected = format!(
            "CONNECT {WORKER} HTTP/1.1\r\nHost: {WORKER}\r\nProxy-Authorization: Bearer {TOKEN}\r\n\r\n"
        );
        let mut request = vec![0; expected.len()];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request, expected.as_bytes());
        stream
    }

    fn establish(client: UnixStream, timeout: Duration) -> Result<(Socket, Vec<u8>), String> {
        handshake(client.into(), WORKER, TOKEN, Instant::now() + timeout)
    }

    fn reply_with(response: Vec<u8>) -> Result<(Socket, Vec<u8>), String> {
        let (client, server) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || accept_request(server).write_all(&response).unwrap());
        let result = establish(client, HANDSHAKE_TIMEOUT);
        server.join().unwrap();
        result
    }

    #[test]
    fn validates_ssh_authority_without_resolving_the_destination() {
        for (host, authority) in [
            ("worker.example.test", WORKER),
            ("worker.example.test.", "worker.example.test.:22"),
            ("192.0.2.12", "192.0.2.12:22"),
            ("2001:db8::7", "[2001:db8::7]:22"),
            ("[2001:db8::7]", "[2001:db8::7]:22"),
        ] {
            assert_eq!(worker_authority(host, "22").unwrap(), authority);
        }
        for host in [
            "",
            "worker.test\r\n",
            "worker.test ssh-arg",
            "admin@worker.test",
            "worker.test:22",
            "https://worker.test",
            "worker..test",
            "-worker.test",
            "worker-.test",
            "worker.test;echo",
            "[2001:db8::7]:22",
            "fe80::1%en0",
        ] {
            assert!(worker_authority(host, "22").is_err(), "{host:?}");
        }
        for port in ["", "2222", "022", "22\r\n"] {
            assert!(worker_authority("worker.test", port).is_err(), "{port:?}");
        }
    }

    #[test]
    fn requires_literal_loopback_and_ignores_url_userinfo() {
        assert_eq!(
            proxy_address("http://nono:fixture-url-password@127.0.0.4:24222/").unwrap(),
            "127.0.0.4:24222".parse().unwrap()
        );
        assert_eq!(
            proxy_address("http://[::1]:24222").unwrap(),
            "[::1]:24222".parse().unwrap()
        );
        for raw in [
            "https://127.0.0.1:22",
            "http://localhost:22",
            "http://192.0.2.8:22",
            "http://nono:fixture-url-password@192.0.2.8:22",
            "http://127.0.0.1",
            "http://127.0.0.1:0",
            "http://127.0.0.1:65536",
            "http://127.0.0.1:22/foo",
            "http://127.0.0.1:22/?",
            "http://127.0.0.1:22#",
            "http://192.0.2.8:22/#@127.0.0.1:22",
            "http://127.0.0.1:22\r\n",
        ] {
            let error = proxy_address(raw).unwrap_err();
            assert!(!error.contains("fixture-url-password"));
        }
        assert!(validate_token("Token._~+/=-").is_ok());
        for token in ["", "fixture-secret\r\nX-Test: injected", "secret space"] {
            let error = validate_token(token).unwrap_err();
            assert!(!error.contains("fixture-secret"));
        }
    }

    #[test]
    fn preserves_banner_and_binary_data_across_local_half_close() {
        let (client, server) = UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            let mut stream = accept_request(server);
            stream.write_all(b"HTTP/1.1 200 Connected\r\n\r").unwrap();
            stream.write_all(b"\nSSH-2.0-fixture\r\n\0\xff").unwrap();
            let mut request = Vec::new();
            stream.read_to_end(&mut request).unwrap();
            assert_eq!(request, b"\0fixture-ssh-input\xff");
            stream.write_all(b"ssh-result\xff\0").unwrap();
        });
        let (stream, initial) = establish(client, HANDSHAKE_TIMEOUT).unwrap();
        let mut output = Vec::new();
        relay(
            stream,
            &initial,
            &b"\0fixture-ssh-input\xff"[..],
            &mut output,
        )
        .unwrap();
        assert_eq!(output, b"SSH-2.0-fixture\r\n\0\xffssh-result\xff\0");
        server.join().unwrap();
    }

    #[test]
    fn remote_eof_exits_while_stdin_remains_open() {
        let (stream, initial) = reply_with(b"HTTP/1.0 200\r\n\r\nSSH banner".to_vec()).unwrap();
        let (input, still_open) = UnixStream::pair().unwrap();
        let (sender, receiver) = mpsc::channel();
        let relay_thread = thread::spawn(move || {
            let mut output = Vec::new();
            let result = relay(stream, &initial, input, &mut output);
            sender.send((result, output)).unwrap();
        });
        let result = receiver.recv_timeout(Duration::from_secs(3));
        drop(still_open);
        relay_thread.join().unwrap();
        let (status, output) = result.unwrap();
        assert_eq!(status, Ok(()));
        assert_eq!(output, b"SSH banner");
    }

    #[test]
    fn rejects_proxy_errors_and_malformed_http_without_echoing_response() {
        for (response, expected) in [
            (
                b"HTTP/1.1 403 fixture-secret\r\n\r\nfixture-body".as_slice(),
                "destination denied",
            ),
            (
                b"HTTP/1.1 407 fixture-secret\r\n\r\n",
                "authentication rejected",
            ),
            (
                b"HTTP/2.0 200 fixture-secret\r\n\r\n",
                "invalid HTTP CONNECT",
            ),
            (
                b"HTTP/1.1 200x fixture-secret\r\n\r\n",
                "invalid HTTP CONNECT",
            ),
            (
                b"HTTP/1.1 20 fixture-secret\r\n\r\n",
                "invalid HTTP CONNECT",
            ),
            (
                b"HTTP/1.1 200 fixture-secret\r\n",
                "closed before completing",
            ),
        ] {
            let error = reply_with(response.to_vec()).unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("fixture-secret") && !error.contains("fixture-body"));
        }
    }

    #[test]
    fn bounds_connect_response_headers_without_counting_ssh_data() {
        let mut reply = b"HTTP/1.1 200 OK\r\nX-Fixture: ".to_vec();
        reply.resize(MAX_HEADERS - 4, b'a');
        reply.extend_from_slice(b"\r\n\r\nSSH banner");
        assert!(reply_with(reply.clone()).is_ok());
        reply.insert(MAX_HEADERS - 4, b'a');
        assert!(reply_with(reply).unwrap_err().contains("headers exceed"));
    }

    #[test]
    fn bounds_time_waiting_for_an_incomplete_connect_response() {
        let (client, server) = UnixStream::pair().unwrap();
        let (done, close) = mpsc::channel();
        let server = thread::spawn(move || {
            let mut stream = accept_request(server);
            stream.write_all(b"HTTP/1.1 200").unwrap();
            close.recv_timeout(Duration::from_secs(3)).unwrap();
        });
        let result = establish(client, Duration::from_millis(100));
        done.send(()).unwrap();
        server.join().unwrap();
        assert_eq!(result.unwrap_err(), "nono proxy handshake timed out");
    }
}
