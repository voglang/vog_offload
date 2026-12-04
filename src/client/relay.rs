use super::{
    configured, discover_config_dir, provisioned_config, provisioned_path, ssh_command, Route,
    StorageAccess,
};
use crate::snapshot::{MAX_MANIFEST_BYTES, MAX_OUTPUT_CHUNK, MAX_TOTAL_BYTES};
use crate::WORKER_REQUEST_LIMIT;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Value};
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    fs,
    io::{self, Read, Write},
    net::Shutdown,
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::{
            fs::{FileTypeExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const REQUEST_LIMIT: usize = WORKER_REQUEST_LIMIT + 512;
const WORKER_REPLY_LIMIT: usize = MAX_MANIFEST_BYTES + 16 * 1024;
const REPLY_LIMIT: usize = WORKER_REPLY_LIMIT + 1024;
const DIAGNOSTIC_LIMIT: usize = 2048;
const CHUNK_LIMIT: usize = 64 * 1024;
const UPLOAD_LIMIT: u64 = MAX_TOTAL_BYTES + MAX_MANIFEST_BYTES as u64;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(120);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const CONCURRENCY: usize = 8;

static STOP: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request<'a> {
    host: String,
    request: std::borrow::Cow<'a, Value>,
}

#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Response {
    Reply { reply: Value },
    Failure { error: String },
}

impl From<Result<Value, String>> for Response {
    fn from(result: Result<Value, String>) -> Self {
        match result {
            Ok(reply) => Self::Reply { reply },
            Err(error) => Self::Failure { error },
        }
    }
}

fn checked_socket(path: &Path) -> Result<PathBuf, String> {
    if !path.is_absolute() || path.components().any(|part| part == Component::ParentDir) {
        return Err("relay socket must be an absolute path without '..'".into());
    }
    let name = path.file_name().ok_or("missing relay socket filename")?;
    let parent = path.parent().ok_or("missing relay socket directory")?;
    let directory = fs::symlink_metadata(parent)
        .map_err(|err| format!("inspect relay socket directory {parent:?}: {err}"))?;
    let uid = unsafe { libc::geteuid() };
    if !directory.is_dir() || directory.uid() != uid || directory.mode() & 0o7777 != 0o700 {
        return Err(format!(
            "relay socket directory {parent:?} must be owned by you and use mode 0700"
        ));
    }
    let parent = parent
        .canonicalize()
        .map_err(|err| format!("resolve relay socket directory: {err}"))?;
    StorageAccess::PairedPrivate.check(&parent, &directory)?;
    // Require ancestors that other users cannot rename. A system-owned sticky
    // directory may contain our private directory.
    for ancestor in parent.ancestors().skip(1) {
        let metadata = fs::symlink_metadata(ancestor)
            .map_err(|err| format!("inspect relay socket ancestor {ancestor:?}: {err}"))?;
        let system_sticky = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if !metadata.is_dir()
            || (metadata.uid() != 0 && metadata.uid() != uid)
            || (metadata.mode() & 0o022 != 0 && !system_sticky)
        {
            return Err(format!("unsafe relay socket ancestor {ancestor:?}"));
        }
    }
    Ok(parent.join(name))
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut credentials = std::mem::MaybeUninit::<libc::ucred>::uninit();
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // On success SO_PEERCRED returns a ucred filled by the kernel.
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            credentials.as_mut_ptr().cast(),
            &mut length,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() {
        return Err(io::Error::other("invalid relay peer credentials"));
    }
    Ok(unsafe { credentials.assume_init() }.uid)
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(stream: &UnixStream) -> io::Result<libc::uid_t> {
    let mut uid = 0;
    let mut gid = 0;
    if unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(uid)
}

fn require_owner_peer(stream: &UnixStream) -> Result<(), String> {
    let peer = peer_uid(stream).map_err(|err| format!("inspect relay peer credentials: {err}"))?;
    if peer != unsafe { libc::geteuid() } {
        return Err("relay peer must run as the socket owner's user".into());
    }
    Ok(())
}

fn wait_ready(fd: libc::c_int, events: libc::c_short, deadline: Instant) -> io::Result<()> {
    let mut descriptor = libc::pollfd {
        fd,
        events,
        revents: 0,
    };
    loop {
        if STOP.load(Ordering::Relaxed) {
            return Err(io::Error::other("submitter relay stopped"));
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "submitter relay deadline elapsed",
            ));
        }
        let timeout = remaining.min(POLL_INTERVAL).as_millis().max(1) as libc::c_int;
        match unsafe { libc::poll(&mut descriptor, 1, timeout) } {
            result if result > 0 => return Ok(()),
            result if result < 0 => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
            _ => {}
        }
    }
}

struct Timed<T> {
    inner: T,
    deadline: Instant,
}

impl<T: AsRawFd> Timed<T> {
    fn new(inner: T, deadline: Instant) -> io::Result<Self> {
        let fd = inner.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { inner, deadline })
    }

    fn try_io<U>(
        &mut self,
        events: libc::c_short,
        mut op: impl FnMut(&mut T) -> io::Result<U>,
    ) -> io::Result<U> {
        loop {
            wait_ready(self.inner.as_raw_fd(), events, self.deadline)?;
            match op(&mut self.inner) {
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                result => return result,
            }
        }
    }
}

impl<T: AsRawFd + Read> Read for Timed<T> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.try_io(libc::POLLIN, |inner| inner.read(bytes))
    }
}

impl<T: AsRawFd + Write> Write for Timed<T> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        self.try_io(libc::POLLOUT, |inner| inner.write(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn read_length(input: &mut impl Read) -> io::Result<usize> {
    let mut length = [0; 4];
    input.read_exact(&mut length)?;
    Ok(u32::from_be_bytes(length) as usize)
}

fn write_frame(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    output.write_all(&(bytes.len() as u32).to_be_bytes())?;
    output.write_all(bytes)
}

fn read_json<T: DeserializeOwned>(input: &mut impl Read, limit: usize) -> Result<T, String> {
    let length = read_length(input).map_err(|err| format!("read relay frame length: {err}"))?;
    if length == 0 || length > limit {
        return Err(format!(
            "relay frame must contain between 1 and {limit} bytes"
        ));
    }
    let mut bytes = vec![0; length];
    input
        .read_exact(&mut bytes)
        .map_err(|err| format!("read relay frame: {err}"))?;
    serde_json::from_slice(&bytes).map_err(|err| format!("invalid relay JSON: {err}"))
}

fn write_json(output: &mut impl Write, value: &impl Serialize, limit: usize) -> Result<(), String> {
    let bytes = serde_json::to_vec(value).map_err(|err| format!("encode relay JSON: {err}"))?;
    if bytes.len() > limit {
        return Err(format!("relay frame exceeds {limit} bytes"));
    }
    write_frame(output, &bytes).map_err(|err| format!("write relay frame: {err}"))
}

fn require_eof(stream: &mut impl Read) -> io::Result<()> {
    if stream.read(&mut [0])? == 0 {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unexpected bytes after relay request",
        ))
    }
}

fn request_fields(request: &Value) -> Result<&str, String> {
    if request["v"].as_u64() != Some(1) {
        return Err("unsupported relay request version".into());
    }
    let op = request["op"]
        .as_str()
        .ok_or("missing relay request operation")?;
    let fields: &[&str] = match op {
        "relay-info" | "check" | "list" => &[],
        "watch" => &["after"],
        "status"
        | "logs"
        | "cancel"
        | "discard-snapshot"
        | "discard-failed-snapshot"
        | "discard-incomplete-snapshot"
        | "collect-snapshot"
        | "collect" => &["id"],
        "stage" => &["id", "topic", "reason", "requested_by", "input"],
        "stage-snapshot" => &[
            "id",
            "topic",
            "reason",
            "requested_by",
            "manifest_bytes",
            "manifest_sha256",
        ],
        "launch" => &["id", "token", "target"],
        "exec-snapshot" => &[
            "id",
            "mode",
            "provider",
            "argv",
            "outputs",
            "profile",
            crate::proof_room_dispatch::FIELD,
            crate::proof_room_dispatch::DEADLINE_CONTRACT,
            crate::proof_room_dispatch::PROVER_TIMEOUT,
            crate::job_deadline::FIELD,
            crate::job_timing::FIELD,
        ],
        "inspect-output" | "inspect-diagnostic-output" => &["id", "path"],
        "read-output" | "read-output-file" | "read-diagnostic-output-file" => {
            &["id", "path", "offset", "limit"]
        }
        "clean-snapshot" | "verify-collection" => &["id", "manifest_sha256"],
        "clean" => &["id", "digest"],
        "release" => &["id", "primary"],
        _ => return Err("operation is not allowed through the submitter relay".into()),
    };
    let object = request.as_object().ok_or("invalid relay request object")?;
    if let Some(field) = object
        .keys()
        .find(|field| !matches!(field.as_str(), "v" | "op") && !fields.contains(&field.as_str()))
    {
        return Err(format!(
            "unexpected field {field:?} in submitter relay request"
        ));
    }
    if op == "exec-snapshot" {
        crate::proof_room_dispatch::ProofRoom::parse(request)?;
        crate::job_deadline::parse(request)?;
        crate::proof_room_dispatch::prover_timeout(request)?;
        crate::job_timing::requested(request)?;
    }
    Ok(op)
}

struct Upload<'a> {
    stream: &'a mut Timed<UnixStream>,
    sent: u64,
    peer_closed: bool,
}

impl Write for Upload<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let length = bytes.len().min(CHUNK_LIMIT);
        let sent = self.sent + length as u64;
        if sent > UPLOAD_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "relay upload exceeds snapshot size limit",
            ));
        }
        if let Err(error) = write_frame(self.stream, &bytes[..length]) {
            self.peer_closed = matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            );
            return Err(error);
        }
        self.sent = sent;
        Ok(length)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn connect(path: &Path, deadline: Instant) -> Result<Timed<UnixStream>, String> {
    // The client may have access to just the literal socket. Authenticate the
    // process at the other end without inspecting any paths.
    let connect = || -> io::Result<UnixStream> {
        let address = SockAddr::unix(path)?;
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.set_nonblocking(true)?;
        match socket.connect(&address) {
            Ok(()) => {}
            Err(error) if error.raw_os_error() == Some(libc::EINPROGRESS) => {
                wait_ready(socket.as_raw_fd(), libc::POLLOUT, deadline)?;
                if let Some(error) = socket.take_error()? {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        }
        Ok(UnixStream::from(OwnedFd::from(socket)))
    };
    let stream = connect().map_err(|err| format!("connect to relay socket {path:?}: {err}"))?;
    require_owner_peer(&stream)?;
    Timed::new(stream, deadline).map_err(|err| format!("configure relay socket: {err}"))
}

fn client_exchange(
    socket: &Path,
    host: &str,
    request: &Value,
    upload: Option<impl FnOnce(&mut dyn Write) -> Result<(), String>>,
) -> Result<Value, String> {
    let stream = connect(socket, Instant::now() + HANDSHAKE_TIMEOUT)?;
    exchange_stream(stream, host, request, upload)
}

fn exchange_stream(
    mut stream: Timed<UnixStream>,
    host: &str,
    request: &Value,
    upload: Option<impl FnOnce(&mut dyn Write) -> Result<(), String>>,
) -> Result<Value, String> {
    write_json(
        &mut stream,
        &Request {
            host: host.into(),
            request: std::borrow::Cow::Borrowed(request),
        },
        REQUEST_LIMIT,
    )?;
    let mut upload_error = None;
    if let Some(send) = upload {
        stream.deadline = Instant::now() + UPLOAD_TIMEOUT + HANDSHAKE_TIMEOUT + REPLY_TIMEOUT;
        let mut output = Upload {
            stream: &mut stream,
            sent: 0,
            peer_closed: false,
        };
        if let Err(error) = send(&mut output) {
            if !output.peer_closed {
                return Err(error);
            }
            upload_error = Some(error);
        } else if let Err(error) = write_frame(&mut stream, &[]) {
            if !matches!(
                error.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) {
                return Err(format!("finish relay upload: {error}"));
            }
            upload_error = Some(format!("finish relay upload: {error}"));
        }
    } else {
        stream.deadline = Instant::now() + CONTROL_TIMEOUT + HANDSHAKE_TIMEOUT + REPLY_TIMEOUT;
    }
    let _ = stream.inner.shutdown(Shutdown::Write);
    match read_json(&mut stream, REPLY_LIMIT)? {
        Response::Reply { reply } if upload_error.is_none() || reply["ok"] == false => Ok(reply),
        Response::Reply { .. } => Err(upload_error.expect("upload failed")),
        Response::Failure { error } => Err(error),
    }
}

pub(super) fn request(socket: &Path, host: &str, request: &Value) -> Result<Value, String> {
    client_exchange(
        socket,
        host,
        request,
        None::<fn(&mut dyn Write) -> Result<(), String>>,
    )
}

pub(super) fn upload(
    socket: &Path,
    host: &str,
    header: &Value,
    send: impl FnOnce(&mut dyn Write) -> Result<(), String>,
) -> Result<Value, String> {
    client_exchange(socket, host, header, Some(send))
}

fn forward(
    input: &mut impl Read,
    output: &mut impl Write,
    header: &[u8],
    upload: bool,
) -> io::Result<()> {
    output.write_all(header)?;
    output.write_all(b"\n")?;
    if !upload {
        return Ok(());
    }
    let mut total = 0u64;
    // Keep the last byte from the worker until the sender commits the upload.
    // An interrupted SSH stream can deliver EOF at the worker after disconnect.
    let mut buffer = vec![0; CHUNK_LIMIT + 1];
    let mut deferred = 0;
    loop {
        let length = read_length(input)?;
        total += length as u64;
        if length > CHUNK_LIMIT || total > UPLOAD_LIMIT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid relay upload chunk length",
            ));
        }
        if length == 0 {
            require_eof(input)?;
            return output.write_all(&buffer[..deferred]);
        }
        let used = deferred + length;
        input.read_exact(&mut buffer[deferred..used])?;
        output.write_all(&buffer[..used - 1])?;
        buffer[0] = buffer[used - 1];
        deferred = 1;
    }
}

fn read_output(mut input: impl Read, limit: usize, drain: bool) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    if drain && bytes.len() > limit {
        io::copy(&mut input, &mut io::sink())?;
    }
    Ok(bytes)
}

fn ssh_reply(
    child: &mut Child,
    stream: &mut Timed<UnixStream>,
    header: &[u8],
    upload: bool,
    reply_limit: usize,
) -> Result<Value, String> {
    let deadline = stream.deadline;
    let mut source = stream
        .inner
        .try_clone()
        .and_then(|stream| Timed::new(stream, deadline))
        .map_err(|err| format!("configure relay upload source: {err}"))?;
    let mut stdin = Timed::new(child.stdin.take().expect("piped SSH stdin"), deadline)
        .map_err(|err| format!("configure SSH input: {err}"))?;
    let stdout = Timed::new(child.stdout.take().expect("piped SSH stdout"), deadline)
        .map_err(|err| format!("configure SSH reply pipe: {err}"))?;
    let stderr = Timed::new(child.stderr.take().expect("piped SSH stderr"), deadline)
        .map_err(|err| format!("configure SSH diagnostic pipe: {err}"))?;
    let (status, written, stdout, stderr) = thread::scope(|scope| {
        let stdout = scope.spawn(move || read_output(stdout, reply_limit, false));
        let stderr = scope.spawn(move || read_output(stderr, DIAGNOSTIC_LIMIT, true));
        let mut sender = Some(scope.spawn(move || {
            // Hold SSH stdin open after a source error. Sending EOF then could
            // publish a snapshot whose sender detected an integrity failure.
            forward(&mut source, &mut stdin, header, upload).map_err(|err| (stdin, err))
        }));
        let mut written = None;
        let status = loop {
            if sender.as_ref().is_some_and(|sender| sender.is_finished()) {
                let result = sender
                    .take()
                    .expect("SSH sender")
                    .join()
                    .expect("SSH writer thread");
                if let Err((stdin, err)) = result {
                    if err.kind() != io::ErrorKind::BrokenPipe {
                        let _ = child.kill();
                    }
                    drop(stdin);
                    written = Some(err);
                }
            }
            match child.try_wait() {
                Ok(None) => {}
                Ok(Some(status)) => break Ok(status),
                Err(error) => break Err(error),
            }
            if STOP.load(Ordering::Relaxed) || Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                break Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "submitter relay deadline elapsed or service stopped",
                ));
            }
            thread::sleep(POLL_INTERVAL);
        };
        // An early worker rejection can arrive while the client is uploading.
        // Release the sender so we can return the rejection immediately.
        if upload {
            let _ = stream.inner.shutdown(Shutdown::Read);
        }
        if let Some(sender) = sender {
            if let Err((_, err)) = sender.join().expect("SSH writer thread") {
                written = Some(err);
            }
        }
        (
            status,
            written,
            stdout.join().expect("SSH reply reader"),
            stderr.join().expect("SSH diagnostic reader"),
        )
    });
    let status = status.map_err(|err| format!("wait for relay SSH: {err}"))?;
    let stdout = stdout.map_err(|err| format!("read relay SSH reply: {err}"))?;
    if stdout.len() > reply_limit {
        return Err(format!("relay SSH reply exceeds {reply_limit} bytes"));
    }
    let response = serde_json::from_slice::<Value>(&stdout);
    if response
        .as_ref()
        .is_ok_and(|reply| reply["v"] == 1 && reply["ok"] == false && reply["error"].is_string())
    {
        return response.map_err(|err| format!("invalid relay SSH reply: {err}"));
    }
    if let Some(error) = written {
        return Err(format!("send relay request to SSH: {error}"));
    }
    if !status.success() {
        let stderr = stderr.map_err(|err| format!("read relay SSH diagnostics: {err}"))?;
        let stderr: String = String::from_utf8_lossy(&stderr).chars().take(500).collect();
        return Err(format!(
            "relay SSH transport failed ({status}): {:?}",
            stderr.trim()
        ));
    }
    response.map_err(|err| format!("invalid relay SSH reply: {err}"))
}

fn handle_request(
    stream: &mut Timed<UnixStream>,
    host: &str,
    route: &Route,
    command: impl FnOnce(&Route) -> Command,
) -> Result<Value, String> {
    let envelope: Request<'_> = read_json(stream, REQUEST_LIMIT)?;
    if envelope.host != host {
        return Err(format!(
            "relay host mismatch: serves {host:?}, received {:?}",
            envelope.host
        ));
    }
    let request = &envelope.request;
    let op = request_fields(request)?;
    let upload = op == "stage-snapshot";
    if !upload {
        require_eof(stream).map_err(|err| format!("finish relay request: {err}"))?;
    }
    if op == "relay-info" {
        return Ok(
            json!({"v":1,"ok":true,"result":{"host":host,"worker":route.worker,"account":route.account}}),
        );
    }
    let header =
        serde_json::to_vec(request).map_err(|err| format!("encode worker request: {err}"))?;
    if header.len() >= WORKER_REQUEST_LIMIT {
        return Err(format!(
            "relay worker request exceeds {WORKER_REQUEST_LIMIT} bytes"
        ));
    }
    stream.deadline = Instant::now()
        + if upload {
            UPLOAD_TIMEOUT
        } else {
            CONTROL_TIMEOUT
        };
    let mut child = command(route)
        .spawn()
        .map_err(|err| format!("start relay SSH: {err}"))?;
    let limit = match op {
        "inspect-output" | "inspect-diagnostic-output" => super::execution::VIEW_LIMIT,
        "read-output" | "read-output-file" | "read-diagnostic-output-file" => {
            MAX_OUTPUT_CHUNK * 2 + super::execution::VIEW_LIMIT
        }
        _ => WORKER_REPLY_LIMIT,
    };
    let reply = ssh_reply(&mut child, stream, &header, upload, limit);
    if reply.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    reply
}

fn handle_peer(
    stream: UnixStream,
    host: &str,
    route: &Route,
    command: impl FnOnce(&Route) -> Command,
) {
    let Ok(mut stream) = Timed::new(stream, Instant::now() + HANDSHAKE_TIMEOUT) else {
        return;
    };
    let response = handle_request(&mut stream, host, route, command);
    stream.deadline = Instant::now() + REPLY_TIMEOUT;
    let _ = write_json(&mut stream, &Response::from(response), REPLY_LIMIT);
}

struct SocketFile {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|file| {
            file.file_type().is_socket() && file.dev() == self.dev && file.ino() == self.ino
        }) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

extern "C" fn stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

fn install_stop_handler() -> io::Result<()> {
    for signal in [libc::SIGINT, libc::SIGTERM] {
        // The handler only sets a lock-free flag checked by the foreground relay.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = stop as *const () as libc::sighandler_t;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0
            || unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

pub(crate) fn serve(host: &str, socket: &Path) -> Result<(), String> {
    if unsafe { libc::geteuid() } == 0 {
        return Err("run the submitter relay as the user who paired the worker".into());
    }
    let (name, path) = provisioned_config(&discover_config_dir()?, Some(host))?;
    let paired = configured(&path, Some(&name))?;
    let ssh_config = path.with_file_name("ssh_config");
    if paired.route.ssh_config.as_deref() != Some(ssh_config.as_path())
        || !provisioned_path(&ssh_config, false)?
    {
        return Err(format!(
            "relay requires the paired SSH configuration at {ssh_config:?}"
        ));
    }
    let socket = checked_socket(socket)?;
    install_stop_handler().map_err(|err| format!("install relay signal handler: {err}"))?;
    let listener = UnixListener::bind(&socket)
        .map_err(|err| format!("bind relay socket {socket:?}: {err}"))?;
    let created =
        fs::symlink_metadata(&socket).map_err(|err| format!("inspect new relay socket: {err}"))?;
    let _socket_file = SocketFile {
        path: socket.clone(),
        dev: created.dev(),
        ino: created.ino(),
    };
    fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
        .map_err(|err| format!("restrict relay socket {socket:?}: {err}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|err| format!("configure relay listener: {err}"))?;
    let settings = Arc::new((paired.host, paired.route));
    eprintln!(
        "Submitter relay for {} listening at {}",
        settings.0,
        socket.display()
    );
    let mut peers: Vec<JoinHandle<()>> = Vec::new();
    let outcome = loop {
        if STOP.load(Ordering::Relaxed) {
            break Ok(());
        }
        match listener.accept() {
            Ok((stream, _)) => {
                peers.retain(|peer| !peer.is_finished());
                if require_owner_peer(&stream).is_err() {
                    continue;
                }
                if peers.len() == CONCURRENCY {
                    if let Ok(mut stream) = Timed::new(stream, Instant::now() + POLL_INTERVAL) {
                        let _ = write_json(
                            &mut stream,
                            &Response::Failure {
                                error: "submitter relay is busy".into(),
                            },
                            REPLY_LIMIT,
                        );
                    }
                    continue;
                }
                let settings = settings.clone();
                match thread::Builder::new()
                    .spawn(move || handle_peer(stream, &settings.0, &settings.1, ssh_command))
                {
                    Ok(peer) => peers.push(peer),
                    Err(err) => break Err(format!("start relay request handler: {err}")),
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => thread::sleep(POLL_INTERVAL),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => break Err(format!("accept relay request: {error}")),
        }
    };
    STOP.store(true, Ordering::Relaxed);
    for peer in peers {
        let _ = peer.join();
    }
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        client::tests::{fixture_worker_binary, Temp},
        snapshot::{prepare, write_files},
    };
    use std::process::Stdio;

    const HOST: &str = "lab";
    const ID: &str = "0123456789abcdef0123456789abcdef";
    const ABORTED: &str = "00000000000000000000000000000000";
    type SendBody = fn(&mut dyn Write) -> Result<(), String>;

    fn fixture_route(account: &str) -> Route {
        Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "relay-fixture".into(),
            account: account.into(),
            relay: None,
            nono: None,
        }
    }

    fn piped(mut command: Command) -> Command {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }

    fn exchange(
        host: &str,
        request: &Value,
        upload: Option<impl FnOnce(&mut dyn Write) -> Result<(), String>>,
        route: &Route,
        command: impl FnOnce(&Route) -> Command + Send,
    ) -> Result<Value, String> {
        let (client, server) = UnixStream::pair().unwrap();
        require_owner_peer(&client).unwrap();
        require_owner_peer(&server).unwrap();
        let client = Timed::new(client, Instant::now() + HANDSHAKE_TIMEOUT).unwrap();
        thread::scope(|scope| {
            scope.spawn(move || handle_peer(server, HOST, route, command));
            exchange_stream(client, host, request, upload)
        })
    }

    #[test]
    fn relay_routes_only_allowlisted_requests_for_its_configured_host() {
        let route = fixture_route("owner");
        let command = |_: &Route| -> Command { panic!("metadata or denied request ran SSH") };
        let reply = exchange(
            HOST,
            &json!({"v":1,"op":"relay-info"}),
            None::<SendBody>,
            &route,
            command,
        )
        .unwrap();
        assert_eq!(
            reply["result"],
            json!({"host":HOST,"worker":route.worker,"account":route.account})
        );
        let job = "11112222333344445555666677778888";
        assert_eq!(
            request_fields(&json!({"v":1,"op":"cancel","id":job})).unwrap(),
            "cancel"
        );
        assert_eq!(
            request_fields(&json!({"v":1,"op":"discard-failed-snapshot","id":job})).unwrap(),
            "discard-failed-snapshot"
        );
        assert_eq!(
            request_fields(&json!({"v":1,"op":"discard-incomplete-snapshot","id":job})).unwrap(),
            "discard-incomplete-snapshot"
        );
        for (host, request, diagnostic) in [
            ("other", json!({"v":1,"op":"check"}), "host mismatch"),
            (HOST, json!({"v":2,"op":"check"}), "version"),
            (HOST, json!({"v":1,"op":"enroll"}), "not allowed"),
            (
                HOST,
                json!({"v":1,"op":"check","ssh_config":"/tmp/client/path"}),
                "ssh_config",
            ),
            (
                HOST,
                json!({"v":1,"op":"exec-snapshot","command":"/bin/true"}),
                "command",
            ),
            (HOST, json!({"v":1,"op":"cancel","id":job,"pid":123}), "pid"),
            (
                HOST,
                json!({"v":1,"op":"discard-snapshot","id":job,"failed":true}),
                "failed",
            ),
            (
                HOST,
                json!({"v":1,"op":"discard-incomplete-snapshot","id":job,"incomplete_absent":["result"]}),
                "incomplete_absent",
            ),
        ] {
            assert!(exchange(host, &request, None::<SendBody>, &route, command)
                .unwrap_err()
                .contains(diagnostic));
        }
        let oversized = (REQUEST_LIMIT as u32 + 1).to_be_bytes();
        assert!(read_json::<Value>(&mut oversized.as_slice(), REQUEST_LIMIT)
            .unwrap_err()
            .contains("relay frame"));
    }

    #[test]
    fn relay_admits_only_the_fixed_claude_proof_room_request() {
        let mut request = json!({
            "v":1,"op":"exec-snapshot","id":"11112222333344445555666677778888",
            "mode":"llm","provider":"claude","argv":["__proof-room"],
            "outputs":["room/result.json", "harness/events.jsonl"],"profile":"{}",
        });
        for selection in [json!(true), json!("qualification")] {
            request["proof_room"] = selection;
            assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
        }
        let mut qualification_report = request.clone();
        qualification_report["outputs"] = json!(["harness/qualification.json"]);
        assert_eq!(
            request_fields(&qualification_report).unwrap(),
            "exec-snapshot"
        );
        qualification_report["proof_room"] = json!(true);
        assert!(request_fields(&qualification_report).is_err());
        request["submitter_deadline"] = json!(true);
        request["timeout_seconds"] = json!(30);
        assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
        for (field, invalid_value) in [
            ("proof_room", json!(false)),
            ("proof_room", json!(null)),
            ("proof_room", json!("true")),
            ("argv", json!(["__proof-room", "/bin/sh"])),
            ("provider", json!("glm")),
            ("mode", json!("standard")),
            ("outputs", json!([])),
            ("outputs", json!(["harness/private"])),
            ("submitter_deadline", json!(false)),
            ("submitter_deadline", json!("true")),
        ] {
            let mut invalid = request.clone();
            invalid[field] = invalid_value;
            assert!(request_fields(&invalid).is_err(), "{invalid}");
        }
        request.as_object_mut().unwrap().remove("proof_room");
        assert!(request_fields(&request).is_err());
    }

    #[test]
    fn relay_forwards_only_retrieval_request_fields() {
        for (inspect, read) in [
            ("inspect-output", "read-output-file"),
            ("inspect-diagnostic-output", "read-diagnostic-output-file"),
        ] {
            let mut request = json!({"v":1,"op":inspect,"id":"fixture","path":"one/output"});
            assert_eq!(request_fields(&request).unwrap(), inspect);
            request["offset"] = json!(0);
            assert!(request_fields(&request).unwrap_err().contains("offset"));
            request["op"] = json!(read);
            request["limit"] = json!(MAX_OUTPUT_CHUNK);
            assert_eq!(request_fields(&request).unwrap(), read);
            request["manifest_sha256"] = json!("a".repeat(64));
            assert!(request_fields(&request)
                .unwrap_err()
                .contains("manifest_sha256"));
        }
    }

    #[test]
    fn relay_forwards_collection_confirmation_without_local_paths() {
        let mut request = json!({
            "v":1,"op":"verify-collection","id":"a".repeat(32),"manifest_sha256":"b".repeat(64),
        });
        assert_eq!(request_fields(&request).unwrap(), "verify-collection");
        request["destination"] = json!("/private/download");
        assert!(request_fields(&request)
            .unwrap_err()
            .contains("destination"));
    }

    #[test]
    fn relay_forwards_timing_sensitive_only_as_an_execution_option() {
        let standard = json!({
            "v":1,"op":"exec-snapshot","id":"a".repeat(32),"mode":"standard",
            "argv":["/bin/true"],"outputs":[],"profile":"{}",
        });
        let mut llm = standard.clone();
        llm["mode"] = json!("llm");
        llm["provider"] = json!("claude");
        for mut request in [standard, llm] {
            assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
            for marker in [true, false] {
                request["timing_sensitive"] = json!(marker);
                assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
            }
            for invalid in [Value::Null, json!("true"), json!(1)] {
                request["timing_sensitive"] = invalid;
                assert!(request_fields(&request)
                    .unwrap_err()
                    .contains("must be a boolean"));
            }
            request["timing_sensitive"] = json!(true);
            request["timing"] = json!({"other_executions_at_start":0});
            assert!(request_fields(&request)
                .unwrap_err()
                .contains("unexpected field \"timing\""));
        }
        let status = json!({"v":1,"op":"status","id":"a".repeat(32),"timing_sensitive":true});
        assert!(request_fields(&status)
            .unwrap_err()
            .contains("unexpected field \"timing_sensitive\""));
    }

    #[test]
    fn relay_forwards_only_positive_integer_job_timeouts() {
        let mut request = json!({"v":1,"op":"exec-snapshot"});
        assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
        request["timeout_seconds"] = json!(u64::MAX);
        assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
        for invalid in [
            Value::Null,
            json!(0),
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(true),
        ] {
            request["timeout_seconds"] = invalid;
            assert!(request_fields(&request)
                .unwrap_err()
                .contains("timeout_seconds"));
        }
        request["op"] = json!("status");
        request["timeout_seconds"] = json!(30);
        assert!(request_fields(&request)
            .unwrap_err()
            .contains("unexpected field"));
    }

    #[test]
    fn relay_forwards_only_positive_prover_timeouts_on_measured_proof_rooms() {
        let mut request = json!({
            "v":1,"op":"exec-snapshot","mode":"llm","provider":"claude",
            "proof_room":true,"argv":["__proof-room"],"outputs":["room/result.json"],
        });
        for invalid in [
            Value::Null,
            json!(0),
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(true),
        ] {
            request["prover_timeout_seconds"] = invalid;
            assert!(request_fields(&request)
                .unwrap_err()
                .contains("prover_timeout_seconds"));
        }
        request["prover_timeout_seconds"] = json!(u64::MAX);
        assert_eq!(request_fields(&request).unwrap(), "exec-snapshot");
        request["timeout_seconds"] = json!(30);
        assert!(request_fields(&request)
            .unwrap_err()
            .contains("finite --timeout-seconds"));
        request.as_object_mut().unwrap().remove("timeout_seconds");
        request["proof_room"] = json!("qualification");
        assert!(request_fields(&request)
            .unwrap_err()
            .contains("measured Claude --proof-room"));
        request.as_object_mut().unwrap().remove("proof_room");
        request["argv"] = json!(["/bin/true"]);
        assert!(request_fields(&request)
            .unwrap_err()
            .contains("measured Claude --proof-room"));
    }

    #[test]
    fn relay_snapshot_requires_a_complete_committed_binary_stream() {
        let fixture = Temp::new();
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        assert!(account.status.success());
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        let route = fixture_route(account);
        let state = fixture.0.join("worker-state");
        let config = fixture.0.join("worker.json");
        fs::write(&config, json!({
            "state_dir":state, "worker":route.worker, "submitter":"same-user", "account":account,
            "launcher":"/usr/bin/true"
        }).to_string()).unwrap();
        let binary = fixture_worker_binary();
        let command = |_: &Route| {
            let mut command = Command::new(&binary);
            command
                .arg("worker")
                .arg(&config)
                .env_remove("SSH_USER_AUTH");
            piped(command)
        };
        let source = fixture.0.join("source");
        fs::create_dir(&source).unwrap();
        let bytes = vec![0xff; 3 * CHUNK_LIMIT + 9];
        fs::write(source.join("binary"), &bytes).unwrap();
        let (manifest, encoded) = prepare(&source).unwrap();
        let digest = crate::digest(&encoded).unwrap();
        let header = |id| {
            json!({
                "v":1,"op":"stage-snapshot","id":id,"topic":"fixture","reason":"streaming",
                "requested_by":"test", "manifest_bytes":encoded.len(),"manifest_sha256":digest
            })
        };
        let body = |mut output: &mut dyn Write| {
            output.write_all(&encoded).map_err(|err| err.to_string())?;
            write_files(&source, &manifest, &mut output)
        };
        let aborted = exchange(
            HOST,
            &header(ABORTED),
            Some(|output: &mut dyn Write| {
                body(output)?;
                Err("client source changed after sending all bytes".into())
            }),
            &route,
            command,
        );
        assert_eq!(
            aborted.unwrap_err(),
            "client source changed after sending all bytes"
        );
        assert!(!state
            .join("control")
            .join(ABORTED)
            .join("receipt.json")
            .exists());
        let reply = exchange(HOST, &header(ID), Some(body), &route, command).unwrap();
        assert_eq!(reply["result"]["state"], "staged", "{reply}");
        assert_eq!(reply["result"]["manifest_sha256"], digest);
        let status = exchange(
            HOST,
            &json!({"v":1,"op":"status","id":ID}),
            None::<SendBody>,
            &route,
            command,
        )
        .unwrap();
        assert_eq!(status["result"]["snapshot_bytes"], bytes.len());
    }

    #[test]
    fn relay_withholds_the_last_body_byte_until_a_valid_commit() {
        let mut frames = Vec::new();
        write_frame(&mut frames, b"ab").unwrap();
        write_frame(&mut frames, b"xyz").unwrap();
        let mut worker = Vec::new();
        assert!(forward(&mut frames.as_slice(), &mut worker, b"header", true).is_err());
        assert_eq!(worker, b"header\nabxy");
        write_frame(&mut frames, b"").unwrap();
        worker.clear();
        forward(&mut frames.as_slice(), &mut worker, b"header", true).unwrap();
        assert_eq!(worker, b"header\nabxyz");
        frames.push(1);
        worker.clear();
        assert!(forward(&mut frames.as_slice(), &mut worker, b"header", true).is_err());
        assert_eq!(worker, b"header\nabxy");
    }

    #[test]
    fn relay_preserves_early_worker_rejection_during_an_upload() {
        let route = fixture_route("owner");
        let command = |_: &Route| {
            let mut command = Command::new("/bin/sh");
            command.args([
                "-c",
                "printf '%s\\n' '{\"v\":1,\"ok\":false,\"error\":\"synthetic refusal\"}'; exit 1",
            ]);
            piped(command)
        };
        let reply = exchange(
            HOST,
            &json!({"v":1,"op":"stage-snapshot"}),
            Some(|output: &mut dyn Write| {
                output
                    .write_all(&vec![0; 16 * CHUNK_LIMIT])
                    .map_err(|err| err.to_string())
            }),
            &route,
            command,
        )
        .unwrap();
        assert_eq!(reply["error"], "synthetic refusal");
    }

    #[test]
    fn relay_timed_io_stops_an_incomplete_request_at_the_deadline() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let mut server = Timed::new(server, Instant::now() + Duration::from_millis(30)).unwrap();
        client.write_all(&[0, 0]).unwrap();
        let error = read_length(&mut server).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
