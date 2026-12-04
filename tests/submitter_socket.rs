use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, Permissions};
use std::io::{self, Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc,
};
use std::thread;
use std::time::{Duration, Instant};

const HOST: &str = "lab";
const JOB: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const WORKER: &str = "synthetic-worker";
const SUBMITTER: &str = "synthetic-submitter";

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        // Keep the socket path within macOS's sockaddr_un limit.
        let base = Path::new("/tmp").canonicalize().unwrap();
        loop {
            let next = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("voff-socket-{}-{next}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("create socket fixture: {error}"),
            }
        }
    }

    fn write(&self, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn binary() -> Command {
    Command::new(env!("CARGO_BIN_EXE_voff"))
}

fn client(fixture: &Fixture, socket: &Path, command: &str) -> Command {
    let mut client = binary();
    client
        .arg(command)
        .env("VOFF_SUBMITTER_SOCKET", socket)
        .env("XDG_CONFIG_HOME", fixture.0.join("empty-client-config"))
        .env("XDG_STATE_HOME", fixture.0.join("client-state"))
        .env("XDG_DATA_HOME", fixture.0.join("client-artifacts"));
    client
}

fn account() -> String {
    let output = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn read_frame(input: &mut impl Read) -> Value {
    let mut prefix = [0; 4];
    input.read_exact(&mut prefix).unwrap();
    let length = u32::from_be_bytes(prefix) as usize;
    assert!((1..=512 * 1024).contains(&length));
    let mut data = vec![0; length];
    input.read_exact(&mut data).unwrap();
    serde_json::from_slice(&data).unwrap()
}

fn write_frame(output: &mut impl Write, value: &Value) {
    let encoded = serde_json::to_vec(value).unwrap();
    output
        .write_all(&u32::try_from(encoded.len()).unwrap().to_be_bytes())
        .unwrap();
    output.write_all(&encoded).unwrap();
}

fn bind_or_skip(path: &Path) -> Option<UnixListener> {
    match UnixListener::bind(path) {
        Ok(listener) => Some(listener),
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
            eprintln!("socket integration unavailable: cannot bind a private Unix socket: {error}");
            None
        }
        Err(error) => panic!("bind synthetic Unix socket: {error}"),
    }
}

fn reject(output: Output, diagnostic: &str) {
    assert!(!output.status.success(), "{output:?}");
    assert!(
        String::from_utf8_lossy(&output.stderr).contains(diagnostic),
        "{output:?}"
    );
}

#[test]
fn socket_selection_does_not_fall_back_to_client_pairing() {
    let fixture = Fixture::new();
    let absent = fixture.0.join("absent.sock");
    reject(
        client(&fixture, &absent, "status").output().unwrap(),
        "--host",
    );
    reject(
        client(&fixture, &absent, "status")
            .args(["--host", HOST, "--config"])
            .arg(fixture.0.join("external.json"))
            .output()
            .unwrap(),
        "--config",
    );
    reject(
        client(&fixture, Path::new("relative.sock"), "status")
            .args(["--host", HOST])
            .output()
            .unwrap(),
        "absolute",
    );
    let output = client(&fixture, &absent, "status")
        .args(["--host", HOST])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("socket"), "{stderr}");
    assert!(!stderr.contains("no local pairing"), "{stderr}");
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn broker_request(socket: &Path, host: &str, request: Value) -> Value {
    let started = Instant::now();
    let mut stream = loop {
        match UnixStream::connect(socket) {
            Ok(stream) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::ConnectionRefused
                    && started.elapsed() < Duration::from_secs(5) =>
            {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("connect to submitter: {error}"),
        }
    };
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    write_frame(&mut stream, &json!({"host":host, "request":request}));
    stream.shutdown(Shutdown::Write).unwrap();
    read_frame(&mut stream)
}

#[test]
fn submitter_serve_uses_the_selected_pairing_and_refuses_other_hosts() {
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("submitter serve integration requires an unprivileged user");
        return;
    }
    let fixture = Fixture::new();
    let probe = fixture.0.join("probe.sock");
    let Some(listener) = bind_or_skip(&probe) else {
        return;
    };
    drop(listener);
    let path = fixture.0.join("submitter.sock");
    let config = fixture.0.join("broker-config");
    fs::create_dir_all(config.join("voff").join(HOST)).unwrap();
    let proxy = fixture.write(
        "fixture-proxy",
        "#!/bin/sh\n: > \"${0%/*}/ssh-started\"\nexit 1\n",
        0o700,
    );
    let ssh_config = fixture.write(
        &format!("broker-config/voff/{HOST}/ssh_config"),
        &format!(
            "Host synthetic\n    HostName 127.0.0.1\n    ProxyCommand {}\n",
            proxy.display()
        ),
        0o600,
    );
    let account = account();
    fixture.write(
        &format!("broker-config/voff/{HOST}/client.json"),
        &json!({
            "state_dir":fixture.0.join("broker-state"),
            "artifact_dir":fixture.0.join("broker-artifacts"),
            "hosts":{HOST:{
                "ssh_alias":"synthetic", "worker":WORKER, "account":account,
                "ssh_config":ssh_config
            }},
        })
        .to_string(),
        0o600,
    );
    let mut child = Server(
        binary()
            .args(["submitter", "serve", "--host", HOST, "--socket"])
            .arg(&path)
            .env("XDG_CONFIG_HOME", &config)
            .env_remove("VOFF_SUBMITTER_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while !path.exists() {
        assert!(
            child.0.try_wait().unwrap().is_none(),
            "broker exited before bind"
        );
        assert!(Instant::now() < deadline, "broker did not bind its socket");
        thread::sleep(Duration::from_millis(10));
    }
    let correct = broker_request(&path, HOST, json!({"v":1,"op":"relay-info"}));
    assert_eq!(
        correct["reply"]["result"],
        json!({"host":HOST,"worker":WORKER,"account":account})
    );
    assert_eq!(
        fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let wrong = broker_request(&path, "other", json!({"v":1,"op":"relay-info"}));
    assert!(
        wrong["error"]
            .as_str()
            .is_some_and(|error| error.contains(HOST) && error.contains("other")),
        "{wrong}"
    );
    let wrong_cli = client(&fixture, &path, "status")
        .args(["--host", "other"])
        .output()
        .unwrap();
    reject(wrong_cli, "other");
    let unknown = broker_request(&path, HOST, json!({"v":1,"op":"worker status"}));
    assert!(unknown["error"].is_string(), "{unknown}");

    let local_path = broker_request(
        &path,
        HOST,
        json!({"v":1,"op":"check","source":fixture.0.join("client-only")}),
    );
    assert!(
        local_path["error"]
            .as_str()
            .is_some_and(|e| e.contains("field")),
        "{local_path}"
    );
    let contacted = fixture.0.join("ssh-started");
    assert!(!contacted.exists());

    reject(
        client(&fixture, &path, "status")
            .args(["--host", HOST])
            .output()
            .unwrap(),
        "SSH",
    );
    assert!(contacted.exists());
}

fn synthetic_worker(config: &Path, stream: &mut UnixStream, request: &Value) -> Value {
    let mut worker = binary()
        .arg("worker")
        .arg(config)
        .env_remove("SSH_USER_AUTH")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = worker.stdin.take().unwrap();
    writeln!(input, "{request}").unwrap();
    if request["op"] == "stage-snapshot" {
        loop {
            let mut prefix = [0; 4];
            stream.read_exact(&mut prefix).unwrap();
            let length = u32::from_be_bytes(prefix) as usize;
            if length == 0 {
                break;
            }
            assert!(length <= 64 * 1024);
            let mut chunk = vec![0; length];
            stream.read_exact(&mut chunk).unwrap();
            input.write_all(&chunk).unwrap();
        }
    }
    assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
    drop(input);
    parse_output(worker.wait_with_output().unwrap())
}

fn parse_output(output: Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| panic!("{error}: {output:?}"))
}

#[test]
fn llm_dispatch_replays_the_exact_profile_after_a_lost_socket_reply() {
    for (provider, profile) in [
        ("claude", include_str!("../scripts/claude-profile.json")),
        ("glm", include_str!("../scripts/glm-profile.json")),
        ("codex", include_str!("../scripts/codex-profile.json")),
    ] {
        replay_llm_dispatch(provider, profile, None);
    }
}

#[test]
fn proof_room_dispatch_replays_the_exact_selection_after_a_lost_socket_reply() {
    let profile = include_str!("../scripts/claude-profile.json");
    for (flag, selection) in [
        ("--proof-room", json!(true)),
        ("--proof-room-qualification", json!("qualification")),
    ] {
        replay_llm_dispatch("claude", profile, Some((flag, selection)));
    }
}

fn replay_llm_dispatch(
    provider: &'static str,
    profile: &'static str,
    proof_room: Option<(&'static str, Value)>,
) {
    let fixture = Fixture::new();
    let socket = fixture.0.join("relay.sock");
    let Some(listener) = bind_or_skip(&socket) else {
        return;
    };
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
    let policy_sha256 = format!("{:x}", Sha256::digest(profile.as_bytes()));
    let retained = fixture
        .0
        .join("client-state/voff")
        .join(HOST)
        .join("dispatches");
    let selection = proof_room.as_ref().map(|(_, selection)| selection);
    let timeout = (selection.and_then(Value::as_str) == Some("qualification")).then_some(300);
    let relay = thread::spawn({
        let policy_sha256 = policy_sha256.clone();
        let selection = selection.cloned();
        move || {
            let mut accepted = None;
            for attempt in 0..2 {
                for op in ["relay-info", "check", "exec-snapshot"] {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let envelope = read_frame(&mut stream);
                    let request = &envelope["request"];
                    assert_eq!(envelope["host"], HOST);
                    assert_eq!(request["op"], op);
                    assert_eq!(stream.read(&mut [0; 1]).unwrap(), 0);
                    let mut result = json!({"worker":WORKER,"account":"fixture-account"});
                    if op == "relay-info" {
                        result["host"] = json!(HOST);
                    } else {
                        result["submitter"] = json!(SUBMITTER);
                    }
                    if op == "exec-snapshot" {
                        let files = fs::read_dir(&retained)
                            .unwrap()
                            .map(|entry| entry.unwrap().path())
                            .collect::<Vec<_>>();
                        assert_eq!(files.len(), 1);
                        assert_eq!(fs::read(&files[0]).unwrap(), profile.as_bytes());
                        assert_eq!(
                            fs::metadata(&files[0]).unwrap().permissions().mode() & 0o777,
                            0o600
                        );
                        assert_eq!(request["profile"], profile);
                        assert_eq!(request["id"], JOB);
                        assert_eq!(request["mode"], "llm");
                        assert_eq!(request["provider"], provider);
                        assert_eq!(request.get("proof_room"), selection.as_ref());
                        assert_eq!(
                            request.get("timeout_seconds"),
                            timeout.map(|seconds| json!(seconds)).as_ref()
                        );
                        if selection.is_some() {
                            assert_eq!(request["submitter_deadline"], true);
                            assert_eq!(request["argv"], json!(["__proof-room"]));
                            assert_eq!(request["outputs"], json!(["room/result.txt"]));
                        } else {
                            assert!(request.get("submitter_deadline").is_none());
                        }
                        if attempt == 0 {
                            accepted = Some(request.clone());
                            continue;
                        }
                        assert_eq!(accepted.as_ref().unwrap(), request);
                        result["id"] = json!(JOB);
                        result["kind"] = json!("snapshot");
                        result["state"] = json!("completed");
                        result["accepted_ms"] = json!(1);
                        result["policy_sha256"] = json!(policy_sha256);
                        result["invocations"] = json!(1);
                        for field in ["mode", "provider", "argv", "outputs"] {
                            result[field] = request[field].clone();
                        }
                        for field in ["proof_room", "submitter_deadline", "timeout_seconds"] {
                            if let Some(value) = request.get(field) {
                                result[field] = value.clone();
                            }
                        }
                    }
                    write_frame(
                        &mut stream,
                        &json!({"reply":{"v":1,"ok":true,"result":result}}),
                    );
                }
            }
        }
    });

    let dispatch = || {
        let mut command = client(&fixture, &socket, "exec");
        command.args([JOB, "--host", HOST, "--mode", "llm", "--provider", provider]);
        if let Some((flag, _)) = &proof_room {
            let timeout = timeout.map_or_else(|| "none".to_owned(), |seconds| seconds.to_string());
            command.args([
                *flag,
                "--output",
                "room/result.txt",
                "--timeout-seconds",
                &timeout,
            ]);
        } else {
            command.args(["--", "/bin/true"]);
        }
        command.output().unwrap()
    };
    reject(dispatch(), "exec-snapshot reply unresolved");
    let receipt = parse_output(dispatch());
    assert_eq!(receipt["policy_sha256"], policy_sha256);
    assert_eq!(receipt["provider"], provider);
    assert_eq!(receipt.get("proof_room"), selection);
    assert_eq!(
        receipt.get("timeout_seconds"),
        timeout.map(|seconds| json!(seconds)).as_ref()
    );
    assert_eq!(receipt["invocations"], 1);
    relay.join().unwrap();
}

#[test]
fn unpaired_client_runs_the_snapshot_lifecycle_through_the_socket() {
    let fixture = Fixture::new();
    let socket = fixture.0.join("relay.sock");
    let Some(listener) = bind_or_skip(&socket) else {
        return;
    };
    fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let account = account();
    let launcher = fixture.write("launch-lifecycle", "#!/bin/sh\nexit 99\n", 0o700);
    fixture.write(
        "launch-standard",
        "#!/bin/sh\nshift 2\nexec \"$@\"\n",
        0o700,
    );
    fixture.write("nono", "#!/bin/sh\nexit 97\n", 0o700);
    fixture.write(
        "lifecycle-profile.json",
        "{\"network\":{\"block\":true}}\n",
        0o600,
    );
    let config = fixture.write(
        "worker.json",
        &json!({"state_dir":fixture.0.join("worker-state"),"worker":WORKER,
            "submitter":SUBMITTER,"account":account,"launcher":launcher})
        .to_string(),
        0o600,
    );
    let source = fixture.0.join("private source");
    let destination = fixture.0.join("private destination");
    fs::create_dir(&source).unwrap();
    let bytes = (0..150_000)
        .map(|index| (index % 251) as u8)
        .collect::<Vec<_>>();
    fs::write(source.join("input.bin"), &bytes).unwrap();

    let done = Arc::new(AtomicBool::new(false));
    let stop = done.clone();
    let relay = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(20);
        let info =
            json!({"v":1,"ok":true,"result":{"host":HOST,"worker":WORKER,"account":account}});
        let mut lose_collection_reply = true;
        let mut lose_incomplete_discard_reply = true;
        while !stop.load(Ordering::Relaxed) {
            let (mut stream, _) = match listener.accept() {
                Ok(connection) => connection,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "synthetic relay deadline");
                    thread::sleep(Duration::from_millis(2));
                    continue;
                }
                Err(error) => panic!("accept relay request: {error}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let envelope = read_frame(&mut stream);
            assert_eq!(envelope["host"], HOST);
            let encoded = envelope.to_string();
            assert!(!encoded.contains("private source"), "{encoded}");
            assert!(!encoded.contains("private destination"), "{encoded}");
            let request = &envelope["request"];
            let reply = if request["op"] == "relay-info" {
                info.clone()
            } else {
                synthetic_worker(&config, &mut stream, request)
            };
            if request["op"] == "verify-collection" && lose_collection_reply {
                assert_eq!(reply["ok"], true, "{reply}");
                lose_collection_reply = false;
                continue;
            }
            if request["op"] == "discard-incomplete-snapshot" && lose_incomplete_discard_reply {
                assert_eq!(reply["ok"], true, "{reply}");
                lose_incomplete_discard_reply = false;
                continue;
            }
            write_frame(&mut stream, &json!({"reply":reply}));
        }
    });

    let invoke = |command, positional: &Path| {
        let mut cli = client(&fixture, &socket, command);
        cli.arg(positional).args(["--host", HOST]);
        cli
    };
    let job = Path::new(JOB);
    let stage = |id| {
        parse_output(
            invoke("stage", &source)
                .args([
                    "--id",
                    id,
                    "--topic",
                    "socket",
                    "--reason",
                    "integration",
                    "--requested-by",
                    "fixture",
                ])
                .output()
                .unwrap(),
        )
    };
    let staged = stage(JOB);
    assert_eq!(staged["state"], "staged");
    assert_eq!(staged["submitter"], SUBMITTER);
    assert_eq!(
        parse_output(invoke("status", job).output().unwrap())["state"],
        "staged"
    );
    let execution = parse_output(
        invoke("exec", job)
            .args([
                "--timeout-seconds",
                "600",
                "--output",
                "result.bin",
                "--",
                "/bin/cp",
                "input.bin",
                "result.bin",
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(execution["mode"], "standard");
    assert_eq!(execution["timeout_seconds"], 600);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let job = parse_output(invoke("status", job).output().unwrap());
        assert_eq!(job["timeout_seconds"], 600);
        if job["state"] == "completed" {
            assert_eq!(job["exit_code"], 0);
            break;
        }
        assert_eq!(job["state"], "running", "{job}");
        assert!(Instant::now() < deadline, "synthetic job did not complete");
        thread::sleep(Duration::from_millis(20));
    }
    let collect = || {
        invoke("collect", job)
            .arg("--dest")
            .arg(&destination)
            .output()
            .unwrap()
    };
    let lost = collect();
    assert!(!lost.status.success(), "{lost:?}");
    assert!(String::from_utf8_lossy(&lost.stderr).contains("Repeat the same voff collect command"));
    assert_eq!(fs::read(destination.join("result.bin")).unwrap(), bytes);
    let verified = parse_output(invoke("status", job).output().unwrap());
    assert!(verified["output_sealed_ms"].is_u64());
    assert!(verified["collection_verified_ms"].is_u64());
    let collected = parse_output(collect());
    assert_eq!(
        collected["collection_verified_ms"],
        verified["collection_verified_ms"]
    );
    assert_eq!(
        collected["manifest_sha256"],
        verified["output_manifest_sha256"]
    );
    let clean = || {
        parse_output(
            invoke("clean", job)
                .args(["--digest", collected["manifest_sha256"].as_str().unwrap()])
                .output()
                .unwrap(),
        )
    };
    let cleaned = clean();
    assert_eq!(cleaned["state"], "cleaned");
    assert_eq!(clean(), cleaned);

    let unlaunched = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    assert_eq!(stage(unlaunched)["state"], "staged");
    let cancel = || parse_output(invoke("cancel", Path::new(unlaunched)).output().unwrap());
    let cancelled = cancel();
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");
    assert_eq!(cancelled["invocations"], 0, "{cancelled}");
    assert_eq!(cancel(), cancelled);
    assert_eq!(
        parse_output(invoke("status", Path::new(unlaunched)).output().unwrap())["state"],
        "cancelled"
    );

    let failed_id = "cccccccccccccccccccccccccccccccc";
    let failed_job = Path::new(failed_id);
    let report_path = "diagnostics/report.txt";
    let report_bytes = b"partial report\n";
    assert_eq!(stage(failed_id)["state"], "staged");
    parse_output(
        invoke("exec", failed_job)
            .args([
                "--output",
                report_path,
                "--output",
                "second.bin",
                "--",
                "/bin/sh",
                "-c",
                "mkdir diagnostics && printf 'partial report\\n' >diagnostics/report.txt; \
                 printf 'synthetic failure\\n' >&2; exit 42",
            ])
            .output()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = parse_output(invoke("status", failed_job).output().unwrap());
        if status["state"] == "completed" {
            assert_eq!(status["exit_code"], 42, "{status}");
            assert_eq!(status["invocations"], 1, "{status}");
            break;
        }
        assert_eq!(status["state"], "running", "{status}");
        assert!(Instant::now() < deadline, "synthetic job did not complete");
        thread::sleep(Duration::from_millis(20));
    }

    let failed_destination = fixture.0.join("failed collection");
    let failed_collection = invoke("collect", failed_job)
        .arg("--dest")
        .arg(&failed_destination)
        .output()
        .unwrap();
    let diagnostic = String::from_utf8_lossy(&failed_collection.stderr);
    assert!(!failed_collection.status.success(), "{failed_collection:?}");
    assert!(
        diagnostic.contains("cannot open declared output \"second.bin\""),
        "{diagnostic}"
    );
    assert!(
        diagnostic.contains("If status confirms a failed job")
            && diagnostic.contains(&format!("voff discard {failed_id} --host {HOST} --failed")),
        "{diagnostic}"
    );
    assert!(!failed_destination.exists());
    let retrieved_destination = fixture.0.join("retrieved report");
    let retrieve = || {
        invoke("retrieve", failed_job)
            .arg(report_path)
            .arg("--dest")
            .arg(&retrieved_destination)
            .output()
            .unwrap()
    };
    let retrieval = parse_output(retrieve());
    let report_digest = format!("{:x}", Sha256::digest(report_bytes));
    assert_eq!(retrieval["id"], failed_id);
    assert_eq!(retrieval["state"], "completed");
    assert_eq!(retrieval["exit_code"], 42);
    assert_eq!(retrieval["path"], report_path);
    assert_eq!(retrieval["size"], report_bytes.len());
    assert_eq!(retrieval["sha256"], report_digest);
    assert!(retrieval.get("manifest_sha256").is_none(), "{retrieval}");
    assert!(
        retrieval.get("output_manifest_sha256").is_none(),
        "{retrieval}"
    );
    let local_report = retrieved_destination.join(report_path);
    assert_eq!(fs::read(&local_report).unwrap(), report_bytes);
    let original = fs::metadata(&local_report).unwrap();
    assert_eq!(parse_output(retrieve()), retrieval);
    assert_eq!(fs::read(&local_report).unwrap(), report_bytes);
    let replayed = fs::metadata(&local_report).unwrap();
    assert_eq!(replayed.ino(), original.ino());
    assert_eq!(replayed.modified().unwrap(), original.modified().unwrap());

    reject(
        invoke("collect", failed_job)
            .arg("--dest")
            .arg(&failed_destination)
            .output()
            .unwrap(),
        "cannot open declared output \"second.bin\"",
    );
    assert!(!failed_destination.exists());
    reject(
        invoke("clean", failed_job)
            .args(["--digest", &report_digest])
            .output()
            .unwrap(),
        "cleanup requires the sealed output manifest SHA-256",
    );
    let status = parse_output(invoke("status", failed_job).output().unwrap());
    assert_eq!(status["state"], "completed", "{status}");
    assert_eq!(status["exit_code"], 42, "{status}");
    assert_eq!(status["invocations"], 1, "{status}");
    assert!(status["output_manifest_sha256"].is_null(), "{status}");
    assert!(status["collected_ms"].is_null(), "{status}");

    reject(
        invoke("discard", failed_job).output().unwrap(),
        "discard requires an unlaunched snapshot or a cancelled snapshot",
    );
    let workspace = fixture.0.join("worker-state/workspaces").join(failed_id);
    assert_eq!(fs::read(workspace.join(report_path)).unwrap(), report_bytes);
    let logs = || {
        let output = invoke("logs", failed_job).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let before = logs();
    assert!(before.contains("synthetic failure\n"), "{before:?}");

    let discard = || {
        parse_output(
            invoke("discard", failed_job)
                .arg("--failed")
                .output()
                .unwrap(),
        )
    };
    let discarded = discard();
    assert_eq!(discarded["state"], "cleaned", "{discarded}");
    assert_eq!(discarded["discarded_failed"], true, "{discarded}");
    assert_eq!(discarded["exit_code"], 42, "{discarded}");
    assert!(discarded["output_manifest_sha256"].is_null(), "{discarded}");
    assert!(!workspace.exists());
    assert_eq!(discard(), discarded);
    assert_eq!(logs(), before);
    let status = parse_output(invoke("status", failed_job).output().unwrap());
    for field in [
        "state",
        "discarded_failed",
        "exit_code",
        "invocations",
        "cleaned_ms",
    ] {
        assert_eq!(status[field], discarded[field], "{field}: {status}");
    }

    let incomplete_id = "dddddddddddddddddddddddddddddddd";
    let incomplete_job = Path::new(incomplete_id);
    assert_eq!(stage(incomplete_id)["state"], "staged");
    parse_output(
        invoke("exec", incomplete_job)
            .args([
                "--output",
                "report.txt",
                "--output",
                "missing.txt",
                "--",
                "/bin/sh",
                "-c",
                "printf 'report\\n' >report.txt; printf 'synthetic success\\n'",
            ])
            .output()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let status = parse_output(invoke("status", incomplete_job).output().unwrap());
        if status["state"] == "completed" {
            assert_eq!(status["exit_code"], 0, "{status}");
            break;
        }
        assert_eq!(status["state"], "running", "{status}");
        assert!(Instant::now() < deadline, "synthetic job did not complete");
        thread::sleep(Duration::from_millis(20));
    }
    let destination = fixture.0.join("incomplete collection");
    let error = invoke("collect", incomplete_job)
        .arg("--dest")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(!error.status.success(), "{error:?}");
    let diagnostic = String::from_utf8_lossy(&error.stderr);
    assert!(
        diagnostic.contains(&format!(
            "voff discard {incomplete_id} --host {HOST} --incomplete"
        )),
        "{diagnostic}"
    );
    assert!(!destination.exists());

    let saved = fixture.0.join("incomplete report");
    let retrieved = parse_output(
        invoke("retrieve", incomplete_job)
            .args(["report.txt", "--dest"])
            .arg(&saved)
            .output()
            .unwrap(),
    );
    assert_eq!(retrieved["exit_code"], 0, "{retrieved}");
    assert_eq!(fs::read(saved.join("report.txt")).unwrap(), b"report\n");
    let discard = || {
        invoke("discard", incomplete_job)
            .arg("--incomplete")
            .output()
            .unwrap()
    };
    reject(
        discard(),
        &format!("voff discard {incomplete_id} --host {HOST} --incomplete"),
    );
    let discarded = parse_output(discard());
    assert_eq!(discarded["state"], "cleaned", "{discarded}");
    assert_eq!(discarded["exit_code"], 0, "{discarded}");
    assert_eq!(discarded["discarded_incomplete"], true, "{discarded}");
    assert_eq!(discarded["incomplete_present"], json!(["report.txt"]));
    assert_eq!(discarded["incomplete_absent"], json!(["missing.txt"]));
    assert_eq!(parse_output(discard()), discarded);
    let status = parse_output(invoke("status", incomplete_job).output().unwrap());
    for field in [
        "state",
        "discarded_incomplete",
        "incomplete_present",
        "incomplete_absent",
    ] {
        assert_eq!(status[field], discarded[field], "{field}: {status}");
    }
    let watch = parse_output(client(&fixture, &socket, "watch").output().unwrap());
    assert!(
        watch["events"].as_array().unwrap().iter().any(|event| {
            event["job_id"] == incomplete_id
                && event["kind"] == "cleaned"
                && event["discarded_incomplete"] == true
        }),
        "{watch}"
    );

    assert!(!fixture.0.join("empty-client-config").exists());
    done.store(true, Ordering::Relaxed);
    relay.join().unwrap();
}
