use serde_json::{json, Value};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct Room(PathBuf);

impl Room {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "voff-proof-tools-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn exchange(&self, input: Vec<u8>) -> (Output, Vec<Value>) {
        let mut child = Command::new("/usr/bin/perl")
            .args(["-e", include_str!("../src/proof_tools.pl")])
            .arg(&self.0)
            .arg(self.0.join("lean-runtime"))
            .current_dir(&self.0)
            .env_clear()
            .env("HOME", &self.0)
            .env("TMPDIR", &self.0)
            .env("LC_ALL", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let writer = thread::spawn(move || stdin.write_all(&input));
        let output = child.wait_with_output().unwrap();
        match writer.join().unwrap() {
            Ok(()) => (),
            Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::BrokenPipe),
        }
        let frames = String::from_utf8(output.stdout.clone())
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).expect("stdout must contain only JSON-RPC"))
            .collect();
        assert!(
            output.stderr.is_empty(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        (output, frames)
    }

    fn request(&self, messages: &[Value]) -> Vec<Value> {
        let (output, frames) = self.exchange(encode(messages));
        assert!(output.status.success(), "{output:?}");
        frames
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn encode(messages: &[Value]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for message in messages {
        serde_json::to_writer(&mut bytes, message).unwrap();
        bytes.push(b'\n');
    }
    bytes
}

fn initialize(version: &str) -> [Value; 2] {
    [
        json!({"jsonrpc": "2.0", "id": "init", "method": "initialize", "params": {
            "protocolVersion": version,
            "capabilities": {},
            "clientInfo": {"name": "test", "version": "1.0"},
        }}),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    ]
}

fn request(id: u32, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

fn call(id: u32, name: &str, arguments: Value) -> Value {
    request(
        id,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
}

fn text(result: &Value) -> &str {
    result["content"][0]["text"].as_str().unwrap()
}

#[test]
fn proof_tools_negotiate_and_advertise_only_the_explicit_tools() {
    let room = Room::new();
    let mut messages = vec![
        request(1, "ping", json!({})),
        request(2, "tools/list", json!({})),
    ];
    messages.extend(initialize("2024-11-05"));
    messages.extend([
        request(3, "tools/list", json!({})),
        request(4, "resources/list", json!({})),
        call(5, "read", json!({"path": 42})),
        call(6, "read", json!({"path": "missing"})),
    ]);
    let frames = room.request(&messages);
    assert_eq!(frames.len(), 7);
    assert_eq!(frames[0], json!({"jsonrpc": "2.0", "id": 1, "result": {}}));
    assert_eq!(frames[1]["error"]["code"], -32002);
    assert_eq!(frames[2]["id"], "init");
    assert_eq!(frames[2]["result"]["protocolVersion"], "2024-11-05");
    let tools = frames[3]["result"]["tools"].as_array().unwrap();
    let names: Vec<_> = tools
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["read", "write", "edit", "bash"]);
    assert_eq!(frames[4]["error"]["code"], -32601);
    assert_eq!(frames[5]["error"]["code"], -32602);
    assert_eq!(frames[6]["result"]["isError"], true);
    assert!(frames[6]["result"].get("structuredContent").is_none());

    let frames = room.request(&initialize("2099-01-01"));
    assert_eq!(frames[0]["result"]["protocolVersion"], "2025-11-25");
}

#[test]
fn proof_tools_write_edit_read_and_run_a_pinned_command() {
    let room = Room::new();
    let runtime_bin = room.0.join("lean-runtime/bin");
    fs::create_dir_all(&runtime_bin).unwrap();
    let lean = runtime_bin.join("lean");
    fs::write(
        &lean,
        "#!/bin/sh\nprintf 'checked %s\\n' \"$1\"\ncat \"$1\"\n",
    )
    .unwrap();
    fs::set_permissions(&lean, fs::Permissions::from_mode(0o700)).unwrap();

    let mut messages = initialize("2025-11-25").to_vec();
    messages.extend([
        call(1, "write", json!({"path": "Proof.lean", "content": "theorem proof : True := by\n  exact ?_\n-- α\n"})),
        call(2, "edit", json!({"path": "Proof.lean", "old_string": "?_", "new_string": "True.intro"})),
        call(3, "edit", json!({"path": "Proof.lean", "old_string": "e", "new_string": "_"})),
        call(4, "read", json!({"path": room.0.join("Proof.lean")})),
        call(5, "bash", json!({"command": "if read -r line; then exit 12; fi; lean Proof.lean"})),
        request(6, "ping", json!({})),
    ]);
    let frames = room.request(&messages);
    assert_eq!(frames.len(), 7);
    assert_eq!(frames[1]["result"]["isError"], false);
    assert_eq!(frames[2]["result"]["isError"], false);
    assert_eq!(
        frames[3]["result"]["structuredContent"]["code"],
        "multiple_matches"
    );
    let expected = "theorem proof : True := by\n  exact True.intro\n-- α\n";
    assert_eq!(text(&frames[4]["result"]), expected);
    assert_eq!(
        fs::read_to_string(room.0.join("Proof.lean")).unwrap(),
        expected
    );
    let bash = &frames[5]["result"];
    assert_eq!(bash["isError"], false);
    assert_eq!(bash["structuredContent"]["exit_code"], 0);
    assert_eq!(text(bash), format!("checked Proof.lean\n{expected}"));
    assert_eq!(frames[6]["result"], json!({}));
}

#[test]
fn proof_tools_distinguish_permissions_and_bound_files_and_commands() {
    let room = Room::new();
    let marker = room.0.join("protected-marker");
    fs::write(&marker, "PRIVATE-MARKER-VALUE").unwrap();
    fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
    fs::write(room.0.join("too-large"), vec![b'x'; 128 * 1024 + 1]).unwrap();
    let mut messages = initialize("2025-11-25").to_vec();
    messages.extend([
        call(1, "read", json!({"path": room.0.join("absent")})),
        call(2, "read", json!({"path": "too-large"})),
        call(3, "bash", json!({"command": "printf '%070000d' 0"})),
        call(
            4,
            "bash",
            json!({"command": "printf '\\377\\033hello' >&2; exit 7"}),
        ),
        call(
            5,
            "bash",
            json!({"command": "exec 1>&- 2>&-; exec /bin/sleep 5", "timeout_ms": 30}),
        ),
    ]);
    // DAC permissions do not deny root; the nono probe covers its own policy.
    let unprivileged = unsafe { libc::geteuid() } != 0;
    if unprivileged {
        messages.push(call(6, "read", json!({"path": marker})));
    }
    let start = Instant::now();
    let frames = room.request(&messages);
    assert!(start.elapsed() < Duration::from_secs(4));
    let missing = &frames[1]["result"]["structuredContent"];
    assert_eq!(missing["code"], "not_found");
    assert_eq!(missing["errno"], libc::ENOENT);
    assert_eq!(
        frames[2]["result"]["structuredContent"]["code"],
        "file_too_large"
    );
    let bounded = &frames[3]["result"];
    assert_eq!(bounded["structuredContent"]["truncated"], true);
    assert_eq!(text(bounded).split_once('\n').unwrap().0.len(), 64 * 1024);
    let failed = &frames[4]["result"];
    assert_eq!(failed["isError"], true);
    assert_eq!(failed["structuredContent"]["exit_code"], 7);
    assert!(text(failed).ends_with("��hello"));
    let timeout = &frames[5]["result"];
    assert_eq!(timeout["isError"], true);
    assert_eq!(timeout["structuredContent"]["code"], "timeout");
    assert_eq!(timeout["structuredContent"]["exit_code"], Value::Null);
    if unprivileged {
        let denied = &frames[6]["result"];
        assert_eq!(denied["structuredContent"]["code"], "permission_denied");
        assert_eq!(denied["structuredContent"]["errno"], libc::EACCES);
        assert!(!text(denied).contains("PRIVATE-MARKER-VALUE"));
    }
}

#[test]
fn proof_tools_recover_from_bad_json_and_reject_an_overlong_frame() {
    let room = Room::new();
    let mut bytes = b"{truncated}\n".to_vec();
    bytes.extend(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":1e10000}\n");
    bytes.extend(b"{\"jsonrpc\":\"2.0\",\"method\":\"ping\",\"id\":99999999999999999999999}\n");
    bytes.extend(encode(&[request(1, "ping", json!({}))]));
    bytes.extend(std::iter::repeat_n(b'a', 512 * 1024 + 1));
    let (output, frames) = room.exchange(bytes);
    assert!(!output.status.success());
    assert_eq!(frames.len(), 5);
    assert_eq!(frames[0]["error"]["code"], -32700);
    for frame in &frames[1..=2] {
        assert_eq!(frame["error"]["code"], -32600);
        assert_eq!(frame["id"], Value::Null);
    }
    assert_eq!(frames[3]["result"], json!({}));
    assert_eq!(frames[4]["error"]["code"], -32600);
}
