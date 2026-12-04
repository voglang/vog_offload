//! Each request gets a fresh endpoint process. The launcher and both jobs live in this test's fixture.
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::ffi::CString;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STANDARD_PROFILE: &str = include_str!("../scripts/standard-profile.json");
const FIRST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const SECOND: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const TOKEN: &str = "11111111111111111111111111111111";
const ALPHA_SHA: &str = "1921b918b15842c7fdb115078e610263fac85f159c1d8e0ecec3d89a0faa4005";
const BETA_SHA: &str = "a0d89cbe67e84a23d7de399463e2e9a6fb702a6c8acaab0dcdf36b32c2656d82";

fn binary() -> PathBuf {
    // A relocatable test binary can run alongside the prebuilt controller on a worker without Cargo.
    std::env::var_os("VOG_TEST_BINARY")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_voff")))
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "voff lifecycle-{}-{stamp}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        path
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn endpoint(config: &Path, request: &Value, discard_response: bool) -> Option<Value> {
    endpoint_stream(config, request, &[], discard_response)
}

fn endpoint_stream(
    config: &Path,
    request: &Value,
    body: &[u8],
    discard_response: bool,
) -> Option<Value> {
    let mut child = Command::new(binary())
        .arg("worker")
        .arg(config)
        .env_remove("SSH_USER_AUTH")
        .env("VOFF_TEST_CALLER_ENV", "untrusted caller environment")
        .stdin(Stdio::piped())
        .stdout(if discard_response {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    writeln!(input, "{request}").unwrap();
    input.write_all(body).unwrap();
    drop(input);
    let out = child.wait_with_output().unwrap();
    if discard_response {
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid worker reply: {e}; status {}, stderr {}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        )
    }))
}

#[test]
fn standard_dispatch_runs_an_owned_snapshot_once_through_the_managed_launcher() {
    let fixture = Fixture::new();
    let lifecycle_launcher = fixture.write("launch-lifecycle", "#!/bin/sh\nexit 99\n", 0o700);
    let standard_launcher = fixture.write(
        "launch-standard",
        r#"#!/bin/sh
set -eu
test "$PWD" = "$1"
test "$TMPDIR" = "$1"
test -z "${SSH_USER_AUTH-}"
test -z "${VOFF_TEST_CALLER_ENV-}"
test "$2" = "${1%/workspaces/*}/control/${1##*/}/standard-profile.json"
test -f "$2"
shift 2
printf 'managed launch\n' >> .managed-launches
exec "$@"
"#,
        0o700,
    );
    // This fixture has no worker-installed STANDARD profile.
    let profile = format!("{STANDARD_PROFILE}\n");
    fixture.write("nono", "#!/bin/sh\nexit 97\n", 0o700);
    fixture.write("claude-token", "synthetic marker\n", 0o640);
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    let account = String::from_utf8(account.stdout).unwrap();
    let mut policy = json!({
        "state_dir": fixture.0.join("state"), "worker":"test-worker",
        "submitter":"test-owner", "account":account.trim(), "launcher":lifecycle_launcher,
    });
    let config = fixture.write("worker.json", &policy.to_string(), 0o600);
    assert_eq!(
        rpc(&config, json!({"v":1,"op":"check"}))["providers"],
        json!([])
    );
    policy["submitter"] = json!("foreign-owner");
    let other = fixture.write("foreign.json", &policy.to_string(), 0o600);
    let script = br#"#!/bin/sh
set -eu
test "$#" -eq 2
printf '[%s][%s]\n' "$1" "$2" > artifact.bin
printf 'verified stdout\n'
printf 'verified stderr\n' >&2
"#;
    let manifest = serde_json::to_vec(&json!({"files":[{
        "path":"task", "size":script.len(), "sha256":format!("{:x}", Sha256::digest(script)),
        "executable":true,
    }]}))
    .unwrap();
    let stage = json!({
        "v":1,"op":"stage-snapshot","id":FIRST,"topic":"detached", "reason":"verify standard",
        "requested_by":"fixture", "manifest_bytes":manifest.len(),
        "manifest_sha256":format!("{:x}", Sha256::digest(&manifest)),
    });
    let body = [manifest.as_slice(), script].concat();
    let staged = endpoint_stream(&config, &stage, &body, false).unwrap();
    assert_eq!(staged["result"]["state"], "staged", "{staged}");
    let argv = json!(["./task", "space and ; punctuation", ""]);
    let outputs = json!(["artifact.bin"]);
    let execute = json!({"v":1,"op":"exec-snapshot","id":FIRST,"mode":"standard","profile":profile,"argv":argv,"outputs":outputs});
    let denied = endpoint(&other, &execute, false).unwrap();
    assert_eq!(
        denied["error"],
        "job is unavailable to this submitter and worker"
    );
    let mut llm = execute.clone();
    llm.as_object_mut().unwrap().remove("profile");
    llm["mode"] = json!("llm");
    llm["provider"] = json!("claude");
    let denied = endpoint(&config, &llm, false).unwrap();
    assert!(denied["error"]
        .as_str()
        .unwrap()
        .contains("administrator must grant llm mode"));
    let mut unknown = llm.clone();
    unknown["mode"] = json!("shell");
    let denied = endpoint(&config, &unknown, false).unwrap();
    assert!(denied["error"]
        .as_str()
        .unwrap()
        .contains("unsupported snapshot execution mode"));
    let mut rejected = execute.clone();
    let mut invasive: Value = serde_json::from_str(&profile).unwrap();
    invasive["filesystem"]["write"] = json!(["/opt/homebrew"]);
    rejected["profile"] = json!(invasive.to_string());
    let rejected = endpoint(&config, &rejected, false).unwrap();
    assert_eq!(rejected["ok"], false, "{rejected}");
    assert!(
        rejected["error"]
            .as_str()
            .unwrap()
            .contains("unknown field `write`"),
        "{rejected}"
    );
    let mut malicious = execute.clone();
    malicious["launcher"] = json!("/usr/bin/true");
    assert_eq!(endpoint(&config, &malicious, false).unwrap()["ok"], false);
    let mut invalid_paths = execute.clone();
    invalid_paths["outputs"] = json!(["a", "A/b"]);
    assert_eq!(
        endpoint(&config, &invalid_paths, false).unwrap()["ok"],
        false
    );
    for timeout in [
        Value::Null,
        json!(0),
        json!(-1),
        json!(1.5),
        json!("600"),
        json!(true),
    ] {
        let mut invalid = execute.clone();
        invalid["timeout_seconds"] = timeout;
        let reply = endpoint(&config, &invalid, false).unwrap();
        assert_eq!(reply["ok"], false, "{invalid}: {reply}");
        assert!(
            reply["error"].as_str().unwrap().contains("timeout_seconds"),
            "{reply}"
        );
    }
    fs::set_permissions(&standard_launcher, Permissions::from_mode(0o722)).unwrap();
    assert_eq!(endpoint(&config, &execute, false).unwrap()["ok"], false);
    fs::set_permissions(&standard_launcher, Permissions::from_mode(0o700)).unwrap();
    assert_eq!(
        rpc(&config, json!({"v":1,"op":"status","id":FIRST}))["state"],
        "staged"
    );

    let unlimited = execute.clone();
    let mut execute = execute;
    execute["timeout_seconds"] = json!(600);
    endpoint(&config, &execute, true);
    let replay = rpc(&config, execute.clone());
    assert_eq!(replay["argv"], argv);
    assert_eq!(replay["outputs"], outputs);
    assert_eq!(replay["timeout_seconds"], 600);
    let mut complete = wait_exit(&config, FIRST);
    let activity = complete
        .as_object_mut()
        .unwrap()
        .remove("activity")
        .unwrap();
    assert_eq!(activity["live"], false);
    assert_eq!(
        activity["elapsed_ms"],
        complete["finished_ms"].as_u64().unwrap() - complete["started_ms"].as_u64().unwrap()
    );
    assert_eq!(complete["mode"], "standard");
    assert_eq!(complete["timeout_seconds"], 600);
    assert!(complete.get("provider").is_none());
    assert_eq!(
        complete["policy_sha256"],
        format!("{:x}", Sha256::digest(profile.as_bytes()))
    );
    assert_eq!(rpc(&config, execute.clone()), complete);
    let mut changed_timeout = execute.clone();
    changed_timeout["timeout_seconds"] = json!(601);
    for changed in [unlimited, changed_timeout] {
        let reply = endpoint(&config, &changed, false).unwrap();
        assert_eq!(reply["code"], "conflict", "{reply}");
        assert!(
            reply["error"].as_str().unwrap().contains("timeout changed"),
            "{reply}"
        );
    }
    assert_eq!(endpoint(&config, &llm, false).unwrap()["code"], "conflict");
    assert_eq!(
        fs::read(
            fixture
                .0
                .join("state/control")
                .join(FIRST)
                .join("standard-profile.json")
        )
        .unwrap(),
        profile.as_bytes()
    );
    let mut changed_profile = execute.clone();
    changed_profile["profile"] = json!(STANDARD_PROFILE);
    assert_eq!(
        endpoint(&config, &changed_profile, false).unwrap()["code"],
        "conflict"
    );
    let mut changed_outputs = execute.clone();
    changed_outputs["outputs"] = json!(["another.bin"]);
    assert_eq!(
        endpoint(&config, &changed_outputs, false).unwrap()["code"],
        "conflict"
    );
    let mut changed = execute;
    changed["argv"][1] = json!("different");
    assert_eq!(
        endpoint(&config, &changed, false).unwrap()["code"],
        "conflict"
    );
    let discard = json!({"v":1,"op":"discard-snapshot","id":FIRST});
    assert_eq!(endpoint(&config, &discard, false).unwrap()["ok"], false);
    let workspace = fixture.0.join("state/workspaces").join(FIRST);
    assert_eq!(
        fs::read_to_string(workspace.join(".managed-launches")).unwrap(),
        "managed launch\n"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("artifact.bin")).unwrap(),
        "[space and ; punctuation][]\n"
    );
    let logs = rpc(&config, json!({"v":1,"op":"logs","id":FIRST}));
    assert_eq!(logs["stdout"]["text"], "verified stdout\n");
    assert_eq!(logs["stderr"]["text"], "verified stderr\n");
}

fn rpc(config: &Path, request: Value) -> Value {
    let reply = endpoint(config, &request, false).unwrap();
    assert_eq!(reply["ok"], true, "{request}: {reply}");
    reply["result"].clone()
}

fn wait_exit(config: &Path, id: &str) -> Value {
    let end = Instant::now() + Duration::from_secs(20);
    loop {
        let status = rpc(config, json!({"v":1,"op":"status","id":id}));
        if status["state"] == "completed" {
            assert_eq!(status["exit_code"], 0, "{status}");
            assert_eq!(status["invocations"], 1, "{status}");
            return status;
        }
        assert!(Instant::now() < end, "job failed to complete: {status}");
        sleep(Duration::from_millis(30));
    }
}

fn stage_task(config: &Path, id: &str, script: &[u8]) {
    let manifest = serde_json::to_vec(&json!({"files":[{
        "path":"task", "size":script.len(), "sha256":format!("{:x}", Sha256::digest(script)),
        "executable":false,
    }]}))
    .unwrap();
    let request = json!({
        "v":1,"op":"stage-snapshot","id":id,"topic":"cancellation","reason":"fixture",
        "requested_by":"fixture","manifest_bytes":manifest.len(),
        "manifest_sha256":format!("{:x}", Sha256::digest(&manifest)),
    });
    let body = [manifest.as_slice(), script].concat();
    let response = endpoint_stream(config, &request, &body, false).unwrap();
    assert_eq!(response["result"]["state"], "staged", "{response}");
}

fn cancellation_worker(fixture: &Fixture) -> (PathBuf, PathBuf, PathBuf) {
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
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success(), "{account:?}");
    let account = String::from_utf8(account.stdout).unwrap();
    let state = fixture.0.join("state");
    let mut policy = json!({"state_dir":state,"worker":"test-worker","submitter":"test-owner",
        "account":account.trim(),"launcher":launcher});
    let owner = fixture.write("owner.json", &policy.to_string(), 0o600);
    policy["submitter"] = json!("foreign-owner");
    let foreign = fixture.write("foreign.json", &policy.to_string(), 0o600);
    (state, owner, foreign)
}

fn process_pipe(workspace: &Path) -> File {
    let path = workspace.join("processes");
    let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
    // The fixture owns the workspace and keeps the encoded path alive during mkfifo.
    let created = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
    assert_eq!(
        created,
        0,
        "{}: {}",
        path.display(),
        io::Error::last_os_error()
    );
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .unwrap()
}

fn pipe_has_writer(pipe: &mut File) -> bool {
    // The workload and its descendants hold the writable end without writing.
    // EOF shows that they have all closed it or exited.
    match pipe.read(&mut [0; 1]) {
        Ok(0) => false,
        Err(error) if error.kind() == io::ErrorKind::WouldBlock => true,
        unexpected => panic!("unexpected read from process pipe: {unexpected:?}"),
    }
}

fn wait_for_receipt(state: &Path, id: &str, expected: &str) -> Value {
    let path = state.join("control").join(id).join("receipt.json");
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let receipt: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        if receipt["state"] == expected {
            return receipt;
        }
        assert!(
            matches!(receipt["state"].as_str(), Some("running" | "cancelling"))
                && Instant::now() < deadline,
            "job {id} did not reach {expected}: {receipt}"
        );
        sleep(Duration::from_millis(20));
    }
}

#[test]
fn running_cancellation_stops_descendants_and_survives_reconnect() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    let script = br#"set -eu
exec 3>processes
case "$1" in
cancel)
    printf 'primary started\n'
    printf '%s\n' "$$" > launcher
    # The child's lifetime does not keep the controller's log streams open.
    /bin/sh "$0" child </dev/null >/dev/null 2>&1 &
    child=$!
    if [ "$2" = with-other-group ]; then
        /usr/bin/perl -MPOSIX -e '
            defined POSIX::setpgid(0, 0) or die "create auxiliary group: $!";
            exec "/bin/sh", @ARGV or die "start auxiliary child: $!";
        ' "$0" auxiliary </dev/null >/dev/null 2>&1 &
    fi
    wait "$child"
    ;;
child|auxiliary)
    trap 'printf "received TERM\n" >> "$1-term"' TERM
    printf '%s\n' "$$" > "$1-ready"
    remaining=600
    while [ -d "$PWD" ] && [ "$remaining" -gt 0 ]; do
        /bin/sleep 0.05 || :
        remaining=$((remaining - 1))
    done
    exit 99
    ;;
sibling)
    remaining=600
    until [ -f release ]; do
        [ -d "$PWD" ] && [ "$remaining" -gt 0 ] || exit 98
        /bin/sleep 0.05
        remaining=$((remaining - 1))
    done
    printf 'sibling finished\n' > result.txt
    ;;
esac
"#;
    let workspaces = state.join("workspaces");
    let workspace = workspaces.join(FIRST);
    let sibling = workspaces.join(SECOND);
    stage_task(&owner, FIRST, script);
    stage_task(&owner, SECOND, script);
    let mut cancelled_processes = process_pipe(&workspace);
    let mut sibling_processes = process_pipe(&sibling);
    #[cfg(target_os = "macos")]
    let with_other_group =
        !unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"proc_signal_with_audittoken".as_ptr()) }
            .is_null();
    #[cfg(not(target_os = "macos"))]
    let with_other_group = false;
    let grouping = if with_other_group {
        "with-other-group"
    } else {
        "main-group"
    };
    for (id, role) in [(FIRST, "cancel"), (SECOND, "sibling")] {
        let execution = rpc(
            &owner,
            json!({"v":1,"op":"exec-snapshot","id":id,
            "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task",role,grouping],"outputs":["result.txt"]}),
        );
        assert_eq!(execution["state"], "running", "{execution}");
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    while !workspace.join("child-ready").exists()
        || with_other_group && !workspace.join("auxiliary-ready").exists()
        || !pipe_has_writer(&mut sibling_processes)
    {
        assert!(Instant::now() < deadline, "workloads did not start");
        sleep(Duration::from_millis(20));
    }
    if with_other_group {
        let pid_from = |name| {
            fs::read_to_string(workspace.join(name))
                .unwrap()
                .trim()
                .parse::<libc::pid_t>()
                .unwrap()
        };
        let leader = pid_from("launcher");
        let auxiliary = pid_from("auxiliary-ready");
        assert_ne!(auxiliary, leader);
        assert_eq!(unsafe { libc::getpgid(auxiliary) }, auxiliary);
        assert_eq!(unsafe { libc::getsid(auxiliary) }, leader);
    }
    assert!(pipe_has_writer(&mut cancelled_processes));
    let baseline = rpc(&owner, json!({"v":1,"op":"watch"}));
    let cursor = baseline["next_cursor"].as_str().unwrap();
    let cancel = json!({"v":1,"op":"cancel","id":FIRST});
    let denied = endpoint(&foreign, &cancel, false).unwrap();
    assert_eq!(denied["ok"], false, "{denied}");
    assert_eq!(
        denied["error"],
        "job is unavailable to this submitter and worker"
    );
    assert_eq!(
        rpc(&owner, json!({"v":1,"op":"status","id":FIRST}))["state"],
        "running"
    );
    endpoint(&owner, &cancel, true);

    // The cancel reply is lost. Let both controllers finish before reconnecting.
    let cancelled = wait_for_receipt(&state, FIRST, "cancelled");
    assert_eq!(cancelled["invocations"], 1, "{cancelled}");
    assert!(
        !pipe_has_writer(&mut cancelled_processes),
        "a cancelled workload process is still running"
    );
    assert_eq!(
        fs::read_to_string(workspace.join("child-term")).unwrap(),
        "received TERM\n"
    );
    if with_other_group {
        assert_eq!(
            fs::read_to_string(workspace.join("auxiliary-term")).unwrap(),
            "received TERM\n"
        );
    }
    assert!(
        pipe_has_writer(&mut sibling_processes),
        "cancellation stopped the sibling job"
    );
    fs::write(sibling.join("release"), "").unwrap();
    let completed = wait_for_receipt(&state, SECOND, "completed");
    assert_eq!(completed["exit_code"], 0, "{completed}");
    assert_eq!(completed["invocations"], 1, "{completed}");
    assert_eq!(
        fs::read(sibling.join("result.txt")).unwrap(),
        b"sibling finished\n"
    );

    let reconnect = json!({"v":1,"op":"watch","after":cursor});
    let page = rpc(&owner, reconnect.clone());
    let transitions: Vec<_> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            (
                event["job_id"].as_str().unwrap(),
                event["kind"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        transitions,
        [
            (FIRST, "cancelling"),
            (FIRST, "cancelled"),
            (SECOND, "completed")
        ]
    );
    assert_eq!(page["has_more"], false, "{page}");
    let retry = rpc(&owner, cancel.clone());
    assert_eq!(retry["state"], "cancelled", "{retry}");
    assert!(retry["cancel_requested_ms"].as_u64().is_some(), "{retry}");
    assert_eq!(
        retry["cancel_requested_ms"],
        cancelled["cancel_requested_ms"]
    );
    assert_eq!(rpc(&owner, cancel), retry);
    let logs = rpc(&owner, json!({"v":1,"op":"logs","id":FIRST}));
    assert_eq!(logs["stdout"]["text"], "primary started\n", "{logs}");
    assert_eq!(rpc(&owner, reconnect), page, "retry changed watch history");
    assert_eq!(
        rpc(
            &owner,
            json!({"v":1,"op":"watch","after":page["next_cursor"]})
        )["events"],
        json!([])
    );
}

#[test]
fn completion_waits_for_a_child_that_closed_its_logs() {
    completion_waits_for_a_redirected_child("main-group");
}

#[cfg(target_os = "macos")]
#[test]
fn completion_waits_for_a_redirected_child_in_another_group() {
    completion_waits_for_a_redirected_child("other-group");
}

#[cfg(target_os = "macos")]
#[test]
fn deadline_stops_a_redirected_child_after_the_launcher_exits() {
    let audited_signaling =
        unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"proc_signal_with_audittoken".as_ptr()) };
    if audited_signaling.is_null() {
        return;
    }
    let fixture = Fixture::new();
    let (state, _, workspace) = launch_redirected_child(&fixture, "other-group", Some(2));
    let session = read_pid(&workspace.join("launcher"));
    let child = read_pid(&workspace.join("child-pid"));
    let receipt = wait_for_receipt(&state, FIRST, "cancelled");
    assert_eq!(receipt["stop_reason"], "timeout", "{receipt}");
    assert!(receipt["timeout_expired_ms"].is_u64(), "{receipt}");
    assert_eq!(receipt["exit_code"], 0, "{receipt}");
    assert_ne!(unsafe { libc::getsid(child) }, session);
}

fn completion_waits_for_a_redirected_child(grouping: &str) {
    let fixture = Fixture::new();
    let (_, owner, workspace) = launch_redirected_child(&fixture, grouping, None);
    // Keep the child alive for several controller polls after the launcher
    // and the log streams have closed.
    let deadline = Instant::now() + Duration::from_millis(600);
    while Instant::now() < deadline {
        let status = rpc(&owner, json!({"v":1,"op":"status","id":FIRST}));
        assert_eq!(status["state"], "running", "{status}");
        assert_eq!(status["activity"]["live"], true, "{status}");
        sleep(Duration::from_millis(20));
    }
    let collect = json!({"v":1,"op":"collect-snapshot","id":FIRST});
    let unavailable = endpoint(&owner, &collect, false).unwrap();
    assert_eq!(unavailable["ok"], false, "{unavailable}");

    fs::write(workspace.join("release"), b"").unwrap();
    wait_exit(&owner, FIRST);
    let manifest = rpc(&owner, collect);
    assert_eq!(
        manifest["files"][0]["sha256"],
        format!("{:x}", Sha256::digest(b"finished"))
    );
}

fn read_pid(path: &Path) -> libc::pid_t {
    fs::read_to_string(path).unwrap().trim().parse().unwrap()
}

fn launch_redirected_child(
    fixture: &Fixture,
    grouping: &str,
    timeout_seconds: Option<u64>,
) -> (PathBuf, PathBuf, PathBuf) {
    let (state, owner, _) = cancellation_worker(fixture);
    let script = br#"set -eu
if [ "$1" = child ]; then
    printf '%s\n' "$$" > child-pid
    : > child-ready
    remaining=600
    until [ -f release ]; do
        [ -d "$PWD" ] && [ "$remaining" -gt 0 ] || exit 98
        /bin/sleep 0.05
        remaining=$((remaining - 1))
    done
    printf 'finished' > result.txt
    exit
fi
exec 3>processes
printf '%s\n' "$$" > launcher
printf 'pending' > result.txt
if [ "$1" = other-group ]; then
    /usr/bin/perl -MPOSIX -e '
        defined POSIX::setpgid(0, 0) or die "create auxiliary group: $!";
        exec "/bin/sh", @ARGV or die "start auxiliary child: $!";
    ' "$0" child </dev/null >/dev/null 2>&1 3>&- &
else
    /bin/sh "$0" child </dev/null >/dev/null 2>&1 3>&- &
fi
"#;
    stage_task(&owner, FIRST, script);
    let workspace = state.join("workspaces").join(FIRST);
    let mut launcher_pipe = process_pipe(&workspace);
    let mut request = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task",grouping],"outputs":["result.txt"]});
    if let Some(seconds) = timeout_seconds {
        request["timeout_seconds"] = json!(seconds);
    }
    let execution = rpc(&owner, request);
    assert_eq!(execution["state"], "running");

    let deadline = Instant::now() + Duration::from_secs(10);
    while !workspace.join("child-ready").exists() || pipe_has_writer(&mut launcher_pipe) {
        assert!(
            Instant::now() < deadline,
            "launcher did not leave its child running"
        );
        sleep(Duration::from_millis(20));
    }
    if grouping == "other-group" {
        let launcher = read_pid(&workspace.join("launcher"));
        let child = read_pid(&workspace.join("child-pid"));
        assert_ne!(child, launcher);
        assert_eq!(unsafe { libc::getpgid(child) }, child);
        assert_eq!(unsafe { libc::getsid(child) }, launcher);
    }
    (state, owner, workspace)
}

#[test]
fn unknown_and_foreign_jobs_share_an_unavailable_response() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    let unavailable = json!({
        "v": 1,
        "ok": false,
        "code": "rejected",
        "error": "job is unavailable to this submitter and worker",
    });
    let assert_unavailable = |config| {
        for op in [
            "status",
            "logs",
            "launch",
            "collect",
            "clean",
            "release",
            "exec-snapshot",
            "cancel",
            "collect-snapshot",
            "verify-collection",
            "read-output",
            "clean-snapshot",
            "discard-snapshot",
        ] {
            let request = json!({"v": 1, "op": op, "id": FIRST});
            let reply = endpoint(config, &request, false).unwrap();
            assert_eq!(reply, unavailable, "{op}");
        }
    };
    assert_unavailable(&owner);
    assert!(!state.join("control").join(FIRST).exists());

    stage_task(&owner, FIRST, b"exit 0\n");
    assert_unavailable(&foreign);
    assert_eq!(
        rpc(&owner, json!({"v": 1, "op": "status", "id": FIRST}))["state"],
        "staged"
    );

    fs::write(state.join("control").join(FIRST).join("receipt.json"), b"{").unwrap();
    let cancel = json!({"v": 1, "op": "cancel", "id": FIRST});
    let reply = endpoint(&owner, &cancel, false).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .starts_with("invalid receipt:"),
        "{reply}"
    );

    std::os::unix::fs::symlink(state.join("missing"), state.join("control").join(SECOND)).unwrap();
    let cancel = json!({"v": 1, "op": "cancel", "id": SECOND});
    let reply = endpoint(&owner, &cancel, false).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .starts_with("unsafe private directory:"),
        "{reply}"
    );
}

#[test]
fn staged_cancellation_prevents_execution_and_retains_history_after_discard() {
    let fixture = Fixture::new();
    let (state, owner, _) = cancellation_worker(&fixture);
    let script = b"exit 0\n";
    stage_task(&owner, FIRST, script);
    let cancel = json!({"v":1,"op":"cancel","id":FIRST});
    let cancelled = rpc(&owner, cancel.clone());
    assert_eq!(cancelled["state"], "cancelled", "{cancelled}");
    assert_eq!(cancelled["invocations"], 0, "{cancelled}");
    let execution = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],"outputs":[]});
    assert_eq!(endpoint(&owner, &execution, false).unwrap()["ok"], false);
    assert_eq!(rpc(&owner, cancel), cancelled);
    let workspace = state.join("workspaces").join(FIRST);
    assert_eq!(fs::read(workspace.join("task")).unwrap(), script);
    let discarded = rpc(&owner, json!({"v":1,"op":"discard-snapshot","id":FIRST}));
    assert_eq!(discarded["state"], "cleaned", "{discarded}");
    assert_eq!(discarded["invocations"], 0, "{discarded}");
    assert!(!workspace.exists());
    let page = rpc(&owner, json!({"v":1,"op":"watch"}));
    let kinds: Vec<_> = page["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|event| {
            assert_eq!(event["job_id"], FIRST, "{event}");
            event["kind"].as_str().unwrap()
        })
        .collect();
    assert_eq!(kinds, ["staged", "cancelled", "cleaning", "cleaned"]);
}

#[test]
fn verified_spawn_failure_can_be_discarded_and_a_fresh_id_runs_once() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    let missing = format!("/__voff_missing_interpreter_{}", std::process::id());
    assert!(!Path::new(&missing).exists());
    fixture.write("launch-standard", &format!("#!{missing}\nexit 99\n"), 0o700);
    let task = b"printf 'workload ran\n' >> output.txt\n";
    stage_task(&owner, FIRST, task);
    let execute = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],
        "outputs":["output.txt"]});
    endpoint(&owner, &execute, true);
    wait_for_receipt(&state, FIRST, "not_started");
    let status = json!({"v":1,"op":"status","id":FIRST});
    let terminal = rpc(&owner, status.clone());
    assert_eq!(terminal["state"], "not_started", "{terminal}");
    assert_eq!(terminal["not_started_reason"], "launcher_start_failed");
    assert!(terminal["finished_ms"].is_u64(), "{terminal}");
    assert!(terminal["exit_code"].is_null(), "{terminal}");
    assert!(terminal["signal"].is_null(), "{terminal}");
    assert_eq!(terminal["invocations"], 0, "{terminal}");
    let workspace = state.join("workspaces").join(FIRST);
    assert!(!workspace.join("output.txt").exists());
    let logs = json!({"v":1,"op":"logs","id":FIRST});
    let retained_logs = rpc(&owner, logs.clone());
    for stream in ["stdout", "stderr"] {
        assert_eq!(retained_logs[stream]["total_bytes"], 0);
        assert_eq!(retained_logs[stream]["available"], true);
    }

    let watch = json!({"v":1,"op":"watch"});
    let before = rpc(&owner, watch.clone());
    let event = before["events"].as_array().unwrap().last().unwrap();
    assert_eq!(event["kind"], "not_started");
    assert_eq!(event["not_started_reason"], terminal["not_started_reason"]);
    assert_eq!(event["finished_ms"], terminal["finished_ms"]);
    assert!(event["exit_code"].is_null(), "{event}");
    assert!(event["signal"].is_null(), "{event}");

    fixture.write(
        "launch-standard",
        "#!/bin/sh\nshift 2\nexec \"$@\"\n",
        0o700,
    );
    let replay = rpc(&owner, execute.clone());
    assert_eq!(replay["state"], "not_started", "{replay}");
    assert_eq!(replay["not_started_reason"], terminal["not_started_reason"]);
    let mut changed = execute.clone();
    changed["outputs"] = json!([]);
    assert_eq!(endpoint(&owner, &changed, false).unwrap()["ok"], false);
    let ordinary_discard = json!({"v":1,"op":"discard-snapshot","id":FIRST});
    assert_eq!(
        endpoint(&owner, &ordinary_discard, false).unwrap()["ok"],
        false
    );
    let discard = json!({"v":1,"op":"discard-failed-snapshot","id":FIRST});
    assert_eq!(endpoint(&foreign, &discard, false).unwrap()["ok"], false);
    assert_eq!(fs::read(workspace.join("task")).unwrap(), task);
    assert!(!workspace.join("output.txt").exists());

    let deadline = Instant::now() + Duration::from_secs(10);
    let cleaned = loop {
        let reply = endpoint(&owner, &discard, false).unwrap();
        if reply["ok"] == true {
            break reply["result"].clone();
        }
        assert!(
            Instant::now() < deadline
                && reply["error"].as_str().unwrap().contains("execution lease"),
            "{reply}"
        );
        sleep(Duration::from_millis(20));
    };
    assert_eq!(cleaned["state"], "cleaned", "{cleaned}");
    assert_eq!(cleaned["discarded_failed"], true);
    assert_eq!(
        cleaned["not_started_reason"],
        terminal["not_started_reason"]
    );
    assert_eq!(cleaned["finished_ms"], terminal["finished_ms"]);
    assert_eq!(cleaned["invocations"], 0);
    assert!(!workspace.exists());
    assert_eq!(rpc(&owner, discard), cleaned);
    assert_eq!(rpc(&owner, execute.clone()), cleaned);
    assert_eq!(rpc(&owner, status)["state"], "cleaned");
    assert_eq!(rpc(&owner, logs), retained_logs);
    let after = rpc(&owner, watch);
    let before = before["events"].as_array().unwrap();
    let after = after["events"].as_array().unwrap();
    assert_eq!(&after[..before.len()], before);
    let cleanup = &after[before.len()..];
    assert_eq!(cleanup.len(), 2);
    for (event, state) in cleanup.iter().zip(["cleaning", "cleaned"]) {
        assert_eq!(event["state"], state);
        assert_eq!(event["not_started_reason"], terminal["not_started_reason"]);
        assert_eq!(event["finished_ms"], terminal["finished_ms"]);
        assert_eq!(event["discarded_failed"], true);
    }

    stage_task(&owner, SECOND, task);
    let mut fresh = execute;
    fresh["id"] = json!(SECOND);
    rpc(&owner, fresh.clone());
    wait_exit(&owner, SECOND);
    assert_eq!(rpc(&owner, fresh)["invocations"], 1);
    assert_eq!(
        fs::read(state.join("workspaces").join(SECOND).join("output.txt")).unwrap(),
        b"workload ran\n"
    );
}

#[test]
fn controller_death_preserves_uncertainty_and_allows_explicit_diagnostic_reads() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    fixture.write(
        "launch-standard",
        r#"#!/bin/sh
set -eu
test "$1" = "$PWD"
shift 2
# This fake launcher is the controller's direct child. Exec preserves the
# parent relationship so the task can verify it and kill only its controller.
exec "$@" "$PPID"
"#,
        0o700,
    );
    stage_task(
        &owner,
        FIRST,
        br#"set -eu
test "$PPID" -gt 1
test "$PPID" = "$1"
printf 'one execution\n' >> invocation.txt
kill -KILL "$1"
# Stay alive until the fixture has retrieved the partial output. Bound the
# wait so a failed test leaves no persistent workload.
remaining=200
while [ ! -f continue-writing ] && [ "$remaining" -gt 0 ]; do
    /bin/sleep 0.05
    remaining=$((remaining - 1))
done
test -f continue-writing
printf 'continued writing\n' >> invocation.txt
"#,
    );
    let execute = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],
        "outputs":["invocation.txt"]});
    rpc(&owner, execute.clone());
    let status = json!({"v":1,"op":"status","id":FIRST});
    let deadline = Instant::now() + Duration::from_secs(10);
    let uncertain = loop {
        let view = rpc(&owner, status.clone());
        if view["state"] == "uncertain" {
            break view;
        }
        assert_eq!(view["state"], "running", "{view}");
        assert!(Instant::now() < deadline, "controller survived: {view}");
        sleep(Duration::from_millis(20));
    };
    assert_eq!(uncertain["uncertainty_reason"], "controller_lease_lost");
    assert!(uncertain["not_started_reason"].is_null());
    assert!(uncertain["exit_code"].is_null());
    assert!(uncertain["signal"].is_null());
    let replay = rpc(&owner, execute);
    assert_eq!(replay["state"], "uncertain");
    assert_eq!(
        replay["uncertainty_reason"],
        uncertain["uncertainty_reason"]
    );
    let watch = json!({"v":1,"op":"watch"});
    let before_watch = rpc(&owner, watch.clone());
    let events = before_watch["events"].as_array().unwrap();
    let last_event = events.last().unwrap();
    assert_eq!(last_event["state"], "uncertain");
    assert_eq!(last_event["uncertainty_reason"], "controller_lease_lost");
    let receipt_path = state.join("control").join(FIRST).join("receipt.json");
    let before_receipt = fs::read(&receipt_path).unwrap();
    let initial_output = b"one execution\n";
    let inspect =
        json!({"v":1,"op":"inspect-diagnostic-output","id":FIRST,"path":"invocation.txt"});
    let read = json!({"v":1,"op":"read-diagnostic-output-file","id":FIRST,"path":"invocation.txt",
        "offset":0,"limit":initial_output.len()});
    for request in [&inspect, &read] {
        let refused = endpoint(&foreign, request, false).unwrap();
        assert_eq!(refused["ok"], false, "{refused}");
        assert_eq!(
            refused["error"],
            "job is unavailable to this submitter and worker"
        );
    }
    let metadata = rpc(&owner, inspect);
    assert_eq!(
        metadata["file"],
        json!({"path":"invocation.txt","size":initial_output.len(),
            "sha256":format!("{:x}", Sha256::digest(initial_output)),"executable":false})
    );
    let chunk = rpc(&owner, read);
    assert_eq!(chunk["data_hex"], "6f6e6520657865637574696f6e0a");
    for reply in [metadata, chunk] {
        assert_eq!(reply["id"], FIRST);
        assert_eq!(reply["diagnostic_copy"], true);
        assert_eq!(reply["state"], "uncertain");
        assert_eq!(reply["uncertainty_reason"], "controller_lease_lost");
        assert_eq!(reply.get("exit_code"), Some(&Value::Null));
        assert_eq!(reply.get("signal"), Some(&Value::Null));
        assert!(reply.get("manifest_sha256").is_none(), "{reply}");
    }
    assert_eq!(fs::read(&receipt_path).unwrap(), before_receipt);
    assert_eq!(rpc(&owner, watch), before_watch);

    for request in [
        json!({"v":1,"op":"inspect-output","id":FIRST,"path":"invocation.txt"}),
        json!({"v":1,"op":"read-output-file","id":FIRST,"path":"invocation.txt",
            "offset":0,"limit":initial_output.len()}),
        json!({"v":1,"op":"collect-snapshot","id":FIRST}),
        json!({"v":1,"op":"discard-snapshot","id":FIRST}),
        json!({"v":1,"op":"discard-failed-snapshot","id":FIRST}),
        json!({"v":1,"op":"discard-incomplete-snapshot","id":FIRST}),
    ] {
        let refused = endpoint(&owner, &request, false).unwrap();
        assert_eq!(refused["ok"], false, "{request}: {refused}");
    }

    let workspace = state.join("workspaces").join(FIRST);
    let marker = workspace.join("invocation.txt");
    assert_eq!(fs::read(&marker).unwrap(), initial_output);
    fs::write(workspace.join("continue-writing"), b"").unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while fs::read(&marker).unwrap() != b"one execution\ncontinued writing\n" {
        assert!(
            Instant::now() < deadline,
            "the surviving task did not write"
        );
        sleep(Duration::from_millis(20));
    }
    assert_eq!(fs::read(receipt_path).unwrap(), before_receipt);
}

#[test]
fn controller_death_with_a_durable_unclaimed_launch_recovers_as_not_started() {
    let fixture = Fixture::new();
    let (state, owner, _) = cancellation_worker(&fixture);
    stage_task(
        &owner,
        FIRST,
        b"printf 'unexpected execution\\n' > invocation.txt\n",
    );
    let control = state.join("control").join(FIRST);
    let receipt_path = control.join("receipt.json");
    let mut receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    // Seed the trusted fields normally published atomically by dispatch. Hold
    // the real registry lock so the real controller cannot claim the spawn.
    receipt["state"] = json!("running");
    receipt["accepted_ms"] = receipt["staged_ms"].clone();
    receipt["launch_stage"] = json!("before_spawn");
    receipt["claimed"] = json!(false);
    receipt["controller_cancellation"] = json!(true);
    receipt["mode"] = json!("standard");
    receipt["argv"] = json!(["/bin/sh", "task"]);
    receipt["outputs"] = json!(["invocation.txt"]);
    receipt["standard_profile_pinned"] = json!(true);
    receipt["policy_sha256"] = json!(format!("{:x}", Sha256::digest(STANDARD_PROFILE)));
    let launcher = fixture.0.join("launch-standard");
    receipt["launcher"] = json!(launcher);
    receipt["launcher_sha256"] =
        json!(format!("{:x}", Sha256::digest(fs::read(launcher).unwrap())));
    fs::write(&receipt_path, receipt.to_string()).unwrap();
    let profile = control.join("standard-profile.json");
    fs::write(&profile, STANDARD_PROFILE).unwrap();
    fs::set_permissions(profile, Permissions::from_mode(0o400)).unwrap();
    let registry = File::open(state.join("registry.lock")).unwrap();
    assert_eq!(
        unsafe { libc::flock(registry.as_raw_fd(), libc::LOCK_EX) },
        0
    );
    let lease = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(control.join("lease.lock"))
        .unwrap();
    let fd = lease.as_raw_fd();
    assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX) }, 0);
    let mut controller = Command::new(binary());
    controller
        .arg("execute")
        .arg(&owner)
        .arg(FIRST)
        .env_clear()
        .env("VOFF_EXECUTION_LEASE", fd.to_string());
    // Only the controller launched by this fixture inherits the job lease.
    unsafe {
        controller.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut controller = controller.spawn().unwrap();
    assert!(controller.try_wait().unwrap().is_none());
    controller.kill().unwrap();
    assert!(!controller.wait().unwrap().success());
    drop(lease);
    drop(registry);

    let status = json!({"v":1,"op":"status","id":FIRST});
    let view = rpc(&owner, status);
    assert_eq!(view["state"], "not_started", "{view}");
    assert_eq!(view["not_started_reason"], "controller_lease_lost");
    assert!(view["finished_ms"].is_u64());
    assert_eq!(view["invocations"], 0);
    assert!(!control.join("invocations.log").exists());
    assert!(!state
        .join("workspaces")
        .join(FIRST)
        .join("invocation.txt")
        .exists());
}

#[test]
fn runtime_timeout_preserves_declared_outputs_until_explicit_discard() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    stage_task(
        &owner,
        FIRST,
        b"printf partial >report.txt\nprintf 'deadline fixture\n' >&2\nexec /bin/sleep 30\n",
    );
    rpc(
        &owner,
        json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],
        "timeout_seconds":1,"outputs":["report.txt","missing.txt"]}),
    );
    let before = wait_for_receipt(&state, FIRST, "cancelled");
    assert_eq!(before["stop_reason"], "timeout");
    let ordinary = json!({"v":1,"op":"discard-snapshot","id":FIRST});
    let response = endpoint(&owner, &ordinary, false).unwrap();
    assert_eq!(response["ok"], false, "{response}");
    assert!(response["error"]
        .as_str()
        .unwrap()
        .contains("voff retrieve"));
    let collect = json!({"v":1,"op":"collect-snapshot","id":FIRST});
    let response = endpoint(&owner, &collect, false).unwrap();
    assert_eq!(response["ok"], false, "{response}");
    assert!(response["error"]
        .as_str()
        .unwrap()
        .contains("voff retrieve"));
    let inspect = json!({"v":1,"op":"inspect-output","id":FIRST,"path":"report.txt"});
    assert_eq!(
        rpc(&owner, inspect)["file"]["sha256"],
        format!("{:x}", Sha256::digest(b"partial"))
    );
    let logs = json!({"v":1,"op":"logs","id":FIRST});
    let before_logs = rpc(&owner, logs.clone());
    assert_eq!(before_logs["stderr"]["text"], "deadline fixture\n");

    let discard = json!({"v":1,"op":"discard-failed-snapshot","id":FIRST});
    assert_eq!(endpoint(&foreign, &discard, false).unwrap()["ok"], false);
    // The controller may still hold its lease immediately after publishing.
    let deadline = Instant::now() + Duration::from_secs(5);
    let cleaned = loop {
        let response = endpoint(&owner, &discard, false).unwrap();
        if response["ok"] == true {
            break response["result"].clone();
        }
        assert!(
            response["error"]
                .as_str()
                .unwrap()
                .contains("still holds the execution lease"),
            "{response}"
        );
        assert!(Instant::now() < deadline, "{response}");
        sleep(Duration::from_millis(20));
    };
    assert_eq!(cleaned["state"], "cleaned");
    assert_eq!(cleaned["discarded_failed"], true);
    for field in [
        "stop_reason",
        "timeout_expired_ms",
        "started_ms",
        "finished_ms",
        "exit_code",
        "signal",
    ] {
        assert_eq!(cleaned[field], before[field], "{field}");
    }
    assert!(!state.join("workspaces").join(FIRST).exists());
    assert_eq!(rpc(&owner, discard), cleaned);
    assert_eq!(rpc(&owner, logs), before_logs);
}

#[test]
fn failed_snapshot_with_a_missing_output_can_be_inspected_and_discarded_after_reconnect() {
    let fixture = Fixture::new();
    let (state, owner, _) = cancellation_worker(&fixture);
    stage_task(
        &owner,
        FIRST,
        b"printf partial >first.bin\nprintf 'synthetic failure\\n' >&2\nexit 42\n",
    );
    let execute = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],
        "outputs":["first.bin","second.bin"]});
    rpc(&owner, execute);
    wait_for_receipt(&state, FIRST, "completed");
    let status = json!({"v":1,"op":"status","id":FIRST});
    let before = rpc(&owner, status.clone());
    assert_eq!(before["exit_code"], 42, "{before}");
    assert_eq!(before["invocations"], 1, "{before}");

    let collect = json!({"v":1,"op":"collect-snapshot","id":FIRST});
    let reply = endpoint(&owner, &collect, false).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(
        reply["error"]
            .as_str()
            .unwrap()
            .contains("cannot open declared output \"second.bin\""),
        "{reply}"
    );
    let receipt_path = state.join("control").join(FIRST).join("receipt.json");
    let preserved_receipt = fs::read(&receipt_path).unwrap();
    let inspect = json!({"v":1,"op":"inspect-output","id":FIRST,"path":"first.bin"});
    let read = json!({"v":1,"op":"read-output-file","id":FIRST,"path":"first.bin",
        "offset":0,"limit":7});
    let report_digest = format!("{:x}", Sha256::digest(b"partial"));
    for _ in 0..2 {
        let metadata = rpc(&owner, inspect.clone());
        assert_eq!(metadata["id"], FIRST);
        assert_eq!(metadata["state"], "completed");
        assert_eq!(metadata["exit_code"], 42);
        assert_eq!(
            metadata["file"],
            json!({"path":"first.bin","size":7,"sha256":report_digest,"executable":false})
        );
        assert!(metadata.get("manifest_sha256").is_none(), "{metadata}");
        let chunk = rpc(&owner, read.clone());
        assert_eq!(chunk["data_hex"], "7061727469616c");
        assert!(chunk.get("manifest_sha256").is_none(), "{chunk}");
    }
    assert_eq!(endpoint(&owner, &collect, false).unwrap(), reply);
    let clean = json!({"v":1,"op":"clean-snapshot","id":FIRST,"manifest_sha256":report_digest});
    assert_eq!(
        endpoint(&owner, &clean, false).unwrap()["error"],
        "cleanup requires the sealed output manifest SHA-256"
    );
    assert_eq!(fs::read(&receipt_path).unwrap(), preserved_receipt);

    let ordinary_discard = json!({"v":1,"op":"discard-snapshot","id":FIRST});
    let reply = endpoint(&owner, &ordinary_discard, false).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    let workspace = state.join("workspaces").join(FIRST);
    assert_eq!(fs::read(workspace.join("first.bin")).unwrap(), b"partial");

    let logs = json!({"v":1,"op":"logs","id":FIRST});
    let before_logs = rpc(&owner, logs.clone());
    assert_eq!(before_logs["stderr"]["text"], "synthetic failure\n");
    let discard = json!({"v":1,"op":"discard-failed-snapshot","id":FIRST});
    let discarded = rpc(&owner, discard.clone());
    assert_eq!(discarded["state"], "cleaned", "{discarded}");
    assert_eq!(discarded["discarded_failed"], true, "{discarded}");
    assert!(discarded["output_manifest_sha256"].is_null(), "{discarded}");
    assert!(!workspace.exists());
    assert_eq!(rpc(&owner, discard), discarded);
    assert_eq!(rpc(&owner, logs), before_logs);
    let after = rpc(&owner, status);
    assert_eq!(after["state"], "cleaned", "{after}");
    assert_eq!(after["discarded_failed"], true, "{after}");
    for field in ["exit_code", "invocations", "manifest_sha256"] {
        assert_eq!(after[field], before[field], "{field}: {after}");
    }
}

#[test]
fn successful_standard_snapshot_with_a_missing_output_can_be_retrieved_and_discarded() {
    let fixture = Fixture::new();
    let (state, owner, foreign) = cancellation_worker(&fixture);
    stage_task(
        &owner,
        FIRST,
        b"printf 'report\n' >report.txt\nprintf 'fixture complete\n' >&2\n",
    );
    let execute = json!({"v":1,"op":"exec-snapshot","id":FIRST,
        "mode":"standard","profile":STANDARD_PROFILE,"argv":["/bin/sh","task"],
        "outputs":["report.txt","missing.txt"]});
    rpc(&owner, execute.clone());
    let before = wait_exit(&owner, FIRST);

    let collect = json!({"v":1,"op":"collect-snapshot","id":FIRST});
    let reply = endpoint(&owner, &collect, false).unwrap();
    assert_eq!(reply["ok"], false, "{reply}");
    let error = reply["error"].as_str().unwrap();
    assert!(error.contains("Present paths [\"report.txt\"]"), "{reply}");
    assert!(error.contains("Missing paths [\"missing.txt\"]"), "{reply}");

    let inspect = json!({"v":1,"op":"inspect-output","id":FIRST,"path":"report.txt"});
    let read = json!({"v":1,"op":"read-output-file","id":FIRST,"path":"report.txt",
        "offset":0,"limit":7});
    let report_digest = format!("{:x}", Sha256::digest(b"report\n"));
    let metadata = rpc(&owner, inspect);
    assert_eq!(
        metadata["file"],
        json!({"path":"report.txt","size":7,"sha256":report_digest,"executable":false})
    );
    assert_eq!(rpc(&owner, read)["data_hex"], "7265706f72740a");

    for op in ["discard-snapshot", "discard-failed-snapshot"] {
        let reply = endpoint(&owner, &json!({"v":1,"op":op,"id":FIRST}), false).unwrap();
        assert_eq!(reply["ok"], false, "{op}: {reply}");
    }
    let discard = json!({"v":1,"op":"discard-incomplete-snapshot","id":FIRST});
    let refused = endpoint(&foreign, &discard, false).unwrap();
    assert_eq!(refused["ok"], false, "{refused}");
    assert_eq!(
        refused["error"],
        "job is unavailable to this submitter and worker"
    );
    let workspace = state.join("workspaces").join(FIRST);
    assert_eq!(fs::read(workspace.join("report.txt")).unwrap(), b"report\n");
    let logs = json!({"v":1,"op":"logs","id":FIRST});
    let before_logs = rpc(&owner, logs.clone());
    assert_eq!(before_logs["stderr"]["text"], "fixture complete\n");
    let watch = json!({"v":1,"op":"watch"});
    let before_watch = rpc(&owner, watch.clone());

    // The terminal receipt can become visible before the controller releases its lease.
    let deadline = Instant::now() + Duration::from_secs(5);
    let cleaned = loop {
        let reply = endpoint(&owner, &discard, false).unwrap();
        if reply["ok"] == true {
            break reply["result"].clone();
        }
        assert!(
            Instant::now() < deadline
                && reply["error"].as_str().unwrap().contains("execution lease"),
            "{reply}"
        );
        sleep(Duration::from_millis(20));
    };
    assert_eq!(cleaned["state"], "cleaned", "{cleaned}");
    assert_eq!(cleaned["discarded_incomplete"], true, "{cleaned}");
    assert_eq!(cleaned["incomplete_present"], json!(["report.txt"]));
    assert_eq!(cleaned["incomplete_absent"], json!(["missing.txt"]));
    assert!(cleaned["output_manifest_sha256"].is_null(), "{cleaned}");
    for field in ["exit_code", "signal", "invocations", "finished_ms"] {
        assert_eq!(cleaned[field], before[field], "{field}: {cleaned}");
    }
    assert!(!workspace.exists());
    assert_eq!(rpc(&owner, discard), cleaned);
    assert_eq!(rpc(&owner, execute), cleaned);
    assert_eq!(rpc(&owner, logs), before_logs);
    let mut status = rpc(&owner, json!({"v":1,"op":"status","id":FIRST}));
    let activity = status.as_object_mut().unwrap().remove("activity").unwrap();
    assert_eq!(activity["live"], false);
    assert_eq!(status, cleaned);
    let after_watch = rpc(&owner, watch);
    let before_events = before_watch["events"].as_array().unwrap();
    let after_events = after_watch["events"].as_array().unwrap();
    assert_eq!(&after_events[..before_events.len()], before_events);
    let cleanup_events = &after_events[before_events.len()..];
    assert_eq!(cleanup_events.len(), 2);
    for (event, state) in cleanup_events.iter().zip(["cleaning", "cleaned"]) {
        assert_eq!(event["state"], state);
        assert_eq!(event["discarded_incomplete"], true);
        assert_eq!(event["exit_code"], 0);
    }
}

#[test]
fn watch_recovers_job_outcomes_after_all_endpoints_disconnect() {
    let fixture = Fixture::new();
    let launcher = fixture.write(
        "build",
        r#"#!/bin/sh
set -eu
gate=${0%/*}/release
n=0
while [ ! -e "$gate" ]; do
  [ -d "${gate%/*}" ] || exit 99
  [ "$n" -lt 200 ] || exit 99
  /bin/sleep 0.1
  n=$((n + 1))
done
case "$(/bin/cat input.txt)" in
  alpha) printf 'quiet result\n' > artifact.txt ;;
  beta)
    if [ -e send-signal ]; then
      kill -TERM "$$"
    fi
    exit 23
    ;;
  *) exit 98 ;;
esac
"#,
        0o700,
    );
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success());
    let account = String::from_utf8(account.stdout).unwrap();
    let state = fixture.0.join("state");
    let config = fixture.write(
        "worker.json",
        &json!({"state_dir":state,"worker":"test-worker","submitter":"test-owner",
        "account":account.trim(),"launcher":launcher})
        .to_string(),
        0o600,
    );
    let jobs = [
        (FIRST, "alpha\n", "success", Some(0), None),
        (SECOND, "beta\n", "failure", Some(23), None),
        (
            "cccccccccccccccccccccccccccccccc",
            "beta\n",
            "signal",
            None,
            Some(libc::SIGTERM),
        ),
    ];
    for (id, input, reason, _, signal) in jobs {
        rpc(
            &config,
            json!({"v":1,"op":"stage","id":id,"topic":"watch","reason":reason,
            "requested_by":"fixture","input":input}),
        );
        if signal.is_some() {
            fs::write(state.join("workspaces").join(id).join("send-signal"), "").unwrap();
        }
        let launch = rpc(
            &config,
            json!({"v":1,"op":"launch","id":id,"target":"artifact","token":TOKEN}),
        );
        assert_eq!(launch["state"], "running", "{launch}");
    }
    let baseline = rpc(&config, json!({"v":1,"op":"watch"}));
    assert_eq!(baseline["has_more"], false, "{baseline}");
    let baseline_events = baseline["events"].as_array().unwrap();
    assert!(!baseline_events.is_empty(), "{baseline}");
    assert!(
        baseline_events
            .iter()
            .all(|event| event["kind"] != "completed"),
        "{baseline}"
    );
    let saved_cursor = baseline["next_cursor"].as_str().unwrap();
    assert!(!saved_cursor.is_empty());

    // Every request has exited. Read the worker's files to wait without reconnecting.
    fixture.write("release", "", 0o600);
    let deadline = Instant::now() + Duration::from_secs(20);
    for (id, _, _, code, signal) in jobs {
        let path = state.join("control").join(id).join("receipt.json");
        loop {
            let receipt: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
            if receipt["state"] == "completed" {
                assert_eq!(receipt["exit_code"], json!(code), "{receipt}");
                assert_eq!(receipt["signal"], json!(signal), "{receipt}");
                break;
            }
            assert!(Instant::now() < deadline, "job did not finish: {receipt}");
            sleep(Duration::from_millis(30));
        }
    }

    let reconnect = json!({"v":1,"op":"watch","after":saved_cursor});
    let page = rpc(&config, reconnect.clone());
    assert_eq!(page["worker"], "test-worker");
    assert_eq!(page["submitter"], "test-owner");
    assert_eq!(page["account"], account.trim());
    assert_eq!(page["has_more"], false, "{page}");
    let events = page["events"].as_array().unwrap();
    let mut event_ids: HashSet<_> = baseline_events
        .iter()
        .map(|event| event["event_id"].as_str().unwrap())
        .collect();
    for event in events {
        let event_id = event["event_id"].as_str().unwrap();
        assert!(
            !event_id.is_empty() && event_ids.insert(event_id),
            "{event}"
        );
    }
    let finished: Vec<_> = events
        .iter()
        .filter(|event| event["kind"] == "completed")
        .collect();
    assert_eq!(finished.len(), jobs.len(), "{page}");
    for (id, _, reason, code, signal) in jobs {
        let event = finished
            .iter()
            .find(|event| event["job_id"] == id)
            .unwrap_or_else(|| panic!("missing completion for {id}: {page}"));
        assert_eq!(event["state"], "completed", "{event}");
        assert_eq!(event["topic"], "watch", "{event}");
        assert_eq!(event["reason"], reason, "{event}");
        assert_eq!(event["requested_by"], "fixture", "{event}");
        assert_eq!(event.get("exit_code"), Some(&json!(code)), "{event}");
        assert_eq!(event.get("signal"), Some(&json!(signal)), "{event}");
        assert!(
            event["observed_ms"].as_u64().is_some_and(|ms| ms > 0),
            "{event}"
        );
    }
    assert_eq!(
        rpc(&config, reconnect),
        page,
        "retry changed the event IDs or cursor"
    );
    let next_cursor = page["next_cursor"].as_str().unwrap();
    assert_ne!(next_cursor, saved_cursor);
    let consumed = rpc(&config, json!({"v":1,"op":"watch","after":next_cursor}));
    assert_eq!(consumed["events"], json!([]), "{consumed}");
    assert_eq!(consumed["has_more"], false, "{consumed}");
    assert_eq!(consumed["next_cursor"], next_cursor, "{consumed}");
}

#[test]
fn duplicate_dispatch_and_collection_across_endpoint_restarts() {
    let fixture = Fixture::new();
    let launcher = fixture.write(
        "build",
        r#"#!/bin/sh
set -eu
cd "$1"
export TMPDIR="$PWD" LC_ALL=C
marker=${0%/*}
/bin/cat input.txt >> "$marker/observed-invocations"
printf 'invoked\n' >> invocation.log
test "$(/usr/bin/wc -l < invocation.log)" -eq 1
case "$(/bin/cat input.txt)" in
  beta)
    /usr/bin/touch "$marker/beta-started"
    n=0
    while [ ! -e "release-beta" ]; do
      [ "$n" -lt 100 ] || exit 9
      /bin/sleep 0.1
      n=$((n + 1))
    done
    ;;
esac
/usr/bin/tr a-z A-Z < input.txt > artifact.txt
printf 'worker-only edit\n' > input.txt
"#,
        0o700,
    );
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success());
    let account = String::from_utf8(account.stdout).unwrap();
    let config = fixture.write(
        "worker.json",
        &json!({"state_dir":fixture.0.join("state"),
        "worker":"test-worker","submitter":"test-owner","account":account.trim(),
        "launcher":launcher})
        .to_string(),
        0o600,
    );
    let check = rpc(&config, json!({"v":1,"op":"check"}));
    assert_eq!(check["worker"], "test-worker");
    let original = fixture.write("submitter-input.txt", "alpha\n", 0o600);
    let submitted = fs::read_to_string(&original).unwrap();
    for (id, text, reason) in [
        (FIRST, submitted.as_str(), "alpha build"),
        (SECOND, "beta\n", "beta build"),
    ] {
        rpc(
            &config,
            json!({"v":1,"op":"stage","id":id,"topic":"test", "reason":reason,
            "requested_by":"fixture","input":text}),
        );
    }
    let launch = |id| json!({"v":1,"op":"launch","id":id,"target":"artifact","token":TOKEN});
    rpc(&config, launch(SECOND));
    let end = Instant::now() + Duration::from_secs(10);
    while !fixture.0.join("beta-started").is_file() {
        assert!(Instant::now() < end, "sibling launcher did not start");
        sleep(Duration::from_millis(20));
    }
    let release = json!({"v":1,"op":"release","id":SECOND,"primary":FIRST});
    let premature = endpoint(&config, &release, false).unwrap();
    assert_eq!(premature["ok"], false, "{premature}");
    endpoint(&config, &launch(FIRST), true);
    rpc(&config, launch(FIRST));
    let mut changed = launch(FIRST);
    changed["target"] = json!("changed");
    let conflict = endpoint(&config, &changed, false).unwrap();
    assert_eq!(conflict["code"], "conflict", "{conflict}");
    wait_exit(&config, FIRST);
    let collection = json!({"v":1,"op":"collect","id":FIRST});
    endpoint(&config, &collection, true);
    let retained = rpc(&config, collection);
    assert_eq!(retained["artifact"], "ALPHA\n");
    assert_eq!(retained["digest"], ALPHA_SHA);
    assert_eq!(retained["invocations"], 1);
    rpc(
        &config,
        json!({"v":1,"op":"clean","id":FIRST,"digest":ALPHA_SHA}),
    );
    let receipt = rpc(&config, json!({"v":1,"op":"status","id":FIRST}));
    assert_eq!(receipt["state"], "cleaned");
    assert_eq!(receipt["submitter"], "test-owner");
    assert_eq!(receipt["requested_by"], "fixture");
    assert_eq!(receipt["topic"], "test");
    assert_eq!(receipt["reason"], "alpha build");
    assert_eq!(receipt["exit_code"], 0);
    assert_eq!(receipt["invocations"], 1);
    let sibling = rpc(&config, json!({"v":1,"op":"status","id":SECOND}));
    assert_eq!(sibling["state"], "running");
    rpc(&config, release.clone());
    wait_exit(&config, SECOND);
    rpc(&config, release);
    let retained = rpc(&config, json!({"v":1,"op":"collect","id":SECOND}));
    assert_eq!(retained["artifact"], "BETA\n");
    assert_eq!(retained["digest"], BETA_SHA);
    assert_eq!(fs::read(&original).unwrap(), b"alpha\n");
    assert_eq!(
        fs::read_to_string(fixture.0.join("observed-invocations")).unwrap(),
        "beta\nalpha\n"
    );
    rpc(
        &config,
        json!({"v":1,"op":"clean","id":SECOND,"digest":BETA_SHA}),
    );
}

#[test]
fn cli_refuses_unknown_route_before_smoke_dispatch() {
    let fixture = Fixture::new();
    let config = fixture.write(
        "client.json",
        &json!({"state_dir":fixture.0.join("state"),
        "artifact_dir":fixture.0.join("data"),
        "hosts":{"fixture":{"ssh_alias":"test-alias","worker":"test-worker","account":"fixture"}}})
        .to_string(),
        0o600,
    );
    let result = Command::new(binary())
        .args(["smoke", "lifecycle", "--host", "absent", "--config"])
        .arg(config)
        .output()
        .unwrap();
    assert!(!result.status.success());
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("unknown configured worker"), "{}", error);
}

#[test]
fn smoke_help_describes_all_forms_and_rejects_unimplemented_groups() {
    for args in [
        ["smoke", "--help"].as_slice(),
        &["smoke", "lifecycle", "--help"],
        &["smoke", "isolation", "--help"],
        &["smoke", "watch", "--help"],
        &["smoke", "cancel", "--help"],
        &["smoke", "claude", "--help"],
        &["smoke", "glm", "--help"],
        &["smoke", "codex", "--help"],
    ] {
        let result = Command::new(binary()).args(args).output().unwrap();
        assert!(result.status.success(), "{result:?}");
        let help = String::from_utf8_lossy(&result.stdout);
        for phrase in [
            "Usage: voff smoke [lifecycle|isolation|watch|cancel|claude|glm|codex]",
            "full suite",
            "Cancel checks cancellation of a running job",
            "voff smoke cancel --provider claude|glm|codex",
            "--host NAME",
            "--config CLIENT.json",
            "--resume RECEIPT",
        ] {
            assert!(help.contains(phrase), "{help}");
        }
    }

    let result = Command::new(binary())
        .args(["smoke", "providers"])
        .output()
        .unwrap();
    assert!(!result.status.success(), "{result:?}");
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("unknown smoke group providers"), "{error}");
    assert!(
        error.contains("Usage: voff smoke [lifecycle|isolation|watch|cancel|claude|glm|codex]"),
        "{error}"
    );

    for group in ["isolation", "watch", "cancel", "claude", "glm", "codex"] {
        let result = Command::new(binary())
            .args(["smoke", group, "--resume", "/unused-receipt"])
            .output()
            .unwrap();
        assert!(!result.status.success(), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("only available for lifecycle"));
    }
}

#[test]
fn smoke_provider_option_selects_only_cancellation() {
    let fixture = Fixture::new();
    let config = fixture.write(
        "client.json",
        &json!({"state_dir":fixture.0.join("state"),
        "artifact_dir":fixture.0.join("data"),
        "hosts":{"fixture":{"ssh_alias":"test-alias","worker":"test-worker","account":"fixture"}}})
        .to_string(),
        0o600,
    );
    for provider in ["claude", "glm", "codex"] {
        let result = Command::new(binary())
            .args([
                "smoke",
                "cancel",
                "--provider",
                provider,
                "--host",
                "absent",
                "--config",
            ])
            .arg(&config)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{result:?}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("unknown configured worker"));
    }
    for (args, error) in [
        (
            &["--provider", "claude"][..],
            "--provider is only available for cancellation smoke",
        ),
        (
            &["glm", "--provider", "glm"][..],
            "--provider is only available for cancellation smoke",
        ),
        (
            &["cancel", "--provider", "invalid"][..],
            "--provider must be claude, glm or codex",
        ),
        (
            &["cancel", "--provider", "glm", "--provider", "claude"][..],
            "empty or repeated --provider",
        ),
    ] {
        let result = Command::new(binary())
            .arg("smoke")
            .args(args)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{result:?}");
        assert!(
            String::from_utf8_lossy(&result.stderr).contains(error),
            "{result:?}"
        );
    }
}

#[test]
fn smoke_selects_paired_workers_and_an_explicit_client_config_like_status() {
    let fixture = Fixture::new();
    let config_home = fixture.0.join("config");
    let command = || {
        let mut command = Command::new(binary());
        command
            .arg("smoke")
            .env("XDG_CONFIG_HOME", &config_home)
            .env_remove("NONO_CAP_FILE")
            .env_remove("NONO_PROXY_TOKEN")
            .env_remove("VOFF_NONO_CLIENT_CONFIG")
            .env_remove("VOFF_SUBMITTER_SOCKET");
        command
    };
    let error = command().output().unwrap();
    assert!(!error.status.success(), "{error:?}");
    assert!(String::from_utf8_lossy(&error.stderr).contains("no paired workers found"));

    let worker_route = json!({
        "ssh_alias":"test-alias", "worker":"test-worker", "account":"fixture",
        // SSH exits before contacting any endpoint if its explicit config is absent.
        "ssh_config": fixture.0.join("missing-ssh-config"),
    });
    let client_config = |hosts: Value| {
        json!({
            "state_dir": fixture.0.join("state"), "artifact_dir": fixture.0.join("data"),
            "hosts": hosts,
        })
    };
    let pair = |name: &str| {
        let route = config_home.join("voff").join(name);
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&route)
            .unwrap();
        let config = client_config(json!({name: worker_route}));
        fs::write(route.join("client.json"), config.to_string()).unwrap();
    };
    let failed_attempt = |command: &mut Command, expected_host: &str| {
        let output = command.output().unwrap();
        assert!(!output.status.success(), "{output:?}");
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(error.contains("SSH transport failed"), "{error}");
        assert!(error.contains("open user config file"), "{error}");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let path = PathBuf::from(
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("Lifecycle receipt: "))
                .expect("lifecycle receipt path"),
        );
        let receipt: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(receipt["host"], expected_host);
        assert_eq!(receipt["selection"], "lifecycle");
        path
    };

    pair("sole");
    let full = command().output().unwrap();
    let full_stdout = String::from_utf8_lossy(&full.stdout);
    let full_stderr = String::from_utf8_lossy(&full.stderr);
    assert!(!full.status.success(), "{full:?}");
    assert!(full_stdout.contains("Lifecycle receipt: "), "{full_stdout}");
    assert!(full_stdout.contains("Isolation receipt: "), "{full_stdout}");
    assert!(full_stdout.contains("Watch receipt: "), "{full_stdout}");
    assert!(full_stdout.contains("Cancel receipt: "), "{full_stdout}");
    assert!(
        full_stderr.contains("Lifecycle smoke failed"),
        "{full_stderr}"
    );
    assert!(
        full_stderr.contains("Isolation smoke failed"),
        "{full_stderr}"
    );
    assert!(full_stderr.contains("Watch smoke failed"), "{full_stderr}");
    assert!(full_stderr.contains("Cancel smoke failed"), "{full_stderr}");
    assert!(full_stderr.contains("Claude smoke failed"), "{full_stderr}");
    assert!(full_stderr.contains("GLM smoke failed"), "{full_stderr}");
    assert!(full_stderr.contains("Codex smoke failed"), "{full_stderr}");
    let receipt = failed_attempt(command().arg("lifecycle"), "sole");
    assert_eq!(
        failed_attempt(
            command().args(["lifecycle", "--resume"]).arg(&receipt),
            "sole"
        ),
        receipt,
    );
    let resumed = command().arg("--resume").arg(&receipt).output().unwrap();
    assert!(!resumed.status.success(), "{resumed:?}");
    let stdout = String::from_utf8_lossy(&resumed.stdout);
    assert!(stdout.contains("Lifecycle receipt: "), "{stdout}");
    assert!(!stdout.contains("Isolation receipt: "), "{stdout}");
    assert!(!stdout.contains("Cancel receipt: "), "{stdout}");

    pair("backup");
    let error = command().output().unwrap();
    assert!(!error.status.success(), "{error:?}");
    assert!(
        String::from_utf8_lossy(&error.stderr).contains("multiple paired workers (backup, sole)")
    );
    failed_attempt(command().args(["--host", "backup"]), "backup");

    let explicit = fixture.write(
        "external.json",
        &client_config(json!({"external": worker_route})).to_string(),
        0o600,
    );
    failed_attempt(
        command().args(["lifecycle", "--config"]).arg(&explicit),
        "external",
    );
    let cancel = command()
        .args(["cancel", "--config"])
        .arg(&explicit)
        .output()
        .unwrap();
    assert!(!cancel.status.success(), "{cancel:?}");
    let stdout = String::from_utf8_lossy(&cancel.stdout);
    let stderr = String::from_utf8_lossy(&cancel.stderr);
    assert!(stderr.contains("SSH transport failed"), "{stderr}");
    let path = stdout
        .lines()
        .find_map(|line| line.strip_prefix("Cancel receipt: "))
        .expect("cancel receipt path");
    let receipt: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    assert_eq!(receipt["host"], "external");
    assert_eq!(receipt["selection"], "cancel");
    for check in ["Lifecycle", "Isolation", "Watch", "Claude", "GLM", "Codex"] {
        assert!(!stdout.contains(check), "{stdout}");
        assert!(!stderr.contains(check), "{stderr}");
    }
    fs::write(
        &explicit,
        client_config(json!({"external": worker_route, "other": worker_route})).to_string(),
    )
    .unwrap();
    let error = command().arg("--config").arg(&explicit).output().unwrap();
    assert!(!error.status.success(), "{error:?}");
    assert!(String::from_utf8_lossy(&error.stderr).contains("client config has multiple workers"));
    failed_attempt(
        command()
            .arg("--config")
            .arg(&explicit)
            .args(["--host", "other"]),
        "other",
    );

    fs::write(&explicit, client_config(json!({})).to_string()).unwrap();
    let error = command().arg("--config").arg(&explicit).output().unwrap();
    assert!(!error.status.success(), "{error:?}");
    assert!(String::from_utf8_lossy(&error.stderr).contains("client config has no workers"));
}

#[test]
fn an_accepted_execution_uses_its_lease_without_an_authenticated_session() {
    let fixture = Fixture::new();
    let launcher = fixture.write("build", "#!/bin/sh\nexit 0\n", 0o700);
    let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
    assert!(account.status.success());
    let account = String::from_utf8(account.stdout).unwrap();
    let state = fixture.0.join("state");
    let mut policy = json!({
        "state_dir": state, "worker": "test-worker", "submitter": "test-owner",
        "account": account.trim(), "launcher": launcher,
    });
    let config = fixture.write("worker.json", &policy.to_string(), 0o600);
    rpc(
        &config,
        json!({"v":1,"op":"stage","id":FIRST,"topic":"test","reason":"test","input":"alpha\n"}),
    );
    policy.as_object_mut().unwrap().remove("submitter");
    fs::write(&config, policy.to_string()).unwrap();
    let check = endpoint(
        &config,
        &json!({"v":1,"op":"check","submitter":"test-owner"}),
        false,
    )
    .unwrap();
    assert_eq!(check["ok"], false, "{check}");
    assert_eq!(
        check["error"],
        "SSH authentication information is unavailable"
    );

    let control = state.join("control").join(FIRST);
    let receipt_path = control.join("receipt.json");
    let mut receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    receipt["state"] = json!("running");
    receipt["launcher"] = json!(launcher);
    fs::write(&receipt_path, receipt.to_string()).unwrap();
    let lease = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(control.join("lease.lock"))
        .unwrap();
    let fd = lease.as_raw_fd();
    let mut child = Command::new(binary());
    child
        .args(["execute"])
        .arg(&config)
        .arg(FIRST)
        .env_clear()
        .env("VOFF_EXECUTION_LEASE", fd.to_string());
    // Use the inherited open-file description that normally comes from launch.
    unsafe {
        assert_eq!(libc::flock(fd, libc::LOCK_EX), 0);
        child.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let finished = child.output().unwrap();
    assert!(finished.status.success(), "{finished:?}");
    let receipt: Value = serde_json::from_slice(&fs::read(receipt_path).unwrap()).unwrap();
    assert_eq!(receipt["state"], "completed");
    assert_eq!(receipt["submitter"], "test-owner");
    assert_eq!(receipt["exit_code"], 0);
    assert_eq!(receipt["invocations"], 1);
}
