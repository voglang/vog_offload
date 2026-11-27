#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use common::run_in_terminal;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
const MACHINE_NAME: &str = if cfg!(target_os = "macos") {
    "fixture-mac"
} else {
    "fixture-short"
};

struct Fixture {
    root: PathBuf,
    home: PathBuf,
    host_key: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vog-submitter-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        let home = root.join("fixture home");
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(home.join(".ssh"))
            .unwrap();
        fs::write(home.join(".ssh/config"), "personal SSH config\n").unwrap();
        let output = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(root.join("host"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let host_key = root.join("host.pub");
        Self {
            root,
            home,
            host_key,
        }
    }

    fn command(&self) -> Command {
        // Substitute account lookup, local hostname and the OS host key with synthetic inputs.
        // Keep the validation and write paths the same as the embedded script.
        let machine_fixture = r#"
dscl() { printf 'NFSHomeDirectory: %s\n' "$fixture_home"; }
getent() { printf 'fixture:x:%s:%s::%s:/bin/bash\n' "$(id -u)" "$(id -g)" "$fixture_home"; }
scutil() {
    [[ $# == 2 && "$1" == --get && "$2" == LocalHostName && -n "$fixture_local_hostname" ]] || return 1
    printf '%s\n' "$fixture_local_hostname"
}
hostname() {
    [[ $# == 1 && "$1" == -s && -n "$fixture_short_hostname" ]] || return 1
    printf '%s\n' "$fixture_short_hostname"
}
"#;
        let script = include_str!("../scripts/provision-submitter")
            .replacen(r#""$uid" != 0 && "#, "", 1)
            .replacen(
                "host_key=/etc/ssh/ssh_host_ed25519_key.pub",
                "host_key=$fixture_host_key",
                1,
            )
            .replacen(
                "owned_path /etc/ssh directory 0 owner-write",
                r#"owned_path "${fixture_host_key%/*}" directory "$uid" owner-write"#,
                1,
            )
            .replacen(
                r#"owned_path "$host_key" file 0 owner-write"#,
                r#"owned_path "$host_key" file "$uid" owner-write"#,
                1,
            );
        let (setup, remainder) = script.split_once("\npresent() {").unwrap();
        let script = format!(
            "{machine_fixture}\n{setup}\n\
             [[ \"$home\" == \"$fixture_home\" && \"$setup\" == \"$fixture_home/\"* ]] || exit 91\n\
             present() {{{remainder}"
        );
        let mut command = Command::new("/bin/bash");
        command
            .env_clear()
            .env("fixture_home", &self.home)
            .env("fixture_host_key", &self.host_key)
            .env("fixture_local_hostname", "fixture-mac")
            .env("fixture_short_hostname", "fixture-short")
            .args(["--noprofile", "--norc", "-c"])
            .arg(script)
            .arg("voff provision submitter");
        command
    }

    fn configured_command(&self, name: &str, address: &str) -> Command {
        let mut command = self.command();
        command.args([
            "--worker",
            name,
            "--address",
            address,
            "--name",
            "fixture-operator",
        ]);
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn previews_loopback_and_requires_a_pin_for_remote_routes() {
    let fixture = Fixture::new();
    let remote = fixture
        .configured_command("remote", "worker.example")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!remote.status.success(), "{remote:?}");
    assert!(String::from_utf8_lossy(&remote.stderr).contains("requires --host-key FILE"));

    let local = fixture
        .configured_command("local", "localhost")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(local.status.success(), "{local:?}");
    assert!(String::from_utf8_lossy(&local.stdout).contains("vogworker@127.0.0.1:22"));
    assert!(!fixture.home.join(".config").exists());
}

#[test]
fn submitter_prompts_for_missing_route_inputs_and_stops_before_writing() {
    let fixture = Fixture::new();
    let preview = run_in_terminal(
        fixture.command().args(["--worker", "remote", "--preview"]),
        format!("\nworker.example\n{}\n", fixture.host_key.display()).as_bytes(),
    );
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert!(
        prompts.starts_with(&format!("Submitter name [{MACHINE_NAME}]: ")),
        "{prompts}"
    );
    assert!(!prompts.contains("Worker name:"), "{prompts}");
    assert!(prompts.contains("Worker address"), "{prompts}");
    assert!(prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains(&format!("({MACHINE_NAME})")), "{plan}");
    assert!(
        plan.contains("Route remote connects to vogworker@worker.example:22"),
        "{plan}"
    );
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run_in_terminal(
        &mut fixture.command(),
        b"local-operator\nlocal\nlocalhost\nn\n",
    );
    assert!(declined.status.success(), "{declined:?}");
    let prompts = String::from_utf8_lossy(&declined.stderr);
    assert!(
        prompts.starts_with(&format!("Submitter name [{MACHINE_NAME}]: Worker name: ")),
        "{prompts}"
    );
    assert!(prompts.contains("Worker name:"), "{prompts}");
    assert!(prompts.contains("Worker address"), "{prompts}");
    assert!(!prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&declined.stdout);
    assert!(plan.contains("(local-operator)"), "{plan}");
    let route = plan
        .find("Route local connects to vogworker@127.0.0.1:22")
        .unwrap();
    assert!(route < plan.find("Apply this plan?").unwrap(), "{plan}");
    assert!(plan.contains("Setup declined."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.command(), b"\nlocal\n");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(error.contains("setup cancelled"), "{error}");
    assert!(cancelled.stdout.is_empty(), "{cancelled:?}");
    assert!(!fixture.home.join(".config").exists());
}

#[test]
fn hostname_defaults_in_a_preview_and_an_explicit_name_recovers_an_unusable_default() {
    let fixture = Fixture::new();
    let command = || {
        let mut command = fixture.command();
        command
            .args(["--worker", "local", "--address", "localhost", "--preview"])
            .env("fixture_local_hostname", "");
        command
    };
    let fallback = command().output().unwrap();
    assert!(fallback.status.success(), "{fallback:?}");
    assert!(fallback.stderr.is_empty(), "{fallback:?}");
    assert!(String::from_utf8_lossy(&fallback.stdout).contains("(fixture-short)"));

    let mut unavailable = command();
    unavailable.env("fixture_short_hostname", "invalid host");
    let preview = unavailable.output().unwrap();
    assert!(!preview.status.success(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stderr)
        .contains("no usable local hostname. Supply --name NAME"));

    let preview = run_in_terminal(&mut unavailable, b"local-operator\n");
    assert!(preview.status.success(), "{preview:?}");
    assert_eq!(preview.stderr, b"Submitter name: ");
    assert!(String::from_utf8_lossy(&preview.stdout).contains("(local-operator)"));

    let preview = run_in_terminal(unavailable.args(["--name", "flag-operator"]), b"");
    assert!(preview.status.success(), "{preview:?}");
    assert!(preview.stderr.is_empty(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stdout).contains("(flag-operator)"));
}

#[test]
fn omitted_name_retains_the_existing_binding_and_explicit_changes_are_refused() {
    let fixture = Fixture::new();
    let mut initial = fixture.configured_command("local", "localhost");
    assert!(run_in_terminal(&mut initial, b"y\n").status.success());
    let binding = fixture.home.join(".config/vog-offload/local/submitter");

    let command = || {
        let mut command = fixture.command();
        command.args(["--worker", "local", "--address", "localhost", "--preview"]);
        command
    };
    for preview in [
        command().output().unwrap(),
        run_in_terminal(&mut command(), b"\n"),
    ] {
        assert!(preview.status.success(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        assert!(
            plan.contains("Retain existing submitter name fixture-operator"),
            "{plan}"
        );
        assert!(plan.contains("No changes needed."), "{plan}");
        assert!(
            plan.contains("--name local --submitter fixture-operator"),
            "{plan}"
        );
    }

    let changed = run_in_terminal(&mut command(), format!("{MACHINE_NAME}\n").as_bytes());
    assert!(!changed.status.success(), "{changed:?}");
    let error = String::from_utf8_lossy(&changed.stderr);
    assert!(
        error.contains("existing file differs from the provisioning plan")
            && error.contains("/submitter"),
        "{error}"
    );
    assert_eq!(fs::read(&binding).unwrap(), b"fixture-operator\n");

    fs::set_permissions(&binding, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_mode = command().output().unwrap();
    assert!(!bad_mode.status.success(), "{bad_mode:?}");
    let error = String::from_utf8_lossy(&bad_mode.stderr);
    assert!(error.contains("expected mode 600"), "{error}");
    assert!(!String::from_utf8_lossy(&bad_mode.stdout).contains("fixture-operator"));
}

#[test]
fn confirms_installs_and_repairs_only_missing_submitter_files() {
    let fixture = Fixture::new();
    let command = |address: &str| {
        let mut command = fixture.configured_command("remote", address);
        command.arg("--host-key").arg(&fixture.host_key);
        command
    };
    let declined = run_in_terminal(&mut command("worker.example"), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert!(declined.stderr.is_empty(), "{declined:?}");
    assert!(!fixture.home.join(".config").exists());

    let applied = run_in_terminal(&mut command("worker.example"), b"Y\n");
    assert!(applied.status.success(), "{applied:?}");
    let path = fixture.home.join(".config/vog-offload/remote");
    let identity = path.join("id_ed25519");
    let public_key = path.join("id_ed25519.pub");
    let initial_key = fs::read(&identity).unwrap();
    let initial_public_key = fs::read(&public_key).unwrap();
    assert_eq!(
        fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let client: serde_json::Value =
        serde_json::from_slice(&fs::read(path.join("client.json")).unwrap()).unwrap();
    let route = &client["hosts"]["remote"];
    let effective = Command::new("/usr/bin/ssh")
        .args(["-G", "-T", "-F"])
        .arg(route["ssh_config"].as_str().unwrap())
        .arg(route["ssh_alias"].as_str().unwrap())
        .output()
        .unwrap();
    assert!(effective.status.success(), "{effective:?}");
    let effective_config = String::from_utf8_lossy(&effective.stdout);
    for expected in [
        "hostname worker.example",
        "user vogworker",
        "identityagent none",
    ] {
        assert!(
            effective_config.lines().any(|line| line == expected),
            "{effective_config}"
        );
    }
    let repeat = command("worker.example").output().unwrap();
    assert!(repeat.status.success(), "{repeat:?}");
    assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes needed"));
    let conflict = command("changed.example")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!conflict.status.success(), "{conflict:?}");

    fs::remove_file(&public_key).unwrap();
    let repaired = run_in_terminal(&mut command("worker.example"), b"y\n");
    assert!(repaired.status.success(), "{repaired:?}");
    assert_eq!(fs::read(&identity).unwrap(), initial_key);
    assert_eq!(fs::read(&public_key).unwrap(), initial_public_key);
    assert_eq!(
        fs::read(fixture.home.join(".ssh/config")).unwrap(),
        b"personal SSH config\n"
    );
}
