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
             [[ \"$home\" == \"$fixture_home\" && \"$offload_parent\" == \"$fixture_home/\"* ]] || exit 91\n\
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

    fn route(&self) -> Command {
        let mut command = self.command();
        command.arg("--route-only");
        command
    }

    fn configured_route(&self, name: &str, address: &str) -> Command {
        let mut command = self.route();
        command.args(["--worker", name, "--address", address]);
        command
    }

    fn install_identity(&self) -> PathBuf {
        let applied = run_in_terminal(self.command().args(["--name", "fixture-operator"]), b"y\n");
        assert!(applied.status.success(), "{applied:?}");
        self.home.join(".config/vog-offload/.submitter")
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
    let missing_identity = fixture
        .configured_route("local", "localhost")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!missing_identity.status.success(), "{missing_identity:?}");
    assert!(String::from_utf8_lossy(&missing_identity.stderr).contains("voff provision submitter"));
    fixture.install_identity();

    let remote = fixture
        .configured_route("remote", "worker.example")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!remote.status.success(), "{remote:?}");
    assert!(String::from_utf8_lossy(&remote.stderr).contains("requires --host-key FILE"));

    let local = fixture
        .configured_route("local", "localhost")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(local.status.success(), "{local:?}");
    assert!(String::from_utf8_lossy(&local.stdout).contains("vogworker@127.0.0.1:22"));
    assert!(!fixture.home.join(".config/vog-offload/local").exists());
    assert!(!fixture.home.join(".config/vog-offload/remote").exists());
}

#[test]
fn submitter_prompts_for_its_name_without_asking_about_workers() {
    let fixture = Fixture::new();
    let preview = run_in_terminal(fixture.command().arg("--preview"), b"\n");
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert_eq!(prompts, format!("Submitter name [{MACHINE_NAME}]: "));
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains(&format!("({MACHINE_NAME})")), "{plan}");
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run_in_terminal(&mut fixture.command(), b"local-operator\nn\n");
    assert!(declined.status.success(), "{declined:?}");
    assert_eq!(declined.stderr, preview.stderr);
    let plan = String::from_utf8_lossy(&declined.stdout);
    assert!(plan.contains("(local-operator)"), "{plan}");
    assert!(plan.contains("Setup declined."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.command(), b"");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    assert!(String::from_utf8_lossy(&cancelled.stderr).contains("setup cancelled"));
    assert!(!fixture.home.join(".config").exists());
}

#[test]
fn route_prompts_for_missing_worker_inputs_and_stops_before_writing() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let preview = run_in_terminal(
        fixture.route().args(["--worker", "remote", "--preview"]),
        format!("worker.example\n{}\n", fixture.host_key.display()).as_bytes(),
    );
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert!(!prompts.contains("Submitter name"), "{prompts}");
    assert!(!prompts.contains("Worker name:"), "{prompts}");
    assert!(prompts.contains("Worker address"), "{prompts}");
    assert!(prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("(fixture-operator)"), "{plan}");
    assert!(
        plan.contains("Route remote connects to vogworker@worker.example:22"),
        "{plan}"
    );
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run_in_terminal(&mut fixture.route(), b"local\nlocalhost\nn\n");
    assert!(declined.status.success(), "{declined:?}");
    let prompts = String::from_utf8_lossy(&declined.stderr);
    assert!(prompts.starts_with("Worker name: "), "{prompts}");
    assert!(prompts.contains("Worker address"), "{prompts}");
    assert!(!prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&declined.stdout);
    assert!(plan.contains("(fixture-operator)"), "{plan}");
    let route = plan
        .find("Route local connects to vogworker@127.0.0.1:22")
        .unwrap();
    assert!(route < plan.find("Apply this plan?").unwrap(), "{plan}");
    assert!(plan.contains("Setup declined."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.route(), b"local\n");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(error.contains("setup cancelled"), "{error}");
    assert!(cancelled.stdout.is_empty(), "{cancelled:?}");
    let missing = fixture
        .route()
        .args(["--worker", "local", "--preview"])
        .output()
        .unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("missing --address HOST"));
    assert!(!fixture.home.join(".config/vog-offload/local").exists());
    assert!(!fixture.home.join(".config/vog-offload/remote").exists());
}

#[test]
fn hostname_defaults_in_a_preview_and_an_explicit_name_recovers_an_unusable_default() {
    let fixture = Fixture::new();
    let command = || {
        let mut command = fixture.command();
        command.arg("--preview").env("fixture_local_hostname", "");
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
    let binding = fixture.install_identity().join("submitter");

    let command = || {
        let mut command = fixture.command();
        command
            .arg("--preview")
            .env("fixture_local_hostname", "new-hostname")
            .env("fixture_short_hostname", "new-hostname");
        command
    };
    for preview in [
        command().output().unwrap(),
        run_in_terminal(&mut command(), b""),
    ] {
        assert!(preview.status.success(), "{preview:?}");
        assert!(preview.stderr.is_empty(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        assert!(plan.contains("No changes needed."), "{plan}");
        assert!(plan.contains("Submitter name: fixture-operator"), "{plan}");
    }

    let changed = command().args(["--name", MACHINE_NAME]).output().unwrap();
    assert!(!changed.status.success(), "{changed:?}");
    let error = String::from_utf8_lossy(&changed.stderr);
    assert!(
        error.contains("already registered as fixture-operator") && error.contains("/submitter"),
        "{error}"
    );
    assert_eq!(fs::read(&binding).unwrap(), b"fixture-operator\n");

    fs::set_permissions(&binding, fs::Permissions::from_mode(0o644)).unwrap();
    let bad_mode = command().output().unwrap();
    assert!(!bad_mode.status.success(), "{bad_mode:?}");
    let error = String::from_utf8_lossy(&bad_mode.stderr);
    assert!(error.contains("expected mode 600"), "{error}");
    assert!(!String::from_utf8_lossy(&bad_mode.stdout).contains("fixture-operator"));

    fs::remove_file(&binding).unwrap();
    let identity = binding.with_file_name("id_ed25519");
    let private_key = fs::read(&identity).unwrap();
    let missing_binding =
        run_in_terminal(fixture.command().args(["--name", "replacement"]), b"y\n");
    assert!(!missing_binding.status.success(), "{missing_binding:?}");
    let error = String::from_utf8_lossy(&missing_binding.stderr);
    assert!(error.contains("has no saved submitter name"), "{error}");
    assert!(!binding.exists());
    assert_eq!(fs::read(&identity).unwrap(), private_key);
}

#[test]
fn routes_share_one_identity_and_keep_independent_host_pins() {
    let fixture = Fixture::new();
    let identity_dir = fixture.install_identity();
    let identity = identity_dir.join("id_ed25519");
    let public_key = identity_dir.join("id_ed25519.pub");
    let initial_key = fs::read(&identity).unwrap();
    let initial_public_key = fs::read(&public_key).unwrap();
    let command = |address: &str| {
        let mut command = fixture.configured_route("remote", address);
        command.arg("--host-key").arg(&fixture.host_key);
        command
    };
    let declined = run_in_terminal(&mut command("worker.example"), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert!(declined.stderr.is_empty(), "{declined:?}");
    let path = fixture.home.join(".config/vog-offload/remote");
    assert!(!path.exists());

    let applied = run_in_terminal(&mut command("worker.example"), b"Y\n");
    assert!(applied.status.success(), "{applied:?}");
    let other_host_key = fixture.root.join("other-host");
    let generated = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&other_host_key)
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let other = run_in_terminal(
        fixture
            .configured_route("other", "other.example")
            .arg("--host-key")
            .arg(other_host_key.with_extension("pub")),
        b"y\n",
    );
    assert!(other.status.success(), "{other:?}");

    assert_eq!(fs::read(&identity).unwrap(), initial_key);
    assert_eq!(fs::read(&public_key).unwrap(), initial_public_key);
    assert_eq!(
        fs::metadata(&identity).unwrap().permissions().mode() & 0o777,
        0o600
    );

    for (worker, address, pin) in [
        ("remote", "worker.example", fixture.host_key.clone()),
        (
            "other",
            "other.example",
            other_host_key.with_extension("pub"),
        ),
    ] {
        let dir = fixture.home.join(".config/vog-offload").join(worker);
        assert!(!dir.join("id_ed25519").exists());
        let client: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("client.json")).unwrap()).unwrap();
        let route = &client["hosts"][worker];
        let effective = Command::new("/usr/bin/ssh")
            .args(["-G", "-T", "-F"])
            .arg(route["ssh_config"].as_str().unwrap())
            .arg(route["ssh_alias"].as_str().unwrap())
            .output()
            .unwrap();
        assert!(effective.status.success(), "{effective:?}");
        let effective_config = String::from_utf8_lossy(&effective.stdout);
        for expected in [
            format!("hostname {address}"),
            "user vogworker".into(),
            "identityagent none".into(),
            format!("identityfile {}", identity.display()),
        ] {
            assert!(
                effective_config.lines().any(|line| line == expected),
                "{effective_config}"
            );
        }
        let source = fs::read_to_string(pin).unwrap();
        let key = source.split_whitespace().nth(1).unwrap();
        assert_eq!(
            fs::read_to_string(dir.join("known_hosts")).unwrap(),
            format!("vog-offload-{worker} ssh-ed25519 {key}\n")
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
    let repaired = run_in_terminal(&mut fixture.command(), b"y\n");
    assert!(repaired.status.success(), "{repaired:?}");
    assert_eq!(fs::read(&identity).unwrap(), initial_key);
    assert_eq!(fs::read(&public_key).unwrap(), initial_public_key);
    assert_eq!(
        fs::read(fixture.home.join(".ssh/config")).unwrap(),
        b"personal SSH config\n"
    );

    fs::remove_file(&identity).unwrap();
    let lost_private = run_in_terminal(&mut fixture.command(), b"y\n");
    assert!(!lost_private.status.success(), "{lost_private:?}");
    assert!(String::from_utf8_lossy(&lost_private.stderr).contains("has no matching private key"));
    assert!(!identity.exists());
    assert_eq!(fs::read(&public_key).unwrap(), initial_public_key);
}

#[test]
fn reports_how_to_migrate_a_legacy_route_without_changing_it() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let legacy = fixture.home.join(".config/vog-offload/legacy");
    DirBuilder::new().mode(0o700).create(&legacy).unwrap();
    let originals: [(&str, &[u8]); 4] = [
        ("submitter", b"old-operator\n"),
        ("id_ed25519", b"old-private-key\n"),
        ("ssh_config", b"old-ssh-config\n"),
        ("client.json", b"old-client-config\n"),
    ];
    for (name, bytes) in originals {
        fs::write(legacy.join(name), bytes).unwrap();
    }

    let result = fixture
        .route()
        .args(["--worker", "legacy", "--preview"])
        .output()
        .unwrap();
    assert!(!result.status.success(), "{result:?}");
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("per-worker identity"), "{error}");
    assert!(error.contains("archive the old route directory"), "{error}");
    assert!(error.contains("voff route add --worker legacy"), "{error}");
    for (name, bytes) in originals {
        assert_eq!(fs::read(legacy.join(name)).unwrap(), bytes);
    }
}
