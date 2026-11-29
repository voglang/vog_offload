#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use common::run_in_terminal;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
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
        let helper = root.join("discover");
        fs::write(
            &helper,
            r#"#!/bin/bash
set -eu
if [[ "$1" == __is-local-address ]]; then
    [[ $# == 2 ]]
    printf '%s\n' "$2" > "$fixture_root/address-probe"
    printf '%s\n' "${fixture_address_classification:-unknown}"
    exit "${fixture_address_probe_status:-0}"
fi
if [[ "$1" == __tailnet-host-key ]]; then
    [[ $# == 2 ]]
    printf '%s\n' "$2" > "$fixture_root/tailnet-key-probe"
    [[ -n "${fixture_tailnet_ip:-}" ]] || exit 1
    printf '%s\n' "$fixture_tailnet_ip"
    awk '{print $1, $2}' "${fixture_tailnet_host_key:-$fixture_host_key}"
    exit 0
fi
[[ $# == 3 && "$1" == __discover-worker && "$3" == fixture-operator ]]
config=$2
printf '%s\n' "${config%/*}" > "$fixture_root/probe-path"
[[ $(ls -ld "${config%/*}") == drwx------* ]]
[[ $(ls -ld "$config") == -rw-------* ]]
[[ $(ls -ld "${config%/*}/known_hosts") == -rw-------* ]]
grep -Fqx 'Host vog-offload-discovery' "$config"
grep -Fqx "    HostName $fixture_discovery_address" "$config"
grep -Fqx '    HostKeyAlias vog-offload-discovery' "$config"
grep -Fqx '    BatchMode yes' "$config"
grep -Fqx '    IdentityAgent none' "$config"
grep -Fqx '    HostKeyAlgorithms ssh-ed25519' "$config"
grep -Fqx '    StrictHostKeyChecking yes' "$config"
grep -Fqx '    GlobalKnownHostsFile /dev/null' "$config"
grep -Fqx "    UserKnownHostsFile \"${config%/*}/known_hosts\"" "$config"
grep -Fqx "    IdentityFile \"$fixture_home/.ssh/vog-offload/id_ed25519\"" "$config"
expected_key=$(awk '{print $1, $2}' "${fixture_discovery_host_key:-$fixture_host_key}")
grep -Fqx "vog-offload-discovery $expected_key" "${config%/*}/known_hosts"
if [[ "${fixture_discovery_failure:-}" == yes ]]; then
    printf '%s\n' 'synthetic SSH failure' >&2
    exit 1
fi
printf '%s\n' "$fixture_discovered_worker"
"#,
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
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
             [[ \"$home\" == \"$fixture_home\" ]] || exit 91\n\
             for path in \"$offload_parent\" \"${{state_root:-$fixture_home}}\" \"${{artifact_root:-$fixture_home}}\" \"$identity_dir\" \"$binding_dir\"; do\n\
                 [[ \"$path\" == \"$fixture_root/\"* ]] || exit 91\n\
             done\n\
             present() {{{remainder}"
        );
        let mut command = Command::new("/bin/bash");
        command
            .current_dir(&self.root)
            .env_clear()
            .env("fixture_root", &self.root)
            .env("fixture_home", &self.home)
            .env("fixture_host_key", &self.host_key)
            .env("fixture_local_hostname", "fixture-mac")
            .env("fixture_short_hostname", "fixture-short")
            .args(["--noprofile", "--norc", "-c"])
            .arg(script)
            .arg("voff submitter provision");
        command
    }

    fn route(&self) -> Command {
        let mut command = self.command();
        command
            .env("VOFF_PAIR_EXE", self.root.join("discover"))
            .env("fixture_discovery_address", "127.0.0.1")
            .env("fixture_discovered_worker", "local")
            .arg("--route-only");
        command
    }

    fn configured_route(&self, name: &str, address: &str) -> Command {
        let discovery_address = if address == "localhost" {
            "127.0.0.1"
        } else {
            address
        };
        let mut command = self.route();
        command
            .env("fixture_discovery_address", discovery_address)
            .env("fixture_discovered_worker", name)
            .args(["--worker", name, "--address", address]);
        command
    }

    fn install_identity(&self) {
        let applied = run_in_terminal(self.command().args(["--name", "fixture-operator"]), b"y\n");
        assert!(applied.status.success(), "{applied:?}");
    }

    fn identity_dir(&self) -> PathBuf {
        self.home.join(".ssh/vog-offload")
    }

    fn binding_dir(&self) -> PathBuf {
        self.home.join(".config/vog-offload/.submitter")
    }

    fn assert_probe_cleaned(&self) {
        let probe = fs::read_to_string(self.root.join("probe-path")).unwrap();
        assert!(Path::new(probe.trim_end()).starts_with(self.binding_dir()));
        assert!(!Path::new(probe.trim_end()).exists(), "{probe}");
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
    assert!(String::from_utf8_lossy(&missing_identity.stderr).contains("voff submitter provision"));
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
    assert!(String::from_utf8_lossy(&local.stdout).contains("voffworker@127.0.0.1:22"));
    assert_eq!(
        fs::read_to_string(fixture.root.join("tailnet-key-probe")).unwrap(),
        "worker.example\n"
    );
    assert!(!fixture.home.join(".config/vog-offload/local").exists());
    assert!(!fixture.home.join(".config/vog-offload/remote").exists());
    assert!(!fixture.home.join(".local").exists());
}

#[test]
fn tailnet_pairing_uses_the_vetted_ip_for_discovery_and_preserves_the_saved_pin() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let address = "worker.example-tailnet.ts.net";
    let pairing = |peer: &str| {
        let mut command = fixture.configured_route("remote", address);
        command
            .env("fixture_tailnet_ip", peer)
            .env("fixture_discovery_address", peer);
        command
    };
    let route = fixture.home.join(".config/vog-offload/remote");
    for ip in ["100.64.0.9", "fd7a:115c:a1e0::9"] {
        let preview = pairing(ip).arg("--preview").output().unwrap();
        assert!(preview.status.success(), "{preview:?}");
        assert!(preview.stderr.is_empty(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        assert!(
            plan.contains(&format!(
                "Pin the SSH host key from the tailnet peer at {ip}"
            )),
            "{plan}"
        );
        assert!(plan.contains(&format!("voffworker@{address}:22")), "{plan}");
        assert!(!route.exists());
        fixture.assert_probe_cleaned();
    }
    let applied = run_in_terminal(&mut pairing("100.64.0.9"), b"y\n");
    assert!(applied.status.success(), "{applied:?}");
    let files = ["client.json", "known_hosts", "ssh_config"]
        .map(|path| (route.join(path), fs::read(route.join(path)).unwrap()));
    let ssh_config = fs::read_to_string(route.join("ssh_config")).unwrap();
    assert!(
        ssh_config.contains(&format!("HostName {address}\n")),
        "{ssh_config}"
    );

    let peer = "100.64.0.9\nUser attacker";
    fs::remove_file(fixture.root.join("probe-path")).unwrap();
    let malformed = pairing(peer).arg("--preview").output().unwrap();
    assert!(!malformed.status.success(), "{malformed:?}");
    assert!(String::from_utf8_lossy(&malformed.stderr)
        .contains("expected a single Ed25519 host public key"));
    assert!(!fixture.root.join("probe-path").exists());

    let replacement = fixture.root.join("replacement-host");
    let generated = Command::new("/usr/bin/ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&replacement)
        .output()
        .unwrap();
    assert!(generated.status.success(), "{generated:?}");
    let replacement = replacement.with_extension("pub");
    let rejected = run_in_terminal(
        pairing("100.64.0.9")
            .env("fixture_tailnet_host_key", &replacement)
            .env("fixture_discovery_host_key", &replacement),
        b"y\n",
    );
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("existing file differs from the plan")
    );
    for (path, contents) in files {
        assert_eq!(fs::read(path).unwrap(), contents);
    }
}

#[test]
fn confirmed_self_addresses_use_the_local_host_key_without_rewriting_the_route() {
    let fixture = Fixture::new();
    fixture.install_identity();
    for address in ["self.example-tailnet.ts.net", "100.64.0.9"] {
        let preview = fixture
            .configured_route("self-worker", address)
            .env("fixture_address_classification", "local")
            .arg("--preview")
            .output()
            .unwrap();
        assert!(preview.status.success(), "{preview:?}");
        assert!(preview.stderr.is_empty(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        assert!(plan.contains(&format!("voffworker@{address}:22")), "{plan}");
        assert!(
            plan.contains(&format!(
                "Pin the SSH host key from {}",
                fixture.host_key.display()
            )),
            "{plan}"
        );
        assert_eq!(
            fs::read_to_string(fixture.root.join("address-probe")).unwrap(),
            format!("{address}\n")
        );
    }

    let address = "self.example-tailnet.ts.net";
    let applied = run_in_terminal(
        fixture
            .route()
            .args(["--address", address])
            .env("fixture_address_classification", "local")
            .env("fixture_discovery_address", address)
            .env("fixture_discovered_worker", "self-worker"),
        b"y\n",
    );
    assert!(applied.status.success(), "{applied:?}");
    fixture.assert_probe_cleaned();
    let worker = fixture.home.join(".config/vog-offload/self-worker");
    let ssh_config = fs::read_to_string(worker.join("ssh_config")).unwrap();
    assert!(
        ssh_config.contains(&format!("HostName {address}\n")),
        "{ssh_config}"
    );
    assert!(!fixture.root.join("tailnet-key-probe").exists());
}

#[test]
fn explicit_key_skips_address_classification_and_failed_probes_require_a_pin() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let pairing = || {
        let mut command = fixture.configured_route("named-worker", "worker.example");
        command
            .env("fixture_address_classification", "local")
            .env("fixture_address_probe_status", "1")
            .arg("--preview");
        command
    };
    let explicit = pairing().args(["--host-key", "host.pub"]).output().unwrap();
    assert!(explicit.status.success(), "{explicit:?}");
    assert!(!fixture.root.join("address-probe").exists());
    assert!(!fixture.root.join("tailnet-key-probe").exists());

    let failed = pairing().output().unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(failed.stdout.is_empty(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("requires --host-key FILE"));
    assert_eq!(
        fs::read_to_string(fixture.root.join("address-probe")).unwrap(),
        "worker.example\n"
    );

    let fallback = run_in_terminal(&mut pairing(), b"host.pub\n");
    assert!(fallback.status.success(), "{fallback:?}");
    let prompts = String::from_utf8_lossy(&fallback.stderr);
    assert!(prompts.contains("requires --host-key FILE"), "{prompts}");
    assert!(
        prompts.contains("Independently verified Ed25519 host public key file"),
        "{prompts}"
    );
}

#[test]
fn missing_self_host_key_prompts_for_an_explicit_pin_and_unsafe_defaults_fail() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let pairing = || {
        let mut command = fixture.configured_route("named-worker", "self.example");
        command
            .env("fixture_address_classification", "local")
            .arg("--preview");
        command
    };
    let backup_key = fixture.root.join("verified.pub");
    fs::rename(&fixture.host_key, &backup_key).unwrap();
    let missing = pairing().output().unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(
        error.contains("no local OpenSSH Ed25519 host public key"),
        "{error}"
    );
    assert!(error.contains("Supply --host-key FILE"), "{error}");

    let supplied = run_in_terminal(
        pairing().env("fixture_discovery_host_key", &backup_key),
        b"verified.pub\n",
    );
    assert!(supplied.status.success(), "{supplied:?}");
    let prompts = String::from_utf8_lossy(&supplied.stderr);
    assert!(prompts.contains("Supply --host-key FILE"), "{prompts}");
    assert!(
        prompts.ends_with("Independently verified Ed25519 host public key file: "),
        "{prompts}"
    );
    let plan = String::from_utf8_lossy(&supplied.stdout);
    assert!(
        plan.contains(&format!(
            "Pin the SSH host key from {}",
            backup_key.display()
        )),
        "{plan}"
    );

    std::os::unix::fs::symlink(&backup_key, &fixture.host_key).unwrap();
    let unsafe_default = pairing().output().unwrap();
    assert!(!unsafe_default.status.success(), "{unsafe_default:?}");
    assert!(unsafe_default.stdout.is_empty(), "{unsafe_default:?}");
    assert!(String::from_utf8_lossy(&unsafe_default.stderr).contains("symbolic link"));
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
    assert!(plan.contains("No changes applied."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.command(), b"");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    assert!(String::from_utf8_lossy(&cancelled.stderr)
        .contains("cancelled while reading Submitter name"));
    assert!(!fixture.home.join(".config").exists());
    assert!(!fixture.identity_dir().exists());
}

#[test]
fn pairing_prompts_for_missing_worker_inputs_and_stops_before_writing() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let preview = run_in_terminal(
        fixture
            .route()
            .env("fixture_discovery_address", "worker.example")
            .env("fixture_discovered_worker", "remote")
            .arg("--preview"),
        format!("worker.example\n{}\n", fixture.host_key.display()).as_bytes(),
    );
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert!(!prompts.contains("Submitter name"), "{prompts}");
    assert!(!prompts.contains("Worker name:"), "{prompts}");
    assert!(prompts.starts_with("Worker address"), "{prompts}");
    assert!(prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Submitter fixture-operator"), "{plan}");
    assert!(
        plan.contains("Worker remote at voffworker@worker.example:22"),
        "{plan}"
    );
    assert!(!plan.contains("Apply this plan?"), "{plan}");
    assert!(plan.contains("Preview only. No changes applied."), "{plan}");
    assert!(!plan.contains("Saved pairing"), "{plan}");
    fixture.assert_probe_cleaned();

    let declined = run_in_terminal(&mut fixture.route(), b"localhost\nn\n");
    assert!(declined.status.success(), "{declined:?}");
    let prompts = String::from_utf8_lossy(&declined.stderr);
    assert!(prompts.starts_with("Worker address"), "{prompts}");
    assert!(!prompts.contains("Worker name:"), "{prompts}");
    assert!(!prompts.contains("host public key file:"), "{prompts}");
    let plan = String::from_utf8_lossy(&declined.stdout);
    assert!(plan.contains("Submitter fixture-operator"), "{plan}");
    let worker = plan
        .find("Worker local at voffworker@127.0.0.1:22")
        .unwrap();
    assert!(worker < plan.find("Apply this plan?").unwrap(), "{plan}");
    assert!(plan.contains("No changes applied."), "{plan}");
    fixture.assert_probe_cleaned();

    let cancelled = run_in_terminal(&mut fixture.route(), b"");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(
        error.contains("Worker pairing failed: cancelled while reading"),
        "{error}"
    );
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
fn pairing_requires_authentication_in_preview_and_apply_even_with_an_explicit_name() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let failed = fixture
        .route()
        .args(["--address", "localhost", "--preview"])
        .env("fixture_discovery_failure", "yes")
        .output()
        .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(failed.stdout.is_empty(), "{failed:?}");
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("synthetic SSH failure"), "{error}");
    assert!(
        error.contains("worker administrator has approved this submitter"),
        "{error}"
    );
    fixture.assert_probe_cleaned();
    fs::remove_file(fixture.root.join("probe-path")).unwrap();

    let invalid = fixture
        .route()
        .args(["--address", "localhost", "--preview"])
        .env("fixture_discovered_worker", "../untrusted")
        .output()
        .unwrap();
    assert!(!invalid.status.success(), "{invalid:?}");
    assert!(invalid.stdout.is_empty(), "{invalid:?}");
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("invalid worker name"));
    fixture.assert_probe_cleaned();
    fs::remove_file(fixture.root.join("probe-path")).unwrap();

    for preview in [true, false] {
        let mut command = fixture.configured_route("offline-name", "localhost");
        command.env("fixture_discovery_failure", "yes");
        let offline = if preview {
            command.arg("--preview").output().unwrap()
        } else {
            run_in_terminal(&mut command, b"y\n")
        };
        assert!(!offline.status.success(), "{offline:?}");
        assert!(offline.stdout.is_empty(), "{offline:?}");
        assert!(String::from_utf8_lossy(&offline.stderr).contains("synthetic SSH failure"));
        fixture.assert_probe_cleaned();
        assert!(!fixture
            .home
            .join(".config/vog-offload/offline-name")
            .exists());
    }
    assert!(!fixture.home.join(".local").exists());
}

#[test]
fn discovered_worker_is_saved_under_its_reported_name_after_confirmation() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let applied = run_in_terminal(
        fixture
            .route()
            .args(["--address", "localhost"])
            .env("fixture_discovered_worker", "reported-worker"),
        b"y\n",
    );
    assert!(applied.status.success(), "{applied:?}");
    let plan = String::from_utf8_lossy(&applied.stdout);
    assert!(
        plan.contains("Saved pairing for submitter fixture-operator and worker reported-worker"),
        "{plan}"
    );
    fixture.assert_probe_cleaned();

    let worker = fixture.home.join(".config/vog-offload/reported-worker");
    let client = read_client_config(&worker);
    assert_eq!(
        client["hosts"]["reported-worker"]["worker"],
        "reported-worker"
    );
    let pinned = fs::read_to_string(worker.join("known_hosts")).unwrap();
    assert!(
        pinned.starts_with("vog-offload-reported-worker ssh-ed25519 "),
        "{pinned}"
    );
    let config = fs::read_to_string(worker.join("ssh_config")).unwrap();
    assert!(!config.contains("vog-offload-discovery"), "{config}");

    let pairing_files = ["client.json", "known_hosts", "ssh_config"]
        .map(|file| (file, fs::read(worker.join(file)).unwrap()));
    let rejected = run_in_terminal(
        fixture
            .configured_route("reported-worker", "localhost")
            .env("fixture_discovered_worker", "unexpected-worker"),
        b"y\n",
    );
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(rejected.stdout.is_empty(), "{rejected:?}");
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        error.contains("expected worker reported-worker from --worker NAME"),
        "{error}"
    );
    assert!(
        error.contains("authenticated worker reported unexpected-worker"),
        "{error}"
    );
    fixture.assert_probe_cleaned();
    assert!(!fixture
        .home
        .join(".config/vog-offload/unexpected-worker")
        .exists());
    for (file, contents) in pairing_files {
        assert_eq!(fs::read(worker.join(file)).unwrap(), contents);
    }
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
    fixture.install_identity();
    let binding = fixture.binding_dir().join("submitter");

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
        error.contains("is fixture-operator. Use the saved name") && error.contains("/submitter"),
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
    let identity = fixture.identity_dir().join("id_ed25519");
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
    fixture.install_identity();
    let identity_dir = fixture.identity_dir();
    let identity = identity_dir.join("id_ed25519");
    let public_key = identity_dir.join("id_ed25519.pub");
    let initial_key = fs::read(&identity).unwrap();
    let initial_public_key = fs::read(&public_key).unwrap();
    assert!(!fixture.binding_dir().join("id_ed25519").exists());
    assert!(!fixture.binding_dir().join("id_ed25519.pub").exists());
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
    let plan = String::from_utf8_lossy(&applied.stdout);
    assert!(
        plan.contains(
            "Saved pairing for submitter fixture-operator and worker remote on this machine."
        ),
        "{plan}"
    );
    assert!(
        plan.contains("Run voff status --host remote to list your jobs on this worker."),
        "{plan}"
    );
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
            .env(
                "fixture_discovery_host_key",
                other_host_key.with_extension("pub"),
            )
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
        let client = read_client_config(&dir);
        assert_deferred_directory(
            &client["state_dir"],
            &fixture.home.join(".local/state/vog-offload").join(worker),
        );
        assert_deferred_directory(
            &client["artifact_dir"],
            &fixture.home.join(".local/share/vog-offload").join(worker),
        );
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
            "user voffworker".into(),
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

fn read_client_config(route: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(route.join("client.json")).unwrap()).unwrap()
}

fn assert_deferred_directory(field: &serde_json::Value, expected: &Path) {
    assert_eq!(field.as_str().map(Path::new), Some(expected));
    assert!(
        fs::symlink_metadata(expected)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "{}",
        expected.display()
    );
}

#[test]
fn provisions_submitter_and_route_in_separate_xdg_roots() {
    let fixture = Fixture::new();
    let config_home = fixture.root.join("config base/nested home");
    let state_home = fixture.root.join("state base/nested home");
    let data_home = fixture.root.join("data base/nested home");
    let configure_xdg = |command: &mut Command| {
        command
            .env("XDG_CONFIG_HOME", &config_home)
            .env("XDG_STATE_HOME", &state_home)
            .env("XDG_DATA_HOME", &data_home);
    };
    let provision = || {
        let mut command = fixture.command();
        configure_xdg(&mut command);
        command.args(["--name", "fixture-operator"]);
        command
    };
    let route = || {
        let mut command = fixture.configured_route("remote", "worker.example");
        configure_xdg(&mut command);
        command.arg("--host-key").arg(&fixture.host_key);
        command
    };

    let preview = provision().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert!(!fixture.identity_dir().exists());
    for root in [&config_home, &state_home, &data_home] {
        assert!(!root.parent().unwrap().exists(), "{}", root.display());
    }

    let applied = run_in_terminal(&mut provision(), b"y\n");
    assert!(applied.status.success(), "{applied:?}");
    let binding_dir = config_home.join("vog-offload/.submitter");
    let binding = binding_dir.join("submitter");
    let identity = fixture.identity_dir().join("id_ed25519");
    let initial_key = fs::read(&identity).unwrap();
    assert!(identity.with_extension("pub").is_file());
    assert_eq!(fs::read(&binding).unwrap(), b"fixture-operator\n");
    assert!(!binding_dir.join("id_ed25519").exists());
    assert!(!binding_dir.join("id_ed25519.pub").exists());

    let route_dir = config_home.join("vog-offload/remote");
    let preview = route().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert!(!route_dir.exists());
    let plan = String::from_utf8_lossy(&preview.stdout);
    for root in [&state_home, &data_home] {
        assert!(!plan.contains(root.to_str().unwrap()), "{plan}");
        assert!(!root.parent().unwrap().exists(), "{}", root.display());
    }

    let applied = run_in_terminal(&mut route(), b"y\n");
    assert!(applied.status.success(), "{applied:?}");
    let client = read_client_config(&route_dir);
    assert_deferred_directory(&client["state_dir"], &state_home.join("vog-offload/remote"));
    assert_deferred_directory(
        &client["artifact_dir"],
        &data_home.join("vog-offload/remote"),
    );
    assert!(!route_dir.join("id_ed25519").exists());
    assert!(!route_dir.join("id_ed25519.pub").exists());
    assert!(!fixture.home.join(".config").exists());
    assert!(!fixture.home.join(".local").exists());

    for repeat in [provision().output().unwrap(), route().output().unwrap()] {
        assert!(repeat.status.success(), "{repeat:?}");
        assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes needed"));
    }
    assert_eq!(fs::read(&identity).unwrap(), initial_key);
    assert_eq!(read_client_config(&route_dir), client);
    for root in [&state_home, &data_home] {
        assert!(!root.parent().unwrap().exists(), "{}", root.display());
    }
}

#[test]
fn pairing_only_writes_connection_files_when_an_xdg_storage_base_overlaps_config() {
    for (shared_var, shared_field, separate_var, separate_field) in [
        (
            "XDG_STATE_HOME",
            "state_dir",
            "XDG_DATA_HOME",
            "artifact_dir",
        ),
        (
            "XDG_DATA_HOME",
            "artifact_dir",
            "XDG_STATE_HOME",
            "state_dir",
        ),
    ] {
        let fixture = Fixture::new();
        fixture.install_identity();
        let config = fixture.home.join(".config");
        let separate = fixture.root.join("existing-storage-base");
        DirBuilder::new().mode(0o700).create(&separate).unwrap();

        let applied = run_in_terminal(
            fixture
                .configured_route("loopback", "localhost")
                .env(shared_var, &config)
                .env(separate_var, &separate),
            b"y\n",
        );
        assert!(applied.status.success(), "{applied:?}");
        let route = config.join("vog-offload/loopback");
        let client = read_client_config(&route);
        assert_eq!(
            client[shared_field].as_str().map(Path::new),
            Some(route.as_path())
        );
        assert_deferred_directory(
            &client[separate_field],
            &separate.join("vog-offload/loopback"),
        );
        assert_eq!(fs::read_dir(&separate).unwrap().count(), 0);
        let mut files: Vec<_> = fs::read_dir(&route)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        files.sort_unstable();
        assert_eq!(files, ["client.json", "known_hosts", "ssh_config"]);
        assert!(!fixture.home.join(".local").exists());
    }
}

#[test]
fn pairing_still_rejects_an_existing_symlink_storage_base() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let redirected = fixture.root.join("redirected-state");
    std::os::unix::fs::symlink(&fixture.home, &redirected).unwrap();
    let output = fixture
        .configured_route("loopback", "localhost")
        .env("XDG_STATE_HOME", &redirected)
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("symbolic link"));
    assert!(!fixture.home.join(".config/vog-offload/loopback").exists());
    assert!(!fixture.home.join("vog-offload").exists());
}

#[test]
fn empty_and_relative_xdg_roots_fall_back_to_the_login_home() {
    for value in ["", "relative base"] {
        let fixture = Fixture::new();
        let configure_xdg = |command: &mut Command| {
            command
                .env("XDG_CONFIG_HOME", value)
                .env("XDG_STATE_HOME", value)
                .env("XDG_DATA_HOME", value);
        };
        let mut provision = fixture.command();
        configure_xdg(&mut provision);
        let applied = run_in_terminal(provision.args(["--name", "fixture-operator"]), b"y\n");
        assert!(applied.status.success(), "{applied:?}");
        assert!(fixture.binding_dir().join("submitter").is_file());
        assert!(fixture.identity_dir().join("id_ed25519").is_file());

        let mut route = fixture.configured_route("loopback", "localhost");
        configure_xdg(&mut route);
        let applied = run_in_terminal(&mut route, b"y\n");
        assert!(applied.status.success(), "{applied:?}");
        let client = read_client_config(&fixture.home.join(".config/vog-offload/loopback"));
        assert_deferred_directory(
            &client["state_dir"],
            &fixture.home.join(".local/state/vog-offload/loopback"),
        );
        assert_deferred_directory(
            &client["artifact_dir"],
            &fixture.home.join(".local/share/vog-offload/loopback"),
        );
        assert!(!fixture.root.join("relative base").exists());
        assert!(!fixture.home.join(".local").exists());
    }
}

#[test]
fn refuses_to_replace_a_route_with_a_separate_identity() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let existing = fixture.home.join(".config/vog-offload/existing");
    DirBuilder::new().mode(0o700).create(&existing).unwrap();
    let originals: [(&str, &[u8]); 4] = [
        ("submitter", b"other-operator\n"),
        ("id_ed25519", b"other-private-key\n"),
        ("ssh_config", b"other-ssh-config\n"),
        ("client.json", b"other-client-config\n"),
    ];
    for (name, bytes) in originals {
        fs::write(existing.join(name), bytes).unwrap();
    }

    let result = fixture
        .configured_route("existing", "localhost")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!result.status.success(), "{result:?}");
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(error.contains("per-worker identity"), "{error}");
    for (name, bytes) in originals {
        assert_eq!(fs::read(existing.join(name)).unwrap(), bytes);
    }
}
