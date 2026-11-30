#![cfg(any(target_os = "linux", target_os = "macos"))]

mod common;

use common::run_in_terminal;
use serde_json::{json, Value};
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
const PROFILE_GENERATOR: &str = include_str!("../scripts/submitter-nono-profile");
const VALIDATOR: &[u8] = include_bytes!("fixtures/submitter-nono-validator.sh");
const NONO_CANDIDATES: &str = "/usr/bin/nono /opt/homebrew/bin/nono /usr/local/bin/nono";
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
        let fixture = Self {
            host_key: root.join("host.pub"),
            root,
            home,
        };
        let output = fixture
            .isolated_command("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(fixture.root.join("host"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let helper = fixture.root.join("discover");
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
grep -Fqx 'Host voff-discovery' "$config"
grep -Fqx "    HostName $fixture_discovery_address" "$config"
grep -Fqx '    HostKeyAlias voff-discovery' "$config"
grep -Fqx '    BatchMode yes' "$config"
grep -Fqx '    IdentityAgent none' "$config"
grep -Fqx '    HostKeyAlgorithms ssh-ed25519' "$config"
grep -Fqx '    StrictHostKeyChecking yes' "$config"
grep -Fqx '    GlobalKnownHostsFile /dev/null' "$config"
grep -Fqx "    UserKnownHostsFile \"${config%/*}/known_hosts\"" "$config"
grep -Fqx "    IdentityFile \"$fixture_home/.ssh/voff/id_ed25519\"" "$config"
expected_key=$(awk '{print $1, $2}' "${fixture_discovery_host_key:-$fixture_host_key}")
grep -Fqx "voff-discovery $expected_key" "${config%/*}/known_hosts"
if [[ "${fixture_discovery_failure:-}" == yes ]]; then
    printf '%s\n' 'synthetic SSH failure' >&2
    exit 1
fi
printf '%s\n' "$fixture_discovered_worker"
"#,
        )
        .unwrap();
        fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
        let tools = fixture.root.join("fixture-bin");
        DirBuilder::new().mode(0o700).create(&tools).unwrap();
        let nono = tools.join("nono");
        fs::write(&nono, VALIDATOR).unwrap();
        fs::set_permissions(nono, fs::Permissions::from_mode(0o700)).unwrap();
        fixture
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
        let script = include_str!("../scripts/provision-submitter");
        assert!(
            script.contains(NONO_CANDIDATES),
            "fixture must replace nono discovery"
        );
        let script = script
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
            )
            .replacen(NONO_CANDIDATES, r#""$fixture_root/fixture-bin/nono""#, 1);
        let (setup, remainder) = script.split_once("\npresent() {").unwrap();
        let script = format!(
            "{machine_fixture}\n{setup}\n\
             [[ \"$home\" == \"$fixture_home\" ]] || exit 91\n\
             for path in \"$offload_parent\" \"${{state_root:-$fixture_home}}\" \"${{artifact_root:-$fixture_home}}\" \"$identity_dir\" \"$binding_dir\"; do\n\
                 [[ \"$path\" == \"$fixture_root/\"* ]] || exit 91\n\
             done\n\
             present() {{{remainder}"
        );
        let mut command = self.isolated_command("/bin/bash");
        command
            .env("fixture_root", &self.root)
            .env("fixture_home", &self.home)
            .env("fixture_host_key", &self.host_key)
            .env("fixture_local_hostname", "fixture-mac")
            .env("fixture_short_hostname", "fixture-short")
            .env("VOFF_SUBMITTER_PROFILE_SCRIPT", PROFILE_GENERATOR)
            .args(["--noprofile", "--norc", "-c"])
            .arg(script)
            .arg("voff submitter provision");
        command
    }

    fn isolated_command(&self, program: &str) -> Command {
        let mut command = Command::new(program);
        command
            .current_dir(&self.root)
            .env_clear()
            .env("HOME", &self.home)
            .env("XDG_CONFIG_HOME", self.home.join(".config"))
            .env("XDG_STATE_HOME", self.home.join(".local/state"))
            .env("XDG_DATA_HOME", self.home.join(".local/share"))
            .env("XDG_CACHE_HOME", self.home.join(".cache"));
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

    fn install_legacy_identity(&self) {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(self.binding_dir())
            .unwrap();
        DirBuilder::new()
            .mode(0o700)
            .create(self.identity_dir())
            .unwrap();
        let binding = self.binding_dir().join("submitter");
        fs::write(&binding, "fixture-operator\n").unwrap();
        fs::set_permissions(binding, fs::Permissions::from_mode(0o600)).unwrap();
        let key = self.identity_dir().join("id_ed25519");
        let generated = self
            .isolated_command("/usr/bin/ssh-keygen")
            .args([
                "-q",
                "-t",
                "ed25519",
                "-N",
                "",
                "-C",
                "voff-fixture-operator",
                "-f",
            ])
            .arg(&key)
            .output()
            .unwrap();
        assert!(generated.status.success(), "{generated:?}");
        let public = key.with_extension("pub");
        let public_text = fs::read_to_string(&public).unwrap();
        let fields: Vec<_> = public_text.split_whitespace().take(2).collect();
        fs::write(&public, format!("{} {}\n", fields[0], fields[1])).unwrap();
        fs::set_permissions(public, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn profile_generator(&self) -> PathBuf {
        self.home.join(".local/libexec/voff/submitter-nono-profile")
    }

    fn profile(&self) -> PathBuf {
        self.home.join(".config/nono/profiles/voff-workers.jsonc")
    }

    fn launcher_refresh(&self) -> Output {
        self.isolated_command("/usr/bin/python3")
            .env(
                "PATH",
                std::env::join_paths([
                    self.root.join("fixture-bin"),
                    PathBuf::from("/usr/bin"),
                    PathBuf::from("/bin"),
                ])
                .unwrap(),
            )
            .arg("-I")
            .arg(self.profile_generator())
            .arg("--install")
            .output()
            .unwrap()
    }

    fn identity_dir(&self) -> PathBuf {
        self.home.join(".ssh/voff")
    }

    fn binding_dir(&self) -> PathBuf {
        self.home.join(".config/voff/.submitter")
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

fn profile_contents(path: &Path) -> Value {
    let contents = fs::read_to_string(path).unwrap();
    assert!(contents.starts_with("// Generated by voff"), "{contents}");
    let json = contents
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(&json).unwrap()
}

const MANIFEST: &str = "VOFF_NONO_CLIENT_CONFIGS";

fn profile_manifest(profile: &Value) -> &str {
    profile["environment"]["set_vars"][MANIFEST]
        .as_str()
        .unwrap()
}

fn active_profile_workers(path: &Path) -> Value {
    serde_json::from_str(profile_manifest(&profile_contents(path))).unwrap()
}

fn file_stamp(path: &Path) -> (Vec<u8>, u64) {
    (fs::read(path).unwrap(), fs::metadata(path).unwrap().ino())
}

#[test]
fn provisioning_installs_an_empty_profile_only_after_confirmation() {
    let fixture = Fixture::new();
    let generator = fixture.profile_generator();
    let profile = fixture.profile();
    let provision = || {
        let mut command = fixture.command();
        command.args(["--name", "fixture-operator"]);
        command
    };
    let preview = provision().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    for path in [&generator, &profile] {
        assert!(plan.contains(path.to_str().unwrap()), "{plan}");
    }

    let declined = run_in_terminal(&mut provision(), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied"));
    let cancelled = run_in_terminal(&mut provision(), b"");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    assert!(String::from_utf8_lossy(&cancelled.stderr).contains("awaiting confirmation"));
    assert!(!fixture.home.join(".config").exists());
    assert!(!fixture.home.join(".local").exists());
    assert!(!fixture.identity_dir().exists());

    let launcher_profile = profile.with_file_name("native-agents.jsonc");
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(launcher_profile.parent().unwrap())
        .unwrap();
    fs::write(&launcher_profile, b"{\"extends\": \"default\"}\n").unwrap();
    let launcher = file_stamp(&launcher_profile);

    fixture.install_identity();
    assert_eq!(file_stamp(&launcher_profile), launcher);
    assert_eq!(fs::read_to_string(&generator).unwrap(), PROFILE_GENERATOR);
    for (path, mode) in [(&generator, 0o700), (&profile, 0o600)] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            mode
        );
    }
    let generated = profile_contents(&profile);
    assert_eq!(generated["meta"]["name"], "voff-workers");
    assert_eq!(profile_manifest(&generated), "[]");
    assert_eq!(generated["network"]["allow_domain"], json!([]));
    for name in ["read_file", "allow", "bypass_protection"] {
        assert_eq!(generated["filesystem"][name], json!([]));
    }
    assert!(!fixture.home.join(".local/state").exists());
    assert!(!fixture.home.join(".local/share").exists());

    let installed = [
        generator,
        profile,
        fixture.binding_dir().join("submitter"),
        fixture.identity_dir().join("id_ed25519"),
        fixture.identity_dir().join("id_ed25519.pub"),
    ]
    .map(|path| {
        let stamp = file_stamp(&path);
        (path, stamp)
    });
    let repeated = provision().output().unwrap();
    assert!(repeated.status.success(), "{repeated:?}");
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("No changes needed"));
    for (path, stamp) in installed {
        assert_eq!(file_stamp(&path), stamp, "{}", path.display());
    }
}

#[test]
fn provisioning_upgrades_a_saved_identity_and_pairing() {
    let fixture = Fixture::new();
    fixture.install_legacy_identity();
    let paired = run_in_terminal(&mut fixture.configured_route("legacy", "localhost"), b"y\n");
    assert!(paired.status.success(), "{paired:?}");
    assert!(!fixture.profile_generator().exists());
    assert!(!fixture.profile().exists());
    let pairing = fixture.home.join(".config/voff/legacy");
    let client = read_client_config(&pairing);
    let state = fixture.home.join(".local/state/voff/legacy");
    let artifacts = fixture.home.join(".local/share/voff/legacy");
    let original = [
        fixture.binding_dir().join("submitter"),
        fixture.identity_dir().join("id_ed25519"),
        fixture.identity_dir().join("id_ed25519.pub"),
        pairing.join("client.json"),
        pairing.join("ssh_config"),
        pairing.join("known_hosts"),
    ]
    .map(|path| {
        let stamp = file_stamp(&path);
        (path, stamp)
    });
    let preview = fixture.command().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stdout).contains("fixture-operator"));
    assert!(!fixture.profile_generator().exists());
    assert!(!fixture.profile().exists());
    assert_deferred_directory(&client["state_dir"], &state);
    assert_deferred_directory(&client["artifact_dir"], &artifacts);

    let provisioned = run_in_terminal(&mut fixture.command(), b"y\n");
    assert!(provisioned.status.success(), "{provisioned:?}");
    assert!(fixture.profile_generator().is_file());
    assert_eq!(
        active_profile_workers(&fixture.profile()),
        json!([pairing.join("client.json")])
    );
    assert_private_directory(&client["state_dir"], &state);
    assert_private_directory(&client["artifact_dir"], &artifacts);
    for (path, stamp) in original {
        assert_eq!(file_stamp(&path), stamp, "{}", path.display());
    }
}

#[test]
fn provisioning_preserves_manual_conflicts_and_recovers_after_they_are_moved() {
    for kind in ["helper", "profile-jsonc", "profile-json"] {
        let fixture = Fixture::new();
        fixture.install_legacy_identity();
        let identity = fixture.identity_dir().join("id_ed25519");
        let original = file_stamp(&identity);
        let manual = match kind {
            "helper" => fixture.profile_generator(),
            "profile-jsonc" => fixture.profile(),
            "profile-json" => fixture.profile().with_extension("json"),
            _ => unreachable!(),
        };
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(manual.parent().unwrap())
            .unwrap();
        fs::write(&manual, b"manual configuration\n").unwrap();
        let mode = if kind == "helper" { 0o700 } else { 0o600 };
        fs::set_permissions(&manual, fs::Permissions::from_mode(mode)).unwrap();
        let conflicting = file_stamp(&manual);

        for refused in [
            fixture.command().arg("--preview").output().unwrap(),
            run_in_terminal(&mut fixture.command(), b"y\n"),
        ] {
            assert!(!refused.status.success(), "{kind}: {refused:?}");
            let error = String::from_utf8_lossy(&refused.stderr);
            assert!(error.contains(manual.to_str().unwrap()), "{error}");
            assert_eq!(file_stamp(&manual), conflicting);
            assert_eq!(file_stamp(&identity), original);
        }

        let backup = manual.with_extension("saved");
        fs::rename(&manual, &backup).unwrap();
        let repaired = run_in_terminal(&mut fixture.command(), b"y\n");
        assert!(repaired.status.success(), "{kind}: {repaired:?}");
        assert_eq!(file_stamp(&backup), conflicting);
        assert_eq!(file_stamp(&identity), original);
        assert_eq!(active_profile_workers(&fixture.profile()), json!([]));
    }
}

#[test]
fn pairing_refreshes_grants_for_new_sessions() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let profile = fixture.profile();
    let before = profile_contents(&profile);
    let before_stamp = file_stamp(&profile);
    let route = fixture.home.join(".config/voff/next-worker");
    let storage = fixture.home.join(".local/state/voff/next-worker");
    let pairing = || fixture.configured_route("next-worker", "localhost");
    for output in [
        pairing().arg("--preview").output().unwrap(),
        run_in_terminal(&mut pairing(), b"n\n"),
    ] {
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains(profile.to_str().unwrap()));
        assert_eq!(file_stamp(&profile), before_stamp);
        assert!(!route.exists());
        assert!(!storage.exists());
    }

    let paired = run_in_terminal(&mut pairing(), b"y\n");
    assert!(paired.status.success(), "{paired:?}");
    let plan = String::from_utf8_lossy(&paired.stdout);
    assert!(plan.contains("Start a new nono session"), "{plan}");
    assert_eq!(
        active_profile_workers(&profile),
        json!([route.join("client.json")])
    );
    let after = profile_contents(&profile);
    assert_eq!(after["network"]["allow_domain"], json!(["127.0.0.1"]));
    let ssh = fixture.identity_dir().join("id_ed25519");
    assert_eq!(
        after["filesystem"]["bypass_protection"],
        json!([ssh, ssh.with_extension("pub")])
    );
    assert_private_directory(&read_client_config(&route)["state_dir"], &storage);

    let status = |grants: &Value| {
        fixture
            .isolated_command(env!("CARGO_BIN_EXE_voff"))
            .env("NONO_CAP_FILE", fixture.root.join("synthetic-capabilities"))
            .env(MANIFEST, profile_manifest(grants))
            .args(["status", "--host", "next-worker"])
            .output()
            .unwrap()
    };
    for (active, reason) in [
        (&before, "no managed workers"),
        (&after, "nono has no SSH network proxy"),
    ] {
        let found = status(active);
        assert!(!found.status.success(), "{found:?}");
        let error = String::from_utf8_lossy(&found.stderr);
        assert!(error.contains(reason), "{error}");
    }

    let after_stamp = file_stamp(&profile);
    let restarted = fixture.launcher_refresh();
    assert!(restarted.status.success(), "{restarted:?}");
    assert_eq!(file_stamp(&profile), after_stamp);
    fs::remove_dir_all(route).unwrap();
    let restarted_after_removal = fixture.launcher_refresh();
    assert!(
        restarted_after_removal.status.success(),
        "{restarted_after_removal:?}"
    );
    assert_eq!(active_profile_workers(&profile), json!([]));
}

#[test]
fn pairing_retries_a_failed_profile_publication() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let profile = fixture.profile();
    let original = file_stamp(&profile);
    let route = fixture.home.join(".config/voff/retry-worker");
    let pairing = || fixture.configured_route("retry-worker", "localhost");

    let reject = fixture.home.join("reject-profile-publication");
    fs::write(&reject, b"").unwrap();
    let failed = run_in_terminal(&mut pairing(), b"y\n");
    assert!(!failed.status.success(), "{failed:?}");
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(
        error.contains("nono rejected the generated profile"),
        "{error}"
    );
    assert!(error.contains("voff submitter provision"), "{error}");
    assert_eq!(file_stamp(&profile), original);
    assert_eq!(fs::read_dir(profile.parent().unwrap()).unwrap().count(), 1);
    let client = route.join("client.json");
    let saved_pairing = file_stamp(&client);

    fs::remove_file(reject).unwrap();
    let repaired = run_in_terminal(&mut pairing(), b"y\n");
    assert!(repaired.status.success(), "{repaired:?}");
    assert_eq!(file_stamp(&client), saved_pairing);
    assert_eq!(active_profile_workers(&profile), json!([client]));
}

#[test]
fn managed_pairing_rejects_storage_inside_the_pairing_configuration() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let profile = fixture.profile();
    let original = file_stamp(&profile);
    let config = fixture.home.join(".config");
    let rejected = fixture
        .configured_route("unsafe-worker", "localhost")
        .env("XDG_STATE_HOME", &config)
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!rejected.status.success(), "{rejected:?}");
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(error.contains("overlaps protected files"), "{error}");
    assert!(!config.join("voff/unsafe-worker").exists());
    assert_eq!(file_stamp(&profile), original);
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
    assert!(!fixture.home.join(".config/voff/local").exists());
    assert!(!fixture.home.join(".config/voff/remote").exists());
    assert!(!fixture.home.join(".local/state").exists());
    assert!(!fixture.home.join(".local/share").exists());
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
    let route = fixture.home.join(".config/voff/remote");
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
    let generated = fixture
        .isolated_command("/usr/bin/ssh-keygen")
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
    let worker = fixture.home.join(".config/voff/self-worker");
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
    assert!(!fixture.home.join(".config/voff/local").exists());
    assert!(!fixture.home.join(".config/voff/remote").exists());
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
        assert!(!fixture.home.join(".config/voff/offline-name").exists());
    }
    assert!(!fixture.home.join(".local/state").exists());
    assert!(!fixture.home.join(".local/share").exists());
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

    let worker = fixture.home.join(".config/voff/reported-worker");
    let client = read_client_config(&worker);
    assert_eq!(
        client["hosts"]["reported-worker"]["worker"],
        "reported-worker"
    );
    let pinned = fs::read_to_string(worker.join("known_hosts")).unwrap();
    assert!(
        pinned.starts_with("voff-reported-worker ssh-ed25519 "),
        "{pinned}"
    );
    let config = fs::read_to_string(worker.join("ssh_config")).unwrap();
    assert!(!config.contains("voff-discovery"), "{config}");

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
    assert!(!fixture.home.join(".config/voff/unexpected-worker").exists());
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
    let path = fixture.home.join(".config/voff/remote");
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
    let generated = fixture
        .isolated_command("/usr/bin/ssh-keygen")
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
        let dir = fixture.home.join(".config/voff").join(worker);
        assert!(!dir.join("id_ed25519").exists());
        let client = read_client_config(&dir);
        assert_private_directory(
            &client["state_dir"],
            &fixture.home.join(".local/state/voff").join(worker),
        );
        assert_private_directory(
            &client["artifact_dir"],
            &fixture.home.join(".local/share/voff").join(worker),
        );
        let route = &client["hosts"][worker];
        let effective = fixture
            .isolated_command("/usr/bin/ssh")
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
            format!("voff-{worker} ssh-ed25519 {key}\n")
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

fn assert_private_directory(field: &Value, expected: &Path) {
    assert_eq!(field.as_str().map(Path::new), Some(expected));
    let actual = fs::symlink_metadata(expected).unwrap();
    assert!(actual.is_dir(), "{}", expected.display());
    assert_eq!(actual.permissions().mode() & 0o777, 0o700);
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
    let binding_dir = config_home.join("voff/.submitter");
    let binding = binding_dir.join("submitter");
    let identity = fixture.identity_dir().join("id_ed25519");
    let initial_key = fs::read(&identity).unwrap();
    assert!(identity.with_extension("pub").is_file());
    assert_eq!(fs::read(&binding).unwrap(), b"fixture-operator\n");
    assert!(!binding_dir.join("id_ed25519").exists());
    assert!(!binding_dir.join("id_ed25519.pub").exists());

    let route_dir = config_home.join("voff/remote");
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
    assert_private_directory(&client["state_dir"], &state_home.join("voff/remote"));
    assert_private_directory(&client["artifact_dir"], &data_home.join("voff/remote"));
    assert!(config_home
        .join("nono/profiles/voff-workers.jsonc")
        .is_file());
    assert!(!route_dir.join("id_ed25519").exists());
    assert!(!route_dir.join("id_ed25519.pub").exists());
    assert!(!fixture.home.join(".config").exists());
    assert!(!fixture.home.join(".local/state").exists());
    assert!(!fixture.home.join(".local/share").exists());

    for repeat in [provision().output().unwrap(), route().output().unwrap()] {
        assert!(repeat.status.success(), "{repeat:?}");
        assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes needed"));
    }
    assert_eq!(fs::read(&identity).unwrap(), initial_key);
    assert_eq!(read_client_config(&route_dir), client);
}

#[test]
fn legacy_pairing_only_writes_connection_files_when_xdg_storage_overlaps_config() {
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
        fixture.install_legacy_identity();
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
        let route = config.join("voff/loopback");
        let client = read_client_config(&route);
        assert_eq!(
            client[shared_field].as_str().map(Path::new),
            Some(route.as_path())
        );
        assert_deferred_directory(&client[separate_field], &separate.join("voff/loopback"));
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
    assert!(!fixture.home.join(".config/voff/loopback").exists());
    assert!(!fixture.home.join("voff").exists());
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
        let client = read_client_config(&fixture.home.join(".config/voff/loopback"));
        assert_private_directory(
            &client["state_dir"],
            &fixture.home.join(".local/state/voff/loopback"),
        );
        assert_private_directory(
            &client["artifact_dir"],
            &fixture.home.join(".local/share/voff/loopback"),
        );
        assert!(!fixture.root.join("relative base").exists());
    }
}

#[test]
fn refuses_to_replace_a_route_with_a_separate_identity() {
    let fixture = Fixture::new();
    fixture.install_identity();
    let existing = fixture.home.join(".config/voff/existing");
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
