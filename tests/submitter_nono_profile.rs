#![cfg(any(target_os = "linux", target_os = "macos"))]

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MANIFEST: &str = "VOFF_NONO_CLIENT_CONFIGS";
const FIRST: &str = "fixture-A";
const SECOND: &str = "fixture-B";
const DOMAIN: &str = "worker.example.invalid";
const PORT: u16 = 22;
static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        Self::under(&std::env::temp_dir())
    }

    fn under(parent: &Path) -> Self {
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sequence = NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed);
        let root = parent.canonicalize().unwrap().join(format!(
            "voff-nono-{}-{timestamp}-{sequence}",
            std::process::id()
        ));
        private_dir(&root);
        Self(root)
    }

    fn config(&self) -> PathBuf {
        self.0.join("config with spaces")
    }

    fn pairing(&self, worker: &str) -> PathBuf {
        self.config().join("voff").join(worker)
    }

    fn client(&self, worker: &str) -> PathBuf {
        self.pairing(worker).join("client.json")
    }

    fn identity(&self) -> PathBuf {
        self.0.join(".ssh/voff/id_ed25519")
    }

    fn profile(&self) -> PathBuf {
        self.config().join("nono/profiles/voff-workers.jsonc")
    }

    fn pair(&self, worker: &str, hostname: &str) {
        let pairing = self.pairing(worker);
        let ssh = pairing.join("ssh_config");
        let known = pairing.join("known_hosts");
        let identity = self.identity();
        if !identity.exists() {
            private_dir(identity.parent().unwrap());
            private_file(&identity, b"synthetic private key placeholder\n");
            private_file(
                &identity.with_extension("pub"),
                b"synthetic public key placeholder\n",
            );
        }
        private_dir(&pairing);
        private_file(
            &ssh,
            format!(
                "Host voff-{worker}\n\
                 HostName {hostname}\n\
                 Port {PORT}\n\
                 User voffworker\n\
                 BatchMode yes\n\
                 PreferredAuthentications publickey\n\
                 IdentitiesOnly yes\n\
                 IdentityAgent none\n\
                 IdentityFile \"{}\"\n\
                 HostKeyAlias voff-{worker}\n\
                 HostKeyAlgorithms ssh-ed25519\n\
                 StrictHostKeyChecking yes\n\
                 UserKnownHostsFile \"{}\"\n\
                 GlobalKnownHostsFile /dev/null\n\
                 UpdateHostKeys no\n\
                 RequestTTY no\n\
                 ClearAllForwardings yes\n",
                identity.display(),
                known.display()
            )
            .as_bytes(),
        );
        private_file(&known, format!(
            "voff-{worker} ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"
        ).as_bytes());
        private_file(
            &self.client(worker),
            json!({
                "state_dir": self.0.join("state/voff").join(worker),
                "artifact_dir": self.0.join("data/voff").join(worker),
                "hosts": {worker: {"ssh_alias": format!("voff-{worker}"), "worker": worker,
                    "account": "voffworker", "ssh_config": ssh}}
            })
            .to_string()
            .as_bytes(),
        );
    }

    fn command(&self, program: impl AsRef<Path>) -> Command {
        let mut command = Command::new(program.as_ref());
        command
            .current_dir(&self.0)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", &self.0)
            .env("XDG_CONFIG_HOME", self.config())
            .env("XDG_STATE_HOME", self.0.join("state"))
            .env("XDG_DATA_HOME", self.0.join("data"));
        command
    }

    fn generate(&self, args: &[&str]) -> Output {
        let mut command = self.command(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/submitter-nono-profile"
        ));
        let bin = self.0.join("fixture-bin");
        if bin.is_dir() {
            let path = std::env::join_paths(
                std::iter::once(bin)
                    .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
            )
            .unwrap();
            command.env("PATH", path);
        }
        command.args(args).output().unwrap()
    }

    fn mock_nono(&self) {
        let bin = self.0.join("fixture-bin");
        private_dir(&bin);
        let program = bin.join("nono");
        private_file(
            &program,
            br#"#!/bin/sh
set -eu
[ "$#" = 4 ]
[ "$1:$2:$3" = profile:validate:--strict ]
[ -s "$4" ]
[ "${4%/*}" = "$XDG_CONFIG_HOME/nono/profiles" ]
case ${4##*/} in .voff-workers.*.pending) ;; *) exit 43 ;; esac
[ ! -e "$HOME/reject-profile" ] || exit 42
"#,
        );
        fs::set_permissions(program, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn install(&self) -> Value {
        assert_success(&self.generate(&["--install"]));
        let installed = self.profile();
        assert_eq!(
            fs::metadata(&installed).unwrap().permissions().mode() & 0o777,
            0o600
        );
        parse_profile(&fs::read(installed).unwrap())
    }

    fn voff(&self, args: &[&str], list: &Value) -> Command {
        let mut command = self.command(env!("CARGO_BIN_EXE_voff"));
        command
            .args(args)
            // The launcher grants exact files, without a readable XDG inventory.
            .env("XDG_CONFIG_HOME", self.0.join("absent config"))
            .env("NONO_CAP_FILE", self.0.join("synthetic-capabilities"))
            .env("NONO_PROXY_TOKEN", "synthetic-token")
            .env("HTTP_PROXY", "http://127.0.0.1:1")
            .env(MANIFEST, list.to_string());
        command
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn private_dir(path: &Path) {
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

fn private_file(path: &Path, bytes: &[u8]) {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn assert_success(output: &Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn assert_error(output: &Output, expected: &str) {
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success() && error.contains(expected),
        "{error}"
    );
}

fn parse_profile(bytes: &[u8]) -> Value {
    let without_comments = std::str::from_utf8(bytes)
        .unwrap()
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    serde_json::from_str(&without_comments).unwrap()
}

fn manifest(profile: &Value) -> Value {
    serde_json::from_str(
        profile["environment"]["set_vars"][MANIFEST]
            .as_str()
            .unwrap(),
    )
    .unwrap()
}

fn assert_unique_paths(actual: &Value, expected: &[PathBuf]) {
    let actual = actual.as_array().unwrap();
    assert_eq!(actual.len(), expected.len());
    let actual: BTreeSet<_> = actual
        .iter()
        .map(|path| Path::new(path.as_str().unwrap()))
        .collect();
    assert_eq!(actual, expected.iter().map(PathBuf::as_path).collect());
}

#[test]
fn generated_profile_grants_both_pairings_and_deduplicates_shared_access() {
    let fixture = Fixture::new();
    fixture.pair(SECOND, DOMAIN);
    fixture.pair(FIRST, DOMAIN);
    private_dir(&fixture.pairing(".submitter"));
    private_dir(&fixture.pairing("unpaired"));
    private_file(
        &fixture.pairing("unpaired").join("ssh_config"),
        b"unpublished pairing\n",
    );

    let output = fixture.generate(&[]);
    assert_success(&output);
    assert!(!fixture.profile().exists());
    let profile = parse_profile(&output.stdout);
    assert_eq!(
        manifest(&profile),
        json!([fixture.client(FIRST), fixture.client(SECOND)])
    );
    assert_eq!(profile["network"]["allow_domain"], json!([DOMAIN]));
    let identity = fixture.identity();
    let keys = [identity.clone(), identity.with_extension("pub")];
    let mut reads = keys.to_vec();
    let mut writes = Vec::new();
    for worker in [FIRST, SECOND] {
        reads.extend([
            fixture.client(worker),
            fixture.pairing(worker).join("ssh_config"),
            fixture.pairing(worker).join("known_hosts"),
        ]);
        writes.extend([
            fixture.0.join("state/voff").join(worker),
            fixture.0.join("data/voff").join(worker),
        ]);
    }
    assert_unique_paths(&profile["filesystem"]["read_file"], &reads);
    assert_unique_paths(&profile["filesystem"]["bypass_protection"], &keys);
    assert_unique_paths(&profile["filesystem"]["allow"], &writes);
}

#[test]
fn installing_refreshes_grants_atomically_and_preserves_the_last_valid_profile_on_error() {
    let fixture = Fixture::new();
    fixture.mock_nono();
    assert_eq!(manifest(&fixture.install()), json!([]));

    fixture.pair(FIRST, DOMAIN);
    assert_eq!(manifest(&fixture.install()), json!([fixture.client(FIRST)]));
    let mut previous = File::open(fixture.profile()).unwrap();
    fixture.pair(SECOND, "other.example.invalid");
    let expanded = fixture.install();
    assert_eq!(
        manifest(&expanded),
        json!([fixture.client(FIRST), fixture.client(SECOND)])
    );
    assert_eq!(
        expanded["network"]["allow_domain"],
        json!(["other.example.invalid", DOMAIN])
    );
    let mut previous_bytes = Vec::new();
    previous.read_to_end(&mut previous_bytes).unwrap();
    assert_eq!(
        manifest(&parse_profile(&previous_bytes)),
        json!([fixture.client(FIRST)])
    );

    let valid = fs::read(fixture.profile()).unwrap();
    let client = fixture.client(SECOND);
    let saved_client = fs::read(&client).unwrap();
    private_file(&client, b"{malformed");
    let failed = fixture.generate(&["--install"]);
    assert!(!failed.status.success(), "{failed:?}");
    assert_eq!(fs::read(fixture.profile()).unwrap(), valid);

    private_file(&client, &saved_client);
    fs::set_permissions(&client, fs::Permissions::from_mode(0o622)).unwrap();
    let failed = fixture.generate(&["--install"]);
    assert!(!failed.status.success(), "{failed:?}");
    assert_eq!(fs::read(fixture.profile()).unwrap(), valid);

    fs::set_permissions(&client, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(fixture.pairing(SECOND).join("known_hosts")).unwrap();
    let failed = fixture.generate(&["--install"]);
    assert!(!failed.status.success(), "{failed:?}");
    assert_eq!(fs::read(fixture.profile()).unwrap(), valid);

    fs::remove_dir_all(fixture.pairing(SECOND)).unwrap();
    let rejection = fixture.0.join("reject-profile");
    private_file(&rejection, b"");
    let failed = fixture.generate(&["--install"]);
    assert!(!failed.status.success(), "{failed:?}");
    assert_eq!(fs::read(fixture.profile()).unwrap(), valid);
    fs::remove_file(rejection).unwrap();

    let reduced = fixture.install();
    assert_eq!(manifest(&reduced), json!([fixture.client(FIRST)]));
    assert_eq!(reduced["network"]["allow_domain"], json!([DOMAIN]));
    assert!(!reduced.to_string().contains(SECOND));

    fs::remove_dir_all(fixture.pairing(FIRST)).unwrap();
    let empty = fixture.install();
    assert_eq!(manifest(&empty), json!([]));
    assert_eq!(empty["network"]["allow_domain"], json!([]));
    for grant in ["allow", "read_file", "bypass_protection"] {
        assert_eq!(empty["filesystem"][grant], json!([]));
    }
}

#[test]
fn cli_routes_only_the_selected_grant_to_the_nono_proxy() {
    let fixture = Fixture::new();
    fixture.pair(FIRST, DOMAIN);
    fixture.pair(SECOND, "other.example.invalid");
    let generated = fixture.generate(&[]);
    assert_success(&generated);
    let grants = manifest(&parse_profile(&generated.stdout));

    // A bad proxy value fails locally if route selection ever reaches the proxy.
    let status = |args: &[&str], grants: &Value| {
        fixture
            .voff(args, grants)
            .env("HTTP_PROXY", "not-a-proxy")
            .output()
            .unwrap()
    };
    let ambiguous = status(&["status"], &grants);
    assert_error(&ambiguous, "--host NAME");
    let stderr = String::from_utf8_lossy(&ambiguous.stderr);
    assert!(
        stderr.contains(FIRST) && stderr.contains(SECOND),
        "{stderr}"
    );
    assert_error(
        &status(&["status", "--host", "outside"], &grants),
        "outside the nono profile's grant",
    );
    assert_error(&status(&["status"], &json!([])), "no managed workers");
    assert_error(
        &status(&["status"], &json!([17])),
        "JSON array of path strings",
    );

    // The deliberately unavailable loopback proxy keeps both dispatches local.
    // Each receipt records which managed SSH configuration reached dispatch.
    for worker in [FIRST, SECOND] {
        let output = fixture
            .voff(&["smoke", "lifecycle", "--host", worker], &grants)
            .output()
            .unwrap();
        assert_error(&output, "could not connect to the nono proxy");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let receipt_path = stdout
            .lines()
            .find_map(|line| line.strip_prefix("Lifecycle receipt: "))
            .unwrap_or_else(|| panic!("missing lifecycle receipt in {stdout}"));
        let receipt: Value = serde_json::from_slice(&fs::read(receipt_path).unwrap()).unwrap();
        assert_eq!(receipt["host"], worker);
        assert_eq!(
            receipt["route"]["ssh_config"],
            json!(fixture.pairing(worker).join("ssh_config"))
        );
    }
}

#[test]
#[ignore = "requires nono 0.82 on PATH and a writable workspace directory"]
fn nono_composes_the_installed_jsonc_by_name() {
    // On macOS nono protects its state root from the default system-readable
    // /private/var tree, so the synthetic home must live outside the temp dir.
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let fixture = Fixture::under(workspace);
    fixture.pair(FIRST, DOMAIN);
    fixture.pair(SECOND, "other.example.invalid");
    fixture.install();
    private_file(
        &fixture.profile().with_file_name("synthetic-base.jsonc"),
        br#"{
        "meta": {"name": "synthetic-base", "description": "Synthetic integration test"},
        "filesystem": {"read_file": ["/usr/bin/true"]}
    }"#,
    );
    let dry_run = fixture
        .command("nono")
        .args([
            "run",
            "--dry-run",
            "--verbose",
            "--profile",
            "synthetic-base",
            "--extends",
            "voff-workers",
            "--",
            "/usr/bin/true",
        ])
        .output()
        .unwrap();
    assert_success(&dry_run);
    let display = String::from_utf8_lossy(&dry_run.stderr);
    for worker in [FIRST, SECOND] {
        assert!(
            display.contains(fixture.client(worker).to_str().unwrap()),
            "{display}"
        );
    }
    assert!(display.contains("proxy"), "{display}");
}
