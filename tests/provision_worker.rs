#![cfg(target_os = "macos")]

mod common;

use common::run_in_terminal;
use std::fs::{self, DirBuilder, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SCRIPT: &str = include_str!("../scripts/provision-worker");
const RECIPE: &str = include_str!("../scripts/lifecycle-nono");

struct WorkerFixture {
    root: PathBuf,
    script: String,
}

impl WorkerFixture {
    fn new() -> Self {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vog-worker-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.to_str().unwrap().to_owned();
        let path_setup = "export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C";
        let install_dir = "install_dir=/Library/VogOffload";
        let data_dir = "data_dir=/private/var/db/vog-offload";
        let ssh_prefix = "/private/etc/ssh/";
        let user_check = "\"$EUID\"";
        // Alter the test copy only. No production arguments or environment
        // variables can select alternate system paths or skip the root check.
        for (literal, count) in [
            (path_setup, 1),
            (install_dir, 1),
            (data_dir, 1),
            (ssh_prefix, 4),
            (user_check, 3),
        ] {
            assert_eq!(SCRIPT.matches(literal).count(), count, "{literal}");
        }
        let script = SCRIPT
            .replace(
                path_setup,
                &format!("export PATH='{path}/commands':/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C"),
            )
            .replace(install_dir, &format!("install_dir={path}/install"))
            .replace(data_dir, &format!("data_dir={path}/data"))
            .replace(ssh_prefix, &format!("{path}/ssh/"))
            .replace(user_check, "0");
        let fixture = Self { root, script };
        for name in ["commands", "ssh", "ssh/sshd_config.d", "account"] {
            fs::create_dir(fixture.root.join(name)).unwrap();
        }
        fs::write(
            fixture.root.join("ssh/sshd_config"),
            format!("Include {path}/ssh/sshd_config.d/*\nUsePAM yes\n"),
        )
        .unwrap();
        fs::write(
            fixture.root.join("ssh/sshd_config.d/200-other.conf"),
            "Match User other\n    ForceCommand /usr/bin/true\nMatch all\n",
        )
        .unwrap();
        fs::write(fixture.root.join("policy.json"), "{}\n").unwrap();
        let output = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(fixture.root.join("submitter"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        fixture.tool(
            "stat",
            r#"
case "${*: -1}" in
    "$FIXTURE"*)
        if [ "${*: -1}" = "$FIXTURE/data/state" ] && [ -f "$FIXTURE/account/state-owner" ]; then
            read -r uid gid <"$FIXTURE/account/state-owner"
        else
            uid=0 gid=0
        fi
        case "$2" in
            "%u %g %Lp %l") set -- "$1" "$uid $gid %Lp %l" "$3" ;;
            "%u %g %Lp") set -- "$1" "$uid $gid %Lp" "$3" ;;
            %u) set -- "$1" "$uid" "$3" ;;
        esac
        ;;
esac
exec /usr/bin/stat "$@"
"#,
        );
        fixture.tool(
            "chown",
            r#"
[ "$2" = "$FIXTURE/data/state" ]
printf '%s\n' "${1/:/ }" >"$FIXTURE/account/state-owner"
"#,
        );
        fixture.tool(
            "dscl",
            r#"
[ "$1" = /Search ]
case "$2" in
    -read)
        case "$3" in
            /Users/vogworker) kind=user ;;
            /Groups/vogworker) kind=group ;;
            /Groups/com.apple.access_ssh)
                printf '%s\n' 'RecordName: com.apple.access_ssh'
                exit 0
                ;;
            *) exit 90 ;;
        esac
        if [ -f "$FIXTURE/account/$kind" ]; then
            cat "$FIXTURE/account/$kind"
        else
            printf '%s\n' 'eDSRecordNotFound' >&2
            exit 1
        fi
        ;;
    -list)
        case "$3 $4" in
            "/Users UniqueID") kind=user ;;
            "/Groups PrimaryGroupID") kind=group ;;
            *) exit 91 ;;
        esac
        printf '%s\n' 'other 600'
        if [ -f "$FIXTURE/account/conflict" ]; then printf '%s\n' 'reserved 601'; fi
        if [ -f "$FIXTURE/account/$kind" ]; then printf '%s\n' 'vogworker 601'; fi
        ;;
    *) exit 92 ;;
esac
"#,
        );
        fixture.tool(
            "dsimport",
            r#"
[ "$2" = /Local/Default ] && [ "$3" = I ]
case "$(head -1 "$1")" in
    *dsRecTypeStandard:Groups*)
        IFS=: read -r name uid guid < <(tail -1 "$1")
        printf 'AppleMetaNodeLocation: /Local/Default\nRecordName: %s\nPrimaryGroupID: %s\nGeneratedUID: %s\n' \
            "$name" "$uid" "$guid" >"$FIXTURE/account/group"
        ;;
    *dsRecTypeStandard:Users*)
        if [ "${INTERRUPT_BEFORE_USER-}" = yes ]; then
            kill -TERM "$PPID"
            exit 143
        fi
        IFS=: read -r name uid gid guid home shell hidden < <(tail -1 "$1")
        [ "$hidden" = 1 ]
        printf 'AppleMetaNodeLocation: /Local/Default\nRecordName: %s\nUniqueID: %s\nPrimaryGroupID: %s\nGeneratedUID: %s\nNFSHomeDirectory: %s\nUserShell: %s\nPassword: *\n' \
            "$name" "$uid" "$gid" "$guid" "$home" "$shell" >"$FIXTURE/account/user"
        ;;
    *) exit 93 ;;
esac
"#,
        );
        fixture.tool(
            "dsmemberutil",
            r#"printf '%s\n' 'user is not a member of the group'"#,
        );
        fixture.tool(
            "launchctl",
            r#"printf '%s\n' '"com.openssh.sshd" => disabled'"#,
        );
        fixture.tool(
            "sshd",
            r#"
if [ "${FAIL_VERIFY_AFTER_ACCOUNT-}" = yes ] && [ -f "$FIXTURE/account/user" ]; then
    exit 94
fi
exec /usr/sbin/sshd "$@"
"#,
        );

        fixture
    }

    fn tool(&self, name: &str, body: &str) {
        let path = self.root.join("commands").join(name);
        fs::write(&path, format!("#!/bin/bash\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    }

    fn command(&self) -> Command {
        let mut command = Command::new("/bin/bash");
        command
            .env_clear()
            .env("FIXTURE", &self.root)
            .args([
                "--noprofile",
                "--norc",
                "-c",
                &self.script,
                "provision-worker",
            ])
            .args(["/usr/bin/true", RECIPE]);
        command
    }

    fn run(&self, failure_flag: Option<&str>) -> Output {
        let mut command = self.command();
        command
            .args([
                "--worker",
                "FGX-test",
                "--submitter",
                "synthetic",
                "--public-key",
            ])
            .arg(self.root.join("submitter.pub"))
            .arg("--profile")
            .arg(self.root.join("policy.json"))
            .args(["--nono", "/usr/bin/true"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(flag) = failure_flag {
            command.env(flag, "yes");
        }
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for WorkerFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

#[test]
fn worker_prompts_for_missing_installation_inputs_and_stops_before_writing() {
    let fixture = WorkerFixture::new();
    let public_key = fixture.root.join("submitter.pub");
    let profile = fixture.root.join("policy.json");
    let preview = run_in_terminal(
        fixture
            .command()
            .args(["--worker", "FGX-test", "--public-key"])
            .arg(&public_key)
            .args(["--nono", "/usr/bin/true", "--preview"]),
        format!("synthetic\n{}\n", profile.display()).as_bytes(),
    );
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert_eq!(
        prompts,
        "Submitter name: Lifecycle profile (absolute path): "
    );
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        plan.contains("Worker FGX-test with one SSH key bound to submitter synthetic"),
        "{plan}"
    );
    assert!(plan.contains("Preview only"), "{plan}");
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run_in_terminal(
        &mut fixture.command(),
        format!(
            "FGX-test\nsynthetic\n{}\n{}\n/usr/bin/true\nn\n",
            public_key.display(),
            profile.display()
        )
        .as_bytes(),
    );
    assert!(declined.status.success(), "{declined:?}");
    let prompts = String::from_utf8_lossy(&declined.stderr);
    for field in [
        "Worker name:",
        "Submitter name:",
        "Submitter public key",
        "Lifecycle profile",
        "nono executable",
    ] {
        assert!(prompts.contains(field), "{prompts}");
    }
    let plan = String::from_utf8_lossy(&declined.stdout);
    let summary = plan
        .find("Worker FGX-test with one SSH key bound to submitter synthetic")
        .unwrap();
    assert!(summary < plan.find("Apply this plan?").unwrap(), "{plan}");
    assert!(plan.contains("No changes applied."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.command(), b"FGX-test\n");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(error.contains("setup cancelled"), "{error}");
    assert!(cancelled.stdout.is_empty(), "{cancelled:?}");
    for path in [
        "install",
        "data",
        "account/user",
        "account/group",
        "ssh/sshd_config.d/000-vog-offload.conf",
    ] {
        assert!(!fixture.root.join(path).exists(), "{path}");
    }
}

#[test]
fn worker_apply_resumes_after_interruption_and_publishes_the_key_last() {
    // Skip before any fixture setup when root could modify the host.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("worker provisioning fixture requires an unprivileged test runner");
        return;
    }
    let fixture = WorkerFixture::new();
    let identity = fixture.root.join("install/account-identity");
    let authorized_keys = fixture.root.join("install/authorized_keys");
    let ssh_rule = fixture.root.join("ssh/sshd_config.d/000-vog-offload.conf");

    let interrupted = fixture.run(Some("INTERRUPT_BEFORE_USER"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    let reserved_identity = fs::read(&identity).unwrap();
    assert!(fixture.root.join("account/group").is_file());
    assert!(!authorized_keys.exists());
    assert!(ssh_rule.is_file());

    let conflict = fixture.root.join("account/conflict");
    fs::write(&conflict, "").unwrap();
    let taken = fixture.run(None);
    assert!(!taken.status.success(), "{taken:?}");
    assert!(String::from_utf8_lossy(&taken.stderr).contains("worker ID 601 is now in use"));
    assert!(!authorized_keys.exists());
    fs::remove_file(conflict).unwrap();

    let refused = fixture.run(Some("FAIL_VERIFY_AFTER_ACCOUNT"));
    assert!(!refused.status.success(), "{refused:?}");
    assert!(fixture.root.join("account/user").is_file());
    assert!(!authorized_keys.exists());

    let completed = fixture.run(None);
    assert!(completed.status.success(), "{completed:?}");
    let stdout = String::from_utf8_lossy(&completed.stdout);
    assert!(stdout.contains("Worker installation applied."), "{stdout}");
    assert!(stdout.contains("Add vogworker to the existing Remote Login access list"));
    assert_eq!(fs::read(identity).unwrap(), reserved_identity);
    let key = fs::read_to_string(authorized_keys).unwrap();
    assert!(key.starts_with("restrict,command=\""), "{key}");
    assert!(key.contains(" ssh-ed25519 "), "{key}");

    let repeat = fixture.run(None);
    assert!(repeat.status.success(), "{repeat:?}");
    assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes applied."));

    let config = fixture.root.join("install/worker.json");
    fs::write(&config, "{}\n").unwrap();
    let drift = fixture.run(None);
    assert!(!drift.status.success(), "{drift:?}");
    assert!(String::from_utf8_lossy(&drift.stderr).contains("existing file differs"));
    assert_eq!(fs::read_to_string(config).unwrap(), "{}\n");
}
