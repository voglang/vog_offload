#![cfg(target_os = "macos")]

mod common;

use common::run_in_terminal;
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, Permissions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SCRIPT: &str = include_str!("../scripts/provision-worker");
const RECIPE: &str = include_str!("../scripts/lifecycle-nono");
const PROFILE: &str = include_str!("../scripts/lifecycle-profile.json");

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
        let arm_homebrew = "/opt/homebrew/bin/nono";
        let intel_homebrew = "/usr/local/bin/nono";
        // Alter the test copy only. No production arguments or environment
        // variables can select alternate system paths or skip the root check.
        for (literal, count) in [
            (path_setup, 1),
            (install_dir, 1),
            (data_dir, 1),
            (ssh_prefix, 4),
            (user_check, 3),
            (arm_homebrew, 1),
            (intel_homebrew, 1),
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
            .replace(arm_homebrew, &format!("{path}/arm-homebrew-nono"))
            .replace(intel_homebrew, &format!("{path}/intel-homebrew-nono"))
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
        let output = Command::new("/usr/bin/ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(fixture.root.join("submitter"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        fixture.tool(
            "scutil",
            r#"
[ "$*" = '--get LocalHostName' ]
printf '%s\n' "${FIXTURE_LOCAL_HOSTNAME-Fixture-Mac}"
"#,
        );
        fixture.tool(
            "hostname",
            r#"
[ "$*" = '-s' ]
printf '%s\n' "${FIXTURE_SHORT_HOSTNAME-Fixture-Short}"
"#,
        );
        fixture.tool(
            "uname",
            r#"
case "$1" in
    -s) printf '%s\n' Darwin ;;
    -m) printf '%s\n' "${FIXTURE_ARCH-arm64}" ;;
    *) exit 90 ;;
esac
"#,
        );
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
        fixture.tool(
            "mv",
            r#"
if [ "${INTERRUPT_BEFORE_ACCESS-}" = yes ] && [ "${*: -1}" = "$FIXTURE/install/.access.lock" ]; then
    kill -TERM "$PPID"
    exit 143
fi
exec /bin/mv "$@"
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
            .args(["/usr/bin/true", RECIPE, PROFILE]);
        command
    }

    fn command_with_paths(&self) -> Command {
        let mut command = self.command();
        command.args(["--nono", "/usr/bin/true"]);
        command
    }

    fn configured_command(&self) -> Command {
        let mut command = self.command_with_paths();
        command.args(["--name", "FGX-test"]);
        command
    }

    fn run(&self, failure_flag: Option<&str>) -> Output {
        let mut command = self.configured_command();
        command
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
fn worker_provision_previews_and_declines_apply_at_eof() {
    let fixture = WorkerFixture::new();
    let run = |extra: &[&str]| {
        fixture
            .configured_command()
            .args(extra)
            .stdin(Stdio::null())
            .output()
            .unwrap()
    };
    let preview = run(&["--preview"]);
    assert!(preview.status.success(), "{preview:?}");
    assert!(preview.stderr.is_empty(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Worker FGX-test\n"), "{plan}");
    assert!(plan.contains("vogworker"), "{plan}");
    let profile_hash = Sha256::digest(PROFILE);
    assert!(
        plan.contains(&format!("Bundled nono policy SHA-256 {profile_hash:x}")),
        "{plan}"
    );
    assert!(plan.contains("Preview only"), "{plan}");
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let apply = run(&[]);
    assert!(apply.status.success(), "{apply:?}");
    let confirmation = String::from_utf8_lossy(&apply.stderr);
    assert!(
        confirmation.contains("review the plan and confirm"),
        "{confirmation}"
    );
    let output = String::from_utf8_lossy(&apply.stdout);
    assert!(output.contains("Apply this plan?"), "{output}");
    assert!(output.contains("No changes applied."), "{output}");
    assert!(!fixture.root.join("install").exists());
}

#[test]
fn worker_prompts_for_missing_installation_inputs_and_stops_before_writing() {
    let fixture = WorkerFixture::new();
    let missing = fixture
        .command()
        .args(["--name", "FGX-test", "--preview"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    assert!(missing.stdout.is_empty(), "{missing:?}");
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(error.contains("missing --nono PATH") && error.contains("interactive terminal"));
    assert!(error.contains("brew install nono"), "{error}");
    assert!(
        error.contains("https://nono.sh/docs/cli/getting_started/installation"),
        "{error}"
    );

    let preview = run_in_terminal(
        fixture.command().args(["--name", "FGX-test", "--preview"]),
        b"/usr/bin/true\n",
    );
    assert!(preview.status.success(), "{preview:?}");
    let prompts = String::from_utf8_lossy(&preview.stderr);
    assert!(
        prompts.ends_with("\nnono executable (absolute path): "),
        "{prompts}"
    );
    assert!(prompts.contains("brew install nono"), "{prompts}");
    assert!(
        prompts.contains("https://nono.sh/docs/cli/getting_started/installation"),
        "{prompts}"
    );
    for field in [
        "Worker name:",
        "Submitter name:",
        "public key",
        "Lifecycle profile",
    ] {
        assert!(!prompts.contains(field), "{prompts}");
    }
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Worker FGX-test\n"), "{plan}");
    assert!(
        plan.contains("Administrator-managed submitter access"),
        "{plan}"
    );
    assert!(plan.contains("Preview only"), "{plan}");
    assert!(!plan.contains("Apply this plan?"), "{plan}");

    let declined = run_in_terminal(&mut fixture.command(), b"FGX-test\n/usr/bin/true\nn\n");
    assert!(declined.status.success(), "{declined:?}");
    let prompts = String::from_utf8_lossy(&declined.stderr);
    for field in ["Worker name [Fixture-Mac]:", "nono executable"] {
        assert!(prompts.contains(field), "{prompts}");
    }
    assert!(!prompts.contains("Submitter name:") && !prompts.contains("public key"));
    assert!(!prompts.contains("Lifecycle profile"), "{prompts}");
    let plan = String::from_utf8_lossy(&declined.stdout);
    let summary = plan.find("Worker FGX-test\n").unwrap();
    assert!(summary < plan.find("Apply this plan?").unwrap(), "{plan}");
    assert!(plan.contains("No changes applied."), "{plan}");

    let cancelled = run_in_terminal(&mut fixture.command(), b"FGX-test\n");
    assert!(!cancelled.status.success(), "{cancelled:?}");
    let error = String::from_utf8_lossy(&cancelled.stderr);
    assert!(error.contains("provisioning cancelled"), "{error}");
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
fn worker_discovers_nono_without_skipping_the_first_name_prompt() {
    let fixture = WorkerFixture::new();
    let arm = fixture.root.join("arm-homebrew-nono");
    let intel = fixture.root.join("intel-homebrew-nono");
    for path in [&arm, &intel] {
        fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
    }
    let preview = |arch: &str| {
        let mut command = fixture.command();
        command.arg("--preview").env("FIXTURE_ARCH", arch);
        command
    };

    let interactive = run_in_terminal(&mut preview("arm64"), b"\n");
    assert!(interactive.status.success(), "{interactive:?}");
    assert_eq!(interactive.stderr, b"Worker name [Fixture-Mac]: ");
    let plan = String::from_utf8_lossy(&interactive.stdout);
    assert!(
        plan.contains(&format!("from {}\n", arm.display())),
        "{plan}"
    );

    let unattended = preview("x86_64").output().unwrap();
    assert!(unattended.status.success(), "{unattended:?}");
    assert!(unattended.stderr.is_empty(), "{unattended:?}");
    let plan = String::from_utf8_lossy(&unattended.stdout);
    assert!(
        plan.contains(&format!("from {}\n", intel.display())),
        "{plan}"
    );

    fs::set_permissions(&arm, Permissions::from_mode(0o644)).unwrap();
    let fallback = preview("arm64").output().unwrap();
    assert!(fallback.status.success(), "{fallback:?}");
    assert_eq!(fallback.stdout, unattended.stdout);
    assert!(fallback.stderr.is_empty(), "{fallback:?}");
    let explicit = preview("x86_64")
        .args(["--nono", "/usr/bin/true"])
        .output()
        .unwrap();
    assert!(explicit.status.success(), "{explicit:?}");
    assert!(String::from_utf8_lossy(&explicit.stdout).contains("from /usr/bin/true\n"));
    assert!(!fixture.root.join("install").exists());
}

#[test]
fn first_worker_name_defaults_to_the_local_hostname() {
    let fixture = WorkerFixture::new();
    let preview = || {
        let mut command = fixture.command_with_paths();
        command.arg("--preview");
        command
    };

    let interactive = run_in_terminal(&mut preview(), b"\n");
    assert!(interactive.status.success(), "{interactive:?}");
    assert_eq!(interactive.stderr, b"Worker name [Fixture-Mac]: ");
    let unattended = preview().output().unwrap();
    assert!(unattended.status.success(), "{unattended:?}");
    assert!(unattended.stderr.is_empty(), "{unattended:?}");
    assert_eq!(interactive.stdout, unattended.stdout);
    assert!(String::from_utf8_lossy(&unattended.stdout).contains("Worker Fixture-Mac\n"));

    let fallback = preview()
        .env("FIXTURE_LOCAL_HOSTNAME", "invalid name")
        .output()
        .unwrap();
    assert!(fallback.status.success(), "{fallback:?}");
    assert!(String::from_utf8_lossy(&fallback.stdout).contains("Worker Fixture-Short\n"));

    let mut unavailable = preview();
    unavailable
        .env("FIXTURE_LOCAL_HOSTNAME", "")
        .env("FIXTURE_SHORT_HOSTNAME", "invalid name");
    let missing = unavailable.output().unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr)
        .contains("no usable local hostname. Supply --name NAME"));

    let entered = run_in_terminal(&mut unavailable, b"Entered-Name\n");
    assert!(entered.status.success(), "{entered:?}");
    assert_eq!(entered.stderr, b"Worker name: ");
    assert!(String::from_utf8_lossy(&entered.stdout).contains("Worker Entered-Name\n"));

    let explicit = unavailable
        .args(["--name", "Explicit-Name"])
        .output()
        .unwrap();
    assert!(explicit.status.success(), "{explicit:?}");
    assert!(explicit.stderr.is_empty(), "{explicit:?}");
    assert!(String::from_utf8_lossy(&explicit.stdout).contains("Worker Explicit-Name\n"));
    assert!(!fixture.root.join("install").exists());
}

#[test]
fn worker_apply_resumes_after_interruption_and_preserves_enrolled_keys() {
    // Skip before any fixture setup when root could modify the host.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("worker provisioning fixture requires an unprivileged test runner");
        return;
    }
    let fixture = WorkerFixture::new();
    let identity = fixture.root.join("install/account-identity");
    let authorized_keys = fixture.root.join("install/authorized_keys");
    let access_lock = fixture.root.join("install/.access.lock");
    let ssh_rule = fixture.root.join("ssh/sshd_config.d/000-vog-offload.conf");

    let interrupted = fixture.run(Some("INTERRUPT_BEFORE_USER"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    let reserved_identity = fs::read(&identity).unwrap();
    assert!(fixture.root.join("account/group").is_file());
    assert!(!authorized_keys.exists());
    assert!(!access_lock.exists());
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

    let pending = fixture.run(Some("INTERRUPT_BEFORE_ACCESS"));
    assert_eq!(pending.status.code(), Some(143), "{pending:?}");
    assert!(!access_lock.exists());
    assert!(fs::read(&authorized_keys).unwrap().is_empty());
    assert!(fixture.root.join("install/.access-initializing").is_file());

    let completed = fixture.run(None);
    assert!(completed.status.success(), "{completed:?}");
    let stdout = String::from_utf8_lossy(&completed.stdout);
    assert!(stdout.contains("Worker installation applied."), "{stdout}");
    assert!(stdout.contains("Add vogworker to the existing Remote Login access list"));
    let installed_profile = fixture.root.join("install/lifecycle-profile.json");
    assert_eq!(fs::read(&installed_profile).unwrap(), PROFILE.as_bytes());
    assert_eq!(
        fs::metadata(&installed_profile)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let launcher = fs::read_to_string(fixture.root.join("install/launch-lifecycle")).unwrap();
    assert!(launcher.contains(&format!(
        "export HOME={}/data/home\n",
        fixture.root.display()
    )));
    assert_eq!(fs::read(identity).unwrap(), reserved_identity);
    assert!(fs::read(&authorized_keys).unwrap().is_empty());
    assert_eq!(
        fs::metadata(&authorized_keys).unwrap().permissions().mode() & 0o777,
        0o644
    );
    assert_eq!(
        fs::metadata(&access_lock).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let rule = fs::read_to_string(ssh_rule).unwrap();
    assert!(rule.contains("Match User vogworker\n"));
    assert!(rule.contains("ExposeAuthInfo yes"));
    assert!(rule.contains("SetEnv SSH_USER_AUTH= SSH_ORIGINAL_COMMAND="));
    let key = fs::read_to_string(fixture.root.join("submitter.pub")).unwrap();
    let mut key_fields = key.split_whitespace();
    let ledger = format!(
        "restrict {} {} synthetic\n",
        key_fields.next().unwrap(),
        key_fields.next().unwrap()
    );
    fs::write(&authorized_keys, &ledger).unwrap();

    let repeat = fixture.run(None);
    assert!(repeat.status.success(), "{repeat:?}");
    assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes applied."));
    assert_eq!(fs::read_to_string(&authorized_keys).unwrap(), ledger);
    assert!(!fixture.root.join("install/.access-initializing").exists());

    fs::write(&installed_profile, "{}\n").unwrap();
    let profile_drift = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!profile_drift.status.success(), "{profile_drift:?}");
    let error = String::from_utf8_lossy(&profile_drift.stderr);
    assert!(
        error.contains("existing file differs") && error.contains("lifecycle-profile.json"),
        "{error}"
    );
    assert_eq!(fs::read_to_string(&installed_profile).unwrap(), "{}\n");
    fs::write(&installed_profile, PROFILE).unwrap();

    let backup = fixture.root.join("ledger-backup");
    fs::rename(&authorized_keys, &backup).unwrap();
    let lost_ledger = fixture.run(None);
    assert!(!lost_ledger.status.success(), "{lost_ledger:?}");
    assert!(
        String::from_utf8_lossy(&lost_ledger.stderr).contains("restore it from a trusted backup")
    );
    assert!(!authorized_keys.exists());
    fs::rename(&backup, &authorized_keys).unwrap();

    let config = fixture.root.join("install/worker.json");
    let installed = fs::read(&config).unwrap();
    let installed_nono = fixture.root.join("install/nono");
    let homebrew_nono = fixture.root.join("arm-homebrew-nono");
    fs::write(&homebrew_nono, "#!/bin/sh\nexit 1\n").unwrap();
    fs::set_permissions(&homebrew_nono, Permissions::from_mode(0o755)).unwrap();
    let rerun = || {
        let mut command = fixture.command();
        command
            .arg("--preview")
            .env("FIXTURE_LOCAL_HOSTNAME", "Renamed-Mac");
        command
    };
    let retained = run_in_terminal(&mut rerun(), b"");
    assert!(retained.status.success(), "{retained:?}");
    assert!(retained.stderr.is_empty(), "{retained:?}");
    let plan = String::from_utf8_lossy(&retained.stdout);
    assert!(plan.contains("Worker FGX-test\n"), "{plan}");
    assert!(
        plan.contains(&format!("from {}\n", installed_nono.display())),
        "{plan}"
    );

    let explicit = rerun().arg("--nono").arg(&homebrew_nono).output().unwrap();
    assert!(!explicit.status.success(), "{explicit:?}");
    assert!(String::from_utf8_lossy(&explicit.stderr).contains("existing file differs"));

    fs::set_permissions(&installed_nono, Permissions::from_mode(0o775)).unwrap();
    let untrusted_nono = rerun().output().unwrap();
    assert!(!untrusted_nono.status.success(), "{untrusted_nono:?}");
    assert!(String::from_utf8_lossy(&untrusted_nono.stderr).contains("no shared writes"));
    fs::set_permissions(&installed_nono, Permissions::from_mode(0o755)).unwrap();

    let renamed = rerun().args(["--name", "Renamed-Mac"]).output().unwrap();
    assert!(!renamed.status.success(), "{renamed:?}");
    let error = String::from_utf8_lossy(&renamed.stderr);
    assert!(error.contains("is FGX-test. Use the saved name"), "{error}");
    assert_eq!(fs::read(&config).unwrap(), installed);

    fs::set_permissions(&config, Permissions::from_mode(0o664)).unwrap();
    let untrusted = rerun().output().unwrap();
    assert!(!untrusted.status.success(), "{untrusted:?}");
    assert!(String::from_utf8_lossy(&untrusted.stderr).contains("no shared writes"));
    fs::set_permissions(&config, Permissions::from_mode(0o644)).unwrap();

    fs::write(&config, "{}\n").unwrap();
    let drift = fixture.run(None);
    assert!(!drift.status.success(), "{drift:?}");
    assert!(String::from_utf8_lossy(&drift.stderr).contains("existing file differs"));
    assert_eq!(fs::read_to_string(config).unwrap(), "{}\n");
}

#[test]
fn worker_refuses_unmanaged_access_files_and_legacy_installations() {
    let fixture = WorkerFixture::new();
    let install = fixture.root.join("install");
    DirBuilder::new().mode(0o755).create(&install).unwrap();
    let key = install.join("authorized_keys");
    fs::write(&key, "# externally managed\n").unwrap();
    fs::set_permissions(&key, Permissions::from_mode(0o644)).unwrap();
    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!preview.status.success(), "{preview:?}");
    assert!(String::from_utf8_lossy(&preview.stderr).contains("refusing to adopt unmanaged"));
    assert_eq!(fs::read_to_string(&key).unwrap(), "# externally managed\n");

    let config = install.join("worker.json");
    fs::write(&config, "{\n  \"submitter\": \"legacy-owner\"\n}\n").unwrap();
    fs::set_permissions(&config, Permissions::from_mode(0o644)).unwrap();
    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(!preview.status.success(), "{preview:?}");
    assert!(
        String::from_utf8_lossy(&preview.stderr).contains("legacy single-submitter installation")
    );
    assert_eq!(fs::read_to_string(&key).unwrap(), "# externally managed\n");
}
