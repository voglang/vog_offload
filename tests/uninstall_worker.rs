#![cfg(target_os = "macos")]

use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const SCRIPT: &str = include_str!("../scripts/uninstall-worker");
const USER_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000001";
const GROUP_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000002";
const PEER_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000003";
const JOB: &str = "abcdef00000000000000000000000000";
const AUTHORIZATIONS: &str = "# fixture grant ledger\nrestrict ssh-ed25519 fixture alpha\n";

struct Worker {
    root: PathBuf,
    script: String,
    data_inode: u64,
}

impl Worker {
    fn new(account: &str, submitter: Option<&str>) -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("vog-uninstall-{}-{stamp}", std::process::id()));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root_str = root.to_str().unwrap();
        let mut script = SCRIPT.to_owned();
        for (before, after) in [
            (
                "export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C",
                format!("export PATH='{root_str}/commands':/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C"),
            ),
            (
                "install=/Library/VogOffload",
                format!("install={root_str}/library/install"),
            ),
            (
                "data=/private/var/db/vog-offload",
                format!("data={root_str}/db/data"),
            ),
            (
                "ssh_dir=/private/etc/ssh/sshd_config.d",
                format!("ssh_dir={root_str}/ssh/sshd_config.d"),
            ),
        ] {
            assert_eq!(script.matches(before).count(), 1, "{before}");
            script = script.replace(before, &after);
        }
        // The script's state and directory validation still runs against the fixture paths.
        assert!(script.contains("\"$EUID\""));
        script = script.replace("\"$EUID\"", "0");
        for (path, mode) in [
            ("commands", 0o700),
            ("directory", 0o700),
            ("library", 0o755),
            ("library/install", 0o755),
            ("db", 0o755),
            ("db/data", 0o755),
            ("db/data/home", 0o755),
            ("db/data/state", 0o700),
            ("db/data/state/control", 0o700),
            ("db/data/state/workspaces", 0o700),
            ("ssh", 0o755),
            ("ssh/sshd_config.d", 0o755),
        ] {
            DirBuilder::new()
                .mode(mode)
                .create(root.join(path))
                .unwrap();
        }
        let data_inode = fs::metadata(root.join("db/data")).unwrap().ino();
        let fixture = Self {
            root,
            script,
            data_inode,
        };
        DirBuilder::new().mode(0o700).create(fixture.job()).unwrap();
        fixture.file(
            fixture.job().join("receipt.json"),
            b"fixture job state\n",
            0o600,
        );
        fixture.file(fixture.job().join("lease.lock"), b"", 0o600);
        let workspace = fixture.root.join("db/data/state/workspaces").join(JOB);
        DirBuilder::new().mode(0o700).create(&workspace).unwrap();
        fixture.file(workspace.join("artifact"), b"fixture artifact\n", 0o600);
        fixture.file("library/install/.access.lock", b"", 0o600);
        fixture.file("library/install/vog-offload", b"#!/bin/sh\nexit 0\n", 0o755);
        fixture.file("library/install/authorized_keys", AUTHORIZATIONS, 0o644);
        fixture.file(
            "library/install/account-identity",
            format!("601 {USER_GUID} {GROUP_GUID}\n"),
            0o644,
        );
        fixture.file("directory/account", account, 0o600);
        fixture.file(
            "directory/ssh-names",
            format!("operator\n{account}\n"),
            0o600,
        );
        fixture.file(
            "directory/ssh-guids",
            format!("{PEER_GUID}\n{USER_GUID}\n"),
            0o600,
        );
        let home = fixture.root.join("db/data/home");
        let state = fixture.root.join("db/data/state");
        let install = fixture.root.join("library/install");
        let entry = install.join("ssh-entry");
        let keys = install.join("authorized_keys");
        let legacy = submitter.map_or(String::new(), |owner| {
            format!("  \"submitter\": \"{owner}\",\n")
        });
        fixture.file("library/install/worker.json", format!(
            "{{\n  \"state_dir\": \"{}\",\n  \"worker\": \"fixture-worker\",\n  \"account\": \"{account}\",\n{legacy}  \"launcher\": \"{}/launch-lifecycle\"\n}}\n", state.display(), install.display()
        ), 0o644);
        fixture.file("directory/user", format!(
            "AppleMetaNodeLocation: /Local/Default\nRecordName: {account}\nGeneratedUID: {USER_GUID}\nUniqueID: 601\nPrimaryGroupID: 601\nNFSHomeDirectory: {}\nUserShell: /bin/sh\nPassword: *\n", home.display()
        ), 0o600);
        fixture.file("directory/group", format!(
            "AppleMetaNodeLocation: /Local/Default\nRecordName: {account}\nGeneratedUID: {GROUP_GUID}\nPrimaryGroupID: 601\n",
        ), 0o600);
        let assert_command = if submitter.is_some() {
            "[ \"${SSH_ORIGINAL_COMMAND-}\" = vog-offload-worker ] || exit 126"
        } else {
            "case \"${SSH_ORIGINAL_COMMAND-}\" in vog-offload-worker) ;; *) exit 126 ;; esac"
        };
        let auth_env = if submitter.is_some() {
            ""
        } else {
            "    SSH_USER_AUTH=\"${SSH_USER_AUTH-}\" \\\n"
        };
        fixture.file(&entry, format!(
            "#!/bin/sh\nset -eu\n{assert_command}\nexec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C HOME={} \\\n{auth_env}    {}/vog-offload worker {}/worker.json\n",
            home.display(), install.display(), install.display(),
        ), 0o755);
        let expose_auth = if submitter.is_some() {
            ""
        } else {
            "    ExposeAuthInfo yes\n    # sshd overwrites these defaults with authenticated session values.\n    SetEnv SSH_USER_AUTH= SSH_ORIGINAL_COMMAND= ENV= BASH_ENV=\n"
        };
        fixture.file("ssh/sshd_config.d/000-vog-offload.conf", format!(
            "# Managed by vog-offload worker provisioning.\nMatch User {account}\n    AuthorizedKeysFile {}\n    AuthorizedKeysCommand none\n    TrustedUserCAKeys none\n    AuthenticationMethods publickey\n    PubkeyAuthentication yes\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    HostbasedAuthentication no\n    GSSAPIAuthentication no\n{expose_auth}    ForceCommand {}\n    DisableForwarding yes\n    PermitTTY no\n    PermitUserRC no\n    PermitTunnel no\nMatch all\n", keys.display(), entry.display()
        ), 0o644);
        fixture.file(
            "ssh/sshd_config.d/200-other.conf",
            b"unrelated SSH policy\n",
            0o644,
        );
        fixture.tools();
        fixture
    }

    fn file(&self, path: impl AsRef<Path>, bytes: impl AsRef<[u8]>, mode: u32) {
        let path = self.root.join(path);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn tools(&self) {
        for (name, body) in [
            (
                "stat",
                r#"
case "$2" in
    '%u %g %Lp %l'|'%u %g %Lp')
        case "$3" in
            "$FIXTURE/db/data/state"|"$FIXTURE/db/data/state/"*|\
            "$FIXTURE/db/vog-offload-archive/"*/data/state|"$FIXTURE/db/vog-offload-archive/"*/data/state/*) ids='601 601' ;;
            *) ids='0 0' ;;
        esac
        case "$3" in
            "$FIXTURE"|"$FIXTURE/"*) set -- "$1" "${2/\%u \%g/$ids}" "$3" ;;
            *) [ "$2" = '%u %g %Lp %l' ]; printf '%s\n' '0 0 755 1'; exit 0 ;;
        esac
        ;;
esac
exec /usr/bin/stat "$@"
"#,
            ),
            (
                "ls",
                r#"
if [ "$1" = -lde ]; then
    case "$2" in
        "$FIXTURE"|"$FIXTURE/"*) ;;
        *) printf '%s\n' 'fixture ancestor'; exit 0 ;;
    esac
fi
exec /bin/ls "$@"
"#,
            ),
            (
                "pgrep",
                r#"
[[ "$*" = '-l -u 601' || "$*" = '-l -U 601' ]] || exit 96
if [ "${ACTIVE_PROCESS-no}" = yes ]; then
    printf '%s\n' '1234 fixture-process'
else
    exit 1
fi
"#,
            ),
            (
                "dsmemberutil",
                r#"
account=$(cat "$FIXTURE/directory/account")
[ "$*" = "checkmembership -U $account -G admin" ]
printf '%s\n' 'user is not a member of the group'
"#,
            ),
            (
                "dscl",
                r#"
directory=$FIXTURE/directory
account=$(cat "$directory/account")
case "$2" in
    -read)
        [[ "$1" = /Search || "$1" = /Local/Default ]]
        case "$3" in
            "/Users/$account") path=$directory/user ;;
            "/Groups/$account") path=$directory/group ;;
            /Groups/com.apple.access_ssh)
                printf '%s\n' 'AppleMetaNodeLocation: /Local/Default' 'RecordName: com.apple.access_ssh' 'GeneratedUID: AAAAAAAA-0000-0000-0000-000000000004'
                printf 'GroupMembership: %s\n' "$(paste -sd ' ' "$directory/ssh-names")"
                printf 'GroupMembers: %s\n' "$(paste -sd ' ' "$directory/ssh-guids")"
                exit 0 ;;
            *) exit 90 ;;
        esac
        if [ -f "$path" ]; then cat "$path"; else printf '%s\n' eDSRecordNotFound >&2; exit 1; fi
        ;;
    -list)
        [ "$1" = /Search ]
        case "$3 $4" in
            '/Users UniqueID'|'/Users PrimaryGroupID') path=$directory/user ;;
            '/Groups PrimaryGroupID') path=$directory/group ;;
            *) exit 91 ;;
        esac
        printf '%s\n' 'operator 501'
        if [ -f "$path" ]; then printf '%s 601\n' "$account"; fi
        ;;
    -delete)
        [ "$1" = /Local/Default ]
        case "$3" in
            "/Users/$account") [ "$#" = 3 ]; /bin/rm "$directory/user" ;;
            "/Groups/$account") [ "$#" = 3 ]; /bin/rm "$directory/group" ;;
            /Groups/com.apple.access_ssh)
                [ "$#" = 5 ]
                case "$4" in
                    GroupMembership) [ "$5" = "$account" ]; path=$directory/ssh-names ;;
                    GroupMembers) [ "$5" = AAAAAAAA-0000-0000-0000-000000000001 ]; path=$directory/ssh-guids ;;
                    *) exit 92 ;;
                esac
                grep -vFx -- "$5" "$path" >"$path.new"
                /bin/mv "$path.new" "$path"
                ;;
            *) exit 93 ;;
        esac
        printf '%s\n' "$*" >>"$directory/deletions"
        ;;
    *) exit 94 ;;
esac
"#,
            ),
            (
                "mv",
                r#"
case "${2-}" in
    "$FIXTURE/db/data")
        printf '%s\n' 'mv: Operation not permitted' >&2
        exit 1
        ;;
    "$FIXTURE/db/data/state")
        if [ "${INTERRUPT_ARCHIVE_STATE-no}" = yes ]; then
            kill -TERM "$PPID"
            exit 143
        fi
        ;;
esac
exec /bin/mv "$@"
"#,
            ),
            (
                "rm",
                r#"
if [ "${INTERRUPT_CLEAR_JOURNAL-no}" = yes ] && [ "${2-}" = "$FIXTURE/library/.vog-offload-retiring" ]; then
    kill -TERM "$PPID"
    exit 143
fi
exec /bin/rm "$@"
"#,
            ),
            (
                "launchctl",
                r#"
printf '%s\n' "$*" >>"$FIXTURE/directory/launchctl"
exit 95
"#,
            ),
        ] {
            self.file(
                format!("commands/{name}"),
                format!("#!/bin/bash\nset -eu\n{body}\n"),
                0o700,
            );
        }
    }

    fn job(&self) -> PathBuf {
        self.root.join("db/data/state/control").join(JOB)
    }

    fn archive(&self) -> PathBuf {
        self.root.join("db/vog-offload-archive").join(USER_GUID)
    }

    fn seed_interrupted_parent_rename(&self) {
        let archive = self.archive();
        for path in [archive.parent().unwrap(), &archive] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        self.file(
            "library/.vog-offload-retiring",
            format!("voffworker 601 {USER_GUID} {GROUP_GUID} fixture-worker\n"),
            0o644,
        );
        self.file("library/install/.provision.lock", b"1\n", 0o600);
        for name in ["ssh-entry", "authorized_keys"] {
            fs::rename(
                self.root.join("library/install").join(name),
                archive.join(name),
            )
            .unwrap();
        }
        self.file("directory/ssh-names", b"operator\n", 0o600);
        self.file("directory/ssh-guids", format!("{PEER_GUID}\n"), 0o600);
        self.file(
            "directory/deletions",
            format!(
                "/Local/Default -delete /Groups/com.apple.access_ssh GroupMembership voffworker\n\
                 /Local/Default -delete /Groups/com.apple.access_ssh GroupMembers {USER_GUID}\n"
            ),
            0o600,
        );
    }

    fn run(&self, args: &[&str], input: &[u8], flag: Option<&str>) -> Output {
        let mut command = Command::new("/bin/bash");
        command
            .env_clear()
            .env("FIXTURE", &self.root)
            .args([
                "--noprofile",
                "--norc",
                "-c",
                &self.script,
                "worker uninstall",
            ])
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if let Some(flag) = flag {
            command.env(flag, "yes");
        }
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(input).unwrap();
        child.wait_with_output().unwrap()
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn assert_active(worker: &Worker) {
    for path in [
        "library/install/ssh-entry",
        "library/install/authorized_keys",
        "ssh/sshd_config.d/000-vog-offload.conf",
        "directory/user",
        "directory/group",
    ] {
        assert!(worker.root.join(path).is_file(), "missing {path}");
    }
    assert!(worker.job().join("receipt.json").is_file());
    assert!(!worker.archive().exists());
    assert!(!worker.root.join("library/.vog-offload-retiring").exists());
    assert!(!worker.root.join("directory/deletions").exists());
}

fn assert_archived(worker: &Worker) {
    for path in [
        "library/install",
        "library/.vog-offload-retiring",
        "ssh/sshd_config.d/000-vog-offload.conf",
        "directory/user",
        "directory/group",
        "directory/launchctl",
    ] {
        assert!(!worker.root.join(path).exists(), "unexpected {path}");
    }
    let data = worker.root.join("db/data");
    let metadata = fs::symlink_metadata(&data).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.ino(), worker.data_inode);
    assert_eq!(metadata.mode() & 0o777, 0o755);
    assert!(fs::read_dir(data).unwrap().next().is_none());
    let archive = worker.archive();
    for path in [&archive, archive.parent().unwrap()] {
        assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
    }
    assert!(archive.join("ssh-entry").is_file());
    assert!(archive.join("000-vog-offload.conf").is_file());
    assert!(archive.join("install/worker.json").is_file());
    assert!(archive.join("install/vog-offload").is_file());
    assert!(!archive.join("install/.provision.lock").exists());
    for path in ["data", "data/home"] {
        let metadata = fs::symlink_metadata(archive.join(path)).unwrap();
        assert!(metadata.is_dir(), "missing archived directory {path}");
        assert_eq!(metadata.mode() & 0o777, 0o755);
    }
    assert_eq!(
        fs::read_to_string(archive.join("authorized_keys")).unwrap(),
        AUTHORIZATIONS
    );
    assert_eq!(
        fs::read_to_string(
            archive
                .join("data/state/control")
                .join(JOB)
                .join("receipt.json")
        )
        .unwrap(),
        "fixture job state\n"
    );
    assert_eq!(
        fs::read(
            archive
                .join("data/state/workspaces")
                .join(JOB)
                .join("artifact")
        )
        .unwrap(),
        b"fixture artifact\n"
    );
    assert_eq!(
        fs::read_to_string(worker.root.join("directory/ssh-names")).unwrap(),
        "operator\n"
    );
    assert_eq!(
        fs::read_to_string(worker.root.join("directory/ssh-guids")).unwrap(),
        format!("{PEER_GUID}\n")
    );
    assert_eq!(
        fs::read_to_string(worker.root.join("ssh/sshd_config.d/200-other.conf")).unwrap(),
        "unrelated SSH policy\n"
    );
    assert_eq!(
        fs::read_to_string(worker.root.join("directory/deletions"))
            .unwrap()
            .lines()
            .count(),
        4
    );
}

#[test]
fn previews_declines_and_archives_current_and_legacy_workers() {
    for (account, owner) in [
        ("voffworker", None),
        ("vogworker", None),
        ("vogworker", Some("legacy-owner")),
    ] {
        let worker = Worker::new(account, owner);
        let preview = worker.run(&["--preview"], b"", None);
        assert!(preview.status.success(), "{preview:?}");
        assert!(preview.stderr.is_empty(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        for expected in [
            format!("fixture-worker using {account}"),
            "Preserve job records and workspaces".into(),
            "Remove the worker membership".into(),
            "Preview only. No changes applied.".into(),
        ] {
            assert!(plan.contains(&expected), "{plan}");
        }
        for child in ["home", "state"] {
            let source = worker.root.join("db/data").join(child);
            let destination = worker.archive().join("data").join(child);
            assert!(
                plan.contains(&format!(
                    "moving {} to {}",
                    source.display(),
                    destination.display()
                )),
                "{plan}"
            );
        }
        assert!(!plan.contains("Apply this plan?"), "{plan}");
        assert_active(&worker);
        let declined = worker.run(&[], b"n\n", None);
        assert!(declined.status.success(), "{declined:?}");
        assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
        assert_active(&worker);

        let applied = worker.run(&[], b"yes\n", None);
        assert!(applied.status.success(), "{applied:?}");
        assert!(String::from_utf8_lossy(&applied.stdout).contains("fixture-worker uninstalled"));
        assert_archived(&worker);

        let repeated = worker.run(&[], b"yes\n", None);
        assert!(repeated.status.success(), "{repeated:?}");
        assert!(String::from_utf8_lossy(&repeated.stdout)
            .contains("No managed worker installation found."));
        assert_archived(&worker);
    }
}

#[test]
fn refuses_live_processes_live_leases_and_mismatched_account_identity() {
    let worker = Worker::new("voffworker", None);
    let busy = worker.run(&[], b"yes\n", Some("ACTIVE_PROCESS"));
    assert!(!busy.status.success(), "{busy:?}");
    let error = String::from_utf8_lossy(&busy.stderr);
    assert!(
        error.contains("processes are active") && error.contains("1234 fixture-process"),
        "{error}"
    );
    assert_active(&worker);

    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(worker.job().join("lease.lock"))
        .unwrap();
    lease.lock().unwrap();
    let busy = worker.run(&[], b"yes\n", None);
    assert!(!busy.status.success(), "{busy:?}");
    assert!(String::from_utf8_lossy(&busy.stderr).contains("holds an execution lease"));
    assert_active(&worker);
    drop(lease);

    let user = worker.root.join("directory/user");
    let wrong_user = fs::read_to_string(&user)
        .unwrap()
        .replace(USER_GUID, PEER_GUID);
    fs::write(user, wrong_user).unwrap();
    let mismatch = worker.run(&[], b"yes\n", None);
    assert!(!mismatch.status.success(), "{mismatch:?}");
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("does not match the saved identity"));
    assert_active(&worker);
}

#[test]
fn refuses_held_admin_locks_and_unmanaged_files_then_allows_retry() {
    let worker = Worker::new("voffworker", None);
    worker.file("library/.vog-offload.lock", b"", 0o600);
    let original = [
        worker.root.join("library/install/ssh-entry"),
        worker.root.join("library/install/authorized_keys"),
        worker.root.join("library/install/worker.json"),
        worker.root.join("ssh/sshd_config.d/000-vog-offload.conf"),
        worker.root.join("directory/user"),
        worker.root.join("directory/group"),
        worker.root.join("directory/ssh-names"),
        worker.root.join("directory/ssh-guids"),
        worker.job().join("receipt.json"),
    ]
    .map(|path| {
        let bytes = fs::read(&path).unwrap();
        (path, bytes)
    });
    let assert_unchanged = || {
        assert_active(&worker);
        assert!(!worker.root.join("library/install/.provision.lock").exists());
        for (path, bytes) in &original {
            assert_eq!(fs::read(path).unwrap(), *bytes, "{}", path.display());
        }
    };

    for (lock_path, diagnostic) in [
        (
            "library/.vog-offload.lock",
            "another worker administration command holds the worker lock",
        ),
        (
            "library/install/.access.lock",
            "another authorization or revocation command holds the worker access lock",
        ),
    ] {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(worker.root.join(lock_path))
            .unwrap();
        lock.lock().unwrap();
        let refused = worker.run(&[], b"yes\n", None);
        assert!(!refused.status.success(), "{refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(error.contains(diagnostic), "{error}");
        assert_unchanged();
    }

    let unmanaged = "library/install/operator-note";
    worker.file(unmanaged, b"leave this in place\n", 0o600);
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("unexpected content") && error.contains("operator-note"),
        "{error}"
    );
    assert_eq!(
        fs::read(worker.root.join(unmanaged)).unwrap(),
        b"leave this in place\n"
    );
    assert_unchanged();

    fs::remove_file(worker.root.join(unmanaged)).unwrap();
    let retry = worker.run(&[], b"yes\n", None);
    assert!(retry.status.success(), "{retry:?}");
    assert_archived(&worker);
}

#[test]
fn resumes_a_previous_release_then_after_each_archive_interruption() {
    let worker = Worker::new("voffworker", None);
    worker.seed_interrupted_parent_rename();
    let pending = worker.root.join("library/.vog-offload-retiring");
    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Resume the pending uninstall"), "{plan}");
    assert!(worker.root.join("db/data/home").is_dir());
    assert!(!worker.archive().join("data").exists());

    let interrupted = worker.run(&[], b"yes\n", Some("INTERRUPT_ARCHIVE_STATE"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    assert!(pending.is_file());
    assert!(!worker.root.join("library/install/ssh-entry").exists());
    assert!(!worker.root.join("library/install/authorized_keys").exists());
    assert!(worker
        .root
        .join("ssh/sshd_config.d/000-vog-offload.conf")
        .exists());
    assert!(worker.root.join("directory/user").is_file());
    assert!(worker.job().join("receipt.json").exists());
    assert!(!worker.root.join("db/data/home").exists());
    assert!(worker.archive().join("data/home").is_dir());
    assert!(!worker.archive().join("data/state").exists());
    assert_eq!(
        fs::read_to_string(worker.archive().join("authorized_keys")).unwrap(),
        AUTHORIZATIONS
    );

    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(worker.job().join("lease.lock"))
        .unwrap();
    lease.lock().unwrap();
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("holds an execution lease"));
    assert!(worker.job().join("receipt.json").is_file());
    assert!(!worker.archive().join("data/state").exists());
    drop(lease);

    let interrupted = worker.run(&[], b"yes\n", Some("INTERRUPT_CLEAR_JOURNAL"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    assert!(pending.is_file());
    assert!(!worker.root.join("library/install").exists());
    assert!(worker.archive().join("install/worker.json").is_file());

    let archived_lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(
            worker
                .archive()
                .join("data/state/control")
                .join(JOB)
                .join("lease.lock"),
        )
        .unwrap();
    archived_lease.lock().unwrap();
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("holds an execution lease"));
    assert!(pending.is_file());
    drop(archived_lease);

    let resumed = worker.run(&[], b"yes\n", None);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_archived(&worker);
}

#[test]
fn refuses_unknown_data_without_changing_an_active_worker() {
    let worker = Worker::new("voffworker", None);
    let note = "db/data/.operator-note";
    worker.file(note, b"leave this in place\n", 0o600);
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("unexpected content") && error.contains(note),
        "{error}"
    );
    assert_eq!(
        fs::read(worker.root.join(note)).unwrap(),
        b"leave this in place\n"
    );
    assert_active(&worker);
}

#[test]
fn refuses_unsafe_or_duplicate_archive_data_during_resume() {
    let worker = Worker::new("voffworker", None);
    worker.seed_interrupted_parent_rename();
    let active_data = worker.root.join("db/data");
    let archive_data = worker.archive().join("data");
    std::os::unix::fs::symlink(&active_data, &archive_data).unwrap();
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("symbolic link at") && error.contains(archive_data.to_str().unwrap()),
        "{error}"
    );
    assert_eq!(fs::read_link(&archive_data).unwrap(), active_data);
    assert!(worker.job().join("receipt.json").is_file());
    fs::remove_file(&archive_data).unwrap();

    for path in [&archive_data, &archive_data.join("home")] {
        DirBuilder::new().mode(0o755).create(path).unwrap();
    }
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("both active and archived paths exist for")
            && error.contains("db/data/home"),
        "{error}"
    );
    assert!(active_data.join("home").is_dir());
    assert!(archive_data.join("home").is_dir());
    assert!(worker.job().join("receipt.json").is_file());
    assert!(worker.root.join("directory/user").is_file());
    assert!(worker.root.join("directory/group").is_file());
}
