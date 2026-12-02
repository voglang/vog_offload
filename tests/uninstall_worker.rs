#![cfg(target_os = "macos")]

mod common;

use common::run_in_terminal;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const SCRIPT: &str = concat!(
    include_str!("../scripts/export-worker-archive"),
    "\n",
    include_str!("../scripts/uninstall-worker"),
);
const USER_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000001";
const GROUP_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000002";
const PEER_GUID: &str = "AAAAAAAA-0000-0000-0000-000000000003";
const JOB: &str = "abcdef00000000000000000000000000";
const JOB_RECEIPT: &[u8] = b"{\"state\":\"completed\"}\n";
const AUTHORIZATIONS: &str = "# fixture grant ledger\nrestrict ssh-ed25519 fixture alpha\n";

struct Worker {
    root: PathBuf,
    script: String,
    data_inode: u64,
}

impl Worker {
    fn new(account: &str, submitter: Option<&str>) -> Self {
        static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vog-uninstall-{}-{stamp}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let root_str = root.to_str().unwrap();
        let mut script = SCRIPT.to_owned();
        for (before, after) in [
            (
                "export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C",
                format!("export PATH='{root_str}/commands':/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C"),
            ),
            ("library=/Library", format!("library={root_str}/library")),
            (
                "data=/private/var/db/voff",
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
            ("operator", 0o700),
            ("operator/.config", 0o700),
            ("library", 0o755),
            ("library/Application Support", 0o755),
            ("library/Application Support/org.voglang.voff", 0o755),
            ("library/LaunchDaemons", 0o755),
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
        fixture.file(fixture.job().join("receipt.json"), JOB_RECEIPT, 0o600);
        fixture.file("db/data/state/registry.lock", b"", 0o600);
        fixture.file(fixture.job().join("lease.lock"), b"", 0o600);
        let workspace = fixture.root.join("db/data/state/workspaces").join(JOB);
        DirBuilder::new().mode(0o700).create(&workspace).unwrap();
        fixture.file(workspace.join("artifact"), b"fixture artifact\n", 0o600);
        fixture.file(workspace.join("lease.lock"), b"workspace file\n", 0o600);
        fixture.file(
            "library/Application Support/org.voglang.voff/.access.lock",
            b"",
            0o600,
        );
        fixture.file(
            "library/Application Support/org.voglang.voff/voff",
            b"#!/bin/sh\nexit 0\n",
            0o755,
        );
        fixture.file(
            "library/Application Support/org.voglang.voff/authorized_keys",
            AUTHORIZATIONS,
            0o644,
        );
        fixture.file(
            "library/Application Support/org.voglang.voff/account-identity",
            format!("601 {USER_GUID} {GROUP_GUID}\n"),
            0o644,
        );
        fixture.file("directory/account", account, 0o600);
        fixture.file("operator/.config/submitter", b"submitter fixture\n", 0o600);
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
        let install = fixture.install();
        let entry = install.join("ssh-entry");
        let keys = install.join("authorized_keys");
        let legacy = submitter.map_or(String::new(), |owner| {
            format!("  \"submitter\": \"{owner}\",\n")
        });
        fixture.file("library/Application Support/org.voglang.voff/worker.json", format!(
            "{{\n  \"state_dir\": \"{}\",\n  \"worker\": \"fixture-worker\",\n  \"account\": \"{account}\",\n{legacy}  \"launcher\": \"{}/launch-lifecycle\"\n}}\n", state.display(), install.display()
        ), 0o644);
        fixture.file("directory/user", format!(
            "AppleMetaNodeLocation: /Local/Default\nRecordName: {account}\nGeneratedUID: {USER_GUID}\nUniqueID: 601\nPrimaryGroupID: 601\nNFSHomeDirectory: {}\nUserShell: /bin/sh\nPassword: *\n", home.display()
        ), 0o600);
        fixture.file("directory/group", format!(
            "AppleMetaNodeLocation: /Local/Default\nRecordName: {account}\nGeneratedUID: {GROUP_GUID}\nPrimaryGroupID: 601\n",
        ), 0o600);
        let assert_command = if submitter.is_some() {
            "[ \"${SSH_ORIGINAL_COMMAND-}\" = voff-worker ] || exit 126"
        } else {
            "case \"${SSH_ORIGINAL_COMMAND-}\" in voff-worker) ;; *) exit 126 ;; esac"
        };
        let auth_env = if submitter.is_some() {
            ""
        } else {
            "    SSH_USER_AUTH=\"${SSH_USER_AUTH-}\" \\\n"
        };
        fixture.file(&entry, format!(
            "#!/bin/sh\nset -eu\n{assert_command}\nexec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C HOME=\"{}\" \\\n{auth_env}    \"{}/voff\" worker \"{}/worker.json\"\n",
            home.display(), install.display(), install.display(),
        ), 0o755);
        let expose_auth = if submitter.is_some() {
            ""
        } else {
            "    ExposeAuthInfo yes\n    # sshd overwrites these defaults with authenticated session values.\n    SetEnv SSH_USER_AUTH= SSH_ORIGINAL_COMMAND= ENV= BASH_ENV=\n"
        };
        fixture.file("ssh/sshd_config.d/000-voff.conf", format!(
            "# Managed by voff worker provisioning.\nMatch User {account}\n    AuthorizedKeysFile \"{}\"\n    AuthorizedKeysCommand none\n    TrustedUserCAKeys none\n    AuthenticationMethods publickey\n    PubkeyAuthentication yes\n    PasswordAuthentication no\n    KbdInteractiveAuthentication no\n    HostbasedAuthentication no\n    GSSAPIAuthentication no\n{expose_auth}    ForceCommand \"{}\"\n    DisableForwarding yes\n    PermitTTY no\n    PermitUserRC no\n    PermitTunnel no\nMatch all\n", keys.display(), entry.display()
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
            "$FIXTURE/db/data/state"|"$FIXTURE/db/data/state/"*|"$FIXTURE/db/data/claude-supervisor"|"$FIXTURE/db/data/glm-supervisor"|\
            "$FIXTURE/db/data/codex-supervisor"|\
            "$FIXTURE/db/data/home/Library"|"$FIXTURE/db/data/home/.config"|\
            "$FIXTURE/db/voff-archive/"*/data/home/Library|"$FIXTURE/db/voff-archive/"*/data/home/.config|\
            "$FIXTURE/db/voff-archive/"*/data/state|"$FIXTURE/db/voff-archive/"*/data/state/*|\
            "$FIXTURE/library/Application Support/org.voglang.voff/enrollment"|"$FIXTURE/db/voff-archive/"*/install/enrollment) ids='601 601' ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/claude-token"|\
            "$FIXTURE/library/Application Support/org.voglang.voff/glm-token"|\
            "$FIXTURE/library/Application Support/org.voglang.voff/isolation-credential") ids='0 601' ;;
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
if [ "${FAIL_QUIESCED_PROCESS_CHECK-no}" = yes ] && [ ! -f "$FIXTURE/library/Application Support/org.voglang.voff/ssh-entry" ]; then
    exit 2
fi
found=no
if [ -f "$FIXTURE/directory/enrollment-loaded" ]; then
    printf '%s\n' '4321 voff' '4322 tailscale' '4323 fixture-grandchild'
    found=yes
fi
if [ "${ACTIVE_PROCESS-no}" = yes ]; then
    printf '%s\n' '1234 fixture-process'
    found=yes
fi
if [ -f "$FIXTURE/directory/user-domain" ]; then
    printf '%s\n' '421 distnoted' '422 containermanage'
    found=yes
fi
if [ "${UNRECOGNIZED_DISTNOTED-no}" = yes ]; then
    printf '%s\n' '423 distnoted'
    found=yes
fi
[ "$found" = yes ]
"#,
            ),
            (
                "ps",
                r#"
[ "$*" = '-axo pid=,ppid=' ]
[ -f "$FIXTURE/directory/enrollment-loaded" ]
printf '%s\n' '1234 1' '4321 1' '4322 4321' '4323 4322'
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
                "dscacheutil",
                r#"
[ "$*" = "-q user -a uid $SUDO_UID" ]
printf 'name: operator\nuid: %s\ngid: 20\ndir: %s/operator\n' "$SUDO_UID" "$FIXTURE"
"#,
            ),
            (
                "id",
                r#"
[ "$*" = -u ]
printf '0\n'
"#,
            ),
            (
                "sudo",
                r##"
[ "$1" = -n ] && [ "$2" = -u ] && [ "$3" = "#$SUDO_UID" ] && [ "$4" = -- ]
shift 4
exec "$@"
"##,
            ),
            (
                "tar",
                r#"
if [ "${FAIL_ARCHIVE_BUILD-no}" = yes ]; then
    printf '%s\n' 'fixture tar failure' >&2
    exit 1
fi
exec /usr/bin/tar "$@"
"#,
            ),
            (
                "mv",
                r#"
for path in "$@"; do
    case "$path" in
    "$FIXTURE/db/data"|"$FIXTURE/db/data/home")
        printf '%s\n' 'mv: Operation not permitted' >&2
        exit 1
        ;;
    "$FIXTURE/db/data/state"|"$FIXTURE/library/Application Support/org.voglang.voff")
        if [ "${REFUSE_DIRECTORY_RENAMES-no}" = yes ]; then
            printf '%s\n' 'mv: Operation not permitted' >&2
            exit 1
        fi
        ;;
    esac
done
case "${2-}" in
    "$FIXTURE/db/data/state")
        if [ "${INTERRUPT_ARCHIVE_STATE-no}" = yes ]; then
            kill -TERM "$PPID"
            exit 143
        fi
        ;;
    "$FIXTURE/db/data/home/.config")
        if [ "${FAIL_HOME_STAGE-no}" = yes ]; then
            printf '%s\n' 'mv: Operation not permitted' >&2
            exit 1
        fi
        ;;
esac
exec /bin/mv "$@"
"#,
            ),
            (
                "rmdir",
                r#"
for path in "$@"; do
    if [ "$path" = "$FIXTURE/db/data/home" ] && [ -f "$FIXTURE/directory/user" ]; then
        printf '%s\n' 'rmdir: home is still registered' >&2
        exit 1
    fi
done
exec /bin/rmdir "$@"
"#,
            ),
            (
                "rm",
                r#"
if [ "${INTERRUPT_CLEAR_JOURNAL-no}" = yes ] && [ "${2-}" = "$FIXTURE/library/.voff-retiring" ]; then
    kill -TERM "$PPID"
    exit 143
fi
if [ "${FAIL_STATE_DELETE-no}" = yes ] && [ "${!#}" = "$FIXTURE/db/data/state" ]; then
    /bin/rm -r "$FIXTURE/db/data/state/workspaces"
    printf '%s\n' 'fixture partial state deletion' >&2
    exit 1
fi
if [ "${FAIL_HOME_CLEANUP-no}" = yes ] && [ "${!#}" = "$FIXTURE/db/voff-archive/AAAAAAAA-0000-0000-0000-000000000001" ]; then
    printf '%s\n' 'rm: Operation not permitted' >&2
    exit 1
fi
for path in "$@"; do
    if [ "$path" = "$FIXTURE/db/data/home" ]; then
        printf '%s\n' 'fixture home must be removed with rmdir' >&2
        exit 1
    fi
    if [ "${INTERRUPT_INSTALL_DELETE-no}" = yes ] && [ "$path" = "$FIXTURE/library/Application Support/org.voglang.voff/voff" ]; then
        /bin/rm "$path"
        kill -TERM "$PPID"
        exit 143
    fi
done
exec /bin/rm "$@"
"#,
            ),
            (
                "shlock",
                r#"
if [ "${CHANGE_STATE_AFTER_CONFIRMATION-no}" = yes ]; then
    /bin/mv "$FIXTURE/db/data/state" "$FIXTURE/reviewed-state"
    mkdir -m 700 "$FIXTURE/db/data/state"
    printf '%s\n' replacement >"$FIXTURE/db/data/state/unreviewed"
fi
exec /usr/bin/shlock "$@"
"#,
            ),
            (
                "launchctl",
                r#"
case "$*" in
    'print user/601')
        if [ ! -f "$FIXTURE/directory/user-domain" ]; then
            printf '%s\n' 'Could not find domain for user: 601' >&2
            exit 112
        fi
        printf '%s\n' 'user/601 = {' '  type = user' '  handle = 601' '  session = Background' '  services = {'
        printf '%s\n' '    421 - com.apple.distnoted.xpc.agent' '    422 - com.apple.containermanagerd'
        if [ "${UNKNOWN_DOMAIN_SERVICE-no}" = yes ]; then
            printf '%s\n' '    0 - org.fixture.unknown'
        fi
        printf '%s\n' '  }' '}'
        ;;
    'print user/601/com.apple.distnoted.xpc.agent')
        printf '%s\n' 'user/601/com.apple.distnoted.xpc.agent = {' '  domain = user/601' '  pid = 421'
        printf '%s\n' '  program = /usr/sbin/distnoted' '  path = /System/Library/LaunchAgents/com.apple.distnoted.xpc.agent.plist' '}'
        ;;
    'print user/601/com.apple.containermanagerd')
        printf '%s\n' 'user/601/com.apple.containermanagerd = {' '  domain = user/601' '  pid = 422'
        printf '%s\n' '  program = /usr/libexec/containermanagerd' '  path = /System/Library/LaunchAgents/com.apple.containermanagerd.plist' '}'
        ;;
    'print user/601/org.fixture.unknown')
        printf '%s\n' 'user/601/org.fixture.unknown = {' '  domain = user/601' '  path = /Library/LaunchAgents/org.fixture.unknown.plist' '}'
        ;;
    'bootout user/601')
        [ -f "$FIXTURE/directory/user-domain" ]
        [ ! -f "$FIXTURE/directory/enrollment-loaded" ]
        [ ! -f "$FIXTURE/library/Application Support/org.voglang.voff/ssh-entry" ]
        [ -f "$FIXTURE/library/.voff-retiring" ]
        if [ "${FAIL_USER_BOOTOUT-no}" = yes ]; then exit 95; fi
        /bin/rm "$FIXTURE/directory/user-domain"
        printf '%s\n' "$*" >>"$FIXTURE/directory/domain-bootouts"
        if [ "${HOME_DATA_AT_SHUTDOWN-no}" = yes ]; then
            mkdir -m 700 "$FIXTURE/db/data/home/Library"
            printf '%s\n' 'appeared during shutdown' >"$FIXTURE/db/data/home/Library/fixture"
        fi
        ;;
    'print system/org.voglang.voff.enrollment')
        [ -f "$FIXTURE/directory/enrollment-loaded" ] || exit 1
        printf '\tpath = %s\n\tpid = 4321\n' "$FIXTURE/library/LaunchDaemons/org.voglang.voff.enrollment.plist"
        ;;
    'bootout system/org.voglang.voff.enrollment')
        [ -f "$FIXTURE/directory/enrollment-loaded" ]
        [ -f "$FIXTURE/directory/user" ]
        [ -f "$FIXTURE/library/Application Support/org.voglang.voff/enrollment/pending_enrollments" ]
        [ -f "$FIXTURE/library/.voff-retiring" ]
        if [ "${FAIL_ENROLLMENT_BOOTOUT-no}" = yes ]; then exit 95; fi
        rm "$FIXTURE/directory/enrollment-loaded"
        ;;
    *) printf '%s\n' "$*" >>"$FIXTURE/directory/launchctl"; exit 95 ;;
esac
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

    fn install(&self) -> PathBuf {
        self.root
            .join("library/Application Support/org.voglang.voff")
    }

    fn job(&self) -> PathBuf {
        self.root.join("db/data/state/control").join(JOB)
    }

    fn stage(&self) -> PathBuf {
        self.root.join("db/voff-archive").join(USER_GUID)
    }

    fn archive_dir(&self) -> PathBuf {
        self.root.join("operator/voff-archive")
    }

    fn pending(&self) -> PathBuf {
        self.root.join("library/.voff-retiring")
    }

    fn seed_home_data(&self) {
        for (name, mode, content) in [
            ("Library", 0o700, b"worker preferences\n".as_slice()),
            (".config", 0o755, b"worker configuration\n".as_slice()),
        ] {
            let path = self.root.join("db/data/home").join(name);
            DirBuilder::new().mode(mode).create(&path).unwrap();
            self.file(path.join("fixture"), content, 0o600);
        }
    }

    fn seed_enrollment(&self) -> PathBuf {
        let inbox = self.install().join("enrollment");
        DirBuilder::new().mode(0o700).create(&inbox).unwrap();
        self.file(
            inbox.join("pending_enrollments"),
            b"pending request\n",
            0o600,
        );
        self.file("directory/enrollment-loaded", b"", 0o600);
        let plist = self
            .root
            .join("library/LaunchDaemons/org.voglang.voff.enrollment.plist");
        let binary = self.install().join("voff");
        self.file(
            &plist,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>org.voglang.voff.enrollment</string>
<key>UserName</key><string>voffworker</string>
<key>GroupName</key><string>voffworker</string>
<key>ProgramArguments</key><array><string>{}</string><string>__enrollment-serve</string></array>
</dict></plist>
"#,
                binary.display()
            ),
            0o644,
        );
        plist
    }

    fn seed_interrupted_parent_rename(&self) {
        let account = fs::read_to_string(self.root.join("directory/account")).unwrap();
        let archive = self.stage();
        for path in [archive.parent().unwrap(), &archive] {
            DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        self.file(
            "library/.voff-retiring",
            format!("{account} 601 {USER_GUID} {GROUP_GUID} fixture-worker\n"),
            0o644,
        );
        self.file(
            "library/Application Support/org.voglang.voff/.provision.lock",
            b"1\n",
            0o600,
        );
        for name in ["ssh-entry", "authorized_keys"] {
            fs::rename(self.install().join(name), archive.join(name)).unwrap();
        }
        self.file("directory/ssh-names", b"operator\n", 0o600);
        self.file("directory/ssh-guids", format!("{PEER_GUID}\n"), 0o600);
        self.file(
            "directory/deletions",
            format!(
                "/Local/Default -delete /Groups/com.apple.access_ssh GroupMembership {account}\n\
                 /Local/Default -delete /Groups/com.apple.access_ssh GroupMembers {USER_GUID}\n"
            ),
            0o600,
        );
    }

    fn seed_pending_delete_of_empty_worker(&self) {
        self.seed_interrupted_parent_rename();
        let identity = fs::read_to_string(self.pending()).unwrap();
        fs::remove_dir_all(self.job()).unwrap();
        fs::remove_dir_all(self.root.join("db/data/state/workspaces").join(JOB)).unwrap();
        self.file(
            self.pending(),
            format!(
                "voff-uninstall-v2\n{identity}delete retiring {} -\n\n",
                unsafe { libc::geteuid() }
            ),
            0o600,
        );
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new("/bin/bash");
        command
            .env_clear()
            .env("FIXTURE", &self.root)
            .env("SUDO_UID", unsafe { libc::geteuid() }.to_string())
            .env("HOME", self.root.join("db/data/home"))
            .args([
                "--noprofile",
                "--norc",
                "-c",
                &self.script,
                "worker uninstall",
            ])
            .args(args);
        command
    }

    fn run(&self, args: &[&str], input: &[u8], flag: Option<&str>) -> Output {
        let mut command = self.command(args);
        command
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
        "library/Application Support/org.voglang.voff/ssh-entry",
        "library/Application Support/org.voglang.voff/authorized_keys",
        "ssh/sshd_config.d/000-voff.conf",
        "directory/user",
        "directory/group",
    ] {
        assert!(worker.root.join(path).is_file(), "missing {path}");
    }
    assert!(worker.job().join("receipt.json").is_file());
    assert!(!worker.stage().exists());
    assert!(!worker.archive_dir().exists());
    assert!(!worker.pending().exists());
    assert!(!worker.root.join("directory/deletions").exists());
}

fn assert_retired(worker: &Worker) {
    for path in [
        "library/Application Support/org.voglang.voff",
        "library/.voff-retiring",
        "ssh/sshd_config.d/000-voff.conf",
        "directory/user",
        "directory/group",
        "directory/launchctl",
        "directory/enrollment-loaded",
        "library/LaunchDaemons/org.voglang.voff.enrollment.plist",
    ] {
        assert!(!worker.root.join(path).exists(), "unexpected {path}");
    }
    let data = worker.root.join("db/data");
    let metadata = fs::symlink_metadata(&data).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.ino(), worker.data_inode);
    assert_eq!(metadata.mode() & 0o777, 0o755);
    assert!(fs::read_dir(data).unwrap().next().is_none());
    assert!(!worker.stage().exists());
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
        fs::read(worker.root.join("operator/.config/submitter")).unwrap(),
        b"submitter fixture\n"
    );
    assert_eq!(
        fs::read_to_string(worker.root.join("directory/deletions"))
            .unwrap()
            .lines()
            .count(),
        4
    );
}

fn assert_archive_contents(directory: &Path) -> PathBuf {
    let mut entries = fs::read_dir(directory).unwrap();
    let archive = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    assert!(
        archive.to_str().unwrap().ends_with(".tar.gz"),
        "{archive:?}"
    );
    let metadata = fs::symlink_metadata(&archive).unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);

    let listing = Command::new("/usr/bin/tar")
        .arg("-tzf")
        .arg(&archive)
        .output()
        .unwrap();
    assert!(listing.status.success(), "{listing:?}");
    let listing = String::from_utf8(listing.stdout).unwrap();
    assert!(
        listing.lines().all(|path| path.starts_with("state/")),
        "{listing}"
    );
    for lock in [
        "state/registry.lock".to_owned(),
        format!("state/control/{JOB}/lease.lock"),
    ] {
        assert!(listing.lines().all(|path| path != lock), "{listing}");
    }
    for (path, bytes) in [
        (format!("state/control/{JOB}/receipt.json"), JOB_RECEIPT),
        (
            format!("state/workspaces/{JOB}/artifact"),
            b"fixture artifact\n".as_slice(),
        ),
        (
            format!("state/workspaces/{JOB}/lease.lock"),
            b"workspace file\n".as_slice(),
        ),
    ] {
        let contents = Command::new("/usr/bin/tar")
            .arg("-xOzf")
            .arg(&archive)
            .arg(path)
            .output()
            .unwrap();
        assert!(contents.status.success(), "{contents:?}");
        assert_eq!(contents.stdout, bytes);
    }
    archive
}

fn assert_default_archive(worker: &Worker) -> PathBuf {
    let directory = worker.archive_dir();
    let metadata = fs::symlink_metadata(&directory).unwrap();
    assert!(metadata.is_dir());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    assert_archive_contents(&directory)
}

fn planned_archive(output: &Output) -> PathBuf {
    let plan = String::from_utf8_lossy(&output.stdout);
    let path = plan
        .lines()
        .rev()
        .find_map(|line| line.strip_prefix("  Archive job data to "))
        .unwrap_or_else(|| panic!("no archive destination in {plan}"));
    PathBuf::from(path)
}

#[test]
fn reviews_and_quiesces_only_the_recognized_idle_worker_domain() {
    let worker = Worker::new("voffworker", None);
    let loaded = worker.root.join("directory/user-domain");
    let bootouts = worker.root.join("directory/domain-bootouts");
    worker.file(&loaded, b"", 0o600);
    worker.seed_enrollment();
    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        plan.contains("Stop the worker launchd domain user/601"),
        "{plan}"
    );
    assert!(plan.contains("com.apple.distnoted.xpc.agent"), "{plan}");
    assert!(plan.contains("com.apple.containermanagerd"), "{plan}");
    assert!(!plan.contains("Activity check"), "{plan}");
    assert!(loaded.exists());
    assert!(!bootouts.exists());

    for flag in ["UNRECOGNIZED_DISTNOTED", "UNKNOWN_DOMAIN_SERVICE"] {
        let blocked = worker.run(&["--delete-data"], b"DELETE\n", Some(flag));
        assert!(!blocked.status.success(), "{blocked:?}");
        assert!(loaded.exists());
        assert!(!bootouts.exists());
        assert_active(&worker);
    }
    for state in ["running", "cancelling", "uncertain"] {
        worker.file(
            worker.job().join("receipt.json"),
            format!("{{\"state\":\"{state}\"}}\n"),
            0o600,
        );
        let blocked = worker.run(&["--delete-data"], b"DELETE\n", None);
        assert!(!blocked.status.success(), "{blocked:?}");
        assert!(String::from_utf8_lossy(&blocked.stderr).contains("uncertain outcome"));
        assert!(loaded.exists());
        assert!(!bootouts.exists());
        assert_active(&worker);
    }
    worker.file(worker.job().join("receipt.json"), JOB_RECEIPT, 0o600);

    let cancelled = worker.run(&["--delete-data"], b"\n", None);
    assert!(cancelled.status.success(), "{cancelled:?}");
    assert!(loaded.exists());
    assert!(!bootouts.exists());
    assert_active(&worker);

    let failed = worker.run(&["--delete-data"], b"DELETE\n", Some("FAIL_USER_BOOTOUT"));
    assert!(!failed.status.success(), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("cannot stop the reviewed launchd domain")
    );
    assert!(loaded.exists());
    assert!(!bootouts.exists());
    assert!(worker.pending().is_file());
    assert!(worker.job().join("receipt.json").is_file());

    let changed = worker.run(&[], b"DELETE\n", Some("HOME_DATA_AT_SHUTDOWN"));
    assert!(!changed.status.success(), "{changed:?}");
    assert!(String::from_utf8_lossy(&changed.stderr).contains("home data changed after preview"));
    assert!(worker.root.join("db/data/home/Library/fixture").is_file());
    assert!(worker.pending().is_file());

    let retired = worker.run(&[], b"DELETE\n", None);
    assert!(retired.status.success(), "{retired:?}");
    assert!(!loaded.exists());
    assert_eq!(fs::read_to_string(bootouts).unwrap(), "bootout user/601\n");
    assert_retired(&worker);
}

#[test]
fn archives_worker_home_data_after_a_partial_stage_without_following_links() {
    let worker = Worker::new("voffworker", None);
    worker.seed_home_data();
    let live = worker.root.join("db/data/home");
    let stage = worker.stage().join("data/home");
    let operator_file = worker.root.join("operator/.config/submitter");
    symlink(&operator_file, live.join("Library/linked")).unwrap();
    worker.file(
        worker.install().join("isolation-credential"),
        b"never archive",
        0o640,
    );

    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    for name in ["Library", ".config"] {
        assert!(plan.contains(live.join(name).to_str().unwrap()), "{plan}");
    }
    let refused = worker.run(&[], b"\n\nyes\n", Some("FAIL_HOME_STAGE"));
    assert!(!refused.status.success(), "{refused:?}");
    let destination = planned_archive(&refused);
    assert!(!destination.exists());
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("macOS filesystem access restriction")
    );
    assert!(worker.pending().is_file());
    assert!(stage.join("Library/fixture").is_file());
    assert!(live.join(".config/fixture").is_file());
    assert!(worker.root.join("directory/user").is_file());
    assert!(!worker.install().join("isolation-credential").exists());

    let retired = worker.run(&[], b"yes\n", None);
    assert!(retired.status.success(), "{retired:?}");
    let entries = Command::new("/usr/bin/tar")
        .arg("-tvzf")
        .arg(&destination)
        .output()
        .unwrap();
    assert!(entries.status.success(), "{entries:?}");
    let listed = String::from_utf8_lossy(&entries.stdout);
    for line in [
        "home/Library/fixture",
        "home/.config/fixture",
        "home/Library/linked ->",
    ] {
        assert!(listed.contains(line), "{listed}");
    }
    assert!(!listed.contains("isolation-credential"), "{listed}");
    assert_eq!(fs::read(&operator_file).unwrap(), b"submitter fixture\n");
    assert_eq!(fs::metadata(destination).unwrap().mode() & 0o777, 0o600);
    assert_retired(&worker);
}

#[test]
fn resumes_confirmed_home_deletion_with_private_staging() {
    let worker = Worker::new("voffworker", None);
    worker.seed_home_data();
    let live = worker.root.join("db/data/home");
    symlink(worker.root.join("operator/.config"), live.join(".other")).unwrap();
    let refused = worker.run(&["--delete-data"], b"DELETE\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("unexpected content"));
    assert_active(&worker);
    fs::remove_file(live.join(".other")).unwrap();
    symlink(
        worker.root.join("operator/.config"),
        live.join("Library/linked"),
    )
    .unwrap();

    let failed = worker.run(&["--delete-data"], b"DELETE\n", Some("FAIL_HOME_CLEANUP"));
    assert!(!failed.status.success(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("macOS filesystem access restriction"));
    assert!(worker.pending().is_file());
    assert_eq!(fs::metadata(worker.stage()).unwrap().mode() & 0o777, 0o700);
    assert!(worker.stage().join("data/home/Library/fixture").exists());
    assert!(!live.exists());
    assert!(!worker.archive_dir().exists());

    let retired = worker.run(&[], b"DELETE\n", None);
    assert!(retired.status.success(), "{retired:?}");
    assert_retired(&worker);
}

#[test]
fn uninstalls_enrollment_only_after_confirmation_and_can_retry_a_failed_stop() {
    let worker = Worker::new("voffworker", None);
    let plist = worker.seed_enrollment();
    let inbox = worker.install().join("enrollment");
    let loaded = worker.root.join("directory/enrollment-loaded");

    let preview = worker.run(&["--preview", "--delete-data"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Stop the enrollment listener"), "{plan}");
    assert!(plan.contains("and its pending requests"), "{plan}");
    assert!(!plan.contains("Activity check"), "{plan}");
    assert!(plist.is_file() && loaded.is_file() && inbox.is_dir());

    let declined = worker.run(&["--delete-data"], b"n\n", None);
    assert!(declined.status.success(), "{declined:?}");
    assert!(plist.is_file() && loaded.is_file() && inbox.is_dir());
    assert_active(&worker);

    let busy = worker.run(&["--delete-data"], b"DELETE\n", Some("ACTIVE_PROCESS"));
    assert!(!busy.status.success(), "{busy:?}");
    let error = String::from_utf8_lossy(&busy.stderr);
    assert!(error.contains("fixture-process"), "{error}");
    assert!(
        !error.contains("tailscale") && !error.contains("fixture-grandchild"),
        "{error}"
    );
    assert!(plist.is_file() && loaded.is_file() && inbox.is_dir());
    assert_active(&worker);

    let failed = worker.run(
        &["--delete-data"],
        b"DELETE\n",
        Some("FAIL_ENROLLMENT_BOOTOUT"),
    );
    assert!(!failed.status.success(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("cannot stop the enrollment listener"));
    assert!(plist.is_file() && loaded.is_file() && inbox.is_dir());
    assert!(worker.pending().is_file() && worker.job().is_dir());

    let resumed = worker.run(&["--delete-data"], b"DELETE\n", None);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_retired(&worker);
}

#[test]
fn previews_declines_and_archives_current_and_legacy_workers() {
    for (account, owner) in [
        ("voffworker", None),
        ("vogworker", None),
        ("vogworker", Some("legacy-owner")),
    ] {
        let worker = Worker::new(account, owner);
        if account == "voffworker" {
            worker.seed_enrollment();
        }
        let preview = worker.run(&["--preview"], b"", None);
        assert!(preview.status.success(), "{preview:?}");
        assert!(preview.stderr.is_empty(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        for expected in [
            format!("fixture-worker using {account}"),
            worker.archive_dir().display().to_string(),
            "Job records: 1".into(),
            "Job workspaces: 1".into(),
            "Remove the worker membership".into(),
            "Preview only. No changes applied.".into(),
        ] {
            assert!(plan.contains(&expected), "{plan}");
        }
        assert!(!plan.contains("Apply this plan?"), "{plan}");
        assert!(!plan.contains("Choose [A]rchive"), "{plan}");
        assert_eq!(
            planned_archive(&preview).parent(),
            Some(worker.archive_dir().as_path())
        );
        assert_active(&worker);
        for input in [b"".as_slice(), b"c\n", b"\n", b"a\n\nn\n"] {
            let declined = worker.run(&[], input, None);
            assert!(declined.status.success(), "{declined:?}");
            assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
            assert_active(&worker);
        }

        let applied = run_in_terminal(&mut worker.command(&[]), b"\n\nyes\n");
        assert!(applied.status.success(), "{applied:?}");
        let archive = assert_default_archive(&worker);
        assert_retired(&worker);
        let result = String::from_utf8_lossy(&applied.stdout);
        for expected in [
            "Choose [A]rchive",
            "Archive directory",
            "fixture-worker uninstalled",
            archive.to_str().unwrap(),
        ] {
            assert!(result.contains(expected), "{result}");
        }
        let digest_input = fs::read(&archive).unwrap();

        let repeated = worker.run(&[], b"", None);
        assert!(repeated.status.success(), "{repeated:?}");
        assert!(String::from_utf8_lossy(&repeated.stdout)
            .contains("No managed worker installation found."));
        assert_eq!(fs::read(archive).unwrap(), digest_input);
        assert_retired(&worker);
    }
}

#[test]
fn claude_token_and_supervisor_state_are_deleted_when_jobs_are_archived() {
    let worker = Worker::new("voffworker", None);
    let token = "sk-ant-oat01-INERT_retirement_fixture\n";
    let supervisor = worker.root.join("db/data/claude-supervisor");
    DirBuilder::new().mode(0o700).create(&supervisor).unwrap();
    worker.file(supervisor.join("state"), b"private broker state", 0o600);
    worker.file(
        "library/Application Support/org.voglang.voff/claude-token",
        token,
        0o640,
    );
    worker.file(
        "library/Application Support/org.voglang.voff/launch-claude",
        b"#!/bin/sh\nexit 0\n",
        0o755,
    );
    worker.file(
        "library/Application Support/org.voglang.voff/claude-profile.json",
        b"{}\n",
        0o644,
    );

    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        plan.contains("Permanently delete the dedicated Claude token"),
        "{plan}"
    );
    assert!(
        plan.contains("Delete private Claude supervisor state"),
        "{plan}"
    );
    assert!(!plan.contains(token.trim()), "{plan}");
    assert!(worker.install().join("claude-token").exists());

    let destination = worker.archive_dir();
    let applied = worker.run(
        &["--archive-dir", destination.to_str().unwrap()],
        b"yes\n",
        None,
    );
    assert!(applied.status.success(), "{applied:?}");
    assert!(!String::from_utf8_lossy(&applied.stdout).contains(token.trim()));
    assert!(!String::from_utf8_lossy(&applied.stderr).contains(token.trim()));
    assert!(!worker.install().join("claude-token").exists());
    assert!(!supervisor.exists());
    let archive = assert_default_archive(&worker);
    let listing = Command::new("/usr/bin/tar")
        .arg("-tzf")
        .arg(archive)
        .output()
        .unwrap();
    assert!(listing.status.success(), "{listing:?}");
    assert!(!String::from_utf8_lossy(&listing.stdout).contains("claude"));
}

#[test]
fn glm_key_and_supervisor_state_are_excluded_from_the_job_archive() {
    let worker = Worker::new("voffworker", None);
    let key = "INERT_fixture.retirement_key\n";
    let supervisor = worker.root.join("db/data/glm-supervisor");
    DirBuilder::new().mode(0o700).create(&supervisor).unwrap();
    worker.file(supervisor.join("state"), b"private GLM broker state", 0o600);
    worker.file(worker.install().join("glm-token"), key, 0o640);
    worker.file(
        worker.install().join("launch-glm"),
        b"#!/bin/sh\nexit 0\n",
        0o755,
    );

    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        plan.contains("Permanently delete the dedicated Z.ai API key"),
        "{plan}"
    );
    assert!(
        plan.contains("Delete private GLM supervisor state"),
        "{plan}"
    );
    assert!(!plan.contains(key.trim()), "{plan}");
    assert!(worker.install().join("glm-token").exists());
    assert!(supervisor.exists());

    let destination = worker.archive_dir();
    let applied = worker.run(
        &["--archive-dir", destination.to_str().unwrap()],
        b"yes\n",
        None,
    );
    assert!(applied.status.success(), "{applied:?}");
    assert!(!String::from_utf8_lossy(&applied.stdout).contains(key.trim()));
    assert!(!String::from_utf8_lossy(&applied.stderr).contains(key.trim()));
    assert!(!worker.install().exists());
    assert!(!supervisor.exists());
    let archive = assert_default_archive(&worker);
    let listing = Command::new("/usr/bin/tar")
        .arg("-tzf")
        .arg(archive)
        .output()
        .unwrap();
    assert!(listing.status.success(), "{listing:?}");
    assert!(!String::from_utf8_lossy(&listing.stdout).contains("glm"));
}

#[test]
fn codex_login_pin_and_bearer_are_removed_for_archive_and_permanent_deletion() {
    for archive in [true, false] {
        let worker = Worker::new("voffworker", None);
        let supervisor = worker.root.join("db/data/codex-supervisor");
        DirBuilder::new().mode(0o700).create(&supervisor).unwrap();
        let login = supervisor.join("codex-login");
        DirBuilder::new().mode(0o700).create(&login).unwrap();
        let secrets = [
            (login.join("auth.json"), "INERT_device_auth"),
            (supervisor.join("codex-bearer"), "INERT_codex_bearer"),
            (supervisor.join("codex-account"), "INERT_codex_account"),
        ];
        for (path, value) in &secrets {
            worker.file(path, value, 0o600);
        }
        let marker = worker.install().join("codex-enrolled");
        worker.file(&marker, "voff-codex-enrollment-v1\n", 0o644);
        for launcher in ["launch-codex", "launch-glm"] {
            worker.file(
                worker.install().join(launcher),
                "#!/bin/sh\nexit 0\n",
                0o755,
            );
        }
        let preview = worker.run(&["--preview"], b"", None);
        assert!(preview.status.success(), "{preview:?}");
        assert!(String::from_utf8_lossy(&preview.stdout)
            .contains("Permanently delete the dedicated Codex login and bearer state"));
        assert!(supervisor.exists() && marker.exists());
        let applied = if archive {
            let directory = worker.archive_dir();
            worker.run(
                &["--archive-dir", directory.to_str().unwrap()],
                b"yes\n",
                None,
            )
        } else {
            worker.run(&["--delete-data"], b"DELETE\n", None)
        };
        assert!(applied.status.success(), "{applied:?}");
        assert!(!supervisor.exists() && !marker.exists());
        assert_retired(&worker);
        for output in [preview, applied] {
            for (_, secret) in &secrets {
                assert!(!String::from_utf8_lossy(&output.stdout).contains(secret));
                assert!(!String::from_utf8_lossy(&output.stderr).contains(secret));
            }
        }
        if archive {
            let archive = assert_default_archive(&worker);
            let listing = Command::new("/usr/bin/tar")
                .arg("-tzf")
                .arg(archive)
                .output()
                .unwrap();
            assert!(listing.status.success(), "{listing:?}");
            assert!(!String::from_utf8_lossy(&listing.stdout).contains("codex"));
        }
    }
}

#[test]
fn archives_to_an_explicit_directory_containing_spaces() {
    let worker = Worker::new("voffworker", None);
    let destination = worker.root.join("operator/private archives");
    let path = destination.to_str().unwrap();
    let preview = worker.run(&["--archive-dir", path, "--preview"], b"yes\n", None);
    assert!(preview.status.success(), "{preview:?}");
    assert_eq!(
        planned_archive(&preview).parent(),
        Some(destination.as_path())
    );
    assert!(!destination.exists());
    assert_active(&worker);

    let denied = worker.run(&["--archive-dir", path], b"", None);
    assert!(denied.status.success(), "{denied:?}");
    assert!(!destination.exists());
    assert_active(&worker);

    let applied = worker.run(&["--archive-dir", path], b"yes\n", None);
    assert!(applied.status.success(), "{applied:?}");
    let archive = assert_archive_contents(&destination);
    assert_eq!(planned_archive(&applied), archive);
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn relative_archive_directory_uses_the_callers_original_working_directory() {
    let worker = Worker::new("voffworker", None);
    let caller_directory = worker.root.join("operator");
    let destination = caller_directory.join("private archives");
    let args = ["--archive-dir", "private archives", "--preview"];
    let preview = worker
        .command(&args)
        .current_dir("/")
        .env("VOFF_UNINSTALL_CALLER_DIRECTORY", &caller_directory)
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert_eq!(
        planned_archive(&preview).parent(),
        Some(destination.as_path())
    );

    let missing = worker
        .command(&args)
        .current_dir("/")
        .env("VOFF_UNINSTALL_CALLER_DIRECTORY", "")
        .output()
        .unwrap();
    assert!(!missing.status.success(), "{missing:?}");
    let error = String::from_utf8_lossy(&missing.stderr);
    assert!(
        error.contains("the original working directory is unavailable"),
        "{error}"
    );
    assert!(!destination.exists());
    assert_active(&worker);
}

#[test]
fn resolves_an_interactive_archive_directory_against_the_operator_home() {
    let worker = Worker::new("voffworker", None);
    let destination = worker.root.join("operator/private archives");
    let applied = run_in_terminal(&mut worker.command(&[]), b"a\n~/private archives\nyes\n");
    assert!(applied.status.success(), "{applied:?}");
    let archive = assert_archive_contents(&destination);
    assert_eq!(planned_archive(&applied), archive);
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn requires_exact_delete_confirmation_for_either_selection_method() {
    for (args, select_delete) in [(&[][..], "d\n"), (&["--delete-data"][..], "")] {
        let worker = Worker::new("voffworker", None);
        let preview = worker.run(&["--delete-data", "--preview"], b"DELETE\n", None);
        assert!(preview.status.success(), "{preview:?}");
        let plan = String::from_utf8_lossy(&preview.stdout);
        assert!(
            plan.contains("Permanently delete worker job data."),
            "{plan}"
        );
        assert!(plan.contains("Preview only. No changes applied."), "{plan}");
        assert!(!plan.contains("Type DELETE"), "{plan}");
        assert_active(&worker);

        for answer in ["", "yes\n", "delete\n", "DELETE \n"] {
            let input = format!("{select_delete}{answer}");
            let declined = worker.run(args, input.as_bytes(), None);
            assert!(declined.status.success(), "{declined:?}");
            assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
            assert_active(&worker);
        }
        let input = format!("{select_delete}DELETE\n");
        let applied = worker.run(args, input.as_bytes(), Some("REFUSE_DIRECTORY_RENAMES"));
        assert!(applied.status.success(), "{applied:?}");
        assert!(String::from_utf8_lossy(&applied.stdout).contains("Worker data deleted."));
        assert!(!worker.archive_dir().exists());
        assert_retired(&worker);
    }
}

#[test]
fn resumes_a_pending_delete_only_with_delete_confirmation() {
    let worker = Worker::new("vogworker", None);
    worker.seed_pending_delete_of_empty_worker();
    let home = worker.root.join("db/data/home");
    let state = worker.root.join("db/data/state");
    let home_inode = fs::metadata(&home).unwrap().ino();
    let state_inode = fs::metadata(&state).unwrap().ino();
    let pending = fs::read(worker.pending()).unwrap();

    let preview = worker.run(&["--preview"], b"DELETE\n", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Resume the pending uninstall"), "{plan}");
    assert!(plan.contains("Job records: 0"), "{plan}");
    assert!(plan.contains("Job workspaces: 0"), "{plan}");
    assert!(
        plan.contains("Permanently delete worker job data."),
        "{plan}"
    );

    let declined = worker.run(&[], b"yes\n", None);
    assert!(declined.status.success(), "{declined:?}");
    let declined = String::from_utf8_lossy(&declined.stdout);
    assert!(declined.contains("Type DELETE"), "{declined}");
    assert!(declined.contains("No changes applied."), "{declined}");
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert_eq!(fs::metadata(&home).unwrap().ino(), home_inode);
    assert_eq!(fs::metadata(&state).unwrap().ino(), state_inode);
    assert!(state.join("registry.lock").is_file());
    assert!(worker.root.join("directory/user").is_file());

    let resumed = worker.run(&[], b"DELETE\n", Some("REFUSE_DIRECTORY_RENAMES"));
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn preserves_state_when_the_reviewed_plan_changes_or_activity_cannot_be_checked() {
    let worker = Worker::new("voffworker", None);
    let state = worker.root.join("db/data/state");
    let reviewed_state = worker.root.join("reviewed-state");
    let original_receipt = format!("control/{JOB}/receipt.json");
    let stale = worker.run(
        &["--delete-data"],
        b"DELETE\n",
        Some("CHANGE_STATE_AFTER_CONFIRMATION"),
    );
    assert!(!stale.status.success(), "{stale:?}");
    let error = String::from_utf8_lossy(&stale.stderr);
    assert!(error.contains("worker changed after preview"), "{error}");
    assert_eq!(
        fs::read(reviewed_state.join(&original_receipt)).unwrap(),
        JOB_RECEIPT
    );
    assert_eq!(
        fs::read(state.join("unreviewed")).unwrap(),
        b"replacement\n"
    );
    assert!(worker.install().join("ssh-entry").is_file());
    assert!(!worker.pending().exists());

    fs::remove_dir_all(&state).unwrap();
    fs::rename(&reviewed_state, &state).unwrap();
    let unknown = worker.run(
        &["--delete-data"],
        b"DELETE\n",
        Some("FAIL_QUIESCED_PROCESS_CHECK"),
    );
    assert!(!unknown.status.success(), "{unknown:?}");
    let error = String::from_utf8_lossy(&unknown.stderr);
    assert!(error.contains("cannot check processes"), "{error}");
    assert!(worker.stage().join("ssh-entry").is_file());
    assert!(worker.stage().join("authorized_keys").is_file());
    assert!(worker.pending().is_file());
    assert!(worker.root.join("directory/user").is_file());
    assert!(worker.root.join("db/data/home").is_dir());
    assert_eq!(fs::read(state.join(original_receipt)).unwrap(), JOB_RECEIPT);
    assert!(!worker.stage().join("data/state").exists());

    let resumed = worker.run(&[], b"DELETE\n", Some("REFUSE_DIRECTORY_RENAMES"));
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn resumes_partial_in_place_delete_without_archiving_or_removing_replacement_state() {
    let worker = Worker::new("voffworker", None);
    let state = worker.root.join("db/data/state");
    let original_inode = fs::metadata(&state).unwrap().ino();
    let failed = worker.run(&["--delete-data"], b"DELETE\n", Some("FAIL_STATE_DELETE"));
    assert!(!failed.status.success(), "{failed:?}");
    let error = String::from_utf8_lossy(&failed.stderr);
    assert!(error.contains("fixture partial state deletion"), "{error}");
    let pending = fs::read(worker.pending()).unwrap();
    assert!(!state.join("workspaces").exists());
    assert_eq!(fs::metadata(&state).unwrap().ino(), original_inode);
    assert!(worker.job().join("receipt.json").is_file());
    assert!(!worker.stage().join("data/state").exists());
    assert!(!worker.root.join("directory/user").exists());
    assert!(!worker.root.join("db/data/home").exists());

    let declined = worker.run(&[], b"yes\n", None);
    assert!(declined.status.success(), "{declined:?}");
    let output = String::from_utf8_lossy(&declined.stdout);
    assert!(output.contains("Type DELETE"), "{output}");
    assert!(output.contains("No changes applied."), "{output}");
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert!(worker.job().join("receipt.json").is_file());

    let refused = worker.run(
        &["--archive-dir", worker.archive_dir().to_str().unwrap()],
        b"yes\n",
        None,
    );
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(error.contains("committed its data disposition"), "{error}");
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert!(worker.job().join("receipt.json").is_file());
    assert!(!worker.archive_dir().exists());

    let lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(worker.job().join("lease.lock"))
        .unwrap();
    lease.lock().unwrap();
    let busy = worker.run(&[], b"DELETE\n", None);
    assert!(!busy.status.success(), "{busy:?}");
    assert!(String::from_utf8_lossy(&busy.stderr).contains("holds an execution lease"));
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert!(worker.job().join("receipt.json").is_file());
    drop(lease);

    let displaced = worker.root.join("partly-deleted-state");
    fs::rename(&state, &displaced).unwrap();
    DirBuilder::new().mode(0o700).create(&state).unwrap();
    worker.file(state.join("replacement"), b"keep this state\n", 0o600);
    let refused = worker.run(&[], b"DELETE\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("worker path changed after deletion was committed"),
        "{error}"
    );
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert_eq!(
        fs::read(state.join("replacement")).unwrap(),
        b"keep this state\n"
    );

    fs::remove_dir_all(&state).unwrap();
    fs::rename(&displaced, &state).unwrap();
    let resumed = worker.run(&[], b"DELETE\n", Some("REFUSE_DIRECTORY_RENAMES"));
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn resumes_interrupted_install_cleanup_only_after_unmanaged_files_are_removed() {
    let worker = Worker::new("voffworker", None);
    let interrupted = worker.run(
        &["--delete-data"],
        b"DELETE\n",
        Some("INTERRUPT_INSTALL_DELETE"),
    );
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    let pending = fs::read(worker.pending()).unwrap();
    assert!(!worker.root.join("db/data/state").exists());
    let install = worker.install();
    assert!(!install.join("voff").exists());
    assert_eq!(fs::read(install.join(".provision.lock")).unwrap(), b"1\n");

    let note = install.join("operator-note");
    worker.file(&note, b"leave this file in place\n", 0o600);
    let refused = worker.run(&[], b"DELETE\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    let error = String::from_utf8_lossy(&refused.stderr);
    assert!(
        error.contains("unexpected content") && error.contains("operator-note"),
        "{error}"
    );
    assert_eq!(fs::read(&note).unwrap(), b"leave this file in place\n");
    assert_eq!(fs::read(worker.pending()).unwrap(), pending);
    assert_eq!(fs::read(install.join(".provision.lock")).unwrap(), b"1\n");

    fs::remove_file(note).unwrap();
    let resumed = worker.run(&[], b"DELETE\n", Some("REFUSE_DIRECTORY_RENAMES"));
    assert!(resumed.status.success(), "{resumed:?}");
    assert!(!worker.archive_dir().exists());
    assert_retired(&worker);
}

#[test]
fn resumes_legacy_staged_home_and_state_with_either_disposition() {
    for (args, answer) in [
        (&[][..], b"\n\nyes\n".as_slice()),
        (&["--delete-data"][..], b"DELETE\n"),
    ] {
        let worker = Worker::new("voffworker", None);
        worker.seed_interrupted_parent_rename();
        let staged_data = worker.stage().join("data");
        DirBuilder::new().mode(0o755).create(&staged_data).unwrap();
        for name in ["home", "state"] {
            fs::rename(
                worker.root.join("db/data").join(name),
                staged_data.join(name),
            )
            .unwrap();
        }

        let resumed = worker.run(args, answer, None);
        assert!(resumed.status.success(), "{resumed:?}");
        if args.is_empty() {
            assert_default_archive(&worker);
        } else {
            assert!(!worker.archive_dir().exists());
        }
        assert_retired(&worker);
    }
}

#[test]
fn refuses_unsafe_archive_directories_without_changing_the_worker() {
    let worker = Worker::new("voffworker", None);
    let linked = worker.root.join("operator/linked archive");
    let destination = worker.root.join("db/data/home");
    symlink(&destination, &linked).unwrap();

    for (path, diagnostic) in [
        (
            worker.root.join("operator/control\ncharacter"),
            "contain no control characters",
        ),
        (
            worker.root.join("operator/missing/nested"),
            "cannot resolve the parent",
        ),
        (destination.clone(), "overlaps managed worker files"),
        (linked.clone(), "overlaps managed worker files"),
    ] {
        let refused = worker.run(&["--archive-dir", path.to_str().unwrap()], b"yes\n", None);
        assert!(!refused.status.success(), "{path:?}: {refused:?}");
        assert!(
            String::from_utf8_lossy(&refused.stderr).contains(diagnostic),
            "{refused:?}"
        );
        assert_active(&worker);
    }
    assert_eq!(fs::read_link(linked).unwrap(), destination);
    assert!(fs::read_dir(destination).unwrap().next().is_none());

    let conflicting = worker.run(
        &[
            "--archive-dir",
            worker.root.to_str().unwrap(),
            "--delete-data",
        ],
        b"DELETE\n",
        None,
    );
    assert!(!conflicting.status.success(), "{conflicting:?}");
    assert!(
        String::from_utf8_lossy(&conflicting.stderr).contains("--archive-dir PATH | --delete-data")
    );
    assert_active(&worker);
}

#[test]
fn refuses_live_processes_live_leases_and_mismatched_account_identity() {
    let worker = Worker::new("voffworker", None);
    let busy = worker.run(&[], b"\n\nyes\n", Some("ACTIVE_PROCESS"));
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
    let busy = worker.run(&[], b"\n\nyes\n", None);
    assert!(!busy.status.success(), "{busy:?}");
    assert!(String::from_utf8_lossy(&busy.stderr).contains("holds an execution lease"));
    assert_active(&worker);
    drop(lease);

    let user = worker.root.join("directory/user");
    let wrong_user = fs::read_to_string(&user)
        .unwrap()
        .replace(USER_GUID, PEER_GUID);
    fs::write(user, wrong_user).unwrap();
    let mismatch = worker.run(&[], b"\n\nyes\n", None);
    assert!(!mismatch.status.success(), "{mismatch:?}");
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("does not match the saved identity"));
    assert_active(&worker);
}

#[test]
fn refuses_held_admin_locks_and_unmanaged_files_then_allows_retry() {
    let worker = Worker::new("voffworker", None);
    worker.file("library/.voff.lock", b"", 0o600);
    let original = [
        worker.install().join("ssh-entry"),
        worker.install().join("authorized_keys"),
        worker.install().join("worker.json"),
        worker.root.join("ssh/sshd_config.d/000-voff.conf"),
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
        assert!(!worker.install().join(".provision.lock").exists());
        for (path, bytes) in &original {
            assert_eq!(fs::read(path).unwrap(), *bytes, "{}", path.display());
        }
    };

    for (lock_path, diagnostic) in [
        (
            "library/.voff.lock",
            "another worker administration command holds the worker lock",
        ),
        (
            "library/Application Support/org.voglang.voff/.access.lock",
            "another authorization or revocation command holds the worker access lock",
        ),
    ] {
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(worker.root.join(lock_path))
            .unwrap();
        lock.lock().unwrap();
        let refused = worker.run(&[], b"\n\nyes\n", None);
        assert!(!refused.status.success(), "{refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(error.contains(diagnostic), "{error}");
        assert_unchanged();
    }

    let unmanaged = "library/Application Support/org.voglang.voff/operator-note";
    worker.file(unmanaged, b"leave this in place\n", 0o600);
    let refused = worker.run(&[], b"\n\nyes\n", None);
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
    let retry = worker.run(&[], b"\n\nyes\n", None);
    assert!(retry.status.success(), "{retry:?}");
    assert_default_archive(&worker);
    assert_retired(&worker);
}

#[test]
fn resumes_a_previous_release_then_after_each_archive_interruption() {
    let worker = Worker::new("voffworker", None);
    worker.seed_interrupted_parent_rename();
    let pending = worker.pending();
    let legacy_record = fs::read(&pending).unwrap();
    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(plan.contains("Resume the pending uninstall"), "{plan}");
    assert!(worker.root.join("db/data/home").is_dir());
    assert!(!worker.stage().join("data").exists());
    assert_eq!(fs::read(&pending).unwrap(), legacy_record);

    let cancelled = worker.run(&[], b"c\n", None);
    assert!(cancelled.status.success(), "{cancelled:?}");
    assert!(worker.root.join("db/data/home").is_dir());
    assert!(!worker.stage().join("data").exists());
    assert_eq!(fs::read(&pending).unwrap(), legacy_record);
    assert!(!worker.archive_dir().exists());

    let interrupted = worker.run(&[], b"\n\nyes\n", Some("INTERRUPT_ARCHIVE_STATE"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    assert!(pending.is_file());
    assert!(!worker.install().join("ssh-entry").exists());
    assert!(!worker.install().join("authorized_keys").exists());
    assert!(worker.root.join("ssh/sshd_config.d/000-voff.conf").exists());
    assert!(worker.root.join("directory/user").is_file());
    assert!(worker.job().join("receipt.json").exists());
    assert!(worker.root.join("db/data/home").is_dir());
    assert!(!worker.stage().join("data/home").exists());
    assert!(!worker.stage().join("data/state").exists());
    assert_eq!(
        fs::read_to_string(worker.stage().join("authorized_keys")).unwrap(),
        AUTHORIZATIONS
    );
    let archive = planned_archive(&interrupted);
    assert!(!archive.exists());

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
    assert!(!worker.stage().join("data/state").exists());
    drop(lease);

    let failed = worker.run(&[], b"yes\n", Some("FAIL_ARCHIVE_BUILD"));
    assert!(!failed.status.success(), "{failed:?}");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("fixture tar failure"));
    assert!(pending.is_file());
    assert!(!archive.exists());
    assert!(!worker.install().exists());
    assert!(worker.stage().join("install/worker.json").is_file());
    let staged_job = worker.stage().join("data/state/control").join(JOB);
    assert_eq!(
        fs::read(staged_job.join("receipt.json")).unwrap(),
        JOB_RECEIPT
    );

    let preview = worker.run(&["--preview"], b"", None);
    assert!(preview.status.success(), "{preview:?}");
    assert_eq!(planned_archive(&preview), archive);

    let archived_lease = OpenOptions::new()
        .read(true)
        .write(true)
        .open(staged_job.join("lease.lock"))
        .unwrap();
    archived_lease.lock().unwrap();
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("holds an execution lease"));
    assert!(pending.is_file());
    drop(archived_lease);

    if !worker.archive_dir().exists() {
        DirBuilder::new()
            .mode(0o700)
            .create(worker.archive_dir())
            .unwrap();
    }
    worker.file(&archive, b"existing archive content\n", 0o600);
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert_eq!(fs::read(&archive).unwrap(), b"existing archive content\n");
    assert!(pending.is_file());
    assert!(staged_job.join("receipt.json").is_file());

    let alternate = worker.root.join("operator/recovery archive");
    let interrupted = worker.run(
        &["--archive-dir", alternate.to_str().unwrap()],
        b"yes\n",
        Some("INTERRUPT_CLEAR_JOURNAL"),
    );
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    assert!(pending.is_file());
    assert!(!worker.stage().exists());
    let recovered = assert_archive_contents(&alternate);
    let published_bytes = fs::read(&recovered).unwrap();
    assert_eq!(fs::read(&archive).unwrap(), b"existing archive content\n");

    let refused = worker.run(&["--delete-data"], b"DELETE\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(pending.is_file());

    worker.file(&recovered, b"changed archive content\n", 0o600);
    let refused = worker.run(&[], b"yes\n", None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(pending.is_file());
    assert_eq!(fs::read(&recovered).unwrap(), b"changed archive content\n");
    worker.file(&recovered, &published_bytes, 0o600);

    let resumed = worker.run(&[], b"yes\n", None);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(assert_archive_contents(&alternate), recovered);
    assert_eq!(fs::read(&recovered).unwrap(), published_bytes);
    assert_eq!(fs::read(&archive).unwrap(), b"existing archive content\n");
    assert_retired(&worker);
}

#[test]
fn refuses_unknown_data_without_changing_an_active_worker() {
    let worker = Worker::new("voffworker", None);
    let note = "db/data/.operator-note";
    worker.file(note, b"leave this in place\n", 0o600);
    let refused = worker.run(&[], b"\n\nyes\n", None);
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
    let archive_data = worker.stage().join("data");
    std::os::unix::fs::symlink(&active_data, &archive_data).unwrap();
    let refused = worker.run(&[], b"\n\nyes\n", None);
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
    let refused = worker.run(&[], b"\n\nyes\n", None);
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
