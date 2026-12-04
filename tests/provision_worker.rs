#![cfg(target_os = "macos")]

mod common;

use common::run_in_terminal;
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const SCRIPT: &str = include_str!("../scripts/provision-worker");
const RECIPE: &str = include_str!("../scripts/lifecycle-nono");
const PROFILE: &str = include_str!("../scripts/lifecycle-profile.json");
const CLAUDE_LAUNCHER: &str = include_str!("../scripts/launch-claude");
const CLAUDE_LAUNCHER_0_1_27: &str = include_str!("fixtures/launch-claude-0.1.27.sh");
const CLAUDE_PROFILE_0_1_27: &str = include_str!("fixtures/claude-profile-0.1.27.json");
const CLAUDE_PROFILE_0_1_25: &str = include_str!("fixtures/claude-profile-0.1.25.json");
const CREDENTIAL_READER: &str = include_str!("../scripts/read-provider-credential.pl");
const GLM_LAUNCHER: &str = include_str!("../scripts/launch-glm");
const CODEX_LAUNCHER: &str = include_str!("../scripts/launch-codex");
const INITIAL_SSH_MEMBERS: &str = "operator\nother\n";
// Exact managed recipe shipped before the bundled recipe upgrade.
const PREVIOUS_RECIPE: &str = r#"#!/bin/sh
# Called by an administrator-owned launcher with its pinned nono and profile.
set -eu
if [ "$#" -ne 3 ]; then
    echo "usage: lifecycle-nono /absolute/nono /absolute/profile /absolute/workspace" >&2
    exit 2
fi
for path do
    case "$path" in
        /*) ;;
        *) echo "absolute paths required" >&2; exit 2 ;;
    esac
done
nono=$1
profile=$2
workspace=$3
# Resolve Apple's make shim before isolation so the job needs no xcrun cache.
make_tool=$(/usr/bin/xcrun --no-cache --find make)
cd "$workspace"
exec "$nono" wrap --silent --no-diagnostics --profile "$profile" \
    --workdir "$workspace" --allow "$workspace" --block-net -- /bin/sh -ec '
        export LC_ALL=C TMPDIR="$PWD"
        if [ "$(/bin/cat input.txt)" = beta ]; then
            remaining=120
            while [ ! -f release-beta ]; do
                [ "$remaining" -gt 0 ] || exit 75
                /bin/sleep 1
                remaining=$((remaining - 1))
            done
        fi
        /bin/cat > lifecycle.mk <<makefile
artifact.txt: input.txt
	/usr/bin/tr a-z A-Z < input.txt > artifact.txt
makefile
        "$1" -f lifecycle.mk artifact.txt
    ' lifecycle-nono "$make_tool"
"#;

struct WorkerFixture {
    root: PathBuf,
    script: String,
}

fn render_claude_profile(profile: &str, root: &Path) -> String {
    profile
        .replace(
            "/Library/Application Support/org.voglang.voff",
            root.join("library/Application Support/org.voglang.voff")
                .to_str()
                .unwrap(),
        )
        .replace("/private/var/db/voff", root.join("data").to_str().unwrap())
}

fn render_claude_launcher(launcher: &str, install: &Path, data: &Path) -> String {
    let output = Command::new("/bin/bash")
        .env_clear()
        .args([
            "-c",
            r#"printf '#!/bin/bash -p\ninstall_dir=%q\nhome=%q\nstate=%q\nsupervisor=%q\n' "$1" "$2" "$3" "$4"; printf '%s' "$5""#,
            "render-claude-launcher",
        ])
        .arg(install)
        .arg(data.join("home"))
        .arg(data.join("state"))
        .arg(data.join("claude-supervisor"))
        .arg(launcher)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn fixture_launcher_body(launcher: &str, root: &Path) -> String {
    launcher.replace(
        "/opt/homebrew/bin:/usr/local/bin",
        &format!("{}/commands", root.display()),
    )
}

impl WorkerFixture {
    fn new() -> Self {
        static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "vog-worker-{}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed),
        ));
        DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.to_str().unwrap().to_owned();
        let path_setup = "export PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C";
        let library = "library=/Library";
        let data_dir = "data_dir=/private/var/db/voff";
        let ssh_prefix = "/private/etc/ssh/";
        let root_check = "\"$EUID\" -eq 0";
        let arm_homebrew = "/opt/homebrew/bin/nono";
        let intel_homebrew = "/usr/local/bin/nono";
        let claude_paths =
            "cli_path=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin:/usr/local/bin";
        let sudo = "/usr/bin/sudo";
        // Alter the test copy only. No production arguments or environment
        // variables can select alternate system paths or skip the root check.
        for (literal, count) in [
            (path_setup, 1),
            (library, 1),
            (data_dir, 1),
            (ssh_prefix, 4),
            (root_check, 4),
            (arm_homebrew, 1),
            (intel_homebrew, 1),
            (claude_paths, 1),
            (sudo, 4),
        ] {
            assert_eq!(SCRIPT.matches(literal).count(), count, "{literal}");
        }
        let mut script = SCRIPT
            .replace(
                path_setup,
                &format!("export PATH='{path}/commands':/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C"),
            )
            .replace(library, &format!("library={path}/library"))
            .replace(data_dir, &format!("data_dir={path}/data"))
            .replace(ssh_prefix, &format!("{path}/ssh/"))
            .replace(arm_homebrew, &format!("{path}/arm-homebrew-nono"))
            .replace(intel_homebrew, &format!("{path}/intel-homebrew-nono"))
            .replace(
                "/opt/homebrew/bin/codex",
                &format!("{path}/arm-homebrew-codex"),
            )
            .replace(
                "/usr/local/bin/codex",
                &format!("{path}/intel-homebrew-codex"),
            )
            .replace(claude_paths, &format!("cli_path={path}/commands"))
            .replace(sudo, &format!("{path}/commands/sudo"))
            .replace(root_check, "0 -eq 0");
        let original_launcher = render_claude_launcher(
            CLAUDE_LAUNCHER_0_1_27,
            Path::new("/Library/Application Support/org.voglang.voff"),
            Path::new("/private/var/db/voff"),
        );
        let fixture_launcher = render_claude_launcher(
            &fixture_launcher_body(CLAUDE_LAUNCHER_0_1_27, &root),
            &root.join("library/Application Support/org.voglang.voff"),
            &root.join("data"),
        );
        let historical = [
            (original_launcher.as_str(), fixture_launcher),
            (
                CLAUDE_PROFILE_0_1_25,
                render_claude_profile(CLAUDE_PROFILE_0_1_25, &root),
            ),
            (
                CLAUDE_PROFILE_0_1_27,
                render_claude_profile(CLAUDE_PROFILE_0_1_27, &root),
            ),
        ];
        for (original, fixture) in historical {
            let hash = format!("{:x}", Sha256::digest(original));
            assert_eq!(script.matches(&hash).count(), 1, "{hash}");
            script = script.replace(&hash, &format!("{:x}", Sha256::digest(fixture)));
        }
        let fixture = Self { root, script };
        for name in [
            "commands",
            "ssh",
            "ssh/sshd_config.d",
            "account",
            "library",
            "library/Application Support",
            "library/LaunchDaemons",
        ] {
            fs::create_dir(fixture.root.join(name)).unwrap();
        }
        fs::write(
            fixture.root.join("account/ssh-members"),
            INITIAL_SSH_MEMBERS,
        )
        .unwrap();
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
target=${*: -1}
if [ "$target" = . ]; then target=$PWD; fi
case "$target" in
    "$FIXTURE"*)
        uid=0 gid=0
        case "$target" in
            "$FIXTURE/library/Application Support") owner=application-support-owner ;;
            "$FIXTURE/library/Application Support/org.voglang.voff") owner=install-owner ;;
            "$FIXTURE/data/home") owner=home-owner ;;
            "$FIXTURE/data/state") owner=state-owner ;;
            "$FIXTURE/data/claude-supervisor") owner=claude-supervisor-owner ;;
            "$FIXTURE/data/glm-supervisor") owner=glm-supervisor-owner ;;
            "$FIXTURE/data/codex-supervisor") owner=codex-supervisor-owner ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/enrollment") owner=enrollment-owner ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/claude-token") owner=claude-token-owner ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/glm-token") owner=glm-token-owner ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/isolation-credential") owner=isolation-marker-owner ;;
            *) owner= ;;
        esac
        if [ -n "$owner" ] && [ -f "$FIXTURE/account/$owner" ]; then
            read -r uid gid <"$FIXTURE/account/$owner"
        fi
        case "$2" in
            "%d %i %u %g %Lp") set -- "$1" "%d %i $uid $gid %Lp" "$3" ;;
            "%u %g %Lp %l") set -- "$1" "$uid $gid %Lp %l" "$3" ;;
            "%u %g %Lp") set -- "$1" "$uid $gid %Lp" "$3" ;;
            %u) set -- "$1" "$uid" "$3" ;;
            %g) set -- "$1" "$gid" "$3" ;;
        esac
        ;;
esac
exec /usr/bin/stat "$@"
"#,
        );
        fixture.tool(
            "mkdir",
            r#"
/bin/mkdir "$@"
target=${*: -1}
if [ "$target" = "$FIXTURE/library/Application Support/org.voglang.voff" ] &&
    [ -f "$FIXTURE/account/application-support-owner" ]; then
    read -r uid gid <"$FIXTURE/account/application-support-owner"
    printf '0 %s\n' "$gid" >"$FIXTURE/account/install-owner"
fi
"#,
        );
        fixture.tool(
            "chown",
            r#"
[ "$#" -eq 2 ]
target=$2
if [ "$target" = . ]; then target=$PWD; fi
case "$target" in
    "$FIXTURE/library/Application Support/org.voglang.voff")
        owner=install-owner
        [ "${FAIL_INSTALL_GROUP_REPAIR-no}" = no ]
        printf '%s\n' "$1" >>"$FIXTURE/account/install-owner-edits"
        ;;
    "$FIXTURE/data/home") owner=home-owner ;;
    "$FIXTURE/data/state") owner=state-owner ;;
    "$FIXTURE/library/Application Support/org.voglang.voff/enrollment") owner=enrollment-owner ;;
    "$FIXTURE/data/claude-supervisor") owner=claude-supervisor-owner ;;
    "$FIXTURE/data/glm-supervisor") owner=glm-supervisor-owner ;;
    "$FIXTURE/data/codex-supervisor") owner=codex-supervisor-owner ;;
    "$FIXTURE/library/Application Support/org.voglang.voff/".provision.*/claude-token) owner=claude-token-owner ;;
    "$FIXTURE/library/Application Support/org.voglang.voff/".provision.*/glm-token) owner=glm-token-owner ;;
    "$FIXTURE/library/Application Support/org.voglang.voff/".provision.*/isolation-credential) owner=isolation-marker-owner ;;
    *) exit 98 ;;
esac
case "$owner" in
    home-owner|state-owner|enrollment-owner)
        printf '%s %s %s\n' chown "$1" "${target#"$FIXTURE/"}" >>"$FIXTURE/account/directory-edits" ;;
esac
printf '%s\n' "${1/:/ }" >"$FIXTURE/account/$owner"
"#,
        );
        fixture.tool(
            "chmod",
            r#"
target=${*: -1}
if [ "$target" = . ]; then target=$PWD; fi
case "$target" in
    "$FIXTURE/data/home"|"$FIXTURE/data/state"|"$FIXTURE/library/Application Support/org.voglang.voff/enrollment")
        [ "$#" -eq 2 ]
        printf '%s %s %s\n' chmod "$1" "${target#"$FIXTURE/"}" >>"$FIXTURE/account/directory-edits"
        ;;
esac
exec /bin/chmod "$@"
"#,
        );
        fixture.tool(
            "lockf",
            r#"
if [ "${FIXTURE_REPLACE_REVIEWED_HOME-no}" = yes ]; then
    [ "$*" = '-s -t 0 8' ]
    /bin/mv "$FIXTURE/data/home" "$FIXTURE/data/reviewed-home"
    /bin/mkdir -m 700 "$FIXTURE/data/home"
    printf '%s\n' 'replacement marker' >"$FIXTURE/data/home/replacement"
fi
if [ "${FIXTURE_REPLACE_REVIEWED_INSTALL-no}" = yes ]; then
    [ "$*" = '-s -t 0 8' ]
    install="$FIXTURE/library/Application Support/org.voglang.voff"
    /bin/mv "$install" "$FIXTURE/reviewed-install"
    /bin/mkdir -m 755 "$install"
fi
if [ -n "${FIXTURE_REPLACEMENT_RECIPE-}" ]; then
    [ "$*" = '-s -t 0 8' ]
    /bin/cat "$FIXTURE_REPLACEMENT_RECIPE" >"$FIXTURE/library/Application Support/org.voglang.voff/lifecycle-nono"
fi
if [ -n "${FIXTURE_REPLACEMENT_STANDARD_LAUNCHER-}" ]; then
    [ "$*" = '-s -t 0 8' ]
    /bin/cat "$FIXTURE_REPLACEMENT_STANDARD_LAUNCHER" >"$FIXTURE/library/Application Support/org.voglang.voff/launch-standard"
fi
if [ -n "${FIXTURE_REPLACEMENT_CLAUDE_PROFILE-}" ]; then
    [ "$*" = '-s -t 0 8' ]
    /bin/cat "$FIXTURE_REPLACEMENT_CLAUDE_PROFILE" >"$FIXTURE/library/Application Support/org.voglang.voff/claude-profile.json"
fi
if [ -n "${FIXTURE_REPLACEMENT_CLAUDE_LAUNCHER-}" ]; then
    [ "$*" = '-s -t 0 8' ]
    /bin/cat "$FIXTURE_REPLACEMENT_CLAUDE_LAUNCHER" >"$FIXTURE/library/Application Support/org.voglang.voff/launch-claude"
fi
exec /usr/bin/lockf "$@"
"#,
        );
        fixture.tool(
            "dscl",
            r#"
case "$2" in
    -read)
        case "$3" in
            /Users/voffworker) kind=user ;;
            /Groups/voffworker) kind=group ;;
            /Groups/com.apple.access_ssh)
                [[ "$1" = /Search || "$1" = /Local/Default ]]
                if [ ! -f "$FIXTURE/account/ssh-members" ]; then
                    if [[ "$1" = /Search && "${MALFORMED_EFFECTIVE_SSH_GROUP-}" = yes ]]; then
                        printf '%s\n' 'RecordName: com.apple.access_ssh'
                        exit 0
                    fi
                    printf '%s\n' 'eDSRecordNotFound' >&2
                    exit 1
                fi
                guid=10AB0000-0000-0000-0000-000000000001
                if [[ "${SSH_GROUP_DRIFT-}" = yes && "$1" = /Search ]]; then
                    guid=10AB0000-0000-0000-0000-000000000002
                fi
                printf 'AppleMetaNodeLocation: /Local/Default\nRecordName: com.apple.access_ssh\nGeneratedUID: %s\n' "$guid"
                exit 0
                ;;
            *) exit 90 ;;
        esac
        [[ "$1" = /Search || "$1" = /Local/Default ]]
        if [ -f "$FIXTURE/account/$kind" ]; then
            if [[ "$kind" = user && -n "${FIXTURE_PASSWORD-}" ]]; then
                sed "s/^Password: .*/Password: $FIXTURE_PASSWORD/" "$FIXTURE/account/$kind"
            else
                cat "$FIXTURE/account/$kind"
            fi
            if [[ "$kind" = user && "${FIXTURE_AUTHORITY-}" = yes ]]; then
                printf '%s\n' 'AuthenticationAuthority: ;ShadowHash;'
            fi
        else
            printf '%s\n' 'eDSRecordNotFound' >&2
            exit 1
        fi
        ;;
    -list)
        [ "$1" = /Search ]
        case "$3 $4" in
            "/Users UniqueID") kind=user ;;
            "/Groups PrimaryGroupID") kind=group ;;
            *) exit 91 ;;
        esac
        printf '%s\n' 'other 600'
        if [ -f "$FIXTURE/account/conflict" ]; then printf '%s\n' 'reserved 601'; fi
        if [ -f "$FIXTURE/account/$kind" ]; then printf '%s\n' 'voffworker 601'; fi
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
            r#"
case "$*" in
    'checkmembership -U voffworker -G admin')
        printf '%s\n' 'user is not a member of the group'
        ;;
    'checkmembership -U voffworker -G com.apple.access_ssh')
        [ -f "$FIXTURE/account/ssh-members" ] && [ -f "$FIXTURE/account/user" ]
        if grep -qx voffworker "$FIXTURE/account/ssh-members"; then
            printf '%s\n' 'user is a member of the group'
        else
            printf '%s\n' 'user is not a member of the group'
        fi
        ;;
    *) exit 95 ;;
esac
"#,
        );
        fixture.tool(
            "dseditgroup",
            r#"
[ "$*" = '-o edit -n /Local/Default -a voffworker -t user com.apple.access_ssh' ]
[ -f "$FIXTURE/account/ssh-members" ] && [ -f "$FIXTURE/account/user" ]
[ -f "$FIXTURE/library/Application Support/org.voglang.voff/.access.lock" ] && [ -f "$FIXTURE/library/Application Support/org.voglang.voff/worker.json" ]
printf '%s\n' "$*" >>"$FIXTURE/account/ssh-edits"
if [ "${FAIL_SSH_MEMBERSHIP_EDIT-}" = yes ]; then exit 96; fi
if [ "${IGNORE_SSH_MEMBERSHIP_EDIT-}" = yes ]; then exit 0; fi
! grep -qx voffworker "$FIXTURE/account/ssh-members"
printf '%s\n' voffworker >>"$FIXTURE/account/ssh-members"
"#,
        );
        fixture.tool(
            "launchctl",
            r#"
case "$*" in
    'print-disabled system') printf '%s\n' '"com.openssh.sshd" => disabled' ;;
    'print system/com.openssh.sshd') exit 1 ;;
    'print system/org.voglang.voff-enrollment')
        [ -f "$FIXTURE/account/previous-enrollment-loaded" ]
        ;;
    'print system/org.voglang.voff.enrollment')
        [ -f "$FIXTURE/account/enrollment-loaded" ] || exit 1
        printf '\tpath = %s\n\tpid = 2610\n' "$FIXTURE/library/LaunchDaemons/org.voglang.voff.enrollment.plist"
        ;;
    "bootstrap system $FIXTURE/library/LaunchDaemons/org.voglang.voff.enrollment.plist")
        [ -f "$FIXTURE/library/Application Support/org.voglang.voff/.access.lock" ] && [ -f "$FIXTURE/account/user" ]
        [ "$(cat "$FIXTURE/account/enrollment-owner")" = '601 601' ]
        [ "$(/usr/libexec/PlistBuddy -c 'Print :UserName' "$3")" = voffworker ]
        [ "$(/usr/libexec/PlistBuddy -c 'Print :GroupName' "$3")" = voffworker ]
        [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:0' "$3")" = "$FIXTURE/library/Application Support/org.voglang.voff/voff" ]
        [ "$(/usr/libexec/PlistBuddy -c 'Print :ProgramArguments:1' "$3")" = __enrollment-serve ]
        if [ "${FAIL_ENROLLMENT_BOOTSTRAP-}" = yes ]; then exit 99; fi
        : >"$FIXTURE/account/enrollment-loaded"
        printf '%s\n' "$*" >>"$FIXTURE/account/enrollment-starts"
        ;;
    'bootout system/org.voglang.voff.enrollment')
        [ -f "$FIXTURE/account/enrollment-loaded" ]
        "$FIXTURE/library/Application Support/org.voglang.voff/voff" __enrollment-serve --check
        ! "$FIXTURE/library/Application Support/org.voglang.voff/voff" __check-homebrew-read-group
        if [ "${FAIL_ENROLLMENT_BOOTOUT-}" = yes ]; then exit 99; fi
        rm "$FIXTURE/account/enrollment-loaded"
        printf '%s\n' "$*" >>"$FIXTURE/account/enrollment-stops"
        ;;
    *) printf '%s\n' "$*" >>"$FIXTURE/account/launchctl-changes"; exit 97 ;;
esac
"#,
        );
        fixture.tool(
            "lsof",
            r#"
[ "$*" = '-nP -a -p 2610 -iTCP:41773 -sTCP:LISTEN -Fn' ]
[ -f "$FIXTURE/account/enrollment-loaded" ]
[ "${FAIL_ENROLLMENT_LISTEN-no}" = no ]
printf '%s\n' 'p2610' 'n127.0.0.1:41773' 'n[::1]:41773'
if [ "${ONLY_LOOPBACK_ENROLLMENT-no}" = yes ]; then
    printf '%s\n' 'n*:41773' 'n100.63.1.2:41773' 'n100.128.1.2:41773' 'n[fd7a:115c:a1e1::2]:41773'
    exit 0
fi
if [ "${DELAY_ENROLLMENT_DISCOVERY-no}" = yes ] && [ ! -f "$FIXTURE/account/discovery-started" ]; then
    : >"$FIXTURE/account/discovery-started"
    exit 0
fi
printf '%s\n' 'n100.64.1.2:41773' 'n[fd7a:115c:a1e0::2]:41773'
"#,
        );
        fixture.tool("sleep", "[ \"$*\" = 0.25 ]");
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
if [ "${INTERRUPT_BEFORE_ACCESS-}" = yes ] && [ "${*: -1}" = "$FIXTURE/library/Application Support/org.voglang.voff/.access.lock" ]; then
    kill -TERM "$PPID"
    exit 143
fi
if [ "${FAIL_RECIPE_RENAME-no}" = yes ] && [ "$1" = -f ] &&
    [ "${*: -1}" = "$FIXTURE/library/Application Support/org.voglang.voff/lifecycle-nono" ]; then
    exit 96
fi
if [ "${FAIL_CLAUDE_LAUNCHER_RENAME-no}" = yes ] && [ "$1" = -f ] &&
    [ "${*: -1}" = "$FIXTURE/library/Application Support/org.voglang.voff/launch-claude" ]; then
    exit 96
fi
exec /bin/mv "$@"
"#,
        );
        fixture.tool(
            "sudo",
            r#"
case "$1 $2 $3 $4" in
    '-n -u #601 --')
        [ "$#" -eq 6 ]
        case "$5" in
            "$FIXTURE/library/Application Support/org.voglang.voff/launch-glm")
                [ "$6" = --check ] && [ "${FAIL_GLM_READINESS-no}" = no ]
                ;;
            "$FIXTURE/library/Application Support/org.voglang.voff/voff")
                supervisor=$FIXTURE/data/codex-supervisor
                [ "$(cat "$FIXTURE/account/codex-supervisor-owner")" = '601 601' ]
                printf '%s\n' "$6" >>"$FIXTURE/account/codex-calls"
                case "$6" in
                    __enroll-codex)
                        if [ ! -e "$supervisor/codex-login/auth.json" ]; then
                            [ -t 0 ]
                            umask 077
                            /bin/mkdir "$supervisor/codex-login"
                            printf 'INERT_worker_device_login\n' >"$supervisor/codex-login/auth.json"
                        fi
                        [ "${FAIL_CODEX_ENROLL-no}" = no ]
                        ;;
                    __refresh-codex) [ -f "$supervisor/codex-login/auth.json" ] ;;
                    *) exit 99 ;;
                esac
                ;;
            *) exit 99 ;;
        esac
        ;;
    '-n -u #501 --') shift 4; exec "$@" ;;
    *) exit 98 ;;
esac
"#,
        );

        fixture
    }

    fn tool(&self, name: &str, body: &str) {
        let path = self.root.join("commands").join(name);
        fs::write(&path, format!("#!/bin/bash\nset -eu\n{body}\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
    }

    fn interactive_claude(&self) -> Command {
        self.tool(
            "sudo",
            r#"
[[ "$1 $2 $3 $4" == '-n -u #501 --' ]]
shift 4
if [ "$1" = /bin/bash ]; then
    printf '%s\n' 501 >>"$FIXTURE/account/claude-setup-uid"
fi
exec "$@"
"#,
        );
        self.tool(
            "claude",
            r#"
[[ "$*" == setup-token && -t 0 && -t 1 && -t 2 ]]
[[ -z "${ANTHROPIC_API_KEY+x}${CLAUDE_CODE_OAUTH_TOKEN+x}" ]]
[[ "$PWD" == "$HOME" && "$CLAUDE_CONFIG_DIR" == "$HOME/config" ]]
fixture=${0%/*}/..
printf '%s\n' "$*" >>"$fixture/account/claude-calls"
printf '%s\n' 'fixture Claude setup finished'
"#,
        );
        let mut command = self.configured_command();
        command
            .arg("--claude")
            .env("SUDO_UID", "501")
            .env("ANTHROPIC_API_KEY", "INERT_caller_api_key")
            .env("CLAUDE_CODE_OAUTH_TOKEN", "INERT_caller_oauth_token");
        command
    }

    fn command_for(&self, binary: &Path) -> Command {
        self.command_for_recipe(binary, RECIPE)
    }

    fn command_for_recipe(&self, binary: &Path, recipe: &str) -> Command {
        let mut command = Command::new("/bin/bash");
        let launcher = fixture_launcher_body(CLAUDE_LAUNCHER, &self.root);
        command
            .env_clear()
            .env("FIXTURE", &self.root)
            .env("VOFF_CLI_VERSION", env!("CARGO_PKG_VERSION"))
            .args([
                "--noprofile",
                "--norc",
                "-c",
                &self.script,
                "provision-worker",
            ])
            .arg(binary)
            .args([
                recipe,
                PROFILE,
                &launcher,
                CREDENTIAL_READER,
                GLM_LAUNCHER,
                CODEX_LAUNCHER,
            ]);
        command
    }

    fn command(&self) -> Command {
        self.command_for(Path::new("/usr/bin/true"))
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
        if let Some(flag) = failure_flag {
            command.env(flag, "yes");
        }
        Self::confirm(&mut command)
    }

    fn confirm(command: &mut Command) -> Output {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        child.stdin.take().unwrap().write_all(b"yes\n").unwrap();
        child.wait_with_output().unwrap()
    }

    fn install(&self) -> PathBuf {
        self.root
            .join("library/Application Support/org.voglang.voff")
    }

    fn ssh_members(&self) -> String {
        fs::read_to_string(self.root.join("account/ssh-members")).unwrap()
    }

    fn ssh_edits(&self) -> usize {
        let edits = self.root.join("account/ssh-edits");
        if !edits.exists() {
            return 0;
        }
        fs::read_to_string(edits).unwrap().lines().count()
    }

    fn directory_edits(&self) -> String {
        let edits = self.root.join("account/directory-edits");
        if edits.exists() {
            return fs::read_to_string(edits).unwrap();
        }
        String::new()
    }

    fn set_managed_directory(&self, directory: &str, owner: &str, ids: &str, mode: u32) -> PathBuf {
        let path = self.root.join(directory);
        fs::write(self.root.join("account").join(owner), format!("{ids}\n")).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }
}

impl Drop for WorkerFixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

// Send each answer only after its prompt has appeared. Include terminal echo
// in the transcript so the credential test exercises the hidden-input promise.
fn provision_in_terminal(command: &mut Command, dialogue: &[(&str, &[u8])]) -> Output {
    let (mut master_fd, mut slave_fd) = (-1, -1);
    let result = unsafe {
        libc::openpty(
            &mut master_fd,
            &mut slave_fd,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    for fd in [master_fd, slave_fd] {
        let result = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
    }
    let mut master = unsafe { File::from_raw_fd(master_fd) };
    let slave = unsafe { File::from_raw_fd(slave_fd) };
    command
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(slave));
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 || libc::ioctl(0, libc::TIOCSCTTY.into(), 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    // Release the command's copies of the slave so the master receives EOF
    // when the child exits.
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    let deadline = Instant::now() + Duration::from_secs(30);
    let mut transcript = Vec::new();
    let mut answered = 0;
    let mut pending = dialogue.iter().peekable();
    let mut descriptor = libc::pollfd {
        fd: master.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    let mut buffer = [0; 4096];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let ready = unsafe { libc::poll(&mut descriptor, 1, remaining.as_millis() as libc::c_int) };
        if ready == 0 {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "provisioning terminal timed out: {}",
                String::from_utf8_lossy(&transcript)
            );
        }
        if ready == -1 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            panic!("poll terminal: {error}");
        }
        match master.read(&mut buffer) {
            Ok(0) => break,
            Ok(count) => transcript.extend_from_slice(&buffer[..count]),
            Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
            Err(error) => panic!("read terminal: {error}"),
        }
        if let Some((prompt, answer)) = pending.peek() {
            let next_prompt = transcript[answered..]
                .windows(prompt.len())
                .position(|bytes| bytes == prompt.as_bytes());
            if let Some(offset) = next_prompt {
                master.write_all(answer).unwrap();
                answered += offset + prompt.len();
                pending.next();
            }
        }
    }
    assert_eq!(
        pending.count(),
        0,
        "terminal exited before finishing dialogue: {}",
        String::from_utf8_lossy(&transcript)
    );
    Output {
        status: child.wait().unwrap(),
        stdout: transcript,
        stderr: Vec::new(),
    }
}

#[test]
fn provisioned_standard_launcher_passes_literal_arguments_through_nono() {
    let fixture = WorkerFixture::new();
    let result = fixture.run(None);
    assert!(result.status.success(), "{result:?}");
    let install = fixture.install();
    let id = "0123456789abcdef0123456789abcdef";
    let workspace = fixture.root.join("data/state/workspaces").join(id);
    let control = fixture.root.join("data/state/control").join(id);
    let profile = control.join("standard-profile.json");
    let job_path = "/fixture tools/bin:/usr/bin:/bin";
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&control).unwrap();
    fs::write(
        &profile,
        serde_json::json!({"environment": {"set_vars": {"VOFF_JOB_PATH": job_path}}}).to_string(),
    )
    .unwrap();
    // Stand in for the installed nono only inside this disposable fixture.
    fs::write(
        install.join("nono"),
        r#"#!/bin/bash
set -eu
[[ "$PWD" == "$HOME" && -z "${TMPDIR+x}${VOFF_JOB_PATH+x}" ]]
[[ "$PATH" == /usr/bin:/bin:/usr/sbin:/sbin ]]
[[ "$1" == wrap && "$2" == --silent && "$3" == --no-diagnostics ]]
[[ "$4" == --profile && "$5" == "${7%/workspaces/*}/control/${7##*/}/standard-profile.json" ]]
[[ "$6" == --workdir && "$7" == "$9" && "$8" == --allow ]]
[[ "${10}" == --block-net && "${11}" == -- && "${12}" == /bin/bash ]]
job_path=$(/usr/bin/perl -MJSON::PP -0777 -ne 'print decode_json($_)->{environment}{set_vars}{VOFF_JOB_PATH}' "$5")
if [ -n "$job_path" ]; then export VOFF_JOB_PATH="$job_path"; fi
shift 11
exec "$@"
"#,
    )
    .unwrap();
    let value = "two words; literal $HOME and *";
    let output = Command::new(install.join("launch-standard"))
        .env_clear()
        .env("TMPDIR", &workspace)
        .env("VOFF_JOB_PATH", "/inherited/path")
        .arg(&workspace)
        .arg(&profile)
        .args([
            "/bin/bash",
            "-ec",
            r#"
[[ "$PWD" == "$HOME" && "$PWD" == "$TMPDIR" ]]
[[ "$PATH" == "$2" && -z "${VOFF_JOB_PATH+x}" ]]
printf '%s' "$1"
"#,
            "fixture",
            value,
            job_path,
        ])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(output.stdout, value.as_bytes());

    let run = |workspace: &Path, profile: &Path| {
        Command::new(install.join("launch-standard"))
            .env_clear()
            .args([workspace, profile, Path::new("/usr/bin/true")])
            .output()
            .unwrap()
    };
    let other_control = fixture
        .root
        .join("data/state/control/00000000000000000000000000000000");
    let other_profile = other_control.join("standard-profile.json");
    fs::create_dir(&other_control).unwrap();
    fs::copy(&profile, &other_profile).unwrap();
    let rejected = run(&workspace, &other_profile);
    assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("managed standard profile"));

    fs::remove_file(&profile).unwrap();
    symlink(&other_profile, &profile).unwrap();
    let rejected = run(&workspace, &profile);
    assert_eq!(rejected.status.code(), Some(2), "{rejected:?}");
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("managed standard profile"));

    fs::remove_file(&profile).unwrap();
    fs::write(&profile, "{}").unwrap();
    let missing_path = run(&workspace, &profile);
    assert!(!missing_path.status.success(), "{missing_path:?}");
    assert!(String::from_utf8_lossy(&missing_path.stderr).contains("missing job PATH"));
}

#[test]
#[ignore = "requires macOS sandbox access and a user-owned Homebrew with nono, uv and rustup"]
fn provisioned_standard_profile_reads_homebrew_and_denies_shared_writes() {
    let nono = Path::new("/opt/homebrew/bin/nono");
    let uv = "/opt/homebrew/bin/uv";
    let rustup = "/opt/homebrew/bin/rustup";
    let brew = "/opt/homebrew/bin/brew";
    let fixture = WorkerFixture::new();
    for (program, args) in [
        (uv, &["--offline", "--no-config", "cache", "dir"][..]),
        (rustup, &["toolchain", "list"][..]),
        (brew, &["--version"][..]),
        (brew, &["--prefix", "uv"][..]),
    ] {
        let host = Command::new(program)
            .env_clear()
            .env("HOME", &fixture.root)
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .env("HOMEBREW_NO_AUTO_UPDATE", "1")
            .env("HOMEBREW_NO_ANALYTICS", "1")
            .args(args)
            .output()
            .unwrap();
        assert!(host.status.success(), "{program} {args:?}: {host:?}");
    }

    let result = WorkerFixture::confirm(
        fixture
            .command()
            .args(["--name", "FGX-test", "--nono"])
            .arg(nono),
    );
    assert!(result.status.success(), "{result:?}");
    let id = "0123456789abcdef0123456789abcdef";
    let workspace = fixture.root.join("data/state/workspaces").join(id);
    let control = fixture.root.join("data/state/control").join(id);
    let profile = control.join("standard-profile.json");
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&control).unwrap();
    fs::write(&profile, include_str!("../scripts/standard-profile.json")).unwrap();

    let run = |args: &[&str]| {
        Command::new(fixture.install().join("launch-standard"))
            .env_clear()
            .args([&workspace, &profile])
            .args(args)
            .output()
            .unwrap()
    };
    let tools = run(&[
        "/bin/bash",
        "-ec",
        r#"
[[ ! -r "$1" ]]
[[ "$(command -v uv)" == "$2" ]]
[[ "$(command -v rustup)" == "$3" ]]
[[ "$(command -v brew)" == "$4" ]]
export HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_ANALYTICS=1
[[ "$(brew --version)" == "Homebrew "* ]]
[[ "$(brew --prefix uv)" == /opt/homebrew/opt/uv ]]
[[ "$(XDG_CACHE_HOME="$PWD/cache" uv --offline --no-config cache dir)" == "$PWD/cache/uv" ]]
rustup toolchain list
"#,
        "fixture",
        profile.to_str().unwrap(),
        uv,
        rustup,
        brew,
    ]);
    assert!(tools.status.success(), "{tools:?}");
    assert_eq!(tools.stdout, b"no installed toolchains\n");

    // Opening an existing file without create, truncate, or write leaves
    // Homebrew untouched. Prove the host can open it before testing nono.
    let request_write_access = [
        "/usr/bin/perl",
        "-MFcntl=O_WRONLY",
        "-e",
        r#"sysopen my $file, $ARGV[0], O_WRONLY or die "$ARGV[0]: $!\n""#,
        brew,
    ];
    let host = Command::new(request_write_access[0])
        .env_clear()
        .args(&request_write_access[1..])
        .output()
        .unwrap();
    assert!(host.status.success(), "{host:?}");
    let denied = run(&request_write_access);
    assert!(!denied.status.success(), "{denied:?}");
    let diagnostic = String::from_utf8_lossy(&denied.stderr);
    assert!(
        diagnostic.contains(brew)
            && (diagnostic.contains("Permission denied")
                || diagnostic.contains("Operation not permitted")),
        "{diagnostic}"
    );
}

#[test]
fn worker_upgrades_only_the_exact_reviewed_standard_launcher() {
    let fixture = WorkerFixture::new();
    let result = fixture.run(None);
    assert!(result.status.success(), "{result:?}");
    let install = fixture.install();
    let installed = install.join("launch-standard");
    let bundled = fs::read(&installed).unwrap();
    let previous = format!(
        r#"#!/bin/bash
set -eu
[ "$#" -ge 2 ] || exit 2
workspace=$1
shift
case "$workspace" in /*) ;; *) exit 2 ;; esac
export HOME="{home}" PATH=/usr/bin:/bin:/usr/sbin:/sbin LC_ALL=C
unset TMPDIR
cd "$HOME"
exec "{install}/nono" wrap --silent --no-diagnostics --profile "{install}/lifecycle-profile.json" \
    --workdir "$workspace" --allow "$workspace" --block-net -- /bin/bash --noprofile --norc -ec '
        cd -- "$1"
        shift
        export HOME="$PWD" TMPDIR="$PWD"
        exec -- "$@"
    ' voff-standard "$workspace" "$@"
"#,
        install = install.display(),
        home = fixture.root.join("data/home").display(),
    );
    let previous_0_1_23 = previous.replace(
        "        exec -- \"$@\"",
        "        export PATH=/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin\n        exec -- \"$@\"",
    );
    fs::write(&installed, &previous_0_1_23).unwrap();

    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Replace standard launcher"),
        "{plan}"
    );
    assert!(
        plan.contains("The submitted standard profile supplies the job PATH"),
        "{plan}"
    );
    assert!(
        plan.contains(&format!(
            "Installed standard launcher SHA-256 {:x}",
            Sha256::digest(&previous_0_1_23)
        )),
        "{plan}"
    );
    assert_eq!(fs::read_to_string(&installed).unwrap(), previous_0_1_23);

    let edited = previous.trim_end_matches('\n');
    fs::write(&installed, edited).unwrap();
    let refused = fixture.run(None);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("existing file differs"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), edited);

    fs::write(&installed, &previous).unwrap();
    let replacement = fixture.root.join("replacement-standard-launcher");
    fs::write(&replacement, &bundled).unwrap();
    let raced = WorkerFixture::confirm(
        fixture
            .configured_command()
            .env("FIXTURE_REPLACEMENT_STANDARD_LAUNCHER", &replacement),
    );
    assert!(!raced.status.success(), "{raced:?}");
    assert!(String::from_utf8_lossy(&raced.stderr)
        .contains("installed standard launcher changed after preview"));
    assert_eq!(fs::read(&installed).unwrap(), bundled);

    for previous in [&previous, &previous_0_1_23] {
        fs::write(&installed, previous).unwrap();
        let mut previous_file = File::open(&installed).unwrap();
        let applied = fixture.run(None);
        assert!(applied.status.success(), "{applied:?}");
        assert_eq!(fs::read(&installed).unwrap(), bundled);
        assert_eq!(fs::metadata(&installed).unwrap().mode() & 0o7777, 0o755);
        let mut previous_contents = String::new();
        previous_file
            .read_to_string(&mut previous_contents)
            .unwrap();
        assert_eq!(&previous_contents, previous);
    }

    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("No changes applied."));
}

#[test]
fn worker_upgrades_only_the_reviewed_claude_launcher_and_resumes_after_interruption() {
    let fixture = WorkerFixture::new();
    let source = fixture.root.join("private setup token");
    let token = "sk-ant-oat01-INERT_upgrade_fixture\n";
    fs::write(&source, token).unwrap();
    fs::set_permissions(&source, Permissions::from_mode(0o600)).unwrap();
    let initial = WorkerFixture::confirm(
        fixture
            .configured_command()
            .arg("--claude-token-file")
            .arg(&source),
    );
    assert!(initial.status.success(), "{initial:?}");

    let install = fixture.install();
    let installed = install.join("launch-claude");
    let historical_profile = install.join("claude-profile.json");
    let controller = install.join("voff");
    let installed_token = install.join("claude-token");
    let token_inode = installed_token.metadata().unwrap().ino();
    let bundled = fs::read_to_string(&installed).unwrap();
    let previous = render_claude_launcher(
        &fixture_launcher_body(CLAUDE_LAUNCHER_0_1_27, &fixture.root),
        &install,
        &fixture.root.join("data"),
    );
    let previous_policy = render_claude_profile(CLAUDE_PROFILE_0_1_25, &fixture.root);
    assert!(!historical_profile.exists());
    fs::write(&historical_profile, &previous_policy).unwrap();
    fs::set_permissions(&historical_profile, Permissions::from_mode(0o644)).unwrap();
    let policy_inode = historical_profile.metadata().unwrap().ino();
    let previous_controller = br#"#!/bin/sh
case "$*" in
    '__enrollment-serve --check'|'__enrollment-serve --check-host-key'|'__check-job-logs'|'__check-snapshot-stage'|'__check-standard-exec'|'__check-standard-profile'|'__check-standard-homebrew-tools'|'__check-homebrew-read-group'|'__check-job-cancel'|'__check-event-watch'|'__check-claude-broker') exit 0 ;;
    *) exit 1 ;;
esac
"#;
    fs::write(&installed, &previous).unwrap();
    fs::write(&controller, previous_controller).unwrap();

    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    for expected in [
        "Both modes use the submitted per-job profile",
        "The default profiles grant read-only Homebrew access",
        &format!("Claude broker launcher at {}", installed.display()),
        &format!(
            "Historical Claude policy at {}",
            historical_profile.display()
        ),
        &format!("Dedicated Claude token at {}", installed_token.display()),
        &format!(
            "Installed controller SHA-256 {:x}",
            Sha256::digest(previous_controller)
        ),
        &format!(
            "Installed Claude launcher SHA-256 {:x}",
            Sha256::digest(&previous)
        ),
        &format!(
            "Bundled Claude launcher SHA-256 {:x}",
            Sha256::digest(&bundled)
        ),
    ] {
        assert!(plan.contains(expected), "{plan}");
    }
    assert_eq!(
        summary_rows(&plan, PREVIEW_END),
        [
            "Replace controller and Claude launcher",
            "Restart enrollment listener",
            "Keep Claude token and Remote Login access",
        ],
        "{plan}"
    );
    assert_eq!(fs::read_to_string(&installed).unwrap(), previous);
    assert_eq!(fs::read(&controller).unwrap(), previous_controller);

    for edited in [
        previous.trim_end_matches('\n').to_owned(),
        previous.replace("state=", "state=/other"),
    ] {
        fs::write(&installed, &edited).unwrap();
        let refused = fixture
            .configured_command()
            .arg("--preview")
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{refused:?}");
        assert!(String::from_utf8_lossy(&refused.stderr).contains(&format!(
            "existing file differs from the requested installation at {}",
            installed.display()
        )));
        assert_eq!(fs::read_to_string(&installed).unwrap(), edited);
        assert_eq!(fs::read(&controller).unwrap(), previous_controller);
    }

    fs::write(&installed, &previous).unwrap();
    let replacement = fixture.root.join("replacement-claude-launcher");
    fs::write(&replacement, &bundled).unwrap();
    let raced = WorkerFixture::confirm(
        fixture
            .configured_command()
            .env("FIXTURE_REPLACEMENT_CLAUDE_LAUNCHER", &replacement),
    );
    assert!(!raced.status.success(), "{raced:?}");
    assert!(String::from_utf8_lossy(&raced.stderr)
        .contains("installed Claude launcher changed after preview"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), bundled);
    assert_eq!(fs::read(&controller).unwrap(), previous_controller);

    fs::write(&installed, &previous).unwrap();
    let later_policy = render_claude_profile(CLAUDE_PROFILE_0_1_27, &fixture.root);
    fs::write(&replacement, &later_policy).unwrap();
    let raced = WorkerFixture::confirm(
        fixture
            .configured_command()
            .env("FIXTURE_REPLACEMENT_CLAUDE_PROFILE", &replacement),
    );
    assert!(!raced.status.success(), "{raced:?}");
    assert!(String::from_utf8_lossy(&raced.stderr)
        .contains("historical Claude policy changed after preview"));
    assert_eq!(fs::read(&controller).unwrap(), previous_controller);
    fs::write(&historical_profile, &previous_policy).unwrap();

    let unsupported = WorkerFixture::confirm(fixture.command_for(&controller).args([
        "--name",
        "FGX-test",
        "--nono",
        "/usr/bin/true",
    ]));
    assert!(!unsupported.status.success(), "{unsupported:?}");
    assert!(String::from_utf8_lossy(&unsupported.stderr)
        .contains("supplied controller does not support submitted Claude profiles"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), previous);
    assert_eq!(fs::read(&controller).unwrap(), previous_controller);

    let interrupted = fixture.run(Some("FAIL_CLAUDE_LAUNCHER_RENAME"));
    assert!(!interrupted.status.success(), "{interrupted:?}");
    assert!(String::from_utf8_lossy(&interrupted.stderr)
        .contains("cannot replace the installed Claude launcher"));
    assert_eq!(fs::read_to_string(&installed).unwrap(), previous);
    assert_eq!(
        fs::read(&controller).unwrap(),
        fs::read("/usr/bin/true").unwrap()
    );
    assert!(!fixture.root.join("account/enrollment-loaded").exists());

    let mut previous_file = File::open(&installed).unwrap();
    let resumed = fixture.run(None);
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(fs::read_to_string(&installed).unwrap(), bundled);
    assert_eq!(installed.metadata().unwrap().mode() & 0o7777, 0o755);
    assert!(fixture.root.join("account/enrollment-loaded").is_file());
    let mut previous_contents = String::new();
    previous_file
        .read_to_string(&mut previous_contents)
        .unwrap();
    assert_eq!(previous_contents, previous);

    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    let plan = String::from_utf8_lossy(&repeated.stdout);
    assert_eq!(
        summary_rows(&plan, APPLY_PLAN_PROMPT),
        [
            "Verify managed files and restore missing items",
            "Keep Claude token and Remote Login access",
        ],
        "{plan}"
    );
    assert!(plan.contains("No changes applied."), "{plan}");
    assert_eq!(installed_token.metadata().unwrap().ino(), token_inode);
    assert_eq!(installed_token.metadata().unwrap().mode() & 0o7777, 0o640);
    assert_eq!(fs::read_to_string(&installed_token).unwrap(), token);
    assert_eq!(historical_profile.metadata().unwrap().ino(), policy_inode);
    assert_eq!(
        fs::read_to_string(&historical_profile).unwrap(),
        previous_policy
    );
}

#[test]
fn claude_token_import_retention_and_rotation_are_private() {
    let fixture = WorkerFixture::new();
    let source = fixture.root.join("private setup token");
    let installed = fixture.install().join("claude-token");
    let first = "sk-ant-oat01-INERT_test_first\n";
    let second = "sk-ant-oat01-INERT_test_second\n";
    let invalid = "INERT_invalid_input_keep_private\n";
    fs::write(&source, first).unwrap();
    fs::set_permissions(&source, Permissions::from_mode(0o600)).unwrap();
    let command = || {
        let mut command = fixture.configured_command();
        command.arg("--claude-token-file").arg(&source);
        command
    };
    let assert_private = |output: &Output| {
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for secret in [first, second, invalid] {
            assert!(!rendered.contains(secret.trim()), "{rendered}");
            assert!(!rendered.contains(&format!("{:x}", Sha256::digest(secret))));
            assert!(!rendered.contains(&format!("{:x}", Sha256::digest(secret.trim()))));
        }
    };

    let preview = command().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Import Claude token"),
        "{plan}"
    );
    assert_private(&preview);
    assert!(!installed.exists());

    let applied = WorkerFixture::confirm(&mut command());
    assert!(applied.status.success(), "{applied:?}");
    assert_private(&applied);
    assert_eq!(fs::read_to_string(&installed).unwrap(), first);
    let meta = installed.metadata().unwrap();
    assert_eq!(meta.mode() & 0o777, 0o640);
    assert_eq!(meta.nlink(), 1);

    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    let plan = String::from_utf8_lossy(&repeated.stdout);
    assert!(
        summary_rows(&plan, APPLY_PLAN_PROMPT)
            .contains(&"Keep Claude token and Remote Login access"),
        "{plan}"
    );
    assert_private(&repeated);
    assert_eq!(installed.metadata().unwrap().ino(), meta.ino());

    fs::write(&source, invalid).unwrap();
    let rejected = WorkerFixture::confirm(&mut command());
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(
        String::from_utf8_lossy(&rejected.stderr).contains("expected one Claude OAuth setup token")
    );
    assert_private(&rejected);
    assert_eq!(installed.metadata().unwrap().ino(), meta.ino());
    assert_eq!(fs::read_to_string(&installed).unwrap(), first);

    fs::write(&source, second.trim_end()).unwrap();
    let rotated = WorkerFixture::confirm(&mut command());
    assert!(rotated.status.success(), "{rotated:?}");
    let plan = String::from_utf8_lossy(&rotated.stdout);
    assert!(
        summary_rows(&plan, APPLY_PLAN_PROMPT).contains(&"Rotate Claude token"),
        "{plan}"
    );
    assert_private(&rotated);
    assert_ne!(installed.metadata().unwrap().ino(), meta.ino());
    assert_eq!(fs::read_to_string(&installed).unwrap(), second);
}

#[test]
fn codex_enrollment_is_explicit_and_resumes_without_copying_a_login() {
    let fixture = WorkerFixture::new();
    let supervisor = fixture.root.join("data/codex-supervisor");
    let auth = supervisor.join("codex-login/auth.json");
    let marker = fixture.install().join("codex-enrolled");
    let calls = fixture.root.join("account/codex-calls");
    let command = || {
        let mut command = fixture.configured_command();
        command.arg("--codex");
        command
    };

    let missing_cli = command().arg("--preview").output().unwrap();
    assert!(missing_cli.status.success(), "{missing_cli:?}");
    let plan = String::from_utf8_lossy(&missing_cli.stdout);
    assert!(plan.contains("Install the Codex CLI"), "{plan}");
    assert!(plan.contains("Codex device authorization"), "{plan}");
    assert!(!supervisor.exists() && !calls.exists());

    let cli = fixture.root.join("arm-homebrew-codex");
    fs::write(&cli, "#!/bin/sh\nexit 99\n").unwrap();
    fs::set_permissions(cli, Permissions::from_mode(0o755)).unwrap();
    let missing_terminal = WorkerFixture::confirm(&mut command());
    assert!(!missing_terminal.status.success(), "{missing_terminal:?}");
    assert!(String::from_utf8_lossy(&missing_terminal.stderr).contains("interactive terminal"));
    assert!(!fixture.install().exists());

    let cancelled = run_in_terminal(&mut command(), b"no\n");
    assert!(cancelled.status.success(), "{cancelled:?}");
    assert!(!supervisor.exists() && !calls.exists());

    let base_worker = fixture.run(None);
    assert!(base_worker.status.success(), "{base_worker:?}");
    assert!(!supervisor.exists() && !marker.exists());
    assert!(fixture.install().join("launch-codex").is_file());

    let interrupted = run_in_terminal(command().env("FAIL_CODEX_ENROLL", "yes"), b"yes\n");
    assert!(!interrupted.status.success(), "{interrupted:?}");
    assert!(auth.is_file() && !marker.exists());
    assert_eq!(auth.metadata().unwrap().permissions().mode() & 0o777, 0o600);
    let inode = auth.metadata().unwrap().ino();

    let resumed = WorkerFixture::confirm(&mut command());
    assert!(resumed.status.success(), "{resumed:?}");
    assert_eq!(
        fs::read_to_string(&marker).unwrap(),
        "voff-codex-enrollment-v1\n"
    );
    assert_eq!(
        marker.metadata().unwrap().permissions().mode() & 0o777,
        0o644
    );

    let retained = WorkerFixture::confirm(&mut command());
    assert!(retained.status.success(), "{retained:?}");
    assert!(String::from_utf8_lossy(&retained.stdout).contains("No changes applied."));
    assert_eq!(
        fs::read_to_string(calls).unwrap(),
        "__enroll-codex\n__enroll-codex\n__refresh-codex\n"
    );
    assert_eq!(auth.metadata().unwrap().ino(), inode);
    for output in [interrupted, resumed, retained] {
        assert!(!String::from_utf8_lossy(&output.stdout).contains("INERT_worker_device_login"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("INERT_worker_device_login"));
    }
}

#[test]
fn glm_key_import_retries_readiness_failure_and_rotates_privately() {
    let fixture = WorkerFixture::new();
    let source = fixture.root.join("private Z.ai key");
    let installed = fixture.install().join("glm-token");
    let first = "INERT_fixture.initial_key\n";
    let second = "INERT_fixture.rotated_key\n";
    let invalid = "INERT_fixture.first_key\nINERT_fixture.extra_key\n";
    fs::write(&source, first).unwrap();
    let command = || {
        let mut command = fixture.configured_command();
        command.arg("--glm-key-file").arg(&source);
        command
    };
    let assert_private = |output: &Output| {
        let rendered = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        for secret in [first, second, invalid] {
            for line in secret.lines() {
                assert!(!rendered.contains(line), "{rendered}");
            }
            assert!(!rendered.contains(&format!("{:x}", Sha256::digest(secret))));
        }
    };

    fs::set_permissions(&source, Permissions::from_mode(0o644)).unwrap();
    let shared = command().arg("--preview").output().unwrap();
    assert!(!shared.status.success(), "{shared:?}");
    fs::set_permissions(&source, Permissions::from_mode(0o600)).unwrap();
    let preview = command().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Import Z.ai API key"),
        "{plan}"
    );
    assert!(!fixture.install().exists());
    assert_private(&preview);

    let unavailable = WorkerFixture::confirm(command().env("FAIL_GLM_READINESS", "yes"));
    assert!(!unavailable.status.success(), "{unavailable:?}");
    assert!(String::from_utf8_lossy(&unavailable.stderr).contains("Install Pi and Node.js"));
    assert!(!installed.exists());
    assert_private(&unavailable);

    let applied = WorkerFixture::confirm(&mut command());
    assert!(applied.status.success(), "{applied:?}");
    assert_private(&applied);
    assert_eq!(fs::read_to_string(&installed).unwrap(), first);
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/glm-token-owner")).unwrap(),
        "0 601\n"
    );
    let metadata = installed.metadata().unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o640);
    assert_eq!(metadata.nlink(), 1);

    let retained = WorkerFixture::confirm(fixture.configured_command().arg("--glm"));
    let repeated = WorkerFixture::confirm(&mut command());
    for output in [retained, repeated] {
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("Worker already provisioned."));
        assert_private(&output);
    }
    assert_eq!(installed.metadata().unwrap().ino(), metadata.ino());

    fs::write(&source, invalid).unwrap();
    let rejected = WorkerFixture::confirm(&mut command());
    assert!(!rejected.status.success(), "{rejected:?}");
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("expected one Z.ai API key"));
    assert_private(&rejected);
    assert_eq!(fs::read_to_string(&installed).unwrap(), first);

    fs::write(&source, second.trim_end()).unwrap();
    let rotated = WorkerFixture::confirm(&mut command());
    assert!(rotated.status.success(), "{rotated:?}");
    assert_private(&rotated);
    assert_ne!(installed.metadata().unwrap().ino(), metadata.ino());
    assert_eq!(fs::read_to_string(&installed).unwrap(), second);
}

#[test]
fn interactive_glm_hides_key_and_leaves_preview_and_cancellation_read_only() {
    const KEY_PROMPT: &str = "Paste the Z.ai API key (input hidden), then press Return:";
    let fixture = WorkerFixture::new();
    let command = || {
        let mut command = fixture.configured_command();
        command.arg("--glm");
        command
    };
    let preview = command().arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Set up Z.ai API key"),
        "{plan}"
    );
    assert!(!plan.contains(KEY_PROMPT), "{plan}");

    let missing_terminal = command().output().unwrap();
    assert!(!missing_terminal.status.success(), "{missing_terminal:?}");
    assert!(String::from_utf8_lossy(&missing_terminal.stderr).contains("--glm-key-file FILE"));

    let declined = provision_in_terminal(&mut command(), &[(APPLY_PLAN_PROMPT, b"n\n")]);
    assert!(declined.status.success(), "{declined:?}");
    let cancelled = provision_in_terminal(
        &mut command(),
        &[(APPLY_PLAN_PROMPT, b"yes\n"), (KEY_PROMPT, b"\x04")],
    );
    assert!(!cancelled.status.success(), "{cancelled:?}");
    assert!(!fixture.install().exists());

    let key = "INERT_fixture.interactive_key\n";
    let applied = provision_in_terminal(
        &mut command(),
        &[(APPLY_PLAN_PROMPT, b"yes\n"), (KEY_PROMPT, key.as_bytes())],
    );
    assert!(applied.status.success(), "{applied:?}");
    assert!(!String::from_utf8_lossy(&applied.stdout).contains(key.trim()));
    assert_eq!(
        fs::read_to_string(fixture.install().join("glm-token")).unwrap(),
        key
    );
}

const APPLY_PLAN_PROMPT: &str = "Apply this plan?";
const PREVIEW_END: &str = "Preview only. No changes applied.";
const SUMMARY_HEADING: &str = concat!("\nSummary (voff v", env!("CARGO_PKG_VERSION"), ")\n");
const CLAUDE_TOKEN_PROMPT: &str =
    "Paste the Claude setup token (input hidden). Finish with Return on an empty line:";

fn summary_rows<'a>(plan: &'a str, ending: &str) -> Vec<&'a str> {
    let (details, summary) = plan.split_once(SUMMARY_HEADING).expect(plan);
    let (summary, rest) = summary.split_once(ending).expect(plan);
    assert!(summary.ends_with('\n'), "{plan}");
    assert!(
        !details.contains(ending) && !rest.contains(ending),
        "{plan}"
    );
    summary.trim_end().lines().map(str::trim_start).collect()
}

#[test]
fn interactive_claude_preview_and_decline_do_not_run_setup() {
    let fixture = WorkerFixture::new();
    let preview = fixture
        .interactive_claude()
        .env_remove("SUDO_UID")
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Set up Claude token"),
        "{plan}"
    );

    let declined = provision_in_terminal(
        &mut fixture.interactive_claude(),
        &[(APPLY_PLAN_PROMPT, b"n\n")],
    );
    assert!(declined.status.success(), "{declined:?}");
    assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
    assert!(!fixture.root.join("account/claude-calls").exists());
    assert!(!fixture.install().exists());
}

#[test]
fn interactive_claude_installs_a_hidden_paste_and_retains_it_on_rerun() {
    let fixture = WorkerFixture::new();
    let token_parts = ["sk-ant-oat01-INERT_wrapped_", "interactive_token_tail"];
    let token = token_parts.concat();
    let pasted = format!(
        "export CLAUDE_CODE_OAUTH_TOKEN='{}\n{}'\n\n",
        token_parts[0], token_parts[1]
    );
    let installed = fixture.install().join("claude-token");
    let applied = provision_in_terminal(
        &mut fixture.interactive_claude(),
        &[
            (APPLY_PLAN_PROMPT, b"yes\n"),
            (CLAUDE_TOKEN_PROMPT, pasted.as_bytes()),
        ],
    );
    assert!(applied.status.success(), "{applied:?}");
    let transcript = String::from_utf8_lossy(&applied.stdout);
    assert!(
        transcript.contains("fixture Claude setup finished"),
        "{transcript}"
    );
    for part in token_parts {
        assert!(!transcript.contains(part), "{transcript}");
    }
    assert!(!transcript.contains(&format!("{:x}", Sha256::digest(&token))));
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/claude-setup-uid")).unwrap(),
        "501\n"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/claude-calls")).unwrap(),
        "setup-token\n"
    );
    let stored = format!("{token}\n");
    assert_eq!(fs::read_to_string(&installed).unwrap(), stored);
    let metadata = installed.metadata().unwrap();
    assert_eq!(metadata.mode() & 0o777, 0o640);
    assert_eq!(metadata.nlink(), 1);

    let retained = WorkerFixture::confirm(fixture.interactive_claude().env_remove("SUDO_UID"));
    assert!(retained.status.success(), "{retained:?}");
    let plan = String::from_utf8_lossy(&retained.stdout);
    assert!(
        summary_rows(&plan, APPLY_PLAN_PROMPT)
            .contains(&"Keep Claude token and Remote Login access"),
        "{plan}"
    );
    assert!(!plan.contains(CLAUDE_TOKEN_PROMPT), "{plan}");
    assert!(!plan.contains(&token), "{plan}");
    assert_eq!(installed.metadata().unwrap().ino(), metadata.ino());
    assert_eq!(fs::read_to_string(&installed).unwrap(), stored);
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/claude-calls")).unwrap(),
        "setup-token\n"
    );
}

#[test]
fn first_interactive_claude_setup_requires_a_terminal() {
    let fixture = WorkerFixture::new();
    let rejected = fixture.interactive_claude().output().unwrap();
    assert!(!rejected.status.success(), "{rejected:?}");
    let diagnostic = String::from_utf8_lossy(&rejected.stderr);
    assert!(diagnostic.contains("terminal"), "{diagnostic}");
    assert!(diagnostic.contains("--claude-token-file"), "{diagnostic}");
    assert!(!fixture.root.join("account/claude-calls").exists());
    assert!(!fixture.install().exists());
}

#[test]
fn cancelled_and_invalid_claude_pastes_do_not_publish_or_echo() {
    let fixture = WorkerFixture::new();
    let rejected = provision_in_terminal(
        &mut fixture.interactive_claude(),
        &[
            (APPLY_PLAN_PROMPT, b"yes\n"),
            (CLAUDE_TOKEN_PROMPT, b"INERT_invalid_secret_value\n\n"),
            (CLAUDE_TOKEN_PROMPT, b"\x04"),
        ],
    );
    assert!(!rejected.status.success(), "{rejected:?}");
    let transcript = String::from_utf8_lossy(&rejected.stdout);
    assert!(
        transcript.contains("Expected one Claude OAuth setup token"),
        "{transcript}"
    );
    assert!(
        transcript.contains("cancelled while reading the token"),
        "{transcript}"
    );
    assert!(
        !transcript.contains("INERT_invalid_secret_value"),
        "{transcript}"
    );
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/claude-calls")).unwrap(),
        "setup-token\n"
    );
    assert!(!fixture.install().exists());
    assert!(!fixture.root.join("account/user").exists());
}

#[test]
fn interactive_claude_conflicts_with_token_file() {
    let fixture = WorkerFixture::new();
    let rejected = fixture
        .interactive_claude()
        .args(["--preview", "--claude-token-file"])
        .arg(fixture.root.join("unused-token-file"))
        .output()
        .unwrap();
    assert!(!rejected.status.success(), "{rejected:?}");
    let diagnostic = String::from_utf8_lossy(&rejected.stderr);
    assert!(
        diagnostic.contains("--claude and --claude-token-file cannot be used together"),
        "{diagnostic}"
    );
    assert!(!fixture.root.join("account/claude-calls").exists());
    assert!(!fixture.install().exists());
}

#[test]
fn claude_token_source_rejects_shared_and_linked_files() {
    let fixture = WorkerFixture::new();
    let source = fixture.root.join("readonly-token");
    fs::write(&source, "sk-ant-oat01-INERT_fixture\n").unwrap();
    fs::set_permissions(&source, Permissions::from_mode(0o644)).unwrap();
    let preview = |path: &Path| {
        fixture
            .configured_command()
            .args(["--preview", "--claude-token-file"])
            .arg(path)
            .output()
            .unwrap()
    };
    let shared = preview(&source);
    assert!(!shared.status.success(), "{shared:?}");
    fs::set_permissions(&source, Permissions::from_mode(0o400)).unwrap();
    assert!(preview(&source).status.success());

    let alias = fixture.root.join("alias-token");
    symlink(&source, &alias).unwrap();
    assert!(!preview(&alias).status.success());
    fs::remove_file(&alias).unwrap();
    fs::hard_link(&source, &alias).unwrap();
    let linked = preview(&source);
    assert!(!linked.status.success(), "{linked:?}");
    assert!(!fixture.install().exists());
}

#[test]
fn provisioned_claude_launcher_validates_handoff_and_scrubs_environment() {
    let fixture = WorkerFixture::new();
    let result = fixture.run(None);
    assert!(result.status.success(), "{result:?}");
    fixture.tool("claude", "exit 0");
    let install = fixture.install();
    assert!(!install.join("claude-profile.json").exists());
    let workspace = fixture
        .root
        .join("data/state/workspaces/00000000000000000000000000000001");
    fs::create_dir_all(&workspace).unwrap();
    let control = fixture
        .root
        .join("data/state/control/00000000000000000000000000000001");
    fs::create_dir_all(&control).unwrap();
    let profile = control.join("claude-profile.json");
    let profile_bytes = b"synthetic admitted profile\n";
    fs::write(&profile, profile_bytes).unwrap();
    fs::set_permissions(&profile, Permissions::from_mode(0o600)).unwrap();
    let launcher = install.join("launch-claude");
    let nono = install.join("nono");
    let fake_nono = r#"#!/bin/bash
set -eu
fixture=$(cd "${0%/*}/../../.." && pwd -P)
expected_profile=$fixture/data/state/control/00000000000000000000000000000001/claude-profile.json
[ "$PWD" = "$fixture/data/home" ]
[[ -z "${BASH_ENV+x}${ANTHROPIC_API_KEY+x}${ANTHROPIC_BASE_URL+x}${SSH_AUTH_SOCK+x}${NONO_ALLOW_DOMAIN+x}" ]]
if [ "$1" = profile ]; then
    [[ "$2" = validate && "$3" = "$expected_profile" ]]
    [[ "$(/bin/cat "$3")" = 'synthetic admitted profile' ]]
    exit
fi
[[ "$HOME" == "$TMPDIR" && "$HOME" == */data/claude-supervisor ]]
[[ "$1" == run && "$2" == --silent && "$3" == --no-diagnostics ]]
[[ "$4" == --no-audit && "$5" == --no-rollback && "$6" == --strict-broker-path ]]
[[ "$7" == --profile && "$8" == "$expected_profile" ]]
[[ "$9" == --workdir && "${10}" == "${12}" && "${11}" == --allow && "${13}" == -- ]]
shift 13
# The real nono denies this directory in the child. Hide it in this fixture.
/bin/mv "$HOME" "$HOME.hidden"
export NONO_PROXY_TOKEN=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
export CLAUDE_CODE_OAUTH_TOKEN=sk-ant-oat01-$NONO_PROXY_TOKEN VOFF_CLAUDE_BASE_URL=FIXTURE_BASE
exec "$@"
"#;
    let command = || {
        let mut command = Command::new(&launcher);
        command
            .env_clear()
            .current_dir(&workspace)
            .env("BASH_ENV", workspace.join("host-init"))
            .env("ANTHROPIC_API_KEY", "host-secret")
            .env("ANTHROPIC_BASE_URL", "https://example.invalid")
            .env("SSH_AUTH_SOCK", "host-socket")
            .env("NONO_ALLOW_DOMAIN", "*");
        command
    };
    fs::write(workspace.join("host-init"), "exit 98\n").unwrap();
    fs::write(&nono, "#!/bin/bash\nexit 99\n").unwrap();
    let ready = command().arg("--check").output().unwrap();
    assert!(ready.status.success(), "{ready:?}");
    assert_eq!(ready.stdout, b"voff-claude-profile-v1\n");
    fs::write(
        &nono,
        fake_nono.replace("FIXTURE_BASE", "http://127.0.0.1:41703/voff_claude"),
    )
    .unwrap();
    let check_profile = |file: &Path| command().arg("--check").arg(file).output().unwrap();
    let ready = check_profile(&profile);
    assert!(ready.status.success(), "{ready:?}");
    assert_eq!(ready.stdout, b"voff-claude-profile-v1\n");

    fs::write(&profile, b"synthetic rejected profile\n").unwrap();
    let refused = check_profile(&profile);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("the installed nono cannot validate the submitted Claude profile"));
    fs::write(&profile, profile_bytes).unwrap();

    let child = |file: &Path, program| {
        command()
            .arg(&workspace)
            .arg(file)
            .args(["/bin/bash", "-ec", program, "fixture", "literal $HOME *"])
            .output()
            .unwrap()
    };
    let alternate = control.with_file_name("00000000000000000000000000000002");
    fs::create_dir(&alternate).unwrap();
    let alternate_profile = alternate.join("claude-profile.json");
    fs::write(&alternate_profile, profile_bytes).unwrap();
    let refused = child(&alternate_profile, "printf 'unexpected child'");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("expected the managed Claude profile for this job"));

    let control_alias = control.with_file_name("00000000000000000000000000000003");
    symlink(&control, &control_alias).unwrap();
    let refused = check_profile(&control_alias.join("claude-profile.json"));
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("expected the managed Claude profile for this job"));

    fs::remove_file(&profile).unwrap();
    symlink(&alternate_profile, &profile).unwrap();
    let refused = check_profile(&profile);
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("expected the managed Claude profile for this job"));
    fs::remove_file(&profile).unwrap();
    fs::rename(&alternate_profile, &profile).unwrap();
    fs::set_permissions(&profile, Permissions::from_mode(0o600)).unwrap();

    let launched = child(
        &profile,
        r#"
        [[ "$PWD" = "$HOME" && "$PWD" = "$TMPDIR" && "$PWD/.claude" = "$CLAUDE_CONFIG_DIR" ]]
        [[ "$CLAUDE_CODE_OAUTH_TOKEN" = sk-ant-oat01-0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef ]]
        [[ "$ANTHROPIC_BASE_URL" = http://127.0.0.1:41703/voff_claude ]]
        [[ -z "${BASH_ENV+x}${ANTHROPIC_API_KEY+x}${SSH_AUTH_SOCK+x}${VOFF_CLAUDE_BASE_URL+x}${XDG_STATE_HOME+x}${NONO_PROXY_TOKEN+x}" ]]
        printf '%s' "$1"
    "#,
    );
    assert!(launched.status.success(), "{launched:?}");
    assert_eq!(launched.stdout, b"literal $HOME *");

    fs::rename(
        fixture.root.join("data/claude-supervisor.hidden"),
        fixture.root.join("data/claude-supervisor"),
    )
    .unwrap();
    fs::write(
        &nono,
        fake_nono.replace("FIXTURE_BASE", "http://127.0.0.1:41703/wrong_route"),
    )
    .unwrap();
    let refused = child(&profile, "printf 'unexpected child'");
    assert!(!refused.status.success(), "{refused:?}");
    assert!(refused.stdout.is_empty());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("expected a loopback messages route"));
}

#[test]
#[ignore = "requires Pi and Node in a standard Homebrew location"]
fn provisioned_glm_launcher_builds_pi_request_with_substitute_bearer() {
    let fixture = WorkerFixture::new();
    let provisioned = fixture.run(None);
    assert!(provisioned.status.success(), "{provisioned:?}");
    let install = fixture.install();
    let state = fixture.root.join("data/state");
    let id = "00000000000000000000000000000001";
    let workspace = state.join("workspaces").join(id);
    let control = state.join("control").join(id);
    fs::create_dir_all(&workspace).unwrap();
    fs::create_dir_all(&control).unwrap();
    let profile = control.join("glm-profile.json");
    fs::write(&profile, include_str!("../scripts/glm-profile.json")).unwrap();

    // Stand in for only nono's broker handoff. Use a synthetic token and
    // hide the supervisor directory before starting the launcher child.
    fs::write(
        install.join("nono"),
        r#"#!/bin/bash
set -eu
[ "$1" = run ]
while [ "$1" != -- ]; do shift; done
shift
/bin/mv "$HOME" "$HOME.hidden"
export NONO_PROXY_TOKEN=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
export ZAI_API_KEY=voff-glm-$NONO_PROXY_TOKEN
export VOFF_GLM_BASE_URL=http://127.0.0.1:41703/voff_glm
exec "$@"
"#,
    )
    .unwrap();
    fs::write(
        workspace.join("request.cjs"),
        r#"
// Inspect Pi's real HTTP request before it opens a socket.
require("node:net").Socket.prototype.connect = () => process.exit(2);
setTimeout(() => process.exit(3), 20_000).unref();
require("node:diagnostics_channel").subscribe("undici:request:create", ({request}) => {
    const headers = new Headers();
    for (let i = 0; i < request.headers.length; i += 2)
        headers.append(request.headers[i], request.headers[i + 1]);
    const nonce = "0123456789abcdef".repeat(4);
    const ok = request.origin === "http://127.0.0.1:41703" &&
        request.method === "POST" &&
        request.path === "/voff_glm/api/coding/paas/v4/chat/completions" &&
        headers.get("authorization") === "Bearer voff-glm-" + nonce;
    if (!ok) process.exit(1);
    require("node:fs").writeFileSync("request-ok", "broker request verified\n");
    process.exit(0);
});
"#,
    )
    .unwrap();
    let launched = Command::new(install.join("launch-glm"))
        .env_clear()
        .arg(&workspace)
        .arg(&profile)
        .args([
            "/bin/sh",
            "-ec",
            r#"
                export NODE_OPTIONS=--require=./request.cjs
                model=$(glm --list-models glm | /usr/bin/awk '$1 == "zai" && $2 ~ /^glm-[0-9]+\.[0-9]+$/ { print $2; exit }')
                [ -n "$model" ]
                exec glm --no-approve --no-session --no-tools --no-extensions --no-mcp \
                    --no-context-files --model "zai/$model" --print "Reply with exactly PONG"
            "#,
        ])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(launched.status.success(), "{launched:?}");
    assert_eq!(
        fs::read(workspace.join("request-ok")).unwrap(),
        b"broker request verified\n"
    );
}

#[test]
fn worker_upgrades_only_the_exact_reviewed_lifecycle_recipe() {
    const PREVIOUS_HASH: &str = "3f699005c819eac53227a3e9e3f163fe7ed053ceeeee6b246cd9afb8de993eed";
    assert_eq!(
        format!("{:x}", Sha256::digest(PREVIOUS_RECIPE)),
        PREVIOUS_HASH
    );
    assert_ne!(RECIPE, PREVIOUS_RECIPE);
    let fixture = WorkerFixture::new();
    let command = |recipe: &str| {
        let mut command = fixture.command_for_recipe(Path::new("/usr/bin/true"), recipe);
        command.args(["--name", "FGX-test", "--nono", "/usr/bin/true"]);
        command
    };
    let old_install = WorkerFixture::confirm(&mut command(PREVIOUS_RECIPE));
    assert!(old_install.status.success(), "{old_install:?}");
    let installed = fixture.install().join("lifecycle-nono");
    assert_eq!(fs::read(&installed).unwrap(), PREVIOUS_RECIPE.as_bytes());
    let receipt = fixture.root.join("data/state/existing-job");
    fs::write(&receipt, b"retain job evidence\n").unwrap();
    let ledger = fixture.install().join("authorized_keys");
    let key = fs::read_to_string(fixture.root.join("submitter.pub")).unwrap();
    let fields = key.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    let grant = format!("restrict {fields} existing-submitter\n");
    fs::write(&ledger, &grant).unwrap();

    let preview = command(RECIPE).arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Replace lifecycle recipe"),
        "{plan}"
    );
    assert!(
        plan.contains(&format!(
            "Installed lifecycle recipe SHA-256 {PREVIOUS_HASH}"
        )),
        "{plan}"
    );
    assert!(
        plan.contains(&format!(
            "Bundled lifecycle recipe SHA-256 {:x}",
            Sha256::digest(RECIPE)
        )),
        "{plan}"
    );
    let declined = run_in_terminal(&mut command(RECIPE), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert_eq!(fs::read(&installed).unwrap(), PREVIOUS_RECIPE.as_bytes());

    let edited = PREVIOUS_RECIPE.trim_end_matches('\n');
    fs::write(&installed, edited).unwrap();
    let unrecognized = WorkerFixture::confirm(&mut command(RECIPE));
    assert!(!unrecognized.status.success(), "{unrecognized:?}");
    assert!(String::from_utf8_lossy(&unrecognized.stderr).contains("existing file differs"));
    assert_eq!(fs::read(&installed).unwrap(), edited.as_bytes());

    fs::write(&installed, PREVIOUS_RECIPE).unwrap();
    fs::set_permissions(&installed, Permissions::from_mode(0o775)).unwrap();
    let unsafe_mode = WorkerFixture::confirm(&mut command(RECIPE));
    assert!(!unsafe_mode.status.success(), "{unsafe_mode:?}");
    assert_eq!(fs::read(&installed).unwrap(), PREVIOUS_RECIPE.as_bytes());
    fs::set_permissions(&installed, Permissions::from_mode(0o755)).unwrap();

    let replacement = fixture.root.join("replacement-recipe");
    fs::write(&replacement, RECIPE).unwrap();
    let raced =
        WorkerFixture::confirm(command(RECIPE).env("FIXTURE_REPLACEMENT_RECIPE", &replacement));
    assert!(!raced.status.success(), "{raced:?}");
    assert!(String::from_utf8_lossy(&raced.stderr)
        .contains("installed lifecycle recipe changed after preview"));
    fs::write(&installed, PREVIOUS_RECIPE).unwrap();

    let interrupted = WorkerFixture::confirm(command(RECIPE).env("FAIL_RECIPE_RENAME", "yes"));
    assert!(!interrupted.status.success(), "{interrupted:?}");
    assert!(String::from_utf8_lossy(&interrupted.stderr)
        .contains("cannot replace the installed lifecycle recipe"));
    assert_eq!(fs::read(&installed).unwrap(), PREVIOUS_RECIPE.as_bytes());

    let mut previous_file = fs::File::open(&installed).unwrap();
    let applied = WorkerFixture::confirm(&mut command(RECIPE));
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(fs::read(&installed).unwrap(), RECIPE.as_bytes());
    assert_eq!(fs::metadata(&installed).unwrap().mode() & 0o7777, 0o755);
    let mut previous_contents = Vec::new();
    previous_file.read_to_end(&mut previous_contents).unwrap();
    assert_eq!(previous_contents, PREVIOUS_RECIPE.as_bytes());
    assert_eq!(fs::read(&receipt).unwrap(), b"retain job evidence\n");
    assert_eq!(fs::read_to_string(&ledger).unwrap(), grant);

    let repeat = WorkerFixture::confirm(&mut command(RECIPE));
    assert!(repeat.status.success(), "{repeat:?}");
    assert!(String::from_utf8_lossy(&repeat.stdout).contains("No changes applied."));
}

#[test]
fn worker_reprovisions_the_shipped_0_1_4_lifecycle_recipe() {
    const SHIPPED_RECIPE: &str = include_str!("fixtures/lifecycle-nono-0.1.4.sh");
    const SHIPPED_HASH: &str = "36f04dc60363cd1d444143603daaa70faff65e6e7de894aa7d5cc5b3c34bcad3";
    assert_eq!(
        format!("{:x}", Sha256::digest(SHIPPED_RECIPE)),
        SHIPPED_HASH
    );
    assert_ne!(RECIPE, SHIPPED_RECIPE);

    let fixture = WorkerFixture::new();
    let command = |recipe: &str| {
        let mut command = fixture.command_for_recipe(Path::new("/usr/bin/true"), recipe);
        command.args(["--name", "FGX-test", "--nono", "/usr/bin/true"]);
        command
    };
    let installation = WorkerFixture::confirm(&mut command(SHIPPED_RECIPE));
    assert!(installation.status.success(), "{installation:?}");
    let installed = fixture.install().join("lifecycle-nono");
    assert_eq!(fs::read_to_string(&installed).unwrap(), SHIPPED_RECIPE);

    let preview = command(RECIPE).arg("--preview").output().unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Replace lifecycle recipe"),
        "{plan}"
    );
    assert!(
        plan.contains(&format!(
            "Installed lifecycle recipe SHA-256 {SHIPPED_HASH}"
        )),
        "{plan}"
    );
    assert_eq!(fs::read_to_string(&installed).unwrap(), SHIPPED_RECIPE);

    let applied = WorkerFixture::confirm(&mut command(RECIPE));
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(fs::read_to_string(&installed).unwrap(), RECIPE);
    assert_eq!(
        fs::read_to_string(fixture.install().join("lifecycle-profile.json")).unwrap(),
        PROFILE
    );
}

#[test]
fn worker_provision_previews_and_declines_apply_at_eof() {
    let fixture = WorkerFixture::new();
    let submitter_home = fixture.root.join("submitter-home");
    DirBuilder::new()
        .mode(0o700)
        .create(&submitter_home)
        .unwrap();
    let run = |extra: &[&str]| {
        fixture
            .configured_command()
            .env("HOME", &submitter_home)
            .env("XDG_CONFIG_HOME", submitter_home.join("config"))
            .env("XDG_STATE_HOME", submitter_home.join("state"))
            .env("XDG_DATA_HOME", submitter_home.join("data"))
            .env("XDG_CACHE_HOME", submitter_home.join("cache"))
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
    let (_, details) = plan.split_once("\nAccount and paths\n").expect(&plan);
    let (account, details) = details.split_once("\nJob permissions\n").expect(&plan);
    let (permissions, details) = details.split_once("\nSSH and enrollment\n").expect(&plan);
    let (ssh, details) = details.split_once("\nVerification hashes\n").expect(&plan);
    let (hashes, _) = details.split_once(SUMMARY_HEADING).expect(&plan);
    assert!(
        account.contains("Dedicated local non-admin account and group voffworker"),
        "{plan}"
    );
    assert!(
        permissions.contains("Standard jobs have a private workspace and blocked network access"),
        "{plan}"
    );
    for (section, description, path) in [
        (
            account,
            "Worker controller at",
            fixture.install().join("voff"),
        ),
        (
            account,
            "account-private state",
            fixture.root.join("data/state"),
        ),
        (
            ssh,
            "Account-only SSH rule",
            fixture.root.join("ssh/sshd_config.d/000-voff.conf"),
        ),
        (
            ssh,
            "via",
            fixture
                .root
                .join("library/LaunchDaemons/org.voglang.voff.enrollment.plist"),
        ),
    ] {
        assert!(
            section.contains(&format!("{description} {}\n", path.display())),
            "{plan}"
        );
    }
    let profile_hash = Sha256::digest(PROFILE);
    assert!(
        hashes.contains(&format!("Bundled nono policy SHA-256 {profile_hash:x}")),
        "{plan}"
    );
    let rows = summary_rows(&plan, PREVIEW_END);
    assert_eq!(
        rows,
        [
            "Create voffworker account and group",
            "Create worker directories",
            "Install controller and worker files",
            "Start enrollment listener",
            "Add voffworker to the local Remote Login access list",
        ],
        "{plan}"
    );
    assert!(!plan.contains("Apply this plan?"), "{plan}");
    assert!(!plan.contains("voff-workers.jsonc"), "{plan}");

    let apply = run(&[]);
    assert!(apply.status.success(), "{apply:?}");
    let confirmation = String::from_utf8_lossy(&apply.stderr);
    assert!(
        confirmation.contains("review the plan and confirm"),
        "{confirmation}"
    );
    let output = String::from_utf8_lossy(&apply.stdout);
    assert_eq!(summary_rows(&output, APPLY_PLAN_PROMPT), rows, "{output}");
    assert!(output.contains("No changes applied."), "{output}");
    assert!(!fixture.install().exists());
    assert_eq!(fs::read_dir(submitter_home).unwrap().count(), 0);
    assert_eq!(fixture.ssh_members(), INITIAL_SSH_MEMBERS);
    assert_eq!(fixture.ssh_edits(), 0);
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

    let from_flags = run_in_terminal(fixture.configured_command().arg("--preview"), b"");
    assert!(from_flags.status.success(), "{from_flags:?}");
    assert!(from_flags.stderr.is_empty(), "{from_flags:?}");
    assert_eq!(preview.stdout, from_flags.stdout);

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
        "library/Application Support/org.voglang.voff",
        "data",
        "account/user",
        "account/group",
        "ssh/sshd_config.d/000-voff.conf",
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
    assert!(!fixture.install().exists());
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
    assert!(!fixture.install().exists());
}

#[test]
fn worker_apply_resumes_after_interruption_and_preserves_enrolled_keys() {
    // Skip before any fixture setup when root could modify the host.
    if unsafe { libc::geteuid() } == 0 {
        eprintln!("worker provisioning fixture requires an unprivileged test runner");
        return;
    }
    let fixture = WorkerFixture::new();
    let identity = fixture.install().join("account-identity");
    let authorized_keys = fixture.install().join("authorized_keys");
    let access_lock = fixture.install().join(".access.lock");
    let ssh_rule = fixture.root.join("ssh/sshd_config.d/000-voff.conf");

    let interrupted = fixture.run(Some("INTERRUPT_BEFORE_USER"));
    assert_eq!(interrupted.status.code(), Some(143), "{interrupted:?}");
    let reserved_identity = fs::read(&identity).unwrap();
    assert!(fixture.root.join("account/group").is_file());
    assert!(!authorized_keys.exists());
    assert!(!access_lock.exists());
    assert!(ssh_rule.is_file());
    assert_eq!(fixture.ssh_edits(), 0);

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
    assert_eq!(fixture.ssh_edits(), 0);

    let pending = fixture.run(Some("INTERRUPT_BEFORE_ACCESS"));
    assert_eq!(pending.status.code(), Some(143), "{pending:?}");
    assert!(!access_lock.exists());
    assert!(fs::read(&authorized_keys).unwrap().is_empty());
    assert!(fixture.install().join(".access-initializing").is_file());
    assert_eq!(fixture.ssh_edits(), 0);

    let completed = fixture.run(None);
    assert!(completed.status.success(), "{completed:?}");
    let stdout = String::from_utf8_lossy(&completed.stdout);
    assert!(stdout.contains("Worker installation applied."), "{stdout}");
    assert_eq!(
        fixture.ssh_members(),
        format!("{INITIAL_SSH_MEMBERS}voffworker\n")
    );
    assert_eq!(fixture.ssh_edits(), 1);
    let marker = fixture.install().join("isolation-credential");
    assert_eq!(
        fs::read(&marker).unwrap(),
        b"voff synthetic host credential\n"
    );
    assert_eq!(marker.metadata().unwrap().mode() & 0o777, 0o640);
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/isolation-marker-owner")).unwrap(),
        "0 601\n"
    );
    let installed_profile = fixture.install().join("lifecycle-profile.json");
    assert_eq!(fs::read(&installed_profile).unwrap(), PROFILE.as_bytes());
    assert_eq!(
        fs::metadata(&installed_profile)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    let launcher = fs::read_to_string(fixture.install().join("launch-lifecycle")).unwrap();
    assert!(launcher.contains(&format!(
        "export HOME=\"{}/data/home\"\n",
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
    assert!(rule.contains("Match User voffworker\n"));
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
    assert!(!fixture.install().join(".access-initializing").exists());
    assert_eq!(fixture.ssh_edits(), 1);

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

    let config = fixture.install().join("worker.json");
    let installed = fs::read(&config).unwrap();
    let installed_nono = fixture.install().join("nono");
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
fn worker_upgrades_a_controller_without_the_standard_native_toolchain_policy() {
    assert_controller_upgrade(
        "__check-standard-native-toolchain",
        "the standard native toolchain policy",
    );
}

#[test]
fn worker_upgrades_a_controller_without_the_codex_system_configuration_policy() {
    assert_controller_upgrade(
        "__check-codex-system-config",
        "the Codex system configuration policy",
    );
}

#[test]
fn worker_upgrades_a_controller_without_the_job_lifecycle_repairs() {
    assert_controller_upgrade(
        "__check-job-lifecycle-recovery",
        "the updated job lifecycle",
    );
}

#[test]
fn worker_upgrades_a_0_1_37_controller_without_failed_snapshot_discard() {
    assert_controller_upgrade(
        "__check-discard-failed-snapshot",
        "discarding failed snapshots",
    );
}

#[test]
fn worker_upgrades_a_0_1_39_controller_without_proof_rooms() {
    assert_controller_upgrade("__check-proof-room", "Claude proof rooms");
}

#[test]
fn worker_upgrades_a_0_1_40_controller_without_the_runtime_extraction_fix() {
    assert_controller_upgrade(
        "__check-proof-runtime-extraction",
        "isolated proof-room runtime extraction",
    );
}

#[test]
fn worker_upgrades_a_0_1_41_controller_without_proof_tool_text_results() {
    assert_controller_upgrade(
        "__check-proof-tool-text-results",
        "proof-room tool text results",
    );
}

#[test]
fn worker_upgrades_a_0_1_42_controller_without_job_deadlines() {
    assert_controller_upgrade("__check-job-deadline", "submitter job deadlines");
}

#[test]
fn worker_upgrades_a_0_1_43_controller_without_prover_timeouts() {
    assert_controller_upgrade("__check-prover-timeout", "measured prover timeouts");
}

#[test]
fn worker_upgrades_a_0_1_44_controller_without_successful_proof_room_handback() {
    assert_controller_upgrade(
        "__check-proof-room-handback",
        "successful proof-room handback",
    );
}

#[test]
fn worker_upgrades_a_0_1_45_controller_without_individual_output_retrieval() {
    assert_controller_upgrade("__check-retrieve-output", "individual output retrieval");
}

#[test]
fn worker_upgrades_a_0_2_3_controller_without_diagnostic_output_retrieval() {
    assert_controller_upgrade(
        "__check-retrieve-diagnostic-output",
        "diagnostic output retrieval",
    );
}

#[test]
fn worker_upgrades_a_0_1_46_controller_without_contention_measurements() {
    assert_controller_upgrade("__check-timing-sensitive", "timing-sensitive job receipts");
}

#[test]
fn worker_upgrades_a_0_2_0_controller_without_prelaunch_recovery() {
    assert_controller_upgrade("__check-not-started", "verified pre-launch failures");
}

#[test]
fn worker_upgrades_a_controller_without_session_completion_checks() {
    assert_controller_upgrade(
        "__check-session-completion",
        "macOS session completion checks",
    );
}

#[test]
fn worker_upgrades_a_0_2_2_controller_without_incomplete_snapshot_discard() {
    assert_controller_upgrade(
        "__check-discard-incomplete-snapshot",
        "discarding incomplete snapshots",
    );
}

fn assert_controller_upgrade(missing_check: &str, missing_policy: &str) {
    let fixture = WorkerFixture::new();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");

    let controller = fixture.install().join("voff");
    let previous = format!(
        r#"#!/bin/sh
case "$*" in
    '{missing_check}') exit 1 ;;
    *) exit 0 ;;
esac
"#
    );
    let previous = previous.as_bytes();
    fs::write(&controller, previous).unwrap();
    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        summary_rows(&plan, PREVIEW_END).contains(&"Replace controller"),
        "{plan}"
    );
    assert_eq!(fs::read(&controller).unwrap(), previous);

    let unsupported = WorkerFixture::confirm(fixture.command_for(&controller).args([
        "--name",
        "FGX-test",
        "--nono",
        "/usr/bin/true",
    ]));
    assert!(!unsupported.status.success(), "{unsupported:?}");
    assert!(
        String::from_utf8_lossy(&unsupported.stderr).contains(&format!(
            "supplied controller does not support {missing_policy}"
        ))
    );
    assert_eq!(fs::read(&controller).unwrap(), previous);

    let applied = fixture.run(None);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(
        fs::read(controller).unwrap(),
        fs::read("/usr/bin/true").unwrap()
    );
    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("No changes applied."));
}

#[test]
fn enrollment_provision_upgrades_a_running_0_1_24_controller_and_resumes_bootstrap() {
    let fixture = WorkerFixture::new();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");

    let controller = fixture.install().join("voff");
    let plist = fixture
        .root
        .join("library/LaunchDaemons/org.voglang.voff.enrollment.plist");
    let loaded = fixture.root.join("account/enrollment-loaded");
    let stops = fixture.root.join("account/enrollment-stops");
    let ledger = fixture.install().join("authorized_keys");
    let ledger_before = fs::read(&ledger).unwrap();
    let old_controller = br#"#!/bin/sh
case "$*" in
    '__enrollment-serve --check'|'__enrollment-serve --check-host-key'|'__check-job-logs'|'__check-snapshot-stage'|'__check-standard-exec'|'__check-standard-profile'|'__check-job-cancel'|'__check-event-watch'|'__check-claude-broker') exit 0 ;;
    *) exit 1 ;;
esac
"#;
    fs::write(&controller, old_controller).unwrap();

    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert_eq!(
        summary_rows(&plan, PREVIEW_END),
        [
            "Replace controller",
            "Restart enrollment listener",
            "Keep Remote Login access"
        ],
        "{plan}"
    );
    assert!(plan.contains("TCP port 41773 as voffworker"), "{plan}");
    assert_eq!(fs::read(&controller).unwrap(), old_controller);
    assert!(plist.is_file() && loaded.is_file() && !stops.exists());

    let declined = run_in_terminal(&mut fixture.configured_command(), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert_eq!(fs::read(&controller).unwrap(), old_controller);
    assert!(loaded.is_file() && !stops.exists());

    let unsupported = WorkerFixture::confirm(fixture.command_for(&controller).args([
        "--name",
        "FGX-test",
        "--nono",
        "/usr/bin/true",
    ]));
    assert!(!unsupported.status.success(), "{unsupported:?}");
    assert!(String::from_utf8_lossy(&unsupported.stderr)
        .contains("supplied controller does not support the updated standard tool policy"));
    assert_eq!(fs::read(&controller).unwrap(), old_controller);
    assert!(loaded.is_file() && !stops.exists());

    let not_stopped = fixture.run(Some("FAIL_ENROLLMENT_BOOTOUT"));
    assert!(!not_stopped.status.success(), "{not_stopped:?}");
    assert!(String::from_utf8_lossy(&not_stopped.stderr)
        .contains("cannot stop the enrollment listener for upgrade"));
    assert_eq!(fs::read(&controller).unwrap(), old_controller);
    assert!(loaded.is_file() && !stops.exists());

    let failed = fixture.run(Some("FAIL_ENROLLMENT_BOOTSTRAP"));
    assert!(!failed.status.success(), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("cannot start the enrollment listener")
    );
    assert_eq!(
        fs::read(&controller).unwrap(),
        fs::read("/usr/bin/true").unwrap()
    );
    assert!(plist.is_file());
    assert!(!loaded.exists());
    assert_eq!(fs::read_to_string(stops).unwrap().lines().count(), 1);

    let not_listening = fixture.run(Some("FAIL_ENROLLMENT_LISTEN"));
    assert!(!not_listening.status.success(), "{not_listening:?}");
    assert!(String::from_utf8_lossy(&not_listening.stderr)
        .contains("not listening on loopback TCP port 41773"));
    assert!(loaded.is_file());

    let resumed = fixture.run(Some("DELAY_ENROLLMENT_DISCOVERY"));
    assert!(resumed.status.success(), "{resumed:?}");
    let status = String::from_utf8_lossy(&resumed.stdout);
    for expected in [
        "Loopback enrollment is listening at 127.0.0.1:41773.",
        "Loopback enrollment is listening at [::1]:41773.",
        "Tailnet enrollment is listening at 100.64.1.2:41773.",
        "Tailnet enrollment is listening at [fd7a:115c:a1e0::2]:41773.",
    ] {
        assert!(status.contains(expected), "{status}");
    }
    assert!(loaded.is_file());
    assert_eq!(fs::read(&ledger).unwrap(), ledger_before);
    let starts = fs::read_to_string(fixture.root.join("account/enrollment-starts")).unwrap();
    assert_eq!(starts.lines().count(), 2, "{starts}");
    let existing = fixture.run(None);
    assert!(existing.status.success(), "{existing:?}");
    assert!(String::from_utf8_lossy(&existing.stdout).contains("No changes applied."));
    assert_eq!(
        fs::read_to_string(fixture.root.join("account/enrollment-starts")).unwrap(),
        starts
    );

    let loopback_only = fixture.run(Some("ONLY_LOOPBACK_ENROLLMENT"));
    assert!(loopback_only.status.success(), "{loopback_only:?}");
    let status = String::from_utf8_lossy(&loopback_only.stdout);
    assert!(
        status.contains("Loopback enrollment is listening"),
        "{status}"
    );
    assert!(
        status.contains("Tailnet enrollment is unavailable"),
        "{status}"
    );
    assert!(
        status.contains("rerun sudo voff worker provision"),
        "{status}"
    );
    assert!(
        !status.contains("Tailnet enrollment is listening"),
        "{status}"
    );
}

#[test]
fn worker_repairs_remote_login_membership_without_replacing_deployment() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");
    assert_eq!(
        fixture.ssh_members(),
        format!("{INITIAL_SSH_MEMBERS}voffworker\n")
    );
    assert_eq!(fixture.ssh_edits(), 1);

    let installed = fixture.install().join("voff");
    let installed_bytes = fs::read(&installed).unwrap();
    let authorized = fixture.install().join("authorized_keys");
    let pubkey = fs::read_to_string(fixture.root.join("submitter.pub")).unwrap();
    let fields = pubkey
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let grant = format!("restrict {fields} existing-submitter\n");
    fs::write(&authorized, &grant).unwrap();
    let newer = fixture.root.join("newer-voff");
    fs::write(&newer, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&newer, Permissions::from_mode(0o755)).unwrap();
    fs::write(
        fixture.root.join("account/ssh-members"),
        INITIAL_SSH_MEMBERS,
    )
    .unwrap();

    let preview = fixture
        .command_for(&newer)
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert!(preview.stderr.is_empty(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    let summary = summary_rows(&plan, PREVIEW_END);
    assert!(
        summary.contains(&"Add voffworker to the local Remote Login access list"),
        "{plan}"
    );
    assert!(
        !summary
            .iter()
            .any(|row| row.contains("controller") || row.contains("listener")),
        "{plan}"
    );
    let installed_hash = Sha256::digest(&installed_bytes);
    assert!(
        plan.contains(&format!("Binary SHA-256 {installed_hash:x}")),
        "{plan}"
    );
    assert!(
        plan.contains(&format!("Worker controller at {}", installed.display())),
        "{plan}"
    );
    assert_eq!(fixture.ssh_members(), INITIAL_SSH_MEMBERS);
    assert_eq!(fixture.ssh_edits(), 1);

    let declined = fixture
        .command_for(&newer)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(declined.status.success(), "{declined:?}");
    assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
    assert_eq!(fixture.ssh_members(), INITIAL_SSH_MEMBERS);
    assert_eq!(fixture.ssh_edits(), 1);

    let wrong_group = fixture.run(Some("SSH_GROUP_DRIFT"));
    assert!(!wrong_group.status.success(), "{wrong_group:?}");
    assert!(String::from_utf8_lossy(&wrong_group.stderr).contains("Remote Login"));
    assert_eq!(fixture.ssh_edits(), 1);

    for (index, flag) in ["FAIL_SSH_MEMBERSHIP_EDIT", "IGNORE_SSH_MEMBERSHIP_EDIT"]
        .into_iter()
        .enumerate()
    {
        let failed = fixture.run(Some(flag));
        assert!(!failed.status.success(), "{failed:?}");
        assert!(String::from_utf8_lossy(&failed.stderr).contains("Remote Login"));
        assert_eq!(fixture.ssh_members(), INITIAL_SSH_MEMBERS);
        assert_eq!(fixture.ssh_edits(), 2 + index);
    }

    let repaired = WorkerFixture::confirm(&mut fixture.command_for(&newer));
    assert!(repaired.status.success(), "{repaired:?}");
    assert!(String::from_utf8_lossy(&repaired.stdout)
        .contains("Added voffworker to the local Remote Login access list."));
    assert_eq!(
        fixture.ssh_members(),
        format!("{INITIAL_SSH_MEMBERS}voffworker\n")
    );
    assert_eq!(fixture.ssh_edits(), 4);
    assert_eq!(fs::read(&installed).unwrap(), installed_bytes);
    assert_eq!(fs::read_to_string(&authorized).unwrap(), grant);

    let repeated = WorkerFixture::confirm(&mut fixture.command_for(&newer));
    assert!(repeated.status.success(), "{repeated:?}");
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("No changes applied."));
    assert_eq!(fixture.ssh_edits(), 4);
}

#[test]
fn worker_repairs_reviewed_directory_permissions_without_touching_contents() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");
    fs::remove_file(fixture.root.join("account/directory-edits")).unwrap();

    // Model the affected installation with a populated, worker-owned home.
    let home = fixture.set_managed_directory("data/home", "home-owner", "601 601", 0o755);
    let state = fixture.set_managed_directory("data/state", "state-owner", "601 20", 0o750);
    let enrollment = fixture.set_managed_directory(
        "library/Application Support/org.voglang.voff/enrollment",
        "enrollment-owner",
        "601 20",
        0o750,
    );
    let directories = [&home, &state, &enrollment];
    let mut markers = Vec::new();
    for directory in directories {
        let contents = directory.join("existing");
        DirBuilder::new().mode(0o700).create(&contents).unwrap();
        let marker = contents.join("marker");
        fs::write(&marker, b"preserve the existing worker data\n").unwrap();
        fs::set_permissions(&marker, Permissions::from_mode(0o600)).unwrap();
        let inode = fs::metadata(&marker).unwrap().ino();
        markers.push((marker, inode));
    }
    let before_modes = [0o755, 0o750, 0o750];
    let owner_files = ["home-owner", "state-owner", "enrollment-owner"];
    let before_owners = ["601 601\n", "601 20\n", "601 20\n"];
    let assert_review_only = || {
        assert!(fixture.directory_edits().is_empty());
        for ((directory, mode), (owner_file, owner)) in directories
            .into_iter()
            .zip(before_modes)
            .zip(owner_files.into_iter().zip(before_owners))
        {
            assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, mode);
            assert_eq!(
                fs::read_to_string(fixture.root.join("account").join(owner_file)).unwrap(),
                owner
            );
        }
    };

    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    for line in [
        format!(
            "Repair worker home {} from UID 601, GID 601, mode 0755 to root:wheel (UID 0, GID 0), mode 0755",
            home.display()
        ),
        format!(
            "Repair worker state {} from UID 601, GID 20, mode 0750 to voffworker:voffworker (UID 601, GID 601), mode 0700",
            state.display()
        ),
        format!(
            "Repair worker enrollment {} from UID 601, GID 20, mode 0750 to voffworker:voffworker (UID 601, GID 601), mode 0700",
            enrollment.display()
        ),
    ] {
        assert!(plan.contains(&line), "{plan}");
    }
    assert!(
        summary_rows(&plan, PREVIEW_END)
            .contains(&"Repair home, job state and enrollment directories"),
        "{plan}"
    );
    assert_review_only();

    let declined = run_in_terminal(&mut fixture.configured_command(), b"n\n");
    assert!(declined.status.success(), "{declined:?}");
    assert!(String::from_utf8_lossy(&declined.stdout).contains("No changes applied."));
    assert_review_only();

    let repaired = fixture.run(None);
    assert!(repaired.status.success(), "{repaired:?}");
    let edits = fixture.directory_edits();
    let mut actual_edits: Vec<_> = edits.lines().collect();
    actual_edits.sort_unstable();
    assert_eq!(
        actual_edits,
        [
            "chmod 700 data/state",
            "chmod 700 library/Application Support/org.voglang.voff/enrollment",
            "chown 0:0 data/home",
            "chown 601:601 data/state",
            "chown 601:601 library/Application Support/org.voglang.voff/enrollment",
        ]
    );
    for ((directory, mode), (owner_file, owner)) in directories
        .into_iter()
        .zip([0o755, 0o700, 0o700])
        .zip(
            owner_files
                .into_iter()
                .zip(["0 0\n", "601 601\n", "601 601\n"]),
        )
    {
        assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, mode);
        assert_eq!(
            fs::read_to_string(fixture.root.join("account").join(owner_file)).unwrap(),
            owner
        );
    }

    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    let output = String::from_utf8_lossy(&repeated.stdout);
    assert!(output.contains("No changes applied."), "{output}");
    assert!(!output.contains("Repair worker"), "{output}");
    assert_eq!(fixture.directory_edits(), edits);
    for (marker, inode) in markers {
        assert_eq!(
            fs::read(&marker).unwrap(),
            b"preserve the existing worker data\n"
        );
        let metadata = fs::metadata(&marker).unwrap();
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.mode() & 0o7777, 0o600);
        assert_eq!(
            fs::metadata(marker.parent().unwrap()).unwrap().mode() & 0o7777,
            0o700
        );
    }
}

#[test]
fn worker_refuses_when_the_reviewed_home_is_replaced_before_lock_recheck() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");
    let home = fixture.set_managed_directory("data/home", "home-owner", "601 601", 0o700);
    let reviewed = fixture.root.join("data/reviewed-home");
    let original_inode = fs::metadata(&home).unwrap().ino();
    fs::write(home.join("existing"), "original marker\n").unwrap();
    let edits = fixture.directory_edits();

    let raced = fixture.run(Some("FIXTURE_REPLACE_REVIEWED_HOME"));
    assert!(!raced.status.success(), "{raced:?}");
    assert!(
        String::from_utf8_lossy(&raced.stderr)
            .contains("managed worker directory metadata changed after preview"),
        "{raced:?}"
    );
    assert_eq!(fixture.directory_edits(), edits);
    assert_eq!(
        fs::read_to_string(home.join("replacement")).unwrap(),
        "replacement marker\n"
    );
    assert_eq!(
        fs::read_to_string(reviewed.join("existing")).unwrap(),
        "original marker\n"
    );
    assert_eq!(fs::metadata(&reviewed).unwrap().ino(), original_inode);
    assert_ne!(fs::metadata(&home).unwrap().ino(), original_inode);
    for directory in [home, reviewed] {
        assert_eq!(fs::metadata(directory).unwrap().mode() & 0o7777, 0o700);
    }
}

#[test]
fn worker_refuses_unmanaged_owner_and_symbolic_links_at_repair_paths() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    fs::create_dir(fixture.root.join("data")).unwrap();
    let home = fixture.root.join("data/home");
    fs::create_dir(&home).unwrap();
    fixture.set_managed_directory("data/home", "home-owner", "601 601", 0o700);
    let unmanaged = fixture.run(None);
    assert!(!unmanaged.status.success(), "{unmanaged:?}");
    assert!(fixture.directory_edits().is_empty());
    assert!(!fixture.root.join("account/user").exists());

    fs::remove_dir(home).unwrap();
    fs::remove_file(fixture.root.join("account/home-owner")).unwrap();
    let initial = fixture.run(None);
    assert!(initial.status.success(), "{initial:?}");
    let edits = fixture.directory_edits();
    for (index, (directory, owner_file, ids, mode)) in [
        ("data/home", "home-owner", "0 0", 0o755),
        ("data/state", "state-owner", "601 601", 0o700),
        (
            "library/Application Support/org.voglang.voff/enrollment",
            "enrollment-owner",
            "601 601",
            0o700,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let path = fixture.set_managed_directory(directory, owner_file, "602 20", mode);
        let foreign = fixture.run(None);
        assert!(!foreign.status.success(), "{foreign:?}");
        assert!(
            String::from_utf8_lossy(&foreign.stderr).contains(path.to_str().unwrap()),
            "{foreign:?}"
        );
        assert_eq!(fixture.directory_edits(), edits);

        fixture.set_managed_directory(directory, owner_file, ids, mode);
        let linked = fixture.root.join(format!("linked-target-{index}"));
        fs::rename(&path, &linked).unwrap();
        fs::write(linked.join("marker"), "preserve the symlink target\n").unwrap();
        symlink(&linked, &path).unwrap();
        let rejected = fixture.run(None);
        assert!(!rejected.status.success(), "{rejected:?}");
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains("symbolic link"),
            "{rejected:?}"
        );
        assert_eq!(fixture.directory_edits(), edits);
        assert_eq!(fs::read_link(&path).unwrap(), linked);
        assert_eq!(
            fs::read_to_string(linked.join("marker")).unwrap(),
            "preserve the symlink target\n"
        );
        assert_eq!(fs::metadata(&linked).unwrap().mode() & 0o7777, mode);
        fs::remove_file(&path).unwrap();
        fs::rename(linked, path).unwrap();
    }
}

#[test]
fn worker_keeps_unrestricted_remote_login_and_accepts_masked_preview_password() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let members = fixture.root.join("account/ssh-members");
    fs::remove_file(&members).unwrap();
    let installed = fixture.run(None);
    assert!(installed.status.success(), "{installed:?}");
    assert!(!members.exists());
    assert_eq!(fixture.ssh_edits(), 0);
    assert!(!fixture.root.join("account/launchctl-changes").exists());

    let ambiguous = fixture.run(Some("MALFORMED_EFFECTIVE_SSH_GROUP"));
    assert!(!ambiguous.status.success(), "{ambiguous:?}");
    assert!(String::from_utf8_lossy(&ambiguous.stderr).contains("Remote Login"));
    assert!(!members.exists());
    assert_eq!(fixture.ssh_edits(), 0);

    let masked_preview = |password: &str, authority: &str| {
        fixture
            .configured_command()
            .arg("--preview")
            .env("FIXTURE_PASSWORD", password)
            .env("FIXTURE_AUTHORITY", authority)
            .output()
            .unwrap()
    };
    let masked = masked_preview("********", "no");
    assert!(masked.status.success(), "{masked:?}");
    let plan = String::from_utf8_lossy(&masked.stdout);
    assert_eq!(
        summary_rows(&plan, PREVIEW_END),
        [
            "Verify managed files and restore missing items",
            "Keep Remote Login settings",
            "Verify worker password state with administrator privileges before applying",
        ],
        "{plan}"
    );
    for rejected in [
        masked_preview("***", "no"),
        masked_preview("********", "yes"),
    ] {
        assert!(!rejected.status.success(), "{rejected:?}");
        assert!(String::from_utf8_lossy(&rejected.stderr)
            .contains("refusing to use the existing voffworker account"));
    }
    let refused = WorkerFixture::confirm(
        fixture
            .configured_command()
            .env("FIXTURE_PASSWORD", "********"),
    );
    assert!(!refused.status.success(), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr)
        .contains("refusing to use the existing voffworker account"));
    assert!(!members.exists());
    assert_eq!(fixture.ssh_edits(), 0);
}

#[test]
fn worker_normalizes_the_inherited_installation_group_on_first_apply() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let parent_owner = fixture.root.join("account/application-support-owner");
    fs::write(&parent_owner, "0 80\n").unwrap();
    let install_owner = fixture.root.join("account/install-owner");
    let edits = fixture.root.join("account/install-owner-edits");
    let install = fixture.install();
    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    assert!(!install.exists());
    assert!(!install_owner.exists());
    assert!(!edits.exists());
    assert!(!fixture.root.join("library/.voff.lock").exists());

    let applied = fixture.run(None);
    assert!(applied.status.success(), "{applied:?}");
    assert!(String::from_utf8_lossy(&applied.stdout).contains("Worker installation applied."));
    assert_eq!(fs::read_to_string(&parent_owner).unwrap(), "0 80\n");
    assert_eq!(fs::read_to_string(&install_owner).unwrap(), "0 0\n");
    assert_eq!(fs::metadata(&install).unwrap().mode() & 0o7777, 0o755);
    assert_eq!(fs::read_to_string(&edits).unwrap(), "0:0\n");
    assert!(install.join("worker.json").is_file());
}

#[test]
fn worker_retries_an_empty_installation_directory_with_the_inherited_group() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    let parent_owner = fixture.root.join("account/application-support-owner");
    fs::write(&parent_owner, "0 80\n").unwrap();
    let install_owner = fixture.root.join("account/install-owner");
    let edits = fixture.root.join("account/install-owner-edits");
    let install = fixture.install();

    let interrupted = fixture.run(Some("FAIL_INSTALL_GROUP_REPAIR"));
    assert!(!interrupted.status.success(), "{interrupted:?}");
    assert_eq!(fs::read_to_string(&install_owner).unwrap(), "0 80\n");
    assert!(fs::read_dir(&install).unwrap().next().is_none());
    let metadata = fs::metadata(&install).unwrap();
    assert_eq!(metadata.mode() & 0o7777, 0o755);

    let preview = fixture
        .configured_command()
        .arg("--preview")
        .output()
        .unwrap();
    assert!(preview.status.success(), "{preview:?}");
    let plan = String::from_utf8_lossy(&preview.stdout);
    assert!(
        plan.contains(&format!(
            "Repair worker installation {} from UID 0, GID 80, mode 0755 to root:wheel (UID 0, GID 0), mode 0755",
            install.display()
        )),
        "{plan}"
    );
    assert!(plan.contains("Preview only"), "{plan}");
    assert_eq!(fs::read_to_string(&install_owner).unwrap(), "0 80\n");
    assert_eq!(fs::metadata(&install).unwrap().ino(), metadata.ino());
    assert!(fs::read_dir(&install).unwrap().next().is_none());
    assert!(!edits.exists());

    let applied = fixture.run(None);
    assert!(applied.status.success(), "{applied:?}");
    assert_eq!(fs::read_to_string(&parent_owner).unwrap(), "0 80\n");
    assert_eq!(fs::read_to_string(&install_owner).unwrap(), "0 0\n");
    assert_eq!(fs::metadata(&install).unwrap().ino(), metadata.ino());
    assert_eq!(fs::metadata(&install).unwrap().mode() & 0o7777, 0o755);
    assert!(install.join("worker.json").is_file());

    let repeated = fixture.run(None);
    assert!(repeated.status.success(), "{repeated:?}");
    assert!(String::from_utf8_lossy(&repeated.stdout).contains("No changes applied."));
    assert_eq!(fs::read_to_string(&edits).unwrap(), "0:0\n");
}

#[test]
fn worker_refuses_unsafe_candidates_for_installation_group_repair() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    for (uid, gid, mode, kind) in [
        (501, 80, 0o755, "foreign owner"),
        (0, 20, 0o755, "unrelated group"),
        (0, 80, 0o775, "group-writable"),
        (0, 80, 0o757, "world-writable"),
        (0, 80, 0o750, "unexpected mode"),
        (0, 80, 0o755, "nonempty"),
        (0, 80, 0o755, "ACL"),
        (0, 80, 0o755, "symbolic link"),
    ] {
        let fixture = WorkerFixture::new();
        fs::write(
            fixture.root.join("account/application-support-owner"),
            "0 80\n",
        )
        .unwrap();
        let install = fixture.install();
        let ids = format!("{uid} {gid}\n");
        let install_owner = fixture.root.join("account/install-owner");
        fs::write(&install_owner, &ids).unwrap();
        let directory = if kind == "symbolic link" {
            let target = fixture.root.join("linked-install");
            fs::create_dir(&target).unwrap();
            symlink(&target, &install).unwrap();
            target
        } else {
            fs::create_dir(&install).unwrap();
            install.clone()
        };
        fs::set_permissions(&directory, Permissions::from_mode(mode)).unwrap();
        if kind == "nonempty" {
            fs::write(install.join(".unexpected"), b"preserve this file\n").unwrap();
        }
        if kind == "ACL" {
            let output = Command::new("/bin/chmod")
                .args(["+a", "everyone allow list"])
                .arg(&install)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }

        let rejected = fixture.run(None);
        assert!(!rejected.status.success(), "{kind}: {rejected:?}");
        assert!(
            String::from_utf8_lossy(&rejected.stderr).contains(install.to_str().unwrap()),
            "{kind}: {rejected:?}"
        );
        assert_eq!(fs::read_to_string(&install_owner).unwrap(), ids, "{kind}");
        assert_eq!(
            fs::metadata(&install).unwrap().mode() & 0o7777,
            mode,
            "{kind}"
        );
        assert!(
            !fixture.root.join("account/install-owner-edits").exists(),
            "{kind}"
        );
        assert!(!fixture.root.join("library/.voff.lock").exists(), "{kind}");
        assert!(!fixture.root.join("account/user").exists(), "{kind}");
        if kind == "nonempty" {
            assert_eq!(
                fs::read(install.join(".unexpected")).unwrap(),
                b"preserve this file\n"
            );
        }
    }
}

#[test]
fn worker_refuses_when_the_reviewed_installation_directory_is_replaced() {
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let fixture = WorkerFixture::new();
    fs::write(
        fixture.root.join("account/application-support-owner"),
        "0 80\n",
    )
    .unwrap();
    let install = fixture.install();
    DirBuilder::new().mode(0o755).create(&install).unwrap();
    let install_owner = fixture.root.join("account/install-owner");
    fs::write(&install_owner, "0 80\n").unwrap();
    let inode = fs::metadata(&install).unwrap().ino();

    let raced = fixture.run(Some("FIXTURE_REPLACE_REVIEWED_INSTALL"));
    assert!(!raced.status.success(), "{raced:?}");
    assert!(
        String::from_utf8_lossy(&raced.stderr).contains("changed after preview"),
        "{raced:?}"
    );
    let reviewed = fixture.root.join("reviewed-install");
    assert_eq!(fs::metadata(&reviewed).unwrap().ino(), inode);
    assert_ne!(fs::metadata(&install).unwrap().ino(), inode);
    assert!(fs::read_dir(&reviewed).unwrap().next().is_none());
    assert!(fs::read_dir(&install).unwrap().next().is_none());
    assert_eq!(fs::read_to_string(&install_owner).unwrap(), "0 80\n");
    assert!(!fixture.root.join("account/install-owner-edits").exists());
    assert!(!fixture.root.join("account/user").exists());
}

#[test]
fn worker_refuses_unmanaged_access_files_and_legacy_installations() {
    let fixture = WorkerFixture::new();
    let install = fixture.install();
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

#[test]
fn worker_provision_refuses_previous_active_installation_before_mutating() {
    let fixture = WorkerFixture::new();
    for (path, diagnostic) in [
        (
            "library/VogOffload",
            "previous worker installation detected",
        ),
        (
            "library/.vog-offload-retiring",
            "previous worker installation detected",
        ),
        (
            "ssh/sshd_config.d/000-vog-offload.conf",
            "previous worker installation detected",
        ),
        (
            "library/LaunchDaemons/org.voglang.voff-enrollment.plist",
            "previous worker installation detected",
        ),
        (
            "account/previous-enrollment-loaded",
            "previous enrollment service is still loaded",
        ),
    ] {
        let marker = fixture.root.join(path);
        fs::write(&marker, b"previous installation fixture").unwrap();
        let refused = fixture
            .configured_command()
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!refused.status.success(), "{refused:?}");
        let error = String::from_utf8_lossy(&refused.stderr);
        assert!(error.contains(diagnostic), "{error}");
        assert!(
            error.contains("Use the previously installed binary"),
            "{error}"
        );
        assert_eq!(fs::read(&marker).unwrap(), b"previous installation fixture");
        assert!(!fixture.install().exists());
        assert!(!fixture.root.join("library/.voff.lock").exists());
        assert!(!fixture
            .root
            .join("ssh/sshd_config.d/000-voff.conf")
            .exists());
        assert!(!fixture.root.join("account/user").exists());
        fs::remove_file(marker).unwrap();
    }
}

#[test]
fn provisioned_ssh_entry_runs_the_controller_with_a_spaced_path() {
    let fixture = WorkerFixture::new();
    let controller = fixture.root.join("source-voff");
    fs::write(
        &controller,
        r#"#!/bin/sh
set -eu
if [ "$1" = worker ]; then
    [ "$#" -eq 2 ]
    [ -z "${SSH_ORIGINAL_COMMAND+x}" ]
    printf '%s\n' "$HOME" "$SSH_USER_AUTH" "$2"
fi
"#,
    )
    .unwrap();
    fs::set_permissions(&controller, Permissions::from_mode(0o755)).unwrap();
    let applied = WorkerFixture::confirm(fixture.command_for(&controller).args([
        "--name",
        "FGX-test",
        "--nono",
        "/usr/bin/true",
    ]));
    assert!(applied.status.success(), "{applied:?}");

    let rule = fs::read_to_string(fixture.root.join("ssh/sshd_config.d/000-voff.conf")).unwrap();
    let force_command = rule
        .lines()
        .find_map(|line| line.strip_prefix("    ForceCommand "))
        .unwrap();
    let dispatch = |verb| {
        Command::new("/bin/sh")
            .args(["-c", force_command])
            .env_clear()
            .env("SSH_ORIGINAL_COMMAND", verb)
            .env("SSH_USER_AUTH", "fixture auth")
            .output()
            .unwrap()
    };
    let accepted = dispatch("voff-worker");
    assert!(accepted.status.success(), "{accepted:?}");
    assert_eq!(
        String::from_utf8(accepted.stdout).unwrap(),
        format!(
            "{}\nfixture auth\n{}\n",
            fixture.root.join("data/home").display(),
            fixture.install().join("worker.json").display(),
        )
    );
    let rejected = dispatch("vog-offload-worker");
    assert_eq!(rejected.status.code(), Some(126), "{rejected:?}");
    assert!(rejected.stdout.is_empty());
}
