#![cfg(target_os = "macos")]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const LAUNCHER: &str = include_str!("../scripts/launch-codex");
const PROFILE: &str = include_str!("../scripts/codex-profile.json");

struct Temp(PathBuf);

impl Drop for Temp {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn executable(path: &Path, script: &str) {
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn codex_launcher_refreshes_privately_and_hands_off_the_exact_responses_route() {
    let temp = Command::new("/usr/bin/mktemp")
        .args(["-d", "/private/tmp/voff-codex-launcher.XXXXXXXX"])
        .output()
        .unwrap();
    assert!(temp.status.success(), "{temp:?}");
    let temp = Temp(PathBuf::from(
        String::from_utf8(temp.stdout).unwrap().trim(),
    ));
    let root = &temp.0;
    let install = root.join("Application Support");
    let home = root.join("home");
    let state = root.join("state");
    let supervisor = root.join("supervisor");
    let id = "00000000000000000000000000000001";
    let workspace = state.join("workspaces").join(id);
    let control = state.join("control").join(id);
    for path in [
        &install,
        &home,
        &workspace,
        &control,
        &supervisor.join("codex-login"),
    ] {
        fs::create_dir_all(path).unwrap();
    }
    fs::set_permissions(&supervisor, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(supervisor.join("codex-login/auth.json"), b"inert login").unwrap();
    let profile = control.join("codex-profile.json");
    fs::write(&profile, PROFILE).unwrap();

    let launcher = install.join("launch-codex");
    let rendered = LAUNCHER.replace(
        "PATH=/opt/homebrew/bin:/usr/local/bin type",
        "PATH=\"$install_dir\" type",
    );
    executable(&launcher, &format!(
        "#!/bin/bash -p\ninstall_dir='{install}'\nhome='{home}'\nstate='{state}'\nsupervisor='{supervisor}'\n{rendered}",
        install = install.display(), home = home.display(), state = state.display(), supervisor = supervisor.display(),
    ));
    executable(
        &install.join("voff"),
        r#"#!/bin/bash
set -eu
[[ "$#" = 1 && "$HOME" = "$TMPDIR" && "$HOME" = */supervisor && "$PWD" = */home ]]
[[ -z "${OPENAI_API_KEY+x}${CODEX_HOME+x}${VOFF_CODEX_PHANTOM+x}${VOFF_CODEX_BASE_URL+x}" ]]
case "$1" in
    __check-codex-login) [ -f "$HOME/codex-login/auth.json" ] ;;
    __refresh-codex)
        [ ! -f "$HOME/refresh-fails" ] || exit 32
        printf 'inert bearer' >"$HOME/codex-bearer"
        printf 'fixture-account-id\n'
        ;;
    *) exit 98 ;;
esac
"#,
    );
    executable(
        &install.join("nono"),
        r#"#!/bin/bash
set -eu
if [ "$1" = profile ]; then
    [[ "$#" = 3 && "$2" = validate && "$3" = */control/00000000000000000000000000000001/codex-profile.json ]]
    exit
fi
[[ "$1 $2 $3 $4 $5 $6" = 'run --silent --no-diagnostics --no-audit --no-rollback --strict-broker-path' ]]
[[ "$7" = --profile && "$8" = */control/00000000000000000000000000000001/codex-profile.json ]]
[[ "$9" = --workdir && "${10}" = */workspaces/00000000000000000000000000000001 ]]
[[ "${11}" = --allow && "${12}" = "${10}" && "${13}" = -- ]]
[[ -z "${OPENAI_API_KEY+x}${CODEX_HOME+x}" ]]
[[ "$HOME" = "$TMPDIR" && "$(/bin/cat "$HOME/codex-bearer")" = 'inert bearer' ]]
if [ -f "$HOME/exposed-bearer" ]; then
    /bin/mv "$HOME/codex-login" "$HOME/codex-login.hidden"
elif [ ! -f "$HOME/exposed" ]; then
    /bin/mv "$HOME" "$HOME.hidden"
fi
export NONO_PROXY_TOKEN=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
export VOFF_CODEX_PHANTOM=voff-codex-$NONO_PROXY_TOKEN
export VOFF_CODEX_BASE_URL=http://127.0.0.1:41803/voff_codex/
export OPENAI_API_KEY=unexpected-broker-variable
shift 13
exec "$@"
"#,
    );
    executable(
        &install.join("codex"),
        r#"#!/bin/bash
set -eu
if [ "$1" = --version ]; then exit 0; fi
[[ "$PWD" = "$HOME" && "$CODEX_HOME" = "$PWD"/.voff-codex.*/home && "$TMPDIR" = "${CODEX_HOME%/home}/tmp" ]]
[[ -d "$CODEX_HOME" && ! -e "$CODEX_HOME/auth.json" && -d "$TMPDIR" ]]
[[ -z "${OPENAI_API_KEY+x}${NONO_PROXY_TOKEN+x}" ]]
[[ "$VOFF_CODEX_ACCOUNT_ID" = fixture-account-id && "$VOFF_CODEX_PHANTOM" = voff-codex-0123456789abcdef* ]]
if [ "$1" = debug ]; then
    [[ "$#" = 3 && "$2" = models && "$3" = --bundled ]]
    printf 'bundled catalog\n'
    exit
fi
[[ "$1" = -c && "$2" = 'cli_auth_credentials_store="file"' ]]
[[ "$3" = -c && "$4" = 'check_for_update_on_startup=false' ]]
[[ "$5" = -c && "$6" = 'model_provider="voff"' ]]
[[ "$7" = -c && "$8" = 'model_providers.voff.name="Voff subscription"' ]]
[[ "$9" = -c && "${10}" = 'model_providers.voff.base_url="http://127.0.0.1:41803/voff_codex/backend-api/codex"' ]]
[[ "${11}" = -c && "${12}" = 'model_providers.voff.wire_api="responses"' ]]
[[ "${13}" = -c && "${14}" = 'model_providers.voff.env_key="VOFF_CODEX_PHANTOM"' ]]
[[ "${15}" = -c && "${16}" = 'model_providers.voff.env_http_headers={"ChatGPT-Account-ID"="VOFF_CODEX_ACCOUNT_ID"}' ]]
[[ "${17}" = -c && "${18}" = 'model_providers.voff.supports_websockets=false' ]]
shift 18
[[ "$#" = 3 && "$1" = exec && "$2" = -- && "$3" = 'Prompt with spaces' ]]
printf 'responses route verified\n'
"#,
    );

    let command = || {
        let mut command = Command::new(&launcher);
        command
            .env_clear()
            .env("OPENAI_API_KEY", "ambient")
            .env("CODEX_HOME", "/untrusted")
            .stdin(Stdio::null());
        command
    };
    let ready = command().arg("--check").arg(&profile).output().unwrap();
    assert!(ready.status.success(), "{ready:?}");
    assert_eq!(ready.stdout, b"voff-codex-profile-v1\n");
    assert!(!supervisor.join("codex-bearer").exists());

    let run = || {
        command().args([&workspace, &profile]).args([
        "/bin/bash", "-ec", "codex debug models\ncodex debug models --bundled\nexec codex exec -- 'Prompt with spaces'",
    ]).output().unwrap()
    };
    fs::write(supervisor.join("refresh-fails"), []).unwrap();
    let refresh_failed = run();
    assert!(!refresh_failed.status.success(), "{refresh_failed:?}");
    assert!(String::from_utf8_lossy(&refresh_failed.stderr).contains("worker login refresh failed"));
    assert!(!supervisor.join("codex-bearer").exists());
    fs::remove_file(supervisor.join("refresh-fails")).unwrap();

    fs::write(supervisor.join("exposed"), []).unwrap();
    let exposed = run();
    assert!(!exposed.status.success(), "{exposed:?}");
    assert!(String::from_utf8_lossy(&exposed.stderr).contains("login file is readable in the job"));
    fs::remove_file(supervisor.join("exposed")).unwrap();

    fs::write(supervisor.join("exposed-bearer"), []).unwrap();
    let exposed_bearer = run();
    assert!(!exposed_bearer.status.success(), "{exposed_bearer:?}");
    assert!(String::from_utf8_lossy(&exposed_bearer.stderr)
        .contains("bearer file is readable in the job"));
    fs::remove_file(supervisor.join("exposed-bearer")).unwrap();
    fs::rename(
        supervisor.join("codex-login.hidden"),
        supervisor.join("codex-login"),
    )
    .unwrap();

    let launched = run();
    assert!(launched.status.success(), "{launched:?}");
    assert_eq!(
        launched.stdout,
        b"bundled catalog\nbundled catalog\nresponses route verified\n"
    );
}
