use std::{env, ffi::OsString, os::unix::process::CommandExt, process::Command};

const WORKER_SCRIPT: &str = include_str!("../scripts/provision-worker");
const UNINSTALL_SCRIPT: &str = concat!(
    include_str!("../scripts/export-worker-archive"),
    "\n",
    include_str!("../scripts/uninstall-worker")
);
const LIFECYCLE_RECIPE: &str = include_str!("../scripts/lifecycle-nono");
const LIFECYCLE_PROFILE: &str = include_str!("../scripts/lifecycle-profile.json");
const CLAUDE_LAUNCHER: &str = include_str!("../scripts/launch-claude");
const CREDENTIAL_READER: &str = include_str!("../scripts/read-provider-credential.pl");
const GLM_LAUNCHER: &str = include_str!("../scripts/launch-glm");
const CODEX_LAUNCHER: &str = include_str!("../scripts/launch-codex");
const SUBMITTER_SCRIPT: &str = include_str!("../scripts/provision-submitter");

fn shell(script: &str, command_name: &str) -> Command {
    let mut command = Command::new("/bin/bash");
    command
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .args(["--noprofile", "--norc", "-c", script, command_name]);
    command
}

fn worker_admin_shell(script: &str, name: &str) -> Command {
    let mut command = shell(script, name);
    command.current_dir("/");
    // Both admin commands cross into the invoking user's filesystem as that user.
    if unsafe { libc::geteuid() } == 0 {
        if let Ok(uid) = env::var("SUDO_UID") {
            if uid.bytes().all(|byte| byte.is_ascii_digit()) && uid.parse::<u32>().is_ok() {
                command.env("SUDO_UID", uid);
            }
        }
    }
    command
}

pub(crate) fn worker(args: &[OsString]) -> Result<(), String> {
    let executable = env::current_exe().map_err(|error| format!("locate executable: {error}"))?;
    let error = worker_admin_shell(WORKER_SCRIPT, "voff worker provision")
        .env("TERM", env::var_os("TERM").unwrap_or_else(|| "dumb".into()))
        .env("VOFF_CLI_VERSION", env!("CARGO_PKG_VERSION"))
        .arg(executable)
        .arg(LIFECYCLE_RECIPE)
        .arg(LIFECYCLE_PROFILE)
        .arg(CLAUDE_LAUNCHER)
        .arg(CREDENTIAL_READER)
        .arg(GLM_LAUNCHER)
        .arg(CODEX_LAUNCHER)
        .args(args)
        .exec();
    Err(format!("start worker provisioning: {error}"))
}

pub(crate) fn enroll_codex() -> Result<(), String> {
    crate::codex_supervisor::enroll()
}

pub(crate) fn uninstall_worker(args: &[OsString]) -> Result<(), String> {
    // Relative archive paths are anchored to the caller's directory when available.
    let caller_directory = env::current_dir().unwrap_or_default();
    let error = worker_admin_shell(UNINSTALL_SCRIPT, "voff worker uninstall")
        .env("VOFF_UNINSTALL_CALLER_DIRECTORY", caller_directory)
        .args(args)
        .exec();
    Err(format!("start worker uninstall: {error}"))
}

pub(crate) fn submitter(args: &[OsString], pairing: bool) -> Result<(), String> {
    if args.iter().any(|arg| arg == "--route-only") {
        return Err("use voff submitter pair worker on the submitter".into());
    }
    let mut command = shell(
        SUBMITTER_SCRIPT,
        if pairing {
            "voff submitter pair worker"
        } else {
            "voff submitter provision"
        },
    );
    let executable = env::current_exe().map_err(|error| format!("locate executable: {error}"))?;
    command.env("VOFF_PROFILE_EXE", &executable);
    if ["NONO_CAP_FILE", "NONO_PROXY_TOKEN"]
        .iter()
        .any(|name| env::var_os(name).is_some_and(|value| !value.is_empty()))
    {
        command.env("VOFF_PROVISION_NONO_SESSION", "1");
    }
    for name in ["XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME"] {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
        }
    }
    if pairing {
        command.env("VOFF_PAIR_EXE", executable).arg("--route-only");
    } else {
        command.current_dir("/");
    }
    let error = command.args(args).exec();
    let action = if pairing {
        "worker pairing"
    } else {
        "submitter provisioning"
    };
    Err(format!("start {action}: {error}"))
}
