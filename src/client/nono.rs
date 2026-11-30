use super::{
    io_error, provisioned_name, quote_argument, select_configured, storage_path, Configured,
    WORKER_ACCOUNT,
};
use std::{
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const CLIENT_CONFIG_ENV: &str = "VOFF_NONO_CLIENT_CONFIG";

pub(super) fn paired_client(explicit: Option<&Path>) -> Result<Option<PathBuf>, String> {
    let selected = select_paired_client(explicit, |name| env::var_os(name))?;
    if selected.is_some() {
        crate::nono_ssh::proxy_available()?;
    }
    Ok(selected)
}

fn select_paired_client(
    explicit: Option<&Path>,
    environment: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, String> {
    if environment("NONO_CAP_FILE").is_none() && environment("NONO_PROXY_TOKEN").is_none() {
        return Ok(None);
    }
    let pinned = environment(CLIENT_CONFIG_ENV).map(PathBuf::from);
    if explicit.is_some() && explicit != pinned.as_deref() {
        return Ok(None);
    }
    let nonempty = |name| environment(name).is_some_and(|value| !value.is_empty());
    if !nonempty("NONO_PROXY_TOKEN") || !(nonempty("HTTPS_PROXY") || nonempty("HTTP_PROXY")) {
        return Err("nono has no SSH network proxy. Enable the worker route in the nono profile or use a submitter relay".into());
    }
    pinned.map(Some).ok_or_else(|| {
        format!(
            "the nono profile must set {CLIENT_CONFIG_ENV} to the selected pairing's client.json"
        )
    })
}

fn checked_file(path: &Path) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| io_error(&path.display().to_string(), error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error(&path.display().to_string(), error))?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(format!(
            "expected {} to be a regular file owned and writable only by the submitter",
            path.display()
        ));
    }
    crate::access::no_acl(path)?;
    Ok(file)
}

fn pinned_worker(path: &Path) -> Result<&str, String> {
    let worker = path
        .parent()
        .filter(|worker| {
            path.file_name().is_some_and(|file| file == "client.json")
                && worker
                    .parent()
                    .and_then(Path::file_name)
                    .is_some_and(|parent| parent == "voff")
        })
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .filter(|name| provisioned_name(name));
    worker.ok_or_else(|| format!("{CLIENT_CONFIG_ENV} must name a managed worker's client.json"))
}

pub(super) fn configure(path: &Path, host: Option<&str>) -> Result<Configured, String> {
    // The launcher grants the selected pairing's files individually. Open the
    // exact manifest it supplied without scanning or probing the XDG base.
    let path = storage_path(path, CLIENT_CONFIG_ENV)?;
    let name = pinned_worker(&path)?;
    if host.is_some_and(|host| host != name) {
        return Err(format!(
            "the nono profile selects worker {name}. Use --host {name}"
        ));
    }
    let config = serde_json::from_reader(checked_file(&path)?)
        .map_err(|error| format!("invalid {}: {error}", path.display()))?;
    let mut settings = select_configured(config, Some(name))?;
    let route = &mut settings.route;
    let ssh_config = path.with_file_name("ssh_config");
    if route.ssh_config.as_deref() != Some(ssh_config.as_path())
        || route.ssh_alias != format!("voff-{name}")
        || route.worker != name
        || route.account != WORKER_ACCOUNT
    {
        return Err("nono requires the selected worker's managed SSH pairing".into());
    }
    checked_file(&ssh_config)?;
    checked_file(&path.with_file_name("known_hosts"))?;
    let (host, port) = ssh_destination(&ssh_config, &route.ssh_alias)?;
    let executable =
        env::current_exe().map_err(|error| io_error("locate voff executable", error))?;
    route.nono = Some(Proxy::new(&executable, host, port)?);
    Ok(settings)
}

fn ssh_destination(config: &Path, alias: &str) -> Result<(String, u16), String> {
    let output = Command::new("/usr/bin/ssh")
        .args(["-G", "-T", "-o", "CanonicalizeHostname=no", "-F"])
        .arg(config)
        .args(["--", alias])
        .stdin(Stdio::null())
        .output()
        .map_err(|error| io_error("read the paired SSH destination", error))?;
    if !output.status.success() {
        return Err("OpenSSH could not read the paired worker configuration".into());
    }
    let config = std::str::from_utf8(&output.stdout)
        .map_err(|_| "OpenSSH returned an invalid paired worker configuration")?;
    let host = config
        .lines()
        .find_map(|line| line.strip_prefix("hostname "))
        .ok_or("the paired SSH destination must use a DNS name or IP address")?;
    let port = config
        .lines()
        .find_map(|line| line.strip_prefix("port "))
        .and_then(|port| port.parse::<u16>().ok())
        .filter(|&port| port != 0)
        .ok_or("the paired SSH destination has an invalid port")?;
    Ok((host.to_owned(), port))
}

#[derive(Clone, Debug)]
pub(super) struct Proxy {
    command: String,
    host: String,
    port: u16,
}

impl Proxy {
    fn new(executable: &Path, host: String, port: u16) -> Result<Self, String> {
        let executable = executable
            .to_str()
            .filter(|path| !path.chars().any(char::is_control))
            .ok_or("voff executable path cannot be represented in the OpenSSH proxy command")?;
        // OpenSSH expands percent tokens before passing ProxyCommand to a
        // shell. Substitute the validated destination ourselves and protect
        // any percent signs and shell metacharacters in the executable path.
        crate::nono_ssh::worker_authority(&host, &port.to_string())?;
        let program = quote_argument(&executable.replace('%', "%%"));
        let destination = quote_argument(&host);
        let command = format!("{program} __nono-ssh-proxy {destination} {port}");
        Ok(Self {
            command,
            host,
            port,
        })
    }

    pub(super) fn apply(&self, command: &mut Command) {
        command
            .env("SHELL", "/bin/sh")
            .args(["-o", "CanonicalizeHostname=no"])
            .args(["-o", "ControlPath=none"])
            .args(["-o", "PermitLocalCommand=no"])
            .args(["-o", "ProxyUseFdpass=no"])
            .args(["-o", &format!("HostName={}", self.host)])
            .args(["-p", &self.port.to_string()])
            .args(["-o", &format!("ProxyCommand={}", self.command)]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{atomic_write, ssh_command, tests::Temp};
    use serde_json::json;
    use std::{collections::BTreeMap, fs, os::unix::fs::PermissionsExt};

    #[test]
    fn only_the_managed_pairing_uses_the_nono_proxy() {
        let pinned = Path::new("/example/.config/voff/worker/client.json");
        let custom = Path::new("/example/workspace/custom.json");
        let mut vars = BTreeMap::from([(CLIENT_CONFIG_ENV, pinned.as_os_str().to_owned())]);
        assert!(select_paired_client(None, |name| vars.get(name).cloned())
            .unwrap()
            .is_none());
        vars.insert("NONO_CAP_FILE", "/example/capabilities".into());
        assert!(select_paired_client(None, |name| vars.get(name).cloned())
            .unwrap_err()
            .contains("no SSH network proxy"));
        assert!(select_paired_client(Some(pinned), |name| vars.get(name).cloned()).is_err());
        assert!(
            select_paired_client(Some(custom), |name| vars.get(name).cloned())
                .unwrap()
                .is_none()
        );
        vars.insert("NONO_PROXY_TOKEN", "test-token".into());
        vars.insert("HTTP_PROXY", "http://127.0.0.1:8011".into());
        assert_eq!(
            select_paired_client(None, |name| vars.get(name).cloned()).unwrap(),
            Some(pinned.into())
        );
        assert_eq!(
            select_paired_client(Some(pinned), |name| vars.get(name).cloned()).unwrap(),
            Some(pinned.into())
        );
        vars.remove(CLIENT_CONFIG_ENV);
        assert!(select_paired_client(None, |name| vars.get(name).cloned())
            .unwrap_err()
            .contains(CLIENT_CONFIG_ENV));
    }

    fn legacy_pairing(temp: &Temp) -> PathBuf {
        let worker = temp.0.join("existing config/voff/worker");
        fs::create_dir_all(&worker).unwrap();
        let config = worker.join("client.json");
        let ssh_config = worker.join("ssh_config");
        atomic_write(
            &ssh_config,
            b"Host voff-worker\n    HostName worker.example.test\n    Port 22\n",
        )
        .unwrap();
        atomic_write(&worker.join("known_hosts"), b"").unwrap();
        atomic_write(
            &config,
            json!({
                "state_dir": temp.0.join("state"),
                "artifact_dir": temp.0.join("artifacts"),
                "hosts": {
                    "worker": {
                        "ssh_alias": "voff-worker",
                        "ssh_config": ssh_config,
                        "worker": "worker",
                        "account": "voffworker"
                    }
                }
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        config
    }

    #[test]
    fn the_overlay_pins_an_existing_pairing_without_altering_its_ssh_configuration() {
        let temp = Temp::new();
        let config = legacy_pairing(&temp);
        let settings = configure(&config, Some("worker")).unwrap();
        assert!(configure(&config, Some("other"))
            .err()
            .unwrap()
            .contains("profile selects worker worker"));
        let plain = super::super::configured(&config, None).unwrap();
        assert_eq!(
            serde_json::to_value(&settings.route).unwrap(),
            serde_json::to_value(&plain.route).unwrap()
        );
        let command = ssh_command(&settings.route);
        let command_args: Vec<_> = command.get_args().collect();
        assert!(command_args.contains(&config.with_file_name("ssh_config").as_os_str()));
        assert!(command_args.iter().any(|arg| {
            arg.to_str().is_some_and(|arg| {
                arg.starts_with("ProxyCommand=")
                    && arg.ends_with(" __nono-ssh-proxy worker.example.test 22")
            })
        }));
        assert!(!ssh_command(&plain.route)
            .get_args()
            .any(|arg| arg.to_string_lossy().starts_with("ProxyCommand=")));
    }

    #[test]
    fn an_unsafe_managed_file_or_ssh_destination_is_refused() {
        let temp = Temp::new();
        let config = legacy_pairing(&temp);
        let ssh_config = config.with_file_name("ssh_config");
        fs::set_permissions(&ssh_config, fs::Permissions::from_mode(0o622)).unwrap();
        assert!(configure(&config, None)
            .err()
            .unwrap()
            .contains("writable only by the submitter"));
        let replacement = temp.0.join("alternate");
        fs::rename(&ssh_config, &replacement).unwrap();
        std::os::unix::fs::symlink(&replacement, &ssh_config).unwrap();
        assert!(configure(&config, None).is_err());
        fs::remove_file(&ssh_config).unwrap();
        atomic_write(
            &ssh_config,
            b"Host voff-worker\n    HostName \"unsafe'host\"\n    Port 22\n",
        )
        .unwrap();
        assert!(configure(&config, None).is_err());
    }

    #[test]
    fn ssh_reaches_an_executable_with_spaces_quotes_and_percent_tokens_in_its_path() {
        let temp = Temp::new();
        let executable = temp.0.join("bin with ' %h %% $() voff");
        fs::write(
            &executable,
            b"#!/bin/sh\nprintf 'received <%s> <%s> <%s>\\n' \"$1\" \"$2\" \"$3\" >&2\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let proxy = Proxy::new(&executable, "2001:db8::1".into(), 22).unwrap();
        let mut ssh = Command::new("/usr/bin/ssh");
        proxy.apply(&mut ssh);
        let result = ssh
            .args(["-F", "/dev/null", "-T", "--", "synthetic"])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(!result.status.success());
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert!(
            stderr.contains("received <__nono-ssh-proxy> <2001:db8::1> <22>"),
            "{stderr}"
        );
    }
}
