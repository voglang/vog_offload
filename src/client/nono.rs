use super::{
    io_error, provisioned_name, quote_argument, select_configured, storage_path, Configured,
    WORKER_ACCOUNT,
};
use std::{
    collections::BTreeMap,
    env,
    ffi::OsString,
    fs::{File, OpenOptions},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const CLIENT_CONFIGS_ENV: &str = "VOFF_NONO_CLIENT_CONFIGS";
const LEGACY_CLIENT_CONFIG_ENV: &str = "VOFF_NONO_CLIENT_CONFIG";

pub(super) fn paired_client(
    explicit: Option<&Path>,
    host: Option<&str>,
) -> Result<Option<PathBuf>, String> {
    let selected = select_paired_client(explicit, host, |name| env::var_os(name))?;
    if selected.is_some() {
        crate::nono_ssh::proxy_available()?;
    }
    Ok(selected)
}

fn select_paired_client(
    explicit: Option<&Path>,
    host: Option<&str>,
    environment: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, String> {
    if environment("NONO_CAP_FILE").is_none() && environment("NONO_PROXY_TOKEN").is_none() {
        return Ok(None);
    }
    let workers = granted_workers(&environment)?;
    let available = || {
        workers
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let selected = if let Some(explicit) = explicit {
        let absolute;
        let explicit = if explicit.is_absolute() || workers.is_empty() {
            explicit
        } else {
            absolute = env::current_dir()
                .map_err(|error| io_error("resolve --config path", error))?
                .join(explicit);
            &absolute
        };
        let Some((name, path)) = workers.iter().find(|(_, path)| *path == explicit) else {
            return Ok(None);
        };
        if host.is_some_and(|host| host != name) {
            return Err(format!(
                "the nono profile selects worker {name}. Use --host {name} with this --config"
            ));
        }
        path
    } else if workers.is_empty() {
        return Err(format!(
            "the nono profile grants no managed workers. Generate a profile with a paired worker ({CLIENT_CONFIGS_ENV}) or use a submitter relay"
        ));
    } else if let Some(host) = host {
        workers.get(host).ok_or_else(|| {
            format!(
                "worker {host:?} is outside the nono profile's grant. Available workers are {}",
                available()
            )
        })?
    } else if workers.len() == 1 {
        workers.values().next().unwrap()
    } else {
        return Err(format!(
            "the nono profile grants multiple workers ({}). Select one with --host NAME",
            available()
        ));
    };
    let nonempty = |name| environment(name).is_some_and(|value| !value.is_empty());
    if !nonempty("NONO_PROXY_TOKEN") || !(nonempty("HTTPS_PROXY") || nonempty("HTTP_PROXY")) {
        return Err("nono has no SSH network proxy. Enable the worker route in the nono profile or use a submitter relay".into());
    }
    Ok(Some(selected.clone()))
}

fn granted_workers(
    environment: impl Fn(&str) -> Option<OsString>,
) -> Result<BTreeMap<String, PathBuf>, String> {
    let (variable, paths) = match (
        environment(CLIENT_CONFIGS_ENV),
        environment(LEGACY_CLIENT_CONFIG_ENV),
    ) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "set only one of {CLIENT_CONFIGS_ENV} and {LEGACY_CLIENT_CONFIG_ENV}"
            ));
        }
        (Some(configs), None) => {
            let paths = serde_json::from_slice::<Vec<PathBuf>>(configs.as_encoded_bytes())
                .map_err(|_| {
                    format!("{CLIENT_CONFIGS_ENV} must be a JSON array of path strings")
                })?;
            (CLIENT_CONFIGS_ENV, paths)
        }
        (None, Some(config)) => (LEGACY_CLIENT_CONFIG_ENV, vec![config.into()]),
        (None, None) => return Ok(BTreeMap::new()),
    };
    let mut workers = BTreeMap::new();
    for path in paths {
        let path = storage_path(&path, variable)?;
        let name = pinned_worker(&path, variable)?.to_owned();
        if workers.insert(name.clone(), path).is_some() {
            return Err(format!("{variable} contains duplicate worker {name}"));
        }
    }
    Ok(workers)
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

fn pinned_worker<'a>(path: &'a Path, variable: &str) -> Result<&'a str, String> {
    if !path
        .to_str()
        .is_some_and(|path| !path.chars().any(char::is_control))
    {
        return Err(format!(
            "{variable} must contain UTF-8 paths without control characters"
        ));
    }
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
    worker.ok_or_else(|| format!("{variable} must name a managed worker's client.json"))
}

pub(super) fn configure(path: &Path, host: Option<&str>) -> Result<Configured, String> {
    // The launcher grants the selected pairing's files individually. Open the
    // exact manifest it supplied without scanning or probing the XDG base.
    let path = storage_path(path, CLIENT_CONFIGS_ENV)?;
    let name = pinned_worker(&path, CLIENT_CONFIGS_ENV)?;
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

    pub(super) fn unavailable_host(&self, diagnostic: &str) -> Option<&str> {
        crate::nono_ssh::worker_connect_failed(diagnostic).then_some(self.host.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::{atomic_write, smoke_with, ssh_command, ssh_exchange, tests::Temp};
    use serde_json::json;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn only_the_managed_pairing_uses_the_nono_proxy() {
        let pinned = Path::new("/example/.config/voff/worker/client.json");
        let custom = Path::new("/example/workspace/custom.json");
        let mut vars = BTreeMap::from([(LEGACY_CLIENT_CONFIG_ENV, pinned.as_os_str().to_owned())]);
        assert!(
            select_paired_client(None, None, |name| vars.get(name).cloned())
                .unwrap()
                .is_none()
        );
        vars.insert("NONO_CAP_FILE", "/example/capabilities".into());
        assert!(
            select_paired_client(None, None, |name| vars.get(name).cloned())
                .unwrap_err()
                .contains("no SSH network proxy")
        );
        assert!(select_paired_client(Some(pinned), None, |name| vars.get(name).cloned()).is_err());
        assert!(
            select_paired_client(Some(custom), None, |name| vars.get(name).cloned())
                .unwrap()
                .is_none()
        );
        vars.insert("NONO_PROXY_TOKEN", "test-token".into());
        vars.insert("HTTP_PROXY", "http://127.0.0.1:8011".into());
        assert_eq!(
            select_paired_client(None, None, |name| vars.get(name).cloned()).unwrap(),
            Some(pinned.into())
        );
        assert_eq!(
            select_paired_client(Some(pinned), None, |name| vars.get(name).cloned()).unwrap(),
            Some(pinned.into())
        );
        vars.remove(LEGACY_CLIENT_CONFIG_ENV);
        assert!(
            select_paired_client(None, None, |name| vars.get(name).cloned())
                .unwrap_err()
                .contains(CLIENT_CONFIGS_ENV)
        );
    }

    fn proxy_environment(configs: &str) -> BTreeMap<&str, OsString> {
        BTreeMap::from([
            ("NONO_CAP_FILE", "/example/capabilities".into()),
            ("NONO_PROXY_TOKEN", "test-token".into()),
            ("HTTP_PROXY", "http://127.0.0.1:8011".into()),
            (CLIENT_CONFIGS_ENV, configs.into()),
        ])
    }

    #[test]
    fn selects_only_granted_workers_without_reading_their_directories() {
        let alpha = Path::new("/example/xdg config/voff/alpha/client.json");
        let beta = Path::new("/example/xdg config/voff/beta/client.json");
        let configs = json!([beta, alpha]).to_string();
        let vars = proxy_environment(&configs);
        let environment = |name: &str| vars.get(name).cloned();
        assert_eq!(
            select_paired_client(None, Some("beta"), environment).unwrap(),
            Some(beta.into())
        );
        assert_eq!(
            select_paired_client(Some(alpha), None, environment).unwrap(),
            Some(alpha.into())
        );
        assert!(select_paired_client(Some(alpha), Some("beta"), environment)
            .unwrap_err()
            .contains("Use --host alpha"));
        assert!(select_paired_client(None, None, environment)
            .unwrap_err()
            .contains("multiple workers (alpha, beta). Select one with --host NAME"));
        assert!(select_paired_client(None, Some("gamma"), environment)
            .unwrap_err()
            .contains("Available workers are alpha, beta"));

        let single_config = json!([alpha]).to_string();
        let vars = proxy_environment(&single_config);
        assert_eq!(
            select_paired_client(None, None, |name| vars.get(name).cloned()).unwrap(),
            Some(alpha.into())
        );
        let vars = proxy_environment("[]");
        assert!(
            select_paired_client(None, None, |name| vars.get(name).cloned())
                .unwrap_err()
                .contains("grants no managed workers")
        );
    }

    #[test]
    fn refuses_a_malformed_or_duplicated_grant_before_selecting_a_worker() {
        let path = "/example/.config/voff/worker/client.json";
        for (configs, diagnostic) in [
            ("null".into(), "JSON array of path strings"),
            (json!([path, 2]).to_string(), "JSON array of path strings"),
            (
                json!([path, "voff/other/client.json"]).to_string(),
                "absolute path",
            ),
            (
                json!([path, "/example/../voff/other/client.json"]).to_string(),
                "without '..'",
            ),
            (
                json!([path, "/example/pairings/other/client.json"]).to_string(),
                "managed worker's client.json",
            ),
            (
                json!([path, "/example/voff/=other/client.json"]).to_string(),
                "managed worker's client.json",
            ),
            (
                json!([path, "/example\0/voff/other/client.json"]).to_string(),
                "without control characters",
            ),
            (
                json!([path, "/example/.config/voff/worker/./client.json"]).to_string(),
                "duplicate worker worker",
            ),
            (
                json!([path, "/different/base/voff/worker/client.json"]).to_string(),
                "duplicate worker worker",
            ),
        ] {
            let vars = proxy_environment(&configs);
            assert!(
                select_paired_client(None, Some("worker"), |name| vars.get(name).cloned())
                    .unwrap_err()
                    .contains(diagnostic),
                "{configs} did not report {diagnostic:?}"
            );
        }
        let mut vars = proxy_environment("[]");
        vars.insert(LEGACY_CLIENT_CONFIG_ENV, path.into());
        assert!(
            select_paired_client(None, Some("worker"), |name| vars.get(name).cloned())
                .unwrap_err()
                .contains("set only one")
        );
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
    fn resuming_a_plain_ssh_receipt_uses_the_current_nono_proxy() {
        let temp = Temp::new();
        let config = legacy_pairing(&temp);
        let plain = super::super::configured(&config, None).unwrap();
        let root = plain.state_dir.join("smoke");
        let first = smoke_with(plain, None, None, false, |route, _| {
            assert!(route.nono.is_none());
            Err("synthetic connection closed before dispatch".into())
        });
        assert!(first.unwrap_err().contains("before dispatch"));
        let receipt = fs::read_dir(root)
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
            .join("receipt.json");
        let settings = configure(&config, None).unwrap();
        let second = smoke_with(settings, None, Some(&receipt), false, |route, _| {
            assert!(route.nono.is_some());
            Err("synthetic resume reached the current route".into())
        });
        assert!(second.unwrap_err().contains("reached the current route"));
    }

    #[test]
    fn ssh_reaches_an_executable_with_spaces_quotes_and_percent_tokens_in_its_path() {
        let temp = Temp::new();
        let executable = temp.0.join("bin with ' %h %% $() ${UNSET} voff");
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

    #[test]
    fn ssh_routes_tailnet_worker_connect_failures_to_the_status_probe() {
        for (host, proxy_error, expect_probe) in [
            (
                "worker.example.ts.net",
                "voff: nono CONNECT returned HTTP 502: worker unavailable, unresolved, or SSH is refusing connections",
                true,
            ),
            (
                "worker.example.TS.NET.",
                "voff: nono CONNECT returned HTTP 504: worker connection timed out",
                true,
            ),
            (
                "worker.example.ts.net",
                "voff: nono CONNECT returned HTTP 403: destination denied. Check the nono profile grant for this worker",
                false,
            ),
            (
                "worker.example.ts.net",
                "voff: nono CONNECT returned HTTP 407: proxy authentication rejected. Use the current nono session",
                false,
            ),
            (
                "worker.example.test",
                "voff: nono CONNECT returned HTTP 504: worker connection timed out",
                false,
            ),
        ] {
            let temp = Temp::new();
            let config = legacy_pairing(&temp);
            let mut settings = configure(&config, None).unwrap();
            let executable = temp.0.join("synthetic proxy");
            fs::write(
                &executable,
                format!("#!/bin/sh\nprintf '%s\\n' '{}' >&2\nexit 1\n", proxy_error),
            )
            .unwrap();
            fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
            let route = &mut settings.route;
            route.nono = Some(Proxy::new(&executable, host.into(), 22).unwrap());
            let error = ssh_exchange(route, &mut ssh_command(route), &json!({}), || {
                assert!(expect_probe, "unexpected probe for {proxy_error}");
                "synthetic status hint".into()
            })
            .unwrap_err();
            assert!(error.message.contains(proxy_error), "{error:?}");
            assert_eq!(error.message.contains("synthetic status hint"), expect_probe);
            assert!(!error.unreachable, "{error:?}");
        }
    }
}
