use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PRIVATE: &str = "/private/var/db/voff/codex-supervisor";
const CLI_PATH: &str = "/usr/bin:/bin:/opt/homebrew/bin:/usr/local/bin";
const CODEX_PATHS: [&str; 2] = ["/opt/homebrew/bin/codex", "/usr/local/bin/codex"];
const STORE: &str = "cli_auth_credentials_store=\"file\"";
const REFRESH_TIMEOUT: Duration = Duration::from_secs(90);
const BEARER_AGE: Duration = Duration::from_secs(30 * 60);
const MAX_FILE: usize = 256 * 1024;
const MAX_REPLY: usize = 1024 * 1024;

struct Supervisor<'a> {
    private: &'a Path,
    codex: &'a Path,
    uid: u32,
}

struct Login {
    account: String,
    access_token: String,
    refresh_token_digest: [u8; 32],
    refreshed_at: String,
}

fn account_id_valid(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 128
        && account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
}

fn token_valid(token: &str) -> bool {
    !token.is_empty()
        && token
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~+/=".contains(&byte))
}

impl<'a> Supervisor<'a> {
    fn production() -> Result<Self, String> {
        let uid = unsafe { libc::geteuid() };
        if !crate::worker_account_ids()?.is_some_and(|(worker, _)| uid == worker) {
            return Err("Codex login supervisor requires the voffworker account".into());
        }
        let codex = CODEX_PATHS
            .iter()
            .map(Path::new)
            .find(|path| {
                fs::metadata(path).is_ok_and(|info| info.is_file() && info.mode() & 0o111 != 0)
            })
            .ok_or("install the Codex CLI in /opt/homebrew/bin or /usr/local/bin")?;
        // All three commands run in dedicated CLI processes. Set the mask for
        // Codex and any files it creates in the dedicated worker directories.
        unsafe { libc::umask(0o077) };
        Ok(Self {
            private: Path::new(PRIVATE),
            codex,
            uid,
        })
    }

    fn home(&self) -> PathBuf {
        self.private.join("codex-login")
    }

    fn scratch(&self) -> PathBuf {
        self.private.join("codex-tmp")
    }

    fn directory(&self, path: &Path, create: bool) -> Result<(), String> {
        if create {
            match DirBuilder::new().mode(0o700).create(path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(_) => return Err("cannot create private Codex login directory".into()),
            }
        }
        let info = fs::symlink_metadata(path).map_err(|_| "missing Codex login directory")?;
        if !info.is_dir() || info.uid() != self.uid || info.mode() & 0o7777 != 0o700 {
            return Err("unsafe Codex login directory ownership or permissions".into());
        }
        Ok(())
    }

    fn private_file(&self, file: &File) -> Result<Metadata, String> {
        let info = file
            .metadata()
            .map_err(|_| "cannot inspect private Codex file")?;
        if !info.is_file()
            || info.uid() != self.uid
            || info.mode() & 0o7777 != 0o600
            || info.nlink() != 1
        {
            return Err("unsafe Codex file ownership or permissions".into());
        }
        Ok(info)
    }

    fn read_private(&self, path: &Path) -> Result<Option<(String, Metadata)>, String> {
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err("cannot open private Codex file".into()),
        };
        let info = self.private_file(&file)?;
        let mut content = String::new();
        Read::by_ref(&mut file)
            .take(MAX_FILE as u64 + 1)
            .read_to_string(&mut content)
            .map_err(|_| "cannot read private Codex file")?;
        if content.len() > MAX_FILE {
            return Err("private Codex file exceeds its size limit".into());
        }
        Ok(Some((content, info)))
    }

    fn read_login(&self) -> Result<Option<Login>, String> {
        let Some((content, _)) = self.read_private(&self.home().join("auth.json"))? else {
            return Ok(None);
        };
        let auth: Value = serde_json::from_str(&content).map_err(|_| "invalid Codex login file")?;
        let tokens = &auth["tokens"];
        let account = tokens["account_id"].as_str().unwrap_or_default();
        let access_token = tokens["access_token"].as_str().unwrap_or_default();
        let refresh_token = tokens["refresh_token"].as_str().unwrap_or_default();
        let refreshed_at = auth["last_refresh"].as_str().unwrap_or_default();
        if !auth["OPENAI_API_KEY"].is_null()
            || !(auth["auth_mode"].is_null() || auth["auth_mode"] == "chatgpt")
            || !account_id_valid(account)
            || !token_valid(access_token)
            || !token_valid(refresh_token)
            || refreshed_at.is_empty()
        {
            return Err("expected a dedicated ChatGPT subscription login".into());
        }
        Ok(Some(Login {
            account: account.into(),
            access_token: access_token.into(),
            refresh_token_digest: Sha256::digest(refresh_token.as_bytes()).into(),
            refreshed_at: refreshed_at.into(),
        }))
    }

    fn publish(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        // The caller holds the refresh lock. An interrupted prior publication
        // can leave this private temporary file. Unlink it without following it.
        let staged = self.private.join(format!(".{name}.next"));
        match fs::remove_file(&staged) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return Err("cannot clear pending Codex login state".into()),
        }
        let result = (|| {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&staged)?;
            file.write_all(bytes)?;
            file.sync_all()?;
            fs::rename(&staged, self.private.join(name))
        })();
        if result.is_err() {
            let _ = fs::remove_file(&staged);
            return Err("cannot publish private Codex login state".into());
        }
        Ok(())
    }

    fn lock(&self, deadline: Instant) -> Result<File, String> {
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(self.private.join("codex.lock"))
            .map_err(|_| "cannot open Codex refresh lock")?;
        self.private_file(&lock)?;
        loop {
            let remaining = time_remaining(deadline)?;
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                return Ok(lock);
            }
            match io::Error::last_os_error().kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    thread::sleep(remaining.min(Duration::from_millis(25)))
                }
                _ => return Err("cannot acquire Codex refresh lock".into()),
            }
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(self.codex);
        command
            .env_clear()
            .current_dir(self.private)
            .env("HOME", self.private)
            .env("CODEX_HOME", self.home())
            .env("TMPDIR", self.scratch())
            .env("PATH", CLI_PATH);
        let ca_bundle = Path::new("/opt/homebrew/etc/ca-certificates/cert.pem");
        if ca_bundle.is_file() {
            command.env("CODEX_CA_CERTIFICATE", ca_bundle);
        }
        command
    }

    fn device_login(&self) -> Result<(), String> {
        if !io::stdin().is_terminal() {
            return Err("first-time --codex setup requires an interactive terminal".into());
        }
        eprintln!("Sign in with the intended worker ChatGPT subscription.");
        let status = self
            .command()
            .args(["login", "--device-auth", "-c", STORE])
            .status()
            .map_err(|_| "cannot start Codex device authorization")?;
        if !status.success() {
            return Err("Codex device authorization did not complete".into());
        }
        Ok(())
    }

    fn request_refresh(&self, deadline: Instant) -> Result<(), String> {
        time_remaining(deadline)?;
        let mut server = self
            .command()
            .args(["app-server", "--listen", "stdio://", "-c", STORE])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "cannot start Codex app-server for refresh")?;
        let result = exchange(
            server.stdin.take().expect("piped app-server stdin"),
            server.stdout.take().expect("piped app-server stdout"),
            deadline,
        );
        // Never forward raw app-server diagnostics. They can contain local
        // account information. Reap the process before reopening auth.json.
        let _ = server.kill();
        server.wait().map_err(|_| "cannot reap Codex app-server")?;
        result
    }

    fn confirmed_login(&self, login: &Login) -> Result<bool, String> {
        let pin = self.read_private(&self.private.join("codex-account"))?;
        match pin {
            Some((account, _)) if account == login.account => Ok(true),
            Some(_) => Err("Codex login differs from the enrolled ChatGPT account".into()),
            None => Ok(false),
        }
    }

    fn check(&self) -> Result<(), String> {
        for path in [self.private, &self.home(), &self.scratch()] {
            self.directory(path, false)?;
        }
        let login = self.read_login()?.ok_or("missing Codex worker login")?;
        if !self.confirmed_login(&login)? {
            return Err(
                "incomplete Codex worker enrollment. Rerun sudo voff worker provision --codex"
                    .into(),
            );
        }
        Ok(())
    }

    fn prepare(&self, enroll: bool, timeout: Duration) -> Result<String, String> {
        self.directory(self.private, false)?;
        let mut deadline = Instant::now() + timeout;
        let _lock = self.lock(deadline)?;
        self.directory(&self.home(), enroll)?;
        self.directory(&self.scratch(), enroll)?;

        let before = match self.read_login()? {
            Some(login) => login,
            None if enroll
                && self
                    .read_private(&self.private.join("codex-account"))?
                    .is_none() =>
            {
                self.device_login()?;
                deadline = Instant::now() + timeout;
                self.read_login()?
                    .ok_or("device authorization did not save a Codex login")?
            }
            None => return Err("missing Codex worker login".into()),
        };
        if !self.confirmed_login(&before)? {
            if !enroll {
                return Err(
                    "incomplete Codex worker enrollment. Rerun sudo voff worker provision --codex"
                        .into(),
                );
            }
            // Pin the first enrolled identity before Codex can rotate its
            // login file so an interrupted refresh cannot change the binding.
            self.publish("codex-account", before.account.as_bytes())?;
        }
        if let Some((token, info)) = self.read_private(&self.private.join("codex-bearer"))? {
            if token_valid(&token)
                && token == before.access_token
                && info
                    .modified()
                    .ok()
                    .and_then(|time| time.elapsed().ok())
                    .is_some_and(|age| age < BEARER_AGE)
            {
                return Ok(before.account);
            }
        }
        self.request_refresh(deadline)?;
        let after = self
            .read_login()?
            .ok_or("Codex refresh removed the worker login")?;
        if after.account != before.account {
            return Err("Codex refresh changed the enrolled ChatGPT account".into());
        }
        // An account/read response can still report a cached ChatGPT account
        // after a transient refresh failure. Require Codex's persisted refresh.
        if after.refreshed_at == before.refreshed_at
            && after.access_token == before.access_token
            && after.refresh_token_digest == before.refresh_token_digest
        {
            return Err("Codex did not persist a refreshed worker login".into());
        }
        self.publish("codex-bearer", after.access_token.as_bytes())?;
        Ok(after.account)
    }
}

fn time_remaining(deadline: Instant) -> Result<Duration, String> {
    deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| "Codex account refresh timed out".into())
}

fn exchange(mut input: ChildStdin, output: ChildStdout, deadline: Instant) -> Result<(), String> {
    let mut replies = Replies {
        output,
        pending: Vec::new(),
        received: 0,
        deadline,
    };
    // These three bounded writes together are smaller than PIPE_BUF.
    let mut send = |message: Value| {
        writeln!(input, "{message}").map_err(|_| "cannot send Codex refresh request".to_string())
    };
    send(json!({
        "id": 1,
        "method": "initialize",
        "params": {"clientInfo": {"name": "voff-worker", "version": env!("CARGO_PKG_VERSION")}},
    }))?;
    replies.result(1)?;
    send(json!({"method": "initialized", "params": {}}))?;
    send(json!({"id": 2, "method": "account/read", "params": {"refreshToken": true}}))?;
    let response = replies.result(2)?;
    if response["account"]["type"] != "chatgpt" {
        return Err("Codex refresh did not confirm a ChatGPT account".into());
    }
    Ok(())
}

struct Replies {
    output: ChildStdout,
    pending: Vec<u8>,
    received: usize,
    deadline: Instant,
}

impl Replies {
    fn result(&mut self, id: u64) -> Result<Value, String> {
        loop {
            let remaining = time_remaining(self.deadline)?;
            if let Some(end) = self.pending.iter().position(|byte| *byte == b'\n') {
                let message: Value = serde_json::from_slice(&self.pending[..end])
                    .map_err(|_| "invalid Codex app-server reply")?;
                self.pending.drain(..=end);
                if message["id"].as_u64() == Some(id) {
                    if message.get("error").is_some() || !message["result"].is_object() {
                        return Err("Codex app-server rejected the refresh exchange".into());
                    }
                    return Ok(message["result"].clone());
                }
                continue;
            }

            let mut descriptor = libc::pollfd {
                fd: self.output.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = remaining.as_millis().max(1) as libc::c_int;
            let ready = unsafe { libc::poll(&mut descriptor, 1, millis) };
            if ready < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                return Err("cannot wait for Codex app-server reply".into());
            }
            if ready <= 0 {
                continue;
            }
            let mut chunk = [0; 4096];
            let count = self
                .output
                .read(&mut chunk)
                .map_err(|_| "cannot read Codex app-server reply")?;
            if count == 0 {
                return Err("Codex app-server closed before confirming refresh".into());
            }
            self.received += count;
            if self.received > MAX_REPLY {
                return Err("Codex app-server reply exceeds its size limit".into());
            }
            self.pending.extend_from_slice(&chunk[..count]);
        }
    }
}

pub(crate) fn enroll() -> Result<(), String> {
    Supervisor::production()?.prepare(true, REFRESH_TIMEOUT)?;
    Ok(())
}

pub(crate) fn check() -> Result<(), String> {
    Supervisor::production()?.check()
}

pub(crate) fn refresh() -> Result<(), String> {
    println!(
        "{}",
        Supervisor::production()?.prepare(false, REFRESH_TIMEOUT)?
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    const FIXTURE: &str = r#"#!/bin/sh
set -eu
[ "$*" = 'app-server --listen stdio:// -c cli_auth_credentials_store="file"' ]
[ "$HOME" = "$PWD" ] && [ "$CODEX_HOME" = "$PWD/codex-login" ] && [ "$TMPDIR" = "$PWD/codex-tmp" ]
[ -z "${OPENAI_API_KEY+x}${CODEX_HOME_OVERRIDE+x}" ]
printf '%s\n' refresh >> calls
IFS= read -r request
case "$request" in *'"method":"initialize"'*) ;; *) exit 19 ;; esac
printf '%s\n' '{"method":"fixture/noise","params":{}}' '{"id":1,"result":{}}'
IFS= read -r request
case "$request" in *'"method":"initialized"'*) ;; *) exit 20 ;; esac
IFS= read -r request
case "$request" in *'"method":"account/read"'*'"refreshToken":true'*) ;; *) exit 21 ;; esac
case "$(cat scenario)" in
    timeout)
        printf '%s' '{"id":2'
        exec /bin/sleep 3
        ;;
    rejected)
        printf '%s\n' '{"id":2,"error":{"message":"INERT_private_app_error"}}'
        ;;
    unchanged)
        printf '%s\n' '{"id":2,"result":{"account":{"type":"chatgpt"}}}'
        ;;
    updated)
        /bin/sleep 0.1
        /bin/mv next.json "$CODEX_HOME/auth.json"
        printf '%s\n' '{"id":2,"result":{"account":{"type":"chatgpt"}}}'
        ;;
    *) exit 22 ;;
esac
"#;

    struct Fixture(PathBuf);

    impl Fixture {
        fn new() -> Self {
            let output = Command::new("/usr/bin/mktemp")
                .arg("-d")
                .arg(std::env::temp_dir().join("voff-codex-test.XXXXXXXX"))
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let fixture = Self(PathBuf::from(
                String::from_utf8(output.stdout).unwrap().trim(),
            ));
            for name in ["codex-login", "codex-tmp"] {
                DirBuilder::new()
                    .mode(0o700)
                    .create(fixture.0.join(name))
                    .unwrap();
            }
            fixture.write("codex", FIXTURE, 0o700);
            fixture.login(
                "codex-login/auth.json",
                "worker-fixture",
                "initial",
                "2026-11-30T12:00:00Z",
            );
            fixture
        }

        fn write(&self, name: &str, value: &str, mode: u32) {
            let path = self.0.join(name);
            fs::write(&path, value).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        }

        fn login(&self, path: &str, account: &str, token: &str, refreshed_at: &str) {
            let auth = json!({
                "auth_mode": "chatgpt",
                "OPENAI_API_KEY": null,
                "last_refresh": refreshed_at,
                "tokens": {
                    "access_token": token,
                    "refresh_token": "INERT_refresh_fixture",
                    "account_id": account,
                }
            });
            self.write(path, &auth.to_string(), 0o600);
        }

        fn next(&self, account: &str) {
            self.write("scenario", "updated", 0o600);
            self.login("next.json", account, "renewed", "2026-11-30T12:30:00Z");
        }

        fn supervisor<'a>(&'a self, codex: &'a Path) -> Supervisor<'a> {
            Supervisor {
                private: &self.0,
                codex,
                uid: unsafe { libc::geteuid() },
            }
        }

        fn read(&self, name: &str) -> String {
            fs::read_to_string(self.0.join(name)).unwrap()
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn codex_refresh_serializes_and_reuses_the_private_bearer() {
        let fixture = Fixture::new();
        fixture.write("scenario", "updated", 0o600);
        fixture.login(
            "next.json",
            "worker-fixture",
            "renewed",
            "2026-11-30T12:00:00Z",
        );
        fixture.write("codex-account", "worker-fixture", 0o600);
        let codex = fixture.0.join("codex");
        let supervisor = fixture.supervisor(&codex);
        thread::scope(|scope| {
            let first = scope.spawn(|| supervisor.prepare(false, Duration::from_secs(3)));
            let second = scope.spawn(|| supervisor.prepare(false, Duration::from_secs(3)));
            for result in [first.join().unwrap(), second.join().unwrap()] {
                assert_eq!(result.unwrap(), "worker-fixture");
            }
        });
        assert_eq!(fixture.read("calls"), "refresh\n");
        assert_eq!(fixture.read("codex-bearer"), "renewed");
        assert_eq!(
            fs::metadata(fixture.0.join("codex-bearer")).unwrap().mode() & 0o777,
            0o600
        );
        assert!(supervisor.check().is_ok());
    }

    #[test]
    fn codex_refresh_preserves_last_good_bearer_when_account_changes_across_retries() {
        let fixture = Fixture::new();
        fixture.next("other-fixture");
        fixture.write("codex-bearer", "last-good", 0o600);
        let codex = fixture.0.join("codex");
        let supervisor = fixture.supervisor(&codex);
        let deadline = Duration::from_secs(3);

        let error = supervisor.prepare(true, deadline).unwrap_err();
        assert!(error.contains("changed the enrolled"), "{error}");
        let error = supervisor.prepare(true, deadline).unwrap_err();
        assert!(error.contains("differs from the enrolled"), "{error}");
        assert_eq!(fixture.read("codex-bearer"), "last-good");
        assert_eq!(fixture.read("codex-account"), "worker-fixture");
        assert_eq!(fixture.read("calls"), "refresh\n");
        assert!(supervisor.check().is_err());
    }

    #[test]
    fn codex_refresh_bounds_partial_replies_and_rejects_unconfirmed_refresh() {
        let fixture = Fixture::new();
        fixture.write("codex-account", "worker-fixture", 0o600);
        fixture.write("codex-bearer", "last-good", 0o600);
        let codex = fixture.0.join("codex");
        let supervisor = fixture.supervisor(&codex);

        fixture.write("scenario", "timeout", 0o600);
        let start = Instant::now();
        let error = supervisor
            .prepare(false, Duration::from_millis(120))
            .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(start.elapsed() < Duration::from_secs(2));

        for (scenario, expected) in [
            ("rejected", "rejected the refresh exchange"),
            ("unchanged", "did not persist a refreshed worker login"),
        ] {
            fixture.write("scenario", scenario, 0o600);
            let error = supervisor
                .prepare(false, Duration::from_secs(3))
                .unwrap_err();
            assert!(error.contains(expected), "{error}");
            assert!(!error.contains("INERT_private_app_error"), "{error}");
            assert_eq!(fixture.read("codex-bearer"), "last-good");
        }
    }

    #[test]
    fn codex_supervisor_refuses_linked_or_exposed_login_files() {
        let fixture = Fixture::new();
        let codex = fixture.0.join("codex");
        let supervisor = fixture.supervisor(&codex);
        let auth = fixture.0.join("codex-login/auth.json");
        fs::set_permissions(&auth, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(supervisor.prepare(true, Duration::from_secs(3)).is_err());
        let other = fixture.0.join("outside-auth.json");
        fs::rename(&auth, &other).unwrap();
        symlink(&other, &auth).unwrap();
        assert!(supervisor.prepare(true, Duration::from_secs(3)).is_err());
        assert!(!fixture.0.join("calls").exists());
        assert!(!fixture.0.join("codex-account").exists());
    }
}
