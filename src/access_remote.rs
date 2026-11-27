use crate::access;
use std::collections::HashSet;
use std::io::{self, IsTerminal, Write};
use std::process::{Command, Stdio};

const HELP: &str = "Usage:
  voff worker authorize submitter --admin-host ALIAS [--admin-host ALIAS ...]
      [--name NAME] [--public-key FILE] [--expires YYYYMMDDHHMMSSZ] [--preview]
  voff worker revoke submitter --admin-host ALIAS [--admin-host ALIAS ...]
      [--name NAME] [--preview]

Use an OpenSSH alias that connects to a worker administrator on each host.
Each route needs a verified host key and noninteractive sudo for the worker
access command. Review the plans and confirm the reachable workers together.
Authorization uses the invoking user's provisioned public key when the name
matches the saved submitter name. With both flags omitted, that name is the
default. Pass --public-key FILE (or - for stdin) to use a different key.";

const SSH_OPTIONS: &[&str] = &[
    "-T",
    "-o",
    "BatchMode=yes",
    "-o",
    "StrictHostKeyChecking=yes",
    "-o",
    "UpdateHostKeys=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "ForwardAgent=no",
    "-o",
    "ForwardX11=no",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ControlPersist=no",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "ConnectionAttempts=1",
    "-o",
    "ServerAliveInterval=5",
    "-o",
    "ServerAliveCountMax=2",
    "--",
];

struct Options<'a> {
    hosts: Vec<&'a str>,
    name: Option<&'a str>,
    path: Option<&'a str>,
    expiry: Option<&'a str>,
    preview: bool,
}

impl<'a> Options<'a> {
    fn parse(action: &str, args: &'a [String]) -> Result<Option<Self>, String> {
        let mut opts = Self {
            hosts: Vec::new(),
            name: None,
            path: None,
            expiry: None,
            preview: false,
        };
        let mut aliases = HashSet::new();
        let mut remaining = args.iter().map(String::as_str);
        while let Some(flag) = remaining.next() {
            match flag {
                "--help" | "-h" => return Ok(None),
                "--preview" if !opts.preview => {
                    opts.preview = true;
                    continue;
                }
                "--admin-host" | "--name" => {}
                "--public-key" | "--expires" if action == "authorize" => {}
                _ => return Err(format!("unknown or repeated option {flag}\n{HELP}")),
            }
            let value = remaining
                .next()
                .filter(|value| !value.starts_with("--"))
                .ok_or_else(|| format!("{flag} requires a value"))?;
            match flag {
                "--admin-host" => {
                    if !access::valid_name(value) {
                        return Err("--admin-host requires a simple OpenSSH alias".into());
                    }
                    if !aliases.insert(value) {
                        return Err(format!("repeated --admin-host {value}"));
                    }
                    opts.hosts.push(value);
                }
                "--name" => crate::once(&mut opts.name, value, flag)?,
                "--public-key" => crate::once(&mut opts.path, value, flag)?,
                "--expires" => crate::once(&mut opts.expiry, value, flag)?,
                _ => unreachable!("option already checked"),
            }
        }
        if opts.hosts.is_empty() {
            return Err("supply at least one --admin-host ALIAS".into());
        }
        if opts.name.is_some_and(|name| !access::valid_name(name)) {
            return Err("invalid submitter name".into());
        }
        if opts
            .expiry
            .is_some_and(|expiry| !access::valid_expiry(expiry))
        {
            return Err("--expires requires a valid UTC time in YYYYMMDDHHMMSSZ form".into());
        }
        Ok(Some(opts))
    }
}

struct Request<'a> {
    action: &'a str,
    name: &'a str,
    public_key: Option<String>,
    expiry: Option<&'a str>,
}

impl Request<'_> {
    fn command(&self, token: Option<&str>) -> String {
        // These fields contain a fixed command and validated ASCII names, times
        // and tokens, so OpenSSH's joining through the remote shell is safe.
        let mut command = vec![
            "/usr/bin/sudo",
            "-n",
            "/Library/VogOffload/vog-offload",
            "worker",
            self.action,
            "submitter",
            "--name",
            self.name,
        ];
        if self.public_key.is_some() {
            command.extend(["--public-key", "-"]);
        }
        if let Some(expiry) = self.expiry {
            command.extend(["--expires", expiry]);
        }
        if let Some(token) = token {
            command.extend(["--apply", token]);
        } else {
            command.push("--preview");
        }
        command.join(" ")
    }

    fn exchange(&self, host: &str, token: Option<&str>) -> Result<String, String> {
        let mut child = Command::new("/usr/bin/ssh")
            .args(SSH_OPTIONS)
            .arg(host)
            .arg(self.command(token))
            .stdin(if self.public_key.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|error| format!("could not start OpenSSH: {error}"))?;
        let sent = if let Some(key) = &self.public_key {
            child
                .stdin
                .take()
                .expect("piped key input")
                .write_all(key.as_bytes())
        } else {
            Ok(())
        };
        let result = child
            .wait_with_output()
            .map_err(|error| error.to_string())?;
        if !result.status.success() {
            let details = String::from_utf8_lossy(&result.stderr);
            let details: String = details
                .trim()
                .chars()
                .take(400)
                .map(|c| if c.is_control() { ' ' } else { c })
                .collect();
            return Err(format!(
                "SSH administration failed ({}). {details}",
                result.status
            ));
        }
        sent.map_err(|error| format!("could not send the public key: {error}"))?;
        if result.stdout.len() > 4096 {
            return Err("worker response exceeds the expected size".into());
        }
        String::from_utf8(result.stdout).map_err(|_| "worker sent a non-UTF-8 response".into())
    }

    fn preview(&self, response: &str) -> Result<Preview, String> {
        let invalid = || "worker returned an invalid access preview".to_owned();
        let (details, token) = response
            .strip_suffix('\n')
            .and_then(|text| text.rsplit_once("\nPlan token: "))
            .ok_or_else(invalid)?;
        if token.len() != 64
            || !token
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(invalid());
        }
        let (description, changes) = match details.strip_suffix("\nNo changes needed.") {
            Some(description) => (description, false),
            None => (details, true),
        };
        if let Some(key) = &self.public_key {
            let blob = key
                .split_ascii_whitespace()
                .nth(1)
                .expect("normalized public key");
            let validity = match self.expiry {
                Some(expiry) => format!("Access expires {expiry}"),
                None => "Access lasts until revoked".into(),
            };
            let expected = format!(
                "Authorize submitter {} with key {}\n  {validity}",
                self.name,
                access::fingerprint(blob)
            );
            if description != expected {
                return Err(invalid());
            }
        } else {
            let prefix = format!("Revoke submitter {}", self.name);
            let rest = description.strip_prefix(&prefix).ok_or_else(invalid)?;
            let no_authorization = !changes && rest == "\n  No authorization for this name";
            let key = rest
                .strip_prefix(" with key SHA256:")
                .is_some_and(|fingerprint| {
                    fingerprint.len() == 43
                        && fingerprint
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
                });
            if !no_authorization && !key {
                return Err(invalid());
            }
        }
        Ok(Preview {
            details: details.to_owned(),
            token: token.to_owned(),
            changes,
        })
    }

    fn outcome<'a>(&self, response: &'a str) -> Result<&'a str, String> {
        if response == format!("Worker access updated for {}.\n", self.name)
            || response == format!("No changes needed for {}.\n", self.name)
        {
            Ok(response.trim_end_matches('\n'))
        } else {
            Err("worker did not acknowledge the access operation".into())
        }
    }
}

struct Preview {
    details: String,
    token: String,
    changes: bool,
}

fn report(output: &mut impl Write, line: std::fmt::Arguments<'_>) -> Result<(), String> {
    writeln!(output, "{line}").map_err(|error| error.to_string())
}

fn run_batch(
    request: &Request<'_>,
    hosts: &[&str],
    preview_only: bool,
    output: &mut impl Write,
    mut exchange: impl FnMut(&str, Option<&str>) -> Result<String, String>,
    confirm: impl FnOnce(usize) -> Result<bool, String>,
) -> Result<(), String> {
    let mut complete = Vec::new();
    let mut failures = 0;
    for &host in hosts {
        match exchange(host, None).and_then(|response| request.preview(&response)) {
            Ok(plan) => {
                report(output, format_args!("[{host}]\n  {}", plan.details))?;
                complete.push((host, plan));
            }
            Err(error) => {
                failures += 1;
                report(
                    output,
                    format_args!("[{host}] Pending. Preview unavailable. {error}"),
                )?;
            }
        }
    }
    if !preview_only && complete.iter().any(|(_, plan)| plan.changes) {
        output.flush().map_err(|error| error.to_string())?;
        if confirm(complete.len())? {
            for (host, plan) in complete {
                let result = exchange(host, Some(&plan.token))
                    .and_then(|response| request.outcome(&response).map(str::to_owned));
                match result {
                    Ok(outcome) => report(output, format_args!("[{host}] {outcome}"))?,
                    Err(error) => {
                        failures += 1;
                        report(output, format_args!("[{host}] Unverified. {error}"))?;
                    }
                }
            }
        } else {
            report(output, format_args!("No changes applied."))?;
        }
    }
    if failures != 0 {
        return Err(format!("{failures} of {} worker outcomes are pending or unverified. Preview again before retrying.", hosts.len()));
    }
    Ok(())
}

pub(crate) fn admin(action: &str, args: &[String]) -> Result<(), String> {
    let Some(opts) = Options::parse(action, args)? else {
        println!("{HELP}");
        return Ok(());
    };
    let interactive = io::stdin().is_terminal();
    if !interactive && !opts.preview {
        return Err(
            "application requires an interactive terminal (use --preview to see the plans)".into(),
        );
    }
    let (name, public_key) = if action == "authorize" {
        let (name, key) = access::authorization_input(opts.name, opts.path, interactive)?;
        (name, Some(key))
    } else {
        let name = access::field("--name NAME", "Submitter name: ", opts.name, interactive)?;
        if !access::valid_name(&name) {
            return Err("invalid submitter name".into());
        }
        (name, None)
    };
    let request = Request {
        action,
        name: &name,
        public_key,
        expiry: opts.expiry,
    };
    run_batch(
        &request,
        &opts.hosts,
        opts.preview,
        &mut io::stdout().lock(),
        |host, token| request.exchange(host, token),
        |count| {
            let prompt =
                format!("Apply the displayed plans for {count} verified worker(s)? [y/N] ");
            let answer = access::input(&prompt)?.to_ascii_lowercase();
            Ok(matches!(answer.as_str(), "y" | "yes"))
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TOKEN_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const BLOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn authorize() -> Request<'static> {
        Request {
            action: "authorize",
            name: "laptop",
            public_key: Some(format!("ssh-ed25519 {BLOB}\n")),
            expiry: Some("20301225235959Z"),
        }
    }

    fn response(token: &str) -> String {
        format!(
            "Authorize submitter laptop with key {}\n  Access expires 20301225235959Z\nPlan token: {token}\n",
            access::fingerprint(BLOB)
        )
    }

    #[test]
    fn reachable_workers_apply_after_one_confirmation_and_offline_worker_stays_pending() {
        let mut calls = Vec::new();
        let mut output = Vec::new();
        let result = run_batch(
            &authorize(),
            &["FGX", "offline", "lab"],
            false,
            &mut output,
            |host, token| {
                calls.push((host.to_owned(), token.map(str::to_owned)));
                match (host, token) {
                    ("FGX", None) => Ok(response(TOKEN_A)),
                    ("lab", None) => Ok(response(TOKEN_B)),
                    ("offline", None) => Err("connection timed out".into()),
                    ("FGX", Some(TOKEN_A)) | ("lab", Some(TOKEN_B)) => {
                        Ok("Worker access updated for laptop.\n".into())
                    }
                    _ => panic!("unexpected request {host} {token:?}"),
                }
            },
            |count| {
                assert_eq!(count, 2);
                Ok(true)
            },
        );
        assert!(result.unwrap_err().contains("1 of 3 worker outcomes"));
        assert_eq!(
            calls,
            [
                ("FGX".into(), None),
                ("offline".into(), None),
                ("lab".into(), None),
                ("FGX".into(), Some(TOKEN_A.into())),
                ("lab".into(), Some(TOKEN_B.into())),
            ]
        );
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("[offline] Pending. Preview unavailable."));
        assert!(output.contains("[FGX] Worker access updated for laptop."));
        assert!(output.contains("[lab] Worker access updated for laptop."));
    }

    #[test]
    fn decline_and_preview_never_apply() {
        for preview in [false, true] {
            let mut confirmation = false;
            run_batch(
                &authorize(),
                &["FGX"],
                preview,
                &mut Vec::new(),
                |_, token| {
                    assert!(token.is_none());
                    Ok(response(TOKEN_A))
                },
                |_| {
                    confirmation = true;
                    Ok(false)
                },
            )
            .unwrap();
            assert_ne!(confirmation, preview);
        }
    }

    #[test]
    fn unverified_apply_does_not_prevent_other_confirmed_workers() {
        let mut output = Vec::new();
        let result = run_batch(
            &authorize(),
            &["FGX", "bad-preview", "lab"],
            false,
            &mut output,
            |host, token| match (host, token) {
                ("FGX", None) => Ok(response(TOKEN_A)),
                ("lab", None) => Ok(response(TOKEN_B)),
                ("bad-preview", None) => Ok(response(TOKEN_B).replace("laptop", "other")),
                ("FGX", Some(TOKEN_A)) => Err("lost connection after sending plan token".into()),
                ("lab", Some(TOKEN_B)) => Ok("Worker access updated for laptop.\n".into()),
                _ => panic!("unexpected request {host} {token:?}"),
            },
            |count| {
                assert_eq!(count, 2);
                Ok(true)
            },
        );
        assert!(result.unwrap_err().contains("2 of 3 worker outcomes"));
        let output = String::from_utf8(output).unwrap();
        assert!(output.contains("[bad-preview] Pending."));
        assert!(output.contains("[FGX] Unverified."));
        assert!(output.contains("[lab] Worker access updated for laptop."));
    }

    #[test]
    fn reject_shell_syntax_and_bind_remote_plan_to_requested_values() {
        let args = |values: &[&str]| values.iter().map(|arg| arg.to_string()).collect::<Vec<_>>();
        for invalid in [
            args(&["--admin-host", "worker;ls"]),
            args(&["--admin-host", "-oProxyCommand=cmd"]),
            args(&["--admin-host", "root@lab"]),
            args(&["--admin-host", "lab", "--admin-host", "lab"]),
            args(&["--admin-host", "lab", "--name", "laptop;ls"]),
            args(&["--admin-host", "lab", "--expires", "20301225235959Z;ls"]),
            args(&["--admin-host", "lab", "--apply", TOKEN_A]),
        ] {
            assert!(Options::parse("authorize", &invalid).is_err());
        }
        let request = authorize();
        assert_eq!(
            request.command(Some(TOKEN_A)),
            format!("/usr/bin/sudo -n /Library/VogOffload/vog-offload worker authorize submitter --name laptop --public-key - --expires 20301225235959Z --apply {TOKEN_A}")
        );
        assert!(request
            .preview(&response(TOKEN_A).replace("20301225", "20301224"))
            .is_err());
        assert!(request
            .preview(&response(TOKEN_A).replace("SHA256:", "XYZ:"))
            .is_err());
        assert!(request.preview(&response("not-a-token")).is_err());
        assert!(request.outcome("stdout banners are unverified\n").is_err());
    }
}
