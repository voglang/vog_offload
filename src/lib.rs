mod access;
mod client;
mod codex_supervisor;
mod enrollment_client;
mod enrollment_interface;
mod enrollment_network;
mod enrollment_server;
mod job_deadline;
mod job_timing;
mod local_address;
mod nono_ssh;
mod not_started;
mod proof_room;
mod proof_room_dispatch;
mod proof_runtime;
mod prover_status;
mod provision;
mod snapshot;
mod submitter_grants;
mod submitter_profile;
mod uncertainty;
mod watch;
mod worker;

use sha2::{Digest, Sha256};
use std::{env, ffi::OsString, io, mem::MaybeUninit, path::Path, process::ExitCode, ptr};

pub(crate) const WORKER_REQUEST_LIMIT: usize = 16 * 1024;

const WORKER_INSTALL_DIR: &str = "/Library/Application Support/org.voglang.voff";

const USAGE: &str = "\
Run and inspect Vog development jobs on configured workers.
Provision this machine as a submitter or worker. Pair a worker from the submitter.

On the submitter
  voff submitter provision [--name NAME] [--preview]
  voff submitter share-key [--address HOST]
  voff submitter pair worker [--worker NAME] [--address HOST] [--host-key FILE] [--preview]
  voff submitter serve --host NAME --socket /absolute/path
  voff status [JOB_ID] [--host NAME] [--config CLIENT.json]
  voff jobs [--host NAME] [--config CLIENT.json]
  voff logs JOB_ID [--host NAME] [--config CLIENT.json]
  voff watch [--after CURSOR] [--host NAME] [--config CLIENT.json]
  voff stage DIRECTORY --id JOB_ID --topic TEXT --reason TEXT --requested-by NAME [--host NAME] [--config CLIENT.json]
  voff discard JOB_ID [--failed | --incomplete] [--host NAME] [--config CLIENT.json]
  voff exec JOB_ID [--host NAME] [--config CLIENT.json] [--mode standard|llm] [--provider claude|glm|codex] [--timeout-seconds N|none] [--output RELPATH]... -- PROGRAM [ARG...]
  voff exec JOB_ID [--host NAME] [--config CLIENT.json] --mode llm --provider claude --proof-room [--timeout-seconds N|none] [--prover-timeout-seconds N] --output RELPATH [--output RELPATH]...
  voff exec JOB_ID [--host NAME] [--config CLIENT.json] --mode llm --provider claude --proof-room-qualification [--timeout-seconds N|none] --output RELPATH [--output RELPATH]...
  voff cancel JOB_ID [--host NAME] [--config CLIENT.json]
  voff collect JOB_ID --dest DIRECTORY [--host NAME] [--config CLIENT.json]
  voff retrieve JOB_ID RELPATH [--diagnostic] --dest DIRECTORY [--host NAME] [--config CLIENT.json]
  voff clean JOB_ID --digest SHA256 [--host NAME] [--config CLIENT.json]
  voff smoke [lifecycle|isolation|watch|cancel|claude|glm|codex] [--host NAME] [--config CLIENT.json] [--resume RECEIPT]
  voff smoke cancel --provider claude|glm|codex [--host NAME] [--config CLIENT.json]

On the worker as administrator
  sudo voff worker provision [--name NAME] [--nono PATH] [--claude | --claude-token-file FILE] [--glm | --glm-key-file FILE] [--codex] [--preview]
  sudo voff worker status
  sudo voff worker uninstall [--preview] [--archive-dir PATH | --delete-data]
  sudo voff worker authorize submitter [--name NAME --fingerprint SHA256:FINGERPRINT] [--expires YYYYMMDDHHMMSSZ] [--preview]
  sudo voff worker revoke submitter [--name NAME] [--preview]
  sudo voff worker authorize submitter --name NAME --mode llm [--preview]
  sudo voff worker revoke submitter --name NAME --mode llm [--preview]

Status prints activity as JSON for one JOB_ID or all your jobs. Jobs also lists your jobs.
Logs shows retained stdout and stderr for one job.
Watch prints one page of your job events as JSON.
Stage saves a directory snapshot. Discard removes a staged or cancelled snapshot and keeps its receipt.
Discard --failed permanently removes uncollected files from a failed snapshot and keeps its receipt and logs.
Exec starts a staged snapshot. Cancel requests cancellation and keeps job evidence.
Collect verifies declared outputs. Retrieve saves one declared output for diagnosis.
Clean retires the worker's workspace after verified collection.
With one paired worker, job commands use it by default.
Use --host NAME to select a worker. Use --config to select a client file.
For a submitter relay, set VOFF_SUBMITTER_SOCKET and select --host NAME.

Use --name NAME for the role being provisioned. Provisioning, sharing keys
and pairing prompt for omitted inputs in a terminal. Use --help after a
command to see its options and defaults.
Use sudo voff worker provision --claude for guided Claude setup.
Use --claude-token-file FILE to import an existing setup token from a file.
Use sudo voff worker provision --glm for guided GLM setup.
Use --glm-key-file FILE to import an existing Z.AI API key from a file.
Use sudo voff worker provision --codex to enroll a Codex subscription.

Internal worker endpoint
  voff worker WORKER.json
  Invoke from an administrator-configured restricted SSH entry point.";

const SMOKE_USAGE: &str = "\
Usage: voff smoke [lifecycle|isolation|watch|cancel|claude|glm|codex] [--host NAME] [--config CLIENT.json] [--resume RECEIPT]
       voff smoke cancel --provider claude|glm|codex [--host NAME] [--config CLIENT.json]

Omit the group to run the full suite. Lifecycle runs two synthetic builds
and checks reconnect, collection and cleanup. Isolation runs two synthetic
STANDARD jobs that check workspace access and denial of protected reads by a job and its child.
Watch checks live activity and recovers two jobs' exits from a saved cursor.
Cancel checks cancellation of a running job, retry, watch, and discard.
Use --provider with cancel to stop a running child invoked through a model route.
Claude, GLM and Codex each send a small request through the selected broker
and verify the reply and credential isolation. The full suite checks each
route the worker offers you.

With one paired worker, smoke uses it by default. Select a worker with
--host NAME or use --config CLIENT.json for an external client configuration.
If that file contains multiple workers, use --host NAME to select one.
To continue an interrupted lifecycle smoke, pass --resume RECEIPT and use
the same worker and configuration. A resume runs only lifecycle.";

const LOGS_USAGE: &str = "\
Usage: voff logs JOB_ID [--host NAME] [--config CLIENT.json]

Show retained stdout and stderr for one of your jobs. The heading identifies
whether a stream is unavailable or contains only part of the original output.
With one paired worker, logs uses it by default. Select a worker with --host NAME
or use --config CLIENT.json for an external client configuration.";

const WATCH_USAGE: &str = "\
Usage: voff watch [--after CURSOR] [--host NAME] [--config CLIENT.json]

Print one page of retained job events as JSON and exit. Omit --after to
start at the beginning. Save next_cursor after processing the page and
pass it as --after to continue. If has_more is true, another page is ready.
With one paired worker, watch uses it by default. Select a worker with --host NAME
or use --config CLIENT.json for an external client configuration.";

const STAGE_USAGE: &str = "\
Usage: voff stage DIRECTORY --id JOB_ID --topic TEXT --reason TEXT --requested-by NAME
                  [--host NAME] [--config CLIENT.json]

Stage a directory snapshot on the selected worker and print its receipt as JSON.
Save a new 32-character lowercase hexadecimal job ID before sending. If the reply
is lost, check voff status JOB_ID on that worker or retry the same request with
the same ID, directory contents and metadata.

  voff stage ./input --id 0123456789abcdef0123456789abcdef --topic build --reason 'Stage release inputs' --requested-by release-team";

const DISCARD_USAGE: &str = "\
Usage: voff discard JOB_ID [--failed | --incomplete] [--host NAME] [--config CLIENT.json]

Remove snapshot files for one of your staged or manually cancelled jobs and
print its retained receipt as JSON. Pass --failed to confirm permanent loss
of uncollected files from a verified not_started job or a completed job with
a nonzero exit or signal. A verified runtime deadline stop or a verified prover
timeout with a failed output seal also requires --failed. Pass --incomplete
to confirm permanent loss of the uncollected workspace of a successful
STANDARD job with missing declared outputs. Retrieve any declared files you
need first. The worker keeps its receipt and retained logs. Collect sealed
outputs, then run voff clean --digest. If the discard reply is lost, repeat
the same command for the same job on the same worker.
Use a new job ID to stage another snapshot.

  voff discard 0123456789abcdef0123456789abcdef --host lab";

const EXEC_USAGE: &str = "\
Usage: voff exec JOB_ID [--host NAME] [--config CLIENT.json]
                 [--mode standard|llm] [--provider claude|glm|codex]
                 [--timing-sensitive]
                 [--timeout-seconds N|none] [--output RELPATH]... -- PROGRAM [ARG...]
       voff exec JOB_ID [--host NAME] [--config CLIENT.json]
                 --mode llm --provider claude --proof-room
                 [--timing-sensitive] [--timeout-seconds N|none] [--prover-timeout-seconds N]
                 --output RELPATH [--output RELPATH]...
       voff exec JOB_ID [--host NAME] [--config CLIENT.json]
                 --mode llm --provider claude --proof-room-qualification
                 [--timing-sensitive] [--timeout-seconds N|none] --output RELPATH [--output RELPATH]...

Run a staged snapshot and print the worker's accepted job receipt. Standard mode
is the default. Use --mode llm with --provider claude, glm or codex to select
that worker broker.
LLM execution requires worker support and an explicit grant.
By default jobs run without a deadline, equivalent to --timeout-seconds none.
Specify a positive integer to give the worker a job deadline in seconds.
--timing-sensitive records contention observed among jobs tracked by the worker.
--proof-room runs the worker's fixed Claude proof-room launcher. Supply at
least one --output in room/ or harness/events.jsonl and omit program arguments
and the -- separator.
--prover-timeout-seconds sets a positive prover allowance for --proof-room.
It starts when Claude is ready for the prompt. Omit --timeout-seconds or use
--timeout-seconds none with this option.
--proof-room-qualification selects the worker's synthetic qualification run.
It can also collect harness/qualification.json.
Repeat the same job ID and request after a lost reply. The worker rejects a
different route, proof-room option, deadline, timing intent, command or output list for the same execution.

  voff exec 0123456789abcdef0123456789abcdef --output result.txt -- /bin/cp input.txt result.txt";

const CANCEL_USAGE: &str = "\
Usage: voff cancel JOB_ID [--host NAME] [--config CLIENT.json]

Request cancellation of one of your jobs and print its receipt as JSON.
The worker keeps the job's workspace and logs. A cancelling receipt confirms
the request was accepted. Check voff status JOB_ID for the final outcome.
After a lost reply, repeat the request for the same job on the same worker.";

const COLLECT_USAGE: &str = "\
Usage: voff collect JOB_ID --dest DIRECTORY [--host NAME] [--config CLIENT.json]

Verify declared outputs and publish them to a new directory. If the directory
already exists, verify that its contents match the outputs. The JSON receipt
includes the manifest_sha256 for voff clean.
The destination parent must exist and be protected from other users' writes.

  voff collect 0123456789abcdef0123456789abcdef --dest ./outputs";

const RETRIEVE_USAGE: &str = "\
Usage: voff retrieve JOB_ID RELPATH [--diagnostic] --dest DIRECTORY [--host NAME] [--config CLIENT.json]

Verify one declared output from a completed or cancelled snapshot and save it
at RELPATH under DIRECTORY. The destination parent must exist and be protected
from other users' writes. An existing destination must match the requested file.
The JSON receipt includes the native job outcome and the file SHA-256.
Use --diagnostic when status reports uncertain with controller_lease_lost.
The JSON receipt identifies the file as a diagnostic copy with an unknown job
outcome. The workload may still be running.
Use voff collect to obtain the manifest digest required for cleanup.

  voff retrieve 0123456789abcdef0123456789abcdef room/REPORT.md --dest ./report";

const CLEAN_USAGE: &str = "\
Usage: voff clean JOB_ID --digest SHA256 [--host NAME] [--config CLIENT.json]

Remove the worker's collected workspace and retain its job receipt. Use the
manifest_sha256 printed by verified collection as --digest.";

const SUBMITTER_USAGE: &str = "\
Run on the submitter as the regular user.
  voff submitter provision --help
  voff submitter share-key --help
  voff submitter pair worker --help
  voff submitter serve --help

Share a pending enrollment request over Tailscale or loopback, have the worker
administrator approve it, then pair by authenticating to the worker.";

const SUBMITTER_SERVE_USAGE: &str = "\
Usage: voff submitter serve --host NAME --socket /absolute/path

Serve one paired worker over a Unix socket in the foreground as the submitter.
The socket directory must belong to you and be private. Grant the client
access to that socket and set VOFF_SUBMITTER_SOCKET to its absolute path.
Select the same --host NAME when running job commands through the relay.";

const WORKER_USAGE: &str = "\
Run on the worker as administrator.
  voff worker provision --help
  voff worker status --help
  voff worker uninstall --help
  sudo voff worker authorize submitter --help
  sudo voff worker revoke submitter --help

Grant or withdraw LLM mode on an active submitter binding.
  sudo voff worker authorize submitter --name NAME --mode llm [--preview]
  sudo voff worker revoke submitter --name NAME --mode llm [--preview]";

const WORKER_STATUS_USAGE: &str = "\
List active, inactive, and uncertain jobs for all submitters on this worker.
Inspect disk usage by job and path.
  sudo voff worker status";

fn worker_account_ids() -> Result<Option<(libc::uid_t, libc::gid_t)>, String> {
    let mut account = MaybeUninit::<libc::passwd>::uninit();
    let mut buffer = vec![0; 16_384];
    let mut result = ptr::null_mut();
    // The account record, backing buffer, and result pointer remain valid for the call.
    let lookup = unsafe {
        libc::getpwnam_r(
            c"voffworker".as_ptr(),
            account.as_mut_ptr(),
            buffer.as_mut_ptr(),
            buffer.len(),
            &mut result,
        )
    };
    if lookup != 0 {
        return Err(format!(
            "look up the voffworker account: {}",
            io::Error::from_raw_os_error(lookup)
        ));
    }
    if result.is_null() {
        return Ok(None);
    }
    // POSIX reports a found record by returning a pointer to the initialized account.
    let account = unsafe { account.assume_init() };
    if account.pw_uid == 0 || account.pw_gid == 0 {
        return Err("voffworker must have a non-root user and group ID".into());
    }
    Ok(Some((account.pw_uid, account.pw_gid)))
}

fn local_worker_status() -> Result<(), String> {
    // Credential getters have no preconditions.
    let effective_uid = unsafe { libc::geteuid() };
    let account = worker_account_ids()?;
    if effective_uid == 0 {
        let (uid, gid) = account
            .ok_or("voffworker account is missing. Run sudo voff worker provision on this host.")?;
        // The process is privileged here and gid is a valid one-element array.
        // On success, setgid and setuid also drop the original saved IDs.
        if unsafe { libc::setgroups(1, &gid) } != 0
            || unsafe { libc::setgid(gid) } != 0
            || unsafe { libc::setuid(uid) } != 0
        {
            return Err(format!(
                "switch to the voffworker account: {}",
                io::Error::last_os_error()
            ));
        }
        // Confirm the credential change before opening any worker state.
        if unsafe {
            libc::getuid() != uid
                || libc::geteuid() != uid
                || libc::getgid() != gid
                || libc::getegid() != gid
        } {
            return Err("could not confirm the voffworker credentials".into());
        }
    } else if !account.is_some_and(|(uid, _)| uid == effective_uid) {
        return Err("run sudo voff worker status on the worker host".into());
    }
    worker::local_status()
}

pub(crate) fn digest(bytes: &[u8]) -> Result<String, String> {
    Ok(format!("{:x}", Sha256::digest(bytes)))
}

fn once<'a>(slot: &mut Option<&'a str>, value: &'a str, flag: &str) -> Result<(), String> {
    if value.is_empty() || slot.replace(value).is_some() {
        return Err(format!("empty or repeated {flag}"));
    }
    Ok(())
}

struct Options<'a> {
    config: Option<&'a Path>,
    host: Option<&'a str>,
    resume: Option<&'a Path>,
    provider: Option<&'a str>,
}

fn options(args: &[String], allow_resume: bool) -> Result<Options<'_>, String> {
    let (mut config, mut host, mut resume, mut provider) = (None, None, None, None);
    let usage = if allow_resume { SMOKE_USAGE } else { USAGE };
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(usage.into());
    }
    for [flag, value] in pairs {
        match flag.as_str() {
            "--config" => once(&mut config, value, flag)?,
            "--host" => once(&mut host, value, flag)?,
            "--resume" if allow_resume => once(&mut resume, value, flag)?,
            "--provider" if allow_resume => once(&mut provider, value, flag)?,
            _ => return Err(format!("unknown option {flag}\n{usage}")),
        }
    }
    Ok(Options {
        config: config.map(Path::new),
        host,
        resume: resume.map(Path::new),
        provider,
    })
}

fn leading_positional(args: &[String]) -> (Option<&str>, &[String]) {
    match args {
        [value, opts @ ..] if !value.starts_with('-') => (Some(value), opts),
        _ => (None, args),
    }
}

fn is_help(arg: &str) -> bool {
    matches!(arg, "--help" | "-h")
}

fn watch_jobs(args: &[String]) -> Result<(), String> {
    let (pairs, remainder) = args.as_chunks::<2>();
    if let [flag] = remainder {
        return Err(format!("{flag} needs a value\n{WATCH_USAGE}"));
    }
    let (mut after, mut config, mut host) = (None, None, None);
    for [flag, value] in pairs {
        let slot = match flag.as_str() {
            "--after" => &mut after,
            "--config" => &mut config,
            "--host" => &mut host,
            _ => return Err(format!("unknown option {flag}\n{WATCH_USAGE}")),
        };
        once(slot, value, flag)?;
    }
    client::watch::show(config.map(Path::new), host, after)
}

fn stage_directory(directory: &str, args: &[String]) -> Result<(), String> {
    let (mut id, mut topic, mut reason, mut requested_by, mut config, mut host) =
        (None, None, None, None, None, None);
    let (pairs, remainder) = args.as_chunks::<2>();
    if let [flag] = remainder {
        return Err(format!("{flag} needs a value\n{STAGE_USAGE}"));
    }
    for [flag, value] in pairs {
        let slot = match flag.as_str() {
            "--id" => &mut id,
            "--topic" => &mut topic,
            "--reason" => &mut reason,
            "--requested-by" => &mut requested_by,
            "--config" => &mut config,
            "--host" => &mut host,
            _ => return Err(format!("unknown option {flag}\n{STAGE_USAGE}")),
        };
        once(slot, value, flag)?;
    }
    client::snapshot::stage(
        config.map(Path::new),
        host,
        Path::new(directory),
        client::snapshot::StageRequest {
            id: id.ok_or("missing --id JOB_ID")?,
            topic: topic.ok_or("missing --topic TEXT")?,
            reason: reason.ok_or("missing --reason TEXT")?,
            requested_by: requested_by.ok_or("missing --requested-by NAME")?,
        },
    )
}

fn discard_job(id: &str, args: &[String]) -> Result<(), String> {
    use client::snapshot::Discard;
    let (mut config, mut host, mut confirmation) = (None, None, None);
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        let slot = match flag.as_str() {
            "--config" => &mut config,
            "--host" => &mut host,
            "--failed" | "--incomplete" => {
                let mode = if flag == "--failed" {
                    Discard::Failed
                } else {
                    Discard::Incomplete
                };
                match confirmation {
                    Some(previous) if previous == mode => {
                        return Err(format!("repeated {flag}"));
                    }
                    Some(_) => {
                        return Err("--failed and --incomplete are mutually exclusive".into())
                    }
                    None => confirmation = Some(mode),
                }
                continue;
            }
            _ => return Err(format!("unknown option {flag}\n{DISCARD_USAGE}")),
        };
        let value = args
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| format!("{flag} needs a value\n{DISCARD_USAGE}"))?;
        once(slot, value, flag)?;
    }
    client::snapshot::discard(
        config.map(Path::new),
        host,
        id,
        confirmation.unwrap_or(Discard::Ordinary),
    )
}

fn exec_job(id: &str, args: &[String]) -> Result<(), String> {
    use proof_room_dispatch::ProofRoom;

    let (options, separator, argv) = match args.iter().position(|arg| arg == "--") {
        Some(at) => (&args[..at], true, &args[at + 1..]),
        None => (args, false, &[][..]),
    };
    let (mut config, mut host, mut mode, mut provider) = (None, None, None, None);
    let mut proof_room = None;
    let mut timeout = None;
    let mut prover_timeout = None;
    let mut timing_sensitive = false;
    let mut outputs = Vec::new();
    let mut options = options.iter();
    while let Some(flag) = options.next() {
        if flag == "--timing-sensitive" {
            if std::mem::replace(&mut timing_sensitive, true) {
                return Err("specify --timing-sensitive only once".into());
            }
            continue;
        }
        if matches!(flag.as_str(), "--proof-room" | "--proof-room-qualification") {
            let selection = if flag == "--proof-room" {
                ProofRoom::Run
            } else {
                ProofRoom::Qualification
            };
            if proof_room.replace(selection).is_some() {
                return Err("specify exactly one proof-room option".into());
            }
            continue;
        }
        let mut value = || {
            options
                .next()
                .ok_or_else(|| format!("{flag} needs a value\n{EXEC_USAGE}"))
        };
        match flag.as_str() {
            "--config" => once(&mut config, value()?, flag)?,
            "--host" => once(&mut host, value()?, flag)?,
            "--mode" => once(&mut mode, value()?, flag)?,
            "--provider" => once(&mut provider, value()?, flag)?,
            "--timeout-seconds" => once(&mut timeout, value()?, flag)?,
            "--prover-timeout-seconds" => once(&mut prover_timeout, value()?, flag)?,
            "--output" => outputs.push(value()?.as_str()),
            _ if !separator && !flag.starts_with("--") => {
                return Err(format!("separate the command with --\n{EXEC_USAGE}"));
            }
            _ => return Err(format!("unknown option {flag}\n{EXEC_USAGE}")),
        }
    }
    match (proof_room, separator) {
        (Some(_), true) => {
            return Err("proof-room execution takes no -- separator or program arguments".into());
        }
        (None, false) => return Err(format!("separate the command with --\n{EXEC_USAGE}")),
        _ => {}
    }
    let timeout = timeout.map(job_deadline::parse_cli).transpose()?.flatten();
    let prover_timeout = prover_timeout
        .map(proof_room_dispatch::parse_prover_timeout_cli)
        .transpose()?;
    let request = client::execution::exec_request_with_options(
        id,
        mode.unwrap_or("standard"),
        provider,
        &outputs,
        argv,
        client::execution::ExecOptions {
            proof_room,
            timeout,
            prover_timeout,
            timing_sensitive,
        },
    )?;
    client::execution::execute(config.map(Path::new), host, request)
}

struct OutputOptions<'a> {
    config: Option<&'a Path>,
    host: Option<&'a str>,
    parameter: &'a str,
    diagnostic: bool,
}

fn output_options<'a>(
    args: &'a [String],
    required: &str,
    usage: &str,
    supports_diagnostic: bool,
) -> Result<OutputOptions<'a>, String> {
    let (mut config, mut host, mut parameter) = (None, None, None);
    let mut diagnostic = false;
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        if flag == "--diagnostic" && supports_diagnostic {
            if diagnostic {
                return Err("repeated --diagnostic".into());
            }
            diagnostic = true;
            continue;
        }
        let slot = match flag.as_str() {
            "--config" => &mut config,
            "--host" => &mut host,
            flag if flag == required => &mut parameter,
            _ => return Err(format!("unknown option {flag}\n{usage}")),
        };
        let value = args
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n{usage}"))?;
        once(slot, value, flag)?;
    }
    let parameter = parameter.ok_or_else(|| format!("missing {required}\n{usage}"))?;
    Ok(OutputOptions {
        config: config.map(Path::new),
        host,
        parameter,
        diagnostic,
    })
}

fn submitter_serve(args: &[String]) -> Result<(), String> {
    if matches!(args, [flag] if is_help(flag)) {
        println!("{SUBMITTER_SERVE_USAGE}");
        return Ok(());
    }
    let (pairs, remainder) = args.as_chunks::<2>();
    if let [flag] = remainder {
        return Err(format!("{flag} needs a value\n{SUBMITTER_SERVE_USAGE}"));
    }
    let (mut host, mut socket) = (None, None);
    for [flag, value] in pairs {
        let slot = match flag.as_str() {
            "--host" => &mut host,
            "--socket" => &mut socket,
            _ => return Err(format!("unknown option {flag}\n{SUBMITTER_SERVE_USAGE}")),
        };
        once(slot, value, flag)?;
    }
    let host = host.ok_or_else(|| format!("missing --host NAME\n{SUBMITTER_SERVE_USAGE}"))?;
    let socket = socket
        .ok_or_else(|| format!("missing --socket /absolute/path\n{SUBMITTER_SERVE_USAGE}"))?;
    client::serve_submitter(host, Path::new(socket))
}

fn run(args: &[String]) -> Result<(), String> {
    match args {
        [] => println!("{USAGE}"),
        [arg] if is_help(arg) => println!("{USAGE}"),
        [arg] if arg == "--version" => println!("voff {}", env!("CARGO_PKG_VERSION")),
        [arg]
            if matches!(
                arg.as_str(),
                "__check-job-logs"
                    | "__check-job-cancel"
                    | "__check-snapshot-stage"
                    | "__check-standard-profile"
                    | "__check-standard-exec"
                    | "__check-standard-homebrew-tools"
                    | "__check-standard-native-toolchain"
                    | "__check-homebrew-read-group"
                    | "__check-event-watch"
                    | "__check-claude-broker"
                    | "__check-glm-broker"
                    | "__check-codex-broker"
                    | "__check-codex-system-config"
                    | "__check-isolation-markers"
                    | "__check-job-activity"
                    | "__check-claude-profile"
                    | "__check-job-lifecycle-recovery"
                    | "__check-discard-failed-snapshot"
                    | "__check-discard-incomplete-snapshot"
                    | "__check-proof-room"
                    | "__check-proof-runtime-extraction"
                    | "__check-proof-tool-text-results"
                    | "__check-job-deadline"
                    | "__check-prover-timeout"
                    | "__check-proof-room-handback"
                    | "__check-retrieve-output"
                    | "__check-retrieve-diagnostic-output"
                    | "__check-timing-sensitive"
                    | "__check-not-started"
                    | "__check-session-completion"
            ) =>
        {
            return Ok(())
        }
        [role] if role == "worker" => println!("{WORKER_USAGE}"),
        [role] if role == "submitter" => println!("{SUBMITTER_USAGE}"),
        [role, flag] if role == "worker" && is_help(flag) => println!("{WORKER_USAGE}"),
        [role, flag] if role == "submitter" && is_help(flag) => println!("{SUBMITTER_USAGE}"),
        [role, action, opts @ ..] if role == "submitter" && action == "share-key" => {
            return enrollment_client::share_key(opts);
        }
        [role, action, opts @ ..] if role == "submitter" && action == "serve" => {
            return submitter_serve(opts);
        }
        [role, action, opts @ ..] if role == "worker" && action == "status" => match opts {
            [] => return local_worker_status(),
            [flag] if is_help(flag) => println!("{WORKER_STATUS_USAGE}"),
            _ => {
                return Err(format!(
                    "voff worker status takes no arguments\n{WORKER_STATUS_USAGE}"
                ))
            }
        },
        [role, action] if role == "worker" && matches!(action.as_str(), "authorize" | "revoke") => {
            return Err(WORKER_USAGE.into());
        }
        [role, action, flag]
            if role == "worker"
                && matches!(action.as_str(), "authorize" | "revoke")
                && is_help(flag) =>
        {
            return access::admin(action, std::slice::from_ref(flag));
        }
        [cmd, action, role, opts @ ..]
            if cmd == "worker"
                && role == "submitter"
                && matches!(action.as_str(), "authorize" | "revoke") =>
        {
            if opts.iter().any(|option| option == "--admin-host") {
                return Err(format!(
                    "unknown option --admin-host. Run sudo voff worker {action} submitter on the worker host."
                ));
            }
            return access::admin(action, opts);
        }
        [cmd, config] if cmd == "worker" => return worker::serve(Path::new(config)),
        [cmd, config, job] if cmd == "execute" => return worker::execute(Path::new(config), job),
        [cmd, workspace, launcher, profile, operation]
            if cmd == proof_room_dispatch::PROGRAM
                && matches!(operation.as_str(), "run" | "qualify") =>
        {
            return proof_room::run(
                Path::new(workspace),
                Path::new(launcher),
                Path::new(profile),
                operation == "qualify",
            );
        }
        [cmd] if cmd == "__enrollment-serve" => return enrollment_server::serve(),
        [cmd] if cmd == "__enroll-codex" => return provision::enroll_codex(),
        [cmd] if cmd == "__check-codex-login" => return codex_supervisor::check(),
        [cmd] if cmd == "__refresh-codex" => return codex_supervisor::refresh(),
        [cmd, flag]
            if cmd == "__enrollment-serve"
                && matches!(flag.as_str(), "--check" | "--check-host-key") =>
        {
            return Ok(())
        }
        [cmd, address] if cmd == "__tailnet-host-key" => {
            let (ip, key) = enrollment_client::tailnet_host_key(address)?;
            println!("{ip}\n{key}");
        }
        [cmd, config, submitter] if cmd == "__discover-worker" => {
            let name = client::discover_worker(Path::new(config), submitter)?;
            println!("{name}");
        }
        [cmd, host, port] if cmd == "__nono-ssh-proxy" => return nono_ssh::run(host, port),
        [cmd, address] if cmd == "__is-local-address" => {
            println!(
                "{}",
                if local_address::is_local(address) {
                    "local"
                } else {
                    "unknown"
                }
            );
        }
        [cmd, args @ ..] if cmd == "smoke" => {
            let (group, opts) = leading_positional(args);
            if let Some(group) = group.filter(|group| {
                !matches!(
                    *group,
                    "lifecycle" | "isolation" | "watch" | "cancel" | "claude" | "glm" | "codex"
                )
            }) {
                return Err(format!("unknown smoke group {group}\n{SMOKE_USAGE}"));
            }
            if matches!(opts, [flag] if is_help(flag)) {
                println!("{SMOKE_USAGE}");
            } else {
                let args = options(opts, true)?;
                if group.is_some_and(|group| group != "lifecycle") && args.resume.is_some() {
                    return Err("--resume is only available for lifecycle smoke".into());
                }
                if let Some(provider) = args.provider {
                    if group != Some("cancel") {
                        return Err("--provider is only available for cancellation smoke".into());
                    }
                    if !matches!(provider, "claude" | "glm" | "codex") {
                        return Err("--provider must be claude, glm or codex".into());
                    }
                }
                return client::smoke(args.config, args.host, args.resume, group, args.provider);
            }
        }
        [cmd, arg] if (cmd == "jobs" || cmd == "status") && is_help(arg) => {
            println!("{USAGE}");
        }
        [cmd, opts @ ..] if cmd == "jobs" => {
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, None);
        }
        [cmd, args @ ..] if cmd == "status" => {
            let (job, opts) = leading_positional(args);
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, job);
        }
        [cmd, args @ ..] if cmd == "logs" => {
            let (job, opts) = leading_positional(args);
            if matches!(opts, [flag] if is_help(flag)) {
                println!("{LOGS_USAGE}");
            } else {
                let job = job.ok_or_else(|| format!("missing JOB_ID\n{LOGS_USAGE}"))?;
                let args = options(opts, false)?;
                return client::logs::show(args.config, args.host, job);
            }
        }
        [cmd, args @ ..] if cmd == "watch" => {
            if matches!(args, [flag] if is_help(flag)) {
                println!("{WATCH_USAGE}");
            } else {
                return watch_jobs(args);
            }
        }
        [cmd, args @ ..] if cmd == "stage" => {
            let (directory, opts) = leading_positional(args);
            if matches!(opts, [flag] if is_help(flag)) {
                println!("{STAGE_USAGE}");
            } else {
                let directory =
                    directory.ok_or_else(|| format!("missing DIRECTORY\n{STAGE_USAGE}"))?;
                return stage_directory(directory, opts);
            }
        }
        [cmd, args @ ..] if matches!(cmd.as_str(), "discard" | "cancel") => {
            let usage = if cmd == "discard" {
                DISCARD_USAGE
            } else {
                CANCEL_USAGE
            };
            let (id, opts) = leading_positional(args);
            if matches!(opts, [flag] if is_help(flag)) {
                println!("{usage}");
            } else {
                let id = id.ok_or_else(|| format!("missing JOB_ID\n{usage}"))?;
                if cmd == "discard" {
                    return discard_job(id, opts);
                }
                let args = options(opts, false)?;
                return client::execution::cancel(args.config, args.host, id);
            }
        }
        [cmd, args @ ..] if matches!(cmd.as_str(), "exec" | "collect" | "retrieve" | "clean") => {
            let usage = match cmd.as_str() {
                "exec" => EXEC_USAGE,
                "collect" => COLLECT_USAGE,
                "retrieve" => RETRIEVE_USAGE,
                _ => CLEAN_USAGE,
            };
            let (id, opts) = leading_positional(args);
            if matches!(opts, [flag] if is_help(flag)) {
                println!("{usage}");
            } else {
                let id = id.ok_or_else(|| format!("missing JOB_ID\n{usage}"))?;
                return match cmd.as_str() {
                    "exec" => exec_job(id, opts),
                    "collect" => {
                        let options = output_options(opts, "--dest", usage, false)?;
                        client::execution::collect(
                            options.config,
                            options.host,
                            id,
                            Path::new(options.parameter),
                        )
                    }
                    "retrieve" => {
                        let (path, opts) = opts
                            .split_first()
                            .ok_or_else(|| format!("missing RELPATH\n{usage}"))?;
                        let options = output_options(opts, "--dest", usage, true)?;
                        client::execution::retrieve(
                            options.config,
                            options.host,
                            id,
                            path,
                            Path::new(options.parameter),
                            options.diagnostic,
                        )
                    }
                    _ => {
                        let options = output_options(opts, "--digest", usage, false)?;
                        client::execution::clean(
                            options.config,
                            options.host,
                            id,
                            options.parameter,
                        )
                    }
                };
            }
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn dispatch(args: Vec<OsString>) -> Result<(), String> {
    match args.as_slice() {
        [cmd, opts @ ..] if cmd == "__submitter-profile" => return submitter_profile::run(opts),
        [role, action, opts @ ..] if role == "worker" && action == "provision" => {
            return provision::worker(opts);
        }
        [role, action, opts @ ..] if role == "worker" && action == "uninstall" => {
            return provision::uninstall_worker(opts);
        }
        [role, action, opts @ ..] if role == "submitter" && action == "provision" => {
            return provision::submitter(opts, false);
        }
        [role, action, target, opts @ ..]
            if role == "submitter" && action == "pair" && target == "worker" =>
        {
            return provision::submitter(opts, true);
        }
        [role, action, flag]
            if role == "submitter" && action == "pair" && (flag == "--help" || flag == "-h") =>
        {
            return provision::submitter(std::slice::from_ref(flag), true);
        }
        _ => {}
    }
    let args = args
        .into_iter()
        .map(|arg| arg.into_string().map_err(|_| "argument must be UTF-8"))
        .collect::<Result<Vec<_>, _>>()?;
    run(&args)
}

pub fn run_cli() -> ExitCode {
    match dispatch(env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("voff: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_host_key_capability_probe_runs_without_starting_the_listener() {
        let args = ["__enrollment-serve".into(), "--check-host-key".into()];
        assert!(run(&args).is_ok());
    }

    #[test]
    fn job_log_capability_probe_takes_no_arguments() {
        let args = ["__check-job-logs".into()];
        assert!(run(&args).is_ok());
        assert!(run(&[args[0].clone(), "extra".into()]).is_err());
    }

    #[test]
    fn discard_capability_probes_take_no_arguments() {
        for probe in [
            "__check-discard-failed-snapshot",
            "__check-discard-incomplete-snapshot",
        ] {
            assert!(run(&[probe.into()]).is_ok());
            assert!(run(&[probe.into(), "extra".into()]).is_err());
        }
    }

    #[test]
    fn individual_output_retrieval_capability_probe_takes_no_arguments() {
        for probe in [
            "__check-retrieve-output",
            "__check-retrieve-diagnostic-output",
        ] {
            assert!(run(&[probe.into()]).is_ok());
            assert!(run(&[probe.into(), "extra".into()]).is_err());
        }
    }

    #[test]
    fn snapshot_commands_require_a_caller_generated_id() {
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        for args in [
            ["stage", "--help"].as_slice(),
            ["discard", "--help"].as_slice(),
            ["__check-snapshot-stage"].as_slice(),
        ] {
            assert!(run_args(args).is_ok(), "{args:?}");
        }
        let missing = run_args(&["stage", "./fixture"]).unwrap_err();
        assert!(missing.contains("missing --id JOB_ID"), "{missing}");
        let missing = run_args(&["discard"]).unwrap_err();
        assert!(missing.contains("missing JOB_ID"), "{missing}");
        let invalid = run_args(&[
            "stage",
            "./fixture",
            "--id",
            "invalid",
            "--topic",
            "build",
            "--reason",
            "verify",
            "--requested-by",
            "operator",
        ])
        .unwrap_err();
        assert!(
            invalid.contains("32 lowercase hexadecimal characters"),
            "{invalid}"
        );
        assert!(run_args(&["discard", "invalid"])
            .unwrap_err()
            .contains("32 lowercase"));
        assert!(run_args(&["__check-snapshot-stage", "extra"]).is_err());
    }

    #[test]
    fn discard_accepts_one_standalone_confirmation_only() {
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        for flag in ["--failed", "--incomplete"] {
            for options in [
                [flag, "--host", "lab", "--config", "client.json"],
                ["--host", "lab", flag, "--config", "client.json"],
                ["--host", "lab", "--config", "client.json", flag],
            ] {
                let mut args = vec!["discard", "invalid"];
                args.extend(options);
                assert!(run_args(&args).unwrap_err().contains("32 lowercase"));
            }
        }
        let id = "0123456789abcdef0123456789abcdef";
        for (args, diagnostic) in [
            (vec!["discard", "--failed"], "missing JOB_ID"),
            (
                vec!["discard", id, "--failed", "--failed"],
                "repeated --failed",
            ),
            (
                vec!["discard", id, "--incomplete", "--incomplete"],
                "repeated --incomplete",
            ),
            (
                vec!["discard", id, "--failed", "--incomplete"],
                "mutually exclusive",
            ),
            (
                vec!["discard", id, "--incomplete", "--failed"],
                "mutually exclusive",
            ),
            (
                vec!["discard", id, "--failed", "true"],
                "unknown option true",
            ),
            (
                vec!["discard", id, "--failed=true"],
                "unknown option --failed=true",
            ),
            (
                vec!["discard", id, "--host", "--failed"],
                "--host needs a value",
            ),
            (
                vec!["discard", id, "--config", "--failed"],
                "--config needs a value",
            ),
            (
                vec!["cancel", id, "--failed", "true"],
                "unknown option --failed",
            ),
        ] {
            let error = run_args(&args).unwrap_err();
            assert!(error.contains(diagnostic), "{args:?}: {error}");
        }
    }

    #[test]
    fn execution_commands_validate_required_arguments_before_contacting_a_worker() {
        let id = "0123456789abcdef0123456789abcdef";
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        for cmd in ["exec", "cancel", "collect", "retrieve", "clean"] {
            assert!(run_args(&[cmd, "--help"]).is_ok());
        }
        assert!(run_args(&["__check-standard-profile"]).is_ok());
        assert!(run_args(&["__check-standard-profile", "extra"]).is_err());
        assert!(run_args(&["__check-standard-exec"]).is_ok());
        assert!(run_args(&["__check-standard-exec", "extra"]).is_err());
        assert!(run_args(&["__check-standard-homebrew-tools"]).is_ok());
        assert!(run_args(&["__check-standard-homebrew-tools", "extra"]).is_err());
        assert!(run_args(&["__check-standard-native-toolchain"]).is_ok());
        assert!(run_args(&["__check-standard-native-toolchain", "extra"]).is_err());
        assert!(run_args(&["__check-homebrew-read-group"]).is_ok());
        assert!(run_args(&["__check-homebrew-read-group", "extra"]).is_err());
        assert!(run_args(&["__check-job-cancel"]).is_ok());
        assert!(run_args(&["__check-job-cancel", "extra"]).is_err());
        assert!(run_args(&["__check-job-lifecycle-recovery"]).is_ok());
        assert!(run_args(&["__check-job-lifecycle-recovery", "extra"]).is_err());
        assert!(run_args(&["__check-job-deadline"]).is_ok());
        assert!(run_args(&["__check-job-deadline", "extra"]).is_err());
        assert!(run_args(&["__check-prover-timeout"]).is_ok());
        assert!(run_args(&["__check-prover-timeout", "extra"]).is_err());
        assert!(run_args(&["__check-proof-room-handback"]).is_ok());
        assert!(run_args(&["__check-proof-room-handback", "extra"]).is_err());
        assert!(run_args(&["__check-claude-broker"]).is_ok());
        assert!(run_args(&["__check-claude-broker", "extra"]).is_err());
        assert!(run_args(&["__check-glm-broker"]).is_ok());
        assert!(run_args(&["__check-glm-broker", "extra"]).is_err());
        assert!(run_args(&["__check-codex-broker"]).is_ok());
        assert!(run_args(&["__check-codex-broker", "extra"]).is_err());
        assert!(run_args(&["__check-codex-system-config"]).is_ok());
        assert!(run_args(&["__check-codex-system-config", "extra"]).is_err());
        assert!(run_args(&["__check-isolation-markers"]).is_ok());
        assert!(run_args(&["__check-isolation-markers", "extra"]).is_err());
        assert!(run_args(&["__check-job-activity"]).is_ok());
        assert!(run_args(&["__check-job-activity", "extra"]).is_err());
        assert!(run_args(&["__check-claude-profile"]).is_ok());
        assert!(run_args(&["__check-claude-profile", "extra"]).is_err());
        for (args, message) in [
            (
                vec!["exec", id, "/bin/true"],
                "separate the command with --",
            ),
            (vec!["exec", id, "--"], "supply a program"),
            (
                vec![
                    "exec",
                    id,
                    "--timing-sensitive",
                    "--timing-sensitive",
                    "--",
                    "/bin/true",
                ],
                "specify --timing-sensitive only once",
            ),
            (vec!["cancel"], "missing JOB_ID"),
            (
                vec!["cancel", "invalid", "--config", "/missing"],
                "32 lowercase hexadecimal",
            ),
            (
                vec!["exec", id, "--mode", "unknown", "--", "/bin/true"],
                "--mode must be standard or llm",
            ),
            (
                vec!["exec", id, "--mode", "llm", "--", "/bin/true"],
                "--mode llm requires --provider claude, glm or codex",
            ),
            (
                vec!["exec", id, "--provider", "claude", "--", "/bin/true"],
                "--provider requires --mode llm",
            ),
            (
                vec![
                    "exec",
                    id,
                    "--mode",
                    "llm",
                    "--provider",
                    "unknown",
                    "--",
                    "/bin/true",
                ],
                "--provider must be claude, glm or codex",
            ),
            (vec!["collect", id], "missing --dest"),
            (
                vec!["collect", "invalid", "--dest", "/missing"],
                "32 lowercase hexadecimal",
            ),
            (vec!["retrieve", id], "missing RELPATH"),
            (vec!["retrieve", id, "result"], "missing --dest"),
            (
                vec!["retrieve", id, "result", "--diagnostic"],
                "missing --dest",
            ),
            (
                vec!["retrieve", id, "result", "--diagnostic", "--diagnostic"],
                "repeated --diagnostic",
            ),
            (
                vec!["collect", id, "--diagnostic", "--dest", "/missing"],
                "unknown option --diagnostic",
            ),
            (
                vec!["retrieve", id, "../result", "--dest", "/missing"],
                "invalid snapshot path",
            ),
            (vec!["clean", id], "missing --digest"),
            (
                vec!["clean", id, "--digest", "invalid"],
                "--digest must be the 64 lowercase",
            ),
        ] {
            let error = run_args(&args).unwrap_err();
            assert!(error.contains(message), "{args:?}: {error}");
        }
    }

    #[test]
    fn exec_cli_rejects_invalid_missing_and_repeated_timeouts() {
        let id = "0123456789abcdef0123456789abcdef";
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        for value in [
            "0",
            "-1",
            "+1",
            "1.5",
            "1e3",
            "None",
            "18446744073709551616",
        ] {
            let error =
                run_args(&["exec", id, "--timeout-seconds", value, "--", "/bin/true"]).unwrap_err();
            assert!(
                error.contains("must be a positive integer or none"),
                "{error}"
            );
        }
        let missing = run_args(&["exec", id, "--timeout-seconds", "--", "/bin/true"]).unwrap_err();
        assert!(
            missing.contains("--timeout-seconds needs a value"),
            "{missing}"
        );
        let repeated = run_args(&[
            "exec",
            id,
            "--timeout-seconds",
            "none",
            "--timeout-seconds",
            "30",
            "--",
            "/bin/true",
        ])
        .unwrap_err();
        assert!(
            repeated.contains("repeated --timeout-seconds"),
            "{repeated}"
        );
    }

    #[test]
    fn proof_room_cli_accepts_both_fixed_options_and_rejects_user_commands() {
        let id = "0123456789abcdef0123456789abcdef";
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        assert!(run_args(&["__check-proof-room"]).is_ok());
        assert!(run_args(&["__check-proof-room", "extra"]).is_err());
        assert!(run_args(&["__check-proof-tool-text-results"]).is_ok());
        for option in ["--proof-room", "--proof-room-qualification"] {
            let mut args = vec!["exec", id, "--mode", "llm", "--provider", "claude", option];
            assert!(run_args(&args)
                .unwrap_err()
                .contains("at least one --output"));
            args.extend(["--output", "room/result.json", "--config", "/dev/null"]);
            assert!(!run_args(&args)
                .unwrap_err()
                .contains("proof-room execution"));
            args.extend(["--", "/bin/true"]);
            assert!(run_args(&args)
                .unwrap_err()
                .contains("takes no -- separator"));
        }
        assert!(run_args(&[
            "exec",
            id,
            "--mode",
            "llm",
            "--provider",
            "codex",
            "--proof-room",
            "--output",
            "room/result.json",
        ])
        .unwrap_err()
        .contains("requires --mode llm --provider claude"));
        assert!(
            run_args(&["exec", id, "--proof-room", "--proof-room-qualification"])
                .unwrap_err()
                .contains("exactly one proof-room option")
        );
        assert!(run_args(&["exec", id, "--", "__proof-room"])
            .unwrap_err()
            .contains("requires a proof_room selection"));
    }

    #[test]
    fn prover_timeout_cli_requires_a_positive_measured_allowance() {
        let id = "0123456789abcdef0123456789abcdef";
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        let base = [
            "exec",
            id,
            "--mode",
            "llm",
            "--provider",
            "claude",
            "--proof-room",
            "--output",
            "room/result.json",
            "--config",
            "/dev/null",
        ];
        for invalid in ["none", "0", "-1", "+1", "1.5", "18446744073709551616", " 1"] {
            let mut args = base.to_vec();
            args.extend(["--prover-timeout-seconds", invalid]);
            assert!(run_args(&args)
                .unwrap_err()
                .contains("--prover-timeout-seconds must be a positive integer"));
        }
        let mut args = base.to_vec();
        args.push("--prover-timeout-seconds");
        assert!(run_args(&args)
            .unwrap_err()
            .contains("--prover-timeout-seconds needs a value"));
        args.push("18446744073709551615");
        assert_eq!(run_args(&args), run_args(&base));
        args.extend(["--timeout-seconds", "none"]);
        assert_eq!(run_args(&args), run_args(&base));
        *args.last_mut().unwrap() = "1";
        assert!(run_args(&args)
            .unwrap_err()
            .contains("cannot be combined with a finite --timeout-seconds"));
        args.truncate(base.len() + 2);
        args[6] = "--proof-room-qualification";
        assert!(run_args(&args)
            .unwrap_err()
            .contains("requires a measured Claude --proof-room"));
        args[6] = "--proof-room";
        args.extend(["--prover-timeout-seconds", "30"]);
        assert!(run_args(&args)
            .unwrap_err()
            .contains("repeated --prover-timeout-seconds"));
        assert!(run_args(&[
            "exec",
            id,
            "--prover-timeout-seconds",
            "30",
            "--",
            "/bin/true"
        ])
        .unwrap_err()
        .contains("requires a measured Claude --proof-room"));
    }

    #[test]
    fn logs_help_needs_no_configuration_and_logs_require_a_valid_job_id() {
        for args in [
            vec!["logs", "--help"],
            vec!["logs", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "-h"],
        ] {
            let args: Vec<_> = args.into_iter().map(String::from).collect();
            assert!(run(&args).is_ok());
        }
        let missing = run(&["logs".into(), "--host".into(), "fixture".into()]).unwrap_err();
        assert!(missing.contains("missing JOB_ID"), "{missing}");
        let args = vec!["logs", "invalid", "--config", "/unreadable-client-config"];
        let args: Vec<_> = args.into_iter().map(String::from).collect();
        let invalid = run(&args).unwrap_err();
        assert!(
            invalid.contains("32 lowercase hexadecimal characters"),
            "{invalid}"
        );
    }

    #[test]
    fn watch_help_and_capability_probe_need_no_configuration() {
        let run_args = |args: &[&str]| {
            let args: Vec<_> = args.iter().map(|arg| (*arg).into()).collect();
            run(&args)
        };
        for args in [
            ["watch", "--help"].as_slice(),
            ["watch", "-h"].as_slice(),
            ["__check-event-watch"].as_slice(),
        ] {
            assert!(run_args(args).is_ok(), "{args:?}");
        }
        assert!(run_args(&["__check-event-watch", "extra"]).is_err());
        for (args, message) in [
            (vec!["watch", "--after"], "--after needs a value"),
            (vec!["watch", "--after", ""], "empty or repeated --after"),
            (
                vec!["watch", "--after", "a", "--after", "b"],
                "empty or repeated --after",
            ),
            (vec!["watch", "--follow", "true"], "unknown option --follow"),
            (
                vec!["watch", "--after", "\n", "--config", "/missing"],
                "invalid --after cursor",
            ),
        ] {
            let error = run_args(&args).unwrap_err();
            assert!(error.contains(message), "{args:?}: {error}");
        }
    }

    #[test]
    fn status_accepts_either_a_job_id_or_options_first() {
        let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        for (args, expected_job, expected_host) in [
            (vec![], None, None),
            (vec![id], Some(id), None),
            (vec!["--host", "FGX"], None, Some("FGX")),
            (vec![id, "--host", "FGX"], Some(id), Some("FGX")),
        ] {
            let args: Vec<_> = args.into_iter().map(String::from).collect();
            let (job, opts) = leading_positional(&args);
            assert_eq!(job, expected_job);
            assert_eq!(options(opts, false).unwrap().host, expected_host);
        }
    }
}
