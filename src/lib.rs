mod access;
mod access_remote;
mod client;
mod provision;
mod worker;

use sha2::{Digest, Sha256};
use std::{env, ffi::OsString, path::Path, process::ExitCode};

const USAGE: &str = "\
Run and inspect Vog development jobs on configured workers.
Provision this machine as a submitter or worker. Pair a worker from the submitter.

On the submitter
  voff provision submitter [--name NAME] [--preview]
  voff pair worker [--worker NAME] [--address HOST] [--host-key FILE] [--preview]
  voff status [JOB_ID] [--host NAME] [--config CLIENT.json]
  voff jobs [--host NAME] [--config CLIENT.json]
  voff smoke lifecycle --host NAME --config CLIENT.json [--resume RECEIPT]

On the worker as administrator
  voff provision worker [--name NAME] [OPTIONS] [--preview]
  voff worker authorize submitter [--name NAME] [--public-key FILE] [--expires UTC] [--admin-host ALIAS ...] [--preview]
  voff worker revoke submitter [--name NAME] [--admin-host ALIAS ...] [--preview]

To authorize or revoke remotely, run from an administrator's machine and pass
--admin-host ALIAS for each worker's administrative SSH account.

Status lists your jobs or inspects one JOB_ID. Jobs also lists your jobs.
With one paired worker, status and jobs use it by default.
Use --host NAME to select a worker. Use --config to select a client file.

Use --name NAME for the role being provisioned. Provisioning and pairing
prompt for omitted inputs in a terminal. Use --help after the role to see
options and defaults.

Internal worker endpoint
  voff worker WORKER.json
  Invoke from an administrator-configured restricted SSH entry point.

The lifecycle smoke runs a fixed synthetic build on the configured worker.";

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
}

fn options(args: &[String], allow_resume: bool) -> Result<Options<'_>, String> {
    let (mut config, mut host, mut resume) = (None, None, None);
    let (pairs, remainder) = args.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(USAGE.into());
    }
    for [flag, value] in pairs {
        match flag.as_str() {
            "--config" => once(&mut config, value, flag)?,
            "--host" => once(&mut host, value, flag)?,
            "--resume" if allow_resume => once(&mut resume, value, flag)?,
            _ => return Err(format!("unknown option {flag}\n{USAGE}")),
        }
    }
    Ok(Options {
        config: config.map(Path::new),
        host,
        resume: resume.map(Path::new),
    })
}

fn status_args(args: &[String]) -> (Option<&str>, &[String]) {
    match args {
        [job, opts @ ..] if !job.starts_with('-') => (Some(job), opts),
        _ => (None, args),
    }
}

fn run(args: &[String], program: &str) -> Result<(), String> {
    match args {
        [] => println!("{USAGE}"),
        [arg] if arg == "--help" || arg == "-h" => println!("{USAGE}"),
        [arg] if arg == "--version" => println!("{program} {}", env!("CARGO_PKG_VERSION")),
        [cmd, action, role, opts @ ..]
            if cmd == "worker"
                && role == "submitter"
                && matches!(action.as_str(), "authorize" | "revoke") =>
        {
            if opts.iter().any(|option| option == "--admin-host") {
                return access_remote::admin(action, opts);
            }
            return access::admin(action, opts);
        }
        [cmd, config] if cmd == "worker" => return worker::serve(Path::new(config)),
        [cmd, config, job] if cmd == "execute" => return worker::execute(Path::new(config), job),
        [cmd, suite, opts @ ..] if cmd == "smoke" && suite == "lifecycle" => {
            let args = options(opts, true)?;
            return client::smoke(
                args.config.ok_or("missing --config")?,
                args.host.ok_or("missing --host")?,
                args.resume,
            );
        }
        [cmd, arg] if (cmd == "jobs" || cmd == "status") && (arg == "--help" || arg == "-h") => {
            println!("{USAGE}");
        }
        [cmd, opts @ ..] if cmd == "jobs" => {
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, None);
        }
        [cmd, args @ ..] if cmd == "status" => {
            let (job, opts) = status_args(args);
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, job);
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn dispatch(args: Vec<OsString>, program: &str) -> Result<(), String> {
    match args.as_slice() {
        [cmd, role, opts @ ..] if cmd == "provision" && role == "worker" => {
            return provision::worker(opts);
        }
        [cmd, role, opts @ ..] if cmd == "provision" && role == "submitter" => {
            return provision::submitter(opts, false);
        }
        [cmd, role, opts @ ..] if cmd == "pair" && role == "worker" => {
            return provision::submitter(opts, true);
        }
        [cmd, flag]
            if (cmd == "provision" || cmd == "pair") && (flag == "--help" || flag == "-h") =>
        {
            println!("{USAGE}");
            return Ok(());
        }
        _ => {}
    }
    let args = args
        .into_iter()
        .map(|arg| arg.into_string().map_err(|_| "argument must be UTF-8"))
        .collect::<Result<Vec<_>, _>>()?;
    run(&args, program)
}

pub fn run_cli(program: &str) -> ExitCode {
    match dispatch(env::args_os().skip(1).collect(), program) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{program}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            let (job, opts) = status_args(&args);
            assert_eq!(job, expected_job);
            assert_eq!(options(opts, false).unwrap().host, expected_host);
        }
    }
}
