mod client;
mod provision;
mod worker;

use sha2::{Digest, Sha256};
use std::{env, ffi::OsString, path::Path, process::ExitCode};

const USAGE: &str = "\
Run and inspect Vog development jobs on configured workers.
Set up a submitter or worker on this machine.

Operator commands
  voff smoke lifecycle --host NAME --config CLIENT.json [--resume RECEIPT]
  voff jobs --host NAME --config CLIENT.json
  voff status JOB --host NAME --config CLIENT.json
  voff provision worker --worker NAME --submitter NAME --public-key PATH --profile PATH --nono PATH [--preview]
  voff provision submitter --worker NAME --address HOST [--host-key FILE] [--submitter NAME] [--preview]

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
    config: &'a Path,
    host: &'a str,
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
        config: Path::new(config.ok_or("missing --config")?),
        host: host.ok_or("missing --host")?,
        resume: resume.map(Path::new),
    })
}

fn run(args: &[String], program: &str) -> Result<(), String> {
    match args {
        [] => println!("{USAGE}"),
        [arg] if arg == "--help" || arg == "-h" => println!("{USAGE}"),
        [arg] if arg == "--version" => println!("{program} {}", env!("CARGO_PKG_VERSION")),
        [cmd, config] if cmd == "worker" => return worker::serve(Path::new(config)),
        [cmd, config, job] if cmd == "execute" => return worker::execute(Path::new(config), job),
        [cmd, suite, opts @ ..] if cmd == "smoke" && suite == "lifecycle" => {
            let args = options(opts, true)?;
            return client::smoke(args.config, args.host, args.resume);
        }
        [cmd, opts @ ..] if cmd == "jobs" => {
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, None);
        }
        [cmd, job, opts @ ..] if cmd == "status" => {
            let args = options(opts, false)?;
            return client::inspect(args.config, args.host, Some(job));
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
            return provision::submitter(opts);
        }
        [cmd, flag] if cmd == "provision" && (flag == "--help" || flag == "-h") => {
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
