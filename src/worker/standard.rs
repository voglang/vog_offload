use super::{
    accept_launch, effective_uid, err, field, observe, owned_receipt, registry, result, snapshot,
    stage_lock, Config,
};
use crate::snapshot::validate_paths;
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

const CONFIG_FILE_LIMIT: u64 = 1024 * 1024;

struct Spec {
    argv: Vec<String>,
    outputs: Vec<String>,
}

impl Spec {
    fn parse(value: &Value) -> Result<Self, String> {
        fn strings(value: &Value, key: &str) -> Result<Vec<String>, String> {
            value[key]
                .as_array()
                .ok_or_else(|| format!("{key} must be an array of strings"))?
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("{key} must be an array of strings"))
                })
                .collect()
        }
        let argv = strings(value, "argv")?;
        if argv.first().is_none_or(|program| program.trim().is_empty())
            || argv.iter().any(|arg| arg.contains('\0'))
        {
            return Err("argv requires a nonempty program and NUL-free arguments".into());
        }
        let outputs = strings(value, "outputs")?;
        validate_paths(&outputs)?;
        Ok(Self { argv, outputs })
    }

    fn matches(&self, receipt: &Value) -> bool {
        receipt["mode"] == "standard"
            && receipt["argv"] == json!(self.argv)
            && receipt["outputs"] == json!(self.outputs)
    }
}

struct Policy {
    launcher: PathBuf,
    launcher_sha256: String,
    policy_sha256: String,
}

impl Policy {
    fn load(config: &Config) -> Result<Self, String> {
        let directory = config
            .launcher
            .parent()
            .ok_or("missing managed worker directory")?;
        let fixture = config.configured_submitter.is_some();
        let owner = if fixture { effective_uid() } else { 0 };
        protected_directory(directory, owner, fixture)?;
        let launcher = directory.join("launch-standard");
        let launcher_sha256 = checksum(protected_file(&launcher, owner, fixture, true)?)?;
        let profile = directory.join("lifecycle-profile.json");
        let policy_sha256 = checksum(protected_file(&profile, owner, fixture, false)?)?;
        protected_file(&directory.join("nono"), owner, fixture, true)?;
        Ok(Self {
            launcher,
            launcher_sha256,
            policy_sha256,
        })
    }
}

fn protected_directory(directory: &Path, owner: u32, fixture: bool) -> Result<(), String> {
    if fixture {
        directory_metadata(directory, owner)?;
    } else {
        for directory in directory.ancestors() {
            directory_metadata(directory, owner)?;
            crate::access::no_acl(directory)?;
        }
    }
    Ok(())
}

fn directory_metadata(path: &Path, owner: u32) -> Result<(), String> {
    let metadata = fs::symlink_metadata(path).map_err(err)?;
    if !metadata.is_dir() || metadata.uid() != owner || metadata.mode() & 0o022 != 0 {
        return Err("unsafe directory containing the worker standard policy".into());
    }
    Ok(())
}

fn protected_file(
    path: &Path,
    owner: u32,
    fixture: bool,
    executable: bool,
) -> Result<File, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            format!(
                "cannot open managed standard file {}: {error}",
                path.display()
            )
        })?;
    let metadata = file.metadata().map_err(err)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7022 != 0
        || metadata.nlink() != 1
        || metadata.len() == 0
        || (executable && metadata.mode() & 0o111 == 0)
    {
        return Err(format!("unsafe managed standard file {}", path.display()));
    }
    if !fixture {
        crate::access::no_acl(path)?;
    }
    Ok(file)
}

fn checksum(file: File) -> Result<String, String> {
    let mut bytes = Vec::new();
    file.take(CONFIG_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > CONFIG_FILE_LIMIT {
        return Err("managed standard policy or launcher exceeds its size limit".into());
    }
    crate::digest(&bytes)
}

pub(super) fn launch(
    config: &Config,
    submitter: &str,
    id: &str,
    request: &Value,
) -> Result<Value, String> {
    let fields = ["v", "op", "id", "mode", "argv", "outputs"];
    if request
        .as_object()
        .is_none_or(|request| request.keys().any(|key| !fields.contains(&key.as_str())))
    {
        return Err("snapshot execution request contains an unsupported field".into());
    }
    let mode = field(request, "mode")?;
    let existing = owned_receipt(config, submitter, id)?;
    if existing["kind"] != "snapshot" {
        return Err("standard dispatch requires an owned snapshot job".into());
    }
    if !existing["mode"].is_null() && existing["mode"] != mode {
        return Err("conflict: snapshot execution mode changed".into());
    }
    match mode {
        "standard" => {}
        "llm" => {
            if config.configured_submitter.is_some() {
                return Err(
                    "the worker administrator must grant llm mode to this submitter".into(),
                );
            }
            crate::access::require_llm_grant(submitter)?;
            return Err("the worker has no configured credential broker for llm execution".into());
        }
        _ => return Err("unsupported snapshot execution mode".into()),
    }
    let spec = Spec::parse(request)?;
    let _workspace = stage_lock(&config.control(id), false)?;
    let _registry = registry(config)?;
    let mut receipt = observe(config, submitter, id)?;
    if !receipt["mode"].is_null() {
        if !spec.matches(&receipt) {
            return Err("conflict: snapshot execution mode, arguments, or outputs changed".into());
        }
        return Ok(result(&receipt));
    }
    if receipt["state"] != "staged" {
        return Err("snapshot must be staged before execution".into());
    }
    snapshot::verify_workspace(config, submitter, id, None)?;
    let policy = Policy::load(config)?;
    receipt["mode"] = json!("standard");
    receipt["argv"] = json!(spec.argv);
    receipt["outputs"] = json!(spec.outputs);
    receipt["policy_sha256"] = json!(policy.policy_sha256);
    receipt["launcher"] = json!(policy.launcher);
    receipt["launcher_sha256"] = json!(policy.launcher_sha256);
    accept_launch(config, id, receipt)
}

pub(super) fn command(config: &Config, id: &str, receipt: &Value) -> Result<Command, String> {
    if receipt["mode"] != "standard" {
        return Err("accepted snapshot has no supported execution mode".into());
    }
    let spec = Spec::parse(receipt)?;
    let submitter = field(receipt, "submitter")?;
    snapshot::verify_workspace(config, submitter, id, None)?;
    let policy = Policy::load(config)?;
    if receipt["policy_sha256"] != policy.policy_sha256
        || receipt["launcher_sha256"] != policy.launcher_sha256
        || receipt["launcher"] != json!(policy.launcher)
    {
        return Err("configured standard launcher or policy changed after dispatch".into());
    }
    let mut command = Command::new(policy.launcher);
    command.arg(config.workspace(id)).args(spec.argv);
    Ok(command)
}
