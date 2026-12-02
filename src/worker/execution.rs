use super::{
    accept_launch, claude_profile, codex_profile, effective_uid, err, field, glm_profile,
    isolation, owned_receipt, pinned_profile::PinnedProfile, registry, result, snapshot,
    stage_lock, standard_profile, sync_dir, Config,
};
use crate::{access::Submitter, snapshot::validate_paths};
use serde_json::{json, Value};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CONFIG_FILE_LIMIT: u64 = 1024 * 1024;
const DISPATCH_LIMIT: usize = 8192;
const CLAUDE_TOKEN: &str = "claude-token";
const GLM_TOKEN: &str = "glm-token";
const CODEX_ENROLLMENT: &str = "codex-enrolled";
const CODEX_ENROLLMENT_CONTENT: &[u8] = b"voff-codex-enrollment-v1\n";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Standard,
    Claude,
    Glm,
    Codex,
}

impl Route {
    fn parse(value: &Value) -> Result<Self, String> {
        match field(value, "mode")? {
            "standard" if value.get("provider").is_none() => Ok(Self::Standard),
            "standard" => Err("standard execution does not accept a provider".into()),
            "llm" => match value.get("provider").and_then(Value::as_str) {
                Some("claude") => Ok(Self::Claude),
                Some("glm") => Ok(Self::Glm),
                Some("codex") => Ok(Self::Codex),
                Some(_) => Err("unsupported llm provider".into()),
                None => Err("llm execution requires provider claude, glm or codex".into()),
            },
            _ => Err("unsupported snapshot execution mode".into()),
        }
    }

    fn label(self) -> &'static str {
        self.pinned().label
    }

    fn pinned(self) -> PinnedProfile {
        match self {
            Self::Standard => standard_profile::PINNED,
            Self::Claude => claude_profile::PINNED,
            Self::Glm => glm_profile::PINNED,
            Self::Codex => codex_profile::PINNED,
        }
    }

    fn admit(self, profile: &str) -> Result<String, String> {
        match self {
            Self::Standard => standard_profile::admit(profile),
            Self::Claude => claude_profile::admit(profile),
            Self::Glm => glm_profile::admit(profile),
            Self::Codex => codex_profile::admit(profile),
        }
    }

    fn broker(self) -> Option<(&'static str, &'static str)> {
        match self {
            Self::Standard => None,
            Self::Claude => Some(("Claude", CLAUDE_TOKEN)),
            Self::Glm => Some(("GLM", GLM_TOKEN)),
            Self::Codex => Some(("Codex", CODEX_ENROLLMENT)),
        }
    }
}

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
}

pub(super) fn managed_directory(config: &Config) -> Result<&Path, String> {
    config
        .launcher
        .parent()
        .ok_or_else(|| "missing managed worker directory".into())
}

pub(super) fn providers(config: &Config, submitter: &Submitter) -> Vec<&'static str> {
    if !submitter.llm {
        return Vec::new();
    }
    // An installed credential or enrollment marker identifies a configured
    // route. Dispatch reports broken metadata, launcher or login separately.
    let Ok(directory) = managed_directory(config) else {
        return Vec::new();
    };
    [Route::Claude, Route::Glm, Route::Codex]
        .into_iter()
        .filter_map(|route| {
            let (_, marker) = route.broker()?;
            match fs::symlink_metadata(directory.join(marker)) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                _ => Some(route.label()),
            }
        })
        .collect()
}

struct Installation {
    launcher: PathBuf,
    launcher_sha256: String,
}

impl Installation {
    fn load(config: &Config, route: Route) -> Result<Self, String> {
        let directory = managed_directory(config)?;
        let fixture = config.configured_submitter.is_some();
        let owner = if fixture { effective_uid() } else { 0 };
        let label = route.label();
        protected_directory(directory, owner, fixture)?;
        if let Some((provider, marker)) = route.broker() {
            let group = worker_group(config, &format!("the {provider} broker"))?;
            if route == Route::Codex {
                codex_enrollment(directory, owner, fixture)?;
                protected_file(&directory.join("voff"), owner, fixture, true, label)?;
            } else {
                credential(&directory.join(marker), owner, group, fixture, provider)?;
            }
        }
        let launcher = directory.join(format!("launch-{label}"));
        let launcher_sha256 = checksum(protected_file(&launcher, owner, fixture, true, label)?)?;
        protected_file(&directory.join("nono"), owner, fixture, true, label)?;
        Ok(Self {
            launcher,
            launcher_sha256,
        })
    }

    fn preflight(&self, route: Route, profile: Option<&Path>) -> Result<(), String> {
        let Some((provider, _)) = route.broker() else {
            return Ok(());
        };
        let mut check = Command::new(&self.launcher);
        check.arg("--check");
        if let Some(profile) = profile {
            check.arg(profile);
        }
        let output = check
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|error| format!("cannot check the managed {provider} launcher: {error}"))?;
        if !output.status.success() {
            return Err(format!("managed {provider} launcher check failed; ask the worker administrator to check its CLI and policy"));
        }
        let expected = format!("voff-{}-profile-v1\n", route.label());
        if profile.is_some() && output.stdout != expected.as_bytes() {
            return Err(format!("managed {provider} launcher does not support submitter profiles; ask the worker administrator to upgrade it"));
        }
        Ok(())
    }
}

fn historical_claude_digest(config: &Config) -> Result<String, String> {
    let fixture = config.configured_submitter.is_some();
    let owner = if fixture { effective_uid() } else { 0 };
    let path = managed_directory(config)?.join("claude-profile.json");
    checksum(protected_file(&path, owner, fixture, false, "claude")?)
}

pub(super) fn protected_directory(
    directory: &Path,
    owner: u32,
    fixture: bool,
) -> Result<(), String> {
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
        return Err("unsafe directory containing the managed worker execution policy".into());
    }
    Ok(())
}

fn nofollow_open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
}

fn protected_file(
    path: &Path,
    owner: u32,
    fixture: bool,
    executable: bool,
    label: &str,
) -> Result<File, String> {
    let file = nofollow_open(path).map_err(|error| {
        format!(
            "cannot open managed {label} file {}: {error}",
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
        return Err(format!("unsafe managed {label} file {}", path.display()));
    }
    if !fixture {
        crate::access::no_acl(path)?;
    }
    Ok(file)
}

pub(super) fn worker_group(config: &Config, feature: &str) -> Result<u32, String> {
    #[cfg(test)]
    if config.configured_submitter.is_some() {
        return Ok(unsafe { libc::getegid() });
    }
    let uninstalled = || format!("{feature} requires the installed voffworker account");
    if config.configured_submitter.is_some() || config.account != "voffworker" {
        return Err(uninstalled());
    }
    crate::worker_account_ids()?
        .filter(|(uid, _)| *uid == effective_uid())
        .map(|(_, gid)| gid)
        .ok_or_else(uninstalled)
}

fn credential(
    path: &Path,
    owner: u32,
    group: u32,
    fixture: bool,
    provider: &str,
) -> Result<(), String> {
    // The controller establishes safety and readability without reading
    // credential bytes. The managed launcher owns the broker configuration.
    let unsafe_file = || format!("the installed {provider} token file is unsafe or unreadable");
    let file = nofollow_open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::NotFound {
            format!("the {provider} credential broker is not configured on this worker")
        } else {
            unsafe_file()
        }
    })?;
    let metadata = file.metadata().map_err(err)?;
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.gid() != group
        || metadata.mode() & 0o7777 != 0o640
        || metadata.nlink() != 1
        || metadata.len() == 0
    {
        return Err(unsafe_file());
    }
    if !fixture {
        crate::access::no_acl(path)?;
    }
    Ok(())
}

fn checksum(file: File) -> Result<String, String> {
    let mut bytes = Vec::new();
    file.take(CONFIG_FILE_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(err)?;
    if bytes.len() as u64 > CONFIG_FILE_LIMIT {
        return Err("managed execution policy or launcher exceeds its size limit".into());
    }
    crate::digest(&bytes)
}

fn codex_enrollment(directory: &Path, owner: u32, fixture: bool) -> Result<(), String> {
    let path = directory.join(CODEX_ENROLLMENT);
    if !snapshot::exists(&path)? {
        return Err("the Codex credential broker is not configured on this worker".into());
    }
    let file = protected_file(&path, owner, fixture, false, "Codex enrollment")?;
    let metadata = file.metadata().map_err(err)?;
    if metadata.mode() & 0o7777 != 0o644 || metadata.len() != CODEX_ENROLLMENT_CONTENT.len() as u64
    {
        return Err("unsafe managed Codex enrollment marker".into());
    }
    let mut content = Vec::new();
    file.take(CODEX_ENROLLMENT_CONTENT.len() as u64 + 1)
        .read_to_end(&mut content)
        .map_err(err)?;
    if content != CODEX_ENROLLMENT_CONTENT {
        return Err("invalid managed Codex enrollment marker".into());
    }
    Ok(())
}

pub(super) fn launch(
    config: &Config,
    submitter: &Submitter,
    id: &str,
    request: &Value,
) -> Result<Value, String> {
    let fields = [
        "v",
        "op",
        "id",
        "mode",
        "provider",
        "argv",
        "outputs",
        "profile",
        isolation::SIBLING,
    ];
    if request
        .as_object()
        .is_none_or(|request| request.keys().any(|key| !fields.contains(&key.as_str())))
    {
        return Err("snapshot execution request contains an unsupported field".into());
    }
    let mut dispatch = request.clone();
    dispatch.as_object_mut().unwrap().remove("profile");
    if dispatch.to_string().len() >= DISPATCH_LIMIT {
        return Err(format!(
            "snapshot execution request excluding profile exceeds {DISPATCH_LIMIT} bytes"
        ));
    }
    if owned_receipt(config, &submitter.name, id)?["kind"] != "snapshot" {
        return Err("dispatch requires an owned snapshot job".into());
    }
    let _workspace = stage_lock(&config.control(id), false)?;
    let registry = registry(config)?;
    let mut receipt = registry.observe(&submitter.name, id)?;
    let mode = field(request, "mode")?;
    if !receipt["mode"].is_null() {
        if receipt["mode"] != mode
            || receipt.get("provider") != request.get("provider")
            || receipt["argv"] != request["argv"]
            || receipt["outputs"] != request["outputs"]
        {
            return Err(
                "conflict: snapshot execution mode, provider, arguments, or outputs changed".into(),
            );
        }
        if receipt.get(isolation::SIBLING) != request.get(isolation::SIBLING) {
            return Err("conflict: snapshot isolation sibling changed".into());
        }
        let pinned = Route::parse(&receipt)?.pinned();
        match (receipt.get(pinned.receipt_field), request.get("profile")) {
            (None, None) => {}
            (Some(pinned), Some(Value::String(profile)))
                if pinned == true
                    && receipt["policy_sha256"] == crate::digest(profile.as_bytes())? => {}
            _ => return Err("conflict: snapshot execution profile changed".into()),
        }
        return Ok(result(&receipt));
    }
    if receipt["state"] != "staged" {
        return Err("snapshot must be staged before execution".into());
    }
    if mode == "llm" && !submitter.llm {
        return Err("the worker administrator must grant llm mode to this submitter".into());
    }
    let route = Route::parse(request)?;
    let spec = Spec::parse(request)?;
    let pinned = route.pinned();
    let profile = field(request, "profile").map_err(|_| {
        format!(
            "{} execution requires profile as a JSON string",
            pinned.label
        )
    })?;
    let digest = route.admit(profile)?;
    snapshot::verify_workspace(config, &submitter.name, id, None)?;
    let installation = Installation::load(config, route)?;
    if let Some(sibling) = request.get(isolation::SIBLING) {
        isolation::admit(config, &submitter.name, id, request)?;
        receipt[isolation::SIBLING] = sibling.clone();
    }
    let control = config.control(id);
    let profile_path = pinned.persist(&control, profile)?;
    if let Err(error) = installation.preflight(route, Some(&profile_path)) {
        fs::remove_file(&profile_path).map_err(err)?;
        sync_dir(&control)?;
        return Err(error);
    }
    receipt["mode"] = json!(mode);
    receipt["argv"] = json!(spec.argv);
    receipt["outputs"] = json!(spec.outputs);
    receipt[pinned.receipt_field] = json!(true);
    receipt["policy_sha256"] = json!(digest);
    if route.broker().is_some() {
        receipt["provider"] = json!(route.label());
    }
    receipt["launcher"] = json!(installation.launcher);
    receipt["launcher_sha256"] = json!(installation.launcher_sha256);
    accept_launch(&registry, id, receipt)
}

pub(super) fn command(config: &Config, id: &str, receipt: &Value) -> Result<Command, String> {
    let route = Route::parse(receipt)?;
    let spec = Spec::parse(receipt)?;
    let submitter = field(receipt, "submitter")?;
    snapshot::verify_workspace(config, submitter, id, None)?;
    let pinned = route.pinned();
    let profile = match receipt.get(pinned.receipt_field) {
        Some(value) if value == true => {
            Some(pinned.verify(&config.control(id), field(receipt, "policy_sha256")?)?)
        }
        None if route == Route::Claude => None,
        _ if route == Route::Standard => {
            return Err("legacy standard dispatch has no pinned submitter profile".into());
        }
        _ => {
            let (provider, _) = route.broker().expect("an LLM route");
            return Err(format!(
                "{provider} dispatch has an invalid pinned profile record"
            ));
        }
    };
    let installation = Installation::load(config, route)?;
    if receipt["launcher_sha256"] != installation.launcher_sha256
        || receipt["launcher"] != json!(installation.launcher)
        || (route == Route::Claude
            && profile.is_none()
            && receipt["policy_sha256"] != historical_claude_digest(config)?)
    {
        let label = route.label();
        return Err(format!(
            "configured {label} launcher or policy changed after dispatch"
        ));
    }
    installation.preflight(route, profile.as_deref())?;
    let mut command = Command::new(installation.launcher);
    command.arg(config.workspace(id));
    if let Some(profile) = profile {
        command.arg(profile);
    }
    command.args(spec.argv);
    Ok(command)
}
