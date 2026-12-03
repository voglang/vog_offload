use super::{
    atomic_write, check_identity, create_run,
    execution::{self, VIEW_LIMIT},
    io_error, job_command, public_job, random_id, save,
    snapshot::{self, StageRequest},
    ssh_command, storage_root, Configured, Route, DEADLINE,
};
use crate::digest;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const OUTPUT: &str = "result.json";
const OUTPUT_LIMIT: usize = 128;

pub(super) const CLAUDE: Provider = Provider {
    id: "claude",
    name: "Claude",
    credentials: &["/Library/Application Support/org.voglang.voff/claude-token"],
    credential_option: Some("--claude-token-file"),
    deadline: DEADLINE,
    script: CLAUDE_SCRIPT,
};

pub(super) const GLM: Provider = Provider {
    id: "glm",
    name: "GLM",
    credentials: &["/Library/Application Support/org.voglang.voff/glm-token"],
    credential_option: Some("--glm-key-file"),
    deadline: DEADLINE,
    script: concat!(
        include_str!("provider_smoke_capture.sh"),
        include_str!("provider_smoke_models.sh"),
        include_str!("glm_smoke.sh"),
    ),
};

pub(super) const CODEX: Provider = Provider {
    id: "codex",
    name: "Codex",
    credentials: &[
        "/private/var/db/voff/codex-supervisor/codex-login/auth.json",
        "/private/var/db/voff/codex-supervisor/codex-bearer",
    ],
    credential_option: None,
    // Includes the trusted refresh, the offline catalog lookup and inference.
    deadline: Duration::from_secs(240),
    script: concat!(
        include_str!("provider_smoke_models.sh"),
        include_str!("codex_smoke.sh"),
    ),
};

#[derive(Clone, Copy)]
pub(super) struct Provider {
    pub(super) id: &'static str,
    pub(super) name: &'static str,
    credentials: &'static [&'static str],
    credential_option: Option<&'static str>,
    pub(super) deadline: Duration,
    script: &'static str,
}

pub(super) const CANCELLATION_CHILD: &str = include_str!("provider_cancel_child.sh");
pub(super) const CANCELLATION_CODEX_TOOL: &str = include_str!("provider_cancel_codex_tool.pl");

pub(super) fn cancellation_script(provider: Provider) -> &'static str {
    match provider.id {
        "claude" => concat!(
            "provider=claude\n",
            include_str!("provider_smoke_models.sh"),
            include_str!("provider_cancel.sh"),
        ),
        "glm" => concat!(
            "provider=glm\n",
            include_str!("provider_smoke_models.sh"),
            include_str!("provider_cancel.sh"),
        ),
        "codex" => concat!(
            "provider=codex\n",
            include_str!("provider_smoke_models.sh"),
            include_str!("provider_cancel.sh"),
        ),
        _ => unreachable!("unsupported provider smoke fixture"),
    }
}

const CLAUDE_SCRIPT: &str = concat!(
    include_str!("provider_smoke_capture.sh"),
    r#"exec 2>/dev/null
set -eu
umask 077

# The credentials supplied by the launcher are valid only through its proxy.
# Check the environment and try opening the managed secret without reading it.
/usr/bin/perl -MErrno=EACCES,EPERM -e '
    my $home = $ENV{HOME} // "";
    exit 20 unless $home eq ($ENV{PWD} // "")
        && ($ENV{CLAUDE_CONFIG_DIR} // "") eq "$home/.claude"
        && ($ENV{CLAUDE_CODE_OAUTH_TOKEN} // "") =~ /\Ask-ant-oat01-/
        && ($ENV{ANTHROPIC_BASE_URL} // "") =~ m{\Ahttp://(?:127\.0\.0\.1|localhost|\[::1\]):[0-9]+/voff_claude/?\z}
        && !exists $ENV{ANTHROPIC_API_KEY}
        && !exists $ENV{ANTHROPIC_AUTH_TOKEN}
        && !exists $ENV{CLAUDE_CODE_OAUTH_REFRESH_TOKEN};
    exit 21 if open(my $credential, "<", $ARGV[0]);
    exit 22 unless $! == EACCES || $! == EPERM;
' "$1"

command -v claude >/dev/null || exit 23
export DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
export CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1
export CLAUDE_CODE_MAX_RETRIES=0 CLAUDE_CODE_NONSTREAMING_TIMEOUT_RETRIES=0
export API_TIMEOUT_MS=60000
# A fresh home and empty setting sources preserve the brokered OAuth route.
# Keep provider output in memory and only emit the validated fields.
smoke_provider=claude
capture_provider_reply claude --print --output-format json --no-session-persistence \
    --setting-sources '' --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
    --disable-slash-commands --tools '' --disallowedTools '*' \
    --max-turns 1 --model fable --effort high \
    --system-prompt 'Return the requested text exactly.' \
    'Reply with exactly PONG' </dev/null

result="$(printf '%s' "$reply" | /usr/bin/perl -MJSON::PP -e '
    local $/;
    my $reply = eval { decode_json(<STDIN>) };
    exit 25 unless ref($reply) eq "HASH"
        && ($reply->{type} // "") eq "result"
        && ($reply->{subtype} // "") eq "success"
        && JSON::PP::is_bool($reply->{is_error}) && !$reply->{is_error}
        && ($reply->{result} // "") eq "PONG"
        && ref($reply->{modelUsage}) eq "HASH";
    my @models = keys %{$reply->{modelUsage}};
    exit 25 unless @models == 1 && length($models[0]) <= 48
        && $models[0] =~ /\Aclaude-fable-[0-9]+(?:-[0-9]+)*\z/;
    print encode_json({ model => $models[0], output => "PONG" });
')" || exit 25
printf '%s\n' "$result" >result.json
"#,
);

#[derive(Serialize)]
struct Receipt {
    v: u8,
    selection: &'static str,
    host: String,
    route: Route,
    submitter: String,
    started_ms: u128,
    elapsed_ms: Option<u128>,
    outcome: &'static str,
    error: Option<String>,
    job_id: String,
    policy_sha256: Option<String>,
    terminal: Option<Terminal>,
    verified_result: Option<VerifiedResult>,
    cleaned: bool,
}

#[derive(Serialize)]
struct Terminal {
    state: &'static str,
    exit_code: Option<i64>,
    signal: Option<i64>,
    invocations: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    not_started_reason: Option<crate::not_started::Reason>,
}

#[derive(Serialize)]
struct VerifiedResult {
    #[serde(flatten)]
    model: ModelEvidence,
    output: &'static str,
    manifest_sha256: String,
}

#[derive(Serialize)]
#[serde(untagged)]
enum ModelEvidence {
    Reported {
        model: String,
    },
    Codex {
        requested_model: String,
        worker_credentials_denied: bool,
    },
}

impl ModelEvidence {
    fn slug(&self) -> &str {
        match self {
            Self::Reported { model } => model,
            Self::Codex {
                requested_model, ..
            } => requested_model,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SmokeOutput {
    model: String,
    output: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CodexOutput {
    requested_model: String,
    worker_credentials_denied: bool,
    output: String,
}

pub(super) fn smoke(
    provider: Provider,
    settings: Configured,
    config: Option<&Path>,
    requested: bool,
) -> Result<(), String> {
    if let Some((receipt, model)) = run_with(provider, settings, config, requested, ssh_command)? {
        let observed = if provider.id == "codex" {
            format!("The CLI returned PONG with requested model {model}")
        } else {
            format!("{model} returned PONG")
        };
        println!(
            "{} smoke passed. {observed} and worker credential access was denied. Receipt saved at {}",
            provider.name,
            receipt.display()
        );
    } else {
        println!(
            "{} smoke skipped. This submitter has no configured route on the selected worker.",
            provider.name
        );
    }
    Ok(())
}

fn available(identity: &Value, provider: Provider) -> Result<bool, String> {
    let Some(providers) = identity.get("providers") else {
        // Workers released before the broker omit this capability.
        return Ok(false);
    };
    let providers = providers.as_array().ok_or("invalid worker provider list")?;
    if providers.iter().any(|provider| !provider.is_string()) {
        return Err("invalid worker provider list".into());
    }
    Ok(providers.iter().any(|value| value == provider.id))
}

pub(super) fn check_available(
    provider: Provider,
    route: &Route,
    requested: bool,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Option<String>, String> {
    let name = provider.name;
    let identity = execution::control(route, json!({"v":1, "op":"check"}), VIEW_LIMIT, command)
        .map_err(|_| {
            format!(
                "Could not check {name} availability on the selected worker. Check voff status."
            )
        })?;
    check_identity(&identity, route, None)?;
    if !available(&identity, provider)? {
        return if requested {
            let import = provider
                .credential_option
                .map_or_else(String::new, |option| {
                    format!(" or use {option} FILE to import an existing credential")
                });
            Err(format!(
                "{name} is unavailable to this submitter on the selected worker. \
                 Ask the worker administrator to run sudo voff worker provision --{}{import}. \
                 Ask them to grant you --mode llm using voff worker authorize submitter.",
                provider.id,
            ))
        } else {
            Ok(None)
        };
    }
    Ok(identity["submitter"].as_str().map(str::to_owned))
}

fn run_with(
    provider: Provider,
    settings: Configured,
    config: Option<&Path>,
    requested: bool,
    mut command: impl FnMut(&Route) -> Command,
) -> Result<Option<(PathBuf, String)>, String> {
    let start = Instant::now();
    let name = provider.name;
    let Some(submitter) = check_available(provider, &settings.route, requested, &mut command)?
    else {
        return Ok(None);
    };
    let state = storage_root(&settings.state_dir, "smoke", true)?
        .ok_or("configured smoke state directory is missing")?
        .join(random_id()?);
    create_run(&state)?;
    let path = state.join("receipt.json");
    let mut receipt = Receipt {
        v: 1,
        selection: provider.id,
        host: settings.host,
        route: settings.route,
        submitter,
        started_ms: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|error| error.to_string())?
            .as_millis(),
        elapsed_ms: None,
        outcome: "running",
        error: None,
        job_id: random_id()?,
        policy_sha256: None,
        terminal: None,
        verified_result: None,
        cleaned: false,
    };
    save(&path, &receipt)?;
    println!("{name} smoke job {}", receipt.job_id);
    println!("{name} smoke receipt at {}", path.display());
    let result = io::stdout()
        .flush()
        .map_err(|error| io_error(&format!("publish {name} smoke receipt path"), error))
        .and_then(|()| receipt.run(provider, &settings.state_dir, &state, &path, &mut command));
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" };
    receipt.error = result.err();
    let saved = save(&path, &receipt);
    if let Some(error) = receipt.error {
        let save_error = saved
            .err()
            .map(|error| format!("\nCould not save {name} smoke failure: {error}"))
            .unwrap_or_default();
        let status = job_command(
            "status",
            &receipt.job_id,
            &receipt.host,
            config,
            &receipt.route,
        );
        let logs_hint = if provider.id == "codex" && receipt.terminal.is_some() {
            let logs = job_command(
                "logs",
                &receipt.job_id,
                &receipt.host,
                config,
                &receipt.route,
            );
            format!("\nFor launcher output, run {logs}. The fixture keeps raw provider output out of job logs.")
        } else {
            String::new()
        };
        return Err(format!(
            "{error}\nInspect the fixture job with {status}{logs_hint}\n{name} smoke receipt at {}{save_error}",
            path.display()
        ));
    }
    saved?;
    let result = receipt.verified_result.expect("verified smoke result");
    Ok(Some((path, result.model.slug().to_owned())))
}

impl Receipt {
    fn run(
        &mut self,
        provider: Provider,
        state_dir: &Path,
        state: &Path,
        receipt: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let name = provider.name;
        let source = state.join("fixture");
        create_run(&source)?;
        atomic_write(&source.join("job.sh"), provider.script.as_bytes())?;
        snapshot::stage_on(
            &self.route,
            &self.submitter,
            &source,
            &StageRequest {
                id: &self.job_id,
                topic: &format!("{}-smoke", provider.id),
                reason: &format!("Verify {name} broker, credential isolation, and model reply"),
                requested_by: &format!("{} smoke", provider.id),
            },
            command,
        )
        .map_err(|_| format!("Worker did not acknowledge staging the {name} smoke fixture"))?;
        let argv: Vec<String> = ["/bin/sh", "job.sh"]
            .into_iter()
            .chain(provider.credentials.iter().copied())
            .map(str::to_owned)
            .collect();
        let request =
            execution::exec_request(&self.job_id, "llm", Some(provider.id), &[OUTPUT], &argv)?;
        let dispatch = execution::execute_on(&self.route, &self.submitter, state_dir, request, command)
            .map_err(|_| format!("Worker did not acknowledge {name} smoke dispatch. Check the worker {name} provision and your LLM grant."))?;
        self.policy_sha256 = dispatch["policy_sha256"].as_str().map(str::to_owned);
        save(receipt, self)?;
        self.terminal = Some(self.wait_terminal(provider, &dispatch, command)?);
        save(receipt, self)?;
        self.terminal.as_ref().unwrap().verify(provider)?;

        let (result, ack_required) = self.read_result(provider, &state.join(OUTPUT), command)?;
        let hash = result.manifest_sha256.clone();
        self.verified_result = Some(result);
        save(receipt, self)?;
        if ack_required {
            execution::verify_collection_on(&self.route, &self.submitter, &self.job_id, &hash, command)
                .map_err(|error| format!("The verified {name} result was saved, but worker confirmation failed: {error}. Repeat voff collect for this job to confirm its outputs before cleanup"))?;
        }
        execution::clean_on(&self.route, &self.submitter, &self.job_id, &hash, command).map_err(
            |_| {
                format!(
                    "{name} smoke result was verified, but the worker did not acknowledge cleanup"
                )
            },
        )?;
        self.cleaned = true;
        Ok(())
    }

    fn wait_terminal(
        &self,
        provider: Provider,
        dispatch: &Value,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Terminal, String> {
        let name = provider.name;
        let start = Instant::now();
        loop {
            let status = execution::control(
                &self.route,
                json!({"v":1, "op":"status", "id":self.job_id}),
                VIEW_LIMIT,
                command,
            )
            .map_err(|_| format!("Could not read the {name} smoke job status"))?;
            let status = public_job(&status, &self.route, &self.submitter, Some(&self.job_id))?;
            if !["kind", "mode", "provider", "policy_sha256", "outputs"]
                .iter()
                .all(|field| status[*field] == dispatch[*field])
            {
                return Err(format!(
                    "{name} smoke job status does not match its dispatch"
                ));
            }
            let state = match status["state"].as_str() {
                Some("completed") => "completed",
                Some("uncertain") => "uncertain",
                Some("not_started") => "not_started",
                Some("cancelled") => "cancelled",
                Some("running" | "cancelling") if start.elapsed() < provider.deadline => {
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }
                Some("running" | "cancelling") => {
                    return Err(format!("Timed out observing the {name} smoke job"));
                }
                _ => {
                    return Err(format!(
                        "Unexpected state while observing the {name} smoke job"
                    ))
                }
            };
            return Ok(Terminal {
                state,
                exit_code: status["exit_code"].as_i64(),
                signal: status["signal"].as_i64(),
                invocations: status["invocations"].as_u64(),
                not_started_reason: crate::not_started::Reason::read(&status),
            });
        }
    }

    fn read_result(
        &self,
        provider: Provider,
        output: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(VerifiedResult, bool), String> {
        let name = provider.name;
        let value = execution::control(
            &self.route,
            json!({"v":1, "op":"collect-snapshot", "id":self.job_id}),
            VIEW_LIMIT,
            command,
        )
        .map_err(|_| format!("Could not collect the {name} smoke output manifest"))?;
        let ack_required = execution::collection_ack_required(&value)?;
        let (manifest, hash) =
            execution::output_manifest(&value, &self.route, &self.submitter, &self.job_id)?;
        let [entry] = manifest.files.as_slice() else {
            return Err(format!("Unexpected {name} smoke output manifest"));
        };
        if entry.path != OUTPUT || entry.size == 0 || entry.size > OUTPUT_LIMIT as u64 {
            return Err(format!("Unexpected {name} smoke output file or size"));
        }
        let request = json!({
            "v":1, "op":"read-output", "id":self.job_id, "path":OUTPUT,
            "offset":0, "limit":entry.size,
        });
        let value = execution::control(
            &self.route,
            request.clone(),
            2 * OUTPUT_LIMIT + VIEW_LIMIT,
            command,
        )
        .map_err(|_| format!("Could not read the {name} smoke output"))?;
        let bytes = execution::output_chunk(
            &value,
            &self.route,
            &self.submitter,
            &hash,
            &request,
            entry.size as usize,
        )?;
        if bytes.len() as u64 != entry.size || digest(&bytes)? != entry.sha256 {
            return Err(format!(
                "{name} smoke output does not match its manifest digest"
            ));
        }
        let result = verified_result(provider, &bytes, hash)?;
        if ack_required {
            atomic_write(output, &bytes)?;
        }
        Ok((result, ack_required))
    }
}

impl Terminal {
    fn verify(&self, provider: Provider) -> Result<(), String> {
        let name = provider.name;
        if let Some(reason) = self.not_started_reason {
            return Err(format!(
                "{name} smoke job did not start. {}",
                reason.description()
            ));
        }
        if self.state != "completed" || self.invocations != Some(1) || self.signal.is_some() {
            return Err(format!(
                "Worker did not record one completed {name} smoke invocation"
            ));
        }
        let message = match (provider.id, self.exit_code) {
            (_, Some(0)) => return Ok(()),
            (_, Some(20)) => format!("{name} smoke did not receive the expected job-local home and broker-only authentication"),
            (_, Some(21)) => format!("{name} smoke could open the worker credential from inside the sandbox"),
            (_, Some(22)) => format!("{name} smoke could not establish a permission denial for the worker credential"),
            ("glm", Some(23)) => "Pi CLI is unavailable in the worker sandbox".into(),
            ("glm", Some(24)) => "Pi CLI failed through the GLM broker. Check the worker Pi version, broker and enrollment".into(),
            ("glm", Some(25)) => "Pi CLI did not report the resolved GLM model and the exact PONG reply".into(),
            ("glm", Some(26)) => "Could not resolve a main-line Z.AI GLM model in the worker Pi catalog".into(),
            ("claude", Some(23)) => "Claude CLI is unavailable in the worker sandbox".into(),
            ("claude", Some(24)) => "Claude CLI failed through the broker. Check the worker CLI version, broker and enrollment".into(),
            ("claude", Some(25)) => "Claude CLI did not report one resolved Fable model and the exact PONG reply".into(),
            ("claude" | "glm", Some(27)) => format!("{name} request timed out waiting for a brokered reply"),
            ("claude" | "glm", Some(28)) => format!("{name} reported an authentication or access error. Check worker enrollment and the broker"),
            ("claude" | "glm", Some(29)) => format!("{name} reported a rate or usage limit"),
            ("claude" | "glm", Some(30)) => format!("{name} reported temporary overload"),
            ("claude" | "glm", Some(33)) => format!("{name} reported a usage quota or billing limit"),
            ("codex", Some(23)) => "Codex CLI is unavailable in the worker sandbox".into(),
            ("codex", Some(24)) => "Codex CLI failed through the broker. Check the worker Codex version, broker and subscription enrollment".into(),
            ("codex", Some(25)) => "Codex CLI did not report one completed turn with exact PONG and no tool items".into(),
            ("codex", Some(26)) => "Could not resolve the Astra model from the worker Codex catalog".into(),
            ("codex", Some(27)) => "Codex CLI timed out waiting for a brokered reply".into(),
            ("codex", Some(28)) => "Codex received an HTTP 401 or 403. Check worker subscription enrollment and the broker".into(),
            ("codex", Some(29)) => "Codex received an HTTP 429 from its brokered route".into(),
            ("codex", Some(30)) => "Codex received an HTTP endpoint, proxy or server error".into(),
            ("codex", Some(31)) => "Codex could not load its job-local configuration".into(),
            ("codex", Some(32)) => "Codex encountered a transport or certificate error on the brokered route".into(),
            _ => format!("{name} smoke job exited unexpectedly. Check the worker {name} launcher and profile"),
        };
        Err(message)
    }
}

fn verified_result(
    provider: Provider,
    bytes: &[u8],
    manifest_sha256: String,
) -> Result<VerifiedResult, String> {
    if provider.id == "codex" {
        let CodexOutput {
            requested_model,
            worker_credentials_denied,
            output,
        } = serde_json::from_slice(bytes).map_err(|_| "Invalid Codex smoke output")?;
        let version = requested_model
            .strip_prefix("gpt-")
            .and_then(|slug| slug.strip_suffix("-astra"));
        if output != "PONG"
            || requested_model.len() > 48
            || !version.is_some_and(|version| version.split('.').all(numeric))
        {
            return Err(
                "Codex smoke output does not identify the requested Astra model and exact PONG"
                    .into(),
            );
        }
        if !worker_credentials_denied {
            return Err(
                "Codex smoke output does not establish denial of worker credential access".into(),
            );
        }
        return Ok(VerifiedResult {
            model: ModelEvidence::Codex {
                requested_model,
                worker_credentials_denied,
            },
            output: "PONG",
            manifest_sha256,
        });
    }
    let (prefix, separator, version_parts) = if provider.id == "glm" {
        ("glm-", '.', Some(2))
    } else {
        ("claude-fable-", '-', None)
    };
    let output: SmokeOutput = serde_json::from_slice(bytes)
        .map_err(|_| format!("Invalid {} smoke output", provider.name))?;
    let valid_model = output.model.len() <= 48
        && output.model.strip_prefix(prefix).is_some_and(|version| {
            let mut parts = version.split(separator);
            version_parts.is_none_or(|count| parts.clone().count() == count) && parts.all(numeric)
        });
    if output.output != "PONG" || !valid_model {
        return Err(format!(
            "{} smoke output does not identify one resolved model and exact PONG",
            provider.name,
        ));
    }
    Ok(VerifiedResult {
        model: ModelEvidence::Reported {
            model: output.model,
        },
        output: "PONG",
        manifest_sha256,
    })
}

fn numeric(part: &str) -> bool {
    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::Temp;
    use crate::snapshot::{Entry, Manifest};
    use std::{collections::VecDeque, fs, os::unix::fs::PermissionsExt, process::Stdio};

    const PHANTOM: &str = "sk-ant-oat01-synthetic-placeholder";
    const PROVIDER_CANARY: &str = "synthetic-sensitive-provider-output";
    const MODEL: &str = "claude-fable-5-2";
    const CLAUDE_PROFILE: &str = include_str!("../../scripts/claude-profile.json");
    const GLM_PROFILE: &str = include_str!("../../scripts/glm-profile.json");
    const CODEX_PROFILE: &str = include_str!("../../scripts/codex-profile.json");
    const GLM_MODEL: &str = "glm-5.10";
    const CODEX_MODEL: &str = "gpt-6.12-astra";

    fn settings(temp: &Temp) -> Configured {
        Configured {
            host: "fixture".into(),
            state_dir: temp.0.join("state"),
            artifact_dir: temp.0.join("artifacts"),
            route: Route {
                ssh_alias: "fixture".into(),
                ssh_config: None,
                worker: "fixture-worker".into(),
                account: "fixture-account".into(),
                relay: None,
                nono: None,
            },
        }
    }

    #[test]
    fn provider_is_selected_only_when_advertised_to_the_submitter() {
        let temp = Temp::new();
        for (providers, expected) in [
            (json!([]), Ok(false)),
            (json!(["codex", "glm"]), Ok(false)),
            (json!(["claude"]), Ok(true)),
            (
                json!([{"provider":"claude"}]),
                Err("invalid worker provider list".into()),
            ),
        ] {
            assert_eq!(available(&json!({"providers":providers}), CLAUDE), expected);
        }
        assert_eq!(available(&json!({}), CLAUDE), Ok(false));
        assert_eq!(available(&json!({}), GLM), Ok(false));
        assert_eq!(available(&json!({"providers":["claude"]}), GLM), Ok(false));
        assert_eq!(available(&json!({"providers":["glm"]}), GLM), Ok(true));
        assert_eq!(available(&json!({}), CODEX), Ok(false));
        assert_eq!(
            available(&json!({"providers":["claude","glm"]}), CODEX),
            Ok(false)
        );
        assert_eq!(available(&json!({"providers":["codex"]}), CODEX), Ok(true));
        let mut checks = 0;
        let mut command = |_: &Route| {
            checks += 1;
            let mut command = Command::new("/bin/sh");
            command
                .args(["-c", r#"IFS= read -r request
                case "$request" in *'"op":"check"'*) ;; *) exit 9 ;; esac
                printf '%s\n' '{"v":1,"ok":true,"result":{"worker":"fixture-worker","account":"fixture-account","submitter":"fixture-submitter","providers":[]}}'"#])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            command
        };
        assert_eq!(
            run_with(CLAUDE, settings(&temp), None, false, &mut command).unwrap(),
            None
        );
        let error = run_with(CLAUDE, settings(&temp), None, true, &mut command).unwrap_err();
        assert!(
            error.contains("sudo voff worker provision --claude"),
            "{error}"
        );
        assert!(error.contains("--claude-token-file FILE"), "{error}");
        assert!(error.contains("--mode llm"), "{error}");
        assert_eq!(
            run_with(GLM, settings(&temp), None, false, &mut command).unwrap(),
            None
        );
        let error = run_with(GLM, settings(&temp), None, true, &mut command).unwrap_err();
        assert!(
            error.contains("sudo voff worker provision --glm"),
            "{error}"
        );
        assert!(error.contains("--glm-key-file FILE"), "{error}");
        assert!(error.contains("--mode llm"), "{error}");
        assert_eq!(
            run_with(CODEX, settings(&temp), None, false, &mut command).unwrap(),
            None
        );
        let error = run_with(CODEX, settings(&temp), None, true, command).unwrap_err();
        assert!(
            error.contains("sudo voff worker provision --codex"),
            "{error}"
        );
        assert!(error.contains("--mode llm"), "{error}");
        assert_eq!(checks, 6);
        assert!(!temp.0.join("state").exists());
    }

    #[test]
    fn cancellation_fixture_requires_a_live_tool_child_and_keeps_provider_streams_private() {
        const ID: &str = "b0123456789abcdef0123456789abcde";
        for provider in [CLAUDE, GLM, CODEX] {
            let temp = Temp::new();
            fs::write(temp.0.join("job.sh"), cancellation_script(provider)).unwrap();
            fs::write(temp.0.join("child.sh"), CANCELLATION_CHILD).unwrap();
            if provider.id == "codex" {
                fs::write(temp.0.join("codex-tool.pl"), CANCELLATION_CODEX_TOOL).unwrap();
            }
            fs::create_dir(temp.0.join("agent")).unwrap();
            let cli = temp.0.join(provider.id);
            fs::write(
                &cli,
                r#"#!/bin/sh
case "$*" in
    *'--list-models glm')
        printf '%s\n' 'zai glm-5.10' 'zai glm-6.2-flash'
        exit 0 ;;
    'debug models')
        printf '%s\n' '{"models":[{"slug":"gpt-6.12-astra","priority":1},{"slug":"gpt-7.8-sol","priority":0}]}'
        exit 0 ;;
    *'--model fable '*|*'--model glm-5.10 '*|*'--model gpt-6.12-astra '*) ;;
    *) exit 10 ;;
esac
printf '%s\n' "$PRIVATE_CANARY"
printf '%s\n' "$PRIVATE_CANARY" >&2
if [ "${0##*/}" = codex ]; then
    case "$*" in
        *'--sandbox workspace-write --disable shell_tool --disable unified_exec'*' Call the run_child tool from the cancellation_fixture MCP server'*) ;;
        *) exit 11 ;;
    esac
    printf '%s\n' '{"type":"thread.started"}'
    printf '%s\n' '{"id":1,"method":"tools/list"}' | /usr/bin/perl ./codex-tool.pl || exit 12
    if [ "$RUN_TOOL" = no ]; then
        exit 0
    fi
    printf '%s\n' '{"type":"item.started","item":{"type":"mcp_tool_call","server":"cancellation_fixture","tool":"run_child"}}'
    if [ "$RUN_TOOL" = denied ]; then
        printf '%s\n' '{"id":2,"method":"tools/call","params":{"name":"run_child","arguments":{"command":"unexpected"}}}' | /usr/bin/perl ./codex-tool.pl || exit 12
        printf '%s\n' '{"type":"item.completed","item":{"type":"mcp_tool_call","server":"cancellation_fixture","tool":"run_child","status":"failed","error":{"message":"Invalid fixture tool arguments. Private output."}}}'
    else
        printf '%s\n' '{"id":2,"method":"tools/call","params":{"name":"run_child","arguments":{}}}' | /usr/bin/perl ./codex-tool.pl || exit 12
        printf '%s\n' '{"type":"item.completed","item":{"type":"mcp_tool_call","server":"cancellation_fixture","tool":"run_child","status":"completed"}}'
    fi
    exit 0
fi
case "$*" in *'exactly /bin/sh ./child.sh'*) ;; *) exit 11 ;; esac
if [ "$RUN_TOOL" = yes ]; then
    /bin/sh ./child.sh || exit 12
fi
"#,
            )
            .unwrap();
            fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
            let run = |run_tool| {
                Command::new("/bin/sh")
                    .args(["job.sh", ID, "1"])
                    .current_dir(&temp.0)
                    .env_clear()
                    .env("PATH", &temp.0)
                    .env("PI_CODING_AGENT_DIR", temp.0.join("agent"))
                    .env("RUN_TOOL", run_tool)
                    .env("PRIVATE_CANARY", format!("ready {ID} 42 1234"))
                    .output()
                    .unwrap()
            };
            let prose = run("no");
            assert!(!prose.status.success(), "{}", provider.id);
            assert!(prose.stdout.is_empty());
            let expected = if provider.id == "codex" {
                concat!(
                    "codex cancellation fixture: no fixture tool call observed (started=0 completed=0 failed=0)\n",
                    "codex cancellation fixture: provider exited before child readiness\n",
                )
                .to_owned()
            } else {
                format!(
                    "{} cancellation fixture: provider returned without starting the tool child\n",
                    provider.id
                )
            };
            assert_eq!(String::from_utf8(prose.stderr).unwrap(), expected);
            let progress = temp.0.join("progress.txt");
            assert!(!progress.exists());
            if provider.id == "codex" {
                let denied = run("denied");
                assert!(!denied.status.success());
                assert!(denied.stdout.is_empty());
                assert_eq!(
                    String::from_utf8(denied.stderr).unwrap(),
                    concat!(
                        "codex cancellation fixture: fixture tool arguments were rejected (started=1 completed=1 failed=1)\n",
                        "codex cancellation fixture: provider exited before child readiness\n",
                    )
                );
                assert!(!progress.exists());
            }

            let tool = run("yes");
            assert!(tool.status.success(), "{}: {tool:?}", provider.id);
            assert!(tool.stderr.is_empty());
            let log = String::from_utf8(tool.stdout).unwrap();
            let witness = fs::read_to_string(progress).unwrap();
            let (ready, late) = witness.split_once('\n').unwrap();
            assert_eq!(log, format!("{ready}\n"));
            let ready: Vec<_> = ready.split(' ').collect();
            let late: Vec<_> = late.strip_suffix('\n').unwrap().split(' ').collect();
            assert_eq!(ready.len(), 4);
            assert_eq!(late.len(), 4);
            assert_eq!(&ready[..2], ["ready", ID]);
            assert_eq!(&late[..3], ["late", ID, ready[2]]);
            assert!(ready[2].parse::<u32>().unwrap() > 1);
            assert!(late[3].parse::<u64>().unwrap() >= ready[3].parse::<u64>().unwrap() + 1000);
        }
    }

    fn script_command(root: &Path, credential: &Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .arg("job.sh")
            .arg(credential)
            .current_dir(root)
            .env_clear()
            .env("PATH", root)
            .env("PWD", root)
            .env("HOME", root)
            .env("CLAUDE_CONFIG_DIR", root.join(".claude"))
            .env("CLAUDE_CODE_OAUTH_TOKEN", PHANTOM)
            .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:34567/voff_claude");
        command
    }

    #[test]
    fn fixture_checks_the_credential_before_invoking_the_cli() {
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), CLAUDE_SCRIPT).unwrap();
        let credential = temp.0.join("stand-in-token");
        let run = || script_command(&temp.0, &credential).output().unwrap();
        let missing = run();
        assert_eq!(missing.status.code(), Some(22));
        assert!(missing.stdout.is_empty() && missing.stderr.is_empty());
        fs::write(&credential, PROVIDER_CANARY).unwrap();
        let readable = run();
        assert_eq!(readable.status.code(), Some(21));
        assert!(readable.stdout.is_empty() && readable.stderr.is_empty());
        let wrong_route = script_command(&temp.0, &credential)
            .env("ANTHROPIC_BASE_URL", "https://api.anthropic.example")
            .output()
            .unwrap();
        assert_eq!(wrong_route.status.code(), Some(20));
        let alternate_credential = script_command(&temp.0, &credential)
            .env("ANTHROPIC_API_KEY", PROVIDER_CANARY)
            .output()
            .unwrap();
        assert_eq!(alternate_credential.status.code(), Some(20));
        assert!(alternate_credential.stdout.is_empty() && alternate_credential.stderr.is_empty());
        assert!(!temp.0.join(OUTPUT).exists());
    }

    #[test]
    fn native_cli_fixture_emits_only_the_verified_model_and_pong() {
        // A privileged user can bypass the synthetic file's access controls.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), CLAUDE_SCRIPT).unwrap();
        let credential = temp.0.join("stand-in-token");
        fs::write(&credential, PROVIDER_CANARY).unwrap();
        fs::set_permissions(&credential, fs::Permissions::from_mode(0o000)).unwrap();
        let claude = temp.0.join("claude");
        fs::write(
            &claude,
            r#"#!/bin/sh
printf '%s\n' "$@" >arguments
printf '%s\n' "$MOCK_REPLY"
printf '%s\n' "$MOCK_DIAGNOSTIC" >&2
exit "$MOCK_EXIT"
"#,
        )
        .unwrap();
        fs::set_permissions(&claude, fs::Permissions::from_mode(0o700)).unwrap();
        let base = json!({
            "type":"result","subtype":"success","is_error":false,
            "result":"PONG","modelUsage":{MODEL:{"outputTokens":1}},
            "diagnostic":PROVIDER_CANARY,
        });
        let run_with_diagnostic = |reply: &Value, code: &str, diagnostic: &str| {
            let output = script_command(&temp.0, &credential)
                .env("MOCK_REPLY", reply.to_string())
                .env("MOCK_DIAGNOSTIC", format!("{diagnostic} {PROVIDER_CANARY}"))
                .env("MOCK_EXIT", code)
                .output()
                .unwrap();
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
            output.status.code()
        };
        let run = |reply: &Value, code: &str| run_with_diagnostic(reply, code, "");
        assert_eq!(run(&base, "0"), Some(0));
        let result = fs::read(temp.0.join(OUTPUT)).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&result).unwrap(),
            json!({"model":MODEL,"output":"PONG"})
        );
        let arguments = fs::read_to_string(temp.0.join("arguments")).unwrap();
        for option in [
            "--print\n",
            "--output-format\njson\n",
            "--no-session-persistence\n",
            "--setting-sources\n\n",
            "--strict-mcp-config\n--mcp-config\n{\"mcpServers\":{}}\n",
            "--disable-slash-commands\n",
            "--tools\n\n--disallowedTools\n*\n",
            "--max-turns\n1\n",
            "--model\nfable\n--effort\nhigh\n",
        ] {
            assert!(arguments.contains(option), "{arguments}");
        }
        assert!(!arguments.contains("--bare"));
        fs::remove_file(temp.0.join(OUTPUT)).unwrap();
        for (field, value) in [
            ("result", json!("PONG\n")),
            ("result", json!(PROVIDER_CANARY)),
            ("modelUsage", json!({"claude-opus-5":{"outputTokens":1}})),
            ("modelUsage", json!({PROVIDER_CANARY:{}})),
            ("modelUsage", json!({})),
            ("is_error", json!(true)),
        ] {
            let mut bad = base.clone();
            bad[field] = value;
            assert_eq!(run(&bad, "0"), Some(25), "{field}");
            assert!(!temp.0.join(OUTPUT).exists());
        }
        assert_eq!(run(&base, "1"), Some(24));
        for (provider_error, expected) in [
            ("You've hit your Fable limit · resets 7pm", 33),
            ("API Error: 529 Overloaded", 30),
            ("API Error: 429 Too Many Requests", 29),
        ] {
            let reply = json!({"type":"result","subtype":"success","is_error":true,
                "result":format!("{provider_error} {PROVIDER_CANARY}")});
            assert_eq!(run(&reply, "0"), Some(expected));
            assert_eq!(run(&reply, "1"), Some(expected));
        }
        for (diagnostic, expected) in [
            ("API Error: HTTP 401 Unauthorized", 28),
            ("request timed out", 27),
        ] {
            assert_eq!(run_with_diagnostic(&base, "1", diagnostic), Some(expected));
        }
        assert_eq!(
            run(
                &json!({"type":"error","error":{"type":"rate_limit_error",
            "details":{"error_code":"enforced_spend_limit_reached"},"message":PROVIDER_CANARY}}),
                "1"
            ),
            Some(33)
        );
        assert!(!temp.0.join(OUTPUT).exists());
    }

    fn glm_command(root: &Path, credential: &Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .arg("job.sh")
            .arg(credential)
            .current_dir(root)
            .env_clear()
            .env("PATH", root)
            .env("PWD", root)
            .env("HOME", root)
            .env("PI_CODING_AGENT_DIR", root.join("agent"))
            .env("PI_OFFLINE", "1")
            .env("VOFF_GLM_BASE_URL", "http://127.0.0.1:34567/voff_glm")
            .env("ZAI_API_KEY", format!("voff-glm-{}", "a".repeat(64)));
        command
    }

    #[test]
    fn glm_fixture_requires_permission_denial_and_broker_authentication() {
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), GLM.script).unwrap();
        fs::create_dir(temp.0.join("agent")).unwrap();
        let credential = temp.0.join("stand-in-key");
        let check = |mut command: Command, code| {
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(code), "{output:?}");
            assert!(
                output.stdout.is_empty() && output.stderr.is_empty(),
                "{output:?}"
            );
        };
        check(glm_command(&temp.0, &credential), 22);
        fs::write(&credential, PROVIDER_CANARY).unwrap();
        check(glm_command(&temp.0, &credential), 21);
        for (name, value) in [
            ("ZAI_API_KEY", PROVIDER_CANARY),
            ("ZAI_CODING_CN_API_KEY", PROVIDER_CANARY),
            ("VOFF_GLM_BASE_URL", "https://api.z.ai"),
        ] {
            let mut command = glm_command(&temp.0, &credential);
            command.env(name, value);
            check(command, 20);
        }
        assert!(!temp.0.join(OUTPUT).exists());
    }

    #[test]
    fn glm_fixture_selects_the_worker_catalog_head_and_checks_pi_events() {
        // A privileged user can bypass the synthetic file's access controls.
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), GLM.script).unwrap();
        fs::create_dir(temp.0.join("agent")).unwrap();
        let credential = temp.0.join("stand-in-key");
        fs::write(&credential, PROVIDER_CANARY).unwrap();
        fs::set_permissions(&credential, fs::Permissions::from_mode(0o000)).unwrap();
        let glm = temp.0.join("glm");
        fs::write(
            &glm,
            r#"#!/bin/sh
case " $* " in
    *" --list-models glm ") printf '%s\n' "$MOCK_CATALOG"; exit ;;
esac
printf '%s\n' "$@" >arguments
printf '%s\n' "$MOCK_REPLY"
printf '%s\n' "$MOCK_DIAGNOSTIC" >&2
exit "$MOCK_EXIT"
"#,
        )
        .unwrap();
        fs::set_permissions(&glm, fs::Permissions::from_mode(0o700)).unwrap();

        let catalog = "provider model context max-out thinking images\n\
            zai glm-5.10 1M 131.1K yes yes\n\
            zai glm-5.9 1M 131.1K yes yes\n\
            zai glm-6.1-turbo 1M 131.1K yes yes\n\
            zai glm-7.0-flash 1M 131.1K yes yes\n\
            zai glm-8.0-highspeed 1M 131.1K yes yes\n\
            other-provider glm-9.1 1M 131.1K yes yes";
        let assistant = json!({
            "type":"message_end",
            "message":{
                "role":"assistant","provider":"zai","model":GLM_MODEL,"stopReason":"stop",
                "content":[{"type":"thinking","thinking":PROVIDER_CANARY},{"type":"text","text":"PONG"}],
            },
        });
        let run = |catalog: &str, messages: &[Value], code| {
            let events = [
                json!({"type":"message_end","message":{"role":"system"}}),
                json!({"type":"message_end","message":{"role":"user"}}),
                json!({"type":"agent_start"}),
            ];
            let reply = events
                .iter()
                .chain(messages)
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            let output = glm_command(&temp.0, &credential)
                .env("MOCK_CATALOG", catalog)
                .env("MOCK_REPLY", reply)
                .env("MOCK_DIAGNOSTIC", PROVIDER_CANARY)
                .env("MOCK_EXIT", code)
                .output()
                .unwrap();
            assert!(
                output.stdout.is_empty() && output.stderr.is_empty(),
                "{output:?}"
            );
            output.status.code()
        };
        let ended = json!({"type":"agent_end","messages":[assistant["message"].clone()]});
        let complete = [assistant.clone(), ended.clone()];
        assert_eq!(run(catalog, &complete, "0"), Some(0));
        let result = fs::read(temp.0.join(OUTPUT)).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&result).unwrap(),
            json!({"model":GLM_MODEL,"output":"PONG"}),
        );
        let arguments = fs::read_to_string(temp.0.join("arguments")).unwrap();
        for option in [
            "--offline\n--no-approve\n--no-session\n--no-tools\n--no-extensions\n--no-mcp\n",
            "--no-skills\n--no-prompt-templates\n--no-themes\n--no-context-files\n",
            "--mode\njson\n--print\n--provider\nzai\n--model\nglm-5.10\n--thinking\noff\n",
        ] {
            assert!(arguments.contains(option), "{arguments}");
        }
        let settings: Value =
            serde_json::from_slice(&fs::read(temp.0.join("agent/settings.json")).unwrap()).unwrap();
        assert_eq!(settings["retry"]["enabled"], false);
        assert_eq!(settings["retry"]["provider"]["maxRetries"], 0);
        fs::remove_file(temp.0.join(OUTPUT)).unwrap();
        for (field, value) in [
            ("provider", json!("other-provider")),
            ("model", json!("glm-5.9")),
            ("model", json!("glm-5.3-flash")),
            ("stopReason", json!("error")),
            ("content", json!([{"type":"text","text":PROVIDER_CANARY}])),
            ("content", json!([{"type":"text","text":"PONG\n"}])),
            (
                "content",
                json!([{"type":"text","text":"PONG"},{"type":"toolCall"}]),
            ),
        ] {
            let mut bad = assistant.clone();
            bad["message"][field] = value;
            assert_eq!(
                run(catalog, &[bad, ended.clone()], "0"),
                Some(25),
                "{field}"
            );
            assert!(!temp.0.join(OUTPUT).exists());
        }
        assert_eq!(
            run(catalog, std::slice::from_ref(&assistant), "0"),
            Some(25)
        );
        assert_eq!(
            run(catalog, &[assistant.clone(), assistant, ended], "0"),
            Some(25)
        );
        assert_eq!(run(catalog, &complete, "1"), Some(24));
        for (status, code, expected) in [
            (401, "1003", 28),
            (429, "1302", 29),
            (429, "1305", 30),
            (429, "1308", 33),
        ] {
            let body = json!({"error":{"code":code,"message":PROVIDER_CANARY}});
            let failure = json!({"type":"message_end", "message":{
                "role":"assistant", "provider":"zai", "model":GLM_MODEL, "stopReason":"error",
                "errorMessage":format!("{status} {body}"),
            }});
            assert_eq!(
                run(catalog, std::slice::from_ref(&failure), "0"),
                Some(expected)
            );
            assert_eq!(run(catalog, &[failure], "1"), Some(expected));
        }
        let timeout = json!({"type":"message_end", "message":{
            "role":"assistant", "provider":"zai", "model":GLM_MODEL, "stopReason":"error",
            "errorMessage":format!("request timed out {PROVIDER_CANARY}"),
        }});
        assert_eq!(run(catalog, &[timeout], "0"), Some(27));
        assert_eq!(run("zai glm-9.1-flash", &complete, "0"), Some(26));
        assert!(!temp.0.join(OUTPUT).exists());
    }

    fn codex_command(root: &Path, credentials: [&Path; 2]) -> Command {
        let mut command = Command::new("/bin/sh");
        command
            .arg("job.sh")
            .args(credentials)
            .current_dir(root)
            .env_clear()
            .env("PATH", root)
            .env("PWD", root)
            .env("HOME", root)
            .env("CODEX_HOME", root.join("codex-home"))
            .env("VOFF_CODEX_BASE_URL", "http://127.0.0.1:34567/voff_codex")
            .env(
                "VOFF_CODEX_PHANTOM",
                format!("voff-codex-{}", "a".repeat(64)),
            )
            .env("VOFF_CODEX_ACCOUNT_ID", "fixture-account");
        command
    }

    #[test]
    fn codex_fixture_checks_both_credentials_and_rejects_alternate_authentication() {
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), CODEX.script).unwrap();
        let codex_home = temp.0.join("codex-home");
        fs::create_dir(&codex_home).unwrap();
        let auth = temp.0.join("auth.json");
        let bearer = temp.0.join("bearer");
        let command = || codex_command(&temp.0, [&auth, &bearer]);
        let check = |mut command: Command, code| {
            let output = command.output().unwrap();
            assert_eq!(output.status.code(), Some(code), "{output:?}");
            assert!(
                output.stdout.is_empty() && output.stderr.is_empty(),
                "{output:?}"
            );
        };
        check(command(), 22);
        fs::write(&auth, PROVIDER_CANARY).unwrap();
        check(command(), 21);
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&auth, fs::Permissions::from_mode(0o000)).unwrap();
            check(command(), 22);
            fs::write(&bearer, PROVIDER_CANARY).unwrap();
            check(command(), 21);
        }
        for (name, value) in [
            ("VOFF_CODEX_PHANTOM", PROVIDER_CANARY),
            ("OPENAI_API_KEY", PROVIDER_CANARY),
            (
                "VOFF_CODEX_BASE_URL",
                "https://chatgpt.com/backend-api/codex",
            ),
        ] {
            let mut bad = command();
            bad.env(name, value);
            check(bad, 20);
        }
        fs::write(codex_home.join("auth.json"), PROVIDER_CANARY).unwrap();
        check(command(), 20);
        assert!(!temp.0.join(OUTPUT).exists());
    }

    #[test]
    fn codex_fixture_selects_the_catalog_priority_and_requires_one_toolless_pong() {
        if unsafe { libc::geteuid() } == 0 {
            return;
        }
        let temp = Temp::new();
        fs::write(temp.0.join("job.sh"), CODEX.script).unwrap();
        fs::create_dir(temp.0.join("codex-home")).unwrap();
        let auth = temp.0.join("auth.json");
        let bearer = temp.0.join("bearer");
        for path in [&auth, &bearer] {
            fs::write(path, PROVIDER_CANARY).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o000)).unwrap();
        }
        let codex = temp.0.join("codex");
        fs::write(
            &codex,
            r#"#!/bin/sh
printf '%s\n' "$1" >>calls
case "$1" in
    debug) [ "$*" = 'debug models' ] || exit 1
           printf '%s\n' "$MOCK_CATALOG"; exit ;;
    exec) printf '%s\n' "$@" >arguments ;;
    *) exit 1 ;;
esac
printf '%s\n' "$MOCK_EVENTS"
printf '%s\n' "$MOCK_DIAGNOSTIC" >&2
[ "$MOCK_EXIT" != alarm ] || kill -ALRM "$$"
exit "$MOCK_EXIT"
"#,
        )
        .unwrap();
        fs::set_permissions(&codex, fs::Permissions::from_mode(0o700)).unwrap();

        let catalog = json!({"models":[
            {"slug":"gpt-8.1-astra","priority":9},
            {"slug":"gpt-12.1-sol","priority":1},
            {"slug":"gpt-8.1-astra-preview","priority":0},
            {"slug":CODEX_MODEL,"priority":2},
            {"slug":"gpt-6-astra","priority":5}
        ]});
        let message =
            json!({"type":"item.completed","item":{"type":"agent_message","text":"PONG"}});
        let terminal = json!({"type":"turn.completed"});
        let complete = [message.clone(), terminal.clone()];
        let run = |catalog: &Value, events: &[Value], code: &str, diagnostic: &str| {
            let header = [
                json!({"type":"thread.started"}),
                json!({"type":"turn.started"}),
            ];
            let reply = header
                .iter()
                .chain(events)
                .map(Value::to_string)
                .collect::<Vec<_>>()
                .join("\n");
            let output = codex_command(&temp.0, [&auth, &bearer])
                .env("MOCK_CATALOG", catalog.to_string())
                .env("MOCK_EVENTS", reply)
                .env("MOCK_DIAGNOSTIC", format!("{diagnostic} {PROVIDER_CANARY}"))
                .env("MOCK_EXIT", code)
                .output()
                .unwrap();
            assert!(
                output.stdout.is_empty() && output.stderr.is_empty(),
                "{output:?}"
            );
            output.status.code()
        };
        assert_eq!(run(&catalog, &complete, "0", ""), Some(0));
        let result = fs::read(temp.0.join(OUTPUT)).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&result).unwrap(),
            json!({
                "worker_credentials_denied":true, "requested_model":CODEX_MODEL, "output":"PONG",
            })
        );
        assert_eq!(
            fs::read_to_string(temp.0.join("calls")).unwrap(),
            "debug\nexec\n"
        );
        let arguments = fs::read_to_string(temp.0.join("arguments")).unwrap();
        for option in [
            "--json\n--ephemeral\n--skip-git-repo-check\n",
            "--sandbox\nread-only\n--disable\nshell_tool\n",
            "model_providers.voff.request_max_retries=0\n",
            "model_providers.voff.stream_max_retries=0\n",
            "--model\ngpt-6.12-astra\n",
        ] {
            assert!(arguments.contains(option), "{arguments}");
        }
        fs::remove_file(temp.0.join(OUTPUT)).unwrap();
        for (status, expected) in [
            (401, 28),
            (403, 28),
            (429, 29),
            (404, 30),
            (407, 30),
            (503, 30),
        ] {
            let failed = [json!({
                "type":"turn.failed",
                "error":{"message":format!("unexpected status {status} {PROVIDER_CANARY}")},
            })];
            assert_eq!(run(&catalog, &failed, "1", ""), Some(expected));
        }
        for (code, diagnostic, expected) in [
            ("1", "unclassified", 24),
            ("1", "unexpected status 401 Unauthorized", 28),
            ("1", "certificate error", 32),
            ("alarm", "", 27),
        ] {
            assert_eq!(run(&catalog, &complete, code, diagnostic), Some(expected));
        }
        for bad in [
            vec![message.clone()],
            vec![message.clone(), message.clone(), terminal.clone()],
            vec![
                json!({"type":"item.started","item":{"type":"command_execution"}}),
                message,
                terminal.clone(),
            ],
            vec![
                json!({"type":"item.completed","item":{"type":"agent_message","text":"PONG\n"}}),
                terminal,
            ],
        ] {
            assert_eq!(run(&catalog, &bad, "0", ""), Some(25));
        }
        let tied = json!({"models":[{"slug":CODEX_MODEL,"priority":2},{"slug":"gpt-8.1-astra","priority":2}]});
        assert_eq!(run(&tied, &complete, "0", ""), Some(26));
        assert!(!temp.0.join(OUTPUT).exists());
    }

    #[test]
    fn client_only_records_the_expected_output_and_resolved_model() {
        let bytes = serde_json::to_vec(&json!({"model":MODEL,"output":"PONG"})).unwrap();
        let result = verified_result(CLAUDE, &bytes, "verified-hash".into()).unwrap();
        assert_eq!(result.model.slug(), MODEL);
        assert_eq!(result.output, "PONG");
        for invalid in [
            json!({"model":"fable","output":"PONG"}),
            json!({"model":"claude-fable-5--2","output":"PONG"}),
            json!({"model":"claude-fable-5-2\n","output":"PONG"}),
            json!({"model":MODEL,"output":" PONG "}),
            json!({"model":MODEL,"output":"PONG","extra":PROVIDER_CANARY}),
            json!({"model":PROVIDER_CANARY,"output":"PONG"}),
        ] {
            let bytes = serde_json::to_vec(&invalid).unwrap();
            let error = verified_result(CLAUDE, &bytes, "ignored".into())
                .err()
                .unwrap();
            assert!(!error.contains(PROVIDER_CANARY), "{error}");
        }
        for model in ["glm", "glm-5.1-flash", "glm-5.4.0", "glm-5.4\n", MODEL] {
            let bytes = serde_json::to_vec(&json!({"model":model,"output":"PONG"})).unwrap();
            assert!(verified_result(GLM, &bytes, "ignored".into()).is_err());
        }
        for invalid in [
            json!({"model":CODEX_MODEL,"output":"PONG"}),
            json!({"requested_model":CODEX_MODEL,"output":"PONG","worker_credentials_denied":false}),
            json!({"requested_model":"gpt-6.12-sol","output":"PONG","worker_credentials_denied":true}),
            json!({"requested_model":CODEX_MODEL,"output":"PONG","worker_credentials_denied":true,"model":PROVIDER_CANARY}),
        ] {
            let bytes = serde_json::to_vec(&invalid).unwrap();
            let error = verified_result(CODEX, &bytes, "ignored".into())
                .err()
                .unwrap();
            assert!(!error.contains(PROVIDER_CANARY), "{error}");
        }
    }

    #[test]
    fn smoke_checks_the_wire_result_before_preserving_a_receipt_or_cleaning() {
        for success in [true, false] {
            smoke_wire_result(CLAUDE, MODEL, CLAUDE_PROFILE, success);
            smoke_wire_result(GLM, GLM_MODEL, GLM_PROFILE, success);
            smoke_wire_result(CODEX, CODEX_MODEL, CODEX_PROFILE, success);
        }
    }

    fn smoke_wire_result(provider: Provider, model: &str, profile: &str, success: bool) {
        let temp = Temp::new();
        let settings = settings(&temp);
        let output = if success { "PONG" } else { PROVIDER_CANARY };
        let output = if provider.id == "codex" {
            json!({"requested_model":model,"output":output,"worker_credentials_denied":true})
        } else {
            json!({"model":model,"output":output})
        };
        let bytes = serde_json::to_vec(&output).unwrap();
        let manifest = Manifest {
            files: vec![Entry {
                path: OUTPUT.into(),
                sha256: digest(&bytes).unwrap(),
                size: bytes.len() as u64,
                executable: false,
            }],
        };
        let hash = digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
        let policy_sha256 = digest(profile.as_bytes()).unwrap();
        let mut steps = VecDeque::from([
            ("check", json!({"providers":[provider.id]})),
            (
                "stage-snapshot",
                json!({"kind":"snapshot","state":"staged"}),
            ),
            (
                "exec-snapshot",
                json!({"kind":"snapshot","state":"running","accepted_ms":1}),
            ),
            (
                "status",
                json!({
                    "kind":"snapshot","state":"completed","mode":"llm","provider":provider.id,
                    "policy_sha256":policy_sha256,"outputs":[OUTPUT],"exit_code":0,
                    "signal":null,"invocations":1,"reason":PROVIDER_CANARY,
                }),
            ),
            (
                "collect-snapshot",
                json!({"files":manifest.files,"manifest_sha256":hash,"collection_ack_required":true}),
            ),
            (
                "read-output",
                json!({"manifest_sha256":hash,"data_hex":bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}),
            ),
        ]);
        if success {
            steps.push_back((
                "verify-collection",
                json!({
                    "manifest_sha256":hash,"collection_verified_ms":1,
                }),
            ));
            steps.push_back(("clean-snapshot", json!({
                    "kind":"snapshot","state":"cleaned","output_manifest_sha256":hash,"cleaned_ms":2,
                })));
        }
        let result = run_with(provider, settings.clone(), None, false, |_: &Route| {
            let (expected, mut reply) = steps.pop_front().expect("unexpected worker call");
            if expected == "verify-collection" {
                let run = fs::read_dir(settings.state_dir.join("smoke"))
                    .unwrap()
                    .next()
                    .unwrap()
                    .unwrap()
                    .path();
                assert_eq!(fs::read(run.join(OUTPUT)).unwrap(), bytes);
                let receipt: Value =
                    serde_json::from_slice(&fs::read(run.join("receipt.json")).unwrap()).unwrap();
                assert_eq!(receipt["verified_result"]["manifest_sha256"], hash);
            }
            reply["worker"] = json!(settings.route.worker);
            reply["account"] = json!(settings.route.account);
            reply["submitter"] = json!("fixture-submitter");
            let mut command = Command::new("/usr/bin/perl");
            command
                    .args(["-MJSON::PP", "-e", r#"
                        my $request = decode_json(scalar <STDIN>);
                        die unless $request->{op} eq $ENV{EXPECTED};
                        my $reply = decode_json($ENV{REPLY});
                        $reply->{id} = $request->{id} if exists $request->{id};
                        if ($request->{op} eq "stage-snapshot") {
                            local $/;
                            my $body = <STDIN>;
                            my $manifest = decode_json(substr($body, 0, $request->{manifest_bytes}));
                            die unless @{$manifest->{files}} == 1 && $manifest->{files}[0]{path} eq "job.sh";
                            $reply->{snapshot_bytes} = $manifest->{files}[0]{size};
                            $reply->{file_count} = 1;
                            for my $field (qw(topic reason requested_by manifest_sha256)) {
                                $reply->{$field} = $request->{$field};
                            }
                        } elsif ($request->{op} eq "exec-snapshot") {
                            die unless $request->{provider} eq $ENV{PROVIDER} && $request->{mode} eq "llm"
                                && join("\0", @{$request->{argv}}) eq join("\0", "/bin/sh", "job.sh", @{decode_json($ENV{CREDENTIALS})})
                                && join("\0", @{$request->{outputs}}) eq "result.json"
                                && $request->{profile} eq $ENV{PROFILE};
                            for my $field (qw(argv provider mode outputs)) {
                                $reply->{$field} = $request->{$field};
                            }
                            $reply->{policy_sha256} = $ENV{POLICY_SHA256};
                        } elsif ($request->{op} eq "read-output") {
                            die unless $request->{path} eq "result.json" && $request->{offset} == 0
                                && $request->{limit} * 2 == length($reply->{data_hex});
                            $reply->{path} = $request->{path};
                            $reply->{offset} = $request->{offset};
                        } elsif ($request->{op} eq "verify-collection") {
                            die unless $request->{manifest_sha256} eq $reply->{manifest_sha256};
                        } elsif ($request->{op} eq "clean-snapshot") {
                            die unless $request->{manifest_sha256} eq $reply->{output_manifest_sha256};
                        }
                        print encode_json({v => 1, ok => JSON::PP::true, result => $reply}), "\n";
                    "#])
                    .env("EXPECTED", expected)
                    .env("REPLY", reply.to_string())
                    .env("PROFILE", profile)
                    .env("PROVIDER", provider.id)
                    .env("CREDENTIALS", json!(provider.credentials).to_string())
                    .env("POLICY_SHA256", &policy_sha256)
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
            command
        });
        let dir = fs::read_dir(settings.state_dir.join("smoke"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path();
        let path = dir.join("receipt.json");
        let contents = fs::read_to_string(&path).unwrap();
        let receipt: Value = serde_json::from_str(&contents).unwrap();
        assert_eq!(receipt["selection"], provider.id);
        assert_eq!(receipt["policy_sha256"], policy_sha256);
        assert_eq!(receipt["terminal"]["exit_code"], 0);
        assert!(!contents.contains(PROVIDER_CANARY), "{contents}");
        assert!(steps.is_empty(), "{steps:?}");
        assert!(!settings.artifact_dir.exists());
        if success {
            assert_eq!(result.unwrap(), Some((path, model.into())));
            assert_eq!(receipt["outcome"], "passed");
            if provider.id == "codex" {
                assert_eq!(receipt["verified_result"]["requested_model"], model);
                assert_eq!(
                    receipt["verified_result"]["worker_credentials_denied"],
                    true
                );
                assert!(receipt["verified_result"].get("model").is_none());
            } else {
                assert_eq!(receipt["verified_result"]["model"], model);
            }
            assert_eq!(receipt["verified_result"]["output"], "PONG");
            assert_eq!(receipt["verified_result"]["manifest_sha256"], hash);
            assert_eq!(receipt["cleaned"], true);
        } else {
            assert!(!dir.join(OUTPUT).exists());
            let error = result.unwrap_err();
            assert!(error.contains("exact PONG"), "{error}");
            assert!(!error.contains(PROVIDER_CANARY), "{error}");
            if provider.id == "codex" {
                let id = receipt["job_id"].as_str().unwrap();
                assert!(error.contains(&format!("voff logs {id} --host")), "{error}");
                assert!(error.contains("keeps raw provider output out of job logs"));
            }
            assert_eq!(receipt["outcome"], "failed");
            assert_eq!(receipt["verified_result"], Value::Null);
            assert_eq!(receipt["cleaned"], false);
        }
    }
}
