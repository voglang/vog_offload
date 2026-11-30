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
const CREDENTIAL: &str = "/Library/Application Support/org.voglang.voff/claude-token";

const SCRIPT: &str = r#"#!/bin/sh
exec 2>/dev/null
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
reply="$(claude --print --output-format json --no-session-persistence \
    --setting-sources '' --strict-mcp-config --mcp-config '{"mcpServers":{}}' \
    --disable-slash-commands --tools '' --disallowedTools '*' \
    --max-turns 1 --model fable --effort high \
    --system-prompt 'Return the requested text exactly.' \
    'Reply with exactly PONG' </dev/null)" || exit 24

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
"#;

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
}

#[derive(Serialize)]
struct VerifiedResult {
    model: String,
    output: &'static str,
    manifest_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SmokeOutput {
    model: String,
    output: String,
}

pub(super) fn smoke(
    settings: Configured,
    config: Option<&Path>,
    requested: bool,
) -> Result<(), String> {
    if let Some((receipt, model)) = run_with(settings, config, requested, ssh_command)? {
        println!(
            "Claude smoke passed. {model} returned PONG and the worker token could not be opened. Receipt saved at {}",
            receipt.display()
        );
    }
    Ok(())
}

fn available(identity: &Value) -> Result<bool, String> {
    let Some(providers) = identity.get("providers") else {
        // Workers released before the broker omit this capability.
        return Ok(false);
    };
    let providers = providers.as_array().ok_or("invalid worker provider list")?;
    if providers.iter().any(|provider| !provider.is_string()) {
        return Err("invalid worker provider list".into());
    }
    Ok(providers.iter().any(|provider| provider == "claude"))
}

fn run_with(
    settings: Configured,
    config: Option<&Path>,
    requested: bool,
    mut command: impl FnMut(&Route) -> Command,
) -> Result<Option<(PathBuf, String)>, String> {
    let start = Instant::now();
    let identity = execution::control(
        &settings.route,
        json!({"v":1, "op":"check"}),
        VIEW_LIMIT,
        &mut command,
    )
    .map_err(|_| {
        "Could not check Claude availability on the selected worker. Check voff status."
    })?;
    check_identity(&identity, &settings.route, None)?;
    if !available(&identity)? {
        return if requested {
            Err(
                "Claude is unavailable to this submitter on the selected worker. \
                 Ask the worker administrator to run sudo voff worker provision --claude \
                 or use --claude-token-file FILE to import an existing token. \
                 Ask them to grant you --mode llm using voff worker authorize submitter."
                    .into(),
            )
        } else {
            Ok(None)
        };
    }
    let state = storage_root(&settings.state_dir, "smoke", true)?
        .ok_or("configured smoke state directory is missing")?
        .join(random_id()?);
    create_run(&state)?;
    let path = state.join("receipt.json");
    let mut receipt = Receipt {
        v: 1,
        selection: "claude",
        host: settings.host,
        route: settings.route,
        submitter: identity["submitter"]
            .as_str()
            .expect("validated submitter")
            .to_owned(),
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
    println!("Claude smoke job {}", receipt.job_id);
    println!("Claude smoke receipt at {}", path.display());
    let result = io::stdout()
        .flush()
        .map_err(|error| io_error("publish Claude smoke receipt path", error))
        .and_then(|()| receipt.run(&settings.state_dir, &state, &path, &mut command));
    receipt.elapsed_ms = Some(start.elapsed().as_millis());
    receipt.outcome = if result.is_ok() { "passed" } else { "failed" };
    receipt.error = result.err();
    let saved = save(&path, &receipt);
    if let Some(error) = receipt.error {
        let save_error = saved
            .err()
            .map(|error| format!("\nCould not save Claude smoke failure: {error}"))
            .unwrap_or_default();
        let status = job_command(
            "status",
            &receipt.job_id,
            &receipt.host,
            config,
            &receipt.route,
        );
        return Err(format!(
            "{error}\nInspect the fixture job with {status}\nClaude smoke receipt at {}{save_error}",
            path.display()
        ));
    }
    saved?;
    let result = receipt.verified_result.expect("verified smoke result");
    Ok(Some((path, result.model)))
}

impl Receipt {
    fn run(
        &mut self,
        state_dir: &Path,
        state: &Path,
        receipt: &Path,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<(), String> {
        let source = state.join("fixture");
        create_run(&source)?;
        atomic_write(&source.join("job.sh"), SCRIPT.as_bytes())?;
        snapshot::stage_on(
            &self.route,
            &self.submitter,
            &source,
            &StageRequest {
                id: &self.job_id,
                topic: "claude-smoke",
                reason: "Verify Claude broker, credential isolation, and model reply",
                requested_by: "claude smoke",
            },
            command,
        )
        .map_err(|_| "Worker did not acknowledge staging the Claude smoke fixture")?;
        let argv = ["/bin/sh".into(), "job.sh".into(), CREDENTIAL.into()];
        let request =
            execution::exec_request(&self.job_id, "llm", Some("claude"), &[OUTPUT], &argv)?;
        let dispatch = execution::execute_on(&self.route, &self.submitter, state_dir, request, command)
            .map_err(|_| "Worker did not acknowledge Claude smoke dispatch. Check the worker Claude provision and your LLM grant.")?;
        self.policy_sha256 = dispatch["policy_sha256"].as_str().map(str::to_owned);
        save(receipt, self)?;
        self.terminal = Some(self.wait_terminal(&dispatch, command)?);
        save(receipt, self)?;
        self.terminal.as_ref().unwrap().verify()?;

        let result = self.read_result(command)?;
        let hash = result.manifest_sha256.clone();
        self.verified_result = Some(result);
        save(receipt, self)?;
        execution::clean_on(&self.route, &self.submitter, &self.job_id, &hash, command).map_err(
            |_| "Claude smoke result was verified, but the worker did not acknowledge cleanup",
        )?;
        self.cleaned = true;
        Ok(())
    }

    fn wait_terminal(
        &self,
        dispatch: &Value,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<Terminal, String> {
        let start = Instant::now();
        loop {
            let status = execution::control(
                &self.route,
                json!({"v":1, "op":"status", "id":self.job_id}),
                VIEW_LIMIT,
                command,
            )
            .map_err(|_| "Could not read the Claude smoke job status")?;
            let status = public_job(&status, &self.route, &self.submitter, Some(&self.job_id))?;
            if !["kind", "mode", "provider", "policy_sha256", "outputs"]
                .iter()
                .all(|field| status[*field] == dispatch[*field])
            {
                return Err("Claude smoke job status does not match its dispatch".into());
            }
            let state = match status["state"].as_str() {
                Some("completed") => "completed",
                Some("uncertain") => "uncertain",
                Some("cancelled") => "cancelled",
                Some("running" | "cancelling") if start.elapsed() < DEADLINE => {
                    thread::sleep(Duration::from_millis(500));
                    continue;
                }
                Some("running" | "cancelling") => {
                    return Err("Timed out observing the Claude smoke job".into());
                }
                _ => return Err("Unexpected state while observing the Claude smoke job".into()),
            };
            return Ok(Terminal {
                state,
                exit_code: status["exit_code"].as_i64(),
                signal: status["signal"].as_i64(),
                invocations: status["invocations"].as_u64(),
            });
        }
    }

    fn read_result(
        &self,
        command: &mut impl FnMut(&Route) -> Command,
    ) -> Result<VerifiedResult, String> {
        let value = execution::control(
            &self.route,
            json!({"v":1, "op":"collect-snapshot", "id":self.job_id}),
            VIEW_LIMIT,
            command,
        )
        .map_err(|_| "Could not collect the Claude smoke output manifest")?;
        let (manifest, hash) =
            execution::output_manifest(&value, &self.route, &self.submitter, &self.job_id)?;
        let [entry] = manifest.files.as_slice() else {
            return Err("Unexpected Claude smoke output manifest".into());
        };
        if entry.path != OUTPUT || entry.size == 0 || entry.size > OUTPUT_LIMIT as u64 {
            return Err("Unexpected Claude smoke output file or size".into());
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
        .map_err(|_| "Could not read the Claude smoke output")?;
        let bytes = execution::output_chunk(
            &value,
            &self.route,
            &self.submitter,
            &hash,
            &request,
            entry.size as usize,
        )?;
        if bytes.len() as u64 != entry.size || digest(&bytes)? != entry.sha256 {
            return Err("Claude smoke output does not match its manifest digest".into());
        }
        verified_result(&bytes, hash)
    }
}

impl Terminal {
    fn verify(&self) -> Result<(), String> {
        if self.state != "completed" || self.invocations != Some(1) || self.signal.is_some() {
            return Err("Worker did not record one completed Claude smoke invocation".into());
        }
        let message = match self.exit_code {
            Some(0) => return Ok(()),
            Some(20) => "Claude smoke did not receive the expected job-local home and broker-only authentication",
            Some(21) => "Claude smoke could open the worker token from inside the sandbox",
            Some(22) => "Claude smoke could not establish a permission denial for the worker token",
            Some(23) => "Claude CLI is unavailable in the worker sandbox",
            Some(24) => "Claude CLI failed through the broker. Check the worker CLI version, broker and enrollment",
            Some(25) => "Claude CLI did not report one resolved Fable model and the exact PONG reply",
            _ => "Claude smoke job exited unexpectedly. Check the worker Claude launcher and profile",
        };
        Err(message.into())
    }
}

fn verified_result(bytes: &[u8], manifest_sha256: String) -> Result<VerifiedResult, String> {
    let output: SmokeOutput =
        serde_json::from_slice(bytes).map_err(|_| "Invalid Claude smoke output")?;
    let valid_model = output.model.len() <= 48
        && output
            .model
            .strip_prefix("claude-fable-")
            .is_some_and(|version| {
                version
                    .split('-')
                    .all(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            });
    if output.output != "PONG" || !valid_model {
        return Err(
            "Claude smoke output does not identify one resolved Fable model and exact PONG".into(),
        );
    }
    Ok(VerifiedResult {
        model: output.model,
        output: "PONG",
        manifest_sha256,
    })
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
    const PROFILE: &str = include_str!("../../scripts/claude-profile.json");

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
            assert_eq!(available(&json!({"providers":providers})), expected);
        }
        assert_eq!(available(&json!({})), Ok(false));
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
            run_with(settings(&temp), None, false, &mut command).unwrap(),
            None
        );
        let error = run_with(settings(&temp), None, true, command).unwrap_err();
        assert!(
            error.contains("sudo voff worker provision --claude"),
            "{error}"
        );
        assert!(error.contains("--claude-token-file FILE"), "{error}");
        assert!(error.contains("--mode llm"), "{error}");
        assert_eq!(checks, 2);
        assert!(!temp.0.join("state").exists());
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
        fs::write(temp.0.join("job.sh"), SCRIPT).unwrap();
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
        fs::write(temp.0.join("job.sh"), SCRIPT).unwrap();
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
        let run = |reply: &Value, code: &str| {
            let output = script_command(&temp.0, &credential)
                .env("MOCK_REPLY", reply.to_string())
                .env("MOCK_DIAGNOSTIC", PROVIDER_CANARY)
                .env("MOCK_EXIT", code)
                .output()
                .unwrap();
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
            output.status.code()
        };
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
        assert!(!temp.0.join(OUTPUT).exists());
    }

    #[test]
    fn client_only_records_the_expected_output_and_resolved_model() {
        let bytes = serde_json::to_vec(&json!({"model":MODEL,"output":"PONG"})).unwrap();
        let result = verified_result(&bytes, "verified-hash".into()).unwrap();
        assert_eq!(result.model, MODEL);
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
            let error = verified_result(&bytes, "ignored".into()).err().unwrap();
            assert!(!error.contains(PROVIDER_CANARY), "{error}");
        }
    }

    #[test]
    fn smoke_checks_the_wire_result_before_preserving_a_receipt_or_cleaning() {
        for success in [true, false] {
            let temp = Temp::new();
            let settings = settings(&temp);
            let bytes = serde_json::to_vec(&json!({
                "model":MODEL, "output":if success { "PONG" } else { PROVIDER_CANARY },
            }))
            .unwrap();
            let manifest = Manifest {
                files: vec![Entry {
                    path: OUTPUT.into(),
                    sha256: digest(&bytes).unwrap(),
                    size: bytes.len() as u64,
                    executable: false,
                }],
            };
            let hash = digest(&serde_json::to_vec(&manifest).unwrap()).unwrap();
            let policy_sha256 = digest(PROFILE.as_bytes()).unwrap();
            let mut steps = VecDeque::from([
                ("check", json!({"providers":["codex","claude","glm"]})),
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
                        "kind":"snapshot","state":"completed","mode":"llm","provider":"claude",
                        "policy_sha256":policy_sha256,"outputs":[OUTPUT],"exit_code":0,
                        "signal":null,"invocations":1,"reason":PROVIDER_CANARY,
                    }),
                ),
                (
                    "collect-snapshot",
                    json!({"files":manifest.files,"manifest_sha256":hash}),
                ),
                (
                    "read-output",
                    json!({"manifest_sha256":hash,"data_hex":bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>()}),
                ),
            ]);
            if success {
                steps.push_back(("clean-snapshot", json!({
                    "kind":"snapshot","state":"cleaned","output_manifest_sha256":hash,"cleaned_ms":2,
                })));
            }
            let result = run_with(settings.clone(), None, true, |_: &Route| {
                let (expected, mut reply) = steps.pop_front().expect("unexpected worker call");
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
                            die unless $request->{provider} eq "claude" && $request->{mode} eq "llm"
                                && join("\0", @{$request->{argv}}) eq "/bin/sh\0job.sh\0/Library/Application Support/org.voglang.voff/claude-token"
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
                        } elsif ($request->{op} eq "clean-snapshot") {
                            die unless $request->{manifest_sha256} eq $reply->{output_manifest_sha256};
                        }
                        print encode_json({v => 1, ok => JSON::PP::true, result => $reply}), "\n";
                    "#])
                    .env("EXPECTED", expected)
                    .env("REPLY", reply.to_string())
                    .env("PROFILE", PROFILE)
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
            assert_eq!(receipt["policy_sha256"], policy_sha256);
            assert_eq!(receipt["terminal"]["exit_code"], 0);
            assert!(!contents.contains(PROVIDER_CANARY), "{contents}");
            assert!(steps.is_empty(), "{steps:?}");
            assert!(!settings.artifact_dir.exists());
            if success {
                assert_eq!(result.unwrap(), Some((path, MODEL.into())));
                assert_eq!(receipt["outcome"], "passed");
                assert_eq!(receipt["verified_result"]["model"], MODEL);
                assert_eq!(receipt["verified_result"]["output"], "PONG");
                assert_eq!(receipt["verified_result"]["manifest_sha256"], hash);
                assert_eq!(receipt["cleaned"], true);
            } else {
                let error = result.unwrap_err();
                assert!(error.contains("exact PONG"), "{error}");
                assert!(!error.contains(PROVIDER_CANARY), "{error}");
                assert_eq!(receipt["outcome"], "failed");
                assert_eq!(receipt["verified_result"], Value::Null);
                assert_eq!(receipt["cleaned"], false);
            }
        }
    }
}
