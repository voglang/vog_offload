use super::{
    check_identity, job_command, public_job, relay, request, resolve_config, result, rpc,
    ssh_command, ssh_failure, valid_id, Configured, Route,
};
use crate::{
    digest,
    snapshot::{
        incomplete_output_paths, known_failed_outcome, prepare, successful_standard_outcome,
        write_files, Manifest, DISCARDED_INCOMPLETE, INCOMPLETE_ABSENT, INCOMPLETE_PRESENT,
        MAX_FILES, MAX_TOTAL_BYTES,
    },
};
use serde_json::{json, Value};
use std::{
    io::{self, Read, Write},
    path::Path,
    process::{ChildStdin, Command},
    thread,
};

const REPLY_LIMIT: usize = 16 * 1024;
// The receipt carries the exec request's output paths and a second copy split
// between the present and absent lists, plus job metadata.
const INCOMPLETE_REPLY_LIMIT: usize = 2 * crate::WORKER_REQUEST_LIMIT + REPLY_LIMIT;
const DIAGNOSTIC_LIMIT: usize = 2 * 1024;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Discard {
    Ordinary,
    Failed,
    Incomplete,
}

impl Discard {
    fn arguments(self) -> (&'static str, &'static str) {
        match self {
            Self::Ordinary => ("discard-snapshot", ""),
            Self::Failed => ("discard-failed-snapshot", " --failed"),
            Self::Incomplete => ("discard-incomplete-snapshot", " --incomplete"),
        }
    }
}

pub(crate) struct StageRequest<'a> {
    pub(crate) id: &'a str,
    pub(crate) topic: &'a str,
    pub(crate) reason: &'a str,
    pub(crate) requested_by: &'a str,
}

pub(super) fn validate_id(id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err("job ID must be 32 lowercase hexadecimal characters".into());
    }
    Ok(())
}

fn valid_display(text: &str, limit: usize) -> bool {
    !text.trim().is_empty() && text.len() <= limit && !text.chars().any(char::is_control)
}

pub(super) fn authenticated_route(
    config: Option<&Path>,
    host: Option<&str>,
) -> Result<(Route, String), String> {
    let Configured { route, .. } = resolve_config(config, host)?;
    let submitter = authenticated_submitter(&route, &mut ssh_command)?;
    Ok((route, submitter))
}

pub(super) fn authenticated_submitter(
    route: &Route,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<String, String> {
    let identity = result(rpc(
        &mut |route, request| control_request(route, request, REPLY_LIMIT, command),
        route,
        json!({"v":1, "op":"check"}),
    )?)?;
    check_identity(&identity, route, None)?;
    identity["submitter"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| "missing authenticated submitter".into())
}

struct Input {
    pipe: ChildStdin,
    broken_pipe: bool,
}

impl Write for Input {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.pipe.write(bytes);
        if written
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::BrokenPipe)
        {
            self.broken_pipe = true;
        }
        written
    }

    fn flush(&mut self) -> io::Result<()> {
        self.pipe.flush()
    }
}

fn read_output(mut input: impl Read, limit: usize) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    input
        .by_ref()
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        // Drain the rest so an early reply cannot block the uploader on either pipe.
        io::copy(&mut input, &mut io::sink())?;
    }
    Ok(bytes)
}

fn exchange(
    route: Option<&Route>,
    command: &mut Command,
    send: impl FnOnce(&mut Input) -> Result<(), String>,
) -> Result<Value, String> {
    exchange_with_limit(route, command, send, REPLY_LIMIT)
}

fn exchange_with_limit(
    route: Option<&Route>,
    command: &mut Command,
    send: impl FnOnce(&mut Input) -> Result<(), String>,
    reply_limit: usize,
) -> Result<Value, String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("start SSH: {error}"))?;
    let mut input = Input {
        pipe: child.stdin.take().expect("piped stdin"),
        broken_pipe: false,
    };
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let (sent, status, stdout, stderr, source_failed) = thread::scope(|scope| {
        let stdout = scope.spawn(move || read_output(stdout, reply_limit));
        let stderr = scope.spawn(move || read_output(stderr, DIAGNOSTIC_LIMIT));
        let sent = send(&mut input);
        let source_failed = sent.is_err() && !input.broken_pipe;
        if source_failed {
            // A local read or integrity error must not finish the upload normally.
            let _ = child.kill();
        }
        drop(input);
        let status = child.wait();
        let stdout = stdout.join().expect("stdout reader");
        let stderr = stderr.join().expect("stderr reader");
        (sent, status, stdout, stderr, source_failed)
    });
    let status = status.map_err(|error| format!("wait for SSH: {error}"))?;
    let stdout = stdout.map_err(|error| format!("read SSH reply: {error}"))?;
    let stderr = stderr.map_err(|error| format!("read SSH diagnostics: {error}"))?;
    let response: Result<Value, _> = serde_json::from_slice(&stdout);
    if stdout.len() <= reply_limit
        && response.as_ref().is_ok_and(|reply| {
            reply["v"].as_u64() == Some(1)
                && reply["ok"].as_bool() == Some(false)
                && reply["error"].is_string()
        })
    {
        // An older worker can reject the request before consuming the body.
        return response.map_err(|error| format!("invalid SSH worker reply: {error}"));
    }
    match sent {
        Err(error) if source_failed || status.success() => return Err(error),
        sent if !status.success() => {
            return Err(ssh_failure(
                route,
                status,
                stdout.is_empty(),
                &stderr,
                sent.err(),
                crate::enrollment_network::tailnet_ssh_hint,
            )
            .message);
        }
        _ => {}
    }
    if stdout.len() > reply_limit {
        return Err(format!(
            "SSH worker reply exceeds the {reply_limit}-byte limit"
        ));
    }
    response.map_err(|error| format!("invalid SSH worker reply: {error}"))
}

pub(super) fn control_request(
    route: &Route,
    request: &Value,
    reply_limit: usize,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    if let Some(target) = &route.relay {
        let reply = relay::request(&target.socket, &target.host, request)?;
        if reply.to_string().len() > reply_limit {
            return Err(format!(
                "submitter relay reply exceeds the {reply_limit}-byte limit"
            ));
        }
        return Ok(reply);
    }
    exchange_with_limit(
        Some(route),
        command(route).env("LC_ALL", "C"),
        |input| writeln!(input, "{request}").map_err(|error| format!("send SSH request: {error}")),
        reply_limit,
    )
}

fn staged_view(
    value: &Value,
    route: &Route,
    submitter: &str,
    request: &StageRequest<'_>,
    hash: &str,
    file_count: usize,
    total: u64,
) -> Result<Value, String> {
    let view = public_job(value, route, submitter, Some(request.id))?;
    if view["kind"].as_str() != Some("snapshot")
        || view["state"].as_str() != Some("staged")
        || view["topic"].as_str() != Some(request.topic)
        || view["reason"].as_str() != Some(request.reason)
        || view["requested_by"].as_str() != Some(request.requested_by)
        || view["manifest_sha256"].as_str() != Some(hash)
        || view["file_count"].as_u64() != Some(file_count as u64)
        || view["snapshot_bytes"].as_u64() != Some(total)
    {
        return Err("worker acknowledgment does not match the staged snapshot".into());
    }
    Ok(view)
}

fn stage_header(request: &StageRequest<'_>, manifest_bytes: usize, hash: &str) -> Value {
    json!({
        "v":1, "op":"stage-snapshot", "id":request.id, "topic":request.topic,
        "reason":request.reason, "requested_by":request.requested_by,
        "manifest_bytes":manifest_bytes, "manifest_sha256":hash
    })
}

fn upload(
    route: &Route,
    command: &mut Command,
    header: &Value,
    root: &Path,
    manifest: &Manifest,
    manifest_bytes: &[u8],
) -> Result<Value, String> {
    exchange(Some(route), command, |input| {
        writeln!(input, "{header}").map_err(|error| format!("send snapshot header: {error}"))?;
        send_snapshot(root, manifest, manifest_bytes, input)
    })
}

fn send_snapshot(
    root: &Path,
    manifest: &Manifest,
    manifest_bytes: &[u8],
    mut output: &mut dyn Write,
) -> Result<(), String> {
    output
        .write_all(manifest_bytes)
        .map_err(|error| format!("send snapshot manifest: {error}"))?;
    write_files(root, manifest, &mut output)
}

pub(crate) fn stage(
    config: Option<&Path>,
    host: Option<&str>,
    root: &Path,
    request: StageRequest<'_>,
) -> Result<(), String> {
    validate_stage(&request)?;
    let (manifest, manifest_bytes) = prepare(root)?;
    let (route, submitter) = authenticated_route(config, host)?;
    let view = stage_prepared(
        &route,
        &submitter,
        root,
        &request,
        (manifest, manifest_bytes),
        &mut ssh_command,
    )?;
    println!("{view}");
    Ok(())
}

fn validate_stage(request: &StageRequest<'_>) -> Result<(), String> {
    validate_id(request.id)?;
    for (flag, text, limit) in [
        ("--topic", request.topic, 120),
        ("--reason", request.reason, 480),
        ("--requested-by", request.requested_by, 120),
    ] {
        if !valid_display(text, limit) {
            return Err(format!(
                "{flag} requires nonblank text of at most {limit} bytes without control characters"
            ));
        }
    }
    Ok(())
}

pub(super) fn stage_on(
    route: &Route,
    submitter: &str,
    root: &Path,
    request: &StageRequest<'_>,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    validate_stage(request)?;
    stage_prepared(route, submitter, root, request, prepare(root)?, command)
}

fn stage_prepared(
    route: &Route,
    submitter: &str,
    root: &Path,
    request: &StageRequest<'_>,
    (manifest, manifest_bytes): (Manifest, Vec<u8>),
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    let hash = digest(&manifest_bytes)?;
    let total = manifest.files.iter().map(|entry| entry.size).sum();
    let header = stage_header(request, manifest_bytes.len(), &hash);
    let mut transport = |route: &Route, header: &Value| {
        if let Some(target) = &route.relay {
            relay::upload(&target.socket, &target.host, header, |output| {
                send_snapshot(root, &manifest, &manifest_bytes, output)
            })
        } else {
            upload(
                route,
                command(route).env("LC_ALL", "C"),
                header,
                root,
                &manifest,
                &manifest_bytes,
            )
        }
    };
    let response = rpc(&mut transport, route, header).map_err(|error| {
        format!("{error}. Check voff status {} on the selected worker or retry with the same ID and unchanged snapshot", request.id)
    })?;
    staged_view(
        &result(response)?,
        route,
        submitter,
        request,
        &hash,
        manifest.files.len(),
        total,
    )
}

pub(super) fn incomplete_discard_evidence(value: &Value) -> Result<bool, String> {
    let fields = [DISCARDED_INCOMPLETE, INCOMPLETE_PRESENT, INCOMPLETE_ABSENT];
    if fields.iter().all(|field| value[*field].is_null()) {
        return Ok(false);
    }
    let invalid = "worker acknowledgment has invalid incomplete snapshot discard evidence";
    let clean_time = value["state"] == "cleaning" || value["cleaned_ms"].is_u64();
    if value[DISCARDED_INCOMPLETE] != true
        || !matches!(value["state"].as_str(), Some("cleaning" | "cleaned"))
        || !clean_time
        || !successful_standard_outcome(value)
        || [
            "discarded_failed",
            "digest",
            "output_manifest_sha256",
            "collected_ms",
            crate::snapshot::OUTPUT_SEALED_MS,
            crate::snapshot::COLLECTION_VERIFIED_MS,
        ]
        .iter()
        .any(|field| !value[*field].is_null())
    {
        return Err(invalid.into());
    }
    incomplete_output_paths(value).map_err(|error| format!("{invalid}: {error}"))?;
    Ok(true)
}

fn discarded_view(
    value: &Value,
    route: &Route,
    submitter: &str,
    id: &str,
    mode: Discard,
) -> Result<Value, String> {
    let view = public_job(value, route, submitter, Some(id))?;
    let valid_sha256 = |text: &str| {
        text.len() == 64
            && text
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    let valid_size = match (view.get("file_count"), view.get("snapshot_bytes")) {
        (Some(Value::Null), Some(Value::Null)) => true,
        (Some(files), Some(bytes)) => {
            files
                .as_u64()
                .is_some_and(|count| count <= MAX_FILES as u64)
                && bytes.as_u64().is_some_and(|total| total <= MAX_TOTAL_BYTES)
        }
        _ => false,
    };
    if view["kind"].as_str() != Some("snapshot")
        || view["state"].as_str() != Some("cleaned")
        || !view["manifest_sha256"].as_str().is_some_and(valid_sha256)
        || !valid_size
        || view["cleaned_ms"].as_u64().is_none()
        || !view["topic"]
            .as_str()
            .is_some_and(|text| valid_display(text, 120))
        || !view["reason"]
            .as_str()
            .is_some_and(|text| valid_display(text, 480))
        || !(view["requested_by"].is_null()
            || view["requested_by"]
                .as_str()
                .is_some_and(|text| valid_display(text, 120)))
    {
        return Err("worker acknowledgment does not describe a discarded snapshot".into());
    }
    if mode == Discard::Incomplete {
        if view[DISCARDED_INCOMPLETE] != true {
            return Err(
                "worker acknowledgment does not describe an incomplete snapshot discard".into(),
            );
        }
    } else if !value[DISCARDED_INCOMPLETE].is_null() {
        return Err(
            "worker acknowledged an incomplete snapshot discard without --incomplete".into(),
        );
    } else if mode == Discard::Failed {
        let known_outcome = if crate::prover_status::has_timeout_handback(value) {
            crate::prover_status::failed_unsealed_timeout(value)
        } else if crate::job_deadline::has_stop_evidence(value) {
            crate::job_deadline::verified_stop(value)
        } else {
            value["stop_reason"].is_null()
                && (crate::not_started::Reason::read(value).is_some()
                    || (value[crate::not_started::FIELD].is_null() && known_failed_outcome(value)))
        };
        if view["discarded_failed"] != true
            || !known_outcome
            || !view["output_manifest_sha256"].is_null()
            || !view["digest"].is_null()
            || !view["collected_ms"].is_null()
            || !value[crate::snapshot::OUTPUT_SEALED_MS].is_null()
            || !value[crate::snapshot::COLLECTION_VERIFIED_MS].is_null()
        {
            return Err(
                "worker acknowledgment does not describe an uncollected failed snapshot discard"
                    .into(),
            );
        }
    } else if !value["discarded_failed"].is_null() {
        return Err("worker acknowledged a failed snapshot discard without --failed".into());
    } else if (!value["stop_reason"].is_null() || crate::job_deadline::has_stop_evidence(value))
        && !crate::job_deadline::verified_stop(value)
    {
        return Err("worker acknowledged a discard with unverified stop evidence".into());
    }
    Ok(view)
}

pub(crate) fn discard(
    config: Option<&Path>,
    host: Option<&str>,
    id: &str,
    mode: Discard,
) -> Result<(), String> {
    validate_id(id)?;
    let Configured { route, host, .. } = resolve_config(config, host)?;
    let submitter = authenticated_submitter(&route, &mut ssh_command)?;
    let (operation, flag) = mode.arguments();
    let response = rpc(
        &mut |route, header| {
            if mode == Discard::Incomplete {
                control_request(route, header, INCOMPLETE_REPLY_LIMIT, &mut ssh_command)
            } else {
                request(route, header)
            }
        },
        &route,
        json!({"v":1, "op":operation, "id":id}),
    )
    .map_err(|error| {
        let retry = job_command("discard", id, &host, config, &route);
        format!("{error}. To retry the same discard, run {retry}{flag}")
    })?;
    let view = discarded_view(&result(response)?, &route, &submitter, id, mode)?;
    println!("{view}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::{fixture_worker_binary, Temp};
    use std::{fs, os::unix::fs::PermissionsExt, process::Stdio};

    const ID: &str = "0123456789abcdef0123456789abcdef";
    const SUBMITTER: &str = "fixture-identity";

    fn piped(command: &mut Command) -> &mut Command {
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
    }

    #[test]
    fn incomplete_discard_acknowledgment_requires_success_and_a_complete_partition() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: "worker-account".into(),
            relay: None,
            nono: None,
        };
        let receipt = json!({
            "worker":route.worker,"account":route.account,"submitter":SUBMITTER,
            "id":ID,"kind":"snapshot","state":"cleaned","manifest_sha256":"a".repeat(64),
            "file_count":1,"snapshot_bytes":8,"cleaned_ms":4,"topic":"fixture",
            "reason":"declared output missing","mode":"standard","exit_code":0,"signal":null,
            "invocations":1,"started_ms":1,"finished_ms":2,
            "discarded_incomplete":true,"outputs":["present.txt","missing.txt","other.log"],
            "incomplete_present":["other.log","present.txt"],"incomplete_absent":["missing.txt"],
        });
        let view =
            |receipt: &Value| discarded_view(receipt, &route, SUBMITTER, ID, Discard::Incomplete);
        let accepted = view(&receipt).unwrap();
        for field in [DISCARDED_INCOMPLETE, INCOMPLETE_PRESENT, INCOMPLETE_ABSENT] {
            assert_eq!(accepted[field], receipt[field]);
        }
        for mode in [Discard::Ordinary, Discard::Failed] {
            assert!(discarded_view(&receipt, &route, SUBMITTER, ID, mode).is_err());
        }
        for (field, value) in [
            ("state", json!("cleaning")),
            ("mode", json!("llm")),
            ("exit_code", json!(42)),
            ("signal", json!(9)),
            ("invocations", json!(2)),
            ("finished_ms", Value::Null),
            ("cancel_requested_ms", json!(2)),
            ("output_manifest_sha256", json!("b".repeat(64))),
            ("output_sealed_ms", json!(3)),
            ("discarded_failed", json!(true)),
            (DISCARDED_INCOMPLETE, json!("true")),
            (INCOMPLETE_ABSENT, json!([])),
            (INCOMPLETE_ABSENT, json!(["other.log"])),
            (INCOMPLETE_ABSENT, json!(["missing.txt", "missing.txt"])),
            (INCOMPLETE_PRESENT, json!(["present.txt", "other.log"])),
            (INCOMPLETE_PRESENT, json!(["other.log", "../present.txt"])),
        ] {
            let mut corrupted = receipt.clone();
            corrupted[field] = value;
            assert!(view(&corrupted).is_err(), "{field}: {corrupted}");
        }
    }

    #[test]
    fn failed_discard_acknowledgment_requires_explicit_uncollected_failure() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: "worker-account".into(),
            relay: None,
            nono: None,
        };
        let receipt = json!({
            "worker":route.worker,"account":route.account,"submitter":SUBMITTER,
            "id":ID,"kind":"snapshot","state":"cleaned","manifest_sha256":"a".repeat(64),
            "file_count":1,"snapshot_bytes":8,"cleaned_ms":1,"topic":"fixture",
            "reason":"exit failure","exit_code":7,"signal":null,"discarded_failed":true,
            "diagnostic":"private failure detail"
        });
        let view =
            |receipt: &Value| discarded_view(receipt, &route, SUBMITTER, ID, Discard::Failed);
        let accepted = view(&receipt).unwrap();
        assert_eq!(accepted["discarded_failed"], true);
        assert_eq!(accepted["exit_code"], 7);
        assert!(accepted.get("diagnostic").is_none());
        assert!(discarded_view(&receipt, &route, SUBMITTER, ID, Discard::Ordinary).is_err());

        for (field, replacement) in [
            ("discarded_failed", json!(false)),
            ("discarded_failed", json!("true")),
            ("discarded_failed", Value::Null),
            ("state", json!("cleaning")),
            ("exit_code", json!(0)),
            ("exit_code", json!(-1)),
            ("exit_code", json!(256)),
            ("exit_code", json!("7")),
            ("exit_code", json!(7.0)),
            ("exit_code", Value::Null),
            ("signal", json!(9)),
            ("uncertainty_reason", json!("controller_lease_lost")),
            ("uncertainty_reason", json!(false)),
            ("output_manifest_sha256", json!("b".repeat(64))),
            ("digest", json!("b".repeat(64))),
            ("collected_ms", json!(1)),
        ] {
            let mut invalid = receipt.clone();
            invalid[field] = replacement;
            assert!(view(&invalid).is_err(), "{field}: {}", invalid[field]);
        }
        let mut signalled = receipt;
        signalled.as_object_mut().unwrap().remove("exit_code");
        signalled["signal"] = json!(15);
        assert_eq!(view(&signalled).unwrap()["signal"], 15);
        signalled["signal"] = json!(128);
        assert!(view(&signalled).is_err());
    }

    #[test]
    fn failed_discard_acknowledgment_keeps_the_verified_not_started_outcome() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: "worker-account".into(),
            relay: None,
            nono: None,
        };
        let receipt = json!({
            "worker":route.worker,"account":route.account,"submitter":SUBMITTER,
            "id":ID,"kind":"snapshot","state":"cleaned","manifest_sha256":"a".repeat(64),
            "file_count":1,"snapshot_bytes":8,"cleaned_ms":2,"topic":"fixture",
            "reason":"fixture pre-launch failure","exit_code":null,"signal":null,
            "discarded_failed":true,"finished_ms":1,"not_started_reason":"launcher_changed",
            "diagnostic":"synthetic-private path"
        });
        let view = discarded_view(&receipt, &route, SUBMITTER, ID, Discard::Failed).unwrap();
        assert_eq!(view["not_started_reason"], "launcher_changed");
        assert_eq!(view["finished_ms"], 1);
        assert!(!view.to_string().contains("synthetic-private"));
        assert!(discarded_view(&receipt, &route, SUBMITTER, ID, Discard::Ordinary).is_err());
        for (field, replacement) in [
            ("not_started_reason", json!("synthetic-private code")),
            ("finished_ms", Value::Null),
            ("exit_code", json!(1)),
            ("signal", json!(15)),
        ] {
            let mut invalid = receipt.clone();
            invalid[field] = replacement;
            assert!(
                discarded_view(&invalid, &route, SUBMITTER, ID, Discard::Failed).is_err(),
                "{field}"
            );
        }
    }

    #[test]
    fn failed_discard_acknowledgment_retains_verified_prover_timeout() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: "worker-account".into(),
            relay: None,
            nono: None,
        };
        let receipt = json!({
            "worker":route.worker,"account":route.account,"submitter":SUBMITTER,
            "id":ID,"kind":"snapshot","state":"cleaned","manifest_sha256":"a".repeat(64),
            "file_count":1,"snapshot_bytes":8,"cleaned_ms":4,"topic":"fixture",
            "reason":"fixture failed cutoff seal","exit_code":null,"signal":9,
            "discarded_failed":true,"finished_ms":2,"mode":"llm","provider":"claude",
            "proof_room":true,"prover_timeout_seconds":1,"stop_reason":"prover_timeout",
            "prover_stop_verified_ms":2,"prover_outputs_seal_failed":true,
        });
        let view =
            |receipt: &Value| discarded_view(receipt, &route, SUBMITTER, ID, Discard::Failed);
        let accepted = view(&receipt).unwrap();
        assert_eq!(accepted["stop_reason"], "prover_timeout");
        assert_eq!(accepted["prover_stop_verified_ms"], 2);
        assert_eq!(accepted["prover_outputs_seal_failed"], true);
        assert!(discarded_view(&receipt, &route, SUBMITTER, ID, Discard::Ordinary).is_err());
        for (field, replacement) in [
            ("stop_reason", json!("timeout")),
            ("prover_stop_verified_ms", Value::Null),
            ("prover_outputs_seal_failed", json!(false)),
            ("prover_outputs_seal_failed", Value::Null),
            ("prover_outputs_sealed_ms", json!(3)),
            ("output_manifest_sha256", json!("b".repeat(64))),
            ("collected_ms", json!(3)),
            (crate::snapshot::OUTPUT_SEALED_MS, json!(3)),
            (crate::snapshot::COLLECTION_VERIFIED_MS, json!(3)),
            (
                "uncertainty_reason",
                json!("process_group_verification_failed"),
            ),
        ] {
            let mut invalid = receipt.clone();
            invalid[field] = replacement;
            assert!(view(&invalid).is_err(), "{field}");
        }
        let mut unknown_native_outcome = receipt;
        unknown_native_outcome["signal"] = Value::Null;
        assert!(view(&unknown_native_outcome).is_ok());
    }

    #[test]
    fn failed_discard_acknowledgment_requires_verified_runtime_timeout() {
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: "worker-account".into(),
            relay: None,
            nono: None,
        };
        let receipt = json!({
            "worker":route.worker,"account":route.account,"submitter":SUBMITTER,
            "id":ID,"kind":"snapshot","state":"cleaned","manifest_sha256":"a".repeat(64),
            "file_count":1,"snapshot_bytes":8,"cleaned_ms":4,"topic":"fixture",
            "reason":"fixture child-only timeout","exit_code":0,"signal":null,
            "discarded_failed":true,"started_ms":1,"timeout_expired_ms":2,"finished_ms":3,
            "timeout_seconds":1,"stop_reason":"timeout","mode":"standard",
        });
        let view =
            |receipt: &Value| discarded_view(receipt, &route, SUBMITTER, ID, Discard::Failed);
        let accepted = view(&receipt).unwrap();
        assert_eq!(accepted["stop_reason"], "timeout");
        assert_eq!(accepted["timeout_expired_ms"], 2);
        assert_eq!(accepted["exit_code"], 0);
        assert!(discarded_view(&receipt, &route, SUBMITTER, ID, Discard::Ordinary).is_err());
        for (field, replacement) in [
            ("stop_reason", json!("unexpected")),
            ("timeout_seconds", json!(0)),
            ("started_ms", Value::Null),
            ("finished_ms", Value::Null),
            ("timeout_expired_ms", Value::Null),
            (
                "uncertainty_reason",
                json!("process_group_verification_failed"),
            ),
            ("exit_code", Value::Null),
            ("signal", json!(9)),
        ] {
            let mut malformed = receipt.clone();
            if field != "exit_code" && field != "signal" {
                malformed["exit_code"] = json!(7);
            }
            malformed[field] = replacement;
            assert!(view(&malformed).is_err(), "{field}");
        }
        let mut legacy = receipt;
        legacy.as_object_mut().unwrap().remove("discarded_failed");
        assert!(view(&legacy).is_err());
        assert_eq!(
            discarded_view(&legacy, &route, SUBMITTER, ID, Discard::Ordinary).unwrap()
                ["stop_reason"],
            "timeout"
        );
    }

    #[test]
    fn exchange_drains_both_pipes_and_preserves_an_early_worker_rejection() {
        let mut command = Command::new("/bin/sh");
        command.args([
            "-c",
            "head -c 262144 /dev/zero >&2; printf '%s\\n' '{\"v\":1,\"ok\":false,\"error\":\"request too large\"}'",
        ]);
        let reply = exchange(None, piped(&mut command), |input| {
            input
                .write_all(&[0; 262_144])
                .map_err(|error| error.to_string())
        })
        .unwrap();
        assert!(result(reply).unwrap_err().contains("request too large"));
    }

    #[test]
    fn exchange_refuses_an_oversized_acknowledgment_and_aborts_on_source_failure() {
        let mut oversized = Command::new("/bin/sh");
        oversized.args(["-c", "cat >/dev/null; head -c 262144 /dev/zero"]);
        let error = exchange(None, piped(&mut oversized), |_| Ok(())).unwrap_err();
        assert!(
            error.contains(&format!("{REPLY_LIMIT}-byte limit")),
            "{error}"
        );

        let mut failed_source = Command::new("/bin/cat");
        let error = exchange(None, piped(&mut failed_source), |input| {
            input.write_all(b"partial snapshot").unwrap();
            Err("source changed during upload".into())
        })
        .unwrap_err();
        assert_eq!(error, "source changed during upload");
    }

    #[test]
    fn client_streams_snapshot_to_worker_and_validates_retained_receipts() {
        let temp = Temp::new();
        let account = Command::new("/usr/bin/id").arg("-un").output().unwrap();
        assert!(account.status.success());
        let account = std::str::from_utf8(&account.stdout).unwrap().trim();
        let route = Route {
            ssh_alias: "fixture".into(),
            ssh_config: None,
            worker: "worker-fixture".into(),
            account: account.into(),
            relay: None,
            nono: None,
        };
        let config = temp.0.join("worker.json");
        fs::write(
            &config,
            json!({
                "state_dir":temp.0.join("worker-state"), "worker":route.worker,
                "submitter":SUBMITTER, "account":account, "launcher":"/usr/bin/true"
            })
            .to_string(),
        )
        .unwrap();
        let source = temp.0.join("snapshot");
        fs::create_dir_all(source.join("nested")).unwrap();
        fs::write(source.join("binary"), vec![0x80; 128 * 1024]).unwrap();
        fs::write(source.join("nested/run"), b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(source.join("nested/run"), fs::Permissions::from_mode(0o755)).unwrap();
        let (manifest, encoded) = prepare(&source).unwrap();
        let hash = digest(&encoded).unwrap();
        let request = StageRequest {
            id: ID,
            topic: "fixture",
            reason: "verify stream",
            requested_by: "operator",
        };
        let header = stage_header(&request, encoded.len(), &hash);
        let binary = fixture_worker_binary();
        let endpoint = || {
            let mut command = Command::new(&binary);
            command
                .arg("worker")
                .arg(&config)
                .env_remove("SSH_USER_AUTH");
            piped(&mut command);
            command
        };
        let send = || {
            upload(
                &route,
                &mut endpoint(),
                &header,
                &source,
                &manifest,
                &encoded,
            )
            .unwrap()
        };
        let view = |value: &Value| {
            staged_view(
                value,
                &route,
                SUBMITTER,
                &request,
                &hash,
                manifest.files.len(),
                manifest.files.iter().map(|file| file.size).sum(),
            )
        };
        let receipt = result(send()).unwrap();
        assert_eq!(view(&receipt).unwrap()["manifest_sha256"], hash);
        assert_eq!(result(send()).unwrap(), receipt);
        let mut mismatched = receipt.clone();
        mismatched["state"] = json!("cleaned");
        assert!(view(&mismatched).is_err());
        mismatched["state"] = json!("staged");
        mismatched["manifest_sha256"] = json!("00");
        assert!(view(&mismatched).is_err());

        let request = json!({"v":1,"op":"discard-snapshot","id":ID});
        let cleaned = result(
            exchange(Some(&route), &mut endpoint(), |input| {
                writeln!(input, "{request}").map_err(|error| error.to_string())
            })
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            discarded_view(&cleaned, &route, SUBMITTER, ID, Discard::Ordinary).unwrap()
                ["manifest_sha256"],
            hash
        );
        assert!(result(send()).unwrap_err().contains("discarded"));
    }
}
