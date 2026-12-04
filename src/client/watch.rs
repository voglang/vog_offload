use super::{
    check_identity, resolve_config, result, rpc, snapshot, ssh_command, valid_id, Configured, Route,
};
use crate::not_started::Reason as NotStarted;
use crate::snapshot::{COLLECTION_VERIFIED_MS, OUTPUT_SEALED_MS};
use crate::uncertainty::Reason as Uncertainty;
use crate::watch::MAX_EVENTS_PER_PAGE;
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    io::{self, Write},
    path::Path,
    process::Command,
};

const MAX_CURSOR_BYTES: usize = 256;
const REPLY_LIMIT: usize = 128 * 1024;

fn valid_cursor(cursor: &str) -> bool {
    !cursor.is_empty()
        && cursor.len() <= MAX_CURSOR_BYTES
        && cursor.bytes().all(|byte| byte.is_ascii_graphic())
}

fn event_view(event: &Value, event_id: &str) -> Result<Value, String> {
    let job_id = event["job_id"]
        .as_str()
        .filter(|id| valid_id(id))
        .ok_or("invalid job ID in worker watch event")?;
    let state = event["state"]
        .as_str()
        .filter(|state| {
            matches!(
                *state,
                "staged"
                    | "running"
                    | "cancelling"
                    | "cancelled"
                    | "completed"
                    | "uncertain"
                    | "not_started"
                    | "cleaning"
                    | "cleaned"
            )
        })
        .ok_or("invalid state in worker watch event")?;
    let prover_status = crate::prover_status::ProverStatus::read(event)?;
    let prover_timeout = event["stop_reason"] == "prover_timeout";
    let prover_collected = state == "cancelled"
        && prover_timeout
        && prover_status.stop_verified()
        && event["collected"] == true;
    let kind = event["kind"]
        .as_str()
        .filter(|kind| {
            *kind == state
                || *kind == "baseline"
                || (*kind == "collected" && (state == "completed" || prover_collected))
        })
        .ok_or("invalid kind in worker watch event")?;
    let observed_ms = event["observed_ms"]
        .as_u64()
        .ok_or("invalid observation time in worker watch event")?;
    let exit_code = match event.get("exit_code") {
        Some(Value::Null) => None,
        Some(code) => Some(
            code.as_u64()
                .and_then(|code| u8::try_from(code).ok())
                .ok_or("invalid exit code in worker watch event")?,
        ),
        None => return Err("missing exit code in worker watch event".into()),
    };
    let signal = match event.get("signal") {
        Some(Value::Null) => None,
        Some(signal) => Some(
            signal
                .as_i64()
                .and_then(|signal| i32::try_from(signal).ok())
                .filter(|signal| *signal > 0)
                .ok_or("invalid signal in worker watch event")?,
        ),
        None => return Err("missing signal in worker watch event".into()),
    };
    if exit_code.is_some() && signal.is_some() {
        return Err("worker watch event cannot have both an exit code and a signal".into());
    }
    let mut view = json!({
        "event_id": event_id, "job_id": job_id, "kind": kind, "state": state,
        "observed_ms": observed_ms, "exit_code": exit_code, "signal": signal,
    });
    prover_status.expose(&mut view);
    crate::job_timing::expose(crate::job_timing::read(event)?, &mut view);
    if prover_timeout {
        view["stop_reason"] = json!("prover_timeout");
    }
    if let Some(reason) = Uncertainty::read(event) {
        reason.expose(&mut view);
    }
    if let Some(reason) = NotStarted::read(event) {
        view["finished_ms"] = event["finished_ms"].clone();
        if matches!(state, "cleaning" | "cleaned") {
            view["discarded_failed"] = json!(true);
        }
        reason.expose(&mut view);
    } else if state == "not_started" {
        view["state"] = json!("uncertain");
        if kind == state {
            view["kind"] = json!("uncertain");
        }
        Uncertainty::Unrecorded.expose(&mut view);
    }
    if let Some(started_ms) = event.get("started_ms") {
        view["started_ms"] = json!(started_ms
            .as_u64()
            .ok_or("invalid start time in worker watch event")?);
    }
    if let Some(collected) = event.get("collected") {
        view["collected"] = json!(collected
            .as_bool()
            .ok_or("invalid collection in worker watch event")?);
    }
    for field in [OUTPUT_SEALED_MS, COLLECTION_VERIFIED_MS] {
        if let Some(time) = event.get(field) {
            view[field] = json!(time
                .as_u64()
                .ok_or_else(|| format!("invalid {field} in worker watch event"))?);
        }
    }
    if view[COLLECTION_VERIFIED_MS].is_u64() && view["collected"] != true {
        return Err("worker watch event confirms an uncollected output".into());
    }
    if let Some(discarded) = event.get(crate::snapshot::DISCARDED_INCOMPLETE) {
        if discarded != true
            || !matches!(state, "cleaning" | "cleaned")
            || exit_code != Some(0)
            || signal.is_some()
            || !event["stop_reason"].is_null()
            || !event["discarded_failed"].is_null()
            || !event[crate::not_started::FIELD].is_null()
            || !event[crate::uncertainty::FIELD].is_null()
            || event["collected"] == true
            || !event[OUTPUT_SEALED_MS].is_null()
            || !event[COLLECTION_VERIFIED_MS].is_null()
        {
            return Err("invalid incomplete snapshot discard in worker watch event".into());
        }
        view[crate::snapshot::DISCARDED_INCOMPLETE] = json!(true);
    }
    for (field, limit) in [("topic", 120), ("reason", 480), ("requested_by", 120)] {
        if let Some(value) = event.get(field) {
            let valid = value.is_null()
                || value.as_str().is_some_and(|text| {
                    text.len() <= limit
                        && !text.trim().is_empty()
                        && !text.chars().any(char::is_control)
                });
            if !valid {
                return Err(format!("invalid {field} in worker watch event"));
            }
            view[field] = value.clone();
        }
    }
    Ok(view)
}

fn page_view(value: &Value, after: Option<&str>) -> Result<Value, String> {
    let events = value["events"]
        .as_array()
        .filter(|events| events.len() <= MAX_EVENTS_PER_PAGE)
        .ok_or("invalid event list or page size in worker watch reply")?;
    let next_cursor = value["next_cursor"]
        .as_str()
        .filter(|cursor| valid_cursor(cursor))
        .ok_or("invalid next cursor in worker watch reply")?;
    let has_more = value["has_more"]
        .as_bool()
        .ok_or("invalid has_more in worker watch reply")?;
    if let Some(last) = events.last() {
        if last["event_id"].as_str() != Some(next_cursor) {
            return Err("worker watch cursor does not match the last event".into());
        }
    } else if has_more || after.is_some_and(|after| after != next_cursor) {
        return Err("worker watch cursor or has_more is inconsistent with an empty page".into());
    }

    let mut views = Vec::with_capacity(events.len());
    let mut seen = HashSet::with_capacity(events.len());
    for event in events {
        let event_id = event["event_id"]
            .as_str()
            .filter(|id| valid_cursor(id))
            .ok_or("invalid event ID in worker watch reply")?;
        if Some(event_id) == after || !seen.insert(event_id) {
            return Err("repeated event ID in worker watch reply".into());
        }
        views.push(event_view(event, event_id)?);
    }
    Ok(json!({
        "worker": value["worker"], "account": value["account"], "submitter": value["submitter"],
        "events": views, "next_cursor": next_cursor, "has_more": has_more,
    }))
}

fn fetch(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    route: &Route,
    submitter: &str,
    after: Option<&str>,
) -> Result<Value, String> {
    let mut request = json!({"v": 1, "op": "watch"});
    if let Some(after) = after {
        request["after"] = json!(after);
    }
    let response = rpc(transport, route, request)?;
    let legacy_worker = response["ok"] == false
        && matches!(
            response["error"].as_str(),
            Some("missing or invalid id" | "unsupported operation")
        );
    let value = result(response).map_err(|error| {
        if legacy_worker {
            return format!(
                "{error}\nInstall the current voff release on the worker and run sudo voff worker provision there."
            );
        }
        error
    })?;
    check_identity(&value, route, Some(submitter))?;
    page_view(&value, after)
}

pub(super) fn page_on(
    route: &Route,
    submitter: &str,
    after: Option<&str>,
    command: &mut impl FnMut(&Route) -> Command,
) -> Result<Value, String> {
    fetch(
        &mut |route, request| snapshot::control_request(route, request, REPLY_LIMIT, command),
        route,
        submitter,
        after,
    )
}

pub(crate) fn show(
    config: Option<&Path>,
    host: Option<&str>,
    after: Option<&str>,
) -> Result<(), String> {
    if after.is_some_and(|after| !valid_cursor(after)) {
        return Err("invalid --after cursor. Use next_cursor from a watch page.".into());
    }
    let Configured { route, .. } = resolve_config(config, host)?;
    let mut command = ssh_command;
    let submitter = snapshot::authenticated_submitter(&route, &mut command)?;
    let page = page_on(&route, &submitter, after, &mut command)?;
    writeln!(io::stdout().lock(), "{page}").map_err(|error| format!("write watch page: {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const JOB_ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn route() -> Route {
        Route {
            ssh_alias: "fixture-alias".into(),
            ssh_config: None,
            worker: "fixture-worker".into(),
            account: "voffworker".into(),
            relay: None,
            nono: None,
        }
    }

    fn response() -> Value {
        json!({"v": 1, "ok": true, "result": {
            "worker": "fixture-worker", "account": "voffworker", "submitter": "fixture",
            "events": [{
                "event_id": "a-new-event", "job_id": JOB_ID, "kind": "completed", "state": "completed",
                "observed_ms": 123, "exit_code": 7, "signal": null, "collected": false,
            }],
            "next_cursor": "a-new-event", "has_more": false,
        }})
    }

    #[test]
    fn fetch_passes_the_opaque_cursor_once_and_validates_identity() {
        let route = route();
        let response = response();
        let mut transport = |selected: &Route, request: &Value| {
            assert_eq!(selected, &route);
            assert_eq!(
                request,
                &json!({"v": 1, "op": "watch", "after": "start-token"})
            );
            Ok(response.clone())
        };
        assert_eq!(
            fetch(&mut transport, &route, "fixture", Some("start-token")).unwrap(),
            response["result"]
        );
        for field in ["worker", "account", "submitter"] {
            let mut bad = response.clone();
            bad["result"][field] = json!("different");
            assert!(fetch(&mut |_, _| Ok(bad.clone()), &route, "fixture", None).is_err());
        }
    }

    #[test]
    fn rejects_bad_fields_overflow_and_inconsistent_cursors() {
        let reply = response();
        let page = &reply["result"];
        for (field, wrong) in [
            ("event_id", json!("a\nb")),
            ("job_id", json!("malformed")),
            ("state", json!("unknown")),
            ("kind", json!("running")),
            ("observed_ms", json!(-1)),
            ("exit_code", json!(256)),
            ("signal", json!(9)),
            ("collected", json!("false")),
        ] {
            let mut bad = page.clone();
            bad["events"][0][field] = wrong;
            assert!(page_view(&bad, None).is_err(), "{field}");
        }
        for (field, wrong) in [
            ("next_cursor", json!("other")),
            ("next_cursor", json!("X".repeat(MAX_CURSOR_BYTES + 1))),
            ("has_more", json!(null)),
            (
                "events",
                json!(vec![page["events"][0].clone(); MAX_EVENTS_PER_PAGE + 1]),
            ),
            ("events", json!(vec![page["events"][0].clone(); 2])),
        ] {
            let mut bad = page.clone();
            bad[field] = wrong;
            assert!(page_view(&bad, None).is_err(), "{field}");
        }
        assert!(page_view(page, Some("a-new-event")).is_err());
    }

    #[test]
    fn an_empty_page_keeps_its_cursor_and_cannot_promise_more_events() {
        let mut response = response();
        let page = &mut response["result"];
        page["events"] = json!([]);
        assert!(page_view(page, None).is_ok());
        assert!(page_view(page, Some("a-new-event")).is_ok());
        assert!(page_view(page, Some("start-token")).is_err());
        page["has_more"] = json!(true);
        assert!(page_view(page, None).is_err());
    }

    #[test]
    fn cancellation_events_keep_available_start_and_exit_evidence() {
        let mut event = response()["result"]["events"][0].clone();
        event["state"] = json!("cancelling");
        event["kind"] = json!("cancelling");
        event["exit_code"] = Value::Null;
        event["started_ms"] = json!(111);
        let view = event_view(&event, "event").unwrap();
        assert_eq!(view["started_ms"], 111);
        assert_eq!(view["kind"], "cancelling");

        event["state"] = json!("cancelled");
        event["kind"] = json!("cancelled");
        event["signal"] = json!(15);
        let view = event_view(&event, "event").unwrap();
        assert_eq!(view["signal"], 15);

        event["signal"] = Value::Null;
        event.as_object_mut().unwrap().remove("started_ms");
        let view = event_view(&event, "event").unwrap();
        assert!(view.get("started_ms").is_none());
        assert!(view["exit_code"].is_null());
        assert!(view["signal"].is_null());
        event["started_ms"] = json!(-1);
        assert!(event_view(&event, "event").is_err());
    }

    #[test]
    fn watch_reconstructs_uncertainty_from_allowlisted_values() {
        let mut response = response();
        let event = &mut response["result"]["events"][0];
        event["state"] = json!("uncertain");
        event["kind"] = json!("uncertain");
        event["uncertainty_reason"] = json!("broker_check_timed_out");
        event["diagnostic"] = json!("synthetic-private diagnostic\n");
        let page = fetch(&mut |_, _| Ok(response.clone()), &route(), "fixture", None).unwrap();
        let event = &page["events"][0];
        assert_eq!(event["uncertainty_reason"], "broker_check_timed_out");
        assert_eq!(
            event["diagnostic"],
            "The configured broker launcher check timed out."
        );
        assert_eq!(event.get("exit_code"), Some(&Value::Null));
        assert_eq!(event.get("signal"), Some(&Value::Null));
        assert!(!page.to_string().contains("synthetic-private"));

        response["result"]["events"][0]["uncertainty_reason"] = json!("synthetic-private-code");
        let page = fetch(&mut |_, _| Ok(response.clone()), &route(), "fixture", None).unwrap();
        assert_eq!(page["events"][0]["uncertainty_reason"], "unrecorded");
        assert!(!page.to_string().contains("synthetic-private"));
    }

    #[test]
    fn watch_keeps_not_started_evidence_and_sanitizes_the_worker_reply() {
        let mut response = response();
        let event = &mut response["result"]["events"][0];
        event["state"] = json!("not_started");
        event["kind"] = json!("not_started");
        event["not_started_reason"] = json!("broker_check_timed_out");
        event["finished_ms"] = json!(122);
        event["exit_code"] = Value::Null;
        event["diagnostic"] = json!("synthetic-private error");
        let page = fetch(&mut |_, _| Ok(response.clone()), &route(), "fixture", None).unwrap();
        let event = &page["events"][0];
        assert_eq!(event["kind"], "not_started");
        assert_eq!(event["event_id"], page["next_cursor"]);
        assert_eq!(event["not_started_reason"], "broker_check_timed_out");
        assert_eq!(event["finished_ms"], 122);
        assert_eq!(
            event["diagnostic"],
            "The configured broker launcher check timed out."
        );
        assert_eq!(event.get("exit_code"), Some(&Value::Null));
        assert_eq!(event.get("signal"), Some(&Value::Null));
        assert!(!page.to_string().contains("synthetic-private"));

        let event = &mut response["result"]["events"][0];
        event["state"] = json!("cleaned");
        event["kind"] = json!("cleaned");
        event["discarded_failed"] = json!(true);
        let page = fetch(&mut |_, _| Ok(response.clone()), &route(), "fixture", None).unwrap();
        assert_eq!(
            page["events"][0]["not_started_reason"],
            "broker_check_timed_out"
        );
        assert_eq!(page["events"][0]["discarded_failed"], true);

        let event = &mut response["result"]["events"][0];
        event["state"] = json!("not_started");
        event["kind"] = json!("not_started");
        event["not_started_reason"] = json!("synthetic-private code");
        event["exit_code"] = json!(7);
        let page = fetch(&mut |_, _| Ok(response.clone()), &route(), "fixture", None).unwrap();
        assert!(page["events"][0].get("not_started_reason").is_none());
        assert_eq!(page["events"][0]["state"], "uncertain");
        assert_eq!(page["events"][0]["kind"], "uncertain");
        assert_eq!(page["events"][0].get("exit_code"), Some(&Value::Null));
        assert!(!page.to_string().contains("synthetic-private"));
    }

    #[test]
    fn watch_retains_incomplete_discard_for_successful_cleanup_events() {
        let mut event = response()["result"]["events"][0].clone();
        event["state"] = json!("cleaned");
        event["kind"] = json!("cleaned");
        event["exit_code"] = json!(0);
        event[crate::snapshot::DISCARDED_INCOMPLETE] = json!(true);
        event[crate::snapshot::INCOMPLETE_ABSENT] = json!(["path"]);
        let view = event_view(&event, "event").unwrap();
        assert_eq!(view[crate::snapshot::DISCARDED_INCOMPLETE], true);
        assert!(view.get(crate::snapshot::INCOMPLETE_ABSENT).is_none());
        for (field, value) in [
            ("exit_code", json!(1)),
            ("collected", json!(true)),
            ("stop_reason", json!("timeout")),
            (crate::snapshot::DISCARDED_INCOMPLETE, json!("true")),
        ] {
            let mut invalid = event.clone();
            invalid[field] = value;
            assert!(event_view(&invalid, "event").is_err(), "{invalid}");
        }
    }

    #[test]
    fn watch_keeps_prover_outcome_and_rejects_invalid_allowances() {
        let mut event = response()["result"]["events"][0].clone();
        event["state"] = json!("cancelled");
        event["kind"] = json!("cancelled");
        event["exit_code"] = Value::Null;
        event["signal"] = json!(9);
        event["stop_reason"] = json!("prover_timeout");
        assert!(event_view(&event, "event").is_err());
        for invalid in [json!(0), json!(null), json!("30"), json!(0.5), json!(-1)] {
            event["prover_timeout_seconds"] = invalid;
            assert!(event_view(&event, "event").is_err());
        }
        event["prover_timeout_seconds"] = json!(30);
        event["prover_started_ms"] = json!(100);
        event["prover_elapsed_ms"] = json!(30_000);
        event["prover_timeout_expired_ms"] = json!(30_100);
        event["prover_stop_verified_ms"] = json!(30_150);
        event["prover_outputs_sealed_ms"] = json!(30_200);
        let view = event_view(&event, "event").unwrap();
        for field in [
            "stop_reason",
            "prover_timeout_seconds",
            "prover_started_ms",
            "prover_elapsed_ms",
            "prover_timeout_expired_ms",
            "prover_stop_verified_ms",
            "prover_outputs_sealed_ms",
        ] {
            assert_eq!(view[field], event[field], "{field}");
        }
        event["kind"] = json!("collected");
        event["collected"] = json!(true);
        assert_eq!(event_view(&event, "event").unwrap()["kind"], "collected");
        event
            .as_object_mut()
            .unwrap()
            .remove("prover_stop_verified_ms");
        assert!(event_view(&event, "event").is_err());
    }

    #[test]
    fn suggests_upgrading_a_worker_that_does_not_support_watch() {
        for (reason, should_suggest_upgrade) in [
            ("missing or invalid id", true),
            ("unsupported operation", true),
            ("invalid watch cursor for this worker and submitter", false),
        ] {
            let mut transport =
                |_: &Route, _: &Value| Ok(json!({"v": 1, "ok": false, "error": reason}));
            let error =
                fetch(&mut transport, &route(), "fixture", Some("start-token")).unwrap_err();
            assert!(error.contains(reason), "{error}");
            assert_eq!(
                error.contains("sudo voff worker provision"),
                should_suggest_upgrade,
                "{error}"
            );
        }
    }
}
