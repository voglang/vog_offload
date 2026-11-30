use super::{check_identity, request, resolve_config, result, rpc, valid_id, Configured, Route};
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
};

const MAX_RETAINED_BYTES: u64 = 16 * 1024;

struct Stream<'a> {
    text: &'a str,
    bytes: u64,
    total_bytes: Option<u64>,
    retention: &'a str,
    available: bool,
}

fn stream(value: &Value) -> Option<Stream<'_>> {
    let text = value["text"].as_str()?;
    let bytes = value["bytes"].as_u64()?;
    let total_bytes = match value.get("total_bytes")? {
        Value::Null => None,
        total => Some(total.as_u64()?),
    };
    let retention = value["retention"].as_str()?;
    let available = value["available"].as_bool()?;
    let text_bytes = text.len() as u64;
    if !matches!(retention, "tail" | "prefix")
        || bytes > MAX_RETAINED_BYTES
        || total_bytes.is_some_and(|total| total < bytes)
        || (!available && (bytes != 0 || total_bytes.is_some()))
        || text_bytes > bytes * 3
        || text_bytes < bytes
    {
        return None;
    }
    // A replacement character may represent as little as one original byte.
    let replacements = text.matches('\u{fffd}').count() as u64;
    if text_bytes - replacements * 2 > bytes {
        return None;
    }
    Some(Stream {
        text,
        bytes,
        total_bytes,
        retention,
        available,
    })
}

pub(super) fn fetch(
    transport: &mut impl FnMut(&Route, &Value) -> Result<Value, String>,
    route: &Route,
    submitter: &str,
    id: &str,
) -> Result<Value, String> {
    if !valid_id(id) {
        return Err("job ID must be 32 lowercase hexadecimal characters".into());
    }
    let value = result(rpc(transport, route, json!({"v":1, "op":"logs", "id":id}))?)?;
    check_identity(&value, route, Some(submitter))?;
    if value["id"].as_str() != Some(id) {
        return Err("worker returned a different job ID".into());
    }
    for name in ["stdout", "stderr"] {
        stream(&value[name]).ok_or_else(|| format!("invalid {name} log in worker reply"))?;
    }
    Ok(value)
}

fn append_terminal_text(output: &mut String, text: &str) {
    for character in text.chars() {
        let bidi_control = matches!(
            character,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        );
        if (character.is_control() && !matches!(character, '\n' | '\t')) || bidi_control {
            output.extend(character.escape_default());
        } else {
            output.push(character);
        }
    }
}

pub(super) fn render_stream(name: &str, value: &Value) -> String {
    let Some(stream) = stream(value) else {
        return format!("{name} (invalid worker log)\n");
    };
    if !stream.available {
        return format!("{name} (unavailable)\n");
    }
    let mut output = match stream.total_bytes {
        Some(total) if total == stream.bytes => format!("{name} ({total} bytes)\n"),
        Some(total) => format!(
            "{name} ({} of {total} bytes, retained {})\n",
            stream.bytes, stream.retention
        ),
        None => format!(
            "{name} ({} bytes retained as {}, total unknown)\n",
            stream.bytes, stream.retention
        ),
    };
    append_terminal_text(&mut output, stream.text);
    if !output.ends_with('\n') {
        output.push('\n');
    }
    output
}

pub(crate) fn show(config: Option<&Path>, host: Option<&str>, id: &str) -> Result<(), String> {
    if !valid_id(id) {
        return Err("job ID must be 32 lowercase hexadecimal characters".into());
    }
    let Configured { route, .. } = resolve_config(config, host)?;
    let mut transport = request;
    let identity = result(rpc(&mut transport, &route, json!({"v":1, "op":"check"}))?)?;
    check_identity(&identity, &route, None)?;
    let submitter = identity["submitter"]
        .as_str()
        .ok_or("missing authenticated submitter")?;
    let value = fetch(&mut transport, &route, submitter, id)?;
    let mut output = io::stdout().lock();
    for name in ["stdout", "stderr"] {
        output
            .write_all(render_stream(name, &value[name]).as_bytes())
            .map_err(|error| format!("write job logs: {error}"))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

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

    fn reply() -> Value {
        json!({"v":1, "ok":true, "result":{
            "id": ID, "worker":"fixture-worker", "account":"voffworker", "submitter":"fixture",
            "stdout":{"text":"tail\n", "bytes":5, "total_bytes":40, "retention":"tail", "available":true},
            "stderr":{"text":"", "bytes":0, "total_bytes":null, "retention":"tail", "available":false}
        }})
    }

    #[test]
    fn fetch_requests_a_single_job_and_verifies_the_response_identity() {
        let route = route();
        let reply = reply();
        let mut transport = |selected: &Route, request: &Value| {
            assert_eq!(selected, &route);
            assert_eq!(request, &json!({"v":1, "op":"logs", "id":ID}));
            Ok(reply.clone())
        };
        assert_eq!(
            fetch(&mut transport, &route, "fixture", ID).unwrap(),
            reply["result"]
        );
        for field in ["id", "worker", "account", "submitter"] {
            let mut bad = reply.clone();
            bad["result"][field] = json!("unrelated");
            assert!(fetch(&mut |_, _| Ok(bad.clone()), &route, "fixture", ID).is_err());
        }
        let mut unexpected = |_: &Route, _: &Value| panic!("invalid job ID reached transport");
        assert!(fetch(&mut unexpected, &route, "fixture", "bad-id").is_err());
    }

    #[test]
    fn fetch_rejects_invalid_streams_before_exposing_either_stream() {
        let route = route();
        for (field, invalid) in [
            ("bytes", json!(MAX_RETAINED_BYTES + 1)),
            ("bytes", json!(4)),
            ("total_bytes", json!(4)),
            ("total_bytes", json!("40")),
            ("retention", json!("all")),
            ("available", json!(false)),
        ] {
            let mut bad = reply();
            bad["result"]["stdout"][field] = invalid;
            let error = fetch(&mut |_, _| Ok(bad.clone()), &route, "fixture", ID).unwrap_err();
            assert!(error.contains("invalid stdout log"), "{field}: {error}");
        }
        let mut bad = reply();
        bad["result"]["stderr"]
            .as_object_mut()
            .unwrap()
            .remove("total_bytes");
        let error = fetch(&mut |_, _| Ok(bad.clone()), &route, "fixture", ID).unwrap_err();
        assert!(error.contains("invalid stderr log"), "{error}");

        let mut lossy = reply();
        lossy["result"]["stdout"]["text"] = json!("�".repeat(MAX_RETAINED_BYTES as usize));
        lossy["result"]["stdout"]["bytes"] = json!(MAX_RETAINED_BYTES);
        lossy["result"]["stdout"]["total_bytes"] = json!(MAX_RETAINED_BYTES);
        assert!(fetch(&mut |_, _| Ok(lossy.clone()), &route, "fixture", ID).is_ok());
    }

    #[test]
    fn rendering_preserves_lines_and_escapes_control_characters() {
        let text = "line\n\t\u{1b}[31m\r\u{7}\u{8}\u{9b}\u{202e}end";
        let value = json!({
            "text":text, "bytes":text.len(), "total_bytes":null, "retention":"prefix", "available":true
        });
        assert_eq!(
            render_stream("stderr", &value),
            format!("stderr ({} bytes retained as prefix, total unknown)\nline\n\t\\u{{1b}}[31m\\r\\u{{7}}\\u{{8}}\\u{{9b}}\\u{{202e}}end\n", text.len())
        );
        let reply = reply();
        assert_eq!(
            render_stream("stdout", &reply["result"]["stdout"]),
            "stdout (5 of 40 bytes, retained tail)\ntail\n"
        );
        assert_eq!(
            render_stream("stderr", &reply["result"]["stderr"]),
            "stderr (unavailable)\n"
        );
    }
}
