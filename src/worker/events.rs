use super::{
    cancel, collected, controlled_file, display, err, field, hex, millis, private_dir,
    publish_json, read_receipt, read_stored_receipt, reconcile, snapshot, timing, write_receipt,
    Config, Registry,
};
use crate::job_deadline;
use crate::job_timing;
use crate::not_started::Reason as NotStarted;
use crate::prover_status::ProverStatus;
use crate::snapshot::{COLLECTION_VERIFIED_MS, DISCARDED_INCOMPLETE, OUTPUT_SEALED_MS};
use crate::uncertainty::Reason as Uncertainty;
use crate::watch::MAX_EVENTS_PER_PAGE;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

pub(super) const HISTORY: &str = "event_history";

fn reported_collection(receipt: &Value) -> bool {
    if receipt[OUTPUT_SEALED_MS].is_u64() {
        return receipt[COLLECTION_VERIFIED_MS].is_u64();
    }
    // Legacy receipts used the collection indicator for a sealed manifest.
    collected(receipt)
}

#[derive(Serialize, Deserialize)]
struct StreamState {
    epoch: [u8; 32],
    sequence: u64,
    head: String,
}

// A registry guard serializes all readers and writers of the stream state.
struct Stream {
    directory: PathBuf,
    scope: String,
    state: StreamState,
}

impl Stream {
    fn load(registry: &Registry<'_>, submitter: &str) -> Result<Self, String> {
        let config = registry.config;
        let directory = config.root.join("event-streams");
        private_dir(&directory, true)?;
        let identity = serde_json::to_vec(&[&config.worker, &config.account, submitter])
            .map_err(|e| e.to_string())?;
        let scope = format!("{:x}", Sha256::digest(identity));
        let path = directory.join(format!("{scope}.json"));
        if snapshot::exists(&path)? {
            let file = controlled_file(&path, false)?;
            let metadata = file.metadata().map_err(err)?;
            if metadata.nlink() != 1 {
                return Err("unsafe watch stream file".into());
            }
            if metadata.len() > 4096 {
                return Err("watch stream file exceeds its size limit".into());
            }
            let state =
                serde_json::from_reader(file).map_err(|e| format!("invalid watch stream: {e}"))?;
            let stream = Self {
                directory,
                scope,
                state,
            };
            if stream.state.head != stream.cursor(stream.state.sequence) {
                return Err("watch stream failed its integrity check".into());
            }
            return Ok(stream);
        }
        // A missing stream file may be a fresh state directory or a damaged
        // installation. Refuse to start a new epoch over retained history.
        visit_receipts(config, submitter, |_, receipt| {
            if receipt.get(HISTORY).is_some() {
                return Err("watch stream is missing for retained events".into());
            }
            Ok(())
        })?;
        let mut epoch = [0; 32];
        File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut epoch))
            .map_err(err)?;
        let mut stream = Self {
            directory,
            scope,
            state: StreamState {
                epoch,
                sequence: 0,
                head: String::new(),
            },
        };
        stream.save()?;
        Ok(stream)
    }

    fn save(&mut self) -> Result<(), String> {
        self.state.head = self.cursor(self.state.sequence);
        publish_json(
            &self.directory,
            &format!("{}.json", self.scope),
            &format!("{}.new", self.scope),
            &self.state,
        )
    }

    fn cursor(&self, sequence: u64) -> String {
        let mut hash = Sha256::new();
        hash.update(self.scope.as_bytes());
        hash.update(sequence.to_be_bytes());
        // The input is fixed-width and ends with the private epoch key.
        hash.update(self.state.epoch);
        let tag = format!("{:x}", hash.finalize());
        format!("{sequence:016x}{}", &tag[..48])
    }

    fn position(&self, cursor: &str) -> Result<u64, String> {
        let invalid = "invalid watch cursor for this worker and submitter";
        if !hex(cursor, 64) {
            return Err(invalid.into());
        }
        let sequence = u64::from_str_radix(&cursor[..16], 16).map_err(|_| invalid)?;
        if sequence > self.state.sequence || cursor != self.cursor(sequence) {
            return Err(invalid.into());
        }
        Ok(sequence)
    }

    fn epoch_fingerprint(&self) -> String {
        format!("{:x}", Sha256::digest(self.state.epoch))
    }

    fn history(&self, receipt: &Value) -> Result<Option<History>, String> {
        let Some(stored) = receipt.get(HISTORY) else {
            return Ok(None);
        };
        let history: History =
            serde_json::from_value(stored.clone()).map_err(|_| "invalid watch history")?;
        let mut previous = 0;
        for event in &history.events {
            if event.sequence <= previous || event.sequence > self.state.sequence {
                return Err("watch history is outside the retained event sequence".into());
            }
            previous = event.sequence;
        }
        if history.epoch != self.epoch_fingerprint() || history.events.is_empty() {
            return Err("watch history does not match the event stream".into());
        }
        Ok(Some(history))
    }

    fn update(
        &mut self,
        config: &Config,
        id: &str,
        previous: Option<&Value>,
        receipt: &Value,
    ) -> Result<History, String> {
        let retained = previous
            .map(|prior| self.history(prior))
            .transpose()?
            .flatten();
        let mut history = retained.unwrap_or_else(|| History {
            epoch: self.epoch_fingerprint(),
            events: Vec::new(),
        });
        let before = self.state.sequence;
        if let Some(prior) = previous {
            // On upgrade, establish the one state the old receipt actually
            // recorded. If an old controller later changes that state, this
            // also records its newly observed receipt as a baseline.
            if history
                .events
                .last()
                .is_none_or(|last| !last.matches(prior))
            {
                self.append(&mut history, EventKind::Baseline, prior)?;
            }
        }
        if previous.is_none_or(|prior| prior["state"] != receipt["state"]) {
            self.append(&mut history, EventKind::Transition, receipt)?;
        }
        if previous.is_some_and(|prior| !reported_collection(prior)) && reported_collection(receipt)
        {
            self.append(&mut history, EventKind::Collected, receipt)?;
        } else if previous.is_some_and(|prior| {
            prior[OUTPUT_SEALED_MS] != receipt[OUTPUT_SEALED_MS]
                || prior[COLLECTION_VERIFIED_MS] != receipt[COLLECTION_VERIFIED_MS]
        }) {
            self.append(&mut history, EventKind::Baseline, receipt)?;
        }
        if self.state.sequence != before {
            // Reserve IDs durably before publishing a receipt. An interruption
            // here leaves a gap. A visible receipt always has its whole history.
            self.save()?;
        }
        let mut persisted = receipt.clone();
        persisted[HISTORY] = serde_json::to_value(&history).map_err(|e| e.to_string())?;
        write_receipt(&config.control(id), &persisted)?;
        Ok(history)
    }

    fn append(
        &mut self,
        history: &mut History,
        kind: EventKind,
        receipt: &Value,
    ) -> Result<(), String> {
        self.state.sequence = self
            .state
            .sequence
            .checked_add(1)
            .ok_or("watch sequence exhausted")?;
        let state = State::read(receipt)?;
        let not_started_reason = NotStarted::verified_receipt(receipt);
        history.events.push(Event {
            sequence: self.state.sequence,
            kind,
            state,
            observed_ms: millis(),
            started_ms: state.cancellation_start(receipt),
            exit_code: outcome(receipt, "exit_code"),
            signal: outcome(receipt, "signal"),
            timeout_seconds: receipt[job_deadline::FIELD].as_u64(),
            prover: ProverStatus::read(receipt)?,
            timing: timing::evidence(receipt),
            stop_reason: cancel::StopReason::read(receipt),
            uncertainty_reason: match state {
                State::Uncertain => {
                    Some(Uncertainty::read(receipt).unwrap_or(Uncertainty::Unrecorded))
                }
                _ => None,
            },
            not_started_reason,
            finished_ms: not_started_reason.and(receipt["finished_ms"].as_u64()),
            discarded_incomplete: (receipt[DISCARDED_INCOMPLETE] == true).then_some(true),
            collected: reported_collection(receipt),
            output_sealed_ms: receipt[OUTPUT_SEALED_MS].as_u64(),
            collection_verified_ms: receipt[COLLECTION_VERIFIED_MS].as_u64(),
        });
        Ok(())
    }
}

fn outcome(receipt: &Value, key: &str) -> Option<i32> {
    if matches!(receipt["state"].as_str(), Some("uncertain" | "not_started")) {
        return None;
    }
    receipt[key]
        .as_i64()
        .and_then(|value| i32::try_from(value).ok())
}

#[derive(Serialize, Deserialize)]
struct History {
    epoch: String,
    events: Vec<Event>,
}

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    Staged,
    Running,
    Cancelling,
    Cancelled,
    Completed,
    Uncertain,
    NotStarted,
    Cleaning,
    Cleaned,
}

impl State {
    fn read(receipt: &Value) -> Result<Self, String> {
        if receipt["state"] == "not_started" && NotStarted::verified_receipt(receipt).is_none() {
            return Ok(Self::Uncertain);
        }
        serde_json::from_value(receipt["state"].clone())
            .map_err(|_| "invalid receipt state for watch".into())
    }

    fn cancellation_start(self, receipt: &Value) -> Option<u64> {
        match self {
            Self::Cancelling | Self::Cancelled => receipt["started_ms"].as_u64(),
            _ => None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EventKind {
    Transition,
    Baseline,
    Collected,
}

#[derive(Serialize, Deserialize)]
struct Event {
    sequence: u64,
    kind: EventKind,
    state: State,
    observed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    started_ms: Option<u64>,
    exit_code: Option<i32>,
    signal: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timeout_seconds: Option<u64>,
    #[serde(flatten)]
    prover: ProverStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timing: Option<job_timing::Evidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stop_reason: Option<cancel::StopReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    uncertainty_reason: Option<Uncertainty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_started_reason: Option<NotStarted>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    finished_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discarded_incomplete: Option<bool>,
    collected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_sealed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collection_verified_ms: Option<u64>,
}

impl Event {
    fn matches(&self, receipt: &Value) -> bool {
        State::read(receipt).is_ok_and(|state| self.state == state)
            && self.collected == reported_collection(receipt)
            && self.output_sealed_ms == receipt[OUTPUT_SEALED_MS].as_u64()
            && self.collection_verified_ms == receipt[COLLECTION_VERIFIED_MS].as_u64()
            && self.started_ms == self.state.cancellation_start(receipt)
            && self.timeout_seconds == receipt[job_deadline::FIELD].as_u64()
            && ProverStatus::read(receipt).is_ok_and(|prover| self.prover == prover)
            && self.timing == timing::evidence(receipt)
            && self.stop_reason == cancel::StopReason::read(receipt)
            && self.not_started_reason == NotStarted::verified_receipt(receipt)
            && (self.discarded_incomplete == Some(true)) == (receipt[DISCARDED_INCOMPLETE] == true)
            && (self.not_started_reason.is_none()
                || self.finished_ms == receipt["finished_ms"].as_u64())
            && (self.state == State::Uncertain
                || (self.exit_code == outcome(receipt, "exit_code")
                    && self.signal == outcome(receipt, "signal")))
    }

    fn view(&self, stream: &Stream, id: &str, receipt: &Value) -> Value {
        let mut view = json!({
            "event_id": stream.cursor(self.sequence),
            "job_id": id,
            "kind": match self.kind {
                EventKind::Transition => json!(self.state),
                EventKind::Baseline => json!("baseline"),
                EventKind::Collected => json!("collected"),
            },
            "state": self.state,
            "observed_ms": self.observed_ms,
            "exit_code": self.exit_code,
            "signal": self.signal,
            "collected": self.collected,
            "topic": display(receipt, "topic", 120).ok(),
            "reason": display(receipt, "reason", 480).ok(),
            "requested_by": display(receipt, "requested_by", 120).ok(),
        });
        if let Some(sealed_ms) = self.output_sealed_ms {
            view[OUTPUT_SEALED_MS] = json!(sealed_ms);
        }
        if let Some(verified_ms) = self.collection_verified_ms {
            view[COLLECTION_VERIFIED_MS] = json!(verified_ms);
        }
        if self.discarded_incomplete == Some(true) {
            view[DISCARDED_INCOMPLETE] = json!(true);
        }
        if let Some(started_ms) = self.started_ms {
            view["started_ms"] = json!(started_ms);
        }
        if let Some(timeout_seconds) = self.timeout_seconds {
            view[job_deadline::FIELD] = json!(timeout_seconds);
        }
        self.prover.expose(&mut view);
        job_timing::expose(self.timing, &mut view);
        if let Some(stop_reason) = self.stop_reason {
            view[cancel::STOP_REASON] = json!(stop_reason);
        }
        if self.state == State::Uncertain {
            self.uncertainty_reason
                .or_else(|| Uncertainty::read(receipt))
                .unwrap_or(Uncertainty::Unrecorded)
                .expose(&mut view);
        }
        if let Some((reason, finished_ms)) = self.not_started_reason.zip(self.finished_ms) {
            view["finished_ms"] = json!(finished_ms);
            if matches!(self.state, State::Cleaning | State::Cleaned) {
                view["discarded_failed"] = json!(true);
            }
            reason.expose(&mut view);
        } else if self.state == State::NotStarted {
            view["state"] = json!(State::Uncertain);
            if matches!(self.kind, EventKind::Transition) {
                view["kind"] = json!(State::Uncertain);
            }
            Uncertainty::Unrecorded.expose(&mut view);
        }
        view
    }
}

fn visit_receipts(
    config: &Config,
    submitter: &str,
    mut visit: impl FnMut(&str, Value) -> Result<(), String>,
) -> Result<(), String> {
    for entry in fs::read_dir(config.root.join("control")).map_err(err)? {
        let name = entry.map_err(err)?.file_name();
        let Some(id) = name.to_str().filter(|id| hex(id, 32)) else {
            continue;
        };
        let Some(receipt) =
            read_stored_receipt(config, id).map_err(|_| "could not read watch receipts")?
        else {
            continue;
        };
        if receipt["submitter"] == submitter
            && receipt["worker"] == config.worker
            && receipt["account"] == config.account
            && receipt["id"] == id
        {
            visit(id, receipt)?;
        }
    }
    Ok(())
}

pub(super) fn publish(registry: &Registry<'_>, id: &str, receipt: &Value) -> Result<(), String> {
    let config = registry.config;
    let submitter = field(receipt, "submitter")?;
    let mut stream = Stream::load(registry, submitter)?;
    let previous = if snapshot::exists(&config.control(id).join("receipt.json"))? {
        let prior = read_receipt(config, id)?;
        if prior["submitter"] != submitter {
            return Err("job is unavailable to this submitter and worker".into());
        }
        Some(prior)
    } else {
        None
    };
    stream.update(config, id, previous.as_ref(), receipt)?;
    Ok(())
}

pub(super) fn watch(
    registry: &Registry<'_>,
    submitter: &str,
    request: &Value,
) -> Result<Value, String> {
    let config = registry.config;
    let mut stream = Stream::load(registry, submitter)?;
    let after = match request.get("after") {
        Some(cursor) => stream.position(cursor.as_str().ok_or("invalid watch cursor")?)?,
        None => 0,
    };
    let mut page = BTreeMap::new();
    visit_receipts(config, submitter, |id, previous| {
        let mut receipt = previous.clone();
        let changed = reconcile(config, submitter, id, &mut receipt)?;
        // A detached controller from before the upgrade can still write a
        // stale legacy receipt. Establish its baseline after its lease ends.
        if receipt["state"] == "running" && previous.get(HISTORY).is_none() {
            return Ok(());
        }
        let history = match stream.history(&previous)? {
            Some(history)
                if !changed
                    && history
                        .events
                        .last()
                        .is_some_and(|event| event.matches(&receipt)) =>
            {
                history
            }
            _ => stream.update(config, id, Some(&previous), &receipt)?,
        };
        for event in history.events.iter().filter(|event| event.sequence > after) {
            if page.len() > MAX_EVENTS_PER_PAGE
                && page
                    .last_key_value()
                    .is_some_and(|(last, _)| event.sequence > *last)
            {
                continue;
            }
            if page
                .insert(event.sequence, event.view(&stream, id, &receipt))
                .is_some()
            {
                return Err("duplicate watch event sequence".into());
            }
            if page.len() > MAX_EVENTS_PER_PAGE + 1 {
                page.pop_last();
            }
        }
        Ok(())
    })?;
    let has_more = page.len() > MAX_EVENTS_PER_PAGE;
    if has_more {
        page.pop_last();
    }
    let next = page
        .last_key_value()
        .map_or(after, |(&sequence, _)| sequence);
    let events: Vec<_> = page.into_values().collect();
    Ok(json!({
        "worker": config.worker, "account": config.account, "submitter": submitter,
        "events": events, "next_cursor": stream.cursor(next), "has_more": has_more,
    }))
}
