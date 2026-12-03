use super::{
    controlled_file, display, hex, lease_is_live, publish_json, read_stored_receipt, snapshot,
    Config, Registry,
};
use crate::job_timing::{self, Evidence};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashSet,
    fs::{self, File},
    io::Read,
    os::unix::fs::MetadataExt,
};

pub(super) const CAPABILITY: &str = "controller_timing";
pub(super) const ADMITTED_NS: &str = "timing_admitted_ns";
pub(super) const TRACKING: &str = "execution_tracking";
const SEQUENCE: &str = "execution-sequence.json";

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ticket {
    epoch: [u8; 16],
    number: u64,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(tag = "phase", rename_all = "snake_case")]
enum Phase {
    Launching,
    Started { monotonic_ns: Option<u64> },
    Stopped { monotonic_ns: Option<u64> },
    Rejected,
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct Tracking {
    ticket: Ticket,
    phase: Phase,
}

impl Tracking {
    fn read(receipt: &Value) -> Option<Self> {
        let tracking = Self::deserialize(receipt.get(TRACKING)?).ok()?;
        (receipt[CAPABILITY] == true && receipt["claimed"] == true && tracking.ticket.number > 0)
            .then_some(tracking)
    }
}

impl Ticket {
    fn read(config: &Config) -> Option<Self> {
        let path = config.root.join(SEQUENCE);
        let file = controlled_file(&path, false).ok()?;
        let metadata = file.metadata().ok()?;
        if metadata.nlink() != 1 || metadata.len() > 1024 {
            return None;
        }
        serde_json::from_reader(file).ok()
    }

    fn allocate(registry: &Registry<'_>) -> Option<Self> {
        let config = registry.config;
        let mut ticket = if snapshot::exists(&config.root.join(SEQUENCE)).ok()? {
            Self::read(config)?
        } else {
            let mut epoch = [0; 16];
            File::open("/dev/urandom")
                .ok()?
                .read_exact(&mut epoch)
                .ok()?;
            Self { epoch, number: 0 }
        };
        ticket.number = ticket.number.checked_add(1)?;
        publish_json(&config.root, SEQUENCE, "execution-sequence.new", &ticket).ok()?;
        Some(ticket)
    }
}

pub(super) fn monotonic_ns() -> Option<u64> {
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) } != 0 {
        return None;
    }
    let seconds = u64::try_from(now.tv_sec).ok()?.checked_mul(1_000_000_000)?;
    seconds.checked_add(u64::try_from(now.tv_nsec).ok()?)
}

fn duration_ms(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    Some(end?.checked_sub(start?)? / 1_000_000)
}

pub(super) fn admit(receipt: &mut Value) {
    receipt[CAPABILITY] = json!(true);
    if receipt[job_timing::FIELD] == true {
        receipt[ADMITTED_NS] = json!(monotonic_ns());
    }
}

pub(super) fn claim(registry: &Registry<'_>, receipt: &mut Value) {
    // Reserve a launch before spawning. A controller that dies after spawn
    // and before it publishes Started leaves an unresolved slot.
    receipt[CAPABILITY] = json!(true);
    if let Some(ticket) = Ticket::allocate(registry) {
        receipt[TRACKING] = json!(Tracking {
            ticket,
            phase: Phase::Launching
        });
    }
}

fn update_phase(receipt: &mut Value, phase: Phase) {
    if let Some(tracking) = Tracking::read(receipt) {
        receipt[TRACKING] = json!(Tracking { phase, ..tracking });
    }
}

pub(super) fn reject(receipt: &mut Value) {
    update_phase(receipt, Phase::Rejected);
}

pub(super) fn stopped(receipt: &mut Value, monotonic_ns: Option<u64>) {
    update_phase(receipt, Phase::Stopped { monotonic_ns });
}

pub(super) fn evidence(receipt: &Value) -> Option<Evidence> {
    (receipt[job_timing::FIELD] == true)
        .then(|| job_timing::read(receipt).ok().flatten().unwrap_or_default())
}

fn visit(config: &Config, self_id: &str, mut visit: impl FnMut(&str, &Value) -> bool) -> bool {
    let Ok(entries) = fs::read_dir(config.root.join("control")) else {
        return false;
    };
    let mut complete = true;
    for entry in entries {
        let Ok(entry) = entry else {
            complete = false;
            continue;
        };
        let name = entry.file_name();
        let Some(id) = name.to_str().filter(|id| hex(id, 32) && *id != self_id) else {
            continue;
        };
        let covered = match read_stored_receipt(config, id) {
            Ok(Some(receipt))
                if receipt["id"] == id
                    && receipt["worker"] == config.worker
                    && receipt["account"] == config.account
                    && display(&receipt, "submitter", 120).is_ok() =>
            {
                visit(id, &receipt)
            }
            // In-progress snapshot staging may have reserved a directory.
            Ok(None) => snapshot::exists(&config.control(id).join("lease.lock")) == Ok(false),
            _ => false,
        };
        complete &= covered;
    }
    complete
}

fn terminal(receipt: &Value) -> bool {
    crate::not_started::Reason::verified_receipt(receipt).is_some()
        || matches!(
            receipt["state"].as_str(),
            Some("cancelled" | "completed" | "cleaning" | "cleaned")
        )
}

fn before_launch(receipt: &Value) -> bool {
    (receipt["claimed"].is_null() || receipt["claimed"] == false)
        && receipt["started_ms"].is_null()
        && receipt.get(TRACKING).is_none()
}

fn never_admitted(receipt: &Value) -> bool {
    matches!(
        receipt["state"].as_str(),
        Some("staged" | "cancelled" | "cleaning" | "cleaned")
    ) && receipt["accepted_ms"].is_null()
        && before_launch(receipt)
}

fn known_unstarted(receipt: &Value) -> bool {
    crate::not_started::Reason::verified_receipt(receipt).is_some()
        || never_admitted(receipt)
        || (receipt[CAPABILITY] == true
            && matches!(
                receipt["state"].as_str(),
                Some("running" | "cancelling" | "cancelled" | "uncertain" | "cleaning" | "cleaned")
            )
            && before_launch(receipt))
}

fn live(config: &Config, id: &str) -> bool {
    controlled_file(&config.control(id).join("lease.lock"), false)
        .and_then(|lease| lease_is_live(&lease).map_err(super::err))
        == Ok(true)
}

pub(super) struct Measurement {
    ticket: Option<Ticket>,
    start_coverage: bool,
    legacy_terminal: HashSet<String>,
    evidence: Evidence,
}

impl Measurement {
    pub(super) fn before_spawn(registry: &Registry<'_>, id: &str, receipt: &Value) -> Option<Self> {
        if receipt[job_timing::FIELD] != true {
            return None;
        }
        let ticket = Tracking::read(receipt).map(|tracking| tracking.ticket);
        let mut legacy_terminal = HashSet::new();
        let mut count = 0u64;
        let config = registry.config;
        let covered = visit(config, id, |peer, receipt| {
            if terminal(receipt) {
                if Tracking::read(receipt).is_none() {
                    legacy_terminal.insert(peer.to_owned());
                }
                return true;
            }
            let state = receipt["state"].as_str();
            if known_unstarted(receipt) {
                return true;
            }
            match (state, Tracking::read(receipt), ticket) {
                (
                    _,
                    Some(Tracking {
                        phase: Phase::Rejected | Phase::Stopped { .. },
                        ..
                    }),
                    _,
                ) => true,
                (
                    Some("running" | "cancelling"),
                    Some(Tracking {
                        ticket: earlier,
                        phase: Phase::Started { .. },
                    }),
                    Some(ticket),
                ) if earlier.epoch == ticket.epoch
                    && earlier.number < ticket.number
                    && receipt["started_ms"].as_u64().is_some()
                    && live(config, peer) =>
                {
                    count += 1;
                    true
                }
                _ => false,
            }
        });
        let start_coverage = covered && ticket.is_some();
        Some(Self {
            ticket,
            start_coverage,
            legacy_terminal,
            evidence: Evidence {
                other_executions_at_start: start_coverage.then_some(count),
                ..Evidence::default()
            },
        })
    }

    fn later_overlap(&self, config: &Config, id: &str, finished_ns: Option<u64>) -> Option<bool> {
        let ticket = self.ticket?;
        let limit = Ticket::read(config)?;
        let allocated = limit.number.checked_sub(ticket.number)?;
        if ticket.epoch != limit.epoch {
            return None;
        }
        let mut seen = HashSet::new();
        let mut overlap = false;
        let covered = visit(config, id, |peer, receipt| {
            match Tracking::read(receipt) {
                Some(Tracking {
                    ticket: later,
                    phase,
                }) if later.epoch == ticket.epoch => {
                    if later.number <= ticket.number {
                        return later.number < ticket.number;
                    }
                    if later.number > limit.number || !seen.insert(later.number) {
                        return false;
                    }
                    match phase {
                        Phase::Rejected => true,
                        Phase::Started { monotonic_ns } | Phase::Stopped { monotonic_ns }
                            if receipt["started_ms"].as_u64().is_some() =>
                        {
                            match monotonic_ns.zip(finished_ns) {
                                Some((start, finish)) if start < finish => {
                                    overlap = true;
                                    true
                                }
                                Some((start, finish)) => start > finish,
                                None => false,
                            }
                        }
                        _ => false,
                    }
                }
                _ => {
                    // A historic terminal job cannot start again. Any
                    // unsequenced peer that could have run leaves a gap.
                    (terminal(receipt) && self.legacy_terminal.contains(peer))
                        || known_unstarted(receipt)
                }
            }
        });
        if overlap {
            Some(true)
        } else if self.start_coverage && covered && seen.len() as u64 == allocated {
            Some(false)
        } else {
            None
        }
    }

    pub(super) fn finish(
        mut self,
        registry: &Registry<'_>,
        id: &str,
        receipt: &mut Value,
        started_ns: Option<u64>,
        finished_ns: Option<u64>,
    ) {
        self.evidence.execution_ms = duration_ms(started_ns, finished_ns);
        self.evidence.later_overlap = self.later_overlap(registry.config, id, finished_ns);
        receipt[job_timing::EVIDENCE] = json!(self.evidence);
    }
}

pub(super) fn started(
    receipt: &mut Value,
    measurement: Option<&mut Measurement>,
    started_ns: Option<u64>,
) {
    update_phase(
        receipt,
        Phase::Started {
            monotonic_ns: started_ns,
        },
    );
    if let Some(measurement) = measurement {
        measurement.evidence.admission_wait_ms =
            duration_ms(receipt[ADMITTED_NS].as_u64(), started_ns);
        receipt[job_timing::EVIDENCE] = json!(measurement.evidence);
    }
}
