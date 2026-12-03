use super::{
    controlled_file, err, millis, owned_receipt, registry, result, stage_lock, Config, Registry,
};
use crate::proof_room::{TIMER_ENV, TIMER_GO, TIMER_READY};
use crate::uncertainty::Reason as Uncertainty;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fs::{self, File, Metadata};
use std::io::{self, Read, Write};
use std::num::NonZeroU64;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

#[cfg(target_os = "macos")]
mod macos_session;

// Only a controller from an accepting binary that understands cancelling
// may be asked to stop. A previous controller can still be running after
// the worker entry point has been upgraded.
pub(super) const CONTROLLER_CAPABILITY: &str = "controller_cancellation";
pub(super) const STOP_REASON: &str = "stop_reason";
const POLL: Duration = Duration::from_millis(100);
const TERM_GRACE: Duration = Duration::from_millis(500);
const STOP_LIMIT: Duration = Duration::from_secs(5);

#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum StopReason {
    Timeout,
    ProverTimeout,
}

impl StopReason {
    pub(super) fn read(receipt: &Value) -> Option<Self> {
        Self::deserialize(&receipt[STOP_REASON]).ok()
    }
}

pub(super) fn request(config: &Config, submitter: &str, id: &str) -> Result<Value, String> {
    // A staged snapshot can be discarded under the staging lock. Acquire
    // that lock before the registry, matching discard and dispatch.
    let before = owned_receipt(config, submitter, id)?;
    let _stage = (before["state"] == "staged")
        .then(|| stage_lock(&config.control(id), false))
        .transpose()?;
    let registry = registry(config)?;
    let mut receipt = registry.observe(submitter, id)?;
    match receipt["state"].as_str() {
        Some("staged") => {
            receipt["cancel_requested_ms"] = json!(millis());
            publish_cancelled(&registry, id, &mut receipt)?;
        }
        Some("running") => {
            if receipt[CONTROLLER_CAPABILITY] != true {
                return Err("the running controller predates job cancellation".into());
            }
            receipt["cancel_requested_ms"] = json!(millis());
            receipt["state"] = json!("cancelling");
            registry.publish(id, &receipt)?;
        }
        _ => {}
    }
    Ok(result(&receipt))
}

pub(super) fn publish_cancelled(
    registry: &Registry<'_>,
    id: &str,
    receipt: &mut Value,
) -> Result<(), String> {
    record_cancelled(receipt);
    registry.publish(id, receipt)
}

pub(super) fn record_cancelled(receipt: &mut Value) {
    receipt["state"] = json!("cancelled");
    receipt["finished_ms"] = json!(millis());
}

pub(super) fn spawn(command: &mut Command) -> io::Result<Child> {
    // An independent session permits only the launcher's descendants to
    // join the job's groups. The controller remains outside it.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn()
}

pub(super) struct ObservedExit<'a> {
    pub(super) registry: Registry<'a>,
    pub(super) receipt: Value,
    pub(super) finished: u64,
    pub(super) finished_ns: Option<u64>,
    pub(super) native: ExitStatus,
}

pub(super) struct Deadline {
    started: Instant,
    limit: Duration,
}

impl Deadline {
    pub(super) fn start(seconds: NonZeroU64) -> Self {
        Self {
            started: Instant::now(),
            limit: Duration::from_secs(seconds.get()),
        }
    }

    fn remaining(&self) -> Duration {
        self.limit.saturating_sub(self.started.elapsed())
    }
}

pub(super) enum ExecutionDeadline {
    Job(Deadline),
    Prover(ProverTimer),
}

pub(super) struct ProverTimer {
    channel: Option<UnixStream>,
    limit: NonZeroU64,
    start: Option<(u64, Deadline)>,
    elapsed_ms: Option<u64>,
    expired_ms: Option<u64>,
}

impl ProverTimer {
    pub(super) fn attach(command: &mut Command, limit: NonZeroU64) -> io::Result<Self> {
        let (controller, supervisor) = UnixStream::pair()?;
        controller.set_nonblocking(true)?;
        command
            .stdin(Stdio::from(OwnedFd::from(supervisor)))
            .env(TIMER_ENV, "1");
        Ok(Self {
            channel: Some(controller),
            limit,
            start: None,
            elapsed_ms: None,
            expired_ms: None,
        })
    }

    fn arm(&mut self) -> io::Result<()> {
        let Some(channel) = &mut self.channel else {
            return Ok(());
        };
        let mut request = [0];
        match channel.read(&mut request) {
            Ok(0) => {}
            Ok(1) if request == TIMER_READY => {
                let start = (millis(), Deadline::start(self.limit));
                match channel.write_all(&TIMER_GO) {
                    Ok(()) => self.start = Some(start),
                    Err(error) if error.kind() == io::ErrorKind::BrokenPipe => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(_) => return Err(io::Error::other("invalid proof-room timing handshake")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                return Ok(())
            }
            Err(error) => return Err(error),
        }
        self.channel = None;
        Ok(())
    }

    fn remaining(&self) -> Option<Duration> {
        if self.elapsed_ms.is_some() {
            return None;
        }
        self.start
            .as_ref()
            .map(|(_, deadline)| deadline.remaining())
    }

    fn stop(&mut self) {
        if let Some((_, deadline)) = &self.start {
            self.elapsed_ms.get_or_insert_with(|| {
                deadline.started.elapsed().as_millis().min(u64::MAX as u128) as u64
            });
        }
    }

    fn record(&self, receipt: &mut Value) {
        if let Some((started_ms, _)) = &self.start {
            receipt["prover_started_ms"] = json!(started_ms);
        }
        if let Some(elapsed_ms) = self.elapsed_ms {
            receipt["prover_elapsed_ms"] = json!(elapsed_ms);
        }
        if let Some(expired_ms) = self.expired_ms {
            receipt["prover_timeout_expired_ms"] = json!(expired_ms);
        }
    }
}

pub(super) fn monitor<'a>(
    config: &'a Config,
    id: &str,
    submitter: &str,
    launcher: &mut Child,
    proof_room: bool,
    deadline: Option<ExecutionDeadline>,
    logs_drained: impl Fn() -> bool,
) -> Result<Option<ObservedExit<'a>>, String> {
    let (deadline, mut prover) = match deadline {
        Some(ExecutionDeadline::Job(deadline)) => (Some(deadline), None),
        Some(ExecutionDeadline::Prover(timer)) => (None, Some(timer)),
        None => (None, None),
    };
    let group = libc::pid_t::try_from(launcher.id())
        .ok()
        .filter(|pid| *pid > 1)
        .ok_or("invalid launcher process group")?;
    let receipt_path = config.control(id).join("receipt.json");
    let mut observed: Option<(Metadata, File)> = None;
    let mut launcher_exited = false;
    let mut cancelling = false;
    let mut cancelling_since: Option<Instant> = None;
    let mut forced = false;
    let mut stopped = false;
    let mut proof_cleanup_since: Option<Instant> = None;
    let record_uncertain = |reason, detail: Option<&str>, prover: Option<&ProverTimer>| {
        let registry = registry(config)?;
        let mut receipt = owned_receipt(config, submitter, id)?;
        if let Some(prover) = prover {
            prover.record(&mut receipt);
        }
        registry.uncertain(id, &mut receipt, reason, detail)?;
        Ok(None)
    };

    loop {
        if !launcher_exited {
            match exited(group) {
                Ok(exited) => launcher_exited = exited,
                Err(error) => {
                    return record_uncertain(
                        Uncertainty::LauncherExitObservationFailed,
                        Some(&error.to_string()),
                        prover.as_ref(),
                    );
                }
            }
        }

        // Receipt replacements are atomic. Take the registry only to
        // commit an outcome, then check for a concurrently accepted cancel.
        if !cancelling {
            let current = fs::symlink_metadata(&receipt_path).map_err(err)?;
            if observed.as_ref().is_none_or(|(previous, _)| {
                previous.dev() != current.dev() || previous.ino() != current.ino()
            }) {
                // Keep the observed inode open so it can't be reused between
                // polls. owned_receipt reads this version or a later one.
                let file = controlled_file(&receipt_path, false)?;
                let metadata = file.metadata().map_err(err)?;
                cancelling = owned_receipt(config, submitter, id)?["state"] == "cancelling";
                observed = Some((metadata, file));
            }
        }
        if let Some(timer) = &mut prover {
            if launcher_exited {
                timer.stop();
            } else if !cancelling {
                if let Err(error) = timer.arm() {
                    let _ = stop_job_processes(group, libc::SIGKILL);
                    return record_uncertain(
                        Uncertainty::ExecutionPreparationFailed,
                        Some(&format!("proof-room timing handshake failed: {error}")),
                        Some(timer),
                    );
                }
            }
            if !forced
                && timer
                    .remaining()
                    .is_some_and(|remaining| remaining.is_zero())
            {
                match exited(group) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) => {
                        return record_uncertain(
                            Uncertainty::LauncherExitObservationFailed,
                            Some(&error.to_string()),
                            Some(timer),
                        )
                    }
                }
                // No TERM grace at the prover cutoff. Signal before acquiring
                // the registry lock so other job operations cannot delay it.
                timer.expired_ms = Some(millis());
                timer.stop();
                stopped = false;
                if let Err(error) = stop_job_processes(group, libc::SIGKILL) {
                    return record_uncertain(
                        Uncertainty::ProcessGroupStopFailed,
                        Some(&format!(
                            "could not stop the proof-room prover at expiry: {error}"
                        )),
                        Some(timer),
                    );
                }
                forced = true;
                cancelling_since = Some(Instant::now());
                if !cancelling {
                    let registry = registry(config)?;
                    let mut receipt = owned_receipt(config, submitter, id)?;
                    match receipt["state"].as_str() {
                        Some("running") => {
                            timer.record(&mut receipt);
                            receipt["state"] = json!("cancelling");
                            receipt[STOP_REASON] = json!(StopReason::ProverTimeout);
                            registry.publish(id, &receipt)?;
                        }
                        Some("cancelling") => {}
                        _ => return Err("execution receipt changed unexpectedly".into()),
                    }
                    cancelling = true;
                }
            }
        }
        let drained = logs_drained();
        if cancelling {
            let started = match cancelling_since {
                Some(started) => started,
                None => {
                    stopped = false;
                    if let Err(error) = stop_job_processes(group, libc::SIGTERM) {
                        return record_uncertain(
                            Uncertainty::ProcessGroupStopFailed,
                            Some(&format!("could not stop job process group: {error}")),
                            prover.as_ref(),
                        );
                    }
                    *cancelling_since.insert(Instant::now())
                }
            };
            if !forced && started.elapsed() >= TERM_GRACE {
                if let Err(error) = stop_job_processes(group, libc::SIGKILL) {
                    return record_uncertain(
                        Uncertainty::ProcessGroupStopFailed,
                        Some(&format!(
                            "could not force job process group to stop: {error}"
                        )),
                        prover.as_ref(),
                    );
                }
                forced = true;
            }
        }
        if proof_room && launcher_exited && !cancelling && proof_cleanup_since.is_none() {
            // The managed proof supervisor's exit completes the workload.
            // Its tool descendants must stop before we publish or collect.
            stopped = false;
            if let Err(error) = stop_job_processes(group, libc::SIGKILL) {
                return record_uncertain(
                    Uncertainty::ProcessGroupStopFailed,
                    Some(&format!("could not stop proof-room descendants: {error}")),
                    prover.as_ref(),
                );
            }
            proof_cleanup_since = Some(Instant::now());
        }
        // The launcher can exit and close every pipe while a child keeps
        // working. Keep its PID reserved until the group has stopped so a
        // concurrent cancellation can still signal the same group.
        let ready_to_check_group = if cancelling {
            forced
        } else {
            drained || proof_cleanup_since.is_some()
        };
        if launcher_exited && !stopped && ready_to_check_group {
            let result = if cancelling || proof_cleanup_since.is_some() {
                job_processes_stopped(group)
            } else {
                group_stopped(group)
            };
            match result {
                Ok(confirmed) => stopped = confirmed,
                Err(error) => {
                    return record_uncertain(
                        Uncertainty::ProcessGroupVerificationFailed,
                        Some(&error.to_string()),
                        prover.as_ref(),
                    );
                }
            }
        }
        if !cancelling
            && !(stopped && drained)
            && proof_cleanup_since.is_none()
            && deadline
                .as_ref()
                .is_some_and(|deadline| deadline.remaining().is_zero())
        {
            let registry = registry(config)?;
            let mut receipt = owned_receipt(config, submitter, id)?;
            match receipt["state"].as_str() {
                Some("running") => {
                    // Time spent acquiring the registry can span the native
                    // exit. Recheck before committing the deadline stop.
                    let naturally_done = (|| {
                        launcher_exited = launcher_exited || exited(group)?;
                        if launcher_exited && !proof_room && logs_drained() && !stopped {
                            stopped = group_stopped(group)?;
                        }
                        Ok::<_, io::Error>(
                            launcher_exited && (proof_room || stopped && logs_drained()),
                        )
                    })();
                    match naturally_done {
                        Ok(true) => continue,
                        Ok(false) => {}
                        Err(error) => {
                            let reason = if launcher_exited {
                                Uncertainty::ProcessGroupVerificationFailed
                            } else {
                                Uncertainty::LauncherExitObservationFailed
                            };
                            registry.uncertain(
                                id,
                                &mut receipt,
                                reason,
                                Some(&error.to_string()),
                            )?;
                            return Ok(None);
                        }
                    }
                    receipt["state"] = json!("cancelling");
                    receipt[STOP_REASON] = json!(StopReason::Timeout);
                    receipt["timeout_expired_ms"] = json!(millis());
                    registry.publish(id, &receipt)?;
                }
                Some("cancelling") => {}
                _ => return Err("execution receipt changed unexpectedly".into()),
            }
            cancelling = true;
            continue;
        }
        if let Some(started) = cancelling_since {
            if started.elapsed() >= STOP_LIMIT && !(stopped && drained) {
                let reason = if stopped {
                    Uncertainty::CancellationLogsOpen
                } else {
                    Uncertainty::CancellationDeadlineExceeded
                };
                return record_uncertain(reason, None, prover.as_ref());
            }
        }

        if !cancelling
            && !(stopped && drained)
            && proof_cleanup_since.is_some_and(|started| started.elapsed() >= STOP_LIMIT)
        {
            return record_uncertain(
                Uncertainty::ProcessGroupStopFailed,
                Some("proof-room descendants or logs remained open after supervisor exit"),
                prover.as_ref(),
            );
        }

        if stopped && drained {
            let finished = millis();
            let finished_ns = super::timing::monotonic_ns();
            let registry = registry(config)?;
            let mut receipt = owned_receipt(config, submitter, id)?;
            if receipt["state"] == "cancelling" && !cancelling {
                // Cancellation was accepted after the last observation.
                // Finish stopping its session before reaping the launcher.
                continue;
            }
            if let Some(timer) = &prover {
                timer.record(&mut receipt);
            }
            match receipt["state"].as_str() {
                Some("running" | "cancelling") => {}
                _ => return Err("execution receipt changed unexpectedly".into()),
            }
            let native = match launcher.wait() {
                Ok(status) => status,
                Err(error) => {
                    registry.uncertain(
                        id,
                        &mut receipt,
                        Uncertainty::LauncherReapFailed,
                        Some(&error.to_string()),
                    )?;
                    return Ok(None);
                }
            };
            return Ok(Some(ObservedExit {
                registry,
                receipt,
                finished,
                finished_ns,
                native,
            }));
        }
        let delay = match &deadline {
            Some(deadline) if !cancelling && proof_cleanup_since.is_none() => {
                POLL.min(deadline.remaining())
            }
            _ => POLL,
        };
        let delay = prover
            .as_ref()
            .and_then(ProverTimer::remaining)
            .map_or(delay, |remaining| delay.min(remaining));
        std::thread::sleep(delay);
    }
}

fn exited(pid: libc::pid_t) -> io::Result<bool> {
    // WNOWAIT observes the exit without releasing the child PID. Keep it
    // reserved until the last possible group signal, even while draining
    // logs after the launcher has exited.
    loop {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        let flags = libc::WEXITED | libc::WNOHANG | libc::WNOWAIT;
        if unsafe { libc::waitid(libc::P_PID, pid as libc::id_t, &mut info, flags) } == 0 {
            return Ok(unsafe { info.si_pid() } == pid);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn group_signal(group: libc::pid_t, code: libc::c_int) -> io::Result<bool> {
    if unsafe { libc::killpg(group, code) } == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        return Ok(false);
    }
    Err(error)
}

pub(super) fn request_stop(group: libc::pid_t, code: libc::c_int) -> io::Result<()> {
    // The group is the launcher's own session and its leader is unreaped.
    // Darwin can return EPERM when the remaining group members are zombies.
    // Verify whether any live group members remain independently.
    match group_signal(group, code) {
        Ok(_) => Ok(()),
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => Ok(()),
        Err(error) => Err(error),
    }
}

fn stop_job_processes(group: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    request_stop(group, signal)?;
    #[cfg(target_os = "macos")]
    macos_session::signal_other_groups(group, signal)?;
    Ok(())
}

fn job_processes_stopped(group: libc::pid_t) -> io::Result<bool> {
    #[cfg(target_os = "macos")]
    {
        macos_session::force_until_stopped(group)
    }
    #[cfg(not(target_os = "macos"))]
    {
        group_stopped(group)
    }
}

fn group_stopped(group: libc::pid_t) -> io::Result<bool> {
    match group_signal(group, 0) {
        Ok(false) => Ok(true),
        Ok(true) => {
            // On Linux, orphaned zombies may remain under a container's PID 1.
            // Verify that any remaining members are dead.
            #[cfg(target_os = "linux")]
            {
                linux_group_stopped(group)
            }
            #[cfg(not(target_os = "linux"))]
            {
                Ok(false)
            }
        }
        Err(error) if error.raw_os_error() == Some(libc::EPERM) => {
            #[cfg(target_os = "macos")]
            {
                // Darwin excludes zombies from killpg and can report EPERM
                // for a group with only the held launcher and other zombies.
                macos_group_stopped(group)
            }
            #[cfg(not(target_os = "macos"))]
            {
                Ok(false)
            }
        }
        Err(error) => Err(error),
    }
}

#[cfg(target_os = "macos")]
fn macos_group_stopped(group: libc::pid_t) -> io::Result<bool> {
    let members = macos_group_members(group)?;
    for &pid in &members {
        let mut info = std::mem::MaybeUninit::<libc::proc_bsdshortinfo>::uninit();
        let size = std::mem::size_of::<libc::proc_bsdshortinfo>() as libc::c_int;
        // A nonzero argument includes zombies in the BSD process query.
        let received = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDT_SHORTBSDINFO,
                1,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if received == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ESRCH) {
                return Ok(false);
            }
            return Err(error);
        }
        if received != size {
            return Err(io::Error::other("invalid BSD process status size"));
        }
        let info = unsafe { info.assume_init() };
        if info.pbsi_pgid != group as u32 || info.pbsi_status != libc::SZOMB {
            return Ok(false);
        }
    }
    // A member may have forked between the PID list and its individual
    // status check. Look for any additional processes after those checks.
    Ok(macos_group_members(group)?
        .iter()
        .all(|pid| members.contains(pid)))
}

#[cfg(target_os = "macos")]
fn macos_group_members(group: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    let mut members = vec![0; 16];
    loop {
        let capacity = libc::c_int::try_from(members.len() * std::mem::size_of::<libc::pid_t>())
            .map_err(|_| io::Error::other("process group list is too large"))?;
        let count =
            unsafe { libc::proc_listpgrppids(group, members.as_mut_ptr().cast(), capacity) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count > members.len() {
            return Err(io::Error::other("invalid process group list size"));
        }
        if count < members.len() {
            members.truncate(count);
            return Ok(members);
        }
        members.resize(members.len() * 2, 0);
    }
}

#[cfg(target_os = "linux")]
fn linux_group_stopped(group: libc::pid_t) -> io::Result<bool> {
    let members = linux_group_members(group)?;
    for &pid in &members {
        let stat = match std::fs::read(format!("/proc/{pid}/stat")) {
            Ok(stat) => stat,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) if error.raw_os_error() == Some(libc::ESRCH) => return Ok(false),
            Err(error) => return Err(error),
        };
        // /proc/PID/stat starts with PID and a parenthesized command name.
        // Start from the last ")" because the name can contain parentheses.
        let end = stat
            .iter()
            .rposition(|byte| *byte == b')')
            .ok_or_else(|| io::Error::other("invalid process status"))?;
        let mut fields = stat[end + 1..]
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let state = fields
            .next()
            .ok_or_else(|| io::Error::other("missing process state"))?;
        let member = fields
            .nth(1)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<libc::pid_t>().ok())
            .ok_or_else(|| io::Error::other("missing process group"))?;
        if member != group || !matches!(state, b"Z" | b"X" | b"x") {
            return Ok(false);
        }
        // A dead thread group leader can still have live threads. Field 20
        // of /proc/PID/stat counts all the threads in the process.
        let threads = fields
            .nth(14)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.parse::<usize>().ok())
            .ok_or_else(|| io::Error::other("missing process thread count"))?;
        if threads > 1 {
            return Ok(false);
        }
    }
    // A missing list does not explain the group the kernel reported.
    // Also check for processes forked during the per-PID status checks.
    Ok(!members.is_empty()
        && linux_group_members(group)?
            .iter()
            .all(|pid| members.contains(pid)))
}

#[cfg(target_os = "linux")]
fn linux_group_members(group: libc::pid_t) -> io::Result<Vec<libc::pid_t>> {
    let mut members = Vec::new();
    for entry in std::fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse().ok())
        else {
            continue;
        };
        let current_group = unsafe { libc::getpgid(pid) };
        if current_group == -1 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::ESRCH) {
                return Err(error);
            }
        }
        if current_group == group {
            members.push(pid);
        }
    }
    Ok(members)
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    use super::*;
    use std::io::Read;
    use std::process::Stdio;

    #[test]
    fn prover_completion_records_timing_only_after_the_start_handshake() {
        let (controller, mut supervisor) = UnixStream::pair().unwrap();
        controller.set_nonblocking(true).unwrap();
        let mut timer = ProverTimer {
            channel: Some(controller),
            limit: NonZeroU64::MIN,
            start: None,
            elapsed_ms: None,
            expired_ms: None,
        };
        timer.arm().unwrap();
        timer.stop();
        let mut receipt = json!({});
        timer.record(&mut receipt);
        assert_eq!(receipt, json!({}));

        supervisor.write_all(&TIMER_READY).unwrap();
        timer.arm().unwrap();
        let mut acknowledgement = [0];
        supervisor.read_exact(&mut acknowledgement).unwrap();
        assert_eq!(acknowledgement, TIMER_GO);
        timer.stop();
        timer.record(&mut receipt);
        assert!(receipt["prover_started_ms"].is_u64());
        assert!(receipt["prover_elapsed_ms"].is_u64());
        assert!(receipt.get("prover_timeout_expired_ms").is_none());
    }

    #[test]
    fn exited_launcher_still_owns_its_descendants_process_group() {
        let mut launcher = spawn(
            Command::new("/bin/sh")
                .args(["-c", "trap '' TERM; /bin/sleep 10 & printf ready; exit 17"])
                .stdout(Stdio::piped()),
        )
        .unwrap();
        let group = launcher.id() as libc::pid_t;
        let mut pipe = launcher.stdout.take().unwrap();
        let mut ready = [0; 5];
        pipe.read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"ready");
        let deadline = Instant::now() + Duration::from_secs(3);
        while !exited(group).unwrap() {
            assert!(Instant::now() < deadline, "launcher did not exit");
            std::thread::sleep(POLL);
        }
        assert!(!group_stopped(group).unwrap());
        request_stop(group, libc::SIGTERM).unwrap();
        assert!(!group_stopped(group).unwrap());
        request_stop(group, libc::SIGKILL).unwrap();
        assert_eq!(launcher.wait().unwrap().code(), Some(17));
        while !group_stopped(group).unwrap() {
            assert!(Instant::now() < deadline, "job group did not stop");
            std::thread::sleep(POLL);
        }
        assert_eq!(pipe.read(&mut ready).unwrap(), 0);
    }
}
