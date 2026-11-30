use super::{
    atomic_write, check_identity, io_error, public_job, request, require_private, result,
    ssh_command, ssh_reply, storage_root, versioned_reply, Configured, Route,
};
use crate::submitter_grants::{absolute_path, check_ancestors, check_metadata, paired_address};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    env,
    fs::OpenOptions,
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const CACHE_VERSION: u8 = 1;
const CACHE_LIMIT: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct TransportError {
    pub(super) message: String,
    pub(super) unreachable: bool,
}

impl From<String> for TransportError {
    fn from(message: String) -> Self {
        Self {
            message,
            unreachable: false,
        }
    }
}

pub(super) fn connection_unavailable(diagnostic: &str) -> bool {
    // SSH also uses exit 255 for authentication and host-key failures.
    // Recognize only diagnostics from an unsuccessful network connection.
    if diagnostic.lines().count() != 1 {
        return false;
    }
    if let Some((_, reason)) = diagnostic
        .strip_prefix("ssh: connect to host ")
        .and_then(|rest| rest.split_once(" port "))
        .and_then(|rest| rest.1.split_once(": "))
        .filter(|(port, _)| port.parse::<u16>().is_ok())
    {
        return matches!(
            reason,
            "Connection refused"
                | "Connection timed out"
                | "Operation timed out"
                | "No route to host"
                | "Network is unreachable"
                | "Host is down"
        );
    }
    diagnostic
        .strip_prefix("ssh: Could not resolve hostname ")
        .and_then(|rest| rest.split_once(": "))
        .is_some_and(|(_, reason)| {
            matches!(
                reason,
                "Name or service not known"
                    | "Temporary failure in name resolution"
                    | "nodename nor servname provided, or not known"
            )
        })
}

#[derive(Default, Deserialize, Serialize)]
struct Activity {
    observed_ms: Option<u64>,
    elapsed_ms: Option<u64>,
    stdout_bytes: Option<u64>,
    stderr_bytes: Option<u64>,
    last_output_ms: Option<u64>,
    live: Option<bool>,
}

pub(super) fn public_activity(value: &Value) -> Result<Value, String> {
    let activity: Activity = match value.get("activity").filter(|value| !value.is_null()) {
        Some(value) if value.is_object() => {
            serde_json::from_value(value.clone()).map_err(|_| "invalid worker activity")?
        }
        Some(_) => return Err("invalid worker activity".into()),
        None => Activity::default(),
    };
    serde_json::to_value(activity).map_err(|error| error.to_string())
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    v: u8,
    binding: String,
    submitter: String,
    confirmed_ms: u64,
    view: Value,
}

fn epoch_ms() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}

fn private_input(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| io_error("open status data", error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error("inspect status data", error))?;
    require_private(&metadata, false)?;
    if metadata.nlink() != 1 || metadata.len() > max_bytes {
        return Err("unsafe or oversized status data".into());
    }
    crate::access::no_acl(path)?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error("read status data", error))?;
    if bytes.len() as u64 > max_bytes {
        return Err("oversized status data".into());
    }
    Ok(bytes)
}

fn direct_binding(host: &str, route: &Route, identity: &Path) -> Result<String, String> {
    let ssh_config = route.ssh_config.as_deref().ok_or("no pinned SSH pairing")?;
    let ssh_config = absolute_path(ssh_config, "paired SSH configuration")?;
    let known_hosts = ssh_config.with_file_name("known_hosts");
    let identity = absolute_path(identity, "paired SSH identity")?;
    if host != route.worker
        || route.account != super::WORKER_ACCOUNT
        || route.ssh_alias != format!("voff-{host}")
        || ssh_config
            .file_name()
            .is_none_or(|name| name != "ssh_config")
    {
        return Err("no pinned SSH pairing".into());
    }
    check_ancestors(&ssh_config, false)?;
    check_ancestors(&identity, false)?;
    let contents = private_input(&ssh_config, 16 * 1024)?;
    let contents =
        std::str::from_utf8(&contents).map_err(|_| "invalid paired SSH configuration")?;
    paired_address(
        &ssh_config,
        contents,
        &route.ssh_alias,
        &identity,
        &known_hosts,
    )?;
    let known_hosts = private_input(&known_hosts, 16 * 1024)?;
    let pin = std::str::from_utf8(&known_hosts)
        .ok()
        .and_then(|contents| contents.strip_prefix(&route.ssh_alias))
        .and_then(|contents| contents.strip_prefix(' '))
        .ok_or("invalid pinned SSH host key")?;
    let pin = crate::access::normalize_key(pin)?;
    let public_key = private_input(&identity.with_extension("pub"), 16 * 1024)?;
    let public_key = std::str::from_utf8(&public_key).map_err(|_| "invalid submitter SSH key")?;
    let public_key = crate::access::normalize_key(public_key)?;
    let metadata = std::fs::symlink_metadata(&identity)
        .map_err(|error| io_error("inspect paired SSH identity", error))?;
    check_metadata(&identity, &metadata, false, Some(0o600))?;
    crate::access::no_acl(&identity)?;
    // Bind to the credential file without opening the private key.
    let credential = (
        metadata.dev(),
        metadata.ino(),
        metadata.ctime(),
        metadata.ctime_nsec(),
        metadata.len(),
    );
    let bytes = serde_json::to_vec(&(host, route, contents, pin, identity, public_key, credential))
        .map_err(|error| error.to_string())?;
    crate::digest(&bytes)
}

fn cache_binding(settings: &Configured) -> Option<String> {
    if settings.route.relay.is_some() {
        return None;
    }
    let identity = env::home_dir()?.join(".ssh/voff/id_ed25519");
    direct_binding(&settings.host, &settings.route, &identity).ok()
}

fn cache_root(state_dir: &Path, create: bool) -> Result<Option<PathBuf>, String> {
    check_ancestors(state_dir, true)?;
    storage_root(state_dir, "status", create)
}

fn observation_path(root: &Path, binding: &str, job: Option<&str>) -> PathBuf {
    root.join(format!("{binding}-{}.json", job.unwrap_or("list")))
}

fn read_observation(path: &Path, binding: &str) -> Option<Observation> {
    let bytes = private_input(path, CACHE_LIMIT).ok()?;
    let observation: Observation = serde_json::from_slice(&bytes).ok()?;
    (observation.v == CACHE_VERSION && observation.binding == binding).then_some(observation)
}

fn store_observation(
    state_dir: &Path,
    job: Option<&str>,
    observation: &Observation,
) -> Result<(), String> {
    let Some(root) = cache_root(state_dir, true)? else {
        return Ok(());
    };
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(&root)
        .map_err(|error| io_error("open status cache", error))?;
    // The directory descriptor keeps competing publishers from overwriting a newer observation.
    if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(io_error("lock status cache", io::Error::last_os_error()));
    }
    let path = observation_path(&root, &observation.binding, job);
    if read_observation(&path, &observation.binding)
        .is_some_and(|previous| previous.confirmed_ms > observation.confirmed_ms)
    {
        return Ok(());
    }
    let bytes = serde_json::to_vec(observation).map_err(|error| error.to_string())?;
    if bytes.len() as u64 > CACHE_LIMIT {
        return Err("status observation exceeds the cache size limit".into());
    }
    atomic_write(&path, &bytes)
}

fn cached_status(
    settings: &Configured,
    binding: &str,
    job: Option<&str>,
    submitter: Option<&str>,
) -> Option<Observation> {
    let root = cache_root(&settings.state_dir, false).ok()??;
    let read = |job| read_observation(&observation_path(&root, binding, job), binding);
    let single = job.and_then(|id| read(Some(id)));
    let listing = read(None);
    let validate = |mut observation: Observation, from_list| {
        if submitter.is_some_and(|name| name != observation.submitter) {
            return None;
        }
        let row =
            |value: &Value, id| public_job(value, &settings.route, &observation.submitter, id).ok();
        observation.view = match (job, from_list) {
            (Some(id), false) => row(&observation.view, Some(id))?,
            (Some(id), true) => {
                let rows = observation.view.as_array()?;
                row(rows.iter().find(|row| row["id"] == id)?, Some(id))?
            }
            (None, true) => Value::Array(
                observation
                    .view
                    .as_array()?
                    .iter()
                    .map(|v| row(v, None))
                    .collect::<Option<_>>()?,
            ),
            (None, false) => return None,
        };
        Some(observation)
    };
    single
        .and_then(|observation| validate(observation, false))
        .into_iter()
        .chain(listing.and_then(|observation| validate(observation, true)))
        .max_by_key(|observation| observation.confirmed_ms)
}

fn render(
    mut view: Value,
    confirmed_ms: Option<u64>,
    last_contact_ms: Option<u64>,
    now_ms: Option<u64>,
    stale: bool,
) -> Value {
    let annotate = |row: &mut Value| {
        row["stale"] = json!(stale);
        row["last_contact_ms"] = json!(last_contact_ms);
        row["last_observation_age_ms"] = json!(now_ms
            .zip(row["activity"]["observed_ms"].as_u64())
            .map(|(now, observed)| now.saturating_sub(observed)));
        row["observation_gap_ms"] = json!(now_ms
            .zip(confirmed_ms)
            .map(|(now, confirmed)| now.saturating_sub(confirmed)));
    };
    if let Some(rows) = view.as_array_mut() {
        rows.iter_mut().for_each(annotate);
    } else {
        annotate(&mut view);
    }
    view
}

fn fetch(
    route: &Route,
    rpc: &mut impl FnMut(&Route, &Value) -> Result<Value, TransportError>,
    query: Value,
) -> Result<Value, TransportError> {
    let op = query["op"].as_str().expect("status request operation");
    let response = rpc(route, &query).map_err(|mut error| {
        error.message = format!("{op} reply unresolved: {}", error.message);
        error
    })?;
    result(versioned_reply(response, op)?).map_err(TransportError::from)
}

#[derive(Debug)]
struct InspectError {
    message: String,
    last_known: Option<Value>,
}

impl From<String> for InspectError {
    fn from(message: String) -> Self {
        Self {
            message,
            last_known: None,
        }
    }
}

fn inspect_with(
    settings: &Configured,
    job: Option<&str>,
    mut transport: impl FnMut(&Route, &Value) -> Result<Value, TransportError>,
    binding: impl Fn() -> Option<String>,
    clock: impl Fn() -> Option<u64>,
) -> Result<Value, InspectError> {
    let route = &settings.route;
    let start_binding = binding();
    let current_binding = || {
        start_binding
            .as_ref()
            .filter(|&start| binding().as_ref() == Some(start))
    };
    let offline = |error: TransportError, submitter: Option<&str>, last_contact_ms: Option<u64>| {
        let mut offline = InspectError::from(error.message);
        let cached = || cached_status(settings, current_binding()?, job, submitter);
        if let Some(known) = error.unreachable.then(cached).flatten() {
            let now = clock();
            offline.message.push_str(&format!(
                ". Displayed the last confirmed status received at {} Unix ms",
                known.confirmed_ms
            ));
            offline.last_known = Some(render(
                known.view,
                Some(known.confirmed_ms),
                last_contact_ms.or(Some(known.confirmed_ms)),
                now,
                true,
            ));
        }
        offline
    };
    let identity = fetch(route, &mut transport, json!({"v":1,"op":"check"}))
        .map_err(|error| offline(error, None, None))?;
    let last_contact_ms = clock();
    check_identity(&identity, route, None)?;
    let submitter = identity["submitter"].as_str().expect("checked submitter");
    let query = match job {
        Some(id) => json!({"v":1,"op":"status","id":id}),
        None => json!({"v":1,"op":"list"}),
    };
    let value = fetch(route, &mut transport, query)
        .map_err(|error| offline(error, Some(submitter), last_contact_ms))?;
    let confirmed_ms = clock();
    let view = match job {
        Some(id) => public_job(&value, route, submitter, Some(id))?,
        None => Value::Array(
            value["jobs"]
                .as_array()
                .ok_or_else(|| "missing worker job list".to_owned())?
                .iter()
                .map(|row| public_job(row, route, submitter, None))
                .collect::<Result<_, _>>()?,
        ),
    };
    if let Some((scope, confirmed_ms)) = current_binding().zip(confirmed_ms) {
        let observation = Observation {
            v: CACHE_VERSION,
            binding: scope.clone(),
            submitter: submitter.into(),
            confirmed_ms,
            view,
        };
        let _ = store_observation(&settings.state_dir, job, &observation);
        return Ok(render(
            observation.view,
            Some(confirmed_ms),
            Some(confirmed_ms),
            Some(confirmed_ms),
            false,
        ));
    }
    Ok(render(
        view,
        confirmed_ms,
        confirmed_ms,
        confirmed_ms,
        false,
    ))
}

pub(super) fn inspect(settings: &Configured, job: Option<&str>) -> Result<(), String> {
    let outcome = inspect_with(
        settings,
        job,
        |route, query| {
            if route.relay.is_some() {
                request(route, query).map_err(TransportError::from)
            } else {
                ssh_reply(ssh_command(route).env("LC_ALL", "C"), query)
            }
        },
        || cache_binding(settings),
        epoch_ms,
    );
    match outcome {
        Ok(view) => {
            println!("{view}");
            Ok(())
        }
        Err(InspectError {
            message,
            last_known,
        }) => {
            if let Some(view) = last_known {
                println!("{view}");
            }
            Err(message)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::tests::Temp;
    use std::{cell::Cell, fs};

    const ID: &str = "11111111111111111111111111111111";
    const OTHER_ID: &str = "22222222222222222222222222222222";
    const WORKER: &str = "test-worker";
    const SCOPE: &str = "first-pairing";

    fn settings(temp: &Temp) -> Configured {
        Configured {
            host: WORKER.into(),
            state_dir: temp.0.join("state"),
            artifact_dir: temp.0.join("artifacts"),
            route: Route {
                ssh_alias: format!("voff-{WORKER}"),
                ssh_config: Some(temp.0.join("ssh_config")),
                worker: WORKER.into(),
                account: super::super::WORKER_ACCOUNT.into(),
                relay: None,
                nono: None,
            },
        }
    }

    fn success(value: Value) -> Result<Value, TransportError> {
        Ok(json!({"v":1,"ok":true,"result":value}))
    }

    fn network_failure() -> Result<Value, TransportError> {
        Err(TransportError {
            message: "Connection refused".into(),
            unreachable: true,
        })
    }

    fn identity() -> Value {
        json!({"worker":WORKER,"account":super::super::WORKER_ACCOUNT,"submitter":"first"})
    }

    fn job() -> Value {
        let mut job = identity();
        job["id"] = json!(ID);
        job["state"] = json!("running");
        job["activity"] = json!({
            "observed_ms":90,"elapsed_ms":20,"stdout_bytes":5,"stderr_bytes":0,
            "last_output_ms":88,"live":true,"extra":"omit"
        });
        job["stdout"] = json!("omit");
        job
    }

    #[test]
    fn activity_hides_extra_fields_and_uses_null_for_legacy_unknowns() {
        let public = public_activity(&job()).unwrap();
        assert_eq!(
            public,
            json!({"observed_ms":90,"elapsed_ms":20,"stdout_bytes":5,"stderr_bytes":0,
                            "last_output_ms":88,"live":true})
        );
        assert_eq!(
            public_activity(&identity()).unwrap(),
            json!({"observed_ms":null,"elapsed_ms":null,"stdout_bytes":null,"stderr_bytes":null,
                   "last_output_ms":null,"live":null})
        );
        for bad in [json!([]), json!({"live":0}), json!({"observed_ms":-1})] {
            assert!(public_activity(&json!({"activity":bad})).is_err());
        }
    }

    #[test]
    fn last_known_status_and_list_keep_the_original_state_and_local_contact_time() {
        let temp = Temp::new();
        let settings = settings(&temp);
        let initial = inspect_with(
            &settings,
            None,
            |_, query| match query["op"].as_str().unwrap() {
                "check" => success(identity()),
                "list" => success(json!({"jobs":[job()]})),
                op => panic!("unexpected operation {op}"),
            },
            || Some(SCOPE.into()),
            || Some(100),
        )
        .unwrap();
        assert_eq!(initial[0]["stale"], false);
        assert_eq!(initial[0]["last_contact_ms"], 100);
        assert_eq!(initial[0]["last_observation_age_ms"], 10);
        assert_eq!(initial[0]["observation_gap_ms"], 0);

        for job_id in [None, Some(ID)] {
            let error = inspect_with(
                &settings,
                job_id,
                |_, _| network_failure(),
                || Some(SCOPE.into()),
                || Some(125),
            )
            .unwrap_err();
            assert!(error.message.contains("Connection refused"));
            let view = error.last_known.unwrap();
            let row = if job_id.is_some() { &view } else { &view[0] };
            assert_eq!(row["stale"], true);
            assert_eq!(row["last_contact_ms"], 100);
            assert_eq!(row["observation_gap_ms"], 25);
            assert_eq!(row["last_observation_age_ms"], 35);
            assert_eq!(row["state"], "running");
            assert_eq!(row["activity"]["live"], true);
            assert_eq!(row["activity"]["observed_ms"], 90);
            assert!(!row.to_string().contains("omit"));
        }

        let error = inspect_with(
            &settings,
            Some(ID),
            |_, query| match query["op"].as_str().unwrap() {
                "check" => success(identity()),
                "status" => network_failure(),
                op => panic!("unexpected operation {op}"),
            },
            || Some(SCOPE.into()),
            || Some(130),
        )
        .unwrap_err();
        let row = error.last_known.unwrap();
        assert_eq!(row["last_contact_ms"], 130);
        assert_eq!(row["observation_gap_ms"], 30);
    }

    #[test]
    fn individually_confirmed_status_preserves_failure_and_rejects_other_scope_or_identity() {
        let temp = Temp::new();
        let settings = settings(&temp);
        let mut final_job = job();
        final_job["state"] = json!("completed");
        final_job["exit_code"] = json!(23);
        final_job["activity"]["live"] = json!(false);
        inspect_with(
            &settings,
            Some(ID),
            |_, query| match query["op"].as_str().unwrap() {
                "check" => success(identity()),
                "status" => success(final_job.clone()),
                op => panic!("unexpected operation {op}"),
            },
            || Some(SCOPE.into()),
            || Some(100),
        )
        .unwrap();
        assert_eq!(
            cached_status(&settings, SCOPE, Some(ID), Some("first"))
                .unwrap()
                .view["exit_code"],
            23,
        );
        assert!(cached_status(&settings, SCOPE, Some(ID), Some("different")).is_none());
        assert!(cached_status(&settings, "different-route", Some(ID), None).is_none());
        assert!(cached_status(&settings, SCOPE, Some(OTHER_ID), None).is_none());
        assert!(cached_status(&settings, SCOPE, None, None).is_none());

        let once = Cell::new(false);
        let changed_binding = inspect_with(
            &settings,
            Some(ID),
            |_, _| network_failure(),
            || {
                Some(
                    if once.replace(true) {
                        "different-route"
                    } else {
                        SCOPE
                    }
                    .into(),
                )
            },
            || Some(125),
        )
        .unwrap_err();
        assert!(changed_binding.last_known.is_none());

        for rejection in [
            Ok(json!({"v":1,"ok":false,"error":"submitter key revoked"})),
            Ok(json!({"v":2,"ok":true,"result":identity()})),
            Err(TransportError::from(
                "Host key verification failed.".to_owned(),
            )),
        ] {
            let mut rejection = Some(rejection);
            let rejected = inspect_with(
                &settings,
                Some(ID),
                |_, _| rejection.take().expect("single request"),
                || Some(SCOPE.into()),
                || Some(125),
            )
            .unwrap_err();
            assert!(rejected.last_known.is_none());
        }
    }

    #[test]
    fn direct_scope_tracks_the_pinned_host_key_and_identity_file() {
        let temp = Temp::new();
        let settings = settings(&temp);
        let config = settings.route.ssh_config.as_ref().unwrap();
        let known_hosts = config.with_file_name("known_hosts");
        let identity = config.with_file_name("identity");
        let alias = &settings.route.ssh_alias;
        let generated = format!(
            "Host {alias}\nHostName 127.0.0.1\nPort 22\nUser voffworker\nBatchMode yes\n\
             PreferredAuthentications publickey\nIdentitiesOnly yes\nIdentityAgent none\n\
             IdentityFile \"{}\"\nHostKeyAlias {alias}\nHostKeyAlgorithms ssh-ed25519\n\
             StrictHostKeyChecking yes\nUserKnownHostsFile \"{}\"\nGlobalKnownHostsFile /dev/null\n\
             UpdateHostKeys no\nRequestTTY no\nClearAllForwardings yes\n",
            identity.display(),
            known_hosts.display(),
        );
        atomic_write(config, generated.as_bytes()).unwrap();
        const FIRST_KEY: &str =
            "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        const SECOND_KEY: &str =
            "AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";
        let pin = |key| format!("{alias} ssh-ed25519 {key}\n");
        atomic_write(&known_hosts, pin(FIRST_KEY).as_bytes()).unwrap();
        atomic_write(&identity, b"first SSH key").unwrap();
        atomic_write(
            &identity.with_extension("pub"),
            format!("ssh-ed25519 {FIRST_KEY}\n").as_bytes(),
        )
        .unwrap();
        let first = direct_binding(WORKER, &settings.route, &identity).unwrap();
        atomic_write(&known_hosts, pin(SECOND_KEY).as_bytes()).unwrap();
        let updated_pin = direct_binding(WORKER, &settings.route, &identity).unwrap();
        assert_ne!(first, updated_pin);
        atomic_write(&identity, b"second SSH key").unwrap();
        let updated_credential = direct_binding(WORKER, &settings.route, &identity).unwrap();
        assert_ne!(updated_pin, updated_credential);
        atomic_write(
            config,
            format!("{generated}Include another-file\n").as_bytes(),
        )
        .unwrap();
        assert!(direct_binding(WORKER, &settings.route, &identity).is_err());
    }

    #[test]
    fn cache_reads_ignore_links_and_publish_the_newest_observation() {
        let temp = Temp::new();
        let settings = settings(&temp);
        let mut observation = Observation {
            v: CACHE_VERSION,
            binding: SCOPE.into(),
            submitter: "first".into(),
            confirmed_ms: 100,
            view: job(),
        };
        store_observation(&settings.state_dir, Some(ID), &observation).unwrap();
        observation.confirmed_ms = 99;
        store_observation(&settings.state_dir, Some(ID), &observation).unwrap();
        let root = cache_root(&settings.state_dir, false).unwrap().unwrap();
        let path = observation_path(&root, SCOPE, Some(ID));
        assert_eq!(read_observation(&path, SCOPE).unwrap().confirmed_ms, 100);

        let other = temp.0.join("last-private");
        fs::rename(&path, &other).unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(cached_status(&settings, SCOPE, Some(ID), None).is_none());
        fs::remove_file(&path).unwrap();
        fs::hard_link(&other, &path).unwrap();
        assert!(cached_status(&settings, SCOPE, Some(ID), None).is_none());
    }

    #[test]
    fn ssh_diagnostics_distinguish_network_failures_from_authentication_failures() {
        for diagnostic in [
            "ssh: connect to host 127.0.0.1 port 22: Connection refused",
            "ssh: connect to host worker port 22: Operation timed out",
            "ssh: Could not resolve hostname worker: Name or service not known",
        ] {
            assert!(connection_unavailable(diagnostic), "{diagnostic}");
        }
        for diagnostic in [
            "voffworker@worker: Permission denied (publickey).",
            "Host key verification failed.",
            "ssh: connect to host worker port 22: Operation timed out\nHost key verification failed.",
            "unexpected SSH reply",
        ] {
            assert!(!connection_unavailable(diagnostic), "{diagnostic}");
        }
    }
}
