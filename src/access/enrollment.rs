use super::*;
use std::path::PathBuf;

const DIRECTORY: &str = "enrollment";
const PENDING: &str = "pending_enrollments";
const MAX_REQUESTS: usize = 256;
const INBOX_LIMIT: u64 = 64 * 1024;

pub(super) struct Queue {
    path: PathBuf,
    directory: File,
    uid: u32,
    gid: u32,
}

impl Queue {
    pub(super) fn installed(ledger: &Ledger<'_>) -> Result<Self, String> {
        ledger.check_directory()?;
        let (uid, gid) = crate::worker_account_ids()?
            .ok_or("voffworker account is missing. Run sudo voff worker provision on this host.")?;
        Self::open(ledger.directory.join(DIRECTORY), uid, gid)
    }

    fn open(path: PathBuf, uid: u32, gid: u32) -> Result<Self, String> {
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&path)
            .map_err(|err| format!("open worker enrollment directory {}: {err}", path.display()))?;
        let metadata = directory.metadata().map_err(io_error)?;
        if metadata.uid() != uid
            || metadata.gid() != gid
            || metadata.mode() & 0o7777 != 0o700
            || !authorization::safe_acl(&directory, true)
        {
            return Err("unsafe worker enrollment directory permissions".into());
        }
        Ok(Self {
            path,
            directory,
            uid,
            gid,
        })
    }

    fn file(&self, name: &std::ffi::CStr, flags: libc::c_int) -> Result<File, io::Error> {
        // Only one fixed component is opened relative to the checked directory.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != self.uid
            || metadata.gid() != self.gid
            || metadata.mode() & 0o7777 != 0o600
            || metadata.nlink() != 1
            || !authorization::safe_acl(&file, true)
        {
            return Err(io::Error::other(format!(
                "unsafe worker enrollment file {name:?}"
            )));
        }
        Ok(file)
    }

    fn require_owner(&self) -> Result<(), String> {
        if unsafe { libc::geteuid() != self.uid || libc::getegid() != self.gid } {
            return Err("worker enrollment writes require the voffworker credentials".into());
        }
        Ok(())
    }

    fn lock(&self) -> Result<File, String> {
        self.require_owner()?;
        self.lock_file(libc::O_RDONLY | libc::O_CREAT, libc::LOCK_EX)
    }

    pub(super) fn lock_for_approval(&self) -> Result<File, String> {
        // The service account owns this lock. Avoid holding the administration
        // locks while waiting for an unprivileged process to release it.
        self.lock_file(libc::O_RDONLY, libc::LOCK_EX | libc::LOCK_NB)
    }

    fn lock_file(&self, open_flags: libc::c_int, lock_flags: libc::c_int) -> Result<File, String> {
        let lock = self
            .file(c".enrollment.lock", open_flags)
            .map_err(io_error)?;
        loop {
            if unsafe { libc::flock(lock.as_raw_fd(), lock_flags) } == 0 {
                return Ok(lock);
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    return Err(
                        "worker enrollment inbox is busy. Review pending requests again.".into(),
                    )
                }
                _ => return Err(io_error(error)),
            }
        }
    }

    pub(super) fn read(&self) -> Result<Inbox, String> {
        match self.file(c"pending_enrollments", libc::O_RDONLY) {
            Ok(file) => Inbox::parse(&limited_read(file, INBOX_LIMIT)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Inbox {
                next_id: 1,
                requests: Vec::new(),
            }),
            Err(error) => Err(io_error(error)),
        }
    }

    fn publish(&self, inbox: &Inbox) -> Result<(), String> {
        self.require_owner()?;
        let writer = Ledger {
            directory: &self.path,
            uid: self.uid,
            gid: self.gid,
        };
        writer.publish_managed(PENDING, 0o600, &inbox.render())
    }

    pub(super) fn dispose_locked(&self, inbox: &Inbox) -> Result<(), String> {
        self.assume_owner_permanently()?;
        self.publish(inbox)
    }

    fn assume_owner_permanently(&self) -> Result<(), String> {
        // This is a standalone approval process. Hold the ledger locks through
        // disposition but use only the service account's privileges to write.
        let (uid, gid) = (self.uid, self.gid);
        if unsafe {
            libc::setgroups(1, &gid) != 0 || libc::setgid(gid) != 0 || libc::setuid(uid) != 0
        } {
            return Err(format!(
                "drop to the voffworker credentials: {}",
                io::Error::last_os_error()
            ));
        }
        if unsafe { libc::getuid() != uid || libc::getgid() != gid } {
            return Err("could not confirm the voffworker credentials".into());
        }
        self.require_owner()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(super) struct PendingRequest {
    id: u64,
    name: String,
    blob: String,
}

impl PendingRequest {
    pub(super) fn description(&self) -> String {
        format!("{} with key {}", self.name, fingerprint(&self.blob))
    }

    pub(super) fn grant(&self, expiry: Option<&str>) -> Request {
        Request {
            name: self.name.clone(),
            key: Some(self.blob.clone()),
            expiry: expiry.map(str::to_owned),
            llm: None,
        }
    }
}

pub(super) struct Inbox {
    next_id: u64,
    requests: Vec<PendingRequest>,
}

impl Inbox {
    fn parse(contents: &str) -> Result<Self, String> {
        let invalid = || "invalid pending enrollment inbox".to_owned();
        let mut lines = contents.lines();
        let next_id: u64 = lines
            .next()
            .and_then(|header| header.strip_prefix("next "))
            .and_then(|id| id.parse().ok())
            .filter(|&id| id != 0)
            .ok_or_else(invalid)?;
        let mut requests = Vec::new();
        let mut pairs = HashSet::new();
        let mut previous_id = 0;
        for line in lines {
            let (id, record) = line.split_once(' ').ok_or_else(invalid)?;
            let (name, blob) = record.split_once(' ').ok_or_else(invalid)?;
            let id = id.parse().map_err(|_| invalid())?;
            if id <= previous_id
                || id >= next_id
                || !valid_name(name)
                || decode_key(blob).is_none()
                || !pairs.insert((name, blob))
                || requests.len() == MAX_REQUESTS
            {
                return Err(invalid());
            }
            requests.push(PendingRequest {
                id,
                name: name.to_owned(),
                blob: blob.to_owned(),
            });
            previous_id = id;
        }
        let inbox = Self { next_id, requests };
        if inbox.render() != contents {
            return Err(invalid());
        }
        Ok(inbox)
    }

    fn render(&self) -> String {
        let mut contents = format!("next {}\n", self.next_id);
        for request in &self.requests {
            contents.push_str(&format!(
                "{} {} {}\n",
                request.id, request.name, request.blob
            ));
        }
        contents
    }

    fn insert(&mut self, name: &str, blob: &str) -> Result<bool, String> {
        if self
            .requests
            .iter()
            .any(|row| row.name == name && row.blob == blob)
        {
            return Ok(false);
        }
        if self.requests.len() == MAX_REQUESTS {
            return Err("pending enrollment inbox is full".into());
        }
        let id = self.next_id;
        self.next_id = id
            .checked_add(1)
            .ok_or("pending enrollment IDs exhausted")?;
        self.requests.push(PendingRequest {
            id,
            name: name.to_owned(),
            blob: blob.to_owned(),
        });
        Ok(true)
    }

    pub(super) fn remove(&mut self, selected: &PendingRequest) -> Result<(), String> {
        let index = self.selected_index(selected)?;
        self.requests.remove(index);
        Ok(())
    }

    pub(super) fn check_selected(&self, selected: &PendingRequest) -> Result<(), String> {
        self.selected_index(selected).map(|_| ())
    }

    fn selected_index(&self, selected: &PendingRequest) -> Result<usize, String> {
        self.requests
            .iter()
            .position(|row| row == selected)
            .ok_or_else(|| {
                "selected enrollment request changed. Review pending requests again.".into()
            })
    }

    pub(super) fn select(
        &self,
        selector: Option<(&str, &str)>,
        choose: impl FnOnce(&[PendingRequest]) -> Result<Option<usize>, String>,
    ) -> Result<Option<PendingRequest>, String> {
        if self.requests.is_empty() {
            return Err("no pending submitter enrollment requests".into());
        }
        if let Some((name, expected_fingerprint)) = selector {
            let mut matching = self
                .requests
                .iter()
                .filter(|row| row.name == name && fingerprint(&row.blob) == expected_fingerprint);
            let selected = matching
                .next()
                .ok_or("no pending request matches that name and fingerprint")?;
            if matching.next().is_some() {
                return Err("multiple pending requests match that name and fingerprint".into());
            }
            return Ok(Some(selected.clone()));
        }
        choose(&self.requests)?
            .map(|index| {
                self.requests
                    .get(index)
                    .cloned()
                    .ok_or_else(|| "invalid enrollment request selection".into())
            })
            .transpose()
    }
}

pub(super) fn choose_request(requests: &[PendingRequest]) -> Result<Option<usize>, String> {
    println!("Pending submitter enrollment requests");
    for (index, request) in requests.iter().enumerate() {
        println!(
            "  {}. {}  {}",
            index + 1,
            request.name,
            fingerprint(&request.blob)
        );
    }
    let answer = input("Select a request by number (Return to cancel): ")?;
    if answer.is_empty() {
        return Ok(None);
    }
    answer
        .parse::<usize>()
        .ok()
        .and_then(|index| index.checked_sub(1))
        .map(Some)
        .ok_or_else(|| "invalid enrollment request selection".into())
}

pub(super) fn valid_fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|encoded| {
        encoded.len() == 43 && encoded.bytes().all(|byte| BASE64.contains(&byte))
    })
}

fn enrollment_blob<'a>(name: &str, canonical_key: &'a str) -> Result<&'a str, String> {
    if !valid_name(name) {
        return Err("invalid submitter name".into());
    }
    canonical_key
        .strip_prefix("ssh-ed25519 ")
        .and_then(|key| key.strip_suffix('\n'))
        .filter(|blob| decode_key(blob).is_some())
        .ok_or_else(|| "enrollment requires a canonical Ed25519 public key".into())
}

/// Record an unapproved request on the installed worker as the service account.
/// The key line contains `ssh-ed25519`, one space, the key blob and a newline.
pub(crate) fn record_enrollment_request(name: &str, canonical_key: &str) -> Result<String, String> {
    let blob = enrollment_blob(name, canonical_key)?;
    let ledger = Ledger::installed();
    ledger.check_retirement()?;
    let queue = Queue::installed(&ledger)?;
    record(&queue, name, blob)
}

fn record(queue: &Queue, name: &str, blob: &str) -> Result<String, String> {
    let _lock = queue.lock()?;
    let mut inbox = queue.read()?;
    if inbox.insert(name, blob)? {
        queue.publish(&inbox)?;
    }
    Ok(fingerprint(blob))
}

#[cfg(test)]
#[path = "enrollment_tests.rs"]
mod tests;
