use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::env;
use std::ffi::{CString, OsStr};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, IsTerminal, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

mod authorization;
mod enrollment;
pub(crate) use authorization::authorization_input;
pub(crate) use enrollment::record_enrollment_request;
use enrollment::{choose_request, valid_fingerprint, PendingRequest, Queue};

const INSTALL_DIR: &str = "/Library/VogOffload";
const LEDGER: &str = "authorized_keys";
const ACCESS_LOCK: &str = ".access.lock";
const OPERATION_LOCK: &str = ".vog-offload.lock";
const RETIRING: &str = ".vog-offload-retiring";
const LEDGER_LIMIT: u64 = 1024 * 1024;
const KEY_LIMIT: u64 = 8192;
const KEY_TYPE: &str = "ssh-ed25519";
const KEY_PREFIX: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";
const BASE64: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const HELP: &str = "Usage:
  sudo voff worker authorize submitter [--name NAME --fingerprint SHA256:FINGERPRINT]
      [--expires YYYYMMDDHHMMSSZ | --discard] [--preview]
  sudo voff worker revoke submitter [--name NAME] [--preview]
  sudo voff worker authorize submitter --name NAME --mode llm [--preview]
  sudo voff worker revoke submitter --name NAME --mode llm [--preview]

Choose a pending enrollment request by name and key fingerprint.
Without selection flags, choose from the list in a terminal.
Review and confirm the displayed plan in a terminal to grant access.
Use --discard to remove a pending request without granting access.
An expiry uses UTC. Without --expires, access lasts until revoked.
The authorization binds an Ed25519 public key to the submitter's name.";

pub(crate) fn valid_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 120
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

pub(crate) fn valid_expiry(expiry: &str) -> bool {
    let bytes = expiry.as_bytes();
    if bytes.len() != 15 || bytes[14] != b'Z' || !bytes[..14].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let number = |part: &str| part.parse::<u32>().expect("validated ASCII digits");
    let year = number(&expiry[..4]);
    let month = number(&expiry[4..6]);
    let day = number(&expiry[6..8]);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => return false,
    };
    year >= 1970
        && (1..=days).contains(&day)
        && number(&expiry[8..10]) < 24
        && number(&expiry[10..12]) < 60
        && number(&expiry[12..14]) < 60
}

fn now() -> Result<String, String> {
    let epoch = unsafe { libc::time(std::ptr::null_mut()) };
    let mut utc = std::mem::MaybeUninit::<libc::tm>::uninit();
    // gmtime_r initializes the provided buffer on success.
    let utc = unsafe {
        if epoch < 0 || libc::gmtime_r(&epoch, utc.as_mut_ptr()).is_null() {
            return Err("cannot determine the worker's UTC time".into());
        }
        utc.assume_init()
    };
    Ok(format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        utc.tm_year + 1900,
        utc.tm_mon + 1,
        utc.tm_mday,
        utc.tm_hour,
        utc.tm_min,
        utc.tm_sec
    ))
}

fn decode_key(blob: &str) -> Option<[u8; 51]> {
    // An Ed25519 wire key occupies 51 bytes, with no Base64 padding.
    let encoded: &[u8; 68] = blob.as_bytes().try_into().ok()?;
    let mut bytes = [0; 51];
    let (encoded, _) = encoded.as_chunks::<4>();
    let (decoded, _) = bytes.as_chunks_mut::<3>();
    for (encoded, decoded) in encoded.iter().zip(decoded) {
        let digit = |index: usize| {
            BASE64
                .iter()
                .position(|&byte| byte == encoded[index])
                .map(|value| value as u8)
        };
        let (a, b, c, d) = (digit(0)?, digit(1)?, digit(2)?, digit(3)?);
        decoded.copy_from_slice(&[(a << 2) | (b >> 4), (b << 4) | (c >> 2), (c << 6) | d]);
    }
    bytes.starts_with(KEY_PREFIX).then_some(bytes)
}

pub(crate) fn fingerprint(blob: &str) -> String {
    let bytes = decode_key(blob).expect("public key already validated");
    let digest = Sha256::digest(bytes);
    let mut output = String::from("SHA256:");
    for chunk in digest.chunks(3) {
        let [a, b, c] = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let digits = [
            a >> 2,
            (a << 4 | b >> 4) & 63,
            (b << 2 | c >> 6) & 63,
            c & 63,
        ];
        output.extend(
            digits[..chunk.len() + 1]
                .iter()
                .map(|&i| BASE64[i as usize] as char),
        );
    }
    output
}

fn limited_read(reader: impl Read, limit: u64) -> Result<String, String> {
    let mut bytes = Vec::new();
    reader
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(io_error)?;
    if bytes.len() as u64 > limit {
        return Err("input exceeds the size limit".into());
    }
    String::from_utf8(bytes).map_err(|_| "input must be UTF-8".into())
}

fn io_error(error: io::Error) -> String {
    error.to_string()
}

fn nofollow(path: &Path) -> Result<File, String> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| format!("cannot open {}: {error}", path.display()))
}

pub(crate) fn read_public_key(path: &str) -> Result<String, String> {
    let raw = if path == "-" {
        if io::stdin().is_terminal() {
            return Err("use a key file in a terminal".into());
        }
        limited_read(io::stdin().lock(), KEY_LIMIT)?
    } else {
        let file = Path::new(path);
        if unsafe { libc::geteuid() } == 0 {
            if let Some(uid) = env::var("SUDO_UID")
                .ok()
                .and_then(|uid| uid.parse::<u32>().ok())
                .filter(|&uid| uid != 0)
            {
                // Read caller-supplied paths with the invoking user's permissions.
                let metadata = fs::symlink_metadata(file).map_err(io_error)?;
                if !metadata.is_file() {
                    return Err("--public-key requires a regular file".into());
                }
                let output = Command::new("/usr/bin/sudo")
                    .env_clear()
                    .args([
                        "-n",
                        "-u",
                        &format!("#{uid}"),
                        "--",
                        "/usr/bin/head",
                        "-c",
                        &(KEY_LIMIT + 1).to_string(),
                        "--",
                        path,
                    ])
                    .output()
                    .map_err(io_error)?;
                if !output.status.success() {
                    return Err("cannot read --public-key as the invoking user".into());
                }
                return normalize_key(&limited_read(output.stdout.as_slice(), KEY_LIMIT)?);
            }
        }
        let file = nofollow(file)?;
        if !file.metadata().map_err(io_error)?.is_file() {
            return Err("--public-key requires a regular file".into());
        }
        limited_read(file, KEY_LIMIT)?
    };
    normalize_key(&raw)
}

pub(crate) fn normalize_key(raw: &str) -> Result<String, String> {
    let mut fields = raw
        .trim_end_matches("\r\n")
        .trim_end_matches('\n')
        .split_ascii_whitespace();
    if raw.lines().count() == 1 && fields.next() == Some(KEY_TYPE) {
        if let Some(blob) = fields.next().filter(|blob| decode_key(blob).is_some()) {
            return Ok(format!("{KEY_TYPE} {blob}\n"));
        }
    }
    Err("--public-key must contain one raw Ed25519 OpenSSH public key".into())
}

pub(crate) fn worker_host_public_key() -> Result<String, String> {
    // macOS maps /etc to /private/etc through a system symlink. Use the
    // fixed physical path so that no symlinks need to be accepted.
    #[cfg(target_os = "macos")]
    let path = Path::new("/private/etc/ssh/ssh_host_ed25519_key.pub");
    #[cfg(not(target_os = "macos"))]
    let path = Path::new("/etc/ssh/ssh_host_ed25519_key.pub");

    let parents: Vec<_> = path.ancestors().skip(1).collect();
    for directory in parents.into_iter().rev() {
        let metadata = fs::symlink_metadata(directory).map_err(io_error)?;
        if !metadata.is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
            return Err("unsafe directory containing the worker SSH host public key".into());
        }
        no_acl(directory)?;
    }
    read_host_public_key(path, 0)
}

fn read_host_public_key(path: &Path, owner: u32) -> Result<String, String> {
    let public_file = |metadata: &Metadata| {
        metadata.is_file()
            && metadata.uid() == owner
            && matches!(metadata.mode() & 0o7777, 0o644 | 0o444)
            && metadata.nlink() == 1
    };
    // Check before opening special files and recheck the opened descriptor.
    if !public_file(&fs::symlink_metadata(path).map_err(io_error)?) {
        return Err("unsafe worker SSH host public key file".into());
    }
    let file = nofollow(path)?;
    if !public_file(&file.metadata().map_err(io_error)?) || !authorization::safe_acl(&file, true) {
        return Err("unsafe worker SSH host public key file".into());
    }
    let raw = limited_read(file, KEY_LIMIT)?;
    let mut key = normalize_key(&raw).map_err(|_| {
        "worker SSH host public key must contain one raw Ed25519 OpenSSH public key"
    })?;
    key.pop(); // Exclude the key line delimiter from the JSON field.
    Ok(key)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Access {
    Active(Option<String>),
    Revoked,
}

impl Access {
    fn active_at(&self, now: &str) -> bool {
        match self {
            Self::Active(expiry) => expiry.as_deref().is_none_or(|end| now < end),
            Self::Revoked => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Binding {
    name: String,
    blob: String,
    access: Access,
    llm: bool,
}

fn parse_ledger(contents: &str) -> Result<Vec<Binding>, String> {
    let mut names = HashSet::new();
    let mut keys = HashSet::new();
    let mut bindings = Vec::new();
    for (index, line) in contents.lines().enumerate() {
        let malformed = || {
            format!(
                "invalid managed authorized_keys record on line {}",
                index + 1
            )
        };
        let (access, key) = if let Some(key) = line.strip_prefix("# revoked ") {
            (Access::Revoked, key)
        } else if let Some(key) = line.strip_prefix("restrict ") {
            (Access::Active(None), key)
        } else if let Some(rest) = line.strip_prefix("restrict,expiry-time=\"") {
            let (expiry, key) = rest.split_once("\" ").ok_or_else(malformed)?;
            if !valid_expiry(expiry) {
                return Err(malformed());
            }
            (Access::Active(Some(expiry.to_owned())), key)
        } else {
            return Err(malformed());
        };
        let (blob, comment) = key
            .strip_prefix("ssh-ed25519 ")
            .and_then(|key| key.split_once(' '))
            .ok_or_else(malformed)?;
        let (name, llm) = match comment.strip_suffix(" llm") {
            Some(name) if !matches!(access, Access::Revoked) => (name, true),
            Some(_) => return Err(malformed()),
            None => (comment, false),
        };
        if !valid_name(name)
            || decode_key(blob).is_none()
            || !names.insert(name)
            || !keys.insert(blob)
        {
            return Err(malformed());
        }
        bindings.push(Binding {
            name: name.to_owned(),
            blob: blob.to_owned(),
            access,
            llm,
        });
    }
    // Existing files must have the exact format produced by this module.
    if render_ledger(&bindings) != contents {
        return Err("authorized_keys is outside the managed ledger format".into());
    }
    Ok(bindings)
}

fn render_ledger(bindings: &[Binding]) -> String {
    let mut contents = String::new();
    for binding in bindings {
        let options = match &binding.access {
            Access::Active(None) => "restrict".to_owned(),
            Access::Active(Some(expiry)) => format!("restrict,expiry-time=\"{expiry}\""),
            Access::Revoked => "# revoked".to_owned(),
        };
        let mode = if binding.llm { " llm" } else { "" };
        contents.push_str(&format!(
            "{options} {KEY_TYPE} {} {}{mode}\n",
            binding.blob, binding.name
        ));
    }
    contents
}

struct Ledger<'a> {
    directory: &'a Path,
    uid: u32,
    gid: u32,
}

impl Ledger<'_> {
    fn installed() -> Ledger<'static> {
        Ledger {
            directory: Path::new(INSTALL_DIR),
            uid: 0,
            gid: 0,
        }
    }

    fn check_directory(&self) -> Result<(), String> {
        for parent in self.directory.ancestors() {
            let file = nofollow(parent)?;
            let info = file.metadata().map_err(io_error)?;
            let expected_owner = if parent == self.directory {
                self.uid
            } else {
                0
            };
            if !info.is_dir() || info.uid() != expected_owner || info.mode() & 0o022 != 0 {
                return Err(format!("unsafe worker directory {}", parent.display()));
            }
            if parent == self.directory && (info.gid() != self.gid || info.mode() & 0o7777 != 0o755)
            {
                return Err(format!("unexpected permissions at {}", parent.display()));
            }
            no_acl(parent)?;
        }
        Ok(())
    }

    fn file(&self, name: &str, mode: u32) -> Result<File, String> {
        let path = self.directory.join(name);
        let file = nofollow(&path)?;
        let info = file.metadata().map_err(io_error)?;
        if !info.is_file()
            || info.uid() != self.uid
            || info.gid() != self.gid
            || info.mode() & 0o7777 != mode
            || info.nlink() != 1
        {
            return Err(format!("unsafe worker access file {}", path.display()));
        }
        no_acl(&path)?;
        Ok(file)
    }

    fn lock(&self) -> Result<File, String> {
        self.check_directory()?;
        let lock = self.file(ACCESS_LOCK, 0o600)?;
        loop {
            // The independent lock file stays open across publication by rename.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } == 0 {
                return Ok(lock);
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(io_error(error));
            }
        }
    }

    fn lock_administration(&self) -> Result<File, String> {
        self.check_directory()?;
        let parent = self
            .directory
            .parent()
            .ok_or("missing worker directory parent")?;
        let path = parent.join(OPERATION_LOCK);
        let lock = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(io_error)?;
        let info = lock.metadata().map_err(io_error)?;
        if !info.is_file()
            || info.uid() != 0
            || info.gid() != 0
            || info.mode() & 0o7777 != 0o600
            || info.nlink() != 1
        {
            return Err(format!(
                "unsafe worker administration lock {}",
                path.display()
            ));
        }
        no_acl(&path)?;
        loop {
            // This lock is shared with the worker provisioning and uninstall scripts.
            if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                break;
            }
            let error = io::Error::last_os_error();
            match error.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    return Err(
                        "another worker administration command holds the worker lock".into(),
                    );
                }
                _ => return Err(io_error(error)),
            }
        }
        self.check_retirement()?;
        Ok(lock)
    }

    fn check_retirement(&self) -> Result<(), String> {
        let parent = self
            .directory
            .parent()
            .ok_or("missing worker directory parent")?;
        match fs::symlink_metadata(parent.join(RETIRING)) {
            Ok(_) => {
                Err("worker uninstall is pending. Run sudo voff worker uninstall to finish".into())
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(io_error(error)),
        }
    }

    fn snapshot(&self) -> Result<(String, Metadata), String> {
        let file = self.file(LEDGER, 0o644)?;
        let metadata = file.metadata().map_err(io_error)?;
        Ok((limited_read(file, LEDGER_LIMIT)?, metadata))
    }

    fn publish(&self, contents: &str) -> Result<(), String> {
        if contents.len() as u64 > LEDGER_LIMIT {
            return Err("authorization ledger is full".into());
        }
        self.publish_managed(LEDGER, 0o644, contents)
    }

    fn publish_managed(&self, name: &str, mode: u32, contents: &str) -> Result<(), String> {
        let template = self.directory.join(format!(".{name}.XXXXXXXXXXXX"));
        let mut temporary = CString::new(template.as_os_str().as_bytes())
            .map_err(|_| "invalid authorization directory")?
            .into_bytes_with_nul();
        // mkstemp substitutes the template in place and exclusively creates a file.
        let fd = unsafe { libc::mkstemp(temporary.as_mut_ptr().cast()) };
        if fd < 0 {
            return Err(io_error(io::Error::last_os_error()));
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let path = Path::new(OsStr::from_bytes(&temporary[..temporary.len() - 1]));
        let result = (|| {
            if unsafe { libc::fchown(file.as_raw_fd(), self.uid, self.gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
            file.set_permissions(fs::Permissions::from_mode(mode))?;
            file.write_all(contents.as_bytes())?;
            file.sync_all()?;
            fs::rename(path, self.directory.join(name))?;
            File::open(self.directory)?.sync_all()
        })();
        if result.is_err() {
            let _ = fs::remove_file(path);
        }
        result.map_err(io_error)
    }
}

// Match the installer's macOS ACL check, including inherited entries.
pub(crate) fn no_acl(path: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let listing = Command::new("/bin/ls")
            .env_clear()
            .args(["-lde", "--"])
            .arg(path)
            .output()
            .map_err(io_error)?;
        if !listing.status.success()
            || listing.stdout.iter().filter(|&&byte| byte == b'\n').count() != 1
        {
            return Err(format!(
                "unexpected or unreadable permissions at {}",
                path.display()
            ));
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = path;
    Ok(())
}

struct Request {
    name: String,
    key: Option<String>,
    expiry: Option<String>,
    llm: Option<bool>,
}

struct Plan {
    description: String,
    token: String,
    replacement: Option<String>,
}

impl Request {
    fn plan(&self, ledger: &Ledger<'_>) -> Result<Plan, String> {
        let (contents, metadata) = ledger.snapshot()?;
        self.plan_from(&contents, &metadata, &now()?)
    }

    fn plan_from(&self, contents: &str, metadata: &Metadata, now: &str) -> Result<Plan, String> {
        let mut bindings = parse_ledger(contents)?;
        let existing = bindings.iter().position(|item| item.name == self.name);
        let description = if let Some(grant) = self.llm {
            let binding = existing
                .map(|index| &mut bindings[index])
                .filter(|binding| binding.access.active_at(now))
                .ok_or("llm mode requires an active submitter authorization")?;
            let action = if grant { "Grant" } else { "Revoke" };
            let before = if binding.llm {
                "standard, llm"
            } else {
                "standard"
            };
            let after = if grant { "standard, llm" } else { "standard" };
            binding.llm = grant;
            format!("{action} llm mode for submitter {} with key {}\n  Current modes {before}\n  Proposed modes {after}",
                self.name, fingerprint(&binding.blob))
        } else if let Some(blob) = &self.key {
            if self.expiry.as_deref().is_some_and(|expiry| expiry <= now) {
                return Err("submitter authorization expiry must be in the future".into());
            }
            if bindings
                .iter()
                .any(|item| item.blob == *blob && item.name != self.name)
            {
                return Err("public key is already bound to a different submitter".into());
            }
            let llm = existing
                .is_some_and(|index| bindings[index].llm && bindings[index].access.active_at(now));
            let binding = Binding {
                name: self.name.clone(),
                blob: blob.clone(),
                access: Access::Active(self.expiry.clone()),
                llm,
            };
            if let Some(index) = existing {
                if bindings[index].blob != *blob {
                    return Err(format!(
                        "submitter {} is reserved for its original public key",
                        self.name
                    ));
                }
                bindings[index] = binding;
            } else {
                bindings.push(binding);
            }
            let validity = match self.expiry.as_deref() {
                Some(expiry) => format!("Access expires {expiry}"),
                None => "Access lasts until revoked".into(),
            };
            format!(
                "Authorize submitter {} with key {}\n  {validity}",
                self.name,
                fingerprint(blob)
            )
        } else if let Some(index) = existing {
            let binding = &mut bindings[index];
            binding.access = Access::Revoked;
            binding.llm = false;
            format!(
                "Revoke submitter {} with key {}",
                self.name,
                fingerprint(&binding.blob)
            )
        } else {
            format!(
                "Revoke submitter {}\n  No authorization for this name",
                self.name
            )
        };
        let proposed = render_ledger(&bindings);
        // Bind confirmation to the operation and the exact snapshot, including an
        // intervening publication that restored the previous contents.
        let token = crate::digest(
            &serde_json::to_vec(&(
                "worker access v1",
                self.key.is_some(),
                &self.name,
                &self.key,
                &self.expiry,
                self.llm,
                metadata.dev(),
                metadata.ino(),
                metadata.ctime(),
                metadata.ctime_nsec(),
                &contents,
                &proposed,
            ))
            .map_err(|err| err.to_string())?,
        )?;
        Ok(Plan {
            description,
            token,
            replacement: (proposed != contents).then_some(proposed),
        })
    }
}

pub(crate) fn input(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    io::stdout().flush().map_err(io_error)?;
    let mut answer = String::new();
    if io::stdin().read_line(&mut answer).map_err(io_error)? == 0 {
        return Err("cancelled while awaiting input".into());
    }
    Ok(answer.trim().to_owned())
}

pub(crate) fn field(
    flag: &str,
    prompt: &str,
    value: Option<&str>,
    interactive: bool,
) -> Result<String, String> {
    if let Some(value) = value {
        return Ok(value.to_owned());
    }
    if interactive {
        let value = input(prompt)?;
        if !value.is_empty() {
            return Ok(value);
        }
    }
    Err(format!("missing {flag}"))
}

pub(crate) fn admin(action: &str, args: &[String]) -> Result<(), String> {
    let (mut name, mut fingerprint, mut expiry, mut mode) = (None, None, None, None);
    let (mut preview, mut discard) = (false, false);
    let mut remaining = args.iter().map(String::as_str);
    while let Some(flag) = remaining.next() {
        let slot = match flag {
            "--help" | "-h" => {
                println!("{HELP}");
                return Ok(());
            }
            "--preview" if !preview => {
                preview = true;
                continue;
            }
            "--discard" if action == "authorize" && !discard => {
                discard = true;
                continue;
            }
            "--name" => &mut name,
            "--mode" => &mut mode,
            "--fingerprint" if action == "authorize" => &mut fingerprint,
            "--expires" if action == "authorize" => &mut expiry,
            _ => return Err(format!("unknown or repeated option {flag}\n{HELP}")),
        };
        let value = remaining
            .next()
            .filter(|value| !value.starts_with("--"))
            .ok_or_else(|| format!("{flag} requires a value"))?;
        crate::once(slot, value, flag)?;
    }
    if expiry.is_some_and(|expiry| !valid_expiry(expiry)) {
        return Err("--expires requires a valid UTC time in YYYYMMDDHHMMSSZ form".into());
    }
    if discard && expiry.is_some() {
        return Err("--discard and --expires cannot be combined".into());
    }
    if name.is_some_and(|name| !valid_name(name)) {
        return Err("invalid submitter name".into());
    }
    if let Some(mode) = mode {
        if mode != "llm" {
            return Err("--mode requires llm".into());
        }
        if name.is_none() || fingerprint.is_some() || expiry.is_some() || discard {
            return Err("use --name NAME with --mode llm for an active submitter".into());
        }
    }
    if mode.is_none() && action == "authorize" && name.is_some() != fingerprint.is_some() {
        return Err(
            "select a pending request with both --name NAME and --fingerprint SHA256:FINGERPRINT"
                .into(),
        );
    }
    if fingerprint.is_some_and(|fingerprint| !valid_fingerprint(fingerprint)) {
        return Err("--fingerprint requires an OpenSSH SHA256 fingerprint".into());
    }
    if unsafe { libc::geteuid() } != 0 {
        return Err("worker access administration requires root. Rerun with sudo.".into());
    }
    let interactive = io::stdin().is_terminal();
    if !interactive && !preview {
        return Err(
            "application requires an interactive terminal (use --preview to see the plan)".into(),
        );
    }
    let ledger = Ledger::installed();
    if action == "authorize" && mode.is_none() {
        let selector = name.zip(fingerprint);
        if selector.is_none() && !interactive {
            return Err(
                "noninteractive preview requires --name NAME and --fingerprint SHA256:FINGERPRINT"
                    .into(),
            );
        }
        let queue = Queue::installed(&ledger)?;
        ledger.check_retirement()?;
        let Some(selected) = queue.read()?.select(selector, choose_request)? else {
            println!("No changes applied.");
            return Ok(());
        };
        if discard {
            return discard_enrollment(&ledger, &queue, &selected, preview);
        }
        return approve_enrollment(&ledger, &queue, &selected, expiry, preview);
    }
    let name = field("--name NAME", "Submitter name: ", name, interactive)?;
    if !valid_name(&name) {
        return Err("invalid submitter name".into());
    }
    let request = Request {
        name,
        key: None,
        expiry: None,
        llm: mode.map(|_| action == "authorize"),
    };
    let plan = {
        let _lock = ledger.lock()?;
        ledger.check_retirement()?;
        request.plan(&ledger)?
    };
    println!("{}", plan.description);
    if plan.replacement.is_none() {
        println!("No changes needed.");
    }
    if preview || plan.replacement.is_none() || !confirm_plan()? {
        return Ok(());
    }
    let _administration = ledger.lock_administration()?;
    let _lock = ledger.lock()?;
    apply_plan(&ledger, &request, &plan.token)?;
    Ok(())
}

fn approve_enrollment(
    ledger: &Ledger<'_>,
    queue: &Queue,
    selected: &PendingRequest,
    expiry: Option<&str>,
    preview: bool,
) -> Result<(), String> {
    let request = selected.grant(expiry);
    let plan = {
        let _access = ledger.lock()?;
        ledger.check_retirement()?;
        queue.read()?.check_selected(selected)?;
        request.plan(ledger)?
    };
    println!("{}", plan.description);
    if plan.replacement.is_none() {
        println!(
            "Access is already granted with these settings. Approval clears this pending request."
        );
    }
    if preview || !confirm_plan()? {
        return Ok(());
    }
    let _administration = ledger.lock_administration()?;
    let _access = ledger.lock()?;
    let _enrollment = queue.lock_for_approval()?;
    let mut inbox = queue.read()?;
    inbox.remove(selected)?;
    // Publish the grant first so an interrupted cleanup leaves a retryable request.
    apply_plan(ledger, &request, &plan.token)?;
    queue.dispose_locked(&inbox).map_err(|err| {
        format!("Worker access is granted, but the pending request could not be cleared: {err}")
    })?;
    println!("Enrollment request approved for {}.", request.name);
    Ok(())
}

fn discard_enrollment(
    ledger: &Ledger<'_>,
    queue: &Queue,
    selected: &PendingRequest,
    preview: bool,
) -> Result<(), String> {
    println!(
        "Discard pending enrollment request for {}",
        selected.description()
    );
    if preview || !confirm_plan()? {
        return Ok(());
    }
    let _administration = ledger.lock_administration()?;
    let _enrollment = queue.lock_for_approval()?;
    let mut inbox = queue.read()?;
    inbox.remove(selected)?;
    queue.dispose_locked(&inbox)?;
    println!("Pending enrollment request discarded.");
    Ok(())
}

fn confirm_plan() -> Result<bool, String> {
    let confirmed = matches!(
        input("Apply this plan? [y/N] ")?
            .to_ascii_lowercase()
            .as_str(),
        "y" | "yes"
    );
    if !confirmed {
        println!("No changes applied.");
    }
    Ok(confirmed)
}

fn apply_plan(ledger: &Ledger<'_>, request: &Request, token: &str) -> Result<(), String> {
    // The caller holds the administration and access locks.
    let plan = request.plan(ledger)?;
    if plan.token != token {
        return Err("worker access plan changed. Preview again before applying.".into());
    }
    if let Some(replacement) = plan.replacement {
        ledger.publish(&replacement)?;
        println!("Worker access updated for {}.", request.name);
    } else {
        println!("No changes needed for {}.", request.name);
    }
    Ok(())
}

fn auth_blob(contents: &str) -> Result<&str, String> {
    // OpenSSH's ExposeAuthInfo records the successful publickey method and
    // the serialized key with a trailing newline.
    contents
        .strip_prefix("publickey ssh-ed25519 ")
        .and_then(|line| line.strip_suffix('\n'))
        .filter(|blob| decode_key(blob).is_some())
        .ok_or_else(|| "SSH session lacks a single authenticated Ed25519 key".into())
}

fn resolve(ledger: &str, auth_info: &str, now: &str) -> Result<Binding, String> {
    let blob = auth_blob(auth_info)?;
    for entry in parse_ledger(ledger)? {
        if entry.blob == blob {
            if entry.access.active_at(now) {
                return Ok(entry);
            }
            break;
        }
    }
    Err("the SSH public key has no current worker authorization".into())
}

fn authenticated_binding() -> Result<Binding, String> {
    let path =
        env::var_os("SSH_USER_AUTH").ok_or("SSH authentication information is unavailable")?;
    let path = Path::new(&path);
    let valid_path = path.parent() == Some(Path::new("/tmp"))
        && path
            .file_name()
            .and_then(OsStr::to_str)
            .and_then(|name| name.strip_prefix("sshauth."))
            .is_some_and(|suffix| {
                (6..=15).contains(&suffix.len())
                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
            });
    if !valid_path {
        return Err("unexpected SSH authentication information path".into());
    }
    let file = nofollow(path)?;
    let metadata = file.metadata().map_err(io_error)?;
    if !metadata.is_file()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
    {
        return Err("unsafe SSH authentication information file".into());
    }
    let auth_info = limited_read(file, KEY_LIMIT)?;
    let ledger = Ledger::installed();
    ledger.check_directory()?;
    let (contents, _) = ledger.snapshot()?;
    resolve(&contents, &auth_info, &now()?)
}

pub(crate) struct Submitter {
    pub(crate) name: String,
    pub(crate) llm: bool,
}

impl From<Binding> for Submitter {
    fn from(binding: Binding) -> Self {
        Self {
            name: binding.name,
            llm: binding.llm,
        }
    }
}

pub(crate) fn authenticated_submitter() -> Result<Submitter, String> {
    authenticated_binding().map(Submitter::from)
}

#[cfg(test)]
pub(crate) fn fixture_submitter(
    ledger: &str,
    auth_info: &str,
    now: &str,
) -> Result<Submitter, String> {
    resolve(ledger, auth_info, now).map(Submitter::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALICE: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const BOB: &str = "AAAAC3NzaC1lZDI1NTE5AAAAIBERERERERERERERERERERERERERERERERERERERERER";
    const NOW: &str = "20320102030405Z";
    const LATER: &str = "20320102030406Z";
    const BEFORE: &str = "20320102030404Z";

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> Self {
            let path = env::temp_dir().join("voff-access.XXXXXXXXXXXX");
            let mut path = CString::new(path.as_os_str().as_bytes())
                .unwrap()
                .into_bytes_with_nul();
            assert!(!unsafe { libc::mkdtemp(path.as_mut_ptr().cast()) }.is_null());
            Self(Path::new(OsStr::from_bytes(&path[..path.len() - 1])).to_owned())
        }

        fn ledger(&self) -> Ledger<'_> {
            let metadata = fs::metadata(&self.0).unwrap();
            Ledger {
                directory: &self.0,
                uid: metadata.uid(),
                gid: metadata.gid(),
            }
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn auth(blob: &str) -> String {
        format!("publickey {KEY_TYPE} {blob}\n")
    }

    fn request(name: &str, key: Option<&str>, expiry: Option<&str>) -> Request {
        Request {
            name: name.to_owned(),
            key: key.map(str::to_owned),
            expiry: expiry.map(str::to_owned),
            llm: None,
        }
    }

    #[test]
    fn validates_name_expiry_and_key_format() {
        assert!(valid_name("_alice.dev-1"));
        for invalid in ["", ".alice", "-alice", "a b", "a\n", "álice"] {
            assert!(!valid_name(invalid));
        }
        assert!(!valid_name(&"a".repeat(121)));
        assert!(valid_expiry("20000229120100Z"));
        assert!(valid_expiry("20240229000000Z"));
        for invalid in [
            "21000229000000Z",
            "20250101000060Z",
            "20320101240000Z",
            "20320101000000",
            "20320101000000z",
        ] {
            assert!(!valid_expiry(invalid));
        }
        let line = format!("{KEY_TYPE} {ALICE}");
        assert_eq!(
            normalize_key(&format!("{line} harmless comment\n")).unwrap(),
            format!("{line}\n")
        );
        assert!(normalize_key(&format!("{line}\n{line}\n")).is_err());
        assert!(normalize_key(&format!("restrict {line}\n")).is_err());
        assert!(normalize_key(&format!("{line}=\n")).is_err());
        assert!(normalize_key(&format!("{KEY_TYPE} {}\n", "A".repeat(68))).is_err());
    }

    #[test]
    fn host_key_reader_returns_only_a_safe_canonical_public_key() {
        let fixture = Fixture::new();
        let owner = fs::metadata(&fixture.0).unwrap().uid();
        let path = fixture.0.join("ssh_host_ed25519_key.pub");
        assert!(read_host_public_key(&path, owner).is_err());
        let public_key = format!("{KEY_TYPE} {ALICE}");
        fs::write(&path, format!("{public_key} root@fixture\n")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(read_host_public_key(&path, owner).unwrap(), public_key);
        assert!(read_host_public_key(&path, owner.wrapping_add(1)).is_err());
        for mode in [0o666, 0o600] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            assert!(read_host_public_key(&path, owner).is_err());
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        for invalid in [
            format!("{public_key}\n{public_key}\n"),
            "-----BEGIN OPENSSH PRIVATE KEY-----\n".into(),
            "ssh-ed25519 malformed\n".into(),
            format!("{public_key} {}\n", "x".repeat(KEY_LIMIT as usize)),
        ] {
            fs::write(&path, invalid).unwrap();
            assert!(read_host_public_key(&path, owner).is_err());
        }
        fs::write(&path, format!("{public_key}\n")).unwrap();
        let alias = fixture.0.join("alias");
        fs::hard_link(&path, &alias).unwrap();
        assert!(read_host_public_key(&path, owner).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink(&alias, &path).unwrap();
        assert!(read_host_public_key(&path, owner).is_err());
        fs::remove_file(&path).unwrap();
        let fifo = CString::new(path.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o644) }, 0);
        assert!(read_host_public_key(&path, owner).is_err());
        assert!(read_host_public_key(&fixture.0, owner).is_err());
    }

    #[test]
    fn accepted_key_resolves_only_against_a_current_binding() {
        let ledger = format!("restrict,expiry-time=\"{LATER}\" {KEY_TYPE} {ALICE} alice\nrestrict {KEY_TYPE} {BOB} bob\n");
        assert_eq!(resolve(&ledger, &auth(ALICE), NOW).unwrap().name, "alice");
        assert_eq!(resolve(&ledger, &auth(BOB), NOW).unwrap().name, "bob");
        assert!(resolve(&ledger, &auth(ALICE), LATER).is_err());
        assert!(resolve(&ledger, &format!("{}{}", auth(BOB), auth(ALICE)), NOW).is_err());
        assert!(resolve(&ledger, &format!("publickey {KEY_TYPE} {ALICE} bob\n"), NOW).is_err());
        assert!(resolve(&ledger, &format!("password {KEY_TYPE} {ALICE}\n"), NOW).is_err());
        assert!(resolve(
            &format!("# revoked {KEY_TYPE} {ALICE} alice\n"),
            &auth(ALICE),
            NOW
        )
        .is_err());
    }

    #[test]
    fn revocation_reserves_ownership_and_preserves_other_bindings() {
        let fixture = Fixture::new();
        let metadata = fs::metadata(&fixture.0).unwrap();
        let bob = format!("restrict {KEY_TYPE} {BOB} bob\n");
        let starting = format!("restrict {KEY_TYPE} {ALICE} alice\n{bob}");
        let revoked = request("alice", None, None)
            .plan_from(&starting, &metadata, NOW)
            .unwrap()
            .replacement
            .unwrap();
        assert_eq!(
            revoked,
            format!("# revoked {KEY_TYPE} {ALICE} alice\n{bob}")
        );
        assert!(request("alice", None, None)
            .plan_from(&revoked, &metadata, NOW)
            .unwrap()
            .replacement
            .is_none());
        assert!(request("new-name", Some(ALICE), None)
            .plan_from(&revoked, &metadata, NOW)
            .is_err());
        assert!(request("alice", Some(BOB), None)
            .plan_from(&revoked, &metadata, NOW)
            .is_err());
        assert_eq!(
            request("alice", Some(ALICE), None)
                .plan_from(&revoked, &metadata, NOW)
                .unwrap()
                .replacement
                .unwrap(),
            starting
        );
        assert_eq!(resolve(&revoked, &auth(BOB), NOW).unwrap().name, "bob");
    }

    #[test]
    fn parse_refuses_unmanaged_and_duplicate_records() {
        for contents in [
            format!("{KEY_TYPE} {ALICE} alice\n"),
            format!("restrict {KEY_TYPE} {ALICE} alice"),
            format!("restrict {KEY_TYPE} {ALICE} alice\r\n"),
            format!("restrict {KEY_TYPE} {ALICE} alice\n# revoked {KEY_TYPE} {ALICE} other\n"),
            format!("restrict {KEY_TYPE} {ALICE} alice\n# revoked {KEY_TYPE} {BOB} alice\n"),
            format!("restrict {KEY_TYPE} {ALICE} alice standard\n"),
            format!("# revoked {KEY_TYPE} {ALICE} alice llm\n"),
        ] {
            assert!(parse_ledger(&contents).is_err(), "{contents}");
        }
    }

    #[test]
    fn explicit_llm_grant_and_revocation_preserve_the_active_ssh_binding() {
        let fixture = Fixture::new();
        let metadata = fs::metadata(&fixture.0).unwrap();
        let standard = format!("restrict,expiry-time=\"{LATER}\" {KEY_TYPE} {ALICE} alice\n");
        let other = format!("restrict {KEY_TYPE} {BOB} bob\n");
        let ledger = format!("{standard}{other}");
        assert!(!resolve(&ledger, &auth(ALICE), NOW).unwrap().llm);

        let grant = Request {
            llm: Some(true),
            ..request("alice", None, None)
        };
        let plan = grant.plan_from(&ledger, &metadata, NOW).unwrap();
        assert!(plan
            .description
            .contains("Current modes standard\n  Proposed modes standard, llm"));
        let granted = plan.replacement.unwrap();
        assert_eq!(
            granted,
            format!("{}{other}", standard.replace("alice\n", "alice llm\n"))
        );
        assert!(resolve(&granted, &auth(ALICE), NOW).unwrap().llm);
        assert!(!resolve(&granted, &auth(BOB), NOW).unwrap().llm);
        assert!(resolve(&granted, &auth(ALICE), LATER).is_err());
        assert!(grant.plan_from(&granted, &metadata, LATER).is_err());
        assert!(grant
            .plan_from(&granted, &metadata, NOW)
            .unwrap()
            .replacement
            .is_none());

        let reenroll = request("alice", Some(ALICE), Some(LATER));
        assert!(reenroll
            .plan_from(&granted, &metadata, NOW)
            .unwrap()
            .replacement
            .is_none());
        let reactivated = request("alice", Some(ALICE), None)
            .plan_from(&granted, &metadata, LATER)
            .unwrap()
            .replacement
            .unwrap();
        assert!(!resolve(&reactivated, &auth(ALICE), LATER).unwrap().llm);

        let revoke_mode = Request {
            llm: Some(false),
            ..request("alice", None, None)
        };
        assert_eq!(
            revoke_mode
                .plan_from(&granted, &metadata, NOW)
                .unwrap()
                .replacement
                .unwrap(),
            ledger
        );
        assert_ne!(
            plan.token,
            revoke_mode
                .plan_from(&ledger, &metadata, NOW)
                .unwrap()
                .token
        );
        let revoked = request("alice", None, None)
            .plan_from(&granted, &metadata, NOW)
            .unwrap()
            .replacement
            .unwrap();
        assert_eq!(
            revoked,
            format!("# revoked {KEY_TYPE} {ALICE} alice\n{other}")
        );
        assert!(grant.plan_from(&revoked, &metadata, NOW).is_err());
        assert_eq!(
            reenroll
                .plan_from(&revoked, &metadata, NOW)
                .unwrap()
                .replacement
                .unwrap(),
            ledger
        );
    }

    #[test]
    fn plan_uses_operation_and_exact_snapshot() {
        let fixture = Fixture::new();
        let ledger = fixture.ledger();
        ledger.publish("").unwrap();
        let (contents, metadata) = ledger.snapshot().unwrap();
        let grant = request("alice", Some(ALICE), Some(LATER));
        let token = grant.plan_from(&contents, &metadata, NOW).unwrap().token;
        for changed in [
            request("alice", None, None),
            request("alice", Some(ALICE), None),
            request("alice", Some(BOB), Some(LATER)),
            request("bob", Some(ALICE), Some(LATER)),
        ] {
            assert_ne!(
                changed.plan_from(&contents, &metadata, NOW).unwrap().token,
                token
            );
        }
        let unrelated = format!("restrict {KEY_TYPE} {BOB} bob\n");
        assert_ne!(
            grant.plan_from(&unrelated, &metadata, NOW).unwrap().token,
            token
        );
        assert!(grant.plan_from(&contents, &metadata, LATER).is_err());

        ledger.publish(&unrelated).unwrap();
        ledger.publish(&contents).unwrap();
        let (restored, metadata) = ledger.snapshot().unwrap();
        assert_eq!(restored, contents);
        assert_ne!(
            grant.plan_from(&restored, &metadata, BEFORE).unwrap().token,
            token
        );
    }

    #[test]
    fn snapshot_refuses_foreign_mode_hard_links_and_symlinks() {
        let fixture = Fixture::new();
        let ledger = fixture.ledger();
        ledger.publish("").unwrap();
        let destination = fixture.0.join(LEDGER);
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(ledger.snapshot().is_err());
        fs::set_permissions(&destination, fs::Permissions::from_mode(0o644)).unwrap();
        let other = fixture.0.join("other");
        fs::hard_link(&destination, &other).unwrap();
        assert!(ledger.snapshot().is_err());
        fs::remove_file(&destination).unwrap();
        std::os::unix::fs::symlink(&other, &destination).unwrap();
        assert!(ledger.snapshot().is_err());
    }
}
