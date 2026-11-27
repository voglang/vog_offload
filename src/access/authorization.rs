use super::{input, limited_read, normalize_key, read_public_key, valid_name, KEY_LIMIT};
use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fs::File;
use std::mem::MaybeUninit;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::ptr;

const NAME_LIMIT: u64 = 121; // 120 name bytes and a newline
const NAME_FLAG: &str = "--name NAME";
const KEY_FLAG: &str = "--public-key FILE";

struct LocalSubmitter {
    uid: libc::uid_t,
    home: PathBuf,
    config_home: Option<PathBuf>,
}

impl LocalSubmitter {
    fn invoking() -> Option<Self> {
        // A submitter is provisioned under a regular account. When sudo runs
        // worker administration, its HOME can be the administrator's root home.
        let effective_uid = unsafe { libc::geteuid() };
        let uid = if effective_uid == 0 {
            env::var("SUDO_UID").ok()?.parse().ok()?
        } else {
            effective_uid
        };
        if uid == 0 {
            return None;
        }
        let mut account = MaybeUninit::<libc::passwd>::uninit();
        let mut buffer = vec![0; 16_384];
        let mut result = ptr::null_mut();
        // getpwuid_r writes the record and strings into the supplied storage.
        let lookup = unsafe {
            libc::getpwuid_r(
                uid,
                account.as_mut_ptr(),
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if lookup != 0 || result.is_null() {
            return None;
        }
        let account = unsafe { account.assume_init() };
        if account.pw_uid != uid || account.pw_dir.is_null() {
            return None;
        }
        let home = unsafe { CStr::from_ptr(account.pw_dir) };
        Some(Self {
            uid,
            home: PathBuf::from(OsStr::from_bytes(home.to_bytes())),
            config_home: env::var_os("XDG_CONFIG_HOME").map(PathBuf::from),
        })
    }

    fn saved_name(&self) -> Option<String> {
        let home = absolute_directory(&self.home, self.uid)?;
        let config = match self
            .config_home
            .as_deref()
            .filter(|path| path.is_absolute())
        {
            Some(path) => absolute_directory(path, self.uid)?,
            None => child_directory(&home, ".config", self.uid, Directory::UserOwned)?,
        };
        let offload = child_directory(&config, "vog-offload", self.uid, Directory::UserOwned)?;
        let binding = child_directory(&offload, ".submitter", self.uid, Directory::Private)?;
        let file = private_file(&binding, "submitter", self.uid)?;
        let raw = limited_read(file, NAME_LIMIT).ok()?;
        let name = raw.strip_suffix('\n').filter(|name| valid_name(name))?;
        Some(name.to_owned())
    }

    fn public_key(&self) -> Option<String> {
        let home = absolute_directory(&self.home, self.uid)?;
        let ssh = child_directory(&home, ".ssh", self.uid, Directory::UserOwned)?;
        let identity = child_directory(&ssh, "vog-offload", self.uid, Directory::Private)?;
        let file = private_file(&identity, "id_ed25519.pub", self.uid)?;
        normalize_key(&limited_read(file, KEY_LIMIT).ok()?).ok()
    }
}

pub(crate) fn authorization_input(
    name: Option<&str>,
    path: Option<&str>,
    interactive: bool,
) -> Result<(String, String), String> {
    let local = if path.is_none() {
        LocalSubmitter::invoking()
    } else {
        None
    };
    resolve(
        name,
        path,
        interactive,
        local.as_ref(),
        input,
        read_public_key,
    )
}

fn resolve(
    name: Option<&str>,
    path: Option<&str>,
    interactive: bool,
    local: Option<&LocalSubmitter>,
    mut prompt: impl FnMut(&str) -> Result<String, String>,
    read_key: impl FnOnce(&str) -> Result<String, String>,
) -> Result<(String, String), String> {
    let local = local.filter(|_| path.is_none());
    let saved_name = local.and_then(LocalSubmitter::saved_name);
    let name = match name {
        Some(name) => name.to_owned(),
        None if interactive => {
            let label = match &saved_name {
                Some(saved) => format!("Submitter name [{saved}]: "),
                None => "Submitter name: ".to_owned(),
            };
            let answer = prompt(&label)?;
            if answer.is_empty() {
                saved_name
                    .clone()
                    .ok_or_else(|| format!("missing {NAME_FLAG}"))?
            } else {
                answer
            }
        }
        None => saved_name
            .clone()
            .ok_or_else(|| format!("missing {NAME_FLAG}"))?,
    };
    if !valid_name(&name) {
        return Err("invalid submitter name".into());
    }
    if saved_name.as_deref() == Some(name.as_str()) {
        if let Some(key) = local.and_then(LocalSubmitter::public_key) {
            return Ok((name, key));
        }
    }
    let path = match path {
        Some(path) => path.to_owned(),
        None if interactive => prompt("Submitter Ed25519 public key file: ")?,
        None => return Err(format!("missing {KEY_FLAG}")),
    };
    if path.is_empty() {
        return Err(format!("missing {KEY_FLAG}"));
    }
    Ok((name, read_key(&path)?))
}

#[derive(Clone, Copy)]
enum Directory {
    Ancestor,
    UserOwned,
    Private,
}

#[cfg(target_os = "macos")]
const DIRECTORY_FLAGS: libc::c_int = libc::O_SEARCH;
#[cfg(target_os = "linux")]
const DIRECTORY_FLAGS: libc::c_int = libc::O_PATH | libc::O_DIRECTORY;
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
const DIRECTORY_FLAGS: libc::c_int = libc::O_DIRECTORY;

fn open_at(parent: RawFd, name: &OsStr, flags: libc::c_int) -> Option<File> {
    let name = CString::new(name.as_bytes()).ok()?;
    // Each call opens one component relative to a directory already checked.
    let fd = unsafe {
        libc::openat(
            parent,
            name.as_ptr(),
            flags | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    (fd >= 0).then(|| unsafe { File::from_raw_fd(fd) })
}

fn absolute_directory(path: &Path, uid: libc::uid_t) -> Option<File> {
    if !path.is_absolute()
        || path
            .as_os_str()
            .as_bytes()
            .split(|&byte| byte == b'/')
            .any(|part| matches!(part, b"." | b".."))
    {
        return None;
    }
    let mut directory = open_at(libc::AT_FDCWD, OsStr::new("/"), DIRECTORY_FLAGS)?;
    let mut components = path.components();
    components.next(); // RootDir
    let mut components = components.peekable();
    while let Some(Component::Normal(name)) = components.next() {
        directory = open_at(directory.as_raw_fd(), name, DIRECTORY_FLAGS)?;
        let kind = if components.peek().is_some() {
            Directory::Ancestor
        } else {
            Directory::UserOwned
        };
        if !safe_directory(&directory, uid, kind) {
            return None;
        }
    }
    // The account home and XDG base must be owned by the submitter.
    (path != Path::new("/")).then_some(directory)
}

fn child_directory(parent: &File, name: &str, uid: libc::uid_t, kind: Directory) -> Option<File> {
    let dir = open_at(parent.as_raw_fd(), OsStr::new(name), DIRECTORY_FLAGS)?;
    safe_directory(&dir, uid, kind).then_some(dir)
}

fn safe_directory(directory: &File, uid: libc::uid_t, kind: Directory) -> bool {
    let Ok(metadata) = directory.metadata() else {
        return false;
    };
    let mode = metadata.mode();
    let caller_owned = metadata.uid() == uid;
    let safe_permissions = match kind {
        // A root-owned sticky directory, such as /tmp, protects the names of
        // its checked children from other users' writes and renames.
        Directory::Ancestor if metadata.uid() == 0 => {
            let search = if caller_owned { 0o100 } else { 0o001 };
            mode & search != 0 && (mode & 0o022 == 0 || mode & 0o1000 != 0)
        }
        Directory::Ancestor | Directory::UserOwned => {
            caller_owned && mode & 0o100 != 0 && mode & 0o022 == 0
        }
        Directory::Private => caller_owned && mode & 0o7777 == 0o700,
    };
    metadata.is_dir() && safe_permissions && safe_acl(directory, matches!(kind, Directory::Private))
}

fn private_file(parent: &File, name: &str, uid: libc::uid_t) -> Option<File> {
    // NONBLOCK prevents an unexpected FIFO from blocking before fstat.
    let file = open_at(
        parent.as_raw_fd(),
        OsStr::new(name),
        libc::O_RDONLY | libc::O_NONBLOCK,
    )?;
    let metadata = file.metadata().ok()?;
    if metadata.is_file()
        && metadata.uid() == uid
        && metadata.mode() & 0o7777 == 0o600
        && metadata.nlink() == 1
        && safe_acl(&file, true)
    {
        Some(file)
    } else {
        None
    }
}

#[cfg(not(target_os = "macos"))]
pub(super) fn safe_acl(_file: &File, _private: bool) -> bool {
    // POSIX ACL masks cannot grant group or other write outside the mode bits.
    true
}

#[cfg(target_os = "macos")]
pub(super) fn safe_acl(file: &File, private: bool) -> bool {
    use libc::{c_int, c_uint, c_void};
    use std::io;

    const ACL_TYPE_EXTENDED: c_uint = 0x100;
    const ACL_FIRST_ENTRY: c_int = 0;
    const ACL_NEXT_ENTRY: c_int = -1;
    const ACL_EXTENDED_DENY: c_uint = 2;
    const ACL_SEARCH: u64 = 1 << 3;

    // macOS ACLs can grant access independently of the POSIX mode bits.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_uint) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, index: c_int, entry: *mut *mut c_void) -> c_int;
        fn acl_get_tag_type(entry: *mut c_void, tag: *mut c_uint) -> c_int;
        fn acl_get_permset_mask_np(entry: *mut c_void, mask: *mut u64) -> c_int;
        fn acl_free(acl: *mut c_void) -> c_int;
    }

    // The descriptor remains open throughout the ACL inspection. The lookup
    // returns owned ACL storage; its entries remain valid until acl_free.
    unsafe {
        let acl = acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED);
        if acl.is_null() {
            return matches!(
                io::Error::last_os_error().raw_os_error(),
                Some(libc::ENOENT | libc::ENOTSUP)
            );
        }
        let safe = if private {
            false
        } else {
            let mut index = ACL_FIRST_ENTRY;
            loop {
                let mut entry = ptr::null_mut();
                if acl_get_entry(acl, index, &mut entry) != 0 {
                    // Darwin reports EINVAL at the end of a valid ACL.
                    break io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL);
                }
                let (mut tag, mut mask) = (0, 0);
                if acl_get_tag_type(entry, &mut tag) != 0
                    || tag != ACL_EXTENDED_DENY
                    || acl_get_permset_mask_np(entry, &mut mask) != 0
                    || mask & ACL_SEARCH != 0
                {
                    break false;
                }
                index = ACL_NEXT_ENTRY;
            }
        };
        acl_free(acl);
        safe
    }
}

#[cfg(test)]
#[path = "authorization_tests.rs"]
mod tests;
