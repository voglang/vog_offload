use std::{
    io,
    mem::{self, MaybeUninit},
    sync::OnceLock,
};

// XNU's proc_info_private.h documents the stable ABI for this flavor.
const PROC_PIDUNIQIDENTIFIERINFO: libc::c_int = 17;

#[repr(C)]
struct ProcessIdentity {
    uuid: [u8; 16],
    unique_id: u64,
    parent_unique_id: u64,
    pid_version: i32,
    parent_pid_version: i32,
    reserved: [u64; 2],
}

const _: [(); 56] = [(); mem::size_of::<ProcessIdentity>()];

#[repr(C)]
struct AuditToken([u32; 8]);

type AuditSignal = unsafe extern "C" fn(*mut AuditToken, libc::c_int) -> libc::c_int;

pub(super) fn signal_other_groups(session: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    for pid in process_ids()? {
        if session_id(pid)? == Some(session) && process_group(pid)? != Some(session) {
            signal_member(pid, session, signal)?;
        }
    }
    Ok(())
}

pub(super) fn stopped(session: libc::pid_t) -> io::Result<bool> {
    session_stopped(session, false)
}

pub(super) fn force_until_stopped(session: libc::pid_t) -> io::Result<bool> {
    session_stopped(session, true)
}

fn session_stopped(session: libc::pid_t, force: bool) -> io::Result<bool> {
    let before = process_ids()?;
    let mut running = false;
    for &pid in &before {
        // getsid excludes zombies, including the unreaped launcher.
        if session_id(pid)? == Some(session) {
            if !force {
                return Ok(false);
            }
            running = true;
            signal_member(pid, session, libc::SIGKILL)?;
        }
    }
    if running {
        return Ok(false);
    }
    // A process can fork after the first PID snapshot and exit before its
    // session lookup. If any new PIDs appeared, take another observation.
    Ok(process_ids()?
        .iter()
        .all(|pid| before.binary_search(pid).is_ok()))
}

fn signal_member(pid: libc::pid_t, session: libc::pid_t, signal: libc::c_int) -> io::Result<()> {
    let Some(version) = pid_version(pid)? else {
        return Ok(());
    };
    // Read membership after obtaining the version. If the PID was
    // recycled before this check, the audited signal rejects the old
    // version. A process outside the held session cannot join it.
    if session_id(pid)? == Some(session) {
        signal_identity(pid, version, signal)?;
    }
    Ok(())
}

fn process_ids() -> io::Result<Vec<libc::pid_t>> {
    let mut pids = vec![0; 256];
    loop {
        let bytes = libc::c_int::try_from(pids.len() * mem::size_of::<libc::pid_t>())
            .map_err(|_| io::Error::other("process ID list is too large"))?;
        let count = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if count <= 0 {
            return Err(io::Error::last_os_error());
        }
        let count = count as usize;
        if count > pids.len() {
            return Err(io::Error::other("invalid process ID list size"));
        }
        if count < pids.len() {
            pids.truncate(count);
            pids.retain(|pid| *pid > 1);
            pids.sort_unstable();
            return Ok(pids);
        }
        pids.resize(pids.len() * 2, 0);
    }
}

fn session_id(pid: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    process_value(unsafe { libc::getsid(pid) })
}

fn process_group(pid: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    process_value(unsafe { libc::getpgid(pid) })
}

fn process_value(value: libc::pid_t) -> io::Result<Option<libc::pid_t>> {
    if value >= 0 {
        return Ok(Some(value));
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        // Darwin's session and group lookups exclude zombies.
        Ok(None)
    } else {
        Err(error)
    }
}

fn pid_version(pid: libc::pid_t) -> io::Result<Option<u32>> {
    let mut identity = MaybeUninit::<ProcessIdentity>::uninit();
    let size = mem::size_of::<ProcessIdentity>() as libc::c_int;
    let received = unsafe {
        libc::proc_pidinfo(
            pid,
            PROC_PIDUNIQIDENTIFIERINFO,
            0,
            identity.as_mut_ptr().cast(),
            size,
        )
    };
    if received == 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(libc::ESRCH) {
            return Ok(None);
        }
        return Err(error);
    }
    if received != size {
        return Err(io::Error::other("invalid process identity size"));
    }
    Ok(Some(unsafe { identity.assume_init() }.pid_version as u32))
}

fn signal_identity(pid: libc::pid_t, version: u32, signal: libc::c_int) -> io::Result<()> {
    static FUNCTION: OnceLock<Option<AuditSignal>> = OnceLock::new();
    // Resolve at runtime so the worker still runs on systems that predate
    // audited signaling. A stop that needs it reports uncertainty there.
    let function = FUNCTION
        .get_or_init(|| {
            let symbol =
                unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"proc_signal_with_audittoken".as_ptr()) };
            if symbol.is_null() {
                None
            } else {
                Some(unsafe { mem::transmute::<*mut libc::c_void, AuditSignal>(symbol) })
            }
        })
        .ok_or_else(|| {
            io::Error::new(io::ErrorKind::Unsupported, "audited signaling unavailable")
        })?;
    let mut token = AuditToken([0; 8]);
    // XNU checks the process ID and PID version for this operation.
    token.0[5] = pid as u32;
    token.0[7] = version;
    let errno = unsafe { function(&mut token, signal) };
    match errno {
        0 | libc::ESRCH => Ok(()),
        _ => Err(io::Error::from_raw_os_error(errno)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::process::ExitStatusExt, process::Command, time::Duration};

    #[test]
    fn audited_signal_rejects_a_stale_pid_version() {
        let mut child = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        let version = pid_version(pid).unwrap().unwrap();
        let stale = signal_identity(pid, version.wrapping_add(1), libc::SIGKILL);
        if stale
            .as_ref()
            .is_err_and(|error| error.kind() == io::ErrorKind::Unsupported)
        {
            child.kill().unwrap();
            child.wait().unwrap();
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
        let survived = child.try_wait().unwrap().is_none();
        let actual = signal_identity(pid, version, libc::SIGKILL);
        if actual.is_err() {
            child.kill().unwrap();
        }
        let status = child.wait().unwrap();
        stale.unwrap();
        assert!(survived, "signaled a PID with a stale version");
        actual.unwrap();
        assert_eq!(status.signal(), Some(libc::SIGKILL));
    }
}
