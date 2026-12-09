//! The process table from libproc and `getsid(2)`, on macOS.
//!
//! `proc_pidinfo(PROC_PIDTBSDINFO)` reports a process's parent, group,
//! terminal, state, and start time in one call. It has no session field,
//! and `ps`'s `sess` column on macOS is a sanitized kernel pointer (usually
//! zero), so the session comes from `getsid(2)`, which Bash reached through
//! its snapshotted Python helper.

use super::{Id, Process, ScanError, StartIdentity};
use std::io;
use std::mem;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::ptr;
use std::time::Duration;

/// Register before TERM so a quick leader exit can wake the group wait.
/// This private queue is optional and grants no process authority.
pub(super) fn watch_exit(pid: Id) -> Option<impl FnMut(Duration) -> io::Result<bool>> {
    let pid = libc::pid_t::try_from(pid.get()).ok()? as libc::uintptr_t;
    // SAFETY: kqueue takes no arguments and returns an owned descriptor on success.
    let fd = unsafe { libc::kqueue() };
    if fd < 0 {
        return None;
    }
    // SAFETY: this is a new, uniquely owned descriptor.
    let queue = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: F_SETFD takes descriptor flags as its third argument.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1 {
        return None;
    }
    let change = libc::kevent {
        ident: pid,
        filter: libc::EVFILT_PROC,
        flags: libc::EV_ADD | libc::EV_ONESHOT,
        fflags: libc::NOTE_EXIT,
        data: 0,
        udata: ptr::null_mut(),
    };
    // SAFETY: apply the single change with no output or wait. Errors like
    // a vanished PID are returned by the call when there is no event list.
    if unsafe { libc::kevent(fd, &change, 1, ptr::null_mut(), 0, ptr::null()) } != 0 {
        return None;
    }
    Some(move |delay| wait_exit(&queue, pid, delay))
}

/// Wait up to one poll interval for the requested exit notification.
fn wait_exit(queue: &OwnedFd, pid: libc::uintptr_t, delay: Duration) -> io::Result<bool> {
    let secs = libc::time_t::try_from(delay.as_secs()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let timeout = libc::timespec {
        tv_sec: secs,
        tv_nsec: delay.subsec_nanos().into(),
    };
    let mut event = mem::MaybeUninit::<libc::kevent>::uninit();
    // SAFETY: no changes, one writable output slot, and a live timeout.
    let n = unsafe {
        libc::kevent(
            queue.as_raw_fd(),
            ptr::null(),
            0,
            event.as_mut_ptr(),
            1,
            &timeout,
        )
    };
    match n {
        -1 => Err(io::Error::last_os_error()),
        0 => Ok(false),
        1 => {
            // SAFETY: the returned count says the one slot was initialized.
            let event = unsafe { event.assume_init() };
            if event.ident == pid
                && event.filter == libc::EVFILT_PROC
                && event.flags & libc::EV_ERROR == 0
                && event.fflags & libc::NOTE_EXIT != 0
            {
                Ok(true)
            } else {
                Err(io::ErrorKind::InvalidData.into())
            }
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Every process libproc lists.
pub(super) fn scan() -> Result<Vec<Process>, ScanError> {
    let mut processes = Vec::new();
    for pid in list_pids()? {
        // Darwin lists kernel_task as PID 0. It is no user's process, and
        // getsid(0) would mean the caller rather than PID 0.
        if pid == 0 {
            continue;
        }
        if let Some(process) = inspect(pid)? {
            processes.push(process);
        }
    }
    Ok(processes)
}

/// All PIDs, sized from a first call that returns the current count.
fn list_pids() -> Result<Vec<u32>, ScanError> {
    // SAFETY: a null buffer asks only for the number of PIDs.
    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count < 0 {
        return Err(ScanError::Io(io::Error::last_os_error()));
    }
    // Room for processes started between the two calls; a table that grew
    // past it fills the buffer exactly, which is retried rather than read
    // as complete.
    let mut capacity = count as usize + 64;
    loop {
        let mut pids = vec![0 as libc::c_int; capacity];
        let bytes = (capacity * mem::size_of::<libc::c_int>()) as libc::c_int;
        // SAFETY: the buffer holds `bytes` bytes of c_int slots.
        let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
        if filled < 0 {
            return Err(ScanError::Io(io::Error::last_os_error()));
        }
        let filled = filled as usize;
        if filled < capacity {
            pids.truncate(filled);
            return pids
                .into_iter()
                .map(|pid| u32::try_from(pid).map_err(|_| ScanError::Malformed))
                .collect();
        }
        capacity *= 2;
    }
}

/// The process `pid`, or `None` if it does not exist or exited while
/// being read.
pub(super) fn inspect(pid: u32) -> Result<Option<Process>, ScanError> {
    let Ok(c_pid) = libc::c_int::try_from(pid) else {
        return Ok(None);
    };
    // SAFETY: proc_bsdinfo is plain integers, valid when zeroed.
    let mut info: libc::proc_bsdinfo = unsafe { mem::zeroed() };
    match pid_info(c_pid, libc::PROC_PIDTBSDINFO, &mut info) {
        Info::Read => {}
        // xnu may refuse a zombie's full record as missing while the
        // process table still lists it; the short record says which.
        Info::Gone => return short(c_pid, pid),
        // The full record is restricted to processes with the caller's
        // effective user, which leaves out a setuid program running in a
        // pane's session (its real user, and so `kill`, is still ours).
        // `ps -e` listed it, so it must not vanish from a scope: the short
        // record has everything but its terminal and start time.
        Info::Denied => return short(c_pid, pid),
        Info::Failed(err) => return Err(ScanError::Io(err)),
    }
    if info.pbi_pid != pid {
        return Err(ScanError::Malformed);
    }
    Ok(Some(Process {
        pid,
        ppid: info.pbi_ppid,
        pgid: info.pbi_pgid,
        sid: session(c_pid, info.pbi_ruid)?,
        // NODEV (-1) marks a process without a controlling terminal.
        tty: (info.e_tdev != u32::MAX).then(|| u64::from(info.e_tdev)),
        state: state(info.pbi_status),
        start: Some(StartIdentity(format!(
            "darwin:{}.{:06}",
            info.pbi_start_tvsec, info.pbi_start_tvusec
        ))),
    }))
}

/// [`inspect`] from the short record, for a process whose full record is
/// withheld. With no terminal or start identity, it can be a scope's
/// member but never pass as its verified leader or a same-terminal member.
fn short(c_pid: libc::c_int, pid: u32) -> Result<Option<Process>, ScanError> {
    // SAFETY: proc_bsdshortinfo is plain integers, valid when zeroed.
    let mut info: libc::proc_bsdshortinfo = unsafe { mem::zeroed() };
    match pid_info(c_pid, libc::PROC_PIDT_SHORTBSDINFO, &mut info) {
        Info::Read => {}
        Info::Gone => return Ok(None),
        Info::Denied => return Err(ScanError::Io(io::Error::from_raw_os_error(libc::EPERM))),
        Info::Failed(err) => return Err(ScanError::Io(err)),
    }
    if info.pbsi_pid != pid {
        return Err(ScanError::Malformed);
    }
    Ok(Some(Process {
        pid,
        ppid: info.pbsi_ppid,
        pgid: info.pbsi_pgid,
        sid: session(c_pid, info.pbsi_ruid)?,
        tty: None,
        state: state(info.pbsi_status),
        start: None,
    }))
}

/// What one `proc_pidinfo` call produced.
enum Info {
    Read,
    Gone,
    Denied,
    Failed(io::Error),
}

/// Fill `out` with the `flavor` record of `pid`.
fn pid_info<T>(pid: libc::c_int, flavor: libc::c_int, out: &mut T) -> Info {
    let size = mem::size_of::<T>() as libc::c_int;
    // SAFETY: `out` is a writable value of `size` bytes, of the type
    // `flavor` fills.
    let written = unsafe { libc::proc_pidinfo(pid, flavor, 0, (out as *mut T).cast(), size) };
    if written == size {
        return Info::Read;
    }
    // A failed call returns 0 with errno set by the underlying syscall. A
    // short record means the struct layout does not match the kernel's,
    // which must fail every scan rather than make every process vanish.
    if written != 0 {
        return Info::Failed(io::Error::new(
            io::ErrorKind::InvalidData,
            "short proc_pidinfo record",
        ));
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ESRCH) => Info::Gone,
        Some(libc::EPERM) => Info::Denied,
        _ => Info::Failed(err),
    }
}

/// The session of a process the caller's real user runs. Another user's
/// process is left without one, as the Python helper skipped those rows:
/// only the caller's own processes can belong to a session it started.
fn session(pid: libc::c_int, ruid: u32) -> Result<Option<u32>, ScanError> {
    // SAFETY: getuid has no preconditions.
    if ruid != unsafe { libc::getuid() } {
        return Ok(None);
    }
    // SAFETY: getsid only reads the process table.
    let sid = unsafe { libc::getsid(pid) };
    if sid < 0 {
        let err = io::Error::last_os_error();
        return match err.raw_os_error() {
            // Exited since proc_pidinfo saw it, or a zombie, whose session
            // xnu no longer reports. The process stays in the table (a
            // zombie still holds its group) without a session.
            Some(libc::ESRCH) => Ok(None),
            _ => Err(ScanError::Io(err)),
        };
    }
    Ok(Some(sid as u32))
}

/// The `ps` letter for a `p_stat` value from `<sys/proc.h>`.
fn state(status: u32) -> char {
    match status {
        libc::SIDL => 'I', // being created
        libc::SRUN => 'R',
        libc::SSLEEP => 'S',
        libc::SSTOP => 'T',
        libc::SZOMB => 'Z',
        _ => '?',
    }
}
