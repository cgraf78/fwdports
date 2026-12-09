//! Process inspection: one process, the whole table, and the groups and
//! sessions a forwarding pane owns.
//!
//! Bash asked `ps` for each observation, a fork and a full table walk per
//! question, and on macOS ran a Python helper (snapshotted into every
//! generation) because `ps` reports a sanitized session column there. This
//! reads the kernel's own records instead: `/proc/PID/stat` on Linux and
//! Android, and libproc plus `getsid(2)` on macOS.
//!
//! [`ProcessTable`] is the seam between the operating system and the
//! membership rules in [`scope`] and [`owner`], so those rules can be tested
//! against scripted tables that reproduce races a real system shows only
//! rarely.

use std::fmt;
use std::io;
use std::num::NonZeroU32;
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod procfs;
#[cfg(any(target_os = "linux", target_os = "android"))]
use procfs as os;

#[cfg(target_os = "macos")]
mod darwin;
#[cfg(target_os = "macos")]
use darwin as os;

pub mod owner;
pub mod scope;

#[cfg(test)]
mod scripted;
#[cfg(test)]
mod tests;

/// A process group or session ID. Zero names neither: `kill(0)` means the
/// caller's own group and `getsid(0)` the caller's own session.
pub type Id = NonZeroU32;

/// One process as the kernel describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    /// The process ID.
    pub pid: u32,
    /// The parent's PID.
    pub ppid: u32,
    /// The process group ID.
    pub pgid: u32,
    /// The session ID, or `None` where it cannot be read (on macOS, for a
    /// process another user runs).
    pub sid: Option<u32>,
    /// The controlling terminal's device number, if it has one.
    pub tty: Option<u64>,
    /// The kernel's one-letter scheduling state (`R`, `S`, `Z`, ...).
    pub state: char,
    /// A token that differs between two processes that held this PID at
    /// different times (see [`start_identity`]), or `None` where the
    /// kernel withholds it (on macOS, for a process running with another
    /// effective user, such as a setuid program).
    pub start: Option<StartIdentity>,
}

impl Process {
    /// Whether the process has exited and only awaits reaping. A zombie
    /// keeps its PID, group, and session until an ancestor reaps it, which
    /// under a minimal container init may never happen, but it cannot run,
    /// fork, hold a forwarding socket, or receive another signal.
    pub fn is_inert(&self) -> bool {
        matches!(self.state, 'Z' | 'X')
    }
}

/// Why the process table could not be read completely. Callers treat it
/// as "unknown", never as "absent".
#[derive(Debug)]
pub enum ScanError {
    /// Listing or reading the table failed.
    Io(io::Error),
    /// A kernel record did not have the expected shape.
    Malformed,
}

impl fmt::Display for ScanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "cannot read the process table: {err}"),
            Self::Malformed => f.write_str("the process table has a malformed record"),
        }
    }
}

impl std::error::Error for ScanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            Self::Malformed => None,
        }
    }
}

/// The process table: what [`scope`] and [`owner`] observe.
pub trait ProcessTable {
    /// Every process visible to the caller. A process that exits while
    /// the table is read is left out; any other failure is an error rather
    /// than a shorter list.
    fn scan(&self) -> Result<Vec<Process>, ScanError>;

    /// One process, or `None` if no process has that PID.
    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError>;

    /// Whether `kill(pid, 0)` succeeds, as Bash's `kill -0` asked. A
    /// process another user owns (`EPERM`) does not count.
    fn signalable(&self, pid: u32) -> bool;

    /// Optionally watch an authenticated leader's PID for an exit. The
    /// waiter reports an exit (once), a timeout, or a watch failure. A
    /// notification is only a hint to inspect, since the PID might have
    /// changed hands before registration and its children can outlive it.
    fn watch_exit(&self, _pid: Id) -> Option<impl FnMut(Duration) -> io::Result<bool>>
    where
        Self: Sized,
    {
        None::<fn(Duration) -> _>
    }
}

/// The running system's process table.
#[derive(Clone, Copy, Debug, Default)]
pub struct System;

impl ProcessTable for System {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        complete(os::scan()?, std::process::id())
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        os::inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        let Ok(pid) = libc::pid_t::try_from(pid) else {
            return false;
        };
        // PID 0 and negative values address groups, not one process.
        // SAFETY: kill with signal 0 only checks for existence and permission.
        pid > 0 && unsafe { libc::kill(pid, 0) } == 0
    }

    #[cfg(target_os = "macos")]
    fn watch_exit(&self, pid: Id) -> Option<impl FnMut(Duration) -> io::Result<bool>> {
        darwin::watch_exit(pid)
    }
}

/// A signal sent to a whole process group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// `SIGTERM`, the graceful request.
    Term,
    /// `SIGKILL`, which cannot be caught.
    Kill,
}

/// Delivers signals: the one effect the stop path has on processes, kept
/// apart from [`ProcessTable`] so tests can observe or interfere with it.
pub trait Signaller {
    /// Send `signal` to every member of process group `pgid`.
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()>;
}

impl Signaller for System {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        let pgid = libc::pid_t::try_from(pgid.get())
            .map_err(|_| io::Error::from_raw_os_error(libc::ESRCH))?;
        let signal = match signal {
            Signal::Term => libc::SIGTERM,
            Signal::Kill => libc::SIGKILL,
        };
        // SAFETY: killpg only sends a signal; a positive group ID cannot
        // address every process the way kill(-1) would.
        if unsafe { libc::killpg(pgid, signal) } == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }
}

/// A token naming one process lifetime: a PID alone is not proof of
/// ownership because the kernel reuses PIDs, but a PID with its start
/// identity names one process.
///
/// Linux reports the start in clock ticks since boot (`linux:TICKS`),
/// macOS in microseconds since the epoch (`darwin:SECONDS.MICROS`). Stored
/// identities are compared, never interpreted, so any text that fits in
/// one record value is accepted: present, and free of the separators and
/// NUL a record line cannot carry.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct StartIdentity(String);

impl StartIdentity {
    /// Validate `text` as a stored start identity.
    pub fn parse(text: &str) -> Option<Self> {
        let storable =
            !text.is_empty() && !text.bytes().any(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0));
        storable.then(|| Self(text.to_owned()))
    }

    /// The identity's text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for StartIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// `processes`, if they include the caller, `own_pid`.
///
/// A table without the caller is not the system's (an empty `/proc` in a
/// chroot or container, a sandbox hiding processes); read as complete, it
/// would report every scope absent.
fn complete(processes: Vec<Process>, own_pid: u32) -> Result<Vec<Process>, ScanError> {
    if processes.iter().any(|p| p.pid == own_pid) {
        Ok(processes)
    } else {
        Err(ScanError::Malformed)
    }
}

/// The start identity of `pid`, or `None` if no such process exists or it
/// cannot be read.
pub fn start_identity(pid: u32) -> Option<StartIdentity> {
    System
        .inspect(pid)
        .ok()
        .flatten()
        .and_then(|process| process.start)
}

/// The device number of the terminal at `path`, as a [`Process::tty`]
/// would report it, or `None` if `path` is not a character device.
pub fn tty_device(path: &std::path::Path) -> Option<u64> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = std::fs::metadata(path).ok()?;
    if !meta.file_type().is_char_device() {
        return None;
    }
    // macOS dev_t is a signed 32-bit value that `rdev` sign-extends, while
    // libproc reports a process's terminal as unsigned 32 bits.
    #[cfg(target_os = "macos")]
    return Some(u64::from(meta.rdev() as u32));
    #[cfg(not(target_os = "macos"))]
    Some(meta.rdev())
}
