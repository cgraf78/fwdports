//! The lifecycle lock, which serializes start, stop, and recovery.
//!
//! Bash had no portable `flock`, so it built a lock from symlink pointers to
//! owner records and recovered a crashed holder's lock by proving its
//! recorded process gone. This holds `flock(2)` on a close-on-exec
//! descriptor instead. The kernel releases it when the holder exits however
//! it exits, so no stale-lock state exists to recover. Children never
//! inherit it, so a long-lived tunnel process cannot keep it held. It uses
//! its own file name (`lifecycle.flock`), so a Bash-era `lifecycle.lock`
//! pointer is ignored rather than misread.
//!
//! Exit statuses match Bash's: 74 when the lock file itself is not
//! trustworthy, 75 when another operation holds the lock, 1 otherwise.

use super::RuntimeError;
use crate::trust::{self, TrustContext, TrustError};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, File, Permissions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// The lock file's name beneath the runtime root.
pub const LOCK_FILE: &str = "lifecycle.flock";

/// The status a command exits with when the lock file is untrustworthy.
pub const STATUS_INVALID: u8 = 74;
/// The status a command exits with when another operation holds the lock.
pub const STATUS_BUSY: u8 = 75;

/// The held lifecycle lock. Dropping it releases the lock; [`release`]
/// also reports whether the lock file was replaced while held.
///
/// [`release`]: Self::release
#[derive(Debug)]
pub struct LifecycleLock {
    file: File,
    path: PathBuf,
}

/// Why the lock was not acquired or released cleanly.
#[derive(Debug)]
pub enum LockError {
    /// The runtime root is missing or not a real directory.
    RootUnavailable,
    /// The runtime root failed the ownership and mode rules.
    Untrusted(TrustError),
    /// The lock path is a symlink, not a regular file, foreign-owned, or
    /// writable by others.
    InvalidOwnership,
    /// Another operation holds the lock.
    AlreadyLocked,
    /// The lock path was replaced between opening and locking it.
    Changed,
    /// The lock file could not be opened or created.
    Open(io::Error),
    /// `flock` failed for a reason other than contention.
    Lock(io::Error),
    /// At release, the lock path no longer named the locked file.
    OwnershipLost,
}

impl LockError {
    /// The exit status Bash used for this failure.
    pub fn status(&self) -> u8 {
        match self {
            Self::InvalidOwnership => STATUS_INVALID,
            Self::AlreadyLocked | Self::Changed => STATUS_BUSY,
            _ => 1,
        }
    }
}

impl fmt::Display for LockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RootUnavailable => f.write_str("runtime root is unavailable"),
            Self::Untrusted(err) => err.fmt(f),
            Self::InvalidOwnership => f.write_str("lifecycle lock ownership is invalid"),
            Self::AlreadyLocked => f.write_str("lifecycle operation is already locked"),
            Self::Changed => f.write_str("lifecycle lock changed while being acquired"),
            Self::Open(err) => write!(f, "cannot open lifecycle lock: {err}"),
            Self::Lock(err) => write!(f, "cannot lock lifecycle lock: {err}"),
            Self::OwnershipLost => f.write_str("lifecycle lock ownership no longer matches"),
        }
    }
}

impl std::error::Error for LockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Untrusted(err) => Some(err),
            Self::Open(err) | Self::Lock(err) => Some(err),
            _ => None,
        }
    }
}

/// How long [`acquire_briefly`] keeps retrying a held lock.
pub const BRIEF_WAIT: Duration = Duration::from_millis(250);

/// The pause between [`acquire_briefly`] attempts.
const BRIEF_STEP: Duration = Duration::from_millis(10);

/// Take the lifecycle lock beneath `root` without waiting.
pub fn acquire(root: &Path, ctx: &TrustContext) -> Result<LifecycleLock, LockError> {
    acquire_with(root, ctx, |_| {})
}

/// [`acquire`] for a foreground command, retrying contention for up to
/// [`BRIEF_WAIT`]. A running controller holds the lock for a moment each
/// time it publishes a probe result; without this a `stop` or `start`
/// that races a publication would report busy. Another lifecycle command
/// holds it far longer and still fails. The controller itself must call
/// [`acquire`]: it never waits for the lock.
pub fn acquire_briefly(root: &Path, ctx: &TrustContext) -> Result<LifecycleLock, LockError> {
    retry_contended(BRIEF_WAIT, BRIEF_STEP, || acquire(root, ctx))
}

/// Call `attempt` until it stops reporting [`LockError::AlreadyLocked`] or
/// `window` has elapsed, pausing `step` between calls. Only contention is
/// retried: [`LockError::Changed`] means the lock file was replaced, and
/// ownership or I/O failures will not resolve by waiting.
fn retry_contended<T>(
    window: Duration,
    step: Duration,
    mut attempt: impl FnMut() -> Result<T, LockError>,
) -> Result<T, LockError> {
    let deadline = Instant::now() + window;
    loop {
        match attempt() {
            Err(LockError::AlreadyLocked) if Instant::now() < deadline => {
                std::thread::sleep(step);
            }
            result => return result,
        }
    }
}

/// [`acquire`], calling `after_lock` once the lock is held but before the
/// path is rechecked, so tests can replace the file in that window.
fn acquire_with(
    root: &Path,
    ctx: &TrustContext,
    after_lock: impl FnOnce(&Path),
) -> Result<LifecycleLock, LockError> {
    super::root::validate(root, ctx).map_err(|err| match err {
        RuntimeError::Untrusted(err) => LockError::Untrusted(err),
        _ => LockError::RootUnavailable,
    })?;
    let path = root.join(LOCK_FILE);
    let file = open(&path, ctx)?;
    let meta = file.metadata().map_err(LockError::Open)?;
    if !meta.is_file() || trust::check_metadata(&meta, ctx).is_err() {
        return Err(LockError::InvalidOwnership);
    }
    flock_exclusive(&file)?;
    after_lock(&path);
    // Another process may have removed and recreated the path between our
    // open and our flock; it then locks the new inode while we hold the old
    // one. Holding the inode the path still names rules that out.
    let lock = LifecycleLock { file, path };
    if !lock.names_locked_file() {
        return Err(LockError::Changed);
    }
    Ok(lock)
}

impl LifecycleLock {
    /// Release the lock, reporting [`LockError::OwnershipLost`] if the path
    /// no longer names the locked file (someone replaced it while held, so
    /// another operation may have run concurrently). The lock is released
    /// either way.
    pub fn release(self) -> Result<(), LockError> {
        self.ensure_current()
    }

    /// Revalidate exclusivity after an external hook could have changed
    /// the namespace, before acting again on paths beneath this root.
    pub(crate) fn ensure_current(&self) -> Result<(), LockError> {
        if self.names_locked_file() {
            Ok(())
        } else {
            Err(LockError::OwnershipLost)
        }
    }

    /// Whether the lock path is still the inode this descriptor locked.
    fn names_locked_file(&self) -> bool {
        let (Ok(held), Ok(named)) = (self.file.metadata(), fs::symlink_metadata(&self.path)) else {
            return false;
        };
        held.dev() == named.dev() && held.ino() == named.ino()
    }
}

/// Open or create the lock file for writing, with the owner's read and
/// write bits set.
///
/// Write access matters on NFS, where Linux emulates `flock` with a
/// byte-range lock that needs a writable descriptor for an exclusive lock.
/// A restrictive umask can create the file without the owner's bits (0400
/// under 0277, 0 under 0577); the creator still holds a descriptor, so
/// the mode is repaired at once and later opens keep working. An existing
/// file without the owner's write bit is opened read-only, repaired, and
/// reopened.
fn open(path: &Path, ctx: &TrustContext) -> Result<File, LockError> {
    let file = match open_with(path, libc::O_RDWR | libc::O_CREAT) {
        Err(err) if err.raw_os_error() == Some(libc::EACCES) => {
            let file = open_with(path, libc::O_RDONLY).map_err(|err| classify(path, err))?;
            if !repair_mode(&file, ctx)? {
                return Ok(file);
            }
            open_with(path, libc::O_RDWR)
        }
        Err(err) => return Err(classify(path, err)),
        Ok(file) => {
            repair_mode(&file, ctx)?;
            Ok(file)
        }
    };
    file.map_err(|err| classify(path, err))
}

/// Give the lock file the owner's read and write bits when it is our own
/// regular file and lacks them; reports whether it changed the mode.
/// Anything else is left for the ownership check to judge.
fn repair_mode(file: &File, ctx: &TrustContext) -> Result<bool, LockError> {
    let meta = file.metadata().map_err(LockError::Open)?;
    let owner_rw = crate::fileio::PRIVATE_FILE_MODE;
    if !meta.is_file() || meta.uid() != ctx.euid || meta.mode() & owner_rw == owner_rw {
        return Ok(false);
    }
    let mode = (meta.mode() | owner_rw) & 0o7777;
    file.set_permissions(Permissions::from_mode(mode))
        .map_err(LockError::Open)?;
    Ok(true)
}

/// `open(2)` with the lock's fixed flags. `O_NOFOLLOW` refuses a symlink,
/// `O_NONBLOCK` keeps a FIFO planted at the path from blocking the open,
/// and `O_CLOEXEC` keeps children from inheriting the descriptor.
fn open_with(path: &Path, access: libc::c_int) -> io::Result<File> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidInput, err))?;
    let flags = access | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC;
    // SAFETY: c_path is a valid NUL-terminated path; the mode argument is
    // read only when O_CREAT is set.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            flags,
            crate::fileio::PRIVATE_FILE_MODE as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly opened descriptor that nothing else owns.
    Ok(unsafe { File::from_raw_fd(fd) })
}

/// An open failure caused by something other than a regular file at the
/// path is untrustworthy ownership, like an `fstat` that finds one. The
/// errors differ by platform and type (ELOOP for a symlink under
/// O_NOFOLLOW, EISDIR for a directory, ENXIO or EOPNOTSUPP for a socket),
/// so the path is looked at rather than the error.
fn classify(path: &Path, err: io::Error) -> LockError {
    if fs::symlink_metadata(path).is_ok_and(|m| !m.is_file()) {
        LockError::InvalidOwnership
    } else {
        LockError::Open(err)
    }
}

/// `flock(LOCK_EX | LOCK_NB)`, retrying a signal interruption.
fn flock_exclusive(file: &File) -> Result<(), LockError> {
    loop {
        // SAFETY: the descriptor is owned by `file` and open for the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(());
        }
        let err = io::Error::last_os_error();
        match err.raw_os_error() {
            Some(libc::EINTR) => continue,
            Some(code) if code == libc::EWOULDBLOCK => return Err(LockError::AlreadyLocked),
            _ => return Err(LockError::Lock(err)),
        }
    }
}

#[cfg(test)]
mod tests;
