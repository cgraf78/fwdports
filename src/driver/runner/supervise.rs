//! Reap one owned foreground child, forwarding pane shutdown as TERM.
//!
//! A nonblocking self-pipe wakes the wait on SIGCHLD or pane signals: a busy
//! runner need not poll for the lifetime of every healthy forwarding leg.

use super::SOFTWARE;
use crate::driver::restart;
use crate::health;
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Child, Command, ExitStatus};
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

/// `EX_CONFIG`: a gate refused, so another launch would fail the same way.
pub(super) const DRIFT: i32 = 78;
/// A launch that lasted this long worked, so its end is a new failure.
pub(super) const STABLE: Duration = Duration::from_secs(60);
const SIGNALS: [libc::c_int; 4] = [libc::SIGHUP, libc::SIGINT, libc::SIGTERM, libc::SIGCHLD];

static STOP: AtomicI32 = AtomicI32::new(0);
static NOTIFY: AtomicI32 = AtomicI32::new(-1);

/// A process-local signal subscription. Each runner is one isolated child
/// process, so this registration never owns the parent's or another leg's
/// signal state. Drop restores partial and complete registrations alike.
struct Wake {
    read: UnixStream,
    _write: UnixStream,
    old: Vec<(libc::c_int, libc::sigaction)>,
    previous_mask: Option<libc::sigset_t>,
}

impl Wake {
    fn open() -> io::Result<Self> {
        let (read, write) = UnixStream::pair()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        NOTIFY
            .compare_exchange(-1, write.as_raw_fd(), Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| io::Error::other("runner already has a signal subscription"))?;
        STOP.store(0, Ordering::Relaxed);
        let mut wake = Self {
            read,
            _write: write,
            old: Vec::with_capacity(SIGNALS.len()),
            previous_mask: None,
        };
        for sig in SIGNALS {
            // SAFETY: the zeroed sigaction is initialized with sigemptyset and
            // an extern C handler before installing it. Old is out-only.
            let prior = unsafe {
                let mut action: libc::sigaction = std::mem::zeroed();
                libc::sigemptyset(&raw mut action.sa_mask);
                action.sa_sigaction = signal as *const () as libc::sighandler_t;
                if sig == libc::SIGCHLD {
                    action.sa_flags = libc::SA_NOCLDSTOP;
                }
                let mut old = std::mem::MaybeUninit::uninit();
                if libc::sigaction(sig, &raw const action, old.as_mut_ptr()) != 0 {
                    return Err(io::Error::last_os_error());
                }
                old.assume_init()
            };
            wake.old.push((sig, prior));
        }
        // A caller can inherit a blocked SIGCHLD. Without this, neither
        // process exit nor an inherited blocked TERM could wake the poll.
        // SAFETY: initialize the input set and use `old` only on success.
        wake.previous_mask = Some(unsafe {
            let mut set = std::mem::zeroed();
            libc::sigemptyset(&raw mut set);
            for signal in SIGNALS {
                libc::sigaddset(&raw mut set, signal);
            }
            let mut old = std::mem::MaybeUninit::uninit();
            let status = libc::pthread_sigmask(libc::SIG_UNBLOCK, &raw const set, old.as_mut_ptr());
            if status != 0 {
                return Err(io::Error::from_raw_os_error(status));
            }
            old.assume_init()
        });
        Ok(wake)
    }

    fn wait(&mut self, timeout: Option<Duration>) -> io::Result<()> {
        let mut fd = libc::pollfd {
            fd: self.read.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.map_or(-1, |d| d.as_millis().max(1) as libc::c_int);
        // SAFETY: fd points to one valid pollfd, and its socket remains open.
        let polled = unsafe { libc::poll(&raw mut fd, 1, ms) };
        if polled < 0 {
            let err = io::Error::last_os_error();
            return if err.kind() == io::ErrorKind::Interrupted {
                Ok(())
            } else {
                Err(err)
            };
        }
        if polled > 0 && fd.revents & libc::POLLIN != 0 {
            // A full pipe is fine: STOP is atomic and one wake is sufficient
            // to inspect both the child status and the last stop request.
            let _ = self.read.read(&mut [0; 128]);
        }
        if fd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(io::Error::other("runner signal channel closed"));
        }
        Ok(())
    }

    fn stop(&self) -> libc::c_int {
        STOP.load(Ordering::Relaxed)
    }
}

impl Drop for Wake {
    fn drop(&mut self) {
        if let Some(mask) = self.previous_mask {
            // SAFETY: the mask came from pthread_sigmask on this thread.
            unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &mask, std::ptr::null_mut()) };
        }
        for (sig, action) in self.old.iter().rev() {
            // SAFETY: each saved action came from sigaction for this signal.
            unsafe { libc::sigaction(*sig, action, std::ptr::null_mut()) };
        }
        NOTIFY.store(-1, Ordering::Relaxed);
    }
}

extern "C" fn signal(sig: libc::c_int) {
    if sig != libc::SIGCHLD {
        STOP.store(sig, Ordering::Relaxed);
    }
    let fd = NOTIFY.load(Ordering::Relaxed);
    if fd >= 0 {
        // SAFETY: the runner owns the nonblocking socket throughout its
        // registration. write(2) is async-signal-safe. Save errno so this
        // handler cannot alter the interrupted operation's error reporting.
        unsafe {
            let errno = errno_address();
            let saved = *errno;
            libc::write(fd, b"!".as_ptr().cast(), 1);
            *errno = saved;
        }
    }
}

/// The per-thread errno slot on each supported libc.
unsafe fn errno_address() -> *mut libc::c_int {
    #[cfg(target_os = "android")]
    unsafe {
        libc::__errno()
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::__errno_location()
    }
    #[cfg(target_os = "macos")]
    unsafe {
        libc::__error()
    }
}

/// When to launch a driver again after it ends. A gate's refusal is always
/// final.
#[derive(Clone, Copy)]
pub(super) enum Retry<'a> {
    /// The driver retries by itself.
    Never,
    /// OpenSSH, which runs without a terminal and never prompts.
    Always,
    /// Only once a session has worked for `after`, so that a leg which never
    /// did still fails at once. Later launches are unattended.
    Ended {
        /// The leg runtime, which holds the restart record.
        runtime: &'a Path,
        /// [`STABLE`], except in tests.
        after: Duration,
    },
}

/// Run a driver that needs supervision. `new_command` is told whether nobody
/// watches the launch.
/// A stop during spawn or retry is retained even when no child PID is known.
pub(super) fn run(retry: Retry<'_>, new_command: impl Fn(bool) -> io::Result<Command>) -> i32 {
    let status = supervise(retry, new_command);
    if let Retry::Ended { runtime, .. } = retry {
        restart::clear(runtime);
    }
    status
}

fn supervise(retry: Retry<'_>, new_command: impl Fn(bool) -> io::Result<Command>) -> i32 {
    let Ok(mut wake) = Wake::open() else {
        return SOFTWARE;
    };
    let mut failures = 0u32;
    let mut restarts = 0u32;
    loop {
        if wake.stop() != 0 {
            return 128 + wake.stop();
        }
        if let Retry::Ended { runtime, .. } = retry {
            restart::launching(runtime);
        }
        let Ok(mut command) = new_command(restarts > 0) else {
            return SOFTWARE;
        };
        let start = Instant::now();
        // Match a non-job-control Bash async child: the supervisor receives
        // terminal INT and passes TERM to the child, not a second direct INT.
        // Ettun never enters this code, preserving its default dispositions.
        // SAFETY: signal(2) sets dispositions without allocation or a lock,
        // before exec and only in this child.
        unsafe {
            command.pre_exec(|| {
                for sig in [libc::SIGINT, libc::SIGQUIT] {
                    if libc::signal(sig, libc::SIG_IGN) == libc::SIG_ERR {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        let status = match command.spawn() {
            Ok(mut child) => match wait_child(&mut child, &mut wake) {
                Ok(status) => status,
                Err(_) => return SOFTWARE,
            },
            Err(err) => {
                eprintln!(
                    "fwdports: cannot launch {}: {err}",
                    command.get_program().to_string_lossy()
                );
                if err.kind() == io::ErrorKind::NotFound {
                    127
                } else {
                    126
                }
            }
        };
        if wake.stop() != 0 {
            return 128 + wake.stop();
        }
        let stable = match retry {
            Retry::Ended { runtime, after } => restart::worked_for(runtime) >= after,
            _ => start.elapsed() >= STABLE,
        };
        let again = match retry {
            Retry::Never => false,
            Retry::Always => true,
            Retry::Ended { .. } => stable || restarts > 0,
        };
        if !again || status == DRIFT {
            return status;
        }
        if let Retry::Ended { runtime, .. } = retry {
            restarts = restarts.saturating_add(1);
            eprintln!("fwdports: the session ended; restarting it (restart {restarts})");
            restart::publish(runtime, restarts);
        }
        failures = if stable {
            0
        } else {
            failures.saturating_add(1)
        };
        let delay = Duration::from_secs(health::backoff(failures.saturating_sub(1)).into());
        let deadline = Instant::now() + delay;
        while wake.stop() == 0 && Instant::now() < deadline {
            if wake
                .wait(Some(deadline.saturating_duration_since(Instant::now())))
                .is_err()
            {
                return SOFTWARE;
            }
        }
    }
}

/// Deliver one TERM to the direct child and reap it exactly once. Before a
/// successful wait its PID cannot be reused, including when it exited at
/// the same time as a pane signal. The controller owns group escalation.
fn wait_child(child: &mut Child, wake: &mut Wake) -> io::Result<i32> {
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(exit_code(status));
        }
        let event = if wake.stop() == 0 {
            wake.wait(None)
        } else {
            Ok(())
        };
        if wake.stop() != 0 || event.is_err() {
            // SAFETY: this PID belongs to the child we just spawned and
            // have not collected. On ESRCH it has already exited.
            unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
            let status = child.wait()?;
            return event.map(|()| exit_code(status));
        }
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}
