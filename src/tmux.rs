//! The private tmux server a generation runs in: its sessions, windows,
//! and panes, and the evidence that binds a pane to the process it runs.
//!
//! Commands cross this boundary only as argv vectors. Building a shell
//! string here would undo the configuration parser's and driver API's
//! validation, and would make the ownership evidence describe a shell
//! rather than the lifetime process fwdports means to supervise. (tmux
//! itself runs a one-element command through the shell, as it did for
//! Bash, so callers pass the executable and its arguments.)
//!
//! Every operation names the server by its private socket and a session
//! by its immutable tmux ID, and every change checks the session's
//! generation nonce first: names are for people, never authority. Errors display
//! Bash's diagnostic text without the `fwdports: ` prefix.

pub mod evidence;
pub mod pane;
pub mod replace;
pub mod session;
pub mod stop;

use crate::runtime::records;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The name of the window holding the transport panes.
pub const TRANSPORT_WINDOW: &str = "forwards";
/// The name of the window holding the controller pane.
pub const CONTROL_WINDOW: &str = "control";
/// The session environment variable holding the generation nonce.
const GENERATION_VAR: &str = "FWDPORTS_GENERATION";
/// The leading name of a generation nonce (`generation.XXXXXXXX`).
const NONCE_NAME: &[u8] = b"generation";

macro_rules! tmux_id {
    ($(#[$meta:meta])* $name:ident, $sigil:literal) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub struct $name(u32);

        impl $name {
            /// Parse tmux's spelling: the sigil and a decimal number.
            pub fn parse(text: &str) -> Option<Self> {
                let digits = text.strip_prefix($sigil)?;
                // `u32::from_str` would also take a leading `+`.
                if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                    return None;
                }
                digits.parse().ok().map(Self)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!($sigil, "{}"), self.0)
            }
        }
    };
}

tmux_id!(
    /// A session's immutable ID (`$N`), unique for the server's lifetime.
    SessionId,
    "$"
);
tmux_id!(
    /// A window's immutable ID (`@N`).
    WindowId,
    "@"
);
tmux_id!(
    /// A pane's immutable ID (`%N`).
    PaneId,
    "%"
);

/// A failed tmux operation. Variants without a cause of their own follow
/// a tmux command whose own error, if any, tmux has already printed.
#[derive(Debug)]
pub enum TmuxError {
    /// tmux could not be started.
    Spawn(io::Error),
    /// A tmux command exited unsuccessfully.
    Failed,
    /// A tmux client was killed by a signal before it could answer.
    Killed,
    /// The tmux executable is not executable, or the pane command is
    /// empty.
    Unavailable,
    /// The socket path is relative.
    SocketNotAbsolute,
    /// The socket path holds a control character, or its directory is not
    /// a real directory.
    UnsafeSocketParent,
    /// The nonce is not a generation nonce.
    InvalidNonce,
    /// The start directory is not a real directory.
    StartDirectoryUnavailable,
    /// `new-session` printed something other than a session and pane ID.
    InvalidSessionIdentity,
    /// The new session's nonce or pane did not read back as created.
    OwnershipUnverified,
    /// The session's nonce is not the generation's.
    NonceMismatch,
    /// The session's nonce changed before a pane was split into it.
    NonceChangedBeforePane,
    /// The session's nonce changed before the controller window was made.
    NonceChangedBeforeController,
    /// An abort named a session holding another nonce.
    RefusingToAbortOtherNonce,
    /// tmux reported a pane or window outside the expected session, or
    /// output of the wrong shape.
    UnexpectedReply,
    /// `new-window` printed something other than a window and pane ID; the
    /// session was aborted.
    InvalidControllerIdentity,
    /// As [`Self::InvalidControllerIdentity`], with the right shape but a
    /// malformed number; the session was aborted.
    MalformedControllerIdentity,
    /// The controller identity was invalid and the session could not be
    /// aborted.
    CannotAbortAfterInvalidControllerIdentity,
    /// The controller identity was malformed and the session could not be
    /// aborted.
    CannotAbortAfterMalformedControllerIdentity,
    /// The controller window could not be configured; it (or failing that,
    /// the session) was removed.
    ControllerSetupFailed,
    /// The controller window could not be configured, and neither it nor
    /// the session could be removed.
    CannotAbortIncompleteController,
}

impl fmt::Display for TmuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Spawn(err) => write!(f, "cannot run tmux: {err}"),
            Self::Failed => f.write_str("tmux command failed"),
            Self::Killed => f.write_str("tmux was killed by a signal"),
            Self::Unavailable => f.write_str("tmux or initial pane command is unavailable"),
            Self::SocketNotAbsolute => f.write_str("tmux socket path must be absolute"),
            Self::UnsafeSocketParent => f.write_str("tmux socket parent is unsafe"),
            Self::InvalidNonce => f.write_str("tmux generation nonce is invalid"),
            Self::StartDirectoryUnavailable => f.write_str("tmux start directory is unavailable"),
            Self::InvalidSessionIdentity => f.write_str("tmux returned invalid session identity"),
            Self::OwnershipUnverified => {
                f.write_str("tmux session ownership could not be verified")
            }
            Self::NonceMismatch => f.write_str("tmux session nonce does not match generation"),
            Self::NonceChangedBeforePane => {
                f.write_str("tmux session nonce changed before pane creation")
            }
            Self::NonceChangedBeforeController => {
                f.write_str("tmux session nonce changed before controller creation")
            }
            Self::RefusingToAbortOtherNonce => {
                f.write_str("refusing to abort a tmux session with another nonce")
            }
            Self::UnexpectedReply => f.write_str("tmux returned an unexpected reply"),
            Self::InvalidControllerIdentity => {
                f.write_str("tmux returned invalid controller identity")
            }
            Self::MalformedControllerIdentity => {
                f.write_str("tmux returned malformed controller identity")
            }
            Self::CannotAbortAfterInvalidControllerIdentity => {
                f.write_str("cannot abort session after invalid controller identity")
            }
            Self::CannotAbortAfterMalformedControllerIdentity => {
                f.write_str("cannot abort session after malformed controller identity")
            }
            Self::ControllerSetupFailed => f.write_str("cannot configure the controller window"),
            Self::CannotAbortIncompleteController => {
                f.write_str("cannot abort incomplete controller session")
            }
        }
    }
}

impl std::error::Error for TmuxError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Spawn(err) => Some(err),
            _ => None,
        }
    }
}

/// One private tmux server: the tmux executable and the socket naming it.
#[derive(Clone, Debug)]
pub struct Server {
    tmux: PathBuf,
    socket: PathBuf,
}

/// Whether a command's diagnostics reach the user or are discarded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stderr {
    Shown,
    Quiet,
}

impl Server {
    /// The server at `socket`, driven by the tmux executable `tmux`.
    pub fn new(tmux: impl Into<PathBuf>, socket: impl Into<PathBuf>) -> Self {
        Self {
            tmux: tmux.into(),
            socket: socket.into(),
        }
    }

    /// The tmux executable.
    pub fn tmux(&self) -> &Path {
        &self.tmux
    }

    /// The server's socket.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Run one tmux client, letting tmux print its own errors, and return
    /// its standard output without trailing newlines (as `$(...)` did).
    fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String, TmuxError> {
        self.call(args, Stderr::Shown)
    }

    /// [`Self::run`], discarding tmux's errors: for queries whose failure
    /// is an expected answer rather than a problem to report.
    fn quiet<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String, TmuxError> {
        self.call(args, Stderr::Quiet)
    }

    /// Run one tmux client with its errors shown or discarded.
    fn call<S: AsRef<OsStr>>(&self, args: &[S], stderr: Stderr) -> Result<String, TmuxError> {
        let mut command = Command::new(&self.tmux);
        // Emptying these keeps an inherited client context from selecting
        // or nesting inside the user's live server: the explicit private
        // socket is the isolation boundary. Omitting -f lets this server
        // keep the user's normal mouse, copy-mode, key, and style settings.
        command
            .env("TMUX", "")
            .env("TMUX_PANE", "")
            .arg("-S")
            .arg(&self.socket)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(match stderr {
                Stderr::Shown => Stdio::inherit(),
                Stderr::Quiet => Stdio::null(),
            });
        let output = command.output().map_err(TmuxError::Spawn)?;
        if !output.status.success() {
            // An exit code is tmux's answer; its absence means the client
            // never gave one.
            return Err(match output.status.code() {
                Some(_) => TmuxError::Failed,
                None => TmuxError::Killed,
            });
        }
        // Every reply parsed here is ASCII; anything else (a window name,
        // say) is only ever compared or replaced, never trusted.
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        text.truncate(text.trim_end_matches('\n').len());
        Ok(text)
    }

    /// Whether the session's nonce reads back as `nonce`; a failed read is
    /// an error, kept apart from a different nonce.
    fn nonce_is(&self, session: SessionId, nonce: &str) -> Result<bool, TmuxError> {
        let reply = self.run(&[
            "show-environment",
            "-t",
            &session.to_string(),
            GENERATION_VAR,
        ])?;
        Ok(reply == nonce_line(nonce))
    }
}

/// `show-environment`'s line for a session holding `nonce`.
fn nonce_line(nonce: &str) -> String {
    format!("{GENERATION_VAR}={nonce}")
}

/// Check that `nonce` has a generation nonce's shape.
fn check_nonce(nonce: &str) -> Result<(), TmuxError> {
    if records::is_nonce(nonce.as_bytes(), NONCE_NAME) {
        Ok(())
    } else {
        Err(TmuxError::InvalidNonce)
    }
}

/// Whether `path` is a directory and not a symlink (`-d && ! -L`).
fn is_real_dir(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// `args` followed by `--` and the pane command, as one argv.
fn with_command<C: AsRef<OsStr>>(args: &[&OsStr], command: &[C]) -> Vec<OsString> {
    let mut argv: Vec<OsString> = args.iter().map(|a| (*a).to_owned()).collect();
    argv.push("--".into());
    argv.extend(command.iter().map(|c| c.as_ref().to_owned()));
    argv
}

/// Split a reply on tabs into exactly `N` fields, the missing ones empty
/// and any surplus left joined in the last, as Bash's prefix stripping
/// did. Unlike `IFS=$'\t' read`, empty fields keep their place.
fn tab_fields<const N: usize>(line: &str) -> [&str; N] {
    let mut fields = [""; N];
    for (slot, field) in fields.iter_mut().zip(line.splitn(N, '\t')) {
        *slot = field;
    }
    fields
}

#[cfg(test)]
pub(crate) mod test_server;
#[cfg(test)]
mod tests;
