//! The generation's SSH launch gate. Preparation records the exact `ssh`
//! identity and effective-configuration digest selected at start; every
//! launch and retry rechecks both before exec, so an unattended reconnect
//! never silently adopts changed routing or authentication configuration.
//!
//! Bash copied a gate script into the generation, and its existence was
//! the ready marker autossh and the runner launched. Here the check is a
//! function the binary runs in an internal mode; the generation-local
//! executable that enters that mode is published with the runner, and
//! until then the digest, written last, completes preparation.

use super::Openssh;
use super::config::{expand, normalize};
use crate::digest::{self, Sha256};
use crate::driver::record;
use crate::fileio::{self, PublishError};
use crate::trust::FileIdentity;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The recorded `ssh` path and identity.
pub const IDENTITY_FILE: &str = "ssh-identity";
/// The recorded effective-configuration digest.
pub const DIGEST_FILE: &str = "ssh-digest";
/// The drift class a refused launch leaves for status to report.
pub const DRIFT_FILE: &str = "ssh-drift";

/// What changed since preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drift {
    /// The `ssh` file is gone or replaced, or the record is unreadable.
    Binary,
    /// The effective configuration changed or cannot be expanded.
    Config,
}

impl Drift {
    /// The class written to [`DRIFT_FILE`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "ssh-binary-drift",
            Self::Config => "ssh-config-drift",
        }
    }
}

/// Why the gate refused a launch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    /// No arguments: there is nothing to check or launch.
    Usage,
    /// The recorded `ssh` or configuration changed.
    Drift(Drift),
}

impl GateError {
    /// The status the gate exits with: `EX_USAGE` (64) for no arguments,
    /// and `EX_CONFIG` (78) for drift, which autossh and the runner see as
    /// the transport failing while the drift file says why.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Usage => 64,
            Self::Drift(_) => 78,
        }
    }
}

/// Why the gate could not be prepared.
#[derive(Debug)]
pub enum PrepareError {
    /// The directory could not be created or made private.
    Directory(io::Error),
    /// A record could not be published.
    Publish(PublishError),
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(err) => write!(f, "cannot prepare the SSH gate directory: {err}"),
            Self::Publish(err) => write!(f, "cannot publish the SSH gate: {err}"),
        }
    }
}

impl std::error::Error for PrepareError {}

/// Record `ssh` and `digest` in the generation directory `dir`, creating
/// it private if needed. The digest is published last: its existence
/// means both records are complete. An earlier digest is removed first,
/// as Bash removed its ready marker on failure, so a failed preparation
/// never leaves a new identity beside an old digest.
pub fn prepare(dir: &Path, ssh: &Openssh, digest: Sha256) -> Result<(), PrepareError> {
    fs::create_dir_all(dir).map_err(PrepareError::Directory)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(PrepareError::Directory)?;
    let marker = dir.join(DIGEST_FILE);
    match fs::remove_file(&marker) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            return Err(PrepareError::Directory(err));
        }
        _ => {}
    }
    // A failed publication leaves its destination unchanged, so the digest
    // stays absent whichever write fails.
    fileio::publish_private(&dir.join(IDENTITY_FILE), &ssh.record())
        .and_then(|()| {
            fileio::publish_private(&marker, format!("{}\n", digest.to_hex()).as_bytes())
        })
        .map_err(PrepareError::Publish)
}

/// Recheck the gate in `dir` for a launch of `ssh ARGS` (the options and
/// the target), and return the `ssh` path to run. This is also the
/// check-only mode ET's bootstrap uses.
///
/// Drift is recorded in [`DRIFT_FILE`] (best effort: the refusal stands
/// either way), and a pass clears an old record. No arguments is a usage
/// error that touches neither, as Bash's gate exited before its checks.
pub fn check(dir: &Path, args: &[OsString]) -> Result<PathBuf, GateError> {
    if args.is_empty() {
        return Err(GateError::Usage);
    }
    match verify(dir, args) {
        Ok(path) => {
            let _ = fs::remove_file(dir.join(DRIFT_FILE));
            Ok(path)
        }
        Err(drift) => {
            let class = format!("{}\n", drift.as_str());
            let _ = fileio::publish_private(&dir.join(DRIFT_FILE), class.as_bytes());
            Err(GateError::Drift(drift))
        }
    }
}

/// The command a passed gate runs: the recorded `ssh` with `args`.
pub fn command(dir: &Path, args: &[OsString]) -> Result<Command, GateError> {
    check(dir, args).map(|ssh| {
        let mut command = Command::new(ssh);
        command.args(args);
        command
    })
}

/// [`check`] without the drift record.
fn verify(dir: &Path, args: &[OsString]) -> Result<PathBuf, Drift> {
    let (path, identity) = recorded(dir).ok_or(Drift::Binary)?;
    let expected = recorded_digest(dir).ok_or(Drift::Binary)?;
    let usable = path.is_file() && crate::trust::is_executable(&path);
    let current = FileIdentity::lstat(&path).ok().map(|i| i.record());
    if !usable || current.as_deref() != Some(identity.as_str()) {
        return Err(Drift::Binary);
    }
    // The arguments already end with the target, so none is appended.
    // The argv grammar is ASCII, so arguments that are not text cannot be
    // the recorded launch.
    let text: Option<Vec<&str>> = args.iter().map(|a| a.to_str()).collect();
    let (target, options) = text
        .as_deref()
        .and_then(<[&str]>::split_last)
        .ok_or(Drift::Config)?;
    let expansion = expand(&path, options, target).ok_or(Drift::Config)?;
    if digest::sha256(&normalize(&expansion)) != expected {
        return Err(Drift::Config);
    }
    Ok(path)
}

/// The `path` and `identity` of [`IDENTITY_FILE`], both non-empty; the
/// last line of each key wins, as Bash's loop left it. The records are
/// read without following a link: they are the generation's own files.
fn recorded(dir: &Path) -> Option<(PathBuf, String)> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = crate::runtime::read_regular(&dir.join(IDENTITY_FILE)).ok()?;
    let (mut path, mut identity) = (None, None);
    for (key, value) in record::fields(&bytes) {
        if key == record::PATH.as_bytes() {
            path = Some(PathBuf::from(std::ffi::OsStr::from_bytes(value)));
        } else if key == record::IDENTITY.as_bytes() {
            identity = std::str::from_utf8(value).ok().map(str::to_owned);
        }
    }
    let path = path.filter(|p| !p.as_os_str().is_empty())?;
    let identity = identity.filter(|i| !i.is_empty())?;
    Some((path, identity))
}

/// The digest in [`DIGEST_FILE`]: 64 lowercase hex digits, then any
/// newlines, which Bash's `$(<file)` dropped.
fn recorded_digest(dir: &Path) -> Option<Sha256> {
    let bytes = crate::runtime::read_regular(&dir.join(DIGEST_FILE)).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    Sha256::from_hex(text.trim_end_matches('\n'))
}

#[cfg(test)]
mod tests;
