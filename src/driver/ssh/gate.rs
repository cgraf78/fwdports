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

/// Exit status for a launch without arguments (`EX_USAGE`).
pub const EXIT_USAGE: i32 = 64;
/// Exit status for a refused launch (`EX_CONFIG`). autossh and the runner
/// see it as the transport failing, and the drift file says why.
pub const EXIT_DRIFT: i32 = 78;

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
/// means both records are complete.
pub fn prepare(dir: &Path, ssh: &Openssh, digest: Sha256) -> Result<(), PrepareError> {
    fs::create_dir_all(dir).map_err(PrepareError::Directory)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(PrepareError::Directory)?;
    let publish = |name, bytes: &[u8]| {
        fileio::publish_private(&dir.join(name), bytes).map_err(PrepareError::Publish)
    };
    publish(IDENTITY_FILE, &ssh.record())?;
    publish(DIGEST_FILE, format!("{}\n", digest.to_hex()).as_bytes())
}

/// Recheck the gate in `dir` for a launch of `ssh ARGS` (the options and
/// the target), and return the `ssh` path to run.
///
/// A refusal is recorded in [`DRIFT_FILE`] (best effort: the refusal
/// stands either way), and a pass clears an old one.
pub fn check(dir: &Path, args: &[OsString]) -> Result<PathBuf, Drift> {
    let outcome = verify(dir, args);
    match outcome {
        Ok(_) => {
            let _ = fs::remove_file(dir.join(DRIFT_FILE));
        }
        Err(drift) => {
            let class = format!("{}\n", drift.as_str());
            let _ = fileio::publish_private(&dir.join(DRIFT_FILE), class.as_bytes());
        }
    }
    outcome
}

/// The command a passed gate runs: the recorded `ssh` with `args`.
/// `None` when `args` is empty, which Bash refused as a usage error.
pub fn command(dir: &Path, args: &[OsString]) -> Option<Result<Command, Drift>> {
    if args.is_empty() {
        return None;
    }
    Some(check(dir, args).map(|ssh| {
        let mut command = Command::new(ssh);
        command.args(args);
        command
    }))
}

fn verify(dir: &Path, args: &[OsString]) -> Result<PathBuf, Drift> {
    let (path, identity) = recorded(dir).ok_or(Drift::Binary)?;
    let expected = recorded_digest(dir).ok_or(Drift::Binary)?;
    let usable = path.is_file() && crate::trust::is_executable(&path);
    let current = FileIdentity::lstat(&path).ok().map(|i| i.record());
    if !usable || current.as_deref() != Some(identity.as_str()) {
        return Err(Drift::Binary);
    }
    // The arguments already end with the target, so none is appended.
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

/// The `path` and `identity` lines of [`IDENTITY_FILE`], both non-empty.
fn recorded(dir: &Path) -> Option<(PathBuf, String)> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = crate::runtime::read_regular(&dir.join(IDENTITY_FILE)).ok()?;
    let (mut path, mut identity) = (None, None);
    for line in bytes.split(|b| *b == b'\n') {
        let Some((key, value)) = split_tab(line) else {
            continue;
        };
        match key {
            b"path" => path = Some(PathBuf::from(std::ffi::OsStr::from_bytes(value))),
            b"identity" => identity = std::str::from_utf8(value).ok().map(str::to_owned),
            _ => {}
        }
    }
    let path = path.filter(|p| !p.as_os_str().is_empty())?;
    let identity = identity.filter(|i| !i.is_empty())?;
    Some((path, identity))
}

/// A record line split at its first tab, as Bash's `IFS=$'\t' read -r
/// kind value` split it for a single tab.
fn split_tab(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let at = line.iter().position(|b| *b == b'\t')?;
    Some((&line[..at], &line[at + 1..]))
}

/// The digest in [`DIGEST_FILE`]: 64 lowercase hex digits, then at most
/// the newline Bash's `$(<file)` dropped.
fn recorded_digest(dir: &Path) -> Option<Sha256> {
    let bytes = crate::runtime::read_regular(&dir.join(DIGEST_FILE)).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?;
    Sha256::from_hex(text.strip_suffix('\n').unwrap_or(text))
}

#[cfg(test)]
mod tests;
