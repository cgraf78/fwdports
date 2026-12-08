//! The autossh driver's own dependency: the autossh executable that
//! supervises the gated OpenSSH launch.

use super::{LocateError, locate, record, version_text};
use crate::executable::ExecutableError;
use crate::fileio::{self, PublishError};
use crate::trust::TrustContext;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

/// The environment variable that names the autossh to run.
pub const COMMAND_ENV: &str = "FWDPORTS_AUTOSSH_COMMAND";

/// The autossh searched for on `PATH` when [`COMMAND_ENV`] is unset.
pub const DEFAULT_COMMAND: &str = "autossh";

/// A resolved autossh executable.
///
/// Only [`resolve`] makes one, so its path always fits its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Autossh {
    path: PathBuf,
    version: String,
}

/// Why autossh could not be resolved.
#[derive(Debug)]
pub enum ResolveError {
    /// The requested executable cannot be found or is not trusted.
    Unavailable(ExecutableError),
    /// The path cannot be written in a line-oriented record.
    UnrecordablePath,
    /// The executable cannot be inspected.
    Unidentified,
    /// The executable's owner or mode is not trusted.
    UntrustedMetadata,
    /// `autossh -V` could not run or failed.
    VersionQuery,
    /// `autossh -V` did not identify autossh.
    UnrecognizedVersion,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(err) => write!(f, "autossh is not available: {err}"),
            Self::UnrecordablePath => f.write_str("autossh executable path cannot be recorded"),
            Self::Unidentified => f.write_str("cannot identify autossh executable"),
            Self::UntrustedMetadata => f.write_str("autossh executable has untrusted metadata"),
            Self::VersionQuery => f.write_str("cannot query autossh version"),
            Self::UnrecognizedVersion => f.write_str("unrecognized autossh version output"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// The requested autossh: [`COMMAND_ENV`] when set and non-empty, else
/// [`DEFAULT_COMMAND`].
pub fn command_from_env() -> OsString {
    std::env::var_os(COMMAND_ENV)
        .filter(|c| !c.is_empty())
        .unwrap_or_else(|| DEFAULT_COMMAND.into())
}

/// Resolve `requested` to a trusted autossh. Only an explicitly selected
/// executable is used: nothing falls back to another name.
pub fn resolve(requested: &OsStr, ctx: &TrustContext) -> Result<Autossh, ResolveError> {
    let (path, _) = locate(requested, ctx).map_err(|err| match err {
        LocateError::Unavailable(err) => ResolveError::Unavailable(err),
        LocateError::Unrecordable(_) => ResolveError::UnrecordablePath,
        LocateError::Unidentified(_) => ResolveError::Unidentified,
        LocateError::UntrustedOwner(_) | LocateError::Writable(_) => {
            ResolveError::UntrustedMetadata
        }
    })?;
    let text = version_text(&path).map_err(|_| ResolveError::VersionQuery)?;
    // Bash recorded the whole output, so a multi-line answer broke its
    // one-line record; the line naming autossh is what identifies it.
    let version = text
        .lines()
        .find(|line| line.contains("autossh"))
        .ok_or(ResolveError::UnrecognizedVersion)?;
    Ok(Autossh {
        version: version.trim_end().to_owned(),
        path,
    })
}

impl Autossh {
    /// The canonical path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The version line it reported.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The record Bash wrote as `autossh-source`: `path` and `version`
    /// lines, the path as its raw bytes.
    pub fn record(&self) -> Vec<u8> {
        let mut out = Vec::new();
        record::push(
            &mut out,
            record::PATH,
            self.path.as_os_str().as_encoded_bytes(),
        );
        record::push(&mut out, record::VERSION, self.version.as_bytes());
        out
    }

    /// Publish [`Self::record`] privately at `output`.
    pub fn publish(&self, output: &Path) -> Result<(), PublishError> {
        fileio::publish_private(output, &self.record())
    }
}

#[cfg(test)]
mod tests;
