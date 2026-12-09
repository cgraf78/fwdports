//! The OpenSSH driver: which `ssh` runs, and the exact identity and
//! version a generation binds it to.

pub mod argv;
pub mod config;
pub mod gate;
pub mod prepare;

use super::{LocateError, locate, record, version_text};
use crate::executable::ExecutableError;
use crate::fileio::{self, PublishError};
use crate::trust::{FileIdentity, Platform, TrustContext};
use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// The environment variable that names the `ssh` to run instead of the
/// platform's.
pub const COMMAND_ENV: &str = "FWDPORTS_SSH_COMMAND";

/// The oldest OpenSSH release accepted, as (major, minor): the floor Bash
/// enforced.
const MINIMUM_VERSION: (u64, u64) = (7, 6);

/// No `ssh` was named and the platform has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoStockSsh;

impl fmt::Display for NoStockSsh {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("stock OpenSSH executable is not available")
    }
}

impl std::error::Error for NoStockSsh {}

/// The `ssh` to resolve: `requested` (the [`COMMAND_ENV`] value) when it
/// is set and non-empty, otherwise the platform's own.
///
/// fwdports binds OpenSSH's process identity and effective configuration,
/// so the default is the platform binary, never a `PATH` entry: a user
/// shim may itself re-run `ssh` while fwdports has its own private shim in
/// front of ET. A symlink is skipped as Bash skipped it; Termux keeps its
/// `ssh` under the app prefix.
pub fn command(requested: Option<OsString>, ctx: &TrustContext) -> Result<OsString, NoStockSsh> {
    if let Some(requested) = requested.filter(|r| !r.is_empty()) {
        return Ok(requested);
    }
    let termux = match &ctx.platform {
        Platform::Termux { prefix } => Some(prefix.join("bin/ssh")),
        _ => None,
    };
    let candidates = termux
        .into_iter()
        .chain(["/usr/bin/ssh", "/bin/ssh"].map(PathBuf::from));
    for candidate in candidates {
        let plain = fs::symlink_metadata(&candidate).is_ok_and(|m| !m.file_type().is_symlink());
        if plain && crate::trust::is_executable(&candidate) {
            return Ok(candidate.into_os_string());
        }
    }
    Err(NoStockSsh)
}

/// [`command`] from this process's environment.
pub fn command_from_env(ctx: &TrustContext) -> Result<OsString, NoStockSsh> {
    command(std::env::var_os(COMMAND_ENV), ctx)
}

/// Why the selected OpenSSH could not be resolved.
#[derive(Debug)]
pub enum Unresolved {
    /// No `ssh` was named and the platform has none.
    NoSsh(NoStockSsh),
    /// OpenSSH could not be resolved.
    Ssh(ResolveError),
}

impl fmt::Display for Unresolved {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSsh(err) => err.fmt(f),
            Self::Ssh(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for Unresolved {}

/// A resolved OpenSSH executable: the canonical path, the identity of the
/// file there, and the version it reported.
///
/// Only [`resolve`] makes one, so its path always fits its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Openssh {
    path: PathBuf,
    identity: FileIdentity,
    version: String,
}

/// The last successful version probe for automatic stock selection. The
/// path and complete file identity are compared after fresh resolution
/// and trust checks. An explicit override can be a stateful wrapper even
/// at the stock path, so it always runs its own probe.
#[derive(Debug, Default)]
pub(super) struct StockVersion(RefCell<Option<Openssh>>);

impl StockVersion {
    /// Resolve a command for this invocation. This memo never covers
    /// effective configuration or a runtime gate.
    pub(super) fn select(
        &self,
        requested: Option<&OsStr>,
        ctx: &TrustContext,
    ) -> Result<Openssh, Unresolved> {
        let result = match requested.filter(|path| !path.is_empty()) {
            Some(path) => resolve(path, ctx),
            None => {
                let path = command(None, ctx).map_err(Unresolved::NoSsh)?;
                resolve_with_memo(&path, ctx, Some(self))
            }
        };
        result.map_err(Unresolved::Ssh)
    }
}

/// Why OpenSSH could not be resolved.
#[derive(Debug)]
pub enum ResolveError {
    /// The requested executable cannot be found or is not trusted.
    Unavailable(OsString, ExecutableError),
    /// The path cannot be written in a line-oriented record.
    UnrecordablePath(PathBuf),
    /// The executable cannot be inspected.
    Unidentified(PathBuf),
    /// The executable is owned by someone other than root or the user.
    UntrustedOwner(PathBuf),
    /// The executable is writable by group or other.
    Writable(PathBuf),
    /// `ssh -V` could not run or failed.
    VersionQuery(PathBuf),
    /// The stock executable changed during its version probe.
    ChangedDuringProbe(PathBuf),
    /// `ssh -V` printed no OpenSSH version.
    UnrecognizedVersion(PathBuf),
    /// The version is older than 7.6.
    TooOld(String),
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(requested, err) => write!(
                f,
                "OpenSSH executable is not available: {}: {err}",
                requested.to_string_lossy()
            ),
            Self::UnrecordablePath(path) => {
                write!(
                    f,
                    "OpenSSH executable path cannot be recorded: {}",
                    path.display()
                )
            }
            Self::Unidentified(path) => {
                write!(f, "cannot identify OpenSSH executable: {}", path.display())
            }
            Self::UntrustedOwner(path) => write!(
                f,
                "OpenSSH executable has an untrusted owner: {}",
                path.display()
            ),
            Self::Writable(path) => write!(
                f,
                "OpenSSH executable is group/other writable: {}",
                path.display()
            ),
            Self::VersionQuery(path) => {
                write!(f, "cannot query OpenSSH version: {}", path.display())
            }
            Self::ChangedDuringProbe(path) => {
                write!(
                    f,
                    "OpenSSH changed during version query: {}",
                    path.display()
                )
            }
            Self::UnrecognizedVersion(path) => {
                write!(f, "unrecognized OpenSSH version output: {}", path.display())
            }
            Self::TooOld(version) => write!(f, "OpenSSH 7.6 or newer is required: {version}"),
        }
    }
}

impl std::error::Error for ResolveError {}

/// Resolve `requested` (a name searched on `PATH`, or a path) to a trusted
/// OpenSSH 7.6 or newer.
pub fn resolve(requested: &OsStr, ctx: &TrustContext) -> Result<Openssh, ResolveError> {
    resolve_with_memo(requested, ctx, None)
}

/// Run trust and identity checks on each call, reusing only a successful
/// version query of the same stock image.
fn resolve_with_memo(
    requested: &OsStr,
    ctx: &TrustContext,
    stock: Option<&StockVersion>,
) -> Result<Openssh, ResolveError> {
    let (path, meta) = locate(requested, ctx).map_err(|err| match err {
        LocateError::Unavailable(err) => ResolveError::Unavailable(requested.to_owned(), err),
        LocateError::Unrecordable(path) => ResolveError::UnrecordablePath(path),
        LocateError::Unidentified(path) => ResolveError::Unidentified(path),
        LocateError::UntrustedOwner(path) => ResolveError::UntrustedOwner(path),
        LocateError::Writable(path) => ResolveError::Writable(path),
    })?;
    let identity = FileIdentity::from(&meta);
    let cached = stock.and_then(|stock| {
        stock
            .0
            .borrow()
            .as_ref()
            .filter(|cached| cached.path == path && cached.identity == identity)
            .cloned()
    });
    if let Some(cached) = cached {
        return Ok(cached);
    }
    let text = version_text(&path).map_err(|_| ResolveError::VersionQuery(path.clone()))?;
    if stock.is_some() && FileIdentity::lstat(&path).ok() != Some(identity) {
        return Err(ResolveError::ChangedDuringProbe(path));
    }
    let Some((version, major, minor)) = openssh_version(&text) else {
        return Err(ResolveError::UnrecognizedVersion(path));
    };
    if (major, minor) < MINIMUM_VERSION {
        return Err(ResolveError::TooOld(version));
    }
    let resolved = Openssh {
        identity,
        path,
        version,
    };
    if let Some(stock) = stock {
        stock.0.replace(Some(resolved.clone()));
    }
    Ok(resolved)
}

/// The first `OpenSSH_MAJOR.MINOR...` token in `text`, up to whitespace or
/// a comma, with its major and minor numbers. A number beyond signed
/// 64 bits reads as 0.0, so it is refused as too old: Bash's arithmetic
/// wrapped it, usually negative.
fn openssh_version(text: &str) -> Option<(String, u64, u64)> {
    let mut rest = text;
    while let Some(at) = rest.find("OpenSSH_") {
        let token = &rest[at..];
        let token = &token[..token
            .find(|c: char| c.is_whitespace() || c == ',')
            .unwrap_or(token.len())];
        let numbers = &token["OpenSSH_".len()..];
        let (major, after) = split_digits(numbers);
        let minor = after
            .strip_prefix('.')
            .map(split_digits)
            .filter(|(minor, _)| !minor.is_empty());
        if let (false, Some((minor, _))) = (major.is_empty(), minor) {
            // Bash compared in signed 64-bit arithmetic.
            let parse = |s: &str| s.parse::<i64>().ok().map(i64::unsigned_abs);
            let numbers = parse(major).zip(parse(minor));
            let (major, minor) = numbers.unwrap_or((0, 0));
            return Some((token.to_owned(), major, minor));
        }
        rest = &rest[at + "OpenSSH_".len()..];
    }
    None
}

/// The leading ASCII digits of `text`, and what follows them.
fn split_digits(text: &str) -> (&str, &str) {
    text.split_at(
        text.find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
    )
}

impl Openssh {
    /// The canonical path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The file's identity when it was resolved.
    pub fn identity(&self) -> &FileIdentity {
        &self.identity
    }

    /// The version text, such as `OpenSSH_9.9p1`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The record Bash wrote as `ssh-source`: `path`, `identity`, and
    /// `version` lines. The path is written as its raw bytes.
    pub fn record(&self) -> Vec<u8> {
        let mut out = Vec::new();
        record::push(
            &mut out,
            record::PATH,
            self.path.as_os_str().as_encoded_bytes(),
        );
        record::push(
            &mut out,
            record::IDENTITY,
            self.identity.record().as_bytes(),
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
