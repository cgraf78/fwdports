//! The Eternal Terminal driver: the stock ET v7 client, the OpenSSH
//! bootstrap it starts its server through, and the gates that pin both
//! for every launch. This ports the ET half of `drivers.sh`,
//! `et-gate.sh`, and `et-ssh-wrapper.sh`.

pub mod argv;
pub mod bootstrap;
pub mod gate;
pub mod login;
pub mod prepare;
pub mod route;

use super::{LocateError, Vetting, locate, record, run_captured, vet};
use crate::digest::{self, Sha256};
use crate::executable::{self, ExecutableError, SearchEnv};
use crate::fileio::{self, PublishError};
use crate::trust::{FileIdentity, TrustContext};
use std::cell::RefCell;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The environment variable that names the ET client to run.
pub const COMMAND_ENV: &str = "FWDPORTS_ET_COMMAND";

/// The ET client searched for on `PATH` when [`COMMAND_ENV`] is unset.
pub const DEFAULT_COMMAND: &str = "et";

/// A routing launcher can choose another client and run its own SSH probes.
/// The gate must pin the client itself before installing its private SSH shim.
const ROUTE_LAUNCHER: &[u8] = b"#!/usr/bin/env bash\n# fwdports: et route launcher v1\n";

/// Preserve separate defaults and overrides for the ET and ettun drivers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Selection {
    /// Look up the default ET name on PATH.
    Automatic,
    /// A user-selected command that can implement stateful probe behavior.
    Explicit(OsString),
}

impl Selection {
    /// An empty override uses the established PATH default.
    pub(crate) fn from_env(variable: &str) -> Self {
        std::env::var_os(variable)
            .filter(|value| !value.is_empty())
            .map_or(Self::Automatic, Self::Explicit)
    }
}

/// The options fwdports passes to ET, each of which `et --help` must
/// list. ET 7.0.0 established them, along with the `PATH`-based SSH
/// bootstrap the gates rely on; a newer release that drops one is
/// refused rather than guessed at.
pub const CAPABILITIES: [&str; 8] = [
    "--port",
    "--tunnel",
    "--reversetunnel",
    "--jumphost",
    "--logdir",
    "--logtostdout",
    "--no-terminal",
    "--telemetry",
];

/// The generation runtime's ET files. One owner for the names keeps
/// preparation and the gates that read them back aligned.
pub mod files {
    /// The resolved ET record.
    pub const SOURCE: &str = "et-source";
    /// ET's options, one per line. Its existence marks the launch files
    /// complete.
    pub const ARGV: &str = "et-argv";
    /// ET's destination.
    pub const TARGET: &str = "et-target";
    /// ET's private log directory.
    pub const LOG_DIR: &str = "et-log";
    /// The hardened options the bootstrap SSH runs with, one per line.
    pub const SSH_ARGV: &str = "et-ssh-argv";
    /// The bound ProxyJump route, empty for a direct route.
    pub const ROUTE: &str = "et-ssh-proxyjump";
    /// The SSH gate for the destination's plain configuration.
    pub const AMBIENT_GATE: &str = "et-ssh-ambient";
    /// The SSH gate for the hardened destination bootstrap.
    pub const BOOTSTRAP_GATE: &str = "et-ssh-bootstrap";
    /// The SSH gate for the jump host's plain configuration.
    pub const JUMP_AMBIENT_GATE: &str = "et-ssh-jump-ambient";
    /// The SSH gate for the hardened jump-host relay.
    pub const JUMP_BOOTSTRAP_GATE: &str = "et-ssh-jump-bootstrap";
    /// The directory ET finds its `ssh` in, first on its `PATH`.
    pub const BIN_DIR: &str = "et-bin";
    /// The executable in [`BIN_DIR`] that ET runs as `ssh`.
    pub const SHIM: &str = "ssh";
    /// ET's private temporary directory.
    pub const TMP_DIR: &str = "et-tmp";
    /// The drift class a refused launch leaves for status to report.
    pub const DRIFT: &str = "et-drift";
}

/// A resolved ET client: its canonical path, the identity and digest of
/// the file there, and the version it reported.
///
/// Only [`resolve`] makes one, so its path always fits its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Et {
    path: PathBuf,
    identity: FileIdentity,
    digest: Sha256,
    version: String,
}

/// Successful automatically selected native client probes, shared within
/// one start invocation. Explicit commands and PATH-selected scripts
/// still run every probe.
#[derive(Debug, Default)]
pub(super) struct ProbeMemo(RefCell<Option<Et>>);

impl ProbeMemo {
    pub(super) fn select(
        &self,
        selection: &Selection,
        ctx: &TrustContext,
    ) -> Result<Et, ResolveError> {
        match selection {
            Selection::Automatic => {
                let path = automatic_client(ctx)?;
                resolve_with(path.as_os_str(), ctx, Some(self), merged_output)
            }
            Selection::Explicit(path) => resolve(path, ctx),
        }
    }

    /// Reuse only a byte-identical image under the same trusted path and
    /// metadata. The read costs no subprocess and avoids assuming a
    /// filesystem records every change in its timestamps.
    fn previous(&self, path: &Path, identity: FileIdentity) -> Option<Et> {
        let entry = self.0.borrow();
        let et = entry.as_ref()?;
        if et.path != path || et.identity != identity {
            return None;
        }
        (digest::sha256_file(path).ok()? == et.digest
            && FileIdentity::lstat(path).ok()? == identity)
            .then(|| et.clone())
    }
}

/// Search one entry at a time using the normal link and ancestor checks.
/// Only a trusted file with the exact delegating header can redirect the
/// search. Other scripts keep their ordinary probes and launch checks.
fn automatic_client(ctx: &TrustContext) -> Result<PathBuf, ResolveError> {
    let unavailable = |err| ResolveError::Unavailable(DEFAULT_COMMAND.into(), err);
    let cwd =
        std::env::current_dir().map_err(|_| unavailable(ExecutableError::NoWorkingDirectory))?;
    let home = std::env::var_os("HOME");
    let path = std::env::var_os("PATH").ok_or_else(|| unavailable(ExecutableError::NotFound))?;
    for entry in std::env::split_paths(&path) {
        let env = SearchEnv {
            path: Some(entry.as_os_str()),
            home: home.as_deref(),
            cwd: &cwd,
        };
        let candidate = match executable::canonical(OsStr::new(DEFAULT_COMMAND), &env, ctx) {
            Ok(candidate) => candidate,
            Err(ExecutableError::NotFound) => continue,
            Err(err) => return Err(unavailable(err)),
        };
        let mut file = fileio::open_regular(&candidate).map_err(|_| ResolveError::Unidentified)?;
        let meta = file.metadata().map_err(|_| ResolveError::Unidentified)?;
        vet(&meta, ctx).map_err(|err| match err {
            Vetting::UntrustedOwner => ResolveError::UntrustedOwner,
            Vetting::Writable => ResolveError::Writable,
        })?;
        let mut header = [0; ROUTE_LAUNCHER.len()];
        match file.read_exact(&mut header) {
            Ok(()) if header == ROUTE_LAUNCHER => continue,
            Ok(()) => return Ok(candidate),
            Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(candidate),
            Err(_) => return Err(ResolveError::Unidentified),
        }
    }
    Err(unavailable(ExecutableError::NotFound))
}

/// Why the ET client could not be resolved.
#[derive(Debug)]
pub enum ResolveError {
    /// The requested executable cannot be found or is not trusted.
    Unavailable(OsString, ExecutableError),
    /// The path cannot be written in a line-oriented record.
    UnrecordablePath,
    /// The executable cannot be inspected.
    Unidentified,
    /// The executable is owned by someone other than root or the user.
    UntrustedOwner,
    /// The executable is writable by group or other.
    Writable,
    /// `et --version` could not run or failed.
    VersionQuery,
    /// `et --version` printed something other than one release version.
    UnrecognizedVersion,
    /// The version is older than 7.0.0.
    TooOld(String),
    /// `et --help` could not run or failed.
    CapabilityQuery,
    /// `et --help` does not list an option fwdports passes.
    MissingCapability(&'static str),
    /// The executable could not be hashed.
    Hash(io::Error),
    /// The automatically selected native file changed during its probes.
    ChangedDuringProbe,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(requested, err) => write!(
                f,
                "Eternal Terminal executable is not available: {}: {err}",
                requested.to_string_lossy()
            ),
            Self::UnrecordablePath => {
                f.write_str("Eternal Terminal executable path cannot be recorded")
            }
            Self::Unidentified => f.write_str("cannot identify Eternal Terminal executable"),
            Self::UntrustedOwner => {
                f.write_str("Eternal Terminal executable has an untrusted owner")
            }
            Self::Writable => f.write_str("Eternal Terminal executable is group/other writable"),
            Self::VersionQuery => f.write_str("cannot query Eternal Terminal version"),
            Self::UnrecognizedVersion => {
                f.write_str("unrecognized Eternal Terminal version output")
            }
            Self::TooOld(version) => {
                write!(f, "ET 7.0.0 or newer is required (found {version})")
            }
            Self::CapabilityQuery => f.write_str("cannot query Eternal Terminal capabilities"),
            Self::MissingCapability(option) => {
                write!(f, "Eternal Terminal lacks required option {option}")
            }
            Self::Hash(err) => write!(f, "cannot hash Eternal Terminal executable: {err}"),
            Self::ChangedDuringProbe => {
                f.write_str("Eternal Terminal executable changed during its probes")
            }
        }
    }
}

impl std::error::Error for ResolveError {}

/// Resolve `requested` to a trusted ET 7.0.0 or newer that lists every
/// option in [`CAPABILITIES`]. Only an explicitly selected executable is
/// used: nothing falls back to another name.
pub fn resolve(requested: &OsStr, ctx: &TrustContext) -> Result<Et, ResolveError> {
    resolve_with(requested, ctx, None, merged_output)
}

/// Resolve trust before consulting the memo. Only a stable native image
/// can populate it, never a failed probe or the SSH configuration.
fn resolve_with(
    requested: &OsStr,
    ctx: &TrustContext,
    memo: Option<&ProbeMemo>,
    mut output: impl FnMut(&Path, &str) -> Option<String>,
) -> Result<Et, ResolveError> {
    let (path, meta) = locate(requested, ctx).map_err(|err| match err {
        LocateError::Unavailable(err) => ResolveError::Unavailable(requested.to_owned(), err),
        LocateError::Unrecordable(_) => ResolveError::UnrecordablePath,
        LocateError::Unidentified(_) => ResolveError::Unidentified,
        LocateError::UntrustedOwner(_) => ResolveError::UntrustedOwner,
        LocateError::Writable(_) => ResolveError::Writable,
    })?;
    let identity = FileIdentity::from(&meta);
    if let Some(et) = memo.and_then(|saved| saved.previous(&path, identity)) {
        return Ok(et);
    }
    // PATH may find a script even when the user did not set an override.
    let memo = memo.filter(|_| is_native_image(&path, identity));
    // Bind native probe results to the bytes seen before the probes, not
    // a replacement read afterwards. Reuse and launch independently
    // rehash the image, even if a filesystem missed the metadata change.
    let before = if memo.is_some() {
        Some(digest::sha256_file(&path).map_err(ResolveError::Hash)?)
    } else {
        None
    };
    let text = output(&path, "--version").ok_or(ResolveError::VersionQuery)?;
    let (version, major) = release_version(&text).ok_or(ResolveError::UnrecognizedVersion)?;
    // The major number is compared as text because Bash's `case` did: any
    // longer number, however large, is a newer release.
    if matches!(major, "0" | "1" | "2" | "3" | "4" | "5" | "6") {
        return Err(ResolveError::TooOld(version));
    }
    let help = output(&path, "--help").ok_or(ResolveError::CapabilityQuery)?;
    if let Some(missing) = CAPABILITIES.iter().find(|c| !help.contains(*c)) {
        return Err(ResolveError::MissingCapability(missing));
    }
    let digest = match before {
        Some(digest) => digest,
        None => digest::sha256_file(&path).map_err(ResolveError::Hash)?,
    };
    let et = Et {
        identity,
        path,
        digest,
        version,
    };
    if let Some(memo) = memo {
        if FileIdentity::lstat(&et.path).ok() != Some(identity) {
            return Err(ResolveError::ChangedDuringProbe);
        }
        memo.0.replace(Some(et.clone()));
    }
    Ok(et)
}

/// Native Linux and Android clients are ELF. macOS can resolve either a
/// thin or universal Mach-O client, including Homebrew's linked installs.
fn is_native_image(path: &Path, identity: FileIdentity) -> bool {
    let Ok(mut file) = fileio::open_regular(path) else {
        return false;
    };
    if file.metadata().ok().as_ref().map(FileIdentity::from) != Some(identity) {
        return false;
    }
    let mut magic = [0; 4];
    if file.read_exact(&mut magic).is_err() {
        return false;
    }
    if cfg!(target_os = "macos") {
        matches!(
            u32::from_be_bytes(magic),
            0xfeedface
                | 0xcefaedfe
                | 0xfeedfacf
                | 0xcffaedfe
                | 0xcafebabe
                | 0xbebafeca
                | 0xcafebabf
                | 0xbfbafeca
        )
    } else {
        magic == *b"\x7fELF"
    }
}

/// What `PATH OPTION` printed, stdout then stderr, without trailing
/// newlines, when it exits zero. Bash read both streams together with
/// `2>&1`; ET prints each answer on one of them, so the order only
/// matters for output that is refused either way.
fn merged_output(path: &Path, option: &str) -> Option<String> {
    let output = run_captured(path, [option]).ok()?;
    if !output.status.success() {
        return None;
    }
    let mut text = output.stdout;
    text.extend_from_slice(&output.stderr);
    let text = String::from_utf8_lossy(&text);
    Some(text.trim_end_matches('\n').to_owned())
}

/// The version in `text` when all of it is `et version X.Y.Z` with an
/// optional `+BUILD`, and the major number as written. Prerelease
/// suffixes and extra components are refused: ET's compatibility is
/// promised only for stable releases.
fn release_version(text: &str) -> Option<(String, &str)> {
    let rest = text.strip_prefix("et")?;
    let rest = strip_space(rest)?.strip_prefix("version")?;
    let start = strip_space(rest)?;
    let (major, rest) = number(start)?;
    let (_, rest) = number(rest.strip_prefix('.')?)?;
    let (_, rest) = number(rest.strip_prefix('.')?)?;
    if let Some(build) = rest.strip_prefix('+') {
        let ident =
            |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
        if !build.split('.').all(ident) {
            return None;
        }
    } else if !rest.is_empty() {
        return None;
    }
    Some((start.to_owned(), major))
}

/// `text` without its leading POSIX `[[:space:]]`, of which there must be
/// at least one.
fn strip_space(text: &str) -> Option<&str> {
    let rest = text.trim_start_matches([' ', '\t', '\n', '\x0b', '\x0c', '\r']);
    (rest.len() < text.len()).then_some(rest)
}

/// A leading `0` or `[1-9][0-9]*`, and what follows it.
fn number(text: &str) -> Option<(&str, &str)> {
    let len = match text.as_bytes().first()? {
        b'0' => 1,
        b'1'..=b'9' => text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len()),
        _ => return None,
    };
    Some(text.split_at(len))
}

impl Et {
    /// The canonical path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The version, such as `7.0.0` or `8.0.0+1`.
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The record Bash wrote as `et-source`: `path`, `identity`,
    /// `digest`, and `version` lines. The path is written as its raw
    /// bytes.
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
        record::push(&mut out, record::DIGEST, self.digest.to_hex().as_bytes());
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
