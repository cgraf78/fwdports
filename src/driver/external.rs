//! Executable driver protocol for same-user extensions.
//!
//! Discovery keeps both the configured path and its trusted target. The
//! configured path identifies the same link that snapshotting must validate
//! again, while the canonical target is what a source-drift check may read.

mod invoke;

pub use invoke::{Invocation, Liveness, Operation};

use crate::config::Identifier;
use crate::digest::{self, Sha256};
use crate::fileio::{self, PRIVATE_DIR_MODE, PublishError};
use crate::pathtext;
use crate::runtime::{self, generation::MANIFEST_FILE};
use crate::snapshot::{self, SnapshotError, SnapshotKind, SnapshotRequest};
use crate::trust::{self, FileIdentity, NodeRole, PathKind, TrustContext, TrustError};
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

/// Name of the external executable directory below the configuration root.
const CONFIG_DIR: &str = "drivers.d";
/// Name of the shared snapshot directory below each generation.
const GENERATION_DIR: &str = "drivers";
const DIGEST_EXTENSION: &str = "digest";
const API_VERSION_OPERATION: &str = "api-version";
const EXEC_BUSY_BOUND: Duration = Duration::from_millis(250);
const EXEC_BUSY_POLL: Duration = Duration::from_millis(1);

/// A failure at the executable driver's trust or protocol boundary.
/// Diagnostics omit the `fwdports: ` prefix.
#[derive(Debug)]
pub enum Error {
    /// A drop-in tried to use a built-in driver's name.
    Reserved(Identifier),
    /// The root was missing, relative, or not a real directory.
    ConfigRootUnavailable,
    /// The `drivers.d` entry was missing or not a real directory.
    DirectoryUnavailable(PathBuf),
    /// The source or one of its trust anchors did not pass validation.
    Trust(TrustError),
    /// The generation or its manifest is not available.
    GenerationUnavailable,
    /// The generation's snapshot directory is not a real directory.
    SnapshotDirectoryUnavailable(PathBuf),
    /// The snapshot directory could not be prepared.
    PrepareDirectory(PathBuf, io::Error),
    /// A snapshot already exists and must not be replaced mid-generation.
    SnapshotExists(Identifier),
    /// The snapshot destination could not be inspected.
    InspectDestination(PathBuf, io::Error),
    /// Copying the trusted executable failed.
    Snapshot(SnapshotError),
    /// The API query could not start or exited unsuccessfully.
    ApiQuery(Identifier, Option<io::Error>),
    /// The executable did not report the supported protocol version.
    UnsupportedApi(Identifier, Vec<u8>),
    /// The exact copy changed or disappeared while querying the API.
    SnapshotChanged(Identifier),
    /// The digest of a configured executable could not be calculated.
    HashExecutable(PathBuf, io::Error),
    /// The generation's digest record could not be read.
    ReadDigest(PathBuf, io::Error),
    /// The generation's digest record was malformed.
    InvalidDigest(PathBuf),
    /// Publishing the generation's digest record failed.
    PublishDigest(PathBuf, PublishError),
    /// The generation executable is missing or not a real executable file.
    DriverUnavailable,
    /// The operation's manifest or writable runtime path is unavailable.
    OperationPathsUnavailable,
    /// The checked foreground executable could not replace the pane.
    Exec(PathBuf, io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reserved(name) => write!(f, "built-in driver name is reserved: {name}"),
            Self::ConfigRootUnavailable => f.write_str("driver configuration root is unavailable"),
            Self::DirectoryUnavailable(path) => {
                write!(f, "driver directory is unavailable: {}", path.display())
            }
            Self::Trust(err) => err.fmt(f),
            Self::GenerationUnavailable => f.write_str("driver generation is unavailable"),
            Self::SnapshotDirectoryUnavailable(path) => {
                write!(
                    f,
                    "generation driver directory is unavailable: {}",
                    path.display()
                )
            }
            Self::PrepareDirectory(path, err) => {
                write!(
                    f,
                    "cannot prepare generation driver directory: {}: {err}",
                    path.display()
                )
            }
            Self::SnapshotExists(name) => write!(f, "generation driver already exists: {name}"),
            Self::InspectDestination(path, err) => {
                write!(
                    f,
                    "cannot inspect generation driver: {}: {err}",
                    path.display()
                )
            }
            Self::Snapshot(err) => err.fmt(f),
            Self::ApiQuery(name, _) => write!(f, "driver API query failed: {name}"),
            Self::UnsupportedApi(name, version) => {
                let version = if version.is_empty() {
                    "<empty>".into()
                } else {
                    String::from_utf8_lossy(version)
                };
                write!(
                    f,
                    "driver {name} requires unsupported API {}",
                    version.replace('\0', "\\0")
                )
            }
            Self::SnapshotChanged(name) => {
                write!(f, "generation driver changed during its API query: {name}")
            }
            Self::HashExecutable(path, err) => {
                write!(
                    f,
                    "cannot hash configured driver: {}: {err}",
                    path.display()
                )
            }
            Self::ReadDigest(path, err) => {
                write!(
                    f,
                    "cannot read generation driver digest: {}: {err}",
                    path.display()
                )
            }
            Self::InvalidDigest(path) => {
                write!(f, "invalid generation driver digest: {}", path.display())
            }
            Self::PublishDigest(path, err) => {
                write!(
                    f,
                    "cannot publish generation driver digest: {}: {err}",
                    path.display()
                )
            }
            Self::DriverUnavailable => f.write_str("generation driver is unavailable"),
            Self::OperationPathsUnavailable => {
                f.write_str("driver operation paths are unavailable")
            }
            Self::Exec(path, err) => {
                write!(f, "cannot run generation driver: {}: {err}", path.display())
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Trust(err) => Some(err),
            Self::Snapshot(err) => Some(err),
            Self::PrepareDirectory(_, err)
            | Self::InspectDestination(_, err)
            | Self::ApiQuery(_, Some(err))
            | Self::HashExecutable(_, err)
            | Self::ReadDigest(_, err)
            | Self::Exec(_, err) => Some(err),
            Self::PublishDigest(_, err) => Some(err),
            _ => None,
        }
    }
}

/// Locate a configured executable without invoking it. A trusted symlink is
/// returned as configured, so a later snapshot can check the link itself.
pub fn discover(
    config_root: &Path,
    name: &Identifier,
    allowed_root: Option<&Path>,
    ctx: &TrustContext,
) -> Result<PathBuf, Error> {
    let (configured, _) = discover_paths(config_root, name, allowed_root, ctx)?;
    Ok(configured)
}

/// The trusted configured path and the executable it resolves to.
fn discover_paths(
    config_root: &Path,
    name: &Identifier,
    allowed_root: Option<&Path>,
    ctx: &TrustContext,
) -> Result<(PathBuf, PathBuf), Error> {
    if super::is_builtin(name.as_str()) {
        return Err(Error::Reserved(name.clone()));
    }
    if !config_root.is_absolute() || !trust::is_real_dir(config_root) {
        return Err(Error::ConfigRootUnavailable);
    }
    // Keep a non-normalized spelling visible to the existing trust policy.
    let directory = pathtext::path(&pathtext::join(
        pathtext::bytes(config_root),
        CONFIG_DIR.as_bytes(),
    ));
    if !trust::is_real_dir(&directory) {
        return Err(Error::DirectoryUnavailable(directory));
    }
    trust::validate_node(config_root, NodeRole::DriverConfigRoot, ctx).map_err(Error::Trust)?;
    trust::validate_trusted_path(&directory, PathKind::Directory, config_root, None, ctx)
        .map_err(Error::Trust)?;
    let configured = directory.join(name.as_str());
    let target = trust::validate_trusted_path(
        &configured,
        PathKind::Executable,
        config_root,
        allowed_root,
        ctx,
    )
    .map_err(Error::Trust)?;
    Ok((configured, target))
}

/// The generation-owned executable shared by legs of the same driver.
pub fn snapshot_path(generation: &Path, name: &Identifier) -> PathBuf {
    generation.join(GENERATION_DIR).join(name.as_str())
}

/// Snapshot and check the executable's API version before using it. Callers
/// only invoke this for the first leg using a name in a pending generation.
/// Subsequent legs use the same executable without copying or reprobe.
pub fn snapshot(
    config_root: &Path,
    name: &Identifier,
    generation: &Path,
    allowed_root: Option<&Path>,
    ctx: &TrustContext,
) -> Result<PathBuf, Error> {
    let configured = discover(config_root, name, allowed_root, ctx)?;
    if !trust::is_real_dir(generation) || !runtime::is_regular_file(&generation.join(MANIFEST_FILE))
    {
        return Err(Error::GenerationUnavailable);
    }
    trust::validate_node(generation, NodeRole::Generation, ctx).map_err(Error::Trust)?;
    let dir = generation.join(GENERATION_DIR);
    prepare_directory(&dir, ctx)?;
    let destination = snapshot_path(generation, name);
    match fs::symlink_metadata(&destination) {
        Ok(_) => return Err(Error::SnapshotExists(name.clone())),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(Error::InspectDestination(destination, err)),
    }
    let digest = snapshot::snapshot_trusted_file(
        &SnapshotRequest {
            source: &configured,
            destination: &destination,
            anchor: config_root,
            allowed_root,
            kind: SnapshotKind::Executable,
        },
        ctx,
    )
    .map_err(Error::Snapshot)?;
    // Nothing can use this pending generation until validation is complete.
    // Keep only an executable whose API query and digest publication succeeded.
    let result = attest(&destination, name, digest);
    if result.is_err() {
        let _ = fs::remove_file(&destination);
    }
    result.map(|()| destination)
}

/// Open an existing trusted directory or create it with private permissions.
/// The generation is already trusted, so its children cannot be replaced by
/// an unrelated user between these checks and chmod.
fn prepare_directory(dir: &Path, ctx: &TrustContext) -> Result<(), Error> {
    let failure = |err| Error::PrepareDirectory(dir.to_owned(), err);
    match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
            if !trust::is_real_dir(dir) {
                return Err(Error::SnapshotDirectoryUnavailable(dir.to_owned()));
            }
            trust::validate_node(dir, NodeRole::SnapshotParent, ctx).map_err(Error::Trust)?;
        }
        Err(err) => return Err(failure(err)),
    }
    // A restrictive umask can strip owner bits even from the initial 0700.
    fs::set_permissions(dir, Permissions::from_mode(PRIVATE_DIR_MODE)).map_err(failure)
}

/// Probe the copied executable, then publish the digest of those exact bytes.
fn attest(destination: &Path, name: &Identifier, digest: Sha256) -> Result<(), Error> {
    let identity =
        || FileIdentity::lstat(destination).map_err(|_| Error::SnapshotChanged(name.clone()));
    let before = identity()?;
    let mut command = Command::new(destination);
    command
        .arg(API_VERSION_OPERATION)
        .stdin(Stdio::inherit())
        .stderr(Stdio::null());
    let output =
        spawn_query(|| command.output()).map_err(|err| Error::ApiQuery(name.clone(), Some(err)))?;
    if !output.status.success() {
        return Err(Error::ApiQuery(name.clone(), None));
    }
    let mut version = output.stdout;
    // Bash command substitution discarded trailing LFs, but not whitespace.
    version.truncate(without_trailing_lfs(&version).len());
    if version != super::EXTERNAL_API_VERSION.as_bytes() {
        return Err(Error::UnsupportedApi(name.clone(), version));
    }
    if identity()? != before {
        return Err(Error::SnapshotChanged(name.clone()));
    }
    let record = destination.with_extension(DIGEST_EXTENSION);
    fileio::publish_private(&record, format!("{}\n", digest.to_hex()).as_bytes())
        .map_err(|err| Error::PublishDigest(record, err))
}

/// A concurrent fork can briefly inherit the snapshot's write descriptor
/// even though it is close-on-exec. Retry ETXTBSY only while waiting for that
/// descriptor to close. No driver was started on that error, and a persistently
/// busy file is still refused at the deadline.
fn spawn_query(mut output: impl FnMut() -> io::Result<Output>) -> io::Result<Output> {
    let deadline = Instant::now() + EXEC_BUSY_BOUND;
    loop {
        match output() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < deadline => {
                std::thread::sleep(EXEC_BUSY_POLL);
            }
            result => return result,
        }
    }
}

/// Keep Bash command substitution's trailing newline treatment without
/// discarding any other bytes, including embedded NULs.
fn without_trailing_lfs(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.iter().rposition(|b| *b != b'\n').map_or(0, |i| i + 1)]
}

/// Whether the configured executable still matches the generation's digest.
/// Reads the checked canonical target, not the visible symlink, so a valid
/// dotfiles-managed executable reconciles in the same way as a direct file.
pub fn matches_source(
    generation: &Path,
    config_root: &Path,
    name: &Identifier,
    allowed_root: Option<&Path>,
    ctx: &TrustContext,
) -> Result<bool, Error> {
    let record = snapshot_path(generation, name).with_extension(DIGEST_EXTENSION);
    let bytes = runtime::read_regular(&record)
        .map_err(|err| Error::ReadDigest(record.clone(), err.into()))?;
    let digest = std::str::from_utf8(without_trailing_lfs(&bytes))
        .ok()
        .and_then(Sha256::from_hex)
        .ok_or(Error::InvalidDigest(record))?;
    let (_, target) = discover_paths(config_root, name, allowed_root, ctx)?;
    let actual = digest::sha256_file(&target).map_err(|err| Error::HashExecutable(target, err))?;
    Ok(actual == digest)
}

#[cfg(test)]
mod tests;
