//! Runtime state: the per-user state root, the lifecycle lock, generations
//! with their immutable manifests and mutable control records, and the
//! pending and active pointers.
//!
//! Every destructive operation is rooted beneath a validated per-user
//! directory and acts only after independently rechecking the identity of
//! the generation it targets. Record formats are byte-identical to the Bash
//! module's (`lib/fwdports/runtime.sh`): the manifest is part of the driver
//! ABI, and keeping the others unchanged lets the suites that pin them carry
//! over as is. The lifecycle lock is the exception (see [`lock`]).
//!
//! Errors display Bash's diagnostic text without the `fwdports: ` prefix,
//! which the command adds when it prints them.

pub mod control;
pub mod generation;
pub mod lock;
pub mod pointer;
mod records;
pub mod root;

use crate::fileio::{self, OpenError, PRIVATE_FILE_MODE, SealedTempFile, TempFile};
use crate::trust::{NodeRole, TrustError};
use std::error::Error;
use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Which generation pointer a call names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PointerKind {
    /// The generation a start is preparing.
    Pending,
    /// The generation that is running.
    Active,
}

impl PointerKind {
    /// The pointer's file name beneath the runtime root.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Active => "active",
        }
    }

    fn role(self) -> NodeRole {
        match self {
            Self::Pending => NodeRole::PendingPointer,
            Self::Active => NodeRole::ActivePointer,
        }
    }
}

impl fmt::Display for PointerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A failed runtime-state operation.
#[derive(Debug)]
pub enum RuntimeError {
    /// A node failed the ownership and mode rules.
    Untrusted(TrustError),
    /// Neither `XDG_STATE_HOME` nor `HOME` is an absolute path.
    HomeNotAbsolute,
    /// The directory holding the state root could not be created.
    CannotCreateStateParent(PathBuf, io::Error),
    /// The directory holding the state root is not a real directory.
    StateParentNotDirectory(PathBuf),
    /// The directory holding the state root could not be canonicalized.
    CannotResolveStateParent(PathBuf),
    /// The state root exists but is not a real directory.
    StateRootNotDirectory(PathBuf),
    /// The state root could not be created.
    CannotCreateStateRoot(PathBuf, io::Error),
    /// The state root's mode could not be set.
    CannotProtectStateRoot(PathBuf, io::Error),
    /// The runtime root is missing or not a real directory.
    RootUnavailable,
    /// A node's metadata could not be read.
    CannotInspect(PathBuf, io::Error),
    /// A target override contains characters outside the safe set.
    UnsafeTarget,
    /// The generations directory could not be created or protected.
    CannotCreateGenerations(io::Error),
    /// The generations path exists but is not a real directory.
    GenerationsNotDirectory,
    /// A generation directory could not be created.
    CannotCreateGeneration(io::Error),
    /// The resolved profile text is not canonical resolver output.
    NotCanonical,
    /// The manifest could not be written or published.
    CannotWriteManifest(io::Error),
    /// The generation or its manifest is missing or the wrong type.
    ManifestUnavailable,
    /// The manifest could not be read.
    CannotReadManifest(io::Error),
    /// The manifest names a different generation than its directory.
    ManifestBindingInvalid,
    /// A generation path is not an exact child of the generations directory.
    OutsideRoot,
    /// A removal named a generation whose manifest changed.
    ChangedGeneration,
    /// A removal named a generation a pointer still publishes.
    StillPublished(PointerKind),
    /// The root or generations directory changed during a removal.
    NamespaceChanged,
    /// The generation tree could not be removed.
    CannotRemoveGeneration(io::Error),
    /// The manifest digest differed before a control update.
    ManifestChangedBeforeControl,
    /// The manifest changed while a control update was prepared.
    ManifestChangedDuringControl,
    /// The existing control path is not a regular file.
    ControlUnsafeType,
    /// A controller start identity is empty or contains a separator.
    InvalidStartIdentity,
    /// The control record could not be written or published.
    CannotWriteControl(io::Error),
    /// The control record is missing or the wrong type.
    ControlUnavailable,
    /// A control line is not a key and a value.
    ControlInvalidRecord,
    /// The control keys are not the expected ones in order.
    ControlSchemaInvalid,
    /// The control record names another generation, manifest, or version.
    ControlBindingInvalid,
    /// A control field holds a value outside its set.
    ControlInvalidValue,
    /// Every read raced a replacement of the control record.
    ControlUnstable,
    /// The pointer is missing or the wrong type.
    PointerUnavailable(PointerKind),
    /// A pointer line is not a key and a value.
    PointerInvalidRecord(PointerKind),
    /// The pointer keys are not the expected ones in order.
    PointerSchemaInvalid(PointerKind),
    /// The pointer was replaced while it was read.
    PointerChangedWhileRead(PointerKind),
    /// The pointer's version, nonce, or digest is malformed.
    PointerBindingInvalid(PointerKind),
    /// The pointer's digest is not its generation's manifest digest.
    PointerDigestMismatch(PointerKind),
    /// The manifest digest differed before a pointer publication.
    ManifestChangedBeforePointer,
    /// The generation changed while a pointer publication was prepared; the
    /// source, when present, says how.
    ChangedDuringPointerPublish(Option<Box<RuntimeError>>),
    /// The pointer could not be written or published.
    CannotPublishPointer(PointerKind, io::Error),
    /// A removal named a pointer that publishes something else.
    RefusingChangedPointer(PointerKind),
    /// The pointer changed between the two reads before removal.
    PointerChangedBeforeRemoval(PointerKind),
    /// The pointer could not be unlinked.
    CannotRemovePointer(PointerKind, io::Error),
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Untrusted(err) => err.fmt(f),
            Self::HomeNotAbsolute => f.write_str("HOME must be an absolute path"),
            Self::CannotCreateStateParent(path, err) => {
                write!(f, "cannot create state parent: {}: {err}", path.display())
            }
            Self::StateParentNotDirectory(path) => {
                write!(
                    f,
                    "state parent is not a regular directory: {}",
                    path.display()
                )
            }
            Self::CannotResolveStateParent(path) => {
                write!(f, "cannot resolve state parent: {}", path.display())
            }
            Self::StateRootNotDirectory(path) => {
                write!(
                    f,
                    "state root is not a regular directory: {}",
                    path.display()
                )
            }
            Self::CannotCreateStateRoot(path, err) => {
                write!(f, "cannot create state root: {}: {err}", path.display())
            }
            Self::CannotProtectStateRoot(path, err) => {
                write!(f, "cannot protect state root: {}: {err}", path.display())
            }
            Self::RootUnavailable => f.write_str("runtime root is unavailable"),
            Self::CannotInspect(path, err) => write!(f, "cannot inspect {}: {err}", path.display()),
            Self::UnsafeTarget => f.write_str("target override is unsafe"),
            Self::CannotCreateGenerations(err) => {
                write!(f, "cannot create generations directory: {err}")
            }
            Self::GenerationsNotDirectory => {
                f.write_str("generations directory is not a regular directory")
            }
            Self::CannotCreateGeneration(err) => write!(f, "cannot create generation: {err}"),
            Self::NotCanonical => f.write_str("resolved profile is not canonical"),
            Self::CannotWriteManifest(err) => write!(f, "cannot write generation manifest: {err}"),
            Self::ManifestUnavailable => f.write_str("generation manifest is unavailable"),
            Self::CannotReadManifest(err) => write!(f, "cannot read generation manifest: {err}"),
            Self::ManifestBindingInvalid => f.write_str("manifest generation binding is invalid"),
            Self::OutsideRoot => f.write_str("generation is outside the runtime root"),
            Self::ChangedGeneration => f.write_str("refusing to remove a changed generation"),
            Self::StillPublished(kind) => write!(f, "generation is still published by {kind}"),
            Self::NamespaceChanged => f.write_str("generation namespace changed before removal"),
            Self::CannotRemoveGeneration(err) => write!(f, "cannot remove generation: {err}"),
            Self::ManifestChangedBeforeControl => {
                f.write_str("generation manifest changed before control update")
            }
            Self::ManifestChangedDuringControl => {
                f.write_str("generation manifest changed during control update")
            }
            Self::ControlUnsafeType => f.write_str("generation control has an unsafe type"),
            Self::InvalidStartIdentity => f.write_str("invalid controller start identity"),
            Self::CannotWriteControl(err) => write!(f, "cannot write generation control: {err}"),
            Self::ControlUnavailable => f.write_str("generation control is unavailable"),
            Self::ControlInvalidRecord => f.write_str("generation control has an invalid record"),
            Self::ControlSchemaInvalid => f.write_str("generation control schema is invalid"),
            Self::ControlBindingInvalid => f.write_str("generation control binding is invalid"),
            Self::ControlInvalidValue => f.write_str("generation control has an invalid value"),
            Self::ControlUnstable => {
                f.write_str("generation control changed repeatedly while being read")
            }
            Self::PointerUnavailable(kind) => write!(f, "{kind} pointer is unavailable"),
            Self::PointerInvalidRecord(kind) => write!(f, "{kind} pointer has an invalid record"),
            Self::PointerSchemaInvalid(kind) => write!(f, "{kind} pointer schema is invalid"),
            Self::PointerChangedWhileRead(kind) => {
                write!(f, "{kind} pointer changed while being read")
            }
            Self::PointerBindingInvalid(kind) => write!(f, "{kind} pointer binding is invalid"),
            Self::PointerDigestMismatch(kind) => {
                write!(f, "{kind} pointer manifest digest does not match")
            }
            Self::ManifestChangedBeforePointer => {
                f.write_str("generation manifest changed before pointer publish")
            }
            Self::ChangedDuringPointerPublish(_) => {
                f.write_str("generation changed during pointer publish")
            }
            Self::CannotPublishPointer(kind, err) => {
                write!(f, "cannot publish {kind} pointer: {err}")
            }
            Self::RefusingChangedPointer(kind) => {
                write!(f, "refusing to remove a changed {kind} pointer")
            }
            Self::PointerChangedBeforeRemoval(kind) => {
                write!(f, "{kind} pointer changed before removal")
            }
            Self::CannotRemovePointer(kind, err) => {
                write!(f, "cannot remove {kind} pointer: {err}")
            }
        }
    }
}

impl Error for RuntimeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Untrusted(err) => Some(err),
            Self::ChangedDuringPointerPublish(cause) => {
                cause.as_deref().map(|err| err as &(dyn Error + 'static))
            }
            Self::CannotCreateStateParent(_, err)
            | Self::CannotCreateStateRoot(_, err)
            | Self::CannotProtectStateRoot(_, err)
            | Self::CannotInspect(_, err)
            | Self::CannotCreateGenerations(err)
            | Self::CannotCreateGeneration(err)
            | Self::CannotWriteManifest(err)
            | Self::CannotReadManifest(err)
            | Self::CannotRemoveGeneration(err)
            | Self::CannotWriteControl(err)
            | Self::CannotPublishPointer(_, err)
            | Self::CannotRemovePointer(_, err) => Some(err),
            _ => None,
        }
    }
}

impl From<TrustError> for RuntimeError {
    fn from(err: TrustError) -> Self {
        Self::Untrusted(err)
    }
}

/// Whether anything, even a dangling symlink, is at `path` (`-e || -L`).
fn exists(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Whether `path` is a regular file and not a symlink (`-f && ! -L`).
fn is_regular_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// Read a whole regular file without following a final symlink.
fn read_regular(path: &Path) -> Result<Vec<u8>, OpenError> {
    let mut bytes = Vec::new();
    fileio::open_regular(path)?
        .read_to_end(&mut bytes)
        .map_err(OpenError::Io)?;
    Ok(bytes)
}

/// The temporary-name prefix for publishing `name` in `dir`: `.NAME.`, to
/// which the staging file appends eight random characters (Bash's
/// `.NAME.XXXXXXXX`).
fn staging_prefix(dir: &Path, name: &str) -> PathBuf {
    dir.join(format!(".{name}."))
}

/// Write `contents` to a fresh private temporary named from `prefix` and
/// seal it, ready to be renamed into place once the caller's last checks
/// pass. Dropping the result removes it.
fn stage(prefix: &Path, contents: &[u8]) -> io::Result<SealedTempFile> {
    let mut tmp = TempFile::create(prefix)?;
    tmp.file().write_all(contents)?;
    Ok(tmp.seal(PRIVATE_FILE_MODE)?)
}

#[cfg(test)]
mod test_fixture;
