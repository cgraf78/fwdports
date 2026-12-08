//! Trusted snapshots.
//!
//! A generation copies every input it depends on (configuration, drivers,
//! manifests) into its own private directory, so later edits to the source
//! cannot change what a running generation launches. A copy is accepted only
//! when the source is trusted before and after the copy and its identity did
//! not change in between (`fwdports_snapshot_trusted_file` in
//! `lib/fwdports/runtime.sh`).

use crate::digest::{self, Sha256};
use crate::fileio::{self, OpenError, SealError, TempFile};
use crate::pathtext;
use crate::trust::{self, FileIdentity, NodeRole, PathKind, TrustContext, TrustError};
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Mode of an executable snapshot: the owner may read and run it.
const PRIVATE_EXECUTABLE_MODE: u32 = 0o700;

/// What a snapshot holds, which fixes the source's required type and the
/// copy's mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotKind {
    /// An executable; the copy is mode 0700.
    Executable,
    /// A data file; the copy is mode 0600.
    File,
}

impl SnapshotKind {
    fn path_kind(self) -> PathKind {
        match self {
            Self::Executable => PathKind::Executable,
            Self::File => PathKind::File,
        }
    }

    /// The copy's mode, applied explicitly rather than trusting the
    /// creation mode or the source's.
    fn mode(self) -> u32 {
        match self {
            Self::Executable => PRIVATE_EXECUTABLE_MODE,
            Self::File => fileio::PRIVATE_FILE_MODE,
        }
    }
}

/// One snapshot to take.
#[derive(Clone, Copy, Debug)]
pub struct SnapshotRequest<'a> {
    /// The file to copy, validated beneath `anchor`.
    pub source: &'a Path,
    /// Where the copy is published. Its parent must be a real, trusted
    /// directory.
    pub destination: &'a Path,
    /// The trusted directory the source must lie beneath.
    pub anchor: &'a Path,
    /// Where a symlinked source may point (default: `anchor`).
    pub allowed_root: Option<&'a Path>,
    /// What the snapshot holds.
    pub kind: SnapshotKind,
}

/// Why a snapshot was refused. No snapshot is published and no temporary
/// file is left behind. `Display` omits the `fwdports: ` prefix.
#[derive(Debug)]
pub enum SnapshotError {
    /// The source failed trusted-path validation.
    Source(TrustError),
    /// The source could not be identified before the copy.
    CannotIdentifySource(io::Error),
    /// The destination's parent is missing, a symlink, or not a directory.
    ParentUnavailable,
    /// The destination's parent is not trusted.
    Parent(TrustError),
    /// The destination already exists.
    DestinationExists,
    /// The temporary copy could not be created.
    CannotCreate(PathBuf, io::Error),
    /// The source could not be read or the copy written and synced.
    CannotCopy(io::Error),
    /// The copy's mode could not be set.
    CannotProtect(PathBuf, io::Error),
    /// The source was replaced or modified while being copied.
    Changed,
    /// The copy could not be renamed into place.
    CannotPublish(PathBuf, io::Error),
}

impl fmt::Display for SnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Source(err) | Self::Parent(err) => err.fmt(f),
            // Bash's wording, which named no cause; `source()` carries it.
            Self::CannotIdentifySource(_) => f.write_str("cannot identify source before copy"),
            Self::ParentUnavailable => f.write_str("snapshot parent is unavailable"),
            Self::DestinationExists => f.write_str("snapshot destination already exists"),
            Self::CannotCreate(parent, err) => {
                write!(f, "cannot create snapshot in {}: {err}", parent.display())
            }
            Self::CannotCopy(_) => f.write_str("cannot copy trusted source"),
            Self::CannotProtect(dest, err) => {
                write!(f, "cannot protect snapshot: {}: {err}", dest.display())
            }
            Self::Changed => f.write_str("trusted source changed while being copied"),
            Self::CannotPublish(dest, err) => {
                write!(f, "cannot publish snapshot: {}: {err}", dest.display())
            }
        }
    }
}

impl std::error::Error for SnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Source(err) | Self::Parent(err) => Some(err),
            Self::CannotIdentifySource(err)
            | Self::CannotCreate(_, err)
            | Self::CannotCopy(err)
            | Self::CannotProtect(_, err)
            | Self::CannotPublish(_, err) => Some(err),
            Self::ParentUnavailable | Self::DestinationExists | Self::Changed => None,
        }
    }
}

/// Take the snapshot `request` describes and return the digest of the
/// bytes copied.
///
/// The copy is built in a private temporary file beside the destination and
/// renamed into place, so the destination is either untouched or the
/// complete copy.
pub fn snapshot_trusted_file(
    request: &SnapshotRequest<'_>,
    ctx: &TrustContext,
) -> Result<Sha256, SnapshotError> {
    snapshot_with(request, ctx, || {})
}

/// [`snapshot_trusted_file`] with a hook that runs after the copy and
/// before the source is checked again, which tests use to replace it.
fn snapshot_with(
    request: &SnapshotRequest<'_>,
    ctx: &TrustContext,
    after_copy: impl FnOnce(),
) -> Result<Sha256, SnapshotError> {
    let validate = || {
        trust::validate_trusted_path(
            request.source,
            request.kind.path_kind(),
            request.anchor,
            request.allowed_root,
            ctx,
        )
        .map_err(SnapshotError::Source)
    };
    let canonical_before = validate()?;
    let identity_before =
        FileIdentity::lstat(&canonical_before).map_err(SnapshotError::CannotIdentifySource)?;

    let destination = request.destination;
    let parent_bytes = pathtext::dirname(pathtext::bytes(destination));
    let parent = pathtext::path(parent_bytes);
    if parent_bytes == pathtext::bytes(destination) || !trust::is_real_dir(&parent) {
        return Err(SnapshotError::ParentUnavailable);
    }
    trust::validate_node(&parent, NodeRole::SnapshotParent, ctx).map_err(SnapshotError::Parent)?;

    let mut tmp = TempFile::create(&parent.join(".fwdports.snapshot."))
        .map_err(|err| SnapshotError::CannotCreate(parent.clone(), err))?;
    let digest = copy_from(&canonical_before, &identity_before, tmp.file())?;
    let tmp = tmp.seal(request.kind.mode()).map_err(|err| match err {
        // A deferred write error: the copy itself failed.
        SealError::Sync(err) => SnapshotError::CannotCopy(err),
        SealError::Protect(err) => SnapshotError::CannotProtect(destination.to_owned(), err),
    })?;

    after_copy();
    let canonical_after = validate()?;
    let identity_after =
        FileIdentity::lstat(&canonical_after).map_err(|_| SnapshotError::Changed)?;
    if canonical_after != canonical_before || identity_after != identity_before {
        return Err(SnapshotError::Changed);
    }
    tmp.persist(destination)
        .map_err(|err| SnapshotError::CannotPublish(destination.to_owned(), err))?;
    Ok(digest)
}

/// Copy the executable at `source`, which resolution recorded with
/// `identity` and `digest`, to `destination` with mode 0700
/// (`fwdports_ettun_snapshot_executable` in `lib/fwdports/drivers.sh`).
///
/// The source was trusted when it was resolved, and an unchanged
/// identity (which covers owner and mode) carries that trust forward: the
/// copy is refused unless the file still has that identity before and
/// after the copy and the bytes copied hash to `digest`. The destination
/// must not exist yet, and its parent must be a real, trusted directory.
pub fn snapshot_pinned(
    source: &Path,
    identity: &FileIdentity,
    digest: &Sha256,
    destination: &Path,
    ctx: &TrustContext,
) -> Result<(), SnapshotError> {
    snapshot_pinned_with(source, identity, digest, destination, ctx, || {})
}

/// [`snapshot_pinned`] with a hook that runs after the copy and before
/// the source is checked again, which tests use to replace it.
fn snapshot_pinned_with(
    source: &Path,
    identity: &FileIdentity,
    digest: &Sha256,
    destination: &Path,
    ctx: &TrustContext,
    after_copy: impl FnOnce(),
) -> Result<(), SnapshotError> {
    let unchanged = || FileIdentity::lstat(source).is_ok_and(|now| now == *identity);
    if !unchanged() {
        return Err(SnapshotError::Changed);
    }
    let parent_bytes = pathtext::dirname(pathtext::bytes(destination));
    let parent = pathtext::path(parent_bytes);
    if parent_bytes == pathtext::bytes(destination) || !trust::is_real_dir(&parent) {
        return Err(SnapshotError::ParentUnavailable);
    }
    if fs::symlink_metadata(destination).is_ok() {
        return Err(SnapshotError::DestinationExists);
    }
    trust::validate_node(&parent, NodeRole::SnapshotParent, ctx).map_err(SnapshotError::Parent)?;

    let mut tmp = TempFile::create(&parent.join(".fwdports.snapshot."))
        .map_err(|err| SnapshotError::CannotCreate(parent.clone(), err))?;
    let copied = copy_from(source, identity, tmp.file())?;
    let kind = SnapshotKind::Executable;
    let tmp = tmp.seal(kind.mode()).map_err(|err| match err {
        SealError::Sync(err) => SnapshotError::CannotCopy(err),
        SealError::Protect(err) => SnapshotError::CannotProtect(destination.to_owned(), err),
    })?;
    after_copy();
    if copied != *digest || !unchanged() {
        return Err(SnapshotError::Changed);
    }
    tmp.persist_new(destination).map_err(|err| {
        if err.kind() == io::ErrorKind::AlreadyExists {
            SnapshotError::DestinationExists
        } else {
            SnapshotError::CannotPublish(destination.to_owned(), err)
        }
    })
}

/// Copy the regular file at `source` into `out`, returning the digest of
/// the bytes.
///
/// The open file must be the inode identified before the copy: a stronger
/// check than Bash's `cp`, which read whatever the path named at that
/// moment and relied only on the identity comparison afterwards. A source
/// that is no longer a regular file (swapped for a symlink or FIFO since
/// it was validated) has changed, as the closing comparison would say.
fn copy_from(
    source: &Path,
    identity: &FileIdentity,
    out: &mut fs::File,
) -> Result<Sha256, SnapshotError> {
    let file = fileio::open_regular(source).map_err(|err| match err {
        OpenError::NotRegular => SnapshotError::Changed,
        OpenError::Io(err) => SnapshotError::CannotCopy(err),
    })?;
    let opened = FileIdentity::from(&file.metadata().map_err(SnapshotError::CannotCopy)?);
    if !opened.same_inode(identity) {
        return Err(SnapshotError::Changed);
    }
    let mut tee = Tee {
        out,
        hasher: digest::Hasher::default(),
    };
    io::copy(&mut io::BufReader::new(file), &mut tee).map_err(SnapshotError::CannotCopy)?;
    let Tee { out, hasher } = tee;
    out.flush().map_err(SnapshotError::CannotCopy)?;
    Ok(hasher.finish())
}

/// A writer that hashes what it writes, so the copy is read only once.
struct Tee<'a> {
    out: &'a mut fs::File,
    hasher: digest::Hasher,
}

impl Write for Tee<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.out.write(buf)?;
        self.hasher.update(&buf[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.out.flush()
    }
}

#[cfg(test)]
mod tests;
