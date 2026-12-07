//! The pending and active pointers: small records naming a generation and
//! its manifest digest, published atomically beneath the runtime root.
//!
//! A pointer confers authority to act on its generation, so every read
//! re-authenticates the whole chain: the pointer's own bytes, the
//! generation's place beneath the root, its manifest digest, and its
//! control record.

use super::generation::{self, MANIFEST_FILE};
use super::records::{self, Malformed};
use super::{PointerKind, RuntimeError, control};
use crate::digest::Sha256;
use crate::fileio::OpenError;
use crate::pathtext;
use crate::trust::{self, FileIdentity, TrustContext};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The record's keys, in their required order.
const KEYS: [&[u8]; 3] = [b"version", b"generation", b"manifest-digest"];

/// What a valid pointer publishes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    /// The generation, as `ROOT/generations/NONCE`.
    pub generation: PathBuf,
    /// Its manifest digest.
    pub digest: Sha256,
}

impl Published {
    /// Whether this publishes exactly `generation` with `digest`. The path
    /// comparison is textual, as Bash's string comparison was.
    pub fn names(&self, generation: &Path, digest: Sha256) -> bool {
        self.digest == digest && pathtext::bytes(&self.generation) == pathtext::bytes(generation)
    }
}

/// Read and fully authenticate the `kind` pointer beneath `root`.
pub fn read(root: &Path, kind: PointerKind, ctx: &TrustContext) -> Result<Published, RuntimeError> {
    super::root::validate(root, ctx)?;
    let path = root.join(kind.as_str());
    if !super::is_regular_file(&path) {
        return Err(RuntimeError::PointerUnavailable(kind));
    }
    let before = trust::validate_node_identity(&path, kind.role(), ctx)?;
    let bytes = super::read_regular(&path).map_err(|err| match err {
        // Replaced by a non-regular file since the check.
        OpenError::NotRegular => RuntimeError::PointerChangedWhileRead(kind),
        OpenError::Io(_) => RuntimeError::PointerUnavailable(kind),
    })?;
    let values = records::ordered(&bytes, &KEYS).map_err(|err| match err {
        Malformed::Record => RuntimeError::PointerInvalidRecord(kind),
        Malformed::Schema => RuntimeError::PointerSchemaInvalid(kind),
    })?;
    if FileIdentity::lstat(&path).ok() != Some(before) {
        return Err(RuntimeError::PointerChangedWhileRead(kind));
    }
    let binding = match values.as_slice() {
        [version, nonce, digest] if *version == records::VERSION => std::str::from_utf8(nonce)
            .ok()
            .zip(std::str::from_utf8(digest).ok().and_then(Sha256::from_hex)),
        _ => None,
    };
    // A nonce is its own final component only when it has no slash, so this
    // also refuses `generation.x/../y`.
    let Some((nonce, digest)) =
        binding.filter(|(nonce, _)| generation::nonce(Path::new(nonce)) == Some(*nonce))
    else {
        return Err(RuntimeError::PointerBindingInvalid(kind));
    };
    let generation = generation::path_of(root, nonce);
    generation::validate_under_root(root, &generation, ctx)?;
    if generation::manifest_digest(&generation, ctx)? != digest {
        return Err(RuntimeError::PointerDigestMismatch(kind));
    }
    control::read(&generation, digest, ctx)?;
    Ok(Published { generation, digest })
}

/// Atomically point `kind` at `generation`, whose manifest digest must be
/// `expected` and whose control record must be readable.
///
/// An existing pointer is replaced only when it is itself valid: silently
/// overwriting a malformed one would turn corruption into authority over a
/// different generation.
pub fn publish(
    root: &Path,
    kind: PointerKind,
    generation: &Path,
    expected: Sha256,
    ctx: &TrustContext,
) -> Result<(), RuntimeError> {
    publish_with(root, kind, generation, expected, ctx, || {})
}

/// [`publish`], calling `after_stage` once the record is staged and before
/// the generation is rechecked, so tests can interfere in that window.
fn publish_with(
    root: &Path,
    kind: PointerKind,
    generation: &Path,
    expected: Sha256,
    ctx: &TrustContext,
    after_stage: impl FnOnce(),
) -> Result<(), RuntimeError> {
    generation::validate_under_root(root, generation, ctx)?;
    let (digest, identity_before) = generation::manifest_record(generation, ctx)?;
    if digest != expected {
        return Err(RuntimeError::ManifestChangedBeforePointer);
    }
    control::read(generation, expected, ctx)?;
    let path = root.join(kind.as_str());
    if super::exists(&path) {
        read(root, kind, ctx)?;
    }
    let nonce = generation::nonce(generation).ok_or(RuntimeError::OutsideRoot)?;
    let hex = expected.to_hex();
    let record = records::render(&KEYS, &[records::VERSION, nonce.as_bytes(), hex.as_bytes()]);
    let staged = super::stage(&super::staging_prefix(root, kind.as_str()), &record)
        .map_err(|err| RuntimeError::CannotPublishPointer(kind, err))?;
    after_stage();

    // The closing identity is read after the closing hash, so a replacement
    // made while hashing is still caught.
    let changed = |cause: Option<RuntimeError>| {
        RuntimeError::ChangedDuringPointerPublish(cause.map(Box::new))
    };
    let digest = generation::manifest_digest(generation, ctx).map_err(|err| changed(Some(err)))?;
    let manifest = generation.join(MANIFEST_FILE);
    if digest != expected || FileIdentity::lstat(&manifest).ok() != Some(identity_before) {
        return Err(changed(None));
    }
    control::read(generation, expected, ctx).map_err(|err| changed(Some(err)))?;
    staged
        .persist(&path)
        .map_err(|err| RuntimeError::CannotPublishPointer(kind, err))
}

/// Remove the `kind` pointer, which must still publish exactly
/// `generation` and `digest`.
///
/// The full read repeats immediately before the unlink, so a stale
/// controller cannot delete a newly published pointer that happens to
/// occupy the same path.
pub fn remove(
    root: &Path,
    kind: PointerKind,
    generation: &Path,
    digest: Sha256,
    ctx: &TrustContext,
) -> Result<(), RuntimeError> {
    if !read(root, kind, ctx)?.names(generation, digest) {
        return Err(RuntimeError::RefusingChangedPointer(kind));
    }
    let path = root.join(kind.as_str());
    let before =
        FileIdentity::lstat(&path).map_err(|err| RuntimeError::CannotInspect(path.clone(), err))?;
    let again = read(root, kind, ctx)?;
    let after =
        FileIdentity::lstat(&path).map_err(|err| RuntimeError::CannotInspect(path.clone(), err))?;
    if !again.names(generation, digest) || after != before {
        return Err(RuntimeError::PointerChangedBeforeRemoval(kind));
    }
    match fs::remove_file(&path) {
        // `rm -f` treats an already-missing file as removed.
        Err(err) if err.kind() != io::ErrorKind::NotFound => {
            Err(RuntimeError::CannotRemovePointer(kind, err))
        }
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests;
