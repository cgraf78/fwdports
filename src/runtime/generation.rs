//! Generations: one private directory per start, holding the immutable
//! manifest drivers authenticate and the mutable control record.

use super::records::{self, fields};
use super::{PointerKind, RuntimeError, pointer};
use crate::digest::{self, Sha256};
use crate::fileio::{self, OpenError, PRIVATE_DIR_MODE};
use crate::pathtext;
use crate::trust::{self, FileIdentity, NodeRole, TrustContext};
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The directory beneath the runtime root that holds every generation.
pub const GENERATIONS_DIR: &str = "generations";
/// A generation directory's name prefix (`generation.XXXXXXXX`).
const GENERATION_NAME: &str = "generation";
/// The manifest's file name inside its generation.
pub const MANIFEST_FILE: &str = "manifest";
/// The pinned program that distinguishes native state from Bash state.
pub const NATIVE_IMAGE: &str = "fwdports-internal";
/// Present when the pinned program can replace a single leg. A program without
/// that knowledge would start a successor before it is recorded.
const REPLACES_LEGS: &str = "leg-replacement-v1";
/// The resolved profile's first line, the only schema version accepted.
const SOURCE_VERSION_LINE: &[u8] = b"version\t1";
/// The manifest's header keys, before the resolved records. The second
/// binds the manifest to its directory.
const MANIFEST_HEADER: [&[u8]; 3] = [b"version", b"generation", b"target"];
/// The manifest's recorded target when the start named none. Explicit, so
/// omission is distinguishable from a truncated record.
const NO_TARGET: &str = "none";

/// Whether the generation has the native runtime's private image. This
/// distinguishes formats, not ownership: normal operations still need
/// authenticated pointer, manifest, and process evidence.
pub fn is_native(generation: &Path) -> bool {
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    fs::symlink_metadata(generation.join(NATIVE_IMAGE))
        .is_ok_and(|m| m.is_file() && m.uid() == uid && m.mode() & 0o7777 == PRIVATE_DIR_MODE)
}

/// Record that this generation's pinned program, a copy of the running one, can
/// replace single legs.
pub fn mark_replaces_legs(generation: &Path) -> io::Result<()> {
    fileio::publish_private(&generation.join(REPLACES_LEGS), b"").map_err(io::Error::other)
}

/// Whether single legs of the generation can be replaced.
pub fn replaces_legs(generation: &Path) -> bool {
    fs::symlink_metadata(generation.join(REPLACES_LEGS)).is_ok_and(|m| m.is_file())
}

/// Create a generation beneath `root` whose manifest records the resolved
/// profile `canonical` (resolver output, see
/// [`ResolvedProfile::to_canonical`]) and the optional target override.
/// Returns the generation's path.
///
/// The directory gets its final random name before any consumer can see it:
/// driver preparation may persist absolute paths beneath it, and renaming a
/// populated directory would invalidate them. On failure nothing is left.
///
/// Bash read the resolved profile back from a temporary file and checked
/// that file's ownership; taking the text directly leaves no file to check.
///
/// [`ResolvedProfile::to_canonical`]: crate::config::ResolvedProfile::to_canonical
pub fn create(
    root: &Path,
    canonical: &str,
    target: Option<&str>,
    ctx: &TrustContext,
) -> Result<PathBuf, RuntimeError> {
    super::root::validate(root, ctx)?;
    let target = target.filter(|t| !t.is_empty());
    if target.is_some_and(|t| !is_safe_target(t)) {
        return Err(RuntimeError::UnsafeTarget);
    }
    let records = canonical_records(canonical.as_bytes()).ok_or(RuntimeError::NotCanonical)?;

    let generations = root.join(GENERATIONS_DIR);
    ensure_generations_dir(&generations)?;
    let mut prefix = generations.join(GENERATION_NAME).into_os_string();
    prefix.push(".");
    let generation = Unpublished(Some(
        fileio::create_private_dir(Path::new(&prefix))
            .map_err(RuntimeError::CannotCreateGeneration)?,
    ));
    let nonce = nonce(generation.path()).expect("created with the nonce shape");

    let mut manifest = records::render(
        &MANIFEST_HEADER,
        &[
            records::VERSION,
            nonce.as_bytes(),
            target.unwrap_or(NO_TARGET).as_bytes(),
        ],
    );
    manifest.extend_from_slice(&records);
    let staged = super::stage(
        &super::staging_prefix(generation.path(), MANIFEST_FILE),
        &manifest,
    )
    .map_err(RuntimeError::CannotWriteManifest)?;
    staged
        .persist(&generation.path().join(MANIFEST_FILE))
        .map_err(RuntimeError::CannotWriteManifest)?;
    Ok(generation.keep())
}

/// The manifest's digest and the identity from the `lstat` that
/// authenticated it, after checking the manifest names its own directory.
///
/// Callers that bracket an update with digest and identity checks compare
/// this identity with a later one.
pub fn manifest_record(
    generation: &Path,
    ctx: &TrustContext,
) -> Result<(Sha256, FileIdentity), RuntimeError> {
    let manifest = generation.join(MANIFEST_FILE);
    let nonce = nonce(generation)
        .filter(|_| trust::is_real_dir(generation) && super::is_regular_file(&manifest));
    let nonce = nonce.ok_or(RuntimeError::ManifestUnavailable)?;
    trust::validate_node(generation, NodeRole::Generation, ctx)?;
    let identity = trust::validate_node_identity(&manifest, NodeRole::Manifest, ctx)?;
    // One read serves both the binding check and the digest, so they
    // describe the same bytes.
    let bytes = super::read_regular(&manifest).map_err(|err| match err {
        OpenError::NotRegular => RuntimeError::ManifestUnavailable,
        OpenError::Io(err) => RuntimeError::CannotReadManifest(err),
    })?;
    // Line 2 is the binding, read as Bash's `_fwdports_line_value` did: the
    // whole rest of the line after the key and one tab.
    let bound = records::lines(&bytes)
        .nth(1)
        .and_then(|line| line.strip_prefix(MANIFEST_HEADER[1]))
        .and_then(|rest| rest.strip_prefix(b"\t"));
    if bound != Some(nonce.as_bytes()) {
        return Err(RuntimeError::ManifestBindingInvalid);
    }
    Ok((digest::sha256(&bytes), identity))
}

/// The nonce of `generation`, its final component, when that has the
/// `generation.XXXXXXXX` shape.
pub(crate) fn nonce(generation: &Path) -> Option<&str> {
    let name = pathtext::basename(pathtext::bytes(generation));
    if !records::is_nonce(name, GENERATION_NAME.as_bytes()) {
        return None;
    }
    // The shape is ASCII, so this cannot fail.
    std::str::from_utf8(name).ok()
}

/// `ROOT/generations/NONCE`, joined textually so it compares with the
/// paths Bash built the same way.
pub(crate) fn path_of(root: &Path, nonce: &str) -> PathBuf {
    let generations = pathtext::join(pathtext::bytes(root), GENERATIONS_DIR.as_bytes());
    pathtext::path(&pathtext::join(&generations, nonce.as_bytes()))
}

/// [`manifest_record`]'s digest alone.
pub fn manifest_digest(generation: &Path, ctx: &TrustContext) -> Result<Sha256, RuntimeError> {
    manifest_record(generation, ctx).map(|(digest, _)| digest)
}

/// Check that `generation` is exactly `ROOT/generations/NONCE`, textually,
/// and that both directories are real and trusted.
///
/// The comparison is textual, as in Bash, so `..`, doubled slashes, and
/// other spellings of the same directory are refused rather than resolved.
pub(crate) fn validate_under_root(
    root: &Path,
    generation: &Path,
    ctx: &TrustContext,
) -> Result<(), RuntimeError> {
    let generations = root.join(GENERATIONS_DIR);
    let exact = nonce(generation)
        .is_some_and(|nonce| pathtext::bytes(generation) == pathtext::bytes(&path_of(root, nonce)));
    if !exact || !trust::is_real_dir(&generations) || !trust::is_real_dir(generation) {
        return Err(RuntimeError::OutsideRoot);
    }
    trust::validate_node(&generations, NodeRole::Generations, ctx)?;
    trust::validate_node(generation, NodeRole::Generation, ctx)?;
    Ok(())
}

/// Remove `generation`, which must still have manifest `digest` and must not
/// be published by either pointer.
///
/// The recursive removal is confined to an exact, authenticated random child
/// of the generations directory, rechecked immediately before; it unlinks
/// symlinks inside the tree rather than following them.
pub fn remove(
    root: &Path,
    generation: &Path,
    digest: Sha256,
    ctx: &TrustContext,
) -> Result<(), RuntimeError> {
    validate_under_root(root, generation, ctx)?;
    if manifest_digest(generation, ctx)? != digest {
        return Err(RuntimeError::ChangedGeneration);
    }
    for kind in [PointerKind::Active, PointerKind::Pending] {
        if super::exists(&root.join(kind.as_str()))
            && pointer::read(root, kind, ctx)?.names(generation, digest)
        {
            return Err(RuntimeError::StillPublished(kind));
        }
    }
    let generations = root.join(GENERATIONS_DIR);
    let namespace =
        || -> Result<_, RuntimeError> { Ok((identity(root)?, identity(&generations)?)) };
    let before = namespace()?;
    validate_under_root(root, generation, ctx)?;
    if namespace()? != before {
        return Err(RuntimeError::NamespaceChanged);
    }
    // `remove_dir_all` does not follow symlinks inside the tree, including
    // one swapped in for a subdirectory during the walk.
    fs::remove_dir_all(generation).map_err(RuntimeError::CannotRemoveGeneration)?;
    if super::exists(generation) {
        return Err(RuntimeError::CannotRemoveGeneration(io::Error::other(
            "generation still exists after removal",
        )));
    }
    Ok(())
}

fn identity(path: &Path) -> Result<FileIdentity, RuntimeError> {
    FileIdentity::lstat(path).map_err(|err| RuntimeError::CannotInspect(path.to_owned(), err))
}

/// Create the generations directory if missing and set it to 0700.
///
/// Bash's `mkdir -p` and `chmod` passed through a symlink here; the
/// generation it then created was refused by every later check, which
/// requires a real directory, so this refuses it up front.
fn ensure_generations_dir(path: &Path) -> Result<(), RuntimeError> {
    if !super::exists(path) {
        match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(path) {
            Ok(()) => {}
            // A concurrent start created it; the checks below judge it.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(RuntimeError::CannotCreateGenerations(err)),
        }
    }
    if !trust::is_real_dir(path) {
        return Err(RuntimeError::GenerationsNotDirectory);
    }
    fs::set_permissions(path, Permissions::from_mode(PRIVATE_DIR_MODE))
        .map_err(RuntimeError::CannotCreateGenerations)
}

/// Whether a target override is `^[][A-Za-z0-9._:@%+,=-]+$` and does not
/// start with `-`, so it can never be read as an option.
pub(crate) fn is_safe_target(target: &str) -> bool {
    !target.starts_with('-')
        && !target.is_empty()
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"[]._:@%+,=-".contains(&b))
}

/// The records of resolver output, each validated and newline-terminated,
/// or `None` unless the first line is the schema version and at least one
/// valid record follows.
///
/// This is the canonical output of the resolver, not another user-facing
/// parser; revalidating its small schema keeps ambiguous bytes out of the
/// immutable driver ABI.
fn canonical_records(text: &[u8]) -> Option<Vec<u8>> {
    let mut lines = records::lines(text);
    if lines.next()? != SOURCE_VERSION_LINE {
        return None;
    }
    let mut out = Vec::with_capacity(text.len());
    for line in lines {
        if !is_source_record(line) {
            return None;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    (!out.is_empty()).then_some(out)
}

/// Whether `line` is one resolved record with exactly its kind's fields.
fn is_source_record(line: &[u8]) -> bool {
    if line.is_empty() || line.contains(&b'\r') || line.contains(&0) {
        return false;
    }
    let [kind, leg, field, value, extra] = fields::<5>(line);
    let present = |f: &[u8]| !f.is_empty();
    match kind {
        b"profile" => present(leg) && !present(field) && !present(value) && !present(extra),
        b"leg" | b"failure" => present(leg) && present(field) && !present(value) && !present(extra),
        b"set" => present(leg) && present(field) && present(value) && !present(extra),
        // A check has six fields, so the fifth slot carries the last two
        // and must itself be present.
        b"check" => present(leg) && present(field) && present(value) && present(extra),
        _ => false,
    }
}

/// A generation directory not yet handed to the caller; dropping it removes
/// the directory if it is empty, as Bash's `rmdir` did.
///
/// Declare it before the staged manifest so the manifest's own guard, which
/// removes the temporary, drops first and leaves the directory empty.
/// Anything else inside was put there by someone else and is left alone.
struct Unpublished(Option<PathBuf>);

impl Unpublished {
    fn path(&self) -> &Path {
        self.0.as_deref().expect("set until kept")
    }

    fn keep(mut self) -> PathBuf {
        self.0.take().expect("set until kept")
    }
}

impl Drop for Unpublished {
    fn drop(&mut self) {
        if let Some(path) = &self.0 {
            let _ = fs::remove_dir(path);
        }
    }
}

#[cfg(test)]
mod tests;
