//! Pane evidence: the record binding a pane to its leader process, written
//! once when the pane starts and read before every later decision about it.
//!
//! The record names its generation and manifest digest, so evidence copied
//! from another generation or left by an earlier start is refused. It
//! lives at `GENERATION/legs/LEG/pane` for a transport and
//! `GENERATION/controller.pane` for the controller. Its format is Bash's,
//! so either implementation reads the other's record; only the
//! informational `process-state` value differs (see [`Evidence::state`]).

use super::{PaneId, SessionId};
use crate::config::Identifier;
use crate::digest::Sha256;
use crate::fileio::OpenError;
use crate::pathtext;
use crate::process::owner::Leader;
use crate::process::{self, Id, StartIdentity};
use crate::runtime::{self, generation, records};
use crate::trust::{self, FileIdentity, NodeRole, TrustContext, TrustError};
use std::fmt;
use std::path::{Path, PathBuf};

/// The controller's evidence file, directly in its generation.
pub const CONTROLLER_FILE: &str = "controller.pane";
/// The directory holding one directory per leg.
pub const LEGS_DIR: &str = "legs";
/// A transport's evidence file, in its leg's directory.
pub const LEG_FILE: &str = "pane";

/// The record's keys, in their required order.
const KEYS: [&[u8]; 12] = [
    b"version",
    b"generation",
    b"manifest-digest",
    b"session-id",
    b"pane-id",
    b"leader-pid",
    b"leader-start",
    b"tty",
    b"sid",
    b"pgid",
    b"parent-pid",
    b"process-state",
];

/// Where a pane's evidence lives and what it must be bound to: the
/// generation, its manifest digest, and the evidence path within it.
#[derive(Clone, Copy, Debug)]
pub struct Binding<'a> {
    /// The generation directory.
    pub generation: &'a Path,
    /// The generation's manifest digest.
    pub digest: Sha256,
    /// The evidence file, one of the generation's evidence paths.
    pub path: &'a Path,
}

/// A pane and its leader process as they were when the pane was recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Evidence {
    /// The pane's session.
    pub session: SessionId,
    /// The pane.
    pub pane: PaneId,
    /// The pane's leader, which tmux started with `setsid`.
    pub leader: Id,
    /// The leader's start identity.
    pub start: StartIdentity,
    /// The pane's terminal, as tmux reported it (`/dev/...`).
    pub tty: String,
    /// The leader's session.
    pub sid: u32,
    /// The leader's process group.
    pub pgid: Id,
    /// The leader's parent, the tmux server.
    pub parent: u32,
    /// The leader's state. Informational: nothing compares it. Rust
    /// records the kernel's one-letter state where Bash recorded `ps`'s
    /// whole `STAT` column (`Ss+`, say); either reads back.
    pub state: String,
}

impl Evidence {
    /// The leader as ownership checks need it, with the terminal resolved
    /// to its device; `None` once the terminal no longer exists, which
    /// verifies nothing.
    pub fn owner(&self) -> Option<Leader> {
        // Ownership rests on tmux having made the leader its own session
        // (see [`Leader`]); evidence saying otherwise proves nothing.
        if self.sid != self.leader.get() {
            return None;
        }
        Some(Leader {
            pid: self.leader,
            start: self.start.clone(),
            tty: process::tty_device(Path::new(&self.tty))?,
            pgid: self.pgid,
        })
    }

    fn serialize(&self, nonce: &str, digest: Sha256) -> Vec<u8> {
        let texts = [
            self.session.to_string(),
            self.pane.to_string(),
            self.leader.to_string(),
            self.sid.to_string(),
            self.pgid.to_string(),
            self.parent.to_string(),
        ];
        let [session, pane, leader, sid, pgid, parent] = texts.each_ref();
        let hex = digest.to_hex();
        records::render(
            &KEYS,
            &[
                records::VERSION,
                nonce.as_bytes(),
                hex.as_bytes(),
                session.as_bytes(),
                pane.as_bytes(),
                leader.as_bytes(),
                self.start.as_str().as_bytes(),
                self.tty.as_bytes(),
                sid.as_bytes(),
                pgid.as_bytes(),
                parent.as_bytes(),
                self.state.as_bytes(),
            ],
        )
    }
}

/// Why pane evidence could not be read or written.
#[derive(Debug)]
pub enum EvidenceError {
    /// The path is not a pane evidence path of the generation, or the file
    /// is missing, the wrong type, or unreadable.
    Unavailable,
    /// The file or its directory failed the ownership and mode rules.
    Untrusted(TrustError),
    /// A line is not a key and a value, or a key is not the expected one
    /// in order. (A record that ends early fails its binding instead.)
    InvalidRecord,
    /// The record names another generation, manifest, or version, holds a
    /// malformed value, or was replaced while it was read.
    BindingInvalid,
    /// A write named a path outside its generation's evidence paths.
    PathEscapes,
    /// A write's directory is missing or not a real directory.
    ParentUnavailable,
    /// The record could not be written or published.
    CannotWrite(std::io::Error),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("pane evidence is unavailable"),
            Self::Untrusted(err) => err.fmt(f),
            Self::InvalidRecord => f.write_str("pane evidence has an invalid record"),
            Self::BindingInvalid => f.write_str("pane evidence binding is invalid"),
            Self::PathEscapes => f.write_str("pane evidence path escapes its generation"),
            Self::ParentUnavailable => f.write_str("pane evidence parent is unavailable"),
            Self::CannotWrite(err) => write!(f, "cannot write pane evidence: {err}"),
        }
    }
}

impl std::error::Error for EvidenceError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Untrusted(err) => Some(err),
            Self::CannotWrite(err) => Some(err),
            _ => None,
        }
    }
}

impl From<TrustError> for EvidenceError {
    fn from(err: TrustError) -> Self {
        Self::Untrusted(err)
    }
}

/// The controller's evidence path in `generation`.
pub fn controller_path(generation: &Path) -> PathBuf {
    generation.join(CONTROLLER_FILE)
}

/// Leg `leg`'s evidence path in `generation`.
pub fn leg_path(generation: &Path, leg: &Identifier) -> PathBuf {
    generation.join(LEGS_DIR).join(leg.as_str()).join(LEG_FILE)
}

/// Whether `path` is, textually, `generation`'s controller evidence or a
/// leg's (`legs/LEG/pane`, with `LEG` an identifier).
fn is_evidence_path(generation: &Path, path: &Path) -> bool {
    let (generation, path) = (pathtext::bytes(generation), pathtext::bytes(path));
    let Some(rest) = path
        .strip_prefix(generation)
        .and_then(|rest| rest.strip_prefix(b"/"))
    else {
        return false;
    };
    if rest == CONTROLLER_FILE.as_bytes() {
        return true;
    }
    let mut parts = rest.split(|b| *b == b'/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(legs), Some(leg), Some(file), None) => {
            legs == LEGS_DIR.as_bytes()
                && file == LEG_FILE.as_bytes()
                && std::str::from_utf8(leg).is_ok_and(|leg| Identifier::parse(leg).is_some())
        }
        _ => false,
    }
}

/// Publish `evidence` at the binding's path, bound to its generation and
/// digest, replacing any earlier record atomically.
///
/// Only the evidence-specific checks are here; the caller has observed
/// the pane and checked the manifest around that observation (see
/// [`super::pane::record`]).
pub(super) fn publish(binding: &Binding, evidence: &Evidence) -> Result<(), EvidenceError> {
    let nonce = generation::nonce(binding.generation)
        .filter(|_| is_evidence_path(binding.generation, binding.path))
        .ok_or(EvidenceError::PathEscapes)?;
    // A control character would add or split a record line.
    let unsafe_text = |text: &str| text.contains(['\t', '\n', '\r', '\0']);
    if unsafe_text(&evidence.tty) || unsafe_text(&evidence.state) {
        return Err(EvidenceError::BindingInvalid);
    }
    // Bash staged both kinds of evidence as `.pane.XXXXXXXX`.
    let staged = runtime::stage(
        &runtime::staging_prefix(parent(binding.path), LEG_FILE),
        &evidence.serialize(nonce, binding.digest),
    )
    .map_err(EvidenceError::CannotWrite)?;
    staged
        .persist(binding.path)
        .map_err(EvidenceError::CannotWrite)
}

/// Check that the binding's path is one of its generation's evidence
/// paths and that its directory is a trusted real directory, before
/// anything is observed.
pub(super) fn check_destination(
    binding: &Binding,
    ctx: &TrustContext,
) -> Result<(), EvidenceError> {
    if generation::nonce(binding.generation).is_none()
        || !is_evidence_path(binding.generation, binding.path)
    {
        return Err(EvidenceError::PathEscapes);
    }
    let parent = parent(binding.path);
    if !std::fs::symlink_metadata(parent).is_ok_and(|m| m.is_dir()) {
        return Err(EvidenceError::ParentUnavailable);
    }
    trust::validate_node(parent, NodeRole::PaneEvidenceParent, ctx)?;
    Ok(())
}

/// The leader that the evidence at `path` names, for a process that asks whether
/// it is the recorded one. It proves nothing about another process.
pub(super) fn leader_of(path: &Path) -> Option<(u32, StartIdentity)> {
    let bytes = runtime::read_regular(path).ok()?;
    let values = records::ordered(&bytes, &KEYS).ok()?;
    let text = |index: usize| std::str::from_utf8(values.get(index)?).ok();
    Some((text(5)?.parse().ok()?, StartIdentity::parse(text(6)?)?))
}

/// `path`'s directory. Evidence paths always have one.
fn parent(path: &Path) -> &Path {
    path.parent().expect("an evidence path has a directory")
}

/// Read the evidence at the binding's path, which must be one of its
/// generation's evidence paths and bound to it and its digest.
///
/// Every failure refuses: evidence that cannot be read proves nothing
/// either way, so callers treat it as ambiguous ownership, never as a
/// dead pane.
pub fn read(binding: &Binding, ctx: &TrustContext) -> Result<Evidence, EvidenceError> {
    read_with(binding, ctx, || {})
}

/// [`read`], calling `after_read` once the bytes are read and before the
/// identity comparison, so tests can replace the record in that window.
fn read_with(
    binding: &Binding,
    ctx: &TrustContext,
    after_read: impl FnOnce(),
) -> Result<Evidence, EvidenceError> {
    let Binding {
        generation,
        digest: expected,
        path,
    } = *binding;
    if !is_evidence_path(generation, path) || !runtime::is_regular_file(path) {
        return Err(EvidenceError::Unavailable);
    }
    let before = trust::validate_node_identity(path, NodeRole::PaneEvidence, ctx)?;
    let bytes = runtime::read_regular(path).map_err(|err| match err {
        OpenError::NotRegular | OpenError::Io(_) => EvidenceError::Unavailable,
    })?;
    after_read();
    let values = records::ordered(&bytes, &KEYS).map_err(|_| EvidenceError::InvalidRecord)?;
    // Unlike the control record, evidence is written once, so a
    // replacement mid-read is not convergence to retry but a binding that
    // cannot be trusted.
    let after = FileIdentity::lstat(path).map_err(|_| EvidenceError::BindingInvalid)?;
    if after != before {
        return Err(EvidenceError::BindingInvalid);
    }
    bind(generation, expected, &values).ok_or(EvidenceError::BindingInvalid)
}

/// Check the binding fields and decode the rest.
fn bind(generation: &Path, expected: Sha256, values: &[&[u8]]) -> Option<Evidence> {
    let [
        version,
        nonce,
        digest,
        session,
        pane,
        leader,
        start,
        tty,
        sid,
        pgid,
        parent,
        state,
    ] = *values
    else {
        return None;
    };
    if version != records::VERSION
        || Some(nonce) != generation::nonce(generation).map(str::as_bytes)
        || digest != expected.to_hex().as_bytes()
    {
        return None;
    }
    let text = |bytes| std::str::from_utf8(bytes).ok();
    let tty = text(tty)?;
    if !tty.starts_with("/dev/") {
        return None;
    }
    Some(Evidence {
        session: SessionId::parse(text(session)?)?,
        pane: PaneId::parse(text(pane)?)?,
        leader: Id::new(number(leader)?)?,
        start: StartIdentity::parse(text(start)?)?,
        tty: tty.to_owned(),
        sid: number(sid)?,
        pgid: Id::new(number(pgid)?)?,
        parent: number(parent)?,
        state: text(state)?.to_owned(),
    })
}

/// A canonical decimal number bounded to `u32`. Bash's `^[0-9]+$` also
/// took leading zeros, but then compared the text with tmux's and the
/// kernel's canonical spelling, so `0123` never matched a live pane;
/// refusing it keeps that from turning into a match through a parse.
fn number(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty()
        || !bytes.iter().all(u8::is_ascii_digit)
        || (bytes.len() > 1 && bytes[0] == b'0')
    {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

#[cfg(test)]
mod tests;
