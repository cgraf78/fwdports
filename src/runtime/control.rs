//! A generation's control record: the controller's observed state, bound to
//! the generation and its manifest digest and replaced atomically.

use super::RuntimeError;
use super::generation::{self, MANIFEST_FILE};
use super::records::{self, Malformed};
use crate::digest::Sha256;
use crate::fileio::OpenError;
use crate::trust::{self, FileIdentity, NodeRole, TrustContext};
use std::path::Path;

/// The control record's file name inside its generation.
pub const CONTROL_FILE: &str = "control";

/// How many times a read retries after the record was replaced under it.
/// Replacement is normal convergence, not corruption; the bound keeps a
/// pathological writer from starving a reader forever.
const READ_ATTEMPTS: usize = 8;

/// The record's keys, in their required order.
const KEYS: [&[u8]; 8] = [
    b"version",
    b"generation",
    b"manifest-digest",
    b"phase",
    b"desired",
    b"controller-pid",
    b"controller-start",
    b"probe",
];

/// The written value of an absent controller PID or start identity.
const NONE: &str = "none";

macro_rules! vocabulary {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident => $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name {
            $($(#[$vmeta])* $variant),+
        }

        impl $name {
            /// The value as the record spells it.
            pub fn as_str(self) -> &'static str {
                match self {
                    $(Self::$variant => $text),+
                }
            }

            fn parse(text: &[u8]) -> Option<Self> {
                match text {
                    $(t if t == $text.as_bytes() => Some(Self::$variant),)+
                    _ => None,
                }
            }
        }
    };
}

vocabulary!(
    /// Where the generation is in its lifecycle.
    Phase {
        /// Drivers are being prepared.
        Preparing => "preparing",
        /// The controller is supervising the legs.
        Running => "running",
        /// The generation is being torn down.
        Stopping => "stopping",
    }
);

vocabulary!(
    /// What the user last asked the generation to do.
    Desired {
        /// Keep the legs running.
        Running => "running",
        /// Stop the legs.
        Stopped => "stopped",
    }
);

vocabulary!(
    /// The latest health-probe outcome.
    Probe {
        /// No probe has finished yet.
        Unknown => "unknown",
        /// The last probe passed.
        Passing => "passing",
        /// The last probe failed.
        Failing => "failing",
        /// The profile declares no probe.
        Undeclared => "none",
    }
);

/// One control record's state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    /// The lifecycle phase.
    pub phase: Phase,
    /// The requested state.
    pub desired: Desired,
    /// The controller's PID, once one runs.
    pub controller_pid: Option<u32>,
    /// The controller's process start identity, once one runs; with the
    /// PID it identifies the controller without trusting a reusable PID
    /// alone.
    pub controller_start: Option<String>,
    /// The latest probe outcome.
    pub probe: Probe,
}

impl Control {
    fn serialize(&self, nonce: &str, digest: Sha256) -> Vec<u8> {
        let pid = self
            .controller_pid
            .map_or_else(|| NONE.to_owned(), |pid| pid.to_string());
        let hex = digest.to_hex();
        records::render(
            &KEYS,
            &[
                records::VERSION,
                nonce.as_bytes(),
                hex.as_bytes(),
                self.phase.as_str().as_bytes(),
                self.desired.as_str().as_bytes(),
                pid.as_bytes(),
                self.controller_start.as_deref().unwrap_or(NONE).as_bytes(),
                self.probe.as_str().as_bytes(),
            ],
        )
    }
}

/// Atomically replace `generation`'s control record with `control`, bound
/// to the manifest digest `expected`.
///
/// The manifest's bytes and identity are checked before staging and again
/// immediately before the rename, so a stale controller cannot update a
/// reused or replaced generation. (A same-UID peer is trusted by design;
/// this closes accidental replacement races.) The closing identity is read
/// after the closing hash, so a replacement made while hashing is caught.
pub fn write(
    generation: &Path,
    expected: Sha256,
    control: &Control,
    ctx: &TrustContext,
) -> Result<(), RuntimeError> {
    write_with(generation, expected, control, ctx, || {})
}

/// [`write`], calling `after_stage` once the record is staged and before
/// the manifest is rechecked, so tests can change it in that window.
fn write_with(
    generation: &Path,
    expected: Sha256,
    control: &Control,
    ctx: &TrustContext,
    after_stage: impl FnOnce(),
) -> Result<(), RuntimeError> {
    if control
        .controller_start
        .as_deref()
        .is_some_and(|start| !is_start_identity(start))
    {
        return Err(RuntimeError::InvalidStartIdentity);
    }
    let (before, identity_before) = generation::manifest_record(generation, ctx)?;
    if before != expected {
        return Err(RuntimeError::ManifestChangedBeforeControl);
    }
    let path = generation.join(CONTROL_FILE);
    if super::exists(&path) {
        if !super::is_regular_file(&path) {
            return Err(RuntimeError::ControlUnsafeType);
        }
        trust::validate_node(&path, NodeRole::Control, ctx)?;
    }
    let nonce = generation::nonce(generation).ok_or(RuntimeError::ManifestUnavailable)?;
    let staged = super::stage(
        &super::staging_prefix(generation, CONTROL_FILE),
        &control.serialize(nonce, expected),
    )
    .map_err(RuntimeError::CannotWriteControl)?;
    after_stage();

    let after = generation::manifest_digest(generation, ctx)?;
    let manifest = generation.join(MANIFEST_FILE);
    let identity_after = FileIdentity::lstat(&manifest)
        .map_err(|err| RuntimeError::CannotInspect(manifest.clone(), err))?;
    if after != expected || identity_after != identity_before {
        return Err(RuntimeError::ManifestChangedDuringControl);
    }
    staged
        .persist(&path)
        .map_err(RuntimeError::CannotWriteControl)
}

/// Read `generation`'s control record, which must be bound to the
/// generation and the manifest digest `expected`.
///
/// A record replaced while it is read still yielded one complete old record
/// (replacement is atomic), so the read is retried until the path is
/// stable, up to a bound.
pub fn read(
    generation: &Path,
    expected: Sha256,
    ctx: &TrustContext,
) -> Result<Control, RuntimeError> {
    read_with(generation, expected, ctx, || {})
}

/// [`read`], calling `after_read` after each read of the bytes and before
/// the identity comparison, so tests can replace the record in that window.
fn read_with(
    generation: &Path,
    expected: Sha256,
    ctx: &TrustContext,
    mut after_read: impl FnMut(),
) -> Result<Control, RuntimeError> {
    let path = generation.join(CONTROL_FILE);
    for _ in 0..READ_ATTEMPTS {
        if !super::is_regular_file(&path) {
            return Err(RuntimeError::ControlUnavailable);
        }
        let before = trust::validate_node_identity(&path, NodeRole::Control, ctx)?;
        let bytes = match super::read_regular(&path) {
            Ok(bytes) => bytes,
            // Swapped for a non-regular file after the check: the path is
            // changing, so look again.
            Err(OpenError::NotRegular) => continue,
            Err(OpenError::Io(_)) => return Err(RuntimeError::ControlUnavailable),
        };
        after_read();
        let values = records::ordered(&bytes, &KEYS).map_err(|err| match err {
            Malformed::Record => RuntimeError::ControlInvalidRecord,
            Malformed::Schema => RuntimeError::ControlSchemaInvalid,
        })?;
        let after = FileIdentity::lstat(&path).map_err(|_| RuntimeError::ControlUnavailable)?;
        if after != before {
            continue;
        }
        return bind(generation, expected, values);
    }
    Err(RuntimeError::ControlUnstable)
}

/// Check the binding fields and decode the state fields.
fn bind(generation: &Path, expected: Sha256, values: Vec<&[u8]>) -> Result<Control, RuntimeError> {
    let nonce = generation::nonce(generation).map(str::as_bytes);
    let [version, bound, digest, phase, desired, pid, start, probe] =
        <[&[u8]; 8]>::try_from(values).map_err(|_| RuntimeError::ControlBindingInvalid)?;
    if version != records::VERSION || Some(bound) != nonce || digest != expected.to_hex().as_bytes()
    {
        return Err(RuntimeError::ControlBindingInvalid);
    }
    let invalid = || RuntimeError::ControlInvalidValue;
    Ok(Control {
        phase: Phase::parse(phase).ok_or_else(invalid)?,
        desired: Desired::parse(desired).ok_or_else(invalid)?,
        controller_pid: parse_pid(pid).ok_or_else(invalid)?,
        controller_start: parse_start(start).ok_or_else(invalid)?,
        probe: Probe::parse(probe).ok_or_else(invalid)?,
    })
}

/// `none`, or a decimal PID (Bash's `^[0-9]+$`, bounded to `u32`).
fn parse_pid(text: &[u8]) -> Option<Option<u32>> {
    if text == NONE.as_bytes() {
        return Some(None);
    }
    if text.is_empty() || !text.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(text).ok()?.parse().ok().map(Some)
}

/// `none`, or a UTF-8 start identity.
fn parse_start(text: &[u8]) -> Option<Option<String>> {
    if text == NONE.as_bytes() {
        return Some(None);
    }
    String::from_utf8(text.to_vec()).ok().map(Some)
}

/// Whether a start identity can be stored as one record value: present,
/// and free of the separators and NUL a line cannot carry.
fn is_start_identity(text: &str) -> bool {
    !text.is_empty() && !text.bytes().any(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0))
}

#[cfg(test)]
mod tests;
