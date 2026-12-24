//! Replacing the process of one leg while its generation keeps running.
//!
//! A generation's control record authorizes stopping all of its panes or none.
//! To replace one leg, `start` first writes a record in that leg's runtime which
//! names the process to be replaced: its PID and its start. Only that process
//! may then be stopped, never its successor, even if the record is left over
//! from an interrupted replacement.
//!
//! The successor runs in the same pane. It has a new PID, so for a moment the
//! pane's evidence describes a process that is gone. A successor therefore
//! starts its transport only once the evidence names it, and otherwise ends by
//! itself: whatever interrupts a replacement leaves a leg that is down with
//! evidence of a dead process, which the next `start` can replace.

use super::evidence::{self, Binding, Evidence};
use crate::digest::Sha256;
use crate::fileio;
use crate::process::{self, StartIdentity};
use crate::runtime::{self, generation, records};
use crate::trust::TrustContext;
use std::fs;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

/// The record in a leg's runtime.
pub const FILE: &str = "replacing";

const KEYS: [&[u8]; 5] = [
    b"version",
    b"generation",
    b"manifest-digest",
    b"leader-pid",
    b"leader-start",
];

/// How long a successor waits for its evidence. Whoever finds an unfinished
/// replacement waits [`SETTLED`], until no such process can be left.
const ADMISSION: Duration = Duration::from_secs(10);

/// After this long, the successor of an interrupted replacement is gone.
pub const SETTLED: Duration = Duration::from_secs(12);

/// Whether the recorded process of this leg is being replaced, or its
/// replacement was interrupted. A record left behind after the successor was
/// recorded names a process that the evidence no longer describes.
pub fn in_progress(binding: &Binding, ctx: &TrustContext) -> bool {
    committed(binding.path.parent().unwrap_or(Path::new("")))
        && evidence::read(binding, ctx).is_ok_and(|evidence| names(binding, &evidence))
}

fn committed(runtime: &Path) -> bool {
    fs::symlink_metadata(runtime.join(FILE)).is_ok()
}

/// Commit to replace the process that `evidence` describes.
pub fn publish(binding: &Binding, evidence: &Evidence) -> io::Result<()> {
    let runtime = binding.path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let record = render(
        binding.generation,
        binding.digest,
        evidence.leader.get(),
        &evidence.start,
    )?;
    fileio::publish_private(&runtime.join(FILE), &record).map_err(io::Error::other)
}

/// Whether the leg's record names exactly the process that `evidence` describes.
pub(super) fn names(binding: &Binding, evidence: &Evidence) -> bool {
    let recorded = binding
        .path
        .parent()
        .and_then(|runtime| runtime::read_regular(&runtime.join(FILE)).ok());
    let expected = render(
        binding.generation,
        binding.digest,
        evidence.leader.get(),
        &evidence.start,
    );
    recorded.is_some_and(|recorded| expected.is_ok_and(|expected| recorded == expected))
}

/// The replacement is complete.
pub fn clear(runtime: &Path) -> io::Result<()> {
    match fs::remove_file(runtime.join(FILE)) {
        Err(err) if err.kind() != io::ErrorKind::NotFound => Err(err),
        _ => Ok(()),
    }
}

fn render(
    generation: &Path,
    digest: Sha256,
    pid: u32,
    start: &StartIdentity,
) -> io::Result<Vec<u8>> {
    let nonce = generation::nonce(generation).ok_or(io::ErrorKind::InvalidInput)?;
    Ok(records::render(
        &KEYS,
        &[
            records::VERSION,
            nonce.as_bytes(),
            digest.to_hex().as_bytes(),
            pid.to_string().as_bytes(),
            start.as_str().as_bytes(),
        ],
    ))
}

/// Whether this process may start the transport of the leg with this runtime. A
/// first start need not wait: it launches nothing before every leg is recorded
/// or removed. A successor waits until the pane evidence names it.
pub fn admitted(runtime: &Path) -> bool {
    let own = std::process::id();
    let start = process::start_identity(own);
    start.is_some_and(|start| admitted_as(runtime, own, &start, ADMISSION))
}

fn admitted_as(runtime: &Path, pid: u32, start: &StartIdentity, wait: Duration) -> bool {
    let evidence = runtime.join(evidence::LEG_FILE);
    let deadline = Instant::now() + wait;
    while committed(runtime) {
        if evidence::leader_of(&evidence).is_some_and(|leader| leader == (pid, start.clone())) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    true
}

#[cfg(test)]
mod tests;
