//! Restarting a leg whose session ended for good.
//!
//! An ET client reconnects after a network change, but not after its server
//! restarted: the new server no longer knows the session, and the client
//! exits. ettun then starts a new session itself, and the runner does the same
//! for the `et` driver. Nobody may be there to answer a prompt, so a restart
//! runs its transport unattended, and this module owns what both agree on:
//! the marker that says so, the record that status shows, and the point where
//! refusals mean that the leg needs a person.

use crate::fileio;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

/// Set to `1` in the environment of every transport that nobody watches. The
/// name belongs to ettun, which sets it for its own restarts.
pub const UNATTENDED_ENV: &str = "ETTUN_UNATTENDED";

/// A leg runtime's restart record: `restarting<TAB>N` while restart N waits or
/// connects, and absent otherwise. The format belongs to ettun.
pub const RECORD: &str = "session-restarts";

/// Written when the leg's SSH login succeeded. Its age tells a session that
/// worked from one that only waited, for a password or for a dead host.
const CONNECTED: &str = "session-connected";

/// How many unattended launches in a row were refused.
const REFUSALS: &str = "session-refusals";

/// A refusal can pass: a server that is still booting can refuse every login,
/// and a failed name lookup can look like a changed configuration. This many
/// take more than seven minutes at the restart cadence, and then more attempts
/// only add failed logins to the server's log.
const MAX_REFUSALS: u32 = 20;

/// Whether this transport was started with nobody there to answer a prompt.
pub fn unattended() -> bool {
    std::env::var_os(UNATTENDED_ENV).is_some_and(|value| value == "1")
}

/// Mark `command` as attended or not, whatever this process inherited.
pub fn mark(command: &mut Command, unattended: bool) {
    if unattended {
        command.env(UNATTENDED_ENV, "1");
    } else {
        command.env_remove(UNATTENDED_ENV);
    }
}

/// Record restart `count` for status to show. Best effort: a restart is worth
/// more than its record.
pub fn publish(runtime: &Path, count: u32) {
    let _ = fileio::publish_private(
        &runtime.join(RECORD),
        format!("restarting\t{count}\n").as_bytes(),
    );
}

/// Remove the restart record: the leg is connected, or has ended.
pub fn clear(runtime: &Path) {
    let _ = fs::remove_file(runtime.join(RECORD));
}

/// The restart in progress in the leg runtime `runtime`, if there is one.
pub fn in_progress(runtime: &Path) -> Option<u32> {
    let bytes = crate::runtime::read_regular(&runtime.join(RECORD)).ok()?;
    let text = std::str::from_utf8(&bytes).ok()?.strip_suffix('\n')?;
    text.strip_prefix("restarting\t")?.parse().ok()
}

/// Forget the last login before a new launch.
pub fn launching(runtime: &Path) {
    let _ = fs::remove_file(runtime.join(CONNECTED));
}

/// The leg's login succeeded.
pub fn connected(runtime: &Path) {
    let _ = fileio::publish_private(&runtime.join(CONNECTED), b"");
    let _ = fs::remove_file(runtime.join(REFUSALS));
}

/// Whether this launch's login has succeeded.
pub fn is_connected(runtime: &Path) -> bool {
    runtime.join(CONNECTED).exists()
}

/// How long ago this launch's login succeeded, or zero if it has not.
pub fn worked_for(runtime: &Path) -> Duration {
    fs::symlink_metadata(runtime.join(CONNECTED))
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .unwrap_or_default()
}

/// Count one more unattended launch that a gate or the server refused. Only a
/// successful login starts the count again: a server that bans an address for
/// a while after some refusals then looks like a network failure.
pub fn refuse(runtime: &Path) {
    let count = refusals(runtime).saturating_add(1);
    let _ = fileio::publish_private(&runtime.join(REFUSALS), format!("{count}\n").as_bytes());
}

/// Whether so many unattended launches in a row were refused that only a
/// person can fix it.
pub fn gave_up(runtime: &Path) -> bool {
    refusals(runtime) >= MAX_REFUSALS
}

fn refusals(runtime: &Path) -> u32 {
    crate::runtime::read_regular(&runtime.join(REFUSALS))
        .ok()
        .and_then(|bytes| std::str::from_utf8(&bytes).ok()?.trim_end().parse().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
