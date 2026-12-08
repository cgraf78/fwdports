//! Built-in transport drivers: dependency resolution and launch
//! preparation. Nothing here runs a shell command string: every option
//! stays a separately validated argv element all the way to exec.

pub mod autossh;
pub mod ports;
pub mod ssh;

use crate::trust::TrustContext;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// The OpenSSH driver.
pub const SSH: &str = "ssh";
/// The autossh driver, which supervises OpenSSH.
pub const AUTOSSH: &str = "autossh";
/// The Eternal Terminal driver.
pub const ET: &str = "et";
/// The ettun driver.
pub const ETTUN: &str = "ettun";

/// Every built-in driver. One list keeps the reserved-name and lifecycle
/// decisions together: a built-in left out of discovery, cleanup,
/// liveness, or launch would be taken for an external executable and
/// cross the wrong trust boundary.
pub const BUILTIN: [&str; 4] = [SSH, AUTOSSH, ET, ETTUN];

/// Whether `driver` names a built-in driver.
pub fn is_builtin(driver: &str) -> bool {
    BUILTIN.contains(&driver)
}

/// Whether a dependency executable is owned by root or the effective UID.
fn trusted_owner(meta: &fs::Metadata, ctx: &TrustContext) -> bool {
    meta.uid() == 0 || meta.uid() == ctx.euid
}

/// Whether a dependency executable is writable by group or other.
fn shared_writable(meta: &fs::Metadata) -> bool {
    meta.mode() & 0o022 != 0
}

/// Whether a dependency executable's metadata is trusted. (Its ancestors
/// were checked when it was resolved.)
fn trusted_metadata(meta: &fs::Metadata, ctx: &TrustContext) -> bool {
    trusted_owner(meta, ctx) && !shared_writable(meta)
}

/// What `PATH -V` printed, stdout then stderr, when it exits zero. Tools
/// print their version on either stream (OpenSSH on stderr), and Bash
/// read both together; the order does not matter to the searches made
/// over it.
fn version_text(path: &Path) -> io::Result<String> {
    let output = run_captured(path, [OsStr::new("-V")])?;
    if !output.status.success() {
        return Err(io::Error::other("version query failed"));
    }
    let mut text = output.stdout;
    text.extend_from_slice(&output.stderr);
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// Run `path ARGS` in the C locale with no input, capturing its output.
/// A probe must never block on, or read from, the user's terminal.
fn run_captured<I, S>(path: &Path, args: I) -> io::Result<std::process::Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    Command::new(path)
        .args(args)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .output()
}

#[cfg(test)]
mod tests;
