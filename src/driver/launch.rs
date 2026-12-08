//! A leg's launch: the transport's options and its destination, and their
//! publication in the generation runtime, which every built-in driver
//! shares.

use crate::fileio::{self, PublishError};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// A leg's launch: the options, then the target as a separate element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch<T = String> {
    /// The transport's options, one argv element each.
    pub argv: Vec<T>,
    /// The destination.
    pub target: String,
}

impl<T: AsRef<OsStr>> Launch<T> {
    /// Publish the argv (one element per line) at `argv_path` and the
    /// target at `target_path`. The argv goes last: callers treat its
    /// existence as the completion marker, so a failed target write never
    /// exposes a runnable partial launch, and a failed argv write removes
    /// the target again.
    pub fn publish(&self, argv_path: &Path, target_path: &Path) -> Result<(), PublishError> {
        fileio::publish_private(target_path, format!("{}\n", self.target).as_bytes())?;
        let mut argv = Vec::new();
        for element in &self.argv {
            argv.extend_from_slice(element.as_ref().as_bytes());
            argv.push(b'\n');
        }
        fileio::publish_private(argv_path, &argv).inspect_err(|_| {
            let _ = fs::remove_file(target_path);
        })
    }
}

/// Read one exec argument per line without changing valid Unix path bytes.
/// The final newline is optional, but an empty argument cannot represent
/// a prepared option and control bytes must never reach exec.
pub(crate) fn read_argv(path: &Path) -> Option<Vec<OsString>> {
    let bytes = crate::runtime::read_regular(path).ok()?;
    let body = bytes.strip_suffix(b"\n").unwrap_or(&bytes);
    body.split(|&b| b == b'\n')
        .map(|line| {
            (!line.is_empty() && !line.iter().any(|b| b"\t\r\0".contains(b)))
                .then(|| OsStr::from_bytes(line).to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests;
