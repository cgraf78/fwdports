//! A leg's launch: the transport's options and its destination, and their
//! publication in the generation runtime, which every built-in driver
//! shares.

use crate::fileio::{self, PublishError};
use std::fs;
use std::path::Path;

/// A leg's launch: the options, then the target as a separate element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The transport's options, one argv element each.
    pub argv: Vec<String>,
    /// The destination.
    pub target: String,
}

impl Launch {
    /// Publish the argv (one element per line) at `argv_path` and the
    /// target at `target_path`. The argv goes last: callers treat its
    /// existence as the completion marker, so a failed target write never
    /// exposes a runnable partial launch, and a failed argv write removes
    /// the target again.
    pub fn publish(&self, argv_path: &Path, target_path: &Path) -> Result<(), PublishError> {
        fileio::publish_private(target_path, format!("{}\n", self.target).as_bytes())?;
        let mut argv = self.argv.join("\n");
        argv.push('\n');
        fileio::publish_private(argv_path, argv.as_bytes()).inspect_err(|_| {
            let _ = fs::remove_file(target_path);
        })
    }
}

#[cfg(test)]
mod tests;
