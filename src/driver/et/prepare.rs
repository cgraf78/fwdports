//! Preparing an `et` leg's generation runtime, and the dependency check a
//! forced rebuild runs before tearing anything down. This ports
//! `_fwdports_builtin_prepare_et` and the ET case of
//! `fwdports_builtin_preflight_dependencies`.

use super::argv::{self, ArgvError};
use super::bootstrap::{self, BootstrapError};
use super::{Et, ResolveError, files};
use crate::config::{Identifier, Record};
use crate::driver::keys::LOCAL_FORWARD;
use crate::driver::listeners::{self, PortError, Tools};
use crate::driver::ssh::Unresolved;
use crate::driver::{Commands, ET, driver};
use crate::fileio::PublishError;
use crate::trust::TrustContext;
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// Why a leg could not be prepared or its dependencies resolved.
#[derive(Debug)]
pub enum PrepareError {
    /// The ET client could not be resolved.
    Et(ResolveError),
    /// The ET record could not be written.
    Source(PublishError),
    /// The leg's launch could not be built.
    Argv(ArgvError),
    /// A launch file could not be written.
    Launch(PublishError),
    /// The local forward's port is taken or cannot be checked.
    Port(PortError),
    /// The SSH bootstrap could not be prepared.
    Bootstrap(BootstrapError),
    /// OpenSSH could not be resolved, in the dependency check.
    Ssh(Unresolved),
    /// The shim or temporary directory could not be created.
    Runtime(io::Error),
    /// The runtime directory cannot lead ET's `PATH`.
    RuntimePath,
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Et(err) => err.fmt(f),
            Self::Source(err) => write!(f, "cannot write ET record: {err}"),
            Self::Argv(err) => err.fmt(f),
            Self::Launch(err) => write!(f, "cannot write ET launch: {err}"),
            Self::Port(err) => err.fmt(f),
            Self::Bootstrap(err) => err.fmt(f),
            Self::Ssh(err) => err.fmt(f),
            Self::Runtime(err) => write!(f, "cannot prepare ET runtime directories: {err}"),
            Self::RuntimePath => {
                f.write_str("ET runtime path cannot lead PATH: it must be absolute without ':'")
            }
        }
    }
}

impl std::error::Error for PrepareError {}

/// Prepare `leg` in its generation runtime directory `runtime`, which
/// must exist and, resolved, be one `PATH` entry (ET finds its `ssh`
/// shim there): resolve and record ET, publish the launch (connecting to
/// `target_override` when given), check its local port, prepare the SSH
/// bootstrap, and create the shim and temporary directories.
///
/// The steps run in Bash's order, so the first failure reported is the
/// one Bash reported. Files written before a failure stay: the runtime
/// belongs to a generation that is discarded when preparation fails.
pub fn prepare(
    records: &[Record],
    leg: &Identifier,
    runtime: &Path,
    target_override: Option<&str>,
    commands: &Commands,
    ctx: &TrustContext,
    tools: &Tools,
) -> Result<(), PrepareError> {
    // Refused first, since nothing else could make the launch usable.
    let canonical = fs::canonicalize(runtime).map_err(PrepareError::Runtime)?;
    if !super::gate::path_entry(&canonical.join(files::BIN_DIR)) {
        return Err(PrepareError::RuntimePath);
    }
    resolve(commands, ctx)?
        .publish(&runtime.join(files::SOURCE))
        .map_err(PrepareError::Source)?;
    let launch = argv::build(records, leg, target_override, &runtime.join(files::LOG_DIR))
        .map_err(PrepareError::Argv)?;
    launch
        .publish(&runtime.join(files::ARGV), &runtime.join(files::TARGET))
        .map_err(PrepareError::Launch)?;
    for spec in local_forwards(records, leg) {
        listeners::preflight_spec(spec, tools).map_err(PrepareError::Port)?;
    }
    bootstrap::prepare(runtime, &launch.target, commands, ctx).map_err(PrepareError::Bootstrap)?;
    for dir in [files::BIN_DIR, files::TMP_DIR] {
        private_dir(&runtime.join(dir)).map_err(PrepareError::Runtime)?;
    }
    Ok(())
}

/// Resolve the executables `leg` depends on (ET, then OpenSSH) without
/// preparing anything.
///
/// A forced rebuild runs this before tearing the running generation down,
/// so a missing dependency leaves it running. The local port is not
/// checked here: the running generation may own the replacement's port
/// until cutover, and preparation checks it again with the identities
/// pinned.
pub fn check_dependencies(
    records: &[Record],
    leg: &Identifier,
    commands: &Commands,
    ctx: &TrustContext,
) -> Result<(), PrepareError> {
    if driver(records, leg) != Some(ET) {
        return Err(PrepareError::Argv(ArgvError::NotEt(leg.clone())));
    }
    resolve(commands, ctx)?;
    commands.openssh(ctx).map_err(PrepareError::Ssh)?;
    Ok(())
}

fn resolve(commands: &Commands, ctx: &TrustContext) -> Result<Et, PrepareError> {
    commands
        .eternal_terminal(&commands.et, ctx)
        .map_err(PrepareError::Et)
}

/// `leg`'s `local-forward` values, in order.
fn local_forwards<'a>(records: &'a [Record], leg: &'a Identifier) -> impl Iterator<Item = &'a str> {
    records.iter().filter_map(move |record| match record {
        Record::Set { leg: l, key, value } if l == leg && key.as_str() == LOCAL_FORWARD => {
            Some(value.as_str())
        }
        _ => None,
    })
}

/// Create `dir` if needed and make it private.
fn private_dir(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
}

#[cfg(test)]
mod tests;
