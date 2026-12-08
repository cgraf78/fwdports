//! Preparing an `ssh` or `autossh` leg's generation runtime, and the
//! dependency check a forced rebuild runs before tearing anything down.
//! This ports `_fwdports_builtin_prepare_ssh` and the SSH half of
//! `fwdports_builtin_preflight_dependencies`.

use super::argv::{self, ArgvError};
use super::config::{self, ConfigError, Policy};
use super::gate;
use super::{NoStockSsh, Openssh, ResolveError};
use crate::config::{Identifier, Record};
use crate::driver::autossh;
use crate::driver::listeners::{self, PortError, Tools};
use crate::driver::{AUTOSSH, SSH};
use crate::fileio::PublishError;
use crate::trust::TrustContext;
use std::ffi::OsString;
use std::fmt;
use std::path::Path;

/// The launch's OpenSSH options, one per line, in the runtime directory.
/// Its existence marks the launch files complete.
pub const ARGV_FILE: &str = "ssh-argv";
/// The launch's destination.
pub const TARGET_FILE: &str = "ssh-target";
/// The resolved autossh record, for an `autossh` leg.
pub const AUTOSSH_FILE: &str = "autossh-source";

/// The commands a leg asks for, as the environment selects them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Commands {
    /// The requested `ssh`, or `None` for the platform's own.
    pub ssh: Option<OsString>,
    /// The requested `autossh`.
    pub autossh: OsString,
}

impl Commands {
    /// The commands this process's environment selects.
    pub fn from_env() -> Self {
        Self {
            ssh: std::env::var_os(super::COMMAND_ENV),
            autossh: autossh::command_from_env(),
        }
    }
}

/// Why a leg could not be prepared or its dependencies resolved.
#[derive(Debug)]
pub enum PrepareError {
    /// No `ssh` was named and the platform has none.
    NoSsh(NoStockSsh),
    /// OpenSSH could not be resolved.
    Ssh(ResolveError),
    /// The leg's launch could not be built.
    Argv(ArgvError),
    /// A launch file could not be written.
    Publish(PublishError),
    /// A local forward's port is taken or cannot be checked.
    Port(PortError),
    /// The effective configuration could not be bound.
    Config(ConfigError),
    /// The gate records could not be written.
    Gate(gate::PrepareError),
    /// autossh could not be resolved.
    Autossh(autossh::ResolveError),
    /// The leg is not an `ssh` or `autossh` leg.
    NotSsh(Identifier),
}

impl fmt::Display for PrepareError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSsh(err) => err.fmt(f),
            Self::Ssh(err) => err.fmt(f),
            Self::Argv(err) => err.fmt(f),
            Self::Publish(err) => write!(f, "cannot write SSH launch: {err}"),
            Self::Port(err) => err.fmt(f),
            Self::Config(err) => err.fmt(f),
            Self::Gate(err) => err.fmt(f),
            Self::Autossh(err) => err.fmt(f),
            Self::NotSsh(leg) => write!(f, "leg is not an SSH driver: {leg}"),
        }
    }
}

impl std::error::Error for PrepareError {}

/// Prepare `leg` in its generation runtime directory `runtime`, which
/// must exist: resolve OpenSSH, publish the launch (connecting to
/// `target_override` when given), check its local ports, bind the
/// effective configuration in the gate records, and for an `autossh` leg
/// record autossh too.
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
    let ssh = resolve_ssh(commands, ctx)?;
    let launch = argv::build(records, leg, target_override).map_err(PrepareError::Argv)?;
    launch
        .publish(&runtime.join(ARGV_FILE), &runtime.join(TARGET_FILE))
        .map_err(PrepareError::Publish)?;
    listeners::preflight_argv(&launch.argv, tools).map_err(PrepareError::Port)?;
    let digest = config::effective_digest(ssh.path(), &launch.target, &launch.argv, Policy::Ssh)
        .map_err(PrepareError::Config)?;
    gate::prepare(runtime, &ssh, digest).map_err(PrepareError::Gate)?;
    if driver(records, leg) == Some(AUTOSSH) {
        resolve_autossh(commands, ctx)?
            .publish(&runtime.join(AUTOSSH_FILE))
            .map_err(PrepareError::Publish)?;
    }
    Ok(())
}

/// Resolve the executables `leg` depends on (OpenSSH, and autossh for an
/// `autossh` leg) without preparing anything.
///
/// A forced rebuild runs this before tearing the running generation down,
/// so a missing dependency leaves it running. Local ports are not checked
/// here: the running generation may own the replacement's ports until
/// cutover, and preparation checks them again with the identities pinned.
pub fn check_dependencies(
    records: &[Record],
    leg: &Identifier,
    commands: &Commands,
    ctx: &TrustContext,
) -> Result<(), PrepareError> {
    let autossh = match driver(records, leg) {
        Some(SSH) => false,
        Some(AUTOSSH) => true,
        _ => return Err(PrepareError::NotSsh(leg.clone())),
    };
    resolve_ssh(commands, ctx)?;
    if autossh {
        resolve_autossh(commands, ctx)?;
    }
    Ok(())
}

fn resolve_ssh(commands: &Commands, ctx: &TrustContext) -> Result<Openssh, PrepareError> {
    let requested = super::command(commands.ssh.clone(), ctx).map_err(PrepareError::NoSsh)?;
    super::resolve(&requested, ctx).map_err(PrepareError::Ssh)
}

fn resolve_autossh(
    commands: &Commands,
    ctx: &TrustContext,
) -> Result<autossh::Autossh, PrepareError> {
    autossh::resolve(&commands.autossh, ctx).map_err(PrepareError::Autossh)
}

/// `leg`'s driver: its last `leg` record, as Bash's loop left it.
fn driver<'a>(records: &'a [Record], leg: &Identifier) -> Option<&'a str> {
    records.iter().rev().find_map(|record| match record {
        Record::Leg { leg: l, driver } if l == leg => Some(driver.as_str()),
        _ => None,
    })
}

#[cfg(test)]
mod tests;
