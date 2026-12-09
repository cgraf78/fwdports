//! The OpenSSH bootstrap stock ET runs to start its server, pinned for
//! the generation: the trusted `ssh` and hardened options it runs with,
//! the route it may take, and the SSH gates that recheck the plain and
//! hardened configuration of every endpoint before each call.
//!
//! ET and stock-ET-backed ettun both run an ambient command named `ssh`,
//! so both prepare these same gates; their ET launch gates stay separate
//! because those have different argv and lifecycle contracts.

use super::files;
use super::route::{self, ResolvedJump, Route, RouteError};
use crate::digest::Sha256;
use crate::driver::Commands;
use crate::driver::ssh::config::{self, ConfigError, Policy};
use crate::driver::ssh::{Unresolved, gate};
use crate::fileio::{self, PublishError};
use crate::trust::TrustContext;
use std::fmt;
use std::path::Path;

/// The options every bootstrap call runs with. They constrain the SSH ET
/// starts its server helper through; ET's own data tunnels remain the
/// manifest-owned forwards. Connection sharing, tunnel devices, local
/// and remote commands, inherited forwards, and agent forwarding are all
/// refused.
pub const SSH_ARGV: [&str; 21] = [
    "-S",
    "none",
    "-T",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
    "-o",
    "RemoteCommand=none",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ControlPersist=no",
    "-o",
    "ForkAfterAuthentication=no",
    "-o",
    "Tunnel=no",
    "-o",
    "ForwardAgent=no",
];

/// Why the bootstrap could not be prepared.
#[derive(Debug)]
pub enum BootstrapError {
    /// OpenSSH could not be resolved.
    Ssh(Unresolved),
    /// The hardened options could not be written.
    Argv(PublishError),
    /// The destination's route is unsupported.
    Route(RouteError),
    /// The route could not be written.
    RoutePublish(PublishError),
    /// An endpoint's effective configuration could not be bound.
    Config(ConfigError),
    /// An SSH gate could not be written.
    Gate(gate::PrepareError),
}

impl fmt::Display for BootstrapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ssh(err) => err.fmt(f),
            Self::Argv(err) => write!(f, "cannot write ET SSH options: {err}"),
            Self::Route(err) => err.fmt(f),
            Self::RoutePublish(err) => write!(f, "cannot write ET SSH route: {err}"),
            Self::Config(err) => err.fmt(f),
            Self::Gate(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for BootstrapError {}

/// Prepare the bootstrap for `target` in the generation runtime directory
/// `runtime`: resolve OpenSSH, publish the hardened options and the
/// route, and bind each endpoint's configuration in its SSH gate.
///
/// A direct route binds the destination's plain configuration (under the
/// ET policy, which refuses ambient proxies) and its hardened bootstrap.
/// A ProxyJump route binds the destination's plain configuration with
/// its jump allowed, the jump alias's plain configuration, the
/// destination bootstrap through `-J` to the expanded jump endpoint, and
/// the relay call to that endpoint.
pub fn prepare(
    runtime: &Path,
    target: &str,
    commands: &Commands,
    ctx: &TrustContext,
) -> Result<Option<Route>, BootstrapError> {
    let ssh = commands.openssh(ctx).map_err(BootstrapError::Ssh)?;
    let mut lines = SSH_ARGV.join("\n");
    lines.push('\n');
    fileio::publish_private(&runtime.join(files::SSH_ARGV), lines.as_bytes())
        .map_err(BootstrapError::Argv)?;
    let resolved = route::resolve(ssh.path(), target).map_err(BootstrapError::Route)?;
    route::publish(
        resolved.jump.as_ref().map(|jump| &jump.route),
        &runtime.join(files::ROUTE),
    )
    .map_err(BootstrapError::RoutePublish)?;

    let bind = |name: &str, digest: Result<Sha256, ConfigError>| {
        let digest = digest.map_err(BootstrapError::Config)?;
        gate::prepare(&runtime.join(name), &ssh, digest).map_err(BootstrapError::Gate)
    };
    // Record the exact plain observations used to plan the route, not a
    // later view that might disagree with it. The hardened argv differs,
    // so each of those gates still gets a separate expansion.
    let target_policy = if resolved.jump.is_some() {
        Policy::EtProxy
    } else {
        Policy::Et
    };
    bind(files::AMBIENT_GATE, resolved.target.digest(target_policy))?;
    let hardened: Vec<String> = SSH_ARGV.map(str::to_owned).into();
    let bind_hardened = |name: &str, target: &str, argv: &[String], policy: Policy| {
        bind(
            name,
            config::effective_digest(ssh.path(), target, argv, policy),
        )
    };
    match &resolved.jump {
        None => bind_hardened(files::BOOTSTRAP_GATE, target, &hardened, Policy::Ssh),
        Some(ResolvedJump { route, alias }) => {
            bind(files::JUMP_AMBIENT_GATE, alias.digest(Policy::Et))?;
            let mut through_jump = hardened.clone();
            through_jump.extend(["-J".to_owned(), route.jump_endpoint.clone()]);
            bind_hardened(
                files::BOOTSTRAP_GATE,
                &route.destination,
                &through_jump,
                Policy::EtProxy,
            )?;
            bind_hardened(
                files::JUMP_BOOTSTRAP_GATE,
                &route.jump_endpoint,
                &hardened,
                Policy::Et,
            )
        }
    }?;
    Ok(resolved.jump.map(|jump| jump.route))
}

#[cfg(test)]
mod tests;
