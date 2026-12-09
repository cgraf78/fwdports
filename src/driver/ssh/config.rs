//! OpenSSH's effective configuration for a launch, as `ssh -G` expands
//! it: refused when ambient configuration adds what the generation does
//! not own, and otherwise reduced to the digest the gate rechecks.

use super::argv::safe_target;
use crate::digest::{self, Sha256};
use crate::driver::run_captured;
use std::fmt;
use std::path::Path;

/// Which ambient settings a launch tolerates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// A plain OpenSSH leg.
    Ssh,
    /// The SSH ET bootstraps through, which must not carry agent
    /// forwarding, `SetEnv`, or proxy routing ET has no plan for.
    Et,
    /// As [`Self::Et`], for a route whose proxy jump fwdports resolved and
    /// bound itself, so `ProxyJump` is allowed.
    EtProxy,
}

impl Policy {
    fn is_et(self) -> bool {
        matches!(self, Self::Et | Self::EtProxy)
    }
}

/// Why the effective configuration was refused or could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfigError {
    /// The resolved `ssh` is no longer a regular executable.
    Unavailable,
    /// The destination is outside the accepted grammar.
    UnsafeTarget,
    /// An argv element is empty or holds a tab or line break.
    InvalidElement,
    /// The argv ends with `-L`, `-R`, or `-D` and no value.
    TruncatedForward,
    /// `ssh -G` without the forwards failed.
    BaselineFailed,
    /// Ambient configuration adds something the launch may not carry.
    Ambient(Ambient),
    /// `ssh -G` with the forwards failed.
    EffectiveFailed,
}

/// An ambient setting a launch refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ambient {
    /// `LocalForward`, `RemoteForward`, or `DynamicForward`.
    Forwarding,
    /// A `RemoteCommand`.
    RemoteCommand,
    /// `ForwardAgent yes`, for ET.
    AgentForwarding,
    /// `SetEnv`, for ET.
    SetEnv,
    /// `ProxyJump`, for ET without a bound route.
    ProxyJump,
    /// `ProxyCommand`, for ET.
    ProxyCommand,
}

impl fmt::Display for Ambient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Forwarding => "ambient SSH forwarding is not allowed",
            Self::RemoteCommand => "ambient SSH remote command is not allowed",
            Self::AgentForwarding => "ambient SSH agent forwarding is not allowed for ET",
            Self::SetEnv => "ambient SSH SetEnv is not allowed for ET",
            Self::ProxyJump => "ambient SSH proxy routing is not supported for ET",
            Self::ProxyCommand => "ambient SSH proxy commands are not supported for ET",
        })
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable => f.write_str("resolved OpenSSH executable is unavailable"),
            Self::UnsafeTarget => f.write_str("unsafe SSH target"),
            Self::InvalidElement => f.write_str("SSH argv contains an invalid element"),
            Self::TruncatedForward => f.write_str("SSH argv ends inside a forwarding option"),
            Self::BaselineFailed => f.write_str("OpenSSH baseline configuration failed"),
            Self::Ambient(ambient) => ambient.fmt(f),
            Self::EffectiveFailed => f.write_str("OpenSSH effective configuration failed"),
        }
    }
}

impl std::error::Error for ConfigError {}

/// The digest of OpenSSH's complete effective configuration for `ssh ARGV
/// TARGET`, after refusing ambient settings `policy` does not allow.
///
/// The configuration is first expanded without the launch's own forwards:
/// any forward or remote command still present came from the user's or the
/// system's configuration, outside this generation's manifest, and
/// launching it would make cleanup and status misreport what fwdports
/// owns. The digest then covers the full expansion, trusted user and system
/// configuration included. That expansion can hold local paths and user
/// names, so it stays in memory and only the digest leaves this function.
pub fn effective_digest(
    ssh: &Path,
    target: &str,
    argv: &[String],
    policy: Policy,
) -> Result<Sha256, ConfigError> {
    check_target(ssh, target)?;
    if argv
        .iter()
        .any(|a| a.is_empty() || a.contains(['\t', '\r', '\n']))
    {
        return Err(ConfigError::InvalidElement);
    }
    let probe = without_forwards(argv)?;

    let baseline = expand(ssh, &probe, target).ok_or(ConfigError::BaselineFailed)?;
    refuse_ambient(&baseline, policy)?;
    // Without forwards the baseline already is the full expansion; ET's
    // bootstrap gates always take this path, so OpenSSH runs once.
    let full = if probe.len() == argv.len() {
        baseline
    } else {
        expand(ssh, argv, target).ok_or(ConfigError::EffectiveFailed)?
    };
    Ok(config_digest(&full))
}

/// A plain `ssh -G TARGET` observation that ET can use for both route
/// planning and ambient policy. It is held only during one preparation.
pub(crate) struct AmbientExpansion(Vec<u8>);

impl AmbientExpansion {
    /// Query the target with no options, so none of its ambient settings
    /// can be hidden by the hardened bootstrap's options.
    pub(crate) fn read(ssh: &Path, target: &str) -> Result<Self, ConfigError> {
        check_target(ssh, target)?;
        expand(ssh, &[] as &[&str], target)
            .map(Self)
            .ok_or(ConfigError::BaselineFailed)
    }

    pub(crate) fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Bind only the digest of these bytes, and only after applying the
    /// endpoint's policy. The gate still observes the configuration anew.
    pub(crate) fn digest(&self, policy: Policy) -> Result<Sha256, ConfigError> {
        refuse_ambient(&self.0, policy)?;
        Ok(config_digest(&self.0))
    }
}

fn check_target(ssh: &Path, target: &str) -> Result<(), ConfigError> {
    if !ssh.is_file() || !crate::trust::is_executable(ssh) {
        return Err(ConfigError::Unavailable);
    }
    if !safe_target(target) {
        return Err(ConfigError::UnsafeTarget);
    }
    Ok(())
}

fn config_digest(expansion: &[u8]) -> Sha256 {
    digest::sha256(&normalize(expansion))
}

/// `argv` without its `-L`, `-R`, and `-D` options and their values.
fn without_forwards(argv: &[String]) -> Result<Vec<&str>, ConfigError> {
    let mut probe = Vec::with_capacity(argv.len());
    let mut elements = argv.iter();
    while let Some(element) = elements.next() {
        if matches!(element.as_str(), "-L" | "-R" | "-D") {
            elements.next().ok_or(ConfigError::TruncatedForward)?;
        } else {
            probe.push(element.as_str());
        }
    }
    Ok(probe)
}

/// What `ssh -G ARGS TARGET` prints, or `None` if it fails. Its stderr
/// is discarded: diagnostics can echo configuration this module keeps
/// private.
pub(crate) fn expand<S: AsRef<str>>(ssh: &Path, args: &[S], target: &str) -> Option<Vec<u8>> {
    let all = std::iter::once("-G")
        .chain(args.iter().map(AsRef::as_ref))
        .chain(std::iter::once(target));
    let output = run_captured(ssh, all).ok()?;
    output.status.success().then_some(output.stdout)
}

/// Refuse `expansion` if it holds a setting `policy` does not allow.
fn refuse_ambient(expansion: &[u8], policy: Policy) -> Result<(), ConfigError> {
    let text = String::from_utf8_lossy(expansion);
    // Split at newlines only: a carriage return stays in the value, as it
    // did for Bash's `read`, so `remotecommand none\r` is not `none`.
    for line in text.split('\n') {
        let (keyword, remainder) = setting(line);
        let set = !remainder.is_empty() && remainder != "none";
        let refusal = match keyword {
            "localforward" | "remoteforward" | "dynamicforward" => Some(Ambient::Forwarding),
            "remotecommand" if remainder != "none" => Some(Ambient::RemoteCommand),
            "forwardagent" if policy.is_et() && remainder == "yes" => {
                Some(Ambient::AgentForwarding)
            }
            "setenv" if policy.is_et() => Some(Ambient::SetEnv),
            "proxyjump" if policy == Policy::Et && set => Some(Ambient::ProxyJump),
            "proxycommand" if policy.is_et() && set => Some(Ambient::ProxyCommand),
            _ => None,
        };
        if let Some(ambient) = refusal {
            return Err(ConfigError::Ambient(ambient));
        }
    }
    Ok(())
}

/// One `ssh -G` line as Bash's `read -r keyword remainder` split it: the
/// first word, then the rest with surrounding blanks removed. A carriage
/// return is not a blank there, so it stays in the value.
pub(crate) fn setting(line: &str) -> (&str, &str) {
    let line = line.trim_start_matches([' ', '\t']);
    let (keyword, remainder) = line.split_once([' ', '\t']).unwrap_or((line, ""));
    (keyword, remainder.trim_matches([' ', '\t']))
}

/// `expansion` with each line's trailing whitespace (carriage returns
/// included) removed, as Bash's `sed` normalized it, so a line-ending
/// difference that changes nothing OpenSSH does cannot read as drift.
pub(super) fn normalize(expansion: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(expansion.len());
    for chunk in expansion.split_inclusive(|b| *b == b'\n') {
        let (line, newline) = match chunk.strip_suffix(b"\n") {
            Some(line) => (line, true),
            None => (chunk, false),
        };
        // POSIX [[:space:]] in the C locale.
        let end = line
            .iter()
            .rposition(|b| !b" \t\n\x0b\x0c\r".contains(b))
            .map_or(0, |i| i + 1);
        out.extend_from_slice(&line[..end]);
        if newline {
            out.push(b'\n');
        }
    }
    out
}

#[cfg(test)]
mod tests;
