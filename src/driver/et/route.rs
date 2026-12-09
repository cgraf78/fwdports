//! An ET destination's ProxyJump route, bound at preparation.
//!
//! Stock ET v7 resolves `ProxyJump` itself: it bootstraps the destination
//! through `ssh -J JUMP` and relays its data connection through a second
//! `ssh JUMP` call. fwdports supports exactly one plain jump alias and
//! records both endpoints those calls will name, so the bootstrap shim can
//! tell the two shapes apart and refuse anything else.

use crate::driver::record;
use crate::driver::ssh::config::{AmbientExpansion, setting};
use crate::fileio::{self, PublishError};
use std::fmt;
use std::path::Path;

/// The route record's keys, in the order they are written.
mod key {
    pub const TARGET: &str = "target";
    pub const DESTINATION: &str = "destination";
    pub const JUMP_SELECTOR: &str = "jump-selector";
    pub const JUMP_ENDPOINT: &str = "jump-endpoint";
}

/// A one-hop ProxyJump route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// The leg's destination, as ET is given it.
    pub target: String,
    /// The `USER@HOST` ET bootstraps through the jump.
    pub destination: String,
    /// The `ProxyJump` alias ET is given as `--jumphost`.
    pub jump_selector: String,
    /// The `USER@HOSTNAME` the alias expands to, which ET's relay names.
    pub jump_endpoint: String,
}

/// Why the destination's route is unsupported or could not be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouteError {
    /// `ssh -G` for the destination failed.
    Config,
    /// The destination sets both `ProxyJump` and `ProxyCommand`.
    WithProxyCommand,
    /// `ProxyJump` is not one plain alias.
    NotOneAlias,
    /// The destination's user cannot be written into the endpoint.
    DestinationUser,
    /// `ssh -G` for the jump alias failed.
    JumpConfig,
    /// The jump host routes through another proxy.
    Nested,
    /// The jump host's user, host name, or port is unsupported.
    Endpoint,
}

impl fmt::Display for RouteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Config => "OpenSSH ProxyJump configuration failed",
            Self::WithProxyCommand => "ET ProxyJump cannot be combined with ProxyCommand",
            Self::NotOneAlias => "ET supports one ProxyJump SSH alias",
            Self::DestinationUser => "ET ProxyJump destination user is unsupported",
            Self::JumpConfig => "OpenSSH jump-host configuration failed",
            Self::Nested => "nested ET ProxyJump routing is not supported",
            Self::Endpoint => "ET ProxyJump endpoint is unsupported",
        })
    }
}

impl std::error::Error for RouteError {}

/// The plain destination observation and any jump it resolves to.
pub(super) struct Resolved {
    pub(super) target: AmbientExpansion,
    pub(super) jump: Option<ResolvedJump>,
}

/// Keep the route paired with the jump alias observation it came from.
pub(super) struct ResolvedJump {
    pub(super) route: Route,
    pub(super) alias: AmbientExpansion,
}

/// Resolve `target`'s route and retain the exact plain expansions for
/// the ambient gates being prepared alongside it.
pub(super) fn resolve(ssh: &Path, target: &str) -> Result<Resolved, RouteError> {
    let expansion = AmbientExpansion::read(ssh, target).map_err(|_| RouteError::Config)?;
    let [user, proxyjump, proxycommand] =
        values(expansion.as_bytes(), ["user", "proxyjump", "proxycommand"]);
    if !set(&proxyjump) {
        return Ok(Resolved {
            target: expansion,
            jump: None,
        });
    }
    if set(&proxycommand) {
        return Err(RouteError::WithProxyCommand);
    }
    if !word(&proxyjump, b"_.-") || proxyjump.starts_with('-') {
        return Err(RouteError::NotOneAlias);
    }
    if !word(&user, b"._-") {
        return Err(RouteError::DestinationUser);
    }
    let jump = AmbientExpansion::read(ssh, &proxyjump).map_err(|_| RouteError::JumpConfig)?;
    let [jump_user, hostname, port, nested_jump, nested_command] = values(
        jump.as_bytes(),
        ["user", "hostname", "port", "proxyjump", "proxycommand"],
    );
    if set(&nested_jump) || set(&nested_command) {
        return Err(RouteError::Nested);
    }
    // ET's relay call names `USER@HOSTNAME` with no port, so only the
    // default port can be the endpoint the jump alias means.
    if !word(&jump_user, b"._-") || !word(&hostname, b"._%-") || port != "22" {
        return Err(RouteError::Endpoint);
    }
    let destination = if target.contains('@') {
        target.to_owned()
    } else {
        format!("{user}@{target}")
    };
    let route = Route {
        target: target.to_owned(),
        destination,
        jump_selector: proxyjump,
        jump_endpoint: format!("{jump_user}@{hostname}"),
    };
    Ok(Resolved {
        target: expansion,
        jump: Some(ResolvedJump { route, alias: jump }),
    })
}

/// The last value of each of `keys` in an `ssh -G` expansion, empty when
/// absent. Only complete lines count, as Bash's `while read` loop read
/// them; OpenSSH ends every line.
///
/// The expansion is read lossily, as Bash's `read` took raw bytes: a
/// stray non-UTF-8 byte in an unrelated setting (an `IdentityFile` path,
/// say) must not hide the route. A value that is not ASCII fails the
/// grammar checks that follow either way.
fn values<const N: usize>(expansion: &[u8], keys: [&str; N]) -> [String; N] {
    let mut found: [String; N] = std::array::from_fn(|_| String::new());
    let text = String::from_utf8_lossy(expansion);
    let complete = text.rfind('\n').map_or("", |end| &text[..end]);
    for line in complete.split('\n') {
        let (keyword, value) = setting(line);
        if let Some(at) = keys.iter().position(|k| *k == keyword) {
            value.clone_into(&mut found[at]);
        }
    }
    found
}

/// Whether an `ssh -G` value names something: not empty and not `none`.
fn set(value: &str) -> bool {
    !value.is_empty() && value != "none"
}

/// Whether `value` is non-empty ASCII alphanumerics and `extra`.
fn word(value: &str, extra: &[u8]) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

impl Route {
    /// The route as `KEY<TAB>VALUE` lines.
    pub fn record(&self) -> Vec<u8> {
        let fields = [
            (key::TARGET, &self.target),
            (key::DESTINATION, &self.destination),
            (key::JUMP_SELECTOR, &self.jump_selector),
            (key::JUMP_ENDPOINT, &self.jump_endpoint),
        ];
        let mut out = Vec::new();
        for (key, value) in fields {
            record::push(&mut out, key, value.as_bytes());
        }
        out
    }
}

/// Publish `route` privately at `path`: its record, or an empty file for
/// a direct route, so the file's existence still says the plan was made.
pub fn publish(route: Option<&Route>, path: &Path) -> Result<(), PublishError> {
    fileio::publish_private(path, &route.map(Route::record).unwrap_or_default())
}

/// A published route that is missing, linked, or not exactly the four
/// records with non-empty values and the expected target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unbound;

impl fmt::Display for Unbound {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ET SSH route record is unusable")
    }
}

impl std::error::Error for Unbound {}

/// The route published at `path` for `target`, `None` for an empty file.
/// The file is the generation's own and is read without following a link.
pub fn read(path: &Path, target: &str) -> Result<Option<Route>, Unbound> {
    let bytes = crate::runtime::read_regular(path).map_err(|_| Unbound)?;
    if bytes.is_empty() {
        return Ok(None);
    }
    let mut route = Route {
        target: String::new(),
        destination: String::new(),
        jump_selector: String::new(),
        jump_endpoint: String::new(),
    };
    let mut count = 0;
    for (name, value) in records(&bytes) {
        count += 1;
        let slot = match std::str::from_utf8(name).map_err(|_| Unbound)? {
            key::TARGET => &mut route.target,
            key::DESTINATION => &mut route.destination,
            key::JUMP_SELECTOR => &mut route.jump_selector,
            key::JUMP_ENDPOINT => &mut route.jump_endpoint,
            _ => return Err(Unbound),
        };
        *slot = std::str::from_utf8(value).map_err(|_| Unbound)?.to_owned();
    }
    let complete = count == 4
        && route.target == target
        && !route.destination.is_empty()
        && !route.jump_selector.is_empty()
        && !route.jump_endpoint.is_empty();
    complete.then_some(Some(route)).ok_or(Unbound)
}

/// The records Bash's `while IFS=$'\t' read -r kind value || [[ -n
/// ${kind:-} ]]` loop read: every newline-terminated line, empty ones
/// included, and an unterminated last line only if it has a key.
fn records(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
    // With no newline there is no terminated body at all: an empty one
    // would still split into one empty record.
    let (body, last) = match bytes.iter().rposition(|b| *b == b'\n') {
        Some(end) => (Some(&bytes[..end]), &bytes[end + 1..]),
        None => (None, bytes),
    };
    let unterminated = record::fields(last).filter(|(key, _)| !key.is_empty());
    body.into_iter()
        .flat_map(record::fields)
        .chain(unterminated)
}

#[cfg(test)]
mod tests;
