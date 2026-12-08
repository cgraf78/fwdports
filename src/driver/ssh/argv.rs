//! A leg's OpenSSH argv, built from its resolved records.

use crate::config::{Identifier, Record};
use crate::driver::ports::LOCAL_FORWARD;
use crate::driver::{AUTOSSH, SSH};
use crate::fileio::{self, PublishError};
use std::fmt;
use std::fs;
use std::path::Path;

/// The option keys an SSH-family leg accepts.
mod key {
    pub const HOST: &str = "host";
    pub const REMOTE_FORWARD: &str = "remote-forward";
    pub const IDENTITY_FILE: &str = "identity-file";
    pub const CONNECT_TIMEOUT: &str = "connect-timeout";
    pub const SERVER_ALIVE_INTERVAL: &str = "server-alive-interval";
    pub const SERVER_ALIVE_COUNT_MAX: &str = "server-alive-count-max";
    pub const TCP_KEEP_ALIVE: &str = "tcp-keep-alive";
    pub const BATCH_MODE: &str = "batch-mode";
}

/// The options every launch starts with. They keep the process in the
/// foreground of its pane with no session and no remote command, refuse
/// connection sharing (a shared master would outlive the pane and escape
/// the generation's ownership), refuse tunnel devices and local commands,
/// and make a failed forward end the connection instead of leaving a
/// healthy-looking process with a port missing.
const FIXED: [&str; 18] = [
    "-N",
    "-T",
    "-S",
    "none",
    "-o",
    "ForkAfterAuthentication=no",
    "-o",
    "ControlPath=none",
    "-o",
    "ControlMaster=no",
    "-o",
    "ControlPersist=no",
    "-o",
    "Tunnel=no",
    "-o",
    "ExitOnForwardFailure=yes",
    "-o",
    "PermitLocalCommand=no",
];

/// A leg's launch: the options, then the target as a separate element.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Launch {
    /// The OpenSSH options, one argv element each.
    pub argv: Vec<String>,
    /// The destination.
    pub target: String,
}

/// Which forward a refusal concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    /// `local-forward`.
    Local,
    /// `remote-forward`.
    Remote,
}

/// Why a leg's argv could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ArgvError {
    /// A forward is outside the accepted grammar.
    UnsafeForward(Identifier, ForwardKind),
    /// The leg sets a key the SSH drivers do not know.
    UnknownKey(Identifier, Identifier),
    /// The leg's driver is not `ssh` or `autossh`.
    NotSsh(Identifier),
    /// The destination is missing or outside the accepted grammar.
    UnsafeHost(Identifier),
    /// The leg forwards nothing.
    NoForward(Identifier),
    /// A numeric option is not a decimal number.
    InvalidNumber(Identifier),
    /// A boolean option is not `yes` or `no`.
    InvalidBoolean(Identifier),
}

impl fmt::Display for ArgvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsafeForward(leg, ForwardKind::Local) => {
                write!(f, "unsafe local-forward for leg {leg}")
            }
            Self::UnsafeForward(leg, ForwardKind::Remote) => {
                write!(f, "unsafe remote-forward for leg {leg}")
            }
            Self::UnknownKey(leg, key) => write!(f, "unknown SSH key for leg {leg}: {key}"),
            Self::NotSsh(leg) => write!(f, "leg is not an SSH driver: {leg}"),
            Self::UnsafeHost(leg) => write!(f, "SSH host is missing or unsafe for leg {leg}"),
            Self::NoForward(leg) => {
                write!(f, "SSH leg requires a local or remote forward: {leg}")
            }
            Self::InvalidNumber(leg) => write!(f, "SSH numeric option is invalid for leg {leg}"),
            Self::InvalidBoolean(leg) => write!(f, "SSH boolean option is invalid for leg {leg}"),
        }
    }
}

impl std::error::Error for ArgvError {}

/// Whether `target` is a destination this driver passes to OpenSSH: never
/// option-like, and only host, user, address, and scope characters.
pub fn safe_target(target: &str) -> bool {
    !target.is_empty()
        && !target.starts_with('-')
        && target
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"[]._:@%-".contains(&b))
}

/// Whether `spec` is a TCP forward this driver accepts: deliberately
/// narrower than OpenSSH's grammar while keeping its ordinary three- and
/// four-part forms. Whitespace, option-like values, sockets, and expansion
/// tokens stay excluded, so each forward is one unambiguous argv element.
fn safe_forward(spec: &str) -> bool {
    spec.contains(':') && safe_target(spec)
}

/// Whether `value` is unset or a decimal number.
fn number(value: Option<&str>) -> bool {
    value.is_none_or(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `value` is unset, `yes`, or `no`.
fn boolean(value: Option<&str>) -> bool {
    matches!(value, None | Some("yes" | "no"))
}

/// Build `leg`'s launch from the resolved profile's `records`, connecting
/// to `target_override` instead of the leg's `host` when one is given.
///
/// Records are read in order and the last setting of a key wins, as
/// Bash's loop left it; a bad forward or unknown key is reported when it
/// is reached, before the driver is checked.
pub fn build(
    records: &[Record],
    leg: &Identifier,
    target_override: Option<&str>,
) -> Result<Launch, ArgvError> {
    let mut host = None;
    let (mut local, mut remote) = (Vec::new(), Vec::new());
    let mut options: [(&str, Option<&str>); 6] = [
        (key::IDENTITY_FILE, None),
        (key::CONNECT_TIMEOUT, None),
        (key::SERVER_ALIVE_INTERVAL, None),
        (key::SERVER_ALIVE_COUNT_MAX, None),
        (key::TCP_KEEP_ALIVE, None),
        (key::BATCH_MODE, None),
    ];
    for record in records {
        match record {
            Record::Set { leg: l, key, value } if l == leg => {
                let value = value.as_str();
                match key.as_str() {
                    key::HOST => host = Some(value),
                    LOCAL_FORWARD if safe_forward(value) => local.push(value),
                    LOCAL_FORWARD => {
                        return Err(ArgvError::UnsafeForward(leg.clone(), ForwardKind::Local));
                    }
                    key::REMOTE_FORWARD if safe_forward(value) => remote.push(value),
                    key::REMOTE_FORWARD => {
                        return Err(ArgvError::UnsafeForward(leg.clone(), ForwardKind::Remote));
                    }
                    other => match options.iter_mut().find(|(k, _)| *k == other) {
                        Some((_, slot)) => *slot = Some(value),
                        None => return Err(ArgvError::UnknownKey(leg.clone(), key.clone())),
                    },
                }
            }
            _ => {}
        }
    }
    if !matches!(driver(records, leg), Some(SSH | AUTOSSH)) {
        return Err(ArgvError::NotSsh(leg.clone()));
    }
    // An empty override is no override, as Bash's `-n` test treated it.
    let target = target_override
        .filter(|t| !t.is_empty())
        .or(host)
        .unwrap_or("");
    if !safe_target(target) {
        return Err(ArgvError::UnsafeHost(leg.clone()));
    }
    if local.is_empty() && remote.is_empty() {
        return Err(ArgvError::NoForward(leg.clone()));
    }
    let [identity, timeout, interval, count, keep_alive, batch] = options.map(|(_, v)| v);
    if ![timeout, interval, count].into_iter().all(number) {
        return Err(ArgvError::InvalidNumber(leg.clone()));
    }
    if ![keep_alive, batch].into_iter().all(boolean) {
        return Err(ArgvError::InvalidBoolean(leg.clone()));
    }

    let mut argv: Vec<String> = FIXED.iter().map(|s| (*s).to_owned()).collect();
    for spec in local {
        argv.extend(["-L".to_owned(), spec.to_owned()]);
    }
    for spec in remote {
        argv.extend(["-R".to_owned(), spec.to_owned()]);
    }
    if let Some(path) = identity {
        argv.extend(["-i".to_owned(), path.to_owned()]);
    }
    let named = [
        ("ConnectTimeout", timeout),
        ("ServerAliveInterval", interval),
        ("ServerAliveCountMax", count),
        ("TCPKeepAlive", keep_alive),
        ("BatchMode", batch),
    ];
    for (name, value) in named {
        if let Some(value) = value {
            argv.extend(["-o".to_owned(), format!("{name}={value}")]);
        }
    }
    Ok(Launch {
        argv,
        target: target.to_owned(),
    })
}

/// `leg`'s driver: its last `leg` record, as Bash's loop left it.
pub(crate) fn driver<'a>(records: &'a [Record], leg: &Identifier) -> Option<&'a str> {
    records.iter().rev().find_map(|record| match record {
        Record::Leg { leg: l, driver } if l == leg => Some(driver.as_str()),
        _ => None,
    })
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
