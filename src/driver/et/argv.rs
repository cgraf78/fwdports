//! An ET leg's client argv, built from its resolved records.

use crate::config::{Identifier, Record};
use crate::driver::ET;
use crate::driver::keys::{HOST, LOCAL_FORWARD, REMOTE_FORWARD};
use crate::driver::launch::Launch;
use crate::driver::{ForwardKind, driver};
use crate::pathtext;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

/// The ET server port option key, which only this driver reads.
const PORT: &str = "port";

/// Why an ET leg's argv could not be built.
#[derive(Debug)]
pub enum ArgvError {
    /// A forward is not in the four-part network form.
    Forward(ForwardKind),
    /// A forward of this kind was already given.
    RepeatedForward(ForwardKind),
    /// The leg sets a key the ET driver does not know.
    UnknownKey(Identifier, Identifier),
    /// The leg's driver is not `et`.
    NotEt(Identifier),
    /// The destination carries an inline server port.
    InlinePort,
    /// The destination is missing or outside the accepted grammar.
    UnsafeHost(Identifier),
    /// The `port` key is not a port.
    InvalidPort(Identifier),
    /// The leg forwards nothing.
    NoForward(Identifier),
    /// The local forward has no check for its bound address.
    UncheckedForward(Identifier),
    /// The log directory's parent is not a real directory.
    LogParent,
    /// The log path exists and is not a real directory.
    LogPath,
    /// The log path cannot be one argv line.
    UnrecordableLog,
    /// The log directory could not be created or made private.
    LogDir(io::Error),
}

impl fmt::Display for ArgvError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Forward(kind) => {
                write!(f, "ET {} must use four-part network syntax", kind.key())
            }
            Self::RepeatedForward(kind) => {
                write!(f, "ET supports at most one {} per leg", kind.key())
            }
            Self::UnknownKey(leg, key) => write!(f, "unknown ET key for leg {leg}: {key}"),
            Self::NotEt(leg) => write!(f, "leg is not an ET driver: {leg}"),
            Self::InlinePort => f.write_str("use the separate port key for ET server ports"),
            Self::UnsafeHost(leg) => write!(f, "ET host is missing or unsafe for leg {leg}"),
            Self::InvalidPort(leg) => write!(f, "ET port is invalid for leg {leg}"),
            Self::NoForward(leg) => write!(f, "ET leg requires a local or remote forward: {leg}"),
            Self::UncheckedForward(leg) => {
                write!(
                    f,
                    "ET local-forward for leg {leg} requires a matching check"
                )
            }
            Self::LogParent => f.write_str("ET log parent is unavailable"),
            Self::LogPath => f.write_str("ET log path is not a private directory"),
            Self::UnrecordableLog => f.write_str("ET log path cannot be recorded"),
            Self::LogDir(err) => write!(f, "cannot create ET log directory: {err}"),
        }
    }
}

impl std::error::Error for ArgvError {}

/// A forward in the one form ET and OpenSSH read the same way:
/// `BIND:PORT:HOST:HOSTPORT`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Forward<'a> {
    /// The address bound.
    pub bind_host: &'a str,
    /// The port bound.
    pub bind_port: u16,
    /// The address connected to.
    pub host: &'a str,
    /// The port connected to.
    pub port: u16,
}

/// `spec` as a [`Forward`], if it is one.
///
/// ET's use of the shared key stays narrower than its own grammar: four
/// explicit network fields mean the same to OpenSSH and ET, while ranges,
/// sockets, omitted bind addresses, and ET's two-part shorthand would make
/// one supposedly portable record ambiguous. Each address is a bracketed
/// IPv6 literal or a name without colons, and each port is 1 to 65535 in
/// at most five digits, the width bounded first as Bash's was.
pub fn forward(spec: &str) -> Option<Forward<'_>> {
    if spec.starts_with('-') {
        return None;
    }
    let (bind_host, rest) = endpoint(spec)?;
    let (bind_port, rest) = port(rest.strip_prefix(':')?)?;
    let (host, rest) = endpoint(rest.strip_prefix(':')?)?;
    let (port, rest) = port(rest.strip_prefix(':')?)?;
    rest.is_empty().then_some(Forward {
        bind_host,
        bind_port,
        host,
        port,
    })
}

/// A leading `[IPV6]` (hex digits, colons, dots, and `%`) or name
/// (alphanumerics and `._%-`), and what follows it.
fn endpoint(text: &str) -> Option<(&str, &str)> {
    let len = if let Some(inner) = text.strip_prefix('[') {
        let close = inner.find(']')?;
        let address = &inner[..close];
        let ok = !address.is_empty()
            && address
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b":.%".contains(&b));
        if !ok {
            return None;
        }
        close + 2
    } else {
        text.find(|c: char| !(c.is_ascii_alphanumeric() || "._%-".contains(c)))
            .unwrap_or(text.len())
    };
    (len > 0).then(|| text.split_at(len))
}

/// A leading port, `[1-9][0-9]{0,4}` and at most 65535, and what follows.
fn port(text: &str) -> Option<(u16, &str)> {
    let len = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    let (digits, rest) = text.split_at(len);
    let port = server_port(digits)?;
    Some((port, rest))
}

/// `text` as a port when it is all of `[1-9][0-9]{0,4}` and at most 65535.
fn server_port(text: &str) -> Option<u16> {
    let shaped = (1..=5).contains(&text.len())
        && !text.starts_with('0')
        && text.bytes().all(|b| b.is_ascii_digit());
    shaped.then(|| text.parse().ok()).flatten()
}

/// Whether `target` is a destination this driver passes to ET: the SSH
/// grammar, at most one user, and a host with no brackets or colons.
///
/// Stock ET gives colon counts several meanings, including an inline ET
/// port on a fully expanded IPv6 literal, so raw literals are deferred:
/// preparing SSH gates for a target ET later rewrites would bind the
/// wrong route. An SSH alias may still resolve to IPv6 without crossing
/// this text-parsing boundary.
pub fn safe_target(target: &str) -> bool {
    if !crate::driver::ssh::argv::safe_target(target) || target.starts_with('@') {
        return false;
    }
    if target.matches('@').count() > 1 {
        return false;
    }
    let host = target.rsplit('@').next().unwrap_or(target);
    !host.is_empty() && !host.starts_with('[') && !host.ends_with(']') && !host.contains(':')
}

/// Validated ET options before any log files or launch state are created.
pub(crate) struct Options<'a> {
    pub target: &'a str,
    pub server_port: Option<&'a str>,
    local: Option<&'a str>,
    remote: Option<&'a str>,
}

/// Validate the options for both launch and route lookup.
///
/// Records are read in order and the last `host` and `port` win, as
/// Bash's loop left them; a bad forward, a repeated one, or an unknown
/// key is reported when it is reached, before the driver is checked.
pub(crate) fn validate<'a>(
    records: &'a [Record],
    leg: &Identifier,
    target_override: Option<&'a str>,
) -> Result<Options<'a>, ArgvError> {
    let (mut host, mut server_port_text) = (None, None);
    let (mut local, mut remote) = (None, None);
    for record in records {
        let Record::Set { leg: l, key, value } = record else {
            continue;
        };
        if l != leg {
            continue;
        }
        let value = value.as_str();
        match key.as_str() {
            HOST => host = Some(value),
            PORT => server_port_text = Some(value),
            LOCAL_FORWARD => claim(&mut local, value, ForwardKind::Local)?,
            REMOTE_FORWARD => claim(&mut remote, value, ForwardKind::Remote)?,
            _ => return Err(ArgvError::UnknownKey(leg.clone(), key.clone())),
        }
    }
    if driver(records, leg) != Some(ET) {
        return Err(ArgvError::NotEt(leg.clone()));
    }
    // An empty override is no override, as Bash's `:-` treated it.
    let target = target_override
        .filter(|t| !t.is_empty())
        .or(host)
        .unwrap_or("");
    if !safe_target(target) {
        // One or two colons in the host part read as `HOST:PORT`; more is
        // an IPv6 literal, refused as unsafe.
        let host_part = target.rsplit('@').next().unwrap_or(target);
        return Err(
            if target.contains(':') && host_part.matches(':').count() < 2 {
                ArgvError::InlinePort
            } else {
                ArgvError::UnsafeHost(leg.clone())
            },
        );
    }
    let server_port_text = server_port_text.filter(|p| !p.is_empty());
    if server_port_text.is_some_and(|p| server_port(p).is_none()) {
        return Err(ArgvError::InvalidPort(leg.clone()));
    }
    if local.is_none() && remote.is_none() {
        return Err(ArgvError::NoForward(leg.clone()));
    }
    if let Some(spec) = local {
        if !checked(records, leg, spec) {
            return Err(ArgvError::UncheckedForward(leg.clone()));
        }
    }
    Ok(Options {
        target,
        server_port: server_port_text,
        local,
        remote,
    })
}

/// Build the ET launch with a private log directory and optional target override.
pub fn build(
    records: &[Record],
    leg: &Identifier,
    target_override: Option<&str>,
    log_dir: &Path,
) -> Result<Launch<OsString>, ArgvError> {
    let Options {
        target,
        server_port,
        local,
        remote,
    } = validate(records, leg, target_override)?;
    let log_dir = private_log_dir(log_dir)?;

    let mut argv: Vec<OsString> = [
        OsStr::new("--no-terminal"),
        OsStr::new("--logdir"),
        log_dir,
        OsStr::new("--logtostdout"),
        OsStr::new("--telemetry=false"),
    ]
    .map(OsStr::to_owned)
    .into();
    let options = [
        ("--port", server_port),
        ("--tunnel", local),
        ("--reversetunnel", remote),
    ];
    for (option, value) in options {
        if let Some(value) = value {
            argv.extend([OsString::from(option), OsString::from(value)]);
        }
    }
    Ok(Launch {
        argv,
        target: target.to_owned(),
    })
}

/// Take `spec` as the leg's one forward of `kind`.
fn claim<'a>(
    slot: &mut Option<&'a str>,
    spec: &'a str,
    kind: ForwardKind,
) -> Result<(), ArgvError> {
    if forward(spec).is_none() {
        return Err(ArgvError::Forward(kind));
    }
    if slot.is_some() {
        return Err(ArgvError::RepeatedForward(kind));
    }
    *slot = Some(spec);
    Ok(())
}

/// Whether `leg` has a check probing the local forward's bound address
/// and port. ET reports a tunnel it could not bind only in its log, so
/// without a check a dead forward would look healthy.
fn checked(records: &[Record], leg: &Identifier, spec: &str) -> bool {
    forward(spec).is_some_and(|forward| has_check(records, leg, &forward))
}

/// Whether `leg` has a check probing `forward`'s bound address and port.
/// ET and ettun both learn of a forward they could not bind only from
/// such a check.
pub fn has_check(records: &[Record], leg: &Identifier, forward: &Forward<'_>) -> bool {
    records.iter().any(|record| match record {
        Record::Check(check) => {
            &check.leg == leg
                && check.host.as_str() == forward.bind_host
                && check.port.get() == forward.bind_port
        }
        _ => false,
    })
}

/// Create `log_dir` private if needed, after checking that it and its
/// parent are real directories, preserving its bytes for the argv.
fn private_log_dir(log_dir: &Path) -> Result<&OsStr, ArgvError> {
    let bytes = log_dir.as_os_str().as_bytes();
    let parent = pathtext::dirname(bytes);
    let real_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir());
    let parent_ok = bytes.starts_with(b"/")
        && parent != bytes
        && real_dir(Path::new(std::ffi::OsStr::from_bytes(parent)));
    if !parent_ok {
        return Err(ArgvError::LogParent);
    }
    // ET's options are one argv line each.
    if bytes.iter().any(|b| b"\n\r\t\0".contains(b)) {
        return Err(ArgvError::UnrecordableLog);
    }
    match fs::symlink_metadata(log_dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => return Err(ArgvError::LogPath),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::create_dir(log_dir).map_err(ArgvError::LogDir)?;
        }
        Err(err) => return Err(ArgvError::LogDir(err)),
    }
    fs::set_permissions(log_dir, fs::Permissions::from_mode(0o700)).map_err(ArgvError::LogDir)?;
    Ok(log_dir.as_os_str())
}

#[cfg(test)]
mod tests;
