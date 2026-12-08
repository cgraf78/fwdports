//! Translate one resolved leg to ettun's provider argument contract.

use crate::config::{Identifier, LOOPBACK_HOST, Record};
use crate::driver::ETTUN;
use crate::driver::et::argv::{self, Forward};
use crate::driver::keys::{HOST, LOCAL_FORWARD, REMOTE_FORWARD};
use crate::driver::{ForwardKind, driver};
use std::fmt;

const TRANSPORT: &str = "transport";
pub(super) const LOCAL: &str = "--local";
pub(super) const REVERSE: &str = "--reverse";
pub(super) const JUMP: &str = "--jump-host";

#[derive(Debug)]
enum Reason {
    Driver,
    Key(Identifier),
    Transport,
    Repeated(ForwardKind),
    Via,
    Empty,
    Syntax(ForwardKind),
    Bind(ForwardKind),
    Destination(ForwardKind),
    Check,
}

/// A refusal to prepare a route outside the provider's grammar.
#[derive(Debug)]
pub struct InvalidRoute {
    leg: Identifier,
    reason: Reason,
}

impl fmt::Display for InvalidRoute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let leg = &self.leg;
        match &self.reason {
            Reason::Driver => write!(f, "leg is not an ettun driver: {leg}"),
            Reason::Key(k) => write!(f, "unknown ettun key for leg {leg}: {k}"),
            Reason::Transport => f.write_str("ettun accepts at most one transport per leg"),
            Reason::Repeated(ForwardKind::Local) => {
                f.write_str("ettun requires exactly one local-forward per leg")
            }
            Reason::Repeated(ForwardKind::Remote) => {
                f.write_str("ettun accepts at most one remote-forward per leg")
            }
            Reason::Via => write!(f, "ettun via host is missing or unsafe for leg {leg}"),
            Reason::Empty => {
                f.write_str("ettun requires a local-forward or remote-forward per leg")
            }
            Reason::Syntax(dir) => {
                write!(f, "ettun {} must use four-part network syntax", dir.key())
            }
            Reason::Bind(dir) => write!(f, "ettun {} must bind {LOOPBACK_HOST}", dir.key()),
            Reason::Destination(ForwardKind::Local) => {
                write!(f, "ettun destination host is unsafe for leg {leg}")
            }
            Reason::Destination(ForwardKind::Remote) => {
                write!(f, "ettun reverse destination is unsafe for leg {leg}")
            }
            Reason::Check => write!(
                f,
                "ettun local-forward for leg {leg} requires a matching check"
            ),
        }
    }
}

impl std::error::Error for InvalidRoute {}

/// The provider endpoint, forward directions, and manifest-selected adapter.
#[derive(Debug)]
pub struct Route<'a> {
    /// The host through which ettun transports the connections.
    pub via: &'a str,
    /// A custom adapter executable, or stock ET when absent.
    pub transport: Option<&'a str>,
    local: Option<Forward<'a>>,
    remote: Option<Forward<'a>>,
}

impl Route<'_> {
    /// Reverse routes need the adapter's explicit connect-v2 capability.
    pub fn requires_connect_v2(&self) -> bool {
        self.remote.is_some()
    }

    /// Preserve the positional ABI for a local-only route without a jump.
    pub fn arguments(&self, jump: Option<&str>) -> Vec<String> {
        let mut args = vec![self.via.to_owned()];
        if let Some(jump) = jump {
            args.extend([JUMP.to_owned(), jump.to_owned()]);
        }
        for (option, forward) in [(LOCAL, self.local), (REVERSE, self.remote)] {
            if let Some(forward) = forward {
                if jump.is_some() || self.remote.is_some() {
                    args.push(option.to_owned());
                }
                args.extend([
                    forward.bind_port.to_string(),
                    forward.host.to_owned(),
                    forward.port.to_string(),
                ]);
            }
        }
        args
    }
}

/// Resolve one leg without executing its provider or touching runtime state.
pub fn build<'a>(
    records: &'a [Record],
    leg: &Identifier,
    override_host: Option<&'a str>,
) -> Result<Route<'a>, InvalidRoute> {
    parse(records, leg, override_host).map_err(|reason| InvalidRoute {
        leg: leg.clone(),
        reason,
    })
}

fn parse<'a>(
    records: &'a [Record],
    leg: &Identifier,
    override_host: Option<&'a str>,
) -> Result<Route<'a>, Reason> {
    let (mut host, mut transport, mut local, mut remote) = (None, None, None, None);
    for record in records {
        let Record::Set {
            leg: name,
            key,
            value,
        } = record
        else {
            continue;
        };
        if name != leg {
            continue;
        }
        let value = value.as_str();
        match key.as_str() {
            HOST => host = Some(value),
            TRANSPORT => once(&mut transport, value, Reason::Transport)?,
            LOCAL_FORWARD => once(&mut local, value, Reason::Repeated(ForwardKind::Local))?,
            REMOTE_FORWARD => once(&mut remote, value, Reason::Repeated(ForwardKind::Remote))?,
            _ => return Err(Reason::Key(key.clone())),
        }
    }
    if driver(records, leg) != Some(ETTUN) {
        return Err(Reason::Driver);
    }
    let via = override_host
        .filter(|s| !s.is_empty())
        .or(host)
        .unwrap_or("");
    if !host_token(via, b"_.@:-") {
        return Err(Reason::Via);
    }
    if local.is_none() && remote.is_none() {
        return Err(Reason::Empty);
    }
    let local = local
        .map(|s| checked_forward(s, ForwardKind::Local))
        .transpose()?;
    if local.is_some_and(|f| !argv::has_check(records, leg, &f)) {
        return Err(Reason::Check);
    }
    let remote = remote
        .map(|s| checked_forward(s, ForwardKind::Remote))
        .transpose()?;
    Ok(Route {
        via,
        transport,
        local,
        remote,
    })
}

fn once<'a>(slot: &mut Option<&'a str>, value: &'a str, repeated: Reason) -> Result<(), Reason> {
    if slot.replace(value).is_some() {
        return Err(repeated);
    }
    Ok(())
}

fn checked_forward(spec: &str, dir: ForwardKind) -> Result<Forward<'_>, Reason> {
    let forward = argv::forward(spec).ok_or(Reason::Syntax(dir))?;
    if forward.bind_host != LOOPBACK_HOST {
        return Err(Reason::Bind(dir));
    }
    if !host_token(forward.host, b"_.-") {
        return Err(Reason::Destination(dir));
    }
    Ok(forward)
}

pub(super) fn host_token(host: &str, extra: &[u8]) -> bool {
    let mut bytes = host.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Ettun's explicit jump argument needs a plain SSH alias beginning with
/// an alphanumeric or underscore, even though SSH alone accepts more.
pub(super) fn jump_host(host: &str) -> bool {
    host_token(host, b"_.-")
}
