//! Local forward ports: reading the bound port from a forward spec, and
//! refusing a profile whose built-in legs claim one twice.

use super::is_builtin;
use super::keys::LOCAL_FORWARD;
use crate::config::{Identifier, Record};
use std::fmt;

/// The local port a `local-forward` spec binds, in OpenSSH's forms:
/// `PORT:HOST:HOSTPORT`, `ADDRESS:PORT:...`, and `[ADDRESS]:PORT:...`.
///
/// The port must be 1 to 65535, written in at most five decimal digits.
/// Leading zeros are ordinary SSH syntax and read in base 10 (`08080` is
/// 8080); the width bound comes first, as Bash's did, because Bash's
/// arithmetic wrapped longer strings.
pub fn local_forward_port(spec: &str) -> Option<u16> {
    let port = if let Some(rest) = spec.strip_prefix('[').filter(|r| r.contains("]:")) {
        // After the first `]`, its `:`, up to the next `:`.
        let after = rest.split_once(']').map_or("", |(_, after)| after);
        let after = after.strip_prefix(':').unwrap_or(after);
        after.split(':').next().unwrap_or("")
    } else {
        let first = spec.split(':').next().unwrap_or("");
        if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) {
            first
        } else {
            // A spec without `:` is its own remainder, as Bash's
            // `${spec#*:}` left it.
            let rest = spec.split_once(':').map_or(spec, |(_, rest)| rest);
            rest.split(':').next().unwrap_or("")
        }
    };
    let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
    let value: u32 = if digits {
        port.parse().ok()?
    } else {
        return None;
    };
    u16::try_from(value).ok().filter(|p| *p != 0)
}

/// Every leg's `local-forward` specs in record order, built-in and
/// external alike. Forced eviction and start's read-only port batch
/// share this one selection so they cannot drift apart.
pub fn local_forwards(records: &[Record]) -> impl Iterator<Item = &str> + Clone {
    records.iter().filter_map(|record| match record {
        Record::Set { key, value, .. } if key.as_str() == LOCAL_FORWARD => Some(value.as_str()),
        _ => None,
    })
}

/// Why a profile's local forward ports were refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortError {
    /// A built-in leg's `local-forward` names no valid port.
    Unparsable(Identifier),
    /// Two built-in local forwards bind the same port.
    Duplicate(u16),
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparsable(leg) => {
                write!(f, "cannot parse local-forward port for leg {leg}")
            }
            Self::Duplicate(port) => {
                write!(f, "local forward port {port} is claimed more than once")
            }
        }
    }
}

impl std::error::Error for PortError {}

/// Refuse a profile in which two built-in local forwards bind one port.
///
/// Built-in legs share the local network namespace. Refusing a duplicate
/// numeric port before any pane starts is deliberately conservative:
/// relying on bind-address subtleties could leave one retrying leg masked
/// by another leg's successful health probe. External drivers own their
/// own forwards and are not counted.
pub fn validate_profile_ports(records: &[Record]) -> Result<(), PortError> {
    let builtin: Vec<&Identifier> = records
        .iter()
        .filter_map(|record| match record {
            Record::Leg { leg, driver } if is_builtin(driver.as_str()) => Some(leg),
            _ => None,
        })
        .collect();
    let mut seen = Vec::new();
    for record in records {
        let Record::Set { leg, key, value } = record else {
            continue;
        };
        if key.as_str() != LOCAL_FORWARD || !builtin.contains(&leg) {
            continue;
        }
        let port =
            local_forward_port(value.as_str()).ok_or_else(|| PortError::Unparsable(leg.clone()))?;
        // Compared as numbers: Bash compared the digits as written, so
        // `8080` and `08080` passed as different ports.
        if seen.contains(&port) {
            return Err(PortError::Duplicate(port));
        }
        seen.push(port);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
