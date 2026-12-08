//! Health policy: restart backoff and the point-in-time TCP checks a
//! profile declares.
//!
//! Backoff counts elapsed controller ticks rather than wall-clock time, so
//! a clock correction can neither skip a retry nor stretch a backoff
//! indefinitely.

use crate::config::{CheckKind, Port, keyword};
use crate::runtime::control::Probe;
use crate::runtime::records;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The longest backoff, in ticks.
pub const MAX_BACKOFF: u32 = 30;

/// How long one connection attempt may take, matching `nc -w 5`.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The ticks to wait after `failures` consecutive failures: 1, doubling
/// per failure, capped at [`MAX_BACKOFF`].
pub fn backoff(failures: u32) -> u32 {
    // 2^5 already exceeds the cap; stopping there also avoids overflow.
    (1u32 << failures.min(5)).min(MAX_BACKOFF)
}

/// Whether a TCP connection to `host` port `port` opens now. Each address
/// `host` resolves to is tried in turn, each bounded by
/// [`CONNECT_TIMEOUT`]; nothing is sent, and the connection is closed at
/// once.
pub fn probe_tcp(host: &str, port: u16) -> Probe {
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return Probe::Failing;
    };
    for address in addresses {
        if TcpStream::connect_timeout(&address, CONNECT_TIMEOUT).is_ok() {
            return Probe::Passing;
        }
    }
    Probe::Failing
}

/// Run every `check` record in `manifest`, the bytes of a generation's
/// manifest as its caller authenticated them (the controller holds them
/// bound to the manifest digest), so a check never runs from a file that
/// changed since it was verified.
///
/// Passing only when every check passes; [`Probe::Undeclared`] when the
/// profile declares none. A malformed check record counts as failing
/// rather than being skipped, so a profile cannot pass a check it never
/// ran.
pub fn probe_manifest(manifest: &[u8]) -> Probe {
    probe_records(manifest, probe_tcp)
}

/// [`probe_manifest`], with `probe` making each connection.
fn probe_records(bytes: &[u8], probe: impl Fn(&str, u16) -> Probe) -> Probe {
    let mut found = false;
    let mut failed = false;
    for line in records::lines(bytes) {
        let [kind, _leg, check_kind, host, port, _label, extra] = records::fields::<7>(line);
        if kind != keyword::CHECK.as_bytes() {
            continue;
        }
        found = true;
        // Every check runs even after one fails, as Bash's loop did, so a
        // slow check costs the same whatever its position.
        match target(check_kind, host, port, extra) {
            Some((host, port)) if probe(host, port.get()) == Probe::Passing => {}
            _ => failed = true,
        }
    }
    match (found, failed) {
        (false, _) => Probe::Undeclared,
        (true, true) => Probe::Failing,
        (true, false) => Probe::Passing,
    }
}

/// The host and port of a well-formed check record's fields, as the
/// configuration grammar writes them into the manifest.
fn target<'a>(kind: &[u8], host: &'a [u8], port: &[u8], extra: &[u8]) -> Option<(&'a str, Port)> {
    if !extra.is_empty() {
        return None;
    }
    CheckKind::parse(std::str::from_utf8(kind).ok()?)?;
    let port = Port::parse(std::str::from_utf8(port).ok()?)?;
    Some((std::str::from_utf8(host).ok()?, port))
}

#[cfg(test)]
mod tests;
