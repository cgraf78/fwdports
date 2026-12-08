//! Remote port slots: the `remote-port-slot-v1` contract that keeps the
//! listeners an ettun provider generates on both sides of its transport
//! from colliding with each other or with the profile's fixed services.
//! This ports `_fwdports_ettun_assign_remote_port_slot`.
//!
//! The provider derives every port it generates for slot `S` from
//! `49152 + S + 819 * K`, so all of them share the residue `S` modulo 819.
//! Assigning distinct slots to a profile's ettun legs, and never a slot
//! whose residue a declared forward endpoint already occupies, keeps
//! every generated listener off every other.

use crate::config::Record;
use crate::digest::Sha256;
use crate::driver::ETTUN;
use crate::driver::keys::{LOCAL_FORWARD, REMOTE_FORWARD};
use crate::driver::ports::local_forward_port;
use std::fmt;

/// How many slots the contract defines.
pub const COUNT: u16 = 819;

/// The first port of the dynamic range the provider generates ports in.
const FIRST_PORT: u32 = 49152;

/// The last port any slot can generate: `FIRST_PORT + 20 * COUNT - 1`.
/// Endpoints above it fall outside every slot's ports.
const LAST_PORT: u32 = 65531;

/// Why no slot could be assigned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SlotError {
    /// Every slot is reserved or already assigned to an earlier ettun
    /// leg.
    Exhausted,
    /// The leg is not an ettun leg of the manifest.
    UnknownLeg(String),
}

impl fmt::Display for SlotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("no remote port slot is available for ettun legs"),
            Self::UnknownLeg(leg) => {
                write!(
                    f,
                    "ettun leg is unavailable for remote port assignment: {leg}"
                )
            }
        }
    }
}

impl std::error::Error for SlotError {}

/// The slot of `leg` in the manifest whose records are `records` and
/// whose bytes hash to `manifest`.
///
/// Slots are assigned without replacement to the manifest's ettun legs in
/// declaration order, by open addressing from an origin the manifest's
/// digest picks. The result depends only on the manifest, so preparing
/// legs in any order, or one leg twice, gives the same assignment, and
/// the digest keeps one slot from being every profile's first choice.
pub fn assign(records: &[Record], manifest: &Sha256, leg: &str) -> Result<u16, SlotError> {
    let reserved = reserved(records);
    let mut used = [false; COUNT as usize];
    let mut cursor = origin(manifest);
    for record in records {
        let Record::Leg { leg: name, driver } = record else {
            continue;
        };
        if driver.as_str() != ETTUN {
            continue;
        }
        let selected = (0..COUNT)
            .map(|probe| (cursor + probe) % COUNT)
            .find(|slot| !reserved[usize::from(*slot)] && !used[usize::from(*slot)])
            .ok_or(SlotError::Exhausted)?;
        used[usize::from(selected)] = true;
        cursor = (selected + 1) % COUNT;
        if name.as_str() == leg {
            return Ok(selected);
        }
    }
    Err(SlotError::UnknownLeg(leg.to_owned()))
}

/// The slot the first 16 bits of the digest pick, as Bash read its
/// first four hex digits.
fn origin(manifest: &Sha256) -> u16 {
    let hex = manifest.to_hex();
    let prefix = u16::from_str_radix(&hex[..4], 16).expect("a digest is hex");
    prefix % COUNT
}

/// The slots whose ports a declared forward endpoint occupies.
///
/// Both ends of every forward of every leg count, whatever its driver:
/// generated listeners exist on both sides of the transport, and a
/// generated listener must not preempt a fixed service that starts later.
fn reserved(records: &[Record]) -> [bool; COUNT as usize] {
    let mut reserved = [false; COUNT as usize];
    for record in records {
        let Record::Set { key, value, .. } = record else {
            continue;
        };
        if key.as_str() != LOCAL_FORWARD && key.as_str() != REMOTE_FORWARD {
            continue;
        }
        // Bash skipped a forward whose bind port does not parse, without
        // reserving its destination either.
        let Some(source) = local_forward_port(value.as_str()) else {
            continue;
        };
        for port in [Some(source), destination_port(value.as_str())]
            .into_iter()
            .flatten()
        {
            let port = u32::from(port);
            if (FIRST_PORT..=LAST_PORT).contains(&port) {
                // The range check bounds the remainder below COUNT.
                reserved[((port - FIRST_PORT) % u32::from(COUNT)) as usize] = true;
            }
        }
    }
    reserved
}

/// The port after the spec's last `:`, when it is one to five digits
/// naming 1 to 65535 (Bash's `${value##*:}`, read in base 10).
fn destination_port(spec: &str) -> Option<u16> {
    let port = spec.rsplit(':').next().unwrap_or(spec);
    if !(1..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let value: u32 = port.parse().ok()?;
    u16::try_from(value).ok().filter(|p| *p != 0)
}

#[cfg(test)]
mod tests;
