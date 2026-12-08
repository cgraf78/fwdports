//! The ettun driver: an external tunnel provider that relays forwards
//! through a VIA host over a transport (stock ET by default), pinned for
//! every launch. This ports the ettun half of `drivers.sh`,
//! `ettun-gate.sh`, and `ettun-et-gate.sh`.

pub mod argv;
pub mod dependencies;
pub mod slot;

#[cfg(test)]
mod tests;

/// The generation runtime's ettun files. One owner for the names keeps
/// preparation and the gates that read them back aligned.
pub mod files {
    /// The assigned remote port slot.
    pub const SLOT: &str = "ettun-remote-port-slot-v1";
}
