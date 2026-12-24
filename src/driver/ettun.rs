//! The ettun driver: an external tunnel provider that relays forwards
//! through a VIA host over a transport (stock ET by default), pinned for
//! every launch. This ports the ettun half of `drivers.sh`,
//! `ettun-gate.sh`, and `ettun-et-gate.sh`.

pub mod argv;
pub mod dependencies;
pub mod gate;
pub mod prepare;
pub mod slot;
pub mod traffic;

#[cfg(test)]
mod tests;

/// The generation runtime's ettun files. One owner for the names keeps
/// preparation and the gates that read them back aligned.
pub mod files {
    /// The trusted source record for the engine.
    pub const SOURCE: &str = "ettun-source";
    /// The engine's optional contracts, one per line.
    pub const ENGINE_CAPABILITIES: &str = "ettun-capabilities";
    /// The generation's executable snapshot.
    pub const ENGINE: &str = "ettun-engine";
    /// The provider arguments, each on its own line.
    pub const ARGV: &str = "ettun-argv";
    /// The adapter selected by the manifest, empty for stock ET.
    pub const TRANSPORT: &str = "ettun-transport";
    /// The trusted source record for the selected adapter.
    pub const ADAPTER_SOURCE: &str = "ettun-transport-source";
    /// The private adapter snapshot.
    pub const ADAPTER: &str = "ettun-transport-exec";
    /// Capabilities from the selected adapter.
    pub const ADAPTER_CAPABILITIES: &str = "ettun-transport-capabilities";
    /// Capabilities re-queried from the private adapter snapshot.
    pub const SNAPSHOT_CAPABILITIES: &str = "ettun-transport-snapshot-capabilities";
    /// The trusted source record for stock ET when no adapter was selected.
    pub const ET_SOURCE: &str = "ettun-et-source";
    /// The private temporary directory the provider runs with.
    pub const TMP: &str = "ettun-tmp";
    /// Why the outer gate refused a launch.
    pub const DRIFT: &str = "ettun-drift";
    /// Why the nested stock ET gate refused a launch.
    pub const ET_DRIFT: &str = "ettun-et-drift";
    /// The outer provider gate entrypoint.
    pub const GATE: &str = "ettun-gate";
    /// The nested stock ET gate entrypoint.
    pub const ET_GATE: &str = "ettun-et-gate";
    /// The assigned remote port slot.
    pub const SLOT: &str = "ettun-remote-port-slot-v1";
}
