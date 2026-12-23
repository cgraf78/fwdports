//! Stage a fully validated, generation-local engine and transport before
//! the CLI may create a pane or hand its terminal to a driver.

use super::argv::{self, Route};
use super::dependencies::{self, Capabilities, Pinned, ResolveError};
use super::{files, slot};
use crate::config::{Identifier, Record};
use crate::digest::{self, Sha256};
use crate::driver::et::{self, bootstrap};
use crate::driver::keys::LOCAL_FORWARD;
use crate::driver::listeners::{self, Preflight};
use crate::driver::{Commands, record, ssh};
use crate::fileio::{self, PublishError};
use crate::snapshot::SnapshotError;
use crate::trust::{self, TrustContext};
use std::fmt;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::{Command, ExitStatus};

const INTERACTIVE: &str = "fwdports-prepare-v1";
const INTERACTIVE_FLAG: &str = "--fwdports-prepare-v1";

/// The selected leg and its effective target input.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    /// The full configuration, including fixed ports declared by other legs.
    pub records: &'a [Record],
    /// The leg being prepared.
    pub leg: &'a Identifier,
    /// Optional command-line replacement for the configured VIA host.
    pub override_host: Option<&'a str>,
}

/// The generation entrypoints the caller needs to publish.
#[derive(Clone, Copy, Debug)]
pub enum Prepared {
    /// Run the generation-owned stock ET and SSH gates.
    StockEt,
    /// Run the manifested, snapshotted custom transport.
    Adapter,
}

impl Prepared {
    /// Whether the generation needs the stock ET entrypoints.
    pub fn stock_et(self) -> bool {
        matches!(self, Self::StockEt)
    }
}

/// The typed stage that refused a leg before it could be launched.
#[derive(Debug)]
pub enum Error {
    /// The engine or adapter is not usable.
    Resolve(ResolveError),
    /// The resolved leg falls outside the provider grammar.
    Route(argv::InvalidRoute),
    /// The stock ET path needs a target it can safely parse.
    StockTarget,
    /// The SSH route selects an alias the ettun provider cannot use.
    StockJump,
    /// The shim cannot be addressed as a single PATH entry.
    UnrecordablePath,
    /// Stock ET resolution failed.
    Et(et::ResolveError),
    /// OpenSSH dependency checking failed.
    Ssh(ssh::Unresolved),
    /// Stock ET's SSH gates could not be bound.
    Bootstrap(bootstrap::BootstrapError),
    /// The manifest could not be assigned another remote slot.
    Slot(slot::SlotError),
    /// The declared local forward cannot bind safely.
    Port(listeners::PortError),
    /// A private artifact could not be published.
    Publish(&'static str, PublishError),
    /// The engine or adapter snapshot could not be made.
    Copy(dependencies::Source, SnapshotError),
    /// The adapter advertised different capabilities after it was pinned.
    CapabilityDrift,
    /// A runtime directory could not be created or checked.
    Runtime(io::Error),
    /// A prepared adapter needed for terminal interaction is unavailable.
    AdapterUnavailable,
    /// The prepared foreground operation could not be executed.
    Interactive(io::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Resolve(err) => err.fmt(f),
            Self::Route(err) => err.fmt(f),
            Self::StockTarget => f.write_str(
                "ettun default ET host is unsupported; select a validated transport adapter",
            ),
            Self::StockJump => f.write_str("ettun default ET jump host is unsupported"),
            Self::UnrecordablePath => {
                f.write_str("ET shim directory cannot be represented on PATH")
            }
            Self::Et(err) => err.fmt(f),
            Self::Ssh(err) => err.fmt(f),
            Self::Bootstrap(err) => err.fmt(f),
            Self::Slot(err) => err.fmt(f),
            Self::Port(err) => err.fmt(f),
            Self::Publish(record, err) => write!(f, "cannot publish {record}: {err}"),
            Self::Copy(kind, err) => write!(f, "{kind} snapshot failed: {err}"),
            Self::CapabilityDrift => {
                f.write_str("ettun transport adapter capabilities changed during snapshot")
            }
            Self::Runtime(err) => write!(f, "cannot prepare ettun runtime: {err}"),
            Self::AdapterUnavailable => {
                f.write_str("prepared ettun transport adapter is unavailable")
            }
            Self::Interactive(err) => write!(
                f,
                "cannot run ettun transport adapter foreground preparation: {err}"
            ),
        }
    }
}

impl std::error::Error for Error {}

enum Transport {
    Stock(et::Et),
    Adapter(Pinned, Capabilities),
}

/// Check replacement dependencies without touching a live generation, its
/// listeners, or the user's terminal. Preparation repeats the checks to bind
/// the actual executables used by the replacement.
pub fn check_dependencies(
    request: Request<'_>,
    commands: &dependencies::Commands,
    builtins: &Commands,
    ctx: &TrustContext,
) -> Result<(), Error> {
    dependencies::engine(&commands.engine, ctx).map_err(Error::Resolve)?;
    let route = route(request)?;
    if let Transport::Stock(_) = transport(&route, commands, builtins, ctx)? {
        builtins.openssh(ctx).map_err(Error::Ssh)?;
    }
    Ok(())
}

/// Prepare launch records, snapshots, and nested ET configuration. The
/// caller owns the candidate runtime transaction and publishes the runnable
/// entrypoints only after every leg has passed preparation.
pub fn prepare(
    request: Request<'_>,
    manifest_digest: &Sha256,
    runtime: &Path,
    commands: &dependencies::Commands,
    builtins: &Commands,
    ctx: &TrustContext,
    ports: Preflight<'_>,
) -> Result<Prepared, Error> {
    if !runtime.is_absolute() || !trust::is_real_dir(runtime) {
        return Err(Error::Runtime(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute, real directory",
        )));
    }
    let (engine, contracts) =
        dependencies::engine(&commands.engine, ctx).map_err(Error::Resolve)?;
    engine
        .publish(&runtime.join(files::SOURCE))
        .map_err(|e| Error::Publish(files::SOURCE, e))?;
    publish(runtime, files::ENGINE_CAPABILITIES, contracts.bytes())?;
    let route = route(request)?;
    publish(
        runtime,
        files::TRANSPORT,
        route.transport.map_or_else(Vec::new, line),
    )?;
    let remote_slot = slot::assign(request.records, manifest_digest, request.leg.as_str())
        .map_err(Error::Slot)?;
    publish(runtime, files::SLOT, line(&remote_slot.to_string()))?;
    let transport = transport(&route, commands, builtins, ctx)?;
    let mut jump = None;
    match &transport {
        Transport::Stock(et) => {
            let bin = runtime.join(et::files::BIN_DIR);
            if !et::gate::path_entry(&bin) {
                return Err(Error::UnrecordablePath);
            }
            et.publish(&runtime.join(files::ET_SOURCE))
                .map_err(|e| Error::Publish(files::ET_SOURCE, e))?;
            publish(runtime, et::files::TARGET, line(route.via))?;
            if let Some(plan) =
                bootstrap::prepare(runtime, route.via, builtins, ctx).map_err(Error::Bootstrap)?
            {
                // SSH accepted the selector. Reject it here if the outer
                // provider will refuse it; tmux must never start a leg with
                // an unusable prepared argv.
                if !argv::jump_host(&plan.jump_selector) {
                    return Err(Error::StockJump);
                }
                jump = Some(plan.jump_selector);
            }
            for dir in [bin, runtime.join(et::files::TMP_DIR)] {
                private_dir(&dir).map_err(Error::Runtime)?;
            }
        }
        Transport::Adapter(adapter, capabilities) => {
            adapter
                .publish(&runtime.join(files::ADAPTER_SOURCE))
                .map_err(|e| Error::Publish(files::ADAPTER_SOURCE, e))?;
            publish(runtime, files::ADAPTER_CAPABILITIES, capabilities.bytes())?;
        }
    }
    publish(
        runtime,
        files::ARGV,
        line(&route.arguments(jump.as_deref()).join("\n")),
    )?;
    for record in request.records {
        if let Record::Set { leg, key, value } = record {
            if leg == request.leg && key.as_str() == LOCAL_FORWARD {
                ports.spec(value.as_str()).map_err(Error::Port)?;
            }
        }
    }
    engine
        .snapshot(&runtime.join(files::ENGINE), ctx)
        .map_err(|e| Error::Copy(dependencies::Source::Engine, e))?;
    private_dir(&runtime.join(files::TMP)).map_err(Error::Runtime)?;
    match transport {
        Transport::Stock(_) => Ok(Prepared::StockEt),
        Transport::Adapter(adapter, capabilities) => {
            let path = runtime.join(files::ADAPTER);
            adapter
                .snapshot(&path, ctx)
                .map_err(|e| Error::Copy(dependencies::Source::Adapter, e))?;
            let pinned = dependencies::probe_adapter(&path).map_err(Error::Resolve)?;
            publish(runtime, files::SNAPSHOT_CAPABILITIES, pinned.bytes())?;
            if capabilities != pinned {
                return Err(Error::CapabilityDrift);
            }
            Ok(Prepared::Adapter)
        }
    }
}

/// Run the opt-in foreground preparation with the user's terminal and return
/// its status unchanged. Call this after every leg is validated but before
/// creating tmux state.
pub fn interactive(
    manifest: &Path,
    leg: &Identifier,
    runtime: &Path,
) -> Result<Option<ExitStatus>, Error> {
    let cap_path = runtime.join(files::ADAPTER_CAPABILITIES);
    // A stock ET generation has no adapter record.
    if !present(&cap_path) {
        return Ok(None);
    }
    let caps = crate::runtime::read_regular(&cap_path).map_err(|_| Error::AdapterUnavailable)?;
    let caps = Capabilities::parse(&caps).map_err(Error::Resolve)?;
    if !caps.has(INTERACTIVE) {
        return Ok(None);
    }
    let path = runtime.join(files::ADAPTER);
    let (_, _, digest) = record::executable(&runtime.join(files::ADAPTER_SOURCE))
        .ok_or(Error::AdapterUnavailable)?;
    let digest = digest
        .as_deref()
        .and_then(Sha256::from_hex)
        .ok_or(Error::AdapterUnavailable)?;
    if !trust::is_real_dir(runtime)
        || !fs::symlink_metadata(manifest).is_ok_and(|m| m.is_file())
        || !snapshot_matches(&path, digest)
    {
        return Err(Error::AdapterUnavailable);
    }
    let mut command = Command::new(path);
    dependencies::scrub(&mut command)
        .arg(INTERACTIVE_FLAG)
        .arg(manifest)
        .arg(leg.as_str())
        .arg(runtime);
    crate::driver::retry_exec_busy(|| command.status())
        .map(Some)
        .map_err(Error::Interactive)
}

fn route(request: Request<'_>) -> Result<Route<'_>, Error> {
    argv::build(request.records, request.leg, request.override_host).map_err(Error::Route)
}

fn transport(
    route: &Route<'_>,
    commands: &dependencies::Commands,
    builtins: &Commands,
    ctx: &TrustContext,
) -> Result<Transport, Error> {
    if let Some(adapter) = route.transport {
        let (adapter, capabilities) =
            dependencies::adapter(adapter.as_ref(), route.requires_connect_v2(), ctx)
                .map_err(Error::Resolve)?;
        return Ok(Transport::Adapter(adapter, capabilities));
    }
    if !et::argv::safe_target(route.via) {
        return Err(Error::StockTarget);
    }
    builtins
        .eternal_terminal(&commands.et, ctx)
        .map(Transport::Stock)
        .map_err(Error::Et)
}

fn publish(runtime: &Path, name: &'static str, bytes: Vec<u8>) -> Result<(), Error> {
    fileio::publish_private(&runtime.join(name), &bytes).map_err(|err| Error::Publish(name, err))
}

fn line(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(b'\n');
    bytes
}

fn private_dir(dir: &Path) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(dir)?;
    // mkdir's requested mode is filtered by the invoking process's umask.
    fs::set_permissions(dir, Permissions::from_mode(0o700))
}

pub(super) fn present(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(err) if err.kind() == io::ErrorKind::NotFound)
}

pub(super) fn snapshot_matches(path: &Path, expected: Sha256) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
        && trust::is_executable(path)
        && digest::sha256_file(path).is_ok_and(|d| d == expected)
}
