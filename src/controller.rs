//! Controller and lifecycle policy. Kernel and tmux evidence remain the
//! authority for signals, even when a driver supplies its own status.

use crate::config::{Identifier, keyword};
use crate::digest;
use crate::driver;
use crate::driver::ettun::traffic::Traffic;
use crate::process::{self, ProcessTable, System};
use crate::runtime::control::{self, Control, Desired, Phase, Probe};
use crate::runtime::generation::{self, MANIFEST_FILE};
use crate::runtime::lock::{self, LifecycleLock, LockError};
use crate::runtime::pointer::{self, Published};
use crate::runtime::{self, PointerKind, RuntimeError, records};
use crate::tmux::evidence::{self, Binding, EvidenceError};
use crate::tmux::pane::{self, Liveness, VerifyError};
use crate::tmux::replace as tmux_replace;
use crate::tmux::stop::{self, Bound, StopError};
use crate::tmux::{PaneId, Server, session};
use crate::trust::TrustContext;
use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

pub mod replace;
pub mod report;
mod schedule;
mod startup;
mod teardown;

pub use startup::{
    ACTIVATED, ActivationTiming, HealthTiming, Ready, run, wait_for_activation, wait_ready,
};

/// A driver's report never supplies authority to signal a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverLiveness {
    /// The driver reports its transport live.
    Live,
    /// The driver reports its transport down.
    Down,
    /// The optional operation is unsupported; use verified pane liveness.
    Unsupported,
}

/// An external-driver process or protocol failure.
pub type DriverError = Box<dyn std::error::Error + Send + Sync>;

/// Controller operations on the already-prepared external driver snapshot.
pub trait ExternalDrivers {
    /// Optionally refine the status of a verified live transport pane.
    fn liveness(&self, leg: DriverLeg<'_>, pane: PaneId) -> Result<DriverLiveness, DriverError>;

    /// Ask the driver to retire resources. Called before and after the
    /// verified teardown. Failure is advisory and does not veto cleanup.
    /// If preparation stopped before snapshot publication, do nothing.
    fn cleanup(&self, leg: DriverLeg<'_>, pane: Option<PaneId>) -> Result<(), DriverError>;
}

/// The exact generation, leg, and driver the controller resolved from the
/// authenticated manifest, suitable for composing a driver invocation.
#[derive(Clone, Copy, Debug)]
pub struct DriverLeg<'a> {
    /// The authenticated generation and digest.
    pub published: &'a Published,
    /// The declared name of the leg.
    pub leg: &'a Identifier,
    /// The declared name of its driver.
    pub driver: &'a Identifier,
}

impl DriverLeg<'_> {
    /// The immutable snapshot's manifest path.
    pub fn manifest(self) -> PathBuf {
        self.published.generation.join(MANIFEST_FILE)
    }

    /// The prepared leg's private directory.
    pub fn runtime(self) -> PathBuf {
        self.published
            .generation
            .join(evidence::LEGS_DIR)
            .join(self.leg.as_str())
    }
}

macro_rules! result_words {
    ($(#[$meta:meta])* $name:ident { $($(#[$docs:meta])* $variant:ident => $text:literal),+ }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum $name { $($(#[$docs])* $variant),+ }
        impl $name {
            /// The CLI's stable status vocabulary.
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }

            /// The status command reports unowned sessions with exit 1.
            pub const fn exit_code(self) -> u8 {
                if matches!(self, Self::UnownedSession) { 1 } else { 0 }
            }
        }
    };
}

result_words! {
    /// Overall status, distinct from ownership inspection errors.
    Status {
        /// No generation or named private session.
        Stopped => "stopped",
        /// Start has not committed an active generation.
        Starting => "starting",
        /// Stop intent has been committed.
        Stopping => "stopping",
        /// At least one observed leg is down, or there is no leg evidence.
        Down => "down",
        /// The legs are live but the controller is not.
        ControllerDown => "controller-down",
        /// The legs and controller are live with no conclusive probe.
        LiveUnverified => "live/unverified",
        /// All required probes passed.
        Healthy => "healthy",
        /// At least one required probe failed.
        Degraded => "degraded",
        /// A session or legacy generation has no native ownership proof.
        UnownedSession => "unowned-session"
    }
}

result_words! {
    /// The outcome of normal state recovery with the lifecycle lock held.
    Recovery {
        /// Nothing remains to stop.
        Stopped => "stopped",
        /// The published generation is not being stopped.
        Active => "active",
        /// A pending generation was rolled back.
        PendingRolledBack => "pending-rolled-back",
        /// State without native ownership proof was left untouched.
        UnownedSession => "unowned-session"
    }
}

/// A controller operation did not have the evidence or resources it needed.
#[derive(Debug)]
pub enum Error {
    /// An authenticated runtime record could not be used.
    Runtime(RuntimeError),
    /// The lifecycle lock was not acquired or was replaced while held.
    Lock(LockError),
    /// A leg or state path could not be inspected.
    Inspect(PathBuf, io::Error),
    /// The manifest cannot be used as a declaration of transports.
    Manifest,
    /// The generation is not known to use this runtime format.
    LegacyGeneration,
    /// The specified pointer no longer names this generation.
    PointerChanged(PointerKind),
    /// A recorded pane could not be authenticated.
    Pane(VerifyError),
    /// Its durable pane record could not be read.
    Evidence(EvidenceError),
    /// A process scope was not safe to stop.
    Stop(StopError),
    /// Pane evidence changed while a cleanup hook ran.
    EvidenceChanged,
    /// An external driver could not report liveness.
    DriverLiveness(Identifier, DriverError),
    /// Forced replacement could not safely clear its selected tmux session.
    ForceSession(crate::tmux::TmuxError),
    /// Forced replacement could not remove a path in its private state.
    ForceState(PathBuf, io::Error),
    /// Forced replacement could not clear a desired listener.
    ForcePort(driver::listeners::EvictError),
    /// Invalid controller activation timing.
    ActivationTiming,
    /// Invalid health-loop timing.
    HealthTiming,
    /// The boot handshake was refused.
    Boot(BootError),
    /// The boot handshake exceeded its maximum tick count.
    ActivationTimeout,
    /// The controller stopped before producing valid ready evidence.
    Readiness,
    /// The running control named a different controller lifetime.
    ControllerChanged,
    /// Report output was not accepted by the caller's writer.
    Output(io::Error),
    /// The active binding changed during report composition.
    ReportChanged(&'static str),
    /// The pane evidence and tmux location disagree.
    InspectionChanged,
    /// A verified live pane has no reportable tmux location.
    InspectionLocation,
    /// No native active session was available for attach.
    AttachUnavailable(Option<RuntimeError>),
    /// tmux did not confirm that it focused this generation's pane.
    AttachFocus(crate::tmux::TmuxError),
    /// tmux could not run a replacement in the leg's pane.
    Respawn(crate::tmux::TmuxError),
    /// The replacement in the leg's pane could not be recorded.
    Record(pane::RecordError),
}

/// Why a controller could not take part in its boot handshake.
#[derive(Debug)]
pub enum BootError {
    /// Pending no longer contains the expected binding.
    PendingChanged,
    /// An active pointer names a different generation.
    OtherActive,
    /// Control does not permit the controller to boot.
    Phase,
    /// The activation was canceled before it could finish.
    Cancelled,
    /// A running control named another controller.
    OtherController,
    /// The current controller's lifetime could not be inspected.
    Identity,
    /// Another controller already produced readiness evidence.
    ReadyExists,
    /// Readiness evidence could not be stored.
    Publish(io::Error),
    /// The boot dependencies could not be authenticated.
    State(Box<Error>),
}

impl Error {
    /// Map the operation failure to its established command status.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Lock(err) => err.status(),
            Self::ActivationTimeout => 75,
            Self::HealthTiming => 64,
            Self::ActivationTiming | Self::Boot(_) | Self::Readiness => 1,
            Self::ForceSession(_) | Self::ForceState(..) | Self::ForcePort(_) => 1,
            Self::Output(_) | Self::AttachUnavailable(_) | Self::AttachFocus(_) => 1,
            _ => 74,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime(err) => err.fmt(f),
            Self::Lock(err) => err.fmt(f),
            Self::Inspect(path, err) => write!(f, "cannot inspect {}: {err}", path.display()),
            Self::Manifest => f.write_str("generation manifest cannot identify its legs"),
            Self::LegacyGeneration => f.write_str("generation is not owned by this runtime"),
            Self::PointerChanged(kind) => write!(f, "{kind} generation changed"),
            Self::Pane(err) => write!(f, "pane ownership cannot be verified: {err}"),
            Self::Evidence(err) => err.fmt(f),
            Self::Stop(err) => err.fmt(f),
            Self::EvidenceChanged => f.write_str("pane evidence changed during driver cleanup"),
            Self::DriverLiveness(leg, err) => {
                write!(f, "driver liveness check failed for {leg}: {err}")
            }
            Self::ForceSession(err) => {
                write!(f, "force reset cannot remove residual tmux session: {err}")
            }
            Self::ForceState(path, err) => {
                write!(f, "force reset cannot remove {}: {err}", path.display())
            }
            Self::ForcePort(err) => err.fmt(f),
            Self::ActivationTiming => f.write_str("invalid controller timing configuration"),
            Self::HealthTiming => f.write_str("invalid health timing configuration"),
            Self::Boot(reason) => match reason {
                BootError::PendingChanged => {
                    f.write_str("pending generation changed during controller boot")
                }
                BootError::OtherActive => f.write_str("another generation became active"),
                BootError::Phase => f.write_str("controller cannot become ready in this phase"),
                BootError::Cancelled => f.write_str("controller boot was cancelled"),
                BootError::OtherController => {
                    f.write_str("running control names another controller")
                }
                BootError::Identity => f.write_str("cannot identify the controller process"),
                BootError::ReadyExists => {
                    f.write_str("controller readiness evidence already exists")
                }
                BootError::Publish(err) => {
                    write!(f, "cannot publish controller readiness evidence: {err}")
                }
                BootError::State(err) => err.fmt(f),
            },
            Self::ActivationTimeout => f.write_str("controller activation timed out"),
            Self::Readiness => {
                f.write_str("controller did not become ready with the recorded pane identity")
            }
            Self::ControllerChanged => {
                f.write_str("running control no longer names this controller")
            }
            Self::Output(err) => write!(f, "cannot write output: {err}"),
            Self::ReportChanged(operation) => {
                write!(f, "active generation changed during {operation}")
            }
            Self::InspectionChanged => f.write_str("tmux pane state changed during inspection"),
            Self::InspectionLocation => f.write_str("live tmux pane location is unavailable"),
            Self::AttachUnavailable(Some(err)) => err.fmt(f),
            Self::AttachUnavailable(None) => f.write_str("no active session"),
            Self::AttachFocus(err) => err.fmt(f),
            Self::Respawn(err) => write!(f, "cannot reuse the leg's pane: {err}"),
            Self::Record(err) => write!(f, "cannot record the leg's new process: {err}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Runtime(err) => Some(err),
            Self::Lock(err) => Some(err),
            Self::Inspect(_, err) | Self::ForceState(_, err) => Some(err),
            Self::Pane(err) => Some(err),
            Self::Evidence(err) => Some(err),
            Self::Stop(err) => Some(err),
            Self::DriverLiveness(_, err) => Some(err.as_ref()),
            Self::ForceSession(err) => Some(err),
            Self::ForcePort(err) => Some(err),
            Self::Boot(BootError::Publish(err)) => Some(err),
            Self::Boot(BootError::State(err)) => Some(err.as_ref()),
            Self::Output(err) => Some(err),
            Self::AttachFocus(err) | Self::Respawn(err) => Some(err),
            Self::Record(err) => Some(err),
            Self::AttachUnavailable(Some(err)) => Some(err),
            _ => None,
        }
    }
}

impl From<RuntimeError> for Error {
    fn from(err: RuntimeError) -> Self {
        Self::Runtime(err)
    }
}

impl From<StopError> for Error {
    fn from(err: StopError) -> Self {
        Self::Stop(err)
    }
}

/// The private tmux and runtime context shared by foreground lifecycle
/// commands. The driver's ABI implementation is the only injected policy.
pub struct Controller<'a, D: ?Sized> {
    /// The runtime root where pointers live.
    pub root: &'a Path,
    /// The explicitly selected private tmux server.
    pub server: &'a Server,
    /// The exact session name used for read-only discovery and forced replacement.
    pub session_name: &'a Identifier,
    /// The user and platform that may own runtime state.
    pub trust: &'a TrustContext,
    /// The stop and revalidation retry bound.
    pub bound: Bound,
    /// External-driver operations on generation-owned snapshots.
    pub drivers: &'a D,
}

/// A successful all-live batch can also supply the built-in pane states
/// for the same point-in-time status report, without querying tmux again.
struct StatusRead {
    state: Status,
    all_live_from_batch: bool,
}

impl From<Status> for StatusRead {
    fn from(state: Status) -> Self {
        Self {
            state,
            all_live_from_batch: false,
        }
    }
}

/// Exclusive authority to perform foreground runtime transitions. Holds
/// the same flock for every operation in one CLI invocation.
pub struct Locked<'ctl, 'a, D: ?Sized> {
    controller: &'ctl Controller<'a, D>,
    lock: LifecycleLock,
}

impl<'a, D: ExternalDrivers + ?Sized> Controller<'a, D> {
    /// Acquire this controller's root lock before any state mutation,
    /// briefly retrying a controller's in-flight probe publication.
    pub fn lock(&self) -> Result<Locked<'_, 'a, D>, Error> {
        Ok(Locked {
            controller: self,
            lock: lock::acquire_briefly(self.root, self.trust).map_err(Error::Lock)?,
        })
    }

    /// Read the current state without updating control or trusting a pane name.
    pub fn status(&self) -> Result<Status, Error> {
        if fs::symlink_metadata(self.root).is_ok_and(|meta| meta.is_dir()) {
            if let Some(active) = optional_pointer(self.root, PointerKind::Active, self.trust)? {
                return self.active_status(&active, &System).map(|read| read.state);
            }
        }
        self.inactive_status()
    }

    fn inactive_status(&self) -> Result<Status, Error> {
        if fs::symlink_metadata(self.root).is_ok_and(|meta| meta.is_dir()) {
            if let Some(pending) = optional_pointer(self.root, PointerKind::Pending, self.trust)? {
                if !generation::is_native(&pending.generation) {
                    return Ok(Status::UnownedSession);
                }
                return Ok(match read_control(&pending, self.trust)?.phase {
                    Phase::Stopping => Status::Stopping,
                    Phase::Running | Phase::Preparing => Status::Starting,
                });
            }
        }
        Ok(if session::named_exists(self.server, self.session_name) {
            Status::UnownedSession
        } else {
            Status::Stopped
        })
    }

    fn active_status(
        &self,
        active: &Published,
        table: &impl ProcessTable,
    ) -> Result<StatusRead, Error> {
        if !generation::is_native(&active.generation) {
            return Ok(Status::UnownedSession.into());
        }
        let state = read_control(active, self.trust)?;
        match (state.phase, state.desired) {
            (Phase::Preparing, _) => return Ok(Status::Starting.into()),
            (Phase::Stopping, _) | (Phase::Running, Desired::Stopped) => {
                return Ok(Status::Stopping.into());
            }
            (Phase::Running, Desired::Running) => {}
        }
        let manifest = manifest(active)?;
        let legs = legs(&manifest)?;
        let panes = transport_panes(&active.generation, &legs)?;
        // An external liveness hook can change the next pane before it is
        // read. Keep the ordered observations for any such generation.
        let all_live_from_batch = panes.len() > 1
            && panes.len() == legs.len()
            && legs
                .iter()
                .all(|(_, driver)| driver::is_builtin(driver.as_str()))
            && pane::all_live_for_status(
                self.server,
                table,
                &panes
                    .iter()
                    .map(|(path, _, _)| bind(active, path))
                    .collect::<Vec<_>>(),
                self.trust,
            );
        let mut all_live = !panes.is_empty();
        for (path, leg, driver) in panes.iter().filter(|_| !all_live_from_batch) {
            let binding = bind(active, path);
            match self.pane_liveness(&binding, table)? {
                Liveness::Down => all_live = false,
                Liveness::Live if !driver::is_builtin(driver.as_str()) => {
                    let recorded = evidence::read(&binding, self.trust).map_err(Error::Evidence)?;
                    let driver_leg = DriverLeg {
                        published: active,
                        leg,
                        driver,
                    };
                    let liveness = self.external_liveness(driver_leg, recorded.pane)?;
                    all_live &= liveness != DriverLiveness::Down;
                }
                Liveness::Live => {}
            }
        }
        if !all_live {
            return Ok(Status::Down.into());
        }
        let alive = state
            .controller_pid
            .zip(state.controller_start.as_ref())
            .is_some_and(|(pid, start)| {
                table.signalable(pid)
                    && table.inspect(pid).ok().flatten().is_some_and(|process| {
                        !process.is_inert() && process.start.as_ref() == Some(start)
                    })
            });
        let state = match (alive, state.probe) {
            (false, _) => Status::ControllerDown,
            (true, Probe::Passing) => Status::Healthy,
            (true, Probe::Failing) => Status::Degraded,
            (true, Probe::Unknown | Probe::Undeclared) => Status::LiveUnverified,
        };
        Ok(StatusRead {
            state,
            all_live_from_batch,
        })
    }

    /// Whether a recorded pane lives. While its process is being replaced, its
    /// evidence describes the one before, and the leg is down.
    fn pane_liveness(
        &self,
        binding: &Binding,
        table: &impl ProcessTable,
    ) -> Result<Liveness, Error> {
        let recorded = evidence::read(binding, self.trust).ok();
        let verify = || pane::verify(self.server, table, binding, self.trust);
        match verify() {
            Err(_) if tmux_replace::in_progress(binding, self.trust) => Ok(Liveness::Down),
            // The replacement was completed while this looked.
            Err(_) if evidence::read(binding, self.trust).ok() != recorded => {
                verify().map_err(Error::Pane)
            }
            result => result.map_err(Error::Pane),
        }
    }

    fn external_liveness(&self, leg: DriverLeg<'_>, pane: PaneId) -> Result<DriverLiveness, Error> {
        self.drivers
            .liveness(leg, pane)
            .map_err(|err| Error::DriverLiveness(leg.leg.clone(), err))
    }
}

impl<D: ExternalDrivers + ?Sized> Locked<'_, '_, D> {
    /// Release the lock and verify that no other process replaced its inode.
    pub fn release(self) -> Result<(), Error> {
        self.lock.release().map_err(Error::Lock)
    }

    /// Resume committed stop or roll back a preparation interrupted before
    /// active publication. An active/pending pair naming one generation
    /// represents a completed activation, not a stop.
    pub fn recover(&self) -> Result<Recovery, Error> {
        self.lock.ensure_current().map_err(Error::Lock)?;
        let Controller {
            root,
            trust,
            server,
            session_name,
            ..
        } = self.controller;
        let active = optional_pointer(root, PointerKind::Active, trust)?;
        let pending = optional_pointer(root, PointerKind::Pending, trust)?;
        if active
            .iter()
            .chain(pending.iter())
            .any(|entry| !generation::is_native(&entry.generation))
        {
            return Ok(Recovery::UnownedSession);
        }
        if let Some(pending) = pending {
            if active.as_ref() == Some(&pending) {
                pointer::remove(
                    root,
                    PointerKind::Pending,
                    &pending.generation,
                    pending.digest,
                    trust,
                )?;
            } else {
                self.stop_generation(PointerKind::Pending, &pending)?;
                return Ok(Recovery::PendingRolledBack);
            }
        }
        if let Some(active) = active {
            let state = read_control(&active, trust)?;
            if (state.phase, state.desired) == (Phase::Stopping, Desired::Stopped) {
                self.stop_generation(PointerKind::Active, &active)?;
                return Ok(Recovery::Stopped);
            }
            return Ok(Recovery::Active);
        }
        Ok(if session::named_exists(server, session_name) {
            Recovery::UnownedSession
        } else {
            Recovery::Stopped
        })
    }

    /// Stop exactly the generation named by the specified pointer. Scope
    /// prevalidation protects every recorded transport before any optional
    /// driver is allowed to clean up.
    pub fn stop_generation(&self, kind: PointerKind, published: &Published) -> Result<(), Error> {
        self.stop_with(kind, published, &System, &System)
    }
}

/// Look for a path without following a final symlink. Only the actual
/// absence of a directory entry can be skipped, never permission errors.
fn present(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(Error::Inspect(path.to_owned(), err)),
    }
}

fn optional_pointer(
    root: &Path,
    kind: PointerKind,
    trust: &TrustContext,
) -> Result<Option<Published>, Error> {
    if present(&root.join(kind.as_str()))? {
        Ok(Some(pointer::read(root, kind, trust)?))
    } else {
        Ok(None)
    }
}

fn read_control(published: &Published, trust: &TrustContext) -> Result<Control, Error> {
    Ok(control::read(
        &published.generation,
        published.digest,
        trust,
    )?)
}

/// The traffic of every leg whose driver can tell, in manifest order.
fn traffic(published: &Published, legs: &[(Identifier, Identifier)]) -> Vec<Traffic> {
    legs.iter()
        .filter(|(_, driver)| driver.as_str() == driver::ETTUN)
        .map(|(leg, _)| {
            let runtime = published.generation.join(evidence::LEGS_DIR);
            Traffic::read(&runtime.join(leg.as_str()))
        })
        .collect()
}

/// What the checks and the tunnels say together. A local check can pass
/// without a network, so it proves nothing while the far side is quiet; and an
/// answer is proof even for a leg without a check, such as a reverse one.
fn with_traffic(checks: Probe, traffic: &[Traffic]) -> Probe {
    let any = |wanted: fn(&Traffic) -> bool| traffic.iter().any(wanted);
    if checks == Probe::Failing || any(|t| matches!(t, Traffic::Silent(_))) {
        Probe::Failing
    } else if any(|t| *t != Traffic::Answered) {
        Probe::Unknown
    } else if checks == Probe::Undeclared && !traffic.is_empty() {
        Probe::Passing
    } else {
        checks
    }
}

/// Bind the evidence lookup to the exact generation this operation read.
fn bind<'a>(published: &'a Published, path: &'a Path) -> Binding<'a> {
    Binding {
        generation: &published.generation,
        digest: published.digest,
        path,
    }
}

/// Use the bytes we authenticate, not a second read of the mutable path
/// after checking its digest.
fn manifest(published: &Published) -> Result<Vec<u8>, Error> {
    let path = published.generation.join(MANIFEST_FILE);
    let contents = runtime::read_regular(&path).map_err(|_| Error::Manifest)?;
    if digest::sha256(&contents) != published.digest {
        return Err(Error::Manifest);
    }
    Ok(contents)
}

fn legs(manifest: &[u8]) -> Result<Vec<(Identifier, Identifier)>, Error> {
    let mut legs = Vec::new();
    for line in records::lines(manifest) {
        let [kind, leg, driver, extra] = records::fields::<4>(line);
        if kind != keyword::LEG.as_bytes() {
            continue;
        }
        let parse = |bytes| std::str::from_utf8(bytes).ok().and_then(Identifier::parse);
        let (leg, driver) = parse(leg).zip(parse(driver)).ok_or(Error::Manifest)?;
        if !extra.is_empty() || legs.iter().any(|(other, _)| other == &leg) {
            return Err(Error::Manifest);
        }
        legs.push((leg, driver));
    }
    Ok(legs)
}

/// Enumerate the same evidence set the session remover sees, but exclude
/// the controller pane (killed only when the entire session is removed).
/// An undeclared leg cannot silently escape prevalidation.
fn transport_panes<'a>(
    generation: &Path,
    legs: &'a [(Identifier, Identifier)],
) -> Result<Vec<(PathBuf, &'a Identifier, &'a Identifier)>, Error> {
    let mut paths = stop::evidence_paths(generation)?;
    paths.pop(); // The controller record is always appended last.
    let mut transports = Vec::new();
    for path in paths {
        let id = path
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str());
        match fs::symlink_metadata(&path) {
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(err) => return Err(Error::Inspect(path, err)),
            Ok(_) => {}
        }
        let Some((leg, driver)) = legs.iter().find(|(leg, _)| Some(leg.as_str()) == id) else {
            return Err(Error::Manifest);
        };
        transports.push((path, leg, driver));
    }
    Ok(transports)
}

#[cfg(test)]
mod tests;
