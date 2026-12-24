//! The controller starts powerless. It may only publish its process
//! identity and wait for the matching control and active pointer before
//! running checks or mutating a published generation.

use super::schedule::{Schedule, Step};
use super::*;
use crate::health::Checks;
use crate::process::StartIdentity;
use crate::trust::{self, NodeRole};
use std::io::Write as _;
use std::num::NonZeroU64;
use std::thread;
use std::time::{Duration, Instant};

const READY_FILE: &str = "controller.ready";
const READY_KEYS: [&[u8]; 5] = [
    b"version",
    b"generation",
    b"manifest-digest",
    b"controller-pid",
    b"controller-start",
];
const ACTIVATE_SECONDS: &str = "FWDPORTS_CONTROLLER_TICK_SECONDS";
const ACTIVATE_LIMIT: &str = "FWDPORTS_CONTROLLER_MAX_TICKS";
const HEALTH_INTERVAL: &str = "FWDPORTS_HEALTH_INTERVAL_TICKS";
const HEALTH_GRACE: &str = "FWDPORTS_HEALTH_STARTUP_GRACE_TICKS";

/// The message logged when the generation activates its controller.
pub const ACTIVATED: &str = "activated";

/// Activation is checked at most this often at first.
const ACTIVATE_FAST: Duration = Duration::from_millis(25);

/// After this long, activation is checked once per tick.
const ACTIVATE_BACKOFF: Duration = Duration::from_secs(5);

/// The controller's boot polling settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActivationTiming {
    /// The controller's base period. Activation is polled faster at first.
    pub tick: Duration,
    /// How many unsuccessful checks are allowed, zero for no deadline.
    pub max_ticks: u64,
}

impl ActivationTiming {
    /// Parse decimal seconds and a decimal maximum number of ticks.
    pub fn parse(seconds: &str, max_ticks: &str) -> Result<Self, Error> {
        let tick = Bound::parse("1", seconds)
            .ok_or(Error::ActivationTiming)?
            .delay;
        let max_ticks = digits(max_ticks).ok_or(Error::ActivationTiming)?;
        Ok(Self { tick, max_ticks })
    }

    /// Apply the same unset and empty defaults as Bash.
    pub fn from_env() -> Result<Self, Error> {
        Self::parse(
            &setting(ACTIVATE_SECONDS, "1")?,
            &setting(ACTIVATE_LIMIT, "0")?,
        )
    }

    /// The pause after an unsuccessful check `elapsed` after the first.
    /// The foreground start activates within milliseconds of the ready
    /// record, so polling at the full tick would idle most of it away;
    /// a start that stalls falls back to the tick so a waiting controller
    /// does not spin.
    pub(super) fn poll(self, elapsed: Duration) -> Duration {
        if elapsed < ACTIVATE_BACKOFF {
            self.tick.min(ACTIVATE_FAST)
        } else {
            self.tick
        }
    }
}

/// The controller boot and health-loop cadence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HealthTiming {
    /// How often to poll for activation and tick while running.
    pub activation: ActivationTiming,
    /// The steady-state period between health probes after a passing or
    /// undeclared result, in ticks; a failing probe is retried about a tick
    /// later.
    pub interval_ticks: NonZeroU64,
    /// The startup grace in ticks of wall time from activation, during
    /// which a failing probe is not published.
    pub grace_ticks: u64,
}

impl HealthTiming {
    /// How long a failing probe is withheld after activation.
    pub(super) fn grace(self) -> Duration {
        let ticks = u32::try_from(self.grace_ticks).unwrap_or(u32::MAX);
        self.activation.tick.saturating_mul(ticks)
    }

    /// Read controller and health timing from the process environment.
    pub fn from_env() -> Result<Self, Error> {
        let interval = setting(HEALTH_INTERVAL, "30").map_err(|_| Error::HealthTiming)?;
        let grace = setting(HEALTH_GRACE, "5").map_err(|_| Error::HealthTiming)?;
        let interval_ticks = (!interval.starts_with('0'))
            .then(|| digits(&interval))
            .flatten()
            .and_then(NonZeroU64::new)
            .ok_or(Error::HealthTiming)?;
        let grace_ticks = digits(&grace).ok_or(Error::HealthTiming)?;
        Ok(Self {
            activation: ActivationTiming::from_env()?,
            interval_ticks,
            grace_ticks,
        })
    }
}

fn setting(var: &str, default: &str) -> Result<String, Error> {
    match std::env::var(var) {
        Ok(s) if !s.is_empty() => Ok(s),
        Ok(_) | Err(std::env::VarError::NotPresent) => Ok(default.to_owned()),
        Err(std::env::VarError::NotUnicode(_)) => Err(Error::ActivationTiming),
    }
}

fn digits(text: &str) -> Option<u64> {
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// A controller lifetime established by the read-back boot handshake.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ready {
    /// The PID of the controller in tmux.
    pub pid: u32,
    /// The birth identity of that process, not reusable with a stale PID.
    pub start: StartIdentity,
}

impl Ready {
    fn current() -> Result<Self, Error> {
        let pid = std::process::id();
        let start = process::start_identity(pid).ok_or(Error::Boot(BootError::Identity))?;
        Ok(Self { pid, start })
    }

    fn matches(&self, state: &Control) -> bool {
        state.controller_pid == Some(self.pid)
            && state.controller_start.as_ref() == Some(&self.start)
    }

    fn record(&self, published: &Published) -> Result<Vec<u8>, Error> {
        let nonce = generation::nonce(&published.generation).ok_or(Error::Readiness)?;
        Ok(records::render(
            &READY_KEYS,
            &[
                records::VERSION,
                nonce.as_bytes(),
                published.digest.to_hex().as_bytes(),
                self.pid.to_string().as_bytes(),
                self.start.as_str().as_bytes(),
            ],
        ))
    }
}

fn publish_ready(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    current: &Ready,
) -> Result<(), Error> {
    if !generation::is_native(&published.generation) {
        return Err(Error::Boot(BootError::PendingChanged));
    }
    let check_pending = || -> Result<(), Error> {
        if !optional_pointer(root, PointerKind::Pending, trust)?
            .is_some_and(|pending| pending.names(&published.generation, published.digest))
        {
            return Err(Error::Boot(BootError::PendingChanged));
        }
        let state = read_control(published, trust)?;
        if (state.phase, state.desired) != (Phase::Preparing, Desired::Running) {
            return Err(Error::Boot(BootError::Phase));
        }
        Ok(())
    };
    check_pending()?;
    let path = published.generation.join(READY_FILE);
    if present(&path)? {
        return Err(Error::Boot(BootError::ReadyExists));
    }
    let staged = runtime::stage(
        &runtime::staging_prefix(&published.generation, READY_FILE),
        &current.record(published)?,
    )
    .map_err(|err| Error::Boot(BootError::Publish(err)))?;
    check_pending()?;
    staged.persist_new(&path).map_err(|err| {
        Error::Boot(if err.kind() == io::ErrorKind::AlreadyExists {
            BootError::ReadyExists
        } else {
            BootError::Publish(err)
        })
    })
}

/// Wait for the foreground start to publish both the matching running
/// control and the active pointer. Until that happens the booting process
/// cannot do anything beyond publishing exactly one readiness record.
pub fn wait_for_activation(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    timing: ActivationTiming,
) -> Result<(), Error> {
    let current = Ready::current()?;
    activate(root, published, trust, timing, &current)
}

fn activate(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    timing: ActivationTiming,
    current: &Ready,
) -> Result<(), Error> {
    let boot = |err| match err {
        Error::Boot(_) => err,
        _ => Error::Boot(BootError::State(Box::new(err))),
    };
    publish_ready(root, published, trust, current).map_err(boot)?;
    let started = Instant::now();
    // The limit counts checks, not wall time, so it needs no division by
    // a tick that may be zero.
    let mut checks = 0u64;
    loop {
        if activated(root, published, trust, current).map_err(boot)? {
            return Ok(());
        }
        checks = checks.saturating_add(1);
        if timing.max_ticks != 0 && checks >= timing.max_ticks {
            return Err(Error::ActivationTimeout);
        }
        thread::sleep(timing.poll(started.elapsed()));
    }
}

pub(super) fn activated(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    current: &Ready,
) -> Result<bool, Error> {
    let active = || optional_pointer(root, PointerKind::Active, trust);
    if let Some(active) = active()? {
        return active_matches(&active, published, trust, current);
    }
    match optional_pointer(root, PointerKind::Pending, trust) {
        Ok(Some(pending)) if pending.names(&published.generation, published.digest) => {}
        pending => {
            // Activation publishes active and then removes pending. Both
            // probes may straddle that transition, so look for active again
            // before declaring the boot canceled.
            if let Some(active) = active()? {
                return active_matches(&active, published, trust, current);
            }
            pending?;
            return Err(Error::Boot(BootError::PendingChanged));
        }
    }
    let state = read_control(published, trust)?;
    if state.desired != Desired::Running || state.phase == Phase::Stopping {
        return Err(Error::Boot(BootError::Cancelled));
    }
    if state.phase == Phase::Running && !current.matches(&state) {
        return Err(Error::Boot(BootError::OtherController));
    }
    Ok(false)
}

fn active_matches(
    active: &Published,
    expected: &Published,
    trust: &TrustContext,
    current: &Ready,
) -> Result<bool, Error> {
    if !active.names(&expected.generation, expected.digest) {
        return Err(Error::Boot(BootError::OtherActive));
    }
    let state = read_control(expected, trust)?;
    match (state.phase, state.desired) {
        (Phase::Running, Desired::Running) if current.matches(&state) => Ok(true),
        (Phase::Running, Desired::Running) => Err(Error::Boot(BootError::OtherController)),
        (Phase::Preparing, Desired::Running) => Ok(false),
        _ => Err(Error::Boot(BootError::Cancelled)),
    }
}

/// Wait for the recorded controller pane to report its identity, and
/// verify both the record's binding and the live pane it claims.
pub fn wait_ready(
    server: &Server,
    published: &Published,
    ctx: &TrustContext,
) -> Result<Ready, Error> {
    let end = Instant::now() + Duration::from_secs(5);
    let path = published.generation.join(READY_FILE);
    let controller = evidence::controller_path(&published.generation);
    let binding = bind(published, &controller);
    loop {
        let proof = pane::verify(server, &System, &binding, ctx);
        if proof.is_ok_and(|state| state == Liveness::Live) && present(&path)? {
            let ready = read_ready(published, ctx, &path)?;
            let recorded = evidence::read(&binding, ctx).map_err(Error::Evidence)?;
            if ready.pid == recorded.leader.get() && ready.start == recorded.start {
                return Ok(ready);
            }
            return Err(Error::Readiness);
        }
        if Instant::now() >= end {
            return Err(Error::Readiness);
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn read_ready(published: &Published, ctx: &TrustContext, path: &Path) -> Result<Ready, Error> {
    let identity = trust::validate_node_identity(path, NodeRole::Control, ctx)
        .map_err(|_| Error::Readiness)?;
    let bytes = runtime::read_regular(path).map_err(|_| Error::Readiness)?;
    let values = records::ordered(&bytes, &READY_KEYS).map_err(|_| Error::Readiness)?;
    let [version, nonce, digest, pid, start] =
        <[&[u8]; 5]>::try_from(values).map_err(|_| Error::Readiness)?;
    if version != records::VERSION
        || Some(nonce) != generation::nonce(&published.generation).map(str::as_bytes)
        || digest != published.digest.to_hex().as_bytes()
        || trust::FileIdentity::lstat(path).ok() != Some(identity)
    {
        return Err(Error::Readiness);
    }
    let pid = std::str::from_utf8(pid)
        .ok()
        .and_then(digits)
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid != 0)
        .ok_or(Error::Readiness)?;
    let start = std::str::from_utf8(start)
        .ok()
        .and_then(StartIdentity::parse)
        .ok_or(Error::Readiness)?;
    Ok(Ready { pid, start })
}

/// Activate this controller, then run health checks until stop intent or
/// loss of the exact active binding withdraws permission to continue.
pub fn run(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    timing: HealthTiming,
) -> Result<(), Error> {
    run_with(root, published, trust, timing, |notice| {
        // `eprintln!` would panic, and so end the controller, if its pane
        // did not take the line.
        let _ = writeln!(io::stderr(), "fwdports: {notice}");
    })
}

/// [`run`], passing each line for the controller's pane to `notify`.
pub(super) fn run_with(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    timing: HealthTiming,
    mut notify: impl FnMut(&str),
) -> Result<(), Error> {
    let current = Ready::current()?;
    activate(root, published, trust, timing.activation, &current)?;
    // Grace and every probe deadline are monotonic time from this moment.
    let activation = Instant::now();
    println!("{ACTIVATED}");
    let manifest = manifest(published)?;
    let mut checks = Checks::parse(&manifest);
    let legs = legs(&manifest)?;
    let mut schedule = Schedule::new(timing);
    let pace = schedule.pace();
    // Whether the latest publication failed, so that a failure that lasts
    // is not reported on every retry.
    let mut failing = false;
    loop {
        // `stop` closes this process's pane before it removes the pointer or the
        // control record. While the pane exists, a failed read is an error to
        // show there.
        let active = pointer::read(root, PointerKind::Active, trust)?;
        if !active.names(&published.generation, published.digest) {
            return Ok(());
        }
        let state = read_control(published, trust)?;
        if (state.phase, state.desired) != (Phase::Running, Desired::Running) {
            return Ok(());
        }
        if !current.matches(&state) {
            return Err(Error::ControllerChanged);
        }

        // Slow probes run before the lock is acquired and do not block
        // stop. The schedule skips the lock for unchanged telemetry.
        let publish = match schedule.step(activation.elapsed(), state.probe) {
            Step::Probe => {
                let probe = checks.run(activation.elapsed(), pace);
                let probe = with_traffic(probe, &traffic(published, &legs));
                schedule.record(activation.elapsed(), probe, state.probe, checks.due(pace))
            }
            Step::Publish(probe) => Some(probe),
            Step::Wait => None,
        };
        if let Some(probe) = publish {
            match publish_probe(root, published, trust, &current, probe) {
                Ok(()) => failing = false,
                // This lifetime lost its authority.
                Err(err @ (Error::PointerChanged(_) | Error::ControllerChanged)) => {
                    return Err(err);
                }
                // Anything else, such as a full disk, can pass, and only a
                // rebuild of every tunnel would bring this process back.
                // The old record stays in place, the schedule retries the
                // unpublished result, and each wake checks the authority to
                // continue again before that.
                Err(err) => {
                    if !failing {
                        notify(&format!("cannot record check results, retrying: {err}"));
                    }
                    failing = true;
                }
            }
        }
        thread::sleep(schedule.sleep(activation.elapsed()));
    }
}

pub(super) fn publish_probe(
    root: &Path,
    published: &Published,
    trust: &TrustContext,
    current: &Ready,
    probe: Probe,
) -> Result<(), Error> {
    let held = match lock::acquire(root, trust) {
        Ok(held) => held,
        // Foreground lifecycle work owns the lock; the schedule retries an
        // unpublished result on a later wake. It is never appropriate for
        // the controller to wait for the publication lock.
        Err(LockError::AlreadyLocked | LockError::Changed) => return Ok(()),
        Err(err) => return Err(Error::Lock(err)),
    };
    let active = pointer::read(root, PointerKind::Active, trust)?;
    if !active.names(&published.generation, published.digest) {
        return Err(Error::PointerChanged(PointerKind::Active));
    }
    let mut state = read_control(published, trust)?;
    if (state.phase, state.desired) != (Phase::Running, Desired::Running)
        || !current.matches(&state)
    {
        return Err(Error::ControllerChanged);
    }
    if state.probe != probe {
        state.probe = probe;
        control::write(&published.generation, published.digest, &state, trust)?;
    }
    held.release().map_err(Error::Lock)
}
