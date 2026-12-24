//! Public status, inspection, and attach observations. A complete report
//! is prepared in memory and emitted only if the generation analyzed is
//! still active, so callers never receive parts of two generations.

use super::*;
use crate::config::{CheckKind, Port, Value};
use crate::driver::restart;
use crate::health;
use crate::tmux::SessionId;
use crate::tmux::evidence::Evidence;
use crate::tmux::session::Location;
use std::io::Write;

/// Render the stable status token and, for an active running generation,
/// its per-leg point-in-time observations.
pub fn status<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
    output: &mut impl Write,
) -> Result<Status, Error> {
    let (
        active,
        StatusRead {
            state,
            all_live_from_batch,
        },
    ) = observe(ctx)?;
    let mut state = state;
    let mut legs = Vec::new();
    let reportable = active.as_ref().filter(|_| {
        !matches!(
            state,
            Status::Starting | Status::Stopping | Status::UnownedSession
        )
    });
    if let Some(active) = reportable {
        let view = Manifest::parse(&manifest(active)?)?;
        let failing = view.probe();
        let mut worst = LegState::Live;
        for (leg, failing) in view.legs.iter().zip(&failing) {
            let LegStatus {
                state: leg_state,
                text: status,
            } = leg_status(ctx, active, leg, failing, all_live_from_batch)?;
            worst = worst.max(leg_state);
            line(
                &mut legs,
                format_args!("  {} [{}]: {status}\n", leg.name, leg.driver),
            )?;
        }
        state = match worst {
            LegState::Live => fresh(state, &view, &failing),
            LegState::Restarting => restarting(state),
            LegState::Unpublished => state,
            // It ended after the overall state was read.
            LegState::Down => Status::Down,
        };
        same_active(ctx, active, "status")?;
    }
    let mut report = Vec::new();
    line(&mut report, format_args!("{}\n", state.as_str()))?;
    report.extend(legs);
    output.write_all(&report).map_err(Error::Output)?;
    Ok(state)
}

/// The overall state while a leg restarts. A dead controller still needs an
/// explicit `start`, so do not hide it.
fn restarting(state: Status) -> Status {
    match state {
        Status::Healthy | Status::LiveUnverified => Status::Degraded,
        other => other,
    }
}

/// The overall state, given the checks that just ran. The controller's last
/// result can be up to an interval old, and must not contradict the legs
/// printed below it. A failure during the startup grace stays unverified, as
/// the controller also withholds it.
fn fresh(state: Status, view: &Manifest, failing: &[Vec<&str>]) -> Status {
    let checked = view.legs.iter().any(|leg| !leg.checks.is_empty());
    let passed = failing.iter().all(Vec::is_empty);
    match state {
        Status::Healthy | Status::Degraded | Status::LiveUnverified if checked && passed => {
            Status::Healthy
        }
        Status::Healthy if checked => Status::Degraded,
        other => other,
    }
}

/// What is wrong now with a generation the controller last saw as degraded.
#[derive(Debug, PartialEq, Eq)]
pub enum Degradation {
    /// Every check passes again. The controller can take up to an interval to
    /// notice that.
    Recovered,
    /// These legs are starting another session by themselves, and nothing
    /// else is wrong.
    Restarting(Vec<Identifier>),
    /// A leg fails its checks and does nothing about it.
    Failing,
}

/// The legs that are starting another session by themselves. Unlike
/// [`degradation`] this makes no connection.
pub fn restarting_legs(active: &Published) -> Result<Vec<Identifier>, Error> {
    let view = Manifest::parse(&manifest(active)?)?;
    let legs = view.legs.into_iter();
    Ok(legs
        .filter(|leg| leg.restart(active).is_some())
        .map(|leg| leg.name)
        .collect())
}

/// Look again at a generation the controller last saw as degraded, since
/// `start` must not rebuild tunnels that work, nor stop the working ones for
/// a leg that is already coming back.
pub fn degradation(active: &Published) -> Result<Degradation, Error> {
    let view = Manifest::parse(&manifest(active)?)?;
    // Looked up before the checks run: a leg that gets ready meanwhile was
    // still restarting when its check failed.
    let restarting: Vec<bool> = view
        .legs
        .iter()
        .map(|leg| leg.restart(active).is_some())
        .collect();
    let failing = view.probe();
    if !restarting.contains(&true) {
        return Ok(
            if fresh(Status::Degraded, &view, &failing) == Status::Healthy {
                Degradation::Recovered
            } else {
                Degradation::Failing
            },
        );
    }
    let explained = failing
        .iter()
        .zip(&restarting)
        .all(|(failing, restarting)| failing.is_empty() || *restarting);
    Ok(if explained {
        let legs = view.legs.into_iter().zip(restarting);
        Degradation::Restarting(legs.filter(|(_, r)| *r).map(|(leg, _)| leg.name).collect())
    } else {
        Degradation::Failing
    })
}

/// Render a human-readable inspection without changing the generation.
/// Transport claims, tmux supervision, and local service probes stay
/// separate so no one mistakes a healthy local check for end-to-end proof.
pub fn inspect<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
    output: &mut impl Write,
) -> Result<Status, Error> {
    let (active, StatusRead { state, .. }) = observe(ctx)?;
    let mut report = Vec::new();
    line(
        &mut report,
        format_args!("fwdports inspect\n  overall: {}\n", state.as_str()),
    )?;
    if let Some(active) = active.filter(|_| state != Status::UnownedSession) {
        let view = Manifest::parse(&manifest(&active)?)?;
        let observation = observe_pane(
            ctx,
            &bind(&active, &evidence::controller_path(&active.generation)),
        )?;
        let nonce = generation::nonce(&active.generation).ok_or(Error::Manifest)?;
        line(
            &mut report,
            format_args!("  profile: {}\n  generation: {nonce}\n", view.profile),
        )?;
        line(
            &mut report,
            format_args!(
                "  check semantics: local TCP connect only; not end-to-end destination proof\n"
            ),
        )?;
        pane_line(&mut report, "  controller", &observation)?;
        line(&mut report, format_args!("  legs:\n"))?;
        for leg in &view.legs {
            inspect_leg(ctx, &active, leg, &mut report)?;
        }
        same_active(ctx, &active, "inspection")?;
    } else {
        line(&mut report, format_args!("  active generation: none\n"))?;
    }
    output.write_all(&report).map_err(Error::Output)?;
    Ok(state)
}

/// Focus the first declared leg with authenticated pane evidence, then
/// return its exact session identity for the caller to attach to.
pub fn focus<D: ExternalDrivers + ?Sized>(ctx: &Controller<'_, D>) -> Result<SessionId, Error> {
    if !fs::symlink_metadata(ctx.root).is_ok_and(|m| m.is_dir()) {
        return Err(Error::AttachUnavailable(None));
    }
    let active = pointer::read(ctx.root, PointerKind::Active, ctx.trust)
        .map_err(|err| Error::AttachUnavailable(Some(err)))?;
    if !generation::is_native(&active.generation) {
        return Err(Error::AttachUnavailable(None));
    }
    let bytes = manifest(&active)?;
    let nonce = generation::nonce(&active.generation).ok_or(Error::Manifest)?;
    for (leg, _) in legs(&bytes)? {
        let path = evidence::leg_path(&active.generation, &leg);
        if !present(&path)? {
            continue;
        }
        let recorded = evidence::read(&bind(&active, &path), ctx.trust).map_err(Error::Evidence)?;
        same_active(ctx, &active, "attach")?;
        session::focus_pane(ctx.server, recorded.session, nonce, recorded.pane)
            .map_err(Error::AttachFocus)?;
        same_active(ctx, &active, "attach")?;
        return Ok(recorded.session);
    }
    Err(Error::AttachUnavailable(None))
}

/// Use the same active pointer for the overall result and its detail.
fn observe<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
) -> Result<(Option<Published>, StatusRead), Error> {
    if !fs::symlink_metadata(ctx.root).is_ok_and(|m| m.is_dir()) {
        return Ok((None, Status::Stopped.into()));
    }
    let active = optional_pointer(ctx.root, PointerKind::Active, ctx.trust)?;
    let state = match &active {
        Some(active) => ctx.active_status(active, &System)?,
        None => ctx.inactive_status()?.into(),
    };
    Ok((active, state))
}

fn same_active<D: ?Sized>(
    ctx: &Controller<'_, D>,
    expected: &Published,
    operation: &'static str,
) -> Result<(), Error> {
    let current = pointer::read(ctx.root, PointerKind::Active, ctx.trust)?;
    if !current.names(&expected.generation, expected.digest) {
        return Err(Error::ReportChanged(operation));
    }
    Ok(())
}

fn line(out: &mut impl Write, args: fmt::Arguments<'_>) -> Result<(), Error> {
    out.write_fmt(args).map_err(Error::Output)
}

#[derive(Clone, Copy)]
enum Direction {
    Local,
    Remote,
}

impl Direction {
    fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Remote => "remote",
        }
    }
}

/// Observability reads only published normalized records and never echoes
/// an unvalidated label, address, or name to a terminal.
struct Manifest {
    profile: Identifier,
    legs: Vec<Leg>,
}

struct Leg {
    name: Identifier,
    driver: Identifier,
    forwards: Vec<(Direction, Value)>,
    checks: Vec<Check>,
}

struct Check {
    kind: CheckKind,
    host: Value,
    port: Port,
    label: Identifier,
}

impl Manifest {
    /// Run every check now and return each leg's failing labels. They run in
    /// parallel, so several unreachable hosts take no longer than the slowest.
    fn probe(&self) -> Vec<Vec<&str>> {
        std::thread::scope(|scope| {
            let legs: Vec<Vec<_>> = self
                .legs
                .iter()
                .map(|leg| {
                    leg.checks
                        .iter()
                        .map(|check| {
                            let thread = std::thread::Builder::new();
                            (check, thread.spawn_scoped(scope, || check.probe()).ok())
                        })
                        .collect()
                })
                .collect();
            legs.into_iter()
                .map(|checks| {
                    checks
                        .into_iter()
                        .filter_map(|(check, probe)| {
                            // Without a thread, probe here instead.
                            let result = probe.map_or_else(|| Ok(check.probe()), |p| p.join());
                            let passed = result.is_ok_and(|p| p == Probe::Passing);
                            (!passed).then_some(check.label.as_str())
                        })
                        .collect()
                })
                .collect()
        })
    }

    fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let mut profile = None;
        let mut legs: Vec<_> = legs(bytes)?
            .into_iter()
            .map(|(name, driver)| Leg {
                name,
                driver,
                forwards: Vec::new(),
                checks: Vec::new(),
            })
            .collect();
        if legs.is_empty() {
            return Err(Error::Manifest);
        }
        for record in records::lines(bytes) {
            let [keyword, id, tail] = records::fields::<3>(record);
            if keyword == keyword::PROFILE.as_bytes() {
                let name = id_text(id)?;
                if !tail.is_empty() || profile.replace(name).is_some() {
                    return Err(Error::Manifest);
                }
            } else if keyword == keyword::SET.as_bytes() {
                let [_, _, key, value, extra] = records::fields::<5>(record);
                let direction = if key == driver::keys::LOCAL_FORWARD.as_bytes() {
                    Direction::Local
                } else if key == driver::keys::REMOTE_FORWARD.as_bytes() {
                    Direction::Remote
                } else {
                    continue;
                };
                let leg = lookup(&mut legs, id)?;
                if !extra.is_empty() {
                    return Err(Error::Manifest);
                }
                leg.forwards.push((direction, value_text(value)?));
            } else if keyword == keyword::CHECK.as_bytes() {
                let [_, _, kind, host, port, label, extra] = records::fields::<7>(record);
                let leg = lookup(&mut legs, id)?;
                if !extra.is_empty() {
                    return Err(Error::Manifest);
                }
                leg.checks.push(Check {
                    kind: CheckKind::parse(text(kind)?).ok_or(Error::Manifest)?,
                    host: value_text(host)?,
                    port: Port::parse(text(port)?).ok_or(Error::Manifest)?,
                    label: id_text(label)?,
                });
            }
        }
        Ok(Self {
            profile: profile.ok_or(Error::Manifest)?,
            legs,
        })
    }
}

fn lookup<'a>(legs: &'a mut [Leg], id: &[u8]) -> Result<&'a mut Leg, Error> {
    legs.iter_mut()
        .find(|leg| leg.name.as_str().as_bytes() == id)
        .ok_or(Error::Manifest)
}

fn text(bytes: &[u8]) -> Result<&str, Error> {
    std::str::from_utf8(bytes).map_err(|_| Error::Manifest)
}

fn id_text(bytes: &[u8]) -> Result<Identifier, Error> {
    Identifier::parse(text(bytes)?).ok_or(Error::Manifest)
}

fn value_text(bytes: &[u8]) -> Result<Value, Error> {
    Value::parse(text(bytes)?).ok_or(Error::Manifest)
}

impl Leg {
    fn invocation<'a>(&'a self, active: &'a Published) -> DriverLeg<'a> {
        DriverLeg {
            published: active,
            leg: &self.name,
            driver: &self.driver,
        }
    }

    /// The restart in progress, for the drivers that restart a session.
    fn restart(&self, active: &Published) -> Option<u32> {
        restart::in_progress(self.path(active).parent()?)
    }

    fn path(&self, active: &Published) -> PathBuf {
        evidence::leg_path(&active.generation, &self.name)
    }
}

impl Check {
    fn probe(&self) -> Probe {
        health::probe_tcp(self.host.as_str(), self.port.get())
    }
}

/// Whether a leg's driver runs, from best to worst.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum LegState {
    Live,
    /// Its session ended, and it is starting another one.
    Restarting,
    /// The generation never published a pane for it.
    Unpublished,
    Down,
}

/// One leg's line, and the state behind it.
struct LegStatus {
    state: LegState,
    text: String,
}

impl LegStatus {
    fn down(state: LegState, reason: &str) -> Self {
        Self {
            state,
            text: format!("{} ({reason})", Status::Down.as_str()),
        }
    }

    fn live(text: impl Into<String>) -> Self {
        Self {
            state: LegState::Live,
            text: text.into(),
        }
    }
}

fn leg_status<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
    active: &Published,
    leg: &Leg,
    failing: &[&str],
    live_from_batch: bool,
) -> Result<LegStatus, Error> {
    if !live_from_batch {
        let path = leg.path(active);
        if !present(&path)? {
            return Ok(LegStatus::down(LegState::Unpublished, "no pane"));
        }
        let binding = bind(active, &path);
        match pane::verify(ctx.server, &System, &binding, ctx.trust).map_err(Error::Pane)? {
            Liveness::Down => return Ok(LegStatus::down(LegState::Down, "pane exited")),
            Liveness::Live if !driver::is_builtin(leg.driver.as_str()) => {
                let pane = evidence::read(&binding, ctx.trust)
                    .map_err(Error::Evidence)?
                    .pane;
                if ctx.external_liveness(leg.invocation(active), pane)? == DriverLiveness::Down {
                    return Ok(LegStatus::down(LegState::Down, "driver-reported"));
                }
            }
            Liveness::Live => {}
        }
    }
    if let Some(count) = leg.restart(active) {
        return Ok(LegStatus {
            state: LegState::Restarting,
            text: format!("restarting (restart {count})"),
        });
    }
    if leg.checks.is_empty() {
        return Ok(LegStatus::live(Status::LiveUnverified.as_str()));
    }
    if failing.is_empty() {
        Ok(LegStatus::live(Status::Healthy.as_str()))
    } else {
        Ok(LegStatus::live(format!(
            "{} (failing: {})",
            Status::Degraded.as_str(),
            failing.join(", ")
        )))
    }
}

struct Observation {
    state: Liveness,
    evidence: Evidence,
    location: Option<Location>,
}

fn observe_pane<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
    binding: &Binding,
) -> Result<Observation, Error> {
    let recorded = evidence::read(binding, ctx.trust).map_err(Error::Evidence)?;
    let state = pane::verify(ctx.server, &System, binding, ctx.trust).map_err(Error::Pane)?;
    let location = session::pane_location(ctx.server, recorded.session, recorded.pane);
    if let Some(location) = &location {
        if location.dead != (state == Liveness::Down) {
            return Err(Error::InspectionChanged);
        }
    } else if state == Liveness::Live {
        return Err(Error::InspectionLocation);
    }
    if evidence::read(binding, ctx.trust).map_err(Error::Evidence)? != recorded {
        return Err(Error::InspectionChanged);
    }
    Ok(Observation {
        state,
        evidence: recorded,
        location,
    })
}

fn pane_line(out: &mut impl Write, label: &str, observation: &Observation) -> Result<(), Error> {
    let Observation {
        state,
        evidence,
        location,
    } = observation;
    let state = match state {
        Liveness::Live => "live",
        Liveness::Down => "down",
    };
    let Evidence {
        session,
        pane,
        leader,
        ..
    } = evidence;
    let window = location.as_ref().map_or_else(
        || "unavailable".to_owned(),
        |loc| format!("{} ({})", loc.window, loc.window_name),
    );
    line(
        out,
        format_args!(
            "{label}: {state}; session {session}; window {window}; pane {pane}; pid {leader}\n"
        ),
    )
}

fn inspect_leg<D: ExternalDrivers + ?Sized>(
    ctx: &Controller<'_, D>,
    active: &Published,
    leg: &Leg,
    out: &mut impl Write,
) -> Result<(), Error> {
    let observation = observe_pane(ctx, &bind(active, &leg.path(active)))?;
    let transport = match observation.state {
        Liveness::Down => "down (foreground pane)",
        Liveness::Live if leg.restart(active).is_some() => "restarting (supervisor live)",
        Liveness::Live if driver::is_builtin(leg.driver.as_str()) => {
            "not separately observed (supervisor live)"
        }
        Liveness::Live => {
            match ctx.external_liveness(leg.invocation(active), observation.evidence.pane)? {
                DriverLiveness::Live => "live (driver-reported)",
                DriverLiveness::Down => "down (driver-reported)",
                DriverLiveness::Unsupported => "not separately reported (pane live)",
            }
        }
    };
    line(out, format_args!("    {} [{}]\n", leg.name, leg.driver))?;
    pane_line(out, "      tmux", &observation)?;
    line(out, format_args!("      transport: {transport}\n"))?;
    if leg.forwards.is_empty() {
        line(out, format_args!("      standard forward: none declared\n"))?;
    }
    for (direction, value) in &leg.forwards {
        line(
            out,
            format_args!(
                "      standard forward: {} {}\n",
                direction.as_str(),
                value.as_str()
            ),
        )?;
    }
    if leg.checks.is_empty() {
        line(out, format_args!("      check: none configured\n"))?;
    }
    for check in &leg.checks {
        line(
            out,
            format_args!(
                "      check: {}; point-in-time local TCP connect to {} port {} ({}; label {})\n",
                check.probe().as_str(),
                check.host.as_str(),
                check.port.get(),
                check.kind.as_str(),
                check.label
            ),
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
