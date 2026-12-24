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
use std::time::Duration;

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
        let checks = view.probe();
        let traffic = view.traffic(active);
        let mut worst = LegState::Live;
        for ((leg, passed), traffic) in view.legs.iter().zip(&checks).zip(&traffic) {
            let LegStatus {
                state: leg_state,
                text: status,
            } = leg_status(
                ctx,
                active,
                leg,
                &leg.failing(passed),
                *traffic,
                all_live_from_batch,
            )?;
            worst = worst.max(leg_state);
            line(
                &mut legs,
                format_args!("  {} [{}]: {status}\n", leg.name, leg.driver),
            )?;
        }
        state = match worst {
            LegState::Live => fresh(state, in_grace(ctx.root), &checks, &traffic),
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

/// The overall state, given the checks and the traffic just seen. The
/// controller's last result can be up to an interval old, and must not
/// contradict the legs printed below it. A failed check during the startup
/// `grace` stays unverified, as the controller also withholds it. A silent leg
/// had longer than that.
fn fresh(state: Status, grace: bool, checks: &[Vec<bool>], traffic: &[Option<Traffic>]) -> Status {
    let mut results = checks.iter().flatten();
    let checks = if checks.iter().flatten().any(|passed| !passed) {
        Probe::Failing
    } else if results.next().is_some() {
        Probe::Passing
    } else {
        Probe::Undeclared
    };
    let traffic: Vec<Traffic> = traffic.iter().flatten().copied().collect();
    let silent = traffic.iter().any(|t| matches!(t, Traffic::Silent(_)));
    match (state, with_traffic(checks, &traffic)) {
        (Status::Healthy | Status::Degraded | Status::LiveUnverified, Probe::Passing) => {
            Status::Healthy
        }
        (Status::Healthy | Status::Degraded, Probe::Unknown) => Status::LiveUnverified,
        (Status::Healthy, Probe::Failing) => Status::Degraded,
        (Status::LiveUnverified, Probe::Failing) if silent || !grace => Status::Degraded,
        (other, _) => other,
    }
}

/// Whether the active generation is still in its startup grace. The controller
/// stores the same `unknown` for that and for a leg without a recent answer, so
/// ask when the generation became active.
fn in_grace(root: &Path) -> bool {
    let grace = HealthTiming::from_env().map_or(Duration::from_secs(5), HealthTiming::grace);
    fs::symlink_metadata(root.join(PointerKind::Active.as_str()))
        .and_then(|meta| meta.modified())
        .ok()
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age < grace)
}

/// What is wrong now with a generation the controller last saw as degraded.
#[derive(Debug, PartialEq, Eq)]
pub enum Degradation {
    /// Nothing is, or only something that passes by itself.
    Passing(Waiting),
    /// A leg fails its checks and does nothing about it.
    Failing,
}

/// The legs that do not work now but may again without help: replacing them
/// would drop sessions that can resume, and could need another login.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Waiting {
    /// These legs are starting another session by themselves.
    pub restarting: Vec<Identifier>,
    /// The far sides of these legs have not answered for so many seconds.
    pub silent: Vec<(Identifier, u64)>,
    /// The far side of some leg has not answered recently.
    unheard: bool,
    /// The far side of some leg has.
    heard: bool,
}

impl Waiting {
    /// Whether there is no such leg.
    pub fn is_empty(&self) -> bool {
        self.restarting.is_empty() && self.silent.is_empty()
    }

    /// Whether tunnels that can tell carry traffic, all of them.
    pub fn answered(&self) -> bool {
        self.is_empty() && self.heard && !self.unheard
    }

    /// The state of a generation whose legs all live and pass their checks.
    pub fn state(&self) -> Status {
        if !self.is_empty() {
            Status::Degraded
        } else if self.unheard {
            Status::LiveUnverified
        } else {
            Status::Healthy
        }
    }
}

/// The legs that wait for something. Unlike [`degradation`] this makes no
/// connection.
pub fn waiting(active: &Published) -> Result<Waiting, Error> {
    Ok(Manifest::parse(&manifest(active)?)?.waiting(active))
}

/// Look again at a generation the controller last saw as degraded, since
/// `start` must not rebuild tunnels that work, nor stop the working ones for
/// a leg that is already coming back.
pub fn degradation(active: &Published) -> Result<Degradation, Error> {
    let view = Manifest::parse(&manifest(active)?)?;
    // Looked up before the checks run: a leg that gets ready meanwhile was
    // still restarting when its check failed.
    let waiting = view.waiting(active);
    // Only a restart explains a failed check. The local end of a silent leg
    // still accepts connections.
    let explained =
        view.probe().iter().zip(&view.legs).all(|(passed, leg)| {
            !passed.contains(&false) || waiting.restarting.contains(&leg.name)
        });
    Ok(if explained {
        Degradation::Passing(waiting)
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
    let overall = |state: Status| format!("fwdports inspect\n  overall: {}\n", state.as_str());
    if let Some(active) = active.filter(|_| state != Status::UnownedSession) {
        let view = Manifest::parse(&manifest(&active)?)?;
        let checks = view.probe();
        let state = if view.legs.iter().any(|leg| leg.restart(&active).is_some()) {
            restarting(state)
        } else {
            let traffic = view.traffic(&active);
            fresh(state, in_grace(ctx.root), &checks, &traffic)
        };
        report.extend(overall(state).bytes());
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
        for (leg, passed) in view.legs.iter().zip(&checks) {
            inspect_leg(ctx, &active, leg, passed, &mut report)?;
        }
        same_active(ctx, &active, "inspection")?;
    } else {
        report.extend(overall(state).bytes());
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
    /// What each leg's driver knows about its tunnel, if it can know.
    fn traffic(&self, active: &Published) -> Vec<Option<Traffic>> {
        self.legs.iter().map(|leg| leg.traffic(active)).collect()
    }

    fn waiting(&self, active: &Published) -> Waiting {
        let mut waiting = Waiting::default();
        for leg in &self.legs {
            // A session that ended has nobody to answer.
            if leg.restart(active).is_some() {
                waiting.restarting.push(leg.name.clone());
                continue;
            }
            match leg.traffic(active) {
                Some(Traffic::Silent(seconds)) => waiting.silent.push((leg.name.clone(), seconds)),
                None => {}
                Some(Traffic::Answered) => waiting.heard = true,
                Some(_) => waiting.unheard = true,
            }
        }
        waiting
    }

    /// Run every check now and return for each leg which of them passed. They run
    /// in parallel, so several unreachable hosts take no longer than the slowest.
    fn probe(&self) -> Vec<Vec<bool>> {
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
                        .map(|(check, probe)| {
                            // Without a thread, probe here instead.
                            let result = probe.map_or_else(|| Ok(check.probe()), |p| p.join());
                            result.is_ok_and(|p| p == Probe::Passing)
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

    /// The labels of the checks that did not pass.
    fn failing(&self, passed: &[bool]) -> Vec<&str> {
        let checks = self.checks.iter().zip(passed);
        checks
            .filter(|(_, passed)| !**passed)
            .map(|(check, _)| check.label.as_str())
            .collect()
    }

    /// The restart in progress, for the drivers that restart a session.
    fn restart(&self, active: &Published) -> Option<u32> {
        restart::in_progress(self.path(active).parent()?)
    }

    fn traffic(&self, active: &Published) -> Option<Traffic> {
        (self.driver.as_str() == driver::ETTUN)
            .then(|| self.path(active).parent().map(Traffic::read))
            .flatten()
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
    traffic: Option<Traffic>,
    live_from_batch: bool,
) -> Result<LegStatus, Error> {
    if !live_from_batch {
        let path = leg.path(active);
        if !present(&path)? {
            return Ok(LegStatus::down(LegState::Unpublished, "no pane"));
        }
        let binding = bind(active, &path);
        match ctx.pane_liveness(&binding, &System)? {
            Liveness::Down if tmux_replace::in_progress(&binding, ctx.trust) => {
                return Ok(LegStatus::down(LegState::Down, "replacement not finished"));
            }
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
    if !failing.is_empty() {
        return Ok(LegStatus::live(format!(
            "{} (failing: {})",
            Status::Degraded.as_str(),
            failing.join(", ")
        )));
    }
    let checked = !leg.checks.is_empty();
    let state = match traffic {
        Some(Traffic::Answered) => Status::Healthy,
        None if checked => Status::Healthy,
        Some(Traffic::Silent(_)) => Status::Degraded,
        _ => Status::LiveUnverified,
    };
    let note = traffic.and_then(Traffic::note);
    Ok(LegStatus::live(note.map_or_else(
        || state.as_str().to_owned(),
        |note| format!("{} ({note})", state.as_str()),
    )))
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
    passed: &[bool],
    out: &mut impl Write,
) -> Result<(), Error> {
    let observation = observe_pane(ctx, &bind(active, &leg.path(active)))?;
    let heard = leg.traffic(active).map(|traffic| {
        traffic.note().map_or_else(
            || "carries traffic (far side answers)".to_owned(),
            |note| format!("{note} (supervisor live)"),
        )
    });
    let transport = match observation.state {
        Liveness::Down => "down (foreground pane)",
        Liveness::Live if leg.restart(active).is_some() => "restarting (supervisor live)",
        Liveness::Live if driver::is_builtin(leg.driver.as_str()) => heard
            .as_deref()
            .unwrap_or("not separately observed (supervisor live)"),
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
    for (check, passed) in leg.checks.iter().zip(passed) {
        let result = if *passed {
            Probe::Passing
        } else {
            Probe::Failing
        };
        line(
            out,
            format_args!(
                "      check: {}; point-in-time local TCP connect to {} port {} ({}; label {})\n",
                result.as_str(),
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
