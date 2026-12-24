//! Foreground stop and forced replacement. Advisory cleanup hooks may end
//! a process, but never supply or weaken signal authority.

use super::*;
use crate::config::Record;
use crate::driver::listeners::{self, Reaping, Tools};
use crate::driver::ports;
use crate::process::Signaller;
use crate::process::{owner, scope};
use crate::tmux::evidence::Evidence;
use crate::tmux::stop::{Authority, Interrupt, Stop};
use std::thread;
use std::time::{Duration, Instant};

impl<D: ExternalDrivers + ?Sized> Locked<'_, '_, D> {
    pub(super) fn stop_with<T: ProcessTable, S: Signaller>(
        &self,
        kind: PointerKind,
        published: &Published,
        table: &T,
        signals: &S,
    ) -> Result<(), Error> {
        let Controller {
            root,
            trust,
            server,
            bound,
            ..
        } = self.controller;
        self.lock.ensure_current().map_err(Error::Lock)?;
        if !generation::is_native(&published.generation) {
            return Err(Error::LegacyGeneration);
        }
        self.check_pointer(kind, published)?;
        let mut state = read_control(published, trust)?;
        if (state.phase, state.desired) != (Phase::Stopping, Desired::Stopped) {
            // Commit intent before invoking a hook or sending a signal. A
            // later invocation can resume these same operations after a crash.
            state.phase = Phase::Stopping;
            state.desired = Desired::Stopped;
            control::write(&published.generation, published.digest, &state, trust)?;
        }

        let input = manifest(published)?;
        let legs = legs(&input)?;
        let paths = transport_panes(&published.generation, &legs)?;
        let mut ordered = Vec::with_capacity(paths.len());
        for (path, _, driver) in &paths {
            let binding = bind(published, path);
            let whole_session = driver.as_str() == driver::ETTUN;
            let (_, observed) = settle(*bound, &binding, trust, || {
                scope_state(server, table, &binding, trust, whole_session)
            })?;
            ordered.push((binding, whole_session, observed));
        }
        let controller_path = evidence::controller_path(&published.generation);
        let controller_binding = bind(published, &controller_path);
        let controller_before = optional_evidence(&controller_binding, trust)?;

        self.cleanup_drivers(published, &legs)?;

        let stopping = |binding| Stop {
            server,
            table,
            signals,
            root,
            authority: Authority::Generation,
            pointer: kind,
            binding,
            ctx: trust,
            bound: *bound,
        };
        let mut interrupted = Vec::new();
        let mut failure = None;
        for (binding, whole_session, previous) in &ordered {
            let result = (|| {
                self.lock.ensure_current().map_err(Error::Lock)?;
                let (live, current) = retry(*bound, || {
                    scope_state(server, table, binding, trust, *whole_session)
                })?;
                if &current != previous {
                    return Err(Error::EvidenceChanged);
                }
                if live == Liveness::Live {
                    let stop = stopping(*binding);
                    if *whole_session {
                        // Overlap the graceful remote cleanup windows without
                        // skipping the fresh authorization of either signal.
                        if let Interrupt::Pending(pending) = stop::interrupt_ettun(&stop)? {
                            interrupted.push((*binding, pending));
                        }
                    } else {
                        stop::terminate_group(&stop)?;
                    }
                }
                Ok(())
            })();
            if let Err(err) = result {
                failure = Some(err);
                break;
            }
        }
        // One deadline for all: without a network no leg can drain, and waiting
        // out each one in turn would add up. It is twice the ordinary bound,
        // because an orderly remote cleanup can take longer than one.
        let drained = Instant::now() + bound.span() * 2;
        // Do not strand previously interrupted sessions halfway through
        // teardown when a subsequent pane could not be authenticated.
        let mut forced = Vec::new();
        for (binding, pending) in interrupted {
            let result = self
                .lock
                .ensure_current()
                .map_err(Error::Lock)
                .and_then(|()| {
                    stop::force_ettun(&stopping(binding), pending, drained).map_err(Error::Stop)
                });
            match result {
                Ok(Interrupt::Pending(pending)) => forced.push((binding, pending)),
                Ok(Interrupt::Done(_)) => {}
                Err(err) => {
                    failure.get_or_insert(err);
                }
            }
        }
        // A forced exit takes a while too, so those overlap as well. They
        // compete for the processor then, so each adds to the shared deadline.
        let legs_forced = u32::try_from(forced.len()).unwrap_or(u32::MAX);
        let ended = Instant::now() + bound.span().saturating_mul(legs_forced);
        for (binding, pending) in forced {
            if let Err(err) = stop::finish_ettun(&stopping(binding), &pending, ended) {
                failure.get_or_insert(err.into());
            }
        }
        if let Some(err) = failure {
            return Err(err);
        }

        self.cleanup_drivers(published, &legs)?;
        self.lock.ensure_current().map_err(Error::Lock)?;
        // A hook could have removed the final evidence record. Treating
        // that as a generation that never had a session would orphan the
        // still-running controller. Nor may a hook add an unvalidated
        // pane to the set authorized for session removal.
        if transport_panes(&published.generation, &legs)? != paths {
            return Err(Error::EvidenceChanged);
        }
        for (binding, _, previous) in &ordered {
            if optional_evidence(binding, trust)?.as_ref() != Some(previous) {
                return Err(Error::EvidenceChanged);
            }
        }
        if optional_evidence(&controller_binding, trust)? != controller_before {
            return Err(Error::EvidenceChanged);
        }
        self.check_pointer(kind, published)?;
        let state = read_control(published, trust)?;
        if (state.phase, state.desired) != (Phase::Stopping, Desired::Stopped) {
            return Err(StopError::Revoked.into());
        }
        stop::remove_session(server, &published.generation, published.digest, trust)?;
        pointer::remove(root, kind, &published.generation, published.digest, trust)?;
        generation::remove(root, &published.generation, published.digest, trust)?;
        Ok(())
    }

    pub(super) fn check_pointer(
        &self,
        kind: PointerKind,
        published: &Published,
    ) -> Result<(), Error> {
        if pointer::read(self.controller.root, kind, self.controller.trust)?
            .names(&published.generation, published.digest)
        {
            Ok(())
        } else {
            Err(Error::PointerChanged(kind))
        }
    }

    /// Execute the two advisory cleanup passes in reverse declaration
    /// order, so layered transports are retired before their dependencies.
    fn cleanup_drivers(
        &self,
        published: &Published,
        legs: &[(Identifier, Identifier)],
    ) -> Result<(), Error> {
        for (leg, driver) in legs.iter().rev() {
            if driver::is_builtin(driver.as_str()) {
                continue;
            }
            let invocation = DriverLeg {
                published,
                leg,
                driver,
            };
            let runtime = invocation.runtime();
            if !fs::symlink_metadata(&runtime).is_ok_and(|m| m.is_dir()) {
                continue;
            }
            let path = evidence::leg_path(&published.generation, leg);
            let pane = evidence::read(&bind(published, &path), self.controller.trust)
                .ok()
                .map(|evidence| evidence.pane);
            self.lock.ensure_current().map_err(Error::Lock)?;
            if let Err(err) = self.controller.drivers.cleanup(invocation, pane) {
                eprintln!("fwdports: driver cleanup failed for {leg}: {err}");
            }
        }
        Ok(())
    }

    /// Clear residual state for an explicit, dependency-preflighted
    /// forced start. Ordinary recovery never invokes this fallback.
    pub fn force_reset(&self, desired: &[Record], tools: &Tools) -> Result<(), Error> {
        let Controller {
            root,
            trust,
            server,
            session_name,
            bound,
            ..
        } = self.controller;
        runtime::root::validate(root, trust)?;
        let _ = self.recover();
        for kind in [PointerKind::Active, PointerKind::Pending] {
            if let Ok(published) = pointer::read(root, kind, trust) {
                let _ = self.stop_generation(kind, &published);
            }
        }
        // Forced migration can remove the selected session even when it
        // is legacy state; do not infer authority over any other session.
        self.lock.ensure_current().map_err(Error::Lock)?;
        session::remove_forced(server, session_name, trust).map_err(Error::ForceSession)?;

        self.lock.ensure_current().map_err(Error::Lock)?;
        for kind in [PointerKind::Active, PointerKind::Pending] {
            remove_residue(&root.join(kind.as_str()))?;
        }
        // Remove the tool-owned directory as one tree. Recursing from
        // its path (rather than rejoining entries of an earlier listing)
        // cannot follow a replacement symlink outside the runtime root.
        remove_residue(&root.join(generation::GENERATIONS_DIR))?;

        let forwards = ports::local_forwards(desired);
        // The batch is read-only. Recheck the lock both when it succeeds
        // and before every per-port eviction when it cannot prove absence.
        if listeners::clear_evict_batch(forwards.clone(), tools) {
            return self.lock.ensure_current().map_err(Error::Lock);
        }
        let reaping = Reaping {
            attempts: bound.attempts.get(),
            delay: bound.delay,
        };
        for spec in forwards {
            self.lock.ensure_current().map_err(Error::Lock)?;
            listeners::evict(spec, reaping, tools).map_err(Error::ForcePort)?;
        }
        Ok(())
    }
}

fn optional_evidence(binding: &Binding, trust: &TrustContext) -> Result<Option<Evidence>, Error> {
    if present(binding.path)? {
        evidence::read(binding, trust)
            .map(Some)
            .map_err(Error::Evidence)
    } else {
        Ok(None)
    }
}

/// A live pane must prove its complete signal scope. A down pane only
/// permits progress when two complete scans find no live scope member, or
/// when its leader's PID was given to another process, whose own scope must
/// not be mistaken for the recorded one.
pub(super) fn scope_state(
    server: &Server,
    table: &impl ProcessTable,
    binding: &Binding,
    trust: &TrustContext,
    whole_session: bool,
) -> Result<(Liveness, Evidence), Error> {
    let recorded = evidence::read(binding, trust).map_err(Error::Evidence)?;
    let state = pane::verify(server, table, binding, trust).map_err(Error::Pane)?;
    if evidence::read(binding, trust).map_err(Error::Evidence)? != recorded {
        return Err(Error::EvidenceChanged);
    }
    match (state, whole_session) {
        (Liveness::Live, true) => {
            let leader = recorded.owner().ok_or(StopError::UnownedEvidence)?;
            owner::verify_session(table, &leader).map_err(StopError::Ownership)?;
        }
        (Liveness::Live, false) => {
            let leader = recorded.owner().ok_or(StopError::UnownedEvidence)?;
            owner::verify_group(table, &leader).map_err(StopError::Ownership)?;
        }
        (Liveness::Down, _)
            if (whole_session || recorded.pgid == recorded.leader)
                && owner::pid_reused(table, recorded.leader, &recorded.start) => {}
        (Liveness::Down, true) => match scope::live_session(table, recorded.leader) {
            scope::Observation::Absent => {}
            scope::Observation::Members(_) => return Err(StopError::SessionRemains.into()),
            scope::Observation::Indeterminate => return Err(StopError::SessionUninspectable.into()),
        },
        (Liveness::Down, false) => match scope::live_group(table, recorded.pgid) {
            scope::Observation::Absent => {}
            scope::Observation::Members(_) => return Err(StopError::GroupRemains.into()),
            scope::Observation::Indeterminate => return Err(StopError::GroupUninspectable.into()),
        },
    }
    Ok((state, recorded))
}

/// [`retry`], but give an interrupted replacement of this leg the time after
/// which its process has ended by itself.
pub(super) fn settle<T>(
    bound: Bound,
    binding: &Binding,
    trust: &TrustContext,
    mut observe: impl FnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    let deadline = Instant::now() + tmux_replace::SETTLED;
    while tmux_replace::in_progress(binding, trust) && Instant::now() < deadline {
        match observe() {
            Ok(proof) => return Ok(proof),
            Err(_) => thread::sleep(bound.delay.max(Duration::from_millis(20))),
        }
    }
    retry(bound, observe)
}

/// Give an asynchronously changing process table a bounded opportunity
/// to settle, without turning any final unresolved observation into success.
pub(super) fn retry<T>(
    bound: Bound,
    mut observe: impl FnMut() -> Result<T, Error>,
) -> Result<T, Error> {
    for _ in 1..bound.attempts.get() {
        match observe() {
            Ok(proof) => return Ok(proof),
            Err(_) => thread::sleep(bound.delay),
        }
    }
    observe()
}

fn remove_residue(path: &Path) -> Result<(), Error> {
    let result = match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => fs::remove_dir_all(path),
        Ok(_) => fs::remove_file(path),
        Err(err) => Err(err),
    };
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(Error::ForceState(path.to_owned(), err)),
    }
}
