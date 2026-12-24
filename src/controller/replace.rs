//! Replacing one leg of a running generation. The caller holds the lifecycle
//! lock throughout: it retires the leg, prepares its runtime again, and then
//! relaunches it in the same pane. No other leg is observed or touched.

use super::teardown::{retry, scope_state, settle};
use super::*;
use crate::process::Signaller;
use crate::tmux::evidence::Evidence;
use crate::tmux::replace as record;
use crate::tmux::stop::{Authority, Interrupt, Stop};
use std::ffi::{OsStr, OsString};
use std::time::Instant;

/// A leg whose process is proven gone, and whose pane waits for the next one.
pub struct Retired {
    path: PathBuf,
    evidence: Evidence,
}

impl<D: ExternalDrivers + ?Sized> Locked<'_, '_, D> {
    /// End the recorded process of a built-in leg, if it still runs, and prove
    /// that its whole scope is gone. The generation keeps running.
    pub fn retire(&self, leg: DriverLeg<'_>) -> Result<Retired, Error> {
        self.retire_with(leg, &System, &System)
    }

    pub(super) fn retire_with<T: ProcessTable, S: Signaller>(
        &self,
        leg: DriverLeg<'_>,
        table: &T,
        signals: &S,
    ) -> Result<Retired, Error> {
        let Controller {
            root,
            trust,
            server,
            bound,
            ..
        } = self.controller;
        self.running(leg.published)?;
        let path = evidence::leg_path(&leg.published.generation, leg.leg);
        let binding = bind(leg.published, &path);
        let whole_session = leg.driver.as_str() == driver::ETTUN;
        let observe = || scope_state(server, table, &binding, trust, whole_session);
        let (live, evidence) = settle(*bound, &binding, trust, observe)?;
        // From here on only this process may be stopped.
        record::publish(&binding, &evidence)
            .map_err(|err| Error::Inspect(path.with_file_name(record::FILE), err))?;
        if live == Liveness::Live {
            let stop = Stop {
                server,
                table,
                signals,
                root,
                authority: Authority::Replacement,
                pointer: PointerKind::Active,
                binding,
                ctx: trust,
                bound: *bound,
            };
            if whole_session {
                // As in a full stop, an orderly remote cleanup gets twice the
                // ordinary bound before it is forced.
                if let Interrupt::Pending(pending) = stop::interrupt_ettun(&stop)? {
                    let drained = Instant::now() + bound.span() * 2;
                    if let Interrupt::Pending(forced) = stop::force_ettun(&stop, pending, drained)?
                    {
                        stop::finish_ettun(&stop, &forced, Instant::now() + bound.span())?;
                    }
                }
            } else {
                stop::terminate_group(&stop)?;
            }
        }
        // tmux notices the closed terminal a moment after the process ended.
        let (live, after) = retry(*bound, || match observe()? {
            (Liveness::Live, _) => Err(StopError::ChangedBeforeKill(None).into()),
            gone => Ok(gone),
        })?;
        if live != Liveness::Down || after != evidence {
            return Err(Error::EvidenceChanged);
        }
        Ok(Retired { path, evidence })
    }

    /// Launch `argv` in the pane of a retired leg whose runtime is prepared, and
    /// record it. The new process waits for that record.
    pub fn relaunch<C: AsRef<OsStr>>(
        &self,
        leg: DriverLeg<'_>,
        retired: Retired,
        environment: &[OsString],
        argv: &[C],
    ) -> Result<(), Error> {
        self.relaunch_with(leg, retired, environment, argv, &System)
    }

    fn relaunch_with<C: AsRef<OsStr>>(
        &self,
        leg: DriverLeg<'_>,
        retired: Retired,
        environment: &[OsString],
        argv: &[C],
        table: &impl ProcessTable,
    ) -> Result<(), Error> {
        let Controller {
            trust,
            server,
            bound,
            ..
        } = self.controller;
        self.running(leg.published)?;
        let nonce = generation::nonce(&leg.published.generation).ok_or(Error::Manifest)?;
        let Retired { path, evidence } = retired;
        let runtime = leg.runtime();
        session::respawn_transport(
            server,
            evidence.session,
            nonce,
            evidence.pane,
            &runtime,
            environment,
            argv,
        )
        .map_err(Error::Respawn)?;
        // tmux answers once it has forked. The new process takes its session and
        // terminal only after that, so the first look can be too early.
        retry(*bound, || {
            pane::record(
                server,
                table,
                evidence.session,
                evidence.pane,
                &bind(leg.published, &path),
                trust,
            )
            .map_err(Error::Record)
        })?;
        record::clear(&runtime).map_err(|err| Error::Inspect(runtime.join(record::FILE), err))
    }

    /// The lock is still held, and this generation is active and runs.
    fn running(&self, published: &Published) -> Result<(), Error> {
        self.lock.ensure_current().map_err(Error::Lock)?;
        if !generation::is_native(&published.generation) {
            return Err(Error::LegacyGeneration);
        }
        self.check_pointer(PointerKind::Active, published)?;
        let state = read_control(published, self.controller.trust)?;
        if (state.phase, state.desired) != (Phase::Running, Desired::Running) {
            return Err(Error::PointerChanged(PointerKind::Active));
        }
        Ok(())
    }
}

/// Empty the runtime of a retired leg, so that it can be prepared like a new one.
/// Its evidence and the replacement's record stay: until the next process is
/// recorded they say which one ended.
pub fn clear_runtime(runtime: &Path) -> io::Result<()> {
    for entry in fs::read_dir(runtime)? {
        let entry = entry?;
        if entry.file_name() == evidence::LEG_FILE || entry.file_name() == record::FILE {
            continue;
        }
        if entry.file_type()?.is_dir() {
            fs::remove_dir_all(entry.path())?;
        } else {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
