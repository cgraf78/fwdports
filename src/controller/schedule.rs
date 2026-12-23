//! The controller's health-probe schedule as a pure state machine.
//!
//! Every decision is a function of the monotonic time elapsed since
//! activation and of the probe result read back from control state, so a
//! wall-clock change can neither skip nor extend an observation, and the
//! policy is testable without sleeping or probing.
//!
//! Startup probes quickly so a tunnel that comes up is reported `healthy`
//! promptly, while withholding failures for the startup grace period so a
//! tunnel that is still connecting stays `live/unverified` rather than
//! flapping through `degraded`. While the latest result is failing, it
//! probes again a tick after the last probe (or after as long as that probe
//! took, up to the interval) rather than an interval later, so a tunnel that comes up after
//! grace, or recovers later, is reported `healthy` within about a tick. A
//! check that keeps failing for minutes backs off up to the interval; see
//! [`crate::health::Checks`], which decides what each probe actually runs.

use super::startup::HealthTiming;
use crate::health::Pace;
use crate::runtime::control::Probe;
use std::time::Duration;

/// The fastest startup probe cadence; a shorter tick probes at the tick.
const FAST: Duration = Duration::from_millis(250);

/// The fast phase never outlasts this, even under a longer grace period.
const FAST_CEILING: Duration = Duration::from_secs(20);

/// What the health loop should do on this wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Step {
    /// Run the manifest's checks, then report them with [`Schedule::record`].
    Probe,
    /// Retry publishing a result that has not been read back yet.
    Publish(Probe),
    /// Nothing is due.
    Wait,
}

/// When to probe, which results to publish, and how long to sleep.
#[derive(Clone, Debug)]
pub(super) struct Schedule {
    /// The loop's normal wake period, which bounds how late it notices a
    /// stop or a lost binding.
    tick: Duration,
    /// The startup cadence and the retry cadence for an unpublished result.
    fast: Duration,
    /// The steady period after a passing or undeclared probe; see
    /// [`Schedule::steady_period`].
    interval: Duration,
    /// Failing results are withheld until this much time has elapsed.
    grace: Duration,
    /// The fast cadence ends here; a longer grace probes at the tick.
    ceiling: Duration,
    /// Whether startup has ended and the steady period applies.
    steady: bool,
    /// Elapsed time at which the next probe is due.
    next: Duration,
    /// The latest publishable result not yet read back from control state.
    held: Option<Probe>,
    /// Whether the latest probe failed, which shortens the steady period
    /// until a probe passes.
    failing: bool,
    /// Elapsed time at which the latest probe started.
    started: Duration,
    /// How long the latest probe took.
    took: Duration,
    /// Elapsed time before which no check is due.
    due: Duration,
}

impl Schedule {
    /// A schedule whose first probe is due at activation.
    pub(super) fn new(timing: HealthTiming) -> Self {
        let tick = timing.activation.tick;
        let grace = ticks(tick, timing.grace_ticks);
        Self {
            tick,
            fast: tick.min(FAST),
            interval: ticks(tick, timing.interval_ticks.get()),
            grace,
            ceiling: grace.min(FAST_CEILING),
            // With no grace there is nothing to withhold, so the first
            // probe at activation is already the steady schedule.
            steady: grace.is_zero(),
            next: Duration::ZERO,
            held: None,
            failing: false,
            started: Duration::ZERO,
            took: Duration::ZERO,
            due: Duration::ZERO,
        }
    }

    /// The cadence that individual checks follow after startup.
    pub(super) fn pace(&self) -> Pace {
        Pace {
            tick: self.tick,
            interval: self.interval,
        }
    }

    /// Decide what to do `now`, given the probe control state reads back.
    pub(super) fn step(&mut self, now: Duration, published: Probe) -> Step {
        if self.held == Some(published) {
            self.held = None;
            // Only a published conclusive result ends startup early; one
            // that never reached control state is not yet observable.
            if !self.steady && conclusive(published) {
                self.settle(now);
            }
        }
        if now >= self.next {
            self.started = now;
            return Step::Probe;
        }
        match self.held {
            Some(probe) => Step::Publish(probe),
            None => Step::Wait,
        }
    }

    /// Record a probe result that finished at `now`, and return the result
    /// to publish, if any. No check is `due` again before that time.
    pub(super) fn record(
        &mut self,
        now: Duration,
        result: Probe,
        published: Probe,
        due: Duration,
    ) -> Option<Probe> {
        // A failure that finishes inside grace is withheld. One finishing
        // at or after expiry is the latest result and is published at once.
        self.failing = result == Probe::Failing;
        self.took = now.saturating_sub(self.started);
        self.due = due;
        let withheld = !self.steady && self.failing && now < self.grace;
        if !self.steady && (now >= self.grace || (result == published && conclusive(result))) {
            self.settle(now);
        } else {
            self.next = now.saturating_add(self.cadence(now));
            if !self.steady {
                // Probe again exactly at expiry so the published failure
                // is fresh rather than the last fast-phase sample.
                self.next = self.next.min(self.grace);
            }
        }
        // Unchanged telemetry needs no lock, and a withheld failure drops
        // any older result still waiting to be published.
        self.held = (!withheld && result != published).then_some(result);
        self.held
    }

    /// How long the loop may sleep after `now` before its next decision.
    pub(super) fn sleep(&self, now: Duration) -> Duration {
        let wait = self.tick.min(self.next.saturating_sub(now));
        // A result that the lifecycle lock kept from control state retries
        // at the fast cadence rather than waiting for the next interval.
        if self.held.is_some() {
            wait.min(self.fast)
        } else {
            wait
        }
    }

    /// The probe period at `now` before the next probe is scheduled.
    fn cadence(&self, now: Duration) -> Duration {
        if self.steady {
            self.steady_period(now)
        } else if now < self.ceiling {
            self.fast
        } else {
            self.tick
        }
    }

    /// The steady period: the interval, or while the latest probe failed,
    /// a tick, so recovery is noticed within about a tick. A failing
    /// loopback check is refused at once, but a `tcp` check to an
    /// unreachable host can take up to the connect timeout per address, so
    /// the period is at least as long as that probe took, keeping such
    /// checks from running back to back. Once every failing check backs off,
    /// it lasts until one is due. While everything passes, it also ends when
    /// the oldest pass is an interval old, which is sooner than an interval
    /// after a recovery. It never exceeds the interval, and an unchanged
    /// result takes no lock.
    fn steady_period(&self, now: Duration) -> Duration {
        let due = self.due.saturating_sub(now);
        if self.failing {
            self.tick.max(self.took).max(due).min(self.interval)
        } else if !due.is_zero() {
            due.min(self.interval)
        } else {
            self.interval
        }
    }

    /// End startup; the steady period runs from this moment.
    fn settle(&mut self, now: Duration) {
        self.steady = true;
        self.next = now.saturating_add(self.steady_period(now));
    }
}

/// A result that ends startup once it is in control state.
fn conclusive(probe: Probe) -> bool {
    matches!(probe, Probe::Passing | Probe::Undeclared)
}

/// `count` ticks of wall time, saturating rather than overflowing.
fn ticks(tick: Duration, count: u64) -> Duration {
    let nanos = tick.as_nanos().saturating_mul(u128::from(count));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests;
