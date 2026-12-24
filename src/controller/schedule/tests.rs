use super::*;
use crate::controller::startup::ActivationTiming;
use std::num::NonZeroU64;

const MS: Duration = Duration::from_millis(1);

fn timing(tick: Duration, grace_ticks: u64, interval_ticks: u64) -> HealthTiming {
    HealthTiming {
        activation: ActivationTiming { tick, max_ticks: 0 },
        interval_ticks: NonZeroU64::new(interval_ticks).unwrap(),
        grace_ticks,
    }
}

fn secs(seconds: u64) -> Duration {
    Duration::from_secs(seconds)
}

/// What a simulated health loop did, in elapsed time since activation.
#[derive(Debug, Default)]
struct Trace {
    probes: Vec<Duration>,
    /// Successful publications, as control state would read them back.
    published: Vec<(Duration, Probe)>,
    /// Publication attempts the held lifecycle lock refused.
    refused: Vec<Duration>,
    /// The longest single sleep the schedule asked for.
    longest_sleep: Duration,
}

/// Drive `schedule` the way `startup::run` does, with zero-time probes
/// whose result `probe` decides, until `end`. Publication fails while
/// `locked` holds, exactly as a busy nonblocking lock drops it.
fn simulate(
    timing: HealthTiming,
    end: Duration,
    probe: impl Fn(Duration) -> Probe,
    locked: impl Fn(Duration) -> bool,
) -> Trace {
    let mut schedule = Schedule::new(timing);
    let mut trace = Trace::default();
    let mut state = Probe::Unknown;
    let mut now = Duration::ZERO;
    while now <= end {
        let publish = match schedule.step(now, state) {
            Step::Probe => {
                trace.probes.push(now);
                schedule.record(now, probe(now), state, Duration::ZERO)
            }
            Step::Publish(result) => Some(result),
            Step::Wait => None,
        };
        if let Some(result) = publish {
            if locked(now) {
                trace.refused.push(now);
            } else if result != state {
                state = result;
                trace.published.push((now, result));
            }
        }
        let sleep = schedule.sleep(now);
        assert!(
            !sleep.is_zero(),
            "a nonzero tick never busy-waits at {now:?}"
        );
        trace.longest_sleep = trace.longest_sleep.max(sleep);
        now += sleep;
    }
    trace
}

fn never(_: Duration) -> bool {
    false
}

fn failing(_: Duration) -> Probe {
    Probe::Failing
}

#[test]
fn grace_zero_probes_at_activation_then_a_failure_every_tick() {
    let trace = simulate(timing(secs(1), 0, 30), secs(70), failing, never);
    let every_tick: Vec<_> = (0..=70).map(secs).collect();
    assert_eq!(trace.probes, every_tick);
    // An unchanged failure is published once.
    assert_eq!(trace.published, [(secs(0), Probe::Failing)]);
}

#[test]
fn grace_withholds_failures_and_publishes_a_fresh_probe_at_expiry() {
    let trace = simulate(timing(secs(1), 5, 30), secs(40), failing, never);
    // 250 ms cadence from activation, then exactly at the 5 s expiry.
    let fast: Vec<_> = (0..=20).map(|n| 250 * MS * n).collect();
    assert_eq!(trace.probes[..21], fast[..]);
    assert_eq!(trace.published, [(secs(5), Probe::Failing)]);
    // A published failure is probed again every tick from expiry.
    let every_tick: Vec<_> = (6..=40).map(secs).collect();
    assert_eq!(trace.probes[21..], every_tick[..]);
}

#[test]
fn a_pass_during_grace_is_published_at_once_and_ends_the_fast_phase() {
    let up = 1100 * MS;
    let probe = |now| {
        if now >= up {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let trace = simulate(timing(secs(1), 5, 30), secs(40), probe, never);
    assert_eq!(trace.published, [(1250 * MS, Probe::Passing)]);
    // The next wake reads the pass back; the interval runs from there.
    assert_eq!(trace.probes.last(), Some(&(1500 * MS + secs(30))));
    assert_eq!(trace.probes.len(), 7);
}

#[test]
fn steady_probes_follow_the_interval_and_wakes_stay_within_a_tick() {
    let probe = |_| Probe::Passing;
    let trace = simulate(timing(secs(1), 0, 3), secs(10), probe, never);
    assert_eq!(trace.probes, [secs(0), secs(3), secs(6), secs(9)]);
    assert_eq!(trace.published, [(secs(0), Probe::Passing)]);
    // The loop still checks stop intent and the binding every tick.
    assert_eq!(trace.longest_sleep, secs(1));
}

#[test]
fn a_pass_while_locked_keeps_the_fast_cadence_until_it_is_read_back() {
    let probe = |now| {
        if now >= secs(1) {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let locked = |now| now < secs(3);
    let trace = simulate(timing(secs(1), 10, 30), secs(40), probe, locked);
    assert_eq!(trace.published, [(secs(3), Probe::Passing)]);
    assert!(
        trace
            .refused
            .iter()
            .all(|at| *at >= secs(1) && *at < secs(3))
    );
    assert!(trace.probes.contains(&(2750 * MS)), "{:?}", trace.probes);
    assert_eq!(trace.probes.last(), Some(&(3250 * MS + secs(30))));
}

#[test]
fn a_failure_at_grace_expiry_retries_publication_at_the_fast_cadence() {
    let locked = |now| now < secs(7);
    let trace = simulate(timing(secs(1), 5, 30), secs(40), failing, locked);
    // The held lock delays `degraded` by its own duration, not until the
    // next interval; retries between the per-tick probes do not probe.
    assert_eq!(trace.published, [(secs(7), Probe::Failing)]);
    let retries: Vec<_> = (0..8).map(|n| secs(5) + 250 * MS * n).collect();
    assert_eq!(trace.refused, retries);
    let every_tick: Vec<_> = (6..=40).map(secs).collect();
    assert_eq!(trace.probes[21..], every_tick[..]);
}

#[test]
fn undeclared_checks_publish_once_then_follow_the_interval() {
    let probe = |_| Probe::Undeclared;
    let trace = simulate(timing(secs(1), 5, 30), secs(40), probe, never);
    assert_eq!(trace.published, [(secs(0), Probe::Undeclared)]);
    assert_eq!(trace.probes, [secs(0), 250 * MS + secs(30)]);
}

#[test]
fn grace_beyond_the_fast_ceiling_probes_each_tick_until_a_fresh_expiry_probe() {
    let trace = simulate(timing(secs(1), 40, 30), secs(80), failing, never);
    let fast = (0..80).map(|n| 250 * MS * n);
    let slow = (20..=40).map(secs);
    let failing_steady = (41..=80).map(secs);
    let expected: Vec<_> = fast.chain(slow).chain(failing_steady).collect();
    assert_eq!(trace.probes, expected);
    assert_eq!(trace.published, [(secs(40), Probe::Failing)]);
}

#[test]
fn a_failure_after_a_published_pass_is_not_withheld_during_grace() {
    let probe = |now| {
        if now < secs(1) {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let trace = simulate(timing(secs(1), 10, 2), secs(5), probe, never);
    assert_eq!(
        trace.published,
        [(secs(0), Probe::Passing), (2250 * MS, Probe::Failing)]
    );
}

#[test]
fn a_withheld_failure_drops_an_unpublished_pass() {
    let probe = |now| {
        if now < 500 * MS {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let locked = |now| now < 500 * MS;
    let trace = simulate(timing(secs(1), 5, 30), secs(4), probe, locked);
    assert!(trace.published.is_empty(), "{:?}", trace.published);
}

#[test]
fn a_probe_finishing_after_expiry_is_published_without_another_probe() {
    let mut schedule = Schedule::new(timing(secs(1), 5, 30));
    assert_eq!(schedule.step(4900 * MS, Probe::Unknown), Step::Probe);
    // A slow check started inside grace and finished after it.
    let publish = schedule.record(5100 * MS, Probe::Failing, Probe::Unknown, Duration::ZERO);
    assert_eq!(publish, Some(Probe::Failing));
    assert_eq!(schedule.step(5100 * MS, Probe::Failing), Step::Wait);
    assert_eq!(schedule.sleep(5100 * MS), secs(1));
    // The failure is probed again a tick after the probe finished.
    assert_eq!(schedule.step(6000 * MS, Probe::Failing), Step::Wait);
    assert_eq!(schedule.step(6100 * MS, Probe::Failing), Step::Probe);
}

#[test]
fn a_slow_failing_probe_waits_at_least_as_long_as_it_took() {
    let mut schedule = Schedule::new(timing(secs(1), 0, 30));
    assert_eq!(schedule.step(Duration::ZERO, Probe::Unknown), Step::Probe);
    // A check to an unreachable host ran into its connect timeout.
    assert_eq!(
        schedule.record(secs(10), Probe::Failing, Probe::Unknown, Duration::ZERO),
        Some(Probe::Failing)
    );
    assert_eq!(schedule.step(19900 * MS, Probe::Failing), Step::Wait);
    assert_eq!(schedule.step(secs(20), Probe::Failing), Step::Probe);
    // A probe slower than the interval never pushes past the interval.
    assert_eq!(
        schedule.record(secs(70), Probe::Failing, Probe::Failing, Duration::ZERO),
        None
    );
    assert_eq!(schedule.step(99900 * MS, Probe::Failing), Step::Wait);
    assert_eq!(schedule.step(secs(100), Probe::Failing), Step::Probe);
}

#[test]
fn unchanged_results_need_no_publication() {
    let mut schedule = Schedule::new(timing(secs(1), 0, 30));
    assert_eq!(schedule.step(Duration::ZERO, Probe::Passing), Step::Probe);
    assert_eq!(
        schedule.record(
            Duration::ZERO,
            Probe::Passing,
            Probe::Passing,
            Duration::ZERO
        ),
        None
    );
    assert_eq!(schedule.step(secs(1), Probe::Passing), Step::Wait);
}

#[test]
fn an_unchanged_failure_is_probed_next_tick_without_publication() {
    let mut schedule = Schedule::new(timing(secs(1), 0, 30));
    assert_eq!(schedule.step(Duration::ZERO, Probe::Failing), Step::Probe);
    assert_eq!(
        schedule.record(
            Duration::ZERO,
            Probe::Failing,
            Probe::Failing,
            Duration::ZERO
        ),
        None
    );
    assert_eq!(schedule.step(secs(1), Probe::Failing), Step::Probe);
}

#[test]
fn a_pass_at_grace_expiry_after_withheld_failures_restores_the_interval() {
    let probe = |now| {
        if now >= secs(5) {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let trace = simulate(timing(secs(1), 5, 30), secs(40), probe, never);
    assert_eq!(trace.published, [(secs(5), Probe::Passing)]);
    let after: Vec<_> = trace.probes.iter().filter(|at| **at > secs(5)).collect();
    assert_eq!(after, [&secs(35)]);
}

#[test]
fn a_recovery_the_lock_refuses_retries_fast_then_restores_the_interval() {
    let probe = |now| {
        if now >= secs(30) && now < 33500 * MS {
            Probe::Failing
        } else {
            Probe::Passing
        }
    };
    let locked = |now| now >= secs(34) && now < 35500 * MS;
    let trace = simulate(timing(secs(1), 0, 30), secs(70), probe, locked);
    assert_eq!(
        trace.published,
        [
            (secs(0), Probe::Passing),
            (secs(30), Probe::Failing),
            (35500 * MS, Probe::Passing)
        ]
    );
    assert!(!trace.refused.is_empty());
    assert!(
        trace
            .refused
            .iter()
            .all(|at| *at >= secs(34) && *at < 35500 * MS)
    );
    // The interval runs from the passing probe, not from its publication.
    let expected: Vec<_> = [0, 30, 31, 32, 33, 34, 64].map(secs).into();
    assert_eq!(trace.probes, expected);
}

#[test]
fn a_tunnel_up_after_grace_is_published_healthy_within_a_tick() {
    let up = 17300 * MS;
    let probe = |now| {
        if now >= up {
            Probe::Passing
        } else {
            Probe::Failing
        }
    };
    let trace = simulate(timing(secs(1), 5, 30), secs(50), probe, never);
    assert_eq!(
        trace.published,
        [(secs(5), Probe::Failing), (secs(18), Probe::Passing)]
    );
    // A pass restores the interval.
    let after: Vec<_> = trace.probes.iter().filter(|at| **at > secs(18)).collect();
    assert_eq!(after, [&secs(48)]);
}

#[test]
fn a_steady_failure_is_probed_every_tick_until_it_recovers() {
    let probe = |now| {
        if now >= secs(30) && now < 33500 * MS {
            Probe::Failing
        } else {
            Probe::Passing
        }
    };
    let trace = simulate(timing(secs(1), 0, 30), secs(70), probe, never);
    let expected: Vec<_> = [0, 30, 31, 32, 33, 34, 64].map(secs).into();
    assert_eq!(trace.probes, expected);
    assert_eq!(
        trace.published,
        [
            (secs(0), Probe::Passing),
            (secs(30), Probe::Failing),
            (secs(34), Probe::Passing)
        ]
    );
}

#[test]
fn a_zero_tick_probes_on_every_wake_without_sleeping() {
    let mut schedule = Schedule::new(timing(Duration::ZERO, 5, 30));
    for _ in 0..3 {
        assert_eq!(schedule.step(Duration::ZERO, Probe::Unknown), Step::Probe);
        schedule.record(
            Duration::ZERO,
            Probe::Failing,
            Probe::Unknown,
            Duration::ZERO,
        );
        assert_eq!(schedule.sleep(Duration::ZERO), Duration::ZERO);
    }
}

#[test]
fn huge_tick_counts_saturate() {
    let mut schedule = Schedule::new(timing(secs(1), u64::MAX, u64::MAX));
    assert_eq!(schedule.step(Duration::ZERO, Probe::Unknown), Step::Probe);
    assert_eq!(
        schedule.record(
            Duration::ZERO,
            Probe::Failing,
            Probe::Unknown,
            Duration::ZERO
        ),
        None
    );
    assert_eq!(schedule.sleep(Duration::ZERO), 250 * MS);
}

#[test]
fn a_failure_that_backs_off_waits_until_a_check_is_due() {
    let mut schedule = Schedule::new(timing(secs(1), 0, 30));
    assert_eq!(schedule.step(secs(200), Probe::Failing), Step::Probe);
    schedule.record(secs(200), Probe::Failing, Probe::Failing, secs(208));
    assert_eq!(schedule.step(secs(207), Probe::Failing), Step::Wait);
    // It still wakes every tick to notice a stop.
    assert_eq!(schedule.sleep(secs(201)), secs(1));
    assert_eq!(schedule.step(secs(208), Probe::Failing), Step::Probe);
    // Never longer than the interval.
    schedule.record(secs(208), Probe::Failing, Probe::Failing, secs(900));
    assert_eq!(schedule.step(secs(238), Probe::Failing), Step::Probe);
}

/// The times at which each port of a two-check profile is probed when the real
/// schedule and checks run together. Port 2 fails during `outage`; publication
/// fails while `locked` holds.
fn paired(
    end: Duration,
    outage: std::ops::Range<Duration>,
    locked: impl Fn(Duration) -> bool,
) -> [Vec<Duration>; 2] {
    let manifest = b"check\tweb\ttcp\t127.0.0.1\t1\tup\ncheck\tweb\ttcp\t127.0.0.1\t2\tdown\n";
    let mut checks = crate::health::Checks::parse(manifest);
    let seen = std::cell::RefCell::new([Vec::new(), Vec::new()]);
    let mut schedule = Schedule::new(timing(secs(1), 5, 30));
    let pace = schedule.pace();
    let mut state = Probe::Unknown;
    let mut now = Duration::ZERO;
    while now <= end {
        let publish = match schedule.step(now, state) {
            Step::Probe => {
                let result = checks.run_with(now, pace, |_, port, _| {
                    seen.borrow_mut()[usize::from(port) - 1].push(now);
                    if port == 2 && outage.contains(&now) {
                        Probe::Failing
                    } else {
                        Probe::Passing
                    }
                });
                schedule.record(now, result, state, checks.due(pace))
            }
            Step::Publish(result) => Some(result),
            Step::Wait => None,
        };
        if let Some(result) = publish.filter(|_| !locked(now)) {
            state = result;
        }
        now += schedule.sleep(now);
    }
    seen.into_inner()
}

#[test]
fn a_recovery_does_not_postpone_the_checks_that_kept_passing() {
    let [up, down] = paired(secs(130), secs(40)..secs(59), never);
    let gaps = |times: &[Duration]| {
        times
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .max()
            .unwrap()
    };
    assert!(gaps(&up) <= secs(31), "{up:?}");
    assert!(gaps(&down) <= secs(31), "{down:?}");
    assert!(up.len() <= 6, "{up:?}");
}

#[test]
fn a_start_with_one_slow_leg_probes_the_other_once() {
    let [up, down] = paired(secs(20), secs(0)..secs(1000), never);
    assert_eq!(up, [Duration::ZERO]);
    assert!(down.len() > 30, "{down:?}");
}

#[test]
fn an_unpublished_pass_is_not_probed_again() {
    let [up, down] = paired(secs(4), secs(0)..secs(0), |now| now < secs(4));
    assert_eq!(up, [Duration::ZERO]);
    assert_eq!(down, [Duration::ZERO]);
}
