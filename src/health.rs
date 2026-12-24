//! Health policy: restart backoff and the point-in-time TCP checks a
//! profile declares.
//!
//! Backoff counts elapsed controller ticks rather than wall-clock time, so
//! a clock correction can neither skip a retry nor stretch a backoff
//! indefinitely.

use crate::config::{CheckKind, Port, keyword};
use crate::runtime::control::Probe;
use crate::runtime::records;
use crate::tcp;
use std::io::Read as _;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

/// The longest backoff, in ticks.
pub const MAX_BACKOFF: u32 = 30;

/// How long one connection attempt may take, matching `nc -w 5`.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// The ticks to wait after `failures` consecutive failures: 1, doubling
/// per failure, capped at [`MAX_BACKOFF`].
pub fn backoff(failures: u32) -> u32 {
    // 2^5 already exceeds the cap; stopping there also avoids overflow.
    (1u32 << failures.min(5)).min(MAX_BACKOFF)
}

/// How long the far side may take to say something. A login banner needs one or
/// two round trips.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(2);

/// What a check takes as proof that a leg works.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Proof {
    /// The connection opens.
    Connect,
    /// The connection opens, and something arrives through it.
    Answer,
}

impl Proof {
    /// What proves a leg of `driver`. A stock ET client accepts connections even
    /// without a network, and nothing else says whether its tunnel works. An
    /// ettun leg records that itself, and OpenSSH can end by itself when its
    /// server stops answering.
    pub fn of(driver: &str) -> Self {
        if driver == crate::driver::ET {
            Self::Answer
        } else {
            Self::Connect
        }
    }
}

/// Whether a TCP connection to `host` port `port` opens now. Each address
/// `host` resolves to is tried in turn, each bounded by
/// [`CONNECT_TIMEOUT`]; nothing is sent, and the connection is closed at
/// once. When `proof` wants an answer, a connection that stays silent is
/// [`Probe::Unknown`]: the tunnel may be broken, or its service waits for its
/// client to speak first.
pub fn probe_tcp(host: &str, port: u16, proof: Proof) -> Probe {
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return Probe::Failing;
    };
    for address in addresses {
        if let Ok(stream) = tcp::connect(&address, CONNECT_TIMEOUT) {
            return match proof {
                Proof::Connect => Probe::Passing,
                Proof::Answer if answers(stream) => Probe::Passing,
                Proof::Answer => Probe::Unknown,
            };
        }
    }
    Probe::Failing
}

fn answers(mut stream: TcpStream) -> bool {
    stream.set_read_timeout(Some(ANSWER_TIMEOUT)).is_ok()
        && stream.read(&mut [0]).is_ok_and(|length| length > 0)
}

/// A check that has failed this long without a pass is probed less often.
/// Until then it keeps the quick cadence, so ordinary restarts and short
/// outages are noticed at once.
pub const BACKOFF_AFTER: Duration = Duration::from_secs(180);

/// The longest period of a check that connects without an answer.
const MAX_UNANSWERED: Duration = Duration::from_secs(600);

/// How often checks run once startup has ended.
#[derive(Clone, Copy, Debug)]
pub struct Pace {
    /// The quickest period for a failing check, and where its backoff starts.
    pub tick: Duration,
    /// The period of a passing check, and the longest backoff.
    pub interval: Duration,
}

/// A profile's checks and what each last observed.
///
/// Each check has its own schedule. A failing check is probed often, so that
/// its recovery shows quickly, but that must not repeat the checks that pass:
/// a passing check reaches the service behind the tunnel, and connecting and
/// closing without logging in makes some servers (OpenSSH, for one) refuse
/// everyone who shares that source address for a while.
#[derive(Debug)]
pub struct Checks(Vec<Check>);

#[derive(Debug)]
struct Check {
    /// `None` for a malformed record, which fails without being probed.
    target: Option<(String, Port)>,
    proof: Proof,
    state: State,
}

#[derive(Clone, Copy, Debug)]
enum State {
    New,
    Passing {
        /// When the passing probe started.
        at: Duration,
    },
    /// The connection opened, but nothing arrived. This starts at the slow period
    /// and backs off further: in an outage ET keeps every connection open, and
    /// delivers all of them at once afterwards, like the many that make some
    /// servers refuse a source.
    Unanswered {
        /// The current period.
        period: Duration,
        /// No probe is due before this.
        next: Duration,
    },
    Failing {
        /// When the first failure since the last pass started.
        since: Duration,
        /// The current backoff, zero until [`BACKOFF_AFTER`].
        period: Duration,
        /// No probe is due before this.
        next: Duration,
    },
}

impl Checks {
    /// The `check` records in `manifest`, the bytes of a generation's
    /// manifest as its caller authenticated them (the controller holds them
    /// bound to the manifest digest), so a check never runs from a file that
    /// changed since it was verified.
    pub fn parse(manifest: &[u8]) -> Self {
        // The profile's grammar declares a leg before its checks.
        let mut answering = Vec::new();
        let checks = records::lines(manifest).filter_map(|line| {
            let [kind, leg, driver, _] = records::fields::<4>(line);
            if kind == keyword::LEG.as_bytes()
                && std::str::from_utf8(driver).is_ok_and(|d| Proof::of(d) == Proof::Answer)
            {
                answering.push(leg);
            }
            let [kind, leg, check_kind, host, port, _label, extra] = records::fields::<7>(line);
            (kind == keyword::CHECK.as_bytes()).then(|| Check {
                target: target(check_kind, host, port, extra)
                    .map(|(host, port)| (host.to_owned(), port)),
                proof: if answering.contains(&leg) {
                    Proof::Answer
                } else {
                    Proof::Connect
                },
                state: State::New,
            })
        });
        Self(checks.collect())
    }

    /// Run the checks that are due at `now` and return the overall result.
    /// `now` is monotonic, like every time here.
    ///
    /// Passing only when every check's latest result is a pass, and
    /// [`Probe::Unknown`] when none fails but one got no answer;
    /// [`Probe::Undeclared`] when the profile declares none. A malformed
    /// check record counts as failing rather than being skipped, so a profile
    /// cannot pass a check it never ran.
    pub fn run(&mut self, now: Duration, pace: Pace) -> Probe {
        self.run_with(now, pace, probe_tcp)
    }

    /// [`Checks::run`], with `probe` making each connection.
    pub(crate) fn run_with(
        &mut self,
        now: Duration,
        pace: Pace,
        probe: impl Fn(&str, u16, Proof) -> Probe,
    ) -> Probe {
        // Every due check runs even after one fails, so a slow check costs
        // the same whatever its position.
        for check in &mut self.0 {
            if check.due(pace) > now {
                continue;
            }
            let result = check
                .target
                .as_ref()
                .map_or(Probe::Failing, |(host, port)| {
                    probe(host, port.get(), check.proof)
                });
            check.state = check.state.after(result, now, pace);
        }
        if self.0.is_empty() {
            Probe::Undeclared
        } else if self.any(|state| matches!(state, State::Failing { .. })) {
            Probe::Failing
        } else if self.any(|state| matches!(state, State::Unanswered { .. })) {
            Probe::Unknown
        } else {
            Probe::Passing
        }
    }

    /// When the next check is due, or zero when nothing defers it.
    pub fn due(&self, pace: Pace) -> Duration {
        self.0
            .iter()
            .map(|check| check.due(pace))
            .min()
            .unwrap_or_default()
    }

    fn any(&self, wanted: impl Fn(&State) -> bool) -> bool {
        self.0.iter().any(|check| wanted(&check.state))
    }
}

impl Check {
    fn due(&self, pace: Pace) -> Duration {
        match self.state {
            State::New => Duration::ZERO,
            State::Passing { at } => at.saturating_add(pace.interval),
            State::Unanswered { next, .. } | State::Failing { next, .. } => next,
        }
    }
}

impl State {
    /// The state after a probe that started at `now`.
    fn after(self, result: Probe, now: Duration, pace: Pace) -> Self {
        match result {
            Probe::Passing => return Self::Passing { at: now },
            Probe::Unknown => {
                let period = match self {
                    Self::Unanswered { period, .. } => period.saturating_mul(2),
                    _ => pace.interval,
                };
                let period = period.min(MAX_UNANSWERED).max(pace.interval);
                return Self::Unanswered {
                    period,
                    next: now.saturating_add(period),
                };
            }
            Probe::Failing | Probe::Undeclared => {}
        }
        let (since, period) = match self {
            Self::Failing { since, period, .. } => (since, period),
            Self::New | Self::Passing { .. } | Self::Unanswered { .. } => (now, Duration::ZERO),
        };
        let period = if now.saturating_sub(since) < BACKOFF_AFTER {
            Duration::ZERO
        } else {
            period.max(pace.tick).saturating_mul(2).min(pace.interval)
        };
        Self::Failing {
            since,
            period,
            next: now.saturating_add(period),
        }
    }
}

/// The host and port of a well-formed check record's fields, as the
/// configuration grammar writes them into the manifest.
fn target<'a>(kind: &[u8], host: &'a [u8], port: &[u8], extra: &[u8]) -> Option<(&'a str, Port)> {
    if !extra.is_empty() {
        return None;
    }
    CheckKind::parse(std::str::from_utf8(kind).ok()?)?;
    let port = Port::parse(std::str::from_utf8(port).ok()?)?;
    Some((std::str::from_utf8(host).ok()?, port))
}

#[cfg(test)]
mod tests;
