//! Which processes still belong to a recorded process group or session,
//! and waiting for one to empty.
//!
//! A process can fork while the table is being read, so one scan that
//! finds nobody is not proof of absence: a child appearing during its
//! parent's exit can fall between the two reads. Every "absent" answer
//! therefore needs two complete scans, and a scan that fails is
//! [`Indeterminate`](Observation::Indeterminate), never absent. Callers
//! signal only on a fresh positive observation and declare a scope gone
//! only on proven absence.

use super::{Id, Process, ProcessTable};
use std::fmt;
use std::io;
use std::thread;
use std::time::{Duration, Instant};

/// What one look at a group or session found.
#[derive(Debug, PartialEq, Eq)]
pub enum Observation {
    /// These members, in table order.
    Members(Vec<Process>),
    /// Proven absent.
    Absent,
    /// The table could not be read completely, or what it showed cannot
    /// prove absence.
    Indeterminate,
}

/// Every process in group `pgid`, zombies included, needing two empty
/// scans to report it absent.
///
/// Membership is the full ownership snapshot that verification checks,
/// so a zombie member stays in it; [`live_group`] answers whether cleanup
/// still has work.
pub fn group(table: &impl ProcessTable, pgid: Id) -> Observation {
    stable(|| scan_matching(table, |p| p.pgid == pgid.get()))
}

/// The members of group `pgid` that can still run, needing two scans
/// without a live member to report it absent.
///
/// Bash filtered zombies out of an already-stable membership, so one scan
/// showing only zombies proved absence; a child forked just before its
/// parent exited could be missed by that scan. Stabilizing the live view
/// closes that window.
pub fn live_group(table: &impl ProcessTable, pgid: Id) -> Observation {
    stable(|| match scan_matching(table, |p| p.pgid == pgid.get()) {
        Observation::Members(members) => {
            live(members).map_or(Observation::Absent, Observation::Members)
        }
        other => other,
    })
}

/// Every process in session `sid`, zombies included, from one scan.
///
/// One empty scan does not prove a session absent, so this is not public:
/// [`live_session`] adds the stability rules and [`super::owner`] needs
/// only the leader's presence.
pub(crate) fn session(table: &impl ProcessTable, sid: Id) -> Observation {
    let observation = scan_matching(table, |p| p.sid == Some(sid.get()));
    // Group 0 holds kernel threads, never a member of a user session; one
    // here means the record was misread (Bash's session adapter refused it).
    match observation {
        Observation::Members(members) if members.iter().any(|p| p.pgid == 0) => {
            Observation::Indeterminate
        }
        other => other,
    }
}

/// The members of session `sid` that can still run.
///
/// Absence needs two scans that each found nobody live. Then:
/// - if either scan saw the session as zombies only, its numeric anchor is
///   the inert original leader, so the session is empty;
/// - otherwise a process still answering at the session's PID after two
///   empty scans is either a race or PID reuse, and neither proves the
///   session empty.
pub fn live_session(table: &impl ProcessTable, sid: Id) -> Observation {
    let look = || match session(table, sid) {
        Observation::Members(members) => match live(members) {
            Some(live) => Look::Live(live),
            None => Look::ZombiesOnly,
        },
        Observation::Absent => Look::Absent,
        Observation::Indeterminate => Look::Indeterminate,
    };
    let first = match look() {
        Look::Live(members) => return Observation::Members(members),
        Look::Indeterminate => return Observation::Indeterminate,
        quiet => quiet,
    };
    let second = match look() {
        Look::Live(members) => return Observation::Members(members),
        Look::Indeterminate => return Observation::Indeterminate,
        quiet => quiet,
    };
    if first == Look::ZombiesOnly || second == Look::ZombiesOnly {
        Observation::Absent
    } else if table.signalable(sid.get()) {
        Observation::Indeterminate
    } else {
        Observation::Absent
    }
}

/// Why waiting for a scope to empty did not succeed.
#[derive(Debug, PartialEq, Eq)]
pub enum WaitError {
    /// Live members remained when the retries ran out.
    Remains,
    /// The scope could not be inspected.
    Indeterminate,
}

impl fmt::Display for WaitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Remains => "live members remain",
            Self::Indeterminate => "the process table cannot be inspected",
        })
    }
}

impl std::error::Error for WaitError {}

/// Wait until group `pgid` has no live member, looking again up to
/// `retries` more times `delay` apart. An inspection failure ends the
/// wait at once: a group's emptiness was a precondition for escalating a
/// signal, and an unreadable table must not look like progress.
pub fn wait_group_empty(
    table: &impl ProcessTable,
    pgid: Id,
    retries: u32,
    delay: Duration,
) -> Result<(), WaitError> {
    wait_group_empty_with(table, pgid, retries, delay, None::<fn(Duration) -> _>)
}

/// Like [`wait_group_empty`], with an optional one-shot leader exit wake.
/// The wake may prompt an extra observation, never replace a scheduled
/// one or serve as evidence about any member of the group.
pub(crate) fn wait_group_empty_with(
    table: &impl ProcessTable,
    pgid: Id,
    retries: u32,
    delay: Duration,
    mut wake: Option<impl FnMut(Duration) -> io::Result<bool>>,
) -> Result<(), WaitError> {
    let mut retries = retries;
    loop {
        match live_group(table, pgid) {
            Observation::Absent => return Ok(()),
            Observation::Indeterminate => return Err(WaitError::Indeterminate),
            Observation::Members(_) if retries == 0 => return Err(WaitError::Remains),
            Observation::Members(_) => {}
        }
        retries -= 1;
        let Some(wait) = wake.as_mut() else {
            thread::sleep(delay);
            continue;
        };
        let start = Instant::now();
        match wait(delay) {
            Ok(true) => {
                wake = None;
                // A worker can survive its leader, and an incomplete
                // extra look cannot bring forward the escalation check.
                if live_group(table, pgid) == Observation::Absent {
                    return Ok(());
                }
            }
            Ok(false) => {}
            Err(_) => wake = None,
        }
        let remaining = delay.saturating_sub(start.elapsed());
        if !remaining.is_zero() {
            thread::sleep(remaining);
        }
    }
}

/// Wait until session `sid` has no live member, looking again up to
/// `retries` more times `delay` apart.
///
/// A process can exit while a session snapshot is being collected, so an
/// indeterminate look is retried within the same bound, but it is never
/// accepted as proof that the session is empty.
pub fn wait_session_empty(
    table: &impl ProcessTable,
    sid: Id,
    retries: u32,
    delay: Duration,
) -> Result<(), WaitError> {
    let mut index = 0;
    loop {
        let failure = match live_session(table, sid) {
            Observation::Absent => return Ok(()),
            Observation::Members(_) => WaitError::Remains,
            Observation::Indeterminate => WaitError::Indeterminate,
        };
        if index >= retries {
            return Err(failure);
        }
        thread::sleep(delay);
        index += 1;
    }
}

/// Like [`wait_session_empty`], bounded by `deadline` instead of a count, so
/// sessions that drain at the same time can share one wait. It always looks
/// once, however late it is called.
pub fn wait_session_empty_until(
    table: &impl ProcessTable,
    sid: Id,
    deadline: Instant,
    delay: Duration,
) -> Result<(), WaitError> {
    loop {
        let failure = match wait_session_empty(table, sid, 0, delay) {
            Ok(()) => return Ok(()),
            Err(failure) => failure,
        };
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(failure);
        }
        thread::sleep(delay.min(left));
    }
}

/// A single look at a session, before the stability rules.
#[derive(Debug, PartialEq, Eq)]
enum Look {
    Live(Vec<Process>),
    ZombiesOnly,
    Absent,
    Indeterminate,
}

/// One scan's members matching `wanted`.
fn scan_matching(table: &impl ProcessTable, wanted: impl Fn(&Process) -> bool) -> Observation {
    let Ok(processes) = table.scan() else {
        return Observation::Indeterminate;
    };
    let members: Vec<Process> = processes.into_iter().filter(wanted).collect();
    if members.is_empty() {
        Observation::Absent
    } else {
        Observation::Members(members)
    }
}

/// `look` again when it reports absence, so absence takes two scans.
fn stable(look: impl Fn() -> Observation) -> Observation {
    match look() {
        Observation::Absent => look(),
        other => other,
    }
}

/// The members that are not zombies, or `None` if all are.
fn live(members: Vec<Process>) -> Option<Vec<Process>> {
    let live: Vec<Process> = members.into_iter().filter(|p| !p.is_inert()).collect();
    (!live.is_empty()).then_some(live)
}

#[cfg(test)]
mod tests;
