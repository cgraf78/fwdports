//! Proving that a live process group or session is the one a pane's
//! evidence recorded, immediately before it is signaled.
//!
//! tmux starts each pane's leader with `setsid`, so the leader's PID names
//! its session and (until job control moves it) its group. The evidence
//! records the leader's PID with its start identity, terminal, and group.
//! A signal goes out only after a fresh observation shows the same leader
//! lifetime still heading a scope whose every member matches.

use super::scope::{self, Observation};
use super::{Id, ProcessTable, StartIdentity};
use std::fmt;
use std::thread;
use std::time::Duration;

/// A pane leader as its evidence recorded it.
///
/// No session field: the leader's PID is its session, as `setsid` made
/// it. (Bash's macOS evidence recorded `ps`'s sanitized session column,
/// usually 0, so the recorded value could not be compared anyway.)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Leader {
    /// The leader's PID, which is also its session ID.
    pub pid: Id,
    /// The leader's start identity when the pane was recorded.
    pub start: StartIdentity,
    /// The pane terminal's device number, resolved by the caller from the
    /// path tmux reported (see [`super::tty_device`]).
    pub tty: u64,
    /// The leader's process group when the pane was recorded.
    pub pgid: Id,
}

/// Why a recorded scope cannot be proven to still be ours. No variant
/// proves absence; each refuses the signal. Display gives the Bash
/// diagnostic without its `fwdports: ` prefix.
#[derive(Debug, PartialEq, Eq)]
pub enum OwnershipError {
    /// No process has the leader's PID.
    LeaderGone,
    /// The process table could not be read to find the leader.
    LeaderUninspectable,
    /// The leader's PID now names another process lifetime (or one whose
    /// start identity the kernel withholds).
    LeaderChanged,
    /// The group has no members.
    GroupGone,
    /// The group's membership could not be read completely.
    GroupUninspectable,
    /// A live group member is outside the leader's session or terminal.
    UnverifiableGroupMember,
    /// The group no longer contains the leader.
    LeaderAbsentFromGroup,
    /// The session has no members.
    SessionGone,
    /// The session's membership could not be read completely.
    SessionUninspectable,
    /// The leader left its recorded group or terminal.
    LeaderChangedScope,
    /// The session no longer contains the leader.
    LeaderAbsentFromSession,
    /// The leader exited while its session was being read.
    LeaderExitedDuringObservation,
    /// The leader's PID changed lifetime while its session was being read.
    LeaderChangedDuringObservation,
}

impl fmt::Display for OwnershipError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            // Bash could not tell these apart and printed one message.
            Self::LeaderGone | Self::LeaderUninspectable => "recorded leader is no longer live",
            Self::LeaderChanged => "recorded leader process identity changed",
            Self::GroupGone | Self::GroupUninspectable => {
                "recorded process group is no longer live"
            }
            Self::UnverifiableGroupMember => "process group contains an unverifiable member",
            Self::LeaderAbsentFromGroup => "recorded leader is absent from its process group",
            Self::SessionGone => "recorded process session is no longer live",
            Self::SessionUninspectable => "cannot inspect the recorded process session",
            Self::LeaderChangedScope => "recorded leader changed process scope",
            Self::LeaderAbsentFromSession => "recorded leader is absent from its process session",
            Self::LeaderExitedDuringObservation => {
                "recorded leader exited during session observation"
            }
            Self::LeaderChangedDuringObservation => {
                "recorded leader changed during session observation"
            }
        })
    }
}

impl std::error::Error for OwnershipError {}

/// A verified session, as its signal targets: the session ID (the leader's
/// PID) and the leader's group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionScope {
    /// The session to signal, the leader's PID.
    pub sid: Id,
    /// The leader's process group.
    pub pgid: Id,
}

/// Prove that `leader`'s group is still its own: the leader lifetime is
/// unchanged, it is still a member, and every live member shares its
/// session and terminal. Returns the group to signal.
pub fn verify_group(table: &impl ProcessTable, leader: &Leader) -> Result<Id, OwnershipError> {
    check_start(table, leader, Checkpoint::Before)?;
    let members = match scope::group(table, leader.pgid) {
        Observation::Members(members) => members,
        Observation::Absent => return Err(OwnershipError::GroupGone),
        Observation::Indeterminate => return Err(OwnershipError::GroupUninspectable),
    };
    // A zombie cannot receive the signal, and it loses its terminal at exit
    // (and, on macOS, its readable session), so it would fail every check
    // while posing no risk.
    for member in members.iter().filter(|m| !m.is_inert()) {
        if member.sid != Some(leader.pid.get()) || member.tty != Some(leader.tty) {
            return Err(OwnershipError::UnverifiableGroupMember);
        }
    }
    if !members.iter().any(|m| m.pid == leader.pid.get()) {
        return Err(OwnershipError::LeaderAbsentFromGroup);
    }
    Ok(leader.pgid)
}

/// Prove that `leader`'s session is still its own: the leader lifetime is
/// unchanged before and after the session is read, and the leader is a
/// member still in its recorded group and terminal.
pub fn verify_session(
    table: &impl ProcessTable,
    leader: &Leader,
) -> Result<SessionScope, OwnershipError> {
    check_start(table, leader, Checkpoint::Before)?;
    let members = match scope::session(table, leader.pid) {
        Observation::Members(members) => members,
        Observation::Absent => return Err(OwnershipError::SessionGone),
        Observation::Indeterminate => return Err(OwnershipError::SessionUninspectable),
    };
    let Some(recorded) = members.iter().find(|m| m.pid == leader.pid.get()) else {
        return Err(OwnershipError::LeaderAbsentFromSession);
    };
    if recorded.pgid != leader.pgid.get() || recorded.tty != Some(leader.tty) {
        return Err(OwnershipError::LeaderChangedScope);
    }
    check_start(table, leader, Checkpoint::After)?;
    Ok(SessionScope {
        sid: leader.pid,
        pgid: leader.pgid,
    })
}

/// [`verify_session`], tried up to `attempts` times in all (at least
/// once), `delay` apart.
///
/// One verification is one snapshot, and a member exiting while it is
/// taken fails it even when the next would pass. A signal still needs one
/// complete, fresh success; a persistent failure returns its last error.
pub fn verify_session_bounded(
    table: &impl ProcessTable,
    leader: &Leader,
    attempts: u32,
    delay: Duration,
) -> Result<SessionScope, OwnershipError> {
    let mut attempt = 0;
    loop {
        match verify_session(table, leader) {
            Ok(scope) => return Ok(scope),
            Err(err) => {
                attempt += 1;
                if attempt >= attempts {
                    return Err(err);
                }
            }
        }
        thread::sleep(delay);
    }
}

/// Whether another process has the PID of a leader that began at `start`.
///
/// That proves that the leader's session, and a group with the same ID, are
/// empty: the kernel gives a PID to a new process only while no session or
/// group has that ID. (The numbers start over after a reboot, when nothing
/// of the recorded scope can be left.) A process with an unreadable start
/// identity proves nothing.
pub fn pid_reused(table: &impl ProcessTable, leader: Id, start: &StartIdentity) -> bool {
    table
        .inspect(leader.get())
        .ok()
        .flatten()
        .and_then(|process| process.start)
        .is_some_and(|current| current != *start)
}

/// Whether a start check precedes or follows the session read, which
/// decides its diagnostics.
#[derive(Clone, Copy)]
enum Checkpoint {
    Before,
    After,
}

/// The leader's current start identity must equal the recorded one.
fn check_start(
    table: &impl ProcessTable,
    leader: &Leader,
    at: Checkpoint,
) -> Result<(), OwnershipError> {
    let (gone, changed) = match at {
        Checkpoint::Before => (OwnershipError::LeaderGone, OwnershipError::LeaderChanged),
        Checkpoint::After => (
            OwnershipError::LeaderExitedDuringObservation,
            OwnershipError::LeaderChangedDuringObservation,
        ),
    };
    match table.inspect(leader.pid.get()) {
        Ok(Some(process)) if process.start.as_ref() == Some(&leader.start) => Ok(()),
        Ok(Some(_)) => Err(changed),
        Ok(None) => Err(gone),
        Err(_) => Err(OwnershipError::LeaderUninspectable),
    }
}

#[cfg(test)]
mod tests;
