//! Stopping a generation's panes and removing its tmux session, ported
//! from `lib/fwdports/tmux.sh`.
//!
//! Every signal goes out only after three things are proven afresh at
//! that boundary: the generation still authorizes cleanup (the pointer
//! names it and its control record says `stopping`/`stopped`), tmux
//! shows the recorded pane live with its recorded leader (see
//! [`pane::verify`]), and the leader's group or session still holds only
//! that leader's processes (see [`owner`]). Stop authority is checked
//! again after those observations, immediately before each signal or
//! interrupt. A pane already down is accepted only once its recorded
//! scope is completely and unambiguously empty; a survivor is never
//! signaled on stale evidence. Session removal rests on the session's
//! nonce and its panes all being recorded; its caller holds the
//! authority.
//!
//! Two strategies stop a pane. The default sends TERM to the leader's
//! group and escalates to KILL. ettun's documented stop contract is
//! Ctrl-C, typed into the pane so the terminal signals whichever group is
//! in the foreground, with a second Ctrl-C as its force request; that one
//! is split into [`interrupt_ettun`], [`force_ettun`] and [`finish_ettun`] so
//! a generation can interrupt every ettun leg before waiting on any.

use super::evidence::{self, Binding, Evidence, EvidenceError};
use super::pane::{self, Liveness, VerifyError};
use super::replace;
use super::{GENERATION_VAR, PaneId, Server, SessionId, TmuxError, nonce_line, tab_fields};
use crate::config::Identifier;
use crate::digest::Sha256;
use crate::process::owner::{self, Leader, OwnershipError};
use crate::process::scope::{self, Observation, WaitError};
use crate::process::{Id, ProcessTable, Signal, Signaller};
use crate::runtime::control::{self, Desired, Phase};
use crate::runtime::{PointerKind, generation, pointer};
use crate::trust::TrustContext;
use std::fmt;
use std::fs;
use std::io;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// How long a stop waits: a wait for a scope to empty looks once and
/// then up to `attempts` more times, and a bounded verification tries
/// `attempts` times in all, each `delay` apart (Bash's meaning of its
/// one count).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The count both bounds share.
    pub attempts: NonZeroU32,
    /// The pause between looks.
    pub delay: Duration,
}

impl Bound {
    /// Parse Bash's spelling: a positive integer count and a decimal
    /// number of seconds (`0`, `0.02`, `3`, `1.5`; no sign, exponent, or
    /// leading zero).
    pub fn parse(attempts: &str, delay: &str) -> Option<Self> {
        let canonical = |digits: &str| {
            !digits.is_empty()
                && digits.bytes().all(|b| b.is_ascii_digit())
                && (digits == "0" || !digits.starts_with('0'))
        };
        if !canonical(attempts) || attempts.starts_with('0') {
            return None;
        }
        let (whole, fraction) = match delay.split_once('.') {
            Some((whole, fraction)) => (whole, Some(fraction)),
            None => (delay, None),
        };
        let fraction_ok =
            fraction.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
        if !canonical(whole) || !fraction_ok {
            return None;
        }
        Some(Self {
            attempts: attempts.parse().ok()?,
            delay: Duration::try_from_secs_f64(delay.parse().ok()?).ok()?,
        })
    }

    /// How long all of `attempts` last.
    pub fn span(self) -> Duration {
        self.delay.saturating_mul(self.attempts.get())
    }
}

/// What it took to stop a pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Its scope had already ended; nothing was signaled.
    Gone,
    /// It ended on the graceful request (TERM, or ettun's interrupts).
    Term,
    /// It ended only on KILL.
    Kill,
}

/// How far an ettun stop got after one of its two interrupts.
#[derive(Debug, PartialEq, Eq)]
pub enum Interrupt {
    /// Nothing remains to do.
    Done(Outcome),
    /// The Ctrl-C went out; [`force_ettun`] or [`finish_ettun`] comes next.
    Pending(Pending),
}

/// An interrupted session that must still be waited on. Only
/// [`interrupt_ettun`] makes one, from the session it just verified: an
/// arbitrary session that happened to be empty would let the finish
/// report success without any check. It names the evidence it was
/// verified from, so it finishes only the same pane's stop.
#[derive(Debug, PartialEq, Eq)]
pub struct Pending {
    sid: Id,
    evidence: PathBuf,
}

impl Pending {
    /// The interrupted session.
    pub fn sid(&self) -> Id {
        self.sid
    }
}

/// Why a pane was not stopped or its session not removed. Every case
/// retains the generation; none signals a process it could not prove
/// ours.
#[derive(Debug)]
pub enum StopError {
    /// The pointer or control record no longer authorizes cleanup.
    Revoked,
    /// The pane's evidence could not be read or names no owner.
    Evidence(EvidenceError),
    /// The pane's evidence records a leader that is not its own session
    /// (which tmux's `setsid` would have made it), or a terminal that no
    /// longer exists.
    UnownedEvidence,
    /// The pane could be proven neither live nor down.
    Unverified(VerifyError),
    /// The recorded scope could not be proven ours at the signal boundary.
    Ownership(OwnershipError),
    /// The leader is down but its group still has live members.
    GroupRemains,
    /// The group's emptiness could not be inspected.
    GroupUninspectable,
    /// TERM failed and the group is still live.
    TermUndelivered,
    /// The pane's ownership changed before KILL (with the reason tmux or
    /// the leader gave, when one did).
    ChangedBeforeKill(Option<VerifyError>),
    /// The group's emptiness could not be inspected before KILL.
    GroupUninspectableBeforeKill,
    /// The group outlived KILL.
    GroupRemainsAfterKill,
    /// The leader is down but its session still has live members.
    SessionRemains,
    /// The session's emptiness could not be inspected.
    SessionUninspectable,
    /// The first Ctrl-C could not be typed and the session is still live.
    InterruptUndelivered,
    /// The pane's ownership changed before the second Ctrl-C.
    ChangedBeforeSecondInterrupt(VerifyError),
    /// The leader exited before the second Ctrl-C but its session remains.
    LeaderExitedSessionRemains,
    /// The session's emptiness could not be inspected before the second
    /// Ctrl-C.
    SessionUninspectableBeforeSecondInterrupt,
    /// The second Ctrl-C could not be typed and the session is still live.
    SecondInterruptUndelivered,
    /// The session's emptiness could not be inspected after the second
    /// Ctrl-C.
    SessionUninspectableAfterSecondInterrupt,
    /// The session outlived the second Ctrl-C.
    SessionRemainsAfterSecondInterrupt,
    /// The generation's legs could not be listed.
    CannotListEvidence(io::Error),
    /// Pane evidence sits under a directory that is not a leg's.
    ForeignEvidence,
    /// [`force_ettun`] was handed another pane's interrupt.
    MismatchedPending,
    /// The generation's evidence names more than one tmux session.
    EvidenceSpansSessions,
    /// tmux could not answer about the recorded session.
    Tmux(TmuxError),
    /// The recorded session's nonce could not be read.
    NonceUnreadable,
    /// The recorded session holds another generation's nonce.
    OtherNonce,
    /// tmux could not list the session's panes.
    CannotEnumeratePanes,
    /// tmux listed no panes for a live session.
    NoPanes,
    /// tmux listed a pane ID that does not parse.
    MalformedPane,
    /// The session holds a pane no evidence records.
    UnrecordedPane,
}

impl fmt::Display for StopError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Revoked => f.write_str("generation no longer authorizes cleanup"),
            Self::Evidence(err) => err.fmt(f),
            Self::UnownedEvidence => {
                f.write_str("pane evidence names no owned process session or terminal")
            }
            Self::Unverified(err) => write!(f, "pane ownership cannot be verified: {err}"),
            Self::Ownership(err) => err.fmt(f),
            Self::GroupRemains => {
                f.write_str("recorded leader is no longer live; its group remains")
            }
            Self::GroupUninspectable => f.write_str("cannot inspect the recorded process group"),
            Self::TermUndelivered => {
                f.write_str("TERM could not be delivered to owned process group")
            }
            Self::ChangedBeforeKill(None) => f.write_str("pane ownership changed before KILL"),
            Self::ChangedBeforeKill(Some(err)) => {
                write!(f, "pane ownership changed before KILL: {err}")
            }
            Self::GroupUninspectableBeforeKill => {
                f.write_str("cannot inspect the recorded process group before KILL")
            }
            Self::GroupRemainsAfterKill => f.write_str("owned process group remains after KILL"),
            Self::SessionRemains => {
                f.write_str("recorded leader is no longer live; its recorded session remains")
            }
            Self::SessionUninspectable => {
                f.write_str("cannot inspect the recorded process session")
            }
            Self::InterruptUndelivered => {
                f.write_str("terminal interrupt could not be delivered to the owned pane")
            }
            Self::ChangedBeforeSecondInterrupt(err) => {
                write!(
                    f,
                    "pane ownership changed before the second interrupt: {err}"
                )
            }
            Self::LeaderExitedSessionRemains => {
                f.write_str("recorded leader exited but its recorded session remains")
            }
            Self::SessionUninspectableBeforeSecondInterrupt => f.write_str(
                "cannot inspect the recorded process session before the second interrupt",
            ),
            Self::SecondInterruptUndelivered => {
                f.write_str("second terminal interrupt could not be delivered to the owned pane")
            }
            Self::SessionUninspectableAfterSecondInterrupt => f.write_str(
                "cannot inspect the recorded process session after the second interrupt",
            ),
            Self::SessionRemainsAfterSecondInterrupt => {
                f.write_str("recorded session remains after the second interrupt")
            }
            Self::CannotListEvidence(err) => write!(f, "cannot list pane evidence: {err}"),
            Self::ForeignEvidence => f.write_str("pane evidence found outside any leg"),
            Self::MismatchedPending => f.write_str("interrupt belongs to another pane"),
            Self::EvidenceSpansSessions => {
                f.write_str("generation evidence spans multiple tmux sessions")
            }
            Self::Tmux(err) => err.fmt(f),
            Self::NonceUnreadable => f.write_str("cannot read the tmux session nonce"),
            Self::OtherNonce => f.write_str("refusing to remove a tmux session with another nonce"),
            Self::CannotEnumeratePanes => f.write_str("cannot enumerate tmux panes before removal"),
            Self::NoPanes => f.write_str("tmux returned no panes for a live session"),
            Self::MalformedPane => f.write_str("tmux returned a malformed pane identifier"),
            Self::UnrecordedPane => f.write_str("tmux session contains an unrecorded pane"),
        }
    }
}

impl std::error::Error for StopError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Evidence(err) => Some(err),
            Self::Unverified(err) | Self::ChangedBeforeSecondInterrupt(err) => Some(err),
            Self::ChangedBeforeKill(Some(err)) => Some(err),
            Self::Ownership(err) => Some(err),
            Self::CannotListEvidence(err) => Some(err),
            Self::Tmux(err) => Some(err),
            _ => None,
        }
    }
}

/// What allows a pane to be stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority {
    /// The whole generation is being stopped.
    Generation,
    /// The generation keeps running, and this leg's recorded process is being
    /// replaced; see [`super::replace`].
    Replacement,
}

/// One pane to stop, with everything its checks consult.
pub struct Stop<'a, T, S> {
    /// The generation's private tmux server.
    pub server: &'a Server,
    /// The process table the checks observe.
    pub table: &'a T,
    /// Where signals go.
    pub signals: &'a S,
    /// The runtime root holding the pointer.
    pub root: &'a Path,
    /// What allows the stop.
    pub authority: Authority,
    /// The pointer that must still name the generation.
    pub pointer: PointerKind,
    /// The pane's evidence, bound to its generation.
    pub binding: Binding<'a>,
    /// Who may own runtime state.
    pub ctx: &'a TrustContext,
    /// How long to wait for scopes to empty.
    pub bound: Bound,
}

impl<T: ProcessTable, S: Signaller> Stop<'_, T, S> {
    /// Whether the generation still authorizes cleanup: the pointer names
    /// it, with its digest, and its control record is stopping toward
    /// stopped, or it is running and the leg's record names the process that
    /// its evidence describes now. Checked before and after the observations each signal
    /// rests on, since stop authority can be withdrawn meanwhile.
    fn authorized(&self) -> bool {
        let Binding {
            generation, digest, ..
        } = self.binding;
        pointer::read(self.root, self.pointer, self.ctx)
            .is_ok_and(|published| published.names(generation, digest))
            && control::read(generation, digest, self.ctx).is_ok_and(|control| {
                let state = (control.phase, control.desired);
                match self.authority {
                    Authority::Generation => state == (Phase::Stopping, Desired::Stopped),
                    Authority::Replacement => {
                        state == (Phase::Running, Desired::Running)
                            && self
                                .evidence()
                                .is_ok_and(|current| replace::names(&self.binding, &current))
                    }
                }
            })
    }

    fn authorize(&self) -> Result<(), StopError> {
        if self.authorized() {
            Ok(())
        } else {
            Err(StopError::Revoked)
        }
    }

    fn verify(&self) -> Result<Liveness, VerifyError> {
        pane::verify(self.server, self.table, &self.binding, self.ctx)
    }

    fn evidence(&self) -> Result<Evidence, StopError> {
        evidence::read(&self.binding, self.ctx).map_err(StopError::Evidence)
    }

    /// The recorded leader, re-read from the evidence at each boundary as
    /// Bash did.
    fn leader(&self) -> Result<Leader, StopError> {
        self.evidence()?.owner().ok_or(StopError::UnownedEvidence)
    }

    fn wait_group(&self, pgid: Id, retries: u32) -> Result<(), WaitError> {
        scope::wait_group_empty(self.table, pgid, retries, self.bound.delay)
    }

    fn wait_session(&self, sid: Id) -> Result<(), WaitError> {
        scope::wait_session_empty(self.table, sid, self.bound.attempts.get(), self.bound.delay)
    }

    /// The recorded group, once its pane is down: a driver's own cleanup
    /// can end the pane before core's TERM, which is no reason to fail.
    /// Empty only on a complete, unambiguous absence.
    fn recorded_group(&self) -> Result<Observation, StopError> {
        Ok(scope::live_group(self.table, self.evidence()?.pgid))
    }

    /// Type ettun's Ctrl-C into the recorded pane, in one tmux command
    /// sequence that first turns off the pane's `synchronize-panes` (tmux
    /// would copy the key into every other pane of the window: a pane a
    /// user split in, never proven ours, or another ettun leg, for which
    /// a second Ctrl-C is a force request) and cancels copy mode (an
    /// attached user may have left the pane in it, where C-c is a mode
    /// key rather than terminal input). A stop that then fails leaves
    /// synchronization off on that pane; nothing relies on it.
    fn interrupt_pane(&self, pane: PaneId) -> Result<(), TmuxError> {
        let target = pane.to_string();
        self.server
            .quiet(&[
                "set-option",
                "-p",
                "-t",
                &target,
                "synchronize-panes",
                "off",
                ";",
                "copy-mode",
                "-q",
                "-t",
                &target,
                ";",
                "send-keys",
                "-t",
                &target,
                "C-c",
            ])
            .map(drop)
    }
}

/// Stop the pane by TERM to its leader's group, escalating to KILL.
pub fn terminate_group<T: ProcessTable, S: Signaller>(
    stop: &Stop<'_, T, S>,
) -> Result<Outcome, StopError> {
    stop.authorize()?;
    match stop.verify() {
        Ok(Liveness::Live) => {}
        Ok(Liveness::Down) => {
            return match stop.recorded_group()? {
                // Graceful driver cleanup won the race with TERM; recheck
                // stop authority before accepting the transition.
                Observation::Absent => stop.authorize().map(|()| Outcome::Gone),
                Observation::Members(_) => Err(StopError::GroupRemains),
                Observation::Indeterminate => Err(StopError::GroupUninspectable),
            };
        }
        Err(err) => return Err(StopError::Unverified(err)),
    }
    let leader = stop.leader()?;
    // Arm the passive hint before the final group verification and stop
    // authorization, leaving both checks immediately before TERM.
    let wake = stop.table.watch_exit(leader.pid);
    let pgid = owner::verify_group(stop.table, &leader).map_err(StopError::Ownership)?;
    stop.authorize()?;

    if stop.signals.signal_group(pgid, Signal::Term).is_err() {
        // The group may have ended between verification and the signal.
        return match stop.wait_group(pgid, 1) {
            Ok(()) => Ok(Outcome::Term),
            Err(_) => Err(StopError::TermUndelivered),
        };
    }
    if scope::wait_group_empty_with(
        stop.table,
        pgid,
        stop.bound.attempts.get(),
        stop.bound.delay,
        wake,
    )
    .is_ok()
    {
        return Ok(Outcome::Term);
    }

    // Escalation gets the same complete authentication as TERM: a leader
    // that exited leaving an apparent same-group process behind is not
    // proof the survivor is still ours.
    stop.authorize()?;
    match stop.verify() {
        Ok(Liveness::Live) => {}
        Ok(Liveness::Down) => {
            return match stop.recorded_group()? {
                // TERM completed just after the last bounded look.
                Observation::Absent => stop.authorize().map(|()| Outcome::Term),
                Observation::Members(_) => Err(StopError::ChangedBeforeKill(None)),
                Observation::Indeterminate => Err(StopError::GroupUninspectableBeforeKill),
            };
        }
        Err(err) => return Err(StopError::ChangedBeforeKill(Some(err))),
    }
    let pgid = owner::verify_group(stop.table, &stop.leader()?).map_err(StopError::Ownership)?;
    // Bash went straight to KILL here; TERM's recheck is cheap to match.
    stop.authorize()?;
    // A failed KILL is judged by the wait that follows.
    let _ = stop.signals.signal_group(pgid, Signal::Kill);
    stop.wait_group(pgid, stop.bound.attempts.get())
        .map(|()| Outcome::Kill)
        .map_err(|_| StopError::GroupRemainsAfterKill)
}

/// Deliver ettun's first Ctrl-C to the pane without waiting for its
/// session to drain.
pub fn interrupt_ettun<T: ProcessTable, S: Signaller>(
    stop: &Stop<'_, T, S>,
) -> Result<Interrupt, StopError> {
    stop.authorize()?;
    match stop.verify() {
        Ok(Liveness::Live) => {}
        Ok(Liveness::Down) => {
            return match stop.wait_session(stop.evidence()?.leader) {
                Ok(()) => stop.authorize().map(|()| Interrupt::Done(Outcome::Gone)),
                Err(WaitError::Indeterminate) => Err(StopError::SessionUninspectable),
                Err(WaitError::Remains) => Err(StopError::SessionRemains),
            };
        }
        Err(err) => return Err(StopError::Unverified(err)),
    }
    let leader = stop.leader()?;
    let scope = owner::verify_session_bounded(
        stop.table,
        &leader,
        stop.bound.attempts.get(),
        stop.bound.delay,
    )
    .map_err(StopError::Ownership)?;
    stop.authorize()?;
    // The terminal signals the current foreground group; Bash can defer a
    // direct TERM to a pane leader waiting in `fg`.
    if stop.interrupt_pane(stop.evidence()?.pane).is_err() {
        return match stop.wait_session(scope.sid) {
            Ok(()) => Ok(Interrupt::Done(Outcome::Term)),
            Err(_) => Err(StopError::InterruptUndelivered),
        };
    }
    Ok(Interrupt::Pending(Pending {
        sid: scope.sid,
        evidence: stop.binding.path.to_path_buf(),
    }))
}

/// Wait until `drained` for the session [`interrupt_ettun`] interrupted to
/// empty, escalating to ettun's second Ctrl-C only after the pane and
/// session are authenticated afresh. [`Interrupt::Pending`] then means that
/// [`finish_ettun`] must see the forced session end.
pub fn force_ettun<T: ProcessTable, S: Signaller>(
    stop: &Stop<'_, T, S>,
    pending: Pending,
    drained: Instant,
) -> Result<Interrupt, StopError> {
    if pending.evidence != stop.binding.path {
        return Err(StopError::MismatchedPending);
    }
    let sid = pending.sid;
    // An indeterminate final look is not proof of absence, but need not
    // veto escalation: the pane and the whole session are authenticated
    // afresh below, and persistent inspection failures stop it there.
    if scope::wait_session_empty_until(stop.table, sid, drained, stop.bound.delay).is_ok() {
        return Ok(Interrupt::Done(Outcome::Term));
    }
    stop.authorize()?;
    match stop.verify() {
        Ok(Liveness::Live) => {}
        // The leader exited while another group may remain: retain the
        // generation rather than guess that a survivor is still ours.
        Ok(Liveness::Down) => {
            return match stop.wait_session(stop.evidence()?.leader) {
                Ok(()) => stop.authorize().map(|()| Interrupt::Done(Outcome::Term)),
                Err(WaitError::Indeterminate) => {
                    Err(StopError::SessionUninspectableBeforeSecondInterrupt)
                }
                Err(WaitError::Remains) => Err(StopError::LeaderExitedSessionRemains),
            };
        }
        Err(err) => return Err(StopError::ChangedBeforeSecondInterrupt(err)),
    }
    let leader = stop.leader()?;
    let scope = owner::verify_session_bounded(
        stop.table,
        &leader,
        stop.bound.attempts.get(),
        stop.bound.delay,
    )
    .map_err(StopError::Ownership)?;
    // Session inspection can outlive the stop request.
    stop.authorize()?;
    if stop.interrupt_pane(stop.evidence()?.pane).is_err() {
        return match stop.wait_session(scope.sid) {
            Ok(()) => Ok(Interrupt::Done(Outcome::Term)),
            Err(_) => Err(StopError::SecondInterruptUndelivered),
        };
    }
    Ok(Interrupt::Pending(pending))
}

/// Wait until `ended` for a session that [`force_ettun`] interrupted again to
/// empty.
pub fn finish_ettun<T: ProcessTable, S: Signaller>(
    stop: &Stop<'_, T, S>,
    forced: &Pending,
    ended: Instant,
) -> Result<Outcome, StopError> {
    match scope::wait_session_empty_until(stop.table, forced.sid, ended, stop.bound.delay) {
        Ok(()) => Ok(Outcome::Term),
        Err(WaitError::Indeterminate) => Err(StopError::SessionUninspectableAfterSecondInterrupt),
        Err(WaitError::Remains) => Err(StopError::SessionRemainsAfterSecondInterrupt),
    }
}

/// Every step of ettun's stop, for one pane.
pub fn terminate_ettun<T: ProcessTable, S: Signaller>(
    stop: &Stop<'_, T, S>,
) -> Result<Outcome, StopError> {
    let deadline = || Instant::now() + stop.bound.span();
    let pending = match interrupt_ettun(stop)? {
        Interrupt::Done(outcome) => return Ok(outcome),
        Interrupt::Pending(pending) => pending,
    };
    match force_ettun(stop, pending, deadline())? {
        Interrupt::Done(outcome) => Ok(outcome),
        Interrupt::Pending(forced) => finish_ettun(stop, &forced, deadline()),
    }
}

/// Whether anything (a symlink included) is at `path`. Only a missing
/// path, or a parent that is no directory (a stray file in `legs/`, as
/// Bash's glob skipped), counts as absent: nothing can be under it.
fn exists(path: &Path) -> Result<bool, StopError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(err) => Err(StopError::CannotListEvidence(err)),
    }
}

/// Every evidence path a generation may hold, legs first in name order,
/// as Bash's glob listed them.
pub(crate) fn evidence_paths(generation: &Path) -> Result<Vec<PathBuf>, StopError> {
    let legs = generation.join(evidence::LEGS_DIR);
    let mut paths = Vec::new();
    match fs::read_dir(&legs) {
        Ok(entries) => {
            let mut names = Vec::new();
            for entry in entries {
                names.push(entry.map_err(StopError::CannotListEvidence)?.file_name());
            }
            names.sort();
            for name in names {
                match name.to_str().and_then(Identifier::parse) {
                    Some(leg) => paths.push(evidence::leg_path(generation, &leg)),
                    // Bash counted evidence under any name; the reader now
                    // refuses such a path, and skipping it could leave a
                    // pane it records unaccounted for, so it is refused.
                    None if exists(&legs.join(&name).join(evidence::LEG_FILE))? => {
                        return Err(StopError::ForeignEvidence);
                    }
                    None => {}
                }
            }
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(StopError::CannotListEvidence(err)),
    }
    paths.push(evidence::controller_path(generation));
    Ok(paths)
}

/// Kill the generation's tmux session once every pane in it is one its
/// evidence records.
///
/// The exact server, session ID, and nonce, never the session's friendly
/// name, are the authority for this destructive operation. A generation
/// with no evidence has no tmux authority (normal after a crash before
/// session creation), and a session already gone needs nothing.
pub fn remove_session(
    server: &Server,
    generation: &Path,
    digest: Sha256,
    ctx: &TrustContext,
) -> Result<(), StopError> {
    let mut session: Option<SessionId> = None;
    let mut recorded = Vec::new();
    for path in evidence_paths(generation)? {
        if !exists(&path)? {
            continue;
        }
        let binding = Binding {
            generation,
            digest,
            path: &path,
        };
        let evidence = evidence::read(&binding, ctx).map_err(StopError::Evidence)?;
        if session.is_some_and(|known| known != evidence.session) {
            return Err(StopError::EvidenceSpansSessions);
        }
        session = Some(evidence.session);
        recorded.push(evidence.pane);
    }
    let Some(session) = session else {
        return Ok(());
    };
    let target = session.to_string();
    match server.quiet(&["has-session", "-t", &target]) {
        Ok(_) => {}
        // A server or session that is gone has nothing to remove; a tmux
        // that cannot run says nothing either way.
        Err(TmuxError::Failed) => return Ok(()),
        Err(err) => return Err(StopError::Tmux(err)),
    }
    let nonce = generation::nonce(generation).ok_or(StopError::NonceUnreadable)?;
    let held = server
        .quiet(&["show-environment", "-t", &target, GENERATION_VAR])
        .map_err(|_| StopError::NonceUnreadable)?;
    if held != nonce_line(nonce) {
        return Err(StopError::OtherNonce);
    }
    let panes = server
        .run(&["list-panes", "-s", "-t", &target, "-F", "#{pane_id}"])
        .map_err(|_| StopError::CannotEnumeratePanes)?;
    let mut any = false;
    for line in panes.lines().filter(|line| !line.is_empty()) {
        let [id] = tab_fields::<1>(line);
        let pane = PaneId::parse(id).ok_or(StopError::MalformedPane)?;
        if !recorded.contains(&pane) {
            return Err(StopError::UnrecordedPane);
        }
        any = true;
    }
    if !any {
        return Err(StopError::NoPanes);
    }
    server
        .run(&["kill-session", "-t", &target])
        .map(drop)
        .map_err(StopError::Tmux)
}

#[cfg(test)]
mod tests;
