//! Binding a live pane to its leader process, and later deciding whether
//! the bound pane is still live, conclusively down, or no longer provably
//! ours.

use super::evidence::{self, Binding, Evidence, EvidenceError};
use super::{GENERATION_VAR, PaneId, Server, SessionId, Stderr, TmuxError, nonce_line, tab_fields};
use crate::process::{self, Id, ProcessTable};
use crate::runtime::{RuntimeError, generation};
use crate::trust::{FileIdentity, TrustContext};
use std::fmt;
use std::path::Path;

/// The pane fields every observation reads: session, pane, leader PID,
/// terminal, and whether tmux holds it dead.
const SNAPSHOT_FORMAT: &str = "#{session_id}\t#{pane_id}\t#{pane_pid}\t#{pane_tty}\t#{pane_dead}";

/// Why a pane could not be recorded.
#[derive(Debug)]
pub enum RecordError {
    /// The destination or the record itself failed.
    Evidence(EvidenceError),
    /// The generation's manifest could not be checked.
    Runtime(RuntimeError),
    /// A tmux command failed or the session holds another nonce.
    Tmux(TmuxError),
    /// The manifest digest differed before the pane was observed.
    GenerationChangedBefore,
    /// tmux did not report a live pane of the session with a leader and a
    /// terminal.
    InvalidRelationship,
    /// The leader's process record could not be read.
    LeaderUninspectable,
    /// The leader's terminal is not the pane's.
    TerminalMismatch,
    /// tmux reported something different the second time.
    PaneChanged,
    /// The manifest changed while the pane was observed.
    GenerationChangedDuring,
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evidence(err) => err.fmt(f),
            Self::Runtime(err) => err.fmt(f),
            Self::Tmux(err) => err.fmt(f),
            Self::GenerationChangedBefore => {
                f.write_str("generation changed before pane observation")
            }
            Self::InvalidRelationship => f.write_str("live tmux pane relationship is invalid"),
            Self::LeaderUninspectable => f.write_str("cannot inspect tmux pane leader"),
            Self::TerminalMismatch => f.write_str("tmux pane terminal does not match its leader"),
            Self::PaneChanged => f.write_str("tmux pane changed while being observed"),
            Self::GenerationChangedDuring => {
                f.write_str("generation changed during pane observation")
            }
        }
    }
}

impl std::error::Error for RecordError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Evidence(err) => Some(err),
            Self::Runtime(err) => Some(err),
            Self::Tmux(err) => Some(err),
            _ => None,
        }
    }
}

impl From<EvidenceError> for RecordError {
    fn from(err: EvidenceError) -> Self {
        Self::Evidence(err)
    }
}

impl From<RuntimeError> for RecordError {
    fn from(err: RuntimeError) -> Self {
        Self::Runtime(err)
    }
}

impl From<TmuxError> for RecordError {
    fn from(err: TmuxError) -> Self {
        Self::Tmux(err)
    }
}

/// Observe `pane` of `session` and its leader process, and publish the
/// evidence at the binding's path, whose generation's manifest digest must
/// be the binding's throughout.
///
/// tmux is asked twice, before and after the leader is read, so a pane
/// replaced in between is caught; the leader's start identity then binds
/// the recorded PID to this one process lifetime, since a PID alone can be
/// reused. The manifest is checked before and after the observation, its
/// closing identity read after its closing hash.
pub fn record(
    server: &Server,
    table: &impl ProcessTable,
    session: SessionId,
    pane: PaneId,
    binding: &Binding,
    ctx: &TrustContext,
) -> Result<(), RecordError> {
    let (generation, expected) = (binding.generation, binding.digest);
    evidence::check_destination(binding, ctx)?;
    let (digest, manifest_before) = generation::manifest_record(generation, ctx)?;
    if digest != expected {
        return Err(RecordError::GenerationChangedBefore);
    }
    let nonce = generation::nonce(generation).ok_or(EvidenceError::PathEscapes)?;
    let before = snapshot_with_nonce(server, session, pane, nonce, Observation::Record)?;
    let [recorded_session, recorded_pane, pid, tty, dead] = tab_fields::<5>(&before);
    let leader = Id::new(number(pid).unwrap_or(0));
    let (Some(leader), true, true, true, "0") = (
        leader,
        recorded_session == session.to_string(),
        recorded_pane == pane.to_string(),
        is_terminal_path(tty),
        dead,
    ) else {
        return Err(RecordError::InvalidRelationship);
    };
    // Resolve the terminal tmux just reported before reading the leader,
    // so the comparison is against that terminal even if the pane closes
    // meanwhile (which the second snapshot then reports).
    let device = process::tty_device(Path::new(tty));
    let process = table
        .inspect(leader.get())
        .ok()
        .flatten()
        .ok_or(RecordError::LeaderUninspectable)?;
    let (Some(start), Some(sid), Some(pgid)) = (process.start, process.sid, Id::new(process.pgid))
    else {
        return Err(RecordError::LeaderUninspectable);
    };
    if process.tty.is_none() || process.tty != device {
        return Err(RecordError::TerminalMismatch);
    }

    if server.run(&snapshot_args(&pane.to_string()))? != before {
        return Err(RecordError::PaneChanged);
    }
    let digest = generation::manifest_digest(generation, ctx)?;
    let manifest = generation.join(generation::MANIFEST_FILE);
    let manifest_after = FileIdentity::lstat(&manifest)
        .map_err(|err| RuntimeError::CannotInspect(manifest.clone(), err))?;
    if digest != expected || manifest_after != manifest_before {
        return Err(RecordError::GenerationChangedDuring);
    }

    let evidence = Evidence {
        session,
        pane,
        leader,
        start,
        tty: tty.to_owned(),
        sid,
        pgid,
        parent: process.ppid,
        state: process.state.to_string(),
    };
    evidence::publish(binding, &evidence)?;
    Ok(())
}

/// Recording shows tmux errors; verification may use separate queries to
/// distinguish missing from unfamiliar state without printing diagnostics.
enum Observation {
    Record,
    Verify,
}

/// Query the nonce and pane together. The two records must be distinct:
/// a partial or multiline reply cannot bind a pane to the generation.
fn snapshot_with_nonce(
    server: &Server,
    session: SessionId,
    pane: PaneId,
    nonce: &str,
    observation: Observation,
) -> Result<String, TmuxError> {
    let (session, pane) = (session.to_string(), pane.to_string());
    let args = verification_args(&session, &pane);
    let (args, stderr) = match observation {
        Observation::Record => (&args[4..], Stderr::Shown),
        Observation::Verify => (args.as_slice(), Stderr::Quiet),
    };
    let reply = server.call(args, stderr)?;
    let (recorded_nonce, snapshot) = reply
        .split_once('\n')
        .filter(|(_, snapshot)| !snapshot.contains('\n'))
        .ok_or(TmuxError::UnexpectedReply)?;
    if recorded_nonce != nonce_line(nonce) {
        return Err(TmuxError::NonceMismatch);
    }
    Ok(snapshot.to_owned())
}

/// The exact read commands, shared by single- and multi-pane verification.
fn verification_args<'a>(session: &'a str, pane: &'a str) -> [&'a str; 14] {
    let [display, print, target, pane, format] = snapshot_args(pane);
    [
        "has-session",
        "-t",
        session,
        ";",
        "show-environment",
        "-t",
        session,
        GENERATION_VAR,
        ";",
        display,
        print,
        target,
        pane,
        format,
    ]
}

/// Request the same identity fields before and after kernel inspection.
fn snapshot_args(pane: &str) -> [&str; 5] {
    ["display-message", "-p", "-t", pane, SNAPSHOT_FORMAT]
}

/// A terminal path tmux may report: under `/dev/`, without the control
/// characters that would corrupt the evidence record.
fn is_terminal_path(text: &str) -> bool {
    text.starts_with("/dev/") && !text.contains(['\t', '\n', '\r'])
}

/// A decimal number (`^[0-9]+$`, bounded to `u32`).
fn number(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// What a check of recorded pane evidence concluded, when it concluded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Liveness {
    /// The pane and its recorded leader lifetime are live.
    Live,
    /// The recorded leader lifetime has ended (only a zombie of it may
    /// remain) and tmux no longer shows the pane live: ordinary liveness
    /// failure, not an ownership question.
    Down,
}

/// Why recorded pane evidence proves neither liveness nor death. Status
/// never turns this ambiguity into a right to signal.
#[derive(Debug)]
pub enum VerifyError {
    /// The evidence could not be read or is not bound to the generation.
    Evidence(EvidenceError),
    /// The session exists but its nonce could not be read.
    NonceUnreadable,
    /// The session holds another generation's nonce.
    NonceChanged,
    /// tmux reports the pane with another session, leader, or terminal.
    IdentityChanged,
    /// The leader's record, or a process at its PID that may be it,
    /// cannot be read.
    LeaderUninspectable,
    /// The leader no longer matches its recorded lifetime, terminal,
    /// session, group, or parent.
    OwnershipChanged,
    /// tmux no longer shows the pane live (its terminal closed, or the
    /// pane, session, or server is gone), but the recorded leader lifetime
    /// still runs.
    LeaderOutlivedTerminal,
    /// tmux could not be run at all, which says nothing about the server.
    Tmux(TmuxError),
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Evidence(err) => err.fmt(f),
            Self::NonceUnreadable => f.write_str("cannot read the tmux session nonce"),
            Self::NonceChanged => f.write_str("tmux session nonce changed"),
            Self::IdentityChanged => f.write_str("tmux pane identity changed"),
            Self::LeaderUninspectable => f.write_str("cannot inspect tmux pane leader"),
            Self::OwnershipChanged => f.write_str("pane process ownership evidence changed"),
            Self::LeaderOutlivedTerminal => {
                f.write_str("recorded leader outlived its pane terminal")
            }
            Self::Tmux(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Evidence(err) => Some(err),
            Self::Tmux(err) => Some(err),
            _ => None,
        }
    }
}

/// What one pane snapshot shows, before the leader's own record is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// Exactly the recorded pane, leader, and terminal, not dead.
    Live,
    /// No longer shown: the server, session, or pane is gone, or tmux
    /// reaped it (every field empty).
    Gone,
    /// The recorded pane with its terminal closed: held dead, or (since
    /// tmux 3.8) without a PID. tmux marks a pane dead when its terminal
    /// closes, which a leader that ignores the hangup survives, so only
    /// the leader's own record can say it ended.
    Closed,
}

/// Map a failed query to [`Shape::Gone`] only when the tmux client ran
/// and exited unsuccessfully, as it does for a missing server, session,
/// or pane; a client that could not start or was killed by a signal
/// proves nothing either way.
fn absent(err: TmuxError) -> Result<Shape, VerifyError> {
    match err {
        TmuxError::Failed => Ok(Shape::Gone),
        err => Err(VerifyError::Tmux(err)),
    }
}

/// Check the bound evidence against tmux and the leader process.
pub fn verify(
    server: &Server,
    table: &impl ProcessTable,
    binding: &Binding,
    ctx: &TrustContext,
) -> Result<Liveness, VerifyError> {
    let evidence = evidence::read(binding, ctx).map_err(VerifyError::Evidence)?;
    // A pane tmux no longer shows live is down only once its leader is
    // gone too: killing the pane, its session, or the server leaves a
    // leader that ignores the hangup running, as does a closed terminal.
    match observe(server, binding, &evidence)? {
        Shape::Live => check_leader(table, &evidence).map(|()| Liveness::Live),
        Shape::Gone | Shape::Closed => check_exited(table, &evidence).map(|()| Liveness::Down),
    }
}

/// A read-only fast path for the healthy status of one built-in generation.
/// A negative result means the caller must use `verify` for each pane. The
/// batch is not evidence of absence and is never used to authorize signals.
pub(crate) fn all_live_for_status(
    server: &Server,
    table: &impl ProcessTable,
    bindings: &[Binding<'_>],
    ctx: &TrustContext,
) -> bool {
    status_snapshot(server, table, bindings, ctx).is_some()
}

/// Match a single complete tmux reply to every recorded pane, then check
/// each leader independently against the kernel just as `verify` does.
fn status_snapshot(
    server: &Server,
    table: &impl ProcessTable,
    bindings: &[Binding<'_>],
    ctx: &TrustContext,
) -> Option<()> {
    let first = bindings.first()?;
    let nonce = generation::nonce(first.generation)?;
    let recorded = bindings
        .iter()
        .map(|binding| {
            if binding.generation != first.generation || binding.digest != first.digest {
                return None;
            }
            evidence::read(binding, ctx).ok()
        })
        .collect::<Option<Vec<_>>>()?;
    let session = recorded.first()?.session;
    if recorded.iter().any(|pane| pane.session != session) {
        return None;
    }
    let target = session.to_string();
    // Keep exact pane lookups and their session context. A list-panes
    // hook can change pane placement, and linked windows can appear
    // under a different session in a listing than in a `%pane` lookup.
    let targets: Vec<String> = recorded.iter().map(|pane| pane.pane.to_string()).collect();
    let mut queue = Vec::new();
    for pane in &targets {
        queue.extend(verification_args(&target, pane));
        queue.push(";");
    }
    queue.pop(); // Separate only the existing observations; no extra hooks.
    let reply = server.quiet(&queue).ok()?;
    let mut rows = reply.split('\n');
    let expected = nonce_line(nonce);
    for pane in &recorded {
        if rows.next()? != expected || classify(rows.next()?, pane).ok()? != Shape::Live {
            return None;
        }
        check_leader(table, pane).ok()?;
    }
    rows.next().is_none().then_some(())
}

/// What tmux shows of the evidence's pane.
fn observe(server: &Server, binding: &Binding, evidence: &Evidence) -> Result<Shape, VerifyError> {
    // The read bound the evidence to this nonce, so it exists.
    let nonce = generation::nonce(binding.generation)
        .ok_or(VerifyError::Evidence(EvidenceError::BindingInvalid))?;
    match snapshot_with_nonce(
        server,
        evidence.session,
        evidence.pane,
        nonce,
        Observation::Verify,
    ) {
        Ok(snapshot) => classify(&snapshot, evidence),
        Err(TmuxError::NonceMismatch) => Err(VerifyError::NonceChanged),
        // A failed queue does not say which command failed. Query each
        // boundary to distinguish missing state from unreadable evidence.
        Err(TmuxError::Failed | TmuxError::UnexpectedReply) => {
            observe_separately(server, evidence, nonce)
        }
        Err(err) => Err(VerifyError::Tmux(err)),
    }
}

/// Diagnose the individual lookups after tmux could not give a full reply.
fn observe_separately(
    server: &Server,
    evidence: &Evidence,
    nonce: &str,
) -> Result<Shape, VerifyError> {
    let session = evidence.session.to_string();
    if let Err(err) = server.quiet(&["has-session", "-t", &session]) {
        return absent(err);
    }
    let recorded = server
        .quiet(&["show-environment", "-t", &session, GENERATION_VAR])
        .map_err(|_| VerifyError::NonceUnreadable)?;
    if recorded != nonce_line(nonce) {
        return Err(VerifyError::NonceChanged);
    }
    match server.quiet(&snapshot_args(&evidence.pane.to_string())) {
        Ok(snapshot) => classify(&snapshot, evidence),
        Err(err) => absent(err),
    }
}

/// Classify one pane snapshot against the evidence.
///
/// Since tmux 3.8 a pane reports an empty PID once its terminal closes,
/// while `pane_dead` still reads 0 until the server reaps the child; once
/// reaped, every field is empty, and `display-message` succeeds rather
/// than failing.
fn classify(snapshot: &str, evidence: &Evidence) -> Result<Shape, VerifyError> {
    let [session, pane, pid, tty, dead] = tab_fields::<5>(snapshot);
    if session.is_empty() && pane.is_empty() {
        return Ok(Shape::Gone);
    }
    let same_pane = session == evidence.session.to_string() && pane == evidence.pane.to_string();
    if same_pane && pid == evidence.leader.to_string() && tty == evidence.tty && dead == "0" {
        return Ok(Shape::Live);
    }
    // The recorded pane, dead or without a PID, has a closed terminal.
    // Any other mismatch is ambiguous and fails closed.
    if same_pane && (dead == "1" || number(pid).is_none()) {
        return Ok(Shape::Closed);
    }
    Err(VerifyError::IdentityChanged)
}

/// tmux no longer shows the pane live; it is down once its recorded
/// leader lifetime has ended (or only a zombie of it remains, not yet
/// reaped). Bash took the pane's absence or closed terminal alone as
/// death, but a leader that redirects its output and ignores the hangup
/// outlives both.
fn check_exited(table: &impl ProcessTable, evidence: &Evidence) -> Result<(), VerifyError> {
    let process = table
        .inspect(evidence.leader.get())
        .map_err(|_| VerifyError::LeaderUninspectable)?;
    match process {
        None => Ok(()),
        Some(p) if p.is_inert() => Ok(()),
        Some(p) => match &p.start {
            Some(start) if *start == evidence.start => Err(VerifyError::LeaderOutlivedTerminal),
            Some(_) => Ok(()),
            // The kernel withholds the start of a process running as
            // another effective user (macOS). A leader recorded heading its
            // own session and group (as tmux's `setsid` makes it) keeps
            // both for life, so a process in another group or session is a
            // reused PID; one that may be the leader is ambiguous.
            None if evidence.owner().is_some()
                && (p.pgid != evidence.pgid.get()
                    || p.sid.is_some_and(|sid| sid != evidence.sid)) =>
            {
                Ok(())
            }
            None => Err(VerifyError::LeaderUninspectable),
        },
    }
}

/// tmux has just shown the pane live, so a leader that cannot be read is
/// missing ownership evidence, not proof the pane is dead.
fn check_leader(table: &impl ProcessTable, evidence: &Evidence) -> Result<(), VerifyError> {
    let process = table
        .inspect(evidence.leader.get())
        .ok()
        .flatten()
        .ok_or(VerifyError::LeaderUninspectable)?;
    let tty = process::tty_device(Path::new(&evidence.tty));
    if process.start.as_ref() != Some(&evidence.start)
        || tty.is_none()
        || process.tty != tty
        || process.sid != Some(evidence.sid)
        || process.pgid != evidence.pgid.get()
        || process.ppid != evidence.parent
    {
        return Err(VerifyError::OwnershipChanged);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
