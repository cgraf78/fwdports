//! Creating, shaping, and aborting a generation's tmux session.
//!
//! A session is created with its generation nonce already in its
//! environment, and each later step reads the nonce back before it acts.
//! A step that fails after creating something removes exactly what it
//! created, by ID on the private socket; names and process patterns are
//! never cleanup authority.

use super::{
    CONTROL_WINDOW, GENERATION_VAR, PaneId, Server, SessionId, Stderr, TRANSPORT_WINDOW, TmuxError,
    WindowId, check_nonce, is_real_dir, nonce_line, tab_fields, with_command,
};
use crate::config::Identifier;
use crate::pathtext;
use std::ffi::OsStr;
use std::path::Path;

/// The pane option holding a transport pane's label, which the window's
/// border format shows.
const LABEL_OPTION: &str = "@fwdports_label";
/// The controller pane's title.
const CONTROLLER_TITLE: &str = "controller";

/// Create the detached session `name` on `server`, its first window the
/// transport window running `command` in `start_dir`, with `nonce` in its
/// environment. Returns the session and its first pane.
///
/// Fails without creating anything if the tmux executable, socket
/// directory, nonce, or start directory is unsafe. A session that does not
/// read back with the nonce and pane it was created with is killed.
pub fn create<C: AsRef<OsStr>>(
    server: &Server,
    name: &Identifier,
    nonce: &str,
    start_dir: &Path,
    command: &[C],
) -> Result<(SessionId, PaneId), TmuxError> {
    if !is_executable(server.tmux()) || command.is_empty() {
        return Err(TmuxError::Unavailable);
    }
    let socket = pathtext::bytes(server.socket());
    if !socket.starts_with(b"/") {
        return Err(TmuxError::SocketNotAbsolute);
    }
    // A control character would corrupt the tab- and line-separated
    // records the socket path is later written into.
    if socket.iter().any(|b| matches!(b, b'\n' | b'\r' | b'\t'))
        || !is_real_dir(&pathtext::path(pathtext::dirname(socket)))
    {
        return Err(TmuxError::UnsafeSocketParent);
    }
    check_nonce(nonce)?;
    if !is_real_dir(start_dir) {
        return Err(TmuxError::StartDirectoryUnavailable);
    }

    // `new-session -e` installs the nonce in the same server transaction
    // that creates the session; a later set-environment would leave a
    // window in which a same-name session existed without ownership
    // evidence. The queue also pins the detached-server lifecycle options
    // after the user's config loads but before this deliberately detached
    // supervision session exists.
    let env = nonce_line(nonce);
    let argv = with_command(
        &[
            "start-server".as_ref(),
            ";".as_ref(),
            "set-option".as_ref(),
            "-g".as_ref(),
            "destroy-unattached".as_ref(),
            "off".as_ref(),
            ";".as_ref(),
            "set-option".as_ref(),
            "-s".as_ref(),
            "exit-empty".as_ref(),
            "on".as_ref(),
            ";".as_ref(),
            "set-option".as_ref(),
            "-s".as_ref(),
            "exit-unattached".as_ref(),
            "off".as_ref(),
            ";".as_ref(),
            "new-session".as_ref(),
            "-d".as_ref(),
            "-P".as_ref(),
            "-F".as_ref(),
            "#{session_id}:#{pane_id}".as_ref(),
            "-s".as_ref(),
            name.as_str().as_ref(),
            "-n".as_ref(),
            TRANSPORT_WINDOW.as_ref(),
            "-c".as_ref(),
            start_dir.as_os_str(),
            "-e".as_ref(),
            env.as_ref(),
        ],
        command,
    );
    let reply = server.run(&argv)?;
    let (session_part, pane_part) = reply.split_once(':').unwrap_or((&reply, ""));
    let session = SessionId::parse(session_part).ok_or(TmuxError::InvalidSessionIdentity)?;
    let Some(pane) = PaneId::parse(pane_part) else {
        // The session was created; without its pane it cannot be
        // verified, so remove it by the ID tmux reported, once it reads
        // back with the nonce `-e` installed.
        let _ = abort(server, session, nonce, Stderr::Quiet);
        return Err(TmuxError::InvalidSessionIdentity);
    };

    // Retaining a dead pane lets the controller report the real exit
    // status. It is set at once, while the pane's process is still
    // present; runners stay in the foreground and never self-daemonize.
    // One client runs the queries and the option in order and stops at
    // the first failure: each client costs an exec, which endpoint
    // security can make slow.
    // Rollback kills the session only while it holds this nonce: the
    // session may already be gone, and its ID reused by another
    // generation's session on a new server.
    let (session_text, pane_text) = (session.to_string(), pane.to_string());
    let rollback = || {
        let _ = abort(server, session, nonce, Stderr::Quiet);
    };
    let Ok(reply) = server.run(&[
        "show-environment",
        "-t",
        &session_text,
        GENERATION_VAR,
        ";",
        "display-message",
        "-p",
        "-t",
        &pane_text,
        "#{session_id}",
        ";",
        "set-option",
        "-p",
        "-t",
        &pane_text,
        "remain-on-exit",
        "on",
    ]) else {
        rollback();
        return Err(TmuxError::Failed);
    };
    let mut lines = reply.lines();
    if lines.next() != Some(nonce_line(nonce).as_str()) || lines.next() != Some(&session_text) {
        rollback();
        return Err(TmuxError::OwnershipUnverified);
    }
    Ok((session, pane))
}

/// Kill `session` if it still holds `nonce`; succeed if it is already
/// gone.
///
/// This covers only the gap after `new-session` returned the session's ID
/// but before durable pane evidence could be written. Past that point
/// cleanup needs the stronger process evidence.
pub fn abort_created(server: &Server, session: SessionId, nonce: &str) -> Result<(), TmuxError> {
    abort(server, session, nonce, Stderr::Shown)
}

/// [`abort_created`], with tmux's own errors shown or discarded: rollback
/// inside another operation reports that operation's failure instead.
fn abort(
    server: &Server,
    session: SessionId,
    nonce: &str,
    stderr: Stderr,
) -> Result<(), TmuxError> {
    check_nonce(nonce)?;
    let target = session.to_string();
    if server.quiet(&["has-session", "-t", &target]).is_err() {
        return Ok(());
    }
    let recorded = server.quiet(&["show-environment", "-t", &target, GENERATION_VAR])?;
    if recorded != nonce_line(nonce) {
        return Err(TmuxError::RefusingToAbortOtherNonce);
    }
    server
        .call(&["kill-session", "-t", &target], stderr)
        .map(drop)
}

/// Split a new pane running `command` in `start_dir` into `session`'s
/// current window, after checking the session still holds `nonce`.
///
/// A pane that does not read back in `session` fails the split; the
/// caller then aborts the whole session.
pub fn split<C: AsRef<OsStr>>(
    server: &Server,
    session: SessionId,
    nonce: &str,
    start_dir: &Path,
    command: &[C],
) -> Result<PaneId, TmuxError> {
    check_nonce(nonce)?;
    if command.is_empty() {
        return Err(TmuxError::Unavailable);
    }
    if !server.nonce_is(session, nonce)? {
        return Err(TmuxError::NonceChangedBeforePane);
    }
    let target = session.to_string();
    let argv = with_command(
        &[
            "split-window".as_ref(),
            "-d".as_ref(),
            "-P".as_ref(),
            "-F".as_ref(),
            "#{pane_id}".as_ref(),
            "-t".as_ref(),
            target.as_ref(),
            "-c".as_ref(),
            start_dir.as_os_str(),
        ],
        command,
    );
    let pane = PaneId::parse(&server.run(&argv)?).ok_or(TmuxError::UnexpectedReply)?;
    let pane_text = pane.to_string();
    let reply = server.run(&[
        "display-message",
        "-p",
        "-t",
        &pane_text,
        "#{session_id}",
        ";",
        "set-option",
        "-p",
        "-t",
        &pane_text,
        "remain-on-exit",
        "on",
    ])?;
    if reply.lines().next() != Some(&target) {
        return Err(TmuxError::UnexpectedReply);
    }
    Ok(pane)
}

/// Label `pane` as leg `leg` run by `driver`, name its window the
/// transport window, and spread the window's panes evenly.
pub fn configure_transport_pane(
    server: &Server,
    session: SessionId,
    nonce: &str,
    pane: PaneId,
    leg: &Identifier,
    driver: &Identifier,
) -> Result<(), TmuxError> {
    check_nonce(nonce)?;
    let (session_text, pane_text) = (session.to_string(), pane.to_string());
    // Authenticate the session and pane in one query before any change.
    let reply = server.run(&[
        "show-environment",
        "-t",
        &session_text,
        GENERATION_VAR,
        ";",
        "display-message",
        "-p",
        "-t",
        &pane_text,
        "#{session_id}\t#{window_id}",
    ])?;
    let (recorded_nonce, placement) = reply.split_once('\n').ok_or(TmuxError::UnexpectedReply)?;
    let [recorded_session, window] = tab_fields::<2>(placement.lines().next().unwrap_or(""));
    if recorded_nonce != nonce_line(nonce) {
        return Err(TmuxError::NonceMismatch);
    }
    let window = WindowId::parse(window)
        .filter(|_| recorded_session == session_text)
        .ok_or(TmuxError::UnexpectedReply)?;
    let window_text = window.to_string();

    // A pane-scoped label tells similar transport logs apart even after a
    // child sets the terminal title. The user's border colors and other
    // styles stay; only the label's visibility is ensured, so it shows on
    // stock configurations too. tmux runs the sequence in order and stops
    // at the first failing command.
    let label = format!("{leg} [{driver}]");
    let height_prefix = format!("fwdports-layout:{nonce}\t");
    let height_field = "#{pane_height}";
    let framed_height = format!("{height_prefix}{height_field}");
    let heights = server.run(&[
        "set-option",
        "-p",
        "-t",
        &pane_text,
        LABEL_OPTION,
        &label,
        ";",
        "select-pane",
        "-t",
        &pane_text,
        "-T",
        &label,
        ";",
        "rename-window",
        "-t",
        &window_text,
        TRANSPORT_WINDOW,
        ";",
        "set-option",
        "-w",
        "-t",
        &window_text,
        "automatic-rename",
        "off",
        ";",
        "set-option",
        "-w",
        "-t",
        &window_text,
        "allow-rename",
        "off",
        ";",
        "set-option",
        "-w",
        "-t",
        &window_text,
        "pane-border-format",
        &format!(" #{{{LABEL_OPTION}}} "),
        ";",
        "set-option",
        "-w",
        "-t",
        &window_text,
        "pane-border-status",
        "top",
        ";",
        "select-layout",
        "-t",
        &window_text,
        "even-vertical",
        ";",
        "list-panes",
        "-t",
        &window_text,
        "-F",
        &framed_height,
    ])?;
    // The user's layout hooks can print to the same client. Only the
    // height reply belongs at the end; if its framing is incomplete,
    // use the original separate read to keep the two outputs apart.
    let frames = heights
        .split('\n')
        .skip_while(|line| !line.starts_with(&height_prefix))
        .map(|line| line.strip_prefix(&height_prefix).unwrap_or_default());
    let spread = layout_spread(frames).or_else(|_| {
        let reply = server.run(&["list-panes", "-t", &window_text, "-F", height_field])?;
        layout_spread(reply.split('\n'))
    })?;
    if spread > 1 {
        // tmux 3.2a gives the title rows to the last pane in
        // even-vertical; newer releases balance with titles present. Fall
        // back only when the observed geometry proves the layout uneven.
        server.run(&[
            "set-option",
            "-w",
            "-t",
            &window_text,
            "pane-border-status",
            "off",
            ";",
            "select-layout",
            "-t",
            &window_text,
            "even-vertical",
            ";",
            "set-option",
            "-w",
            "-t",
            &window_text,
            "pane-border-status",
            "top",
        ])?;
    }
    Ok(())
}

/// The difference between the tallest and shortest pane in the reply.
fn layout_spread<'a>(values: impl Iterator<Item = &'a str>) -> Result<u32, TmuxError> {
    let mut heights = Vec::new();
    for line in values {
        if line.is_empty() || !line.bytes().all(|b| b.is_ascii_digit()) {
            return Err(TmuxError::UnexpectedReply);
        }
        heights.push(
            line.parse::<u32>()
                .map_err(|_| TmuxError::UnexpectedReply)?,
        );
    }
    match (heights.iter().min(), heights.iter().max()) {
        (Some(min), Some(max)) => Ok(max - min),
        _ => Err(TmuxError::UnexpectedReply),
    }
}

/// Kill `window` once the session still holds `nonce` and both `window`
/// and `pane` read back where they were created.
pub fn abort_created_window(
    server: &Server,
    session: SessionId,
    nonce: &str,
    window: WindowId,
    pane: PaneId,
) -> Result<(), TmuxError> {
    check_nonce(nonce)?;
    if !server.nonce_is(session, nonce)? {
        return Err(TmuxError::NonceMismatch);
    }
    let window_text = window.to_string();
    let window_record = server.run(&[
        "display-message",
        "-p",
        "-t",
        &window_text,
        "#{session_id}:#{window_id}",
    ])?;
    let pane_record = server.run(&[
        "display-message",
        "-p",
        "-t",
        &pane.to_string(),
        "#{session_id}:#{window_id}:#{pane_id}",
    ])?;
    if window_record != format!("{session}:{window}")
        || pane_record != format!("{session}:{window}:{pane}")
    {
        return Err(TmuxError::UnexpectedReply);
    }
    server.run(&["kill-window", "-t", &window_text]).map(drop)
}

/// Create the controller window running `command` in `start_dir` in
/// `session`, after checking the session still holds `nonce`. Returns the
/// controller pane.
///
/// A window that cannot be identified aborts the session; one that cannot
/// be configured is removed, or failing that, the session is.
pub fn create_control_window<C: AsRef<OsStr>>(
    server: &Server,
    session: SessionId,
    nonce: &str,
    start_dir: &Path,
    command: &[C],
) -> Result<PaneId, TmuxError> {
    check_nonce(nonce)?;
    if command.is_empty() {
        return Err(TmuxError::Unavailable);
    }
    if !is_real_dir(start_dir) {
        return Err(TmuxError::StartDirectoryUnavailable);
    }
    if !server.nonce_is(session, nonce)? {
        return Err(TmuxError::NonceChangedBeforeController);
    }
    let target = format!("{session}:");
    let argv = with_command(
        &[
            "new-window".as_ref(),
            "-d".as_ref(),
            "-P".as_ref(),
            "-F".as_ref(),
            "#{window_id}:#{pane_id}".as_ref(),
            "-t".as_ref(),
            target.as_ref(),
            "-n".as_ref(),
            CONTROL_WINDOW.as_ref(),
            "-c".as_ref(),
            start_dir.as_os_str(),
        ],
        command,
    );
    let reply = server.run(&argv)?;
    let (window, pane) = match control_identity(&reply) {
        Ok(ids) => ids,
        Err(shape) => {
            let aborted = abort(server, session, nonce, Stderr::Quiet).is_ok();
            return Err(match (shape, aborted) {
                (IdentityShape::Invalid, true) => TmuxError::InvalidControllerIdentity,
                (IdentityShape::Invalid, false) => {
                    TmuxError::CannotAbortAfterInvalidControllerIdentity
                }
                (IdentityShape::Malformed, true) => TmuxError::MalformedControllerIdentity,
                (IdentityShape::Malformed, false) => {
                    TmuxError::CannotAbortAfterMalformedControllerIdentity
                }
            });
        }
    };
    if configure_control_window(server, session, window, pane).is_ok() {
        return Ok(pane);
    }
    if abort_created_window(server, session, nonce, window, pane).is_ok()
        || abort(server, session, nonce, Stderr::Quiet).is_ok()
    {
        return Err(TmuxError::ControllerSetupFailed);
    }
    Err(TmuxError::CannotAbortIncompleteController)
}

/// How a `new-window` reply failed to identify the window and pane.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum IdentityShape {
    /// Not `@DIGIT...:%DIGIT...` at all.
    Invalid,
    /// That shape, but not two plain numbers.
    Malformed,
}

/// Parse `new-window`'s `@N:%N` reply. Bash told a reply missing the
/// shape (its glob `@[0-9]*:%[0-9]*`) from one with the shape but stray
/// characters, and printed different diagnostics for them.
pub(super) fn control_identity(reply: &str) -> Result<(WindowId, PaneId), IdentityShape> {
    let digit_first = |text: &str| text.starts_with(|c: char| c.is_ascii_digit());
    // The glob's `*` matches anything, so any `:%DIGIT` after the first
    // digit completes the shape, not only the first `:%`.
    let shaped = reply
        .strip_prefix('@')
        .filter(|rest| digit_first(rest))
        .is_some_and(|rest| {
            rest.match_indices(":%")
                .any(|(at, _)| at >= 1 && digit_first(&rest[at + 2..]))
        });
    if !shaped {
        return Err(IdentityShape::Invalid);
    }
    reply
        .split_once(':')
        .and_then(|(w, p)| Some((WindowId::parse(w)?, PaneId::parse(p)?)))
        .ok_or(IdentityShape::Malformed)
}

/// Check the controller pane's placement, then name the window and keep
/// the pane on exit, stopping at the first failure.
fn configure_control_window(
    server: &Server,
    session: SessionId,
    window: WindowId,
    pane: PaneId,
) -> Result<(), TmuxError> {
    let (window_text, pane_text) = (window.to_string(), pane.to_string());
    let reply = server.run(&[
        "display-message",
        "-p",
        "-t",
        &pane_text,
        "#{session_id}\t#{window_id}",
    ])?;
    let [recorded_session, recorded_window] = tab_fields::<2>(reply.lines().next().unwrap_or(""));
    if recorded_session != session.to_string() || recorded_window != window_text {
        return Err(TmuxError::UnexpectedReply);
    }
    server
        .run(&[
            "rename-window",
            "-t",
            &window_text,
            CONTROL_WINDOW,
            ";",
            "select-pane",
            "-t",
            &pane_text,
            "-T",
            CONTROLLER_TITLE,
            ";",
            "set-option",
            "-w",
            "-t",
            &window_text,
            "automatic-rename",
            "off",
            ";",
            "set-option",
            "-w",
            "-t",
            &window_text,
            "allow-rename",
            "off",
            ";",
            "set-option",
            "-p",
            "-t",
            &pane_text,
            "remain-on-exit",
            "on",
        ])
        .map(drop)
}

/// Select `pane` and its window, once the session still holds `nonce` and
/// the pane is in it, so an attaching user lands on it.
pub fn focus_pane(
    server: &Server,
    session: SessionId,
    nonce: &str,
    pane: PaneId,
) -> Result<(), TmuxError> {
    check_nonce(nonce)?;
    let pane_text = pane.to_string();
    let reply = server.run(&[
        "show-environment",
        "-t",
        &session.to_string(),
        GENERATION_VAR,
        ";",
        "display-message",
        "-p",
        "-t",
        &pane_text,
        "#{session_id}\t#{window_id}",
    ])?;
    let (recorded_nonce, placement) = reply.split_once('\n').ok_or(TmuxError::UnexpectedReply)?;
    if recorded_nonce != nonce_line(nonce) {
        return Err(TmuxError::NonceMismatch);
    }
    let [recorded_session, window] = tab_fields::<2>(placement.lines().next().unwrap_or(""));
    let window = WindowId::parse(window)
        .filter(|_| recorded_session == session.to_string())
        .ok_or(TmuxError::UnexpectedReply)?;
    server
        .run(&[
            "select-window",
            "-t",
            &window.to_string(),
            ";",
            "select-pane",
            "-t",
            &pane_text,
        ])
        .map(drop)
}

/// Where a pane is, for the inspection report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    /// The pane's window.
    pub window: WindowId,
    /// The window's name, or `custom` when it is not an identifier.
    pub window_name: String,
    /// Whether tmux holds the pane after its process exited.
    pub dead: bool,
}

/// Where `pane` is, if tmux still places it in `session`.
pub fn pane_location(server: &Server, session: SessionId, pane: PaneId) -> Option<Location> {
    // A missing pane is an ordinary answer for the inspection report, so
    // tmux's own error is not shown.
    let reply = server
        .quiet(&[
            "display-message",
            "-p",
            "-t",
            &pane.to_string(),
            "#{session_id}\t#{window_id}\t#{window_name}\t#{pane_id}\t#{pane_dead}",
        ])
        .ok()?;
    let fields: Vec<&str> = reply.split('\t').collect();
    let [recorded_session, window, name, recorded_pane, dead] = fields[..] else {
        return None;
    };
    if recorded_session != session.to_string() || recorded_pane != pane.to_string() {
        return None;
    }
    let dead = match dead {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    // A user may rename a window while attached. The immutable ID is the
    // identity, and a custom name is not reflected into the report, where
    // its control characters could reach the terminal.
    let window_name = match Identifier::parse(name) {
        Some(_) => name.to_owned(),
        None => "custom".to_owned(),
    };
    Some(Location {
        window: WindowId::parse(window)?,
        window_name,
        dead,
    })
}

/// Whether a session named `name` exists on `server`.
pub fn named_exists(server: &Server, name: &Identifier) -> bool {
    // An unrelated prefix match is not the configured session.
    server
        .quiet(&["has-session", "-t", &format!("={name}")])
        .is_ok()
}

/// Explicit forced replacement may remove the exact named session on
/// the supplied private server even when it has no native generation
/// evidence. Select it by exact name, then revalidate the socket, server
/// lifetime, and session ID before addressing the kill to that ID.
pub(crate) fn remove_forced(
    server: &Server,
    name: &Identifier,
    ctx: &crate::trust::TrustContext,
) -> Result<(), TmuxError> {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    if !server.socket().is_absolute() {
        return Err(TmuxError::SocketNotAbsolute);
    }
    let socket = || {
        let meta = match fs::symlink_metadata(server.socket()) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(TmuxError::UnsafeSocketParent),
        };
        if !meta.file_type().is_socket() || meta.uid() != ctx.euid {
            return Err(TmuxError::UnsafeSocketParent);
        }
        Ok(Some((meta.dev(), meta.ino())))
    };
    let Some(identity) = socket()? else {
        return Ok(());
    };
    let filter = format!("#{{==:#{{session_name}},{name}}}");
    let observe = || -> Result<_, TmuxError> {
        let lines = server.quiet(&[
            "list-sessions",
            "-f",
            &filter,
            "-F",
            "#{session_id}\t#{session_created}\t#{pid}",
        ])?;
        if lines.is_empty() {
            return Ok(None);
        }
        let [id, created, server_pid] = super::tab_fields::<3>(&lines);
        let id = SessionId::parse(id).ok_or(TmuxError::UnexpectedReply)?;
        let created = created
            .parse::<u64>()
            .map_err(|_| TmuxError::UnexpectedReply)?;
        let pid = server_pid
            .parse::<u32>()
            .map_err(|_| TmuxError::UnexpectedReply)?;
        let start = crate::process::start_identity(pid).ok_or(TmuxError::OwnershipUnverified)?;
        Ok(Some((id, created, pid, start)))
    };
    let observed = match observe() {
        Ok(Some(observed)) => observed,
        Ok(None) => return Ok(()),
        // A dead tmux can leave a socket inode behind. Failed tmux output
        // alone says nothing about liveness. Accept only a connection
        // refusal bracketed by identity checks on the original owned
        // socket, then leave normal tmux startup to handle the stale name.
        Err(TmuxError::Failed)
            if socket()? == Some(identity)
                && no_socket_listener(server.socket())
                && socket()? == Some(identity) =>
        {
            return Ok(());
        }
        Err(err) => return Err(err),
    };
    if observe()?.as_ref() != Some(&observed) || socket()? != Some(identity) {
        return Err(TmuxError::OwnershipUnverified);
    }
    server.quiet(&["kill-session", "-t", &observed.0.to_string()])?;
    Ok(())
}

/// A refused stream connection is insufficient on macOS: XNU can also
/// refuse when a live listener's accept queue is full. Its datagram connect
/// checks socket type before the accept path, so EPROTOTYPE still proves a
/// live stream socket is attached. A live datagram is rejected by the stream
/// probe first, and nothing is sent by either probe.
fn no_socket_listener(path: &Path) -> bool {
    let refused = stream_connection_refused(path);
    #[cfg(target_os = "macos")]
    let refused = refused
        && std::os::unix::net::UnixDatagram::unbound().is_ok_and(|socket| {
            socket
                .connect(path)
                .is_err_and(|err| err.raw_os_error() == Some(libc::ECONNREFUSED))
        });
    refused
}

/// Use a nonblocking stream probe so a foreign listener with a full queue
/// cannot make this check hold the lifecycle lock indefinitely.
fn stream_connection_refused(path: &Path) -> bool {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    // SAFETY: sockaddr_un is made of integers, with zero filling sun_path
    // and its terminator before we add the pathname.
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.len() >= address.sun_path.len() || bytes.contains(&0) {
        return false;
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (&byte, dest) in bytes.iter().zip(address.sun_path.iter_mut()) {
        *dest = byte as libc::c_char;
    }
    let length =
        (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
        address.sun_len = length as libc::c_uchar;
    }
    // SAFETY: socket returns either an owned fresh fd or -1; the checked
    // pathname length keeps the address supplied to connect in bounds.
    unsafe {
        let fd = libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0);
        if fd < 0 {
            return false;
        }
        let fd = OwnedFd::from_raw_fd(fd);
        if libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) < 0
            || libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) < 0
        {
            return false;
        }
        libc::connect(fd.as_raw_fd(), (&raw const address).cast(), length) < 0
            && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECONNREFUSED)
    }
}

/// Whether the caller may execute `path` (`-x`).
fn is_executable(path: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(path) = std::ffi::CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `path` is a valid NUL-terminated string for the call.
    unsafe { libc::access(path.as_ptr(), libc::X_OK) == 0 }
}
