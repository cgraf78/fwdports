use super::session::{self, Location};
use super::test_server::{TestServer, wait_for, write_script};
use super::*;
use crate::config::Identifier;
use crate::trust::{FileIdentity, TrustContext};
use std::fs;
use std::os::unix::fs::symlink;
use std::os::unix::net::{UnixDatagram, UnixListener};

const NONCE: &str = "generation.tmux01";

fn ident(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

#[test]
fn forced_start_leaves_a_stale_socket_for_normal_tmux_startup() {
    let test = TestServer::new("force-stale-socket");
    drop(UnixListener::bind(test.server.socket()).unwrap());
    let before = FileIdentity::lstat(test.server.socket()).unwrap();
    let trust = TrustContext::current();
    session::remove_forced(&test.server, &ident("fwdports"), &trust).unwrap();
    assert_eq!(FileIdentity::lstat(test.server.socket()).unwrap(), before);
    session::create(
        &test.server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap();
    test.wait_pid(&test.dir.join("leader"));
}

#[test]
fn forced_start_refuses_a_non_tmux_listener_after_a_client_error() {
    let test = TestServer::new("force-alien-listener");
    let socket = test.server.socket().with_extension("proxy");
    let listener = UnixListener::bind(&socket).unwrap();
    let before = FileIdentity::lstat(&socket).unwrap();
    let failing = wrapped(&test, "failing-tmux", "exit 1\n");
    let server = Server::new(failing.tmux(), &socket);
    let err = session::remove_forced(&server, &ident("fwdports"), &TrustContext::current());
    assert!(matches!(err, Err(TmuxError::Failed)), "{err:?}");
    assert_eq!(FileIdentity::lstat(&socket).unwrap(), before);
    drop(listener);
}

#[cfg(target_os = "macos")]
#[test]
fn forced_start_does_not_mistake_darwin_accept_queue_refusal_for_a_stale_socket() {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;

    let test = TestServer::new("force-full-accept-queue");
    let socket = test.server.socket().with_extension("proxy");
    let listener = UnixListener::bind(&socket).unwrap();
    // SAFETY: listener owns this open Unix stream socket. Shrink its accept
    // queue and hold the local clients until after testing the refusal path.
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 1) }, 0);
    let mut queued = Vec::new();
    let refusal = (0..8).find_map(|_| match UnixStream::connect(&socket) {
        Ok(stream) => {
            queued.push(stream);
            None
        }
        Err(err) => err.raw_os_error(),
    });
    assert_eq!(refusal, Some(libc::ECONNREFUSED));
    assert!(!queued.is_empty());
    let before = FileIdentity::lstat(&socket).unwrap();
    let failing = wrapped(&test, "failing-tmux", "exit 1\n");
    let server = Server::new(failing.tmux(), &socket);
    let err = session::remove_forced(&server, &ident("fwdports"), &TrustContext::current());
    assert!(matches!(err, Err(TmuxError::Failed)), "{err:?}");
    assert_eq!(FileIdentity::lstat(&socket).unwrap(), before);
}

#[test]
fn forced_start_does_not_treat_an_accessible_datagram_socket_as_stale() {
    let test = TestServer::new("force-datagram");
    let socket = test.server.socket().with_extension("datagram");
    let endpoint = UnixDatagram::bind(&socket).unwrap();
    let before = FileIdentity::lstat(&socket).unwrap();
    let failing = wrapped(&test, "failing-tmux", "exit 1\n");
    let server = Server::new(failing.tmux(), &socket);
    let err = session::remove_forced(&server, &ident("fwdports"), &TrustContext::current());
    assert!(matches!(err, Err(TmuxError::Failed)), "{err:?}");
    assert_eq!(FileIdentity::lstat(&socket).unwrap(), before);
    drop(endpoint);
}

#[test]
fn forced_start_does_not_query_tmux_for_an_unowned_stale_socket() {
    let test = TestServer::new("force-unowned-socket");
    let socket = test.server.socket();
    drop(UnixListener::bind(socket).unwrap());
    let before = FileIdentity::lstat(socket).unwrap();
    let mut trust = TrustContext::current();
    trust.euid = trust.euid.wrapping_add(1);
    let tmux = wrapped(
        &test,
        "untrusted-tmux",
        "[ \"${1-}\" = -S ] || exit 1\n: > \"$2.queried\"\nexit 1\n",
    );
    let err = session::remove_forced(&tmux, &ident("fwdports"), &trust);
    assert!(matches!(err, Err(TmuxError::UnsafeSocketParent)), "{err:?}");
    assert!(!socket.with_extension("sock.queried").exists());
    assert_eq!(FileIdentity::lstat(socket).unwrap(), before);
}

#[test]
fn forced_start_does_not_accept_a_replacement_stale_socket() {
    let test = TestServer::new("force-raced-socket");
    let socket = test.server.socket();
    let next = socket.with_extension("sock.next");
    drop(UnixListener::bind(socket).unwrap());
    drop(UnixListener::bind(&next).unwrap());
    let replacement = FileIdentity::lstat(&next).unwrap();
    let swapped = wrapped(
        &test,
        "swapping-tmux",
        "[ \"${1-}\" = -S ] || exit 1\nmv -f -- \"$2.next\" \"$2\"\nexit 1\n",
    );
    let err = session::remove_forced(&swapped, &ident("fwdports"), &TrustContext::current());
    assert!(matches!(err, Err(TmuxError::Failed)), "{err:?}");
    assert!(
        FileIdentity::lstat(socket)
            .unwrap()
            .same_inode(&replacement)
    );
}

/// A server with one session whose transport pane waits for release.
fn started(name: &str) -> (TestServer, SessionId, PaneId) {
    let test = TestServer::new(name);
    let (session, pane) = session::create(
        &test.server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap();
    test.wait_pid(&test.dir.join("leader"));
    (test, session, pane)
}

/// A tmux wrapper that runs `body` (with the real wrapper as `$REAL`)
/// before deferring to it.
fn wrapped(test: &TestServer, name: &str, body: &str) -> Server {
    let path = test.dir.join(name);
    write_script(
        &path,
        &format!(
            "REAL='{}'\n{body}exec \"$REAL\" \"$@\"\n",
            test.wrapper().display()
        ),
    );
    Server::new(path, test.server.socket())
}

/// A waiting pane command as `ctl` arguments.
fn waiter_args(test: &TestServer, marker: &str) -> Vec<String> {
    test.waiter(&test.dir.join(marker))
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect()
}

/// Add a window named `other` to `session`, running a waiting pane.
fn other_window(test: &TestServer, session: SessionId) {
    let target = format!("{session}:");
    let mut args = vec!["new-window", "-d", "-t", &target, "-n", "other", "--"];
    let command = waiter_args(test, "other-window");
    args.extend(command.iter().map(String::as_str));
    test.ctl(&args);
}

/// Start a second session, `other`, with no nonce; returns its pane.
fn other_session(test: &TestServer) -> PaneId {
    let mut args = vec!["new-session", "-d", "-s", "other", "--"];
    let command = waiter_args(test, "other-session");
    args.extend(command.iter().map(String::as_str));
    test.ctl(&args);
    PaneId::parse(&test.ctl(&["display-message", "-p", "-t", "other:", "#{pane_id}"])).unwrap()
}

#[test]
fn ids_parse_their_sigil_and_number() {
    assert_eq!(SessionId::parse("$0").unwrap().to_string(), "$0");
    assert_eq!(PaneId::parse("%12").unwrap().to_string(), "%12");
    assert_eq!(WindowId::parse("@7").unwrap().to_string(), "@7");
}

/// One test per rejected session ID spelling.
macro_rules! rejected_session_ids {
    ($($name:ident: $text:literal,)+) => {$(
        #[test]
        fn $name() {
            assert_eq!(SessionId::parse($text), None);
        }
    )+};
}

rejected_session_ids! {
    session_id_without_a_number_is_rejected: "$",
    session_id_with_a_plus_sign_is_rejected: "$+1",
    session_id_with_a_minus_sign_is_rejected: "$-1",
    session_id_with_a_trailing_letter_is_rejected: "$1x",
    session_id_with_leading_space_is_rejected: " $1",
    session_id_without_its_sigil_is_rejected: "1",
    session_id_with_another_sigil_is_rejected: "%1",
    session_id_beyond_32_bits_is_rejected: "$4294967296",
}

#[test]
fn tab_fields_keep_empty_fields_in_place() {
    assert_eq!(
        tab_fields::<5>("$1\t%2\t\t/dev/pts/1\t1"),
        ["$1", "%2", "", "/dev/pts/1", "1"]
    );
}

#[test]
fn tab_fields_fill_missing_fields_with_empty() {
    assert_eq!(tab_fields::<3>("a"), ["a", "", ""]);
}

#[test]
fn tab_fields_join_surplus_in_the_last() {
    assert_eq!(tab_fields::<2>("a\tb\tc"), ["a", "b\tc"]);
}

#[test]
fn create_preserves_each_argument_boundary() {
    let test = TestServer::new("tmux-argv");
    let output = test.dir.join("argv");
    // The release path comes second so the probes can trail it; the
    // script then waits like every pane, keeping the session alive.
    let mut command = test.script(
        "out=$1; rel=$2; shift 2; : >\"$out\"; \
         for v in \"$@\"; do printf '<%s>\\n' \"$v\" >>\"$out\"; done; \
         while [ ! -e \"$rel\" ]; do sleep 0.02; done",
        &[&output],
    );
    command.extend(["one value", "semi;colon", "$literal", "$(touch x)"].map(Into::into));

    let (session, pane) =
        session::create(&test.server, &ident("fwdports"), NONCE, &test.dir, &command).unwrap();
    let recorded = wait_for(&output, |text| text.lines().count() == 4);

    assert!(session.to_string().starts_with('$'));
    assert!(pane.to_string().starts_with('%'));
    assert_eq!(
        recorded.lines().collect::<Vec<_>>(),
        ["<one value>", "<semi;colon>", "<$literal>", "<$(touch x)>"]
    );
    assert!(
        !test.dir.join("x").exists(),
        "no metacharacter ran a command"
    );
}

#[test]
fn create_installs_the_nonce_in_the_session_and_its_process() {
    let test = TestServer::new("tmux-nonce");
    let output = test.dir.join("nonce");
    let command = test.script(
        "printf '%s\\n' \"${FWDPORTS_GENERATION:-missing}\" >\"$1\"; \
         while [ ! -e \"$2\" ]; do sleep 0.02; done",
        &[&output],
    );

    let (session, pane) =
        session::create(&test.server, &ident("fwdports"), NONCE, &test.dir, &command).unwrap();

    assert_eq!(
        wait_for(&output, |t| t.ends_with('\n')),
        format!("{NONCE}\n")
    );
    assert_eq!(
        test.ctl(&[
            "show-environment",
            "-t",
            &session.to_string(),
            GENERATION_VAR
        ]),
        format!("FWDPORTS_GENERATION={NONCE}")
    );
    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &pane.to_string(),
            "#{session_id}"
        ]),
        session.to_string()
    );
}

#[test]
fn create_keeps_user_config_but_pins_lifecycle_options() {
    let test = TestServer::with_config(
        "tmux-config",
        "set-option -g mouse on\n\
         set-window-option -g mode-keys vi\n\
         set-option -g @fwdports-test-config loaded\n\
         set-option -g destroy-unattached on\n\
         set-option -s exit-empty off\n\
         set-option -s exit-unattached on\n",
    );
    let marker = test.dir.join("leader");
    session::create(
        &test.server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&marker),
    )
    .unwrap();
    test.wait_pid(&marker);

    assert_eq!(test.ctl(&["show-options", "-gqv", "mouse"]), "on");
    assert_eq!(test.ctl(&["show-options", "-gwqv", "mode-keys"]), "vi");
    assert_eq!(
        test.ctl(&["show-options", "-gqv", "@fwdports-test-config"]),
        "loaded"
    );
    assert_eq!(
        test.ctl(&["show-options", "-gqv", "destroy-unattached"]),
        "off"
    );
    assert_eq!(test.ctl(&["show-options", "-sqv", "exit-empty"]), "on");
    assert_eq!(
        test.ctl(&["show-options", "-sqv", "exit-unattached"]),
        "off"
    );
}

#[test]
fn create_retains_the_pane_on_exit() {
    let (test, _, pane) = started("tmux-remain");
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-pqv",
            "-t",
            &pane.to_string(),
            "remain-on-exit"
        ]),
        "on"
    );
}

/// `create` with one argument changed, which must fail before any server
/// starts.
fn create_refused(test: &TestServer, server: &Server, start_dir: &Path, nonce: &str) -> TmuxError {
    let err = session::create(
        server,
        &ident("fwdports"),
        nonce,
        start_dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(!test.server.socket().exists(), "no server started");
    err
}

#[test]
fn create_refuses_a_missing_tmux() {
    let test = TestServer::new("tmux-no-exe");
    let server = Server::new(test.dir.join("missing"), test.server.socket());
    let err = create_refused(&test, &server, &test.dir, NONCE);
    assert!(matches!(err, TmuxError::Unavailable), "{err:?}");
}

#[test]
fn create_refuses_an_empty_command() {
    let test = TestServer::new("tmux-no-command");
    let no_command: [&str; 0] = [];
    let err = session::create(
        &test.server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &no_command,
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::Unavailable), "{err:?}");
}

#[test]
fn create_refuses_a_relative_socket() {
    let test = TestServer::new("tmux-relative");
    let server = Server::new(test.wrapper(), "tmux.sock");
    let err = create_refused(&test, &server, &test.dir, NONCE);
    assert!(matches!(err, TmuxError::SocketNotAbsolute), "{err:?}");
}

#[test]
fn create_refuses_a_socket_under_a_symlinked_directory() {
    let test = TestServer::new("tmux-socket-link");
    let link = test.dir.join("link");
    symlink(&test.dir, &link).unwrap();
    let server = Server::new(test.wrapper(), link.join("tmux.sock"));
    let err = create_refused(&test, &server, &test.dir, NONCE);
    assert!(matches!(err, TmuxError::UnsafeSocketParent), "{err:?}");
}

#[test]
fn create_refuses_a_socket_path_with_a_tab() {
    let test = TestServer::new("tmux-socket-tab");
    let server = Server::new(test.wrapper(), test.dir.join("tmux\t.sock"));
    let err = create_refused(&test, &server, &test.dir, NONCE);
    assert!(matches!(err, TmuxError::UnsafeSocketParent), "{err:?}");
}

#[test]
fn create_refuses_a_socket_directly_under_root() {
    // `${socket%/*}` of `/name` is empty, which is no directory.
    let test = TestServer::new("tmux-socket-root");
    let server = Server::new(test.wrapper(), "/fwdports-test.sock");
    let err = create_refused(&test, &server, &test.dir, NONCE);
    assert!(matches!(err, TmuxError::UnsafeSocketParent), "{err:?}");
}

#[test]
fn create_refuses_an_invalid_nonce() {
    let test = TestServer::new("tmux-bad-nonce");
    let err = create_refused(&test, &test.server, &test.dir, "generation.bad-nonce");
    assert!(matches!(err, TmuxError::InvalidNonce), "{err:?}");
}

#[test]
fn create_refuses_a_symlinked_start_directory() {
    let test = TestServer::new("tmux-start-link");
    let link = test.dir.join("start");
    symlink(&test.dir, &link).unwrap();
    let err = create_refused(&test, &test.server, &link, NONCE);
    assert!(
        matches!(err, TmuxError::StartDirectoryUnavailable),
        "{err:?}"
    );
}

#[test]
fn create_refuses_a_garbled_session_identity() {
    let test = TestServer::new("tmux-bad-identity");
    let server = wrapped(
        &test,
        "tmux-garbled",
        "for a; do [ \"$a\" = new-session ] && { \"$REAL\" \"$@\" >/dev/null; \
         echo garbled; exit 0; }; done\n",
    );
    let err = session::create(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::InvalidSessionIdentity), "{err:?}");
}

#[test]
fn create_leaves_a_session_reading_back_another_nonce() {
    // Rollback kills only a session holding this nonce: one reading back
    // another may be another generation's, on a server since restarted.
    let test = TestServer::new("tmux-unverified");
    let server = wrapped(
        &test,
        "tmux-wrong-nonce",
        "for a; do [ \"$a\" = show-environment ] && { \"$REAL\" \"$@\" >/dev/null; \
         printf 'FWDPORTS_GENERATION=generation.other\\n$0\\n'; exit 0; }; done\n",
    );
    let err = session::create(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::OwnershipUnverified), "{err:?}");
    assert!(test.succeeds(&["has-session", "-t", "fwdports"]));
}

#[test]
fn create_kills_its_session_when_the_pane_reads_back_elsewhere() {
    // Only the combined read-back carries `display-message`.
    let test = TestServer::new("tmux-elsewhere");
    let server = wrapped(
        &test,
        "tmux-other-session",
        &format!(
            "for a; do [ \"$a\" = display-message ] && {{ \"$REAL\" \"$@\" >/dev/null; \
             printf 'FWDPORTS_GENERATION={NONCE}\\n$9\\n'; exit 0; }}; done\n"
        ),
    );
    let err = session::create(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::OwnershipUnverified), "{err:?}");
    assert!(!test.succeeds(&["has-session", "-t", "fwdports"]));
}

#[test]
fn abort_created_kills_a_session_holding_the_nonce() {
    let (test, session, _) = started("tmux-abort");
    session::abort_created(&test.server, session, NONCE).unwrap();
    assert!(!test.succeeds(&["has-session", "-t", &session.to_string()]));
}

#[test]
fn abort_created_refuses_a_session_holding_another_nonce() {
    let (test, session, _) = started("tmux-abort-other");
    let err = session::abort_created(&test.server, session, "generation.other").unwrap_err();
    assert!(
        matches!(err, TmuxError::RefusingToAbortOtherNonce),
        "{err:?}"
    );
    assert!(test.succeeds(&["has-session", "-t", &session.to_string()]));
}

#[test]
fn abort_created_succeeds_once_the_session_is_gone() {
    let (test, session, _) = started("tmux-abort-gone");
    test.ctl(&["kill-session", "-t", &session.to_string()]);
    // The server exits with its last session.
    session::abort_created(&test.server, session, NONCE).unwrap();
}

#[test]
fn split_adds_a_retained_pane_to_the_session() {
    let (test, session, first) = started("tmux-split");
    let marker = test.dir.join("second");
    let pane = session::split(
        &test.server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&marker),
    )
    .unwrap();
    test.wait_pid(&marker);

    assert_ne!(pane, first);
    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &pane.to_string(),
            "#{session_id}"
        ]),
        session.to_string()
    );
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-pqv",
            "-t",
            &pane.to_string(),
            "remain-on-exit"
        ]),
        "on"
    );
}

#[test]
fn split_refuses_a_session_holding_another_nonce() {
    let (test, session, _) = started("tmux-split-nonce");
    let err = session::split(
        &test.server,
        session,
        "generation.other",
        &test.dir,
        &test.waiter(&test.dir.join("second")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::NonceChangedBeforePane), "{err:?}");
    assert_eq!(
        test.ctl(&["list-panes", "-s", "-t", &session.to_string()])
            .lines()
            .count(),
        1
    );
}

#[test]
fn create_refuses_a_nonce_changed_by_the_retention_hook() {
    let test = TestServer::new("tmux-create-retention-hook");
    // Install the real hook after the session has started, so it changes
    // the nonce during pane retention rather than the server setup.
    let server = wrapped(
        &test,
        "tmux-create-hook",
        "if [ \"$3\" = start-server ]; then\n\
           \"$REAL\" \"$@\" || exit $?\n\
           exec \"$REAL\" -S \"$2\" set-hook -g after-set-option \
             'set-environment -t fwdports FWDPORTS_GENERATION generation.other'\n\
         fi\n",
    );
    let err = session::create_transport(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .err()
    .expect("post-retention ownership must be checked");
    assert!(matches!(err, TmuxError::NonceMismatch), "{err:?}");
    assert_eq!(
        test.ctl(&["show-environment", "-t", "fwdports", GENERATION_VAR]),
        "FWDPORTS_GENERATION=generation.other",
        "rollback must leave a session whose nonce changed alone"
    );
}

#[test]
fn split_refuses_a_nonce_changed_by_the_retention_hook() {
    let (test, session, _) = started("tmux-split-retention-hook");
    test.ctl(&[
        "set-hook",
        "-g",
        "after-set-option",
        "set-environment -t fwdports FWDPORTS_GENERATION generation.other",
    ]);
    let err = session::split_transport(
        &test.server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("second")),
    )
    .err()
    .expect("post-retention ownership must be checked");
    assert!(matches!(err, TmuxError::NonceMismatch), "{err:?}");
}

#[test]
fn split_refuses_a_pane_moved_by_the_retention_hook() {
    let (test, session, _) = started("tmux-retention-hook-move");
    other_session(&test);
    test.ctl(&[
        "set-hook",
        "-g",
        "after-set-option",
        "join-pane -s 'fwdports:forwards.{bottom}' -t other:",
    ]);
    let err = session::split_transport(
        &test.server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("second")),
    )
    .err()
    .expect("post-retention pane placement must be checked");
    assert!(matches!(err, TmuxError::UnexpectedReply), "{err:?}");
    assert_eq!(test.ctl(&["list-panes", "-t", "other:"]).lines().count(), 2);
}

#[test]
fn retention_rechecks_ambiguous_hook_output_without_repeating_the_mutation() {
    let (test, session, _) = started("tmux-retention-hook-output");
    test.ctl(&[
        "set-hook",
        "-g",
        "after-set-option",
        &format!("display-message -p 'fwdports-retain:{NONCE}\tretention diagnostic'"),
    ]);
    let mutations = test.dir.join("retention-mutations");
    let (server, log) = test.counted_with(&format!(
        "for a; do [ \"$a\" != remain-on-exit ] || printf 'retain\\n' >>'{}'; done\n",
        mutations.display(),
    ));
    let transport = session::split_transport(
        &server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("second")),
    )
    .unwrap();
    let pane = transport.configure(&ident("web"), &ident("ssh")).unwrap();
    let launches = fs::read_to_string(log).unwrap();
    assert_eq!(
        launches
            .lines()
            .filter(|cmd| *cmd == "show-environment")
            .count(),
        3,
        "expected the pre-split nonce check, retention client and read-only fallback: {launches}"
    );
    assert_eq!(fs::read_to_string(mutations).unwrap(), "retain\n");
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-pqv",
            "-t",
            &pane.to_string(),
            "@fwdports_label"
        ]),
        "web [ssh]"
    );
}

#[test]
fn transport_layout_does_not_parse_mutation_hook_output_as_height() {
    let (test, session, pane) = started("tmux-layout-hook-output");
    test.ctl(&[
        "set-hook",
        "-g",
        "after-select-layout",
        "display-message -p 'user layout diagnostic'",
    ]);
    let (server, log) = test.counted();
    session::configure_transport_pane(&server, session, NONCE, pane, &ident("web"), &ident("ssh"))
        .unwrap();
    let launches = fs::read_to_string(log).unwrap();
    assert!(
        launches.lines().count() <= 2,
        "extra tmux launches:\n{launches}"
    );
}

#[test]
fn transport_layout_uses_two_client_launches() {
    let (test, session, pane) = started("tmux-layout-client-budget");
    let (server, log) = test.counted();
    session::configure_transport_pane(&server, session, NONCE, pane, &ident("web"), &ident("ssh"))
        .unwrap();
    let launches = fs::read_to_string(log).unwrap();
    assert!(
        launches.lines().count() <= 2,
        "extra tmux launches:\n{launches}"
    );
}

#[test]
fn configure_transport_pane_labels_the_pane_and_names_the_window() {
    let (test, session, pane) = started("tmux-label");
    session::configure_transport_pane(
        &test.server,
        session,
        NONCE,
        pane,
        &ident("web"),
        &ident("ssh"),
    )
    .unwrap();
    let target = pane.to_string();

    assert_eq!(
        test.ctl(&["show-options", "-pqv", "-t", &target, "@fwdports_label"]),
        "web [ssh]"
    );
    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &target,
            "#{pane_title}\t#{window_name}"
        ]),
        "web [ssh]\tforwards"
    );
    assert_eq!(
        test.ctl(&["show-options", "-wqv", "-t", &target, "automatic-rename"]),
        "off"
    );
}

#[test]
fn configure_transport_pane_refuses_a_session_holding_another_nonce() {
    let (test, session, pane) = started("tmux-label-nonce");
    let err = session::configure_transport_pane(
        &test.server,
        session,
        "generation.other",
        pane,
        &ident("web"),
        &ident("ssh"),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::NonceMismatch), "{err:?}");
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-pqv",
            "-t",
            &pane.to_string(),
            "@fwdports_label"
        ]),
        ""
    );
}

#[test]
fn transport_layout_shares_height_evenly_as_legs_are_added() {
    let (test, session, first) = started("tmux-layout");
    let legs = [
        ("first", "ssh"),
        ("second", "autossh"),
        ("third", "et"),
        ("fourth", "example"),
    ];
    let configure = |pane, (leg, driver): (&str, &str)| {
        session::configure_transport_pane(
            &test.server,
            session,
            NONCE,
            pane,
            &ident(leg),
            &ident(driver),
        )
        .unwrap();
    };
    configure(first, legs[0]);
    for (index, leg) in legs.iter().enumerate().skip(1) {
        let marker = test.dir.join(format!("leg-{index}"));
        let pane = session::split(
            &test.server,
            session,
            NONCE,
            &test.dir,
            &test.waiter(&marker),
        )
        .unwrap();
        configure(pane, *leg);

        let heights: Vec<u32> = test
            .ctl(&[
                "list-panes",
                "-t",
                &format!("{session}:forwards"),
                "-F",
                "#{pane_height}",
            ])
            .lines()
            .map(|h| h.parse().unwrap())
            .collect();
        assert_eq!(heights.len(), index + 1, "every leg stays visible");
        let spread = heights.iter().max().unwrap() - heights.iter().min().unwrap();
        assert!(
            spread <= 1,
            "{} legs share height evenly: {heights:?}",
            index + 1
        );
    }
}

#[test]
fn create_control_window_names_and_retains_the_controller() {
    let (test, session, _) = started("tmux-control");
    let marker = test.dir.join("controller");
    let pane = session::create_control_window(
        &test.server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&marker),
    )
    .unwrap();
    test.wait_pid(&marker);
    let target = pane.to_string();

    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &target,
            "#{session_id}\t#{window_name}\t#{pane_title}"
        ]),
        format!("{session}\tcontrol\tcontroller")
    );
    assert_eq!(
        test.ctl(&["show-options", "-pqv", "-t", &target, "remain-on-exit"]),
        "on"
    );
}

#[test]
fn create_control_window_refuses_a_session_holding_another_nonce() {
    let (test, session, _) = started("tmux-control-nonce");
    let err = session::create_control_window(
        &test.server,
        session,
        "generation.other",
        &test.dir,
        &test.waiter(&test.dir.join("controller")),
    )
    .unwrap_err();
    assert!(
        matches!(err, TmuxError::NonceChangedBeforeController),
        "{err:?}"
    );
    assert_eq!(
        test.ctl(&["list-windows", "-t", &session.to_string()])
            .lines()
            .count(),
        1
    );
}

#[test]
fn create_control_window_removes_a_window_it_could_not_configure() {
    let (test, session, first) = started("tmux-control-rollback");
    let partial = test.dir.join("partial");
    // Like tmux, apply a command ahead of the failing one and then fail,
    // so rollback starts from a partly configured window: the wrapper runs
    // the sequence's first command (the rename) alone.
    let server = wrapped(
        &test,
        "tmux-fail-option",
        &format!(
            "case \" $* \" in *\" automatic-rename \"*)\n\
               n=$#; keep=1\n\
               for a; do\n\
                 [ \"$a\" = ';' ] && keep=0\n\
                 [ $keep = 1 ] && set -- \"$@\" \"$a\"\n\
               done\n\
               shift $n\n\
               \"$REAL\" \"$@\" >/dev/null 2>&1 && : >'{}'\n\
               exit 1;;\n\
             esac\n",
            partial.display()
        ),
    );
    let err = session::create_control_window(
        &server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("controller")),
    )
    .unwrap_err();

    assert!(matches!(err, TmuxError::ControllerSetupFailed), "{err:?}");
    assert!(partial.exists(), "setup was partly applied before failing");
    assert_eq!(
        test.ctl(&[
            "list-windows",
            "-t",
            &session.to_string(),
            "-F",
            "#{window_name}"
        ]),
        "forwards"
    );
    assert_eq!(
        test.ctl(&[
            "list-panes",
            "-s",
            "-t",
            &session.to_string(),
            "-F",
            "#{pane_id}"
        ]),
        first.to_string()
    );
}

#[test]
fn create_control_window_aborts_the_session_on_an_invalid_identity() {
    let (test, session, _) = started("tmux-control-identity");
    let server = wrapped(
        &test,
        "tmux-garbled-window",
        "for a; do [ \"$a\" = new-window ] && { \"$REAL\" \"$@\" >/dev/null || exit; \
         echo invalid-identity; exit 0; }; done\n",
    );
    let err = session::create_control_window(
        &server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("controller")),
    )
    .unwrap_err();

    assert!(
        matches!(err, TmuxError::InvalidControllerIdentity),
        "{err:?}"
    );
    assert!(!test.succeeds(&["has-session", "-t", &session.to_string()]));
}

#[test]
fn abort_created_window_refuses_a_pane_of_another_window() {
    let (test, session, first) = started("tmux-abort-window");
    let pane = session::create_control_window(
        &test.server,
        session,
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("controller")),
    )
    .unwrap();
    let window = WindowId::parse(&test.ctl(&[
        "display-message",
        "-p",
        "-t",
        &pane.to_string(),
        "#{window_id}",
    ]))
    .unwrap();

    let err =
        session::abort_created_window(&test.server, session, NONCE, window, first).unwrap_err();

    assert!(matches!(err, TmuxError::UnexpectedReply), "{err:?}");
    assert_eq!(
        test.ctl(&["list-windows", "-t", &session.to_string()])
            .lines()
            .count(),
        2
    );
}

#[test]
fn focus_pane_selects_the_recorded_window_and_pane() {
    let (test, session, pane) = started("tmux-focus");
    let window = test.ctl(&[
        "display-message",
        "-p",
        "-t",
        &pane.to_string(),
        "#{window_id}",
    ]);
    other_window(&test, session);
    test.ctl(&["select-window", "-t", &format!("{session}:other")]);

    session::focus_pane(&test.server, session, NONCE, pane).unwrap();

    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &session.to_string(),
            "#{window_id}:#{pane_id}"
        ]),
        format!("{window}:{pane}")
    );
}

#[test]
fn focus_pane_refuses_a_session_holding_another_nonce() {
    let (test, session, pane) = started("tmux-focus-nonce");
    other_window(&test, session);
    test.ctl(&["select-window", "-t", &format!("{session}:other")]);

    let err = session::focus_pane(&test.server, session, "generation.other", pane).unwrap_err();

    assert!(matches!(err, TmuxError::NonceMismatch), "{err:?}");
    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &session.to_string(),
            "#{window_name}"
        ]),
        "other"
    );
}

#[test]
fn pane_location_reports_the_window_and_liveness() {
    let (test, session, pane) = started("tmux-location");
    let window = test.ctl(&[
        "display-message",
        "-p",
        "-t",
        &pane.to_string(),
        "#{window_id}",
    ]);
    assert_eq!(
        session::pane_location(&test.server, session, pane),
        Some(Location {
            window: WindowId::parse(&window).unwrap(),
            window_name: "forwards".to_owned(),
            dead: false,
        })
    );
}

#[test]
fn pane_location_hides_a_custom_window_name() {
    let (test, session, pane) = started("tmux-location-name");
    test.ctl(&["rename-window", "-t", &pane.to_string(), "two words"]);
    let location = session::pane_location(&test.server, session, pane).unwrap();
    assert_eq!(location.window_name, "custom");
}

#[test]
fn pane_location_reports_a_retained_dead_pane() {
    let (test, session, pane) = started("tmux-location-dead");
    fs::write(&test.release, "").unwrap();
    test.wait_dead(session, pane);
}

#[test]
fn pane_location_refuses_a_pane_of_another_session() {
    let (test, session, _) = started("tmux-location-other");
    let other = other_session(&test);
    assert_eq!(session::pane_location(&test.server, session, other), None);
}

#[test]
fn named_exists_reports_whether_the_session_exists() {
    let (test, _, _) = started("tmux-named");
    assert!(session::named_exists(&test.server, &ident("fwdports")));
    assert!(!session::named_exists(&test.server, &ident("missing")));
}

#[test]
fn control_identity_parses_a_window_and_pane() {
    let (window, pane) = session::control_identity("@3:%9").unwrap();
    assert_eq!(
        (window.to_string(), pane.to_string()),
        ("@3".into(), "%9".into())
    );
}

#[test]
fn control_identity_without_the_shape_is_invalid() {
    assert_eq!(
        session::control_identity("garbled"),
        Err(session::IdentityShape::Invalid)
    );
}

#[test]
fn control_identity_without_a_window_number_is_invalid() {
    assert_eq!(
        session::control_identity("@:%2"),
        Err(session::IdentityShape::Invalid)
    );
}

#[test]
fn control_identity_with_a_stray_pane_suffix_is_malformed() {
    assert_eq!(
        session::control_identity("@1:%2x"),
        Err(session::IdentityShape::Malformed)
    );
}

#[test]
fn control_identity_with_a_stray_window_suffix_is_malformed() {
    assert_eq!(
        session::control_identity("@1x:%2"),
        Err(session::IdentityShape::Malformed)
    );
}

#[test]
fn control_identity_shaped_by_a_later_pane_marker_is_malformed() {
    // Bash's glob `@[0-9]*:%[0-9]*` matched through the second `:%`.
    assert_eq!(
        session::control_identity("@1:%x:%2"),
        Err(session::IdentityShape::Malformed)
    );
}

#[test]
fn create_kills_a_session_whose_pane_identity_is_garbled() {
    let test = TestServer::new("tmux-garbled-pane");
    let server = wrapped(
        &test,
        "tmux-garbled-pane",
        "for a; do [ \"$a\" = new-session ] && { \"$REAL\" \"$@\" >/dev/null; \
         echo '$0:garbled'; exit 0; }; done\n",
    );
    let err = session::create(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::InvalidSessionIdentity), "{err:?}");
    assert!(!test.succeeds(&["has-session", "-t", "fwdports"]));
}

#[test]
fn create_kills_a_session_it_cannot_retain() {
    let test = TestServer::new("tmux-no-retain");
    let server = wrapped(
        &test,
        "tmux-fail-retain",
        "case \" $* \" in *\" remain-on-exit \"*) exit 1;; esac\n",
    );
    let err = session::create(
        &server,
        &ident("fwdports"),
        NONCE,
        &test.dir,
        &test.waiter(&test.dir.join("leader")),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::Failed), "{err:?}");
    assert!(!test.succeeds(&["has-session", "-t", "fwdports"]));
}

#[test]
fn abort_created_refuses_a_session_without_a_nonce() {
    let (test, session, _) = started("tmux-abort-unset");
    test.ctl(&[
        "set-environment",
        "-u",
        "-t",
        &session.to_string(),
        GENERATION_VAR,
    ]);
    let err = session::abort_created(&test.server, session, NONCE).unwrap_err();
    assert!(matches!(err, TmuxError::Failed), "{err:?}");
    assert!(test.succeeds(&["has-session", "-t", &session.to_string()]));
}

#[test]
fn configure_transport_pane_refuses_a_pane_of_another_session() {
    let (test, session, _) = started("tmux-label-other");
    let other = other_session(&test);
    let err = session::configure_transport_pane(
        &test.server,
        session,
        NONCE,
        other,
        &ident("web"),
        &ident("ssh"),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::UnexpectedReply), "{err:?}");
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-pqv",
            "-t",
            &other.to_string(),
            "@fwdports_label"
        ]),
        ""
    );
}

#[test]
fn transport_layout_falls_back_when_titles_unbalance_it() {
    // tmux 3.2a leaves the title rows to the last pane; fake that geometry
    // once and check the window ends balanced with its titles shown.
    let (test, session, pane) = started("tmux-layout-fallback");
    let faked = test.dir.join("faked");
    let (server, log) = test.counted_with(&format!(
        "for field do :; done\n\
         case \"$field\" in *'#{{pane_height}}')\n\
           [ -e '{0}' ] || {{ \"$REAL\" \"$@\" >/dev/null || exit $?; : >'{0}';\n\
             prefix=${{field%'#{{pane_height}}'}}; printf '%s10\\n%s13\\n' \"$prefix\" \"$prefix\"; exit 0; }};;\n\
         esac\n",
        faked.display(),
    ));
    session::configure_transport_pane(&server, session, NONCE, pane, &ident("web"), &ident("ssh"))
        .unwrap();
    assert!(faked.exists(), "the uneven geometry was reported");
    let launches = fs::read_to_string(log).unwrap();
    assert!(
        launches.lines().count() <= 3,
        "extra tmux launches:\n{launches}"
    );
    assert_eq!(
        test.ctl(&[
            "show-options",
            "-wqv",
            "-t",
            &pane.to_string(),
            "pane-border-status"
        ]),
        "top"
    );
}

#[test]
fn transport_layout_refuses_a_malformed_height() {
    let (test, session, pane) = started("tmux-layout-malformed");
    let (server, _) = test.counted_with(
        "for field do :; done\n\
         case \"$field\" in *'#{pane_height}')\n\
           \"$REAL\" \"$@\" >/dev/null || exit $?;\n\
           printf '%stall\\n' \"${field%'#{pane_height}'}\"; exit 0;;\n\
         esac\n",
    );
    let err = session::configure_transport_pane(
        &server,
        session,
        NONCE,
        pane,
        &ident("web"),
        &ident("ssh"),
    )
    .unwrap_err();
    assert!(matches!(err, TmuxError::UnexpectedReply), "{err:?}");
}

#[test]
fn create_control_window_refuses_a_symlinked_start_directory() {
    let (test, session, _) = started("tmux-control-start");
    let link = test.dir.join("start");
    symlink(&test.dir, &link).unwrap();
    let err = session::create_control_window(
        &test.server,
        session,
        NONCE,
        &link,
        &test.waiter(&test.dir.join("controller")),
    )
    .unwrap_err();
    assert!(
        matches!(err, TmuxError::StartDirectoryUnavailable),
        "{err:?}"
    );
}

#[test]
fn focus_pane_refuses_a_pane_of_another_session() {
    let (test, session, _) = started("tmux-focus-other");
    let other = other_session(&test);
    other_window(&test, session);
    test.ctl(&["select-window", "-t", &format!("{session}:other")]);

    let err = session::focus_pane(&test.server, session, NONCE, other).unwrap_err();

    assert!(matches!(err, TmuxError::UnexpectedReply), "{err:?}");
    assert_eq!(
        test.ctl(&[
            "display-message",
            "-p",
            "-t",
            &session.to_string(),
            "#{window_name}"
        ]),
        "other"
    );
}

#[test]
fn pane_location_names_an_empty_window_name_custom() {
    let (test, session, pane) = started("tmux-location-empty");
    test.ctl(&["rename-window", "-t", &pane.to_string(), ""]);
    let location = session::pane_location(&test.server, session, pane).unwrap();
    assert_eq!(location.window_name, "custom");
}

#[test]
fn errors_display_their_diagnostics() {
    let cases = [
        (TmuxError::Failed, "tmux command failed"),
        (TmuxError::Killed, "tmux was killed by a signal"),
        (
            TmuxError::Unavailable,
            "tmux or initial pane command is unavailable",
        ),
        (
            TmuxError::SocketNotAbsolute,
            "tmux socket path must be absolute",
        ),
        (
            TmuxError::UnsafeSocketParent,
            "tmux socket parent is unsafe",
        ),
        (TmuxError::InvalidNonce, "tmux generation nonce is invalid"),
        (
            TmuxError::StartDirectoryUnavailable,
            "tmux start directory is unavailable",
        ),
        (
            TmuxError::InvalidSessionIdentity,
            "tmux returned invalid session identity",
        ),
        (
            TmuxError::OwnershipUnverified,
            "tmux session ownership could not be verified",
        ),
        (
            TmuxError::NonceMismatch,
            "tmux session nonce does not match generation",
        ),
        (
            TmuxError::NonceChangedBeforePane,
            "tmux session nonce changed before pane creation",
        ),
        (
            TmuxError::NonceChangedBeforeController,
            "tmux session nonce changed before controller creation",
        ),
        (
            TmuxError::RefusingToAbortOtherNonce,
            "refusing to abort a tmux session with another nonce",
        ),
        (
            TmuxError::UnexpectedReply,
            "tmux returned an unexpected reply",
        ),
        (
            TmuxError::CannotAbortAfterInvalidControllerIdentity,
            "cannot abort session after invalid controller identity",
        ),
        (
            TmuxError::CannotAbortAfterMalformedControllerIdentity,
            "cannot abort session after malformed controller identity",
        ),
        (
            TmuxError::CannotAbortIncompleteController,
            "cannot abort incomplete controller session",
        ),
    ];
    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}

fn respawn(
    test: &TestServer,
    session: SessionId,
    nonce: &str,
    pane: PaneId,
) -> Result<(), TmuxError> {
    let command = test.waiter(&test.dir.join("respawned"));
    session::respawn_transport(&test.server, session, nonce, pane, &test.dir, &[], &command)
}

#[test]
fn respawn_refuses_a_pane_that_still_runs_something() {
    let (test, session, pane) = started("tmux-respawn-live");
    let err = respawn(&test, session, NONCE, pane).unwrap_err();
    assert!(matches!(err, TmuxError::Failed), "{err:?}");
    assert!(!test.dir.join("respawned").exists());
}

#[test]
fn respawn_reuses_a_dead_pane_and_keeps_it_retained() {
    let (test, session, pane) = started("tmux-respawn-dead");
    fs::write(&test.release, "").unwrap();
    test.wait_dead(session, pane);
    fs::remove_file(&test.release).unwrap();
    respawn(&test, session, NONCE, pane).unwrap();
    test.wait_pid(&test.dir.join("respawned"));
    let location = session::pane_location(&test.server, session, pane).unwrap();
    assert!(!location.dead);
    fs::write(&test.release, "").unwrap();
    test.wait_dead(session, pane);
}

#[test]
fn respawn_refuses_a_session_holding_another_nonce() {
    let (test, session, pane) = started("tmux-respawn-nonce");
    fs::write(&test.release, "").unwrap();
    test.wait_dead(session, pane);
    assert!(respawn(&test, session, "generation.other", pane).is_err());
    assert!(!test.dir.join("respawned").exists());
}
