use super::*;
use crate::config::Identifier;
use crate::digest::Sha256;
use crate::process::{Process, ScanError, StartIdentity, System};
use crate::runtime::test_fixture::{Fixture, OTHER_PROFILE, nonce, private_dir};
use crate::tmux::session;
use crate::tmux::test_server::TestServer;
use crate::tmux::test_server::write_script;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// A process table that reads the real system but passes each inspected
/// process through a doctoring function first.
struct Doctored<F>(F);

impl<F: Fn(Process) -> Option<Process>> ProcessTable for Doctored<F> {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        System.scan()
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        Ok(System.inspect(pid)?.and_then(&self.0))
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

/// A change made to an inspected process.
type Doctor = fn(Process) -> Process;

/// A process table whose every read fails.
struct Unreadable;

impl ProcessTable for Unreadable {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        Err(ScanError::Malformed)
    }

    fn inspect(&self, _pid: u32) -> Result<Option<Process>, ScanError> {
        Err(ScanError::Malformed)
    }

    fn signalable(&self, _pid: u32) -> bool {
        false
    }
}

/// A generation, a tmux session holding its nonce whose transport pane
/// waits for release, and the `web` leg's evidence path.
struct Scene {
    test: TestServer,
    fixture: Fixture,
    generation: PathBuf,
    digest: Sha256,
    path: PathBuf,
    session: SessionId,
    pane: PaneId,
    leader: u32,
}

/// A leader that ignores the hangup tmux sends when its pane closes,
/// writing its PID to `$1` and running until the release file `$2`.
const HARDY: &str = "trap '' HUP; echo $$ >\"$1\"; \
                     while [ ! -e \"$2\" ]; do sleep 0.02; done";

impl Scene {
    fn new(name: &str) -> Self {
        Self::running(name, |test, marker| test.waiter(marker))
    }

    /// A scene whose leader survives its pane, session, and server.
    fn hardy(name: &str) -> Self {
        Self::running(name, |test, marker| test.script(HARDY, &[marker]))
    }

    /// A scene whose pane runs `command(test, marker)`, which writes the
    /// leader's PID to `marker`.
    fn running(name: &str, command: impl Fn(&TestServer, &Path) -> Vec<OsString>) -> Self {
        let test = TestServer::new(name);
        let fixture = Fixture::new(&format!("{name}-runtime"));
        let (generation, digest) = fixture.generation();
        private_dir(&generation.join(evidence::LEGS_DIR));
        private_dir(&generation.join(evidence::LEGS_DIR).join("web"));
        let path = evidence::leg_path(&generation, &Identifier::parse("web").unwrap());
        let marker = test.dir.join("leader");
        let (session, pane) = session::create(
            &test.server,
            &Identifier::parse("fwdports").unwrap(),
            &nonce(&generation),
            &test.dir,
            &command(&test, &marker),
        )
        .unwrap();
        let leader = test.wait_pid(&marker);
        Self {
            test,
            fixture,
            generation,
            digest,
            path,
            session,
            pane,
            leader,
        }
    }

    fn binding(&self) -> Binding<'_> {
        Binding {
            generation: &self.generation,
            digest: self.digest,
            path: &self.path,
        }
    }

    fn record_with(&self, table: &impl ProcessTable) -> Result<(), RecordError> {
        record(
            &self.test.server,
            table,
            self.session,
            self.pane,
            &self.binding(),
            &self.fixture.ctx,
        )
    }

    fn verify_with(&self, table: &impl ProcessTable) -> Result<Liveness, VerifyError> {
        verify(&self.test.server, table, &self.binding(), &self.fixture.ctx)
    }

    /// The scene with its pane recorded.
    fn recorded(name: &str) -> Self {
        let scene = Self::new(name);
        scene.record_with(&System).unwrap();
        scene
    }

    /// The hardy scene with its pane recorded.
    fn recorded_hardy(name: &str) -> Self {
        let scene = Self::hardy(name);
        scene.record_with(&System).unwrap();
        scene
    }

    /// Verify until the pane reads down, for at most two seconds: the
    /// leader takes a moment to die of the hangup and be reaped.
    fn settled(&self) -> Result<Liveness, VerifyError> {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let verdict = self.verify_with(&System);
            if matches!(verdict, Ok(Liveness::Down)) || Instant::now() >= deadline {
                return verdict;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn evidence(&self) -> Evidence {
        evidence::read(&self.binding(), &self.fixture.ctx).unwrap()
    }
}

#[test]
fn record_observes_both_sides_of_process_inspection_in_two_client_launches() {
    let scene = Scene::new("pane-record-client-budget");
    let (server, log) = scene.test.counted();
    let table = Doctored(|process| {
        // The process is observed after the initial nonce and pane reads.
        let launches = fs::read_to_string(&log).unwrap();
        assert_eq!(
            launches.lines().count(),
            1,
            "initial tmux launches:\n{launches}"
        );
        Some(process)
    });
    record(
        &server,
        &table,
        scene.session,
        scene.pane,
        &scene.binding(),
        &scene.fixture.ctx,
    )
    .unwrap();
    let launches = fs::read_to_string(log).unwrap();
    assert_eq!(
        launches.lines().count(),
        2,
        "both tmux observations:\n{launches}"
    );
    assert_eq!(scene.evidence().leader.get(), scene.leader);
}

#[test]
fn verify_live_pane_uses_one_client_launch() {
    let scene = Scene::recorded("pane-verify-client-budget");
    let (server, log) = scene.test.counted();
    assert!(matches!(
        verify(&server, &System, &scene.binding(), &scene.fixture.ctx),
        Ok(Liveness::Live)
    ));
    let launches = fs::read_to_string(log).unwrap();
    assert_eq!(
        launches.lines().count(),
        1,
        "extra tmux launches:\n{launches}"
    );
}

#[test]
fn status_snapshot_checks_the_leader_lifetime_even_when_tmux_matches() {
    let scene = Scene::recorded("pane-status-snapshot-lifetime");
    let table = Doctored(|mut process: Process| {
        process.start = None;
        Some(process)
    });
    assert!(!all_live_for_status(
        &scene.test.server,
        &table,
        &[scene.binding()],
        &scene.fixture.ctx,
    ));
}

#[test]
fn verify_rechecks_individually_after_an_incomplete_batch() {
    let scene = Scene::recorded("pane-verify-incomplete-batch");
    let (server, log) = scene.test.counted_with(
        "case \" $* \" in *' show-environment '*'; display-message '*) printf 'partial\\n'; exit 0;; esac\n",
    );
    assert!(matches!(
        verify(&server, &System, &scene.binding(), &scene.fixture.ctx),
        Ok(Liveness::Live)
    ));
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "has-session\nhas-session\nshow-environment\ndisplay-message\n",
    );
}

#[test]
fn record_binds_the_pane_to_its_leader() {
    let scene = Scene::recorded("pane-record");
    let evidence = scene.evidence();
    let tty = scene.test.ctl(&[
        "display-message",
        "-p",
        "-t",
        &scene.pane.to_string(),
        "#{pane_tty}",
    ]);

    assert_eq!(evidence.session, scene.session);
    assert_eq!(evidence.pane, scene.pane);
    assert_eq!(evidence.leader.get(), scene.leader);
    assert_eq!(
        Some(evidence.start.clone()),
        process::start_identity(scene.leader)
    );
    assert_eq!(evidence.tty, tty);
    // tmux starts the leader with setsid: it heads its session and group.
    assert_eq!(evidence.sid, scene.leader);
    assert_eq!(evidence.pgid.get(), scene.leader);
}

#[test]
fn record_refuses_a_session_holding_another_nonce() {
    let scene = Scene::new("pane-record-nonce");
    scene.test.ctl(&[
        "set-environment",
        "-t",
        &scene.session.to_string(),
        "FWDPORTS_GENERATION",
        "generation.other",
    ]);
    let err = scene.record_with(&System).unwrap_err();
    assert!(
        matches!(err, RecordError::Tmux(TmuxError::NonceMismatch)),
        "{err:?}"
    );
    assert!(!scene.path.exists());
}

#[test]
fn record_refuses_a_changed_manifest_digest() {
    let scene = Scene::new("pane-record-digest");
    let (_, other) = scene.fixture.generation_of(OTHER_PROFILE);
    let binding = Binding {
        digest: other,
        ..scene.binding()
    };
    let err = record(
        &scene.test.server,
        &System,
        scene.session,
        scene.pane,
        &binding,
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, RecordError::GenerationChangedBefore),
        "{err:?}"
    );
}

#[test]
fn record_refuses_a_dead_pane() {
    let scene = Scene::new("pane-record-dead");
    fs::write(&scene.test.release, "").unwrap();
    wait_dead(&scene);
    let err = scene.record_with(&System).unwrap_err();
    assert!(matches!(err, RecordError::InvalidRelationship), "{err:?}");
}

#[test]
fn record_refuses_an_uninspectable_leader() {
    let scene = Scene::new("pane-record-uninspectable");
    let err = scene.record_with(&Unreadable).unwrap_err();
    assert!(matches!(err, RecordError::LeaderUninspectable), "{err:?}");
}

#[test]
fn record_refuses_a_leader_without_a_start_identity() {
    let scene = Scene::new("pane-record-no-start");
    let err = scene
        .record_with(&Doctored(|p| Some(Process { start: None, ..p })))
        .unwrap_err();
    assert!(matches!(err, RecordError::LeaderUninspectable), "{err:?}");
}

#[test]
fn record_refuses_a_leader_on_another_terminal() {
    let scene = Scene::new("pane-record-tty");
    let err = scene
        .record_with(&Doctored(|p| {
            Some(Process {
                tty: process::tty_device(Path::new("/dev/null")),
                ..p
            })
        }))
        .unwrap_err();
    assert!(matches!(err, RecordError::TerminalMismatch), "{err:?}");
}

#[test]
fn record_refuses_a_path_outside_the_generation() {
    let scene = Scene::new("pane-record-escape");
    let path = scene.generation.join("pane");
    let binding = Binding {
        path: &path,
        ..scene.binding()
    };
    let err = record(
        &scene.test.server,
        &System,
        scene.session,
        scene.pane,
        &binding,
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, RecordError::Evidence(EvidenceError::PathEscapes)),
        "{err:?}"
    );
}

/// Wait until tmux holds the scene's pane dead.
fn wait_dead(scene: &Scene) {
    scene.test.wait_dead(scene.session, scene.pane);
}

#[test]
fn verify_finds_a_recorded_pane_live() {
    let scene = Scene::recorded("pane-verify-live");
    assert_eq!(scene.verify_with(&System).unwrap(), Liveness::Live);
}

#[test]
fn verify_finds_a_dead_pane_down() {
    let scene = Scene::recorded("pane-verify-dead");
    fs::write(&scene.test.release, "").unwrap();
    wait_dead(&scene);
    assert_eq!(scene.verify_with(&System).unwrap(), Liveness::Down);
}

#[test]
fn verify_finds_a_killed_pane_down() {
    let scene = Scene::recorded("pane-verify-killed");
    scene
        .test
        .ctl(&["split-window", "-d", "-t", &scene.session.to_string()]);
    scene
        .test
        .ctl(&["kill-pane", "-t", &scene.pane.to_string()]);
    assert_eq!(scene.settled().unwrap(), Liveness::Down);
}

#[test]
fn verify_finds_a_missing_server_down() {
    let scene = Scene::recorded("pane-verify-server");
    scene.test.ctl(&["kill-server"]);
    assert_eq!(scene.settled().unwrap(), Liveness::Down);
}

#[test]
fn verify_refuses_a_killed_pane_whose_leader_runs() {
    let scene = Scene::recorded_hardy("pane-verify-killed-hardy");
    scene.test.ctl(&[
        "split-window",
        "-d",
        "-t",
        &scene.session.to_string(),
        "sleep 60",
    ]);
    scene
        .test
        .ctl(&["kill-pane", "-t", &scene.pane.to_string()]);
    let err = scene.verify_with(&System).unwrap_err();
    assert!(
        matches!(err, VerifyError::LeaderOutlivedTerminal),
        "{err:?}"
    );
}

#[test]
fn verify_refuses_a_killed_session_whose_leader_runs() {
    let scene = Scene::recorded_hardy("pane-verify-session-hardy");
    scene
        .test
        .ctl(&["new-session", "-d", "-s", "keep", "sleep 60"]);
    scene
        .test
        .ctl(&["kill-session", "-t", &scene.session.to_string()]);
    let err = scene.verify_with(&System).unwrap_err();
    assert!(
        matches!(err, VerifyError::LeaderOutlivedTerminal),
        "{err:?}"
    );
}

#[test]
fn verify_refuses_a_killed_server_whose_leader_runs() {
    let scene = Scene::recorded_hardy("pane-verify-server-hardy");
    scene.test.ctl(&["kill-server"]);
    let err = scene.verify_with(&System).unwrap_err();
    assert!(
        matches!(err, VerifyError::LeaderOutlivedTerminal),
        "{err:?}"
    );
}

#[test]
fn verify_refuses_when_tmux_is_killed() {
    // A client killed before it answers proves nothing about the server.
    let scene = Scene::recorded("pane-verify-killed-client");
    let path = scene.test.dir.join("killed-tmux");
    write_script(&path, "kill -9 $$\n");
    let server = Server::new(path, scene.test.server.socket());
    let err = verify(&server, &System, &scene.binding(), &scene.fixture.ctx).unwrap_err();
    assert!(
        matches!(err, VerifyError::Tmux(TmuxError::Killed)),
        "{err:?}"
    );
}

#[test]
fn verify_refuses_a_session_holding_another_nonce() {
    let scene = Scene::recorded("pane-verify-nonce");
    scene.test.ctl(&[
        "set-environment",
        "-t",
        &scene.session.to_string(),
        "FWDPORTS_GENERATION",
        "generation.other",
    ]);
    let (server, log) = scene.test.counted();
    let err = verify(&server, &System, &scene.binding(), &scene.fixture.ctx).unwrap_err();
    assert!(matches!(err, VerifyError::NonceChanged), "{err:?}");
    let launches = fs::read_to_string(log).unwrap();
    assert_eq!(
        launches.lines().count(),
        1,
        "retried a wrong nonce:\n{launches}"
    );
}

#[test]
fn verify_refuses_a_session_whose_nonce_is_gone() {
    let scene = Scene::recorded("pane-verify-no-nonce");
    scene.test.ctl(&[
        "set-environment",
        "-u",
        "-t",
        &scene.session.to_string(),
        "FWDPORTS_GENERATION",
    ]);
    let err = scene.verify_with(&System).unwrap_err();
    assert!(matches!(err, VerifyError::NonceUnreadable), "{err:?}");
}

#[test]
fn verify_refuses_missing_evidence() {
    let scene = Scene::new("pane-verify-no-evidence");
    let err = scene.verify_with(&System).unwrap_err();
    assert!(
        matches!(err, VerifyError::Evidence(EvidenceError::Unavailable)),
        "{err:?}"
    );
}

#[test]
fn verify_refuses_an_uninspectable_live_leader() {
    let scene = Scene::recorded("pane-verify-uninspectable");
    let err = scene.verify_with(&Unreadable).unwrap_err();
    assert!(matches!(err, VerifyError::LeaderUninspectable), "{err:?}");
}

/// One test per leader field a change to which refuses verification.
macro_rules! changed_leaders {
    ($($name:ident: |$p:ident| $doctored:expr,)+) => {$(
        #[test]
        fn $name() {
            let scene = Scene::recorded(stringify!($name));
            let doctor: Doctor = |$p| $doctored;
            let err = scene.verify_with(&Doctored(|p| Some(doctor(p)))).unwrap_err();
            assert!(matches!(err, VerifyError::OwnershipChanged), "{err:?}");
        }
    )+};
}

changed_leaders! {
    verify_refuses_a_leader_with_another_start: |p| Process {
        start: StartIdentity::parse("linux:1"),
        ..p
    },
    verify_refuses_a_leader_without_a_start: |p| Process { start: None, ..p },
    verify_refuses_a_leader_off_its_terminal: |p| Process { tty: None, ..p },
    verify_refuses_a_leader_in_another_session: |p| Process {
        sid: Some(p.pid + 1),
        ..p
    },
    verify_refuses_a_leader_in_another_group: |p| Process {
        pgid: p.pgid + 1,
        ..p
    },
    verify_refuses_a_leader_with_another_parent: |p| Process {
        ppid: p.ppid + 1,
        ..p
    },
}

/// Evidence for the wire-shape cases: pane `%7` of `$3`, leader 4242 on
/// `/dev/pts/9`.
fn wire_evidence() -> Evidence {
    Evidence {
        session: SessionId::parse("$3").unwrap(),
        pane: PaneId::parse("%7").unwrap(),
        leader: Id::new(4242).unwrap(),
        start: StartIdentity::parse("linux:100").unwrap(),
        tty: "/dev/pts/9".to_owned(),
        sid: 4242,
        pgid: Id::new(4242).unwrap(),
        parent: 1,
        state: "S".to_owned(),
    }
}

#[test]
fn wire_shape_of_a_live_pane_is_live() {
    let shape = classify("$3\t%7\t4242\t/dev/pts/9\t0", &wire_evidence());
    assert_eq!(shape.unwrap(), Shape::Live);
}

#[test]
fn wire_shape_of_a_closed_terminal_is_closed() {
    // tmux 3.8 clears the PID when the pty closes, before reaping; the
    // leader's own record then decides.
    let shape = classify("$3\t%7\t\t/dev/pts/9\t0", &wire_evidence());
    assert_eq!(shape.unwrap(), Shape::Closed);
}

#[test]
fn wire_shape_of_a_dead_pane_without_a_pid_is_closed() {
    let shape = classify("$3\t%7\t\t/dev/pts/9\t1", &wire_evidence());
    assert_eq!(shape.unwrap(), Shape::Closed);
}

#[test]
fn wire_shape_of_a_reaped_pane_is_gone() {
    // Once reaped, tmux 3.8 expands every pane format to empty.
    let shape = classify("\t\t\t\t", &wire_evidence());
    assert_eq!(shape.unwrap(), Shape::Gone);
}

#[test]
fn wire_shape_of_a_retained_pane_is_closed() {
    // tmux 3.7 and earlier keep the PID on a dead pane, and mark a pane
    // dead when its terminal closes, even if the leader runs on.
    let shape = classify("$3\t%7\t4242\t/dev/pts/9\t1", &wire_evidence());
    assert_eq!(shape.unwrap(), Shape::Closed);
}

#[test]
fn wire_shape_with_another_leader_is_ambiguous() {
    let shape = classify("$3\t%7\t99999999\t/dev/pts/9\t0", &wire_evidence());
    assert!(
        matches!(shape, Err(VerifyError::IdentityChanged)),
        "{shape:?}"
    );
}

#[test]
fn wire_shape_with_another_terminal_is_ambiguous() {
    let shape = classify("$3\t%7\t4242\t/dev/pts/8\t0", &wire_evidence());
    assert!(
        matches!(shape, Err(VerifyError::IdentityChanged)),
        "{shape:?}"
    );
}

#[test]
fn wire_shape_in_another_session_is_ambiguous() {
    // Even dead: a pane tmux places elsewhere is not the recorded one.
    let shape = classify("$4\t%7\t\t/dev/pts/9\t1", &wire_evidence());
    assert!(
        matches!(shape, Err(VerifyError::IdentityChanged)),
        "{shape:?}"
    );
}

#[test]
fn record_without_a_leader_terminal_is_a_mismatch() {
    let scene = Scene::new("pane-record-no-tty");
    let err = scene
        .record_with(&Doctored(|p| Some(Process { tty: None, ..p })))
        .unwrap_err();
    assert!(matches!(err, RecordError::TerminalMismatch), "{err:?}");
}

#[test]
fn record_refuses_a_pane_that_died_while_observed() {
    // End the leader while it is being read; tmux's second snapshot then
    // shows the pane dead.
    let scene = Scene::new("pane-record-replaced");
    let err = scene
        .record_with(&Doctored(|p| {
            fs::write(&scene.test.release, "").unwrap();
            scene.test.wait_dead(scene.session, scene.pane);
            Some(p)
        }))
        .unwrap_err();
    assert!(matches!(err, RecordError::PaneChanged), "{err:?}");
    assert!(!scene.path.exists());
}

#[test]
fn record_refuses_a_manifest_replaced_while_observed() {
    // An identical copy keeps the digest, so only the identity check can
    // see the replacement.
    let scene = Scene::new("pane-record-manifest");
    let manifest = scene.generation.join(generation::MANIFEST_FILE);
    let err = scene
        .record_with(&Doctored(|p| {
            let copy = scene.generation.join("manifest.copy");
            fs::copy(&manifest, &copy).unwrap();
            fs::rename(&copy, &manifest).unwrap();
            Some(p)
        }))
        .unwrap_err();
    assert!(
        matches!(err, RecordError::GenerationChangedDuring),
        "{err:?}"
    );
    assert!(!scene.path.exists());
}

#[test]
fn record_refuses_a_pane_of_another_session() {
    let scene = Scene::new("pane-record-other");
    let command: Vec<String> = scene
        .test
        .waiter(&scene.test.dir.join("other"))
        .into_iter()
        .map(|a| a.into_string().unwrap())
        .collect();
    let mut args = vec!["new-session", "-d", "-s", "other", "--"];
    args.extend(command.iter().map(String::as_str));
    scene.test.ctl(&args);
    let other =
        PaneId::parse(
            &scene
                .test
                .ctl(&["display-message", "-p", "-t", "other:", "#{pane_id}"]),
        )
        .unwrap();
    let err = record(
        &scene.test.server,
        &System,
        scene.session,
        other,
        &scene.binding(),
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, RecordError::InvalidRelationship), "{err:?}");
}

#[test]
fn verify_refuses_a_leader_that_outlived_its_terminal() {
    // The leader closes its terminal and keeps running. tmux 3.8 then
    // clears the pane's PID before any reap; that is not death.
    let test = TestServer::new("pane-verify-outlived");
    let fixture = Fixture::new("pane-verify-outlived-runtime");
    let (generation, digest) = fixture.generation();
    let path = evidence::controller_path(&generation);
    let marker = test.dir.join("leader");
    let (session, pane) = session::create(
        &test.server,
        &Identifier::parse("fwdports").unwrap(),
        &nonce(&generation),
        &test.dir,
        &test.script(
            "trap '' HUP; echo $$ >\"$1\"; read -r _; \
             exec </dev/null >/dev/null 2>&1; \
             while [ ! -e \"$2\" ]; do sleep 0.02; done",
            &[&marker],
        ),
    )
    .unwrap();
    test.wait_pid(&marker);
    let binding = Binding {
        generation: &generation,
        digest,
        path: &path,
    };
    record(&test.server, &System, session, pane, &binding, &fixture.ctx).unwrap();
    test.ctl(&["send-keys", "-t", &pane.to_string(), "Enter"]);

    // tmux marks the pane dead (before 3.8) or clears its PID (3.8) once
    // it sees the terminal close; where it never sees that (macOS and
    // Android), the pane stays verifiably live.
    // The running leader must never read as down.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut verdict;
    loop {
        verdict = verify(&test.server, &System, &binding, &fixture.ctx);
        assert!(
            !matches!(verdict, Ok(Liveness::Down)),
            "running leader read as down"
        );
        if matches!(verdict, Err(VerifyError::LeaderOutlivedTerminal))
            || std::time::Instant::now() >= deadline
        {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    // On macOS and Android (Termux) tmux does not see the terminal close
    // while the leader runs, so only there may the pane still read live.
    let unseen = cfg!(any(target_os = "macos", target_os = "android"));
    let settled = matches!(verdict, Err(VerifyError::LeaderOutlivedTerminal))
        || (unseen && matches!(verdict, Ok(Liveness::Live)));
    assert!(settled, "{verdict:?}");
}

#[test]
fn closed_terminal_with_the_leader_gone_is_down() {
    let scene = Scene::recorded("pane-closed-gone");
    let evidence = scene.evidence();
    check_exited(&Doctored(|_| None), &evidence).unwrap();
}

#[test]
fn closed_terminal_with_a_zombie_leader_is_down() {
    let scene = Scene::recorded("pane-closed-zombie");
    let evidence = scene.evidence();
    check_exited(&Doctored(|p| Some(Process { state: 'Z', ..p })), &evidence).unwrap();
}

#[test]
fn closed_terminal_with_the_pid_reused_is_down() {
    let scene = Scene::recorded("pane-closed-reused");
    let evidence = scene.evidence();
    let reused = Doctored(|p| {
        Some(Process {
            start: StartIdentity::parse("linux:1"),
            ..p
        })
    });
    check_exited(&reused, &evidence).unwrap();
}

#[test]
fn closed_terminal_with_the_leader_running_is_ambiguous() {
    let scene = Scene::recorded("pane-closed-running");
    let err = check_exited(&System, &scene.evidence()).unwrap_err();
    assert!(
        matches!(err, VerifyError::LeaderOutlivedTerminal),
        "{err:?}"
    );
}

#[test]
fn closed_terminal_with_a_leader_start_withheld_is_ambiguous() {
    let scene = Scene::recorded("pane-closed-withheld");
    let withheld = Doctored(|p| Some(Process { start: None, ..p }));
    let err = check_exited(&withheld, &scene.evidence()).unwrap_err();
    assert!(matches!(err, VerifyError::LeaderUninspectable), "{err:?}");
}

#[test]
fn closed_terminal_with_a_withheld_start_in_another_group_is_down() {
    let scene = Scene::recorded("pane-closed-withheld-group");
    let reused = Doctored(|p: Process| {
        Some(Process {
            start: None,
            pgid: p.pgid + 1,
            ..p
        })
    });
    check_exited(&reused, &scene.evidence()).unwrap();
}

#[test]
fn closed_terminal_with_a_withheld_start_in_another_session_is_down() {
    let scene = Scene::recorded("pane-closed-withheld-session");
    let reused = Doctored(|p: Process| {
        Some(Process {
            start: None,
            sid: Some(p.pid + 1),
            ..p
        })
    });
    check_exited(&reused, &scene.evidence()).unwrap();
}

#[test]
fn closed_terminal_with_a_withheld_start_in_the_leader_group_is_ambiguous() {
    // macOS reports neither start nor session for another user's process.
    let scene = Scene::recorded("pane-closed-withheld-same");
    let withheld = Doctored(|p| {
        Some(Process {
            start: None,
            sid: None,
            ..p
        })
    });
    let err = check_exited(&withheld, &scene.evidence()).unwrap_err();
    assert!(matches!(err, VerifyError::LeaderUninspectable), "{err:?}");
}

#[test]
fn closed_terminal_with_an_unreadable_leader_is_ambiguous() {
    let scene = Scene::recorded("pane-closed-unreadable");
    let err = check_exited(&Unreadable, &scene.evidence()).unwrap_err();
    assert!(matches!(err, VerifyError::LeaderUninspectable), "{err:?}");
}

#[test]
fn verify_refuses_when_tmux_cannot_run() {
    // A client that cannot start says nothing about the server.
    let scene = Scene::recorded("pane-verify-no-tmux");
    let server = Server::new(
        scene.test.dir.join("missing-tmux"),
        scene.test.server.socket(),
    );
    let err = verify(&server, &System, &scene.binding(), &scene.fixture.ctx).unwrap_err();
    assert!(
        matches!(err, VerifyError::Tmux(TmuxError::Spawn(_))),
        "{err:?}"
    );
}

#[test]
fn wire_shape_without_session_but_with_a_pane_is_ambiguous() {
    let shape = classify("\t%7\t\t\t0", &wire_evidence());
    assert!(
        matches!(shape, Err(VerifyError::IdentityChanged)),
        "{shape:?}"
    );
}

#[test]
fn errors_display_their_diagnostics() {
    let verify_cases = [
        (
            VerifyError::NonceUnreadable,
            "cannot read the tmux session nonce",
        ),
        (VerifyError::NonceChanged, "tmux session nonce changed"),
        (VerifyError::IdentityChanged, "tmux pane identity changed"),
        (
            VerifyError::LeaderUninspectable,
            "cannot inspect tmux pane leader",
        ),
        (
            VerifyError::OwnershipChanged,
            "pane process ownership evidence changed",
        ),
        (
            VerifyError::LeaderOutlivedTerminal,
            "recorded leader outlived its pane terminal",
        ),
    ];
    for (err, text) in verify_cases {
        assert_eq!(err.to_string(), text);
    }
    let record_cases = [
        (
            RecordError::GenerationChangedBefore,
            "generation changed before pane observation",
        ),
        (
            RecordError::InvalidRelationship,
            "live tmux pane relationship is invalid",
        ),
        (
            RecordError::LeaderUninspectable,
            "cannot inspect tmux pane leader",
        ),
        (
            RecordError::TerminalMismatch,
            "tmux pane terminal does not match its leader",
        ),
        (
            RecordError::PaneChanged,
            "tmux pane changed while being observed",
        ),
        (
            RecordError::GenerationChangedDuring,
            "generation changed during pane observation",
        ),
    ];
    for (err, text) in record_cases {
        assert_eq!(err.to_string(), text);
    }
}
