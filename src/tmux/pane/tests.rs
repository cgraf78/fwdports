use super::*;
use crate::config::Identifier;
use crate::digest::Sha256;
use crate::process::{Process, ScanError, StartIdentity, System};
use crate::runtime::test_fixture::{Fixture, OTHER_PROFILE, nonce, private_dir};
use crate::tmux::session;
use crate::tmux::test_server::TestServer;
use std::fs;
use std::path::PathBuf;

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

impl Scene {
    fn new(name: &str) -> Self {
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
            &test.waiter(&marker),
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

    fn evidence(&self) -> Evidence {
        evidence::read(&self.binding(), &self.fixture.ctx).unwrap()
    }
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
        .record_with(&Doctored(|p| Some(Process { tty: None, ..p })))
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
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    while !session::pane_location(&scene.test.server, scene.session, scene.pane)
        .is_some_and(|l| l.dead)
    {
        assert!(std::time::Instant::now() < deadline, "pane never died");
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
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
    assert_eq!(scene.verify_with(&System).unwrap(), Liveness::Down);
}

#[test]
fn verify_finds_a_missing_server_down() {
    let scene = Scene::recorded("pane-verify-server");
    scene.test.ctl(&["kill-server"]);
    assert_eq!(scene.verify_with(&System).unwrap(), Liveness::Down);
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
    let err = scene.verify_with(&System).unwrap_err();
    assert!(matches!(err, VerifyError::NonceChanged), "{err:?}");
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

#[test]
fn verify_refuses_a_changed_leader() {
    let scene = Scene::recorded("pane-verify-changed");
    let doctors: [(&str, Doctor); 5] = [
        ("start", |p| Process {
            start: StartIdentity::parse("linux:1"),
            ..p
        }),
        ("terminal", |p| Process { tty: None, ..p }),
        ("session", |p| Process {
            sid: Some(p.pid + 1),
            ..p
        }),
        ("group", |p| Process {
            pgid: p.pgid + 1,
            ..p
        }),
        ("parent", |p| Process {
            ppid: p.ppid + 1,
            ..p
        }),
    ];
    for (what, doctor) in doctors {
        let err = scene
            .verify_with(&Doctored(|p| Some(doctor(p))))
            .unwrap_err();
        assert!(
            matches!(err, VerifyError::OwnershipChanged),
            "{what}: {err:?}"
        );
    }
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
    assert_eq!(shape.unwrap(), Liveness::Live);
}

#[test]
fn wire_shape_of_a_closed_terminal_is_down() {
    // tmux 3.8 clears the PID when the pty closes, before reaping.
    let shape = classify("$3\t%7\t\t/dev/pts/9\t0", &wire_evidence());
    assert_eq!(shape.unwrap(), Liveness::Down);
}

#[test]
fn wire_shape_of_a_dead_pane_without_a_pid_is_down() {
    let shape = classify("$3\t%7\t\t/dev/pts/9\t1", &wire_evidence());
    assert_eq!(shape.unwrap(), Liveness::Down);
}

#[test]
fn wire_shape_of_a_reaped_pane_is_down() {
    // Once reaped, tmux 3.8 expands every pane format to empty.
    let shape = classify("\t\t\t\t", &wire_evidence());
    assert_eq!(shape.unwrap(), Liveness::Down);
}

#[test]
fn wire_shape_of_a_retained_pane_is_down() {
    // tmux 3.7 and earlier keep the PID on a remain-on-exit pane.
    let shape = classify("$3\t%7\t4242\t/dev/pts/9\t1", &wire_evidence());
    assert_eq!(shape.unwrap(), Liveness::Down);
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
