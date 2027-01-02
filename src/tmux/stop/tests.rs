use super::*;
use crate::process::{self, Process, ScanError, StartIdentity, System};
use crate::runtime::control::Control;
use crate::runtime::test_fixture::{Fixture, nonce, private_dir, running_control};
use crate::tmux::pane;
use crate::tmux::session;
use crate::tmux::test_server::{TestServer, wait_for, write_script};
use std::cell::{Cell, RefCell};
use std::ffi::OsString;
use std::time::Instant;

/// The pane programs of the Bash suite's termination fixture. Each writes
/// `LEADER CHILD` to `$1` once running; markers go to `$2` (the leader)
/// and `$3` (the child).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// Leader and child note TERM and exit on it.
    Term,
    /// Leader and child ignore TERM and HUP.
    Stubborn,
    /// A waiting leader with a separately grouped worker that ignores
    /// TERM and HUP; the leader exits on Ctrl-C. The worker does not hold
    /// the terminal open: if output such as the echoed `^C` is still unread
    /// when the leader exits, tmux 3.8 calls the pane dead only once the
    /// terminal closes.
    EttunLeak,
    /// A leader waiting in `fg` on a separately grouped worker that exits
    /// on its first Ctrl-C.
    EttunInterrupt,
    /// As [`Mode::EttunInterrupt`], but the worker exits only on its
    /// second Ctrl-C.
    EttunInterruptForce,
    /// A leader and child that ignore Ctrl-C, TERM, and HUP alike.
    EttunDeaf,
}

impl Mode {
    fn script(self) -> &'static str {
        match self {
            Self::Term => {
                "ids=$1; leader_marker=$2; child_marker=$3
child_loop() {
  trap 'printf \"term\\n\" >\"$child_marker\"; exit 0' TERM
  trap '' HUP
  while :; do sleep 0.02; done
}
child_loop &
child=$!
trap 'printf \"term\\n\" >\"$leader_marker\"; wait \"$child\" 2>/dev/null; exit 0' TERM
trap '' HUP
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
while :; do sleep 0.02; done
"
            }
            Self::Stubborn => {
                "ids=$1
trap '' TERM HUP
(trap '' TERM HUP; while :; do sleep 0.02; done) &
child=$!
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
while :; do sleep 0.02; done
"
            }
            Self::EttunLeak => {
                "set -m
ids=$1; leader_marker=$2
worker() {
  trap '' TERM HUP
  while :; do sleep 0.02; done
}
worker </dev/null >/dev/null 2>&1 &
child=$!
trap 'printf \"term\\n\" >\"$leader_marker\"; exit 0' TERM
trap '' HUP
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
while :; do sleep 0.02; done
"
            }
            Self::EttunInterrupt => {
                "set -m
ids=$1; leader_marker=$2; child_marker=$3
worker() {
  trap 'trap \"\" INT; printf \"int\\n\" >\"$child_marker\"; kill -KILL 0 2>/dev/null || exit 130' INT
  trap '' TERM HUP
  while :; do sleep 0.02; done
}
worker &
child=$!
trap 'printf \"term\\n\" >>\"$leader_marker\"' TERM
trap '' HUP
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
fg %1 >/dev/null || true
wait \"$child\" 2>/dev/null || true
exit 0
"
            }
            Self::EttunInterruptForce => {
                "set -m
ids=$1; leader_marker=$2; child_marker=$3
worker() {
  interrupts=0
  on_interrupt() {
    interrupts=$((interrupts + 1))
    printf '%s\\n' \"$interrupts\" >\"$child_marker\"
    if [ \"$interrupts\" -ge 2 ]; then
      trap '' INT
      kill -KILL 0 2>/dev/null || exit 130
    fi
  }
  trap on_interrupt INT
  trap '' TERM HUP
  while :; do sleep 0.02; done
}
worker &
child=$!
trap 'printf \"term\\n\" >>\"$leader_marker\"' TERM
trap '' HUP
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
fg %1 >/dev/null || true
wait \"$child\" 2>/dev/null || true
exit 0
"
            }
            Self::EttunDeaf => {
                "ids=$1
trap '' INT TERM HUP
(trap '' INT TERM HUP; while :; do sleep 0.02; done) &
child=$!
printf '%s %s\\n' \"$$\" \"$child\" >\"$ids\"
while :; do sleep 0.02; done
"
            }
        }
    }

    /// Whether the worker runs in the terminal's foreground, which the
    /// fixture must wait for before an interrupt can reach it.
    fn foreground_worker(self) -> bool {
        matches!(self, Self::EttunInterrupt | Self::EttunInterruptForce)
    }
}

/// Bash, from `PATH`: the fixture programs use its job control.
fn bash() -> PathBuf {
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|dir| dir.join("bash"))
        .find(|path| path.is_file())
        .expect("bash on PATH")
}

/// The foreground process group of `pid`'s terminal.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn foreground_group(pid: u32) -> Option<u32> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // Fields after the command name: state ppid pgrp session tty_nr tpgid.
    let (_, rest) = stat.rsplit_once(')')?;
    rest.split_whitespace().nth(5)?.parse().ok()
}

/// The foreground process group of `pid`'s terminal.
#[cfg(target_os = "macos")]
fn foreground_group(pid: u32) -> Option<u32> {
    let output = std::process::Command::new("ps")
        .args(["-o", "tpgid=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    String::from_utf8(output.stdout).ok()?.trim().parse().ok()
}

fn id(value: u32) -> Id {
    Id::new(value).unwrap()
}

/// Attempts for a stop bound at the fixture's 20ms delay. Tests that
/// wait on real processes to exit use 100 (2s per phase, as the group
/// tests do): 20 (400ms) proved too tight for a bash trap, a group
/// kill, and tmux session teardown under parallel CI load. Small
/// bounds remain for tests asserting fail-closed behavior, where the
/// bound itself is what ends the wait.
fn bound(attempts: u32) -> Bound {
    Bound {
        attempts: NonZeroU32::new(attempts).unwrap(),
        delay: Duration::from_millis(20),
    }
}

/// Whether `pid` runs (a zombie does not).
fn alive(pid: u32) -> bool {
    System
        .inspect(pid)
        .ok()
        .flatten()
        .is_some_and(|p| !p.is_inert())
}

/// A generation stopping toward stopped, whose `web` leg's pane runs a
/// [`Mode`] program with its evidence recorded.
struct Scene {
    test: TestServer,
    fixture: Fixture,
    generation: PathBuf,
    digest: Sha256,
    path: PathBuf,
    session: SessionId,
    pane: PaneId,
    leader: u32,
    child: u32,
    started: [(u32, Option<StartIdentity>); 2],
    leader_marker: PathBuf,
    child_marker: PathBuf,
}

impl Scene {
    fn new(name: &str, mode: Mode) -> Self {
        let test = TestServer::new(name);
        let fixture = Fixture::new(&format!("{name}-runtime"));
        let (generation, digest) = fixture.generation();
        private_dir(&generation.join(evidence::LEGS_DIR));
        private_dir(&generation.join(evidence::LEGS_DIR).join("web"));
        let path = evidence::leg_path(&generation, &Identifier::parse("web").unwrap());
        let script = test.dir.join("process-tree");
        fs::write(&script, mode.script()).unwrap();
        let (ids, leader_marker, child_marker) = (
            test.dir.join("ids"),
            test.dir.join("leader-term"),
            test.dir.join("child-term"),
        );
        let command: Vec<OsString> = vec![
            bash().into(),
            script.into(),
            ids.clone().into(),
            leader_marker.clone().into(),
            child_marker.clone().into(),
        ];
        let (session, pane) = session::create(
            &test.server,
            &Identifier::parse("fwdports").unwrap(),
            &nonce(&generation),
            &test.dir,
            &command,
        )
        .unwrap();
        let text = wait_for(&ids, |text| text.ends_with('\n'));
        let (leader, child) = text.trim().split_once(' ').unwrap();
        let (leader, child): (u32, u32) = (leader.parse().unwrap(), child.parse().unwrap());
        let scene = Self {
            test,
            fixture,
            generation,
            digest,
            path,
            session,
            pane,
            leader,
            child,
            started: [
                (leader, process::start_identity(leader)),
                (child, process::start_identity(child)),
            ],
            leader_marker,
            child_marker,
        };
        if mode.foreground_worker() {
            let deadline = Instant::now() + Duration::from_secs(5);
            while foreground_group(leader) != Some(child) {
                assert!(
                    Instant::now() < deadline,
                    "worker never reached the foreground"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let ctx = &scene.fixture.ctx;
        pane::record(
            &scene.test.server,
            &System,
            session,
            pane,
            &scene.binding(),
            ctx,
        )
        .unwrap();
        control::write(&scene.generation, digest, &running_control(), ctx).unwrap();
        pointer::publish(
            &scene.fixture.root,
            PointerKind::Active,
            &scene.generation,
            digest,
            ctx,
        )
        .unwrap();
        scene.set_control(Phase::Stopping, Desired::Stopped);
        scene
    }

    fn binding(&self) -> Binding<'_> {
        Binding {
            generation: &self.generation,
            digest: self.digest,
            path: &self.path,
        }
    }

    fn set_control(&self, phase: Phase, desired: Desired) {
        let record = Control {
            phase,
            desired,
            ..running_control()
        };
        control::write(&self.generation, self.digest, &record, &self.fixture.ctx).unwrap();
    }

    /// Withdraw stop authority, as a new start would.
    fn revoke(&self) {
        self.set_control(Phase::Running, Desired::Running);
    }

    fn stop<'a, T, S>(
        &'a self,
        server: &'a Server,
        table: &'a T,
        signals: &'a S,
        bound: Bound,
    ) -> Stop<'a, T, S> {
        Stop {
            server,
            table,
            signals,
            root: &self.fixture.root,
            authority: Authority::Generation,
            pointer: PointerKind::Active,
            binding: self.binding(),
            ctx: &self.fixture.ctx,
            bound,
        }
    }

    fn system(&self, attempts: u32) -> Stop<'_, System, System> {
        self.stop(&self.test.server, &System, &System, bound(attempts))
    }

    /// End the whole leader group and wait until tmux holds the pane dead.
    fn end_group(&self) {
        System.signal_group(id(self.leader), Signal::Term).unwrap();
        scope::wait_group_empty(&System, id(self.leader), 250, Duration::from_millis(20)).unwrap();
        self.test.wait_dead(self.session, self.pane);
    }

    fn assert_group_empty(&self) {
        assert_eq!(
            scope::live_group(&System, id(self.leader)),
            Observation::Absent
        );
    }

    /// A server whose tmux logs every `send-keys` call's arguments to the
    /// returned file before running.
    fn logged_server(&self) -> (Server, PathBuf) {
        let log = self.test.dir.join("signals");
        fs::write(&log, "").unwrap();
        let path = self.test.dir.join("tmux-logged");
        write_script(
            &path,
            &format!(
                "for a; do [ \"$a\" = send-keys ] && {{ printf '%s\\n' \"$*\" >>'{}'; break; }}; done\n\
                 exec '{}' \"$@\"\n",
                log.display(),
                self.test.wrapper().display()
            ),
        );
        (Server::new(path, self.test.server.socket()), log)
    }

    /// A server whose tmux runs `body` before deferring to the real one.
    fn wrapped(&self, name: &str, body: &str) -> Server {
        let path = self.test.dir.join(name);
        write_script(
            &path,
            &format!("{body}exec '{}' \"$@\"\n", self.test.wrapper().display()),
        );
        Server::new(path, self.test.server.socket())
    }
}

impl Drop for Scene {
    fn drop(&mut self) {
        // The fixture programs ignore the hangup a killed server sends.
        // Each group is reached through a process still the fixture's own,
        // so a PID reused by another test is never signaled.
        for (pid, start) in &self.started {
            if let Ok(Some(p)) = System.inspect(*pid) {
                if p.start.is_some() && p.start == *start {
                    let _ = System.signal_group(id(p.pgid), Signal::Kill);
                }
            }
        }
    }
}

fn interrupts(log: &Path) -> usize {
    fs::read_to_string(log).unwrap().lines().count()
}

// --- TERM and KILL ---------------------------------------------------------

/// Delivers signals for real and records them.
#[derive(Default)]
struct Recording(RefCell<Vec<Signal>>);

impl Signaller for Recording {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        self.0.borrow_mut().push(signal);
        System.signal_group(pgid, signal)
    }
}

#[test]
fn term_stops_the_owned_group() {
    let scene = Scene::new("stop-term", Mode::Term);
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(100));
    assert_eq!(terminate_group(&stop).unwrap(), Outcome::Term);
    assert_eq!(*signals.0.borrow(), [Signal::Term]);
    assert_eq!(fs::read_to_string(&scene.leader_marker).unwrap(), "term\n");
    assert_eq!(fs::read_to_string(&scene.child_marker).unwrap(), "term\n");
    scene.assert_group_empty();
}

#[test]
fn a_group_already_ended_is_gone() {
    // A driver's own cleanup can end the pane between the controller's
    // look and core's TERM; that is a completed stop, not an error.
    let scene = Scene::new("stop-gone", Mode::Term);
    scene.end_group();
    assert_eq!(terminate_group(&scene.system(100)).unwrap(), Outcome::Gone);
}

#[test]
fn a_stubborn_group_is_killed() {
    let scene = Scene::new("stop-kill", Mode::Stubborn);
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    assert_eq!(terminate_group(&stop).unwrap(), Outcome::Kill);
    assert_eq!(*signals.0.borrow(), [Signal::Term, Signal::Kill]);
    scene.assert_group_empty();
}

#[test]
fn a_missing_leader_with_a_survivor_fails_closed() {
    let scene = Scene::new("stop-missing", Mode::Stubborn);
    // Only the leader: its child survives in the recorded group.
    // SAFETY: kill sends a signal to one PID the fixture just started.
    assert_eq!(
        unsafe { libc::kill(scene.leader as libc::pid_t, libc::SIGKILL) },
        0
    );
    scene.test.wait_dead(scene.session, scene.pane);
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::GroupRemains), "{err:?}");
    assert!(signals.0.borrow().is_empty(), "the survivor was signaled");
    assert!(alive(scene.child));
    assert!(
        err.to_string()
            .contains("recorded leader is no longer live")
    );
}

#[test]
fn revoked_authority_signals_nothing() {
    let scene = Scene::new("stop-revoked", Mode::Term);
    scene.revoke();
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert!(signals.0.borrow().is_empty());
}

/// Withdraw authority while registering the best-effort exit watch.
struct RevokeDuringWatch<'a>(&'a Scene);

impl ProcessTable for RevokeDuringWatch<'_> {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        System.scan()
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }

    fn watch_exit(&self, pid: Id) -> Option<impl FnMut(Duration) -> io::Result<bool>> {
        assert_eq!(pid.get(), self.0.leader);
        self.0.revoke();
        None::<fn(Duration) -> _>
    }
}

#[test]
fn authority_withdrawn_during_exit_watch_registration_prevents_term() {
    let scene = Scene::new("stop-watch-revoked", Mode::Term);
    let table = RevokeDuringWatch(&scene);
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &table, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert!(signals.0.borrow().is_empty());
}

#[test]
fn a_moved_pointer_signals_nothing() {
    let scene = Scene::new("stop-pointer", Mode::Term);
    pointer::remove(
        &scene.fixture.root,
        PointerKind::Active,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap();
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert!(signals.0.borrow().is_empty());
}

/// The real table, with a fake live member of `pgid` added to every scan
/// while `fake` is set; any inspection clears it.
struct Lingering {
    pgid: u32,
    fake: Cell<bool>,
}

impl ProcessTable for Lingering {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        let mut processes = System.scan()?;
        if self.fake.get() {
            processes.push(Process {
                pid: 3_999_999,
                ppid: 1,
                pgid: self.pgid,
                sid: Some(self.pgid),
                tty: None,
                state: 'S',
                start: None,
            });
        }
        Ok(processes)
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        self.fake.set(false);
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

/// The real table, with a live process from another session joining
/// group `pgid` once `joined` is set.
struct Intruded {
    pgid: u32,
    joined: Cell<bool>,
}

impl ProcessTable for Intruded {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        let mut processes = System.scan()?;
        if self.joined.get() {
            processes.push(Process {
                pid: 3_999_998,
                ppid: 1,
                pgid: self.pgid,
                sid: Some(3_999_998),
                tty: None,
                state: 'S',
                start: None,
            });
        }
        Ok(processes)
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

/// Records signals, delivering TERM for real, and lets the intruder in
/// once TERM has gone out.
struct IntrudeAfterTerm<'a> {
    table: &'a Intruded,
    sent: Recording,
}

impl Signaller for IntrudeAfterTerm<'_> {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        self.sent.signal_group(pgid, signal)?;
        self.table.joined.set(true);
        Ok(())
    }
}

#[test]
fn kill_needs_a_freshly_verified_group() {
    // A group that gained an unverifiable member since TERM is no longer
    // provably ours, so KILL is refused.
    let scene = Scene::new("stop-kill-intruder", Mode::Stubborn);
    let table = Intruded {
        pgid: scene.leader,
        joined: Cell::new(false),
    };
    let signals = IntrudeAfterTerm {
        table: &table,
        sent: Recording::default(),
    };
    let stop = scene.stop(&scene.test.server, &table, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(
        matches!(
            err,
            StopError::Ownership(OwnershipError::UnverifiableGroupMember)
        ),
        "{err:?}"
    );
    assert_eq!(*signals.sent.0.borrow(), [Signal::Term]);
    assert!(alive(scene.leader));
}

/// Records signals and refuses them, sending nothing.
#[derive(Default)]
struct Refusing(RefCell<Vec<Signal>>);

impl Signaller for Refusing {
    fn signal_group(&self, _pgid: Id, signal: Signal) -> io::Result<()> {
        self.0.borrow_mut().push(signal);
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
}

#[test]
fn term_that_cannot_be_delivered_fails_closed() {
    let scene = Scene::new("stop-term-refused", Mode::Term);
    let signals = Refusing::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::TermUndelivered), "{err:?}");
    assert_eq!(*signals.0.borrow(), [Signal::Term]);
    assert!(alive(scene.leader));
}

/// Ends the group for real, then reports the signal as failed: the group
/// ended between verification and TERM.
struct EndedFirst;

impl Signaller for EndedFirst {
    fn signal_group(&self, pgid: Id, _signal: Signal) -> io::Result<()> {
        System.signal_group(pgid, Signal::Kill)?;
        scope::wait_group_empty(&System, pgid, 250, Duration::from_millis(20)).unwrap();
        Err(io::Error::from_raw_os_error(libc::ESRCH))
    }
}

#[test]
fn term_failing_on_a_group_already_ended_is_term() {
    let scene = Scene::new("stop-term-raced", Mode::Term);
    let stop = scene.stop(&scene.test.server, &System, &EndedFirst, bound(3));
    assert_eq!(terminate_group(&stop).unwrap(), Outcome::Term);
}

/// Delivers TERM, records KILL without sending it.
#[derive(Default)]
struct NoKill(Recording);

impl Signaller for NoKill {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        match signal {
            Signal::Term => self.0.signal_group(pgid, signal),
            Signal::Kill => {
                self.0.0.borrow_mut().push(signal);
                Ok(())
            }
        }
    }
}

#[test]
fn group_surviving_kill_fails_closed() {
    let scene = Scene::new("stop-kill-survived", Mode::Stubborn);
    let signals = NoKill::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::GroupRemainsAfterKill), "{err:?}");
    assert_eq!(*signals.0.0.borrow(), [Signal::Term, Signal::Kill]);
}

/// Delivers signals for real, withdrawing stop authority after TERM.
struct RevokeAfterTerm<'a> {
    scene: &'a Scene,
    sent: Recording,
}

impl Signaller for RevokeAfterTerm<'_> {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        self.sent.signal_group(pgid, signal)?;
        self.scene.revoke();
        Ok(())
    }
}

#[test]
fn authority_withdrawn_after_term_prevents_kill() {
    let scene = Scene::new("stop-kill-revoked", Mode::Stubborn);
    let signals = RevokeAfterTerm {
        scene: &scene,
        sent: Recording::default(),
    };
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert_eq!(*signals.sent.0.borrow(), [Signal::Term]);
}

/// The real table, withdrawing stop authority during the group
/// verification that follows TERM (a scan preceded by an inspection,
/// unlike the wait's bare scans).
struct RevokeDuringVerification<'a> {
    scene: &'a Scene,
    termed: Cell<bool>,
    armed: Cell<bool>,
}

impl ProcessTable for RevokeDuringVerification<'_> {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        if self.termed.get() && self.armed.replace(false) {
            self.scene.revoke();
        }
        System.scan()
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        self.armed.set(true);
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

/// Records signals, delivering them for real, and marks TERM as sent.
struct MarkTerm<'a> {
    table: &'a RevokeDuringVerification<'a>,
    sent: Recording,
}

impl Signaller for MarkTerm<'_> {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        self.sent.signal_group(pgid, signal)?;
        self.table.termed.set(true);
        self.table.armed.set(false);
        Ok(())
    }
}

#[test]
fn authority_withdrawn_during_kill_verification_prevents_kill() {
    let scene = Scene::new("stop-kill-revoked-late", Mode::Stubborn);
    let table = RevokeDuringVerification {
        scene: &scene,
        termed: Cell::new(false),
        armed: Cell::new(false),
    };
    let signals = MarkTerm {
        table: &table,
        sent: Recording::default(),
    };
    let stop = scene.stop(&scene.test.server, &table, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert_eq!(*signals.sent.0.borrow(), [Signal::Term]);
}

/// Delivers TERM for real, waits for the group and pane to finish, then
/// makes the table show the group still live until the next inspection.
struct LateTerm<'a> {
    scene: &'a Scene,
    table: &'a Lingering,
}

impl Signaller for LateTerm<'_> {
    fn signal_group(&self, pgid: Id, signal: Signal) -> io::Result<()> {
        System.signal_group(pgid, signal)?;
        scope::wait_group_empty(&System, pgid, 250, Duration::from_millis(20)).unwrap();
        self.scene
            .test
            .wait_dead(self.scene.session, self.scene.pane);
        self.table.fake.set(true);
        Ok(())
    }
}

#[test]
fn term_finishing_after_the_last_look_is_term() {
    // The last bounded look saw the group live, but it ended before the
    // escalation's checks: completed cleanup, not lost ownership.
    let scene = Scene::new("stop-late", Mode::Term);
    let table = Lingering {
        pgid: scene.leader,
        fake: Cell::new(false),
    };
    let signals = LateTerm {
        scene: &scene,
        table: &table,
    };
    let stop = Stop {
        bound: Bound {
            attempts: NonZeroU32::MIN,
            delay: Duration::ZERO,
        },
        ..scene.stop(&scene.test.server, &table, &signals, bound(1))
    };
    assert_eq!(terminate_group(&stop).unwrap(), Outcome::Term);
}

#[test]
fn ambiguous_pane_signals_nothing() {
    let scene = Scene::new("stop-ambiguous", Mode::Term);
    scene.test.ctl(&[
        "set-environment",
        "-t",
        &scene.session.to_string(),
        GENERATION_VAR,
        "generation.other",
    ]);
    let signals = Recording::default();
    let stop = scene.stop(&scene.test.server, &System, &signals, bound(3));
    let err = terminate_group(&stop).unwrap_err();
    assert!(
        matches!(err, StopError::Unverified(VerifyError::NonceChanged)),
        "{err:?}"
    );
    assert!(signals.0.borrow().is_empty());
}

// --- ettun -----------------------------------------------------------------

#[test]
fn ettun_interrupt_reaches_the_foreground_worker() {
    let scene = Scene::new("stop-ettun-int", Mode::EttunInterrupt);
    assert_eq!(terminate_ettun(&scene.system(100)).unwrap(), Outcome::Term);
    assert_eq!(fs::read_to_string(&scene.child_marker).unwrap(), "int\n");
    assert!(!scene.leader_marker.exists(), "the waiting leader got TERM");
    assert!(!alive(scene.child));
}

#[test]
fn ettun_second_interrupt_forces_the_stop_through_copy_mode() {
    let scene = Scene::new("stop-ettun-force", Mode::EttunInterruptForce);
    let target = scene.pane.to_string();
    scene.test.ctl(&["copy-mode", "-t", &target]);
    let mode = scene
        .test
        .ctl(&["display-message", "-p", "-t", &target, "#{pane_in_mode}"]);
    assert_eq!(mode, "1");
    assert_eq!(terminate_ettun(&scene.system(100)).unwrap(), Outcome::Term);
    assert_eq!(fs::read_to_string(&scene.child_marker).unwrap(), "2\n");
    assert!(!scene.leader_marker.exists(), "the waiting leader got TERM");
    assert!(!alive(scene.child));
}

#[test]
fn ettun_interrupts_target_the_exact_pane() {
    let scene = Scene::new("stop-ettun-target", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let stop = scene.stop(&server, &System, &System, bound(100));
    assert_eq!(terminate_ettun(&stop).unwrap(), Outcome::Term);
    let expected = format!(
        "-S {} set-option -p -t {pane} synchronize-panes off ; \
         copy-mode -q -t {pane} ; send-keys -t {pane} C-c\n",
        scene.test.server.socket().display(),
        pane = scene.pane
    );
    assert_eq!(fs::read_to_string(log).unwrap(), expected.repeat(2));
}

#[test]
fn ettun_survivor_of_an_exited_leader_fails_closed() {
    let scene = Scene::new("stop-ettun-leak", Mode::EttunLeak);
    let Interrupt::Pending(pending) = interrupt_ettun(&scene.system(3)).unwrap() else {
        panic!("the interrupt finished the stop");
    };
    // The leader exits after the first interrupt (ended here directly:
    // whether Ctrl-C reaches it depends on the shell's job control);
    // its separately grouped worker stays.
    // SAFETY: kill sends a signal to one PID the fixture just started.
    unsafe { libc::kill(scene.leader as libc::pid_t, libc::SIGKILL) };
    scene.test.wait_dead(scene.session, scene.pane);
    let err = force_ettun(&scene.system(3), pending, Instant::now()).unwrap_err();
    assert!(
        matches!(err, StopError::LeaderExitedSessionRemains),
        "{err:?}"
    );
    assert!(err.to_string().contains("recorded session remains"));
    assert!(alive(scene.child), "a survivor was guessed to be ours");
}

#[test]
fn ettun_session_surviving_both_interrupts_fails_closed() {
    let scene = Scene::new("stop-ettun-deaf", Mode::EttunDeaf);
    let (server, log) = scene.logged_server();
    let stop = scene.stop(&server, &System, &System, bound(3));
    let err = terminate_ettun(&stop).unwrap_err();
    assert!(
        matches!(err, StopError::SessionRemainsAfterSecondInterrupt),
        "{err:?}"
    );
    assert_eq!(interrupts(&log), 2);
}

#[test]
fn ettun_down_leader_with_a_survivor_fails_closed() {
    let scene = Scene::new("stop-ettun-down", Mode::EttunLeak);
    // SAFETY: kill sends a signal to one PID the fixture just started.
    assert_eq!(
        unsafe { libc::kill(scene.leader as libc::pid_t, libc::SIGKILL) },
        0
    );
    scene.test.wait_dead(scene.session, scene.pane);
    let (server, log) = scene.logged_server();
    let stop = scene.stop(&server, &System, &System, bound(3));
    let err = interrupt_ettun(&stop).unwrap_err();
    assert!(matches!(err, StopError::SessionRemains), "{err:?}");
    assert_eq!(interrupts(&log), 0);
    assert!(alive(scene.child));
}

#[test]
fn ettun_interrupt_that_cannot_be_typed_fails_closed() {
    let scene = Scene::new("stop-ettun-undelivered", Mode::EttunInterruptForce);
    let server = scene.wrapped(
        "tmux-no-keys",
        "for a; do [ \"$a\" = send-keys ] && exit 1; done\n",
    );
    let stop = scene.stop(&server, &System, &System, bound(3));
    let err = interrupt_ettun(&stop).unwrap_err();
    assert!(matches!(err, StopError::InterruptUndelivered), "{err:?}");
    assert!(alive(scene.child));
}

#[test]
fn ettun_second_interrupt_that_cannot_be_typed_fails_closed() {
    let scene = Scene::new("stop-ettun-undelivered-2", Mode::EttunInterruptForce);
    let once = scene.test.dir.join("typed-once");
    let server = scene.wrapped(
        "tmux-keys-once",
        &format!(
            "for a; do [ \"$a\" = send-keys ] && {{ [ -e '{0}' ] && exit 1; : >'{0}'; }}; done\n",
            once.display()
        ),
    );
    let stop = scene.stop(&server, &System, &System, bound(3));
    let err = terminate_ettun(&stop).unwrap_err();
    assert!(
        matches!(err, StopError::SecondInterruptUndelivered),
        "{err:?}"
    );
    wait_for(&scene.child_marker, |text| text == "1\n");
}

#[test]
fn ettun_force_refuses_another_panes_interrupt() {
    let scene = Scene::new("stop-ettun-mismatch", Mode::EttunInterruptForce);
    let Interrupt::Pending(pending) = interrupt_ettun(&scene.system(20)).unwrap() else {
        panic!("the interrupt finished the stop");
    };
    let other = scene
        .generation
        .join(evidence::LEGS_DIR)
        .join("other")
        .join(evidence::LEG_FILE);
    let stop = Stop {
        binding: Binding {
            path: &other,
            ..scene.binding()
        },
        ..scene.system(20)
    };
    let err = force_ettun(&stop, pending, Instant::now()).unwrap_err();
    assert!(matches!(err, StopError::MismatchedPending), "{err:?}");
}

#[test]
fn ettun_interrupt_reaches_no_synchronized_pane() {
    // With synchronize-panes on, tmux copies typed keys into every pane
    // of the window, including one a user split in.
    let scene = Scene::new("stop-ettun-sync", Mode::EttunInterruptForce);
    let (ready, hit) = (scene.test.dir.join("ready"), scene.test.dir.join("hit"));
    let watcher = format!(
        "trap 'echo int >\"{}\"' INT; echo >\"{}\"; while :; do sleep 0.02; done",
        hit.display(),
        ready.display()
    );
    let target = scene.session.to_string();
    scene
        .test
        .ctl(&["split-window", "-d", "-t", &target, &watcher]);
    wait_for(&ready, |text| text == "\n");
    scene
        .test
        .ctl(&["set-option", "-w", "-t", &target, "synchronize-panes", "on"]);
    assert_eq!(terminate_ettun(&scene.system(100)).unwrap(), Outcome::Term);
    assert!(!hit.exists(), "the interrupt reached an unrecorded pane");
}

#[test]
fn ettun_session_already_ended_is_gone() {
    let scene = Scene::new("stop-ettun-gone", Mode::Term);
    scene.end_group();
    assert_eq!(
        interrupt_ettun(&scene.system(3)).unwrap(),
        Interrupt::Done(Outcome::Gone)
    );
}

#[test]
fn ettun_revoked_authority_interrupts_nothing() {
    let scene = Scene::new("stop-ettun-revoked", Mode::EttunInterruptForce);
    scene.revoke();
    let (server, log) = scene.logged_server();
    let stop = scene.stop(&server, &System, &System, bound(3));
    let err = interrupt_ettun(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert_eq!(interrupts(&log), 0);
}

#[test]
fn ettun_interrupt_leaves_the_session_pending() {
    let scene = Scene::new("stop-ettun-pending", Mode::EttunInterruptForce);
    let Interrupt::Pending(pending) = interrupt_ettun(&scene.system(100)).unwrap() else {
        panic!("the interrupt finished the stop");
    };
    assert_eq!(pending.sid(), id(scene.leader));
    wait_for(&scene.child_marker, |text| text == "1\n");
    let Interrupt::Pending(forced) =
        force_ettun(&scene.system(100), pending, Instant::now()).unwrap()
    else {
        panic!("a session that ignores the first interrupt drained");
    };
    let stop = scene.system(100);
    let ended = Instant::now() + stop.bound.span();
    assert_eq!(finish_ettun(&stop, &forced, ended).unwrap(), Outcome::Term);
}

/// The real table, failing scans as `fails` decides from the interrupts
/// sent so far and whether the scan is a session verification's (one
/// preceded by a leader inspection since the last interrupt); `after`
/// runs after each verification scan.
struct Rigged<'a, F, A> {
    log: &'a Path,
    fails: F,
    after: A,
    armed: Cell<bool>,
    seen: Cell<usize>,
    verifications: RefCell<usize>,
}

impl<'a, F: Fn(usize, bool, usize) -> bool, A: Fn(usize)> Rigged<'a, F, A> {
    fn new(log: &'a Path, fails: F, after: A) -> Self {
        Self {
            log,
            fails,
            after,
            armed: Cell::new(false),
            seen: Cell::new(0),
            verifications: RefCell::new(0),
        }
    }

    /// The interrupts sent so far; a new one disarms, since the scans
    /// that follow an interrupt are the wait's.
    fn sent(&self) -> usize {
        let sent = interrupts(self.log);
        if sent != self.seen.replace(sent) {
            self.armed.set(false);
        }
        sent
    }
}

impl<F: Fn(usize, bool, usize) -> bool, A: Fn(usize)> ProcessTable for Rigged<'_, F, A> {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        let sent = self.sent();
        let verifying = self.armed.replace(false);
        let count = if verifying {
            let mut count = self.verifications.borrow_mut();
            *count += 1;
            *count
        } else {
            0
        };
        let result = if (self.fails)(sent, verifying, count) {
            Err(ScanError::Malformed)
        } else {
            System.scan()
        };
        if verifying {
            (self.after)(sent);
        }
        result
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        self.sent();
        self.armed.set(true);
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

#[test]
fn ettun_escalates_after_indeterminate_looks() {
    // Every look after the first interrupt is indeterminate; a fresh,
    // complete session verification still permits the second.
    let scene = Scene::new("stop-ettun-indeterminate", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(&log, |sent, verifying, _| sent == 1 && !verifying, |_| {});
    let stop = scene.stop(&server, &table, &System, bound(20));
    assert_eq!(terminate_ettun(&stop).unwrap(), Outcome::Term);
    assert_eq!(interrupts(&log), 2);
}

#[test]
fn ettun_persistent_inspection_failure_sends_no_second_interrupt() {
    let scene = Scene::new("stop-ettun-persistent", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(&log, |sent, _, _| sent == 1, |_| {});
    let stop = scene.stop(&server, &table, &System, bound(20));
    let err = terminate_ettun(&stop).unwrap_err();
    assert!(
        matches!(
            err,
            StopError::Ownership(OwnershipError::SessionUninspectable)
        ),
        "{err:?}"
    );
    assert_eq!(interrupts(&log), 1);
}

#[test]
fn ettun_authority_revoked_during_verification_sends_no_second_interrupt() {
    let scene = Scene::new("stop-ettun-revoked-late", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(
        &log,
        |sent, verifying, _| sent == 1 && !verifying,
        |sent| {
            if sent == 1 {
                scene.revoke();
            }
        },
    );
    let stop = scene.stop(&server, &table, &System, bound(20));
    let err = terminate_ettun(&stop).unwrap_err();
    assert!(matches!(err, StopError::Revoked), "{err:?}");
    assert_eq!(interrupts(&log), 1);
}

#[test]
fn ettun_absorbs_one_failed_first_verification() {
    let scene = Scene::new("stop-ettun-verify-first", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(&log, |_, verifying, count| verifying && count == 1, |_| {});
    let stop = scene.stop(&server, &table, &System, bound(20));
    assert_eq!(terminate_ettun(&stop).unwrap(), Outcome::Term);
    assert_eq!(fs::read_to_string(&scene.child_marker).unwrap(), "2\n");
    assert_eq!(*table.verifications.borrow(), 3);
}

#[test]
fn ettun_absorbs_one_failed_second_verification() {
    let scene = Scene::new("stop-ettun-verify-second", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(&log, |_, verifying, count| verifying && count == 2, |_| {});
    let stop = scene.stop(&server, &table, &System, bound(20));
    assert_eq!(terminate_ettun(&stop).unwrap(), Outcome::Term);
    assert_eq!(interrupts(&log), 2);
    assert_eq!(*table.verifications.borrow(), 3);
}

#[test]
fn ettun_persistent_verification_failure_interrupts_nothing() {
    let scene = Scene::new("stop-ettun-verify-never", Mode::EttunInterruptForce);
    let (server, log) = scene.logged_server();
    let table = Rigged::new(&log, |_, verifying, _| verifying, |_| {});
    let stop = scene.stop(&server, &table, &System, bound(20));
    let err = terminate_ettun(&stop).unwrap_err();
    assert!(
        matches!(
            err,
            StopError::Ownership(OwnershipError::SessionUninspectable)
        ),
        "{err:?}"
    );
    assert_eq!(
        *table.verifications.borrow(),
        20,
        "the bound was not exhausted"
    );
    assert_eq!(interrupts(&log), 0);
    assert!(alive(scene.leader));
}

// --- session removal -------------------------------------------------------

#[test]
fn remove_kills_a_session_of_recorded_panes() {
    let scene = Scene::new("stop-remove", Mode::Term);
    remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap();
    assert!(
        !scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_without_evidence_leaves_the_session() {
    let scene = Scene::new("stop-remove-none", Mode::Term);
    fs::remove_file(&scene.path).unwrap();
    remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap();
    assert!(
        scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_of_a_gone_session_succeeds() {
    let scene = Scene::new("stop-remove-gone", Mode::Term);
    scene.test.ctl(&["kill-server"]);
    remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap();
}

#[test]
fn remove_refuses_when_tmux_cannot_run() {
    let scene = Scene::new("stop-remove-no-tmux", Mode::Term);
    let server = Server::new(scene.test.dir.join("missing"), scene.test.server.socket());
    let err =
        remove_session(&server, &scene.generation, scene.digest, &scene.fixture.ctx).unwrap_err();
    assert!(
        matches!(err, StopError::Tmux(TmuxError::Spawn(_))),
        "{err:?}"
    );
}

#[test]
fn remove_refuses_a_session_holding_another_nonce() {
    let scene = Scene::new("stop-remove-nonce", Mode::Term);
    let target = scene.session.to_string();
    scene.test.ctl(&[
        "set-environment",
        "-t",
        &target,
        GENERATION_VAR,
        "generation.other",
    ]);
    let err = remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, StopError::OtherNonce), "{err:?}");
    assert!(scene.test.succeeds(&["has-session", "-t", &target]));
}

#[test]
fn remove_refuses_an_unrecorded_pane() {
    let scene = Scene::new("stop-remove-extra", Mode::Term);
    let target = scene.session.to_string();
    scene
        .test
        .ctl(&["split-window", "-d", "-t", &target, "sleep 60"]);
    let err = remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, StopError::UnrecordedPane), "{err:?}");
    assert!(scene.test.succeeds(&["has-session", "-t", &target]));
}

#[test]
fn remove_refuses_when_panes_cannot_be_listed() {
    let scene = Scene::new("stop-remove-list", Mode::Term);
    let server = scene.wrapped(
        "tmux-fail-list",
        "for a; do [ \"$a\" = list-panes ] && exit 1; done\n",
    );
    let err =
        remove_session(&server, &scene.generation, scene.digest, &scene.fixture.ctx).unwrap_err();
    assert!(matches!(err, StopError::CannotEnumeratePanes), "{err:?}");
    assert!(err.to_string().contains("cannot enumerate tmux panes"));
    assert!(
        scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_refuses_a_malformed_pane_listing() {
    let scene = Scene::new("stop-remove-malformed", Mode::Term);
    let server = scene.wrapped(
        "tmux-garbled-list",
        "for a; do [ \"$a\" = list-panes ] && { echo 'pane'; exit 0; }; done\n",
    );
    let err =
        remove_session(&server, &scene.generation, scene.digest, &scene.fixture.ctx).unwrap_err();
    assert!(matches!(err, StopError::MalformedPane), "{err:?}");
}

#[test]
fn remove_refuses_an_empty_pane_listing() {
    let scene = Scene::new("stop-remove-empty", Mode::Term);
    let server = scene.wrapped(
        "tmux-empty-list",
        "for a; do [ \"$a\" = list-panes ] && exit 0; done\n",
    );
    let err =
        remove_session(&server, &scene.generation, scene.digest, &scene.fixture.ctx).unwrap_err();
    assert!(matches!(err, StopError::NoPanes), "{err:?}");
}

fn remove(scene: &Scene, server: &Server) -> Result<(), StopError> {
    remove_session(server, &scene.generation, scene.digest, &scene.fixture.ctx)
}

#[test]
fn remove_refuses_unlistable_legs() {
    let scene = Scene::new("stop-remove-legs", Mode::Term);
    let legs = scene.generation.join(evidence::LEGS_DIR);
    fs::remove_dir_all(&legs).unwrap();
    fs::write(&legs, "").unwrap();
    let err = remove(&scene, &scene.test.server).unwrap_err();
    assert!(matches!(err, StopError::CannotListEvidence(_)), "{err:?}");
}

#[test]
fn remove_refuses_unreadable_evidence() {
    let scene = Scene::new("stop-remove-corrupt", Mode::Term);
    crate::runtime::test_fixture::plant(&scene.path, "garbage\n");
    let err = remove(&scene, &scene.test.server).unwrap_err();
    assert!(matches!(err, StopError::Evidence(_)), "{err:?}");
    assert!(
        scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_refuses_evidence_outside_any_leg() {
    let scene = Scene::new("stop-remove-foreign", Mode::Term);
    let foreign = private_dir(&scene.generation.join(evidence::LEGS_DIR).join("1web"));
    fs::copy(&scene.path, foreign.join(evidence::LEG_FILE)).unwrap();
    let err = remove(&scene, &scene.test.server).unwrap_err();
    assert!(matches!(err, StopError::ForeignEvidence), "{err:?}");
    assert!(
        scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_ignores_a_non_leg_directory_without_evidence() {
    let scene = Scene::new("stop-remove-stray", Mode::Term);
    private_dir(&scene.generation.join(evidence::LEGS_DIR).join("1web"));
    remove(&scene, &scene.test.server).unwrap();
    assert!(
        !scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_ignores_a_stray_file_among_the_legs() {
    let scene = Scene::new("stop-remove-stray-file", Mode::Term);
    fs::write(
        scene.generation.join(evidence::LEGS_DIR).join(".DS_Store"),
        "",
    )
    .unwrap();
    remove(&scene, &scene.test.server).unwrap();
    assert!(
        !scene
            .test
            .succeeds(&["has-session", "-t", &scene.session.to_string()])
    );
}

#[test]
fn remove_refuses_an_unreadable_nonce() {
    let scene = Scene::new("stop-remove-no-nonce", Mode::Term);
    let server = scene.wrapped(
        "tmux-no-env",
        "for a; do [ \"$a\" = show-environment ] && exit 1; done\n",
    );
    let err = remove(&scene, &server).unwrap_err();
    assert!(matches!(err, StopError::NonceUnreadable), "{err:?}");
}

#[test]
fn remove_refuses_evidence_spanning_sessions() {
    let scene = Scene::new("stop-remove-span", Mode::Term);
    let nonce = nonce(&scene.generation);
    let (other, pane) = session::create(
        &scene.test.server,
        &Identifier::parse("other").unwrap(),
        &nonce,
        &scene.test.dir,
        &scene.test.waiter(&scene.test.dir.join("other")),
    )
    .unwrap();
    scene.test.wait_pid(&scene.test.dir.join("other"));
    let controller = evidence::controller_path(&scene.generation);
    let binding = Binding {
        path: &controller,
        ..scene.binding()
    };
    pane::record(
        &scene.test.server,
        &System,
        other,
        pane,
        &binding,
        &scene.fixture.ctx,
    )
    .unwrap();
    let err = remove_session(
        &scene.test.server,
        &scene.generation,
        scene.digest,
        &scene.fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, StopError::EvidenceSpansSessions), "{err:?}");
}

// --- bounds and diagnostics ------------------------------------------------

/// One test per spelling of a termination bound.
macro_rules! bounds {
    ($($name:ident: $attempts:literal, $delay:literal => $expected:expr,)+) => {$(
        #[test]
        fn $name() {
            assert_eq!(Bound::parse($attempts, $delay), $expected);
        }
    )+};
}

fn parsed(attempts: u32, millis: u64) -> Option<Bound> {
    Some(Bound {
        attempts: NonZeroU32::new(attempts).unwrap(),
        delay: Duration::from_millis(millis),
    })
}

bounds! {
    bound_with_a_fractional_delay_parses: "100", "0.02" => parsed(100, 20),
    bound_with_no_delay_parses: "1", "0" => parsed(1, 0),
    bound_with_a_whole_delay_parses: "3", "2" => parsed(3, 2000),
    bound_with_a_mixed_delay_parses: "3", "1.5" => parsed(3, 1500),
    bound_of_zero_attempts_is_invalid: "0", "0" => None,
    bound_with_a_leading_zero_count_is_invalid: "01", "0" => None,
    bound_with_a_signed_count_is_invalid: "+1", "0" => None,
    bound_without_a_count_is_invalid: "", "0" => None,
    bound_with_a_leading_zero_delay_is_invalid: "1", "01" => None,
    bound_with_a_bare_fraction_is_invalid: "1", ".5" => None,
    bound_with_a_trailing_point_is_invalid: "1", "1." => None,
    bound_with_an_exponent_is_invalid: "1", "1e3" => None,
    bound_with_a_negative_delay_is_invalid: "1", "-0" => None,
    bound_with_two_points_is_invalid: "1", "0.0.1" => None,
    bound_beyond_32_bits_is_invalid: "4294967296", "0" => None,
}

#[test]
fn errors_display_their_diagnostics() {
    let cases = [
        (
            StopError::Revoked,
            "generation no longer authorizes cleanup",
        ),
        (
            StopError::UnownedEvidence,
            "pane evidence names no owned process session or terminal",
        ),
        (
            StopError::Unverified(VerifyError::NonceChanged),
            "pane ownership cannot be verified: tmux session nonce changed",
        ),
        (
            StopError::ChangedBeforeSecondInterrupt(VerifyError::NonceChanged),
            "pane ownership changed before the second interrupt: tmux session nonce changed",
        ),
        (
            StopError::ForeignEvidence,
            "pane evidence found outside any leg",
        ),
        (
            StopError::MismatchedPending,
            "interrupt belongs to another pane",
        ),
        (
            StopError::NonceUnreadable,
            "cannot read the tmux session nonce",
        ),
        (
            StopError::GroupRemains,
            "recorded leader is no longer live; its group remains",
        ),
        (
            StopError::GroupUninspectable,
            "cannot inspect the recorded process group",
        ),
        (
            StopError::TermUndelivered,
            "TERM could not be delivered to owned process group",
        ),
        (
            StopError::ChangedBeforeKill(None),
            "pane ownership changed before KILL",
        ),
        (
            StopError::ChangedBeforeKill(Some(VerifyError::NonceChanged)),
            "pane ownership changed before KILL: tmux session nonce changed",
        ),
        (
            StopError::GroupUninspectableBeforeKill,
            "cannot inspect the recorded process group before KILL",
        ),
        (
            StopError::GroupRemainsAfterKill,
            "owned process group remains after KILL",
        ),
        (
            StopError::SessionRemains,
            "recorded leader is no longer live; its recorded session remains",
        ),
        (
            StopError::SessionUninspectable,
            "cannot inspect the recorded process session",
        ),
        (
            StopError::InterruptUndelivered,
            "terminal interrupt could not be delivered to the owned pane",
        ),
        (
            StopError::LeaderExitedSessionRemains,
            "recorded leader exited but its recorded session remains",
        ),
        (
            StopError::SessionUninspectableBeforeSecondInterrupt,
            "cannot inspect the recorded process session before the second interrupt",
        ),
        (
            StopError::SecondInterruptUndelivered,
            "second terminal interrupt could not be delivered to the owned pane",
        ),
        (
            StopError::SessionUninspectableAfterSecondInterrupt,
            "cannot inspect the recorded process session after the second interrupt",
        ),
        (
            StopError::SessionRemainsAfterSecondInterrupt,
            "recorded session remains after the second interrupt",
        ),
        (
            StopError::EvidenceSpansSessions,
            "generation evidence spans multiple tmux sessions",
        ),
        (
            StopError::OtherNonce,
            "refusing to remove a tmux session with another nonce",
        ),
        (
            StopError::CannotEnumeratePanes,
            "cannot enumerate tmux panes before removal",
        ),
        (
            StopError::NoPanes,
            "tmux returned no panes for a live session",
        ),
        (
            StopError::MalformedPane,
            "tmux returned a malformed pane identifier",
        ),
        (
            StopError::UnrecordedPane,
            "tmux session contains an unrecorded pane",
        ),
    ];
    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}

// --- Replacing one leg while its generation runs ----------------------------

fn replacement<'a>(scene: &'a Scene, signals: &'a Recording) -> Stop<'a, System, Recording> {
    Stop {
        authority: Authority::Replacement,
        ..scene.stop(&scene.test.server, &System, signals, bound(100))
    }
}

#[test]
fn a_running_generation_gives_up_only_the_recorded_process() {
    let scene = Scene::new("stop-replaced", Mode::Term);
    scene.revoke();
    let signals = Recording::default();
    let stop = replacement(&scene, &signals);
    assert!(matches!(terminate_group(&stop), Err(StopError::Revoked)));

    // A record of an earlier process of the same leg authorizes nothing.
    let recorded = evidence::read(&scene.binding(), &scene.fixture.ctx).unwrap();
    let earlier = evidence::Evidence {
        start: StartIdentity::parse("linux:1").unwrap(),
        ..recorded.clone()
    };
    replace::publish(&scene.binding(), &earlier).unwrap();
    assert!(matches!(terminate_group(&stop), Err(StopError::Revoked)));
    assert!(signals.0.borrow().is_empty());

    replace::publish(&scene.binding(), &recorded).unwrap();
    assert_eq!(terminate_group(&stop).unwrap(), Outcome::Term);
    scene.assert_group_empty();
}

#[test]
fn a_replacement_has_no_authority_in_a_generation_that_stops() {
    let scene = Scene::new("stop-not-replaced", Mode::Term);
    let recorded = evidence::read(&scene.binding(), &scene.fixture.ctx).unwrap();
    replace::publish(&scene.binding(), &recorded).unwrap();
    let signals = Recording::default();
    let stop = replacement(&scene, &signals);
    assert!(matches!(terminate_group(&stop), Err(StopError::Revoked)));
    assert!(signals.0.borrow().is_empty());
}
