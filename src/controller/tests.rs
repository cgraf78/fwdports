use super::schedule::{Schedule, Step};
use super::*;
use crate::runtime::generation::{NATIVE_IMAGE, is_native};
use crate::runtime::test_fixture::Fixture;
use crate::runtime::{PointerKind, pointer};
use crate::tmux::SessionId;
use crate::tmux::test_server::{TestServer, wait_for};
use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

fn pending(fixture: &Fixture) -> pointer::Published {
    pending_of(fixture, crate::runtime::test_fixture::PROFILE)
}

pub(super) fn pending_of(fixture: &Fixture, profile: &str) -> pointer::Published {
    let (generation, digest) = fixture.generation_of(profile);
    pointer::publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    pointer::Published { generation, digest }
}

fn control_for(
    published: &Published,
    fixture: &Fixture,
    phase: Phase,
    desired: Desired,
    probe: Probe,
) {
    let control = Control {
        phase,
        desired,
        controller_pid: Some(std::process::id()),
        controller_start: process::start_identity(std::process::id()),
        probe,
    };
    control::write(
        &published.generation,
        published.digest,
        &control,
        &fixture.ctx,
    )
    .unwrap();
}

pub(super) fn activate_for(published: &Published, fixture: &Fixture, probe: Probe) {
    control_for(published, fixture, Phase::Running, Desired::Running, probe);
    pointer::publish(
        &fixture.root,
        PointerKind::Active,
        &published.generation,
        published.digest,
        &fixture.ctx,
    )
    .unwrap();
}

pub(super) fn create_pane(
    fixture: &Fixture,
    tmux: &TestServer,
    published: &Published,
    name: &Identifier,
    first_session: Option<SessionId>,
    leg: &str,
) -> (SessionId, PaneId, u32) {
    let nonce = generation::nonce(&published.generation).unwrap();
    let leg = Identifier::parse(leg).unwrap();
    let marker = fixture.dir.join(format!("pid-{leg}"));
    let cmd = tmux.waiter(&marker);
    let (session, pane) = if let Some(session) = first_session {
        let pane = session::split(&tmux.server, session, nonce, &fixture.dir, &cmd).unwrap();
        (session, pane)
    } else {
        session::create(&tmux.server, name, nonce, &fixture.dir, &cmd).unwrap()
    };
    let pid = tmux.wait_pid(&marker);
    let evidence = evidence::leg_path(&published.generation, &leg);
    let parent = evidence.parent().unwrap();
    if !parent.parent().unwrap().exists() {
        crate::runtime::test_fixture::private_dir(parent.parent().unwrap());
    }
    crate::runtime::test_fixture::private_dir(parent);
    pane::record(
        &tmux.server,
        &System,
        session,
        pane,
        &bind(published, &evidence),
        &fixture.ctx,
    )
    .unwrap();
    (session, pane, pid)
}

#[test]
fn a_legacy_manifest_and_pointer_do_not_confer_native_authority() {
    let fixture = Fixture::new("controller-legacy-generation");
    let published = pending(&fixture);
    assert!(!is_native(&published.generation));
}

#[test]
fn native_provenance_requires_a_private_executable() {
    let fixture = Fixture::new("controller-native-binding");
    let published = pending(&fixture);
    let image = published.generation.join(NATIVE_IMAGE);
    fs::write(&image, b"fixture").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(!is_native(&published.generation));
    fs::set_permissions(&image, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(is_native(&published.generation));
}

#[test]
fn a_symlink_is_not_native_generation_proof() {
    let fixture = Fixture::new("controller-native-symlink");
    let published = pending(&fixture);
    let marker = published.generation.join(NATIVE_IMAGE);
    let moved = published.generation.join("relocated");
    fs::write(&moved, b"fixture").unwrap();
    fs::set_permissions(&moved, fs::Permissions::from_mode(0o700)).unwrap();
    std::os::unix::fs::symlink(moved, &marker).unwrap();
    assert!(!is_native(&published.generation));
}

pub(super) struct UnusedDrivers;

impl ExternalDrivers for UnusedDrivers {
    fn liveness(&self, _: DriverLeg<'_>, _: PaneId) -> Result<DriverLiveness, DriverError> {
        panic!("no external driver in this fixture")
    }

    fn cleanup(&self, _: DriverLeg<'_>, _: Option<PaneId>) -> Result<(), DriverError> {
        panic!("no external driver in this fixture")
    }
}

pub(super) fn scene<'a>(
    fixture: &'a Fixture,
    server: &'a Server,
    name: &'a Identifier,
) -> Controller<'a, UnusedDrivers> {
    Controller {
        root: &fixture.root,
        server,
        session_name: name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &UnusedDrivers,
    }
}

pub(super) fn pin_fixture(published: &Published) {
    let image = published.generation.join(NATIVE_IMAGE);
    fs::write(&image, b"fixture").unwrap();
    fs::set_permissions(&image, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_pending_native_generation_is_starting_without_a_transport_pane() {
    let fixture = Fixture::new("controller-status-starting");
    pin_fixture(&pending(&fixture));
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    assert_eq!(
        scene(&fixture, &server, &name).status().unwrap(),
        Status::Starting
    );
}

#[test]
fn running_with_no_pane_evidence_is_down() {
    let fixture = Fixture::new("controller-status-down");
    let published = pending(&fixture);
    pin_fixture(&published);
    let control = crate::runtime::test_fixture::running_control();
    control::write(
        &published.generation,
        published.digest,
        &control,
        &fixture.ctx,
    )
    .unwrap();
    pointer::publish(
        &fixture.root,
        PointerKind::Active,
        &published.generation,
        published.digest,
        &fixture.ctx,
    )
    .unwrap();
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    assert_eq!(
        scene(&fixture, &server, &name).status().unwrap(),
        Status::Down
    );
}

#[test]
fn legacy_state_is_unowned_and_is_not_stopped_on_recovery() {
    let fixture = Fixture::new("controller-status-legacy");
    let published = pending(&fixture);
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let ctl = scene(&fixture, &server, &name);
    assert_eq!(ctl.status().unwrap(), Status::UnownedSession);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::UnownedSession);
    assert!(matches!(
        lock.stop_generation(PointerKind::Pending, &published),
        Err(Error::LegacyGeneration)
    ));
    assert_eq!(
        pointer::read(&fixture.root, PointerKind::Pending, &fixture.ctx).unwrap(),
        published
    );
    lock.release().unwrap();
}

#[test]
fn unpublished_controller_only_writes_ready_and_times_out() {
    let fixture = Fixture::new("controller-time-out");
    let published = pending(&fixture);
    pin_fixture(&published);
    let before = read_control(&published, &fixture.ctx).unwrap();
    let timing = ActivationTiming::parse("0", "2").unwrap();
    assert!(matches!(
        wait_for_activation(&fixture.root, &published, &fixture.ctx, timing),
        Err(Error::ActivationTimeout)
    ));
    assert_eq!(read_control(&published, &fixture.ctx).unwrap(), before);
    assert!(!fixture.root.join("active").exists());
    assert!(published.generation.join("controller.ready").is_file());
}

#[test]
fn activation_polls_quickly_then_backs_off_to_the_tick() {
    let ms = Duration::from_millis;
    let second = ActivationTiming::parse("1", "0").unwrap();
    assert_eq!(second.poll(Duration::ZERO), ms(25));
    assert_eq!(second.poll(ms(4999)), ms(25));
    assert_eq!(second.poll(ms(5000)), ms(1000));
    let short = ActivationTiming::parse("0.01", "0").unwrap();
    assert_eq!(short.poll(Duration::ZERO), ms(10));
    let zero = ActivationTiming::parse("0", "0").unwrap();
    assert_eq!(zero.poll(Duration::ZERO), Duration::ZERO);
    assert_eq!(zero.poll(ms(6000)), Duration::ZERO);
}

#[test]
fn controller_cannot_boot_on_a_legacy_pending_pointer() {
    let fixture = Fixture::new("controller-old-boot");
    let published = pending(&fixture);
    let timing = ActivationTiming::parse("0", "1").unwrap();
    assert!(wait_for_activation(&fixture.root, &published, &fixture.ctx, timing).is_err());
    assert!(!published.generation.join("controller.ready").exists());
}

#[test]
fn a_running_control_is_read_only_until_the_active_pointer_is_published() {
    let fixture = Fixture::new("controller-activation-commit");
    let published = pending(&fixture);
    pin_fixture(&published);
    let ready = published.generation.join("controller.ready");
    let timing = ActivationTiming::parse("0.01", "500").unwrap();
    thread::scope(|scope| {
        let (done, result) = mpsc::channel();
        let (fixture_ref, published_ref) = (&fixture, &published);
        scope.spawn(move || {
            let outcome =
                wait_for_activation(&fixture_ref.root, published_ref, &fixture_ref.ctx, timing);
            done.send(outcome).unwrap();
        });
        wait_for(&ready, |text| !text.is_empty());
        control_for(
            &published,
            &fixture,
            Phase::Running,
            Desired::Running,
            Probe::Unknown,
        );
        let pid = std::process::id();
        let current = Ready {
            pid,
            start: process::start_identity(pid).unwrap(),
        };
        assert!(!startup::activated(&fixture.root, &published, &fixture.ctx, &current).unwrap());
        activate_for(&published, &fixture, Probe::Unknown);
        result
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
    });
}

#[test]
fn committed_stop_cancels_a_booting_controller() {
    let fixture = Fixture::new("controller-cancel-boot");
    let published = pending(&fixture);
    pin_fixture(&published);
    let ready = published.generation.join("controller.ready");
    let timing = ActivationTiming::parse("0.01", "500").unwrap();
    thread::scope(|scope| {
        let boot =
            scope.spawn(|| wait_for_activation(&fixture.root, &published, &fixture.ctx, timing));
        wait_for(&ready, |text| !text.is_empty());
        control_for(
            &published,
            &fixture,
            Phase::Stopping,
            Desired::Stopped,
            Probe::Unknown,
        );
        assert!(matches!(
            boot.join().unwrap(),
            Err(Error::Boot(BootError::Cancelled))
        ));
    });
}

#[test]
fn health_drops_telemetry_while_lifecycle_lock_is_held_and_publishes_after_release() {
    let fixture = Fixture::new("controller-health-lock");
    let published = pending(&fixture);
    pin_fixture(&published);
    let pid = std::process::id();
    let ready = Ready {
        pid,
        start: process::start_identity(pid).unwrap(),
    };
    activate_for(&published, &fixture, Probe::Unknown);
    let publish = |probe| {
        startup::publish_probe(&fixture.root, &published, &fixture.ctx, &ready, probe).unwrap()
    };
    let observed = || read_control(&published, &fixture.ctx).unwrap().probe;
    // Drive the real schedule to the end of a five-tick grace with a
    // failing probe, so the publication it asks for is the one that turns
    // the status `degraded`.
    let mut schedule = Schedule::new(HealthTiming {
        activation: ActivationTiming::parse("1", "0").unwrap(),
        interval_ticks: std::num::NonZeroU64::new(30).unwrap(),
        grace_ticks: 5,
    });
    let expiry = Duration::from_secs(5);
    assert_eq!(schedule.step(expiry, Probe::Unknown), Step::Probe);
    let failing = schedule.record(expiry, Probe::Failing, Probe::Unknown, Duration::ZERO);
    assert_eq!(failing, Some(Probe::Failing));

    let held = lock::acquire(&fixture.root, &fixture.ctx).unwrap();
    publish(Probe::Failing);
    assert_eq!(observed(), Probe::Unknown);
    // The dropped publication is retried on the next fast wake, before
    // the next probe, without probing again.
    let retry = expiry + Duration::from_millis(250);
    assert_eq!(schedule.sleep(expiry), Duration::from_millis(250));
    assert_eq!(
        schedule.step(retry, Probe::Unknown),
        Step::Publish(Probe::Failing)
    );
    publish(Probe::Failing);
    assert_eq!(observed(), Probe::Unknown);
    held.release().unwrap();

    // Another test's forked child can still hold the close-on-exec lock
    // descriptor until its exec. Let subsequent controller wakes attempt
    // real nonblocking acquisition until the probe is actually published
    // and the schedule reads it back.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match schedule.step(retry, observed()) {
            Step::Publish(probe) => publish(probe),
            Step::Wait => break,
            Step::Probe => panic!("a retry must not wait for the next probe"),
        }
        assert!(
            Instant::now() < deadline,
            "controller never published its probe after releasing the lock: {:?}",
            observed()
        );
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(observed(), Probe::Failing);
    // The published failure is probed again a tick after expiry.
    assert_eq!(schedule.sleep(retry), Duration::from_millis(750));
}

/// Run a controller whose first publication fails because of `obstruct`,
/// called between the running control record and the active pointer. It must
/// report the failure once, keep running, publish after `clear`, and still
/// end when a stop commits.
fn survive_failed_publication(
    fixture: &Fixture,
    obstruct: impl FnOnce(&Published),
    clear: impl FnOnce(&Published),
) {
    let published = pending(fixture);
    pin_fixture(&published);
    let timing = HealthTiming {
        activation: ActivationTiming::parse("0.01", "500").unwrap(),
        interval_ticks: std::num::NonZeroU64::new(30).unwrap(),
        grace_ticks: 0,
    };
    let record = |phase, desired| {
        control_for(&published, fixture, phase, desired, Probe::Unknown);
    };
    let observed = || read_control(&published, &fixture.ctx).unwrap().probe;
    let (notify, notices) = mpsc::channel();
    let (done, result) = mpsc::channel();
    thread::scope(|scope| {
        scope.spawn(|| {
            let done = done;
            let notify = |notice: &str| notify.send(notice.to_owned()).unwrap();
            let ended = startup::run_with(&fixture.root, &published, &fixture.ctx, timing, notify);
            done.send(ended).unwrap();
        });
        wait_for(&published.generation.join("controller.ready"), |text| {
            !text.is_empty()
        });
        record(Phase::Running, Desired::Running);
        obstruct(&published);
        pointer::publish(
            &fixture.root,
            PointerKind::Active,
            &published.generation,
            published.digest,
            &fixture.ctx,
        )
        .unwrap();

        let notice = notices.recv_timeout(Duration::from_secs(5));
        // Many retries later it still runs and has not repeated itself.
        let early = result.recv_timeout(Duration::from_millis(200));
        let before = observed();
        clear(&published);
        let deadline = Instant::now() + Duration::from_secs(5);
        while observed() != Probe::Undeclared && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let after = observed();
        // Commit the stop before any assertion, so that a failing one does
        // not leave the scope waiting for the controller.
        record(Phase::Stopping, Desired::Stopped);

        assert!(notice.unwrap().starts_with("cannot record check results"));
        assert!(early.is_err(), "the controller ended: {early:?}");
        assert_eq!((before, after), (Probe::Unknown, Probe::Undeclared));
        result
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert_eq!(notices.try_iter().count(), 0);
    });
}

#[test]
fn a_controller_that_cannot_read_its_state_says_why_it_ends() {
    let timing = HealthTiming {
        activation: ActivationTiming::parse("0.01", "500").unwrap(),
        interval_ticks: std::num::NonZeroU64::new(30).unwrap(),
        grace_ticks: 0,
    };
    for control in [false, true] {
        let fixture = Fixture::new(&format!("controller-read-fails-{control}"));
        let published = pending(&fixture);
        pin_fixture(&published);
        let lost = if control {
            published.generation.join(control::CONTROL_FILE)
        } else {
            fixture.root.join(PointerKind::Active.as_str())
        };
        thread::scope(|scope| {
            let run = scope.spawn(|| {
                startup::run_with(&fixture.root, &published, &fixture.ctx, timing, |_| ())
            });
            wait_for(&published.generation.join("controller.ready"), |text| {
                !text.is_empty()
            });
            activate_for(&published, &fixture, Probe::Unknown);
            let deadline = Instant::now() + Duration::from_secs(5);
            let observed = || read_control(&published, &fixture.ctx).unwrap().probe;
            while observed() == Probe::Unknown && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            let probe = observed();
            // End the controller before any assertion: the scope waits for it.
            fs::remove_file(lost).unwrap();
            let ended = run.join().unwrap();
            assert_eq!(probe, Probe::Undeclared);
            assert!(matches!(ended, Err(Error::Runtime(_))), "{ended:?}");
        });
    }
}

#[test]
fn a_controller_outlives_a_control_record_it_cannot_write() {
    if crate::runtime::test_fixture::is_root() {
        return;
    }
    let fixture = Fixture::new("controller-write-fails");
    let mode = |published: &Published, mode| {
        fs::set_permissions(&published.generation, fs::Permissions::from_mode(mode)).unwrap();
    };
    survive_failed_publication(&fixture, |p| mode(p, 0o500), |p| mode(p, 0o700));
}

#[test]
fn a_controller_outlives_a_lifecycle_lock_it_cannot_open() {
    let fixture = Fixture::new("controller-lock-fails");
    let path = fixture.root.join(lock::LOCK_FILE);
    survive_failed_publication(
        &fixture,
        |_| {
            let _ = fs::remove_file(&path);
            fs::create_dir(&path).unwrap();
        },
        |_| fs::remove_dir(&path).unwrap(),
    );
}

#[test]
fn a_pending_only_generation_rolls_back_without_session_authority() {
    let fixture = Fixture::new("controller-recover-before-start");
    let published = pending(&fixture);
    pin_fixture(&published);
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let ctl = scene(&fixture, &server, &name);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::PendingRolledBack);
    assert!(!fixture.root.join("pending").exists());
    assert!(!published.generation.exists());
    lock.release().unwrap();
}

#[test]
fn duplicate_pointers_finish_activation_without_stopping_the_generation() {
    let fixture = Fixture::new("controller-recover-after-start");
    let published = pending(&fixture);
    pin_fixture(&published);
    activate_for(&published, &fixture, Probe::Unknown);
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let ctl = scene(&fixture, &server, &name);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::Active);
    assert!(!fixture.root.join("pending").exists());
    assert!(published.generation.exists());
    assert_eq!(
        read_control(&published, &fixture.ctx).unwrap().phase,
        Phase::Running
    );
    lock.release().unwrap();
}

#[test]
fn live_legs_without_a_probe_are_reported_as_unverified() {
    let fixture = Fixture::new("controller-tmux-live");
    let published = pending(&fixture);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-live");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Undeclared);
    assert_eq!(
        scene(&fixture, &tmux.server, &name).status().unwrap(),
        Status::LiveUnverified
    );
}

#[test]
fn live_legs_do_not_make_a_stale_controller_pid_live() {
    let fixture = Fixture::new("controller-tmux-stale-pid");
    let published = pending(&fixture);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-stale-pid");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Passing);
    let mut state = read_control(&published, &fixture.ctx).unwrap();
    state.controller_start = process::StartIdentity::parse("wrong-lifetime");
    control::write(
        &published.generation,
        published.digest,
        &state,
        &fixture.ctx,
    )
    .unwrap();
    assert_eq!(
        scene(&fixture, &tmux.server, &name).status().unwrap(),
        Status::ControllerDown
    );
}

#[test]
fn stop_resumes_a_committed_stop_and_reaps_the_owned_pane() {
    let fixture = Fixture::new("controller-tmux-committed-stop");
    let published = pending(&fixture);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-committed-stop");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, _, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Unknown);
    control_for(
        &published,
        &fixture,
        Phase::Stopping,
        Desired::Stopped,
        Probe::Unknown,
    );
    let ctl = scene(&fixture, &tmux.server, &name);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::Stopped);
    assert!(!tmux.succeeds(&["has-session", "-t", &session.to_string()]));
    assert!(!published.generation.exists());
    lock.release().unwrap();
}

#[test]
fn explicit_force_removes_legacy_session_but_not_its_name_prefix_sibling() {
    let fixture = Fixture::new("controller-tmux-force");
    let published = pending(&fixture);
    let tmux = TestServer::new("controller-tmux-force");
    let name = Identifier::parse("fwdports").unwrap();
    let (old, _, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    let sibling = Identifier::parse("fwdports-sibling").unwrap();
    let (other_session, _) = session::create(
        &tmux.server,
        &sibling,
        "generation.Other",
        &fixture.dir,
        &tmux.waiter(&fixture.dir.join("pid-sibling")),
    )
    .unwrap();
    let ctl = scene(&fixture, &tmux.server, &name);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::UnownedSession);
    assert!(tmux.succeeds(&["has-session", "-t", &old.to_string()]));
    lock.force_reset(&[], &driver::listeners::Tools::default())
        .unwrap();
    assert!(!tmux.succeeds(&["has-session", "-t", &old.to_string()]));
    assert!(tmux.succeeds(&["has-session", "-t", &other_session.to_string()]));
    assert!(!published.generation.exists());
    lock.release().unwrap();
}

struct Hooks {
    live: Cell<DriverLiveness>,
    cleanups: RefCell<Vec<(String, bool)>>,
}

impl ExternalDrivers for Hooks {
    fn liveness(&self, _: DriverLeg<'_>, _: PaneId) -> Result<DriverLiveness, DriverError> {
        Ok(self.live.get())
    }

    fn cleanup(&self, leg: DriverLeg<'_>, _: Option<PaneId>) -> Result<(), DriverError> {
        let path = evidence::leg_path(&leg.published.generation, leg.leg);
        let record = evidence::read(&bind(leg.published, &path), &TrustContext::current()).unwrap();
        let alive = System
            .inspect(record.leader.get())
            .unwrap()
            .is_some_and(|proc| !proc.is_inert() && proc.start == Some(record.start));
        self.cleanups
            .borrow_mut()
            .push((leg.leg.to_string(), alive));
        Ok(())
    }
}

const EXTERNAL: &str = "version\t1\nprofile\tdemo\nleg\tweb\texample\nleg\tz\texample\n";

#[test]
fn external_status_can_report_down_or_defer_to_verified_pane() {
    let fixture = Fixture::new("controller-tmux-external-status");
    let published = pending_of(&fixture, EXTERNAL);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-external-status");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Passing);
    let hooks = Hooks {
        live: Cell::new(DriverLiveness::Unsupported),
        cleanups: RefCell::new(Vec::new()),
    };
    let ctl = Controller {
        root: &fixture.root,
        server: &tmux.server,
        session_name: &name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &hooks,
    };
    assert_eq!(ctl.status().unwrap(), Status::Healthy);
    hooks.live.set(DriverLiveness::Down);
    assert_eq!(ctl.status().unwrap(), Status::Down);
}

#[test]
fn external_cleanup_unwinds_in_reverse_order_before_and_after_signals() {
    let fixture = Fixture::new("controller-tmux-external-cleanup");
    let published = pending_of(&fixture, EXTERNAL);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-external-cleanup");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, _, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    create_pane(&fixture, &tmux, &published, &name, Some(session), "z");
    let hooks = Hooks {
        live: Cell::new(DriverLiveness::Live),
        cleanups: RefCell::new(Vec::new()),
    };
    let ctl = Controller {
        root: &fixture.root,
        server: &tmux.server,
        session_name: &name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &hooks,
    };
    let lock = ctl.lock().unwrap();
    lock.stop_generation(PointerKind::Pending, &published)
        .unwrap();
    assert_eq!(
        *hooks.cleanups.borrow(),
        [
            ("z".to_owned(), true),
            ("web".to_owned(), true),
            ("z".to_owned(), false),
            ("web".to_owned(), false),
        ]
    );
    lock.release().unwrap();
}

#[test]
fn ambiguous_later_pane_prevents_all_cleanup_and_signals() {
    let fixture = Fixture::new("controller-tmux-ambiguous");
    let published = pending_of(&fixture, EXTERNAL);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-ambiguous");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, first, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    create_pane(&fixture, &tmux, &published, &name, Some(session), "z");
    let path = evidence::leg_path(&published.generation, &Identifier::parse("z").unwrap());
    fs::write(path, "invalid pane").unwrap();
    let hooks = Hooks {
        live: Cell::new(DriverLiveness::Live),
        cleanups: RefCell::new(Vec::new()),
    };
    let ctl = Controller {
        root: &fixture.root,
        server: &tmux.server,
        session_name: &name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &hooks,
    };
    let lock = ctl.lock().unwrap();
    assert!(
        lock.stop_generation(PointerKind::Pending, &published)
            .is_err()
    );
    assert!(hooks.cleanups.borrow().is_empty());
    assert!(
        session::pane_location(&tmux.server, session, first).is_some_and(|where_| !where_.dead)
    );
    assert!(published.generation.join(MANIFEST_FILE).is_file());
    assert_eq!(
        read_control(&published, &fixture.ctx).unwrap().phase,
        Phase::Stopping
    );
    lock.release().unwrap();
}

#[test]
fn a_prefix_matching_session_is_not_the_configured_session() {
    let fixture = Fixture::new("controller-exact-name");
    let tmux = TestServer::new("controller-exact-name");
    let selected = Identifier::parse("fwdports").unwrap();
    let prefix_match = Identifier::parse("fwdports-other").unwrap();
    session::create(
        &tmux.server,
        &prefix_match,
        "generation.Other",
        &fixture.dir,
        &tmux.waiter(&fixture.dir.join("pid")),
    )
    .unwrap();
    assert_eq!(
        scene(&fixture, &tmux.server, &selected).status().unwrap(),
        Status::Stopped
    );
}

#[test]
fn stale_pending_recovery_does_not_touch_a_different_running_generation() {
    let fixture = Fixture::new("controller-recover-interleaved-generations");
    let active = pending(&fixture);
    pin_fixture(&active);
    activate_for(&active, &fixture, Probe::Unknown);
    let stale = pending_of(&fixture, crate::runtime::test_fixture::OTHER_PROFILE);
    pin_fixture(&stale);
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let ctl = scene(&fixture, &server, &name);
    let held = ctl.lock().unwrap();
    assert_eq!(held.recover().unwrap(), Recovery::PendingRolledBack);
    assert_eq!(
        pointer::read(&fixture.root, PointerKind::Active, &fixture.ctx).unwrap(),
        active
    );
    assert!(!stale.generation.exists());
    assert_eq!(
        read_control(&active, &fixture.ctx).unwrap().phase,
        Phase::Running
    );
    held.release().unwrap();
}

#[test]
fn recovery_after_the_pane_already_exited_removes_the_committed_generation() {
    let fixture = Fixture::new("controller-recover-after-termination");
    let published = pending(&fixture);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-recover-after-termination");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, pane, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Unknown);
    control_for(
        &published,
        &fixture,
        Phase::Stopping,
        Desired::Stopped,
        Probe::Unknown,
    );
    fs::write(&tmux.release, "").unwrap();
    let expires = std::time::Instant::now() + Duration::from_secs(5);
    while session::pane_location(&tmux.server, session, pane).is_some_and(|loc| !loc.dead) {
        assert!(std::time::Instant::now() < expires, "pane did not exit");
        thread::sleep(Duration::from_millis(10));
    }
    let ctl = scene(&fixture, &tmux.server, &name);
    let lock = ctl.lock().unwrap();
    assert_eq!(lock.recover().unwrap(), Recovery::Stopped);
    assert!(!published.generation.exists());
    lock.release().unwrap();
}

/// Stop a generation left by a reboot: its tmux server is gone, and `body` is
/// an unrelated process that now has the recorded leader's PID.
fn stop_after_pid_reuse(name: &str, driver: &str, body: &mut Command) -> bool {
    let fixture = Fixture::new(name);
    let published = pending_of(
        &fixture,
        &format!("version\t1\nprofile\tdemo\nleg\tweb\t{driver}\n"),
    );
    pin_fixture(&published);
    let tmux = TestServer::new(name);
    let session = Identifier::parse("fwdports").unwrap();
    let (_, _, leader) = create_pane(&fixture, &tmux, &published, &session, None, "web");
    fs::write(&tmux.release, "").unwrap();
    tmux.ctl(&["kill-server"]);
    wait_for_exit(leader);

    let path = evidence::leg_path(&published.generation, &Identifier::parse("web").unwrap());
    let recorded = fs::read_to_string(&path).unwrap();
    let leader_start = recorded
        .lines()
        .find_map(|line| line.strip_prefix("leader-start\t"))
        .unwrap()
        .to_owned();
    // A reused PID is only distinguishable from the leader by its start
    // identity, which Linux reports in clock ticks: a replacement spawned
    // in the leader's tick is indistinguishable, and stop rightly fails
    // closed on it. Establish the distinct start this scenario is about.
    let mut other = loop {
        let mut candidate = body.stdout(Stdio::null()).spawn().unwrap();
        if process::start_identity(candidate.id())
            .is_none_or(|start| start.as_str() != leader_start)
        {
            break candidate;
        }
        candidate.kill().unwrap();
        candidate.wait().unwrap();
        thread::sleep(Duration::from_millis(10));
    };
    let evidence: String = recorded
        .lines()
        .map(|line| match line.split_once('\t').unwrap() {
            (key @ ("leader-pid" | "sid" | "pgid"), _) => format!("{key}\t{}\n", other.id()),
            _ => format!("{line}\n"),
        })
        .collect();
    crate::runtime::test_fixture::plant(&path, evidence);

    let ctl = scene(&fixture, &tmux.server, &session);
    let held = ctl.lock().unwrap();
    let stopped = held.stop_generation(PointerKind::Pending, &published);
    held.release().unwrap();
    let survived = other.try_wait().unwrap().is_none();
    other.kill().unwrap();
    other.wait().unwrap();
    assert!(survived, "the stop reached an unrelated process");
    if let Err(err) = &stopped {
        eprintln!("{err}");
    }
    assert_eq!(published.generation.exists(), stopped.is_err());
    stopped.is_ok()
}

fn wait_for_exit(pid: u32) {
    let expires = Instant::now() + Duration::from_secs(5);
    // A zombie that nobody reaps, as in a small container, has exited too.
    while System.inspect(pid).unwrap().is_some_and(|p| !p.is_inert()) {
        assert!(Instant::now() < expires, "{pid} did not exit");
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn another_process_with_the_leaders_pid_does_not_block_a_stop() {
    assert!(stop_after_pid_reuse(
        "controller-pid-reused",
        "ettun",
        Command::new("sleep").arg("60"),
    ));
}

#[test]
fn another_group_with_the_leaders_pid_does_not_block_a_stop() {
    for driver in ["ettun", "ssh"] {
        assert!(stop_after_pid_reuse(
            &format!("controller-group-reused-{driver}"),
            driver,
            Command::new("sleep").arg("60").process_group(0),
        ));
    }
}

struct InvalidatingHook {
    called: Cell<u32>,
}

impl ExternalDrivers for InvalidatingHook {
    fn liveness(&self, _: DriverLeg<'_>, _: PaneId) -> Result<DriverLiveness, DriverError> {
        Ok(DriverLiveness::Live)
    }

    fn cleanup(&self, leg: DriverLeg<'_>, _: Option<PaneId>) -> Result<(), DriverError> {
        self.called.set(self.called.get() + 1);
        fs::remove_file(evidence::leg_path(&leg.published.generation, leg.leg))?;
        Ok(())
    }
}

#[test]
fn evidence_removed_by_live_cleanup_revokes_signalling() {
    let fixture = Fixture::new("controller-cleanup-invalidates");
    let profile = "version\t1\nprofile\tdemo\nleg\tweb\texample\n";
    let published = pending_of(&fixture, profile);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-cleanup-invalidates");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, pane, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    let hook = InvalidatingHook {
        called: Cell::new(0),
    };
    let ctl = Controller {
        root: &fixture.root,
        server: &tmux.server,
        session_name: &name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &hook,
    };
    let held = ctl.lock().unwrap();
    assert!(
        held.stop_generation(PointerKind::Pending, &published)
            .is_err()
    );
    assert_eq!(hook.called.get(), 1);
    assert!(session::pane_location(&tmux.server, session, pane).is_some_and(|loc| !loc.dead));
    assert_eq!(
        read_control(&published, &fixture.ctx).unwrap().phase,
        Phase::Stopping
    );
    held.release().unwrap();
}

#[test]
fn unchanged_probe_does_not_replace_the_control_inode() {
    let fixture = Fixture::new("controller-unchanged-probe");
    let published = pending(&fixture);
    pin_fixture(&published);
    activate_for(&published, &fixture, Probe::Undeclared);
    let path = published.generation.join(control::CONTROL_FILE);
    let who = Ready {
        pid: std::process::id(),
        start: process::start_identity(std::process::id()).unwrap(),
    };
    let before = crate::trust::FileIdentity::lstat(&path).unwrap();
    startup::publish_probe(
        &fixture.root,
        &published,
        &fixture.ctx,
        &who,
        Probe::Undeclared,
    )
    .unwrap();
    assert_eq!(crate::trust::FileIdentity::lstat(&path).unwrap(), before);
}

#[test]
fn forced_state_reset_unlinks_a_generations_symlink_without_traversing_it() {
    let fixture = Fixture::new("controller-force-symlink");
    let unrelated = fixture.dir.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    let sentinel = unrelated.join("sentinel");
    fs::write(&sentinel, "retained").unwrap();
    let generations = fixture.root.join(generation::GENERATIONS_DIR);
    std::os::unix::fs::symlink(&unrelated, &generations).unwrap();
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let ctl = scene(&fixture, &server, &name);
    let held = ctl.lock().unwrap();
    held.force_reset(&[], &driver::listeners::Tools::default())
        .unwrap();
    assert!(fs::symlink_metadata(generations).is_err());
    assert_eq!(fs::read_to_string(sentinel).unwrap(), "retained");
    held.release().unwrap();
}

#[test]
fn the_foreground_start_accepts_only_readiness_from_its_observed_pane() {
    let fixture = Fixture::new("controller-tmux-ready");
    let published = pending(&fixture);
    pin_fixture(&published);
    let tmux = TestServer::new("controller-tmux-ready");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, pane, pid) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    let path = evidence::controller_path(&published.generation);
    pane::record(
        &tmux.server,
        &System,
        session,
        pane,
        &bind(&published, &path),
        &fixture.ctx,
    )
    .unwrap();
    let ready = published.generation.join("controller.ready");
    let nonce = generation::nonce(&published.generation).unwrap();
    let start = process::start_identity(pid).unwrap();
    let write = |pid| {
        crate::fileio::publish_private(&ready, format!(
        "version\t1\ngeneration\t{nonce}\nmanifest-digest\t{}\ncontroller-pid\t{pid}\ncontroller-start\t{start}\n",
        published.digest.to_hex()
    ).as_bytes()).unwrap()
    };
    write(pid + 1);
    assert!(matches!(
        wait_ready(&tmux.server, &published, &fixture.ctx),
        Err(Error::Readiness)
    ));
    write(pid);
    assert_eq!(
        wait_ready(&tmux.server, &published, &fixture.ctx).unwrap(),
        Ready { pid, start }
    );
}

/// A pending generation whose `legs` are ettun panes running `body`, a shell
/// script which gets the leg's index and the scratch directory as `$1` and `$2`
/// once it has written its PID.
fn ettun_generation(
    fixture: &Fixture,
    tmux: &TestServer,
    name: &Identifier,
    legs: &[&str],
    body: &str,
) -> Published {
    let mut profile = "version\t1\nprofile\tdemo\n".to_owned();
    for leg in legs {
        profile += &format!("leg\t{leg}\tettun\n");
    }
    let published = pending_of(fixture, &profile);
    pin_fixture(&published);
    let nonce = generation::nonce(&published.generation).unwrap();
    let legs_dir = published.generation.join(evidence::LEGS_DIR);
    crate::runtime::test_fixture::private_dir(&legs_dir);
    let mut session_id = None;
    for (index, leg) in legs.iter().enumerate() {
        let leg = Identifier::parse(leg).unwrap();
        let marker = fixture.dir.join(format!("pid-{leg}"));
        let index = index.to_string();
        let command = tmux.script(
            &format!("pid=$1; shift; {body}"),
            &[&marker, Path::new(&index), &fixture.dir],
        );
        let (session, pane) = if let Some(session) = session_id {
            (
                session,
                session::split(&tmux.server, session, nonce, &fixture.dir, &command).unwrap(),
            )
        } else {
            session::create(&tmux.server, name, nonce, &fixture.dir, &command).unwrap()
        };
        session_id = Some(session);
        tmux.wait_pid(&marker);
        crate::runtime::test_fixture::private_dir(&legs_dir.join(leg.as_str()));
        let path = evidence::leg_path(&published.generation, &leg);
        pane::record(
            &tmux.server,
            &System,
            session,
            pane,
            &bind(&published, &path),
            &fixture.ctx,
        )
        .unwrap();
    }
    published
}

#[test]
fn ettun_legs_receive_graceful_interrupts_before_the_controller_waits() {
    let fixture = Fixture::new("controller-ettun-overlapping-grace");
    let tmux = TestServer::new("controller-ettun-overlapping-grace");
    let name = Identifier::parse("fwdports").unwrap();
    // Neither fixture can finish its first interrupt until the other
    // receives one. Serial interrupt-and-wait would run into its
    // escalation bound before reaching the second pane.
    let published = ettun_generation(
        &fixture,
        &tmux,
        &name,
        &["web", "z"],
        "trap 'echo interrupted > \"$2/interrupted-$1\"; while [ ! -e \"$2/interrupted-$((1 - $1))\" ]; do sleep 0.01; done; exit 0' INT; printf '%s\\n' \"$$\" > \"$pid\"; while :; do sleep 0.01; done",
    );
    let ctl = Controller {
        bound: Bound::parse("40", "0.025").unwrap(),
        ..scene(&fixture, &tmux.server, &name)
    };
    let held = ctl.lock().unwrap();
    held.stop_generation(PointerKind::Pending, &published)
        .unwrap();
    for index in 0..2 {
        assert_eq!(
            fs::read_to_string(fixture.dir.join(format!("interrupted-{index}"))).unwrap(),
            "interrupted\n"
        );
    }
    assert!(!published.generation.exists());
    held.release().unwrap();
}

/// The real process table, counting its scans by how many Ctrl-Cs had been
/// sent, one line each in `sent`.
struct ScansByInterrupt<'a> {
    sent: &'a Path,
    scans: RefCell<Vec<u32>>,
}

impl ProcessTable for ScansByInterrupt<'_> {
    fn scan(&self) -> Result<Vec<process::Process>, process::ScanError> {
        let sent = fs::read_to_string(self.sent).unwrap().lines().count();
        let mut scans = self.scans.borrow_mut();
        let seen = scans.len();
        scans.resize(seen.max(sent + 1), 0);
        scans[sent] += 1;
        System.scan()
    }

    fn inspect(&self, pid: u32) -> Result<Option<process::Process>, process::ScanError> {
        System.inspect(pid)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

#[test]
fn ettun_legs_that_cannot_drain_share_their_waits() {
    let fixture = Fixture::new("controller-ettun-shared-wait");
    let tmux = TestServer::new("controller-ettun-shared-wait");
    let name = Identifier::parse("fwdports").unwrap();
    // As without a network, only the second interrupt ends a leg. It does so
    // once every other leg has received its own, which never happens if each
    // forced exit is awaited before the next leg is forced.
    let published = ettun_generation(
        &fixture,
        &tmux,
        &name,
        &["a", "b", "c", "d"],
        "n=0; trap 'n=$((n + 1)); if [ $n -eq 2 ]; then : > \"$2/forced-$1\"; for i in 0 1 2 3; do while [ ! -e \"$2/forced-$i\" ]; do sleep 0.01; done; done; exit 0; fi' INT; printf '%s\\n' \"$$\" > \"$pid\"; while :; do sleep 0.01; done",
    );
    let sent = fixture.dir.join("sent");
    fs::write(&sent, "").unwrap();
    let (server, _) = tmux.counted_with(&format!(
        "case \" $* \" in *' send-keys '*) echo >>'{}';; esac\n",
        sent.display()
    ));
    let ctl = Controller {
        bound: Bound::parse("40", "0.025").unwrap(),
        ..scene(&fixture, &server, &name)
    };
    let held = ctl.lock().unwrap();
    let table = ScansByInterrupt {
        sent: &sent,
        scans: RefCell::default(),
    };
    held.stop_with(PointerKind::Pending, &published, &table, &System)
        .unwrap();
    held.release().unwrap();
    assert!(!published.generation.exists());
    // Count looks, not time, which a busy host stretches. After the first
    // round of four, only the first leg is waited for. The others get one look
    // and one ownership check each before their second interrupt.
    let scans = table.scans.into_inner();
    assert_eq!(scans.len(), 9, "{scans:?}");
    assert!(scans[5..8].iter().all(|n| *n <= 4), "{scans:?}");
}

#[test]
fn forced_ettun_exits_that_compete_get_more_time_together() {
    let fixture = Fixture::new("controller-ettun-slow-force");
    let tmux = TestServer::new("controller-ettun-slow-force");
    let name = Identifier::parse("fwdports").unwrap();
    // Each forced exit takes longer than one leg's bound, as when all of them
    // share a busy processor.
    let published = ettun_generation(
        &fixture,
        &tmux,
        &name,
        &["a", "b", "c", "d"],
        "n=0; trap 'n=$((n + 1)); if [ $n -eq 2 ]; then sleep 2.6; exit 0; fi' INT; printf '%s\\n' \"$$\" > \"$pid\"; while :; do sleep 0.01; done",
    );
    let ctl = Controller {
        bound: Bound::parse("40", "0.025").unwrap(),
        ..scene(&fixture, &tmux.server, &name)
    };
    let held = ctl.lock().unwrap();
    held.stop_generation(PointerKind::Pending, &published)
        .unwrap();
    held.release().unwrap();
    assert!(!published.generation.exists());
}

#[test]
fn a_quiet_tunnel_overrules_a_passing_check() {
    let (yes, soon, no) = (Traffic::Answered, Traffic::Waiting(9), Traffic::Silent(99));
    for (checks, traffic, expected) in [
        // Without a leg that can tell, the checks decide alone.
        (Probe::Passing, vec![], Probe::Passing),
        (Probe::Failing, vec![], Probe::Failing),
        (Probe::Undeclared, vec![], Probe::Undeclared),
        (Probe::Passing, vec![yes, yes], Probe::Passing),
        (Probe::Undeclared, vec![yes], Probe::Passing),
        (Probe::Failing, vec![yes], Probe::Failing),
        (Probe::Passing, vec![yes, soon], Probe::Unknown),
        (Probe::Passing, vec![Traffic::Unheard], Probe::Unknown),
        (Probe::Passing, vec![Traffic::Unsupported], Probe::Unknown),
        (Probe::Failing, vec![soon], Probe::Failing),
        (Probe::Passing, vec![soon, no], Probe::Failing),
        (Probe::Undeclared, vec![no], Probe::Failing),
    ] {
        assert_eq!(
            with_traffic(checks, &traffic),
            expected,
            "{checks:?} {traffic:?}"
        );
    }
}
