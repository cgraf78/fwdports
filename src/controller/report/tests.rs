use super::*;
use crate::controller::tests::{activate_for, create_pane, pending_of, pin_fixture, scene};
use crate::runtime::test_fixture::Fixture;
use crate::tmux::test_server::TestServer;
use std::net::TcpListener;
use std::time::{Duration, Instant};

#[test]
fn stopped_status_and_inspection_use_separate_stable_formats() {
    let fixture = Fixture::new("report-stopped");
    let server = Server::new("/nonexistent/tmux", fixture.dir.join("sock"));
    let name = Identifier::parse("fwdports").unwrap();
    let controller = scene(&fixture, &server, &name);
    let mut output = Vec::new();
    assert_eq!(status(&controller, &mut output).unwrap(), Status::Stopped);
    assert_eq!(output, b"stopped\n");
    output.clear();
    assert_eq!(inspect(&controller, &mut output).unwrap(), Status::Stopped);
    assert_eq!(
        output,
        b"fwdports inspect\n  overall: stopped\n  active generation: none\n"
    );
}

#[test]
fn status_includes_current_probe_results_even_when_overall_is_published() {
    let fixture = Fixture::new("report-leg-health");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = format!(
        "version\t1\nprofile\tdemo\nleg\tweb\tssh\ncheck\tweb\ttcp\t127.0.0.1\t{port}\tendpoint\nleg\tmissing\tssh\n"
    );
    let published = pending_of(&fixture, &profile);
    pin_fixture(&published);
    let tmux = TestServer::new("report-leg-health");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Failing);
    let mut output = Vec::new();
    assert_eq!(
        status(&scene(&fixture, &tmux.server, &name), &mut output).unwrap(),
        Status::Degraded
    );
    assert_eq!(
        output,
        b"degraded\n  web [ssh]: healthy\n  missing [ssh]: down (no pane)\n"
    );
}

#[test]
fn overall_status_follows_the_checks_it_just_ran() {
    let fixture = Fixture::new("report-fresh");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let profile = format!(
        "version\t1\nprofile\tdemo\nleg\tweb\tssh\ncheck\tweb\ttcp\t127.0.0.1\t{port}\tendpoint\n"
    );
    let published = pending_of(&fixture, &profile);
    pin_fixture(&published);
    let tmux = TestServer::new("report-fresh");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Failing);
    let report = |expected: Status, text: &str| {
        let mut output = Vec::new();
        assert_eq!(
            status(&scene(&fixture, &tmux.server, &name), &mut output).unwrap(),
            expected
        );
        assert_eq!(String::from_utf8(output).unwrap(), text);
    };
    // The controller has not noticed the recovery yet.
    report(Status::Healthy, "healthy\n  web [ssh]: healthy\n");
    // Reading status changes nothing that the controller owns.
    let recorded = || read_control(&published, &fixture.ctx).unwrap().probe;
    assert_eq!(recorded(), Probe::Failing);

    let recovered = Degradation::Passing(Waiting::default());
    assert_eq!(Waiting::default().state(), Status::Healthy);
    assert_eq!(degradation(&published).unwrap(), recovered);

    // Nor has it noticed this outage.
    drop(listener);
    // A child that another test is spawning can hold the listener until exec.
    let deadline = Instant::now() + Duration::from_secs(10);
    while degradation(&published).unwrap() == recovered {
        assert!(Instant::now() < deadline, "the closed port still accepts");
        std::thread::sleep(Duration::from_millis(10));
    }
    activate_for(&published, &fixture, Probe::Passing);
    report(
        Status::Degraded,
        "degraded\n  web [ssh]: degraded (failing: endpoint)\n",
    );
    // During the startup grace a failure is not conclusive.
    activate_for(&published, &fixture, Probe::Unknown);
    report(
        Status::LiveUnverified,
        "live/unverified\n  web [ssh]: degraded (failing: endpoint)\n",
    );
}

fn live_builtin_pair(fixture: &Fixture, tmux: &TestServer, name: &Identifier) -> SessionId {
    let published = pending_of(
        fixture,
        "version\t1\nprofile\tdemo\nleg\tweb\tssh\nleg\tmail\tssh\n",
    );
    pin_fixture(&published);
    let (session, _, _) = create_pane(fixture, tmux, &published, name, None, "web");
    create_pane(fixture, tmux, &published, name, Some(session), "mail");
    activate_for(&published, fixture, Probe::Unknown);
    session
}

#[test]
fn builtin_status_checks_live_panes_in_one_client_launch() {
    let fixture = Fixture::new("report-batched-live");
    let tmux = TestServer::new("report-batched-live");
    let name = Identifier::parse("fwdports").unwrap();
    live_builtin_pair(&fixture, &tmux, &name);
    let (server, log) = tmux.counted();
    let controller = scene(&fixture, &server, &name);
    assert_eq!(controller.status().unwrap(), Status::LiveUnverified);
    assert_eq!(fs::read_to_string(&log).unwrap().lines().count(), 1);
    fs::write(&log, b"").unwrap();

    let mut output = Vec::new();
    assert_eq!(
        status(&controller, &mut output).unwrap(),
        Status::LiveUnverified
    );
    assert_eq!(
        output,
        b"live/unverified\n  web [ssh]: live/unverified\n  mail [ssh]: live/unverified\n"
    );
    assert_eq!(fs::read_to_string(log).unwrap().lines().count(), 1);
}

#[test]
fn a_restarting_leg_does_not_hide_a_dead_controller() {
    assert_eq!(restarting(Status::Healthy), Status::Degraded);
    assert_eq!(restarting(Status::ControllerDown), Status::ControllerDown);
}

#[test]
fn a_restarting_leg_is_live_but_makes_the_whole_degraded() {
    let fixture = Fixture::new("report-restarting");
    let tmux = TestServer::new("report-restarting");
    let name = Identifier::parse("fwdports").unwrap();
    live_builtin_pair(&fixture, &tmux, &name);
    let controller = scene(&fixture, &tmux.server, &name);
    let active = pointer::read(controller.root, PointerKind::Active, controller.trust).unwrap();
    let leg = Identifier::parse("web").unwrap();
    let runtime = evidence::leg_path(&active.generation, &leg);
    restart::publish(runtime.parent().unwrap(), 3);

    let mut output = Vec::new();
    assert_eq!(status(&controller, &mut output).unwrap(), Status::Degraded);
    assert_eq!(
        String::from_utf8(output).unwrap(),
        "degraded\n  web [ssh]: restarting (restart 3)\n  mail [ssh]: live/unverified\n"
    );
    assert_eq!(
        degradation(&active).unwrap(),
        Degradation::Passing(Waiting {
            restarting: vec![leg],
            ..Waiting::default()
        })
    );
}

#[test]
fn only_a_restarting_legs_own_failure_is_explained_by_its_restart() {
    let fixture = Fixture::new("report-degradation");
    // A client's own port: nothing listens there, and nobody else gets it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let port = client.local_addr().unwrap().port();
    let check = |leg| format!("check\t{leg}\ttcp\t127.0.0.1\t{port}\tendpoint\n");
    let legs = "version\t1\nprofile\tdemo\nleg\tweb\tettun\nleg\tmail\tettun\n";
    let published = pending_of(&fixture, &format!("{legs}{}", check("web")));
    let restarting = |published: &Published, leg: &str| {
        let leg = Identifier::parse(leg).unwrap();
        let path = evidence::leg_path(&published.generation, &leg);
        let runtime = path.parent().unwrap();
        fs::create_dir_all(runtime).unwrap();
        restart::publish(runtime, 1);
        leg
    };
    assert_eq!(degradation(&published).unwrap(), Degradation::Failing);
    // The other leg's restart does not explain the failed check.
    let mail = restarting(&published, "mail");
    assert_eq!(degradation(&published).unwrap(), Degradation::Failing);
    let web = restarting(&published, "web");
    assert_eq!(
        degradation(&published).unwrap(),
        Degradation::Passing(Waiting {
            restarting: vec![web, mail],
            ..Waiting::default()
        })
    );
}

/// Record what the far side of an ettun leg did, as its ettun would.
fn hear(published: &Published, leg: &str, record: Option<&str>) {
    let path = evidence::leg_path(&published.generation, &Identifier::parse(leg).unwrap());
    let runtime = path.parent().unwrap();
    fs::create_dir_all(runtime).unwrap();
    fs::write(runtime.join("ettun-capabilities"), "session-traffic-v1\n").unwrap();
    let path = runtime.join(crate::driver::ettun::traffic::RECORD);
    match record {
        Some(record) => fs::write(path, record).unwrap(),
        None => drop(fs::remove_file(path)),
    }
}

const ANSWERED: &str = "answered       0\n";

#[test]
fn an_ettun_leg_is_healthy_only_while_its_far_side_answers() {
    let fixture = Fixture::new("report-traffic");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let published = pending_of(
        &fixture,
        &format!(
            "version\t1\nprofile\tdemo\nleg\tweb\tettun\n\
             check\tweb\ttcp\t127.0.0.1\t{port}\tendpoint\nleg\tback\tettun\n"
        ),
    );
    pin_fixture(&published);
    let tmux = TestServer::new("report-traffic");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, ..) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    create_pane(&fixture, &tmux, &published, &name, Some(session), "back");
    let controller = scene(&fixture, &tmux.server, &name);
    // The local check of `web` passes all the time. `back` has none.
    for (web, back, expected, text) in [
        (
            Some(ANSWERED),
            Some(ANSWERED),
            Status::Healthy,
            "healthy\n  web [ettun]: healthy\n  back [ettun]: healthy\n",
        ),
        (
            Some("waiting       12\n"),
            Some(ANSWERED),
            Status::LiveUnverified,
            "live/unverified\n  web [ettun]: live/unverified (no answer for 12s)\n  \
             back [ettun]: healthy\n",
        ),
        (
            Some(ANSWERED),
            Some("waiting      130\n"),
            Status::Degraded,
            "degraded\n  web [ettun]: healthy\n  \
             back [ettun]: degraded (no answer for 2m)\n",
        ),
        (
            None,
            Some(ANSWERED),
            Status::LiveUnverified,
            "live/unverified\n  web [ettun]: live/unverified (no recent answer)\n  \
             back [ettun]: healthy\n",
        ),
    ] {
        // Whatever the controller saw last.
        for probe in [
            Probe::Passing,
            Probe::Failing,
            Probe::Unknown,
            Probe::Undeclared,
        ] {
            activate_for(&published, &fixture, probe);
            hear(&published, "web", web);
            hear(&published, "back", back);
            let mut output = Vec::new();
            assert_eq!(status(&controller, &mut output).unwrap(), expected);
            assert_eq!(String::from_utf8(output).unwrap(), text, "{probe:?}");
        }
    }
}

#[test]
fn a_closed_port_shows_although_another_leg_is_unverified() {
    let fixture = Fixture::new("report-mixed");
    // A client's own port: nothing listens there, and nobody else gets it.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let closed = client.local_addr().unwrap().port();
    let published = pending_of(
        &fixture,
        &format!(
            "version\t1\nprofile\tdemo\nleg\tweb\tettun\nleg\tdb\tssh\n\
             check\tdb\ttcp\t127.0.0.1\t{closed}\tendpoint\n"
        ),
    );
    pin_fixture(&published);
    let tmux = TestServer::new("report-mixed");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, ..) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    create_pane(&fixture, &tmux, &published, &name, Some(session), "db");
    let controller = scene(&fixture, &tmux.server, &name);
    hear(&published, "web", Some("waiting       12\n"));
    activate_for(&published, &fixture, Probe::Unknown);
    let first_line = || {
        let mut output = Vec::new();
        status(&controller, &mut output).unwrap();
        let text = String::from_utf8(output).unwrap();
        text.lines().next().unwrap().to_owned()
    };
    // The controller stores `unknown` both in the startup grace and later.
    assert_eq!(first_line(), "live/unverified");
    let pointer = fs::File::open(fixture.root.join("active")).unwrap();
    let old = std::time::SystemTime::now() - Duration::from_secs(60);
    pointer.set_modified(old).unwrap();
    assert_eq!(first_line(), "degraded");
}

#[test]
fn a_silent_leg_is_no_reason_to_rebuild_but_a_closed_port_is() {
    let fixture = Fixture::new("report-silent");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let published = pending_of(
        &fixture,
        &format!(
            "version\t1\nprofile\tdemo\nleg\tweb\tettun\n\
             check\tweb\ttcp\t127.0.0.1\t{port}\tendpoint\n"
        ),
    );
    hear(&published, "web", Some("waiting      130\n"));
    let silent = Waiting {
        silent: vec![(Identifier::parse("web").unwrap(), 130)],
        ..Waiting::default()
    };
    assert_eq!(silent.state(), Status::Degraded);
    assert_eq!(waiting(&published).unwrap(), silent);
    assert_eq!(
        degradation(&published).unwrap(),
        Degradation::Passing(silent)
    );
    hear(&published, "web", None);
    let unheard = waiting(&published).unwrap();
    assert_eq!(unheard.state(), Status::LiveUnverified);

    // A client's own port: nothing listens there, and nobody else gets it.
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let closed = client.local_addr().unwrap().port();
    let published = pending_of(
        &fixture,
        &format!(
            "version\t1\nprofile\tdemo\nleg\tweb\tettun\n\
             check\tweb\ttcp\t127.0.0.1\t{closed}\tendpoint\n"
        ),
    );
    hear(&published, "web", Some("waiting      130\n"));
    assert_eq!(degradation(&published).unwrap(), Degradation::Failing);
}

#[test]
fn incomplete_session_reply_rechecks_the_panes_individually() {
    let fixture = Fixture::new("report-batched-incomplete");
    let tmux = TestServer::new("report-batched-incomplete");
    let name = Identifier::parse("fwdports").unwrap();
    live_builtin_pair(&fixture, &tmux, &name);
    let (server, log) = tmux.counted_with(
        "case \" $* \" in *' ; has-session '*) printf 'incomplete\\n'; exit 0;; esac\n",
    );
    assert_eq!(
        scene(&fixture, &server, &name).status().unwrap(),
        Status::LiveUnverified
    );
    assert_eq!(fs::read_to_string(log).unwrap().lines().count(), 3);
}

#[test]
fn builtin_batch_does_not_accept_a_changed_nonce() {
    let fixture = Fixture::new("report-batched-nonce");
    let tmux = TestServer::new("report-batched-nonce");
    let name = Identifier::parse("fwdports").unwrap();
    let session = live_builtin_pair(&fixture, &tmux, &name);
    tmux.ctl(&[
        "set-environment",
        "-t",
        &session.to_string(),
        "FWDPORTS_GENERATION",
        "another",
    ]);
    let (server, log) = tmux.counted();
    assert!(matches!(
        scene(&fixture, &server, &name).status(),
        Err(Error::Pane(pane::VerifyError::NonceChanged))
    ));
    assert_eq!(fs::read_to_string(log).unwrap().lines().count(), 2);
}

#[test]
fn status_rejects_a_nonce_changed_between_pane_reads() {
    let fixture = Fixture::new("report-batched-display-hook");
    let tmux = TestServer::new("report-batched-display-hook");
    let name = Identifier::parse("fwdports").unwrap();
    let session = live_builtin_pair(&fixture, &tmux, &name);
    tmux.ctl(&[
        "set-hook",
        "-t",
        &session.to_string(),
        "after-display-message",
        "set-environment -t fwdports FWDPORTS_GENERATION changed",
    ]);
    assert!(matches!(
        scene(&fixture, &tmux.server, &name).status(),
        Err(Error::Pane(pane::VerifyError::NonceChanged))
    ));
}

#[test]
fn status_does_not_trigger_a_list_panes_hook() {
    let fixture = Fixture::new("report-batched-no-list-hook");
    let tmux = TestServer::new("report-batched-no-list-hook");
    let name = Identifier::parse("fwdports").unwrap();
    let session = live_builtin_pair(&fixture, &tmux, &name);
    tmux.ctl(&[
        "set-hook",
        "-t",
        &session.to_string(),
        "after-list-panes",
        "set-environment -t fwdports FWDPORTS_GENERATION changed",
    ]);
    assert_eq!(
        scene(&fixture, &tmux.server, &name).status().unwrap(),
        Status::LiveUnverified
    );
    assert!(
        !tmux
            .ctl(&[
                "show-environment",
                "-t",
                &session.to_string(),
                "FWDPORTS_GENERATION"
            ])
            .ends_with("=changed")
    );
}

#[test]
fn status_preserves_exact_pane_lookup_for_a_linked_window() {
    let fixture = Fixture::new("report-batched-linked-window");
    let tmux = TestServer::new("report-batched-linked-window");
    let name = Identifier::parse("fwdports").unwrap();
    let session = live_builtin_pair(&fixture, &tmux, &name);
    tmux.ctl(&["new-session", "-d", "-s", "other"]);
    tmux.ctl(&["link-window", "-s", &session.to_string(), "-t", "other:"]);
    // The exact pane lookup chooses its own session context, which need
    // not be the session that returned this linked window in a listing.
    let (individual, log) =
        tmux.counted_with("case \" $* \" in *' ; has-session '*) exit 1;; esac\n");
    let original = scene(&fixture, &individual, &name)
        .status()
        .map_err(|error| error.to_string());
    fs::write(&log, b"").unwrap();
    let (server, log) = tmux.counted();
    let batched = scene(&fixture, &server, &name)
        .status()
        .map_err(|error| error.to_string());
    assert_eq!(batched, original);
    if original.is_err() {
        assert!(fs::read_to_string(log).unwrap().lines().count() > 1);
    }
}

#[test]
fn inspect_keeps_pane_identity_distinct_from_transport_and_check() {
    let fixture = Fixture::new("report-inspection");
    let profile = "version\t1\nprofile\tdemo\nleg\tweb\tssh\nset\tweb\tremote-forward\t127.0.0.1:2000:127.0.0.1:80\n";
    let published = pending_of(&fixture, profile);
    pin_fixture(&published);
    let tmux = TestServer::new("report-inspection");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, pane, pid) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    let controller_path = evidence::controller_path(&published.generation);
    let marker = fixture.dir.join("controller-pid");
    let nonce = generation::nonce(&published.generation).unwrap();
    let controller_pane = session::create_control_window(
        &tmux.server,
        session,
        nonce,
        &fixture.dir,
        &tmux.waiter(&marker),
    )
    .unwrap();
    let controller_pid = tmux.wait_pid(&marker);
    pane::record(
        &tmux.server,
        &System,
        session,
        controller_pane,
        &bind(&published, &controller_path),
        &fixture.ctx,
    )
    .unwrap();
    activate_for(&published, &fixture, Probe::Undeclared);
    let mut output = Vec::new();
    inspect(&scene(&fixture, &tmux.server, &name), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("fwdports inspect\n  overall: live/unverified\n  profile: demo\n"));
    assert!(text.contains(&format!("  generation: {nonce}\n")));
    assert!(text.contains("local TCP connect, plus a first answer for et legs; not end-to-end"));
    assert!(text.contains(&format!(
        "(control); pane {controller_pane}; pid {controller_pid}\n"
    )));
    assert!(text.contains(&format!("(forwards); pane {pane}; pid {pid}\n")));
    assert!(text.contains("      transport: not separately observed (supervisor live)\n"));
    assert!(text.contains("      standard forward: remote 127.0.0.1:2000:127.0.0.1:80\n"));
    assert!(text.contains("      check: none configured\n"));

    restart::publish(&published.generation.join("legs/web"), 1);
    let mut output = Vec::new();
    inspect(&scene(&fixture, &tmux.server, &name), &mut output).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("      transport: restarting (supervisor live)\n"));
}

#[test]
fn attach_focuses_manifest_declaration_order_not_pane_creation_order() {
    let fixture = Fixture::new("report-attach-order");
    let profile = "version\t1\nprofile\tdemo\nleg\tz\tssh\nleg\ta\tssh\n";
    let published = pending_of(&fixture, profile);
    pin_fixture(&published);
    let tmux = TestServer::new("report-attach-order");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, a, _) = create_pane(&fixture, &tmux, &published, &name, None, "a");
    let (_, z, _) = create_pane(&fixture, &tmux, &published, &name, Some(session), "z");
    tmux.ctl(&["select-pane", "-t", &a.to_string()]);
    assert_eq!(
        tmux.ctl(&[
            "display-message",
            "-p",
            "-t",
            &session.to_string(),
            "#{pane_id}"
        ]),
        a.to_string()
    );
    activate_for(&published, &fixture, Probe::Unknown);
    assert_eq!(
        focus(&scene(&fixture, &tmux.server, &name)).unwrap(),
        session
    );
    assert_eq!(
        tmux.ctl(&[
            "display-message",
            "-p",
            "-t",
            &session.to_string(),
            "#{pane_id}"
        ]),
        z.to_string()
    );
}

#[test]
fn attach_does_not_focus_a_matching_legacy_session() {
    let fixture = Fixture::new("report-attach-legacy");
    let published = pending_of(&fixture, crate::runtime::test_fixture::PROFILE);
    let tmux = TestServer::new("report-attach-legacy");
    let name = Identifier::parse("fwdports").unwrap();
    let (session, _, _) = create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Unknown);
    let error = focus(&scene(&fixture, &tmux.server, &name)).unwrap_err();
    assert_eq!(error.exit_code(), 1);
    assert!(tmux.succeeds(&["has-session", "-t", &session.to_string()]));
}

struct ReplacingDriver<'a> {
    fixture: &'a Fixture,
    replacement: &'a Published,
}

impl ExternalDrivers for ReplacingDriver<'_> {
    fn liveness(&self, _: DriverLeg<'_>, _: PaneId) -> Result<DriverLiveness, DriverError> {
        // Model a foreground start publishing another generation while
        // status is waiting on an optional driver observation.
        pointer::publish(
            &self.fixture.root,
            PointerKind::Active,
            &self.replacement.generation,
            self.replacement.digest,
            &self.fixture.ctx,
        )?;
        Ok(DriverLiveness::Live)
    }

    fn cleanup(&self, _: DriverLeg<'_>, _: Option<PaneId>) -> Result<(), DriverError> {
        panic!("a report cannot call cleanup")
    }
}

#[test]
fn a_report_changed_during_liveness_observation_emits_no_partial_output() {
    let fixture = Fixture::new("report-replaced-generation");
    let published = pending_of(&fixture, "version\t1\nprofile\tdemo\nleg\tweb\texample\n");
    pin_fixture(&published);
    let (generation, digest) = fixture.generation();
    let replacement = Published { generation, digest };
    pin_fixture(&replacement);
    let tmux = TestServer::new("report-replaced-generation");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    activate_for(&published, &fixture, Probe::Passing);
    let drivers = ReplacingDriver {
        fixture: &fixture,
        replacement: &replacement,
    };
    let controller = Controller {
        root: &fixture.root,
        server: &tmux.server,
        session_name: &name,
        trust: &fixture.ctx,
        bound: Bound::parse("4", "0.01").unwrap(),
        drivers: &drivers,
    };
    let mut output = Vec::new();
    assert!(matches!(
        status(&controller, &mut output),
        Err(Error::ReportChanged("status"))
    ));
    assert!(output.is_empty());
}

/// A generation of legs, `NAME[:DRIVER]`, with a live controller pane, whose program can
/// replace single legs. `closed` is a port where nothing listens.
struct Repairable {
    fixture: Fixture,
    tmux: TestServer,
    name: Identifier,
    published: Published,
    _closed: (TcpListener, std::net::TcpStream),
}

impl Repairable {
    fn new(name: &str, legs: &[&str], settings: impl Fn(u16) -> String) -> Self {
        let fixture = Fixture::new(name);
        let tmux = TestServer::new(name);
        // A client's own port: nothing listens there, and nobody else gets it
        // while the connection stands. Without its listener the connection is
        // reset, and another test's listener could get the port.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let mut profile = "version\t1\nprofile\tdemo\n".to_owned();
        for leg in legs {
            let (leg, driver) = leg.split_once(':').unwrap_or((leg, "ettun"));
            profile.push_str(&format!("leg\t{leg}\t{driver}\n"));
        }
        profile.push_str(&settings(closed.local_addr().unwrap().port()));
        let published = pending_of(&fixture, &profile);
        pin_fixture(&published);
        generation::mark_replaces_legs(&published.generation).unwrap();
        let name = Identifier::parse("fwdports").unwrap();
        let mut session = None;
        for leg in legs {
            let leg = leg.split(':').next().unwrap();
            session = Some(create_pane(&fixture, &tmux, &published, &name, session, leg).0);
        }
        let marker = fixture.dir.join("controller-pid");
        let nonce = generation::nonce(&published.generation).unwrap();
        let session = session.unwrap();
        let command = tmux.waiter(&marker);
        let pane = session::split(&tmux.server, session, nonce, &fixture.dir, &command).unwrap();
        tmux.wait_pid(&marker);
        let path = evidence::controller_path(&published.generation);
        let binding = bind(&published, &path);
        pane::record(&tmux.server, &System, session, pane, &binding, &fixture.ctx).unwrap();
        activate_for(&published, &fixture, Probe::Failing);
        Self {
            fixture,
            tmux,
            name,
            published,
            _closed: (listener, closed),
        }
    }

    fn controller(&self) -> Controller<'_, crate::controller::tests::UnusedDrivers> {
        scene(&self.fixture, &self.tmux.server, &self.name)
    }

    fn diagnosis(&self) -> Repair {
        diagnose(&self.controller(), &self.published).unwrap()
    }

    fn evidence(&self, leg: &str) -> PathBuf {
        let leg = Identifier::parse(leg).unwrap();
        evidence::leg_path(&self.published.generation, &leg)
    }

    /// Let the leg's startup grace pass.
    fn age(&self, leg: &str) {
        let file = fs::File::options().append(true).open(self.evidence(leg));
        let hour_ago = std::time::SystemTime::now() - Duration::from_secs(3600);
        file.unwrap().set_modified(hour_ago).unwrap();
    }

    fn end(&self, leg: &str) {
        self.end_pane(&self.evidence(leg));
    }

    fn end_pane(&self, path: &Path) {
        let recorded = evidence::read(&bind(&self.published, path), &self.fixture.ctx).unwrap();
        crate::process::Signaller::signal_group(
            &System,
            recorded.pgid,
            crate::process::Signal::Kill,
        )
        .unwrap();
        self.tmux.wait_dead(recorded.session, recorded.pane);
    }
}

fn legs_of(repair: Repair) -> Vec<(String, Trouble)> {
    let Repair::Legs(found) = repair else {
        panic!("wanted single legs");
    };
    let one = |(leg, trouble): (Identifier, _)| (leg.as_str().to_owned(), trouble);
    found.into_iter().map(one).collect()
}

fn one(leg: &str, trouble: Trouble) -> Vec<(String, Trouble)> {
    vec![(leg.to_owned(), trouble)]
}

/// A check of `leg` on `port`, where usually nothing listens.
fn refused(leg: &str, port: u16) -> String {
    format!("check\t{leg}\ttcp\t127.0.0.1\t{port}\t{leg}\n")
}

#[test]
fn a_leg_whose_port_is_refused_is_replaced_unless_it_can_still_get_ready() {
    let t = Repairable::new("report-refused", &["web", "mail"], |port| {
        refused("web", port)
    });
    hear(&t.published, "web", Some(ANSWERED));
    // It was started just now.
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Connecting));
    t.age("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Refused));
    // It is still logging in, for example.
    hear(&t.published, "web", None);
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Connecting));
    hear(&t.published, "web", Some(ANSWERED));
    let runtime = t.evidence("web");
    restart::publish(runtime.parent().unwrap(), 1);
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Restarting));
    restart::clear(runtime.parent().unwrap());
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Refused));
}

#[test]
fn a_stock_et_leg_connects_until_its_login_succeeded() {
    let t = Repairable::new("report-et-login", &["web:et", "mail"], |port| {
        refused("web", port)
    });
    t.age("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Connecting));
    restart::connected(t.evidence("web").parent().unwrap());
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Refused));
}

#[test]
fn preserve_keeps_a_leg_only_while_it_lives() {
    let t = Repairable::new("report-preserve", &["web", "mail"], |port| {
        refused("web", port) + "failure\tweb\tpreserve\n"
    });
    hear(&t.published, "web", Some(ANSWERED));
    t.age("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Preserved));
    t.end("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Down));
}

#[test]
fn a_silent_leg_is_named_but_not_replaced() {
    let t = Repairable::new("report-silent", &["web", "mail"], |_| String::new());
    hear(&t.published, "web", Some("waiting      600\n"));
    t.age("web");
    t.end("mail");
    let found = legs_of(t.diagnosis());
    assert_eq!(
        found,
        [
            ("web".to_owned(), Trouble::Silent(600)),
            ("mail".to_owned(), Trouble::Down)
        ]
    );
    assert!(!found[0].1.needs_replacement() && found[1].1.needs_replacement());
}

#[test]
fn a_dead_controller_needs_a_new_generation() {
    let t = Repairable::new("report-unwatched", &["web", "mail"], |_| String::new());
    t.end("mail");
    assert_eq!(legs_of(t.diagnosis()), one("mail", Trouble::Down));
    t.end_pane(&evidence::controller_path(&t.published.generation));
    assert_eq!(t.diagnosis(), Repair::Everything);
}

/// Reports every external leg in one state.
struct Reporting(DriverLiveness);

impl ExternalDrivers for Reporting {
    fn liveness(&self, _: DriverLeg<'_>, _: PaneId) -> Result<DriverLiveness, DriverError> {
        Ok(self.0)
    }

    fn cleanup(&self, _: DriverLeg<'_>, _: Option<PaneId>) -> Result<(), DriverError> {
        panic!("a look cleans nothing up")
    }
}

#[test]
fn an_external_leg_is_never_replaced_alone() {
    let t = Repairable::new("report-external", &["web:example", "mail"], |port| {
        refused("web", port)
    });
    let look = |state| {
        let controller = scene(&t.fixture, &t.tmux.server, &t.name);
        let controller = Controller {
            root: controller.root,
            server: controller.server,
            trust: controller.trust,
            session_name: controller.session_name,
            bound: controller.bound,
            drivers: &Reporting(state),
        };
        diagnose(&controller, &t.published).unwrap()
    };
    let request = repairable(&t.controller(), &t.published, "web").unwrap();
    assert_eq!(request, Err(Unrepairable::Alone));
    // It was started just now.
    assert_eq!(
        legs_of(look(DriverLiveness::Live)),
        one("web", Trouble::Connecting)
    );
    assert_eq!(look(DriverLiveness::Down), Repair::Everything);
    t.age("web");
    assert_eq!(look(DriverLiveness::Live), Repair::Everything);
}

#[test]
fn a_pane_that_somebody_closed_needs_a_new_generation() {
    let t = Repairable::new("report-closed", &["web", "mail"], |_| String::new());
    let path = t.evidence("mail");
    let recorded = evidence::read(&bind(&t.published, &path), &t.fixture.ctx).unwrap();
    t.end("mail");
    t.tmux.ctl(&["kill-pane", "-t", &recorded.pane.to_string()]);
    assert_eq!(t.diagnosis(), Repair::Everything);
}

#[test]
fn a_silent_leg_is_replaced_on_request_only_if_its_neighbor_answers() {
    let route = |leg: &str, host: &str| format!("set\t{leg}\thost\t{host}\n");
    let t = Repairable::new("report-request", &["web", "mail", "far", "other"], |_| {
        route("web", "near")
            + &route("mail", "near")
            + &route("far", "elsewhere")
            + &route("other", "near")
            + "set\tother\ttransport\t/opt/other\n"
    });
    let request = |leg| repairable(&t.controller(), &t.published, leg).unwrap();
    let web = Identifier::parse("web").unwrap();
    hear(&t.published, "web", Some("waiting      600\n"));
    hear(&t.published, "mail", Some("waiting      600\n"));
    // Another place has a network of its own.
    hear(&t.published, "far", Some(ANSWERED));
    // So can another way to the same place.
    hear(&t.published, "other", Some(ANSWERED));
    assert_eq!(request("web"), Err(Unrepairable::CanResume(Some(600))));
    hear(&t.published, "mail", Some(ANSWERED));
    assert_eq!(request("web"), Ok(web.clone()));
    hear(&t.published, "mail", Some("waiting      600\n"));
    t.end("web");
    assert_eq!(request("web"), Ok(web));
    assert_eq!(request("none"), Err(Unrepairable::Unknown));
}

#[test]
fn inspect_shows_a_leg_whose_successor_is_not_recorded_yet() {
    let t = Repairable::new("report-successor", &["web", "mail"], |_| String::new());
    let path = t.evidence("mail");
    let binding = bind(&t.published, &path);
    let recorded = evidence::read(&binding, &t.fixture.ctx).unwrap();
    t.end("mail");
    tmux_replace::publish(&binding, &recorded).unwrap();
    let marker = t.fixture.dir.join("successor");
    session::respawn_transport(
        &t.tmux.server,
        recorded.session,
        generation::nonce(&t.published.generation).unwrap(),
        recorded.pane,
        &t.fixture.dir,
        &[],
        &t.tmux.waiter(&marker),
    )
    .unwrap();
    t.tmux.wait_pid(&marker);
    let mut output = Vec::new();
    inspect(&t.controller(), &mut output).unwrap();
    let output = String::from_utf8(output).unwrap();
    assert!(output.contains("tmux: down; "), "{output}");
}

#[test]
fn a_stock_et_leg_is_healthy_only_when_something_answers() {
    let fixture = Fixture::new("report-et");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let published = pending_of(
        &fixture,
        &format!(
            "version\t1\nprofile\tdemo\nleg\tweb\tet\n\
             check\tweb\ttcp\t127.0.0.1\t{port}\tlogin\n"
        ),
    );
    pin_fixture(&published);
    let tmux = TestServer::new("report-et");
    let name = Identifier::parse("fwdports").unwrap();
    create_pane(&fixture, &tmux, &published, &name, None, "web");
    let controller = scene(&fixture, &tmux.server, &name);
    let report = |stored| {
        activate_for(&published, &fixture, stored);
        let mut output = Vec::new();
        status(&controller, &mut output).unwrap();
        String::from_utf8(output).unwrap()
    };
    // The port accepts, but nothing comes back, as in an outage.
    for stored in [Probe::Passing, Probe::Failing, Probe::Unknown] {
        assert_eq!(
            report(stored),
            "live/unverified\n  web [et]: live/unverified (no answer through: login)\n"
        );
    }
    let Degradation::Passing(waiting) = degradation(&published).unwrap() else {
        panic!("an unanswered check is no failure");
    };
    assert_eq!(waiting.state(), Status::LiveUnverified);

    // A login banner, as from an SSH server. Earlier probes still wait here.
    std::thread::spawn(move || {
        use std::io::Write as _;
        for stream in listener.incoming() {
            let _ = stream.unwrap().write_all(b"SSH-2.0-test\r\n");
        }
    });
    assert_eq!(report(Probe::Unknown), "healthy\n  web [et]: healthy\n");
}

#[test]
fn a_stock_et_leg_without_an_answer_is_named_but_not_replaced() {
    // It accepts and says nothing, like ET without a network.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = Repairable::new("report-et-silent", &["web:et", "mail"], |_| {
        refused("web", port)
    });
    restart::connected(t.evidence("web").parent().unwrap());
    t.age("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Unanswered));
    assert!(!Trouble::Unanswered.needs_replacement());
    let request = repairable(&t.controller(), &t.published, "web").unwrap();
    assert_eq!(request, Err(Unrepairable::CanResume(None)));

    let mut output = Vec::new();
    inspect(&t.controller(), &mut output).unwrap();
    let output = String::from_utf8(output).unwrap();
    let check = format!(
        "check: unknown; point-in-time local TCP connect and wait for an answer to \
         127.0.0.1 port {port}"
    );
    assert!(output.contains(&check), "{output}");
}

#[test]
fn a_silent_leg_is_replaced_on_request_if_an_et_neighbor_answers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let t = Repairable::new("report-et-neighbor", &["web", "mail:et"], |_| {
        refused("mail", port)
    });
    let request = || repairable(&t.controller(), &t.published, "web").unwrap();
    hear(&t.published, "web", Some("waiting      600\n"));
    assert_eq!(request(), Err(Unrepairable::CanResume(Some(600))));
    std::thread::spawn(move || {
        use std::io::Write as _;
        for stream in listener.incoming() {
            let _ = stream.unwrap().write_all(b"SSH-2.0-test\r\n");
        }
    });
    assert_eq!(request(), Ok(Identifier::parse("web").unwrap()));
}

#[test]
fn a_silent_leg_with_a_refused_port_is_replaced_on_request() {
    let t = Repairable::new("report-silent-refused", &["web", "mail"], |port| {
        refused("web", port)
    });
    hear(&t.published, "web", Some("waiting      600\n"));
    t.age("web");
    assert_eq!(legs_of(t.diagnosis()), one("web", Trouble::Refused));
    let request = repairable(&t.controller(), &t.published, "web").unwrap();
    assert_eq!(request, Ok(Identifier::parse("web").unwrap()));
}
