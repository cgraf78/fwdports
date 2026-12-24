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
    assert!(text.contains("local TCP connect only; not end-to-end destination proof"));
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
