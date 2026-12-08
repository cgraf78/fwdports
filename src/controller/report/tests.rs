use super::*;
use crate::controller::tests::{activate_for, create_pane, pending_of, pin_fixture, scene};
use crate::runtime::test_fixture::Fixture;
use crate::tmux::test_server::TestServer;
use std::net::TcpListener;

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
