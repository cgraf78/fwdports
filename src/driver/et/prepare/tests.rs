//! ET leg preparation tests, porting `test/et-driver-test`
//! `generation_gates_case` (preparation half), `local_port_conflict_case`,
//! and `publication_rollback_case`.

use super::*;
use crate::driver::et::tests::{Fakes, id, other_leg, records, set};
use crate::driver::listeners::{ClearPorts, Inspector, Tools};
use crate::driver::ssh::gate;
use crate::driver::tests::reserved_port;
use std::net::TcpListener;
use std::os::fd::OwnedFd;
use std::path::PathBuf;

/// A fixture with the ET fakes, an `ss` that sees no listener, a local
/// port no one listens on, and an empty runtime directory.
struct Scene {
    fakes: Fakes,
    port: u16,
    _reserved: OwnedFd,
    runtime: PathBuf,
    commands: Commands,
    tools: Tools,
    /// Start's batch answer, absent unless a test sets it.
    clear: Option<ClearPorts>,
}

impl Scene {
    fn new(name: &str) -> Self {
        let fakes = Fakes::new(name);
        let (reserved, port) = reserved_port();
        Self {
            port,
            _reserved: reserved,
            runtime: fakes.runtime("runtime"),
            commands: fakes.commands(),
            tools: Tools {
                ss: Some(fakes.bin.script("ss", "exit 0\n")),
                lsof: None,
            },
            clear: None,
            fakes,
        }
    }

    fn prepare(&self, records: &[Record]) -> Result<(), PrepareError> {
        prepare(
            records,
            &id("edge"),
            &self.runtime,
            None,
            &self.commands,
            &self.fakes.bin.ctx,
            self.check(),
        )
    }

    fn check(&self) -> Preflight<'_> {
        Preflight {
            tools: &self.tools,
            clear: self.clear.as_ref(),
        }
    }

    fn has(&self, name: &str) -> bool {
        self.runtime.join(name).exists()
    }
}

#[test]
fn a_leg_publishes_its_launch_bootstrap_and_directories() {
    let scene = Scene::new("et-prepare");
    scene.prepare(&records(scene.port)).unwrap();
    for name in [
        files::SOURCE,
        files::ARGV,
        files::TARGET,
        files::SSH_ARGV,
        files::ROUTE,
    ] {
        assert!(scene.has(name), "{name}");
    }
    for dir in [files::LOG_DIR, files::BIN_DIR, files::TMP_DIR] {
        let meta = fs::symlink_metadata(scene.runtime.join(dir)).unwrap();
        assert!(meta.is_dir(), "{dir}");
        assert_eq!(meta.permissions().mode() & 0o777, 0o700, "{dir}");
    }
    for gate_name in [files::AMBIENT_GATE, files::BOOTSTRAP_GATE] {
        assert!(scene.has(&format!("{gate_name}/{}", gate::DIGEST_FILE)));
    }
    assert_eq!(
        fs::read_to_string(scene.runtime.join(files::TARGET)).unwrap(),
        "shell.example.com\n"
    );
}

#[test]
fn files_are_private() {
    let scene = Scene::new("et-prepare-private");
    scene.prepare(&records(scene.port)).unwrap();
    for name in [
        files::SOURCE,
        files::ARGV,
        files::TARGET,
        files::SSH_ARGV,
        files::ROUTE,
    ] {
        let mode = fs::metadata(scene.runtime.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}

#[test]
fn the_override_replaces_the_host_everywhere() {
    let scene = Scene::new("et-prepare-override");
    prepare(
        &records(scene.port),
        &id("edge"),
        &scene.runtime,
        Some("replacement.example.com"),
        &scene.commands,
        &scene.fakes.bin.ctx,
        scene.check(),
    )
    .unwrap();
    assert_eq!(
        fs::read_to_string(scene.runtime.join(files::TARGET)).unwrap(),
        "replacement.example.com\n"
    );
    let log = fs::read_to_string(scene.fakes.bin.root.join("ssh-log")).unwrap();
    assert!(log.ends_with("replacement.example.com\n"), "{log}");
}

#[test]
fn a_runtime_with_a_colon_is_refused_before_anything_is_written() {
    let scene = Scene::new("et-prepare-colon");
    let runtime = scene.fakes.runtime("run:time");
    let err = prepare(
        &records(scene.port),
        &id("edge"),
        &runtime,
        None,
        &scene.commands,
        &scene.fakes.bin.ctx,
        scene.check(),
    )
    .unwrap_err();
    assert!(matches!(err, PrepareError::RuntimePath), "{err:?}");
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
}

#[test]
fn an_unresolvable_client_stops_before_anything_is_written() {
    let mut scene = Scene::new("et-prepare-no-et");
    scene.commands.et =
        crate::driver::et::Selection::Explicit(scene.fakes.bin.root.join("missing").into());
    let err = scene.prepare(&records(scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Et(_)), "{err:?}");
    assert_eq!(fs::read_dir(&scene.runtime).unwrap().count(), 0);
}

#[test]
fn a_bad_leg_stops_after_the_client_record() {
    let scene = Scene::new("et-prepare-bad-leg");
    let mut bad = records(scene.port);
    bad.push(set("identity-file", "/tmp/id"));
    let err = scene.prepare(&bad).unwrap_err();
    assert_eq!(
        err.to_string(),
        "unknown ET key for leg edge: identity-file"
    );
    assert!(scene.has(files::SOURCE));
    assert!(!scene.has(files::ARGV));
}

#[test]
fn an_occupied_port_stops_before_the_bootstrap() {
    let scene = Scene::new("et-prepare-occupied");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let err = scene.prepare(&records(port)).unwrap_err();
    assert!(matches!(err, PrepareError::Port(_)), "{err:?}");
    assert!(scene.has(files::ARGV), "the launch is published first");
    assert!(!scene.has(files::SSH_ARGV));
}

#[test]
fn only_the_leg_s_own_local_forwards_are_preflighted() {
    // Another leg's local forward, and this leg's remote forward, may name
    // a port that is taken here.
    let scene = Scene::new("et-prepare-other-forwards");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = listener.local_addr().unwrap().port();
    let mut shared: Vec<Record> = records(scene.port)
        .into_iter()
        .map(|record| match &record {
            Record::Set { key, .. } if key.as_str() == "remote-forward" => set(
                "remote-forward",
                &format!("127.0.0.1:{taken}:127.0.0.1:9090"),
            ),
            _ => record,
        })
        .collect();
    shared.extend(other_leg(taken));
    scene.prepare(&shared).unwrap();
}

#[test]
fn lsof_owner_evidence_is_kept_in_the_diagnostic() {
    let mut scene = Scene::new("et-prepare-lsof");
    let port = scene.port;
    let lsof = scene.fakes.bin.script(
        "lsof",
        &format!("echo 'fixture 1 user 3u IPv4 TCP 127.0.0.1:{port} (LISTEN)'\n"),
    );
    scene.tools = Tools {
        ss: None,
        lsof: Some(lsof),
    };
    let message = scene.prepare(&records(port)).unwrap_err().to_string();
    assert!(message.contains(&port.to_string()), "{message}");
    assert!(message.contains("listener details (lsof)"), "{message}");
    assert!(message.contains("fixture 1 user"), "{message}");
}

/// An inspector that records each launch and would report a listener.
fn tattling_lsof(scene: &mut Scene) -> PathBuf {
    let marker = scene.fakes.bin.root.join("lsof-ran");
    let lsof = scene.fakes.bin.script(
        "lsof",
        &format!(
            ": >'{}'\necho 'fixture 1 user 3u IPv4 TCP (LISTEN)'\n",
            marker.display()
        ),
    );
    let _ = fs::remove_file(&marker);
    scene.tools = Tools {
        ss: None,
        lsof: Some(lsof),
    };
    marker
}

#[test]
fn a_port_start_saw_clear_skips_the_inspector() {
    let mut scene = Scene::new("et-prepare-batch-clear");
    let marker = tattling_lsof(&mut scene);
    scene.clear = Some(ClearPorts::assume([scene.port]));
    scene.prepare(&records(scene.port)).unwrap();
    assert!(!marker.exists(), "the leg ran its own inspector");
}

#[test]
fn a_port_start_saw_clear_still_gets_its_loopback_check() {
    let mut scene = Scene::new("et-prepare-batch-loopback");
    let marker = tattling_lsof(&mut scene);
    let taken = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    scene.clear = Some(ClearPorts::assume([port]));
    let err = scene.prepare(&records(port)).unwrap_err();
    assert!(
        matches!(
            err,
            PrepareError::Port(PortError::Occupied {
                port: p,
                inspector: Inspector::Connect,
                ..
            }) if p == port
        ),
        "{err:?}"
    );
    assert!(!marker.exists(), "the leg ran its own inspector");
}

#[test]
fn a_port_start_did_not_cover_is_inspected() {
    let mut scene = Scene::new("et-prepare-batch-uncovered");
    let marker = tattling_lsof(&mut scene);
    scene.clear = Some(ClearPorts::assume([]));
    let message = scene.prepare(&records(scene.port)).unwrap_err().to_string();
    assert!(message.contains("listener details (lsof)"), "{message}");
    assert!(marker.exists());
}

#[test]
fn a_refused_route_stops_before_the_directories() {
    let scene = Scene::new("et-prepare-route");
    scene.fakes.set_effective("user example\nproxyjump a,b\n");
    let err = scene.prepare(&records(scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Bootstrap(_)), "{err:?}");
    assert!(!scene.has(files::BIN_DIR));
    assert!(!scene.has(files::TMP_DIR));
}

#[test]
fn a_failed_argv_publication_leaves_no_target() {
    let scene = Scene::new("et-prepare-publish");
    fs::create_dir(scene.runtime.join(files::ARGV)).unwrap();
    let err = scene.prepare(&records(scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Launch(_)), "{err:?}");
    assert!(err.to_string().starts_with("cannot write ET launch: "));
    assert!(
        !scene.has(files::TARGET),
        "the published target is rolled back"
    );
}

#[test]
fn a_blocked_directory_is_reported() {
    let scene = Scene::new("et-prepare-dirs");
    fs::write(scene.runtime.join(files::TMP_DIR), "").unwrap();
    let err = scene.prepare(&records(scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Runtime(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("cannot prepare ET runtime directories: ")
    );
}

#[test]
fn dependencies_are_the_client_and_ssh() {
    let mut scene = Scene::new("et-deps");
    let records = records(8080);
    let check = |scene: &Scene| {
        check_dependencies(&records, &id("edge"), &scene.commands, &scene.fakes.bin.ctx)
    };
    assert!(check(&scene).is_ok());
    assert!(
        !scene.has(files::SOURCE),
        "the dependency check wrote a record"
    );

    scene.commands.ssh = Some(scene.fakes.bin.root.join("missing").into_os_string());
    assert!(matches!(check(&scene).unwrap_err(), PrepareError::Ssh(_)));
    // The client is resolved first.
    scene.commands.et =
        crate::driver::et::Selection::Explicit(scene.fakes.bin.root.join("missing").into());
    assert!(matches!(check(&scene).unwrap_err(), PrepareError::Et(_)));
}

#[test]
fn dependencies_are_checked_whatever_the_ports() {
    // The running generation may own the replacement's ports.
    let scene = Scene::new("et-deps-ports");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let ok = check_dependencies(
        &records(port),
        &id("edge"),
        &scene.commands,
        &scene.fakes.bin.ctx,
    );
    assert!(ok.is_ok());
}

#[test]
fn dependencies_of_another_driver_are_not_et_s() {
    let scene = Scene::new("et-deps-ssh");
    let mut records = records(8080);
    records.push(Record::Leg {
        leg: id("edge"),
        driver: id("ssh"),
    });
    let err = check_dependencies(&records, &id("edge"), &scene.commands, &scene.fakes.bin.ctx)
        .unwrap_err();
    assert_eq!(err.to_string(), "leg is not an ET driver: edge");
}
