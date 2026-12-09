//! SSH leg preparation tests.

use super::*;
use crate::config::Value;
use crate::driver::listeners::{ClearPorts, Tools};
use crate::driver::tests::{Bin, reserved_port};
use crate::runtime::test_fixture::private_dir;
use std::ffi::OsString;
use std::fs;
use std::net::TcpListener;
use std::path::PathBuf;

fn id(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

fn set(key: &str, value: &str) -> Record {
    Record::Set {
        leg: id("web"),
        key: id(key),
        value: Value::parse(value).unwrap(),
    }
}

fn records(driver: &str, port: u16) -> Vec<Record> {
    vec![
        Record::Leg {
            leg: id("web"),
            driver: id(driver),
        },
        set("host", "shell.example.com"),
        set("local-forward", &format!("127.0.0.1:{port}:127.0.0.1:80")),
    ]
}

/// A fixture with a fake OpenSSH and autossh, an `ss` that sees no
/// listener, and an empty runtime directory.
struct Scene {
    bin: Bin,
    /// A local port no one listens on, held for the test.
    port: u16,
    _reserved: std::os::fd::OwnedFd,
    runtime: PathBuf,
    commands: Commands,
    tools: Tools,
    /// Start's batch answer, absent unless a test sets it.
    clear: Option<ClearPorts>,
}

impl Scene {
    fn new(name: &str) -> Self {
        let bin = Bin::new(name);
        let ssh = bin.ssh("OpenSSH_9.9p1");
        let autossh = bin.script("autossh", "echo 'autossh 1.4g'\n");
        let ss = bin.script("ss", "exit 0\n");
        let runtime = bin.root.join("runtime");
        fs::create_dir(&runtime).unwrap();
        let (reserved, port) = reserved_port();
        Self {
            port,
            _reserved: reserved,
            commands: Commands::new(
                Some(ssh.into_os_string()),
                autossh.into_os_string(),
                crate::driver::et::Selection::Automatic,
            ),
            tools: Tools {
                ss: Some(ss),
                lsof: None,
            },
            clear: None,
            runtime,
            bin,
        }
    }

    fn prepare(&self, records: &[Record]) -> Result<(), PrepareError> {
        prepare(
            records,
            &id("web"),
            &self.runtime,
            None,
            &self.commands,
            &self.bin.ctx,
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

    fn read(&self, name: &str) -> String {
        fs::read_to_string(self.runtime.join(name)).unwrap()
    }
}

#[test]
fn stock_preflight_and_prepare_share_only_the_version_probe() {
    let bin = Bin::new("ssh-prepare-stock-version");
    let log = bin.root.join("ssh-queries");
    private_dir(&bin.root.join("bin"));
    bin.script(
        "bin/ssh",
        &format!(
            "case $1 in\n\
             -V) echo version >>'{log}'; echo OpenSSH_9.9p1 >&2 ;;\n\
             -G) for target do :; done; echo \"$target\" >>'{log}';\n\
                 printf 'hostname %s\\nuser example\\n' \"$target\" ;;\n\
             *) exit 64 ;; esac\n",
            log = log.display(),
        ),
    );
    fs::write(&log, "").unwrap();
    let commands = Commands::new(
        None,
        "autossh".into(),
        crate::driver::et::Selection::Automatic,
    );
    let records = ["first.example.test", "second.example.test"].map(|host| {
        [
            Record::Leg {
                leg: id("web"),
                driver: id("ssh"),
            },
            set("host", host),
            set("remote-forward", "127.0.0.1:32000:127.0.0.1:80"),
        ]
    });
    for leg in &records {
        check_dependencies(leg, &id("web"), &commands, &bin.ctx).unwrap();
    }
    for (i, leg) in records.iter().enumerate() {
        let runtime = private_dir(&bin.root.join(i.to_string()));
        prepare(
            leg,
            &id("web"),
            &runtime,
            None,
            &commands,
            &bin.ctx,
            Preflight {
                tools: &Tools::default(),
                clear: None,
            },
        )
        .unwrap();
    }
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "version\nfirst.example.test\nfirst.example.test\nsecond.example.test\nsecond.example.test\n",
    );
}

#[test]
fn an_ssh_leg_publishes_its_launch_and_gate() {
    let scene = Scene::new("ssh-prepare");
    let port = scene.port;
    scene.prepare(&records("ssh", port)).unwrap();
    assert_eq!(scene.read(TARGET_FILE), "shell.example.com\n");
    assert!(
        scene
            .read(ARGV_FILE)
            .contains(&format!("-L\n127.0.0.1:{port}:127.0.0.1:80\n"))
    );
    assert!(scene.has(gate::IDENTITY_FILE));
    assert!(scene.has(gate::DIGEST_FILE));
    assert!(!scene.has(AUTOSSH_FILE), "an ssh leg recorded autossh");
}

#[test]
fn the_gate_accepts_the_prepared_launch() {
    let scene = Scene::new("ssh-prepare-gate");
    scene.prepare(&records("ssh", scene.port)).unwrap();
    let mut args: Vec<OsString> = scene.read(ARGV_FILE).lines().map(OsString::from).collect();
    args.push(scene.read(TARGET_FILE).trim_end().into());
    assert!(gate::check(&scene.runtime, &args).is_ok());
}

#[test]
fn an_autossh_leg_records_autossh_too() {
    let scene = Scene::new("ssh-prepare-autossh");
    scene.prepare(&records("autossh", scene.port)).unwrap();
    assert!(
        scene
            .read(AUTOSSH_FILE)
            .ends_with("version\tautossh 1.4g\n")
    );
    assert!(scene.has(gate::DIGEST_FILE));
}

#[test]
fn an_occupied_port_stops_before_the_gate() {
    let scene = Scene::new("ssh-prepare-occupied");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let err = scene.prepare(&records("autossh", port)).unwrap_err();
    assert!(matches!(err, PrepareError::Port(_)), "{err:?}");
    assert!(scene.has(ARGV_FILE), "the launch is published first");
    assert!(
        !scene.has(gate::DIGEST_FILE),
        "an occupied launch was gated"
    );
    assert!(!scene.has(AUTOSSH_FILE));
}

#[test]
fn a_port_start_saw_clear_gets_only_its_loopback_check() {
    let mut scene = Scene::new("ssh-prepare-batch");
    let marker = scene.bin.root.join("ss-ran");
    let ss = scene
        .bin
        .script("ss", &format!(": >'{}'\n", marker.display()));
    let _ = fs::remove_file(&marker);
    scene.tools.ss = Some(ss);
    scene.clear = Some(ClearPorts::assume([scene.port]));
    scene.prepare(&records("autossh", scene.port)).unwrap();
    assert!(!marker.exists(), "the leg ran its own inspector");

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    scene.clear = Some(ClearPorts::assume([port]));
    let err = scene.prepare(&records("autossh", port)).unwrap_err();
    assert!(
        matches!(&err, PrepareError::Port(PortError::Occupied { port: p, .. }) if *p == port),
        "{err:?}"
    );
    assert!(!marker.exists(), "the leg ran its own inspector");
}

#[test]
fn an_unresolvable_ssh_stops_before_the_launch() {
    let mut scene = Scene::new("ssh-prepare-no-ssh");
    scene.commands.ssh = Some(scene.bin.root.join("missing").into_os_string());
    let err = scene.prepare(&records("ssh", scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Ssh(_)), "{err:?}");
    assert!(!scene.has(ARGV_FILE));
}

#[test]
fn a_bad_leg_stops_before_the_launch() {
    let scene = Scene::new("ssh-prepare-bad-leg");
    let mut bad = records("ssh", scene.port);
    bad.push(set("proxy-command", "x"));
    let err = scene.prepare(&bad).unwrap_err();
    assert!(matches!(err, PrepareError::Argv(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "unknown SSH key for leg web: proxy-command"
    );
    assert!(!scene.has(ARGV_FILE));
}

#[test]
fn refused_configuration_stops_before_the_gate() {
    let scene = Scene::new("ssh-prepare-config");
    scene.bin.set_effective("remotecommand uptime\n");
    let err = scene.prepare(&records("ssh", scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Config(_)), "{err:?}");
    assert!(!scene.has(gate::DIGEST_FILE));
}

#[test]
fn an_unresolvable_autossh_is_reported_after_the_gate() {
    let mut scene = Scene::new("ssh-prepare-no-autossh");
    scene.commands.autossh = scene.bin.root.join("missing").into_os_string();
    let err = scene.prepare(&records("autossh", scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Autossh(_)), "{err:?}");
    assert!(scene.has(gate::DIGEST_FILE), "Bash gated before autossh");
    assert!(!scene.has(AUTOSSH_FILE));
}

#[test]
fn a_missing_runtime_directory_fails_the_launch() {
    let scene = Scene::new("ssh-prepare-no-runtime");
    fs::remove_dir(&scene.runtime).unwrap();
    let err = scene.prepare(&records("ssh", scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::Launch(_)), "{err:?}");
    assert!(err.to_string().starts_with("cannot write SSH launch: "));
}

#[test]
fn the_override_replaces_the_host() {
    let scene = Scene::new("ssh-prepare-override");
    prepare(
        &records("ssh", scene.port),
        &id("web"),
        &scene.runtime,
        Some("jump.example.net"),
        &scene.commands,
        &scene.bin.ctx,
        scene.check(),
    )
    .unwrap();
    assert_eq!(scene.read(TARGET_FILE), "jump.example.net\n");
}

#[test]
fn dependencies_of_an_ssh_leg_are_ssh_alone() {
    let mut scene = Scene::new("ssh-deps");
    scene.commands.autossh = scene.bin.root.join("missing").into_os_string();
    let records = records("ssh", 8080);
    assert!(check_dependencies(&records, &id("web"), &scene.commands, &scene.bin.ctx).is_ok());
    assert!(!scene.has(ARGV_FILE), "the dependency check wrote a launch");
}

#[test]
fn dependencies_of_an_autossh_leg_include_autossh() {
    let mut scene = Scene::new("ssh-deps-autossh");
    let records = records("autossh", 8080);
    assert!(check_dependencies(&records, &id("web"), &scene.commands, &scene.bin.ctx).is_ok());
    scene.commands.autossh = scene.bin.root.join("missing").into_os_string();
    let err =
        check_dependencies(&records, &id("web"), &scene.commands, &scene.bin.ctx).unwrap_err();
    assert!(matches!(err, PrepareError::Autossh(_)), "{err:?}");
}

#[test]
fn dependencies_need_a_usable_ssh() {
    let mut scene = Scene::new("ssh-deps-no-ssh");
    scene.commands.ssh = Some(scene.bin.root.join("missing").into_os_string());
    let err = check_dependencies(
        &records("autossh", 8080),
        &id("web"),
        &scene.commands,
        &scene.bin.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, PrepareError::Ssh(_)), "{err:?}");
}

#[test]
fn dependencies_are_checked_whatever_the_ports() {
    // The running generation may own the replacement's ports.
    let scene = Scene::new("ssh-deps-ports");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let records = records("ssh", port);
    assert!(check_dependencies(&records, &id("web"), &scene.commands, &scene.bin.ctx).is_ok());
}

#[test]
fn dependencies_of_another_driver_are_not_ssh_s() {
    let scene = Scene::new("ssh-deps-et");
    let err = check_dependencies(
        &records("et", 8080),
        &id("web"),
        &scene.commands,
        &scene.bin.ctx,
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "leg is not an SSH driver: web");
}

#[test]
fn ssh_is_resolved_before_the_leg_is_read() {
    let mut scene = Scene::new("ssh-prepare-order");
    scene.commands.ssh = Some(scene.bin.root.join("missing").into_os_string());
    let mut bad = records("ssh", scene.port);
    bad.push(set("proxy-command", "x"));
    let err = scene.prepare(&bad).unwrap_err();
    assert!(matches!(err, PrepareError::Ssh(_)), "{err:?}");
}

#[test]
fn the_digest_covers_the_launch_forwards() {
    let scene = Scene::new("ssh-prepare-digest-argv");
    scene.prepare(&records("ssh", scene.port)).unwrap();
    let log = fs::read_to_string(scene.bin.root.join("ssh-log")).unwrap();
    let forward = format!("-L\n127.0.0.1:{}:127.0.0.1:80\n", scene.port);
    assert!(log.contains(&forward), "{log}");
    assert!(log.ends_with("shell.example.com\n"), "{log}");
}

#[test]
fn a_failed_autossh_record_names_autossh() {
    let scene = Scene::new("ssh-prepare-autossh-record");
    fs::create_dir(scene.runtime.join(AUTOSSH_FILE)).unwrap();
    let err = scene.prepare(&records("autossh", scene.port)).unwrap_err();
    assert!(matches!(err, PrepareError::AutosshRecord(_)), "{err:?}");
    assert!(err.to_string().starts_with("cannot write autossh record: "));
}

#[test]
fn files_are_private() {
    use std::os::unix::fs::PermissionsExt;
    let scene = Scene::new("ssh-prepare-private");
    scene.prepare(&records("autossh", scene.port)).unwrap();
    for name in [
        ARGV_FILE,
        TARGET_FILE,
        AUTOSSH_FILE,
        gate::IDENTITY_FILE,
        gate::DIGEST_FILE,
    ] {
        let mode = fs::metadata(scene.runtime.join(name))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "{name}");
    }
}
