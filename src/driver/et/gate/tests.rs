//! ET launch gate and bootstrap shim tests, porting `test/et-driver-test`
//! `generation_gates_case` and `proxy_jump_generation_case` (gate half).

use super::*;
use crate::driver::et::tests::{Fakes, records};
use crate::driver::listeners::Tools;
use crate::driver::tests::reserved_port;
use crate::test_support::write_script;
use std::os::fd::OwnedFd;
use std::os::unix::fs::PermissionsExt;

const TARGET: &str = "hostname gateway.example.net\nuser example\nport 22\nproxyjump jump\n";
const JUMP: &str = "hostname jump.example.net\nuser jumper\nport 22\n";

/// A prepared ET generation, with the shim the runner will publish
/// standing in as a script.
struct Generation {
    fakes: Fakes,
    runtime: PathBuf,
    _reserved: OwnedFd,
}

impl Generation {
    fn direct(name: &str) -> Self {
        Self::prepare(Fakes::new(name), "shell.example.com")
    }

    fn routed(name: &str) -> Self {
        let fakes = Fakes::new(name);
        fakes.configure("edge-alias", TARGET);
        fakes.configure("jump", JUMP);
        fakes.configure("jumper@jump.example.net", JUMP);
        Self::prepare(fakes, "edge-alias")
    }

    fn prepare(fakes: Fakes, host: &str) -> Self {
        let (reserved, port) = reserved_port();
        let mut records = records(port);
        records.push(crate::driver::et::tests::set("host", host));
        let runtime = fakes.runtime("runtime");
        let tools = Tools {
            ss: Some(fakes.bin.script("ss", "exit 0\n")),
            lsof: None,
        };
        crate::driver::et::prepare::prepare(
            &records,
            &crate::driver::et::tests::id("edge"),
            &runtime,
            None,
            &fakes.commands(),
            &fakes.bin.ctx,
            &tools,
        )
        .unwrap();
        write_script(&runtime.join(files::BIN_DIR).join(files::SHIM), "exit 0\n");
        let runtime = fs::canonicalize(runtime).unwrap();
        Self {
            fakes,
            runtime,
            _reserved: reserved,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.runtime.join(name)
    }

    fn drift(&self) -> Option<String> {
        fs::read_to_string(self.path(files::DRIFT)).ok()
    }

    fn shim(&self, list: &[&str]) -> Result<Command, ShimError> {
        let args: Vec<OsString> = list.iter().map(OsString::from).collect();
        shim(&self.runtime, &args)
    }
}

fn args(command: &Command) -> Vec<String> {
    command
        .get_args()
        .map(|a| a.to_str().unwrap().to_owned())
        .collect()
}

fn env(command: &Command, name: &str) -> Option<OsString> {
    command
        .get_envs()
        .find(|(k, _)| *k == name)
        .and_then(|(_, v)| v.map(OsStr::to_owned))
}

fn hardened_then(rest: &[&str]) -> Vec<String> {
    let mut all: Vec<String> = crate::driver::et::bootstrap::SSH_ARGV
        .map(str::to_owned)
        .into();
    all.extend(rest.iter().map(|s| (*s).to_owned()));
    all
}

// ---- launch gate

#[test]
fn a_matching_generation_launches_et_with_a_fixed_environment() {
    let generation = Generation::direct("et-gate-launch");
    fs::write(generation.path(files::DRIFT), "et-binary-drift\n").unwrap();
    let command = launch(&generation.runtime).unwrap();
    assert_eq!(command.get_program(), generation.fakes.et.as_os_str());
    let argv = args(&command);
    assert_eq!(argv.last().unwrap(), "shell.example.com");
    assert_eq!(argv[0], "--no-terminal");
    assert!(argv.contains(&"--telemetry=false".to_owned()));
    let tmp = generation.path(files::TMP_DIR);
    assert_eq!(env(&command, "TERM").unwrap(), TERM);
    for name in ["TMPDIR", "TMP", "TEMP"] {
        assert_eq!(env(&command, name).unwrap(), tmp.as_os_str(), "{name}");
    }
    let path = env(&command, "PATH").unwrap();
    let bin = format!("{}:", generation.path(files::BIN_DIR).display());
    assert!(path.to_str().unwrap().starts_with(&bin), "{path:?}");
    assert_eq!(generation.drift(), None, "a pass clears the old record");
}

#[test]
fn an_unset_or_empty_path_falls_back_to_the_system_directories() {
    let bin = Path::new("/run/gen/et-bin");
    for ambient in [None, Some(OsString::new())] {
        assert_eq!(shim_path(bin, ambient), "/run/gen/et-bin:/usr/bin:/bin");
    }
    let ambient = Some(OsString::from("/opt/bin:/usr/bin"));
    assert_eq!(shim_path(bin, ambient), "/run/gen/et-bin:/opt/bin:/usr/bin");
}

#[test]
fn a_changed_et_binary_is_drift() {
    let generation = Generation::direct("et-gate-binary");
    let mut bytes = fs::read(&generation.fakes.et).unwrap();
    bytes.extend_from_slice(b"\n# changed after prepare\n");
    fs::write(&generation.fakes.et, bytes).unwrap();
    let err = launch(&generation.runtime).unwrap_err();
    assert_eq!(err, LaunchError::Drift(Drift::Binary));
    assert_eq!(err.exit_code(), 78);
    assert_eq!(generation.drift().as_deref(), Some("et-binary-drift\n"));
}

#[test]
fn a_replacement_with_the_same_bytes_is_drift() {
    // The digest alone would accept it; the identity says it is another
    // file.
    let generation = Generation::direct("et-gate-identity");
    let copy = generation.fakes.bin.root.join("et-copy");
    fs::copy(&generation.fakes.et, &copy).unwrap();
    fs::rename(&copy, &generation.fakes.et).unwrap();
    assert_eq!(
        launch(&generation.runtime).unwrap_err(),
        LaunchError::Drift(Drift::Binary)
    );
}

#[test]
fn a_recorded_digest_that_no_longer_matches_is_drift() {
    let generation = Generation::direct("et-gate-digest");
    let source = generation.path(files::SOURCE);
    let text = fs::read_to_string(&source).unwrap();
    let digest = text
        .lines()
        .find_map(|l| l.strip_prefix("digest\t"))
        .unwrap();
    fs::write(&source, text.replace(digest, &"0".repeat(64))).unwrap();
    assert_eq!(
        launch(&generation.runtime).unwrap_err(),
        LaunchError::Drift(Drift::Binary)
    );
}

#[test]
fn an_unreadable_et_record_is_drift() {
    let generation = Generation::direct("et-gate-source");
    let source = generation.path(files::SOURCE);
    let good = fs::read_to_string(&source).unwrap();
    for bad in [
        String::new(),
        good.lines()
            .filter(|l| !l.starts_with("identity"))
            .collect::<Vec<_>>()
            .join("\n"),
        good.lines()
            .filter(|l| !l.starts_with("digest"))
            .collect::<Vec<_>>()
            .join("\n"),
        good.replace("digest\t", "digest\tA"),
    ] {
        fs::write(&source, &bad).unwrap();
        assert_eq!(
            launch(&generation.runtime).unwrap_err(),
            LaunchError::Drift(Drift::Binary),
            "{bad:?}"
        );
    }
    fs::remove_file(&source).unwrap();
    assert_eq!(
        launch(&generation.runtime).unwrap_err(),
        LaunchError::Drift(Drift::Binary)
    );
}

#[test]
fn missing_or_malformed_launch_files_are_generation_drift() {
    for (name, contents) in [
        (files::TARGET, Some("\n")),
        (files::TARGET, None),
        (files::ARGV, Some("")),
        (files::ARGV, Some("--no-terminal\n\n--logtostdout\n")),
        (files::ARGV, Some("--no-terminal\t\n")),
        (files::ARGV, Some("--no-terminal\r\n")),
        (files::ROUTE, None),
        (files::ROUTE, Some("target\tother\n")),
    ] {
        let generation = Generation::direct("et-gate-files");
        let path = generation.path(name);
        match contents {
            Some(text) => fs::write(&path, text).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let err = launch(&generation.runtime).unwrap_err();
        assert_eq!(
            err,
            LaunchError::Drift(Drift::Generation),
            "{name} {contents:?}"
        );
        assert_eq!(generation.drift().as_deref(), Some("et-generation-drift\n"));
    }
}

#[test]
fn a_linked_route_is_generation_drift() {
    let generation = Generation::direct("et-gate-route-link");
    let route = generation.path(files::ROUTE);
    let real = generation.path("route-elsewhere");
    fs::rename(&route, &real).unwrap();
    std::os::unix::fs::symlink(&real, &route).unwrap();
    assert_eq!(
        launch(&generation.runtime).unwrap_err(),
        LaunchError::Drift(Drift::Generation)
    );
}

#[test]
fn a_missing_shim_or_temporary_directory_is_generation_drift() {
    let shim = |g: &Generation| g.path(files::BIN_DIR).join(files::SHIM);
    type Break = fn(&Generation, &Path);
    let cases: [(&str, Break); 4] = [
        ("no shim", |_, shim| fs::remove_file(shim).unwrap()),
        ("linked shim", |g, shim| {
            let real = g.path("real-shim");
            fs::rename(shim, &real).unwrap();
            std::os::unix::fs::symlink(&real, shim).unwrap();
        }),
        ("plain shim", |_, shim| {
            fs::set_permissions(shim, fs::Permissions::from_mode(0o600)).unwrap()
        }),
        ("no tmp", |g, _| {
            fs::remove_dir(g.path(files::TMP_DIR)).unwrap()
        }),
    ];
    for (label, break_it) in cases {
        let generation = Generation::direct("et-gate-ready");
        break_it(&generation, &shim(&generation));
        assert_eq!(
            launch(&generation.runtime).unwrap_err(),
            LaunchError::Drift(Drift::Generation),
            "{label}"
        );
    }
}

#[test]
fn ambient_drift_refuses_the_launch() {
    let generation = Generation::direct("et-gate-ambient");
    generation.fakes.set_effective(
        "hostname shell.example.com\nuser example\nport 22\nforwardagent no\n\
         localforward 127.0.0.1:9000 127.0.0.1:80\n",
    );
    let err = launch(&generation.runtime).unwrap_err();
    assert_eq!(err.exit_code(), 78);
    assert!(
        matches!(err, LaunchError::Ssh(GateError::Drift(_))),
        "{err:?}"
    );
}

#[test]
fn a_missing_runtime_cannot_launch() {
    let generation = Generation::direct("et-gate-runtime");
    let err = launch(&generation.runtime.join("missing")).unwrap_err();
    assert_eq!(err, LaunchError::Runtime);
    assert_eq!(err.exit_code(), 70);
}

#[test]
fn a_jump_route_launches_et_through_its_alias() {
    let generation = Generation::routed("et-gate-jump");
    let command = launch(&generation.runtime).unwrap();
    let argv = args(&command);
    assert_eq!(argv[..2], ["--jumphost", "jump"]);
    assert_eq!(argv.last().unwrap(), "edge-alias");
}

#[test]
fn jump_route_drift_refuses_the_launch() {
    let generation = Generation::routed("et-gate-jump-drift");
    generation.fakes.configure(
        "jump",
        &JUMP.replace("jump.example.net", "changed.example.net"),
    );
    let err = launch(&generation.runtime).unwrap_err();
    assert!(
        matches!(err, LaunchError::Ssh(GateError::Drift(_))),
        "{err:?}"
    );
}

#[test]
fn a_jump_selector_with_a_tab_is_generation_drift() {
    let generation = Generation::routed("et-gate-jump-tab");
    let route = generation.path(files::ROUTE);
    let text = fs::read_to_string(&route).unwrap();
    fs::write(
        &route,
        text.replace("jump-selector\tjump", "jump-selector\tju\tmp"),
    )
    .unwrap();
    assert_eq!(
        launch(&generation.runtime).unwrap_err(),
        LaunchError::Drift(Drift::Generation)
    );
}

// ---- bootstrap shim

#[test]
fn a_direct_bootstrap_runs_hardened_through_the_gate() {
    let generation = Generation::direct("et-shim-direct");
    let command = generation
        .shim(&["example@shell.example.com", "echo safe-bootstrap"])
        .unwrap();
    assert_eq!(command.get_program(), generation.fakes.ssh.as_os_str());
    assert_eq!(
        args(&command),
        hardened_then(&["example@shell.example.com", "echo safe-bootstrap"])
    );
}

#[test]
fn ambient_drift_refuses_the_bootstrap() {
    let generation = Generation::direct("et-shim-ambient");
    generation.fakes.set_effective(
        "hostname shell.example.com\nuser example\nport 22\nforwardagent no\n\
         localforward 127.0.0.1:9000 127.0.0.1:80\n",
    );
    let err = generation
        .shim(&["example@shell.example.com", "echo safe-bootstrap"])
        .unwrap_err();
    assert_eq!(err.exit_code(), 78);
    assert!(
        matches!(err, ShimError::Ssh(GateError::Drift(_))),
        "{err:?}"
    );
    let ambient = generation
        .path(files::AMBIENT_GATE)
        .join(ssh_gate::DRIFT_FILE);
    assert_eq!(fs::read_to_string(ambient).unwrap(), "ssh-config-drift\n");
}

#[test]
fn an_unknown_direct_shape_fails_before_the_gate() {
    let generation = Generation::direct("et-shim-shape");
    // Bash checked the shape before the plain configuration.
    generation.fakes.set_effective("remotecommand drifted\n");
    for list in [&["only"][..], &["a", "b", "c"], &[]] {
        let err = generation.shim(list).unwrap_err();
        assert_eq!(err, ShimError::Shape { routed: false }, "{list:?}");
        assert_eq!(err.exit_code(), 78);
        assert_eq!(err.to_string(), "unsupported stock ET SSH bootstrap shape");
    }
    assert!(
        !generation
            .path(files::AMBIENT_GATE)
            .join(ssh_gate::DRIFT_FILE)
            .exists()
    );
}

#[test]
fn unusable_bootstrap_files_fail_with_status_70() {
    for (name, contents) in [
        (files::SSH_ARGV, None),
        (files::SSH_ARGV, Some("")),
        (files::SSH_ARGV, Some("-T\n\n")),
        (files::TARGET, None),
        (files::ROUTE, None),
        (files::ROUTE, Some("target\tother\n")),
    ] {
        let generation = Generation::direct("et-shim-files");
        let path = generation.path(name);
        match contents {
            Some(text) => fs::write(&path, text).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let err = generation
            .shim(&["example@shell.example.com", "x"])
            .unwrap_err();
        assert_eq!(err, ShimError::Generation, "{name} {contents:?}");
        assert_eq!(err.exit_code(), 70);
    }
}

#[test]
fn a_jump_destination_call_uses_the_bootstrap_gate() {
    let generation = Generation::routed("et-shim-jump-destination");
    let call = [
        "-J",
        "jumper@jump.example.net",
        "example@edge-alias",
        "echo destination-bootstrap",
    ];
    let command = generation.shim(&call).unwrap();
    assert_eq!(args(&command), hardened_then(&call));
}

#[test]
fn a_jump_relay_call_uses_the_jump_gate() {
    let generation = Generation::routed("et-shim-jump-relay");
    let call = ["jumper@jump.example.net", "echo jump-relay"];
    let command = generation.shim(&call).unwrap();
    assert_eq!(args(&command), hardened_then(&call));
}

#[test]
fn an_unexpected_jump_shape_fails_closed() {
    let generation = Generation::routed("et-shim-jump-shape");
    for call in [
        &["-J", "attacker.example.net", "example@edge-alias", "x"][..],
        &["-J", "jumper@jump.example.net", "other@edge-alias", "x"],
        &["-J", "jumper@jump.example.net", "example@edge-alias", ""],
        &["-X", "jumper@jump.example.net", "example@edge-alias", "x"],
        &["jumper@jump.example.net", ""],
        &["example@edge-alias", "x"],
        &["jumper@jump.example.net"],
    ] {
        let err = generation.shim(call).unwrap_err();
        assert_eq!(err, ShimError::Shape { routed: true }, "{call:?}");
        assert_eq!(err.to_string(), "unsupported stock ET ProxyJump SSH shape");
    }
}

#[test]
fn route_drift_fails_every_jump_call() {
    let calls: [&[&str]; 2] = [
        &["-J", "jumper@jump.example.net", "example@edge-alias", "x"],
        &["jumper@jump.example.net", "x"],
    ];
    for call in calls {
        let generation = Generation::routed("et-shim-target-drift");
        generation.fakes.configure(
            "edge-alias",
            &TARGET.replace("proxyjump jump", "proxyjump changed"),
        );
        let err = generation.shim(call).unwrap_err();
        assert!(
            matches!(err, ShimError::Ssh(GateError::Drift(_))),
            "{call:?}"
        );

        let generation = Generation::routed("et-shim-jump-drift");
        generation.fakes.configure(
            "jump",
            &JUMP.replace("jump.example.net", "changed.example.net"),
        );
        let err = generation.shim(call).unwrap_err();
        assert!(
            matches!(err, ShimError::Ssh(GateError::Drift(_))),
            "{call:?}"
        );
    }
}
