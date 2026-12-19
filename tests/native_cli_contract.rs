//! Black-box CLI checks that must also work without tmux installed.

use fwdports::fileio::publish_private;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Output};

fn binary() -> PathBuf {
    std::env::var_os("FWDPORTS_TEST_CLI")
        .or_else(|| option_env!("CARGO_BIN_EXE_fwdports").map(Into::into))
        .map(PathBuf::from)
        .expect("build the fwdports binary target or set FWDPORTS_TEST_CLI")
        .canonicalize()
        .expect("find the native fwdports test binary")
}

fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn informational_commands_do_not_need_user_state() {
    let binary = binary();
    let query = |arg: &str| stdout(Command::new(&binary).env_clear().arg(arg).output().unwrap());
    let help = query("--help");
    for command in ["fwdports [start]", "fwdports status", "fwdports inspect"] {
        assert!(help.contains(command), "{help}");
    }
    let version = option_env!("FWDPORTS_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
    assert_eq!(query("--version"), format!("fwdports {version}\n"));
    assert_eq!(query("--driver-api-version"), "1\n");
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(name: &str) -> Scratch {
    let test_exe = std::env::current_exe().unwrap();
    let base = std::env::var_os("FWDPORTS_TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| test_exe.parent().unwrap().to_owned());
    let root = base.join(format!("fp-{name}-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    DirBuilder::new()
        .mode(0o700)
        .create(root.join("empty-bin"))
        .unwrap();
    Scratch(root)
}

fn isolated(scratch: &Scratch) -> Command {
    // Do not let inherited environment or an installed tmux make this test
    // accidentally succeed by observing real user state.
    let mut cli = Command::new(binary());
    cli.env_clear()
        .env("HOME", &scratch.0)
        .env("XDG_CONFIG_HOME", scratch.0.join("config"))
        .env("XDG_STATE_HOME", scratch.0.join("state"))
        .env("FWDPORTS_TMUX_SOCKET", scratch.0.join("socket"))
        .env("TMPDIR", &scratch.0)
        .env("PATH", scratch.0.join("empty-bin"));
    cli
}

#[test]
fn inspect_stopped_is_complete_even_without_tmux() {
    let scratch = scratch("inspect");
    let output = stdout(isolated(&scratch).arg("inspect").output().unwrap());
    assert_eq!(
        output,
        "fwdports inspect\n  overall: stopped\n  active generation: none\n"
    );
}

const ROUTE: &str = "profile default\nleg web\nset web host web.example\n\
    profile access\nleg link et\nset link host gateway.example\n\
    set link local-forward 127.0.0.1:10022:127.0.0.1:22\ncheck link loopback 10022\n";

#[test]
fn et_route_reads_nondefault_inherited_config_without_runtime_or_tools() {
    let scratch = scratch("route");
    let dir = scratch.0.join("config/fwdports");
    // A permissive caller umask must not turn this into a trust failure.
    DirBuilder::new()
        .mode(0o700)
        .recursive(true)
        .create(&dir)
        .unwrap();
    publish_private(
        &dir.join("tunnels.conf"),
        format!("{ROUTE}set link port 4207\nprofile child extends access\n").as_bytes(),
    )
    .unwrap();
    let output = isolated(&scratch)
        .args(["--et-route", "10022"])
        .output()
        .unwrap();
    assert_eq!(stdout(output), "gateway.example\t4207\n");
    // Only the original empty PATH and configuration directories remain.
    assert_eq!(fs::read_dir(&scratch.0).unwrap().count(), 2);
}

#[test]
fn et_route_uses_the_default_server_port_and_checks_explicit_config_trust() {
    let scratch = scratch("explicit");
    let file = scratch.0.join("routes.conf");
    publish_private(
        &file,
        ROUTE.replace("127.0.0.1:22", "localhost:8022").as_bytes(),
    )
    .unwrap();
    let mut query = isolated(&scratch);
    query.args(["--et-route", "10022", "--config"]).arg(&file);
    assert_eq!(stdout(query.output().unwrap()), "gateway.example\t2022\n");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o666)).unwrap();
    let result = query.output().unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("untrusted path"));
}

#[test]
fn et_route_refuses_to_guess_the_destination() {
    let scratch = scratch("refuse");
    let file = scratch.0.join("routes.conf");
    let failure = |config: &str| {
        publish_private(&file, config.as_bytes()).unwrap();
        let result = isolated(&scratch)
            .args(["--et-route", "10022", "--config"])
            .arg(&file)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(1), "{config}\n{result:?}");
        assert!(result.stdout.is_empty(), "{config}\n{result:?}");
        assert!(!result.stderr.is_empty());
        String::from_utf8(result.stderr).unwrap()
    };
    for config in [
        format!("{ROUTE}profile child extends access\nset link host other.example\n"),
        format!("{ROUTE}profile child extends access\nset link port 4207\n"),
        format!("{ROUTE}profile other\nleg x\nset x local-forward 10022:localhost:22\n"),
        format!(
            "{ROUTE}profile child extends access\nreset link\nset link host gateway.example\n\
            set link local-forward 127.0.0.1:10022:127.0.0.1:6000\ncheck link loopback 10022\n"
        ),
    ] {
        assert!(failure(&config).contains("ambiguous"), "{config}");
    }
    for config in [
        ROUTE.replace("10022", "10023"),
        ROUTE.replace("link et", "link ettun"),
        ROUTE.replace("127.0.0.1:22", "other.example:22"),
        ROUTE
            .replace("127.0.0.1:10022", "0.0.0.0:10022")
            .replace("loopback", "tcp 0.0.0.0"),
    ] {
        assert!(failure(&config).contains("no ET route"), "{config}");
    }
    for config in [
        format!("{ROUTE}profile broken extends missing\n"),
        format!("{ROUTE}set link port 65536\n"),
        ROUTE.replace("gateway.example", "gateway.example:9999"),
        ROUTE.replace("check link loopback 10022", "set link port 4207"),
        ROUTE.replace("127.0.0.1:10022", "10022"),
    ] {
        assert!(!failure(&config).contains("no ET route"), "{config}");
    }
}

#[test]
fn et_route_accepts_only_a_canonical_port_and_optional_config() {
    for args in [
        &[][..],
        &["0"],
        &["01"],
        &["65536"],
        &["22", "--force"],
        &["22", "--config"],
        &["22", "--profile", "default"],
    ] {
        let result = Command::new(binary())
            .env_clear()
            .arg("--et-route")
            .args(args)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(64), "{args:?}\n{result:?}");
        assert!(result.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&result.stderr).contains("unknown option"));
    }
}
