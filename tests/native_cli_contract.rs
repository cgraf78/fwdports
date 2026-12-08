//! Black-box CLI checks that must also work without tmux installed.

use std::fs::{self, DirBuilder};
use std::os::unix::fs::DirBuilderExt;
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

#[test]
fn inspect_stopped_is_complete_even_without_tmux() {
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let test_exe = std::env::current_exe().unwrap();
    let base = std::env::var_os("FWDPORTS_TEST_TMPDIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| test_exe.parent().unwrap().to_owned());
    let root = base.join(format!("fp-inspect-{}", std::process::id()));
    DirBuilder::new().mode(0o700).create(&root).unwrap();
    let scratch = Scratch(root);
    // Do not let inherited environment or an installed tmux make this test
    // accidentally succeed by observing real user state.
    let empty_bin = scratch.0.join("empty-bin");
    fs::create_dir(&empty_bin).unwrap();
    let output = stdout(
        Command::new(binary())
            .env_clear()
            .env("HOME", &scratch.0)
            .env("XDG_CONFIG_HOME", scratch.0.join("config"))
            .env("XDG_STATE_HOME", scratch.0.join("state"))
            .env("FWDPORTS_TMUX_SOCKET", scratch.0.join("socket"))
            .env("PATH", empty_bin)
            .arg("inspect")
            .output()
            .unwrap(),
    );
    assert_eq!(
        output,
        "fwdports inspect\n  overall: stopped\n  active generation: none\n"
    );
}
