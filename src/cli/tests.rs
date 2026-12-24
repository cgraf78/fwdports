use super::*;
use crate::test_support::test_dir;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::Path;

fn args(values: &[&str]) -> Result<Command, ParseError> {
    parse(values.iter().map(OsString::from))
}

fn start(values: &[&str]) -> StartOptions {
    let Command::Start(options) = args(values).unwrap() else {
        panic!("wanted start for {values:?}");
    };
    options
}

fn diagnostic(err: ParseError) -> Vec<u8> {
    assert_eq!(err.status(), 64);
    let mut bytes = Vec::new();
    err.write_diagnostic(&mut bytes).unwrap();
    bytes
}

#[test]
fn omitted_command_starts_the_default_profile() {
    let options = start(&[]);
    assert_eq!(options.profile, "default");
    assert_eq!(options.config, None);
    assert_eq!(options.target, None);
    assert!(!options.force);
    assert_eq!(start(&["start"]), options);
}

#[test]
fn implicit_start_uses_an_unrecognized_command_as_the_target() {
    let options = start(&["edge.example", "--force"]);
    assert_eq!(options.target.as_deref(), Some(OsStr::new("edge.example")));
    assert!(options.force);
}

#[test]
fn start_options_accept_any_order_and_last_value_wins() {
    let options = start(&[
        "start",
        "--config",
        "unused",
        "--profile",
        "first",
        "alice@example.net",
        "--force",
        "--profile",
        "last",
        "--config",
        "path with spaces",
    ]);
    assert_eq!(
        options.config.as_deref(),
        Some(Path::new("path with spaces"))
    );
    assert_eq!(options.profile, "last");
    assert_eq!(
        options.target.as_deref(),
        Some(OsStr::new("alice@example.net"))
    );
    assert!(options.force);
}

#[test]
fn a_value_is_consumed_even_if_it_looks_like_an_option() {
    let options = start(&["--profile", "--force", "--config", "--help"]);
    assert_eq!(options.profile, "--force");
    assert_eq!(options.config.as_deref(), Some(Path::new("--help")));
    assert!(!options.force);
}

#[test]
fn an_explicit_empty_value_is_not_a_missing_value() {
    let options = start(&["--profile", "", "--config", ""]);
    assert_eq!(options.profile, "");
    assert_eq!(options.config.as_deref(), Some(Path::new("")));
}

#[test]
fn leading_empty_positionals_do_not_claim_the_target() {
    assert_eq!(
        start(&["start", "", "", "edge"]).target,
        Some("edge".into())
    );
    assert_eq!(start(&[""]).target, None);
}

#[test]
fn each_additional_positional_after_a_target_is_rejected_even_empty() {
    for extra in ["second", ""] {
        assert_eq!(
            diagnostic(args(&["first", extra]).unwrap_err()),
            b"fwdports: only one target override is accepted\n"
        );
    }
}

#[test]
fn first_argument_selects_informational_output_without_inspecting_the_rest() {
    for (flag, info) in [
        ("--help", Info::Help),
        ("-h", Info::Help),
        ("--version", Info::Version),
        ("--driver-api-version", Info::DriverApiVersion),
    ] {
        assert_eq!(args(&[flag, "--profile"]).unwrap(), Command::Print(info));
    }
}

#[test]
fn non_start_commands_accept_no_arguments() {
    for (name, action) in [
        ("status", Action::Status),
        ("inspect", Action::Inspect),
        ("stop", Action::Stop),
        ("attach", Action::Attach),
    ] {
        assert_eq!(args(&[name]).unwrap(), Command::Action(action));
        assert_eq!(
            diagnostic(args(&[name, "--help"]).unwrap_err()),
            format!("fwdports: {name} accepts no arguments\n").into_bytes()
        );
    }
}

#[test]
fn recognized_informational_flags_are_not_start_options() {
    for flag in [
        "--help",
        "-h",
        "--version",
        "--driver-api-version",
        "--",
        "-",
    ] {
        assert_eq!(
            diagnostic(args(&["start", flag]).unwrap_err()),
            format!("fwdports: unknown option: {flag}\n").into_bytes()
        );
    }
}

#[test]
fn missing_flag_values_fail_in_argument_order() {
    assert_eq!(
        diagnostic(args(&["--profile"]).unwrap_err()),
        b"fwdports: --profile requires a value\n"
    );
    assert_eq!(
        diagnostic(args(&["--config"]).unwrap_err()),
        b"fwdports: --config requires a value\n"
    );
    assert_eq!(
        diagnostic(args(&["--bad", "--config"]).unwrap_err()),
        b"fwdports: unknown option: --bad\n"
    );
}

#[test]
fn argv_keeps_native_config_path_bytes() {
    let path = OsString::from_vec(b"config-\xff.conf".to_vec());
    let Command::Start(options) = parse(["--config".into(), path.clone()]).unwrap() else {
        panic!("wanted start");
    };
    assert_eq!(options.config, Some(PathBuf::from(path)));
}

#[test]
fn unknown_option_diagnostic_keeps_native_argument_bytes() {
    let option = OsString::from_vec(b"--\xff".to_vec());
    assert_eq!(
        diagnostic(parse([option]).unwrap_err()),
        b"fwdports: unknown option: --\xff\n"
    );
}

#[test]
fn help_output_is_exact() {
    let mut actual = Vec::new();
    Info::Help.write(&mut actual).unwrap();
    assert_eq!(
        actual,
        br#"Usage:
  fwdports [start] [TARGET] [--profile NAME] [--config FILE] [--force]
  fwdports repair LEG [TARGET] [--profile NAME] [--config FILE] [--force]
  fwdports --et-route PORT [--config FILE]
  fwdports status
  fwdports inspect
  fwdports stop
  fwdports attach
  fwdports --version
  fwdports --driver-api-version
  fwdports --help

Start or inspect one profile-driven set of port forwards in tmux.
OpenSSH is the default driver. The built-in autossh, Eternal Terminal (et),
and ettun drivers, and external drivers in
${XDG_CONFIG_HOME:-$HOME/.config}/fwdports/drivers.d/, are used only when
selected. Configuration defaults to
${XDG_CONFIG_HOME:-$HOME/.config}/fwdports/tunnels.conf.
"#
    );
}

#[test]
fn version_and_api_output_have_their_own_formats() {
    let mut actual = Vec::new();
    Info::Version.write(&mut actual).unwrap();
    assert_eq!(
        actual,
        format!("fwdports {}\n", env!("CARGO_PKG_VERSION")).into_bytes()
    );
    actual.clear();
    Info::DriverApiVersion.write(&mut actual).unwrap();
    assert_eq!(actual, b"1\n");
}

#[test]
fn absolute_xdg_config_home_takes_precedence() {
    let home = test_dir("cli-home");
    let xdg = home.join("alternate config");
    let paths = start(&[])
        .resolve_config(ConfigEnv {
            home: Some(home.as_os_str()),
            xdg_config_home: Some(xdg.as_os_str()),
        })
        .unwrap();
    assert_eq!(paths.root, xdg.join("fwdports"));
    assert_eq!(paths.file, xdg.join("fwdports/tunnels.conf"));
    assert_eq!(paths.allowed_root, home);
}

#[test]
fn relative_and_empty_xdg_config_home_fall_back_to_home() {
    let home = test_dir("cli-home");
    for xdg in [Some(OsStr::new("relative")), Some(OsStr::new("")), None] {
        let paths = start(&[])
            .resolve_config(ConfigEnv {
                home: Some(home.as_os_str()),
                xdg_config_home: xdg,
            })
            .unwrap();
        assert_eq!(paths.root, home.join(".config/fwdports"));
        assert_eq!(paths.file, home.join(".config/fwdports/tunnels.conf"));
        assert_eq!(paths.allowed_root, home);
    }
}

#[test]
fn explicit_config_changes_neither_trust_anchor() {
    let home = test_dir("cli-home");
    let xdg = home.join("alternate config");
    let config = "relative-override.conf";
    let paths = start(&["--config", config])
        .resolve_config(ConfigEnv {
            home: Some(home.as_os_str()),
            xdg_config_home: Some(xdg.as_os_str()),
        })
        .unwrap();
    assert_eq!(paths.file, Path::new(config));
    assert_eq!(paths.root, xdg.join("fwdports"));
    assert_eq!(paths.allowed_root, home);
}

#[test]
fn a_missing_config_root_is_reported_before_home_validation() {
    let err = start(&["--config", "/explicit"])
        .resolve_config(ConfigEnv {
            home: None,
            xdg_config_home: Some(OsStr::new("relative")),
        })
        .unwrap_err();
    assert_eq!(err.to_string(), "HOME or XDG_CONFIG_HOME must be absolute");
}

#[test]
fn absolute_xdg_config_still_requires_an_existing_home_anchor() {
    let home = test_dir("cli-home");
    let nonexistent = home.join("missing-home");
    let err = start(&[])
        .resolve_config(ConfigEnv {
            home: Some(nonexistent.as_os_str()),
            xdg_config_home: Some(OsStr::new("/explicit")),
        })
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "HOME must name an existing absolute directory"
    );
}

#[test]
fn repair_takes_a_leg_and_the_options_of_start() {
    let Command::Repair(leg, options) =
        args(&["repair", "web", "edge", "--profile", "demo", "--force"]).unwrap()
    else {
        panic!("wanted repair");
    };
    assert_eq!(leg, "web");
    assert_eq!(options, start(&["edge", "--profile", "demo", "--force"]));
    // An option is no leg, or a typo could replace the wrong one.
    for missing in [
        &["repair"][..],
        &["repair", ""],
        &["repair", "--force", "web"],
    ] {
        assert_eq!(
            diagnostic(args(missing).unwrap_err()),
            b"fwdports: repair requires a leg\n"
        );
    }
}
