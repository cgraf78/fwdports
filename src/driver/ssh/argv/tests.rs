//! SSH argv tests, including `test/ssh-driver-test`
//! `lifecycle_options_case` and `three_part_forward_case` (argv half).

use super::*;
use crate::config::Value;
use crate::driver::tests::Bin;
use std::os::unix::fs::PermissionsExt;

fn id(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

fn leg(driver: &str) -> Record {
    Record::Leg {
        leg: id("web"),
        driver: id(driver),
    }
}

fn set(key: &str, value: &str) -> Record {
    Record::Set {
        leg: id("web"),
        key: id(key),
        value: Value::parse(value).unwrap(),
    }
}

fn web(records: &[Record]) -> Result<Launch, ArgvError> {
    build(records, &id("web"), None)
}

fn basic() -> Vec<Record> {
    vec![
        leg("ssh"),
        set("host", "shell.example.com"),
        set("local-forward", "127.0.0.1:8080:127.0.0.1:8080"),
    ]
}

/// Whether `needle` appears as consecutive elements of `argv`.
fn has(argv: &[String], needle: &[&str]) -> bool {
    argv.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn lifecycle_options_come_first() {
    let mut records = basic();
    records.push(set("server-alive-interval", "15"));
    let launch = web(&records).unwrap();
    let argv = &launch.argv;
    assert_eq!(&argv[..FIXED.len()], FIXED);
    assert!(has(argv, &["-L", "127.0.0.1:8080:127.0.0.1:8080"]));
    assert!(has(argv, &["-o", "ServerAliveInterval=15"]));
    assert!(!argv.iter().any(|a| a == "-f"), "never backgrounds itself");
    assert_eq!(launch.target, "shell.example.com");
    assert!(!argv.contains(&launch.target), "the target is separate");
}

#[test]
fn every_option_maps_in_order() {
    let mut records = basic();
    records.extend([
        set("remote-forward", "9090:127.0.0.1:90"),
        set("identity-file", "/home/me/.ssh/id_ed25519"),
        set("connect-timeout", "10"),
        set("server-alive-interval", "15"),
        set("server-alive-count-max", "3"),
        set("tcp-keep-alive", "no"),
        set("batch-mode", "yes"),
    ]);
    let launch = web(&records).unwrap();
    let tail: Vec<&str> = launch.argv[FIXED.len()..]
        .iter()
        .map(String::as_str)
        .collect();
    assert_eq!(
        tail,
        [
            "-L",
            "127.0.0.1:8080:127.0.0.1:8080",
            "-R",
            "9090:127.0.0.1:90",
            "-i",
            "/home/me/.ssh/id_ed25519",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=15",
            "-o",
            "ServerAliveCountMax=3",
            "-o",
            "TCPKeepAlive=no",
            "-o",
            "BatchMode=yes",
        ]
    );
}

#[test]
fn three_part_forward_is_kept_verbatim() {
    let records = [
        leg("ssh"),
        set("host", "shell.example.com"),
        set("local-forward", "8080:127.0.0.1:80"),
    ];
    assert!(has(
        &web(&records).unwrap().argv,
        &["-L", "8080:127.0.0.1:80"]
    ));
}

#[test]
fn every_forward_keeps_its_record_order() {
    let mut records = basic();
    records.push(set("local-forward", "8081:h:81"));
    let argv = web(&records).unwrap().argv;
    assert!(has(
        &argv,
        &["-L", "127.0.0.1:8080:127.0.0.1:8080", "-L", "8081:h:81"]
    ));
}

#[test]
fn autossh_legs_share_the_argv() {
    let mut records = basic();
    records[0] = leg("autossh");
    assert_eq!(web(&records).unwrap().argv, web(&basic()).unwrap().argv);
}

#[test]
fn the_last_setting_of_a_key_wins() {
    let mut records = basic();
    records.extend([set("connect-timeout", "5"), set("connect-timeout", "9")]);
    let argv = web(&records).unwrap().argv;
    assert!(has(&argv, &["-o", "ConnectTimeout=9"]));
    assert!(!has(&argv, &["-o", "ConnectTimeout=5"]));
}

#[test]
fn other_legs_are_ignored() {
    let mut records = basic();
    records.push(Record::Set {
        leg: id("other"),
        key: id("unknown-key"),
        value: Value::parse("x").unwrap(),
    });
    assert!(web(&records).is_ok());
}

#[test]
fn override_replaces_the_host() {
    let launch = build(&basic(), &id("web"), Some("jump.example.net")).unwrap();
    assert_eq!(launch.target, "jump.example.net");
}

#[test]
fn empty_override_falls_back_to_the_host() {
    let launch = build(&basic(), &id("web"), Some("")).unwrap();
    assert_eq!(launch.target, "shell.example.com");
}

#[test]
fn override_is_held_to_the_same_grammar() {
    let err = build(&basic(), &id("web"), Some("-oProxyCommand=x")).unwrap_err();
    assert_eq!(err, ArgvError::UnsafeHost(id("web")));
}

#[test]
fn missing_host_is_refused() {
    let records = [leg("ssh"), set("local-forward", "8080:h:80")];
    let err = web(&records).unwrap_err();
    assert_eq!(err.to_string(), "SSH host is missing or unsafe for leg web");
}

#[test]
fn host_with_a_slash_is_refused() {
    let records = [
        leg("ssh"),
        set("host", "a/b"),
        set("local-forward", "8080:h:80"),
    ];
    assert_eq!(web(&records), Err(ArgvError::UnsafeHost(id("web"))));
}

#[test]
fn forward_without_a_colon_is_refused() {
    let mut records = basic();
    records.push(set("local-forward", "8080"));
    let err = web(&records).unwrap_err();
    assert_eq!(err.to_string(), "unsafe local-forward for leg web");
}

#[test]
fn socket_forward_is_refused() {
    let mut records = basic();
    records.push(set("remote-forward", "/tmp/s:127.0.0.1:80"));
    let err = web(&records).unwrap_err();
    assert_eq!(err.to_string(), "unsafe remote-forward for leg web");
}

#[test]
fn unknown_key_is_refused() {
    let mut records = basic();
    records.push(set("proxy-command", "x"));
    let err = web(&records).unwrap_err();
    assert_eq!(
        err.to_string(),
        "unknown SSH key for leg web: proxy-command"
    );
}

#[test]
fn a_bad_key_is_reported_before_the_driver() {
    let records = [leg("et"), set("proxy-command", "x")];
    assert!(matches!(web(&records), Err(ArgvError::UnknownKey(..))));
}

#[test]
fn non_ssh_driver_is_refused() {
    let mut records = basic();
    records[0] = leg("et");
    let err = web(&records).unwrap_err();
    assert_eq!(err.to_string(), "leg is not an SSH driver: web");
}

#[test]
fn undeclared_leg_is_refused() {
    assert_eq!(web(&basic()[1..]), Err(ArgvError::NotSsh(id("web"))));
}

#[test]
fn leg_without_forwards_is_refused() {
    let records = [leg("ssh"), set("host", "shell.example.com")];
    let err = web(&records).unwrap_err();
    assert_eq!(
        err.to_string(),
        "SSH leg requires a local or remote forward: web"
    );
}

#[test]
fn remote_forward_alone_suffices() {
    let records = [
        leg("ssh"),
        set("host", "shell.example.com"),
        set("remote-forward", "9090:127.0.0.1:90"),
    ];
    assert!(web(&records).is_ok());
}

#[test]
fn non_decimal_number_is_refused() {
    for key in [
        "connect-timeout",
        "server-alive-interval",
        "server-alive-count-max",
    ] {
        let mut records = basic();
        records.push(set(key, "1.5"));
        let err = web(&records).unwrap_err();
        assert_eq!(
            err.to_string(),
            "SSH numeric option is invalid for leg web",
            "{key}"
        );
    }
}

#[test]
fn non_boolean_is_refused() {
    for key in ["tcp-keep-alive", "batch-mode"] {
        let mut records = basic();
        records.push(set(key, "true"));
        let err = web(&records).unwrap_err();
        assert_eq!(
            err.to_string(),
            "SSH boolean option is invalid for leg web",
            "{key}"
        );
    }
}

#[test]
fn safe_target_grammar() {
    for ok in ["host", "user@host", "[::1]", "fe80::1%eth0", "a.b-c_d"] {
        assert!(safe_target(ok), "{ok}");
    }
    for bad in ["", "-host", "a b", "a/b", "a;b", "$HOME", "a\tb"] {
        assert!(!safe_target(bad), "{bad}");
    }
}

#[test]
fn publication_writes_target_then_argv() {
    let bin = Bin::new("ssh-argv-publish");
    let launch = web(&basic()).unwrap();
    let (argv, target) = (bin.root.join("ssh-argv"), bin.root.join("ssh-target"));
    launch.publish(&argv, &target).unwrap();
    let mut want = launch.argv.join("\n");
    want.push('\n');
    assert_eq!(fs::read_to_string(&argv).unwrap(), want);
    assert_eq!(fs::read_to_string(&target).unwrap(), "shell.example.com\n");
    for path in [&argv, &target] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn failed_target_publication_publishes_no_argv() {
    let bin = Bin::new("ssh-argv-target-fails");
    let launch = web(&basic()).unwrap();
    let target = bin.root.join("ssh-target");
    fs::create_dir(&target).unwrap();
    let argv = bin.root.join("ssh-argv");
    assert!(launch.publish(&argv, &target).is_err());
    assert!(!argv.exists(), "the completion marker came first");
}

#[test]
fn failed_argv_publication_removes_the_target() {
    let bin = Bin::new("ssh-argv-publish-fail");
    let launch = web(&basic()).unwrap();
    let argv = bin.root.join("ssh-argv");
    fs::create_dir(&argv).unwrap();
    let target = bin.root.join("ssh-target");
    assert!(launch.publish(&argv, &target).is_err());
    assert!(!target.exists(), "a partial launch was left");
}

#[test]
fn the_last_leg_record_names_the_driver() {
    let mut records = basic();
    records.push(leg("autossh"));
    assert_eq!(driver(&records, &id("web")), Some(AUTOSSH));
    assert_eq!(driver(&records, &id("other")), None);
}
