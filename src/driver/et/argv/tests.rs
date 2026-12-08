//! ET argv tests, porting `test/et-driver-test`'s `argv_case`,
//! `invalid_records_case`, `overflow_records_case`, and
//! `target_grammar_case`.

use super::*;
use crate::driver::et::tests::{check, id, other_leg, records, set};
use crate::driver::tests::{Bin, chmod};
use crate::test_support::test_dir;
use std::path::PathBuf;

const HUGE: &str = "18446744073709551617";

/// A private runtime directory and the log directory ET would use in it.
fn log_dir(name: &str) -> (PathBuf, PathBuf) {
    let runtime = std::fs::canonicalize(test_dir(name)).unwrap();
    chmod(&runtime, 0o700);
    let log = runtime.join("et-log");
    (runtime, log)
}

/// Whether `record` sets a key `matches` accepts.
fn keyed(record: &Record, matches: impl Fn(&str) -> bool) -> bool {
    matches!(record, Record::Set { key, .. } if matches(key.as_str()))
}

fn edge(records: &[Record], log: &Path) -> Result<Launch<OsString>, ArgvError> {
    build(records, &id("edge"), None, log)
}

fn err(records: &[Record]) -> ArgvError {
    let (_runtime, log) = log_dir("et-argv-err");
    edge(records, &log).unwrap_err()
}

/// `records(18080)` with each record whose key is `key` replaced by
/// `value`.
fn with(key: &str, value: &str) -> Vec<Record> {
    records(18080)
        .into_iter()
        .map(|record| match &record {
            Record::Set { key: k, .. } if k.as_str() == key => set(key, value),
            _ => record,
        })
        .collect()
}

#[test]
fn every_option_passed_is_a_probed_capability() {
    // `resolve` refuses a client whose help lacks one, so an option added
    // here without probing for it would reach an ET that ignores it.
    let (_runtime, log) = log_dir("et-argv-capabilities");
    let launch = edge(&records(18080), &log).unwrap();
    let options = launch
        .argv
        .iter()
        .filter_map(|a| a.to_str())
        .filter(|a| a.starts_with("--"))
        .map(|a| a.split('=').next().unwrap());
    for option in options.chain(["--jumphost"]) {
        assert!(
            crate::driver::et::CAPABILITIES.contains(&option),
            "{option}"
        );
    }
}

#[test]
fn other_legs_records_are_ignored() {
    let (_runtime, log) = log_dir("et-argv-other-leg");
    let alone = edge(&records(18080), &log).unwrap();
    let mut shared = records(18080);
    shared.extend(other_leg(18081));
    assert_eq!(edge(&shared, &log).unwrap(), alone);
}

#[test]
fn a_direct_host_profile_has_the_fixed_options_and_its_forwards() {
    let (_runtime, log) = log_dir("et-argv");
    let launch = build(
        &records(18080),
        &id("edge"),
        Some("replacement.example.com"),
        &log,
    )
    .unwrap();
    let log_text = log.to_str().unwrap();
    let want = [
        "--no-terminal",
        "--logdir",
        log_text,
        "--logtostdout",
        "--telemetry=false",
        "--port",
        "2202",
        "--tunnel",
        "127.0.0.1:18080:127.0.0.1:8080",
        "--reversetunnel",
        "127.0.0.1:19090:127.0.0.1:9090",
    ];
    assert_eq!(launch.argv, want);
    assert_eq!(launch.target, "replacement.example.com");
    let meta = fs::symlink_metadata(&log).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.permissions().mode() & 0o777, 0o700);
}

#[test]
fn the_host_is_the_target_without_an_override() {
    let (_runtime, log) = log_dir("et-argv-host");
    for target_override in [None, Some("")] {
        let launch = build(&records(18080), &id("edge"), target_override, &log).unwrap();
        assert_eq!(launch.target, "shell.example.com");
    }
}

#[test]
fn options_left_out_are_not_passed() {
    let (_runtime, log) = log_dir("et-argv-minimal");
    let records: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !matches!(r, Record::Set { key, .. } if matches!(key.as_str(), "port" | "local-forward")))
        .collect();
    let launch = edge(&records, &log).unwrap();
    assert_eq!(
        launch.argv[5..],
        ["--reversetunnel", "127.0.0.1:19090:127.0.0.1:9090"]
    );
}

#[test]
fn a_remote_forward_alone_needs_no_check() {
    let (_runtime, log) = log_dir("et-argv-remote");
    let records: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !(matches!(r, Record::Check(_)) || keyed(r, |k| k == "local-forward")))
        .collect();
    assert!(edge(&records, &log).is_ok());
}

#[test]
fn an_existing_private_log_directory_is_reused() {
    let (_runtime, log) = log_dir("et-argv-log-reuse");
    fs::create_dir(&log).unwrap();
    chmod(&log, 0o755);
    edge(&records(18080), &log).unwrap();
    let mode = fs::metadata(&log).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
}

#[test]
// APFS rejects non-UTF-8 directory names before the application can use them.
// The gate's raw-argument test exercises byte preservation on macOS too.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn a_non_utf8_log_path_is_created_and_published_byte_for_byte() {
    use std::ffi::OsStr;
    let (runtime, _) = log_dir("et-argv-raw-path");
    let log = runtime.join(OsStr::from_bytes(b"log-\xff"));
    let argv = runtime.join("argv");
    edge(&records(18080), &log)
        .unwrap()
        .publish(&argv, &runtime.join("target"))
        .unwrap();
    assert_eq!(
        fs::read(argv).unwrap().split(|&b| b == b'\n').nth(2),
        Some(log.as_os_str().as_bytes())
    );
    assert!(log.is_dir());
}

#[test]
fn a_repeated_local_forward_is_refused() {
    let mut records = records(18080);
    records.push(set("local-forward", "127.0.0.1:18081:127.0.0.1:8081"));
    assert_eq!(
        err(&records).to_string(),
        "ET supports at most one local-forward per leg"
    );
}

#[test]
fn a_repeated_remote_forward_is_refused() {
    let mut records = records(18080);
    records.push(set("remote-forward", "127.0.0.1:19091:127.0.0.1:9091"));
    assert_eq!(
        err(&records).to_string(),
        "ET supports at most one remote-forward per leg"
    );
}

#[test]
fn a_malformed_repeat_reports_its_syntax_first() {
    // Bash checked each forward's syntax before counting it.
    let mut records = records(18080);
    records.push(set("local-forward", "18081:127.0.0.1:8081"));
    assert_eq!(
        err(&records).to_string(),
        "ET local-forward must use four-part network syntax"
    );
}

#[test]
fn an_ssh_only_key_is_unknown() {
    let mut records = records(18080);
    records.push(set("identity-file", "/tmp/id"));
    assert_eq!(
        err(&records).to_string(),
        "unknown ET key for leg edge: identity-file"
    );
}

#[test]
fn a_bad_record_is_reported_before_the_driver() {
    let mut records = with("local-forward", "18080:8080");
    records.push(Record::Leg {
        leg: id("edge"),
        driver: id("ssh"),
    });
    assert!(matches!(
        err(&records),
        ArgvError::Forward(ForwardKind::Local)
    ));
}

#[test]
fn another_driver_is_not_et() {
    let mut records = records(18080);
    records.push(Record::Leg {
        leg: id("edge"),
        driver: id("ssh"),
    });
    assert_eq!(err(&records).to_string(), "leg is not an ET driver: edge");
}

#[test]
fn a_host_port_shorthand_names_the_port_key() {
    for host in ["shell.example.com:2022", "user@shell.example.com:2022"] {
        assert_eq!(
            err(&with("host", host)).to_string(),
            "use the separate port key for ET server ports",
            "{host}"
        );
    }
}

#[test]
fn an_unsafe_or_missing_host_names_the_leg() {
    for host in ["2001:db8::1", "[::1]", "a/b", "a:b:", "@host"] {
        assert_eq!(
            err(&with("host", host)).to_string(),
            "ET host is missing or unsafe for leg edge",
            "{host}"
        );
    }
    let records: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !matches!(r, Record::Set { key, .. } if key.as_str() == "host"))
        .collect();
    assert!(matches!(err(&records), ArgvError::UnsafeHost(_)));
}

#[test]
fn a_two_part_forward_needs_the_four_part_form() {
    assert_eq!(
        err(&with("remote-forward", "19090:9090")).to_string(),
        "ET remote-forward must use four-part network syntax"
    );
}

#[test]
fn an_unchecked_local_forward_is_refused() {
    let records: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !matches!(r, Record::Check(_)))
        .collect();
    assert_eq!(
        err(&records).to_string(),
        "ET local-forward for leg edge requires a matching check"
    );
}

#[test]
fn only_a_check_of_the_bound_address_counts() {
    let base: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !matches!(r, Record::Check(_)))
        .collect();
    let other_leg = Record::Check(crate::config::Check {
        leg: id("other"),
        ..match check("127.0.0.1", 18080) {
            Record::Check(c) => c,
            _ => unreachable!(),
        }
    });
    for wrong in [
        check("127.0.0.1", 18081),
        check("localhost", 18080),
        other_leg,
    ] {
        let mut records = base.clone();
        records.push(wrong);
        assert!(matches!(err(&records), ArgvError::UncheckedForward(_)));
    }
    let mut tcp = base.clone();
    tcp.push(Record::Check(crate::config::Check {
        kind: crate::config::CheckKind::Tcp,
        ..match check("127.0.0.1", 18080) {
            Record::Check(c) => c,
            _ => unreachable!(),
        }
    }));
    let (_runtime, log) = log_dir("et-argv-tcp-check");
    assert!(edge(&tcp, &log).is_ok());
}

#[test]
fn server_ports_are_bounded_decimal() {
    for port in [HUGE, "0", "65536", "065", "+80", "80a", "123456"] {
        assert_eq!(
            err(&with("port", port)).to_string(),
            "ET port is invalid for leg edge",
            "{port}"
        );
    }
    let (_runtime, log) = log_dir("et-argv-port-max");
    assert!(edge(&with("port", "65535"), &log).is_ok());
}

#[test]
fn a_huge_forward_port_is_not_the_four_part_form() {
    let records = with("local-forward", &format!("127.0.0.1:{HUGE}:127.0.0.1:8080"));
    assert_eq!(
        err(&records).to_string(),
        "ET local-forward must use four-part network syntax"
    );
}

#[test]
fn a_profile_without_forwards_is_refused() {
    let records: Vec<Record> = records(18080)
        .into_iter()
        .filter(|r| !(matches!(r, Record::Check(_)) || keyed(r, |k| k.ends_with("forward"))))
        .collect();
    assert_eq!(
        err(&records).to_string(),
        "ET leg requires a local or remote forward: edge"
    );
}

#[test]
fn the_log_parent_must_be_a_real_directory() {
    let bin = Bin::new("et-argv-log-parent");
    let linked = bin.root.join("linked");
    std::os::unix::fs::symlink(&bin.root, &linked).unwrap();
    for log in [
        PathBuf::from("relative/et-log"),
        bin.root.join("missing/et-log"),
        linked.join("et-log"),
        PathBuf::from("/et-log-at-root"),
    ] {
        let err = edge(&records(18080), &log).unwrap_err();
        assert_eq!(err.to_string(), "ET log parent is unavailable", "{log:?}");
    }
}

#[test]
fn the_log_path_must_be_a_real_directory() {
    let (runtime, log) = log_dir("et-argv-log-path");
    fs::write(&log, "").unwrap();
    assert_eq!(
        edge(&records(18080), &log).unwrap_err().to_string(),
        "ET log path is not a private directory"
    );
    fs::remove_file(&log).unwrap();
    let elsewhere = runtime.join("elsewhere");
    fs::create_dir(&elsewhere).unwrap();
    std::os::unix::fs::symlink(&elsewhere, &log).unwrap();
    assert!(matches!(
        edge(&records(18080), &log).unwrap_err(),
        ArgvError::LogPath
    ));
}

#[test]
fn a_log_path_that_is_not_one_line_is_refused() {
    let (runtime, _) = log_dir("et-argv-log-line");
    let log = runtime.join("et\tlog");
    assert!(matches!(
        edge(&records(18080), &log).unwrap_err(),
        ArgvError::UnrecordableLog
    ));
    assert!(!log.exists());
}

// ---- forward grammar

#[test]
fn forwards_are_four_explicit_network_fields() {
    assert_eq!(
        forward("127.0.0.1:18080:db.internal:5432"),
        Some(Forward {
            bind_host: "127.0.0.1",
            bind_port: 18080,
            host: "db.internal",
            port: 5432,
        })
    );
    // A bracketed address holds only hex digits, colons, dots, and `%`,
    // so a scope must be numeric.
    let v6 = forward("[::1]:8080:[fe80::1%2]:80").unwrap();
    assert_eq!((v6.bind_host, v6.host), ("[::1]", "[fe80::1%2]"));
    assert_eq!(forward("[::1]:8080:[fe80::1%eth0]:80"), None);
    assert!(forward("localhost:65535:h-o%s.t:1").is_some());
}

#[test]
fn other_forward_forms_are_refused() {
    for spec in [
        "18080:8080",
        "18080:host:8080",
        "-a:1:b:2",
        "a:1:b:2:c",
        "a:0:b:2",
        "a:1:b:65536",
        "a:01:b:2",
        "a:1-2:b:3",
        "[]:1:b:2",
        "[::1:1:b:2",
        "[g::1]:1:b:2",
        "a b:1:b:2",
        "/tmp/sock:1:b:2",
        ":1:b:2",
        "a:1:b:",
        "",
    ] {
        assert_eq!(forward(spec), None, "{spec}");
    }
}

#[test]
fn targets_are_one_user_and_a_host_without_colons() {
    for ok in [
        "shell.example.com",
        "example@shell.example.com",
        "edge-alias",
        "a_b%c",
    ] {
        assert!(safe_target(ok), "{ok}");
    }
    for bad in [
        "",
        "2001:db8::1",
        "2001:0db8:0000:0000:0000:0000:0000:0001:2022",
        "host:22",
        "[::1]",
        "host]",
        "@host",
        "a@b@c",
        "user@",
        "-host",
        "a/b",
    ] {
        assert!(!safe_target(bad), "{bad}");
    }
}
