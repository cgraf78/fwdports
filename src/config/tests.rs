//! Configuration parity tests.
//!
//! Cases named after a `test/config-test` case port that case. The rest pin
//! edge behavior observed from the Bash parser so the port matches it byte
//! for byte; tests marked "divergence" pin a fail-closed fix listed in
//! `docs/rust-port.md`.

use super::*;
use crate::test_support::test_dir;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

/// Resolve `profile` from `config` through the publishing entry point.
/// Returns the published text, or the diagnostic after checking that
/// nothing was published.
fn run(name: &str, config: &[u8], profile: &str) -> Result<String, String> {
    let dir = test_dir(name);
    let path = dir.join("tunnels.conf");
    let output = dir.join("resolved");
    fs::write(&path, config).unwrap();
    match resolve_to_file(&path, profile, &output) {
        Ok(()) => {
            assert_eq!(fs::metadata(&output).unwrap().mode() & 0o777, 0o600);
            Ok(fs::read_to_string(&output).unwrap())
        }
        Err(err) => {
            assert!(!output.exists(), "{name}: failure published output");
            let names: Vec<_> = fs::read_dir(&dir).unwrap().collect();
            assert_eq!(names.len(), 1, "{name}: failure left files behind");
            Err(err.to_string())
        }
    }
}

fn ok(name: &str, config: &str) -> String {
    run(name, config.as_bytes(), "demo").unwrap_or_else(|e| panic!("{name}: {e}"))
}

fn err(name: &str, config: &str) -> String {
    run(name, config.as_bytes(), "demo").expect_err(name)
}

/// The resolved body without its two header lines.
fn records(name: &str, config: &str) -> String {
    ok(name, config)
        .strip_prefix("version\t1\nprofile\tdemo\n")
        .expect("canonical header")
        .to_owned()
}

#[test]
fn minimal_profile() {
    let text = ok(
        "minimal",
        "profile demo\nleg web\nset web host shell.example.com\n\
         set web local-forward 127.0.0.1:8080:127.0.0.1:8080\n",
    );
    assert_eq!(
        text,
        "version\t1\nprofile\tdemo\nleg\tweb\tssh\nset\tweb\thost\tshell.example.com\n\
         set\tweb\tlocal-forward\t127.0.0.1:8080:127.0.0.1:8080\n"
    );
}

#[test]
fn published_examples_resolve_with_the_production_parser() {
    let config = include_bytes!("../../examples/tunnels.conf");
    for (profile, leg, driver) in [
        ("ssh-default", "web", "ssh"),
        ("ssh-resilient", "web", "autossh"),
        ("et-direct", "resilient", "et"),
        ("ettun-relay", "desktop", "ettun"),
        ("executable-driver", "demonstration", "example"),
    ] {
        let resolved = run(profile, config, profile)
            .unwrap_or_else(|error| panic!("example profile {profile} must resolve: {error}"));
        assert!(
            resolved
                .lines()
                .any(|row| row == format!("leg\t{leg}\t{driver}")),
            "{profile} selected the wrong driver: {resolved}"
        );
    }
}

#[test]
fn default_ssh() {
    assert_eq!(
        ok("implicit", "profile demo\nleg web\n"),
        ok("explicit", "profile demo\nleg web ssh\n")
    );
}

#[test]
fn unsafe_name() {
    assert_eq!(
        err("unsafe-name", "profile demo;touch\nleg web\n"),
        "config line 1: invalid profile record"
    );
}

#[test]
fn unsafe_value() {
    assert_eq!(
        err(
            "unsafe-value",
            "profile demo\nleg web\nset web host host.example.com;touch\n"
        ),
        "config line 3: invalid set record"
    );
}

#[test]
fn duplicate_record() {
    assert_eq!(
        err("duplicate-leg", "profile demo\nleg web\nleg web\n"),
        "config line 3: duplicate leg: web"
    );
}

#[test]
fn unknown_directive() {
    assert_eq!(
        err("unknown", "profile demo\nleg web\nlaunch web anything\n"),
        "config line 3: unknown directive"
    );
}

#[test]
fn extends_parent() {
    let config = "profile base\nleg web\nset web host shell.example.com\n\
                  set web local-forward 127.0.0.1:8080:127.0.0.1:8080\n\
                  profile child extends base\nset web server-alive-interval 15\n";
    assert_eq!(
        run("extends", config.as_bytes(), "child").unwrap(),
        "version\t1\nprofile\tchild\nleg\tweb\tssh\nset\tweb\thost\tshell.example.com\n\
         set\tweb\tlocal-forward\t127.0.0.1:8080:127.0.0.1:8080\n\
         set\tweb\tserver-alive-interval\t15\n"
    );
}

#[test]
fn reset_leg() {
    let config = "profile base\nleg web\nset web host old.example.com\n\
                  set web local-forward 127.0.0.1:8080:127.0.0.1:8080\n\
                  profile child extends base\nreset web\nset web host new.example.com\n\
                  set web remote-forward 127.0.0.1:9090:127.0.0.1:9090\n";
    assert_eq!(
        run("reset", config.as_bytes(), "child").unwrap(),
        "version\t1\nprofile\tchild\nleg\tweb\tssh\nset\tweb\thost\tnew.example.com\n\
         set\tweb\tremote-forward\t127.0.0.1:9090:127.0.0.1:9090\n"
    );
}

#[test]
fn reset_keeps_driver_and_other_legs() {
    let config = "profile base\nleg web et\nset web host h\ncheck web loopback 80\n\
                  failure web preserve\nleg db\nset db host d\n\
                  profile child extends base\nreset web\n";
    assert_eq!(
        run("reset-others", config.as_bytes(), "child").unwrap(),
        "version\t1\nprofile\tchild\nleg\tweb\tet\nleg\tdb\tssh\nset\tdb\thost\td\n"
    );
}

#[test]
fn inheritance_cycle() {
    assert_eq!(
        run(
            "cycle",
            b"profile one extends two\nprofile two extends one\n",
            "one"
        )
        .unwrap_err(),
        "profile inheritance cycle includes: one"
    );
}

#[test]
fn self_cycle() {
    assert_eq!(
        err("self-cycle", "profile demo extends demo\n"),
        "profile inheritance cycle includes: demo"
    );
}

/// A chain `p0 <- p1 <- ... <- pN`, so selecting `pN` takes N parent hops.
fn chain(n: usize) -> String {
    let mut config = String::from("profile p0\n");
    for i in 1..=n {
        config.push_str(&format!("profile p{i} extends p{}\n", i - 1));
    }
    config
}

#[test]
fn inheritance_depth() {
    assert_eq!(
        run("depth", chain(21).as_bytes(), "p21").unwrap_err(),
        "profile inheritance exceeds depth 20: p0"
    );
}

#[test]
fn inheritance_depth_twenty_hops_is_accepted() {
    assert!(run("depth-ok", chain(20).as_bytes(), "p20").is_ok());
}

#[test]
fn inheritance_depth_wins_over_cycle() {
    // p0 extends p21 closes a 22-profile cycle; the walk reaches depth 21
    // before it revisits p21, so depth is reported.
    let config = chain(21).replacen("profile p0\n", "profile p0 extends p21\n", 1);
    assert_eq!(
        run("depth-cycle", config.as_bytes(), "p21").unwrap_err(),
        "profile inheritance exceeds depth 20: p0"
    );
}

#[test]
fn inheritance_depth_wins_over_missing_parent() {
    let config = chain(21).replacen("profile p0\n", "profile p0 extends nope\n", 1);
    assert_eq!(
        run("depth-missing", config.as_bytes(), "p21").unwrap_err(),
        "profile inheritance exceeds depth 20: p0"
    );
}

#[test]
fn child_may_precede_its_parent() {
    let config = "profile demo extends base\nset web host h\nprofile base\nleg web\n";
    assert_eq!(
        records("forward-extends", config),
        "leg\tweb\tssh\nset\tweb\thost\th\n"
    );
}

#[test]
fn reset_applies_at_each_inheritance_level() {
    let config = "profile a\nleg web\nset web host a\nleg db\nset db host d\n\
                  profile b extends a\nreset web\nset web host b\n\
                  profile demo extends b\nset web port 2\nreset db\n";
    assert_eq!(
        records("reset-levels", config),
        "leg\tweb\tssh\nleg\tdb\tssh\nset\tweb\thost\tb\nset\tweb\tport\t2\n"
    );
}

#[test]
fn record_before_its_leg_in_one_profile() {
    assert_eq!(
        err("set-before-leg", "profile demo\nset web host h\nleg web\n"),
        "record refers to undeclared leg: web"
    );
}

#[test]
fn leg_redeclared_after_reset_is_duplicate() {
    assert_eq!(
        err(
            "leg-reset-leg",
            "profile demo\nleg web\nreset web\nleg web\n"
        ),
        "config line 4: duplicate leg: web"
    );
}

#[test]
fn leg_names_that_prefix_each_other_are_distinct() {
    // Bash detected duplicate legs by matching accumulated record text, so
    // prefixes are the case most likely to collide.
    assert_eq!(
        records("prefix-legs", "profile demo\nleg ab\nleg a\nset a host h\n"),
        "leg\tab\tssh\nleg\ta\tssh\nset\ta\thost\th\n"
    );
}

#[test]
fn checks_and_failure() {
    let body = records(
        "checks",
        "profile demo\nleg web\nset web host shell.example.com\n\
         set web local-forward 127.0.0.1:8080:127.0.0.1:8080\n\
         check web loopback 8080\ncheck web tcp 192.0.2.10 443 upstream\n\
         failure web preserve\n",
    );
    assert_eq!(
        body,
        "leg\tweb\tssh\nset\tweb\thost\tshell.example.com\n\
         set\tweb\tlocal-forward\t127.0.0.1:8080:127.0.0.1:8080\n\
         check\tweb\tloopback\t127.0.0.1\t8080\tweb\n\
         check\tweb\ttcp\t192.0.2.10\t443\tupstream\nfailure\tweb\tpreserve\n"
    );
}

#[test]
fn empty_profile_keeps_blank_record_line() {
    assert_eq!(
        ok("empty", "profile demo\n"),
        "version\t1\nprofile\tdemo\n\n"
    );
}

#[test]
fn tabs_and_repeated_spaces_separate_fields() {
    assert_eq!(
        records("separators", "\tprofile\t demo \t\nleg  \t web\n"),
        "leg\tweb\tssh\n"
    );
}

#[test]
fn indented_comment_is_skipped() {
    assert_eq!(
        records("comment", "profile demo\n  # note\nleg web\n"),
        "leg\tweb\tssh\n"
    );
}

#[test]
fn lines_of_posix_whitespace_are_blank() {
    // A lone CR (from a CRLF file), VT, or FF makes a line blank even though
    // none of them separates fields.
    assert_eq!(
        records("blank", "profile demo\n\n\r\n\x0b\x0c \t\nleg web\n"),
        "leg\tweb\tssh\n"
    );
}

#[test]
fn comment_ending_in_cr_is_skipped() {
    assert_eq!(
        records("comment-cr", "profile demo\n# note\r\nleg web\n"),
        "leg\tweb\tssh\n"
    );
}

#[test]
fn missing_final_newline_still_ends_last_record() {
    assert_eq!(
        records("no-newline", "profile demo\nleg web"),
        "leg\tweb\tssh\n"
    );
}

#[test]
fn empty_file_has_no_profiles() {
    assert_eq!(
        run("empty-file", b"", "demo").unwrap_err(),
        "profile not found: demo"
    );
}

#[test]
fn divergence_unicode_whitespace_line_is_not_blank() {
    // Bash under a UTF-8 locale treated these lines as blank or comments;
    // under LC_ALL=C, as here, they are records.
    assert_eq!(
        err("em-space", "profile demo\n\u{2003}\nleg web\n"),
        "config line 2: unknown directive"
    );
    assert_eq!(
        err("ideographic", "profile demo\n\u{3000}# x\nleg web\n"),
        "config line 2: unknown directive"
    );
}

#[test]
fn cr_inside_record_is_data() {
    assert_eq!(
        err("cr", "profile demo\r\nleg web\n"),
        "config line 1: invalid profile record"
    );
    assert_eq!(
        err("cr-value", "profile demo\nleg web\nset web host h\r\n"),
        "config line 3: invalid set record"
    );
}

#[test]
fn other_whitespace_is_not_a_separator() {
    assert_eq!(
        err("vt", "profile demo\nleg\x0bweb\n"),
        "config line 2: unknown directive"
    );
    assert_eq!(
        err("nbsp", "profile demo\nleg\u{a0}web\n"),
        "config line 2: unknown directive"
    );
}

#[test]
fn inline_hash_is_data() {
    assert_eq!(
        err("inline-hash", "profile demo\nleg web #c\n"),
        "config line 2: invalid leg record"
    );
}

#[test]
fn value_accepts_bracketed_ipv6() {
    assert_eq!(
        records("brackets", "profile demo\nleg web\nset web host [::1]:22\n"),
        "leg\tweb\tssh\nset\tweb\thost\t[::1]:22\n"
    );
}

#[test]
fn value_accepts_every_allowed_character() {
    let all = "a-Z0.9_/:@%+,=[]";
    assert_eq!(
        records(
            "all-chars",
            &format!("profile demo\nleg web\nset web k {all}\n")
        ),
        format!("leg\tweb\tssh\nset\tweb\tk\t{all}\n")
    );
}

#[test]
fn value_rejects_leading_dash() {
    assert_eq!(
        err("dash", "profile demo\nleg web\nset web host -x\n"),
        "config line 3: invalid set record"
    );
}

#[test]
fn value_rejects_shell_metacharacters() {
    for bad in [
        "a;b", "a$b", "a`b", "a'b", "a\"b", "a\\b", "a*b", "a|b", "a~b",
    ] {
        assert_eq!(
            err(
                "bad-char",
                &format!("profile demo\nleg web\nset web host {bad}\n")
            ),
            "config line 3: invalid set record",
            "{bad}"
        );
    }
}

#[test]
fn identifier_grammar() {
    assert!(Identifier::parse("a").is_some());
    assert!(Identifier::parse("Web_db-2").is_some());
    for bad in ["", "1web", "_web", "-web", "we.b", "wéb"] {
        assert!(Identifier::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn divergence_non_ascii_value_is_rejected() {
    assert_eq!(
        err("non-ascii", "profile demo\nleg web\nset web host h\u{e9}\n"),
        "config line 3: invalid set record"
    );
    assert_eq!(
        run(
            "invalid-utf8",
            b"profile demo\nleg web\nset web host h\xff\n",
            "demo"
        )
        .unwrap_err(),
        "config line 3: invalid set record"
    );
}

#[test]
fn divergence_nul_byte_is_rejected() {
    assert_eq!(
        run("nul", b"profile demo\nle\0g web\n", "demo").unwrap_err(),
        "config line 2: invalid NUL byte"
    );
}

#[test]
fn profile_record_forms() {
    let cases = [
        (
            "profile demo extends\n",
            "config line 1: invalid profile record",
        ),
        (
            "profile demo from base\n",
            "config line 1: invalid profile record",
        ),
        ("profile\n", "config line 1: invalid profile record"),
        ("profile 1demo\n", "config line 1: invalid profile record"),
        (
            "profile demo extends 1x\n",
            "config line 1: invalid parent profile name",
        ),
        (
            "profile demo\nprofile demo\n",
            "config line 2: duplicate profile: demo",
        ),
        (
            "profile demo extends nope\n",
            "inherited profile not found: nope",
        ),
    ];
    for (config, want) in cases {
        assert_eq!(err("profile-forms", config), want, "{config:?}");
    }
}

#[test]
fn records_before_any_profile() {
    let cases = [
        ("leg web\n", "config line 1: invalid leg record"),
        ("set web host h\n", "config line 1: invalid set record"),
        ("reset web\n", "config line 1: invalid reset record"),
        (
            "check web loopback 80\n",
            "config line 1: invalid check record",
        ),
        (
            "failure web restart\n",
            "config line 1: invalid failure record",
        ),
    ];
    for (config, want) in cases {
        assert_eq!(err("orphan", config), want, "{config:?}");
    }
}

#[test]
fn record_shapes() {
    let cases = [
        ("leg\n", "config line 2: invalid leg record"),
        ("leg web ssh extra\n", "config line 2: invalid leg record"),
        ("leg web 1drv\n", "config line 2: invalid leg record"),
        ("set web host\n", "config line 2: invalid set record"),
        ("set web 1key v\n", "config line 2: invalid set record"),
        ("reset\n", "config line 2: invalid reset record"),
        ("reset web extra\n", "config line 2: invalid reset record"),
        ("failure web\n", "config line 2: invalid failure record"),
        (
            "failure web retry\n",
            "config line 2: invalid failure record",
        ),
        ("set nope host h\n", "record refers to undeclared leg: nope"),
        (
            "check nope loopback 80\n",
            "record refers to undeclared leg: nope",
        ),
        (
            "failure nope restart\n",
            "record refers to undeclared leg: nope",
        ),
        ("reset nope\n", "reset refers to undeclared leg: nope"),
    ];
    for (body, want) in cases {
        assert_eq!(
            err("shapes", &format!("profile demo\n{body}")),
            want,
            "{body:?}"
        );
    }
}

#[test]
fn check_shapes() {
    let cases = [
        ("check web\n", "config line 3: invalid check record"),
        (
            "check web loopback\n",
            "config line 3: invalid check record",
        ),
        (
            "check 1web loopback 80\n",
            "config line 3: invalid check record",
        ),
        (
            "check web tcp h 1 lbl extra\n",
            "config line 3: invalid check record",
        ),
        (
            "check web loopback 80 lbl extra\n",
            "config line 3: invalid loopback check record",
        ),
        (
            "check web loopback 0\n",
            "config line 3: invalid loopback check record",
        ),
        (
            "check web loopback 65536\n",
            "config line 3: invalid loopback check record",
        ),
        (
            "check web loopback x\n",
            "config line 3: invalid loopback check record",
        ),
        (
            "check web loopback 80 1bad\n",
            "config line 3: invalid check label",
        ),
        (
            "check web tcp h\n",
            "config line 3: invalid TCP check record",
        ),
        (
            "check web tcp -h 80\n",
            "config line 3: invalid TCP check record",
        ),
        (
            "check web tcp h 0\n",
            "config line 3: invalid TCP check record",
        ),
        (
            "check web tcp h 80 1bad\n",
            "config line 3: invalid check label",
        ),
        ("check web udp 1 2\n", "config line 3: unknown check type"),
    ];
    for (body, want) in cases {
        assert_eq!(
            err("check-shapes", &format!("profile demo\nleg web\n{body}")),
            want,
            "{body:?}"
        );
    }
}

#[test]
fn port_bounds_are_accepted() {
    assert_eq!(
        records(
            "port-bounds",
            "profile demo\nleg web\ncheck web loopback 1\ncheck web tcp h 65535\n"
        ),
        "leg\tweb\tssh\ncheck\tweb\tloopback\t127.0.0.1\t1\tweb\ncheck\tweb\ttcp\th\t65535\tweb\n"
    );
}

#[test]
fn signed_port_is_rejected() {
    assert_eq!(
        err(
            "plus-port",
            "profile demo\nleg web\ncheck web loopback +80\n"
        ),
        "config line 3: invalid loopback check record"
    );
}

#[test]
fn split_port_reads_second_half_as_label() {
    assert_eq!(
        err(
            "split-port",
            "profile demo\nleg web\ncheck web loopback 8 0\n"
        ),
        "config line 3: invalid check label"
    );
}

#[test]
fn divergence_ports_are_canonical_decimal() {
    for port in ["08", "010", "0177777", "18446744073709551617"] {
        assert_eq!(
            err(
                "ports",
                &format!("profile demo\nleg web\ncheck web loopback {port}\n")
            ),
            "config line 3: invalid loopback check record",
            "{port}"
        );
    }
    assert_eq!(
        err("tcp-port", "profile demo\nleg web\ncheck web tcp h 09\n"),
        "config line 3: invalid TCP check record"
    );
}

#[test]
fn divergence_non_ascii_digits_are_not_ports() {
    // Fullwidth one, superscript one, Arabic-Indic one: Bash's `[0-9]`
    // matched them under a UTF-8 locale.
    for port in ["\u{ff11}", "\u{b9}", "\u{661}"] {
        assert_eq!(
            err(
                "unicode-port",
                &format!("profile demo\nleg web\ncheck web loopback {port}\n")
            ),
            "config line 3: invalid loopback check record",
            "{port}"
        );
    }
}

#[test]
fn duplicate_inherited_leg() {
    assert_eq!(
        err(
            "dup-inherited",
            "profile base\nleg web\nprofile demo extends base\nleg web\n"
        ),
        "duplicate inherited leg: web"
    );
}

#[test]
fn line_errors_win_over_resolution() {
    // A malformed record in an unselected profile still fails: the whole file
    // is validated before resolution starts.
    assert_eq!(
        err(
            "unselected",
            "profile demo\nleg web\nprofile other\nbogus\n"
        ),
        "config line 4: unknown directive"
    );
}

#[test]
fn selected_profile_errors() {
    assert_eq!(
        run("missing", b"profile other\n", "demo").unwrap_err(),
        "profile not found: demo"
    );
    assert_eq!(
        run("bad-name", b"profile demo\n", "de;mo").unwrap_err(),
        "invalid profile name: de;mo"
    );
}

#[test]
fn config_path_must_be_regular_file() {
    let dir = test_dir("config-path");
    let real = dir.join("real.conf");
    fs::write(&real, "profile demo\n").unwrap();
    let link = dir.join("link.conf");
    symlink(&real, &link).unwrap();
    let out = dir.join("out");
    for path in [link, dir.join("missing.conf"), dir.clone()] {
        let err = resolve_to_file(&path, "demo", &out).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("config is not a regular file: {}", path.display())
        );
    }
    assert!(!out.exists());
}

#[test]
fn file_checks_precede_profile_name_check() {
    let dir = test_dir("precedence");
    let err = resolve(&dir.join("missing"), "de;mo").unwrap_err();
    assert!(matches!(err, ConfigError::NotRegularFile(_)));
}

#[test]
fn failed_resolution_preserves_existing_output() {
    let dir = test_dir("preserve");
    let config = dir.join("tunnels.conf");
    let out = dir.join("out");
    fs::write(&config, "profile demo\nbogus\n").unwrap();
    fs::write(&out, "prior").unwrap();
    assert!(resolve_to_file(&config, "demo", &out).is_err());
    assert_eq!(fs::read_to_string(&out).unwrap(), "prior");
}

#[test]
fn publish_failure_names_output() {
    let dir = test_dir("publish-fail");
    let config = dir.join("tunnels.conf");
    fs::write(&config, "profile demo\n").unwrap();
    let out = dir.join("missing").join("out");
    let err = resolve_to_file(&config, "demo", &out).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("cannot create resolved config beside {}", out.display())
    );
}

#[test]
fn fifo_config_is_not_regular_file() {
    let dir = test_dir("fifo");
    let fifo = dir.join("tunnels.conf");
    let path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
    let err = resolve(&fifo, "demo").unwrap_err();
    assert!(matches!(err, ConfigError::NotRegularFile(_)), "{err}");
}

#[test]
fn divergence_unreadable_config_is_reported() {
    // Root reads mode-000 files, so the permission failure cannot occur.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }
    let dir = test_dir("unreadable");
    let config = dir.join("tunnels.conf");
    fs::write(&config, "profile demo\n").unwrap();
    fs::set_permissions(&config, std::fs::Permissions::from_mode(0o000)).unwrap();
    let err = resolve(&config, "demo").unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("cannot read config: {}", config.display())
    );
}

#[test]
fn publish_diagnostics_name_each_stage() {
    let out = Path::new("/state/resolved");
    let cases = [
        (
            PublishStage::Create,
            "cannot create resolved config beside /state/resolved",
        ),
        (
            PublishStage::Write,
            "cannot write resolved config: /state/resolved",
        ),
        (
            PublishStage::Protect,
            "cannot protect resolved config: /state/resolved",
        ),
        (
            PublishStage::Rename,
            "cannot publish resolved config: /state/resolved",
        ),
    ];
    for (stage, want) in cases {
        let err = ConfigError::Publish(
            out.to_owned(),
            PublishError {
                stage,
                source: io::Error::from_raw_os_error(libc::EIO),
            },
        );
        assert_eq!(err.to_string(), want);
    }
}

#[test]
fn divergence_directory_output_fails_to_publish() {
    let dir = test_dir("dir-output");
    let config = dir.join("tunnels.conf");
    fs::write(&config, "profile demo\n").unwrap();
    let out = dir.join("out");
    fs::create_dir(&out).unwrap();
    let err = resolve_to_file(&config, "demo", &out).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("cannot publish resolved config: {}", out.display())
    );
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0);
}

#[test]
fn constants_satisfy_their_grammars() {
    assert_eq!(default_driver().as_str(), DEFAULT_DRIVER);
    assert_eq!(loopback_host().as_str(), LOOPBACK_HOST);
}

#[test]
fn enum_spellings_round_trip() {
    for policy in FailurePolicy::ALL {
        assert_eq!(FailurePolicy::parse(policy.as_str()), Some(policy));
    }
    for kind in CheckKind::ALL {
        assert_eq!(CheckKind::parse(kind.as_str()), Some(kind));
    }
}

/// The checked-in examples are interface contracts (`test/examples-test`).
/// Embedding them keeps this test runnable from a copied tree, such as the
/// Termux emulator's, where the source checkout is absent.
const EXAMPLE_CONFIG: &str = include_str!("../../examples/tunnels.conf");

#[test]
fn examples_resolve_every_profile() {
    let decls = parse(EXAMPLE_CONFIG.as_bytes()).unwrap();
    let names: Vec<&str> = decls.profiles.iter().map(|p| p.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "ssh-default",
            "ssh-resilient",
            "et-direct",
            "executable-driver",
            "ettun-relay"
        ]
    );
    for name in names {
        let resolved = run(name, EXAMPLE_CONFIG.as_bytes(), name).unwrap();
        assert!(resolved.starts_with(&format!("version\t1\nprofile\t{name}\n")));
    }
}

#[test]
fn examples_use_reserved_data() {
    assert!(EXAMPLE_CONFIG.contains("shell.example.com"));
    assert!(!EXAMPLE_CONFIG.contains("private"));
    assert!(!EXAMPLE_CONFIG.contains("work"));
}
