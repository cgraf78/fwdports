//! Bootstrap login tests. The fake OpenSSH records its arguments and
//! answers as each case needs, and the real one checks the option grammar.

use super::*;
use crate::driver::et::gate::tests::Generation;
use std::fs;

/// The routed fixture's jump, as ET names it.
const JUMP: &str = "jumper@jump.example.net";
const CALL: [&str; 2] = ["example@shell.example.com", "echo safe-bootstrap"];

fn os(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

/// The arguments of the command this call would run.
fn built(generation: &Generation, call: &[&str]) -> Vec<String> {
    let checked = gate::bootstrap(&generation.runtime, &os(call)).unwrap();
    command(&checked)
        .unwrap()
        .get_args()
        .map(|a| a.to_str().unwrap().to_owned())
        .collect()
}

/// Let the fake configuration name these public key algorithms. This is
/// prepared before the gates bind the configuration.
fn with_algorithms(name: &str, key: &str, list: &str) -> Generation {
    Generation::direct_with(name, |fakes| {
        let path = fakes.bin.root.join("effective");
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str(&format!("{key} {list}\n"));
        fs::write(path, text).unwrap();
    })
}

#[test]
fn unattended_options_come_before_the_checked_ones() {
    let generation = Generation::direct("et-login-order");
    let args = built(&generation, &CALL);
    assert_eq!(args[..2], ["-o", "BatchMode=yes"]);
    let mut tail: Vec<&str> = SSH_ARGV.into();
    tail.extend(CALL);
    assert_eq!(args[args.len() - tail.len()..], tail);
    assert!(args.contains(&"ConnectTimeout=15".to_owned()));
}

#[test]
fn security_key_algorithms_are_left_out() {
    let generation = with_algorithms(
        "et-login-sk",
        "pubkeyacceptedalgorithms",
        "ssh-ed25519,sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,\
         webauthn-sk-ecdsa-sha2-nistp256@openssh.com,rsa-sha2-512",
    );
    let args = built(&generation, &CALL);
    assert!(args.contains(&"pubkeyacceptedalgorithms=ssh-ed25519,rsa-sha2-512".to_owned()));
    assert!(!args.iter().any(|a| a.contains("sk-")), "{args:?}");
}

#[test]
fn an_older_openssh_keeps_its_own_option_name() {
    let generation = with_algorithms(
        "et-login-old-key",
        "pubkeyacceptedkeytypes",
        "ssh-ed25519,sk-ssh-ed25519@openssh.com",
    );
    let args = built(&generation, &CALL);
    assert!(args.contains(&"pubkeyacceptedkeytypes=ssh-ed25519".to_owned()));
}

#[test]
fn only_security_keys_means_no_public_key_login() {
    let generation = with_algorithms(
        "et-login-only-sk",
        "pubkeyacceptedalgorithms",
        "sk-ssh-ed25519@openssh.com",
    );
    let args = built(&generation, &CALL);
    assert!(args.contains(&"PubkeyAuthentication=no".to_owned()));
}

#[test]
fn a_jump_is_named_as_a_command_that_cannot_ask_either() {
    let generation = Generation::routed("et-login-jump");
    let args = built(&generation, &["-J", JUMP, "example@edge-alias", "x"]);
    assert!(!args.contains(&"-J".to_owned()), "{args:?}");
    let hops: Vec<&String> = args
        .iter()
        .filter(|a| a.starts_with("ProxyCommand="))
        .collect();
    let [hop] = hops.as_slice() else {
        panic!("{args:?}");
    };
    let ssh = generation.fakes.ssh.display();
    assert!(hop.starts_with(&format!("ProxyCommand=exec '{ssh}' '-o' 'BatchMode=yes'")));
    assert!(args.contains(&"ProxyUseFdpass=no".to_owned()));
    assert!(hop.ends_with(&format!("-W '[%h]:%p' '{JUMP}'")), "{hop}");
}

#[test]
fn a_jump_relay_call_has_no_hop() {
    let generation = Generation::routed("et-login-relay");
    let args = built(&generation, &[JUMP, "x"]);
    assert!(!args.iter().any(|a| a.starts_with("ProxyCommand=")));
    assert_eq!(args[args.len() - 2..], [JUMP, "x"]);
}

#[test]
fn a_hop_survives_the_percent_expansion_and_the_shell() {
    let bin = crate::driver::tests::Bin::new("et-login-quote");
    let dir = bin.root.join("a 100% 'odd' dir");
    fs::create_dir(&dir).unwrap();
    let ssh = dir.join("ssh");
    crate::test_support::write_script(&ssh, "[ \"$1\" = -G ] || printf '<%s>' \"$@\"\n");
    let text = hop(&ssh, "user@fe80::1%eth0").unwrap();
    // OpenSSH's own expansion of the tokens this text may hold.
    let text = text
        .replace("%%", "\0")
        .replace("%h", "target")
        .replace("%p", "22")
        .replace('\0', "%");
    let output = Command::new(crate::test_support::sh())
        .args(["-c", &text])
        .output()
        .unwrap();
    let printed = String::from_utf8(output.stdout).unwrap();
    assert!(
        printed.ends_with("<-W><[target]:22><user@fe80::1%eth0>"),
        "{printed} {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Drift is refused with the checked arguments, before any option is added.
#[test]
fn a_changed_configuration_is_still_refused() {
    let generation = Generation::direct("et-login-drift");
    let effective = generation.fakes.bin.root.join("effective");
    fs::write(effective, "hostname elsewhere.example.com\nuser example\n").unwrap();
    let err = run(&generation.runtime, &os(&CALL), true).unwrap_err();
    assert_eq!(err.exit_code(), 78);
}

/// Replace what the pinned OpenSSH does when it is not asked for `-G`,
/// before its identity is recorded.
fn answering(name: &str, body: &str) -> Generation {
    Generation::direct_with(name, |fakes| {
        let script = fs::read_to_string(&fakes.ssh).unwrap();
        let start = script.find("*) echo").unwrap();
        let end = start + script[start..].find(";;").unwrap();
        let script = format!("{}*) {body} {}", &script[..start], &script[end..]);
        fs::write(&fakes.ssh, script).unwrap();
    })
}

fn refusals(generation: &Generation) -> Option<String> {
    fs::read_to_string(generation.runtime.join("session-refusals")).ok()
}

/// A login that ends like this, and whether it counts as refused.
fn assert_refusal(name: &str, body: &str, status: i32, counts: bool) {
    let generation = answering(name, body);
    fs::write(generation.runtime.join("session-refusals"), "5\n").unwrap();
    assert_eq!(run(&generation.runtime, &os(&CALL), true), Ok(status));
    let want = if counts { "6\n" } else { "5\n" };
    assert_eq!(refusals(&generation).as_deref(), Some(want), "{body}");
    assert!(!restart::is_connected(&generation.runtime));
}

#[test]
fn refused_logins_count_and_other_failures_do_not() {
    for (name, text) in [
        ("et-login-refused", "u@h: Permission denied (publickey)."),
        (
            "et-login-many-keys",
            "Received disconnect from h port 22:2: Too many authentication failures",
        ),
        ("et-login-host-key", "Host key verification failed."),
    ] {
        assert_refusal(name, &format!("echo '{text}' >&2; exit 255"), 255, true);
    }
    // A key that asks by itself runs into the time limit. Android's shell
    // catches this signal, so signal the program that replaces the shell.
    assert_refusal(
        "et-login-timeout",
        "while kill -ALRM $$ 2>/dev/null; do sleep 0.2; done & exec sleep 30",
        142,
        true,
    );
    assert_refusal(
        "et-login-unreachable",
        "echo 'connect to host h port 22: Connection refused' >&2; exit 255",
        255,
        false,
    );
    assert_refusal(
        "et-login-remote-words",
        "echo 'Permission denied (x)' >&2; exit 1",
        1,
        false,
    );
}

#[test]
fn a_login_that_succeeds_starts_the_session() {
    for (name, unattended) in [("et-login-ok", true), ("et-login-ok-attended", false)] {
        let generation = answering(name, "exit 0");
        restart::refuse(&generation.runtime);
        assert_eq!(run(&generation.runtime, &os(&CALL), unattended), Ok(0));
        assert!(restart::is_connected(&generation.runtime));
        assert_eq!(refusals(&generation), None);
    }
}

#[test]
fn an_attended_login_keeps_its_plain_arguments_and_counts_nothing() {
    let refused = "echo \"$*\" >&2; echo 'Permission denied (x)' >&2; exit 255";
    let generation = answering("et-login-attended", refused);
    assert_eq!(run(&generation.runtime, &os(&CALL), false), Ok(255));
    assert_eq!(refusals(&generation), None);
}

/// ET bootstraps the destination first and the jump host second.
#[test]
fn a_jump_route_is_connected_only_after_its_second_call() {
    let generation = Generation::routed("et-login-two-calls");
    let first = os(&["-J", JUMP, "example@edge-alias", "x"]);
    assert_eq!(run(&generation.runtime, &first, true), Ok(0));
    assert!(!restart::is_connected(&generation.runtime));
    assert_eq!(run(&generation.runtime, &os(&[JUMP, "x"]), true), Ok(0));
    assert!(restart::is_connected(&generation.runtime));
}

/// The client of a jump host can outlive the one that started it.
#[test]
fn a_child_that_keeps_the_messages_open_does_not_block() {
    let mut command = Command::new(crate::test_support::sh());
    command.args(["-c", "sleep 30 & echo $! >&2; exit 255"]);
    let start = std::time::Instant::now();
    let (status, tail) = watch(&mut command).unwrap();
    let left: libc::pid_t = String::from_utf8(tail).unwrap().trim().parse().unwrap();
    // SAFETY: the pid is the sleep this case started, and it still runs.
    unsafe { libc::kill(left, libc::SIGKILL) };
    assert_eq!(status, 255);
    assert!(start.elapsed() < Duration::from_secs(15));
}

#[test]
fn a_bootstrap_has_a_time_limit_that_survives_exec() {
    // SIGALRM's remaining time, as the child sees it.
    let mut command = Command::new("perl");
    command.args(["-e", "print STDERR alarm(0)"]);
    let Ok((0, tail)) = watch(&mut command) else {
        eprintln!("skipped: no perl");
        return;
    };
    let left: u32 = String::from_utf8(tail).unwrap().parse().unwrap();
    assert!((1..=LIMIT_SECONDS).contains(&left), "{left}");
}

/// The options must be ones the installed OpenSSH accepts, in this order.
#[test]
fn the_installed_openssh_accepts_every_option() {
    if !Path::new("/usr/bin/ssh").is_file() {
        eprintln!("skipped: no OpenSSH");
        return;
    }
    // Not the user's configuration.
    let bin = crate::driver::tests::Bin::new("et-login-installed");
    let ssh = bin.script("ssh", "exec /usr/bin/ssh -F /dev/null \"$@\"\n");
    let extra = options(&ssh, &SSH_ARGV, "nobody@unattended.invalid").unwrap();
    let hop = format!("ProxyCommand={}", hop(&ssh, "u@jump.invalid").unwrap());
    let mut args: Vec<&str> = extra.iter().map(String::as_str).collect();
    args.extend(["-o", &hop]);
    args.extend(SSH_ARGV);
    let effective = expand(&ssh, &args, "nobody@unattended.invalid").unwrap();
    let effective = String::from_utf8(effective).unwrap();
    assert!(effective.contains("batchmode yes\n"), "{effective}");
    assert!(effective.contains("connecttimeout 15\n"), "{effective}");
    let accepted = effective
        .lines()
        .find(|line| line.starts_with("pubkeyaccepted"))
        .unwrap();
    assert!(accepted.contains("ssh-ed25519"), "{accepted}");
    assert!(!accepted.contains("sk-"), "{accepted}");
    assert!(effective.contains("proxycommand exec '"), "{effective}");
}
