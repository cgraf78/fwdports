//! ET SSH bootstrap preparation tests, including `test/et-driver-test`
//! `ambient_policy_case` through the gates it prepares.

use super::*;
use crate::driver::et::tests::{Fakes, JUMP, JUMP_ENDPOINT, TARGET};
use crate::driver::ssh::config::Ambient;
use std::ffi::OsString;
use std::fs;

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn hardened_then(rest: &[&str]) -> Vec<OsString> {
    let mut all = args(&SSH_ARGV);
    all.extend(args(rest));
    all
}

/// Each `-G` marker is an actual subprocess invocation, followed by its argv.
fn assert_probes(fakes: &Fakes, probes: &[Vec<OsString>]) {
    let log = fs::read_to_string(fakes.bin.root.join("ssh-log")).unwrap();
    let want: Vec<_> = probes
        .iter()
        .flat_map(|probe| {
            std::iter::once("-G").chain(probe.iter().map(|arg| arg.to_str().unwrap()))
        })
        .collect();
    assert_eq!(log.lines().collect::<Vec<_>>(), want);
}

#[test]
fn a_direct_route_queries_the_destination_once_per_argument_shape() {
    let fakes = Fakes::new("et-bootstrap-direct");
    let runtime = fakes.runtime("runtime");
    prepare(
        &runtime,
        "shell.example.com",
        &fakes.commands(),
        &fakes.bin.ctx,
    )
    .unwrap();
    assert_probes(
        &fakes,
        &[
            args(&["shell.example.com"]),
            hardened_then(&["shell.example.com"]),
        ],
    );
    let mut want = SSH_ARGV.join("\n");
    want.push('\n');
    assert_eq!(
        fs::read_to_string(runtime.join(files::SSH_ARGV)).unwrap(),
        want
    );
    assert_eq!(fs::read(runtime.join(files::ROUTE)).unwrap(), b"");
    let ambient = runtime.join(files::AMBIENT_GATE);
    assert!(gate::check(&ambient, &args(&["shell.example.com"])).is_ok());
    let bootstrap = runtime.join(files::BOOTSTRAP_GATE);
    assert!(gate::check(&bootstrap, &hardened_then(&["shell.example.com"])).is_ok());
    for absent in [files::JUMP_AMBIENT_GATE, files::JUMP_BOOTSTRAP_GATE] {
        assert!(!runtime.join(absent).exists(), "{absent}");
    }
}

#[test]
fn the_hardened_options_refuse_sharing_forwards_and_commands() {
    for option in [
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "RemoteCommand=none",
        "ControlMaster=no",
        "ControlPath=none",
        "ControlPersist=no",
        "ForkAfterAuthentication=no",
        "Tunnel=no",
        "ForwardAgent=no",
    ] {
        let at = SSH_ARGV.iter().position(|a| *a == option).unwrap();
        assert_eq!(SSH_ARGV[at - 1], "-o", "{option}");
    }
    assert_eq!(SSH_ARGV[..3], ["-S", "none", "-T"]);
}

#[test]
fn a_jump_route_queries_each_endpoint_once_per_argument_shape() {
    let fakes = Fakes::routed("et-bootstrap-jump");
    let runtime = fakes.runtime("runtime");
    prepare(&runtime, "edge-alias", &fakes.commands(), &fakes.bin.ctx).unwrap();
    assert_probes(
        &fakes,
        &[
            args(&["edge-alias"]),
            args(&["jump"]),
            hardened_then(&["-J", "jumper@jump.example.net", "example@edge-alias"]),
            hardened_then(&["jumper@jump.example.net"]),
        ],
    );
    assert!(
        fs::read_to_string(runtime.join(files::ROUTE))
            .unwrap()
            .contains("jump-endpoint\tjumper@jump.example.net\n")
    );
    let check = |gate_name: &str, list: Vec<OsString>| {
        gate::check(&runtime.join(gate_name), &list)
            .unwrap_or_else(|err| panic!("{gate_name}: {err:?}"));
    };
    check(files::AMBIENT_GATE, args(&["edge-alias"]));
    check(files::JUMP_AMBIENT_GATE, args(&["jump"]));
    check(
        files::BOOTSTRAP_GATE,
        hardened_then(&["-J", "jumper@jump.example.net", "example@edge-alias"]),
    );
    check(
        files::JUMP_BOOTSTRAP_GATE,
        hardened_then(&["jumper@jump.example.net"]),
    );
}

#[test]
fn the_gate_refuses_drift_from_the_expansion_that_planned_the_route() {
    let fakes = Fakes::new("et-bootstrap-changing-config");
    let root = fakes.bin.root.display();
    // The first plain expansion is stable for the duration of that call,
    // but later plain reads see a different authentication setting. It
    // must not replace the expansion actually used for planning.
    fakes.bin.script(
        "ssh",
        &format!(
            "case $1 in\n\
               -V) echo 'OpenSSH_9.9p1 test' >&2 ;;\n\
               -G) printf '%s\\n' 'hostname shell.example.com' 'user example' 'port 22'\n\
                   if [ \"$#\" -eq 2 ]; then\n\
                     if [ -e '{root}/seen' ]; then echo 'hostkeyalias changed';\n\
                     else : >'{root}/seen'; echo 'hostkeyalias original'; fi\n\
                   else echo 'hostkeyalias hardened'; fi ;;\n\
             esac\n"
        ),
    );
    let runtime = fakes.runtime("runtime");
    prepare(
        &runtime,
        "shell.example.com",
        &fakes.commands(),
        &fakes.bin.ctx,
    )
    .unwrap();
    assert_eq!(
        gate::check(
            &runtime.join(files::AMBIENT_GATE),
            &args(&["shell.example.com"]),
        ),
        Err(gate::GateError::Drift(gate::Drift::Config))
    );
    assert!(
        gate::check(
            &runtime.join(files::BOOTSTRAP_GATE),
            &hardened_then(&["shell.example.com"]),
        )
        .is_ok()
    );
}

#[test]
fn ambient_settings_et_cannot_carry_are_refused() {
    let fakes = Fakes::new("et-bootstrap-ambient");
    for line in [
        "localforward 127.0.0.1:9000 127.0.0.1:80",
        "remoteforward 127.0.0.1:9001 127.0.0.1:81",
        "dynamicforward 127.0.0.1:9002",
        "remotecommand echo-unmanaged",
        "forwardagent yes",
        "setenv SAMPLE=value",
        "proxycommand exec route-helper",
    ] {
        fakes.set_effective(&format!(
            "hostname shell.example.com\nuser example\n{line}\n"
        ));
        let runtime = fakes.runtime(&format!("runtime-{}", line.split(' ').next().unwrap()));
        let err = prepare(
            &runtime,
            "shell.example.com",
            &fakes.commands(),
            &fakes.bin.ctx,
        )
        .unwrap_err();
        assert!(matches!(&err, BootstrapError::Config(_)), "{line}: {err:?}");
        assert!(
            !runtime
                .join(files::AMBIENT_GATE)
                .join(gate::DIGEST_FILE)
                .exists()
        );
    }
}

#[test]
fn every_routed_gate_refuses_what_et_cannot_carry() {
    // The hardened options hide some ambient settings (`ForwardAgent=no`
    // overrides `forwardagent yes`), so each endpoint's own policy is the
    // only defence; `setenv` is refused under the ET policies alone.
    for (name, text, gate_name) in [
        ("edge-alias", TARGET, files::AMBIENT_GATE),
        ("jump", JUMP, files::JUMP_AMBIENT_GATE),
        ("example@edge-alias", TARGET, files::BOOTSTRAP_GATE),
        (
            "jumper@jump.example.net",
            JUMP_ENDPOINT,
            files::JUMP_BOOTSTRAP_GATE,
        ),
    ] {
        let fakes = Fakes::routed("et-bootstrap-routed-policy");
        fakes.configure(name, &format!("{text}setenv SAMPLE=value\n"));
        let runtime = fakes.runtime("runtime");
        let err = prepare(&runtime, "edge-alias", &fakes.commands(), &fakes.bin.ctx).unwrap_err();
        assert!(
            matches!(
                &err,
                BootstrapError::Config(ConfigError::Ambient(Ambient::SetEnv))
            ),
            "{name}: {err:?}"
        );
        assert!(
            !runtime.join(gate_name).join(gate::DIGEST_FILE).exists(),
            "{name}"
        );
    }
}

#[test]
fn an_unresolvable_ssh_writes_nothing() {
    let fakes = Fakes::new("et-bootstrap-no-ssh");
    let runtime = fakes.runtime("runtime");
    let mut commands = fakes.commands();
    commands.ssh = Some(fakes.bin.root.join("missing").into_os_string());
    let err = prepare(&runtime, "shell.example.com", &commands, &fakes.bin.ctx).unwrap_err();
    assert!(matches!(err, BootstrapError::Ssh(_)), "{err:?}");
    assert_eq!(fs::read_dir(&runtime).unwrap().count(), 0);
}

#[test]
fn an_unsupported_route_is_refused_before_any_gate() {
    let fakes = Fakes::new("et-bootstrap-route");
    fakes.configure(
        "edge-alias",
        &TARGET.replace("proxyjump jump", "proxyjump jump,other"),
    );
    let runtime = fakes.runtime("runtime");
    let err = prepare(&runtime, "edge-alias", &fakes.commands(), &fakes.bin.ctx).unwrap_err();
    assert_eq!(err.to_string(), "ET supports one ProxyJump SSH alias");
    assert!(
        runtime.join(files::SSH_ARGV).exists(),
        "the options come first"
    );
    assert!(!runtime.join(files::ROUTE).exists());
    assert!(!runtime.join(files::AMBIENT_GATE).exists());
}
