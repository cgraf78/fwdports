use super::argv;
use crate::config::{Identifier, ResolvedProfile, resolve};
use crate::test_support::test_dir;
use std::fs;

#[test]
fn a_legacy_adapter_can_only_supply_local_routes() {
    use super::dependencies::{CONNECT_V2, adapter};
    use crate::driver::tests::Bin;
    let bin = Bin::new("ettun-adapter-legacy");
    let command = bin.script(
        "adapter",
        "case $1 in --fwdports-validate) exit 0 ;; *) exit 64 ;; esac\n",
    );
    let (_, capabilities) = adapter(command.as_os_str(), false, &bin.ctx).unwrap();
    assert!(capabilities.bytes().is_empty());
    let err = adapter(command.as_os_str(), true, &bin.ctx).unwrap_err();
    assert!(err.to_string().ends_with(CONNECT_V2));
}

#[test]
fn adapter_probes_get_eof_without_ambient_provider_state() {
    use super::dependencies::adapter;
    use crate::driver::tests::Bin;
    crate::isolated_test!(adapter_probes_get_eof_without_ambient_provider_state, {
        // SAFETY: isolated_test runs this case in a separate process.
        unsafe { std::env::set_var("ETTUN_REMOTE_PORT_SLOT_V1", "818") };
        let bin = Bin::new("ettun-adapter-probes");
        let command = bin.script(
            "adapter",
            "test -z \"$ETTUN_REMOTE_PORT_SLOT_V1\" || exit 70\n\
             if read -r input; then exit 71; fi\n\
             case $1 in --fwdports-validate) exit 0 ;; \
             --ettun-capabilities) printf '%s\\n' connect-v2 single-invocation-v1 ;; \
             *) exit 64 ;; esac\n",
        );
        let (_, capabilities) = adapter(command.as_os_str(), true, &bin.ctx).unwrap();
        assert_eq!(capabilities.bytes(), b"connect-v2\nsingle-invocation-v1\n");
    });
}

#[test]
fn malformed_adapter_capabilities_do_not_become_a_legacy_empty_record() {
    use super::dependencies::{Capabilities, ResolveError};
    for output in [
        &b"connect-v2\nconnect-v2\n"[..],
        b"connect-v2\n\nsingle-invocation-v1\n",
        b"Connect-v2\n",
        b"connect-v2\0\n",
    ] {
        assert!(matches!(
            Capabilities::parse(output),
            Err(ResolveError::Capabilities)
        ));
    }
}

fn profile(extra: &str) -> ResolvedProfile {
    let root = test_dir("ettun-argv");
    let config = root.join("profiles.conf");
    fs::write(
        &config,
        format!("profile example\nleg relay ettun\nset relay host edge\n{extra}"),
    )
    .unwrap();
    resolve(&config, "example").unwrap()
}

const LOCAL: &str =
    "set relay local-forward 127.0.0.1:8080:local.example:80\ncheck relay loopback 8080 local\n";
const REMOTE: &str = "set relay remote-forward 127.0.0.1:2222:reverse.example:22\n";

#[test]
fn local_only_retains_the_positional_provider_contract() {
    let profile = profile(LOCAL);
    let leg = Identifier::parse("relay").unwrap();
    let route = argv::build(&profile.records, &leg, Some("override")).unwrap();
    assert_eq!(
        route.arguments(None),
        ["override", "8080", "local.example", "80"]
    );
    assert!(route.transport.is_none());
    assert!(!route.requires_connect_v2());
}

#[test]
fn a_jump_promotes_the_positional_contract_to_named_routes() {
    let profile = profile(LOCAL);
    let leg = Identifier::parse("relay").unwrap();
    let route = argv::build(&profile.records, &leg, None).unwrap();
    assert_eq!(
        route.arguments(Some("relay-host")),
        [
            "edge",
            "--jump-host",
            "relay-host",
            "--local",
            "8080",
            "local.example",
            "80"
        ]
    );
}

#[test]
fn a_reverse_route_requires_connect_v2_and_keeps_the_adapter_separate() {
    let profile = profile(&format!("{LOCAL}{REMOTE}set relay transport adapter\n"));
    let leg = Identifier::parse("relay").unwrap();
    let route = argv::build(&profile.records, &leg, None).unwrap();
    assert_eq!(route.transport, Some("adapter"));
    assert!(route.requires_connect_v2());
    assert_eq!(
        route.arguments(None),
        [
            "edge",
            "--local",
            "8080",
            "local.example",
            "80",
            "--reverse",
            "2222",
            "reverse.example",
            "22"
        ]
    );
}

#[test]
fn reverse_only_has_no_local_placeholder() {
    let profile = profile(REMOTE);
    let leg = Identifier::parse("relay").unwrap();
    let route = argv::build(&profile.records, &leg, None).unwrap();
    assert_eq!(
        route.arguments(None),
        ["edge", "--reverse", "2222", "reverse.example", "22"]
    );
}

#[test]
fn unsafe_and_ambiguous_routes_are_refused_at_preparation() {
    let cases = [
        (
            "",
            "ettun requires a local-forward or remote-forward per leg",
        ),
        (
            "set relay transport a\nset relay transport b\n",
            "ettun accepts at most one transport per leg",
        ),
        (
            "set relay local-forward 8080:local.example:80\n",
            "ettun local-forward must use four-part network syntax",
        ),
        (
            "set relay local-forward 0.0.0.0:8080:local.example:80\n",
            "ettun local-forward must bind 127.0.0.1",
        ),
        (
            "set relay remote-forward 0.0.0.0:2222:reverse.example:22\n",
            "ettun remote-forward must bind 127.0.0.1",
        ),
        (
            "set relay local-forward 127.0.0.1:8080:local.example:80\ncheck relay loopback 8081 wrong\n",
            "ettun local-forward for leg relay requires a matching check",
        ),
        (
            "set relay remote-forward 127.0.0.1:2222:[::1]:22\n",
            "ettun reverse destination is unsafe for leg relay",
        ),
    ];
    let leg = Identifier::parse("relay").unwrap();
    for (extra, error) in cases {
        assert_eq!(
            argv::build(&profile(extra).records, &leg, None)
                .unwrap_err()
                .to_string(),
            error
        );
    }
}
