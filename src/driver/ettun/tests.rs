use super::argv;
use crate::config::{Identifier, ResolvedProfile, resolve};
use crate::runtime::test_fixture::private_dir;
use crate::test_support::test_dir;
use std::fs;
use std::path::PathBuf;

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
        unsafe {
            std::env::set_var("ETTUN_REMOTE_PORT_SLOT_V1", "818");
            std::env::set_var("ETTUN_SESSION_RESTART_V1", "/ambient");
            std::env::set_var("ETTUN_SESSION_TRAFFIC_V1", "/ambient");
            std::env::set_var("ETTUN_UNATTENDED", "1");
        }
        let bin = Bin::new("ettun-adapter-probes");
        let command = bin.script(
            "adapter",
            "test -z \"$ETTUN_REMOTE_PORT_SLOT_V1$ETTUN_SESSION_RESTART_V1$ETTUN_SESSION_TRAFFIC_V1$ETTUN_UNATTENDED\" \
             || exit 70\n\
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

#[test]
fn a_failed_adapter_query_still_rejects_oversized_output() {
    use super::dependencies::{ResolveError, probe_adapter};
    use crate::driver::tests::Bin;
    let bin = Bin::new("ettun-failed-query-size");
    let command = bin.script(
        "adapter",
        "case $1 in --fwdports-validate) exit 0 ;; esac\n\
         printf '%4097s\\n' ''\nexit 64\n",
    );
    assert!(matches!(
        probe_adapter(&command),
        Err(ResolveError::Capabilities)
    ));
}

#[cfg(target_os = "linux")]
#[test]
fn a_persistently_busy_adapter_keeps_the_actual_exec_error() {
    use super::dependencies::probe_adapter;
    use crate::driver::tests::Bin;
    use std::error::Error;
    use std::io;
    let bin = Bin::new("ettun-persistently-busy-adapter");
    let path = bin.script("adapter", "exit 0\n");
    let writer = fs::OpenOptions::new().write(true).open(&path).unwrap();
    let error = probe_adapter(&path).unwrap_err();
    drop(writer);
    let errno = error
        .source()
        .and_then(|cause| cause.downcast_ref::<io::Error>())
        .and_then(io::Error::raw_os_error);
    assert_eq!(errno, Some(libc::ETXTBSY), "{error:?}");
}

#[test]
fn an_adapter_that_disappears_after_validation_is_not_a_legacy_adapter() {
    use super::dependencies::{ResolveError, probe_adapter};
    use crate::driver::tests::Bin;
    let bin = Bin::new("ettun-vanishing-adapter");
    let path = bin.script(
        "adapter",
        "case $1 in --fwdports-validate) rm -- \"$0\" ;; *) exit 64 ;; esac\n",
    );
    let error = probe_adapter(&path).unwrap_err();
    assert!(
        matches!(error, ResolveError::CapabilitySpawn(err) if err.kind() == std::io::ErrorKind::NotFound)
    );
}

fn prepare_stock_jump(jump: &str) -> Result<Vec<u8>, super::prepare::Error> {
    use super::{dependencies, files, prepare};
    use crate::digest::sha256;
    use crate::driver::listeners::{Preflight, Tools};
    use crate::driver::{Commands, et, tests::Bin};
    let bin = Bin::new("ettun-prepare-stock-jump");
    let engine = bin.script(
        "engine",
        "printf '%s\\n' 'Usage: ettun VIA LOCAL_PORT TARGET TARGET_PORT' \
         'Provider contract: remote-port-slot-v1' 'ettun VIA [--jump-host JUMP_HOST]'\n",
    );
    let options = et::CAPABILITIES.join(" ");
    let et = bin.script(
        "et",
        &format!(
            "case $1 in --version) echo 'et version 7.0.0' ;; \
         --help) echo '{options}' ;; *) exit 64 ;; esac\n"
        ),
    );
    let ssh = bin.script(
        "ssh",
        &format!(
            "case $1 in -V) echo 'OpenSSH_9.9p1 test' >&2 ;;\n\
         -G) printf '%s\\n' 'user fixture' 'hostname relay.example' 'port 22'; \
         if [ \"$#\" = 2 ] && [ \"$2\" = edge ]; then echo 'proxyjump {jump}'; fi ;;\n\
         *) exit 64 ;; esac\n"
        ),
    );
    let runtime = private_dir(&bin.root.join("leg"));
    let profile = profile(REMOTE);
    let leg = Identifier::parse("relay").unwrap();
    let hash = sha256(profile.to_canonical().as_bytes());
    let prepared = prepare::prepare(
        prepare::Request {
            records: &profile.records,
            leg: &leg,
            override_host: None,
        },
        &hash,
        &runtime,
        &dependencies::Commands {
            engine: engine.into(),
            et: crate::driver::et::Selection::Explicit(et.into()),
        },
        &Commands {
            ssh: Some(ssh.into()),
            ..Commands::from_env()
        },
        &bin.ctx,
        Preflight {
            tools: &Tools::default(),
            clear: None,
        },
    );
    if let Err(err) = &prepared {
        assert!(!runtime.join(files::ARGV).exists(), "{err}");
    }
    let prepared = prepared?;
    assert!(prepared.stock_et());
    Ok(fs::read(runtime.join(files::ARGV)).unwrap())
}

#[test]
fn stock_et_jump_alias_is_published_as_an_explicit_provider_argument() {
    assert_eq!(
        prepare_stock_jump("jump.alias").unwrap(),
        b"edge\n--jump-host\njump.alias\n--reverse\n2222\nreverse.example\n22\n"
    );
}

#[test]
fn stock_et_refuses_an_ssh_alias_the_provider_cannot_use_before_publishing_argv() {
    let error = prepare_stock_jump(".relay").unwrap_err();
    assert_eq!(
        error.to_string(),
        "ettun default ET jump host is unsupported"
    );
}

#[test]
fn prepare_publishes_a_custom_adapter_as_a_pinned_foreground_dependency() {
    use super::{dependencies, files, prepare};
    use crate::digest::sha256_file;
    use crate::driver::listeners::{Preflight, Tools};
    use crate::driver::{Commands, tests::Bin};
    use std::os::unix::fs::PermissionsExt;

    let bin = Bin::new("ettun-prepare-adapter");
    let engine = bin.script(
        "engine",
        "printf '%s\\n' 'Usage: ettun VIA LOCAL_PORT TARGET TARGET_PORT' \
         'Provider contract: remote-port-slot-v1' 'ettun VIA [--jump-host JUMP_HOST]'\n",
    );
    let adapter = bin.script(
        "adapter",
        "case $1 in --fwdports-validate) exit 0 ;; \
         --ettun-capabilities) printf '%s\\n' connect-v2 fwdports-prepare-v1 ;; \
         --fwdports-prepare-v1) exit 72 ;; *) exit 64 ;; esac\n",
    );
    let runtime = private_dir(&bin.root.join("leg"));
    let profile = profile(&format!(
        "{REMOTE}set relay transport {}\n",
        adapter.display()
    ));
    let leg = Identifier::parse("relay").unwrap();
    let manifest = bin.root.join("manifest");
    let canonical = profile.to_canonical();
    fs::write(&manifest, &canonical).unwrap();
    let hash = sha256_file(&manifest).unwrap();
    let prepared = prepare::prepare(
        prepare::Request {
            records: &profile.records,
            leg: &leg,
            override_host: None,
        },
        &hash,
        &runtime,
        &dependencies::Commands {
            engine: engine.into(),
            et: crate::driver::et::Selection::Explicit("unused-missing-et".into()),
        },
        &Commands::from_env(),
        &bin.ctx,
        Preflight {
            tools: &Tools::from_env(&bin.ctx),
            clear: None,
        },
    )
    .unwrap();
    assert!(!prepared.stock_et());
    assert_eq!(
        fs::read(runtime.join(files::ARGV)).unwrap(),
        b"edge\n--reverse\n2222\nreverse.example\n22\n"
    );
    assert_eq!(
        fs::read(runtime.join(files::ADAPTER_CAPABILITIES)).unwrap(),
        b"connect-v2\nfwdports-prepare-v1\n"
    );
    assert_eq!(
        fs::metadata(runtime.join(files::ADAPTER))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(!runtime.join(files::ET_SOURCE).exists());
    assert_eq!(
        prepare::interactive(&manifest, &leg, &runtime)
            .unwrap()
            .unwrap()
            .code(),
        Some(72)
    );
    let command = super::gate::launch(&runtime).unwrap();
    assert_eq!(
        command.get_program(),
        runtime.join(files::ENGINE).as_os_str()
    );
    assert_eq!(
        command.get_args().collect::<Vec<_>>(),
        ["edge", "--reverse", "2222", "reverse.example", "22"]
    );
    assert!(command.get_envs().any(|(key, value)| {
        key == dependencies::TRANSPORT_ENV
            && value == Some(runtime.join(files::ADAPTER).as_os_str())
    }));
    fs::write(
        runtime.join(files::ARGV),
        b"edge\n--reverse\n--help\nreverse.example\n22\n",
    )
    .unwrap();
    assert_eq!(super::gate::launch(&runtime).unwrap_err().exit_code(), 78);
    assert_eq!(
        fs::read_to_string(runtime.join(files::DRIFT)).unwrap(),
        "ettun-generation-drift\n"
    );
}

#[test]
fn stock_et_accepts_only_bound_dynamic_arguments_in_reviewed_positions() {
    use super::gate::allowed_et_args;
    use std::ffi::OsString;
    let args = |list: &[&str]| list.iter().map(OsString::from).collect::<Vec<_>>();
    let direct = args(&[
        "--no-terminal",
        "--no-persist",
        "--keepalive",
        "5",
        "--terminal-path",
        "env NO_TMUX=1 etterminal",
        "--tunnel",
        "31001:31001",
        "--command",
        "command",
        "edge",
    ]);
    assert!(allowed_et_args(&direct, "edge", None));
    assert!(!allowed_et_args(&direct, "other", None));
    assert!(!allowed_et_args(&direct, "edge", Some("jump")));
    let mut routed = args(&["--jumphost", "jump"]);
    routed.extend(direct);
    assert!(allowed_et_args(&routed, "edge", Some("jump")));
    assert!(!allowed_et_args(&routed, "edge", Some("different-jump")));
    routed[9] = "--another-option".into();
    assert!(!allowed_et_args(&routed, "edge", Some("jump")));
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

/// The path that the gate gives in `variable` to an engine which prints
/// `contract`, with an adapter of these capabilities.
fn engine_record(
    name: &str,
    variable: &str,
    contract: &str,
    capabilities: &str,
) -> (PathBuf, Option<PathBuf>) {
    use super::{dependencies, prepare};
    use crate::driver::listeners::{Preflight, Tools};
    use crate::driver::{Commands, tests::Bin};

    let bin = Bin::new(name);
    let engine = bin.script(
        "engine",
        &format!(
            "printf '%s\\n' 'Usage: ettun VIA LOCAL_PORT TARGET TARGET_PORT' \
             'Provider contract: remote-port-slot-v1' '{contract}' \
             'ettun VIA [--jump-host JUMP_HOST]'\n"
        ),
    );
    let adapter = bin.script(
        "adapter",
        &format!(
            "case $1 in --fwdports-validate) ;; \
             --ettun-capabilities) printf '%s\\n' {capabilities} ;; *) exit 64 ;; esac\n"
        ),
    );
    let runtime = private_dir(&bin.root.join("leg"));
    let profile = profile(&format!(
        "{REMOTE}set relay transport {}\n",
        adapter.display()
    ));
    prepare::prepare(
        prepare::Request {
            records: &profile.records,
            leg: &Identifier::parse("relay").unwrap(),
            override_host: None,
        },
        &crate::digest::sha256(b"manifest"),
        &runtime,
        &dependencies::Commands {
            engine: engine.into(),
            et: crate::driver::et::Selection::Explicit("unused-missing-et".into()),
        },
        &Commands::from_env(),
        &bin.ctx,
        Preflight {
            tools: &Tools::from_env(&bin.ctx),
            clear: None,
        },
    )
    .unwrap();
    let command = super::gate::launch(&runtime).unwrap();
    let record = command
        .get_envs()
        .find(|(key, _)| *key == variable)
        .and_then(|(_, value)| value.map(PathBuf::from));
    (runtime, record)
}

#[test]
fn sessions_restart_only_if_the_engine_and_the_adapter_support_it() {
    let restart_record = |name, contract, capabilities| {
        let variable = super::dependencies::SESSION_RESTART_ENV;
        engine_record(name, variable, contract, capabilities)
    };
    let contract = "Provider contract: session-restart-v1";
    let able = "connect-v2 unattended-restart-v1";
    let (runtime, record) = restart_record("ettun-restart-both", contract, able);
    assert_eq!(
        record,
        Some(runtime.join(crate::driver::restart::RECORD)),
        "both"
    );
    let (_, record) = restart_record("ettun-restart-old-engine", "", able);
    assert_eq!(record, None, "an engine without the contract");
    let (_, record) = restart_record("ettun-restart-old-adapter", contract, "connect-v2");
    assert_eq!(record, None, "an adapter that could prompt");
}

#[test]
fn an_engine_records_traffic_if_it_can_whatever_the_adapter() {
    let contract = "Provider contract: session-traffic-v1";
    let traffic_record = |name, contract| {
        let variable = super::dependencies::SESSION_TRAFFIC_ENV;
        engine_record(name, variable, contract, "connect-v2")
    };
    let (runtime, record) = traffic_record("ettun-traffic-able", contract);
    assert_eq!(record, Some(runtime.join(super::traffic::RECORD)));
    let (_, record) = traffic_record("ettun-traffic-old", "");
    assert_eq!(record, None);
}
