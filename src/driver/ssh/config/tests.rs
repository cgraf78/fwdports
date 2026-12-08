//! Effective-configuration tests, including `test/ssh-driver-test`
//! `effective_digest_case` and `inherited_forward_rejected_case`.

use super::*;
use crate::driver::tests::Bin;
use std::fs;

fn argv(elements: &[&str]) -> Vec<String> {
    elements.iter().map(|e| (*e).to_owned()).collect()
}

fn digest_of(bin: &Bin, args: &[&str], policy: Policy) -> Result<Sha256, ConfigError> {
    effective_digest(
        &bin.root.join("ssh"),
        "shell.example.com",
        &argv(args),
        policy,
    )
}

fn logged(bin: &Bin) -> Vec<String> {
    let log = fs::read_to_string(bin.root.join("ssh-log")).unwrap_or_default();
    log.lines().map(str::to_owned).collect()
}

#[test]
fn digest_covers_the_complete_expansion() {
    let bin = Bin::new("ssh-config-digest");
    bin.ssh("OpenSSH_9.9p1");
    let got = digest_of(&bin, &["-N", "-T", "-o", "ControlMaster=no"], Policy::Ssh).unwrap();
    let want = digest::sha256(b"hostname shell.example.com\nuser example\n");
    assert_eq!(got, want);
    assert_eq!(
        logged(&bin),
        [
            "-G",
            "-N",
            "-T",
            "-o",
            "ControlMaster=no",
            "shell.example.com"
        ]
    );
}

#[test]
fn trailing_whitespace_and_carriage_returns_are_normalized() {
    let bin = Bin::new("ssh-config-normalize");
    let ssh = bin.ssh("OpenSSH_9.9p1");
    bin.set_effective("hostname shell.example.com \r\nuser example\t\n");
    let got = effective_digest(&ssh, "shell.example.com", &argv(&["-N"]), Policy::Ssh).unwrap();
    assert_eq!(
        got,
        digest::sha256(b"hostname shell.example.com\nuser example\n")
    );
}

#[test]
fn forwards_are_left_out_of_the_baseline_and_kept_in_the_digest() {
    let bin = Bin::new("ssh-config-forwards");
    bin.set_effective("hostname shell.example.com\nuser example\n");
    // A fake that reports each forward it is given, as OpenSSH does.
    let script = format!(
        "case $1 in -G) printf '%s\\n' \"$@\" >>'{0}/ssh-log'; cat '{0}/effective';\n\
         for a; do [ \"$p\" = -L ] && echo \"localforward $a\"; p=$a; done ;; esac\n",
        bin.root.display()
    );
    let ssh = bin.script("ssh", &script);
    let args = argv(&["-N", "-L", "8080:h:80", "-T"]);
    let got = effective_digest(&ssh, "shell.example.com", &args, Policy::Ssh).unwrap();
    let want =
        digest::sha256(b"hostname shell.example.com\nuser example\nlocalforward 8080:h:80\n");
    assert_eq!(got, want);
    assert_eq!(
        logged(&bin),
        [
            // The baseline, without the forward.
            "-G",
            "-N",
            "-T",
            "shell.example.com",
            // The full expansion.
            "-G",
            "-N",
            "-L",
            "8080:h:80",
            "-T",
            "shell.example.com",
        ]
    );
}

#[test]
fn ambient_forward_is_refused_without_its_endpoint() {
    let bin = Bin::new("ssh-config-ambient-forward");
    bin.ssh("OpenSSH_9.9p1");
    bin.set_effective("hostname shell.example.com\nlocalforward 127.0.0.1:9000 127.0.0.1:9000\n");
    let err = digest_of(&bin, &["-N", "-T"], Policy::Ssh).unwrap_err();
    assert_eq!(err, ConfigError::Ambient(Ambient::Forwarding));
    assert_eq!(err.to_string(), "ambient SSH forwarding is not allowed");
}

macro_rules! ambient {
    ($($name:ident: $line:expr, $policy:expr => $want:expr,)*) => {
        $(
            #[test]
            fn $name() {
                let bin = Bin::new(stringify!($name));
                bin.ssh("OpenSSH_9.9p1");
                bin.set_effective(&format!("hostname shell.example.com\n{}\n", $line));
                let got = digest_of(&bin, &["-N"], $policy).err();
                let want: Option<Ambient> = $want;
                assert_eq!(got, want.map(ConfigError::Ambient));
            }
        )*
    };
}

ambient! {
    remote_forward_is_ambient: "remoteforward 9000 127.0.0.1:22", Policy::Ssh => Some(Ambient::Forwarding),
    dynamic_forward_is_ambient: "dynamicforward 1080", Policy::Ssh => Some(Ambient::Forwarding),
    remote_command_is_refused: "remotecommand uptime", Policy::Ssh => Some(Ambient::RemoteCommand),
    remote_command_none_passes: "remotecommand none", Policy::Ssh => None,
    agent_forwarding_passes_for_ssh: "forwardagent yes", Policy::Ssh => None,
    agent_forwarding_is_refused_for_et: "forwardagent yes", Policy::Et => Some(Ambient::AgentForwarding),
    agent_forwarding_off_passes_for_et: "forwardagent no", Policy::Et => None,
    setenv_passes_for_ssh: "setenv A=1", Policy::Ssh => None,
    setenv_is_refused_for_et_proxy: "setenv A=1", Policy::EtProxy => Some(Ambient::SetEnv),
    proxy_jump_passes_for_ssh: "proxyjump jump", Policy::Ssh => None,
    proxy_jump_is_refused_for_et: "proxyjump jump", Policy::Et => Some(Ambient::ProxyJump),
    proxy_jump_none_passes_for_et: "proxyjump none", Policy::Et => None,
    proxy_jump_passes_for_a_bound_route: "proxyjump jump", Policy::EtProxy => None,
    proxy_command_is_refused_for_et_proxy: "proxycommand nc %h %p", Policy::EtProxy => Some(Ambient::ProxyCommand),
    proxy_command_passes_for_ssh: "proxycommand nc %h %p", Policy::Ssh => None,
    indented_keyword_is_still_read: "  remotecommand  uptime  ", Policy::Ssh => Some(Ambient::RemoteCommand),
    setenv_is_refused_for_et: "setenv A=1", Policy::Et => Some(Ambient::SetEnv),
    proxy_command_is_refused_for_et: "proxycommand nc %h %p", Policy::Et => Some(Ambient::ProxyCommand),
    proxy_command_none_passes_for_et: "proxycommand none", Policy::Et => None,
    agent_forwarding_is_refused_for_et_proxy: "forwardagent yes", Policy::EtProxy => Some(Ambient::AgentForwarding),
    bare_remote_command_is_refused: "remotecommand", Policy::Ssh => Some(Ambient::RemoteCommand),
    remote_command_none_with_carriage_return_is_refused: "remotecommand none\r", Policy::Ssh => Some(Ambient::RemoteCommand),
}

#[test]
fn baseline_failure_is_refused() {
    let bin = Bin::new("ssh-config-baseline-fails");
    let ssh = bin.script("ssh", "exit 255\n");
    let err = effective_digest(&ssh, "h", &argv(&["-N"]), Policy::Ssh).unwrap_err();
    assert_eq!(err.to_string(), "OpenSSH baseline configuration failed");
}

#[test]
fn full_expansion_failure_is_refused() {
    let bin = Bin::new("ssh-config-effective-fails");
    let ssh = bin.script(
        "ssh",
        "for a; do [ \"$a\" = -L ] && exit 255; done; echo user u\n",
    );
    let err = effective_digest(&ssh, "h", &argv(&["-L", "1:h:1"]), Policy::Ssh).unwrap_err();
    assert_eq!(err.to_string(), "OpenSSH effective configuration failed");
}

#[test]
fn without_forwards_openssh_runs_once() {
    let bin = Bin::new("ssh-config-once");
    bin.set_effective("user u\n");
    let ssh = bin.script(
        "ssh",
        &format!(
            "echo run >>'{}/runs'; cat '{}/effective'\n",
            bin.root.display(),
            bin.root.display()
        ),
    );
    // The readiness probe ran it once already.
    fs::remove_file(bin.root.join("runs")).unwrap();
    effective_digest(&ssh, "h", &argv(&["-N", "-T"]), Policy::Ssh).unwrap();
    let runs = fs::read_to_string(bin.root.join("runs")).unwrap();
    assert_eq!(runs.lines().count(), 1);
}

#[test]
fn a_directory_or_plain_file_is_unusable() {
    let bin = Bin::new("ssh-config-unusable-kinds");
    let dir = bin.root.join("dir");
    fs::create_dir(&dir).unwrap();
    let plain = bin.root.join("plain");
    fs::write(&plain, "").unwrap();
    for ssh in [dir, plain] {
        let err = effective_digest(&ssh, "h", &[], Policy::Ssh).unwrap_err();
        assert_eq!(err, ConfigError::Unavailable, "{}", ssh.display());
    }
}

#[test]
fn unusable_executable_is_refused() {
    let bin = Bin::new("ssh-config-unusable");
    let err = effective_digest(&bin.root.join("ssh"), "h", &[], Policy::Ssh).unwrap_err();
    assert_eq!(err, ConfigError::Unavailable);
}

#[test]
fn unsafe_target_is_refused() {
    let bin = Bin::new("ssh-config-target");
    let ssh = bin.ssh("OpenSSH_9.9p1");
    let err = effective_digest(&ssh, "-oProxyCommand=x", &[], Policy::Ssh).unwrap_err();
    assert_eq!(err.to_string(), "unsafe SSH target");
}

#[test]
fn invalid_elements_are_refused() {
    let bin = Bin::new("ssh-config-elements");
    let ssh = bin.ssh("OpenSSH_9.9p1");
    for bad in ["", "a\tb", "a\rb", "a\nb"] {
        let err = effective_digest(&ssh, "h", &argv(&["-N", bad]), Policy::Ssh).unwrap_err();
        assert_eq!(err, ConfigError::InvalidElement, "{bad:?}");
    }
}

#[test]
fn truncated_forward_is_refused() {
    let bin = Bin::new("ssh-config-truncated");
    let ssh = bin.ssh("OpenSSH_9.9p1");
    for flag in ["-L", "-R", "-D"] {
        let err = effective_digest(&ssh, "h", &argv(&["-N", flag]), Policy::Ssh).unwrap_err();
        assert_eq!(
            err.to_string(),
            "SSH argv ends inside a forwarding option",
            "{flag}"
        );
    }
}

#[test]
fn normalization_keeps_a_missing_final_newline() {
    assert_eq!(normalize(b"a \nb\t"), b"a\nb");
    assert_eq!(normalize(b"a\r\r\n"), b"a\n");
    assert_eq!(normalize(b""), b"");
    assert_eq!(normalize(b" \n\n"), b"\n\n");
}
