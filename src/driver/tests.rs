//! Driver helper tests, and the fixture the driver modules' tests share.

use super::*;
use crate::test_support::{test_dir, write_script};
use crate::trust::Platform;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// A loopback port held by a bound socket that does not listen, for as
/// long as the returned descriptor lives: connections to `127.0.0.1` on it
/// are refused, since they match this exact socket first, and on Linux
/// nothing else can bind it in the meantime (it does not set
/// `SO_REUSEADDR`), so no parallel test can start listening there.
pub(crate) fn reserved_port() -> (std::os::fd::OwnedFd, u16) {
    use std::os::fd::FromRawFd;
    // SAFETY: plain socket calls on a zeroed sockaddr_in of the right size;
    // the descriptor is owned once, by the returned OwnedFd.
    unsafe {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let kind = libc::SOCK_STREAM | libc::SOCK_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let kind = libc::SOCK_STREAM;
        let fd = libc::socket(libc::AF_INET, kind, 0);
        assert!(fd >= 0, "socket: {}", io::Error::last_os_error());
        let owned = std::os::fd::OwnedFd::from_raw_fd(fd);
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let mut addr: libc::sockaddr_in = std::mem::zeroed();
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            addr.sin_len = std::mem::size_of::<libc::sockaddr_in>() as u8;
        }
        addr.sin_family = libc::AF_INET as libc::sa_family_t;
        addr.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let raw = &mut addr as *mut libc::sockaddr_in as *mut libc::sockaddr;
        assert_eq!(
            libc::bind(fd, raw, len),
            0,
            "bind: {}",
            io::Error::last_os_error()
        );
        assert_eq!(libc::getsockname(fd, raw, &mut len), 0);
        (owned, u16::from_be(addr.sin_port))
    }
}

pub(crate) fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A private canonical directory for fixture executables, with a trust
/// context whose ancestor walk stops at it, so results do not depend on
/// the host's real ancestors (the Termux rule makes it an anchor).
pub(crate) struct Bin {
    pub root: PathBuf,
    pub ctx: TrustContext,
}

impl Bin {
    pub fn new(name: &str) -> Self {
        let root = fs::canonicalize(test_dir(name)).unwrap();
        chmod(&root, 0o700);
        let ctx = TrustContext {
            platform: Platform::Termux {
                prefix: root.clone(),
            },
            ..TrustContext::current()
        };
        Self { root, ctx }
    }

    /// A shell script `name` running `body`, mode 0700, ready to run.
    pub fn script(&self, name: &str, body: &str) -> PathBuf {
        let path = self.root.join(name);
        write_script(&path, body);
        path
    }

    /// A fake OpenSSH: `-V` prints `version` on stderr; `-G` logs its
    /// arguments, one per line, to `ssh-log` and prints the file
    /// `effective`; anything else is a launch, appended to `launches`.
    pub fn ssh(&self, version: &str) -> PathBuf {
        let root = self.root.display();
        fs::write(
            self.root.join("effective"),
            "hostname shell.example.com\nuser example\n",
        )
        .unwrap();
        self.script(
            "ssh",
            &format!(
                "case $1 in\n\
                 -V) echo '{version}' >&2 ;;\n\
                 -G) printf '%s\\n' \"$@\" >'{root}/ssh-log'; cat '{root}/effective' ;;\n\
                 *) echo \"$*\" >>'{root}/launches' ;;\n\
                 esac\n"
            ),
        )
    }

    /// Replace what the fake `ssh -G` prints.
    pub fn set_effective(&self, text: &str) {
        fs::write(self.root.join("effective"), text).unwrap();
    }
}

#[test]
fn builtin_drivers_are_exactly_the_four() {
    for driver in ["ssh", "autossh", "et", "ettun"] {
        assert!(is_builtin(driver), "{driver}");
    }
    for driver in ["example", "SSH", "", "ssh2"] {
        assert!(!is_builtin(driver), "{driver}");
    }
}

#[test]
fn location_needs_private_writes() {
    let bin = Bin::new("driver-locate-mode");
    let tool = bin.script("tool", "exit 0\n");
    assert!(locate(tool.as_os_str(), &bin.ctx).is_ok());
    for mode in [0o720, 0o702] {
        chmod(&tool, mode);
        let err = locate(tool.as_os_str(), &bin.ctx).unwrap_err();
        assert!(matches!(err, LocateError::Writable(_)), "{mode:o} {err:?}");
    }
}

#[test]
fn a_stranger_owner_is_refused_before_the_mode() {
    let bin = Bin::new("driver-vet-owner");
    let tool = bin.script("tool", "exit 0\n");
    chmod(&tool, 0o722);
    let meta = fs::symlink_metadata(&tool).unwrap();
    let stranger = TrustContext {
        euid: meta.uid().wrapping_add(1).max(1),
        ..bin.ctx.clone()
    };
    if meta.uid() == 0 {
        // Root-owned files are trusted for everyone; covered below.
        assert_eq!(vet(&meta, &stranger), Err(Vetting::Writable));
    } else {
        assert_eq!(vet(&meta, &stranger), Err(Vetting::UntrustedOwner));
    }
    assert_eq!(vet(&meta, &bin.ctx), Err(Vetting::Writable));
}

#[test]
fn a_root_owned_executable_is_trusted_by_anyone() {
    let root_file = ["/bin/sh", "/usr/bin/env"]
        .into_iter()
        .filter_map(|p| fs::metadata(p).ok())
        .find(|m| m.uid() == 0 && m.mode() & 0o022 == 0);
    let Some(meta) = root_file else {
        return; // No root-owned file to test with (some Termux layouts).
    };
    let stranger = TrustContext {
        euid: 4242,
        ..TrustContext::current()
    };
    assert_eq!(vet(&meta, &stranger), Ok(()));
}

#[test]
fn record_fields_follow_bash_read() {
    let parsed: Vec<(&[u8], &[u8])> =
        record::fields(b"path\t/a\tb\n\tkey\t\tvalue\t\nbare\n").collect();
    let want: [(&[u8], &[u8]); 4] = [
        (b"path", b"/a\tb"),
        (b"key", b"value"),
        (b"bare", b""),
        (b"", b""),
    ];
    assert_eq!(parsed, want);
}

#[test]
fn records_are_written_one_key_per_line() {
    let mut out = Vec::new();
    record::push(&mut out, record::PATH, b"/usr/bin/ssh");
    record::push(&mut out, record::VERSION, b"OpenSSH_9.9p1");
    assert_eq!(out, b"path\t/usr/bin/ssh\nversion\tOpenSSH_9.9p1\n");
}

#[test]
fn version_text_reads_both_streams() {
    let bin = Bin::new("driver-version");
    let tool = bin.script("tool", "echo out; echo err >&2\n");
    let text = version_text(&tool).unwrap();
    assert!(text.contains("out") && text.contains("err"), "{text}");
}

#[test]
fn version_text_needs_success() {
    let bin = Bin::new("driver-version-fail");
    let tool = bin.script("tool", "echo 'tool 1.0'; exit 1\n");
    assert!(version_text(&tool).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn probes_read_no_input() {
    crate::isolated_test!(probes_read_no_input, {
        // Give this process a pipe for input, so an inherited one shows.
        let mut fds = [0; 2];
        // SAFETY: pipe fills two descriptors; dup2 replaces this isolated
        // child's own standard input, which nothing else reads.
        unsafe {
            assert_eq!(libc::pipe(fds.as_mut_ptr()), 0);
            assert_eq!(libc::dup2(fds[0], 0), 0);
        }
        let bin = Bin::new("driver-probe-stdin");
        let tool = bin.script("tool", "readlink /proc/$$/fd/0\n");
        let output = run_captured(&tool, ["-V"]).unwrap();
        assert_eq!(output.stdout, b"/dev/null\n");
    });
}

#[test]
fn probes_run_in_the_c_locale_without_input() {
    let bin = Bin::new("driver-probe-env");
    let tool = bin.script("tool", "echo \"$LC_ALL\"; cat\n");
    let output = run_captured(&tool, ["-V"]).unwrap();
    assert_eq!(output.stdout, b"C\n");
}

#[cfg(target_os = "linux")]
#[test]
fn executable_launch_retries_after_the_writer_closes() {
    let bin = Bin::new("driver-exec-busy");
    let path = bin.script("tool", "echo ran\n");
    let mut writer = Some(fs::OpenOptions::new().write(true).open(&path).unwrap());
    let output = retry_exec_busy(|| {
        let result = Command::new(&path).output();
        if let Some(writer) = writer.take() {
            assert_eq!(
                result.as_ref().unwrap_err().raw_os_error(),
                Some(libc::ETXTBSY)
            );
            drop(writer);
        }
        result
    })
    .unwrap();
    assert!(output.status.success());
    assert_eq!(output.stdout, b"ran\n");
}

#[test]
fn executable_launch_does_not_retry_unrelated_errors() {
    let mut calls = 0;
    let failure = retry_exec_busy(|| {
        calls += 1;
        Err::<(), _>(io::Error::from_raw_os_error(libc::ENOEXEC))
    });
    assert_eq!(failure.unwrap_err().raw_os_error(), Some(libc::ENOEXEC));
    assert_eq!(calls, 1);
}

#[test]
fn commands_come_from_the_environment() {
    crate::isolated_test!(commands_come_from_the_environment, {
        // SAFETY: the isolated child runs this one test on one thread.
        unsafe {
            std::env::set_var(ssh::COMMAND_ENV, "/opt/ssh");
            std::env::set_var(autossh::COMMAND_ENV, "/opt/autossh");
            std::env::set_var(et::COMMAND_ENV, "/opt/et");
        }
        let commands = Commands::from_env();
        assert_eq!(commands.ssh.as_deref(), Some(OsStr::new("/opt/ssh")));
        assert_eq!(commands.autossh, "/opt/autossh");
        assert_eq!(commands.et, et::Selection::Explicit("/opt/et".into()));
    });
}

/// Stand in for the Termux stock location without touching the real
/// system binary. Count only command-driven queries after setup.
fn stock_version_fixture(name: &str) -> (Bin, Commands, PathBuf) {
    let bin = Bin::new(name);
    crate::runtime::test_fixture::private_dir(&bin.root.join("bin"));
    let log = bin.root.join("version-queries");
    bin.script(
        "bin/ssh",
        &format!(
            "[ \"$1\" = -V ] || exit 64\n\
             printf '%s\\n' queried >>'{}'\n\
             echo OpenSSH_9.9p1 >&2\n",
            log.display(),
        ),
    );
    fs::write(&log, "").unwrap();
    let commands = Commands::new(None, "autossh".into(), et::Selection::Automatic);
    (bin, commands, log)
}

#[test]
fn stock_openssh_probes_once_for_sixteen_resolutions() {
    let (bin, commands, log) = stock_version_fixture("stock-ssh-probes-once");
    for _ in 0..16 {
        let resolved = commands.openssh(&bin.ctx).unwrap();
        assert_eq!(resolved.version(), "OpenSSH_9.9p1");
    }
    assert_eq!(fs::read_to_string(log).unwrap(), "queried\n");
}

#[test]
fn explicit_openssh_path_does_not_use_a_stock_result() {
    let (bin, mut commands, log) = stock_version_fixture("stock-ssh-override-probes");
    commands.openssh(&bin.ctx).unwrap();
    commands.ssh = Some(bin.root.join("bin/ssh").into());
    commands.openssh(&bin.ctx).unwrap();
    commands.openssh(&bin.ctx).unwrap();
    assert_eq!(
        fs::read_to_string(log).unwrap(),
        "queried\nqueried\nqueried\n"
    );
}

#[test]
fn stock_openssh_revalidates_ancestors_on_every_resolution() {
    let (bin, commands, log) = stock_version_fixture("stock-ssh-ancestor-changes");
    commands.openssh(&bin.ctx).unwrap();
    chmod(&bin.root.join("bin"), 0o777);
    let err = commands.openssh(&bin.ctx).unwrap_err();
    assert!(matches!(
        err,
        ssh::Unresolved::Ssh(ssh::ResolveError::Unavailable(..))
    ));
    assert_eq!(fs::read_to_string(log).unwrap(), "queried\n");
}

#[test]
fn stock_openssh_replacement_must_pass_its_own_probe() {
    let (bin, commands, _) = stock_version_fixture("stock-ssh-replacement");
    commands.openssh(&bin.ctx).unwrap();
    let replacement = bin.script("replacement", "echo OpenSSH_7.5p1 >&2\n");
    fs::rename(replacement, bin.root.join("bin/ssh")).unwrap();
    let err = commands.openssh(&bin.ctx).unwrap_err();
    assert!(matches!(
        err,
        ssh::Unresolved::Ssh(ssh::ResolveError::TooOld(_))
    ));
}

#[test]
fn stock_openssh_probe_is_not_shared_between_invocations() {
    let (bin, commands, log) = stock_version_fixture("stock-ssh-fresh-commands");
    commands.openssh(&bin.ctx).unwrap();
    let next = Commands::new(Some("".into()), "autossh".into(), et::Selection::Automatic);
    next.openssh(&bin.ctx).unwrap();
    next.openssh(&bin.ctx).unwrap();
    assert_eq!(fs::read_to_string(log).unwrap(), "queried\nqueried\n");
}

#[test]
fn stock_openssh_does_not_accept_a_version_from_an_executable_replaced_mid_probe() {
    let (bin, commands, _) = stock_version_fixture("stock-ssh-probe-race");
    let setup = bin.root.join("armed");
    let replacement = bin.script("replacement", "echo OpenSSH_7.5p1 >&2\n");
    bin.script(
        "bin/ssh",
        &format!(
            "if [ -e '{}' ]; then mv -f '{}' '{}' || exit 70; fi\n\
             echo OpenSSH_9.9p1 >&2\n",
            setup.display(),
            replacement.display(),
            bin.root.join("bin/ssh").display(),
        ),
    );
    fs::write(setup, "").unwrap();
    let changed = commands.openssh(&bin.ctx).unwrap_err();
    assert!(matches!(
        changed,
        ssh::Unresolved::Ssh(ssh::ResolveError::ChangedDuringProbe(_))
    ));
    let err = commands.openssh(&bin.ctx).unwrap_err();
    assert!(matches!(
        err,
        ssh::Unresolved::Ssh(ssh::ResolveError::TooOld(_))
    ));
}
