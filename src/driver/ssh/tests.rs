//! OpenSSH command and resolution tests, including `test/ssh-driver-test`
//! `resolve_executable_case` and `untrusted_executable_parent_case`.

use super::*;
use crate::driver::tests::{Bin, chmod};
use crate::trust::Platform;
use std::os::unix::fs::symlink;

#[test]
fn requested_command_wins() {
    let bin = Bin::new("ssh-command-requested");
    let chosen = command(Some("my-ssh".into()), &bin.ctx).unwrap();
    assert_eq!(chosen, "my-ssh");
}

#[test]
fn empty_request_means_the_stock_ssh() {
    let bin = Bin::new("ssh-command-empty");
    let stock = bin.script("bin-ssh", "exit 0\n");
    fs::create_dir(bin.root.join("bin")).unwrap();
    fs::rename(&stock, bin.root.join("bin/ssh")).unwrap();
    let chosen = command(Some("".into()), &bin.ctx).unwrap();
    assert_eq!(PathBuf::from(chosen), bin.root.join("bin/ssh"));
}

#[test]
fn termux_prefers_its_prefix_ssh() {
    let bin = Bin::new("ssh-command-termux");
    fs::create_dir(bin.root.join("bin")).unwrap();
    let ssh = bin.root.join("bin/ssh");
    fs::write(&ssh, "").unwrap();
    chmod(&ssh, 0o700);
    assert_eq!(PathBuf::from(command(None, &bin.ctx).unwrap()), ssh);
}

#[test]
fn a_linked_prefix_ssh_is_skipped() {
    let bin = Bin::new("ssh-command-termux-link");
    fs::create_dir(bin.root.join("bin")).unwrap();
    let real = bin.script("real-ssh", "exit 0\n");
    symlink(&real, bin.root.join("bin/ssh")).unwrap();
    let chosen = command(None, &bin.ctx);
    assert_ne!(
        chosen.ok().map(PathBuf::from),
        Some(bin.root.join("bin/ssh"))
    );
}

#[test]
fn elsewhere_the_platform_ssh_is_used() {
    let ctx = TrustContext {
        platform: Platform::Other,
        ..TrustContext::current()
    };
    let stock = ["/usr/bin/ssh", "/bin/ssh"]
        .into_iter()
        .map(Path::new)
        .find(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink())
                && crate::trust::is_executable(p)
        });
    match stock {
        Some(path) => assert_eq!(PathBuf::from(command(None, &ctx).unwrap()), path),
        None => assert_eq!(command(None, &ctx), Err(NoStockSsh)),
    }
}

#[test]
fn resolution_records_path_identity_and_version() {
    let bin = Bin::new("ssh-resolve");
    let ssh = bin.ssh("OpenSSH_9.9p1, test crypto");
    let resolved = resolve(ssh.as_os_str(), &bin.ctx).unwrap();
    assert_eq!(resolved.path(), ssh);
    assert_eq!(resolved.version(), "OpenSSH_9.9p1");
    assert_eq!(*resolved.identity(), FileIdentity::lstat(&ssh).unwrap());
    let record = String::from_utf8(resolved.record()).unwrap();
    let want = format!(
        "path\t{}\nidentity\t{}\nversion\tOpenSSH_9.9p1\n",
        ssh.display(),
        resolved.identity().record()
    );
    assert_eq!(record, want);
}

#[test]
fn publication_writes_the_record_privately() {
    use std::os::unix::fs::PermissionsExt;
    let bin = Bin::new("ssh-resolve-publish");
    let resolved = resolve(bin.ssh("OpenSSH_8.0").as_os_str(), &bin.ctx).unwrap();
    let out = bin.root.join("ssh-source");
    resolved.publish(&out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), resolved.record());
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn writable_parent_is_refused() {
    let bin = Bin::new("ssh-resolve-parent");
    let dir = bin.root.join("writable-bin");
    fs::create_dir(&dir).unwrap();
    let ssh = dir.join("ssh");
    fs::write(&ssh, "#!/bin/sh\necho OpenSSH_9.9p1 >&2\n").unwrap();
    chmod(&ssh, 0o755);
    chmod(&dir, 0o777);
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::Unavailable(..)), "{err:?}");
    assert!(err.to_string().contains("untrusted parent"), "{err}");
}

#[test]
fn missing_executable_is_unavailable() {
    let bin = Bin::new("ssh-resolve-missing");
    let err = resolve(bin.root.join("ssh").as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::Unavailable(..)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("OpenSSH executable is not available: ")
    );
}

#[test]
fn shared_writable_executable_is_refused() {
    let bin = Bin::new("ssh-resolve-writable");
    let ssh = bin.ssh("OpenSSH_9.9p1");
    chmod(&ssh, 0o722);
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::Writable(_)), "{err:?}");
    assert!(err.to_string().contains("group/other writable"));
}

#[test]
fn failing_version_query_is_refused() {
    let bin = Bin::new("ssh-resolve-version-fails");
    let ssh = bin.script("ssh", "echo OpenSSH_9.9p1 >&2; exit 2\n");
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::VersionQuery(_)), "{err:?}");
}

#[test]
fn foreign_version_output_is_refused() {
    let bin = Bin::new("ssh-resolve-foreign");
    let ssh = bin.ssh("Dropbear v2022.83");
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(
        matches!(err, ResolveError::UnrecognizedVersion(_)),
        "{err:?}"
    );
}

#[test]
fn version_older_than_7_6_is_refused() {
    let bin = Bin::new("ssh-resolve-old");
    let err = resolve(bin.ssh("OpenSSH_7.5p1").as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::TooOld(_)), "{err:?}");
    assert_eq!(
        err.to_string(),
        "OpenSSH 7.6 or newer is required: OpenSSH_7.5p1"
    );
}

#[test]
fn version_7_6_is_accepted() {
    let bin = Bin::new("ssh-resolve-floor");
    let resolved = resolve(bin.ssh("OpenSSH_7.6p1 Ubuntu").as_os_str(), &bin.ctx).unwrap();
    assert_eq!(resolved.version(), "OpenSSH_7.6p1");
}

#[test]
fn a_path_with_a_newline_is_unrecordable() {
    let bin = Bin::new("ssh-resolve-newline");
    let dir = bin.root.join("odd\nbin");
    fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o700);
    let ssh = dir.join("ssh");
    crate::test_support::write_script(&ssh, "echo OpenSSH_9.9p1 >&2\n");
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::UnrecordablePath(_)), "{err:?}");
}

#[test]
fn oversized_version_number_is_too_old() {
    let bin = Bin::new("ssh-resolve-oversized");
    let ssh = bin.ssh("OpenSSH_18446744073709551610.0");
    let err = resolve(ssh.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::TooOld(_)), "{err:?}");
}

#[test]
fn requested_command_comes_from_the_environment() {
    crate::isolated_test!(requested_command_comes_from_the_environment, {
        let bin = Bin::new("ssh-command-env");
        // SAFETY: the isolated child runs this one test on one thread.
        unsafe { std::env::set_var(COMMAND_ENV, "my-ssh") };
        assert_eq!(command_from_env(&bin.ctx).unwrap(), "my-ssh");
    });
}

macro_rules! versions {
    ($($name:ident: $text:expr => $want:expr,)*) => {
        $(
            #[test]
            fn $name() {
                let got = openssh_version($text).map(|(v, a, b)| (v, a, b));
                let want: Option<(&str, u64, u64)> = $want;
                assert_eq!(got, want.map(|(v, a, b)| (v.to_owned(), a, b)));
            }
        )*
    };
}

versions! {
    version_with_portable_suffix: "OpenSSH_9.9p1, OpenSSL 3.0" => Some(("OpenSSH_9.9p1", 9, 9)),
    version_ends_at_whitespace: "OpenSSH_8.4p1 Debian-5" => Some(("OpenSSH_8.4p1", 8, 4)),
    version_after_other_text: "client: OpenSSH_10.0" => Some(("OpenSSH_10.0", 10, 0)),
    version_without_minor: "OpenSSH_9" => None,
    version_without_digits: "OpenSSH_x.y OpenSSH_7.9" => Some(("OpenSSH_7.9", 7, 9)),
    version_absent: "Dropbear" => None,
    version_minor_beyond_u32: "OpenSSH_7.99999999999" => Some(("OpenSSH_7.99999999999", 7, 99999999999)),
    version_major_beyond_u32: "OpenSSH_4294967296.0" => Some(("OpenSSH_4294967296.0", 4294967296, 0)),
    version_beyond_i64: "OpenSSH_9223372036854775808.0" => Some(("OpenSSH_9223372036854775808.0", 0, 0)),
    version_at_i64_max: "OpenSSH_9223372036854775807.0" => Some(("OpenSSH_9223372036854775807.0", 9223372036854775807, 0)),
    version_with_empty_minor: "OpenSSH_9." => None,
    version_with_leading_zeros: "OpenSSH_08.01" => Some(("OpenSSH_08.01", 8, 1)),
}
