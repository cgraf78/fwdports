//! Snapshot tests, including `test/runtime-security-test`
//! `replacement_race_case`.

use super::*;
use crate::test_support::test_dir;
use crate::trust::Platform;
use std::error::Error;
use std::fs::{OpenOptions, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

fn ctx() -> TrustContext {
    TrustContext {
        platform: Platform::Other,
        ..TrustContext::current()
    }
}

/// `root/config/driver` (mode 0700) and an empty `root/out` directory.
struct Fixture {
    anchor: PathBuf,
    source: PathBuf,
    out: PathBuf,
}

impl Fixture {
    fn new(name: &str) -> Self {
        let root = fs::canonicalize(test_dir(name)).unwrap();
        chmod(&root, 0o700);
        let anchor = root.join("config");
        fs::create_dir(&anchor).unwrap();
        chmod(&anchor, 0o700);
        let out = root.join("out");
        fs::create_dir(&out).unwrap();
        chmod(&out, 0o700);
        let source = anchor.join("driver");
        fs::write(&source, "#!/bin/sh\nexit 0\n").unwrap();
        chmod(&source, 0o700);
        Self {
            anchor,
            source,
            out,
        }
    }

    fn request<'a>(&'a self, dest: &'a Path, kind: SnapshotKind) -> SnapshotRequest<'a> {
        SnapshotRequest {
            source: &self.source,
            destination: dest,
            anchor: &self.anchor,
            allowed_root: None,
            kind,
        }
    }

    fn snapshot(&self, dest: &Path, kind: SnapshotKind) -> Result<Sha256, SnapshotError> {
        snapshot_trusted_file(&self.request(dest, kind), &ctx())
    }
}

fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn copies_executable_with_private_mode_and_digest() {
    let fx = Fixture::new("snapshot-exec");
    let dest = fx.out.join("driver");
    let digest = fx.snapshot(&dest, SnapshotKind::Executable).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), fs::read(&fx.source).unwrap());
    assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o7777, 0o700);
    assert_eq!(digest, digest::sha256_file(&fx.source).unwrap());
    assert_eq!(entries(&fx.out), ["driver"]);
}

#[test]
fn pinned_snapshot_does_not_replace_a_destination_created_during_copy() {
    let fx = Fixture::new("snapshot-pinned-destination-race");
    let dest = fx.out.join("driver");
    let identity = FileIdentity::lstat(&fx.source).unwrap();
    let digest = digest::sha256_file(&fx.source).unwrap();
    let err = snapshot_pinned_with(&fx.source, &identity, &digest, &dest, &ctx(), || {
        fs::write(&dest, b"created by another publisher").unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, SnapshotError::DestinationExists));
    assert_eq!(fs::read(&dest).unwrap(), b"created by another publisher");
    assert_eq!(entries(&fx.out), ["driver"]);
}

#[test]
fn pinned_snapshot_refuses_source_drift_during_copy() {
    let fx = Fixture::new("snapshot-pinned-source-race");
    let dest = fx.out.join("driver");
    let identity = FileIdentity::lstat(&fx.source).unwrap();
    let digest = digest::sha256_file(&fx.source).unwrap();
    let err = snapshot_pinned_with(&fx.source, &identity, &digest, &dest, &ctx(), || {
        fs::write(&fx.source, b"changed while copied").unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, SnapshotError::Changed));
    assert!(entries(&fx.out).is_empty());
}

#[test]
fn file_kind_gets_mode_0600() {
    let fx = Fixture::new("snapshot-file");
    chmod(&fx.source, 0o644);
    let dest = fx.out.join("config");
    fx.snapshot(&dest, SnapshotKind::File).unwrap();
    assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o7777, 0o600);
}

#[test]
fn replaces_existing_destination() {
    let fx = Fixture::new("snapshot-replace");
    let dest = fx.out.join("driver");
    fs::write(&dest, "old").unwrap();
    fx.snapshot(&dest, SnapshotKind::Executable).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), fs::read(&fx.source).unwrap());
}

#[test]
fn snapshot_through_trusted_symlink_copies_target() {
    let fx = Fixture::new("snapshot-link");
    let sources = fx.anchor.join("sources");
    fs::create_dir(&sources).unwrap();
    chmod(&sources, 0o700);
    let real = sources.join("real");
    fs::write(&real, "data\n").unwrap();
    chmod(&real, 0o600);
    let link = fx.anchor.join("tunnels.conf");
    symlink("sources/real", &link).unwrap();
    let dest = fx.out.join("config");
    let request = SnapshotRequest {
        source: &link,
        ..fx.request(&dest, SnapshotKind::File)
    };
    snapshot_trusted_file(&request, &ctx()).unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"data\n");
}

#[test]
fn replacement_race() {
    let fx = Fixture::new("snapshot-race");
    let dest = fx.out.join("driver");
    let err = snapshot_with(&fx.request(&dest, SnapshotKind::Executable), &ctx(), || {
        let mut file = OpenOptions::new().append(true).open(&fx.source).unwrap();
        file.write_all(b"# replaced\n").unwrap();
    })
    .unwrap_err();
    assert_eq!(err.to_string(), "trusted source changed while being copied");
    assert_eq!(entries(&fx.out), Vec::<String>::new());
}

#[test]
fn rename_replacement_during_copy_is_rejected() {
    // Same size and mode, new inode: only the identity comparison sees it.
    let fx = Fixture::new("snapshot-rename-race");
    let dest = fx.out.join("driver");
    let err = snapshot_with(&fx.request(&dest, SnapshotKind::Executable), &ctx(), || {
        let other = fx.anchor.join("other");
        fs::write(&other, fs::read(&fx.source).unwrap()).unwrap();
        chmod(&other, 0o700);
        fs::rename(&other, &fx.source).unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, SnapshotError::Changed), "{err}");
    assert_eq!(entries(&fx.out), Vec::<String>::new());
}

#[test]
fn source_turned_untrusted_during_copy_is_rejected() {
    let fx = Fixture::new("snapshot-untrusted-after");
    let dest = fx.out.join("driver");
    let err = snapshot_with(&fx.request(&dest, SnapshotKind::Executable), &ctx(), || {
        chmod(&fx.source, 0o777)
    })
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted path: {}", fx.source.display())
    );
    assert_eq!(entries(&fx.out), Vec::<String>::new());
}

#[test]
fn untrusted_source_is_rejected_before_copy() {
    let fx = Fixture::new("snapshot-untrusted");
    chmod(&fx.source, 0o777);
    let err = fx
        .snapshot(&fx.out.join("driver"), SnapshotKind::Executable)
        .unwrap_err();
    assert!(matches!(err, SnapshotError::Source(_)), "{err}");
    assert_eq!(entries(&fx.out), Vec::<String>::new());
}

#[test]
fn non_executable_source_for_executable_kind_is_wrong_type() {
    let fx = Fixture::new("snapshot-kind");
    chmod(&fx.source, 0o600);
    let err = fx
        .snapshot(&fx.out.join("driver"), SnapshotKind::Executable)
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("trusted path has the wrong type: {}", fx.source.display())
    );
}

#[test]
fn missing_parent_is_unavailable() {
    let fx = Fixture::new("snapshot-parent-missing");
    let dest = fx.out.join("missing").join("driver");
    let err = fx.snapshot(&dest, SnapshotKind::Executable).unwrap_err();
    assert_eq!(err.to_string(), "snapshot parent is unavailable");
}

#[test]
fn symlinked_parent_is_unavailable() {
    let fx = Fixture::new("snapshot-parent-link");
    let root = fx.out.parent().unwrap();
    symlink("out", root.join("alias")).unwrap();
    let err = fx
        .snapshot(&root.join("alias").join("driver"), SnapshotKind::Executable)
        .unwrap_err();
    assert_eq!(err.to_string(), "snapshot parent is unavailable");
}

#[test]
fn bare_destination_name_has_no_parent() {
    let fx = Fixture::new("snapshot-parent-bare");
    let err = fx
        .snapshot(Path::new("driver"), SnapshotKind::Executable)
        .unwrap_err();
    assert_eq!(err.to_string(), "snapshot parent is unavailable");
}

#[test]
fn untrusted_parent_is_rejected() {
    let fx = Fixture::new("snapshot-parent-untrusted");
    chmod(&fx.out, 0o777);
    let err = fx
        .snapshot(&fx.out.join("driver"), SnapshotKind::Executable)
        .unwrap_err();
    chmod(&fx.out, 0o700);
    assert_eq!(
        err.to_string(),
        format!("untrusted snapshot parent: {}", fx.out.display())
    );
    assert_eq!(entries(&fx.out), Vec::<String>::new());
}

#[test]
fn divergence_directory_destination_fails_and_cleans_up() {
    // Bash's `mv -f` moved the snapshot into the directory instead.
    let fx = Fixture::new("snapshot-dir-dest");
    let dest = fx.out.join("driver");
    fs::create_dir(&dest).unwrap();
    fs::write(dest.join("keep"), "x").unwrap();
    let err = fx.snapshot(&dest, SnapshotKind::Executable).unwrap_err();
    assert!(matches!(err, SnapshotError::CannotPublish(..)), "{err}");
    assert_eq!(entries(&fx.out), ["driver"]);
    assert_eq!(entries(&dest), ["keep"]);
}

#[test]
fn copy_refuses_a_different_inode() {
    // The source was swapped between identification and open.
    let fx = Fixture::new("snapshot-copy-inode");
    let other = fx.anchor.join("other");
    fs::write(&other, "other").unwrap();
    let identity = FileIdentity::lstat(&other).unwrap();
    let mut out = fs::File::create(fx.out.join("copy")).unwrap();
    let err = copy_from(&fx.source, &identity, &mut out).unwrap_err();
    assert!(matches!(err, SnapshotError::Changed), "{err}");
}

#[test]
fn copy_treats_a_source_swapped_for_a_symlink_as_changed() {
    let fx = Fixture::new("snapshot-copy-link");
    let link = fx.anchor.join("link");
    symlink("driver", &link).unwrap();
    let identity = FileIdentity::lstat(&fx.source).unwrap();
    let mut out = fs::File::create(fx.out.join("copy")).unwrap();
    let err = copy_from(&link, &identity, &mut out).unwrap_err();
    assert!(matches!(err, SnapshotError::Changed), "{err}");
}

#[test]
fn copy_reports_a_vanished_source_with_its_cause() {
    let fx = Fixture::new("snapshot-copy-missing");
    let identity = FileIdentity::lstat(&fx.source).unwrap();
    fs::remove_file(&fx.source).unwrap();
    let mut out = fs::File::create(fx.out.join("copy")).unwrap();
    let err = copy_from(&fx.source, &identity, &mut out).unwrap_err();
    assert_eq!(err.to_string(), "cannot copy trusted source");
    let cause = err.source().unwrap().downcast_ref::<io::Error>().unwrap();
    assert_eq!(cause.kind(), io::ErrorKind::NotFound);
}

#[test]
fn unwritable_parent_cannot_hold_the_temporary() {
    // Mode 0500 is still trusted (owner, no group/other write) but refuses
    // new entries. Root bypasses directory permissions, so skip as root.
    if ctx().euid == 0 {
        return;
    }
    let fx = Fixture::new("snapshot-cannot-create");
    chmod(&fx.out, 0o500);
    let err = fx
        .snapshot(&fx.out.join("driver"), SnapshotKind::Executable)
        .unwrap_err();
    chmod(&fx.out, 0o700);
    assert!(
        matches!(&err, SnapshotError::CannotCreate(parent, cause)
            if *parent == fx.out && cause.kind() == io::ErrorKind::PermissionDenied),
        "{err}"
    );
}

#[test]
fn write_failure_is_a_copy_error_and_cleans_up() {
    crate::isolated_test!(write_failure_is_a_copy_error_and_cleans_up, {
        let fx = Fixture::new("snapshot-write-fail");
        fs::write(&fx.source, vec![b'#'; 4096]).unwrap();
        chmod(&fx.source, 0o700);
        // As in fileio's write-failure test: a file-size limit makes the
        // copy's write(2) fail with EFBIG instead of killing the process.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            let limit = libc::rlimit {
                rlim_cur: 8,
                rlim_max: libc::RLIM_INFINITY,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        let result = fx.snapshot(&fx.out.join("driver"), SnapshotKind::Executable);
        unsafe {
            let limit = libc::rlimit {
                rlim_cur: libc::RLIM_INFINITY,
                rlim_max: libc::RLIM_INFINITY,
            };
            assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
        }
        let err = result.unwrap_err();
        assert!(matches!(err, SnapshotError::CannotCopy(_)), "{err}");
        assert_eq!(entries(&fx.out), Vec::<String>::new());
    });
}
