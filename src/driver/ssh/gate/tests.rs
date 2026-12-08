//! SSH gate tests, including `test/ssh-driver-test` `retry_gate_case`.

use super::*;
use crate::driver::ssh::config::{Policy, effective_digest};
use crate::driver::ssh::resolve;
use crate::driver::tests::{Bin, chmod};

/// A prepared gate in `ROOT/generation` for a fake `ssh` launched with
/// `-N -T shell.example.com`.
struct Scene {
    bin: Bin,
    ssh: PathBuf,
    dir: PathBuf,
}

impl Scene {
    fn new(name: &str) -> Self {
        let bin = Bin::new(name);
        let ssh = bin.ssh("OpenSSH_9.9p1");
        let resolved = resolve(ssh.as_os_str(), &bin.ctx).unwrap();
        let options = vec!["-N".to_owned(), "-T".to_owned()];
        let digest = effective_digest(&ssh, "shell.example.com", &options, Policy::Ssh).unwrap();
        let dir = bin.root.join("generation");
        prepare(&dir, &resolved, digest).unwrap();
        Self { bin, ssh, dir }
    }

    fn args() -> Vec<OsString> {
        ["-N", "-T", "shell.example.com"]
            .map(OsString::from)
            .to_vec()
    }

    fn check(&self) -> Result<PathBuf, GateError> {
        check(&self.dir, &Self::args())
    }

    fn drift(&self) -> Option<String> {
        fs::read_to_string(self.dir.join(DRIFT_FILE)).ok()
    }

    fn launches(&self) -> String {
        fs::read_to_string(self.bin.root.join("launches")).unwrap_or_default()
    }
}

#[test]
fn preparation_records_identity_and_digest_privately() {
    let scene = Scene::new("ssh-gate-prepare");
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&scene.dir), 0o700);
    for name in [IDENTITY_FILE, DIGEST_FILE] {
        assert_eq!(mode(&scene.dir.join(name)), 0o600, "{name}");
    }
    let digest = fs::read_to_string(scene.dir.join(DIGEST_FILE)).unwrap();
    assert_eq!(digest.len(), 65);
    assert!(!digest.contains("shell.example.com"));
}

#[test]
fn matching_generation_launches() {
    let scene = Scene::new("ssh-gate-match");
    let mut command = command(&scene.dir, &Scene::args()).unwrap();
    assert!(command.status().unwrap().success());
    assert_eq!(scene.launches(), "-N -T shell.example.com\n");
    assert_eq!(scene.drift(), None);
}

#[test]
fn config_drift_refuses_the_launch() {
    let scene = Scene::new("ssh-gate-config");
    scene
        .bin
        .set_effective("hostname changed.example.com\nuser example\n");
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Config)));
    let marker = scene.drift().unwrap();
    assert_eq!(marker, "ssh-config-drift\n");
    assert!(!marker.contains("changed.example.com"));
    assert!(command(&scene.dir, &Scene::args()).is_err());
    assert_eq!(scene.launches(), "", "drift launched a transport");
}

#[test]
fn whitespace_only_changes_are_not_drift() {
    let scene = Scene::new("ssh-gate-whitespace");
    scene
        .bin
        .set_effective("hostname shell.example.com  \r\nuser example\n");
    assert_eq!(scene.check(), Ok(scene.ssh.clone()));
}

#[test]
fn a_pass_clears_an_old_drift_marker() {
    let scene = Scene::new("ssh-gate-clear");
    fs::write(scene.dir.join(DRIFT_FILE), "ssh-config-drift\n").unwrap();
    assert!(scene.check().is_ok());
    assert_eq!(scene.drift(), None);
}

#[test]
fn replaced_executable_is_binary_drift() {
    let scene = Scene::new("ssh-gate-binary");
    let replacement = scene.bin.root.join("ssh.new");
    fs::copy(&scene.ssh, &replacement).unwrap();
    fs::rename(&replacement, &scene.ssh).unwrap();
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Binary)));
    assert_eq!(scene.drift().unwrap(), "ssh-binary-drift\n");
}

#[test]
fn changed_mode_is_binary_drift() {
    let scene = Scene::new("ssh-gate-mode");
    chmod(&scene.ssh, 0o755);
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Binary)));
}

#[test]
fn missing_executable_is_binary_drift() {
    let scene = Scene::new("ssh-gate-missing");
    fs::remove_file(&scene.ssh).unwrap();
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Binary)));
}

#[test]
fn missing_records_are_binary_drift() {
    for name in [IDENTITY_FILE, DIGEST_FILE] {
        let scene = Scene::new(&format!("ssh-gate-no-{name}"));
        fs::remove_file(scene.dir.join(name)).unwrap();
        assert_eq!(
            scene.check(),
            Err(GateError::Drift(Drift::Binary)),
            "{name}"
        );
    }
}

#[test]
fn corrupt_digest_is_binary_drift() {
    for text in [
        "",
        "abc\n",
        &"A".repeat(64),
        &format!("{}\nx", "a".repeat(64)),
    ] {
        let scene = Scene::new("ssh-gate-corrupt-digest");
        fs::write(scene.dir.join(DIGEST_FILE), text).unwrap();
        assert_eq!(
            scene.check(),
            Err(GateError::Drift(Drift::Binary)),
            "{text:?}"
        );
    }
}

#[test]
fn identity_record_without_a_path_is_binary_drift() {
    let scene = Scene::new("ssh-gate-no-path");
    let record = fs::read_to_string(scene.dir.join(IDENTITY_FILE)).unwrap();
    let kept: String = record
        .lines()
        .filter(|l| !l.starts_with("path\t"))
        .map(|l| format!("{l}\n"))
        .collect();
    fs::write(scene.dir.join(IDENTITY_FILE), kept).unwrap();
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Binary)));
}

#[test]
fn failing_expansion_is_config_drift() {
    let scene = Scene::new("ssh-gate-expansion-fails");
    // Same identity, so only the expansion can fail: make it unreadable.
    fs::remove_file(scene.bin.root.join("effective")).unwrap();
    fs::create_dir(scene.bin.root.join("effective")).unwrap();
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Config)));
}

#[test]
fn the_last_argument_is_the_target() {
    let scene = Scene::new("ssh-gate-target");
    assert!(scene.check().is_ok());
    let log = fs::read_to_string(scene.bin.root.join("ssh-log")).unwrap();
    assert_eq!(log, "-G\n-N\n-T\nshell.example.com\n");
}

#[test]
fn launch_without_arguments_is_a_usage_error() {
    let scene = Scene::new("ssh-gate-usage");
    let err = command(&scene.dir, &[]).unwrap_err();
    assert_eq!(err, GateError::Usage);
    assert_eq!(err.exit_code(), 64);
    assert_eq!(scene.launches(), "");
}

#[test]
fn check_without_arguments_touches_no_drift_record() {
    let scene = Scene::new("ssh-gate-usage-check");
    assert_eq!(check(&scene.dir, &[]), Err(GateError::Usage));
    assert_eq!(scene.drift(), None, "a usage error recorded drift");
    fs::write(scene.dir.join(DRIFT_FILE), "ssh-binary-drift\n").unwrap();
    assert_eq!(check(&scene.dir, &[]), Err(GateError::Usage));
    assert_eq!(scene.drift().as_deref(), Some("ssh-binary-drift\n"));
}

#[test]
fn drift_exits_with_ex_config() {
    assert_eq!(GateError::Drift(Drift::Binary).exit_code(), 78);
    assert_eq!(GateError::Drift(Drift::Config).exit_code(), 78);
}

#[test]
fn identity_record_is_read_as_bash_read_it() {
    let scene = Scene::new("ssh-gate-record-tabs");
    let path = scene.dir.join(IDENTITY_FILE);
    let record = fs::read_to_string(&path).unwrap();
    // Runs of tabs separate, and surrounding tabs are trimmed.
    let spaced = record.replace("path\t", "\tpath\t\t").replace('\n', "\t\n");
    fs::write(&path, &spaced).unwrap();
    assert!(scene.check().is_ok(), "{spaced:?}");
    // A bare `path` line empties the path again.
    fs::write(&path, format!("{record}path\n")).unwrap();
    assert_eq!(scene.check(), Err(GateError::Drift(Drift::Binary)));
}

#[test]
fn digest_record_may_end_in_several_newlines() {
    let scene = Scene::new("ssh-gate-digest-newlines");
    let path = scene.dir.join(DIGEST_FILE);
    let digest = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("{digest}\n\n")).unwrap();
    assert!(scene.check().is_ok());
}

#[test]
fn linked_records_are_binary_drift() {
    for name in [IDENTITY_FILE, DIGEST_FILE] {
        let scene = Scene::new(&format!("ssh-gate-linked-{name}"));
        let record = scene.dir.join(name);
        let elsewhere = scene.bin.root.join(format!("copy-{name}"));
        fs::rename(&record, &elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, &record).unwrap();
        assert_eq!(
            scene.check(),
            Err(GateError::Drift(Drift::Binary)),
            "{name}"
        );
    }
}

#[test]
fn arguments_that_are_not_text_are_config_drift() {
    use std::os::unix::ffi::OsStringExt;
    let scene = Scene::new("ssh-gate-bytes");
    let args = [
        OsString::from("-N"),
        OsString::from_vec(b"shell\xffexample".to_vec()),
    ];
    assert_eq!(
        check(&scene.dir, &args),
        Err(GateError::Drift(Drift::Config))
    );
}

#[test]
fn failed_preparation_leaves_no_ready_marker() {
    let scene = Scene::new("ssh-gate-prepare-fails");
    assert!(scene.dir.join(DIGEST_FILE).exists());
    // A directory where the identity goes makes its publication fail.
    fs::remove_file(scene.dir.join(IDENTITY_FILE)).unwrap();
    fs::create_dir(scene.dir.join(IDENTITY_FILE)).unwrap();
    let ssh = resolve(scene.ssh.as_os_str(), &scene.bin.ctx).unwrap();
    let err = prepare(&scene.dir, &ssh, digest::sha256(b"")).unwrap_err();
    assert!(matches!(err, PrepareError::Publish(_)), "{err:?}");
    assert!(
        !scene.dir.join(DIGEST_FILE).exists(),
        "an old digest survived"
    );
}

#[test]
fn digest_publication_failure_leaves_no_ready_marker() {
    let bin = Bin::new("ssh-gate-digest-fails");
    let ssh = resolve(bin.ssh("OpenSSH_9.9p1").as_os_str(), &bin.ctx).unwrap();
    let dir = bin.root.join("generation");
    fs::create_dir(&dir).unwrap();
    fs::create_dir(dir.join(DIGEST_FILE)).unwrap();
    // The directory at the digest's path cannot be removed as a file, so
    // preparation stops before writing the identity.
    let err = prepare(&dir, &ssh, digest::sha256(b"")).unwrap_err();
    assert!(matches!(err, PrepareError::Directory(_)), "{err:?}");
    assert!(!dir.join(IDENTITY_FILE).exists());
}

#[test]
fn uncreatable_directory_is_refused() {
    let bin = Bin::new("ssh-gate-no-dir");
    let ssh = resolve(bin.ssh("OpenSSH_9.9p1").as_os_str(), &bin.ctx).unwrap();
    let file = bin.root.join("file");
    fs::write(&file, "").unwrap();
    let err = prepare(&file.join("generation"), &ssh, digest::sha256(b"")).unwrap_err();
    assert!(matches!(err, PrepareError::Directory(_)), "{err:?}");
    assert!(
        err.to_string()
            .starts_with("cannot prepare the SSH gate directory")
    );
}

#[test]
fn drift_classes_have_their_bash_names() {
    assert_eq!(Drift::Binary.as_str(), "ssh-binary-drift");
    assert_eq!(Drift::Config.as_str(), "ssh-config-drift");
}
