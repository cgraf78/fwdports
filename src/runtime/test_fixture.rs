//! A runtime root with a generation, shared by the runtime tests.

use super::control::{self, Control, Desired, Phase, Probe};
use super::generation;
use super::root::{self, StateEnv};
use crate::digest::Sha256;
use crate::test_support::test_dir;
use crate::trust::TrustContext;
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The resolved profile of the Bash suite's fixture.
pub(crate) const PROFILE: &str = "version\t1\nprofile\tdemo\nleg\tweb\tssh\n\
    set\tweb\thost\tshell.example.com\n\
    set\tweb\tlocal-forward\t127.0.0.1:8080:127.0.0.1:80\n";

/// A second, different resolved profile.
pub(crate) const OTHER_PROFILE: &str = "version\t1\nprofile\tother\nleg\tdb\tssh\n\
    set\tdb\thost\tdb.example.com\n\
    set\tdb\tremote-forward\t127.0.0.1:9090:127.0.0.1:90\n";

/// An initialized runtime root in a fresh test directory.
pub(crate) struct Fixture {
    pub dir: PathBuf,
    pub root: PathBuf,
    pub ctx: TrustContext,
}

impl Fixture {
    pub fn new(name: &str) -> Self {
        let dir = test_dir(name);
        let state = private_dir(&dir.join("state"));
        let root = root::init(StateEnv {
            xdg_state_home: Some(state.as_os_str()),
            home: None,
        })
        .unwrap();
        Self {
            dir,
            root,
            ctx: TrustContext::current(),
        }
    }

    /// A new generation of `profile` with the initial control record
    /// (`preparing`, `running`, no controller, probe `unknown`).
    pub fn generation_of(&self, profile: &str) -> (PathBuf, Sha256) {
        let generation = generation::create(&self.root, profile, None, &self.ctx).unwrap();
        let digest = generation::manifest_digest(&generation, &self.ctx).unwrap();
        control::write(&generation, digest, &initial_control(), &self.ctx).unwrap();
        (generation, digest)
    }

    pub fn generation(&self) -> (PathBuf, Sha256) {
        self.generation_of(PROFILE)
    }
}

/// The control record every start writes first.
pub(crate) fn initial_control() -> Control {
    Control {
        phase: Phase::Preparing,
        desired: Desired::Running,
        controller_pid: None,
        controller_start: None,
        probe: Probe::Unknown,
    }
}

/// A running control record with a controller.
pub(crate) fn running_control() -> Control {
    Control {
        phase: Phase::Running,
        desired: Desired::Running,
        controller_pid: Some(std::process::id()),
        controller_start: crate::process::StartIdentity::parse("linux:12345"),
        probe: Probe::Passing,
    }
}

/// Create `path` with mode 0700.
pub(crate) fn private_dir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    chmod(path, 0o700);
    path.to_owned()
}

pub(crate) fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// The permission bits of `path` (not following a symlink).
pub(crate) fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// Whether the process runs as root, which bypasses permission checks some
/// tests rely on.
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

/// A generation's nonce, its final component.
pub(crate) fn nonce(generation: &Path) -> String {
    generation.file_name().unwrap().to_str().unwrap().to_owned()
}

/// Write `text` to `path` with mode 0600, so it still passes the ownership
/// rules and only its content is under test.
pub(crate) fn plant(path: &Path, text: impl AsRef<[u8]>) {
    fs::write(path, text).unwrap();
    chmod(path, 0o600);
}

/// The staging files for `name` left in `dir`.
pub(crate) fn temporaries(dir: &Path, name: &str) -> Vec<PathBuf> {
    let prefix = super::staging_prefix(dir, name);
    let prefix = prefix.file_name().unwrap().to_str().unwrap();
    fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|path| {
            path.file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with(prefix)
        })
        .collect()
}
