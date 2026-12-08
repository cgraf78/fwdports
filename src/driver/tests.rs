//! Driver helper tests, and the fixture the driver modules' tests share.

use super::*;
use crate::test_support::{test_dir, write_script};
use crate::trust::Platform;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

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
fn dependency_metadata_needs_a_trusted_owner_and_private_writes() {
    let bin = Bin::new("driver-metadata");
    let tool = bin.script("tool", "exit 0\n");
    let meta = || fs::symlink_metadata(&tool).unwrap();
    assert!(trusted_metadata(&meta(), &bin.ctx));
    for mode in [0o720, 0o702] {
        chmod(&tool, mode);
        assert!(!trusted_metadata(&meta(), &bin.ctx), "{mode:o}");
    }
    chmod(&tool, 0o755);
    let stranger = TrustContext {
        euid: bin.ctx.euid.wrapping_add(1).max(1),
        ..bin.ctx.clone()
    };
    if meta().uid() != 0 {
        assert!(!trusted_metadata(&meta(), &stranger));
    }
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

#[test]
fn probes_run_in_the_c_locale_without_input() {
    let bin = Bin::new("driver-probe-env");
    let tool = bin.script("tool", "echo \"$LC_ALL\"; cat\n");
    let output = run_captured(&tool, ["-V"]).unwrap();
    assert_eq!(output.stdout, b"C\n");
}
