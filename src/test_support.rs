//! Helpers shared by unit tests.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Once;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Environment variable naming the one test a re-executed child must run.
const ISOLATED_TEST_ENV: &str = "FWDPORTS_ISOLATED_TEST";

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

/// How long [`write_script`] waits for a script to become runnable.
const SCRIPT_READY: Duration = Duration::from_secs(10);

/// A fresh, empty per-test directory beside the running test executable.
///
/// The executable's own directory is used rather than the system temp
/// directory for two reasons: Debian CI mounts temp noexec, and later slices
/// run fixture executables; and in the Termux emulator the test binaries run
/// from a copied tree where build-time paths such as `CARGO_MANIFEST_DIR` do
/// not exist. `FWDPORTS_TEST_TMPDIR` overrides the base when neither fits.
///
/// Names are suffixed with the process ID and a process-wide counter, so
/// parallel tests that pick the same name still get separate directories.
pub fn test_dir(name: &str) -> PathBuf {
    let base = match std::env::var_os("FWDPORTS_TEST_TMPDIR") {
        Some(dir) => PathBuf::from(dir),
        None => test_exe()
            .parent()
            .expect("test executable directory")
            .join("fwdports-test-tmp"),
    };
    static PRUNE: Once = Once::new();
    PRUNE.call_once(|| prune_dead(&base));
    let serial = NEXT_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = base.join(format!("{name}-{}-{serial}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test directory");
    dir
}

/// The POSIX shell fixture scripts run under: Android keeps it in
/// `/system/bin`, where Termux has no `/bin/sh`.
pub fn sh() -> &'static Path {
    Path::new(if cfg!(target_os = "android") {
        "/system/bin/sh"
    } else {
        "/bin/sh"
    })
}

/// The running test executable.
///
/// Termux runs app binaries through Android's system linker
/// (`/system/bin/linker64 PROGRAM ...`), so there `current_exe` names the
/// read-only linker, not the test binary; argv[0] still names the program.
/// Everywhere else `current_exe` is the reliable source.
pub(crate) fn test_exe() -> PathBuf {
    let exe = std::env::current_exe().expect("test executable path");
    let via_linker = exe
        .file_name()
        .is_some_and(|name| name.as_encoded_bytes().starts_with(b"linker"));
    match std::env::args_os().next() {
        Some(arg0) if via_linker => PathBuf::from(arg0),
        _ => exe,
    }
}

/// Remove directories left by earlier test processes that have exited.
///
/// Tests keep their directories so a failure can be inspected, so cleanup
/// happens at the next run instead. A live PID's directories are kept, which
/// protects a concurrent run and isolated children of this one. Every
/// failure is ignored: pruning is housekeeping, never a test outcome.
fn prune_dead(base: &Path) {
    let Ok(entries) = fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = name
            .to_str()
            .and_then(|n| n.rsplit('-').nth(1))
            .and_then(|p| p.parse::<libc::pid_t>().ok())
        else {
            continue;
        };
        // SAFETY: signal 0 only checks that the process exists.
        let alive = unsafe { libc::kill(pid, 0) } == 0
            || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
        if !alive {
            let _ = fs::remove_dir_all(entry.path());
        }
    }
}

/// Run `body` in a re-executed child that runs only the test named `name`.
///
/// For tests that change process-wide state (umask, resource limits,
/// signal dispositions): the test harness runs tests on parallel threads of
/// one process, so changing that state in-process would leak into unrelated
/// tests. `name` must be the full test path, as produced by
/// [`isolated_test!`](crate::isolated_test).
pub fn isolated(name: &str, body: impl FnOnce()) {
    // module_path!() includes the crate name; the harness's test names don't.
    let name = name
        .strip_prefix(concat!(env!("CARGO_CRATE_NAME"), "::"))
        .unwrap_or(name);
    if std::env::var_os(ISOLATED_TEST_ENV).is_some_and(|v| v == name) {
        body();
        return;
    }
    // stdout is captured, then replayed, so the parent can prove the child
    // ran exactly one test: a filter that matches nothing (a misspelled
    // `isolated_test!` name) also exits 0. A pipe also keeps a file-size
    // limit set by the body from failing the harness's own output.
    let output = Command::new(test_exe())
        .args([name, "--exact", "--test-threads=1", "--nocapture"])
        .env(ISOLATED_TEST_ENV, name)
        .stderr(Stdio::inherit())
        .output()
        .expect("spawn isolated test child");
    let stdout = String::from_utf8_lossy(&output.stdout);
    print!("{stdout}");
    assert!(
        output.status.success(),
        "isolated test {name} failed: {}",
        output.status
    );
    assert!(
        stdout.contains("test result: ok. 1 passed;"),
        "isolated test {name} ran no test; its name must match the enclosing test"
    );
}

/// Run the enclosing test's body in a re-executed child; see [`isolated`].
#[macro_export]
#[doc(hidden)]
macro_rules! isolated_test {
    ($name:ident, $body:block) => {
        $crate::test_support::isolated(concat!(module_path!(), "::", stringify!($name)), || $body)
    };
}

/// Write an executable shell script with `body` after the shebang, and
/// return once it can be run.
///
/// A test thread forking while the script is open for writing leaves the
/// child holding the write descriptor until it execs, and running the
/// script meanwhile fails with `ETXTBSY`. Such children exec at once, so a
/// probe that retries briefly outlasts them.
pub fn write_script(path: &Path, body: &str) {
    fs::write(path, format!("#!{}\n{body}", sh().display())).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    let deadline = Instant::now() + SCRIPT_READY;
    loop {
        let probe = Command::new(path)
            .arg("-V")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        match probe {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) => {
                assert!(Instant::now() < deadline, "{} stayed busy", path.display());
                std::thread::sleep(Duration::from_millis(5));
            }
            _ => return,
        }
    }
}
