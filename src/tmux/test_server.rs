//! A private tmux server for one test, isolated from the user's own
//! configuration and torn down when the test ends.

use super::{PaneId, Server, SessionId, session};
use crate::test_support::{sh, test_dir};
use std::ffi::OsString;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// How long a test waits for a pane's process to report in. Generous,
/// since CI runners stall; a healthy pane reports in milliseconds.
const STARTUP: Duration = Duration::from_secs(10);

static NEXT_SOCKET_DIR: AtomicUsize = AtomicUsize::new(0);

/// The tmux the tests drive: an explicit override, the pinned build CI
/// installs, or the first on `PATH`. A missing tmux fails the test rather
/// than skipping it, so a CI image that lost tmux cannot pass silently.
pub(crate) fn real_tmux() -> PathBuf {
    for var in ["FWDPORTS_TEST_TMUX_BIN", "CI_TMUX_PINNED_BIN"] {
        if let Some(path) = std::env::var_os(var).filter(|p| !p.is_empty()) {
            return PathBuf::from(path);
        }
    }
    std::env::var_os("PATH")
        .iter()
        .flat_map(std::env::split_paths)
        .map(|dir| dir.join("tmux"))
        .find(|path| path.is_file())
        .expect("tmux is required on PATH for the tmux tests")
}

/// One test's tmux server, reached through a wrapper that points `HOME`
/// and `XDG_CONFIG_HOME` at the test directory, so the user's own tmux
/// configuration never loads and a test can supply its own.
pub(crate) struct TestServer {
    /// The test's private directory, also the panes' start directory.
    pub dir: PathBuf,
    /// The server, as production code drives it.
    pub server: Server,
    /// The file whose creation ends every waiting pane process.
    pub release: PathBuf,
    /// The short directory holding the socket.
    socket_dir: PathBuf,
}

impl TestServer {
    /// A server with no tmux configuration.
    pub fn new(name: &str) -> Self {
        Self::configured(name, None)
    }

    /// A server whose `~/.tmux.conf` is `config`.
    pub fn with_config(name: &str, config: &str) -> Self {
        Self::configured(name, Some(config))
    }

    fn configured(name: &str, config: Option<&str>) -> Self {
        let dir = test_dir(name);
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let home = dir.join("home");
        fs::create_dir(&home).unwrap();
        if let Some(config) = config {
            fs::write(home.join(".tmux.conf"), config).unwrap();
        }
        let wrapper = dir.join("tmux");
        write_script(
            &wrapper,
            &format!(
                "HOME='{home}' XDG_CONFIG_HOME='{home}/config' exec '{tmux}' \"$@\"\n",
                home = home.display(),
                tmux = real_tmux().display(),
            ),
        );
        let socket_dir = socket_dir();
        Self {
            server: Server::new(&wrapper, socket_dir.join("tmux.sock")),
            release: dir.join("release"),
            socket_dir,
            dir,
        }
    }

    /// The wrapper standing in for tmux, for tests that wrap it again.
    pub fn wrapper(&self) -> &Path {
        self.server.tmux()
    }

    /// Interpose only a log of client launches; every command still runs
    /// against the real private server and receives its real answer.
    pub fn counted(&self) -> (Server, PathBuf) {
        self.counted_with("")
    }

    /// Like `counted`, with a test-specific hook before calling real tmux.
    pub fn counted_with(&self, body: &str) -> (Server, PathBuf) {
        let wrapper = self.dir.join("tmux-counted");
        let log = self.dir.join("tmux-launches");
        write_script(
            &wrapper,
            &format!(
                "REAL='{}'\n\
                 [ \"$#\" != 1 ] || [ \"$1\" != -V ] || exec \"$REAL\" -V\n\
                 [ \"$1\" = -S ] && [ \"$2\" = '{}' ] || exit 70\n\
                 case \"$3\" in ''|-*) exit 70;; esac\n\
                 printf '%s\\n' \"$3\" >>'{}'\n\
                 {body}exec \"$REAL\" \"$@\"\n",
                self.wrapper().display(),
                self.server.socket().display(),
                log.display(),
            ),
        );
        (Server::new(wrapper, self.server.socket()), log)
    }

    /// Run a tmux client against the server for the test's own checks,
    /// panicking if it fails.
    pub fn ctl(&self, args: &[&str]) -> String {
        let output = Command::new(self.wrapper())
            .env("TMUX", "")
            .env("TMUX_PANE", "")
            .arg("-S")
            .arg(self.server.socket())
            .args(args)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "tmux {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout)
            .unwrap()
            .trim_end_matches('\n')
            .to_owned()
    }

    /// Whether a tmux client with `args` succeeds.
    pub fn succeeds(&self, args: &[&str]) -> bool {
        Command::new(self.wrapper())
            .env("TMUX", "")
            .env("TMUX_PANE", "")
            .arg("-S")
            .arg(self.server.socket())
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    }

    /// A pane command that writes its PID to `marker` and then waits for
    /// the release file. Its shell is the pane's leader process.
    pub fn waiter(&self, marker: &Path) -> Vec<OsString> {
        self.script(
            "echo $$ >\"$1\"; while [ ! -e \"$2\" ]; do sleep 0.02; done",
            &[marker],
        )
    }

    /// A pane command running the shell `body` with `$1`... set to `args`
    /// and then the release file.
    pub fn script(&self, body: &str, args: &[&Path]) -> Vec<OsString> {
        let mut argv: Vec<OsString> = vec![sh().into(), "-c".into(), body.into(), "sh".into()];
        argv.extend(args.iter().map(|a| a.as_os_str().to_owned()));
        argv.push(self.release.clone().into_os_string());
        argv
    }

    /// Wait until tmux holds `pane` of `session` dead.
    pub fn wait_dead(&self, session: SessionId, pane: PaneId) {
        let deadline = Instant::now() + STARTUP;
        while !session::pane_location(&self.server, session, pane).is_some_and(|l| l.dead) {
            assert!(Instant::now() < deadline, "pane {pane} never died");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// The PID a [`Self::waiter`] wrote to `marker`, once it has.
    pub fn wait_pid(&self, marker: &Path) -> u32 {
        let text = wait_for(marker, |text| text.ends_with('\n'));
        text.trim().parse().unwrap()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        // Released panes exit on their own; killing the server also hangs
        // up any that are still running, so no fixture outlives its test.
        let _ = fs::write(&self.release, "");
        let _ = Command::new(self.wrapper())
            .env("TMUX", "")
            .env("TMUX_PANE", "")
            .arg("-S")
            .arg(self.server.socket())
            .arg("kill-server")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.socket_dir);
    }
}

/// A fresh private directory for a socket, short enough for `sun_path`
/// (about 104 bytes), which the per-test directories beside the test
/// executable overrun. `temp_dir` honors `TMPDIR`, which Termux sets.
fn socket_dir() -> PathBuf {
    let serial = NEXT_SOCKET_DIR.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fwt-{}-{serial}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

pub(crate) use crate::test_support::write_script;

/// `path`'s contents once `done` accepts them, polling up to
/// [`STARTUP`]; panics with what was last seen otherwise.
pub(crate) fn wait_for(path: &Path, done: impl Fn(&str) -> bool) -> String {
    let deadline = Instant::now() + STARTUP;
    loop {
        let text = fs::read_to_string(path).unwrap_or_default();
        if done(&text) {
            return text;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}: last saw {text:?}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
