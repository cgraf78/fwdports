//! The public CLI, private tmux, and each built-in transport's real gates.

use fwdports::process::{Id, ProcessTable, System, scope};
use std::env;
use std::fs;
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicUsize = AtomicUsize::new(0);

const SH: &str = if cfg!(target_os = "android") {
    "/system/bin/sh"
} else {
    "/bin/sh"
};

// Refuse any regression that would route a command to the host's server.
const TMUX: &str = r#"
if [ "$#" -eq 1 ] && [ "$1" = -V ]; then exec "$REAL_TMUX" -V; fi
if [ "$#" -lt 3 ] || [ "$1" != -S ] || [ "$2" != "$FWDPORTS_TMUX_SOCKET" ]; then
  printf 'unsafe tmux fixture invocation\n' >&2
  exit 97
fi
case "$3" in -*) exit 97 ;; esac
exec "$REAL_TMUX" -f /dev/null "$@"
"#;

// These stand in for remote processes only. The native CLI still resolves,
// verifies, prepares, and executes every generation program through real tmux.
const SSH: &str = r#"
case "${1-}" in
  -V) printf 'OpenSSH_9.9p1\n' >&2; exit 0 ;;
  -G) printf 'hostname edge\nuser example\nport 22\nforwardagent no\n'; exit 0 ;;
esac
if [ -n "${TRACE_LOGIN-}" ]; then
  printf '%s\n' "$@" > "$TRACE_ROOT/login"
  exit "$TRACE_LOGIN"
fi
printf '%s\n' "$$" > "$TRACE_ROOT/ssh.pid"
: > "$TRACE_ROOT/up-$PPID"
printf '%s\n' "$@" > "$TRACE_ROOT/.ssh"
mv "$TRACE_ROOT/.ssh" "$TRACE_ROOT/ssh.out"
exec sleep 120
"#;

const AUTOSSH: &str = r#"
if [ "${1-}" = -V ]; then
  printf 'autossh 1.4g\n' >&2
  exit 0
fi
printf '%s\n' "$AUTOSSH_GATETIME" "$AUTOSSH_PORT" "${AUTOSSH_MAXSTART-unset}" \
  "${AUTOSSH_PIDFILE-unset}" "$AUTOSSH_PATH" "$@" > "$TRACE_ROOT/.autossh"
mv "$TRACE_ROOT/.autossh" "$TRACE_ROOT/autossh.out"
# The gate must replay vetted argv, not accept option/target drift from us.
case "$AUTOSSH_PATH" in
  "$TRACE_ROOT"/state/fwdports/generations/generation.*/legs/sample/ssh-gate) ;;
  *) exit 97 ;;
esac
exec "$AUTOSSH_PATH" -o ProxyCommand=unexpected wrong.invalid
"#;

const ET: &str = r#"
case "${1-}" in
  --version) printf 'et version 7.0.0\n'; exit 0 ;;
  --help)
    printf '  %s\n' --port --tunnel --reversetunnel --jumphost --logdir \
      --logtostdout --no-terminal --telemetry
    exit 0 ;;
esac
if [ "${TRACE_EXPECT_ET_REFUSAL-}" = 1 ]; then
  : > "$TRACE_ROOT/unexpected-et"
  exit 97
fi
printf '%s\n' "$TERM" "$TMPDIR" "${PATH%%:*}" "$@" > "$TRACE_ROOT/.et"
mv "$TRACE_ROOT/.et" "$TRACE_ROOT/et.out"
remote='echo direct-bootstrap'
while [ "$#" -gt 1 ]; do
  if [ "$1" = --command ]; then remote=$2; shift; fi
  shift
done
# The stock client reaches SSH through PATH, not a selected absolute SSH.
# Check the result first so a bad PATH never reaches an ambient SSH.
case "$TMPDIR" in
  "$TRACE_ROOT"/state/fwdports/generations/generation.*/legs/sample/et-tmp) ;;
  *) exit 97 ;;
esac
[ "$(command -v ssh)" = "${TMPDIR%/*}/et-bin/ssh" ] || exit 97
exec ssh "example@$1" "$remote"
"#;

const ETTUN: &str = r#"
if [ "${1-}" = --help ]; then
  printf '%s\n' 'Usage: ettun VIA LOCAL_PORT TARGET TARGET_PORT' \
    'ettun VIA [--jump-host JUMP_HOST]' \
    'Provider contract: remote-port-slot-v1' >&2
  exit 0
fi
printf '%s\n' "$ETTUN_REMOTE_PORT_SLOT_V1" "$ETTUN_ET" "${ETTUN_TRANSPORT-unset}" \
  "${ETTUN_BOOTSTRAP_TIMEOUT-unset}" "$TMPDIR" "$0" "$@" > "$TRACE_ROOT/.ettun"
mv "$TRACE_ROOT/.ettun" "$TRACE_ROOT/ettun.out"
case "$ETTUN_ET" in
  "$TRACE_ROOT"/state/fwdports/generations/generation.*/legs/sample/ettun-et-gate) ;;
  *) exit 97 ;;
esac
exec "$ETTUN_ET" --no-terminal --no-persist --keepalive 5 \
  --terminal-path 'env NO_TMUX=1 etterminal' --tunnel '18080:49152' \
  --reversetunnel '22022:49153' --command 'echo nested-bootstrap' "$1"
"#;

struct Fixture {
    root: PathBuf,
    socket_dir: PathBuf,
    binary: PathBuf,
    tmux: PathBuf,
    path: std::ffi::OsString,
}

impl Fixture {
    /// Keep scripts beside the test image to avoid noexec temp mounts. Only
    /// the socket uses a short temp directory (Termux supplies its own).
    fn new(settings: &str) -> Self {
        let binary = env::var_os("FWDPORTS_TEST_CLI")
            .filter(|v| !v.is_empty())
            .or_else(|| option_env!("CARGO_BIN_EXE_fwdports").map(Into::into))
            .map(PathBuf::from)
            .expect("build the CLI or supply FWDPORTS_TEST_CLI");
        let name = format!(
            "fpc-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let base = env::var_os("FWDPORTS_TEST_TMPDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| env::current_exe().unwrap().parent().unwrap().to_owned());
        let root = base.canonicalize().unwrap().join(&name);
        let socket_base = if cfg!(target_os = "android") {
            env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let socket_dir = socket_base.join(&name);
        let inherited_path = env::var_os("PATH").expect("PATH for local test tools");
        let tmux = ["FWDPORTS_TEST_TMUX_BIN", "CI_TMUX_PINNED_BIN"]
            .into_iter()
            .find_map(|name| env::var_os(name).filter(|v| !v.is_empty()))
            .map(PathBuf::from)
            .or_else(|| {
                env::split_paths(&inherited_path)
                    .map(|dir| dir.join("tmux"))
                    .find(|path| path.is_file())
            })
            .expect("tmux for private lifecycle tests")
            .canonicalize()
            .unwrap();
        let path = env::join_paths(
            std::iter::once(root.join("bin")).chain(env::split_paths(&inherited_path)),
        )
        .unwrap();
        // Do not claim or remove anything if exclusive mkdir fails.
        private_dir(&root).unwrap();
        if let Err(err) = private_dir(&socket_dir) {
            let _ = fs::remove_dir(&root);
            panic!("create socket scratch {}: {err}", socket_dir.display());
        }
        let f = Self {
            root,
            socket_dir,
            binary,
            tmux,
            path,
        };
        for dir in ["bin", "config", "config/fwdports"] {
            private_dir(&f.root.join(dir)).unwrap();
        }
        let config = f.root.join("config/fwdports/tunnels.conf");
        fs::write(&config, format!("profile default\n{settings}")).unwrap();
        mode(&config, 0o600);
        f.script("bin/tmux", TMUX);
        // Never reach the host's real transports if a gate is lost or a
        // selected binary is ignored, even when the test intentionally fails.
        for name in ["ssh", "autossh", "et", "ettun"] {
            f.script(
                &format!("bin/{name}"),
                "printf 'ambient transport reached without the gate\n' >&2\nexit 97\n",
            );
        }
        f.script("fake-ssh", SSH);
        f
    }

    fn script(&self, name: &str, body: &str) {
        let path = self.root.join(name);
        fs::write(&path, format!("#!{SH}\n{body}")).unwrap();
        mode(&path, 0o700);
    }

    fn command(&self, program: &Path) -> Command {
        let mut cmd = Command::new(program);
        cmd.env_clear()
            .stdin(Stdio::null())
            .env("PATH", &self.path)
            .env("REAL_TMUX", &self.tmux)
            .env("HOME", &self.root)
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("FWDPORTS_TMUX_SOCKET", self.socket_dir.join("sock"))
            .env("FWDPORTS_SSH_COMMAND", self.root.join("fake-ssh"))
            .env("FWDPORTS_AUTOSSH_COMMAND", self.root.join("fake-autossh"))
            .env("FWDPORTS_ET_COMMAND", self.root.join("fake-et"))
            .env("FWDPORTS_ETTUN_ET_COMMAND", self.root.join("fake-et"))
            .env("FWDPORTS_ETTUN_COMMAND", self.root.join("fake-ettun"))
            .env("TRACE_ROOT", &self.root)
            .env("TERM", "unsafe terminal")
            .env("TMPDIR", &self.socket_dir)
            .env("AUTOSSH_MAXSTART", "9")
            .env("AUTOSSH_PIDFILE", self.root.join("must-not-be-used"))
            .env("AUTOSSH_PORT", "99")
            .env("AUTOSSH_GATETIME", "99")
            .env("ETTUN_REMOTE_PORT_SLOT_V1", "999")
            .env("ETTUN_ET", self.root.join("must-not-be-used"))
            .env("ETTUN_TRANSPORT", self.root.join("must-not-be-used"))
            .env("ETTUN_BOOTSTRAP_TIMEOUT", "999");
        for key in ["PREFIX", "LD_LIBRARY_PATH"] {
            if let Some(value) = env::var_os(key) {
                cmd.env(key, value);
            }
        }
        cmd
    }

    fn cli(&self, args: &[&str]) -> String {
        cli_output(
            args,
            self.command(&self.binary).args(args).output().unwrap(),
        )
    }

    fn cli_with_umask(&self, args: &[&str], mask: libc::mode_t) -> String {
        let mut cmd = self.command(&self.binary);
        // SAFETY: umask is async-signal-safe and changes only the forked
        // child, never the test harness or a sibling test's process.
        unsafe {
            cmd.pre_exec(move || {
                libc::umask(mask);
                Ok(())
            });
        }
        cli_output(args, cmd.args(args).output().unwrap())
    }

    /// Wait for a fully published trace from the pane, not for a guessed delay.
    fn trace(&self, name: &str) -> Vec<String> {
        let path = self.root.join(format!("{name}.out"));
        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            match fs::read_to_string(&path) {
                Ok(text) => return text.lines().map(str::to_owned).collect(),
                Err(err) if err.kind() == io::ErrorKind::NotFound && Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(err) => panic!(
                    "no {} trace: {err}; pane output: {}",
                    path.display(),
                    String::from_utf8_lossy(
                        &self
                            .tmux(&["capture-pane", "-p", "-t", "fwdports:transport.1"])
                            .stdout
                    )
                ),
            }
        }
    }

    fn active(&self) -> PathBuf {
        self.root.join("state/fwdports/active")
    }

    fn leg_runtime(&self) -> PathBuf {
        let active = fs::read_to_string(self.active()).unwrap();
        let name = active
            .lines()
            .find_map(|line| line.strip_prefix("generation\t"))
            .unwrap();
        assert!(
            name.starts_with("generation.") && !name.contains('/'),
            "{active}"
        );
        self.root
            .join("state/fwdports/generations")
            .join(name)
            .join("legs/sample")
    }

    fn tmux(&self, args: &[&str]) -> Output {
        self.command(&self.root.join("bin/tmux"))
            .arg("-S")
            .arg(self.socket_dir.join("sock"))
            .args(args)
            .output()
            .unwrap()
    }

    fn stop(&self, runtime: &Path) {
        let pid: u32 = fs::read_to_string(self.root.join("ssh.pid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let before = System
            .inspect(pid)
            .unwrap()
            .expect("live fixture transport");
        assert!(!before.is_inert() && before.start.is_some(), "{before:?}");
        assert_eq!(self.cli(&["stop"]), "stopped\n");
        assert!(!self.active().exists());
        assert!(!runtime.exists());
        assert!(
            !self
                .tmux(&["has-session", "-t", "=fwdports"])
                .status
                .success()
        );
        let deadline = Instant::now() + Duration::from_secs(8);
        while let Some(after) = System.inspect(pid).unwrap() {
            if after.start != before.start || after.is_inert() {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "orphaned fixture transport {after:?}"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if self.socket_dir.join("sock").exists() {
            let _ = self.command(&self.binary).arg("stop").output();
            let _ = self.tmux(&["kill-server"]);
        }
        let _ = fs::remove_dir_all(&self.socket_dir);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn cli_output(args: &[&str], output: Output) -> String {
    assert!(
        output.status.success(),
        "{args:?}: {}: {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

fn mode(path: &Path, bits: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(bits)).unwrap();
}

fn private_dir(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    // An ambient umask can remove owner bits too. Restore them before use.
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
}

fn assert_et_ssh(trace: &[String], bootstrap: &str) {
    let option = |value: &str| trace.windows(2).any(|args| args == ["-o", value]);
    assert!(option("ClearAllForwardings=yes"), "{trace:?}");
    assert!(option("ControlMaster=no"), "{trace:?}");
    assert!(
        trace.ends_with(&["example@edge".into(), bootstrap.into()]),
        "{trace:?}"
    );
}

#[test]
fn start_creates_private_usable_state_under_a_restrictive_caller_umask() {
    let f = Fixture::new(concat!(
        "leg sample ssh\nset sample host edge\n",
        "set sample remote-forward 22022:localhost:22\n"
    ));
    assert!(f.cli_with_umask(&["start"], 0o777).contains("sample [ssh]"));
    let runtime = f.leg_runtime();
    let access = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(access(&runtime), 0o700);
    assert_eq!(access(&f.active()), 0o600);
    assert_eq!(f.trace("ssh").last().unwrap(), "edge");
    f.stop(&runtime);
}

#[test]
fn autossh_launches_foreground_and_its_gate_replays_the_vetted_ssh_arguments() {
    let f = Fixture::new(concat!(
        "leg sample autossh\nset sample host edge\n",
        "set sample remote-forward 22022:localhost:22\n"
    ));
    f.script("fake-autossh", AUTOSSH);
    assert!(f.cli(&["start"]).contains("sample [autossh]"));
    let runtime = f.leg_runtime();
    let autossh = f.trace("autossh");
    assert_eq!(autossh[..4], ["0", "0", "unset", "unset"]);
    assert_eq!(Path::new(&autossh[4]), runtime.join("ssh-gate"));
    assert_eq!(autossh[5..7], ["-M", "0"]);
    let ssh = f.trace("ssh");
    assert_eq!(ssh, autossh[7..]);
    assert!(
        ssh.ends_with(&["-R".into(), "22022:localhost:22".into(), "edge".into()]),
        "{ssh:?}"
    );
    assert!(
        ssh.iter()
            .all(|a| a != "-f" && !a.contains("wrong.invalid")),
        "{ssh:?}"
    );
    f.stop(&runtime);
}

#[test]
fn stock_et_uses_its_generation_environment_and_hardened_ssh_shim() {
    let f = Fixture::new(concat!(
        "leg sample et\nset sample host edge\nset sample port 2202\n",
        "set sample remote-forward 127.0.0.1:22022:127.0.0.1:22\n"
    ));
    f.script("fake-et", ET);
    assert!(f.cli(&["start"]).contains("sample [et]"));
    let runtime = f.leg_runtime();
    let et = f.trace("et");
    assert_eq!(et[0], "xterm-256color");
    assert_eq!(Path::new(&et[1]), runtime.join("et-tmp"));
    assert_eq!(Path::new(&et[2]), runtime.join("et-bin"));
    assert_eq!(et[3..5], ["--no-terminal", "--logdir"]);
    assert_eq!(Path::new(&et[5]), runtime.join("et-log"));
    assert_eq!(
        et[6..],
        [
            "--logtostdout",
            "--telemetry=false",
            "--port",
            "2202",
            "--reversetunnel",
            "127.0.0.1:22022:127.0.0.1:22",
            "edge"
        ],
    );
    assert_et_ssh(&f.trace("ssh"), "echo direct-bootstrap");

    // The published shim again, as a restarted ET client would call it.
    let record = runtime.join("session-restarts");
    let login = |status: &str, unattended: &str| {
        fs::write(&record, "restarting\t1\n").unwrap();
        let done = f
            .command(&runtime.join("et-bin/ssh"))
            .args(["example@edge", "echo again"])
            .env("TRACE_LOGIN", status)
            .env("ETTUN_UNATTENDED", unattended)
            .status()
            .unwrap();
        assert_eq!(done.code().unwrap().to_string(), status);
        fs::read_to_string(f.root.join("login")).unwrap()
    };
    assert!(login("255", "1").starts_with("-o\nBatchMode=yes\n"));
    assert!(record.exists(), "still restarting");
    login("0", "1");
    assert!(!record.exists(), "connected");
    assert!(!login("0", "").contains("BatchMode"));
    f.stop(&runtime);
}

#[test]
fn stock_ettun_pins_its_provider_and_gates_nested_et_and_ssh() {
    let f = Fixture::new(concat!(
        "leg sample ettun\nset sample host edge\n",
        "set sample remote-forward 127.0.0.1:22022:desktop:22\n"
    ));
    f.script("fake-et", ET);
    f.script("fake-ettun", ETTUN);
    assert!(f.cli(&["start"]).contains("sample [ettun]"));
    let runtime = f.leg_runtime();
    let ettun = f.trace("ettun");
    assert!(
        ettun[0].parse::<u16>().is_ok_and(|slot| slot < 819),
        "{ettun:?}"
    );
    assert_eq!(
        fs::read_to_string(runtime.join("ettun-remote-port-slot-v1"))
            .unwrap()
            .trim(),
        ettun[0],
    );
    assert_eq!(Path::new(&ettun[1]), runtime.join("ettun-et-gate"));
    assert_eq!(ettun[2..4], ["unset", "unset"]);
    assert_eq!(Path::new(&ettun[4]), runtime.join("ettun-tmp"));
    assert_eq!(Path::new(&ettun[5]), runtime.join("ettun-engine"));
    assert_eq!(ettun[6..], ["edge", "--reverse", "22022", "desktop", "22"]);
    let et = f.trace("et");
    assert_eq!(et[0], "xterm-256color");
    assert_eq!(Path::new(&et[1]), runtime.join("et-tmp"));
    assert_eq!(Path::new(&et[2]), runtime.join("et-bin"));
    assert_eq!(
        et[3..],
        [
            "--telemetry=false",
            "--no-terminal",
            "--no-persist",
            "--keepalive",
            "5",
            "--terminal-path",
            "env NO_TMUX=1 etterminal",
            "--tunnel",
            "18080:49152",
            "--reversetunnel",
            "22022:49153",
            "--command",
            "echo nested-bootstrap",
            "edge"
        ],
    );
    assert_et_ssh(&f.trace("ssh"), "echo nested-bootstrap");

    // Repeat the captured ET envelope with the wrong destination.  The
    // gate must refuse it without executing ET a second time.
    let reject = f
        .command(&runtime.join("ettun-et-gate"))
        .env("TRACE_EXPECT_ET_REFUSAL", "1")
        .args(&et[4..et.len() - 1])
        .arg("wrong.invalid")
        .output()
        .unwrap();
    assert_eq!(reject.status.code(), Some(78), "{reject:?}");
    assert!(!f.root.join("unexpected-et").exists());
    assert_eq!(f.trace("et"), et);
    f.stop(&runtime);
}

#[test]
fn a_start_keeps_a_leg_that_restarts_itself_and_replaces_one_that_does_not() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    // A client's own port: nothing listens there, and nobody else gets it.
    let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let port = client.local_addr().unwrap().port();
    let f = Fixture::new(&format!(
        "leg sample ettun\nset sample host edge\n\
         set sample local-forward 127.0.0.1:{port}:desktop:22\n\
         check sample tcp 127.0.0.1 {port} endpoint\n"
    ));
    // Some hosts have no usable port inspector. This one sees no listener.
    f.script("bin/ss", "exit 0\n");
    f.script("fake-et", ET);
    // A live leg whose port stays closed, as while its session restarts.
    f.script(
        "fake-ettun",
        &ETTUN.replace(
            "printf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
            "exec sleep 120\nprintf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
        ),
    );
    let start = || {
        let mut command = f.command(&f.binary);
        command.env("FWDPORTS_CONTROLLER_TICK_SECONDS", "0.1");
        cli_output(&["start"], command.arg("start").output().unwrap())
    };
    let wait_degraded = || {
        let deadline = Instant::now() + Duration::from_secs(15);
        // What the controller stored, not what `inspect` makes of it.
        let control = f.leg_runtime().join("../../control");
        while !fs::read_to_string(&control).is_ok_and(|c| c.contains("probe\tfailing\n")) {
            assert!(Instant::now() < deadline, "the controller saw no failure");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    start();
    let active = fs::read_to_string(f.active()).unwrap();
    let record = f.leg_runtime().join("session-restarts");
    fs::write(&record, "restarting\t1\n").unwrap();
    mode(&record, 0o600);
    // Whether or not the controller has noticed the failure.
    let early = start();
    assert!(early.contains("restarting by itself: sample\n"), "{early}");
    wait_degraded();

    let kept = start();
    assert!(kept.contains("restarting by itself: sample\n"), "{kept}");
    assert!(kept.contains("`repair LEG` replaces one"), "{kept}");
    assert_eq!(fs::read_to_string(f.active()).unwrap(), active);

    // The same failure without a restart is still repaired, in place.
    fs::remove_file(&record).unwrap();
    let evidence = || fs::read_to_string(f.leg_runtime().join("pane")).unwrap();
    let before = evidence();
    let repaired = start();
    assert!(
        repaired.contains("replaced in profile default: sample\n"),
        "{repaired}"
    );
    assert_ne!(evidence(), before);
    assert_eq!(fs::read_to_string(f.active()).unwrap(), active);
    assert_eq!(f.cli(&["stop"]), "stopped\n");
}

#[test]
fn a_start_keeps_a_leg_whose_far_side_is_silent() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Fixture::new(&format!(
        "leg sample ettun\nset sample host edge\n\
         set sample local-forward 127.0.0.1:{port}:desktop:22\n\
         check sample tcp 127.0.0.1 {port} endpoint\n"
    ));
    f.script("bin/ss", "exit 0\n");
    f.script("fake-et", ET);
    f.script(
        "fake-ettun",
        &ETTUN
            .replace(
                "'Provider contract: remote-port-slot-v1'",
                "'Provider contract: remote-port-slot-v1' 'Provider contract: session-traffic-v1'",
            )
            .replace(
                "printf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
                "exec sleep 120\nprintf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
            ),
    );
    let start = || {
        let mut command = f.command(&f.binary);
        command
            .env("FWDPORTS_CONTROLLER_TICK_SECONDS", "0.1")
            .env("FWDPORTS_HEALTH_INTERVAL_TICKS", "2");
        cli_output(&["start"], command.arg("start").output().unwrap())
    };
    start();
    let active = fs::read_to_string(f.active()).unwrap();
    // The local end of the tunnel accepts connections all the time.
    let accepts = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let hear = |line: &str| fs::write(f.leg_runtime().join("session-traffic"), line).unwrap();
    // What the controller stored, not what `inspect` makes of it.
    let control = f.leg_runtime().join("../../control");
    let wait_for = |word: &str, line: &str| {
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            hear(line);
            if fs::read_to_string(&control).is_ok_and(|c| c.contains(&format!("probe\t{word}\n"))) {
                break;
            }
            assert!(Instant::now() < deadline, "the controller did not notice");
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    wait_for("passing", "answered       0\n");
    assert!(start().contains("already running (healthy)"));
    assert_eq!(f.cli(&["status"]), "healthy\n  sample [ettun]: healthy\n");

    // Before the controller has noticed, and after.
    hear("waiting       90\n");
    let early = start();
    wait_for("failing", "waiting       90\n");
    let late = start();
    for kept in [early, late] {
        assert!(
            kept.contains("keeps running; no answer through: sample (for 1m)\n"),
            "{kept}"
        );
        assert!(kept.contains("`repair LEG` replaces one"), "{kept}");
    }
    assert_eq!(
        f.cli(&["status"]),
        "degraded\n  sample [ettun]: degraded (no answer for 1m)\n"
    );
    // It answers again, and the controller has not noticed yet.
    hear("answered       0\n");
    assert!(f.cli(&["inspect"]).contains("overall: healthy\n"));

    // On request a silent leg is replaced only by force: it can still resume.
    hear("waiting       90\n");
    let evidence = || fs::read_to_string(f.leg_runtime().join("pane")).unwrap();
    let before = evidence();
    let refused = f.command(&f.binary).args(["repair", "sample"]).output();
    let refused = refused.unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    let errors = String::from_utf8_lossy(&refused.stderr);
    assert!(errors.contains("sample: no answer for 1m"), "{errors}");
    assert_eq!(evidence(), before);
    drop(accepts);
    f.cli(&["repair", "sample", "--force"]);
    assert_ne!(evidence(), before);
    assert_eq!(fs::read_to_string(f.active()).unwrap(), active);
    assert_eq!(f.cli(&["stop"]), "stopped\n");
}

/// An ettun leg whose adapter asks for a login, between two of other drivers.
#[test]
fn a_replaced_leg_logs_in_again_and_a_refused_login_stops_no_other_repair() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Fixture::new("");
    // Some hosts have no usable port inspector. This one sees no listener.
    f.script("bin/ss", "exit 0\n");
    f.script(
        "adapter",
        "case $1 in\n\
         --fwdports-validate) exit 0 ;;\n\
         --ettun-capabilities) printf '%s\\n' connect-v2 fwdports-prepare-v1 ;;\n\
         --fwdports-prepare-v1) printf '%s\\n' \"$3\" >>\"$TRACE_ROOT/logins\"\n\
         [ ! -e \"$TRACE_ROOT/refuse\" ] || exit 9 ;;\n\
         *) exit 64 ;;\nesac\n",
    );
    let config = f.root.join("config/fwdports/tunnels.conf");
    let leg = |name: &str, driver: &str, way: &str, port: u16| {
        format!(
            "leg {name} {driver}\nset {name} host edge\n\
             set {name} {way}-forward 127.0.0.1:{port}:localhost:22\n"
        )
    };
    fs::write(
        &config,
        format!(
            "profile default\n{}{}set sample transport {}\n{}",
            leg("first", "autossh", "remote", 22021),
            leg("sample", "ettun", "remote", 22022),
            f.root.join("adapter").display(),
            leg("last", "ssh", "local", port),
        ),
    )
    .unwrap();
    f.script(
        "fake-autossh",
        "[ \"$1\" != -V ] || exec printf 'autossh 1.4g\\n'\nexec sleep 120\n",
    );
    f.script("fake-et", ET);
    f.script(
        "fake-ettun",
        &ETTUN.replace(
            "printf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
            "exec sleep 120\nprintf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
        ),
    );
    f.cli(&["start"]);
    let active = fs::read_to_string(f.active()).unwrap();
    let legs = f.leg_runtime().parent().unwrap().to_owned();
    let evidence = |leg: &str| fs::read_to_string(legs.join(leg).join("pane")).unwrap();
    let crash = |leg: &str| {
        let record = evidence(leg);
        let pid = record.lines().find_map(|l| l.strip_prefix("leader-pid\t"));
        let pid: i32 = pid.unwrap().parse().unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        // A process that is being forked could miss the signal and stay, which
        // rightly forbids a replacement, so wait for the transport. An ettun leg
        // has no other process than this one.
        let up = f.root.join(format!("up-{pid}"));
        while leg == "last" && !up.exists() {
            assert!(Instant::now() < deadline, "{leg} never ran its transport");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: the evidence names this fixture's own process group.
        assert_eq!(unsafe { libc::kill(-pid, libc::SIGKILL) }, 0);
        let group = Id::new(pid.try_into().unwrap()).unwrap();
        loop {
            let left = scope::live_group(&System, group);
            if left == scope::Observation::Absent {
                break;
            }
            assert!(Instant::now() < deadline, "{leg} left {left:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
        let down = format!("  {leg} [");
        while !f
            .cli(&["status"])
            .lines()
            .any(|line| line.starts_with(&down) && line.contains("down"))
        {
            assert!(Instant::now() < deadline, "{leg} still lives");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let logins = || fs::read_to_string(f.root.join("logins")).unwrap();
    assert_eq!(logins(), "sample\n");
    let first = evidence("first");
    crash("sample");
    crash("last");
    let last = evidence("last");
    // The working leg's own program is not needed to repair the others.
    fs::remove_file(f.root.join("fake-autossh")).unwrap();
    fs::write(f.root.join("refuse"), "").unwrap();
    let partial = f.command(&f.binary).arg("start").output().unwrap();
    // The adapter's own status.
    assert_eq!(partial.status.code(), Some(9), "{partial:?}");
    let errors = String::from_utf8_lossy(&partial.stderr);
    assert!(errors.contains("sample was not replaced"), "{errors}");
    assert_ne!(evidence("last"), last);
    assert_eq!(logins(), "sample\nsample\n");

    // Of two failures, the first one's status counts: the last leg's port is taken.
    crash("last");
    let taken = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let failed = f.command(&f.binary).arg("start").output().unwrap();
    assert_eq!(failed.status.code(), Some(9), "{failed:?}");
    let errors = String::from_utf8_lossy(&failed.stderr);
    assert!(errors.contains("last was not replaced"), "{errors}");
    drop(taken);

    fs::remove_file(f.root.join("refuse")).unwrap();
    let report = f.cli(&["start"]);
    assert!(
        report.contains("replaced in profile default: sample, last\n"),
        "{report}"
    );
    assert_eq!(evidence("first"), first);
    assert_eq!(fs::read_to_string(f.active()).unwrap(), active);
    assert_eq!(f.cli(&["stop"]), "stopped\n");
}

#[test]
fn a_start_calls_nothing_healthy_while_an_et_leg_gets_no_answer() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Fixture::new(&format!(
        "leg sample ettun\nset sample host edge\n\
         set sample remote-forward 127.0.0.1:22022:localhost:22\n\
         leg other et\nset other host edge\n\
         set other local-forward 127.0.0.1:{port}:127.0.0.1:22\n\
         check other tcp 127.0.0.1 {port} login\n"
    ));
    f.script("bin/ss", "exit 0\n");
    f.script(
        "fake-et",
        &ET.replace("remote='echo direct-bootstrap'", "exec sleep 120"),
    );
    f.script(
        "fake-ettun",
        &ETTUN
            .replace(
                "'Provider contract: remote-port-slot-v1'",
                "'Provider contract: remote-port-slot-v1' 'Provider contract: session-traffic-v1'",
            )
            .replace(
                "printf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
                "exec sleep 120\nprintf '%s\\n' \"$ETTUN_REMOTE_PORT_SLOT_V1\"",
            ),
    );
    f.cli(&["start"]);
    // ET accepts without a network, and nothing comes back.
    let _accepts = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let traffic = f.leg_runtime().join("session-traffic");
    fs::write(traffic, "answered       0\n").unwrap();
    let report = f.cli(&["start"]);
    assert!(
        report.contains("already running (live/unverified)"),
        "{report}"
    );

    // A start that replaces one leg names the other one.
    let record = fs::read_to_string(f.leg_runtime().join("pane")).unwrap();
    let pid = record.lines().find_map(|l| l.strip_prefix("leader-pid\t"));
    let pid: i32 = pid.unwrap().parse().unwrap();
    // SAFETY: the evidence names this fixture's own process group.
    assert_eq!(unsafe { libc::kill(-pid, libc::SIGKILL) }, 0);
    let deadline = Instant::now() + Duration::from_secs(20);
    while !f.cli(&["status"]).starts_with("down\n") {
        assert!(Instant::now() < deadline, "the leg still lives");
        std::thread::sleep(Duration::from_millis(20));
    }
    let report = f.cli(&["start"]);
    for part in [
        "replaced in profile default: sample\n",
        "fwdports: other was left alone: nothing answers through it",
        "`repair LEG` replaces one now",
    ] {
        assert!(report.contains(part), "{report}");
    }
    assert_eq!(f.cli(&["stop"]), "stopped\n");
}
