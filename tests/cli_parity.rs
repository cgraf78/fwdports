//! End-to-end executable-driver, rollback, and upgrade contracts on private tmux servers.

use fwdports::process::{Process, ProcessTable, System};
use fwdports::runtime::{
    PointerKind,
    control::{self, Control, Desired, Phase, Probe},
    generation,
    lock::{self, LockError},
    pointer, root,
};
use fwdports::trust::TrustContext;
use std::env;
use std::ffi::OsString;
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

const CONFIG: &str = "profile default\nleg zulu example\n\
    set zulu local-forward 127.0.0.1:18080:127.0.0.1:8080\n\
    leg alpha example\nset alpha remote-forward 127.0.0.1:19090:127.0.0.1:9090\n";
const STARTED: &str = "fwdports: started profile default\nfwdports: forwards\n\
    \x20 zulu [example] local 127.0.0.1:18080:127.0.0.1:8080\n\
    \x20 alpha [example] remote 127.0.0.1:19090:127.0.0.1:9090\n";
const LIVE: &str =
    "live/unverified\n  zulu [example]: live/unverified\n  alpha [example]: live/unverified\n";
const WAIT: Duration = Duration::from_secs(5);
static NEXT: AtomicUsize = AtomicUsize::new(0);
static SERIAL: Mutex<()> = Mutex::new(());

/// One invocation's scratch directory. Creation is exclusive, so Drop can
/// clean up without visiting any pre-existing files, even after a panic.
struct Scratch(PathBuf);

impl Scratch {
    fn new(base: &Path) -> Self {
        let base = base.canonicalize().unwrap();
        loop {
            let index = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = base.join(format!("fpp-{}-{index}", std::process::id()));
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Self(path),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => panic!("cannot make scratch directory {}: {err}", path.display()),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Fixture {
    work: Scratch,
    socket_dir: Scratch,
    cli: PathBuf,
    tmux: PathBuf,
    path: OsString,
    _serial: MutexGuard<'static, ()>,
}

impl Fixture {
    fn new() -> Self {
        // Avoid holding a fixture script open across another test's process
        // spawn. Even a close-on-exec descriptor is inherited during fork.
        let serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
        // The emulator transports the binary separately from the harness. On
        // Debian /tmp may be noexec; on Android the app TMPDIR supports exec.
        let base = env::var_os("FWDPORTS_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| env::current_exe().unwrap().parent().unwrap().to_owned());
        let work = Scratch::new(&base);
        // Put only the socket in a short path, even when Cargo's build
        // directory is deep enough to exceed sockaddr_un's path limit.
        let socket_base = if cfg!(target_os = "android") {
            env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let socket_dir = Scratch::new(&socket_base);
        let cli = binary();
        let tmux = tmux_binary();
        let env_path = env::var_os("PATH").expect("PATH for portable fixture commands");
        let bin = work.0.join("bin");
        DirBuilder::new().mode(0o700).create(&bin).unwrap();
        let path = env::join_paths(std::iter::once(bin.clone()).chain(env::split_paths(&env_path)))
            .unwrap();
        // Production loads the user's tmux config. The fixture's PATH shim
        // leaves the same real tmux in charge but disables all config files.
        script(
            &bin.join("tmux"),
            r#"
if [ "$#" -eq 1 ] && [ "$1" = -V ]; then
  exec "$FWDPORTS_TEST_PARITY_REAL_TMUX" -V
fi
[ "$#" -ge 3 ] && [ "$1" = -S ] && [ "$2" = "$FWDPORTS_TMUX_SOCKET" ] || exit 65
case $3 in -*) exit 65 ;; esac
if [ "$3" = split-window ] && [ -f "$FWDPORTS_TEST_PARITY_ROOT/fail-split" ]; then
  # Fail only once the earlier transport has installed its signal handlers.
  i=0
  while [ ! -s "$FWDPORTS_TEST_PARITY_ROOT/ready-original" ] && [ "$i" -lt 250 ]; do
    sleep 0.02
    i=$((i + 1))
  done
  [ -s "$FWDPORTS_TEST_PARITY_ROOT/ready-original" ] || exit 66
  printf 'fixture refused the later pane\n' >&2
  exit 67
fi
exec "$FWDPORTS_TEST_PARITY_REAL_TMUX" -f /dev/null "$@"
"#,
        );
        let fixture = Self {
            work,
            socket_dir,
            cli,
            tmux,
            path,
            _serial: serial,
        };
        let config = fixture.root().join("config/fwdports");
        fs::create_dir_all(config.join("drivers.d")).unwrap();
        // The device may inherit a group-writable umask.
        for dir in [
            fixture.root().join("config"),
            config.clone(),
            config.join("drivers.d"),
        ] {
            fs::set_permissions(dir, Permissions::from_mode(0o700)).unwrap();
        }
        let conf = config.join("tunnels.conf");
        fs::write(&conf, CONFIG).unwrap();
        fs::set_permissions(&conf, Permissions::from_mode(0o600)).unwrap();
        script(&config.join("drivers.d/example"), DRIVER);
        fixture
    }

    fn root(&self) -> &Path {
        &self.work.0
    }

    fn state(&self) -> PathBuf {
        self.root().join("state/fwdports")
    }

    fn socket(&self) -> PathBuf {
        self.socket_dir.0.join("s")
    }

    /// No real transport credentials, private socket configuration, or
    /// application state is inherited from the calling shell.
    fn command(&self, path: impl AsRef<Path>) -> Command {
        let mut command = Command::new(path.as_ref());
        command
            .env("HOME", self.root())
            .env("PATH", &self.path)
            .env("XDG_CONFIG_HOME", self.root().join("config"))
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_STATE_HOME", self.root().join("state"))
            .env("XDG_CACHE_HOME", self.root().join("cache"))
            .env("XDG_RUNTIME_DIR", &self.socket_dir.0)
            .env("TMPDIR", self.root())
            .env("FWDPORTS_TMUX_SOCKET", self.socket())
            .env("FWDPORTS_TEST_PARITY_REAL_TMUX", &self.tmux)
            .env("FWDPORTS_TEST_PARITY_ROOT", self.root())
            .env("FWDPORTS_TEST_PARITY_FAIL_LEG", "")
            .env("FWDPORTS_CONTROLLER_TICK_SECONDS", "1")
            .env("TERM", "xterm-256color")
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("TMUX")
            .env_remove("TMUX_PANE");
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(&self.cli).args(args).output().unwrap()
    }

    fn tmux_command(&self) -> Command {
        let mut command = self.command(&self.tmux);
        command
            .arg("-S")
            .arg(self.socket())
            .args(["-f", "/dev/null"]);
        command
    }

    fn tmux(&self, args: &[&str]) -> Output {
        self.tmux_command().args(args).output().unwrap()
    }

    fn events(&self) -> Vec<String> {
        fs::read_to_string(self.root().join("events"))
            .unwrap()
            .lines()
            .map(str::to_owned)
            .collect()
    }

    fn active(&self) -> pointer::Published {
        pointer::read(&self.state(), PointerKind::Active, &TrustContext::current()).unwrap()
    }

    fn worker(&self, leg: &str) -> Process {
        wait_for(&format!("driver {leg} to become ready"), || {
            let ready = self.root().join(format!("ready-{leg}"));
            let pid = fs::read_to_string(ready).ok()?.trim().parse().ok()?;
            System
                .inspect(pid)
                .unwrap()
                .filter(|p| !p.is_inert() && p.start.is_some())
        })
    }

    fn pane_of(&self, worker: &Process) -> String {
        let rows = success(self.tmux(&[
            "list-panes",
            "-s",
            "-t",
            "fwdports",
            "-F",
            "#{pane_pid}:#{pane_id}",
        ]));
        let pid = worker.pid.to_string();
        rows.lines()
            .filter_map(|row| row.split_once(':'))
            .find(|(recorded, _)| *recorded == pid)
            .map(|(_, pane)| pane.to_owned())
            .unwrap_or_else(|| panic!("driver PID {pid} is not a pane: {rows}"))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.root().join("allow-fake-transport"));
        let _ = self.command(&self.cli).arg("stop").output();
        let _ = self.tmux(&["kill-server"]);
    }
}

fn binary() -> PathBuf {
    env::var_os("FWDPORTS_TEST_CLI")
        .or_else(|| option_env!("CARGO_BIN_EXE_fwdports").map(OsString::from))
        .map(PathBuf::from)
        .expect("build the fwdports binary target or set FWDPORTS_TEST_CLI")
        .canonicalize()
        .expect(
            "cannot resolve fwdports test binary; set FWDPORTS_TEST_CLI on transported harnesses",
        )
}

fn tmux_binary() -> PathBuf {
    if let Some(path) =
        env::var_os("CI_TMUX_PINNED_BIN").or_else(|| env::var_os("FWDPORTS_TEST_TMUX_BIN"))
    {
        return PathBuf::from(path)
            .canonicalize()
            .expect("cannot resolve configured tmux executable");
    }
    env::split_paths(&env::var_os("PATH").expect("PATH for tmux"))
        .map(|dir| dir.join("tmux"))
        .find(|candidate| {
            fs::metadata(candidate)
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
        .and_then(|path| path.canonicalize().ok())
        .expect("tmux is required for CLI parity tests")
}

fn script(path: &Path, contents: &str) {
    let shell = if cfg!(target_os = "android") {
        "/system/bin/sh"
    } else {
        "/bin/sh"
    };
    fs::write(path, format!("#!{shell}\n{contents}")).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o700)).unwrap();
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn wait_for<T>(description: &str, mut observe: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(value) = observe() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {description}"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn wait_stopped(worker: &Process) {
    wait_for(&format!("PID {} to exit", worker.pid), || {
        match System.inspect(worker.pid).unwrap() {
            None => Some(()),
            Some(current)
                if current.is_inert()
                    || current
                        .start
                        .as_ref()
                        .is_some_and(|start| Some(start) != worker.start.as_ref()) =>
            {
                Some(())
            }
            _ => None,
        }
    });
}

// The fixture uses no network. The listener marker describes a resource
// cleanup must retire before terminating the pane and before final hooks.
// Explicit argument counts catch a missing empty PANE_ID during rollback.
const DRIVER: &str = r#"
base=$FWDPORTS_TEST_PARITY_ROOT
emit() { printf '%s\n' "$1" >>"$base/events"; }
case $1 in
 api-version) [ "$#" -eq 1 ] || exit 64; emit api; printf '1\n'; exit 0 ;;
 validate|prepare|run) [ "$#" -eq 4 ] || exit 64 ;;
 is-live|cleanup) [ "$#" -eq 5 ] || exit 64 ;;
 *) exit 64 ;;
esac
[ -f "$2" ] && [ -d "$4" ] || exit 65
leg=$3
case $1 in
 validate)
   emit "validate:$leg"
   if [ "$leg" = "$FWDPORTS_TEST_PARITY_FAIL_LEG" ]; then
     printf 'fixture validation refused %s\n' "$leg" >&2
     exit 31
   fi
   ;;
 prepare) emit "prepare:$leg" ;;
 run)
   on_term() { : >"$base/terminated-$leg"; emit "term:$leg"; exit 0; }
   trap on_term HUP INT TERM
   : >"$base/listener-$leg"
   printf '%s\n' "$$" >"$base/ready-$leg"
   i=0
   while [ "$i" -lt 2400 ]; do i=$((i+1)); sleep 0.05; done
   ;;
 is-live)
   printf '%s:%s\n' "$leg" "$5" >>"$base/liveness-queries"
   exit 2
   ;;
 cleanup)
   if [ -e "$base/terminated-$leg" ]; then
     phase=post
   else
     phase=pre
     rm -f -- "$base/listener-$leg"
   fi
   emit "cleanup:$phase:$leg:$5"
   ;;
esac
"#;

#[test]
fn shared_external_driver_observes_and_stops_in_contract_order() {
    let fixture = Fixture::new();
    assert_eq!(success(fixture.cli(&["start"])), STARTED);
    assert_eq!(
        fixture.events(),
        [
            "api",
            "validate:zulu",
            "validate:alpha",
            "prepare:zulu",
            "prepare:alpha"
        ]
    );
    let generation = fixture.active().generation;
    let mut names: Vec<_> = fs::read_dir(generation.join("drivers"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["example", "example.digest"].map(OsString::from));

    let zulu = fixture.worker("zulu");
    let alpha = fixture.worker("alpha");
    let zulu_pane = fixture.pane_of(&zulu);
    let alpha_pane = fixture.pane_of(&alpha);
    assert!(fixture.root().join("listener-zulu").is_file());
    assert!(fixture.root().join("listener-alpha").is_file());
    assert_eq!(success(fixture.cli(&["status"])), LIVE);
    let inspect = success(fixture.cli(&["inspect"]));
    assert!(
        inspect.starts_with("fwdports inspect\n  overall: live/unverified\n"),
        "{inspect}"
    );
    let zulu_in_report = inspect
        .find("    zulu [example]")
        .expect("zulu missing from report");
    let alpha_in_report = inspect
        .find("    alpha [example]")
        .expect("alpha missing from report");
    assert!(zulu_in_report < alpha_in_report, "{inspect}");
    assert_eq!(
        inspect
            .matches("transport: not separately reported (pane live)")
            .count(),
        2,
        "{inspect}"
    );
    let queries = fs::read_to_string(fixture.root().join("liveness-queries")).unwrap();
    for (leg, pane) in [("zulu", &zulu_pane), ("alpha", &alpha_pane)] {
        let query = format!("{leg}:{pane}");
        assert!(
            queries.lines().any(|line| line == query),
            "missing {query}: {queries}"
        );
    }

    assert_eq!(success(fixture.cli(&["stop"])), "stopped\n");
    let events = fixture.events();
    let cleanup = &events[5..];
    assert_eq!(cleanup.len(), 6, "{cleanup:?}");
    assert_eq!(
        &cleanup[..2],
        [
            format!("cleanup:pre:alpha:{alpha_pane}"),
            format!("cleanup:pre:zulu:{zulu_pane}"),
        ]
    );
    let mut terminated = [&cleanup[2], &cleanup[3]];
    terminated.sort();
    assert_eq!(terminated, ["term:alpha", "term:zulu"]);
    assert_eq!(
        &cleanup[4..],
        [
            format!("cleanup:post:alpha:{alpha_pane}"),
            format!("cleanup:post:zulu:{zulu_pane}"),
        ]
    );
    for worker in [&zulu, &alpha] {
        wait_stopped(worker);
    }
    assert!(!fixture.root().join("listener-zulu").exists());
    assert!(!fixture.root().join("listener-alpha").exists());
    assert!(!generation.exists());
    assert_eq!(success(fixture.cli(&["status"])), "stopped\n");
}

#[test]
fn later_external_validation_failure_never_prepares_or_launches_a_pane() {
    let fixture = Fixture::new();
    let failed = fixture
        .command(&fixture.cli)
        .args(["start"])
        .env("FWDPORTS_TEST_PARITY_FAIL_LEG", "alpha")
        .output()
        .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("fixture validation refused alpha"),
        "{failed:?}"
    );
    let events = fixture.events();
    assert_eq!(&events[..3], ["api", "validate:zulu", "validate:alpha"]);
    // There is no pane. If rollback performs both cleanup passes, each
    // still has reverse order and a fourth, empty protocol argument.
    let mut passes = events[3..].chunks_exact(2);
    assert!(passes.len() > 0);
    assert!(passes.remainder().is_empty(), "{events:?}");
    for pass in &mut passes {
        assert_eq!(pass, ["cleanup:pre:alpha:", "cleanup:pre:zulu:"]);
    }
    assert!(!fixture.state().join("active").exists());
    assert!(!fixture.state().join("pending").exists());
    assert!(
        !fixture
            .tmux(&["has-session", "-t", "fwdports"])
            .status
            .success()
    );
}

#[test]
fn attach_focuses_the_first_declared_transport_before_opening_a_tty() {
    let fixture = Fixture::new();
    success(fixture.cli(&["start"]));
    let first = fixture.pane_of(&fixture.worker("zulu"));
    let second = fixture.pane_of(&fixture.worker("alpha"));
    success(fixture.tmux(&["select-pane", "-t", &second]));
    let focused = || {
        success(fixture.tmux(&[
            "display-message",
            "-p",
            "-t",
            "fwdports:forwards",
            "#{pane_id}",
        ]))
    };
    assert_eq!(focused().trim(), second);
    // Output capture supplies no tty. Focus must already have happened by
    // the time the real attach-session client refuses this terminal.
    assert!(!fixture.cli(&["attach"]).status.success());
    assert_eq!(focused().trim(), first);
}

/// Use the existing Bash implementation when available. After its planned
/// removal the compatibility test still exercises the same v1 records and
/// real legacy tmux session, without depending on a downloaded older release.
fn start_legacy(fixture: &Fixture) -> (pointer::Published, Process) {
    let bash = env::var_os("FWDPORTS_TEST_BASH_CLI")
        .map(PathBuf::from)
        .or_else(|| {
            let path = env::current_dir().ok()?.join("bin/fwdports");
            path.is_file().then_some(path)
        });
    if let Some(bash) = bash {
        success(
            fixture
                .command("bash")
                .arg(bash)
                .arg("start")
                .output()
                .unwrap(),
        );
        return (fixture.active(), fixture.worker("zulu"));
    }

    let ctx = TrustContext::current();
    let state_home = fixture.root().join("state");
    let state = root::init(root::StateEnv {
        home: Some(fixture.root().as_os_str()),
        xdg_state_home: Some(state_home.as_os_str()),
    })
    .unwrap();
    let config = fixture.root().join("config/fwdports/tunnels.conf");
    let canonical = fwdports::config::resolve(&config, "default")
        .unwrap()
        .to_canonical();
    let legacy = generation::create(&state, &canonical, None, &ctx).unwrap();
    let digest = generation::manifest_digest(&legacy, &ctx).unwrap();
    control::write(
        &legacy,
        digest,
        &Control {
            phase: Phase::Running,
            desired: Desired::Running,
            probe: Probe::Undeclared,
            controller_pid: None,
            controller_start: None,
        },
        &ctx,
    )
    .unwrap();
    let worker = fixture.root().join("legacy-worker");
    script(&worker, "trap 'exit 0' HUP INT TERM\nexec sleep 120\n");
    let nonce = legacy.file_name().unwrap().to_str().unwrap();
    let pid = success(
        fixture
            .tmux_command()
            .args([
                "new-session",
                "-d",
                "-P",
                "-F",
                "#{pane_pid}",
                "-s",
                "fwdports",
                "-e",
            ])
            .arg(format!("FWDPORTS_GENERATION={nonce}"))
            .args(["--"])
            .arg(worker)
            .arg("legacy")
            .output()
            .unwrap(),
    );
    let pid = pid.trim().parse().unwrap();
    pointer::publish(&state, PointerKind::Active, &legacy, digest, &ctx).unwrap();
    let worker = wait_for("legacy process identity", || {
        System.inspect(pid).unwrap().filter(|p| p.start.is_some())
    });
    (fixture.active(), worker)
}

#[test]
fn rust_refuses_live_legacy_adoption_and_force_replaces_the_generation() {
    let fixture = Fixture::new();
    let (old, worker) = start_legacy(&fixture);
    let status = fixture.cli(&["status"]);
    assert_eq!(status.status.code(), Some(1), "{status:?}");
    assert_eq!(status.stdout, b"unowned-session\n");

    let start = fixture.cli(&["start"]);
    assert!(!start.status.success(), "{start:?}");
    assert_eq!(fixture.active(), old);
    let current = System
        .inspect(worker.pid)
        .unwrap()
        .expect("legacy worker was stopped");
    assert_eq!(current.start, worker.start);
    assert!(!current.is_inert());

    assert_eq!(success(fixture.cli(&["start", "--force"])), STARTED);
    let active = fixture.active();
    assert_ne!(active.generation, old.generation);
    wait_stopped(&worker);
    assert_eq!(success(fixture.cli(&["status"])), LIVE);
    assert_eq!(success(fixture.cli(&["stop"])), "stopped\n");
}

/// Set up only the local transport fakes used by the rollback tests.
/// The marker lets fixture workers depart even if rollback itself regresses.
fn rollback_fixture(fixture: &Fixture, config: &str) -> Command {
    fs::write(fixture.root().join("config/fwdports/tunnels.conf"), config).unwrap();
    fs::write(fixture.root().join("allow-fake-transport"), []).unwrap();
    let ssh = fixture.root().join("bin/ssh");
    script(
        &ssh,
        r#"
case "${1-}" in
  -V) printf 'OpenSSH_9.9p1\n' >&2; exit 0 ;;
  -G) printf 'hostname fixture.invalid\nuser fixture\nport 22\n'; exit 0 ;;
esac
base=$FWDPORTS_TEST_PARITY_ROOT
printf '%s\n' "$$" > "$base/ready-original"
while [ -f "$base/allow-fake-transport" ]; do sleep 0.02; done
"#,
    );
    let autossh = fixture.root().join("bin/autossh");
    script(
        &autossh,
        r#"
if [ "${1-}" = -V ]; then printf 'autossh 1.4g\n' >&2; exit 0; fi
base=$FWDPORTS_TEST_PARITY_ROOT
trap '' HUP
trap 'printf "%s\n" "$$" > "$base/autossh.term"; exit 0' TERM
printf '%s\n' "$$" > "$base/ready-original"
while [ -f "$base/allow-fake-transport" ]; do sleep 0.02; done
"#,
    );
    let mut command = fixture.command(&fixture.cli);
    command
        .env("FWDPORTS_SSH_COMMAND", ssh)
        .env("FWDPORTS_AUTOSSH_COMMAND", autossh);
    command
}

#[test]
fn failed_forced_preflight_still_finishes_committed_stop() {
    let fixture = Fixture::new();
    success(
        rollback_fixture(
            &fixture,
            "profile default\nleg original ssh\nset original host fixture.invalid\n\
             set original remote-forward 22022:localhost:22\n",
        )
        .arg("start")
        .output()
        .unwrap(),
    );
    let worker = fixture.worker("original");

    // Model a killed stop after it published intent, but before signaling
    // the transport. Use the same writer and lock as the real command.
    let ctx = TrustContext::current();
    let root = fixture.state();
    let held = wait_for("lifecycle lock", || match lock::acquire(&root, &ctx) {
        Ok(held) => Some(held),
        Err(LockError::AlreadyLocked) => None,
        Err(error) => panic!("cannot lock fixture: {error}"),
    });
    let active = fixture.active();
    let mut control = control::read(&active.generation, active.digest, &ctx).unwrap();
    assert_eq!(control.phase, Phase::Running);
    control.phase = Phase::Stopping;
    control.desired = Desired::Stopped;
    control::write(&active.generation, active.digest, &control, &ctx).unwrap();
    held.release().unwrap();

    fs::write(
        fixture.root().join("config/fwdports/tunnels.conf"),
        "profile default\nleg replacement ssh\nset replacement host fixture.invalid\n\
         set replacement remote-forward 22023:localhost:22\n",
    )
    .unwrap();
    let failed = fixture
        .command(&fixture.cli)
        .args(["start", "--force"])
        .env("FWDPORTS_SSH_COMMAND", fixture.root().join("missing-ssh"))
        .output()
        .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("OpenSSH executable is not available"),
        "{failed:?}"
    );
    assert!(
        !root.join("active").exists(),
        "committed stop did not finish"
    );
    assert!(!active.generation.exists());
    assert!(!root.join("pending").exists());
    wait_stopped(&worker);
}

#[test]
fn rollback_after_a_later_pane_failure_reaps_autossh() {
    let fixture = Fixture::new();
    fs::write(fixture.root().join("fail-split"), []).unwrap();
    let failed = rollback_fixture(
        &fixture,
        "profile default\nleg original autossh\nset original host fixture.invalid\n\
         set original remote-forward 22022:localhost:22\n\
         leg later ssh\nset later host fixture.invalid\n\
         set later remote-forward 22023:localhost:22\n",
    )
    .arg("start")
    .output()
    .unwrap();
    assert!(!failed.status.success(), "{failed:?}");
    assert!(
        String::from_utf8_lossy(&failed.stderr).contains("fixture refused the later pane"),
        "{failed:?}"
    );
    let pid = fs::read_to_string(fixture.root().join("ready-original")).unwrap();
    let signalled = wait_for("runner to send TERM after the session closes", || {
        fs::read_to_string(fixture.root().join("autossh.term"))
            .ok()
            .filter(|s| !s.is_empty())
    });
    assert_eq!(signalled, pid);
    let pid = pid.trim().parse().unwrap();
    wait_for("autossh to exit", || {
        System
            .inspect(pid)
            .unwrap()
            .is_none_or(|process| process.is_inert())
            .then_some(())
    });
    assert!(!fixture.state().join("pending").exists());
    assert!(!fixture.state().join("active").exists());
}
