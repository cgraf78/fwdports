//! The public binary, real private tmux, and deterministic local transports.

use fwdports::process::{Id, System, scope};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);

struct Fixture {
    root: PathBuf,
    socket_dir: PathBuf,
    binary: PathBuf,
    tmux: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let binary = std::env::var_os("FWDPORTS_TEST_CLI")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fwdports")));
        let name = format!(
            "fp-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        // CI may mount /tmp noexec. Put fake programs by the binary; put
        // only the socket in /tmp to fit sockaddr_un's path limit.
        let root = std::env::var_os("FWDPORTS_TEST_TMPDIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| binary.parent().unwrap().to_owned())
            .join(&name);
        let socket_base = if cfg!(target_os = "android") {
            std::env::temp_dir()
        } else {
            PathBuf::from("/tmp")
        };
        let socket_dir = socket_base.join(&name);
        for dir in [&root, &socket_dir] {
            fs::create_dir(dir).unwrap();
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        // The config trust boundary intentionally rejects aliases like
        // /tmp -> /private/tmp. Cargo may spell its target through one.
        let root = root.canonicalize().unwrap();
        fs::create_dir_all(root.join("config/fwdports")).unwrap();
        for dir in ["config", "config/fwdports"] {
            fs::set_permissions(root.join(dir), fs::Permissions::from_mode(0o700)).unwrap();
        }
        fs::write(root.join("config/fwdports/tunnels.conf"),
            "profile default\nleg sample ssh\nset sample host edge\nset sample remote-forward 22022:localhost:22\n").unwrap();
        let shell = if cfg!(target_os = "android") {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };
        let tmux = std::env::var_os("CI_TMUX_PINNED_BIN")
            .or_else(|| std::env::var_os("FWDPORTS_TEST_TMUX_BIN"))
            .map(PathBuf::from)
            .or_else(|| {
                std::env::split_paths(&std::env::var_os("PATH")?)
                    .map(|path| path.join("tmux"))
                    .find(|path| path.is_absolute() && path.is_file())
            })
            .expect("a real tmux executable for the lifecycle fixture");
        let shim = root.join("tmux");
        // Reject any invocation that could reach the default server, even
        // if the command under test stops passing its private socket.
        fs::write(&shim, format!(
            "#!{shell}\nif [ \"$#\" -eq 1 ] && [ \"$1\" = -V ]; then\n  exec \"$FWDPORTS_TEST_REAL_TMUX\" -V\nfi\n[ \"$#\" -ge 3 ] && [ \"$1\" = -S ] && [ \"$2\" = \"$FWDPORTS_TMUX_SOCKET\" ] || exit 65\nshift 2\nprintf '%s\\n' \"$1\" >>\"$HOME/tmux-launches\"\nexec \"$FWDPORTS_TEST_REAL_TMUX\" -S \"$FWDPORTS_TMUX_SOCKET\" -f /dev/null \"$@\"\n"
        )).unwrap();
        fs::set_permissions(&shim, fs::Permissions::from_mode(0o700)).unwrap();
        let ssh = root.join("ssh-fixture");
        fs::write(&ssh, format!("#!{shell}\ncase $1 in\n -V) printf 'OpenSSH_9.9p1\\n' >&2 ;;\n -G) printf 'hostname edge\\nuser example\\n' ;;\n *) : >\"$HOME/up-$PPID\"; exec sleep 120 ;;\nesac\n")).unwrap();
        fs::set_permissions(ssh, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(
            root.join("config/fwdports/tunnels.conf"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        Self {
            root,
            socket_dir,
            binary,
            tmux,
        }
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        let inherited = std::env::var_os("PATH").unwrap_or_default();
        let path = std::env::join_paths(
            std::iter::once(self.root.clone()).chain(std::env::split_paths(&inherited)),
        )
        .unwrap();
        command
            .env("HOME", &self.root)
            .env("PATH", path)
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("FWDPORTS_TMUX_SOCKET", self.socket_dir.join("sock"))
            .env("FWDPORTS_TEST_REAL_TMUX", &self.tmux)
            .env("FWDPORTS_SSH_COMMAND", self.root.join("ssh-fixture"))
            .env("TMPDIR", &self.root)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("TMUX")
            .env_remove("TMUX_PANE");
        command
    }

    fn cli(&self, args: &[&str]) -> Output {
        self.command(&self.binary).args(args).output().unwrap()
    }

    fn active(&self) -> PathBuf {
        self.root.join("state/fwdports/active")
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = self.command(&self.binary).arg("stop").output();
        let _ = self
            .command(&self.root.join("tmux"))
            .arg("-S")
            .arg(self.socket_dir.join("sock"))
            .arg("kill-server")
            .output();
        let _ = fs::remove_dir_all(&self.socket_dir);
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn success(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn ssh_start_status_reuse_and_stop_follow_the_public_contract() {
    let f = Fixture::new();
    assert_eq!(success(f.cli(&["status"])), "stopped\n");
    let summary = "fwdports: forwards\n  sample [ssh] remote 22022:localhost:22\n";
    assert_eq!(
        success(f.cli(&["start"])),
        format!("fwdports: started profile default\n{summary}")
    );
    let active = fs::read(f.active()).unwrap();
    assert_eq!(
        success(f.cli(&["status"])),
        "live/unverified\n  sample [ssh]: live/unverified\n"
    );
    assert_eq!(
        success(f.cli(&["start"])),
        format!("fwdports: profile default is already running (live/unverified)\n{summary}")
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(success(f.cli(&["stop"])), "stopped\n");
    assert!(!f.active().exists());
}

#[test]
fn cold_start_reads_transport_placement_in_the_retention_client() {
    let f = Fixture::new();
    fs::write(
        f.root.join("config/fwdports/tunnels.conf"),
        "profile default\n\
         leg sample ssh\nset sample host edge\nset sample remote-forward 22022:localhost:22\n\
         leg second ssh\nset second host edge\nset second remote-forward 22023:localhost:22\n",
    )
    .unwrap();
    success(f.cli(&["start"]));
    let launches = fs::read_to_string(f.root.join("tmux-launches")).unwrap();
    assert!(
        launches.lines().count() <= 20,
        "each transport pane should fold its placement read into retention: {launches:?}"
    );
}

#[test]
fn force_with_a_missing_replacement_dependency_preserves_the_active_generation() {
    let f = Fixture::new();
    success(f.cli(&["start"]));
    let active = fs::read(f.active()).unwrap();
    let replacement = f
        .command(&f.binary)
        .args(["start", "--force"])
        .env("FWDPORTS_SSH_COMMAND", f.root.join("missing"))
        .output()
        .unwrap();
    assert!(!replacement.status.success(), "{replacement:?}");
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert!(success(f.cli(&["status"])).starts_with("live/unverified\n"));
}

#[test]
fn force_with_an_unrecordable_target_does_not_tear_down_the_tunnel() {
    let f = Fixture::new();
    success(f.cli(&["start"]));
    let active = fs::read(f.active()).unwrap();
    let result = f.cli(&["start", "edge?invalid", "--force"]);
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("target override"));
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert!(success(f.cli(&["status"])).starts_with("live/unverified\n"));
}

#[test]
fn force_with_no_legs_does_not_tear_down_the_tunnel() {
    let f = Fixture::new();
    success(f.cli(&["start"]));
    let active = fs::read(f.active()).unwrap();
    fs::write(
        f.root.join("config/fwdports/tunnels.conf"),
        "profile empty\n",
    )
    .unwrap();
    let result = f.cli(&["start", "--profile", "empty", "--force"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    assert!(
        String::from_utf8_lossy(&result.stderr).contains("selected profile has no legs"),
        "{result:?}"
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
}

#[test]
fn attach_with_no_active_generation_does_not_need_tmux() {
    let f = Fixture::new();
    fs::create_dir_all(f.active().parent().unwrap()).unwrap();
    let result = f
        .command(&f.binary)
        .arg("attach")
        .env("PATH", f.root.join("no-tools"))
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(1), "{result:?}");
}

const TWO_LEGS: &str = "profile default\n\
     leg sample ssh\nset sample host edge\nset sample remote-forward 22022:localhost:22\n\
     leg second ssh\nset second host edge\nset second remote-forward 22023:localhost:22\n";

/// What identifies a leg's process and its place in tmux.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Pane {
    session: String,
    pane: String,
    pid: i32,
}

impl Fixture {
    fn configured(profile: &str) -> Self {
        let f = Self::new();
        fs::write(f.root.join("config/fwdports/tunnels.conf"), profile).unwrap();
        f
    }

    /// Some hosts have no usable port inspector. This one sees no listener, so
    /// only the loopback check decides whether a port is taken.
    fn inspect_no_ports(&self) {
        let shell = if cfg!(target_os = "android") {
            "/system/bin/sh"
        } else {
            "/bin/sh"
        };
        let path = self.root.join("ss");
        fs::write(&path, format!("#!{shell}\nexit 0\n")).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    }

    fn generation(&self) -> PathBuf {
        let active = fs::read_to_string(self.active()).unwrap();
        let name = active
            .lines()
            .find_map(|line| line.strip_prefix("generation\t"));
        self.root
            .join("state/fwdports/generations")
            .join(name.unwrap())
    }

    fn pane(&self, leg: &str) -> Pane {
        let record = fs::read_to_string(self.generation().join("legs").join(leg).join("pane"));
        let record = record.unwrap();
        let field = |key: &str| {
            let line = record.lines().find_map(|line| line.strip_prefix(key));
            line.unwrap().trim().to_owned()
        };
        Pane {
            session: field("session-id\t"),
            pane: field("pane-id\t"),
            pid: field("leader-pid\t").parse().unwrap(),
        }
    }

    /// End a leg's supervisor and transport, as a crash would, and wait until tmux
    /// has noticed.
    fn crash(&self, leg: &str) {
        let pid = self.pane(leg).pid;
        // A process that is being forked could miss the signal and stay, which
        // rightly forbids a replacement. Kill only once the transport runs.
        let up = self.root.join(format!("up-{pid}"));
        let deadline = Instant::now() + Duration::from_secs(20);
        while !up.exists() {
            assert!(Instant::now() < deadline, "{leg} never ran its transport");
            std::thread::sleep(Duration::from_millis(10));
        }
        // SAFETY: the evidence names this fixture's own process group.
        assert_eq!(unsafe { libc::kill(-pid, libc::SIGKILL) }, 0);
        // tmux notices the end of the supervisor, not that of the whole group.
        let group = Id::new(pid.try_into().unwrap()).unwrap();
        loop {
            let left = scope::live_group(&System, group);
            if left == scope::Observation::Absent {
                break;
            }
            assert!(Instant::now() < deadline, "{leg} left {left:?}");
            std::thread::sleep(Duration::from_millis(10));
        }
        self.wait(|status| status.contains(&format!("{leg} [ssh]: down")));
    }

    fn wait(&self, done: impl Fn(&str) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let output = self.cli(&["status"]);
            let status = String::from_utf8_lossy(&output.stdout).into_owned();
            if done(&status) {
                return;
            }
            assert!(Instant::now() < deadline, "{output:?}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only asks.
    unsafe { libc::kill(pid, 0) == 0 }
}

#[test]
fn start_replaces_only_the_leg_that_is_down() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let active = fs::read(f.active()).unwrap();
    let (sample, second) = (f.pane("sample"), f.pane("second"));
    f.crash("second");

    let report = success(f.cli(&["start"]));
    assert!(
        report.starts_with(
            "fwdports: replacing second [ssh] (down)\n\
             fwdports: replaced in profile default: second\n\
             fwdports: forwards\n"
        ),
        "{report}"
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(f.pane("sample"), sample);
    assert!(alive(sample.pid));
    let replaced = f.pane("second");
    assert_ne!(replaced.pid, second.pid);
    assert!(alive(replaced.pid));
    assert_eq!(
        (replaced.session, replaced.pane),
        (second.session, second.pane)
    );
    assert_eq!(
        success(f.cli(&["status"])),
        "live/unverified\n  sample [ssh]: live/unverified\n  second [ssh]: live/unverified\n"
    );
    // The replaced leg is as much part of the generation as before.
    assert_eq!(success(f.cli(&["stop"])), "stopped\n");
    assert!(!alive(sample.pid) && !alive(replaced.pid));
}

#[test]
fn a_replaced_leg_can_be_replaced_again() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let sample = f.pane("sample");
    for _ in 0..2 {
        f.crash("second");
        success(f.cli(&["start"]));
    }
    assert_eq!(f.pane("sample"), sample);
}

/// Kill the controller, and return its generation once `status` shows that.
fn lose_controller(f: &Fixture) -> PathBuf {
    let generation = f.generation();
    let record = fs::read_to_string(generation.join("controller.pane")).unwrap();
    let pid = record
        .lines()
        .find_map(|line| line.strip_prefix("leader-pid\t"));
    let pid: i32 = pid.unwrap().trim().parse().unwrap();
    // SAFETY: the evidence names this fixture's own controller.
    assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    f.wait(|status| status.starts_with("controller-down"));
    generation
}

#[test]
fn start_says_how_the_controller_ended_before_it_rebuilds() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    for args in [&["start"][..], &["start", "--force"]] {
        let before = lose_controller(&f);
        let report = success(f.cli(args));
        let shown = report.split_once("the controller had ended; its pane shows:\n");
        let (_, shown) = shown.unwrap_or_else(|| panic!("{args:?}: {report}"));
        // Newer versions of tmux also name the signal and the time.
        assert!(shown.contains("  Pane is dead"), "{args:?}: {report}");
        assert_ne!(f.generation(), before);
    }
}

#[test]
fn start_builds_a_new_generation_when_no_leg_is_left() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let before = f.generation();
    f.crash("sample");
    f.crash("second");
    let report = success(f.cli(&["start"]));
    assert!(report.contains("started profile default"), "{report}");
    // Its controller was fine.
    assert!(!report.contains("the controller had ended"), "{report}");
    assert_ne!(f.generation(), before);
}

#[test]
fn start_rebuilds_a_generation_whose_program_cannot_replace_a_leg() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let before = f.generation();
    fs::remove_file(before.join("leg-replacement-v1")).unwrap();
    f.crash("second");
    success(f.cli(&["start"]));
    assert_ne!(f.generation(), before);
}

#[test]
fn a_missing_dependency_leaves_the_down_leg_and_the_others_alone() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let (active, sample) = (fs::read(f.active()).unwrap(), f.pane("sample"));
    f.crash("second");
    let failed = f
        .command(&f.binary)
        .arg("start")
        .env("FWDPORTS_SSH_COMMAND", f.root.join("missing"))
        .output()
        .unwrap();
    assert_eq!(failed.status.code(), Some(1), "{failed:?}");
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(f.pane("sample"), sample);
    assert!(success(f.cli(&["status"])).contains("second [ssh]: down (pane exited)"));
}

#[test]
fn a_leg_that_cannot_be_prepared_stays_down_until_the_next_start() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Fixture::configured(&format!(
        "{TWO_LEGS}leg third ssh\nset third host edge\nset third local-forward {port}:localhost:22\n"
    ));
    f.inspect_no_ports();
    success(f.cli(&["start"]));
    let (active, sample) = (fs::read(f.active()).unwrap(), f.pane("sample"));
    f.crash("second");
    f.crash("third");
    // Another program took the port meanwhile.
    let listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    let partial = f.cli(&["start"]);
    let errors = String::from_utf8_lossy(&partial.stderr);
    assert_eq!(partial.status.code(), Some(1), "{partial:?}");
    assert!(errors.contains("third was not replaced: "), "{errors}");
    let report = String::from_utf8_lossy(&partial.stdout);
    assert!(
        report.contains("replaced in profile default: second\n"),
        "{report}"
    );
    let status = success(f.cli(&["status"]));
    assert!(status.starts_with("down\n"), "{status}");
    assert!(status.contains("second [ssh]: live/unverified"), "{status}");
    assert!(
        status.contains("third [ssh]: down (replacement not finished)"),
        "{status}"
    );

    drop(listener);
    let report = success(f.cli(&["start"]));
    assert!(
        report.contains("replaced in profile default: third\n"),
        "{report}"
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(f.pane("sample"), sample);
}

#[test]
fn stop_ends_a_generation_with_an_unfinished_replacement() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let f = Fixture::configured(&format!(
        "{TWO_LEGS}leg third ssh\nset third host edge\nset third local-forward {port}:localhost:22\n"
    ));
    f.inspect_no_ports();
    success(f.cli(&["start"]));
    f.crash("third");
    let _listener = std::net::TcpListener::bind(("127.0.0.1", port)).unwrap();
    assert!(!f.cli(&["start"]).status.success());
    let sample = f.pane("sample");
    assert_eq!(success(f.cli(&["stop"])), "stopped\n");
    assert!(!alive(sample.pid));
}

#[test]
fn repair_replaces_a_live_leg_alone() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let (active, sample, second) = (
        fs::read(f.active()).unwrap(),
        f.pane("sample"),
        f.pane("second"),
    );
    let report = success(f.cli(&["repair", "sample"]));
    assert!(
        report.contains("replaced in profile default: sample\n"),
        "{report}"
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(f.pane("second"), second);
    assert!(!alive(sample.pid));
    assert!(alive(f.pane("sample").pid));
}

#[test]
fn repair_refuses_what_it_cannot_replace_alone() {
    let f = Fixture::configured(TWO_LEGS);
    let refused = |args: &[&str], reason: &str| {
        let result = f.cli(args);
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        let errors = String::from_utf8_lossy(&result.stderr);
        assert!(errors.contains(reason), "{errors}");
    };
    refused(&["repair", "sample"], "nothing is running");
    success(f.cli(&["start"]));
    let active = fs::read(f.active()).unwrap();
    refused(&["repair", "third"], "profile default has no leg third");
    refused(
        &["repair", "sample", "other"],
        "a different profile or driver is running",
    );
    fs::remove_file(f.generation().join("leg-replacement-v1")).unwrap();
    refused(
        &["repair", "sample"],
        "sample cannot be replaced alone here",
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
}

/// Only Linux runs a program with bytes appended: macOS checks its signature.
#[cfg(target_os = "linux")]
#[test]
fn another_version_leaves_a_repair_to_the_program_of_the_generation() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let (active, sample) = (fs::read(f.active()).unwrap(), f.pane("sample"));
    f.crash("second");
    let other = f.root.join("fwdports-other");
    let mut image = fs::read(&f.binary).unwrap();
    image.extend_from_slice(b"another version");
    fs::write(&other, image).unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();

    let result = f.command(&other).arg("start").output().unwrap();
    let report = success(result);
    assert!(
        report.contains("replaced in profile default: second\n"),
        "{report}"
    );
    assert_eq!(fs::read(f.active()).unwrap(), active);
    assert_eq!(f.pane("sample"), sample);
    assert!(alive(f.pane("second").pid));
}

#[test]
fn a_leg_that_cannot_be_verified_does_not_keep_another_one_down() {
    let f = Fixture::configured(&format!(
        "{TWO_LEGS}leg third ssh\nset third host edge\nset third remote-forward 22024:localhost:22\n"
    ));
    success(f.cli(&["start"]));
    let (active, sample, third) = (
        fs::read(f.active()).unwrap(),
        f.pane("sample"),
        f.pane("third"),
    );
    f.crash("second");
    // Evidence of another process than the one that runs there.
    let path = f.generation().join("legs/third/pane");
    let record = fs::read_to_string(&path).unwrap();
    let start = record.lines().find(|l| l.starts_with("leader-start\t"));
    let start = start.unwrap();
    fs::write(&path, record.replace(start, &format!("{start}1"))).unwrap();

    let partial = f.cli(&["start"]);
    assert_eq!(partial.status.code(), Some(74), "{partial:?}");
    let report = String::from_utf8_lossy(&partial.stdout);
    assert!(
        report.contains("replaced in profile default: second\n"),
        "{report}"
    );
    let errors = String::from_utf8_lossy(&partial.stderr);
    assert!(errors.contains("third was left alone: "), "{errors}");
    assert!(alive(third.pid));
    assert_eq!(f.pane("sample"), sample);
    assert_eq!(fs::read(f.active()).unwrap(), active);

    fs::write(&path, record).unwrap();
    assert!(success(f.cli(&["status"])).starts_with("live/unverified\n"));
}

/// A newer version hands a repair over to the generation's own program. If the
/// last leg ends in between, that program must not remove itself with the
/// generation: macOS could not start another one then.
#[test]
fn the_program_of_a_generation_does_not_rebuild_it() {
    let f = Fixture::configured(TWO_LEGS);
    success(f.cli(&["start"]));
    let before = f.generation();
    f.crash("sample");
    f.crash("second");
    let pinned = before.join("fwdports-internal");
    let refused = f.command(&pinned).arg("start").output().unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("run `fwdports start` again"),
        "{refused:?}"
    );
    assert_eq!(f.generation(), before);
    assert!(pinned.exists());
    success(f.cli(&["start"]));
    assert_ne!(f.generation(), before);
}

#[test]
fn a_replaced_leg_gets_the_agent_of_whoever_replaces_it() {
    let f = Fixture::configured(TWO_LEGS);
    let ssh = f.root.join("ssh-fixture");
    let body = fs::read_to_string(&ssh).unwrap();
    let body = body.replace(
        "exec sleep 120",
        "printf '%s\\n' \"${SSH_AUTH_SOCK-none}\" >>\"$HOME/agents\"; exec sleep 120",
    );
    fs::write(&ssh, body).unwrap();
    let agents = || fs::read_to_string(f.root.join("agents")).unwrap_or_default();
    let wait = |count: usize| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while agents().lines().count() < count {
            assert!(Instant::now() < deadline, "{}", agents());
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    success(f.cli(&["start"]));
    wait(2);
    let mut repair = f.command(&f.binary);
    repair
        .args(["repair", "sample"])
        .env("SSH_AUTH_SOCK", "/run/new-agent");
    success(repair.output().unwrap());
    wait(3);
    assert_eq!(agents(), "none\nnone\n/run/new-agent\n");
}
