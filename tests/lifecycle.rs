//! The public binary, real private tmux, and deterministic local transports.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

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
        fs::write(&ssh, format!("#!{shell}\ncase $1 in\n -V) printf 'OpenSSH_9.9p1\\n' >&2 ;;\n -G) printf 'hostname edge\\nuser example\\n' ;;\n *) exec sleep 120 ;;\nesac\n")).unwrap();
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
