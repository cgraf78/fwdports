//! Public command composition and the binary's generation-owned modes.

mod et_route;
mod start;

use crate::cli::{self, Action};
use crate::config::Identifier;
use crate::controller::{
    self, Controller, DriverError, DriverLeg, DriverLiveness, ExternalDrivers,
};
use crate::digest::Sha256;
use crate::driver::{ettun, external, runner};
use crate::executable::{self, SearchEnv};
use crate::runtime::{PointerKind, generation, pointer, root};
use crate::tmux::{PaneId, Server, stop::Bound};
use crate::trust::{self, NodeRole, TrustContext};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};

const SESSION: &str = "fwdports";
const CONTROLLER_MODE: &str = "--internal-controller";
const EXTERNAL_MODE: &str = "--internal-external";

/// Dispatch the public CLI or a generation-owned mode and return its status.
pub fn run(args: impl IntoIterator<Item = OsString>) -> u8 {
    let args: Vec<_> = args.into_iter().collect();
    if let Some(code) = runner::dispatch(&args, |entry, runtime, incoming| {
        let result = match entry {
            runner::EttunEntry::Launch => ettun::gate::launch(runtime),
            runner::EttunEntry::LaunchEt => ettun::gate::launch_et(runtime, incoming),
        };
        result.map_err(|err| {
            if err == ettun::gate::GateError::EtArguments {
                eprintln!("fwdports: {err}");
            }
            err.exit_code()
        })
    }) {
        return code as u8;
    }
    let result = match args.first().and_then(|arg| arg.to_str()) {
        Some(CONTROLLER_MODE | EXTERNAL_MODE) => internal(&args),
        _ => match cli::parse(args) {
            Ok(cli::Command::Start(options)) => start::run(&options, None),
            Ok(cli::Command::Repair(leg, options)) => start::run(&options, Some(&leg)),
            Ok(cli::Command::EtRoute(port, file)) => et_route::run(port, file.as_deref()),
            Ok(cli::Command::Action(action)) => action.run(),
            Ok(cli::Command::Print(info)) => info
                .write(io::stdout().lock())
                .map(|()| 0)
                .map_err(Error::failure),
            Err(error) => {
                let _ = error.write_diagnostic(io::stderr().lock());
                return 64;
            }
        },
    };
    match result {
        Ok(code) => code,
        Err(Error { code, message }) => {
            if let Some(message) = message {
                eprintln!("fwdports: {message}");
            }
            code
        }
    }
}

#[derive(Debug)]
struct Error {
    code: u8,
    message: Option<String>,
}

impl Error {
    fn new(code: u8, message: impl std::fmt::Display) -> Self {
        Self {
            code,
            message: Some(message.to_string()),
        }
    }

    fn failure(message: impl std::fmt::Display) -> Self {
        Self::new(1, message)
    }

    fn state(error: crate::runtime::RuntimeError) -> Self {
        Self::new(74, error)
    }

    fn silent(code: u8) -> Self {
        Self {
            code,
            message: None,
        }
    }
}

impl From<controller::Error> for Error {
    fn from(error: controller::Error) -> Self {
        Self::new(error.exit_code(), error)
    }
}

fn status_code(status: ExitStatus) -> u8 {
    status
        .code()
        .or_else(|| status.signal().map(|signal| 128 + signal))
        .and_then(|code| u8::try_from(code).ok())
        .unwrap_or(1)
}

struct Environment {
    tmux: PathBuf,
    trust: TrustContext,
    name: Identifier,
    drivers: DriverOps,
}

impl Environment {
    fn new() -> Result<Self, Error> {
        let path = std::env::var_os("PATH");
        let home = std::env::var_os("HOME");
        let cwd = std::env::current_dir().map_err(Error::failure)?;
        let env = SearchEnv {
            path: path.as_deref(),
            home: home.as_deref(),
            cwd: &cwd,
        };
        let tmux = executable::find_in_path(OsStr::new("tmux"), &env)
            .map(|path| cwd.join(path))
            .map_err(|_| Error::new(69, "tmux is required"))?;
        Ok(Self {
            tmux,
            trust: TrustContext::current(),
            name: Identifier::parse(SESSION).expect("session name"),
            drivers: DriverOps,
        })
    }

    fn server(&self, root: &Path, create: bool) -> Result<Server, Error> {
        let override_path = std::env::var_os("FWDPORTS_TMUX_SOCKET").filter(|s| !s.is_empty());
        if let Some(path) = override_path {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(Error::failure("FWDPORTS_TMUX_SOCKET must be absolute"));
            }
            return Ok(Server::new(&self.tmux, path));
        }
        let dir = std::env::var_os("XDG_RUNTIME_DIR")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute() && trust::is_real_dir(p))
            .map_or_else(|| root.join("runtime"), |p| p.join(SESSION));
        if create {
            private_directory(&dir, &self.trust)?;
        }
        Ok(Server::new(&self.tmux, dir.join("tmux.sock")))
    }

    fn controller<'a>(&'a self, root: &'a Path, server: &'a Server) -> Controller<'a, DriverOps> {
        Controller {
            root,
            server,
            trust: &self.trust,
            session_name: &self.name,
            bound: Bound::parse("40", "0.05").expect("stop timing"),
            drivers: &self.drivers,
        }
    }
}

fn private_directory(path: &Path, ctx: &TrustContext) -> Result<(), Error> {
    match DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
        Err(err) => return Err(Error::failure(err)),
    }
    if !trust::is_real_dir(path) {
        return Err(Error::failure(format_args!(
            "not a real directory: {}",
            path.display()
        )));
    }
    trust::validate_node(path, NodeRole::SnapshotParent, ctx).map_err(Error::failure)?;
    fs::set_permissions(path, Permissions::from_mode(0o700)).map_err(Error::failure)
}

impl Action {
    fn run(self) -> Result<u8, Error> {
        let root = root::path_current().map_err(Error::failure)?;
        let root_present = match fs::symlink_metadata(&root) {
            Ok(meta) => meta.is_dir(),
            Err(err) if err.kind() == io::ErrorKind::NotFound => false,
            Err(err) => return Err(Error::new(74, err)),
        };
        if !root_present {
            if self == Self::Status {
                Environment::new()?;
            }
            match self {
                Self::Status | Self::Stop => println!("stopped"),
                Self::Inspect => {
                    println!("fwdports inspect\n  overall: stopped\n  active generation: none")
                }
                Self::Attach => return Err(Error::failure("no active session")),
            }
            return Ok(0);
        }

        if self == Self::Attach {
            // Match the public error order for attach: no owned target is
            // not a missing tmux dependency. Focus will recheck the binding.
            if !entry_exists(&root.join(PointerKind::Active.as_str()))? {
                return Err(Error::failure("no active session"));
            }
            pointer::read(&root, PointerKind::Active, &TrustContext::current())
                .map_err(Error::failure)?;
        }
        let env = Environment::new()?;
        let server = env.server(&root, false)?;
        let ctl = env.controller(&root, &server);
        match self {
            Self::Status => {
                Ok(controller::report::status(&ctl, &mut io::stdout().lock())?.exit_code())
            }
            Self::Inspect => {
                Ok(controller::report::inspect(&ctl, &mut io::stdout().lock())?.exit_code())
            }
            Self::Stop => {
                let locked = ctl.lock()?;
                if matches!(locked.recover()?, controller::Recovery::UnownedSession) {
                    return Err(Error::failure(
                        "an unowned tmux session exists; use start --force to replace it",
                    ));
                }
                if entry_exists(&root.join(PointerKind::Active.as_str()))? {
                    let active = pointer::read(&root, PointerKind::Active, &env.trust)
                        .map_err(Error::state)?;
                    locked.stop_generation(PointerKind::Active, &active)?;
                }
                locked.release()?;
                println!("stopped");
                Ok(0)
            }
            Self::Attach => {
                let session = controller::report::focus(&ctl)
                    .map_err(|err| Error::new(if err.exit_code() == 74 { 74 } else { 1 }, err))?;
                let error = Command::new(server.tmux())
                    .env_remove("TMUX")
                    .env_remove("TMUX_PANE")
                    .arg("-S")
                    .arg(server.socket())
                    .args(["attach-session", "-t", &session.to_string()])
                    .exec();
                Err(Error::new(69, error))
            }
        }
    }
}

/// Compose optional operations only with a trusted per-generation snapshot.
struct DriverOps;

impl ExternalDrivers for DriverOps {
    fn liveness(&self, leg: DriverLeg<'_>, pane: PaneId) -> Result<DriverLiveness, DriverError> {
        let status = operation(leg, external::Operation::IsLive(pane), Stdio::null())?;
        match external::Liveness::from_status(status) {
            Some(external::Liveness::Live) => Ok(DriverLiveness::Live),
            Some(external::Liveness::Down) => Ok(DriverLiveness::Down),
            Some(external::Liveness::PaneOnly) => Ok(DriverLiveness::Unsupported),
            None => Err(
                io::Error::other(format!("driver {} is-live exited {status}", leg.driver)).into(),
            ),
        }
    }

    fn cleanup(&self, leg: DriverLeg<'_>, pane: Option<PaneId>) -> Result<(), DriverError> {
        let path = external::snapshot_path(&leg.published.generation, leg.driver);
        if !fs::symlink_metadata(&path).is_ok_and(|m| m.is_file()) || !trust::is_executable(&path) {
            return Ok(());
        }
        let status = operation(leg, external::Operation::Cleanup(pane), Stdio::null())?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!("driver {} cleanup exited {status}", leg.driver)).into())
        }
    }
}

fn operation(
    leg: DriverLeg<'_>,
    op: external::Operation,
    stdout: Stdio,
) -> Result<ExitStatus, DriverError> {
    Ok(external::Invocation {
        driver: &external::snapshot_path(&leg.published.generation, leg.driver),
        manifest: &leg.manifest(),
        leg: leg.leg,
        runtime: &leg.runtime(),
    }
    .command(op)?
    .stdout(stdout)
    .status()?)
}

fn entry_exists(path: &Path) -> Result<bool, Error> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(Error::new(74, err)),
    }
}

fn internal(args: &[OsString]) -> Result<u8, Error> {
    let [mode, root, generation, digest, extra @ ..] = args else {
        return Err(Error::silent(70));
    };
    let root = Path::new(root);
    let generation = Path::new(generation);
    let digest = digest
        .to_str()
        .and_then(Sha256::from_hex)
        .ok_or_else(|| Error::silent(70))?;
    if !root.is_absolute()
        || !generation::is_native(generation)
        || !runner::is_current_image(&generation.join(generation::NATIVE_IMAGE))
    {
        return Err(Error::silent(70));
    }
    let ctx = TrustContext::current();
    let pending = pointer::read(root, PointerKind::Pending, &ctx).map_err(Error::state)?;
    if !pending.names(generation, digest) {
        return Err(Error::silent(70));
    }
    match extra {
        [] if mode == CONTROLLER_MODE => {
            controller::run(root, &pending, &ctx, controller::HealthTiming::from_env()?)?;
            Ok(0)
        }
        [leg, driver] if mode == EXTERNAL_MODE => {
            let id = |s: &OsStr| {
                s.to_str()
                    .and_then(Identifier::parse)
                    .ok_or_else(|| Error::silent(70))
            };
            let (leg, driver) = (id(leg)?, id(driver)?);
            let entry = DriverLeg {
                published: &pending,
                leg: &leg,
                driver: &driver,
            };
            let error = external::Invocation {
                driver: &external::snapshot_path(&pending.generation, &driver),
                manifest: &entry.manifest(),
                leg: &leg,
                runtime: &entry.runtime(),
            }
            .exec()
            .unwrap_err();
            let code = match &error {
                external::Error::Exec(_, source) if source.kind() == io::ErrorKind::NotFound => 127,
                external::Error::Exec(_, _) => 126,
                _ => 1,
            };
            Err(Error::new(code, error))
        }
        _ => Err(Error::silent(70)),
    }
}

fn internal_argv(root: &Path, published: &pointer::Published, mode: &str) -> Vec<OsString> {
    vec![
        published
            .generation
            .join(generation::NATIVE_IMAGE)
            .into_os_string(),
        mode.into(),
        root.as_os_str().to_owned(),
        published.generation.as_os_str().to_owned(),
        published.digest.to_hex().into(),
    ]
}
