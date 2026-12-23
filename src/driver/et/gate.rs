//! The generation's ET launch gate and the `ssh` shim ET bootstraps
//! through.
//!
//! The selected ET binary is a trusted same-user dependency, but a
//! reconnecting forward must not silently adopt replacement bytes or
//! newly side-effecting SSH configuration. The launch gate authenticates
//! both immediately before the one foreground ET exec; the shim repeats
//! the configuration check after ET has parsed it, just before the
//! hardened bootstrap, which closes the meaningful drift window without
//! trying to sandbox trusted same-UID code.
//!
//! Bash copied both as scripts into the generation. Here they are
//! functions the binary runs in internal modes; the generation-local
//! executables that enter them are published with the runner.

use super::files;
use super::route::{self, Route};
use crate::driver::launch::read_argv;
use crate::driver::record;
use crate::driver::ssh::gate::{self as ssh_gate, GateError};
use crate::fileio;
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// `EX_SOFTWARE`: the runtime directory cannot be resolved, or the shim's
/// generation files are unusable.
const SOFTWARE: i32 = 70;
/// `EX_CONFIG`: drift, or a bootstrap shape the shim does not recognize.
const CONFIG: i32 = 78;

/// The value ET's remote command embeds as `TERM`. Upstream ET v7 puts
/// `TERM` inside a single-quoted remote shell command, so ambient shell
/// text must never reach it.
const TERM: &str = "xterm-256color";

/// What changed since preparation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drift {
    /// The ET file is gone or replaced, or its record is unreadable.
    Binary,
    /// The generation's ET launch files are missing or malformed.
    Generation,
}

impl Drift {
    /// The class written to [`files::DRIFT`].
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Binary => "et-binary-drift",
            Self::Generation => "et-generation-drift",
        }
    }
}

/// Why the launch gate refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaunchError {
    /// The runtime directory cannot be resolved.
    Runtime,
    /// The ET binary or the generation changed.
    Drift(Drift),
    /// An SSH gate refused an endpoint's plain configuration.
    Ssh(GateError),
}

impl LaunchError {
    /// The status the gate exits with, as Bash's script did: an SSH
    /// gate's own status passes through.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Runtime => SOFTWARE,
            Self::Drift(_) => CONFIG,
            Self::Ssh(err) => err.exit_code(),
        }
    }
}

impl fmt::Display for LaunchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime => f.write_str("ET runtime directory is unavailable"),
            Self::Drift(drift) => write!(f, "ET launch refused: {}", drift.as_str()),
            Self::Ssh(GateError::Usage) => f.write_str("SSH gate usage error"),
            Self::Ssh(GateError::Drift(drift)) => {
                write!(f, "ET launch refused: {}", drift.as_str())
            }
        }
    }
}

impl std::error::Error for LaunchError {}

/// The ET launch for the generation runtime `runtime`, once the gate
/// passes: the recorded ET binary is unchanged, the launch files and
/// route are complete, every endpoint's plain SSH configuration is
/// unchanged, and the shim and temporary directories exist.
///
/// ET runs under umask 077 with a fixed `TERM`, a private temporary
/// directory in place of the generic variables it consults even with
/// telemetry off, and the shim first on its `PATH`. Drift is recorded in
/// [`files::DRIFT`] (best effort: the refusal stands either way), and a
/// pass clears an old record.
pub fn launch(runtime: &Path) -> Result<Command, LaunchError> {
    // The environment names the directory, so it is canonical, as Bash's
    // `cd -P` made it.
    let runtime = fs::canonicalize(runtime).map_err(|_| LaunchError::Runtime)?;
    let drift = |drift: Drift| {
        let class = format!("{}\n", drift.as_str());
        let _ = fileio::publish_private(&runtime.join(files::DRIFT), class.as_bytes());
        LaunchError::Drift(drift)
    };
    let (et, _) =
        record::verified(&runtime.join(files::SOURCE)).ok_or_else(|| drift(Drift::Binary))?;
    let (target, argv) = launch_files(&runtime).ok_or_else(|| drift(Drift::Generation))?;
    let route = route::read(&runtime.join(files::ROUTE), &target)
        .ok()
        .filter(|r| {
            r.as_ref()
                .is_none_or(|r| !r.jump_selector.contains(['\t', '\r']))
        })
        .ok_or_else(|| drift(Drift::Generation))?;

    // ET parses SSH configuration itself before invoking ssh. Check the
    // plain view now; the shim repeats it after that parse.
    check_ambient(&runtime, &target, route.as_ref()).map_err(LaunchError::Ssh)?;

    let mut command = transport_command(&runtime, et).ok_or_else(|| drift(Drift::Generation))?;
    let _ = fs::remove_file(runtime.join(files::DRIFT));
    if let Some(route) = &route {
        command.args(["--jumphost", &route.jump_selector]);
    }
    command.args(&argv).arg(&target);
    Ok(command)
}

/// The stock binary always sees the private tmux-compatible environment,
/// including when it is the nested transport behind an ettun engine.
pub(crate) fn transport_command(runtime: &Path, et: PathBuf) -> Option<Command> {
    let bin = runtime.join(files::BIN_DIR);
    let shim = bin.join(files::SHIM);
    let tmp = runtime.join(files::TMP_DIR);
    let ready = real_dir(&bin)
        && fs::symlink_metadata(&shim).is_ok_and(|m| m.is_file())
        && crate::trust::is_executable(&shim)
        && real_dir(&tmp);
    if !ready {
        return None;
    }

    let path = shim_path(&bin, std::env::var_os("PATH"))?;
    let mut command = Command::new(et);
    crate::driver::private_umask(&mut command)
        .env("TERM", TERM)
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp)
        .env("PATH", path);
    Some(command)
}

/// ET's `PATH`: the shim directory `bin`, then the `ambient` `PATH`, or
/// `/usr/bin:/bin` when it is unset or empty. Bash's
/// `${PATH:-/usr/bin:/bin}` gave the same for an empty `PATH`; for an
/// unset one Bash first substituted its compiled-in default, which on
/// some builds includes `.`, so the fixed directories are the safer
/// choice.
///
/// `None` when `bin` cannot be one `PATH` entry (see [`path_entry`]).
fn shim_path(bin: &Path, ambient: Option<OsString>) -> Option<OsString> {
    if !path_entry(bin) {
        return None;
    }
    let mut path = bin.as_os_str().to_owned();
    path.push(":");
    match ambient.filter(|p| !p.is_empty()) {
        Some(ambient) => path.push(ambient),
        None => path.push("/usr/bin:/bin"),
    }
    Some(path)
}

/// Whether `dir` reads back as exactly one `PATH` entry: absolute, and
/// free of the `:` that separates entries. A runtime below a state
/// directory with a `:` in its name would otherwise split into a prefix
/// directory and a relative one, and ET's lookup of `ssh` would skip the
/// shim and find the ambient client, with no hardening and no gate.
pub(crate) fn path_entry(dir: &Path) -> bool {
    let bytes = dir.as_os_str().as_bytes();
    bytes.starts_with(b"/") && !bytes.contains(&b':')
}

/// The recorded target (without its trailing newlines, as `$(<file)`
/// read it) and the argv lines, each non-empty and safe to pass to exec.
fn launch_files(runtime: &Path) -> Option<(String, Vec<OsString>)> {
    let target = read_text(&runtime.join(files::TARGET))?;
    let target = target.trim_end_matches('\n').to_owned();
    let argv = read_argv(&runtime.join(files::ARGV))?;
    (!target.is_empty()).then_some((target, argv))
}

/// The generation file at `path` as text, read without following a link.
fn read_text(path: &Path) -> Option<String> {
    let bytes = crate::runtime::read_regular(path).ok()?;
    if bytes.contains(&0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Whether `path` is a directory and not a link to one.
fn real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Recheck the plain configuration of the destination and, for a
/// ProxyJump route, of the jump alias.
pub(crate) fn check_ambient(
    runtime: &Path,
    target: &str,
    route: Option<&Route>,
) -> Result<(), GateError> {
    ssh_gate::check(&runtime.join(files::AMBIENT_GATE), &[target.into()])?;
    if let Some(route) = route {
        ssh_gate::check(
            &runtime.join(files::JUMP_AMBIENT_GATE),
            &[route.jump_selector.clone().into()],
        )?;
    }
    Ok(())
}

/// Why the shim refused a bootstrap call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShimError {
    /// The runtime directory or its bootstrap files are unusable.
    Generation,
    /// The call is not one of the shapes ET v7 makes.
    Shape {
        /// Whether the generation has a ProxyJump route.
        routed: bool,
    },
    /// An SSH gate refused.
    Ssh(GateError),
}

impl ShimError {
    /// The status the shim exits with, as Bash's script did: an SSH
    /// gate's own status passes through.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Generation => SOFTWARE,
            Self::Shape { .. } => CONFIG,
            Self::Ssh(err) => err.exit_code(),
        }
    }
}

impl fmt::Display for ShimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Generation => f.write_str("ET SSH bootstrap files are unusable"),
            Self::Shape { routed: true } => f.write_str("unsupported stock ET ProxyJump SSH shape"),
            Self::Shape { routed: false } => {
                f.write_str("unsupported stock ET SSH bootstrap shape")
            }
            Self::Ssh(GateError::Usage) => f.write_str("SSH gate usage error"),
            Self::Ssh(GateError::Drift(drift)) => {
                write!(f, "ET SSH bootstrap refused: {}", drift.as_str())
            }
        }
    }
}

impl std::error::Error for ShimError {}

/// The gated `ssh` for ET's bootstrap call `ssh ARGS` in the generation
/// runtime `runtime`: the hardened options prepended to `args`, through
/// the SSH gate prepared for the call's shape.
///
/// `args` is output from the identity- and digest-bound ET binary, kept
/// as argv rather than parsed as remote shell text: the shim pins the
/// transport, not ET's private bootstrap protocol. Tagged ET v7 makes one
/// two-argument call (destination and remote command) for a direct
/// route; through a jump it makes `-J ENDPOINT DESTINATION COMMAND` and a
/// relay call `ENDPOINT COMMAND`. Any other shape fails closed rather
/// than being guessed into a route.
pub fn shim(runtime: &Path, args: &[OsString]) -> Result<Command, ShimError> {
    let Bootstrap { ssh, args, .. } = bootstrap(runtime, args)?;
    let mut command = Command::new(ssh);
    crate::driver::private_umask(&mut command).args(args);
    Ok(command)
}

/// One bootstrap call that passed its gate.
pub(super) struct Bootstrap {
    /// The pinned OpenSSH client.
    pub ssh: PathBuf,
    /// The arguments the gate checked, with the destination and the remote
    /// command last.
    pub args: Vec<OsString>,
    /// The jump endpoint, if this call goes through one with `-J`.
    pub jump: Option<String>,
}

/// Check one bootstrap call; see [`shim`].
pub(super) fn bootstrap(runtime: &Path, args: &[OsString]) -> Result<Bootstrap, ShimError> {
    let runtime = fs::canonicalize(runtime).map_err(|_| ShimError::Generation)?;
    let target = read_text(&runtime.join(files::TARGET)).ok_or(ShimError::Generation)?;
    let target = target.trim_end_matches('\n');
    // The record must hold exactly the compiled-in options: an option that
    // `ssh -G` does not print would otherwise slip past the digest.
    let hardened = read_argv(&runtime.join(files::SSH_ARGV))
        .filter(|h| *h == super::bootstrap::SSH_ARGV)
        .ok_or(ShimError::Generation)?;
    let route =
        route::read(&runtime.join(files::ROUTE), target).map_err(|_| ShimError::Generation)?;

    // The plain-configuration check comes before the hardened gate, so
    // `ClearAllForwardings` there cannot hide a newly imported forward.
    // Through a jump, both route definitions are bound before the call's
    // shape selects a gate; a direct call's shape is checked first, as
    // Bash's script checked it.
    let gate = match &route {
        Some(route) => {
            check_ambient(&runtime, target, Some(route)).map_err(ShimError::Ssh)?;
            let nonempty = |a: &OsString| !a.is_empty();
            match args {
                [j, endpoint, destination, command]
                    if j == "-J"
                        && *endpoint == *route.jump_endpoint
                        && *destination == *route.destination
                        && nonempty(command) =>
                {
                    files::BOOTSTRAP_GATE
                }
                [endpoint, command] if *endpoint == *route.jump_endpoint && nonempty(command) => {
                    files::JUMP_BOOTSTRAP_GATE
                }
                _ => return Err(ShimError::Shape { routed: true }),
            }
        }
        // As through a jump, the destination may not be an option and the
        // remote command may not be empty; Bash checked only the count.
        None if matches!(args, [destination, command]
            if !destination.is_empty()
                && !destination.as_bytes().starts_with(b"-")
                && !command.is_empty()) =>
        {
            check_ambient(&runtime, target, None).map_err(ShimError::Ssh)?;
            files::BOOTSTRAP_GATE
        }
        None => return Err(ShimError::Shape { routed: false }),
    };
    let mut gated = hardened;
    gated.extend_from_slice(args);
    let ssh = ssh_gate::check(&runtime.join(gate), &gated).map_err(ShimError::Ssh)?;
    Ok(Bootstrap {
        ssh,
        args: gated,
        jump: route
            .filter(|_| gate == files::BOOTSTRAP_GATE)
            .map(|route| route.jump_endpoint),
    })
}

#[cfg(test)]
pub(super) mod tests;
