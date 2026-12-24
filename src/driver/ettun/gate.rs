//! The outer provider and nested stock ET gate authenticate every launch.
//! The runner execs the resulting command in the pane's existing session.

use super::argv::{JUMP, LOCAL, REVERSE, host_token, jump_host};
use super::dependencies::{
    self, CONNECT_V2, Capabilities, ET_ENV, SESSION_RESTART, SESSION_RESTART_ENV, SESSION_TRAFFIC,
    SESSION_TRAFFIC_ENV, SINGLE_INVOCATION, SINGLE_INVOCATION_ENV, SLOT_ENV, TRANSPORT_ENV,
    UNATTENDED_RESTART,
};
use super::prepare::{present, snapshot_matches};
use super::{files, slot, traffic};
use crate::config::Port;
use crate::driver::et::{self, route};
use crate::driver::launch::read_argv;
use crate::driver::record;
use crate::driver::restart;
use crate::driver::ssh::gate as ssh_gate;
use crate::fileio;
use crate::trust;
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const TELEMETRY_OFF: &str = "--telemetry=false";
const ET_JUMP: &str = "--jumphost";
const TERMINAL_PATH: &str = "env NO_TMUX=1 etterminal";

/// A stable drift class recorded for the controller to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Drift {
    /// The engine no longer has the identity and digest selected.
    Engine,
    /// The adapter no longer has the identity and digest selected.
    Adapter,
    /// The stock ET executable changed.
    Et,
    /// Missing, changed, or malformed outer generation state.
    Generation,
    /// Invalid nested stock ET generation state or an unreviewed argv.
    EtGeneration,
}

impl Drift {
    /// The on-disk name read back by the status command.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Engine => "ettun-binary-drift",
            Self::Adapter => "ettun-transport-binary-drift",
            Self::Et => "ettun-et-binary-drift",
            Self::Generation => "ettun-generation-drift",
            Self::EtGeneration => "ettun-et-generation-drift",
        }
    }
}

/// Why the generation could not exec its provider or transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    /// The runtime path is not an available real directory.
    Runtime,
    /// An executable or generation record drifted.
    Drift(Drift),
    /// The pinned engine used an unsupported stock ET call shape.
    EtArguments,
    /// Stock ET's bound OpenSSH configuration changed.
    Ssh(ssh_gate::GateError),
}

impl GateError {
    /// The shared software or configuration exit status for gate failures.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::Runtime => 70,
            Self::Drift(_) | Self::EtArguments => 78,
            Self::Ssh(err) => err.exit_code(),
        }
    }
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Runtime => f.write_str("ettun runtime is unavailable"),
            Self::Drift(class) => f.write_str(class.as_str()),
            Self::EtArguments => f.write_str(
                "ettun passed an unreviewed ET argv shape; update fwdports and ettun together",
            ),
            Self::Ssh(err) => et::gate::LaunchError::Ssh(*err).fmt(f),
        }
    }
}

impl std::error::Error for GateError {}

enum Transport {
    Stock(PathBuf, Option<route::Route>, String),
    Adapter(PathBuf, Capabilities),
}

/// Authenticate the engine, selected adapter (or ET), and route before
/// constructing the foreground command. The caller must exec, not spawn,
/// so ettun owns Ctrl-C and its private transport process groups.
pub fn launch(runtime: &Path) -> Result<Command, GateError> {
    let runtime = runtime_path(runtime)?;
    let reject = |class| drift(&runtime, files::DRIFT, class);
    let invalid = || reject(Drift::Generation);
    let (_, engine_digest) =
        record::verified(&runtime.join(files::SOURCE)).ok_or_else(|| reject(Drift::Engine))?;
    let engine = runtime.join(files::ENGINE);
    if !snapshot_matches(&engine, engine_digest) {
        return Err(invalid());
    }
    let contracts =
        recorded_capabilities(&runtime, files::ENGINE_CAPABILITIES).ok_or_else(invalid)?;
    let slot = text_line(&runtime.join(files::SLOT))
        .and_then(|text| text.parse::<u16>().ok().filter(|n| n.to_string() == text))
        .filter(|n| *n < slot::COUNT)
        .ok_or_else(invalid)?;
    let transport = selected_transport(&runtime).ok_or_else(invalid)?;
    let transport = if transport.is_some() {
        if present(&runtime.join(files::ET_SOURCE)) {
            return Err(invalid());
        }
        let (_, adapter_digest) = record::verified(&runtime.join(files::ADAPTER_SOURCE))
            .ok_or_else(|| reject(Drift::Adapter))?;
        let adapter_path = runtime.join(files::ADAPTER);
        if !snapshot_matches(&adapter_path, adapter_digest) {
            return Err(invalid());
        }
        let info =
            recorded_capabilities(&runtime, files::ADAPTER_CAPABILITIES).ok_or_else(invalid)?;
        Transport::Adapter(adapter_path, info)
    } else {
        if present(&runtime.join(files::ADAPTER_SOURCE)) {
            return Err(invalid());
        }
        record::verified(&runtime.join(files::ET_SOURCE)).ok_or_else(|| reject(Drift::Et))?;
        let gate = runtime.join(files::ET_GATE);
        if !real_executable(&gate) {
            return Err(invalid());
        }
        let (target, jump) = stock_route(&runtime).ok_or_else(invalid)?;
        Transport::Stock(gate, jump, target)
    };

    let args = read_argv(&runtime.join(files::ARGV)).ok_or_else(invalid)?;
    let args: Vec<String> = args
        .into_iter()
        .map(OsString::into_string)
        .collect::<Result<_, _>>()
        .map_err(|_| invalid())?;
    let (jump, target) = match &transport {
        Transport::Stock(_, jump, target) => (
            jump.as_ref().map(|r| r.jump_selector.as_str()),
            Some(target.as_str()),
        ),
        Transport::Adapter(_, _) => (None, None),
    };
    let reverse = provider_shape(&args, jump, target).ok_or_else(invalid)?;
    let tmp = runtime.join(files::TMP);
    if !trust::is_real_dir(&tmp) {
        return Err(invalid());
    }

    let mut command = Command::new(engine);
    dependencies::scrub(&mut command);
    crate::driver::private_umask(&mut command)
        .env(SLOT_ENV, slot.to_string())
        .env("TMPDIR", &tmp)
        .env("TMP", &tmp)
        .env("TEMP", &tmp);
    // The stock transport's SSH shim never prompts in a restart. An adapter
    // has to say that it does not either, or the leg ends with its session.
    let restarts = contracts.has(SESSION_RESTART)
        && match &transport {
            Transport::Stock(..) => true,
            Transport::Adapter(_, info) => info.has(UNATTENDED_RESTART),
        };
    if restarts {
        command.env(SESSION_RESTART_ENV, runtime.join(restart::RECORD));
    }
    if contracts.has(SESSION_TRAFFIC) {
        command.env(SESSION_TRAFFIC_ENV, runtime.join(traffic::RECORD));
    }
    match transport {
        Transport::Stock(gate, _, _) => {
            command.env(ET_ENV, gate);
        }
        Transport::Adapter(path, info) => {
            if reverse && !info.has(CONNECT_V2) {
                return Err(invalid());
            }
            command.env(TRANSPORT_ENV, path);
            if info.has(SINGLE_INVOCATION) {
                command.env(SINGLE_INVOCATION_ENV, "1");
            }
        }
    }
    let _ = fs::remove_file(runtime.join(files::DRIFT));
    command.args(args);
    Ok(command)
}

/// Check a nested dynamic ET call from the authenticated engine. Preserve
/// the original argv including the reviewed remote command and enforce
/// the same private environment and SSH gates as the direct ET driver.
pub fn launch_et(runtime: &Path, args: &[OsString]) -> Result<Command, GateError> {
    let runtime = runtime_path(runtime)?;
    let reject = |class| drift(&runtime, files::ET_DRIFT, class);
    let (et, _) =
        record::verified(&runtime.join(files::ET_SOURCE)).ok_or_else(|| reject(Drift::Et))?;
    let (target, route) = stock_route(&runtime).ok_or_else(|| reject(Drift::EtGeneration))?;
    let jump = route.as_ref().map(|r| r.jump_selector.as_str());
    if !allowed_et_args(args, &target, jump) {
        reject(Drift::EtGeneration);
        return Err(GateError::EtArguments);
    }
    et::gate::check_ambient(&runtime, &target, route.as_ref()).map_err(GateError::Ssh)?;
    let mut command =
        et::gate::transport_command(&runtime, et).ok_or_else(|| reject(Drift::EtGeneration))?;
    let _ = fs::remove_file(runtime.join(files::ET_DRIFT));
    command.arg(TELEMETRY_OFF).args(args);
    Ok(command)
}

/// The two known engine versions use different flags. Check only their
/// documented slots so dynamic values cannot become additional options.
pub(super) fn allowed_et_args(args: &[OsString], target: &str, jump: Option<&str>) -> bool {
    let args = match jump {
        Some(jump)
            if args.first().is_some_and(|a| a == ET_JUMP)
                && args.get(1).is_some_and(|a| a == jump) =>
        {
            &args[2..]
        }
        Some(_) => return false,
        None => args,
    };
    let (prefix, reverse): (&[&str], &str) = if args.first().is_some_and(|a| a == "--no-terminal") {
        (
            &[
                "--no-terminal",
                "--no-persist",
                "--keepalive",
                "5",
                "--terminal-path",
                TERMINAL_PATH,
                "--tunnel",
            ],
            "--reversetunnel",
        )
    } else {
        (&["-N", "--keepalive", "5", "-t"], "-r")
    };
    let Some((head, rest)) = args.split_at_checked(prefix.len()) else {
        return false;
    };
    if head != prefix {
        return false;
    }
    let value = |arg: &OsStr| {
        !arg.is_empty() && !arg.as_bytes().starts_with(b"-") && !arg.as_bytes().contains(&0)
    };
    let command = |flag: &OsStr, input: &OsStr, dest: &OsStr| {
        flag == "--command" && value(input) && dest == target
    };
    match rest {
        [local, flag, input, dest] => value(local) && command(flag, input, dest),
        [local, reverse_flag, remote, flag, input, dest] => {
            value(local) && reverse_flag == reverse && value(remote) && command(flag, input, dest)
        }
        _ => false,
    }
}

/// Decode only the provider contract written at preparation, reporting
/// whether reverse support must also be bound by the generation adapter.
fn provider_shape(args: &[String], jump: Option<&str>, target: Option<&str>) -> Option<bool> {
    let [via, rest @ ..] = args else { return None };
    if !host_token(via, b"_.@:-") || target.is_some_and(|target| target != via) {
        return None;
    }
    let rest = match jump {
        Some(jump) => match rest {
            [flag, selected, tail @ ..] if flag == JUMP && selected == jump => tail,
            _ => return None,
        },
        None => rest,
    };
    let leg = |a: &str, host: &str, b: &str| {
        Port::parse(a).is_some() && host_token(host, b"_.-") && Port::parse(b).is_some()
    };
    match rest {
        [a, h, b] if jump.is_none() && leg(a, h, b) => Some(false),
        [flag, a, h, b] if flag == LOCAL && jump.is_some() && leg(a, h, b) => Some(false),
        [flag, a, h, b] if flag == REVERSE && leg(a, h, b) => Some(true),
        [lf, a, h, b, rf, c, r, d]
            if lf == LOCAL && rf == REVERSE && leg(a, h, b) && leg(c, r, d) =>
        {
            Some(true)
        }
        _ => None,
    }
}

fn selected_transport(runtime: &Path) -> Option<Option<String>> {
    let path = runtime.join(files::TRANSPORT);
    let bytes = crate::runtime::read_regular(&path).ok()?;
    if bytes.is_empty() {
        Some(None)
    } else {
        text_line(&path).map(Some)
    }
}

/// Query output is normalized at preparation. Refuse an edited record (such
/// as an extra blank token) rather than normalizing it.
fn recorded_capabilities(runtime: &Path, name: &str) -> Option<Capabilities> {
    let raw = crate::runtime::read_regular(&runtime.join(name)).ok()?;
    let info = Capabilities::parse(&raw).ok()?;
    (raw == info.bytes()).then_some(info)
}

fn text_line(path: &Path) -> Option<String> {
    let mut lines = read_argv(path)?.into_iter();
    let text = lines.next()?.into_string().ok()?;
    lines.next().is_none().then_some(text)
}

fn stock_route(runtime: &Path) -> Option<(String, Option<route::Route>)> {
    let target = text_line(&runtime.join(et::files::TARGET))?;
    if !et::argv::safe_target(&target) {
        return None;
    }
    let route = route::read(&runtime.join(et::files::ROUTE), &target).ok()?;
    if route.as_ref().is_some_and(|r| !jump_host(&r.jump_selector)) {
        return None;
    }
    Some((target, route))
}

fn runtime_path(runtime: &Path) -> Result<PathBuf, GateError> {
    if !runtime.is_absolute() || !trust::is_real_dir(runtime) {
        return Err(GateError::Runtime);
    }
    fs::canonicalize(runtime).map_err(|_| GateError::Runtime)
}

fn real_executable(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) && trust::is_executable(path)
}

fn drift(runtime: &Path, marker: &str, class: Drift) -> GateError {
    // Even if status cannot read the marker, drift may not permit exec.
    let _ = fileio::publish_private(
        &runtime.join(marker),
        format!("{}\n", class.as_str()).as_bytes(),
    );
    GateError::Drift(class)
}
