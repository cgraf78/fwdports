//! Local-forward listeners: the preflight that refuses a launch whose
//! local port is already taken, and the eviction a forced rebuild uses to
//! reclaim one held by a residual or foreign owner.
//!
//! `ss` and `lsof` are the inspectors. Bash ran whatever `PATH` named;
//! here they pass the same trust checks as the transports, since their
//! output decides which processes eviction signals. `ss` answers from the kernel socket table in milliseconds while `lsof`
//! walks every readable descriptor and takes seconds on a busy host, so
//! `ss` goes first and a failing `ss` means "unavailable", never "free".
//! Neither can see every owner (Android hides other apps, unprivileged
//! `ss -p` hides foreign PIDs), so a loopback connection settles an empty
//! answer, and eviction falls back to reading `/proc` itself.

use super::ports::local_forward_port;
use crate::trust::TrustContext;
use std::collections::HashSet;
use std::convert::Infallible;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::time::Duration;

/// How long the preflight's loopback probe waits for a connection.
const PREFLIGHT_PROBE: Duration = Duration::from_secs(1);
/// How long eviction's loopback probe waits, as Bash's `nc -w 2` did.
const EVICTION_PROBE: Duration = Duration::from_secs(2);
/// The status reported for an inspector that exists but cannot be run,
/// as the shell reported it.
const NOT_EXECUTABLE: i32 = 126;
/// `ss`'s name, which it runs under.
const SS: &str = "ss";
/// `lsof`'s name, which it runs under.
const LSOF: &str = "lsof";
/// The macOS inspector with known support for comma-separated port lists.
const MACOS_LSOF: &str = "/usr/sbin/lsof";

/// The listener inspectors.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tools {
    /// `ss`, if found.
    pub ss: Option<PathBuf>,
    /// `lsof`, if found.
    pub lsof: Option<PathBuf>,
}

impl Tools {
    /// The inspectors this process's `PATH` names that pass the trust
    /// checks every dependency executable passes. One that is missing,
    /// unusable, or untrusted counts as absent, so the preflight still
    /// fails closed without it.
    pub fn from_env(ctx: &TrustContext) -> Self {
        let find = |name: &str| {
            super::locate(OsStr::new(name), ctx)
                .ok()
                .map(|(path, _)| path)
        };
        Self {
            ss: find(SS),
            lsof: find(LSOF),
        }
    }

    /// Only the stock macOS lsof's batch query is known to work. Keep an
    /// available ss and a PATH replacement on the per-port path.
    fn batch_lsof(&self) -> Option<&Path> {
        self.lsof.as_deref().filter(|path| {
            cfg!(target_os = "macos") && self.ss.is_none() && *path == Path::new(MACOS_LSOF)
        })
    }
}

/// What showed a listener on a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inspector {
    /// `ss`.
    Ss,
    /// `lsof`.
    Lsof,
    /// A loopback connection was accepted.
    Connect,
}

impl Inspector {
    /// The name diagnostics show.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ss => "ss",
            Self::Lsof => "lsof",
            Self::Connect => "connect",
        }
    }
}

/// Why a local forward's port failed its preflight.
///
/// [`PortError::Occupied`] displays as Bash's two diagnostic lines, the
/// second followed by the inspector's report; a caller adding a prefix
/// adds it to the first line only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortError {
    /// The forward names no port this driver can read.
    Unparsable,
    /// The argv ends with `-L` and no forward.
    TruncatedArgv,
    /// Something already listens on the port.
    Occupied {
        /// The port.
        port: u16,
        /// What showed the listener.
        inspector: Inspector,
        /// The inspector's report.
        details: String,
    },
    /// `lsof` failed, with `ss` unavailable.
    LsofFailed(u16),
    /// `ss` failed and there is no `lsof`.
    SsFailed(u16),
    /// Neither inspector exists.
    NoInspector,
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparsable => f.write_str("cannot parse local-forward port"),
            Self::TruncatedArgv => f.write_str("SSH argv ends inside a local-forward option"),
            Self::Occupied {
                port,
                inspector: Inspector::Connect,
                ..
            } => write!(
                f,
                "local forward port {port} already has a listener\n\
                 listener details (connect): loopback connection succeeded"
            ),
            Self::Occupied {
                port,
                inspector,
                details,
            } => write!(
                f,
                "local forward port {port} already has a listener\n\
                 listener details ({}):\n{details}",
                inspector.as_str()
            ),
            Self::LsofFailed(port) => write!(f, "lsof failed while checking local port {port}"),
            Self::SsFailed(port) => write!(f, "ss failed while checking local port {port}"),
            Self::NoInspector => f.write_str("lsof or ss is required to check local ports"),
        }
    }
}

impl std::error::Error for PortError {}

/// Ports one read-only stock macOS `lsof` call showed no TCP listener
/// on, taken once for every leg just before start prepares them.
///
/// It is preflight-only evidence and deliberately separate from
/// [`Tools`], which also drives eviction: a batch observation never
/// authorizes a signal. It only lets a leg skip its own inspector call
/// for a listed port; the leg still makes its loopback check when it is
/// prepared, so a listener that appears after the batch is refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearPorts(HashSet<u16>);

impl ClearPorts {
    fn covers(&self, port: u16) -> bool {
        self.0.contains(&port)
    }

    /// Evidence for `ports` without running an inspector.
    #[cfg(test)]
    pub(crate) fn assume(ports: impl IntoIterator<Item = u16>) -> Self {
        Self(ports.into_iter().collect())
    }
}

/// Ask the stock macOS `lsof` once whether any of `specs`' local ports
/// has a listener. Only a silent no-match for two or more distinct,
/// parsable ports is an answer; anything else is `None`, never an error,
/// so each leg keeps its per-port checks and diagnostics in order.
pub fn clear_batch<'a>(specs: impl Iterator<Item = &'a str>, tools: &Tools) -> Option<ClearPorts> {
    clear_batch_with_lsof(specs, tools.batch_lsof()?)
}

/// [`clear_batch`] with the platform and inspector gate already applied.
fn clear_batch_with_lsof<'a>(
    specs: impl Iterator<Item = &'a str>,
    lsof: &Path,
) -> Option<ClearPorts> {
    let ports = batch_ports(specs.map(local_forward_port))?;
    lsof_batch_empty(lsof, &ports).then(|| ClearPorts(ports.into_iter().collect()))
}

/// What a built-in leg's local-port preflight may consult: the trusted
/// inspectors and, when start's batch answered, the ports it saw clear.
/// Only the preflight accepts this; eviction takes [`Tools`] alone.
#[derive(Clone, Copy, Debug)]
pub struct Preflight<'a> {
    /// The inspectors for every port the batch does not cover.
    pub tools: &'a Tools,
    /// Start's all-clear answer, if it had one.
    pub clear: Option<&'a ClearPorts>,
}

impl Preflight<'_> {
    /// [`preflight_argv`], except that ports the batch covers get only
    /// their loopback check.
    pub fn argv(self, argv: &[String]) -> Result<(), PortError> {
        match self.clear {
            // Still argv order, so the first failure is the one the
            // per-port path would report.
            Some(clear) => {
                argv_ports(argv).try_for_each(|port| preflight_cleared(port?, self.tools, clear))
            }
            None => preflight_argv(argv, self.tools),
        }
    }

    /// [`preflight_spec`], except that a port the batch covers gets only
    /// its loopback check.
    pub fn spec(self, spec: &str) -> Result<(), PortError> {
        match self.clear {
            Some(clear) => preflight_cleared(spec_port(spec)?, self.tools, clear),
            None => preflight_spec(spec, self.tools),
        }
    }
}

/// Refuse a launch whose `-L` forwards name a port something already
/// listens on. Remote forwards bind on the far side and are not checked.
///
/// The transport stays the final bind authority: this only turns the
/// common conflict into a clear diagnostic before anything starts.
pub fn preflight_argv(argv: &[String], tools: &Tools) -> Result<(), PortError> {
    preflight_argv_with_batch(argv, tools, tools.batch_lsof())
}

/// Check a single SSH or autossh leg, keeping its first failure in argv order.
fn preflight_argv_with_batch(
    argv: &[String],
    tools: &Tools,
    batch_lsof: Option<&Path>,
) -> Result<(), PortError> {
    let mut ports = argv_ports(argv);
    if let Some(lsof) = batch_lsof {
        if let Some(batch) = batch_ports(ports.clone().map(Result::ok)) {
            if lsof_batch_empty(lsof, &batch) {
                return batch.into_iter().try_for_each(preflight_loopback);
            }
        }
    }
    ports.try_for_each(|port| preflight_port(port?, tools))
}

/// The local ports or syntax errors in SSH's argv, in appearance order.
fn argv_ports(argv: &[String]) -> impl Iterator<Item = Result<u16, PortError>> + Clone + '_ {
    let mut args = argv.iter();
    std::iter::from_fn(move || {
        args.find(|arg| *arg == "-L")?;
        Some(
            args.next()
                .ok_or(PortError::TruncatedArgv)
                .and_then(|spec| spec_port(spec)),
        )
    })
}

/// Leave single, invalid, or repeated ports to the in-order per-port caller.
fn batch_ports(ports: impl Iterator<Item = Option<u16>>) -> Option<Vec<u16>> {
    let ports = ports.collect::<Option<Vec<_>>>()?;
    let mut seen = HashSet::new();
    (ports.len() >= 2 && ports.iter().all(|port| seen.insert(*port))).then_some(ports)
}

/// Batch output is only useful as an unambiguous no-match. Anything
/// else requires the original per-port diagnostic and owner checks.
fn lsof_batch_empty(lsof: &Path, ports: &[u16]) -> bool {
    let list = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    inspector(lsof, LSOF)
        .args([
            "-nP",
            "-a",
            &format!("-iTCP:{list}"),
            "-sTCP:LISTEN",
            "-Fpn",
        ])
        .output()
        .is_ok_and(|output| {
            output.status.code() == Some(1) && output.stdout.is_empty() && output.stderr.is_empty()
        })
}

/// Refuse the local-forward specification `spec` if something listens
/// on the port it binds.
pub fn preflight_spec(spec: &str, tools: &Tools) -> Result<(), PortError> {
    preflight_port(spec_port(spec)?, tools)
}

/// A port the batch saw clear needs only the loopback check that also
/// settles every empty inspector answer; any other port is inspected.
fn preflight_cleared(port: u16, tools: &Tools, clear: &ClearPorts) -> Result<(), PortError> {
    if clear.covers(port) {
        preflight_loopback(port)
    } else {
        preflight_port(port, tools)
    }
}

/// Parse a local port with the diagnostic shared by all built-in drivers.
fn spec_port(spec: &str) -> Result<u16, PortError> {
    local_forward_port(spec).ok_or(PortError::Unparsable)
}

/// Inspectors can miss listeners (e.g., another app's sockets on Android),
/// so always follow an empty answer with a loopback connection attempt.
fn preflight_loopback(port: u16) -> Result<(), PortError> {
    if accepts(port, PREFLIGHT_PROBE) {
        Err(PortError::Occupied {
            port,
            inspector: Inspector::Connect,
            details: String::new(),
        })
    } else {
        Ok(())
    }
}

/// Refuse `port` if something listens on it.
fn preflight_port(port: u16, tools: &Tools) -> Result<(), PortError> {
    let occupied = |inspector, details: String| PortError::Occupied {
        port,
        inspector,
        details,
    };
    let listeners = tools
        .ss
        .as_deref()
        .and_then(|ss| ss_listeners(ss, port, false).ok().map(|found| (ss, found)));
    if let Some((ss, listeners)) = listeners {
        if listeners.is_empty() {
            // When netlink is denied (Android), ss reads a /proc/net view
            // that may be restricted and still exits zero, so an empty
            // answer is not proof the port is free.
            return preflight_loopback(port);
        }
        // Owner columns cost a /proc scan, so they are collected only for
        // the diagnostic, keeping the plain line if they are unavailable.
        let details = ss_listeners(ss, port, true)
            .ok()
            .filter(|owners| !owners.is_empty())
            .unwrap_or(listeners);
        return Err(occupied(Inspector::Ss, details));
    }
    if let Some(lsof) = &tools.lsof {
        let args = lsof_args(port, false);
        let (status, report) =
            run_merged(lsof, LSOF, &args).unwrap_or((NOT_EXECUTABLE, String::new()));
        if status == 0 && !report.is_empty() {
            return Err(occupied(Inspector::Lsof, report));
        }
        // 1 is lsof's "no match".
        if status != 0 && status != 1 {
            return Err(PortError::LsofFailed(port));
        }
        return preflight_loopback(port);
    }
    if tools.ss.is_some() {
        return Err(PortError::SsFailed(port));
    }
    Err(PortError::NoInspector)
}

/// Why the inspectors could not list a port's listeners.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InspectError {
    /// `ss` failed, with no `lsof` to fall back on.
    Ss {
        /// The port.
        port: u16,
        /// Its exit status.
        status: i32,
    },
    /// `lsof` failed.
    Lsof {
        /// The port.
        port: u16,
        /// Its exit status.
        status: i32,
    },
    /// Neither inspector exists.
    NoInspector(u16),
}

impl fmt::Display for InspectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ss { port, status } => {
                write!(f, "ss failed while inspecting port {port} (exit {status})")
            }
            Self::Lsof { port, status } => {
                write!(
                    f,
                    "lsof failed while inspecting port {port} (exit {status})"
                )
            }
            Self::NoInspector(port) => {
                write!(f, "cannot inspect port {port} without lsof or ss")
            }
        }
    }
}

impl std::error::Error for InspectError {}

/// The PIDs `ss` or `lsof` show listening on `port`, each once. Empty
/// means no visible listener, not a free port.
fn listener_pids(port: u16, tools: &Tools) -> Result<Vec<i32>, InspectError> {
    let mut ss_status = None;
    if let Some(ss) = &tools.ss {
        // The owner query scans /proc, so a free port is answered by the
        // cheap listener query alone.
        let owners = ss_listeners(ss, port, false).and_then(|listeners| {
            if listeners.is_empty() {
                Ok(listeners)
            } else {
                ss_listeners(ss, port, true)
            }
        });
        match owners {
            Ok(owners) => return Ok(ss_owner_pids(&owners)),
            Err(status) => ss_status = Some(status),
        }
    }
    if let Some(lsof) = &tools.lsof {
        let output = inspector(lsof, LSOF).args(lsof_args(port, true)).output();
        let status = output.as_ref().map_or(NOT_EXECUTABLE, |o| code(o.status));
        return match output {
            Ok(output) if status == 0 || status == 1 => Ok(unique(
                String::from_utf8_lossy(&output.stdout)
                    .lines()
                    .filter_map(pid),
            )),
            _ => Err(InspectError::Lsof { port, status }),
        };
    }
    match ss_status {
        Some(status) => Err(InspectError::Ss { port, status }),
        None => Err(InspectError::NoInspector(port)),
    }
}

/// The PIDs holding a socket that listens on `port`, from `/proc`: the
/// listening inodes in `/proc/net/tcp` and `tcp6`, then the processes
/// whose descriptors link to them. Empty when nothing is visible.
///
/// This is slower than the inspectors, so eviction uses it only once a
/// connection proves a listener the inspectors could not attribute.
fn proc_listener_pids(port: u16) -> Vec<i32> {
    let mut inodes = HashSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        if let Ok(text) = fs::read_to_string(table) {
            inodes.extend(listening_inodes(&text, port));
        }
    }
    if inodes.is_empty() {
        return Vec::new();
    }
    let Ok(processes) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut pids = Vec::new();
    for entry in processes.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(pid) else {
            continue;
        };
        let Ok(fds) = fs::read_dir(entry.path().join("fd")) else {
            continue;
        };
        let holds = fds.flatten().any(|fd| {
            fs::read_link(fd.path()).is_ok_and(|link| {
                link.to_str()
                    .and_then(|l| l.strip_prefix("socket:[")?.strip_suffix(']'))
                    .is_some_and(|inode| inodes.contains(inode))
            })
        });
        if holds {
            pids.push(pid);
        }
    }
    pids
}

/// The inodes of sockets listening on `port` in one `/proc/net/tcp`
/// table: local address ending `:PORT` in uppercase hex, state `0A`.
fn listening_inodes(table: &str, port: u16) -> Vec<String> {
    let suffix = format!(":{port:04X}");
    table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (local, state, inode) = (fields.get(1)?, fields.get(3)?, fields.get(9)?);
            // The header's tenth field is `uid`, so the inode check also
            // skips it.
            let listening = local.ends_with(&suffix)
                && state.eq_ignore_ascii_case("0A")
                && !inode.is_empty()
                && inode.bytes().all(|b| b.is_ascii_digit());
            listening.then(|| (*inode).to_owned())
        })
        .collect()
}

/// How eviction waits for listeners to go.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reaping {
    /// SIGTERM rounds before the SIGKILL sweep.
    pub attempts: u32,
    /// The wait after each round.
    pub delay: Duration,
}

/// Why a port could not be reclaimed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvictError {
    /// The forward names no port this driver can read.
    Unparsable,
    /// Listeners survived SIGKILL and the port still accepts.
    Survived {
        /// The port.
        port: u16,
        /// The PIDs last seen listening.
        pids: Vec<i32>,
    },
    /// The port accepts, but no method shows who listens.
    NoVisiblePid {
        /// The port.
        port: u16,
        /// Why the inspectors could not answer, if they failed.
        cause: Option<InspectError>,
    },
}

impl fmt::Display for EvictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unparsable => f.write_str("cannot parse local-forward port"),
            Self::Survived { port, pids } => {
                let pids: Vec<String> = pids.iter().map(i32::to_string).collect();
                write!(
                    f,
                    "cannot reclaim port {port} (PIDs still listening):\n{}",
                    pids.join("\n")
                )
            }
            Self::NoVisiblePid { port, cause } => {
                write!(
                    f,
                    "cannot reclaim port {port} (listener has no visible PID)"
                )?;
                match cause {
                    Some(cause) => write!(f, ": {cause}"),
                    None => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for EvictError {}

/// Read-only fast path for a forced rebuild whose desired ports are all
/// clear. On any ambiguity callers must evict in order with fresh,
/// per-port ownership evidence.
pub fn clear_evict_batch<'a>(specs: impl Iterator<Item = &'a str>, tools: &Tools) -> bool {
    tools
        .batch_lsof()
        .is_some_and(|lsof| clear_evict_batch_with_lsof(specs, lsof))
}

/// Keep both observations of an empty port from `reap`, then the
/// loopback check from `reclaim`. Batch output can never authorize a signal.
fn clear_evict_batch_with_lsof<'a>(specs: impl Iterator<Item = &'a str>, lsof: &Path) -> bool {
    let Some(ports) = batch_ports(specs.map(local_forward_port)) else {
        return false;
    };
    lsof_batch_empty(lsof, &ports)
        && lsof_batch_empty(lsof, &ports)
        && ports.iter().all(|&port| !accepts(port, EVICTION_PROBE))
}

/// Evict every listener on a local forward's port, so a forced rebuild
/// can bind it. Succeeds once nothing accepts on the port.
pub fn evict(spec: &str, reaping: Reaping, tools: &Tools) -> Result<(), EvictError> {
    let port = local_forward_port(spec).ok_or(EvictError::Unparsable)?;
    let proc_readable = fs::File::open("/proc/net/tcp").is_ok();
    reclaim(
        port,
        reaping,
        || listener_pids(port, tools),
        proc_readable.then_some(|| proc_listener_pids(port)),
        || accepts(port, EVICTION_PROBE),
    )
}

/// Eviction's phases. The inspectors go first; a failure there falls
/// through to the connection check, since with nothing accepting there is
/// nothing to evict. A listener that still accepts is then looked up in
/// `/proc` when it is readable, and one that no method can attribute
/// fails the rebuild rather than letting it run into a bind conflict.
fn reclaim(
    port: u16,
    reaping: Reaping,
    inspect: impl FnMut() -> Result<Vec<i32>, InspectError>,
    proc: Option<impl FnMut() -> Vec<i32>>,
    mut accepts: impl FnMut() -> bool,
) -> Result<(), EvictError> {
    let (mut survivors, cause) = match reap(inspect, reaping) {
        Ok(()) => (None, None),
        Err(Reap::Survived(pids)) => (Some(pids), None),
        Err(Reap::Inspect(err)) => (None, Some(err)),
    };
    if !accepts() {
        return Ok(());
    }
    if let Some(mut proc) = proc {
        if let Err(Reap::Survived(pids)) = reap(|| Ok::<_, Infallible>(proc()), reaping) {
            survivors = Some(pids);
        }
        if !accepts() {
            return Ok(());
        }
    }
    Err(match survivors {
        Some(pids) => EvictError::Survived { port, pids },
        None => EvictError::NoVisiblePid { port, cause },
    })
}

/// Why reaping stopped short.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Reap<E> {
    /// Discovery failed.
    Inspect(E),
    /// These PIDs still listen after SIGKILL.
    Survived(Vec<i32>),
}

/// Signal what `discover` reports: SIGTERM rounds with a grace delay
/// until nothing is reported, then one SIGKILL sweep for whatever
/// ignored them. Succeeds when discovery finally reports nothing.
fn reap<E>(
    mut discover: impl FnMut() -> Result<Vec<i32>, E>,
    reaping: Reaping,
) -> Result<(), Reap<E>> {
    for _ in 0..reaping.attempts {
        let pids = discover().map_err(Reap::Inspect)?;
        if pids.is_empty() {
            break;
        }
        signal(&pids, libc::SIGTERM);
        std::thread::sleep(reaping.delay);
    }
    let pids = discover().map_err(Reap::Inspect)?;
    if pids.is_empty() {
        return Ok(());
    }
    signal(&pids, libc::SIGKILL);
    std::thread::sleep(reaping.delay);
    let pids = discover().map_err(Reap::Inspect)?;
    if pids.is_empty() {
        Ok(())
    } else {
        Err(Reap::Survived(pids))
    }
}

/// Send `sig` to each PID, ignoring failures: a listener may exit first.
fn signal(pids: &[i32], sig: libc::c_int) {
    for pid in signalable(pids) {
        // SAFETY: kill takes plain integers and touches no memory.
        unsafe { libc::kill(pid, sig) };
    }
}

/// The PIDs that name one process. Zero and negative PIDs would address
/// process groups (zero, fwdports's own), so they are never signalled.
fn signalable(pids: &[i32]) -> impl Iterator<Item = i32> + '_ {
    pids.iter().copied().filter(|&pid| pid > 0)
}

/// Whether a TCP connection to `127.0.0.1:port` is accepted in `timeout`.
fn accepts(port: u16, timeout: Duration) -> bool {
    TcpStream::connect_timeout(&SocketAddr::from(([127, 0, 0, 1], port)), timeout).is_ok()
}

/// `ss`'s listeners on `port`, with owner columns when `owners`, or its
/// exit status when it fails. The port is passed in decimal, so a spec's legal
/// leading zero never reaches `ss` as octal.
fn ss_listeners(ss: &Path, port: u16, owners: bool) -> Result<String, i32> {
    let mut args = vec!["-H", "-ltn"];
    if owners {
        args.push("-p");
    }
    let filter = format!("sport = :{port}");
    args.push(&filter);
    let output = inspector(ss, SS)
        .args(args)
        .output()
        .map_err(|_| NOT_EXECUTABLE)?;
    if !output.status.success() {
        return Err(code(output.status));
    }
    Ok(trim_newlines(
        String::from_utf8_lossy(&output.stdout).into_owned(),
    ))
}

/// A probe running the inspector at `path` under its own `name`: the
/// trusted path is canonical, and for a multi-call binary (busybox,
/// toybox) the canonical file is the binary itself, which picks the tool
/// to run by the name it was started as.
fn inspector(path: &Path, name: &str) -> Command {
    let mut command = super::probe(path);
    command.arg0(name);
    command
}

/// `lsof`'s arguments for `port`'s TCP listeners, PIDs only when `terse`.
fn lsof_args(port: u16, terse: bool) -> Vec<String> {
    let mut args = vec!["-nP".to_owned()];
    if terse {
        args.push("-t".to_owned());
    }
    args.extend([format!("-iTCP:{port}"), "-sTCP:LISTEN".to_owned()]);
    args
}

/// The PIDs in `ss -p` owner entries, `("comm",pid=N,fd=M)`, each once
/// and in order. `ss` does not escape the command name, so a listener can
/// name itself `x",pid=1,fd=3` to smuggle a PID into the line; a match
/// must end in the entry's closing parenthesis, which `ss` reads from
/// `/proc/PID/stat` up to the first `)` and so no name can supply.
fn ss_owner_pids(text: &str) -> Vec<i32> {
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut at = 0;
    while let Some(offset) = find(&bytes[at..], b",pid=") {
        let start = at + offset + b",pid=".len();
        match owner_entry(&bytes[start..]) {
            Some((pid, used)) => {
                found.extend(pid);
                at = start + used;
            }
            None => at = start,
        }
    }
    unique(found)
}

/// `N,fd=M)` at the start of `bytes`: the PID if it fits, and the length.
fn owner_entry(bytes: &[u8]) -> Option<(Option<i32>, usize)> {
    let digits = |from: usize| {
        bytes[from..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count()
    };
    let pid_len = digits(0);
    let rest = &bytes[pid_len..];
    if pid_len == 0 || !rest.starts_with(b",fd=") {
        return None;
    }
    let fd_len = digits(pid_len + b",fd=".len());
    let end = pid_len + b",fd=".len() + fd_len;
    if fd_len == 0 || bytes.get(end) != Some(&b')') {
        return None;
    }
    let pid = std::str::from_utf8(&bytes[..pid_len])
        .ok()
        .and_then(|p| p.parse().ok());
    Some((pid, end + 1))
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// A whole-line decimal PID that fits `pid_t`.
fn pid(text: &str) -> Option<i32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `pids` without repeats, first occurrence kept.
fn unique(pids: impl IntoIterator<Item = i32>) -> Vec<i32> {
    let mut seen = HashSet::new();
    pids.into_iter().filter(|pid| seen.insert(*pid)).collect()
}

/// The status a shell would report: the exit code, or 128 plus the signal.
fn code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

/// Output with its trailing newlines removed, as `$(...)` removed them.
fn trim_newlines(mut text: String) -> String {
    let kept = text.trim_end_matches('\n').len();
    text.truncate(kept);
    text
}

/// Run `path ARGS` in the C locale with no input, and return its status
/// and its stdout and stderr interleaved as written, as Bash's `2>&1`
/// captured them: a warning `lsof` prints is part of its report.
fn run_merged(path: &Path, name: &str, args: &[String]) -> io::Result<(i32, String)> {
    let (reader, writer) = pipe()?;
    let mut child = inspector(path, name)
        .args(args)
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn()?;
    // The Command held the parent's write ends; they closed with it, so
    // the read sees end-of-file once the child and its heirs exit.
    let mut bytes = Vec::new();
    let read = fs::File::from(reader).read_to_end(&mut bytes);
    let status = child.wait()?;
    read?;
    Ok((
        code(status),
        trim_newlines(String::from_utf8_lossy(&bytes).into_owned()),
    ))
}

/// A pipe whose ends close on exec, so only the descriptors a child is
/// given survive into it. Linux creates it that way atomically; macOS has
/// no `pipe2`, so a child another thread starts in the instant before the
/// flags are set can hold the write end, and a read waits for it to exit.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0; 2];
    #[cfg(any(target_os = "linux", target_os = "android"))]
    // SAFETY: pipe2 fills two descriptors on success.
    let created = unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    // SAFETY: pipe fills two descriptors on success.
    let created = unsafe { libc::pipe(fds.as_mut_ptr()) };
    if created != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and nothing else owns them.
    let ends = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    for fd in fds {
        // SAFETY: fd is one of the descriptors owned by `ends` above.
        if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(ends)
}

#[cfg(test)]
mod tests;
