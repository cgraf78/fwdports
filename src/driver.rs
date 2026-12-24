//! Transport drivers: built-in dependency resolution and preparation, and
//! the external executable protocol. Nothing here runs a shell command
//! string: every option stays a separate argv element all the way to exec.

pub mod autossh;
pub mod et;
pub mod ettun;
pub mod external;
pub mod launch;
pub mod listeners;
pub mod ports;
pub mod restart;
pub mod runner;
pub mod ssh;

use crate::config::{Identifier, Record};
use crate::executable::{self, ExecutableError};
use crate::trust::TrustContext;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The OpenSSH driver.
pub const SSH: &str = "ssh";
/// The autossh driver, which supervises OpenSSH.
pub const AUTOSSH: &str = "autossh";
/// The Eternal Terminal driver.
pub const ET: &str = "et";
/// The ettun driver.
pub const ETTUN: &str = "ettun";

/// The version of the executable driver protocol reported by the command.
pub const EXTERNAL_API_VERSION: &str = "1";

/// Every built-in driver. One list keeps the reserved-name and lifecycle
/// decisions together: a built-in left out of discovery, cleanup,
/// liveness, or launch would be taken for an external executable and
/// cross the wrong trust boundary.
pub const BUILTIN: [&str; 4] = [SSH, AUTOSSH, ET, ETTUN];

/// Whether `driver` names a built-in driver.
pub fn is_builtin(driver: &str) -> bool {
    BUILTIN.contains(&driver)
}

/// The option keys more than one built-in driver reads.
pub mod keys {
    /// The destination.
    pub const HOST: &str = "host";
    /// A local forward.
    pub const LOCAL_FORWARD: &str = "local-forward";
    /// A remote forward.
    pub const REMOTE_FORWARD: &str = "remote-forward";
    /// The program that carries an ettun leg instead of stock ET.
    pub const TRANSPORT: &str = "transport";
}

/// Which forward a refusal concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKind {
    /// `local-forward`.
    Local,
    /// `remote-forward`.
    Remote,
}

impl ForwardKind {
    /// The option key the forward is set with.
    pub fn key(self) -> &'static str {
        match self {
            Self::Local => keys::LOCAL_FORWARD,
            Self::Remote => keys::REMOTE_FORWARD,
        }
    }
}

/// `leg`'s driver: its last `leg` record, as Bash's loop left it.
pub(crate) fn driver<'a>(records: &'a [Record], leg: &Identifier) -> Option<&'a str> {
    records.iter().rev().find_map(|record| match record {
        Record::Leg { leg: l, driver } if l == leg => Some(driver.as_str()),
        _ => None,
    })
}

/// The dependency executables a leg asks for, as the environment selects
/// them. One owner for the selection keeps every driver's preparation and
/// dependency check reading the same variables.
#[derive(Debug)]
pub struct Commands {
    /// The requested `ssh`, or `None` for the platform's own.
    pub ssh: Option<OsString>,
    /// The requested `autossh`.
    pub autossh: OsString,
    /// The requested Eternal Terminal client.
    pub et: et::Selection,
    /// Shares successful stock SSH probes across preflight and preparation.
    stock_ssh: ssh::StockVersion,
    /// Shares stock ET probes across both ET-backed drivers in this invocation.
    et_probe: et::ProbeMemo,
}

impl Commands {
    /// Select dependencies for one invocation with no version memo yet.
    pub fn new(ssh: Option<OsString>, autossh: OsString, et: et::Selection) -> Self {
        Self {
            ssh,
            autossh,
            et,
            stock_ssh: ssh::StockVersion::default(),
            et_probe: et::ProbeMemo::default(),
        }
    }

    /// The commands this process's environment selects.
    pub fn from_env() -> Self {
        Self::new(
            std::env::var_os(ssh::COMMAND_ENV),
            autossh::command_from_env(),
            et::Selection::from_env(et::COMMAND_ENV),
        )
    }

    /// The trusted OpenSSH [`Self::ssh`] selects.
    pub fn openssh(&self, ctx: &TrustContext) -> Result<ssh::Openssh, ssh::Unresolved> {
        self.stock_ssh.select(self.ssh.as_deref(), ctx)
    }

    /// Resolve the ET client selected for either the ET or ettun driver.
    pub(crate) fn eternal_terminal(
        &self,
        selection: &et::Selection,
        ctx: &TrustContext,
    ) -> Result<et::Et, et::ResolveError> {
        self.et_probe.select(selection, ctx)
    }
}

/// Why a dependency executable was not located, in the order the checks
/// run. Each driver words these in its own diagnostics.
#[derive(Debug)]
enum LocateError {
    /// The requested executable cannot be found, or its ancestors are not
    /// trusted.
    Unavailable(ExecutableError),
    /// The path cannot be written in a line-oriented record.
    Unrecordable(PathBuf),
    /// The executable cannot be inspected.
    Unidentified(PathBuf),
    /// The executable is owned by someone other than root or the user.
    UntrustedOwner(PathBuf),
    /// The executable is writable by group or other.
    Writable(PathBuf),
}

/// The canonical path of the dependency executable `requested` names, and
/// its metadata, once its ancestors, owner, and mode are trusted.
fn locate(requested: &OsStr, ctx: &TrustContext) -> Result<(PathBuf, fs::Metadata), LocateError> {
    let path = executable::resolve(requested, ctx).map_err(LocateError::Unavailable)?;
    if !record::recordable(&path) {
        return Err(LocateError::Unrecordable(path));
    }
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return Err(LocateError::Unidentified(path));
    };
    match vet(&meta, ctx) {
        Ok(()) => Ok((path, meta)),
        Err(Vetting::UntrustedOwner) => Err(LocateError::UntrustedOwner(path)),
        Err(Vetting::Writable) => Err(LocateError::Writable(path)),
    }
}

/// Why [`vet`] refused an executable's metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Vetting {
    UntrustedOwner,
    Writable,
}

/// Whether an executable is owned by root or the effective UID, then
/// whether it is safe from group and other writes, in Bash's order.
fn vet(meta: &fs::Metadata, ctx: &TrustContext) -> Result<(), Vetting> {
    if meta.uid() != 0 && meta.uid() != ctx.euid {
        return Err(Vetting::UntrustedOwner);
    }
    if meta.mode() & 0o022 != 0 {
        return Err(Vetting::Writable);
    }
    Ok(())
}

/// The tab-separated records a resolved dependency is written as, and
/// their reading: one owner for the keys and the line format that the
/// resolvers write and the SSH gate reads back.
mod record {
    use crate::digest::{self, Sha256};
    use crate::trust::{self, FileIdentity};
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    use std::path::{Path, PathBuf};

    /// The canonical executable path.
    pub const PATH: &str = "path";
    /// The executable's file identity.
    pub const IDENTITY: &str = "identity";
    /// The version the executable reported.
    pub const VERSION: &str = "version";
    /// The executable's SHA-256 digest.
    pub const DIGEST: &str = "digest";

    /// Whether a path fits one record line.
    pub fn recordable(path: &Path) -> bool {
        !path.as_os_str().as_encoded_bytes().contains(&b'\n')
    }

    /// `KEY<TAB>VALUE<LF>` appended to `out`.
    pub fn push(out: &mut Vec<u8>, key: &str, value: &[u8]) {
        out.extend_from_slice(key.as_bytes());
        out.push(b'\t');
        out.extend_from_slice(value);
        out.push(b'\n');
    }

    /// Each line's key and value as Bash's `IFS=$'\t' read -r kind value`
    /// split them: surrounding tabs trimmed, the key ending at the first
    /// tab run, and the value the rest. A line without a tab is a key with
    /// an empty value.
    pub fn fields(bytes: &[u8]) -> impl Iterator<Item = (&[u8], &[u8])> {
        bytes.split(|b| *b == b'\n').map(|line| {
            let line = trim_tabs(line);
            match line.iter().position(|b| *b == b'\t') {
                Some(at) => (&line[..at], trim_tabs(&line[at..])),
                None => (line, &line[line.len()..]),
            }
        })
    }

    /// The `path`, `identity`, and `digest` values of the executable
    /// record at `file`, read without following a link. The last of each
    /// wins, as Bash's loop left them; the path and identity must be
    /// non-empty, and the identity and digest text.
    pub fn executable(file: &Path) -> Option<(PathBuf, String, Option<String>)> {
        let bytes = crate::runtime::read_regular(file).ok()?;
        let (mut path, mut identity, mut digest) = (None, None, None);
        for (key, value) in fields(&bytes) {
            let text = || std::str::from_utf8(value).ok().map(str::to_owned);
            if key == PATH.as_bytes() {
                path = Some(PathBuf::from(OsStr::from_bytes(value)));
            } else if key == IDENTITY.as_bytes() {
                identity = text();
            } else if key == DIGEST.as_bytes() {
                digest = text();
            }
        }
        let path = path.filter(|p| !p.as_os_str().is_empty())?;
        let identity = identity.filter(|i| !i.is_empty())?;
        Some((path, identity, digest))
    }

    /// Whether the executable at `path` still has the recorded
    /// `identity`, which covers its inode, owner, mode, size, and times.
    pub fn unchanged(path: &Path, identity: &str) -> bool {
        path.is_file()
            && trust::is_executable(path)
            && FileIdentity::lstat(path).is_ok_and(|now| now.record() == identity)
    }

    /// The absolute executable and digest only if the published identity
    /// and bytes still match on this launch attempt.
    pub fn verified(file: &Path) -> Option<(PathBuf, Sha256)> {
        let (path, identity, digest) = executable(file)?;
        let expected = Sha256::from_hex(&digest?)?;
        (path.is_absolute()
            && unchanged(&path, &identity)
            && digest::sha256_file(&path).ok()? == expected
            && unchanged(&path, &identity))
        .then_some((path, expected))
    }

    fn trim_tabs(bytes: &[u8]) -> &[u8] {
        let start = bytes
            .iter()
            .position(|b| *b != b'\t')
            .unwrap_or(bytes.len());
        let end = bytes
            .iter()
            .rposition(|b| *b != b'\t')
            .map_or(start, |i| i + 1);
        &bytes[start..end.max(start)]
    }
}

/// What `PATH -V` printed, stdout then stderr, when it exits zero. Tools
/// print their version on either stream (OpenSSH on stderr), and Bash
/// read both together. Bash interleaved them as written; a caller that
/// takes the first matching line sees stdout's lines first.
fn version_text(path: &Path) -> io::Result<String> {
    let output = run_captured(path, [OsStr::new("-V")])?;
    if !output.status.success() {
        return Err(io::Error::other("version query failed"));
    }
    let mut text = output.stdout;
    text.extend_from_slice(&output.stderr);
    Ok(String::from_utf8_lossy(&text).into_owned())
}

/// A command for running `path` as a probe: in the C locale, so its
/// output parses the same everywhere, and with no input, so it never
/// blocks on, or reads from, the user's terminal.
fn probe(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.env("LC_ALL", "C").stdin(Stdio::null());
    command
}

/// Make `command` run its program under umask 077, as Bash's gate
/// scripts set it before their exec: whatever the caller's umask, the
/// files a gated transport creates (logs, temporary files, sockets) are
/// then private to the user.
fn private_umask(command: &mut Command) -> &mut Command {
    use std::os::unix::process::CommandExt;
    // SAFETY: umask(2) cannot fail and is async-signal-safe, so it may run
    // in the child between fork and exec.
    unsafe {
        command.pre_exec(|| {
            libc::umask(0o077);
            Ok(())
        })
    }
}

/// Run `path ARGS` as a [`probe`], capturing its output.
fn run_captured<I, S>(path: &Path, args: I) -> io::Result<std::process::Output>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    probe(path).args(args).output()
}

/// A concurrent fork can briefly inherit a snapshot's writable descriptor
/// even though the descriptor is close-on-exec. Retry only ETXTBSY, which
/// means no program was started. A persistent writer and every other launch
/// failure are still errors.
pub(crate) fn retry_exec_busy<T>(mut start: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let deadline = Instant::now() + Duration::from_millis(250);
    loop {
        match start() {
            Err(err) if err.raw_os_error() == Some(libc::ETXTBSY) && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(1));
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests;
