//! Generation-local entry points and supervision for built-in transports.
//!
//! A generation pins the running program, then publishes its runners and gates
//! from that image. Desktop launchers are hardlinks. Android's app policy
//! requires regular copies, which are checked against the same pinned bytes.

use super::et::files;
use super::launch::read_argv;
use super::ssh::prepare::{ARGV_FILE, AUTOSSH_FILE, TARGET_FILE};
use super::{AUTOSSH, ET, ETTUN, SSH};
use super::{et, record, restart, ssh};
use crate::fileio::{self, TempFile};
use crate::tmux::replace;
use crate::trust::FileIdentity;
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Metadata};
use std::io::{self, Read as _};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const SOFTWARE: i32 = 70;
/// `EX_TEMPFAIL`: an unattended launch was refused, and can be tried again.
const TEMPORARY: i32 = 75;
const PRIVATE_PROGRAM_MODE: u32 = fileio::PRIVATE_FILE_MODE | 0o100;

mod supervise;

use supervise::Retry;

pub use super::ettun::files::{ET_GATE as ETTUN_ET_GATE, GATE as ETTUN_GATE};
pub use crate::runtime::generation::{NATIVE_IMAGE as PINNED_PROGRAM, is_native};
pub use crate::tmux::evidence::LEGS_DIR;
/// The driver tag published after the generation's executables are ready.
pub const KIND_FILE: &str = "driver-kind";
/// The direct runner executable in a leg runtime.
pub const RUNNER: &str = "builtin-runner";
/// The OpenSSH launch gate in a leg runtime.
pub const SSH_GATE: &str = "ssh-gate";
/// The stock Eternal Terminal launch gate in a leg runtime.
pub const ET_GATE: &str = "et-gate";

/// The internal entry points supplied by the ettun driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EttunEntry {
    /// Replace the runner with the checked ettun program.
    Launch,
    /// Run the stock Eternal Terminal program selected by ettun.
    LaunchEt,
}

/// A built-in transport's generation entry points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// OpenSSH under a fwdports retry loop.
    Ssh,
    /// Autossh supervising gated OpenSSH itself.
    Autossh,
    /// Stock Eternal Terminal with the SSH shim first on PATH.
    Et,
    /// Ettun supervising its own terminal and reconnects.
    Ettun {
        /// Whether it needs the stock ET gate and ET SSH shim.
        stock_et: bool,
    },
}

impl Kind {
    /// The transport's canonical configuration and runtime tag.
    pub fn name(self) -> &'static str {
        match self {
            Self::Ssh => SSH,
            Self::Autossh => AUTOSSH,
            Self::Et => ET,
            Self::Ettun { .. } => ETTUN,
        }
    }

    fn gates(self) -> Vec<PathBuf> {
        let shim = || Path::new(files::BIN_DIR).join(files::SHIM);
        match self {
            Self::Ssh | Self::Autossh => vec![SSH_GATE.into()],
            Self::Et => vec![ET_GATE.into(), shim()],
            Self::Ettun { stock_et: true } => vec![ETTUN_GATE.into(), ETTUN_ET_GATE.into(), shim()],
            Self::Ettun { stock_et: false } => vec![ETTUN_GATE.into()],
        }
    }
}

/// Copy the running program into an unpublished generation. Callers must own
/// the generation and hold the lifecycle lock through subsequent publication.
/// The installed file itself is never linked into the runtime.
pub fn pin(generation: &Path) -> io::Result<PathBuf> {
    publish_image(generation, running_image()?)
}

fn running_image() -> io::Result<File> {
    let (image, linker) = running_path()?;
    // On Linux the procfs link opens the *running* inode, including after an
    // install swaps the directory entry while this command is preparing it.
    // Termux's explicit linker invocation instead needs the program pathname.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let input = if linker {
        File::open(&image)
    } else {
        File::open("/proc/self/exe")
    };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let input = {
        let _ = linker;
        File::open(&image)
    };
    input
}

/// Copy the opened executable rather than following an installed path again.
fn publish_image(generation: &Path, image: File) -> io::Result<PathBuf> {
    private_dir(generation)?;
    let dest = generation.join(PINNED_PROGRAM);
    absent(&dest)?;
    let before = image.metadata()?;
    if !before.is_file() || before.mode() & 0o111 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not an executable program image",
        ));
    }
    stage_image(image, &before, &dest)?;
    Ok(dest)
}

/// Bind a publication to the bytes of an open image. Copy first, then seal
/// and publish without replacing another owner's file.
fn stage_image(mut image: File, before: &Metadata, dest: &Path) -> io::Result<()> {
    let directory = dest.parent().expect("runtime image resides in a directory");
    let mut temp = TempFile::create(&directory.join(".fwdports.program."))?;
    if io::copy(&mut image, temp.file())? != before.len()
        || FileIdentity::from(&image.metadata()?) != FileIdentity::from(before)
    {
        return Err(io::Error::other(
            "running program changed while being copied",
        ));
    }
    temp.seal(PRIVATE_PROGRAM_MODE)?.persist_new(dest)
}

/// The running path, and whether it is being loaded by Termux's system linker.
fn running_path() -> io::Result<(PathBuf, bool)> {
    let image = env::current_exe()?;
    // Android can invoke `linker64 PROGRAM ARGS`; then /proc/self/exe names
    // the linker, not PROGRAM. argv[0] still records the requested program.
    if cfg!(target_os = "android")
        && image
            .file_name()
            .is_some_and(|n| n.as_encoded_bytes().starts_with(b"linker"))
    {
        let arg0 = env::args_os()
            .next()
            .ok_or_else(|| io::Error::other("no program argument"))?;
        return fs::canonicalize(arg0).map(|path| (path, true));
    }
    Ok((image, false))
}

/// Add a prepared leg's local executable entry points to its runtime, and
/// publish the driver tag last so a failed publication never becomes ready.
/// Use [`launch_argv`] to pass the returned runner path to tmux.
pub fn publish(program: &Path, runtime: &Path, kind: Kind) -> io::Result<PathBuf> {
    let generation = leg_generation(runtime)?;
    if program != generation.join(PINNED_PROGRAM) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "program belongs to a different generation",
        ));
    }
    valid_program(program)?;
    let marker = runtime.join(KIND_FILE);
    absent(&marker)?;

    let mut published = Vec::new();
    let result = (|| {
        for entry in kind.gates().into_iter().chain([RUNNER.into()]) {
            let path = runtime.join(entry);
            private_dir(path.parent().expect("entry contains a parent"))?;
            publish_alias(program, &path)?;
            published.push(path);
        }
        fileio::publish_private(&marker, format!("{}\n", kind.name()).as_bytes())
            .map_err(io::Error::other)?;
        Ok(runtime.join(RUNNER))
    })();
    if result.is_err() {
        for path in published {
            let _ = fs::remove_file(path);
        }
    }
    result
}

/// Keep the entry's real basename for dispatch. A symlink could make an
/// external process's exec of the SSH shim resolve to the pinned basename
/// instead of the wrapper name which it entered.
fn publish_alias(program: &Path, alias: &Path) -> io::Result<()> {
    #[cfg(target_os = "android")]
    {
        copy_alias(program, alias)
    }
    #[cfg(not(target_os = "android"))]
    {
        fs::hard_link(program, alias)
    }
}

#[cfg(any(test, target_os = "android"))]
fn copy_alias(program: &Path, alias: &Path) -> io::Result<()> {
    let (image, before) = open_private_image(program)?;
    stage_image(image, &before, alias)
}

/// Command to pass to tmux for a published runner. A single-element command
/// is interpreted by tmux as shell code. The second element makes the pane
/// use direct argv even when the runtime path contains shell metacharacters.
pub fn launch_argv(runner: &Path) -> [OsString; 2] {
    [runner.as_os_str().to_owned(), "--runner".into()]
}

fn leg_generation(runtime: &Path) -> io::Result<&Path> {
    private_dir(runtime)?;
    let legs = runtime
        .parent()
        .filter(|p| p.file_name().is_some_and(|name| name == LEGS_DIR))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "not a generation leg"))?;
    private_dir(legs)?;
    let generation = legs.parent().expect("absolute leg parent has a parent");
    private_dir(generation)?;
    Ok(generation)
}

fn absent(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "runtime entry already exists",
        )),
    }
}

fn private_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !path.is_absolute() || !meta.is_dir() || !private_mode(&meta, fileio::PRIVATE_DIR_MODE) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime directory is not private",
        ));
    }
    Ok(())
}

fn valid_program(path: &Path) -> io::Result<FileIdentity> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || !private_mode(&meta, PRIVATE_PROGRAM_MODE) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "runtime program is not private",
        ));
    }
    Ok(FileIdentity::from(&meta))
}

/// Whether the running program is the pinned one, byte for byte: a newer or older
/// one could prepare a runtime that the pinned one does not understand.
pub fn is_running_program(program: &Path) -> io::Result<bool> {
    if is_current_image(program) {
        return Ok(true);
    }
    let (mut pinned, meta) = open_private_image(program)?;
    let mut running = running_image()?;
    if running.metadata()?.len() != meta.len() {
        return Ok(false);
    }
    let mut contents = [Vec::new(), Vec::new()];
    pinned.read_to_end(&mut contents[0])?;
    running.read_to_end(&mut contents[1])?;
    Ok(contents[0] == contents[1])
}

/// Whether the program executing now is the trusted pinned image. On
/// procfs platforms compare the running inode so a replaced path is not
/// mistaken for current code. Termux's explicit linker invocation uses
/// the program pathname resolved by the same entrypoint selection code.
pub(crate) fn is_current_image(program: &Path) -> bool {
    let Ok(expected) = valid_program(program) else {
        return false;
    };
    let Ok((image, linker)) = running_path() else {
        return false;
    };
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if !linker {
        return fs::metadata("/proc/self/exe")
            .is_ok_and(|meta| expected.same_inode(&FileIdentity::from(&meta)));
    }
    let _ = linker;
    valid_program(&image).is_ok_and(|actual| expected.same_inode(&actual))
}

fn private_mode(meta: &Metadata, mode: u32) -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == mode
}

/// Handle a private entry point when this process is running a generation
/// alias. Pass the program's arguments *after* argv0. Normal CLI invocations
/// return `None`; a generation entry returns its exit status unless it execs.
/// Call this only at process entry, not inside a long-running host process:
/// the private modes may change its signal dispositions or umask.
pub fn dispatch(
    args: &[OsString],
    ettun: impl Fn(EttunEntry, &Path, &[OsString]) -> Result<Command, i32>,
) -> Option<i32> {
    let (image, _) = running_path().ok()?;
    let entry = match Entry::classify(&image) {
        Ok(entry) => entry?,
        Err(status) => return Some(status),
    };
    Some(dispatch_at(
        entry,
        &image,
        args,
        restart::unattended(),
        ettun,
    ))
}

/// A basename the generation publishes as a private alias of its executable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Runner,
    Ssh,
    Et,
    EtShim,
    Ettun,
    EttunEt,
}

impl Entry {
    fn classify(image: &Path) -> Result<Option<Self>, i32> {
        // Linux reports a deleted executable via procfs with a suffix.
        // Recognize a removed private entry but never use its stripped path:
        // a fresh file may already have been published under that name.
        if let Some(name) = image
            .file_name()
            .and_then(|name| name.as_bytes().strip_suffix(b" (deleted)"))
        {
            if Self::of(&image.with_file_name(OsStr::from_bytes(name))).is_some() {
                return Err(SOFTWARE);
            }
        }
        Ok(Self::of(image))
    }

    fn of(image: &Path) -> Option<Self> {
        match image.file_name()?.to_str()? {
            RUNNER => Some(Self::Runner),
            SSH_GATE => Some(Self::Ssh),
            ET_GATE => Some(Self::Et),
            files::SHIM if image.parent()?.file_name()? == files::BIN_DIR => Some(Self::EtShim),
            ETTUN_GATE => Some(Self::Ettun),
            ETTUN_ET_GATE => Some(Self::EttunEt),
            _ => None,
        }
    }

    fn runtime(self, image: &Path) -> io::Result<&Path> {
        let missing =
            || io::Error::new(io::ErrorKind::InvalidInput, "runtime program has no parent");
        let parent = image.parent().ok_or_else(missing)?;
        let runtime = if self == Self::EtShim {
            private_dir(parent)?;
            parent.parent().ok_or_else(missing)?
        } else {
            parent
        };
        let generation = leg_generation(runtime)?;
        same_program(&generation.join(PINNED_PROGRAM), image)?;
        Ok(runtime)
    }
}

#[cfg(not(target_os = "android"))]
fn same_program(pinned: &Path, alias: &Path) -> io::Result<()> {
    if !valid_program(pinned)?.same_inode(&valid_program(alias)?) {
        return Err(mismatched_image());
    }
    Ok(())
}

#[cfg(target_os = "android")]
fn same_program(pinned: &Path, alias: &Path) -> io::Result<()> {
    check_copied_alias(pinned, alias)
}

fn mismatched_image() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "runtime entry does not match its generation",
    )
}

/// Read a private regular image without following symbolic links. The
/// metadata belongs to the descriptor whose bytes will be compared.
fn open_private_image(path: &Path) -> io::Result<(File, Metadata)> {
    let image = fileio::open_regular(path)?;
    let metadata = image.metadata()?;
    if !private_mode(&metadata, PRIVATE_PROGRAM_MODE) {
        return Err(mismatched_image());
    }
    Ok((image, metadata))
}

/// A copied alias must have the pinned image's exact bytes, stay unchanged
/// throughout the comparison, and satisfy the existing owner and mode rules.
#[cfg(any(test, target_os = "android"))]
fn check_copied_alias(pinned: &Path, alias: &Path) -> io::Result<()> {
    use std::io::Read;

    let (mut pinned, expected) = open_private_image(pinned)?;
    let (mut alias, actual) = open_private_image(alias)?;
    let mut left = expected.len();
    if left != actual.len() {
        return Err(mismatched_image());
    }
    let (mut a, mut b) = ([0u8; 32 * 1024], [0u8; 32 * 1024]);
    while left != 0 {
        let amount = left.min(a.len() as u64) as usize;
        pinned.read_exact(&mut a[..amount])?;
        alias.read_exact(&mut b[..amount])?;
        if a[..amount] != b[..amount] {
            return Err(mismatched_image());
        }
        left -= amount as u64;
    }
    if FileIdentity::from(&pinned.metadata()?) != FileIdentity::from(&expected)
        || FileIdentity::from(&alias.metadata()?) != FileIdentity::from(&actual)
    {
        return Err(mismatched_image());
    }
    Ok(())
}

/// Resolve the launch from the on-disk generation, not argv or inherited
/// environment variables. Only the two upstream protocols (the ET shim and
/// ettun's ET gate) intentionally accept dynamic arguments.
fn dispatch_at(
    entry: Entry,
    image: &Path,
    args: &[OsString],
    unattended: bool,
    ettun: impl Fn(EttunEntry, &Path, &[OsString]) -> Result<Command, i32>,
) -> i32 {
    let Ok(runtime) = entry.runtime(image) else {
        return SOFTWARE;
    };
    let Some(kind) = recorded_kind(runtime) else {
        eprintln!("fwdports: invalid built-in driver snapshot");
        return SOFTWARE;
    };
    // Only these launches are restarted by something that stops at the limit.
    let restarted = unattended && matches!(entry, Entry::Et | Entry::EtShim | Entry::EttunEt);
    if restarted && entry != Entry::EtShim && restart::gave_up(runtime) {
        let reason = recorded_drift(runtime).unwrap_or_else(|| "login refused".to_owned());
        eprintln!(
            "fwdports: this leg cannot reconnect without you ({reason}); \
             run `fwdports start` to restart it"
        );
        return supervise::DRIFT;
    }
    let command = match (entry, kind) {
        (Entry::Runner, _) if !replace::admitted(runtime) => {
            eprintln!("fwdports: this leg's replacement was interrupted; run `fwdports start`");
            return SOFTWARE;
        }
        (Entry::Runner, _) => return run_builtin(runtime, kind),
        (Entry::Ssh, Kind::Ssh | Kind::Autossh) => {
            set_private_umask();
            let Ok(launch) = ssh_arguments(&runtime.join(ARGV_FILE), &runtime.join(TARGET_FILE))
            else {
                return SOFTWARE;
            };
            ssh::gate::command(runtime, &launch).map_err(ssh::gate::GateError::exit_code)
        }
        (Entry::Et, Kind::Et) => {
            set_private_umask();
            et::gate::launch(runtime).map_err(et::gate::LaunchError::exit_code)
        }
        (Entry::EtShim, Kind::Et | Kind::Ettun { .. }) => {
            set_private_umask();
            let report = |err: et::gate::ShimError| {
                if matches!(err, et::gate::ShimError::Shape { .. }) {
                    eprintln!("fwdports: {err}");
                }
                err.exit_code()
            };
            if kind != Kind::Et && !unattended {
                et::gate::shim(runtime, args).map_err(report)
            } else {
                // The runner needs to know when the login succeeded. ettun does
                // not: it sees its own tunnel work.
                let status = et::login::run(runtime, args, unattended).unwrap_or_else(report);
                // ettun clears its own record, once its tunnel works.
                if kind == Kind::Et && restart::is_connected(runtime) {
                    restart::clear(runtime);
                }
                Err(status)
            }
        }
        (Entry::Ettun, Kind::Ettun { .. }) => {
            set_private_umask();
            ettun(EttunEntry::Launch, runtime, &[])
        }
        (Entry::EttunEt, Kind::Ettun { .. }) => {
            set_private_umask();
            ettun(EttunEntry::LaunchEt, runtime, args)
        }
        _ => Err(SOFTWARE),
    };
    match command {
        Ok(command) => exec(command),
        // Do not end the leg for a refusal that can pass; see `restart`.
        Err(supervise::DRIFT) if restarted => {
            restart::refuse(runtime);
            TEMPORARY
        }
        Err(status) => status,
    }
}

/// The class of the drift that the last refused ET launch left behind. A
/// launch that passes a gate removes that gate's record.
fn recorded_drift(runtime: &Path) -> Option<String> {
    let gates = [
        files::AMBIENT_GATE,
        files::BOOTSTRAP_GATE,
        files::JUMP_AMBIENT_GATE,
        files::JUMP_BOOTSTRAP_GATE,
    ];
    [files::DRIFT.into(), super::ettun::files::ET_DRIFT.into()]
        .into_iter()
        .chain(gates.map(|gate| Path::new(gate).join(ssh::gate::DRIFT_FILE)))
        .find_map(|name: PathBuf| {
            let bytes = crate::runtime::read_regular(&runtime.join(name)).ok()?;
            let class = String::from_utf8(bytes).ok()?.trim_end().to_owned();
            (!class.is_empty()).then_some(class)
        })
}

fn recorded_kind(runtime: &Path) -> Option<Kind> {
    let path = runtime.join(KIND_FILE);
    if !private_mode(
        &fs::symlink_metadata(&path).ok()?,
        fileio::PRIVATE_FILE_MODE,
    ) {
        return None;
    }
    let value = crate::runtime::read_regular(&path).ok()?;
    match std::str::from_utf8(&value).ok()?.trim_end_matches('\n') {
        SSH => Some(Kind::Ssh),
        AUTOSSH => Some(Kind::Autossh),
        ET => Some(Kind::Et),
        // The tag distinguishes drivers. A stock-only entry additionally
        // needs an inode-bound alias, not a persisted option switch.
        ETTUN => Some(Kind::Ettun { stock_et: false }),
        _ => None,
    }
}

fn set_private_umask() {
    // SAFETY: dispatch is a generation entry point, not a library request
    // in a long-running process. It execs or exits after setting the umask.
    unsafe { libc::umask(0o077) };
}

fn run_builtin(runtime: &Path, kind: Kind) -> i32 {
    let gate = |name| bound_command(runtime, name);
    match kind {
        Kind::Ssh | Kind::Autossh => {
            // Keep the Bash runner's startup validation separate from each
            // SSH gate recheck, so missing argv never becomes a retry loop.
            if ssh_arguments(&runtime.join(ARGV_FILE), &runtime.join(TARGET_FILE)).is_err()
                || gate(SSH_GATE).is_err()
            {
                return SOFTWARE;
            }
            if kind == Kind::Autossh {
                supervise::run(Retry::Never, |_| autossh_command(runtime))
            } else {
                supervise::run(Retry::Always, |_| {
                    let mut command = gate(SSH_GATE)?;
                    command.stdin(Stdio::null());
                    Ok(command)
                })
            }
        }
        Kind::Et => supervise::run(
            Retry::Ended {
                runtime,
                after: supervise::STABLE,
            },
            |unattended| {
                let mut command = gate(ET_GATE)?;
                restart::mark(&mut command, unattended);
                Ok(command)
            },
        ),
        Kind::Ettun { .. } => {
            // Do not install the supervisory signal handlers or redirect the
            // terminal. Ettun is the actual pane process, not its child.
            gate(ETTUN_GATE).map_or(SOFTWARE, exec)
        }
    }
}

/// Verify the alias against its private generation immediately before spawn.
fn bound_command(runtime: &Path, name: &str) -> io::Result<Command> {
    let generation = leg_generation(runtime)?;
    let gate = runtime.join(name);
    same_program(&generation.join(PINNED_PROGRAM), &gate)?;
    Ok(Command::new(gate))
}

fn exec(mut command: Command) -> i32 {
    let err = command.exec();
    eprintln!(
        "fwdports: cannot execute {}: {err}",
        command.get_program().to_string_lossy()
    );
    if err.kind() == io::ErrorKind::NotFound {
        127
    } else {
        126
    }
}

/// Read the prepared argument boundary. Nothing sent by autossh (such as
/// a different target or a remote command) can change these arguments.
fn ssh_arguments(argv: &Path, target: &Path) -> io::Result<Vec<OsString>> {
    let invalid = |name| io::Error::new(io::ErrorKind::InvalidData, name);
    let mut args = read_argv(argv).ok_or_else(|| invalid("invalid SSH argument snapshot"))?;
    let target =
        String::from_utf8(crate::runtime::read_regular(target)?).map_err(io::Error::other)?;
    let target = target.trim_end_matches('\n');
    if target.is_empty()
        || target.starts_with('-')
        || target.contains(['\0', '\n', '\r', '\t', ' '])
    {
        return Err(invalid("invalid SSH target snapshot"));
    }
    args.push(target.into());
    Ok(args)
}

/// Run autossh only when selected. Its configuration variables could change
/// the program's lifetime or write outside the runtime, so set or clear
/// those explicitly without changing unrelated environment variables.
fn autossh_command(runtime: &Path) -> io::Result<Command> {
    let bytes = crate::runtime::read_regular(&runtime.join(AUTOSSH_FILE))?;
    let mut paths = record::fields(&bytes).filter(|(key, _)| *key == record::PATH.as_bytes());
    let Some((_, path)) = paths.next() else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "autossh path not recorded",
        ));
    };
    let path = Path::new(OsStr::from_bytes(path));
    if paths.next().is_some()
        || !path.is_absolute()
        || !path.is_file()
        || !crate::trust::is_executable(path)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "recorded autossh is unavailable",
        ));
    }
    let mut command = Command::new(path);
    for name in [
        "AUTOSSH_MAXSTART",
        "AUTOSSH_MAXLIFETIME",
        "AUTOSSH_PIDFILE",
        "AUTOSSH_POLL",
        "AUTOSSH_FIRST_POLL",
        "AUTOSSH_LOGFILE",
        "AUTOSSH_LOGLEVEL",
        "AUTOSSH_MESSAGE",
        "AUTOSSH_DEBUG",
    ] {
        command.env_remove(name);
    }
    command
        .stdin(Stdio::null())
        .env("AUTOSSH_GATETIME", "0")
        .env("AUTOSSH_PORT", "0")
        .env("AUTOSSH_PATH", runtime.join(SSH_GATE))
        .args(["-M", "0"])
        .args(ssh_arguments(
            &runtime.join(ARGV_FILE),
            &runtime.join(TARGET_FILE),
        )?);
    Ok(command)
}

#[cfg(test)]
mod tests;
