use std::process::ExitCode;

fn main() -> ExitCode {
    // The controller and its tmux server need owner access to private state
    // even when the caller masks owner bits. Set the mask at the standalone
    // entry point so a library caller's process-wide mask is left alone.
    // SAFETY: umask accepts any permission-bit mask and takes no pointers.
    unsafe { libc::umask(0o077) };
    ExitCode::from(fwdports::command::run(std::env::args_os().skip(1)))
}
