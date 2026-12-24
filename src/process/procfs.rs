//! The process table from `/proc`, on Linux and Android.
//!
//! One read of `/proc/PID/stat` gives every field fwdports needs, including
//! the start time, so a process is observed atomically: the kernel renders
//! the line in one pass.

use super::{Process, ScanError, StartIdentity};
use std::fs;
use std::io;

/// Every process `/proc` lists.
pub(super) fn scan() -> Result<Vec<Process>, ScanError> {
    let mut processes = Vec::new();
    for entry in fs::read_dir("/proc").map_err(ScanError::Io)? {
        let entry = entry.map_err(ScanError::Io)?;
        let Some(pid) = entry.file_name().to_str().and_then(parse_pid) else {
            continue; // not a process directory
        };
        if let Some(process) = inspect(pid)? {
            processes.push(process);
        }
    }
    Ok(processes)
}

/// The process `pid`, or `None` if it does not exist or exited while
/// being read.
pub(super) fn inspect(pid: u32) -> Result<Option<Process>, ScanError> {
    match fs::read(format!("/proc/{pid}/stat")) {
        Ok(line) if released(&line) => Ok(None),
        Ok(line) => parse_stat(pid, &line).map(Some),
        // ESRCH: the process exited between open and read. EACCES: a
        // process hidden from this user (hidepid, Android's per-app
        // isolation), which `ps` would not have listed either.
        Err(err) if is_gone(&err) => Ok(None),
        Err(err) => Err(ScanError::Io(err)),
    }
}

/// Whether the line shows a process the kernel is releasing. Such a process
/// has exited and been reaped; its group and session already read as -1, so
/// it would otherwise fail the parse and with it the whole scan, whenever any
/// process on the system happened to be mid-exit.
///
/// Its state is usually `X` (`x` on Linux 2.6.33 to 3.13), but the kernel
/// reads the state before the group and session. A process reaped between
/// the two shows its earlier state, mostly `Z`, so both reading as -1 decides
/// as well. A zombie with its group and session has not been reaped and is
/// still parsed: it stays a member of both.
///
/// For an instant a living process can look released too, when a thread other
/// than its main one calls `exec`. One such look decides nothing: absence takes
/// two scans, and a missing leader refuses a signal.
fn released(line: &[u8]) -> bool {
    let Some(split) = line.windows(2).rposition(|pair| pair == b") ") else {
        return false;
    };
    let mut fields = line[split + 2..].split(|byte| *byte == b' ');
    let state = fields.next();
    // After the parent come the group and the session.
    let gone: Option<&[u8]> = Some(b"-1");
    matches!(state, Some(b"X" | b"x")) || (fields.nth(1) == gone && fields.next() == gone)
}

fn is_gone(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || matches!(err.raw_os_error(), Some(libc::ESRCH | libc::EACCES))
}

/// A canonical decimal PID: digits only, no leading zero.
fn parse_pid(text: &str) -> Option<u32> {
    if text.starts_with('0') || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Parse `/proc/PID/stat`.
///
/// The command name sits in parentheses and may itself contain spaces and
/// parentheses, so the fields start after the *last* `) `, as Bash's
/// `${stat_line##*) }` found them. proc(5) numbers the fields from 1: state
/// is field 3, so field N is at index N - 3 of the remainder.
pub(super) fn parse_stat(pid: u32, line: &[u8]) -> Result<Process, ScanError> {
    // The command name is any bytes the process chose (it can rewrite
    // /proc/self/comm, and the kernel cuts names mid-character at 15
    // bytes), so only the fields around it are decoded. One odd name must
    // not make every scan fail.
    let split = line
        .windows(2)
        .rposition(|pair| pair == b") ")
        .ok_or(ScanError::Malformed)?;
    let (head, rest) = (&line[..split], &line[split + 2..]);
    if !head.starts_with(format!("{pid} (").as_bytes()) {
        return Err(ScanError::Malformed);
    }
    let rest = std::str::from_utf8(rest).map_err(|_| ScanError::Malformed)?;
    let fields: Vec<&str> = rest.trim_end_matches('\n').split(' ').collect();
    let field = |number: usize| fields.get(number - 3).copied().ok_or(ScanError::Malformed);
    let number = |number: usize| -> Result<u64, ScanError> {
        let text = field(number)?;
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ScanError::Malformed);
        }
        text.parse().map_err(|_| ScanError::Malformed)
    };
    let id = |n: usize| number(n).and_then(|v| u32::try_from(v).map_err(|_| ScanError::Malformed));
    let mut state = field(3)?.chars();
    let (Some(state), None) = (state.next(), state.next()) else {
        return Err(ScanError::Malformed);
    };
    // tty_nr (field 7) is the 32-bit encoded device printed as a signed
    // int, so a pty minor of 2^19 or more prints negative.
    let tty_nr = field(7)?.parse::<i32>().map_err(|_| ScanError::Malformed)? as u32;
    Ok(Process {
        pid,
        ppid: id(4)?,
        pgid: id(5)?,
        sid: Some(id(6)?),
        tty: (tty_nr != 0).then(|| device(tty_nr)),
        state,
        start: Some(StartIdentity(format!("linux:{}", number(22)?))),
    })
}

/// The `dev_t` that `stat(2)` reports for the device the kernel encodes as
/// `tty_nr`: major in bits 8-19, minor in bits 0-7 and 20-31.
fn device(tty_nr: u32) -> u64 {
    let major = (tty_nr >> 8) & 0xfff;
    let minor = (tty_nr & 0xff) | ((tty_nr >> 12) & 0xfff00);
    // dev_t is 32 bits on 32-bit Android.
    #[allow(clippy::useless_conversion)]
    u64::from(libc::makedev(major, minor))
}

#[cfg(test)]
mod tests;
