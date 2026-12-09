//! The real process table, on whichever system runs the tests.

use super::scope::{self, Observation};
use super::*;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

fn id(value: u32) -> Id {
    Id::new(value).unwrap()
}

/// A `sleep` child in a new session (and so a new group), like a tmux
/// pane leader.
fn session_leader() -> Child {
    let mut command = Command::new("sleep");
    command.arg("30");
    // SAFETY: setsid is async-signal-safe and touches no parent state.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().expect("spawn sleep")
}

/// Poll `condition` for up to five seconds, panicking with `what` on
/// timeout.
fn eventually(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

fn own_pid() -> u32 {
    std::process::id()
}

#[test]
fn inspects_this_process() {
    let process = System.inspect(own_pid()).unwrap().unwrap();
    // SAFETY: these calls have no preconditions.
    let (ppid, pgid, sid) = unsafe { (libc::getppid(), libc::getpgrp(), libc::getsid(0)) };
    assert_eq!(process.pid, own_pid());
    assert_eq!(process.ppid, ppid as u32);
    assert_eq!(process.pgid, pgid as u32);
    assert_eq!(process.sid, Some(sid as u32));
    assert!(!process.is_inert());
}

#[test]
fn start_identity_is_stable_for_one_process() {
    let first = start_identity(own_pid()).unwrap();
    assert_eq!(start_identity(own_pid()).unwrap(), first);
    let prefix = if cfg!(target_os = "macos") {
        "darwin:"
    } else {
        "linux:"
    };
    assert!(first.as_str().starts_with(prefix), "{first}");
}

#[test]
fn missing_process_has_no_start_identity() {
    let mut child = session_leader();
    let pid = child.id();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(start_identity(pid), None);
}

#[cfg(target_os = "macos")]
#[test]
fn exit_watch_reports_an_owned_child_exit_after_reaping() {
    let mut child = session_leader();
    let mut watch = System.watch_exit(id(child.id()));
    let before = watch.as_mut().map(|wait| wait(Duration::ZERO));
    let killed = child.kill();
    let reaped = child.wait();
    killed.unwrap();
    reaped.unwrap();
    assert!(!before.expect("watch a live child").unwrap());
    assert!(watch.unwrap()(Duration::from_secs(1)).unwrap());
}

#[test]
fn scan_includes_this_process_and_its_parent() {
    let processes = System.scan().unwrap();
    // SAFETY: getppid has no preconditions.
    let ppid = unsafe { libc::getppid() } as u32;
    assert!(processes.iter().any(|p| p.pid == own_pid()));
    assert!(processes.iter().any(|p| p.pid == ppid));
}

#[test]
fn new_session_leader_heads_its_group_and_session() {
    let mut child = session_leader();
    let pid = child.id();
    eventually("the child has its own session", || {
        System
            .inspect(pid)
            .unwrap()
            .is_some_and(|p| p.sid == Some(pid))
    });
    let process = System.inspect(pid).unwrap().unwrap();
    assert_eq!(process.pgid, pid);
    assert!(
        matches!(scope::session(&System, id(pid)), Observation::Members(m) if m.iter().any(|p| p.pid == pid))
    );
    assert!(matches!(scope::group(&System, id(pid)), Observation::Members(m) if m.len() == 1));
    child.kill().unwrap();
    child.wait().unwrap();
}

#[test]
fn reaped_session_is_absent() {
    let mut child = session_leader();
    let pid = child.id();
    eventually("the child has its own session", || {
        System
            .inspect(pid)
            .unwrap()
            .is_some_and(|p| p.sid == Some(pid))
    });
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(scope::live_session(&System, id(pid)), Observation::Absent);
    assert_eq!(scope::live_group(&System, id(pid)), Observation::Absent);
}

#[test]
fn unreaped_child_is_an_inert_zombie() {
    let mut child = session_leader();
    let pid = child.id();
    child.kill().unwrap();
    // Linux keeps a zombie's record readable; libproc may report it as
    // gone instead. Either way it must stop counting as live.
    eventually("the child is no longer live", || {
        System.inspect(pid).unwrap().is_none_or(|p| p.is_inert())
    });
    if let Some(zombie) = System.inspect(pid).unwrap() {
        assert_eq!(zombie.state, 'Z');
    }
    assert_eq!(scope::live_group(&System, id(pid)), Observation::Absent);
    child.wait().unwrap();
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn zombie_keeps_its_group_membership() {
    let mut child = session_leader();
    let pid = child.id();
    child.kill().unwrap();
    eventually("the child is a zombie", || {
        System.inspect(pid).unwrap().is_some_and(|p| p.is_inert())
    });
    assert!(matches!(
        scope::group(&System, id(pid)),
        Observation::Members(_)
    ));
    child.wait().unwrap();
}

#[test]
#[cfg(any(target_os = "linux", target_os = "android"))]
fn zombie_session_leader_is_absent() {
    // Its zombie record proves the anchor is the inert original leader.
    let mut child = session_leader();
    let pid = child.id();
    child.kill().unwrap();
    eventually("the child is a zombie", || {
        System.inspect(pid).unwrap().is_some_and(|p| p.is_inert())
    });
    assert_eq!(scope::live_session(&System, id(pid)), Observation::Absent);
    child.wait().unwrap();
}

#[test]
fn this_process_is_signalable() {
    assert!(System.signalable(own_pid()));
}

#[test]
fn pid_zero_is_never_signalable() {
    // kill(0, 0) would address the caller's whole group.
    assert!(!System.signalable(0));
}

#[test]
fn pid_beyond_pid_t_is_never_signalable() {
    // u32::MAX would wrap to -1, which kill(2) reads as "every process".
    assert!(!System.signalable(u32::MAX));
}

#[test]
fn reaped_child_is_not_signalable() {
    let mut child = session_leader();
    let pid = child.id();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(!System.signalable(pid));
}

#[test]
fn character_device_has_a_tty_device_number() {
    assert!(tty_device(std::path::Path::new("/dev/null")).is_some());
}

#[test]
fn regular_file_has_no_tty_device_number() {
    assert_eq!(tty_device(&std::env::current_exe().unwrap()), None);
}

#[test]
fn missing_path_has_no_tty_device_number() {
    assert_eq!(tty_device(std::path::Path::new("/nonexistent/pts/0")), None);
}

#[test]
fn table_without_the_caller_is_not_complete() {
    let others = vec![scripted::process(1, 1, 1, 'S')];
    assert!(matches!(
        complete(others, own_pid()),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn empty_table_is_not_complete() {
    assert!(matches!(
        complete(Vec::new(), own_pid()),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn table_with_the_caller_is_complete() {
    let table = vec![scripted::process(own_pid(), 1, 1, 'S')];
    assert_eq!(complete(table, own_pid()).unwrap().len(), 1);
}

// StartIdentity

#[test]
fn start_identity_with_spaces_is_storable() {
    // Bash's macOS form was `ps -o lstart` text.
    let start = StartIdentity::parse("bsd:Mon Dec  7 10:00:00 2026").unwrap();
    assert_eq!(start.as_str(), "bsd:Mon Dec  7 10:00:00 2026");
}

#[test]
fn empty_start_identity_is_refused() {
    assert_eq!(StartIdentity::parse(""), None);
}

#[test]
fn start_identity_with_a_tab_is_refused() {
    assert_eq!(StartIdentity::parse("a\tb"), None);
}

#[test]
fn start_identity_with_a_newline_is_refused() {
    assert_eq!(StartIdentity::parse("a\nb"), None);
}

#[test]
fn start_identity_with_a_carriage_return_is_refused() {
    assert_eq!(StartIdentity::parse("a\r"), None);
}

#[test]
fn start_identity_with_a_nul_is_refused() {
    assert_eq!(StartIdentity::parse("a\0b"), None);
}

#[test]
fn signal_to_a_group_beyond_the_pid_range_fails() {
    // Such a group cannot exist, and converting it must not wrap into a
    // negative value that would address every process.
    let err = System.signal_group(id(u32::MAX), Signal::Term).unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ESRCH));
}

#[test]
fn signal_reaches_a_whole_group() {
    let mut child = Command::new(crate::test_support::sh())
        .args(["-c", "sleep 30 & wait"])
        .process_group(0)
        .spawn()
        .unwrap();
    let pgid = id(child.id());
    System.signal_group(pgid, Signal::Kill).unwrap();
    child.wait().unwrap();
    scope::wait_group_empty(&System, pgid, 250, Duration::from_millis(20)).unwrap();
}
