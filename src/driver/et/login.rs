//! ET's SSH bootstrap, run as a child so that the leg learns how it ended.
//!
//! When a leg restarts, nobody is there to answer a prompt. The call then
//! passes the same gate as an attended one, with the same arguments. Only after
//! that does this add the options that keep OpenSSH from asking for anything,
//! so they never hide a configuration change from the gate.

use super::bootstrap::SSH_ARGV;
use super::gate::{self, Bootstrap, ShimError};
use crate::driver::restart;
use crate::driver::ssh::config::{expand, setting};
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::Path;
use std::process::{Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

/// How long one bootstrap may take. OpenSSH limits connecting, but not a login
/// or a remote command that hangs. SIGALRM ends it, because an alarm survives
/// exec.
const LIMIT_SECONDS: libc::c_uint = 60;

/// Never ask, and give up on a dead server. `LogLevel` keeps the message that
/// tells a refused login from a network failure, both of which exit 255.
const OPTIONS: [&str; 5] = [
    "BatchMode=yes",
    "ConnectTimeout=15",
    "ServerAliveInterval=15",
    "ServerAliveCountMax=2",
    "LogLevel=ERROR",
];

/// What OpenSSH prints when the server or its key was refused. `BatchMode`
/// turns the host key question into the last one.
const REFUSALS: [&[u8]; 3] = [
    b"Permission denied (",
    b"Too many authentication failures",
    b"Host key verification failed",
];

/// How long to wait for the rest of OpenSSH's messages once it has ended.
const DRAIN: Duration = Duration::from_secs(1);

/// Only the end of OpenSSH's messages can hold the reason that it stopped.
const TAIL: usize = 4096;

/// Run ET's bootstrap call `ssh ARGS` for the leg runtime `runtime` and return
/// its status. Record a login that succeeded, and an unattended one that was
/// refused.
pub fn run(runtime: &Path, args: &[OsString], unattended: bool) -> Result<i32, ShimError> {
    let call = gate::bootstrap(runtime, args)?;
    let result = if unattended {
        watch(&mut command(&call).ok_or(ShimError::Generation)?)
    } else {
        let mut plain = Command::new(&call.ssh);
        crate::driver::private_umask(&mut plain).args(&call.args);
        plain.status().map(|status| (exit_code(status), Vec::new()))
    };
    let (status, tail) = match result {
        Ok(result) => result,
        Err(err) => {
            eprintln!("fwdports: cannot run the ET SSH bootstrap: {err}");
            return Ok(126);
        }
    };
    // Through a jump, ET calls twice, and the jump host's own call is last.
    if status == 0 && call.jump.is_none() {
        restart::connected(runtime);
    } else if unattended && needs_person(status, &tail) {
        restart::refuse(runtime);
    }
    Ok(status)
}

/// Whether a failed login looks like one that waits for a person. A key in an
/// agent can ask by itself, which ends at the time limit.
fn needs_person(status: i32, messages: &[u8]) -> bool {
    status == 128 + libc::SIGALRM
        || status == 255
            && REFUSALS
                .iter()
                .any(|text| messages.windows(text.len()).any(|part| part == *text))
}

/// The checked call with the unattended options first, where OpenSSH prefers
/// them to later options and to its configuration files.
fn command(call: &Bootstrap) -> Option<Command> {
    let args: Vec<&str> = call
        .args
        .iter()
        .map(|a| a.to_str())
        .collect::<Option<_>>()?;
    let [checked @ .., destination, remote] = args.as_slice() else {
        return None;
    };
    let mut command = Command::new(&call.ssh);
    crate::driver::private_umask(&mut command);
    command.args(options(&call.ssh, checked, destination)?);
    let own = match &call.jump {
        // `-J` starts a second OpenSSH without these options, which could then
        // ask. Name the same hop, with the same client, as a command instead.
        Some(endpoint) => {
            let [own @ .., "-J", selected] = checked else {
                return None;
            };
            if selected != endpoint {
                return None;
            }
            command.args(["-o", &format!("ProxyCommand={}", hop(&call.ssh, endpoint)?)]);
            // `-J` turns this off too. `-W` cannot pass a descriptor.
            command.args(["-o", "ProxyUseFdpass=no"]);
            own
        }
        None => checked,
    };
    command.args(own).args([destination, remote]);
    // An askpass program is a prompt too.
    command
        .env_remove("SSH_ASKPASS")
        .env("SSH_ASKPASS_REQUIRE", "never");
    Some(command)
}

/// [`OPTIONS`], and the public key algorithms of `ssh CHECKED TARGET` without
/// those of security keys, which wait for a touch even in batch mode.
fn options(ssh: &Path, checked: &[&str], target: &str) -> Option<Vec<String>> {
    let expansion = expand(ssh, checked, target)?;
    let expansion = String::from_utf8_lossy(&expansion);
    let mut values: Vec<String> = OPTIONS.map(str::to_owned).into();
    // OpenSSH before 8.5 knows only the second name, which also still works.
    let algorithms = expansion
        .lines()
        .map(setting)
        .find(|(key, _)| matches!(*key, "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes"));
    if let Some((key, all)) = algorithms {
        let kept: Vec<&str> = all
            .split(',')
            .filter(|name| !name.split('-').any(|part| part == "sk"))
            .collect();
        values.push(if kept.is_empty() {
            "PubkeyAuthentication=no".to_owned()
        } else {
            format!("{key}={}", kept.join(","))
        });
    }
    Some(
        values
            .into_iter()
            .flat_map(|v| ["-o".to_owned(), v])
            .collect(),
    )
}

/// The command that reaches the destination through `endpoint`, as `-J` would.
/// OpenSSH expands `%` in it and then gives it to a shell.
fn hop(ssh: &Path, endpoint: &str) -> Option<String> {
    let quote = |word: &str| format!("'{}'", word.replace('\'', "'\\''").replace('%', "%%"));
    let mut words = vec!["exec".to_owned(), quote(ssh.to_str()?)];
    words.extend(options(ssh, &SSH_ARGV, endpoint)?.iter().map(|w| quote(w)));
    words.extend(SSH_ARGV.map(quote));
    words.extend(["-W".to_owned(), "'[%h]:%p'".to_owned(), quote(endpoint)]);
    Some(words.join(" "))
}

/// Run `command`, pass its messages on, and return its status and the end of
/// those messages.
fn watch(command: &mut Command) -> io::Result<(i32, Vec<u8>)> {
    // SAFETY: alarm(2) is async-signal-safe and affects only this child.
    unsafe {
        command.pre_exec(|| {
            libc::alarm(LIMIT_SECONDS);
            Ok(())
        });
    }
    let mut child = command.stderr(Stdio::piped()).spawn()?;
    let tail = Arc::new(Mutex::new(Vec::new()));
    let (done, finished) = mpsc::channel();
    if let Some(messages) = child.stderr.take() {
        let tail = Arc::clone(&tail);
        std::thread::spawn(move || {
            copy(messages, &tail);
            let _ = done.send(());
        });
    }
    let status = child.wait()?;
    // A jump host's client can outlive this one and hold the pipe open, so do
    // not wait for its end.
    let _ = finished.recv_timeout(DRAIN);
    let tail = tail.lock().map(|tail| tail.clone()).unwrap_or_default();
    Ok((exit_code(status), tail))
}

/// Pass `messages` on to this process's stderr, and keep their end in `tail`.
fn copy(mut messages: impl Read, tail: &Mutex<Vec<u8>>) {
    let mut chunk = [0; 1024];
    loop {
        let read = match messages.read(&mut chunk) {
            Ok(0) => return,
            Ok(read) => read,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return,
        };
        let _ = io::stderr().write_all(&chunk[..read]);
        if let Ok(mut tail) = tail.lock() {
            tail.extend_from_slice(&chunk[..read]);
            let excess = tail.len().saturating_sub(TAIL);
            tail.drain(..excess);
        }
    }
}

fn exit_code(status: ExitStatus) -> i32 {
    status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0))
}

#[cfg(test)]
mod tests;
