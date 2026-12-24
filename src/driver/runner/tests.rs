use super::*;
use crate::driver::et::files;
use crate::test_support::test_dir;
use crate::trust::FileIdentity;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::process::CommandExt;
use std::process::{Child, ExitStatus, Stdio};
use std::time::{Duration, Instant};

struct Tree {
    generation: PathBuf,
    leg: PathBuf,
}

impl Tree {
    /// Keep the fixture's generation and leg paths independent from the
    /// user's installed runtime and on a filesystem where tests can execute.
    fn new() -> Self {
        Self::at(test_dir("runner"))
    }

    fn at(generation: PathBuf) -> Self {
        let leg = generation.join("legs/tunnel");
        fs::create_dir_all(leg.join("et-bin")).unwrap();
        for dir in [
            &generation,
            &generation.join("legs"),
            &leg,
            &leg.join("et-bin"),
        ] {
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self { generation, leg }
    }

    /// Pin a tiny executable-shaped file for non-executing publication tests.
    fn pin_fixture(&self) -> PathBuf {
        let source = write_program(&self.generation.join("installed"), b"fixture program");
        publish_image(&self.generation, File::open(source).unwrap()).unwrap()
    }
}

#[test]
fn publication_binds_the_gate_to_the_generation_copy() {
    let t = Tree::new();
    let image = t.pin_fixture();
    let runner = publish(&image, &t.leg, Kind::Ssh).unwrap();
    assert_eq!(runner, t.leg.join("builtin-runner"));
    assert_eq!(fs::read(t.leg.join("driver-kind")).unwrap(), b"ssh\n");
    let pinned = FileIdentity::lstat(&image).unwrap();
    for alias in [runner, t.leg.join("ssh-gate")] {
        assert_eq!(
            pinned.same_inode(&FileIdentity::lstat(&alias).unwrap()),
            !cfg!(target_os = "android")
        );
        assert_eq!(fs::read(alias).unwrap(), b"fixture program");
    }
    assert_eq!(
        fs::metadata(image).unwrap().permissions().mode() & 0o7777,
        0o700
    );
}

#[test]
fn copied_alias_accepts_identical_private_bytes() {
    let t = Tree::new();
    let pinned = write_program(&t.generation.join(PINNED_PROGRAM), b"program bytes");
    let alias = write_program(&t.leg.join(SSH_GATE), b"program bytes");
    assert!(
        !FileIdentity::lstat(&pinned)
            .unwrap()
            .same_inode(&FileIdentity::lstat(&alias).unwrap())
    );
    check_copied_alias(&pinned, &alias).unwrap();
}

#[test]
fn copied_alias_rejects_a_different_image_of_the_same_length() {
    let t = Tree::new();
    // A shared prefix and file length must not hide a change near the end.
    let mut bytes = vec![b'a'; 64 * 1024 + 1];
    let pinned = write_program(&t.generation.join(PINNED_PROGRAM), &bytes);
    *bytes.last_mut().unwrap() = b'b';
    let alias = write_program(&t.leg.join(SSH_GATE), &bytes);
    assert!(check_copied_alias(&pinned, &alias).is_err());
}

#[test]
fn copied_alias_does_not_follow_a_symlink_to_the_pinned_image() {
    let t = Tree::new();
    let pinned = write_program(&t.generation.join(PINNED_PROGRAM), b"program bytes");
    let alias = t.leg.join(SSH_GATE);
    symlink(&pinned, &alias).unwrap();
    assert!(check_copied_alias(&pinned, &alias).is_err());
}

#[test]
fn copied_alias_rejects_public_permissions_even_with_matching_bytes() {
    let t = Tree::new();
    let pinned = write_program(&t.generation.join(PINNED_PROGRAM), b"program bytes");
    let alias = write_program(&t.leg.join(SSH_GATE), b"program bytes");
    fs::set_permissions(&alias, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(check_copied_alias(&pinned, &alias).is_err());
}

#[test]
fn copy_publication_keeps_an_existing_alias() {
    let t = Tree::new();
    let pinned = t.pin_fixture();
    let alias = t.leg.join(SSH_GATE);
    copy_alias(&pinned, &alias).unwrap();
    check_copied_alias(&pinned, &alias).unwrap();
    fs::write(&alias, b"previous owner").unwrap();
    assert_eq!(
        copy_alias(&pinned, &alias).unwrap_err().kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(alias).unwrap(), b"previous owner");
    assert_eq!(fs::read(pinned).unwrap(), b"fixture program");
}

/// An executable-shaped fixture avoids copying the test harness in tests
/// that check file publication rather than running a pane.
fn write_program(path: &Path, bytes: &[u8]) -> PathBuf {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
    path.to_owned()
}

#[test]
fn publishes_only_entries_the_prepared_transport_uses() {
    for (driver, tag, entries) in [
        (
            Kind::Autossh,
            "autossh\n",
            &[(SSH_GATE, true), (ET_GATE, false)][..],
        ),
        (
            Kind::Et,
            "et\n",
            &[(ET_GATE, true), (SSH_GATE, false), ("et-bin/ssh", true)][..],
        ),
        (
            Kind::Ettun { stock_et: true },
            "ettun\n",
            &[
                (ETTUN_GATE, true),
                (ETTUN_ET_GATE, true),
                ("et-bin/ssh", true),
            ][..],
        ),
        (
            Kind::Ettun { stock_et: false },
            "ettun\n",
            &[
                (ETTUN_GATE, true),
                (ETTUN_ET_GATE, false),
                ("et-bin/ssh", false),
            ][..],
        ),
    ] {
        let t = Tree::new();
        let image = t.pin_fixture();
        publish(&image, &t.leg, driver).unwrap();
        assert_eq!(fs::read_to_string(t.leg.join("driver-kind")).unwrap(), tag);
        for (name, present) in entries {
            assert_eq!(t.leg.join(name).is_file(), *present, "{driver:?} {name}");
        }
    }
}

#[test]
fn failed_publication_does_not_commit_the_leg_or_replace_a_foreign_shim() {
    let t = Tree::new();
    let image = t.pin_fixture();
    let shim = t.leg.join(files::BIN_DIR).join(files::SHIM);
    fs::write(&shim, b"old shim").unwrap();
    assert!(publish(&image, &t.leg, Kind::Et).is_err());
    assert_eq!(fs::read(shim).unwrap(), b"old shim");
    assert!(!t.leg.join("driver-kind").exists());
    assert!(!t.leg.join("builtin-runner").exists());
    assert!(!t.leg.join("et-gate").exists());
}

#[test]
fn refuses_a_leg_symlink_before_writing() {
    let t = Tree::new();
    let image = t.pin_fixture();
    let redirected = t.leg.with_file_name("redirected");
    symlink(&t.leg, &redirected).unwrap();
    assert!(publish(&image, &redirected, Kind::Ssh).is_err());
    assert!(!t.leg.join("driver-kind").exists());
    assert!(!t.leg.join("builtin-runner").exists());
}

#[test]
fn a_replaced_install_path_does_not_change_the_generation_image() {
    let t = Tree::new();
    let installed = t.generation.join("installed");
    fs::write(&installed, b"old program").unwrap();
    fs::set_permissions(&installed, fs::Permissions::from_mode(0o700)).unwrap();
    let open = File::open(&installed).unwrap();
    let replacement = t.generation.join("replacement");
    fs::write(&replacement, b"new program").unwrap();
    fs::rename(replacement, &installed).unwrap();
    let old_image = publish_image(&t.generation, open).unwrap();
    let link = publish(&old_image, &t.leg, Kind::Ssh).unwrap();
    assert_eq!(fs::read(&link).unwrap(), b"old program");
    assert_eq!(fs::read(&installed).unwrap(), b"new program");
}

#[test]
fn ssh_uses_generation_options_as_exact_distinct_arguments() {
    let t = Tree::new();
    let argv = t.leg.join(ARGV_FILE);
    let target = t.leg.join(TARGET_FILE);
    fs::write(&argv, "-N\n-o\nProxyJump=two words").unwrap();
    fs::write(&target, "test@example.invalid\n").unwrap();
    assert_eq!(
        ssh_arguments(&argv, &target).unwrap(),
        ["-N", "-o", "ProxyJump=two words", "test@example.invalid"]
    );
}

#[test]
fn ssh_rejects_malformed_or_aliased_launch_records() {
    let t = Tree::new();
    let argv = t.leg.join(ARGV_FILE);
    let target = t.leg.join(TARGET_FILE);
    fs::write(&target, "host\n").unwrap();
    for invalid in ["", "-N\n\n", "-N\r\n", "-N\t\n", "-N\0\n"] {
        fs::write(&argv, invalid).unwrap();
        assert!(ssh_arguments(&argv, &target).is_err(), "argv: {invalid:?}");
    }
    fs::write(&argv, "-N\n").unwrap();
    for invalid in ["", "-v\n", "host\ncmd\n", "host\0\n"] {
        fs::write(&target, invalid).unwrap();
        assert!(
            ssh_arguments(&argv, &target).is_err(),
            "target: {invalid:?}"
        );
    }
    fs::remove_file(&target).unwrap();
    symlink(&argv, &target).unwrap();
    assert!(ssh_arguments(&argv, &target).is_err());
}

#[test]
fn autossh_passes_published_argv_and_resets_ambient_knobs() {
    let t = Tree::new();
    let autossh = t.generation.join("fake-autossh");
    crate::test_support::write_script(&autossh, "exit 0");
    fs::write(t.leg.join(ARGV_FILE), "-N\n").unwrap();
    fs::write(t.leg.join(TARGET_FILE), "host.example.invalid\n").unwrap();
    fs::write(
        t.leg.join(AUTOSSH_FILE),
        format!("path\t{}\nversion\tautossh v\n", autossh.display()),
    )
    .unwrap();
    let cmd = autossh_command(&t.leg).unwrap();
    assert_eq!(cmd.get_program(), autossh);
    assert_eq!(
        cmd.get_args().collect::<Vec<_>>(),
        ["-M", "0", "-N", "host.example.invalid"]
    );
    for (name, value) in cmd.get_envs() {
        match name.to_str().unwrap() {
            "AUTOSSH_GATETIME" | "AUTOSSH_PORT" => assert_eq!(value.unwrap(), "0"),
            "AUTOSSH_PATH" => assert_eq!(value.unwrap(), t.leg.join("ssh-gate")),
            "AUTOSSH_DEBUG"
            | "AUTOSSH_FIRST_POLL"
            | "AUTOSSH_LOGFILE"
            | "AUTOSSH_LOGLEVEL"
            | "AUTOSSH_MAXLIFETIME"
            | "AUTOSSH_MAXSTART"
            | "AUTOSSH_MESSAGE"
            | "AUTOSSH_PIDFILE"
            | "AUTOSSH_POLL" => assert!(value.is_none()),
            _ => panic!("unexpected env setting: {name:?}"),
        }
    }
    assert_eq!(cmd.get_envs().count(), 12);
}

#[test]
fn a_deleted_kernel_alias_cannot_fall_through_to_the_public_cli() {
    let alias = Path::new("/fixture/generation/legs/one/et-bin/ssh (deleted)");
    let public = Path::new("/fixture/fwdports (deleted)");
    assert_eq!(Entry::classify(alias), Err(SOFTWARE));
    assert_eq!(Entry::classify(public), Ok(None));
}

#[test]
fn normal_process_is_not_an_internal_entry_point() {
    assert_eq!(dispatch(&[], |_, _, _| Err(SOFTWARE)), None);
}

const CASE: &str = "FWDPORTS_TEST_RUNNER_CASE";
const PROGRAM: &str = "FWDPORTS_TEST_RUNNER_PROGRAM";
const RESULT: &str = "FWDPORTS_TEST_RUNNER_RESULT";
const FIXTURE_ARGS: [&str; 4] = [
    "--exact",
    "driver::runner::tests::child_fixture",
    "--nocapture",
    "--test-threads=1",
];

/// Shared subprocess entry point. The tests stay parallel, but only this
/// isolated child process ever changes signal dispositions or its umask.
#[test]
fn child_fixture() {
    let Ok(case) = env::var(CASE) else { return };
    let program = PathBuf::from(env::var_os(PROGRAM).unwrap());
    let status = match case.as_str() {
        "watch" | "retry" | "ended" => {
            let runtime = program.parent().unwrap();
            let retry = match case.as_str() {
                "watch" => Retry::Never,
                "retry" => Retry::Always,
                _ => Retry::Ended {
                    runtime,
                    after: Duration::from_millis(200),
                },
            };
            supervise::run(retry, |unattended| {
                let mut command = Command::new(&program);
                restart::mark(&mut command, unattended);
                Ok(command)
            })
        }
        "ssh" => dispatch(
            &[
                "-E".into(),
                "not-saved.log".into(),
                "not-saved.example.invalid".into(),
                "remote command".into(),
            ],
            |_, _, _| unreachable!(),
        )
        .unwrap(),
        "ettun" | "ettun-et" => dispatch(
            &["stock".into(), "dynamic arg".into()],
            |kind, runtime, incoming| {
                let path = runtime.join("fake-ettun");
                assert_eq!(
                    kind,
                    if case == "ettun" {
                        EttunEntry::Launch
                    } else {
                        EttunEntry::LaunchEt
                    }
                );
                let mut child = Command::new(&path);
                child.args(incoming);
                Ok(child)
            },
        )
        .unwrap(),
        _ => unreachable!(),
    };
    std::process::exit(status);
}

struct Fixture(Child);

impl Fixture {
    fn start(case: &str, program: &Path, result: &Path, stdin: Stdio) -> Self {
        let executable = match case {
            "watch" | "retry" | "ended" => running_path().unwrap().0,
            _ => program.to_owned(),
        };
        let mut cmd = Command::new(executable);
        cmd.args(FIXTURE_ARGS)
            .env(CASE, case)
            .env(PROGRAM, program)
            .env(RESULT, result)
            .stdin(stdin)
            .stdout(Stdio::null())
            .process_group(0);
        Self(cmd.spawn().unwrap())
    }

    fn finish(&mut self) -> ExitStatus {
        until(|| self.0.try_wait().unwrap()).expect("runner did not exit before the deadline")
    }

    fn signal(&self, sig: libc::c_int) {
        assert_eq!(unsafe { libc::kill(self.0.id() as libc::pid_t, sig) }, 0);
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(None)) {
            // The wrapper is still our child and anchors the dedicated
            // process group this fixture started, unlike a reused PID.
            unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
            let _ = self.0.wait();
        }
    }
}

fn until<T>(mut condition: impl FnMut() -> Option<T>) -> Option<T> {
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(value) = condition() {
            return Some(value);
        }
        if Instant::now() >= end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn retries_an_early_exit_but_not_drift() {
    let t = Tree::new();
    let worker = t.generation.join("worker");
    let result = t.generation.join("calls");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
if [ -s "$FWDPORTS_TEST_RUNNER_RESULT" ]; then
    printf 'second\n' >>"$FWDPORTS_TEST_RUNNER_RESULT"
    exit 78
fi
printf 'first\n' >"$FWDPORTS_TEST_RUNNER_RESULT"
exit 70
"#,
    );
    assert_eq!(
        Fixture::start("retry", &worker, &result, Stdio::null())
            .finish()
            .code(),
        Some(78)
    );
    assert_eq!(fs::read_to_string(result).unwrap(), "first\nsecond\n");
}

/// A worker that logs each launch as attended or not, then does `sessions`,
/// one per launch. `connect` is what the SSH shim does after a login.
fn session_worker(t: &Tree, sessions: &[&str]) -> PathBuf {
    let worker = t.generation.join("worker");
    let cases: String = sessions
        .iter()
        .enumerate()
        .map(|(i, body)| format!("{}) {body} ;;\n", i + 1))
        .collect();
    crate::test_support::write_script(
        &worker,
        &format!(
            "[ \"${{1-}}\" != -V ] || exit 0\n\
             connect() {{ : >\"${{0%/*}}/session-connected\"; }}\n\
             echo \"unattended=${{ETTUN_UNATTENDED-}}\" >>\"$FWDPORTS_TEST_RUNNER_RESULT\"\n\
             case $(wc -l <\"$FWDPORTS_TEST_RUNNER_RESULT\" | tr -d ' ') in\n{cases}esac\n"
        ),
    );
    worker
}

/// An ET server reboots: the working session ends with status 0, the next
/// attempt cannot connect, and the one after that works.
#[test]
fn an_ended_session_is_restarted_unattended_until_it_works() {
    let t = Tree::new();
    let hold = "exec sleep 30";
    let worker = session_worker(&t, &["connect; sleep 0.3; exit 0", "exit 1", hold]);
    let result = t.generation.join("sessions");
    let mut runner = Fixture::start("ended", &worker, &result, Stdio::null());
    assert_eq!(
        until(|| restart::in_progress(&t.generation)),
        Some(1),
        "the wait is recorded"
    );
    let want = "unattended=\nunattended=1\nunattended=1\n";
    until(|| (fs::read_to_string(&result).ok()? == want).then_some(())).unwrap();
    assert_eq!(restart::in_progress(&t.generation), Some(2));
    runner.signal(libc::SIGTERM);
    assert_eq!(runner.finish().code(), Some(143));
    assert_eq!(restart::in_progress(&t.generation), None);
}

#[test]
fn a_session_that_never_worked_is_not_restarted() {
    let t = Tree::new();
    // It took its time, for example at a password prompt, but never logged in.
    let worker = session_worker(&t, &["sleep 0.3; exit 1", "exec sleep 30"]);
    let result = t.generation.join("sessions");
    let status = Fixture::start("ended", &worker, &result, Stdio::null()).finish();
    assert_eq!(status.code(), Some(1));
    assert_eq!(fs::read_to_string(&result).unwrap(), "unattended=\n");
}

#[test]
fn a_gate_refusal_ends_the_restarts() {
    let t = Tree::new();
    let worker = session_worker(
        &t,
        &["connect; sleep 0.3; exit 0", "exit 78", "exec sleep 30"],
    );
    let result = t.generation.join("sessions");
    let status = Fixture::start("ended", &worker, &result, Stdio::null()).finish();
    assert_eq!(status.code(), Some(78));
    assert_eq!(restart::in_progress(&t.generation), None);
}

#[test]
fn a_stop_ends_the_wait_for_a_restart() {
    let t = Tree::new();
    let worker = session_worker(&t, &["connect; sleep 0.3; exit 0", "exec sleep 30"]);
    let result = t.generation.join("sessions");
    let mut runner = Fixture::start("ended", &worker, &result, Stdio::null());
    until(|| restart::in_progress(&t.generation)).unwrap();
    runner.signal(libc::SIGHUP);
    assert_eq!(runner.finish().code(), Some(129));
    assert_eq!(fs::read_to_string(&result).unwrap(), "unattended=\n");
    assert_eq!(restart::in_progress(&t.generation), None);
}

#[test]
fn one_foreground_transport_retains_its_exit_status_without_retry() {
    let t = Tree::new();
    let worker = t.generation.join("worker");
    let result = t.generation.join("calls");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
printf 'once\n' >>"$FWDPORTS_TEST_RUNNER_RESULT"
exit 23
"#,
    );
    assert_eq!(
        Fixture::start("watch", &worker, &result, Stdio::null())
            .finish()
            .code(),
        Some(23)
    );
    assert_eq!(fs::read_to_string(result).unwrap(), "once\n");
}

#[test]
fn pane_hup_is_delivered_as_child_term_before_the_child_is_reaped() {
    let t = Tree::new();
    let worker = t.generation.join("worker");
    let result = t.generation.join("ready");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
trap 'printf "term\n" >"$FWDPORTS_TEST_RUNNER_RESULT.term"; exit 0' TERM
printf '%s\n' "$$" >"$FWDPORTS_TEST_RUNNER_RESULT"
i=0; while [ "$i" -lt 250 ]; do i=$((i+1)); sleep 0.02; done
"#,
    );
    let mut runner = Fixture::start("watch", &worker, &result, Stdio::null());
    let child = until(|| {
        fs::read_to_string(&result)
            .ok()?
            .trim()
            .parse::<libc::pid_t>()
            .ok()
    })
    .unwrap();
    runner.signal(libc::SIGHUP);
    assert_eq!(runner.finish().code(), Some(129));
    assert_eq!(
        fs::read_to_string(result.with_extension("term")).unwrap(),
        "term\n"
    );
    assert_eq!(
        unsafe { libc::kill(child, 0) },
        -1,
        "direct child still exists"
    );
}

#[test]
fn a_signal_during_child_startup_is_not_lost() {
    let t = Tree::new();
    let worker = t.generation.join("worker");
    let result = t.generation.join("ready");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
printf '%s\n' "$$" >"$FWDPORTS_TEST_RUNNER_RESULT"
kill -TERM "$PPID"
exec sleep 5
"#,
    );
    let mut runner = Fixture::start("watch", &worker, &result, Stdio::null());
    assert_eq!(runner.finish().code(), Some(143));
    let child: libc::pid_t = fs::read_to_string(&result).unwrap().trim().parse().unwrap();
    assert_eq!(
        unsafe { libc::kill(child, 0) },
        -1,
        "startup child still exists"
    );
}

#[test]
fn ssh_gate_ignores_ambient_argv_and_execs_with_private_umask() {
    let t = Tree::new();
    let image = pin(&t.generation).unwrap();
    publish(&image, &t.leg, Kind::Ssh).unwrap();
    fs::write(t.leg.join(ARGV_FILE), "-N\n-o\nExitOnForwardFailure=yes\n").unwrap();
    fs::write(t.leg.join(TARGET_FILE), "saved.example.invalid\n").unwrap();
    let worker = t.generation.join("fake-ssh");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
if [ "${1-}" = -G ]; then printf 'hostname saved.example.invalid\n'; exit 0; fi
printf '%s\n' "$@" >"$FWDPORTS_TEST_RUNNER_RESULT"
umask >>"$FWDPORTS_TEST_RUNNER_RESULT"
exit 23
"#,
    );
    let identity = FileIdentity::lstat(&worker).unwrap().record();
    fs::write(
        t.leg.join(ssh::gate::IDENTITY_FILE),
        format!("path\t{}\nidentity\t{identity}\n", worker.display()),
    )
    .unwrap();
    let digest = crate::digest::sha256(b"hostname saved.example.invalid\n");
    fs::write(
        t.leg.join(ssh::gate::DIGEST_FILE),
        format!("{}\n", digest.to_hex()),
    )
    .unwrap();
    let result = t.generation.join("ssh-result");
    let status = Fixture::start("ssh", &t.leg.join("ssh-gate"), &result, Stdio::null()).finish();
    assert_eq!(status.code(), Some(23));
    let output = fs::read_to_string(&result).unwrap();
    let lines: Vec<_> = output.lines().collect();
    assert_eq!(
        &lines[..4],
        [
            "-N",
            "-o",
            "ExitOnForwardFailure=yes",
            "saved.example.invalid"
        ]
    );
    assert_eq!(lines[4].trim_start_matches('0'), "77");
}

#[test]
fn ettun_uses_exec_and_keeps_stdin_and_int_disposition() {
    let t = Tree::new();
    let image = pin(&t.generation).unwrap();
    publish(&image, &t.leg, Kind::Ettun { stock_et: false }).unwrap();
    let worker = t.leg.join("fake-ettun");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
trap 'printf "int\n" >>"$FWDPORTS_TEST_RUNNER_RESULT"; exit 130' INT
IFS= read -r line
printf '%s\n' "$$" "$line" "$#" >"$FWDPORTS_TEST_RUNNER_RESULT"
i=0; while [ "$i" -lt 250 ]; do i=$((i+1)); sleep 0.02; done
"#,
    );
    let input = t.generation.join("input");
    fs::write(&input, "operator input\n").unwrap();
    let result = t.generation.join("ettun-result");
    let mut runner = Fixture::start(
        "ettun",
        &t.leg.join("ettun-gate"),
        &result,
        File::open(input).unwrap().into(),
    );
    let expected = format!("{}\noperator input\n0\n", runner.0.id());
    until(|| {
        (fs::read_to_string(&result).ok().as_deref() == Some(expected.as_str())).then_some(())
    })
    .unwrap();
    runner.signal(libc::SIGINT);
    assert_eq!(runner.finish().code(), Some(130));
    assert_eq!(
        fs::read_to_string(&result).unwrap(),
        format!("{expected}int\n")
    );
}

#[test]
fn only_the_ettun_et_gate_receives_dynamic_arguments() {
    let t = Tree::new();
    let image = pin(&t.generation).unwrap();
    publish(&image, &t.leg, Kind::Ettun { stock_et: true }).unwrap();
    crate::test_support::write_script(
        &t.leg.join("fake-ettun"),
        r#"
[ "${1-}" != -V ] || exit 0
printf '%s\n' "$@" >"$FWDPORTS_TEST_RUNNER_RESULT"
exit 23
"#,
    );
    let result = t.generation.join("ettun-et-result");
    let status = Fixture::start(
        "ettun-et",
        &t.leg.join("ettun-et-gate"),
        &result,
        Stdio::null(),
    )
    .finish();
    assert_eq!(status.code(), Some(23));
    assert_eq!(fs::read_to_string(&result).unwrap(), "stock\ndynamic arg\n");
}

#[test]
fn ettun_has_the_real_tmux_panes_tty_through_its_pinned_entry() {
    use crate::tmux::test_server::{TestServer, wait_for};

    let tmux = TestServer::new("runner with spaces ;");
    let t = Tree::at(tmux.dir.join("generation"));
    let image = pin(&t.generation).unwrap();
    publish(&image, &t.leg, Kind::Ettun { stock_et: false }).unwrap();
    let worker = t.leg.join("fake-ettun");
    crate::test_support::write_script(
        &worker,
        r#"
[ "${1-}" != -V ] || exit 0
[ -t 0 ] || exit 9
trap 'printf "int\n" >>"$FWDPORTS_TEST_RUNNER_RESULT"; exit 130' INT
printf '%s\n' "$$" >"$FWDPORTS_TEST_RUNNER_RESULT"
IFS= read -r line
printf '%s\n' "$line" >>"$FWDPORTS_TEST_RUNNER_RESULT"
i=0; while [ "$i" -lt 250 ]; do i=$((i+1)); sleep 0.02; done
"#,
    );
    let result = tmux.dir.join("tty-result");
    let gate = t.leg.join("ettun-gate");
    let program = format!("{PROGRAM}={}", gate.display());
    let output = format!("{RESULT}={}", result.display());
    let mode = format!("{CASE}=ettun");
    let mut argv = vec![
        "-f",
        "/dev/null",
        "new-session",
        "-d",
        "-s",
        "runner",
        "-e",
        &mode,
        "-e",
        &program,
        "-e",
        &output,
        gate.to_str().unwrap(),
    ];
    argv.extend(FIXTURE_ARGS);
    tmux.ctl(&argv);
    let pane = tmux.ctl(&["list-panes", "-t", "=runner", "-F", "#{pane_id}"]);
    assert!(pane.starts_with('%'));
    let pid = tmux.ctl(&["display-message", "-p", "-t", &pane, "#{pane_pid}"]);
    assert_eq!(
        wait_for(&result, |text| text.ends_with('\n')),
        format!("{pid}\n")
    );
    tmux.ctl(&["send-keys", "-t", &pane, "-l", "operator input"]);
    tmux.ctl(&["send-keys", "-t", &pane, "Enter"]);
    assert_eq!(
        wait_for(&result, |text| text.ends_with("operator input\n")),
        format!("{pid}\noperator input\n")
    );
    tmux.ctl(&["send-keys", "-t", &pane, "C-c"]);
    assert_eq!(
        wait_for(&result, |text| text.ends_with("int\n")),
        format!("{pid}\noperator input\nint\n")
    );
}

#[cfg(not(target_os = "android"))]
#[test]
fn refuses_an_alias_replaced_with_a_different_inode() {
    let t = Tree::new();
    let image = t.pin_fixture();
    publish(&image, &t.leg, Kind::Et).unwrap();
    let alias = t.leg.join("et-gate");
    fs::remove_file(&alias).unwrap();
    fs::copy(&image, &alias).unwrap();
    assert!(Entry::Et.runtime(&alias).is_err());
}

#[test]
fn refuses_an_alias_replaced_with_a_different_program() {
    let t = Tree::new();
    let image = t.pin_fixture();
    publish(&image, &t.leg, Kind::Et).unwrap();
    let alias = t.leg.join("et-gate");
    fs::remove_file(&alias).unwrap();
    write_program(&alias, b"foreign program");
    assert!(Entry::Et.runtime(&alias).is_err());
}

#[test]
fn launch_argv_keeps_the_tmux_runner_path_literal() {
    use crate::tmux::test_server::{TestServer, wait_for};

    let tmux = TestServer::new("runner with spaces ;");
    let t = Tree::at(tmux.dir.join("generation"));
    let installed = tmux.dir.join("installed");
    crate::test_support::write_script(
        &installed,
        r#"
[ "${1-}" != -V ] || exit 0
printf '%s\n' "$1" >"$FWDPORTS_TEST_RUNNER_RESULT"
"#,
    );
    let image = publish_image(&t.generation, File::open(installed).unwrap()).unwrap();
    let runner = publish(&image, &t.leg, Kind::Ettun { stock_et: false }).unwrap();
    let result = tmux.dir.join("argv-result");
    let env = format!("{RESULT}={}", result.display());
    let command = launch_argv(&runner);
    let mut argv = vec![
        "-f",
        "/dev/null",
        "new-session",
        "-d",
        "-s",
        "runner",
        "-e",
        &env,
    ];
    argv.extend(command.iter().map(|arg| arg.to_str().unwrap()));
    tmux.ctl(&argv);
    assert_eq!(wait_for(&result, |text| text.ends_with('\n')), "--runner\n");
}

/// Refusals that come from a gate; the login's own are tested with it.
#[test]
fn an_unattended_refusal_is_temporary_until_there_were_many() {
    let t = Tree::new();
    publish(&t.pin_fixture(), &t.leg, Kind::Ettun { stock_et: true }).unwrap();
    let gate = t.leg.join(ETTUN_ET_GATE);
    let refuse = |unattended| {
        dispatch_at(Entry::EttunEt, &gate, &[], unattended, |_, _, _| {
            Err(supervise::DRIFT)
        })
    };
    assert_eq!(refuse(false), supervise::DRIFT, "an attended one is final");
    let mut refused = 0;
    while refuse(true) == TEMPORARY {
        refused += 1;
        assert!(refused < 100, "never gives up");
    }
    assert!(refused > 5, "{refused}");
    assert_eq!(refuse(true), supervise::DRIFT);
}

/// A direct SSH leg retries for ever, so its gate's refusal must stay final
/// even if `start` inherited the marker.
#[test]
fn a_refused_ssh_leg_ends_whatever_it_inherited() {
    let t = Tree::new();
    publish(&t.pin_fixture(), &t.leg, Kind::Ssh).unwrap();
    fs::write(t.leg.join(ARGV_FILE), "-N\n").unwrap();
    fs::write(t.leg.join(TARGET_FILE), "h\n").unwrap();
    let gate = t.leg.join(SSH_GATE);
    let status = dispatch_at(Entry::Ssh, &gate, &[], true, |_, _, _| unreachable!());
    assert_eq!(status, supervise::DRIFT, "there is no recorded identity");
}

#[test]
fn a_leg_that_gives_up_can_name_the_drift() {
    let t = Tree::new();
    assert_eq!(recorded_drift(&t.leg), None);
    let gate = t.leg.join(files::BOOTSTRAP_GATE);
    fs::create_dir(&gate).unwrap();
    fs::write(gate.join(ssh::gate::DRIFT_FILE), "ssh-config-drift\n").unwrap();
    assert_eq!(recorded_drift(&t.leg).as_deref(), Some("ssh-config-drift"));
}

#[test]
fn only_an_identical_pinned_program_is_the_running_one() {
    let t = Tree::new();
    let pinned = pin(&t.generation).unwrap();
    assert!(is_running_program(&pinned).unwrap());
    // Another version of the same size.
    let mut bytes = fs::read(&pinned).unwrap();
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&pinned, &bytes).unwrap();
    assert!(!is_running_program(&pinned).unwrap());
    bytes.push(0);
    fs::write(&pinned, &bytes).unwrap();
    assert!(!is_running_program(&pinned).unwrap());
    fs::remove_file(&pinned).unwrap();
    assert!(is_running_program(&pinned).is_err());
}
