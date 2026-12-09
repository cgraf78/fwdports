//! Listener preflight and eviction tests, including `test/ssh-driver-test`
//! `local_port_conflict_case`, `remote_port_no_preflight_case`,
//! `lsof_visibility_fallback_case`, the `ss_*` cases, and
//! `proc_leading_zero_port_case`, and `test/cli-integration-test`'s
//! residual-listener and `/proc` discovery cases (eviction half).
//!
//! Inspectors are fakes, so results do not depend on which `ss` or `lsof`
//! the host has (Debian and Fedora images have neither, and busybox
//! `lsof` ignores its filters). The tests that use the host's own tools
//! or `/proc` first check that they can see a listener at all.

use super::*;
use crate::driver::tests::{Bin, reserved_port};
use crate::test_support::sh;
use std::net::TcpListener;
use std::process::Child;
use std::time::Instant;

/// A process holding a listening socket on loopback: a shell given the
/// socket as its standard input, with no output, so an orphan never keeps
/// the test runner's output open. It exits by itself after about two
/// minutes in case the test process dies before dropping it. While it runs, the file `alive` exists
/// in its directory; SIGTERM leaves `term` there and, unless the holder
/// is stubborn, exits it with status 0, so a test can tell SIGTERM from
/// SIGKILL.
struct Holder {
    child: Child,
    port: u16,
    dir: PathBuf,
}

impl Holder {
    fn new(name: &str) -> Self {
        Self::spawn(name, TcpListener::bind("127.0.0.1:0").unwrap(), false)
    }

    /// A holder that records SIGTERM but keeps running.
    fn stubborn(name: &str) -> Self {
        Self::spawn(name, TcpListener::bind("127.0.0.1:0").unwrap(), true)
    }

    fn spawn(name: &str, listener: TcpListener, stubborn: bool) -> Self {
        let dir = crate::test_support::test_dir(name);
        let port = listener.local_addr().unwrap().port();
        let on_term = if stubborn {
            ": >term"
        } else {
            ": >term; rm -f alive; exit 0"
        };
        // The sleeps get no socket, so only the shell holds the port, and
        // `wait` returns as soon as a trapped signal arrives.
        let script = format!(
            "cd '{}' || exit 1\n\
             trap '{on_term}' TERM\n\
             : >alive\n\
             i=0\n\
             while [ $i -lt 120 ]; do i=$((i + 1)); sleep 1 </dev/null & wait $!; done\n",
            dir.display()
        );
        let child = Command::new(sh())
            .args(["-c", &script])
            .stdin(OwnedFd::from(listener))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let holder = Self { child, port, dir };
        holder.await_ready();
        holder
    }

    /// Poll until the trap is installed, so a signal cannot beat it.
    fn await_ready(&self) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !self.dir.join("alive").exists() {
            assert!(Instant::now() < deadline, "holder never started");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn got_term(&self) -> bool {
        self.dir.join("term").exists()
    }

    /// An `ss` that reports this holder listening, with its PID, while
    /// it runs (as long as its `alive` file exists).
    fn ss(&self, bin: &Bin) -> PathBuf {
        let alive = self.dir.join("alive");
        bin.script(
            "ss",
            &format!(
                "[ -e '{alive}' ] || exit 0\n\
                 case \" $* \" in\n\
                 *' -p '*) echo 'LISTEN 0 1 127.0.0.1:{port} 0.0.0.0:* users:((\"sh\",pid={pid},fd=0))' ;;\n\
                 *) echo 'LISTEN 0 1 127.0.0.1:{port} 0.0.0.0:*' ;;\n\
                 esac\n",
                alive = alive.display(),
                port = self.port,
                pid = self.pid()
            ),
        )
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

const QUICK: Reaping = Reaping {
    attempts: 40,
    delay: Duration::from_millis(50),
};

const FEW: Reaping = Reaping {
    attempts: 2,
    delay: Duration::from_millis(50),
};

/// Fake inspectors in a fixture directory. `ss` logs its arguments to
/// `ss-log` and answers per `mode`: `listener`, `empty`, `owners-fail`,
/// `owners-empty`, `fail`, or `exit3`. Its owner line lists processes
/// sharing one socket, repeated on an IPv6 line like a prefork server,
/// plus one whose name tries to smuggle `pid=1`. `lsof` records that it
/// ran and prints a listener (PID 777), or follows `lsof_body` when given.
struct Fakes {
    bin: Bin,
}

impl Fakes {
    fn new(name: &str) -> Self {
        Self {
            bin: Bin::new(name),
        }
    }

    fn ss(&self, mode: &str) -> PathBuf {
        let log = self.bin.root.join("ss-log");
        let ss = self.bin.script(
            "ss",
            &format!(
                "printf '%s\\n' \"$*\" >>'{log}'\n\
                 case {mode} in\n\
                 fail) exit 1 ;;\n\
                 exit3) exit 3 ;;\n\
                 empty) exit 0 ;;\n\
                 owners-fail) case \" $* \" in *' -p '*) exit 1 ;; esac ;;\n\
                 owners-empty) case \" $* \" in *' -p '*) exit 0 ;; esac ;;\n\
                 esac\n\
                 case \" $* \" in\n\
                 *' -p '*)\n\
                 printf '%s\\n' 'LISTEN 0 1 127.0.0.1:8080 0.0.0.0:* users:((\"fixture\",pid=4243,fd=3),(\"fixture\",pid=4242,fd=3),(\"a\",pid=1,fd=3\",pid=4244,fd=5))'\n\
                 printf '%s\\n' 'LISTEN 0 1 [::1]:8080 [::]:* users:((\"fixture\",pid=4242,fd=4))' ;;\n\
                 *) printf '%s\\n' 'LISTEN 0 1 127.0.0.1:8080 0.0.0.0:*' ;;\n\
                 esac\n",
                log = log.display()
            ),
        );
        // The readiness probe ran the script once.
        let _ = fs::remove_file(&log);
        ss
    }

    fn lsof(&self, body: Option<&str>) -> PathBuf {
        let marker = self.bin.root.join("lsof-ran");
        let default = "case \" $* \" in\n\
                       *' -t '*) echo 777 ;;\n\
                       *) echo 'fixture 777 user 3u IPv4 TCP 127.0.0.1:8080 (LISTEN)' ;;\n\
                       esac\n";
        let lsof = self.bin.script(
            "lsof",
            &format!(": >'{}'\n{}", marker.display(), body.unwrap_or(default)),
        );
        let _ = fs::remove_file(&marker);
        lsof
    }

    fn ss_log(&self) -> String {
        fs::read_to_string(self.bin.root.join("ss-log")).unwrap_or_default()
    }

    fn lsof_ran(&self) -> bool {
        self.bin.root.join("lsof-ran").exists()
    }

    /// A candidate stock `lsof` whose replies distinguish batch and legacy argv.
    fn logged_lsof(&self, batch_reply: &str, single_reply: &str) -> Tools {
        let log = self.bin.root.join("lsof-log");
        let tools = self.tools(
            None,
            Some(Some(&format!(
                "printf '%s\\n' \"$*\" >>'{log}'\n\
                 case ${{2-}} in\n\
                 -a) {batch_reply} ;;\n\
                 *) {single_reply} ;;\n\
                 esac\n",
                log = log.display()
            ))),
        );
        let _ = fs::remove_file(&log);
        tools
    }

    fn lsof_log(&self) -> String {
        fs::read_to_string(self.bin.root.join("lsof-log")).unwrap_or_default()
    }

    fn tools(&self, ss: Option<&str>, lsof: Option<Option<&str>>) -> Tools {
        Tools {
            ss: ss.map(|mode| self.ss(mode)),
            lsof: lsof.map(|body| self.lsof(body)),
        }
    }

    /// A file that exists but cannot be run.
    fn plain(&self, name: &str) -> PathBuf {
        let path = self.bin.root.join(name);
        fs::write(&path, "").unwrap();
        path
    }
}

fn forward(port: u16) -> Vec<String> {
    vec!["-L".to_owned(), format!("127.0.0.1:{port}:127.0.0.1:80")]
}

fn occupied_by(result: Result<(), PortError>) -> Option<Inspector> {
    match result {
        Err(PortError::Occupied { inspector, .. }) => Some(inspector),
        _ => None,
    }
}

// ---- preflight

#[test]
fn an_occupied_port_is_refused_and_its_owner_left_alone() {
    let fakes = Fakes::new("listeners-occupied");
    let mut holder = Holder::new("listeners-occupied-holder");
    let tools = fakes.tools(Some("empty"), None);
    let text = preflight_argv(&forward(holder.port), &tools)
        .unwrap_err()
        .to_string();
    assert!(text.contains(&holder.port.to_string()), "{text}");
    assert!(text.contains("listener details"), "{text}");
    assert!(holder.alive(), "the preflight signalled the owner");
    assert!(!holder.got_term());
}

#[test]
fn a_free_port_passes() {
    let fakes = Fakes::new("listeners-free");
    let (_reserved, port) = reserved_port();
    let tools = fakes.tools(Some("empty"), None);
    assert_eq!(preflight_argv(&forward(port), &tools), Ok(()));
}

#[test]
fn remote_forwards_are_not_inspected() {
    let fakes = Fakes::new("listeners-remote");
    let tools = fakes.tools(Some("listener"), Some(None));
    let argv = ["-R".to_owned(), "127.0.0.1:9090:127.0.0.1:80".to_owned()];
    assert_eq!(preflight_argv(&argv, &tools), Ok(()));
    assert_eq!(fakes.ss_log(), "");
    assert!(!fakes.lsof_ran());
}

#[test]
fn every_local_forward_is_checked() {
    let fakes = Fakes::new("listeners-every");
    let tools = fakes.tools(Some("empty"), None);
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let mut argv = forward(first);
    argv.extend(forward(second));
    assert_eq!(preflight_argv(&argv, &tools), Ok(()));
    assert_eq!(
        fakes.ss_log(),
        format!("-H -ltn sport = :{first}\n-H -ltn sport = :{second}\n")
    );
}

#[test]
fn a_clear_lsof_batch_inspects_distinct_local_ports_in_one_call() {
    let fakes = Fakes::new("listeners-batch-free");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let mut argv = forward(first);
    argv.extend(["-R".to_owned(), "9090:127.0.0.1:80".to_owned()]);
    argv.extend(forward(second));

    assert_eq!(
        preflight_argv_with_batch(&argv, &tools, tools.lsof.as_deref()),
        Ok(())
    );
    assert_eq!(
        fakes.lsof_log(),
        format!("-nP -a -iTCP:{first},{second} -sTCP:LISTEN -Fpn\n")
    );
}

#[test]
fn a_clear_lsof_batch_still_reports_the_first_loopback_conflict() {
    let fakes = Fakes::new("listeners-batch-loopback");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let (_free, first) = reserved_port();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let later = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = occupied.local_addr().unwrap().port();
    let mut argv = forward(first);
    argv.extend(forward(second));
    argv.extend(forward(later.local_addr().unwrap().port()));

    assert_eq!(
        preflight_argv_with_batch(&argv, &tools, tools.lsof.as_deref()),
        Err(PortError::Occupied {
            port: second,
            inspector: Inspector::Connect,
            details: String::new(),
        })
    );
    assert_eq!(fakes.lsof_log().lines().count(), 1);
}

#[test]
fn an_ambiguous_lsof_batch_replays_the_legacy_diagnostics_in_order() {
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let mut argv = forward(first);
    argv.extend(forward(second));
    for reply in [
        "printf 'p777\\nn*:8080\\n'; exit 0",
        "printf 'unexpected stdout'; exit 1",
        "printf 'permission warning' >&2; exit 1",
        "printf '\\n' >&2; exit 1",
        "exit 0",
        "exit 2",
        "kill -TERM \"$$\"",
    ] {
        let fakes = Fakes::new("listeners-batch-ambiguous");
        let single =
            format!("case ${{2-}} in -iTCP:{second}) echo 'legacy listener' ;; *) exit 1 ;; esac");
        let tools = fakes.logged_lsof(reply, &single);

        assert_eq!(
            preflight_argv_with_batch(&argv, &tools, tools.lsof.as_deref()),
            Err(PortError::Occupied {
                port: second,
                inspector: Inspector::Lsof,
                details: "legacy listener".to_owned(),
            }),
            "{reply}"
        );
        assert_eq!(
            fakes.lsof_log(),
            format!(
                "-nP -a -iTCP:{first},{second} -sTCP:LISTEN -Fpn\n\
                 -nP -iTCP:{first} -sTCP:LISTEN\n-nP -iTCP:{second} -sTCP:LISTEN\n"
            ),
            "{reply}"
        );
    }
}

#[test]
fn lsof_batch_leaves_single_and_duplicate_ports_on_the_legacy_path() {
    let (_a, port) = reserved_port();
    let mut argv = forward(port);
    for count in [1, 2] {
        let fakes = Fakes::new("listeners-batch-single-or-repeat");
        let tools = fakes.logged_lsof("exit 2", "exit 1");
        assert_eq!(
            preflight_argv_with_batch(&argv, &tools, tools.lsof.as_deref()),
            Ok(())
        );
        assert_eq!(
            fakes.lsof_log(),
            format!("-nP -iTCP:{port} -sTCP:LISTEN\n").repeat(count)
        );
        argv.extend(forward(port));
    }
}

#[test]
fn lsof_batch_leaves_a_malformed_tail_behind_earlier_diagnostics() {
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    for tail in [
        vec!["-L".to_owned()],
        vec!["-L".to_owned(), "broken".to_owned()],
    ] {
        let mut argv = forward(first);
        argv.extend(forward(second));
        argv.extend(tail);
        let fakes = Fakes::new("listeners-batch-malformed");
        let tools = fakes.logged_lsof("exit 1", "echo 'legacy listener'");

        assert_eq!(
            preflight_argv_with_batch(&argv, &tools, tools.lsof.as_deref()),
            Err(PortError::Occupied {
                port: first,
                inspector: Inspector::Lsof,
                details: "legacy listener".to_owned(),
            })
        );
        assert_eq!(
            fakes.lsof_log(),
            format!("-nP -iTCP:{first} -sTCP:LISTEN\n")
        );
    }
}

#[test]
fn replacement_lsof_is_not_asked_to_batch_ports() {
    let fakes = Fakes::new("listeners-batch-override");
    let tools = fakes.logged_lsof("exit 2", "exit 1");
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let mut argv = forward(first);
    argv.extend(forward(second));

    assert_eq!(preflight_argv(&argv, &tools), Ok(()));
    assert_eq!(
        fakes.lsof_log(),
        format!("-nP -iTCP:{first} -sTCP:LISTEN\n-nP -iTCP:{second} -sTCP:LISTEN\n")
    );
}

// ---- start's batch across legs

fn spec(port: u16) -> String {
    format!("127.0.0.1:{port}:127.0.0.1:80")
}

/// The fake stands in for the stock path the platform gate selects.
fn fake_lsof(tools: &Tools) -> PathBuf {
    tools.lsof.clone().unwrap()
}

#[test]
fn a_clear_start_batch_asks_once_and_leaves_only_loopback_checks() {
    let fakes = Fakes::new("listeners-start-batch-free");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let specs = [spec(first), spec(second)];
    let clear = clear_batch_with_lsof(specs.iter().map(String::as_str), &fake_lsof(&tools));
    let check = Preflight {
        tools: &tools,
        clear: clear.as_ref(),
    };

    assert!(clear.is_some());
    assert_eq!(check.spec(&specs[0]), Ok(()));
    assert_eq!(check.argv(&forward(second)), Ok(()));
    assert_eq!(
        fakes.lsof_log(),
        format!("-nP -a -iTCP:{first},{second} -sTCP:LISTEN -Fpn\n"),
        "a leg ran its own inspector"
    );
}

#[test]
fn a_clear_start_batch_still_refuses_a_later_listener_by_loopback() {
    let fakes = Fakes::new("listeners-start-batch-loopback");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let (_free, first) = reserved_port();
    // The fake batch reports no match, as it would have for a listener
    // that appeared after the batch ran.
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = occupied.local_addr().unwrap().port();
    let clear = clear_batch_with_lsof(
        [spec(first), spec(port)].iter().map(String::as_str),
        &fake_lsof(&tools),
    )
    .unwrap();
    let check = Preflight {
        tools: &tools,
        clear: Some(&clear),
    };
    assert_eq!(
        check.spec(&spec(port)),
        Err(PortError::Occupied {
            port,
            inspector: Inspector::Connect,
            details: String::new(),
        })
    );
    assert_eq!(fakes.lsof_log().lines().count(), 1);
}

#[test]
fn an_ambiguous_start_batch_replays_the_per_port_diagnostics() {
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let specs = [spec(first), spec(second)];
    for reply in [
        "printf 'p777\\nn*:8080\\n'; exit 0",
        "printf 'unexpected stdout'; exit 1",
        "printf 'permission warning' >&2; exit 1",
        "exit 0",
        "exit 2",
        "kill -TERM \"$$\"",
    ] {
        let fakes = Fakes::new("listeners-start-batch-ambiguous");
        let single =
            format!("case ${{2-}} in -iTCP:{second}) echo 'legacy listener' ;; *) exit 1 ;; esac");
        let tools = fakes.logged_lsof(reply, &single);
        let clear = clear_batch_with_lsof(specs.iter().map(String::as_str), &fake_lsof(&tools));
        assert_eq!(clear, None, "{reply}");
        let check = Preflight {
            tools: &tools,
            clear: clear.as_ref(),
        };
        for spec in &specs {
            assert_eq!(check.spec(spec), preflight_spec(spec, &tools), "{reply}");
        }
        assert_eq!(
            check.spec(&specs[1]),
            Err(PortError::Occupied {
                port: second,
                inspector: Inspector::Lsof,
                details: "legacy listener".to_owned(),
            }),
            "{reply}"
        );
    }
}

#[test]
fn a_start_batch_leaves_single_duplicate_and_invalid_specs_alone() {
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    for specs in [
        vec![],
        vec![spec(first)],
        vec![spec(first), spec(first)],
        vec![spec(first), format!("0{first}:127.0.0.1:80")],
        vec![spec(first), spec(second), "broken".to_owned()],
    ] {
        let fakes = Fakes::new("listeners-start-batch-skip");
        let tools = fakes.logged_lsof("exit 1", "exit 1");
        let clear = clear_batch_with_lsof(specs.iter().map(String::as_str), &fake_lsof(&tools));
        assert_eq!(clear, None, "{specs:?}");
        assert_eq!(fakes.lsof_log(), "", "{specs:?}");
    }
}

#[test]
fn a_start_batch_needs_the_stock_macos_lsof_and_no_ss() {
    let ((_a, first), (_b, second)) = (reserved_port(), reserved_port());
    let specs = [spec(first), spec(second)];
    let fakes = Fakes::new("listeners-start-batch-gate");
    // A replacement lsof on PATH, or any ss, keeps the per-port path.
    let mut tools = fakes.logged_lsof("exit 1", "exit 1");
    assert_eq!(clear_batch(specs.iter().map(String::as_str), &tools), None);
    tools.ss = Some(fakes.ss("empty"));
    tools.lsof = Some(PathBuf::from(MACOS_LSOF));
    assert_eq!(clear_batch(specs.iter().map(String::as_str), &tools), None);
    assert_eq!(fakes.lsof_log(), "");
}

/// Off macOS, even the stock path never batches, so nothing runs it.
#[cfg(not(target_os = "macos"))]
#[test]
fn a_start_batch_never_runs_off_macos() {
    let tools = Tools {
        ss: None,
        lsof: Some(PathBuf::from(MACOS_LSOF)),
    };
    assert_eq!(tools.batch_lsof(), None);
    assert_eq!(
        clear_batch(["1024:h:1", "1025:h:1"].into_iter(), &tools),
        None
    );
}

#[test]
fn a_start_batch_keeps_each_legs_first_failure() {
    let fakes = Fakes::new("listeners-start-batch-order");
    let ((_a, free), (_b, uncovered)) = (reserved_port(), reserved_port());
    let single =
        format!("case ${{2-}} in -iTCP:{uncovered}) echo 'legacy listener' ;; *) exit 1 ;; esac");
    let tools = fakes.logged_lsof("exit 2", &single);
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = occupied.local_addr().unwrap().port();
    let clear = ClearPorts::assume([free, taken]);
    let check = Preflight {
        tools: &tools,
        clear: Some(&clear),
    };
    let argv = |parts: &[&[String]]| parts.concat();
    let broken = ["-L".to_owned(), "broken".to_owned()];
    let connect = Err(PortError::Occupied {
        port: taken,
        inspector: Inspector::Connect,
        details: String::new(),
    });

    assert_eq!(check.argv(&argv(&[&forward(taken), &broken])), connect);
    assert_eq!(
        check.argv(&argv(&[&forward(free), &broken, &forward(taken)])),
        Err(PortError::Unparsable)
    );
    assert_eq!(
        check.argv(&argv(&[
            &forward(free),
            &forward(taken),
            &["-L".to_owned()]
        ])),
        connect
    );
    assert_eq!(
        check.argv(&argv(&[&forward(uncovered), &forward(taken)])),
        Err(PortError::Occupied {
            port: uncovered,
            inspector: Inspector::Lsof,
            details: "legacy listener".to_owned(),
        })
    );
    assert_eq!(check.spec("broken"), Err(PortError::Unparsable));
    assert_eq!(
        fakes.lsof_log(),
        format!("-nP -iTCP:{uncovered} -sTCP:LISTEN\n"),
        "only the uncovered port is inspected, and never batched again"
    );
}

#[cfg(target_os = "macos")]
#[test]
fn stock_macos_lsof_start_batch_sees_a_later_listener() {
    let tools = Tools {
        ss: None,
        lsof: Some(PathBuf::from(MACOS_LSOF)),
    };
    let (_free, first) = reserved_port();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let specs = [spec(first), spec(occupied.local_addr().unwrap().port())];
    assert_eq!(clear_batch(specs.iter().map(String::as_str), &tools), None);
}

#[cfg(target_os = "macos")]
#[test]
fn stock_macos_lsof_keeps_the_diagnostic_for_a_later_listener() {
    let tools = Tools {
        ss: None,
        lsof: Some(PathBuf::from(MACOS_LSOF)),
    };
    let (_free, first) = reserved_port();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let second = occupied.local_addr().unwrap().port();
    let mut argv = forward(first);
    argv.extend(forward(second));

    let result = preflight_argv(&argv, &tools);
    assert!(
        matches!(result, Err(PortError::Occupied { port, inspector: Inspector::Lsof, .. }) if port == second),
        "stock lsof should see a listener even when it is not the first port: {result:?}"
    );
}

#[test]
fn an_argv_ending_in_dash_l_is_refused() {
    let argv = ["-N".to_owned(), "-L".to_owned()];
    let err = preflight_argv(&argv, &Tools::default()).unwrap_err();
    assert_eq!(err, PortError::TruncatedArgv);
    assert_eq!(
        err.to_string(),
        "SSH argv ends inside a local-forward option"
    );
}

#[test]
fn an_unparsable_forward_is_refused() {
    let err = preflight_spec("web:name:h:1", &Tools::default()).unwrap_err();
    assert_eq!(err.to_string(), "cannot parse local-forward port");
}

#[test]
fn ss_reports_the_listener_with_its_owners() {
    let fakes = Fakes::new("listeners-ss");
    let tools = fakes.tools(Some("listener"), Some(None));
    let err = preflight_port(8080, &tools).unwrap_err();
    assert_eq!(occupied_by(Err(err.clone())), Some(Inspector::Ss));
    let text = err.to_string();
    assert!(text.starts_with("local forward port 8080 already has a listener\n"));
    assert!(text.contains("listener details (ss):\n"), "{text}");
    assert!(text.contains("pid=4242"), "{text}");
    assert!(!fakes.lsof_ran(), "the preflight ran lsof");
}

#[test]
fn ss_without_owners_keeps_the_listener_line() {
    let fakes = Fakes::new("listeners-ss-owners-fail");
    let tools = fakes.tools(Some("owners-fail"), Some(None));
    let text = preflight_port(8080, &tools).unwrap_err().to_string();
    assert!(text.contains("LISTEN 0 1 127.0.0.1:8080"), "{text}");
    assert!(!text.contains("pid="), "{text}");
}

#[test]
fn an_empty_owner_answer_keeps_the_listener_line() {
    let fakes = Fakes::new("listeners-ss-owners-empty");
    let tools = fakes.tools(Some("owners-empty"), None);
    let text = preflight_port(8080, &tools).unwrap_err().to_string();
    assert!(
        text.ends_with("(ss):\nLISTEN 0 1 127.0.0.1:8080 0.0.0.0:*"),
        "{text}"
    );
}

#[test]
fn an_empty_ss_answer_is_confirmed_by_a_connection() {
    let fakes = Fakes::new("listeners-ss-empty");
    let tools = fakes.tools(Some("empty"), Some(None));
    let (_reserved, port) = reserved_port();
    assert_eq!(preflight_port(port, &tools), Ok(()));
    assert_eq!(fakes.ss_log(), format!("-H -ltn sport = :{port}\n"));
    assert!(!fakes.lsof_ran());
}

#[test]
fn a_connection_catches_a_listener_ss_missed() {
    let fakes = Fakes::new("listeners-ss-hidden");
    let tools = fakes.tools(Some("empty"), Some(None));
    let holder = Holder::new("listeners-ss-hidden-holder");
    let err = preflight_port(holder.port, &tools).unwrap_err();
    assert_eq!(occupied_by(Err(err.clone())), Some(Inspector::Connect));
    assert!(
        err.to_string()
            .ends_with("listener details (connect): loopback connection succeeded")
    );
}

#[test]
fn ss_is_queried_with_the_decimal_port() {
    let fakes = Fakes::new("listeners-ss-zero");
    let tools = fakes.tools(Some("empty"), None);
    // OpenSSH accepts a zero-padded port; ss would read "02020" as octal.
    let _ = preflight_spec("02020:127.0.0.1:80", &tools);
    assert_eq!(fakes.ss_log(), "-H -ltn sport = :2020\n");
}

#[test]
fn a_failing_ss_falls_back_to_lsof() {
    let fakes = Fakes::new("listeners-ss-fails");
    let tools = fakes.tools(Some("fail"), Some(None));
    let err = preflight_port(8080, &tools).unwrap_err();
    assert_eq!(fakes.ss_log(), "-H -ltn sport = :8080\n", "ss went first");
    assert_eq!(occupied_by(Err(err.clone())), Some(Inspector::Lsof));
    assert!(
        err.to_string()
            .contains("listener details (lsof):\nfixture 777")
    );
}

#[test]
fn a_failing_ss_without_lsof_fails_closed() {
    let fakes = Fakes::new("listeners-ss-only");
    let tools = fakes.tools(Some("fail"), None);
    let err = preflight_port(8080, &tools).unwrap_err();
    assert_eq!(err, PortError::SsFailed(8080));
    assert_eq!(err.to_string(), "ss failed while checking local port 8080");
}

#[test]
fn an_ss_that_cannot_run_fails_closed() {
    let fakes = Fakes::new("listeners-ss-plain");
    let tools = Tools {
        ss: Some(fakes.plain("ss")),
        lsof: None,
    };
    assert_eq!(preflight_port(8080, &tools), Err(PortError::SsFailed(8080)));
}

#[test]
fn no_inspector_fails_closed() {
    let (_reserved, port) = reserved_port();
    let err = preflight_port(port, &Tools::default()).unwrap_err();
    assert_eq!(err, PortError::NoInspector);
    assert_eq!(
        err.to_string(),
        "lsof or ss is required to check local ports"
    );
}

#[test]
fn lsof_no_match_is_settled_by_a_connection() {
    let fakes = Fakes::new("listeners-lsof-no-match");
    let holder = Holder::new("listeners-lsof-no-match-holder");
    let tools = fakes.tools(None, Some(Some("exit 1\n")));
    let result = preflight_port(holder.port, &tools);
    assert_eq!(occupied_by(result), Some(Inspector::Connect));
}

#[test]
fn an_empty_lsof_success_is_settled_by_a_connection() {
    let fakes = Fakes::new("listeners-lsof-empty");
    let holder = Holder::new("listeners-lsof-empty-holder");
    let tools = fakes.tools(None, Some(Some("exit 0\n")));
    let result = preflight_port(holder.port, &tools);
    assert_eq!(occupied_by(result), Some(Inspector::Connect));
}

#[test]
fn an_lsof_warning_with_no_match_is_settled_by_a_connection() {
    let fakes = Fakes::new("listeners-lsof-warning-no-match");
    let holder = Holder::new("listeners-lsof-warning-no-match-holder");
    let tools = fakes.tools(None, Some(Some("echo warning >&2; exit 1\n")));
    let result = preflight_port(holder.port, &tools);
    assert_eq!(occupied_by(result), Some(Inspector::Connect));
}

#[test]
fn lsof_silence_on_a_free_port_passes() {
    let fakes = Fakes::new("listeners-lsof-free");
    let (_reserved, port) = reserved_port();
    let tools = fakes.tools(None, Some(Some("exit 1\n")));
    assert_eq!(preflight_port(port, &tools), Ok(()));
}

#[test]
fn an_lsof_warning_with_success_is_its_report() {
    // Bash captured lsof's stderr with its stdout, so a warning on a
    // successful run reads as a listener.
    let fakes = Fakes::new("listeners-lsof-warning");
    let tools = fakes.tools(None, Some(Some("echo 'permission warning' >&2\n")));
    let text = preflight_port(8080, &tools).unwrap_err().to_string();
    assert!(
        text.ends_with("listener details (lsof):\npermission warning"),
        "{text}"
    );
}

#[test]
fn lsof_streams_are_kept_in_order() {
    let fakes = Fakes::new("listeners-lsof-order");
    let tools = fakes.tools(None, Some(Some("echo one; echo two >&2; echo three\n")));
    let text = preflight_port(8080, &tools).unwrap_err().to_string();
    assert!(text.ends_with(":\none\ntwo\nthree"), "{text}");
}

#[test]
fn a_failing_lsof_fails_closed() {
    let fakes = Fakes::new("listeners-lsof-fails");
    let tools = fakes.tools(None, Some(Some("exit 2\n")));
    let err = preflight_port(8080, &tools).unwrap_err();
    assert_eq!(err, PortError::LsofFailed(8080));
    assert_eq!(
        err.to_string(),
        "lsof failed while checking local port 8080"
    );
}

#[test]
fn an_lsof_that_cannot_run_fails_closed() {
    let fakes = Fakes::new("listeners-lsof-plain");
    let tools = Tools {
        ss: None,
        lsof: Some(fakes.plain("lsof")),
    };
    assert_eq!(
        preflight_port(8080, &tools),
        Err(PortError::LsofFailed(8080))
    );
}

// ---- listener PIDs

#[test]
fn ss_reports_every_pid_sharing_the_socket_once() {
    let fakes = Fakes::new("listeners-pids-ss");
    let tools = fakes.tools(Some("listener"), Some(None));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![4243, 4242, 4244]));
    assert_eq!(
        fakes.ss_log(),
        "-H -ltn sport = :8080\n-H -ltn -p sport = :8080\n"
    );
    assert!(!fakes.lsof_ran());
}

#[test]
fn a_free_port_skips_the_owner_scan() {
    let fakes = Fakes::new("listeners-pids-empty");
    let tools = fakes.tools(Some("empty"), Some(None));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![]));
    assert_eq!(fakes.ss_log(), "-H -ltn sport = :8080\n");
    assert!(!fakes.lsof_ran());
}

#[test]
fn an_empty_owner_scan_is_no_pids() {
    let fakes = Fakes::new("listeners-pids-owners-empty");
    let tools = fakes.tools(Some("owners-empty"), Some(None));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![]));
    assert!(!fakes.lsof_ran(), "a successful ss answer is final");
}

#[test]
fn a_failed_owner_scan_falls_back_to_lsof() {
    let fakes = Fakes::new("listeners-pids-owners-fail");
    let tools = fakes.tools(Some("owners-fail"), Some(None));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![777]));
}

#[test]
fn a_failing_ss_falls_back_to_lsof_pids() {
    let fakes = Fakes::new("listeners-pids-ss-fails");
    let tools = fakes.tools(Some("fail"), Some(None));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![777]));
}

#[test]
fn the_pid_lookup_queries_the_decimal_port() {
    let fakes = Fakes::new("listeners-pids-zero");
    let tools = fakes.tools(Some("listener"), None);
    let _ = listener_pids(local_forward_port("02020:h:1").unwrap(), &tools);
    assert_eq!(
        fakes.ss_log(),
        "-H -ltn sport = :2020\n-H -ltn -p sport = :2020\n"
    );
}

#[test]
fn lsof_pid_lines_are_read_strictly() {
    let fakes = Fakes::new("listeners-pids-lsof-lines");
    let body = "printf '12\\n 13\\n14x\\n+16\\n12\\n99999999999\\n15\\n'\n";
    let tools = fakes.tools(None, Some(Some(body)));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![12, 15]));
}

#[test]
fn lsof_no_match_is_no_pids() {
    let fakes = Fakes::new("listeners-pids-lsof-none");
    let tools = fakes.tools(None, Some(Some("exit 1\n")));
    assert_eq!(listener_pids(8080, &tools), Ok(vec![]));
}

#[test]
fn a_failing_ss_alone_keeps_its_status() {
    let fakes = Fakes::new("listeners-pids-ss-status");
    let tools = fakes.tools(Some("exit3"), None);
    let err = listener_pids(8080, &tools).unwrap_err();
    assert_eq!(
        err,
        InspectError::Ss {
            port: 8080,
            status: 3
        }
    );
    assert_eq!(
        err.to_string(),
        "ss failed while inspecting port 8080 (exit 3)"
    );
}

#[test]
fn an_ss_that_cannot_run_reports_status_126() {
    let fakes = Fakes::new("listeners-pids-ss-plain");
    let tools = Tools {
        ss: Some(fakes.plain("ss")),
        lsof: None,
    };
    assert_eq!(
        listener_pids(8080, &tools),
        Err(InspectError::Ss {
            port: 8080,
            status: 126
        })
    );
}

#[test]
fn a_failing_lsof_keeps_its_status() {
    let fakes = Fakes::new("listeners-pids-lsof-status");
    let tools = fakes.tools(None, Some(Some("exit 2\n")));
    let err = listener_pids(8080, &tools).unwrap_err();
    assert_eq!(
        err,
        InspectError::Lsof {
            port: 8080,
            status: 2
        }
    );
    assert_eq!(
        err.to_string(),
        "lsof failed while inspecting port 8080 (exit 2)"
    );
}

#[test]
fn a_killed_lsof_reports_its_signal_as_a_shell_would() {
    let fakes = Fakes::new("listeners-pids-lsof-killed");
    let tools = fakes.tools(None, Some(Some("kill -9 $$\n")));
    assert_eq!(
        listener_pids(8080, &tools),
        Err(InspectError::Lsof {
            port: 8080,
            status: 137
        })
    );
}

#[test]
fn no_inspector_cannot_list_pids() {
    let err = listener_pids(8080, &Tools::default()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot inspect port 8080 without lsof or ss"
    );
}

#[test]
fn the_host_inspectors_name_the_holder() {
    let holder = Holder::new("listeners-host-holder");
    let tools = Tools::from_env(&TrustContext::current());
    // Some hosts have no inspector, or one that cannot filter (busybox
    // lsof); this checks the real tools' output where they can answer.
    match listener_pids(holder.port, &tools) {
        Ok(pids) if !pids.is_empty() => assert_eq!(pids, [holder.pid()]),
        other => eprintln!("skipped: the host inspectors answered {other:?}"),
    }
}

#[test]
fn owner_entries_need_their_closing_parenthesis() {
    let line = r#"users:(("a",pid=11,fd=3),("x",pid=1,fd=3",pid=22,fd=5),("c",pid=33,fd=3))"#;
    assert_eq!(ss_owner_pids(line), [11, 22, 33]);
}

#[test]
fn incomplete_owner_entries_name_no_pid() {
    for broken in [",pid=5,fd=3", ",pid=,fd=3)", ",pid=5,fd=)", ",pid=5;fd=3)"] {
        assert_eq!(ss_owner_pids(broken), [] as [i32; 0], "{broken}");
    }
}

#[test]
fn an_oversized_owner_pid_is_skipped() {
    assert_eq!(ss_owner_pids(",pid=99999999999,fd=3),pid=7,fd=1)"), [7]);
}

#[test]
fn a_name_that_is_not_utf8_hides_no_later_owner() {
    let bytes = b"users:((\"a\",pid=11,fd=3),(\"\xff\",pid=22,fd=3),(\"c\",pid=33,fd=3))";
    assert_eq!(ss_owner_pids(&String::from_utf8_lossy(bytes)), [11, 22, 33]);
}

#[test]
fn pids_are_whole_decimal_numbers() {
    assert_eq!(pid("42"), Some(42));
    for bad in ["", "+5", "-5", " 5", "5x", "99999999999"] {
        assert_eq!(pid(bad), None, "{bad:?}");
    }
}

// ---- trusted inspectors

#[test]
fn inspectors_run_under_their_own_name() {
    // A multi-call binary (busybox, toybox) picks its tool by this name.
    // The shell stands in for an inspector under the name `sh`, which
    // every multi-call shell still answers to, unlike its absolute path;
    // `sh -c` with no further operand reports that name as `$0`.
    assert!(sh().is_absolute());
    let output = inspector(sh(), "sh")
        .args(["-c", "echo \"$0\""])
        .output()
        .unwrap();
    assert_eq!(String::from_utf8(output.stdout).unwrap(), "sh\n");
}

#[test]
fn only_trusted_inspectors_are_used() {
    crate::isolated_test!(only_trusted_inspectors_are_used, {
        let bin = Bin::new("listeners-trusted");
        bin.script("ss", "exit 0\n");
        let lsof = bin.script("lsof", "exit 0\n");
        crate::driver::tests::chmod(&lsof, 0o772);
        // SAFETY: the isolated child runs this one test on one thread.
        unsafe { std::env::set_var("PATH", &bin.root) };
        let tools = Tools::from_env(&bin.ctx);
        assert_eq!(tools.ss, Some(bin.root.join("ss")));
        assert_eq!(tools.lsof, None, "a group-writable lsof was trusted");
    });
}

// ---- /proc

#[test]
fn proc_tables_yield_listening_inodes_for_the_port() {
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:07E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n\
   1: 0100007F:07E4 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0\n\
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0\n";
    // 2020 is 07E4; established (01) and other-port sockets are skipped.
    assert_eq!(listening_inodes(table, 2020), ["111"]);
}

#[test]
fn proc_listen_state_is_read_in_either_case() {
    let row = "   0: 0100007F:07E4 00000000:0000 0a 00000000:00000000 00:00000000 00000000  1000        0 444 1 0\n";
    assert_eq!(listening_inodes(row, 2020), ["444"]);
}

#[test]
fn proc_rows_without_a_numeric_inode_are_skipped() {
    let rows = "   0: 0100007F:07E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 x5 1 0\n\
   1: 0100007F:07E4 00000000:0000 0A\n";
    assert_eq!(listening_inodes(rows, 2020), [] as [String; 0]);
}

#[test]
fn proc_ipv6_rows_are_read_alike() {
    let row = "   0: 00000000000000000000000001000000:07E4 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1 0\n";
    assert_eq!(listening_inodes(row, 2020), ["555"]);
}

/// Whether this host lets the test read listener ownership from `/proc`
/// (Android denies it).
fn proc_sees(holder: &Holder) -> bool {
    !proc_listener_pids(holder.port).is_empty()
}

#[test]
fn proc_finds_the_holder() {
    let holder = Holder::new("listeners-proc-holder");
    if !proc_sees(&holder) {
        eprintln!("skipped: /proc shows no listener owners here");
        return;
    }
    assert_eq!(proc_listener_pids(holder.port), [holder.pid()]);
}

#[test]
fn proc_finds_an_ipv6_holder() {
    // Calibrate on IPv4: where /proc shows its owner, it shows IPv6's too.
    if !proc_sees(&Holder::new("listeners-proc-v4-probe")) {
        eprintln!("skipped: /proc shows no listener owners here");
        return;
    }
    let Ok(listener) = TcpListener::bind("[::1]:0") else {
        eprintln!("skipped: no IPv6 loopback");
        return;
    };
    let holder = Holder::spawn("listeners-proc-v6-holder", listener, false);
    assert_eq!(proc_listener_pids(holder.port), [holder.pid()]);
}

#[test]
fn proc_finds_nothing_on_a_free_port() {
    let (_reserved, port) = reserved_port();
    assert_eq!(proc_listener_pids(port), [] as [i32; 0]);
}

// ---- reaping

#[test]
fn reaping_terminates_what_discovery_reports() {
    let mut holder = Holder::new("listeners-reap-term");
    let pid = holder.pid();
    let result = reap(
        || Ok::<_, ()>(if holder.alive() { vec![pid] } else { vec![] }),
        QUICK,
    );
    assert_eq!(result, Ok(()));
    assert!(holder.got_term());
    assert!(
        holder.child.wait().unwrap().success(),
        "SIGTERM should have been enough"
    );
}

#[test]
fn reaping_kills_what_ignores_sigterm() {
    let mut holder = Holder::stubborn("listeners-reap-kill");
    let pid = holder.pid();
    let result = reap(
        || Ok::<_, ()>(if holder.alive() { vec![pid] } else { vec![] }),
        FEW,
    );
    assert_eq!(result, Ok(()));
    assert!(holder.got_term(), "SIGTERM came first");
    assert!(!holder.alive());
}

#[test]
fn reaping_reports_survivors() {
    // No process has this PID, so signalling it does nothing.
    let ghost = i32::MAX;
    let once = Reaping {
        attempts: 1,
        delay: Duration::ZERO,
    };
    assert_eq!(
        reap(|| Ok::<_, ()>(vec![ghost]), once),
        Err(Reap::Survived(vec![ghost]))
    );
}

#[test]
fn reaping_stops_on_a_discovery_failure() {
    let mut calls = 0;
    let result = reap(
        || {
            calls += 1;
            Err::<Vec<i32>, _>("broken")
        },
        QUICK,
    );
    assert_eq!(result, Err(Reap::Inspect("broken")));
    assert_eq!(calls, 1);
}

#[test]
fn reaping_with_nothing_reported_signals_nothing() {
    let mut calls = 0;
    let result = reap(
        || {
            calls += 1;
            Ok::<_, ()>(vec![])
        },
        QUICK,
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 2, "one look, then the final sweep's look");
}

#[test]
fn process_group_pids_are_never_signalled() {
    let pids: Vec<i32> = signalable(&[0, -1, -42, 7, 1]).collect();
    assert_eq!(pids, [7, 1]);
}

// ---- eviction phases

/// A connection check that answers `answers` in turn, then refuses.
fn connections(answers: &[bool]) -> impl FnMut() -> bool + '_ {
    let mut answers = answers.iter();
    move || answers.next().copied().unwrap_or(false)
}

const NO_PROC: Option<fn() -> Vec<i32>> = None;
const GHOST: i32 = i32::MAX;

#[test]
fn a_port_refusing_connections_is_reclaimed() {
    let mut proc_ran = false;
    let result = reclaim(
        8080,
        FEW,
        || Ok(vec![]),
        Some(|| {
            proc_ran = true;
            vec![]
        }),
        connections(&[false]),
    );
    assert_eq!(result, Ok(()));
    assert!(!proc_ran, "/proc was read with nothing accepting");
}

#[test]
fn proc_reclaims_what_the_inspectors_missed() {
    let mut proc_ran = false;
    let result = reclaim(
        8080,
        FEW,
        || Ok(vec![]),
        Some(|| {
            proc_ran = true;
            vec![]
        }),
        connections(&[true, false]),
    );
    assert_eq!(result, Ok(()));
    assert!(proc_ran);
}

#[test]
fn inspector_survivors_are_reported() {
    let result = reclaim(8080, FEW, || Ok(vec![GHOST]), NO_PROC, connections(&[true]));
    assert_eq!(
        result,
        Err(EvictError::Survived {
            port: 8080,
            pids: vec![GHOST]
        })
    );
}

#[test]
fn inspector_survivors_stand_when_proc_sees_nothing() {
    let result = reclaim(
        8080,
        FEW,
        || Ok(vec![GHOST]),
        Some(Vec::new),
        connections(&[true, true]),
    );
    assert_eq!(
        result,
        Err(EvictError::Survived {
            port: 8080,
            pids: vec![GHOST]
        })
    );
}

#[test]
fn proc_survivors_are_reported_last() {
    let result = reclaim(
        8080,
        FEW,
        || Ok(vec![GHOST]),
        Some(|| vec![GHOST - 1]),
        connections(&[true, true]),
    );
    assert_eq!(
        result,
        Err(EvictError::Survived {
            port: 8080,
            pids: vec![GHOST - 1]
        })
    );
}

#[test]
fn an_unattributed_listener_names_the_inspector_failure() {
    let failure = InspectError::Lsof {
        port: 8080,
        status: 2,
    };
    let result = reclaim(
        8080,
        FEW,
        || Err(failure.clone()),
        NO_PROC,
        connections(&[true]),
    );
    let err = result.unwrap_err();
    assert_eq!(
        err,
        EvictError::NoVisiblePid {
            port: 8080,
            cause: Some(failure)
        }
    );
    assert_eq!(
        err.to_string(),
        "cannot reclaim port 8080 (listener has no visible PID): \
         lsof failed while inspecting port 8080 (exit 2)"
    );
}

#[test]
fn an_unattributed_listener_is_refused() {
    let result = reclaim(
        8080,
        FEW,
        || Ok(vec![]),
        Some(Vec::new),
        connections(&[true, true]),
    );
    let err = result.unwrap_err();
    assert_eq!(
        err,
        EvictError::NoVisiblePid {
            port: 8080,
            cause: None
        }
    );
    assert_eq!(
        err.to_string(),
        "cannot reclaim port 8080 (listener has no visible PID)"
    );
}

#[test]
fn survivors_are_listed_one_per_line() {
    let err = EvictError::Survived {
        port: 8080,
        pids: vec![4, 5],
    };
    assert_eq!(
        err.to_string(),
        "cannot reclaim port 8080 (PIDs still listening):\n4\n5"
    );
}

// ---- eviction

#[test]
fn a_clear_force_batch_inspects_eight_local_ports_twice() {
    let fakes = Fakes::new("listeners-force-batch-clear");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let ports: [_; 8] = std::array::from_fn(|_| reserved_port());
    let specs = ports
        .iter()
        .map(|(_, port)| format!("{port}:h:1"))
        .collect::<Vec<_>>();

    assert!(clear_evict_batch_with_lsof(
        specs.iter().map(String::as_str),
        tools.lsof.as_deref().unwrap()
    ));
    let order = ports
        .iter()
        .map(|(_, port)| port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        fakes.lsof_log(),
        format!("-nP -a -iTCP:{order} -sTCP:LISTEN -Fpn\n").repeat(2)
    );
}

#[test]
fn an_inconclusive_first_force_scan_cannot_skip_eviction() {
    let ((_one, first), (_two, second)) = (reserved_port(), reserved_port());
    let specs = [first, second].map(|port| format!("{port}:h:1"));
    for reply in [
        "printf 'invalid stdout'; exit 1",
        "printf 'permissions warning' >&2; exit 1",
        "exit 0",
        "exit 2",
        "kill -TERM \"$$\"",
    ] {
        let fakes = Fakes::new("listeners-force-batch-inconclusive");
        let tools = fakes.logged_lsof(reply, "exit 2");
        assert!(
            !clear_evict_batch_with_lsof(
                specs.iter().map(String::as_str),
                tools.lsof.as_deref().unwrap()
            ),
            "{reply}"
        );
        assert_eq!(fakes.lsof_log().lines().count(), 1, "{reply}");
    }
}

#[test]
fn an_owner_seen_on_the_second_force_scan_needs_individual_eviction() {
    let fakes = Fakes::new("listeners-force-batch-late");
    let mut holder = Holder::new("listeners-force-batch-late-holder");
    let (_guard, first) = reserved_port();
    let specs = [first, holder.port].map(|port| format!("{port}:h:1"));
    let marker = fakes.bin.root.join("first-batch");
    let tools = fakes.logged_lsof(
        &format!(
            "test -e '{marker}' || {{ : >'{marker}'; exit 1; }}; printf 'p{pid}\\nn*:{port}\\n'",
            marker = marker.display(),
            pid = holder.pid(),
            port = holder.port
        ),
        "exit 2",
    );

    assert!(!clear_evict_batch_with_lsof(
        specs.iter().map(String::as_str),
        tools.lsof.as_deref().unwrap()
    ));
    assert_eq!(fakes.lsof_log().lines().count(), 2);
    assert!(holder.alive());
    assert!(!holder.got_term(), "batch output is not signal authority");
}

#[test]
fn loopback_can_disprove_two_clear_force_scans() {
    let fakes = Fakes::new("listeners-force-batch-loopback");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    let (_guard, first) = reserved_port();
    let occupied = TcpListener::bind("127.0.0.1:0").unwrap();
    let specs = [first, occupied.local_addr().unwrap().port()].map(|port| format!("{port}:h:1"));

    assert!(!clear_evict_batch_with_lsof(
        specs.iter().map(String::as_str),
        tools.lsof.as_deref().unwrap()
    ));
    assert_eq!(fakes.lsof_log().lines().count(), 2);
}

#[test]
fn incomplete_or_repeated_force_ports_leave_eviction_untouched() {
    let fakes = Fakes::new("listeners-force-batch-unsuitable");
    let tools = fakes.logged_lsof("exit 1", "exit 2");
    for specs in [
        &[][..],
        &["8000:h:1"][..],
        &["8000:h:1", "08000:h:2"],
        &["8000:h:1", "broken"],
    ] {
        assert!(!clear_evict_batch_with_lsof(
            specs.iter().copied(),
            tools.lsof.as_deref().unwrap()
        ));
    }
    assert_eq!(fakes.lsof_log(), "");
}

#[test]
fn replacement_lsof_is_not_asked_to_batch_force_ports() {
    let fakes = Fakes::new("listeners-force-batch-override");
    let tools = fakes.logged_lsof("exit 1", "exit 2");

    assert!(!clear_evict_batch(
        ["8000:h:1", "8001:h:1"].into_iter(),
        &tools
    ));
    assert_eq!(fakes.lsof_log(), "");
}

#[cfg(target_os = "macos")]
#[test]
fn stock_macos_lsof_can_batch_clear_force_ports() {
    let tools = Tools {
        ss: None,
        lsof: Some(PathBuf::from(MACOS_LSOF)),
    };
    let ((_one, first), (_two, second)) = (reserved_port(), reserved_port());
    let specs = [first, second].map(|port| format!("{port}:h:1"));

    assert!(clear_evict_batch(specs.iter().map(String::as_str), &tools));
}

#[test]
fn eviction_terminates_a_residual_listener() {
    let fakes = Fakes::new("listeners-evict");
    let mut holder = Holder::new("listeners-evict-holder");
    let tools = Tools {
        ss: Some(holder.ss(&fakes.bin)),
        lsof: None,
    };
    let spec = format!("127.0.0.1:{}:127.0.0.1:80", holder.port);
    assert_eq!(evict(&spec, QUICK, &tools), Ok(()));
    assert!(holder.got_term());
    assert!(holder.child.wait().unwrap().success(), "SIGKILL was needed");
    assert!(!accepts(holder.port, PREFLIGHT_PROBE));
}

#[test]
fn eviction_kills_a_listener_that_ignores_sigterm() {
    let fakes = Fakes::new("listeners-evict-stubborn");
    let mut holder = Holder::stubborn("listeners-evict-stubborn-holder");
    let tools = Tools {
        ss: Some(holder.ss(&fakes.bin)),
        lsof: None,
    };
    let spec = format!("{}:127.0.0.1:80", holder.port);
    assert_eq!(evict(&spec, FEW, &tools), Ok(()));
    assert!(holder.got_term(), "SIGTERM came first");
    assert!(!holder.alive());
}

#[test]
fn eviction_of_a_free_port_succeeds() {
    let fakes = Fakes::new("listeners-evict-free");
    let (_reserved, port) = reserved_port();
    let tools = fakes.tools(Some("empty"), None);
    assert_eq!(
        evict(&format!("{port}:127.0.0.1:80"), QUICK, &tools),
        Ok(())
    );
}

#[test]
fn eviction_of_an_unparsable_forward_fails() {
    let err = evict("web:name:h:1", QUICK, &Tools::default()).unwrap_err();
    assert_eq!(err, EvictError::Unparsable);
    assert_eq!(err.to_string(), "cannot parse local-forward port");
}

#[test]
fn eviction_without_inspectors_falls_back_to_proc() {
    let mut holder = Holder::new("listeners-evict-proc-holder");
    let visible = proc_sees(&holder);
    let spec = format!("{}:127.0.0.1:80", holder.port);
    let result = evict(&spec, QUICK, &Tools::default());
    if visible {
        assert_eq!(result, Ok(()));
        assert!(!holder.alive());
    } else {
        // Nothing can attribute the listener (macOS has no /proc, Android
        // hides owners), so the rebuild must not run into a bind conflict,
        // and nothing is signalled.
        assert!(
            matches!(result, Err(EvictError::NoVisiblePid { .. })),
            "{result:?}"
        );
        assert!(holder.alive());
    }
}
