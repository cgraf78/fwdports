//! Listener preflight and eviction tests, including `test/ssh-driver-test`
//! `local_port_conflict_case`, `remote_port_no_preflight_case`,
//! `lsof_visibility_fallback_case`, the `ss_*` cases, and
//! `proc_leading_zero_port_case`, and `test/cli-integration-test`'s
//! residual-listener and `/proc` discovery cases (eviction half).

use super::*;
use crate::driver::tests::Bin;
use std::net::TcpListener;
use std::process::Child;

/// A process holding a listening socket on loopback: `sleep`, given the
/// socket as its standard input. Every other descriptor of the test
/// process closes on exec, so no other test's socket leaks into it.
struct Holder {
    child: Child,
    port: u16,
}

impl Holder {
    fn new() -> Self {
        Self::spawn("exec sleep 300")
    }

    /// A holder that ignores SIGTERM (ignored signals survive exec).
    fn stubborn() -> Self {
        Self::spawn("trap '' TERM; exec sleep 300")
    }

    fn spawn(script: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(OwnedFd::from(listener))
            .spawn()
            .unwrap();
        Self { child, port }
    }

    fn pid(&self) -> i32 {
        self.child.id() as i32
    }

    fn alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }
}

impl Drop for Holder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// A loopback port nothing listens on (it was free a moment ago).
fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

const QUICK: Reaping = Reaping {
    attempts: 40,
    delay: Duration::from_millis(50),
};

/// Fake inspectors in a fixture directory. `ss` logs its arguments to
/// `ss-log` and answers per `mode`: `listener`, `empty`, `owners-fail`,
/// `fail`, or `exit3`. Its owner line lists processes sharing one socket,
/// repeated on an IPv6 line like a prefork server, plus one whose name
/// tries to smuggle `pid=1`. `lsof` records that it ran and prints a
/// listener (PID 777), or follows `lsof_body` when given.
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

    fn tools(&self, ss: Option<&str>, lsof: Option<Option<&str>>) -> Tools {
        Tools {
            ss: ss.map(|mode| self.ss(mode)),
            lsof: lsof.map(|body| self.lsof(body)),
        }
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
    let mut holder = Holder::new();
    let err = preflight_argv(&forward(holder.port), &Tools::from_env()).unwrap_err();
    let text = err.to_string();
    assert!(text.contains(&holder.port.to_string()), "{text}");
    assert!(text.contains("listener details"), "{text}");
    assert!(holder.alive(), "the preflight signalled the owner");
}

#[test]
fn a_free_port_passes() {
    let port = free_port();
    assert_eq!(preflight_argv(&forward(port), &Tools::from_env()), Ok(()));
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
    let (first, second) = (free_port(), free_port());
    let mut argv = forward(first);
    argv.extend(forward(second));
    assert_eq!(preflight_argv(&argv, &tools), Ok(()));
    assert_eq!(
        fakes.ss_log(),
        format!("-H -ltn sport = :{first}\n-H -ltn sport = :{second}\n")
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
    let port = free_port();
    assert_eq!(preflight_port(port, &tools), Ok(()));
    assert_eq!(fakes.ss_log(), format!("-H -ltn sport = :{port}\n"));
    assert!(!fakes.lsof_ran());
}

#[test]
fn a_connection_catches_a_listener_ss_missed() {
    let fakes = Fakes::new("listeners-ss-hidden");
    let tools = fakes.tools(Some("empty"), Some(None));
    let holder = Holder::new();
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
fn no_inspector_fails_closed() {
    let err = preflight_port(free_port(), &Tools::default()).unwrap_err();
    assert_eq!(err, PortError::NoInspector);
    assert_eq!(
        err.to_string(),
        "lsof or ss is required to check local ports"
    );
}

#[test]
fn lsof_silence_is_settled_by_a_connection() {
    let fakes = Fakes::new("listeners-lsof-silent");
    let holder = Holder::new();
    for body in ["exit 1\n", "exit 0\n", "echo warning >&2; exit 1\n"] {
        let tools = fakes.tools(None, Some(Some(body)));
        let result = preflight_port(holder.port, &tools);
        assert_eq!(occupied_by(result), Some(Inspector::Connect), "{body}");
    }
}

#[test]
fn lsof_silence_on_a_free_port_passes() {
    let fakes = Fakes::new("listeners-lsof-free");
    let tools = fakes.tools(None, Some(Some("exit 1\n")));
    assert_eq!(preflight_port(free_port(), &tools), Ok(()));
}

#[test]
fn an_lsof_warning_with_success_is_its_report() {
    // Bash captured lsof's stderr with its stdout, so a warning on a
    // successful run reads as a listener.
    let fakes = Fakes::new("listeners-lsof-warning");
    let tools = fakes.tools(None, Some(Some("echo 'permission warning' >&2\n")));
    let text = preflight_port(free_port(), &tools).unwrap_err().to_string();
    assert!(
        text.ends_with("listener details (lsof):\npermission warning"),
        "{text}"
    );
}

#[test]
fn lsof_streams_are_kept_in_order() {
    let fakes = Fakes::new("listeners-lsof-order");
    let tools = fakes.tools(None, Some(Some("echo one; echo two >&2; echo three\n")));
    let text = preflight_port(free_port(), &tools).unwrap_err().to_string();
    assert!(text.ends_with(":\none\ntwo\nthree"), "{text}");
}

#[test]
fn a_failing_lsof_fails_closed() {
    let fakes = Fakes::new("listeners-lsof-fails");
    let tools = fakes.tools(None, Some(Some("exit 2\n")));
    let err = preflight_port(free_port(), &tools).unwrap_err();
    assert!(matches!(err, PortError::LsofFailed(_)), "{err:?}");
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
fn lsof_pid_lines_are_read_strictly() {
    let fakes = Fakes::new("listeners-pids-lsof-lines");
    let body = "printf '12\\n 13\\n14x\\n12\\n99999999999\\n15\\n'\n";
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
    for (mode, status) in [("fail", 1), ("exit3", 3)] {
        let tools = fakes.tools(Some(mode), None);
        let err = listener_pids(8080, &tools).unwrap_err();
        assert_eq!(err, InspectError::Ss { port: 8080, status });
        assert_eq!(
            err.to_string(),
            format!("ss failed while inspecting port 8080 (exit {status})")
        );
    }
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
fn no_inspector_cannot_list_pids() {
    let err = listener_pids(8080, &Tools::default()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot inspect port 8080 without lsof or ss"
    );
}

#[test]
fn the_real_inspectors_find_a_holder() {
    let holder = Holder::new();
    let pids = listener_pids(holder.port, &Tools::from_env()).unwrap();
    assert_eq!(pids, [holder.pid()]);
}

#[test]
fn owner_entries_need_their_closing_parenthesis() {
    let line = r#"users:(("a",pid=11,fd=3),("x",pid=1,fd=3",pid=22,fd=5),("c",pid=33,fd=3))"#;
    assert_eq!(ss_owner_pids(line), [11, 22, 33]);
    for broken in [",pid=5,fd=3", ",pid=,fd=3)", ",pid=5,fd=)", ",pid=5;fd=3)"] {
        assert_eq!(ss_owner_pids(broken), [] as [i32; 0], "{broken}");
    }
    assert_eq!(ss_owner_pids(",pid=99999999999,fd=3),pid=7,fd=1)"), [7]);
}

#[test]
fn a_name_that_is_not_utf8_hides_no_later_owner() {
    let bytes = b"users:((\"a\",pid=11,fd=3),(\"\xff\",pid=22,fd=3),(\"c\",pid=33,fd=3))";
    assert_eq!(ss_owner_pids(&String::from_utf8_lossy(bytes)), [11, 22, 33]);
}

// ---- /proc

#[test]
fn proc_tables_yield_listening_inodes_for_the_port() {
    let table = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 0100007F:07E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 111 1 0\n\
   1: 0100007F:07E4 0100007F:9C40 01 00000000:00000000 00:00000000 00000000  1000        0 222 1 0\n\
   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 333 1 0\n\
   3: 0100007F:07E4 00000000:0000 0a 00000000:00000000 00:00000000 00000000  1000        0 444 1 0\n\
   4: 0100007F:07E4 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 x5 1 0\n\
   5: 0100007F:07E4 00000000:0000 0A\n";
    // 2020 is 07E4; established (01) and other-port sockets are skipped.
    assert_eq!(listening_inodes(table, 2020), ["111", "444"]);
    let v6 = "   0: 00000000000000000000000001000000:07E4 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 555 1 0\n";
    assert_eq!(listening_inodes(v6, 2020), ["555"]);
}

#[cfg(target_os = "linux")]
#[test]
fn proc_finds_the_holder_and_nothing_on_a_free_port() {
    let holder = Holder::new();
    assert_eq!(proc_listener_pids(holder.port), [holder.pid()]);
    assert_eq!(proc_listener_pids(free_port()), [] as [i32; 0]);
}

// ---- reaping

#[test]
fn reaping_terminates_what_discovery_reports() {
    let mut holder = Holder::new();
    let pid = holder.pid();
    let mut rounds = 0;
    let result = reap(
        || {
            rounds += 1;
            let alive = holder.alive();
            Ok::<_, ()>(if alive { vec![pid] } else { vec![] })
        },
        QUICK,
    );
    assert_eq!(result, Ok(()));
    assert!(!holder.alive());
    assert!(rounds < 40, "SIGTERM should have been enough");
}

#[test]
fn reaping_kills_what_ignores_sigterm() {
    let mut holder = Holder::stubborn();
    let pid = holder.pid();
    let few = Reaping {
        attempts: 2,
        delay: Duration::from_millis(50),
    };
    let result = reap(
        || Ok::<_, ()>(if holder.alive() { vec![pid] } else { vec![] }),
        few,
    );
    assert_eq!(result, Ok(()));
    assert!(!holder.alive());
}

#[test]
fn reaping_reports_survivors() {
    // No process has this PID, so signalling it does nothing.
    let ghost = i32::MAX;
    let few = Reaping {
        attempts: 1,
        delay: Duration::ZERO,
    };
    assert_eq!(
        reap(|| Ok::<_, ()>(vec![ghost]), few),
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

// ---- eviction

#[test]
fn eviction_reclaims_a_residual_listener() {
    let mut holder = Holder::new();
    let spec = format!("127.0.0.1:{}:127.0.0.1:80", holder.port);
    assert_eq!(evict(&spec, QUICK, &Tools::from_env()), Ok(()));
    assert!(!holder.alive());
    assert!(!accepts(holder.port, PREFLIGHT_PROBE));
}

#[test]
fn eviction_reclaims_a_listener_that_ignores_sigterm() {
    let mut holder = Holder::stubborn();
    let spec = format!("{}:127.0.0.1:80", holder.port);
    let few = Reaping {
        attempts: 2,
        delay: Duration::from_millis(50),
    };
    assert_eq!(evict(&spec, few, &Tools::from_env()), Ok(()));
    assert!(!holder.alive());
}

#[test]
fn eviction_of_a_free_port_succeeds() {
    let spec = format!("{}:127.0.0.1:80", free_port());
    assert_eq!(evict(&spec, QUICK, &Tools::from_env()), Ok(()));
}

#[test]
fn eviction_of_an_unparsable_forward_fails() {
    assert_eq!(
        evict("web:name:h:1", QUICK, &Tools::default()),
        Err(EvictError::Unparsable)
    );
}

#[test]
fn eviction_without_inspectors_falls_back_to_proc() {
    let mut holder = Holder::new();
    let spec = format!("{}:127.0.0.1:80", holder.port);
    let result = evict(&spec, QUICK, &Tools::default());
    if cfg!(target_os = "linux") {
        assert_eq!(result, Ok(()));
        assert!(!holder.alive());
    } else {
        // Nothing can attribute the listener, so the rebuild must not run
        // into a bind conflict, and nothing is signalled.
        assert_eq!(result, Err(EvictError::NoVisiblePid(holder.port)));
        assert!(holder.alive());
    }
}

#[test]
fn a_failed_eviction_names_survivors_when_any_were_seen() {
    assert_eq!(
        failure(8080, Some(Reap::<()>::Survived(vec![4]))),
        EvictError::Survived {
            port: 8080,
            pids: vec![4]
        }
    );
    for reaped in [None, Some(Reap::Inspect(()))] {
        assert_eq!(failure(8080, reaped), EvictError::NoVisiblePid(8080));
    }
}

#[test]
fn eviction_diagnostics_have_their_bash_wording() {
    assert_eq!(
        EvictError::NoVisiblePid(8080).to_string(),
        "cannot reclaim port 8080 (listener has no visible PID)"
    );
    assert_eq!(
        EvictError::Survived {
            port: 8080,
            pids: vec![4, 5]
        }
        .to_string(),
        "cannot reclaim port 8080 (PIDs still listening):\n4\n5"
    );
}
