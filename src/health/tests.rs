use super::*;
use std::cell::RefCell;
use std::net::TcpListener;

const HEADER: &str =
    "version\t1\ngeneration\tgeneration.example\ntarget\tnone\nprofile\tdemo\nleg\tweb\tssh\n";

const PACE: Pace = Pace {
    tick: Duration::from_secs(1),
    interval: Duration::from_secs(30),
};

/// Run the manifest's checks, answering the Nth connection with
/// `results[N]` (the last repeating), and return the outcome and the
/// connections made.
fn run(manifest: &str, results: &[Probe]) -> (Probe, Vec<(String, u16)>) {
    let calls = RefCell::new(Vec::new());
    let mut checks = Checks::parse(manifest.as_bytes());
    let outcome = checks.run_with(Duration::ZERO, PACE, |host, port, _| {
        let mut calls = calls.borrow_mut();
        calls.push((host.to_owned(), port));
        results[(calls.len() - 1).min(results.len() - 1)]
    });
    (outcome, calls.into_inner())
}

fn check(fields: &str) -> String {
    format!("{HEADER}check\t{fields}\n")
}

// backoff

#[test]
fn backoff_doubles_to_a_thirty_tick_cap() {
    let sequence: Vec<u32> = [0, 1, 2, 3, 4, 5, 6, 20].map(backoff).to_vec();
    assert_eq!(sequence, [1, 2, 4, 8, 16, 30, 30, 30]);
}

#[test]
fn backoff_for_huge_failure_counts_stays_capped() {
    assert_eq!(backoff(u32::MAX), MAX_BACKOFF);
}

// manifest checks

#[test]
fn passing_check_passes() {
    let (outcome, calls) = run(&check("web\ttcp\t127.0.0.1\t8080\tweb"), &[Probe::Passing]);
    assert_eq!(outcome, Probe::Passing);
    assert_eq!(calls, [("127.0.0.1".to_owned(), 8080)]);
}

#[test]
fn failing_check_fails() {
    let (outcome, _) = run(&check("web\ttcp\t127.0.0.1\t8080\tweb"), &[Probe::Failing]);
    assert_eq!(outcome, Probe::Failing);
}

#[test]
fn passing_then_failing_check_fails() {
    let manifest =
        format!("{HEADER}check\tweb\ttcp\t127.0.0.1\t1\ta\ncheck\tweb\ttcp\t127.0.0.1\t2\tb\n");
    let (outcome, _) = run(&manifest, &[Probe::Passing, Probe::Failing]);
    assert_eq!(outcome, Probe::Failing);
}

#[test]
fn every_check_runs_after_one_fails() {
    let manifest =
        format!("{HEADER}check\tweb\ttcp\t127.0.0.1\t1\ta\ncheck\tweb\ttcp\t127.0.0.1\t2\tb\n");
    let (_, calls) = run(&manifest, &[Probe::Failing]);
    assert_eq!(calls.len(), 2);
}

#[test]
fn loopback_check_is_probed() {
    let (outcome, calls) = run(
        &check("web\tloopback\t127.0.0.1\t9\tweb"),
        &[Probe::Passing],
    );
    assert_eq!(outcome, Probe::Passing);
    assert_eq!(calls.len(), 1);
}

#[test]
fn manifest_without_checks_is_undeclared() {
    let (outcome, calls) = run(HEADER, &[Probe::Passing]);
    assert_eq!(outcome, Probe::Undeclared);
    assert!(calls.is_empty());
}

#[test]
fn empty_manifest_is_undeclared() {
    assert_eq!(run("", &[Probe::Passing]).0, Probe::Undeclared);
}

#[test]
fn unknown_check_type_fails_without_probing() {
    let (outcome, calls) = run(&check("web\thttp\t127.0.0.1\t80\tweb"), &[Probe::Passing]);
    assert_eq!(outcome, Probe::Failing);
    assert!(calls.is_empty());
}

#[test]
fn check_with_an_extra_field_fails() {
    let (outcome, calls) = run(
        &check("web\ttcp\t127.0.0.1\t80\tweb\tmore"),
        &[Probe::Passing],
    );
    assert_eq!(outcome, Probe::Failing);
    assert!(calls.is_empty());
}

#[test]
fn check_without_a_port_fails() {
    let (outcome, calls) = run(&check("web\ttcp\t127.0.0.1"), &[Probe::Passing]);
    assert_eq!(outcome, Probe::Failing);
    assert!(calls.is_empty());
}

#[test]
fn non_numeric_port_fails() {
    assert_eq!(
        run(&check("web\ttcp\t127.0.0.1\thttp\tweb"), &[Probe::Passing]).0,
        Probe::Failing
    );
}

#[test]
fn port_beyond_65535_fails() {
    assert_eq!(
        run(&check("web\ttcp\t127.0.0.1\t65536\tweb"), &[Probe::Passing]).0,
        Probe::Failing
    );
}

#[test]
fn port_zero_fails() {
    assert_eq!(
        run(&check("web\ttcp\t127.0.0.1\t0\tweb"), &[Probe::Passing]).0,
        Probe::Failing
    );
}

#[test]
fn port_with_a_leading_zero_fails() {
    // The configuration grammar writes ports canonically; `nc` would have
    // read `080` as 80.
    assert_eq!(
        run(&check("web\ttcp\t127.0.0.1\t080\tweb"), &[Probe::Passing]).0,
        Probe::Failing
    );
}

#[test]
fn non_utf8_host_fails_without_probing() {
    let mut manifest = check("web\ttcp\tHOST\t80\tweb").into_bytes();
    let at = manifest.windows(4).position(|w| w == b"HOST").unwrap();
    manifest.splice(at..at + 4, [0xffu8, 0xfe]);
    let probed = RefCell::new(false);
    let outcome = Checks::parse(&manifest).run_with(Duration::ZERO, PACE, |_, _, _| {
        *probed.borrow_mut() = true;
        Probe::Passing
    });
    assert_eq!(outcome, Probe::Failing);
    assert!(!probed.into_inner());
}

#[test]
fn final_check_without_a_newline_is_run() {
    let manifest = format!("{HEADER}check\tweb\ttcp\t127.0.0.1\t8080\tweb");
    let (outcome, calls) = run(&manifest, &[Probe::Passing]);
    assert_eq!(outcome, Probe::Passing);
    assert_eq!(calls.len(), 1);
}

#[test]
fn check_split_by_a_tab_run_is_read_like_bash() {
    let (_, calls) = run(
        &check("web\t\ttcp\t127.0.0.1\t8080\tweb"),
        &[Probe::Passing],
    );
    assert_eq!(calls, [("127.0.0.1".to_owned(), 8080)]);
}

// TCP probe

#[test]
fn listening_port_passes() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_eq!(probe_tcp("127.0.0.1", port, Proof::Connect), Probe::Passing);
}

#[test]
fn refused_port_fails() {
    // Port 1 is privileged on Linux and never bound by these tests (they
    // take ephemeral ports), so no parallel test can claim it, and with
    // nothing listening the connection is refused at once. A socket bound
    // without listening would not do: macOS drops the SYN, so the probe
    // would only fail after its full timeout.
    assert_eq!(probe_tcp("127.0.0.1", 1, Proof::Connect), Probe::Failing);
}

#[test]
fn unresolvable_host_fails() {
    assert_eq!(
        probe_tcp("host.invalid", 80, Proof::Connect),
        Probe::Failing
    );
}

// per-check schedule

const TWO_CHECKS: &str = "check\tweb\ttcp\t127.0.0.1\t1\tup\n\
                          check\tweb\ttcp\t127.0.0.1\t2\tdown\n";

/// The seconds at which each port is probed when a round runs every second
/// and port 2 passes only outside `outage`.
fn rounds(end: u64, outage: std::ops::Range<u64>) -> [Vec<u64>; 2] {
    let mut checks = Checks::parse(TWO_CHECKS.as_bytes());
    let seen = RefCell::new([Vec::new(), Vec::new()]);
    for second in 0..=end {
        let now = Duration::from_secs(second);
        if second > 0 && checks.due(PACE) > now {
            continue;
        }
        checks.run_with(now, PACE, |_, port, _| {
            seen.borrow_mut()[usize::from(port) - 1].push(second);
            if port == 2 && outage.contains(&second) {
                Probe::Failing
            } else {
                Probe::Passing
            }
        });
    }
    seen.into_inner()
}

#[test]
fn a_failing_check_never_repeats_the_passing_one() {
    let [passing, failing] = rounds(120, 0..1000);
    assert_eq!(passing, [0, 30, 60, 90, 120]);
    assert_eq!(failing, (0..=120).collect::<Vec<_>>());
}

#[test]
fn a_long_failure_backs_off_to_the_interval_after_three_minutes() {
    let [passing, failing] = rounds(330, 0..1000);
    let quick: Vec<_> = (0..=180).collect();
    assert_eq!(failing[..181], quick[..]);
    assert_eq!(failing[181..], [182, 186, 194, 210, 240, 270, 300, 330]);
    // The passing check keeps its interval throughout.
    assert_eq!(passing, (0..=11).map(|n| n * 30).collect::<Vec<_>>());
}

#[test]
fn a_pass_restores_the_quick_checks_for_the_next_failure() {
    let mut checks = Checks::parse(check("web\ttcp\t127.0.0.1\t1\tup").as_bytes());
    let mut at = |second, result| {
        checks.run_with(Duration::from_secs(second), PACE, |_, _, _| result);
        checks.due(PACE)
    };
    at(0, Probe::Failing);
    assert_eq!(at(200, Probe::Failing), Duration::from_secs(202));
    assert_eq!(at(202, Probe::Failing), Duration::from_secs(206));
    assert_eq!(at(206, Probe::Passing), Duration::from_secs(236));
    assert_eq!(at(236, Probe::Failing), Duration::from_secs(236));
}

/// A listener whose first connection is handled by `serve`.
fn served(serve: impl FnOnce(std::net::TcpStream) + Send + 'static) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || serve(listener.accept().unwrap().0));
    port
}

#[test]
fn an_answer_passes_as_soon_as_it_arrives() {
    let port = served(|mut stream| {
        use std::io::Write as _;
        stream.write_all(b"SSH-2.0-test\r\n").unwrap();
        // Keep it open: the probe must not wait for the end.
        std::thread::park_timeout(ANSWER_TIMEOUT * 3);
    });
    let started = std::time::Instant::now();
    assert_eq!(probe_tcp("127.0.0.1", port, Proof::Answer), Probe::Passing);
    assert!(started.elapsed() < ANSWER_TIMEOUT);
}

#[test]
fn a_connection_that_stays_silent_proves_neither() {
    // Like ET without a network, this accepts and says nothing.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    assert_eq!(probe_tcp("127.0.0.1", port, Proof::Answer), Probe::Unknown);
    assert_eq!(probe_tcp("127.0.0.1", port, Proof::Connect), Probe::Passing);
}

#[test]
fn a_connection_closed_without_a_word_is_no_answer() {
    let port = served(drop);
    assert_eq!(probe_tcp("127.0.0.1", port, Proof::Answer), Probe::Unknown);
}

#[test]
fn only_a_stock_et_leg_has_to_answer() {
    let manifest = "leg\tweb\tet\nleg\tmail\tettun\nleg\tdb\tssh\n\
        check\tdb\ttcp\t127.0.0.1\t3\tdb\n\
        check\tmail\ttcp\t127.0.0.1\t2\tmail\n\
        check\tweb\ttcp\t127.0.0.1\t1\tweb\n";
    let asked = RefCell::new(Vec::new());
    Checks::parse(manifest.as_bytes()).run_with(Duration::ZERO, PACE, |_, port, proof| {
        asked.borrow_mut().push((port, proof));
        Probe::Passing
    });
    assert_eq!(
        asked.into_inner(),
        [(3, Proof::Connect), (2, Proof::Connect), (1, Proof::Answer)]
    );
}

#[test]
fn an_unanswered_check_is_unknown_unless_another_one_fails() {
    let unanswered = Checks::parse(TWO_CHECKS.as_bytes());
    let outcome = |mut checks: Checks, second: Probe| {
        checks.run_with(Duration::ZERO, PACE, |_, port, _| {
            if port == 1 { Probe::Unknown } else { second }
        })
    };
    assert_eq!(outcome(unanswered, Probe::Passing), Probe::Unknown);
    let failing = Checks::parse(TWO_CHECKS.as_bytes());
    assert_eq!(outcome(failing, Probe::Failing), Probe::Failing);
}

#[test]
fn an_unanswered_check_backs_off_from_the_slow_period() {
    let mut checks = Checks::parse(check("web\ttcp\t127.0.0.1\t1\tup").as_bytes());
    let mut now = Duration::from_secs(10);
    let mut periods = Vec::new();
    for _ in 0..7 {
        checks.run_with(now, PACE, |_, _, _| Probe::Unknown);
        periods.push((checks.due(PACE) - now).as_secs());
        now = checks.due(PACE);
    }
    assert_eq!(periods, [30, 60, 120, 240, 480, 600, 600]);
    // An answer ends that.
    checks.run_with(now, PACE, |_, _, _| Probe::Passing);
    now = checks.due(PACE);
    checks.run_with(now, PACE, |_, _, _| Probe::Unknown);
    assert_eq!(checks.due(PACE), now + PACE.interval);
}
