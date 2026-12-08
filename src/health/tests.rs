use super::*;
use std::cell::RefCell;
use std::net::TcpListener;

const HEADER: &str =
    "version\t1\ngeneration\tgeneration.example\ntarget\tnone\nprofile\tdemo\nleg\tweb\tssh\n";

/// Run the manifest's checks, answering the Nth connection with
/// `results[N]` (the last repeating), and return the outcome and the
/// connections made.
fn run(manifest: &str, results: &[Probe]) -> (Probe, Vec<(String, u16)>) {
    let calls = RefCell::new(Vec::new());
    let outcome = probe_records(manifest.as_bytes(), |host, port| {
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
    let outcome = probe_records(&manifest, |_, _| {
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
    assert_eq!(probe_tcp("127.0.0.1", port), Probe::Passing);
}

#[test]
fn refused_port_fails() {
    // Port 1 is privileged on Linux and never bound by these tests (they
    // take ephemeral ports), so no parallel test can claim it, and with
    // nothing listening the connection is refused at once. A socket bound
    // without listening would not do: macOS drops the SYN, so the probe
    // would only fail after its full timeout.
    assert_eq!(probe_tcp("127.0.0.1", 1), Probe::Failing);
}

#[test]
fn unresolvable_host_fails() {
    assert_eq!(probe_tcp("host.invalid", 80), Probe::Failing);
}
