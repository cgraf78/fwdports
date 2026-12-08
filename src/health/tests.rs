use super::*;
use std::cell::RefCell;
use std::net::TcpListener;
use std::os::fd::{FromRawFd, OwnedFd};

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
fn closed_port_fails() {
    let (_reserved, port) = bound_not_listening();
    assert_eq!(probe_tcp("127.0.0.1", port), Probe::Failing);
}

#[test]
fn unresolvable_host_fails() {
    assert_eq!(probe_tcp("host.invalid", 80), Probe::Failing);
}

/// A loopback TCP port held by a bound socket that never listens: a
/// connection is refused, and no parallel test can take the port.
fn bound_not_listening() -> (OwnedFd, u16) {
    // SAFETY: plain socket calls on a descriptor this function owns; the
    // sockaddr_in is fully initialized before use.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0);
        assert!(fd >= 0, "socket");
        let fd = OwnedFd::from_raw_fd(fd);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
        assert_eq!(
            libc::bind(raw, (&address as *const libc::sockaddr_in).cast(), len),
            0,
            "bind"
        );
        assert_eq!(
            libc::getsockname(
                raw,
                (&mut address as *mut libc::sockaddr_in).cast(),
                &mut len
            ),
            0
        );
        (fd, u16::from_be(address.sin_port))
    }
}
