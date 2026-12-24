use super::*;

/// The `dev_t` of `major`/`minor` as [`Process::tty`] holds it.
#[allow(clippy::useless_conversion)] // dev_t is 32 bits on 32-bit Android
fn dev(major: u32, minor: u32) -> u64 {
    u64::from(libc::makedev(major, minor))
}

/// A `/proc/PID/stat` line with `comm` and the fields fwdports reads.
fn stat_line(pid: u32, comm: &str, tty_nr: &str, start: &str) -> Vec<u8> {
    // Fields 3-22: state ppid pgrp session tty_nr tpgid flags minflt
    // cminflt majflt cmajflt utime stime cutime cstime priority nice
    // num_threads itrealvalue starttime, then a tail of later fields.
    format!("{pid} ({comm}) S 1 {pid} {pid} {tty_nr} -1 4194560 1 0 0 0 0 0 0 0 20 0 1 0 {start} 1 2 3\n")
        .into_bytes()
}

#[test]
fn parses_the_fields_fwdports_reads() {
    let process = parse_stat(42, &stat_line(42, "sleep", "34816", "123456")).unwrap();
    assert_eq!(
        process,
        Process {
            pid: 42,
            ppid: 1,
            pgid: 42,
            sid: Some(42),
            tty: Some(dev(136, 0)),
            state: 'S',
            start: StartIdentity::parse("linux:123456"),
        }
    );
}

#[test]
fn command_name_with_spaces_and_parentheses_is_skipped() {
    let process = parse_stat(42, &stat_line(42, "a) b (c) ", "0", "9")).unwrap();
    assert_eq!(process.start.unwrap().as_str(), "linux:9");
    assert_eq!(process.tty, None);
}

#[test]
fn zero_tty_means_no_terminal() {
    assert_eq!(
        parse_stat(42, &stat_line(42, "x", "0", "1")).unwrap().tty,
        None
    );
}

#[test]
fn high_pty_minor_decodes_like_stat() {
    // /dev/pts/300: major 136, minor 300, which tty_nr splits across
    // bits 0-7 and 20-31.
    let tty_nr = (300 & 0xff) | (136 << 8) | ((300 & !0xff) << 12);
    let process = parse_stat(42, &stat_line(42, "x", &tty_nr.to_string(), "1")).unwrap();
    assert_eq!(process.tty, Some(dev(136, 300)));
}

#[test]
fn line_for_another_pid_is_malformed() {
    assert!(matches!(
        parse_stat(43, &stat_line(42, "x", "0", "1")),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn truncated_line_is_malformed() {
    assert!(matches!(
        parse_stat(42, b"42 (x) S 1 42 42 0\n"),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn line_without_a_command_name_is_malformed() {
    assert!(matches!(
        parse_stat(42, b"42 S 1 42 42 0 0\n"),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn non_numeric_start_is_malformed() {
    assert!(matches!(
        parse_stat(42, &stat_line(42, "x", "0", "12a")),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn signed_group_is_malformed() {
    let line = String::from_utf8(stat_line(42, "x", "0", "1"))
        .unwrap()
        .replace("S 1 42 42", "S 1 -42 42");
    assert!(matches!(
        parse_stat(42, line.as_bytes()),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn negative_tty_nr_decodes_a_high_pty_minor() {
    // Minor 2^19 sets bit 31 of the encoding, which proc prints negative.
    let minor: u32 = 1 << 19;
    let encoded = (136 << 8) | ((minor & !0xff) << 12);
    let process = parse_stat(42, &stat_line(42, "x", &(encoded as i32).to_string(), "1")).unwrap();
    assert_eq!(process.tty, Some(dev(136, minor)));
}

#[test]
fn tty_nr_beyond_32_bits_is_malformed() {
    assert!(matches!(
        parse_stat(42, &stat_line(42, "x", "4294967296", "1")),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn multi_letter_state_is_malformed() {
    let line = String::from_utf8(stat_line(42, "x", "0", "1"))
        .unwrap()
        .replace(") S ", ") SS ");
    assert!(matches!(
        parse_stat(42, line.as_bytes()),
        Err(ScanError::Malformed)
    ));
}

#[test]
fn non_utf8_command_name_is_parsed() {
    // A name cut mid-character at 15 bytes, or rewritten through
    // /proc/self/comm, must not make the scan fail.
    let mut line = b"42 (ab\xe6\x97) ".to_vec();
    line.extend_from_slice(&stat_line(42, "x", "0", "7")[7..]);
    assert_eq!(
        parse_stat(42, &line)
            .unwrap()
            .start
            .as_ref()
            .map(StartIdentity::as_str),
        Some("linux:7")
    );
}

#[test]
fn non_utf8_field_is_malformed() {
    let mut line = stat_line(42, "x", "0", "1");
    let state = line.iter().position(|b| *b == b'S').unwrap();
    line[state] = 0xff;
    assert!(matches!(parse_stat(42, &line), Err(ScanError::Malformed)));
}

#[test]
fn canonical_pid_directory_is_a_pid() {
    assert_eq!(parse_pid("42"), Some(42));
}

#[test]
fn pid_directory_with_a_leading_zero_is_skipped() {
    assert_eq!(parse_pid("042"), None);
}

#[test]
fn named_proc_entry_is_skipped() {
    assert_eq!(parse_pid("self"), None);
}

#[test]
fn empty_proc_entry_name_is_skipped() {
    assert_eq!(parse_pid(""), None);
}

#[test]
fn pid_directory_beyond_u32_is_skipped() {
    assert_eq!(parse_pid("99999999999"), None);
}

/// A line as the kernel renders a process it is releasing, observed
/// during a scan.
const RELEASING: &[u8] = b"3106780 (sleep) X 0 -1 -1 0 -1 4227084 94 0 0 0 0 0 0 0 20 0 0 0 \
    75141610 0 0 0 0 0 0 0 0 0 0 0 0 1 0 0 17 11 0 0 0 0 0 0 0 0 0 0 0 0 0\n";

#[test]
fn releasing_process_is_released() {
    assert!(released(RELEASING));
}

#[test]
fn releasing_process_on_linux_3_is_released() {
    let line = String::from_utf8_lossy(RELEASING).replacen(") X ", ") x ", 1);
    assert!(released(line.as_bytes()));
}

/// The kernel read the state before the process was reaped, and its group and
/// session after; observed under a loop that starts and reaps processes.
#[test]
fn zombie_reaped_while_it_is_read_is_released() {
    let line = b"3987915 (r) Z 0 -1 -1 0 -1 4227148 29 0 0 0 0 0 0 0 30 10 0 0 318914514 0 0 0\n";
    assert!(released(line));
}

#[test]
fn a_line_with_one_missing_id_is_not_released() {
    // Nothing explains such a line, so the parse still refuses it.
    assert!(!released(b"42 (x) S 1 -1 42 0 -1 4194560\n"));
    assert!(!released(b"42 (x) S 1 42 -1 0 -1 4194560\n"));
}

#[test]
fn zombie_is_not_released() {
    let line = String::from_utf8_lossy(&stat_line(42, "x", "0", "1")).replacen(") S ", ") Z ", 1);
    assert!(!released(line.as_bytes()));
}

#[test]
fn running_process_is_not_released() {
    assert!(!released(&stat_line(42, "x", "0", "1")));
}

#[test]
fn command_name_ending_in_x_is_not_released() {
    // Only the state after the last `) ` counts.
    assert!(!released(&stat_line(42, ") X ", "0", "1")));
}
