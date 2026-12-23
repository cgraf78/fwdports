use super::*;
use crate::test_support::test_dir;

#[test]
fn the_record_is_the_format_ettun_writes() {
    let dir = test_dir("restart-record");
    assert_eq!(in_progress(&dir), None);
    fs::write(dir.join(RECORD), "restarting\t3\n").unwrap();
    assert_eq!(in_progress(&dir), Some(3));
    publish(&dir, 4);
    assert_eq!(fs::read(dir.join(RECORD)).unwrap(), b"restarting\t4\n");
    clear(&dir);
    assert_eq!(in_progress(&dir), None);
}

#[test]
fn a_malformed_record_is_no_restart() {
    let dir = test_dir("restart-malformed");
    for text in ["", "restarting\t3", "restarting 3\n", "restarting\tx\n"] {
        fs::write(dir.join(RECORD), text).unwrap();
        assert_eq!(in_progress(&dir), None, "{text:?}");
    }
}

#[test]
fn only_a_long_run_of_refusals_needs_a_person() {
    let dir = test_dir("restart-refusals");
    for _ in 1..MAX_REFUSALS {
        refuse(&dir);
    }
    assert!(!gave_up(&dir));
    connected(&dir);
    refuse(&dir);
    assert!(!gave_up(&dir), "a login starts over");
    for _ in 1..MAX_REFUSALS {
        refuse(&dir);
    }
    assert!(gave_up(&dir));
}

#[test]
fn a_session_works_from_its_login_on() {
    let dir = test_dir("restart-connected");
    assert_eq!(worked_for(&dir), Duration::ZERO);
    connected(&dir);
    let minute = Duration::from_secs(60);
    assert!(worked_for(&dir) < minute);
    let file = fs::File::open(dir.join(CONNECTED)).unwrap();
    file.set_modified(std::time::SystemTime::now() - minute)
        .unwrap();
    assert!(worked_for(&dir) >= minute);
    launching(&dir);
    assert_eq!(worked_for(&dir), Duration::ZERO);
}
