use super::*;
use crate::test_support::test_dir;
use std::path::PathBuf;

fn runtime(name: &str, contracts: &[u8], record: Option<&str>) -> PathBuf {
    let dir = test_dir(name);
    fs::write(dir.join(files::ENGINE_CAPABILITIES), contracts).unwrap();
    if let Some(record) = record {
        fs::write(dir.join(RECORD), record).unwrap();
    }
    dir
}

const OFFERED: &[u8] = b"session-restart-v1\nsession-traffic-v1\n";

#[test]
fn a_fresh_record_says_whether_the_far_side_answers() {
    for (record, expected) in [
        ("answered       0\n", Traffic::Answered),
        ("waiting        0\n", Traffic::Waiting(0)),
        ("waiting       59\n", Traffic::Waiting(59)),
        ("waiting       60\n", Traffic::Silent(60)),
        ("waiting  1234567\n", Traffic::Silent(1_234_567)),
    ] {
        let dir = runtime("traffic-fresh", OFFERED, Some(record));
        assert_eq!(Traffic::read(&dir), expected, "{record:?}");
    }
}

#[test]
fn an_old_or_future_record_says_nothing() {
    for record in ["answered       0\n", "waiting      500\n"] {
        let dir = runtime("traffic-age", OFFERED, Some(record));
        let written = fs::metadata(dir.join(RECORD)).unwrap().modified().unwrap();
        let at = |seconds| written + Duration::from_secs(seconds);
        assert_ne!(Traffic::read_at(&dir, at(30)), Traffic::Unheard);
        assert_eq!(Traffic::read_at(&dir, at(31)), Traffic::Unheard);
        // Somebody set the clock back.
        let before = written - Duration::from_secs(1);
        assert_eq!(Traffic::read_at(&dir, before), Traffic::Unheard);
    }
}

#[test]
fn a_damaged_record_says_nothing() {
    for record in [
        "",
        "answered       0",
        "answered\n",
        "answered 0 more\n",
        "waiting x\n",
        "waiting -1\n",
        "healthy 0\n",
    ] {
        let dir = runtime("traffic-damaged", OFFERED, Some(record));
        assert_eq!(Traffic::read(&dir), Traffic::Unheard, "{record:?}");
    }
}

#[test]
fn a_missing_record_tells_an_old_engine_from_a_quiet_one() {
    let dir = runtime("traffic-none", OFFERED, None);
    assert_eq!(Traffic::read(&dir), Traffic::Unheard);
    let dir = runtime("traffic-old", b"session-restart-v1\n", None);
    assert_eq!(Traffic::read(&dir), Traffic::Unsupported);
}

#[test]
fn notes_are_short() {
    let note = |traffic: Traffic| traffic.note().unwrap_or_default();
    assert_eq!(note(Traffic::Answered), "");
    assert_eq!(note(Traffic::Waiting(4)), "no recent answer");
    assert_eq!(note(Traffic::Waiting(12)), "no answer for 12s");
    assert_eq!(note(Traffic::Silent(60)), "no answer for 1m");
    assert_eq!(note(Traffic::Silent(3_599)), "no answer for 59m");
    assert_eq!(note(Traffic::Silent(3_900)), "no answer for 1h 5m");
}
