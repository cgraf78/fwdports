//! Remote port slot tests, porting `test/ettun-driver-test`'s
//! `remote_port_slot_case`.

use super::*;
use crate::config::{Identifier, Value};

fn id(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

fn leg(name: &str, driver: &str) -> Record {
    Record::Leg {
        leg: id(name),
        driver: id(driver),
    }
}

fn set(leg: &str, key: &str, value: &str) -> Record {
    Record::Set {
        leg: id(leg),
        key: id(key),
        value: Value::parse(value).unwrap(),
    }
}

/// A digest whose first four hex digits are `prefix`.
fn digest(prefix: &str) -> Sha256 {
    Sha256::from_hex(&format!("{prefix:0<64}")).unwrap()
}

/// Bash's fixture: fixed services on ports 49152 and 49153 (slots 0 and
/// 1), then two ettun legs.
fn profile() -> Vec<Record> {
    vec![
        leg("fixed-local", "ssh"),
        set("fixed-local", "local-forward", "49152:127.0.0.1:22"),
        leg("fixed-remote", "ssh"),
        set(
            "fixed-remote",
            "remote-forward",
            "127.0.0.1:49153:127.0.0.1:22",
        ),
        leg("first", "ettun"),
        set("first", "host", "gateway.example.net"),
        leg("second", "ettun"),
        set("second", "host", "gateway.example.net"),
    ]
}

#[test]
fn legs_get_distinct_slots_in_declaration_order() {
    // An origin of 0 starts on the reserved slots, so the legs take 2 and 3.
    let records = profile();
    assert_eq!(assign(&records, &digest("0000"), "first"), Ok(2));
    assert_eq!(assign(&records, &digest("0000"), "second"), Ok(3));
}

#[test]
fn the_digest_picks_the_origin() {
    // 0x0400 = 1024, and 1024 % 819 = 205.
    let records = profile();
    assert_eq!(assign(&records, &digest("0400"), "first"), Ok(205));
    assert_eq!(assign(&records, &digest("0400"), "second"), Ok(206));
}

#[test]
fn assignment_wraps_past_the_last_slot() {
    // 0x0332 = 818, the last slot; the next leg wraps to 0, which is
    // reserved, then 1, also reserved, then 2.
    let records = profile();
    assert_eq!(assign(&records, &digest("0332"), "first"), Ok(818));
    assert_eq!(assign(&records, &digest("0332"), "second"), Ok(2));
}

#[test]
fn the_largest_prefix_wraps_into_range() {
    // 0xffff = 65535, and 65535 % 819 = 15.
    assert_eq!(assign(&profile(), &digest("ffff"), "first"), Ok(15));
}

#[test]
fn assignment_does_not_depend_on_which_leg_asks_first() {
    let records = profile();
    let second = assign(&records, &digest("abcd"), "second").unwrap();
    let first = assign(&records, &digest("abcd"), "first").unwrap();
    assert_ne!(first, second);
    assert_eq!(assign(&records, &digest("abcd"), "first"), Ok(first));
}

#[test]
fn every_port_of_a_slot_reserves_it() {
    // 49152 + 819 * 19 = 64713 is slot 0's last port; 65531 is slot 818's.
    let mut records = vec![
        leg("fixed", "ssh"),
        set("fixed", "local-forward", "64713:127.0.0.1:22"),
        set("fixed", "local-forward", "127.0.0.1:65531:127.0.0.1:22"),
    ];
    records.push(leg("relay", "ettun"));
    assert_eq!(assign(&records, &digest("0332"), "relay"), Ok(1));
}

#[test]
fn ports_outside_the_generated_range_reserve_nothing() {
    for port in ["49151", "65532", "65535"] {
        let records = vec![
            leg("fixed", "ssh"),
            set("fixed", "local-forward", &format!("{port}:127.0.0.1:22")),
            leg("relay", "ettun"),
        ];
        // 49151 would be slot 818 and 65532 slot 0 if they counted.
        assert_eq!(
            assign(&records, &digest("0332"), "relay"),
            Ok(818),
            "{port}"
        );
        assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(0), "{port}");
    }
}

#[test]
fn a_destination_port_reserves_its_slot() {
    let records = vec![
        leg("fixed", "ssh"),
        set("fixed", "local-forward", "127.0.0.1:18080:127.0.0.1:49152"),
        leg("relay", "ettun"),
    ];
    assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(1));
}

#[test]
fn a_destination_with_leading_zeros_reads_in_base_ten() {
    let records = vec![
        leg("fixed", "ssh"),
        set("fixed", "local-forward", "127.0.0.1:18080:127.0.0.1:049152"),
        leg("relay", "ettun"),
    ];
    // Six digits is too wide, so nothing is reserved.
    assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(0));
}

#[test]
fn an_unparsable_bind_port_skips_the_whole_forward() {
    // Bash's `continue` on the bind port left the destination unreserved.
    let records = vec![
        leg("fixed", "ssh"),
        set("fixed", "local-forward", "127.0.0.1:0:127.0.0.1:49152"),
        leg("relay", "ettun"),
    ];
    assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(0));
}

#[test]
fn other_keys_reserve_nothing() {
    let records = vec![
        leg("fixed", "ssh"),
        set("fixed", "port", "49152"),
        leg("relay", "ettun"),
    ];
    assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(0));
}

#[test]
fn legs_of_other_drivers_take_no_slot() {
    let records = vec![leg("plain", "ssh"), leg("relay", "ettun")];
    assert_eq!(assign(&records, &digest("0000"), "relay"), Ok(0));
}

#[test]
fn reserving_every_slot_exhausts_assignment() {
    let mut records = vec![leg("relay", "ettun")];
    for slot in 0..u32::from(COUNT) {
        let port = 49152 + slot;
        records.push(set(
            &format!("fixed-{slot}"),
            "local-forward",
            &format!("{port}:127.0.0.1:22"),
        ));
    }
    let err = assign(&records, &digest("1234"), "relay").unwrap_err();
    assert_eq!(err, SlotError::Exhausted);
    assert_eq!(
        err.to_string(),
        "no remote port slot is available for ettun legs"
    );
}

#[test]
fn reserving_every_slot_through_destinations_exhausts_assignment() {
    let mut records = vec![leg("relay", "ettun")];
    for slot in 0..u32::from(COUNT) {
        let key = if slot % 2 == 0 {
            "local-forward"
        } else {
            "remote-forward"
        };
        records.push(set(
            &format!("fixed-{slot}"),
            key,
            &format!("127.0.0.1:18080:127.0.0.1:{}", 49152 + slot),
        ));
    }
    assert_eq!(
        assign(&records, &digest("1234"), "relay"),
        Err(SlotError::Exhausted)
    );
}

#[test]
fn an_earlier_leg_exhausting_the_slots_fails_a_later_one() {
    // One free slot: the first ettun leg takes it and the second finds none.
    let mut records = vec![leg("first", "ettun"), leg("second", "ettun")];
    for slot in 1..u32::from(COUNT) {
        records.push(set(
            "fixed",
            "local-forward",
            &format!("{}:127.0.0.1:22", 49152 + slot),
        ));
    }
    assert_eq!(assign(&records, &digest("1234"), "first"), Ok(0));
    assert_eq!(
        assign(&records, &digest("1234"), "second"),
        Err(SlotError::Exhausted)
    );
}

#[test]
fn a_leg_that_is_not_ettun_is_refused() {
    let records = profile();
    for leg in ["fixed-local", "absent"] {
        let err = assign(&records, &digest("0000"), leg).unwrap_err();
        assert_eq!(err, SlotError::UnknownLeg(leg.to_owned()));
        assert_eq!(
            err.to_string(),
            format!("ettun leg is unavailable for remote port assignment: {leg}")
        );
    }
}
