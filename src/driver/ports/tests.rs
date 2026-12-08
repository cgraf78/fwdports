//! Local forward port tests, including `test/ssh-driver-test`
//! `three_part_forward_case` (port half) and
//! `duplicate_profile_local_ports_case`.

use super::*;
use crate::config::Value;

macro_rules! ports {
    ($($name:ident: $spec:expr => $want:expr,)*) => {
        $(
            #[test]
            fn $name() {
                assert_eq!(local_forward_port($spec), $want);
            }
        )*
    };
}

ports! {
    port_first_form: "8080:127.0.0.1:80" => Some(8080),
    address_first_form: "127.0.0.1:8080:127.0.0.1:80" => Some(8080),
    bracketed_address_form: "[::1]:8080:[::1]:80" => Some(8080),
    hostname_address_form: "localhost:2020:remote:22" => Some(2020),
    leading_zero_is_decimal: "02020:127.0.0.1:22" => Some(2020),
    five_digits_with_zeros: "00022:h:22" => Some(22),
    highest_port: "65535:h:1" => Some(65535),
    port_beyond_range: "65536:h:1" => None,
    port_zero: "0:h:1" => None,
    six_digits_in_range: "008080:h:1" => None,
    wrapping_decimal: "18446744073709551617:127.0.0.1:80" => None,
    empty_port_after_address: "127.0.0.1::h:1" => None,
    no_colon_number: "8080" => Some(8080),
    no_colon_name: "web" => None,
    bracket_without_port: "[::1]" => None,
    bracket_with_empty_port: "[::1]::h:1" => None,
    empty_first_field: ":8080:h:1" => Some(8080),
    bracket_without_colon: "[::1]8080:h:1" => None,
}

fn id(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

fn leg(name: &str, driver: &str) -> Record {
    Record::Leg {
        leg: id(name),
        driver: id(driver),
    }
}

fn forward(name: &str, spec: &str) -> Record {
    Record::Set {
        leg: id(name),
        key: id(LOCAL_FORWARD),
        value: Value::parse(spec).unwrap(),
    }
}

#[test]
fn external_only_profile_is_unaffected() {
    let records = [leg("external", "example"), forward("external", "8080:h:1")];
    assert_eq!(validate_profile_ports(&records), Ok(()));
}

#[test]
fn distinct_ports_pass() {
    let records = [
        leg("first", "ssh"),
        leg("second", "autossh"),
        forward("first", "127.0.0.1:8080:h:80"),
        forward("second", "127.0.0.1:8081:h:81"),
    ];
    assert_eq!(validate_profile_ports(&records), Ok(()));
}

#[test]
fn duplicate_among_any_builtin_pair_is_refused() {
    for second in ["autossh", "et", "ettun", "ssh"] {
        let records = [
            leg("first", "ssh"),
            leg("second", second),
            forward("first", "127.0.0.1:8080:127.0.0.1:80"),
            forward("second", "127.0.0.1:8080:127.0.0.1:81"),
        ];
        let err = validate_profile_ports(&records).unwrap_err();
        assert_eq!(err, PortError::Duplicate(8080), "{second}");
        assert_eq!(
            err.to_string(),
            "local forward port 8080 is claimed more than once"
        );
    }
}

#[test]
fn duplicate_within_one_leg_is_refused() {
    let records = [
        leg("web", "ssh"),
        forward("web", "8080:h:80"),
        forward("web", "127.0.0.1:8080:h:81"),
    ];
    assert_eq!(
        validate_profile_ports(&records),
        Err(PortError::Duplicate(8080))
    );
}

#[test]
fn duplicate_written_with_leading_zeros_is_refused() {
    let records = [
        leg("first", "ssh"),
        leg("second", "ssh"),
        forward("first", "8080:h:80"),
        forward("second", "08080:h:81"),
    ];
    assert_eq!(
        validate_profile_ports(&records),
        Err(PortError::Duplicate(8080))
    );
}

#[test]
fn an_external_leg_does_not_collide_with_a_builtin() {
    let records = [
        leg("first", "ssh"),
        leg("other", "example"),
        forward("first", "8080:h:80"),
        forward("other", "8080:h:81"),
    ];
    assert_eq!(validate_profile_ports(&records), Ok(()));
}

#[test]
fn unparsable_builtin_forward_is_refused() {
    let records = [leg("web", "ssh"), forward("web", "web:name:h:1")];
    let err = validate_profile_ports(&records).unwrap_err();
    assert_eq!(err, PortError::Unparsable(id("web")));
    assert_eq!(
        err.to_string(),
        "cannot parse local-forward port for leg web"
    );
}
