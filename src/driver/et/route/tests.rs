//! ProxyJump route tests, including `test/et-driver-test`
//! `proxy_jump_generation_case` (route half).

use super::*;
use crate::driver::et::tests::{Fakes, JUMP, TARGET};
use std::fs;

fn route() -> Route {
    Route {
        target: "edge-alias".to_owned(),
        destination: "example@edge-alias".to_owned(),
        jump_selector: "jump".to_owned(),
        jump_endpoint: "jumper@jump.example.net".to_owned(),
    }
}

fn plan(ssh: &Path, target: &str) -> Result<Option<Route>, RouteError> {
    resolve(ssh, target).map(|resolved| resolved.jump.map(|jump| jump.route))
}

#[test]
fn a_destination_without_a_jump_is_direct() {
    let fakes = Fakes::new("et-route-direct");
    assert_eq!(plan(&fakes.ssh, "shell.example.com"), Ok(None));
    fakes.set_effective("user example\nproxyjump none\nproxycommand none\n");
    assert_eq!(plan(&fakes.ssh, "shell.example.com"), Ok(None));
}

#[test]
fn a_one_hop_jump_records_both_endpoints() {
    let fakes = Fakes::routed("et-route-jump");
    assert_eq!(plan(&fakes.ssh, "edge-alias"), Ok(Some(route())));
    assert_eq!(
        String::from_utf8(route().record()).unwrap(),
        "target\tedge-alias\ndestination\texample@edge-alias\n\
         jump-selector\tjump\njump-endpoint\tjumper@jump.example.net\n"
    );
}

#[test]
fn a_target_with_a_user_is_its_own_destination() {
    let fakes = Fakes::routed("et-route-user");
    fakes.configure("other@edge-alias", TARGET);
    let route = plan(&fakes.ssh, "other@edge-alias").unwrap().unwrap();
    assert_eq!(route.destination, "other@edge-alias");
}

#[test]
fn a_non_utf8_byte_in_another_setting_keeps_the_route() {
    // Bash's `read` took raw bytes, so a Latin-1 key path left the
    // ProxyJump readable.
    let fakes = Fakes::routed("et-route-non-utf8");
    let mut config = TARGET.as_bytes().to_vec();
    config.extend_from_slice(b"identityfile /home/u/.ssh/caf\xe9\n");
    fs::write(fakes.bin.root.join("config").join("edge-alias"), config).unwrap();
    assert_eq!(plan(&fakes.ssh, "edge-alias"), Ok(Some(route())));
}

#[test]
fn the_last_value_of_a_setting_wins() {
    let fakes = Fakes::routed("et-route-last");
    fakes.configure("edge-alias", &format!("{TARGET}user later\n"));
    let route = plan(&fakes.ssh, "edge-alias").unwrap().unwrap();
    assert_eq!(route.destination, "later@edge-alias");
}

#[test]
fn an_unterminated_last_line_is_not_read() {
    // Bash's `while read` loop left it unread; OpenSSH ends every line.
    let fakes = Fakes::new("et-route-unterminated");
    fakes.set_effective("user example\nproxyjump jump");
    assert_eq!(plan(&fakes.ssh, "shell.example.com"), Ok(None));
}

#[test]
fn a_jump_with_a_proxy_command_is_refused() {
    let fakes = Fakes::routed("et-route-proxycommand");
    fakes.configure("edge-alias", &format!("{TARGET}proxycommand nc %h %p\n"));
    let err = plan(&fakes.ssh, "edge-alias").unwrap_err();
    assert_eq!(
        err.to_string(),
        "ET ProxyJump cannot be combined with ProxyCommand"
    );
}

#[test]
fn only_one_plain_alias_is_supported() {
    let fakes = Fakes::routed("et-route-alias");
    for jump in [
        "jump,other",
        "user@jump",
        "jump:22",
        "ssh://jump",
        "ju%mp",
        "-F",
    ] {
        fakes.configure(
            "edge-alias",
            &TARGET.replace("proxyjump jump", &format!("proxyjump {jump}")),
        );
        let err = plan(&fakes.ssh, "edge-alias").unwrap_err();
        assert_eq!(
            err.to_string(),
            "ET supports one ProxyJump SSH alias",
            "{jump}"
        );
    }
}

#[test]
fn the_destination_user_must_be_plain() {
    let fakes = Fakes::routed("et-route-dest-user");
    for user in ["", "user name", "a%b"] {
        let text = TARGET.replace("user example\n", &format!("user {user}\n"));
        fakes.configure("edge-alias", &text);
        let err = plan(&fakes.ssh, "edge-alias").unwrap_err();
        assert_eq!(err, RouteError::DestinationUser, "{user:?}");
    }
}

#[test]
fn a_nested_jump_is_refused() {
    let fakes = Fakes::routed("et-route-nested");
    for nested in ["proxyjump other", "proxycommand nc %h %p"] {
        fakes.configure("jump", &format!("{JUMP}{nested}\n"));
        let err = plan(&fakes.ssh, "edge-alias").unwrap_err();
        assert_eq!(
            err.to_string(),
            "nested ET ProxyJump routing is not supported"
        );
    }
}

#[test]
fn the_jump_endpoint_must_be_plain_on_port_22() {
    let fakes = Fakes::routed("et-route-endpoint");
    for text in [
        JUMP.replace("port 22", "port 2222"),
        JUMP.replace("user jumper", "user a%b"),
        JUMP.replace("hostname jump.example.net", "hostname [::1]"),
        "hostname jump.example.net\nport 22\n".to_owned(),
    ] {
        fakes.configure("jump", &text);
        let err = plan(&fakes.ssh, "edge-alias").unwrap_err();
        assert_eq!(
            err.to_string(),
            "ET ProxyJump endpoint is unsupported",
            "{text}"
        );
    }
}

#[test]
fn a_jump_hostname_may_carry_a_scope() {
    // `%` is accepted in the endpoint's host, as Bash's class had it.
    let fakes = Fakes::routed("et-route-scope");
    fakes.configure("jump", &JUMP.replace("jump.example.net", "fe80%eth0"));
    let route = plan(&fakes.ssh, "edge-alias").unwrap().unwrap();
    assert_eq!(route.jump_endpoint, "jumper@fe80%eth0");
}

#[test]
fn a_failing_expansion_is_reported_for_each_endpoint() {
    let fakes = Fakes::routed("et-route-fails");
    let failing = fakes.bin.script("failing-ssh", "exit 255\n");
    assert_eq!(plan(&failing, "edge-alias"), Err(RouteError::Config));
    let jump_fails = fakes.bin.script(
        "jump-fails",
        &format!(
            "case \"$2\" in jump) exit 255 ;; *) printf '{}' ;; esac\n",
            TARGET.replace('\n', "\\n")
        ),
    );
    let err = plan(&jump_fails, "edge-alias").unwrap_err();
    assert_eq!(err.to_string(), "OpenSSH jump-host configuration failed");
}

// ---- publication and reading

#[test]
fn a_published_route_reads_back() {
    let fakes = Fakes::new("et-route-read");
    let path = fakes.bin.root.join("et-ssh-proxyjump");
    publish(Some(&route()), &path).unwrap();
    assert_eq!(read(&path, "edge-alias"), Ok(Some(route())));
    publish(None, &path).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"");
    assert_eq!(read(&path, "edge-alias"), Ok(None));
}

#[test]
fn a_route_for_another_target_is_refused() {
    let fakes = Fakes::new("et-route-read-target");
    let path = fakes.bin.root.join("route");
    publish(Some(&route()), &path).unwrap();
    assert_eq!(read(&path, "other"), Err(Unbound));
}

#[test]
fn only_the_four_complete_records_read() {
    let fakes = Fakes::new("et-route-read-shape");
    let path = fakes.bin.root.join("route");
    let good = String::from_utf8(route().record()).unwrap();
    let cases = [
        good.replace("jump-endpoint\tjumper@jump.example.net\n", ""),
        format!("{good}extra\tvalue\n"),
        good.replace("jump-selector\tjump", "jump-selector\t"),
        good.replace("destination\texample@edge-alias", "destination\t"),
        good.replace("jump-endpoint\tjumper@jump.example.net", "jump-endpoint\t"),
        good.replace("destination", "dest"),
        format!("{good}\n"),
        format!("\n{good}"),
        good.replace("jump-selector\tjump\n", "target\tedge-alias\n"),
        format!("{good}target\tedge-alias\n"),
    ];
    for text in cases {
        fs::write(&path, &text).unwrap();
        assert_eq!(read(&path, "edge-alias"), Err(Unbound), "{text:?}");
    }
}

#[test]
fn an_unterminated_last_record_still_counts() {
    let fakes = Fakes::new("et-route-read-unterminated");
    let path = fakes.bin.root.join("route");
    let good = String::from_utf8(route().record()).unwrap();
    fs::write(&path, good.trim_end_matches('\n')).unwrap();
    assert_eq!(read(&path, "edge-alias"), Ok(Some(route())));
    // A final line of tabs has no key, so it is no record.
    fs::write(&path, format!("{good}\t\t")).unwrap();
    assert_eq!(read(&path, "edge-alias"), Ok(Some(route())));
}

#[test]
fn a_linked_or_missing_route_is_refused() {
    let fakes = Fakes::new("et-route-read-link");
    let real = fakes.bin.root.join("real");
    publish(None, &real).unwrap();
    let link = fakes.bin.root.join("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(read(&link, "edge-alias"), Err(Unbound));
    assert_eq!(
        read(&fakes.bin.root.join("missing"), "edge-alias"),
        Err(Unbound)
    );
}
