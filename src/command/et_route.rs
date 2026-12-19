//! Map a known local SSH port to its configured ET server without opening
//! runtime state or executing a driver.

use super::{Error, start};
use crate::config::{self, Port, Record};
use crate::driver::{self, et::argv, keys::LOCAL_FORWARD, ports};
use std::io::{self, Write};
use std::path::Path;

fn loopback(host: &str) -> bool {
    matches!(host, config::LOOPBACK_HOST | "[::1]") || host.eq_ignore_ascii_case("localhost")
}

/// A port alone cannot distinguish profiles. Accept repeated inheritance
/// only when both the ET server and the full local forward agree.
pub(super) fn run(port: Port, file: Option<&Path>) -> Result<u8, Error> {
    let (_, profiles) = start::read_config(file, config::resolve_all)?;
    let mut route = None;
    let mut other_claim = false;
    for profile in &profiles {
        let records = &profile.records;
        ports::validate_profile_ports(records).map_err(Error::failure)?;
        for record in records {
            let Record::Set { leg, key, value } = record else {
                continue;
            };
            if key.as_str() != LOCAL_FORWARD
                || ports::local_forward_port(value.as_str()) != Some(port.get())
            {
                continue;
            }
            if driver::driver(records, leg) != Some(driver::ET) {
                other_claim = true;
                continue;
            }
            let options = argv::validate(records, leg, None).map_err(Error::failure)?;
            // A forward to a different machine says nothing about its ET
            // service. Its claim still makes another profile's route unsafe.
            let Some(forward) =
                argv::forward(value.as_str()).filter(|f| loopback(f.bind_host) && loopback(f.host))
            else {
                other_claim = true;
                continue;
            };
            let candidate = (
                options.target,
                options.server_port.unwrap_or("2022"),
                forward,
            );
            if route
                .replace(candidate)
                .is_some_and(|previous| previous != candidate)
            {
                return Err(ambiguous(port));
            }
        }
    }
    let (host, server_port, _) =
        route.ok_or_else(|| Error::failure(format_args!("no ET route for local port {port}")))?;
    if other_claim {
        return Err(ambiguous(port));
    }
    writeln!(io::stdout().lock(), "{host}\t{server_port}").map_err(Error::failure)?;
    Ok(0)
}

fn ambiguous(port: Port) -> Error {
    Error::failure(format_args!("ambiguous ET route for local port {port}"))
}
