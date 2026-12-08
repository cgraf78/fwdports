//! Native implementation of `fwdports`.
//!
//! The crate is being ported slice by slice from the Bash implementation in
//! `lib/fwdports/`, which remains the installed command until the cutover
//! slice (see `docs/rust-port.md`). Each module owns the same responsibility
//! as its Bash counterpart so the two can be compared directly during review.

pub mod cli;
pub mod command;
pub mod config;
pub mod controller;
pub mod digest;
pub mod driver;
pub mod executable;
pub mod fileio;
pub mod health;
mod pathtext;
pub mod process;
pub mod runtime;
pub mod snapshot;
pub mod tmux;
pub mod trust;

#[cfg(test)]
mod test_support;
