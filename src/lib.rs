//! Native implementation of `fwdports`.
//!
//! The native command keeps its configuration and driver protocols stable.
//! See `docs/rust-port.md` for the migration history and intentional
//! differences from the retired Bash command.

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
mod tcp;
pub mod tmux;
pub mod trust;

#[cfg(test)]
mod test_support;
