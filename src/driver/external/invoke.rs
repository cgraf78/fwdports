//! Fixed process argv and response codes for the public driver protocol.

use super::Error;
use crate::config::Identifier;
use crate::runtime;
use crate::tmux::PaneId;
use crate::trust;
use std::convert::Infallible;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// One synchronous operation of the public executable-driver protocol.
pub enum Operation {
    /// Validate effective options and dependencies.
    Validate,
    /// Prepare the leg, optionally using the foreground terminal.
    Prepare,
    /// Probe the already authenticated pane's transport.
    IsLive(PaneId),
    /// Remove per-leg state. A missing pane is sent as an empty argument.
    Cleanup(Option<PaneId>),
}

/// A recognized response to an `is-live` operation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Liveness {
    /// The driver proved the transport is live.
    Live,
    /// The driver reported that the transport is not live.
    Down,
    /// The driver requests verified foreground-pane liveness only.
    PaneOnly,
}

impl Liveness {
    /// Interpret the public driver protocol. Unexpected exit statuses
    /// and signals are errors for the caller, not another liveness state.
    pub fn from_status(status: ExitStatus) -> Option<Self> {
        match status.code()? {
            0 => Some(Self::Live),
            1 => Some(Self::Down),
            2 => Some(Self::PaneOnly),
            _ => None,
        }
    }
}

/// The executable and per-leg paths for one fixed-argv API call.
pub struct Invocation<'a> {
    /// The generation-owned executable, shared for the driver name.
    pub driver: &'a Path,
    /// The generation's versioned manifest.
    pub manifest: &'a Path,
    /// The validated leg name.
    pub leg: &'a Identifier,
    /// The private runtime directory for that leg.
    pub runtime: &'a Path,
}

impl Invocation<'_> {
    /// Prepare a synchronous operation. The caller chooses how to handle its
    /// output and status. `run` uses [`Self::exec`] instead.
    pub fn command(&self, op: Operation) -> Result<Command, Error> {
        let (name, pane) = match op {
            Operation::Validate => ("validate", None),
            Operation::Prepare => ("prepare", None),
            Operation::IsLive(pane) => ("is-live", Some(pane.to_string())),
            Operation::Cleanup(pane) => (
                "cleanup",
                Some(pane.map_or_else(String::new, |id| id.to_string())),
            ),
        };
        let mut command = self.base_command(name)?;
        command.args(pane);
        Ok(command)
    }

    /// Replace the pane process with the driver, keeping the PID bound to
    /// tmux's pane evidence. Only a failed exec returns to the caller.
    pub fn exec(&self) -> Result<Infallible, Error> {
        let err = self.base_command("run")?.exec();
        Err(Error::Exec(self.driver.to_owned(), err))
    }

    /// Reject an unavailable, relative, or symlinked input. In particular a
    /// bare program name could pass a check in cwd but execute from PATH.
    fn base_command(&self, name: &str) -> Result<Command, Error> {
        if !self.driver.is_absolute()
            || !runtime::is_regular_file(self.driver)
            || !trust::is_executable(self.driver)
        {
            return Err(Error::DriverUnavailable);
        }
        if !self.manifest.is_absolute()
            || !self.runtime.is_absolute()
            || !runtime::is_regular_file(self.manifest)
            || !trust::is_real_dir(self.runtime)
        {
            return Err(Error::OperationPathsUnavailable);
        }
        let mut command = Command::new(self.driver);
        command
            .arg(name)
            .arg(self.manifest)
            .arg(self.leg.as_str())
            .arg(self.runtime);
        Ok(command)
    }
}
