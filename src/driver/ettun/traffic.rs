//! Whether an ettun leg's tunnel carries traffic.
//!
//! The local ET client accepts connections even without a network, so a
//! successful connect to a local forward proves nothing about the tunnel. ettun
//! asks the far side through the ready tunnel and records the outcome; this
//! module owns what that record means. A leg counts as working only on a fresh
//! answer and as silent only on a fresh report of a long wait. Everything else,
//! such as the moment after a sleep, is neither.

use super::files;
use crate::driver::ettun::dependencies::{Capabilities, SESSION_TRAFFIC};
use std::fs;
use std::path::Path;
use std::time::{Duration, SystemTime};

/// A leg runtime's traffic record: `answered 0` or `waiting SECONDS`, in one
/// line of fixed width that is written in place. The format belongs to ettun.
pub const RECORD: &str = "session-traffic";

/// ettun renews the record at least this often, so an older one says nothing.
const FRESH: Duration = Duration::from_secs(30);

/// How long the far side may be silent, in seconds without a sleep. After a
/// network change ET resumed within 20 seconds in tests; joining a network and
/// a VPN can take longer.
const SILENT: u64 = 60;

/// A shorter wait is not worth a number.
const BRIEF: u64 = 5;

/// What is known about a leg's tunnel now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Traffic {
    /// The far side answered within the last seconds.
    Answered,
    /// The far side has not answered for this many seconds, which can pass.
    Waiting(u64),
    /// The far side has not answered for this many seconds, which is long.
    /// ET can still resume, and a large upload can delay an answer as well.
    Silent(u64),
    /// Nothing recent: no session was ready yet, or the computer just woke.
    Unheard,
    /// The leg was started without the record: by an older fwdports, or with
    /// an ettun that does not offer it.
    Unsupported,
}

impl Traffic {
    /// Read the record in the leg runtime `runtime`.
    pub fn read(runtime: &Path) -> Self {
        Self::read_at(runtime, SystemTime::now())
    }

    /// Whether this leg's engine records traffic but no session was ready yet,
    /// as while it still logs in.
    pub fn never(runtime: &Path) -> bool {
        fs::symlink_metadata(runtime.join(RECORD)).is_err() && supported(runtime)
    }

    fn read_at(runtime: &Path, now: SystemTime) -> Self {
        let path = runtime.join(RECORD);
        // The time first: an update in between only makes the line look older.
        let age = fs::symlink_metadata(&path)
            .and_then(|meta| meta.modified())
            .ok()
            .and_then(|at| now.duration_since(at).ok());
        let line = crate::runtime::read_regular(&path).ok();
        match (line, age) {
            (Some(line), Some(age)) if age <= FRESH => Self::parse(&line).unwrap_or(Self::Unheard),
            (None, _) if !supported(runtime) => Self::Unsupported,
            _ => Self::Unheard,
        }
    }

    fn parse(line: &[u8]) -> Option<Self> {
        let line = std::str::from_utf8(line).ok()?.strip_suffix('\n')?;
        let mut words = line.split_ascii_whitespace();
        let (word, seconds) = (words.next()?, words.next()?.parse().ok()?);
        match (word, words.next()) {
            ("answered", None) => Some(Self::Answered),
            ("waiting", None) if seconds >= SILENT => Some(Self::Silent(seconds)),
            ("waiting", None) => Some(Self::Waiting(seconds)),
            _ => None,
        }
    }

    /// What status adds to the leg's state, unless the far side answers.
    pub fn note(self) -> Option<String> {
        match self {
            Self::Answered => None,
            Self::Waiting(seconds) if seconds >= BRIEF => {
                Some(format!("no answer for {}", span(seconds)))
            }
            Self::Silent(seconds) => Some(format!("no answer for {}", span(seconds))),
            Self::Waiting(_) | Self::Unheard => Some("no recent answer".to_owned()),
            Self::Unsupported => {
                Some("traffic unknown until a restart with a newer ettun".to_owned())
            }
        }
    }
}

/// Whether the engine that this leg runs offers the record.
fn supported(runtime: &Path) -> bool {
    crate::runtime::read_regular(&runtime.join(files::ENGINE_CAPABILITIES))
        .ok()
        .and_then(|bytes| Capabilities::parse(&bytes).ok())
        .is_some_and(|contracts| contracts.has(SESSION_TRAFFIC))
}

/// A duration as a person would say it.
pub fn span(seconds: u64) -> String {
    let (minutes, hours) = (seconds / 60, seconds / 3600);
    match (hours, minutes) {
        (0, 0) => format!("{seconds}s"),
        (0, _) => format!("{minutes}m"),
        _ => format!("{hours}h {}m", minutes % 60),
    }
}

#[cfg(test)]
mod tests;
