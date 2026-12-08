//! A process table that replays scripted scans, for the membership rules'
//! tests.

use super::{Process, ProcessTable, ScanError, StartIdentity};
use std::cell::{Cell, RefCell};
use std::collections::HashMap;

/// Replays `scans` in order (`None` is a failed scan), repeating the last
/// one once they run out, and counts the scans made.
///
/// `inspect` answers only for PIDs it was told about, so a rule that
/// inspects the wrong ID (a group or session instead of the leader) finds
/// nothing rather than passing by accident.
pub(crate) struct Scripted {
    scans: Vec<Option<Vec<Process>>>,
    pub scanned: Cell<usize>,
    /// Per PID, successive answers to `inspect`, the last repeating:
    /// `Some(Some(start))` a live process, `Some(None)` no such process,
    /// `None` a failed inspection.
    starts: RefCell<HashMap<u32, Vec<Option<Option<&'static str>>>>>,
    pub inspected: Cell<usize>,
    pub signalable: Cell<bool>,
}

impl Scripted {
    pub fn new(scans: Vec<Option<Vec<Process>>>) -> Self {
        assert!(
            !scans.is_empty(),
            "a scripted table needs at least one scan"
        );
        Self {
            scans,
            scanned: Cell::new(0),
            starts: RefCell::new(HashMap::new()),
            inspected: Cell::new(0),
            signalable: Cell::new(false),
        }
    }

    /// Answer successive inspections of `pid` with `answers`.
    pub fn inspecting(self, pid: u32, answers: &[Option<Option<&'static str>>]) -> Self {
        assert!(!answers.is_empty(), "at least one answer");
        self.starts.borrow_mut().insert(pid, answers.to_vec());
        self
    }
}

impl ProcessTable for Scripted {
    fn scan(&self) -> Result<Vec<Process>, ScanError> {
        let index = self.scanned.get().min(self.scans.len() - 1);
        self.scanned.set(self.scanned.get() + 1);
        self.scans[index].clone().ok_or(ScanError::Malformed)
    }

    fn inspect(&self, pid: u32) -> Result<Option<Process>, ScanError> {
        self.inspected.set(self.inspected.get() + 1);
        let mut starts = self.starts.borrow_mut();
        let Some(answers) = starts.get_mut(&pid) else {
            return Ok(None);
        };
        let answer = if answers.len() > 1 {
            answers.remove(0)
        } else {
            answers[0]
        };
        let found = answer.ok_or(ScanError::Malformed)?;
        Ok(found.map(|start| Process {
            start: StartIdentity::parse(start),
            ..process(pid, pid, pid, 'S')
        }))
    }

    fn signalable(&self, _pid: u32) -> bool {
        self.signalable.get()
    }
}

/// The start identity scripted processes report unless told otherwise.
pub(crate) const START: &str = "linux:100";

/// A process on no terminal with the given IDs and state.
pub(crate) fn process(pid: u32, pgid: u32, sid: u32, state: char) -> Process {
    Process {
        pid,
        ppid: 1,
        pgid,
        sid: Some(sid),
        tty: None,
        state,
        start: StartIdentity::parse(START),
    }
}
