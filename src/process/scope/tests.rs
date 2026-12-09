use super::*;
use crate::process::scripted::{Scripted, process};

/// Distinct, so a rule that filters on the wrong ID fails.
const GROUP: u32 = 4300;
const SESSION: u32 = 4242;

fn id(value: u32) -> Id {
    Id::new(value).unwrap()
}

fn members(observation: Observation) -> Vec<u32> {
    match observation {
        Observation::Members(members) => members.iter().map(|p| p.pid).collect(),
        other => panic!("expected members, got {other:?}"),
    }
}

/// A table with one unrelated process, so "no members" is not "no table".
fn bystander() -> Vec<crate::process::Process> {
    vec![process(1, 1, 1, 'S')]
}

// group

#[test]
fn failed_group_scan_is_indeterminate_not_absent() {
    let table = Scripted::new(vec![None]);
    assert_eq!(group(&table, id(GROUP)), Observation::Indeterminate);
}

#[test]
fn group_lists_every_member_including_zombies() {
    let table = Scripted::new(vec![Some(vec![
        process(GROUP, GROUP, SESSION, 'S'),
        process(4243, GROUP, SESSION, 'Z'),
        process(5000, 5000, 5000, 'S'),
    ])]);
    assert_eq!(members(group(&table, id(GROUP))), [GROUP, 4243]);
}

#[test]
fn transient_empty_group_is_scanned_again() {
    let table = Scripted::new(vec![
        Some(bystander()),
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
    ]);
    assert_eq!(members(group(&table, id(GROUP))), [GROUP]);
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn group_absence_takes_exactly_two_scans() {
    let table = Scripted::new(vec![Some(bystander())]);
    assert_eq!(group(&table, id(GROUP)), Observation::Absent);
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn group_found_at_once_takes_one_scan() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'S')])]);
    group(&table, id(GROUP));
    assert_eq!(table.scanned.get(), 1);
}

#[test]
fn empty_then_failed_group_scan_is_indeterminate() {
    let table = Scripted::new(vec![Some(bystander()), None]);
    assert_eq!(group(&table, id(GROUP)), Observation::Indeterminate);
}

#[test]
fn zombie_only_group_has_no_live_members() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'Z')])]);
    assert_eq!(live_group(&table, id(GROUP)), Observation::Absent);
}

#[test]
fn zombie_only_group_absence_takes_two_scans() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'Z')])]);
    live_group(&table, id(GROUP));
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn zombie_only_group_scan_then_live_member_is_live() {
    // A child forked just before its parent exited can miss the first scan.
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'Z')]),
        Some(vec![process(4243, GROUP, SESSION, 'S')]),
    ]);
    assert_eq!(members(live_group(&table, id(GROUP))), [4243]);
}

#[test]
fn group_member_in_another_session_is_still_a_group_member() {
    // Membership is by group alone; verification judges the session.
    let table = Scripted::new(vec![Some(vec![process(4243, GROUP, 5000, 'S')])]);
    assert_eq!(members(group(&table, id(GROUP))), [4243]);
}

#[test]
fn dead_state_counts_as_inert() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'X')])]);
    assert_eq!(live_group(&table, id(GROUP)), Observation::Absent);
}

#[test]
fn mixed_group_keeps_only_live_members() {
    let table = Scripted::new(vec![Some(vec![
        process(GROUP, GROUP, SESSION, 'Z'),
        process(4243, GROUP, SESSION, 'S'),
    ])]);
    assert_eq!(members(live_group(&table, id(GROUP))), [4243]);
}

#[test]
fn failed_live_group_scan_is_indeterminate() {
    let table = Scripted::new(vec![None]);
    assert_eq!(live_group(&table, id(GROUP)), Observation::Indeterminate);
}

// session

#[test]
fn session_selects_by_session_id() {
    let table = Scripted::new(vec![Some(vec![
        process(SESSION, SESSION, SESSION, 'S'),
        process(4243, 4243, SESSION, 'S'),
        process(5000, 5000, 5000, 'S'),
    ])]);
    assert_eq!(members(session(&table, id(SESSION))), [SESSION, 4243]);
}

#[test]
fn process_without_a_readable_session_is_not_a_member() {
    let mut foreign = process(4243, 4243, SESSION, 'S');
    foreign.sid = None;
    let table = Scripted::new(vec![Some(vec![
        process(SESSION, SESSION, SESSION, 'S'),
        foreign,
    ])]);
    assert_eq!(members(session(&table, id(SESSION))), [SESSION]);
}

#[test]
fn session_member_in_group_zero_is_indeterminate() {
    let table = Scripted::new(vec![Some(vec![process(SESSION, 0, SESSION, 'S')])]);
    assert_eq!(session(&table, id(SESSION)), Observation::Indeterminate);
}

#[test]
fn failed_session_scan_is_indeterminate() {
    let table = Scripted::new(vec![None]);
    assert_eq!(
        live_session(&table, id(SESSION)),
        Observation::Indeterminate
    );
}

#[test]
fn zombie_only_session_is_absent_after_two_scans() {
    let table = Scripted::new(vec![Some(vec![process(SESSION, SESSION, SESSION, 'Z')])]);
    table.signalable.set(true);
    assert_eq!(live_session(&table, id(SESSION)), Observation::Absent);
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn mixed_session_keeps_only_live_members() {
    let table = Scripted::new(vec![Some(vec![
        process(SESSION, SESSION, SESSION, 'Z'),
        process(4243, 4243, SESSION, 'S'),
    ])]);
    assert_eq!(members(live_session(&table, id(SESSION))), [4243]);
}

#[test]
fn member_appearing_on_the_second_session_scan_is_live() {
    let table = Scripted::new(vec![
        Some(bystander()),
        Some(vec![process(4243, 4243, SESSION, 'S')]),
    ]);
    assert_eq!(members(live_session(&table, id(SESSION))), [4243]);
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn two_empty_session_scans_prove_absence() {
    let table = Scripted::new(vec![Some(bystander())]);
    assert_eq!(live_session(&table, id(SESSION)), Observation::Absent);
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn live_anchor_after_two_empty_scans_is_indeterminate() {
    // A process answers at the session's PID yet no scan saw it in the
    // session: PID reuse or a race, neither proof of emptiness.
    let table = Scripted::new(vec![Some(bystander())]);
    table.signalable.set(true);
    assert_eq!(
        live_session(&table, id(SESSION)),
        Observation::Indeterminate
    );
}

#[test]
fn zombie_scan_then_empty_scan_is_absent_despite_a_live_anchor() {
    let table = Scripted::new(vec![
        Some(vec![process(SESSION, SESSION, SESSION, 'Z')]),
        Some(bystander()),
    ]);
    table.signalable.set(true);
    assert_eq!(live_session(&table, id(SESSION)), Observation::Absent);
}

#[test]
fn empty_scan_then_zombie_scan_is_absent_despite_a_live_anchor() {
    let table = Scripted::new(vec![
        Some(bystander()),
        Some(vec![process(SESSION, SESSION, SESSION, 'Z')]),
    ]);
    table.signalable.set(true);
    assert_eq!(live_session(&table, id(SESSION)), Observation::Absent);
}

#[test]
fn session_member_in_another_group_is_a_member() {
    let table = Scripted::new(vec![Some(vec![process(4243, GROUP, SESSION, 'S')])]);
    assert_eq!(members(session(&table, id(SESSION))), [4243]);
}

#[test]
fn empty_then_failed_session_scan_is_indeterminate() {
    let table = Scripted::new(vec![Some(bystander()), None]);
    assert_eq!(
        live_session(&table, id(SESSION)),
        Observation::Indeterminate
    );
}

// waits

#[test]
fn group_wait_ends_when_the_group_empties() {
    let live = Some(vec![process(GROUP, GROUP, SESSION, 'S')]);
    let table = Scripted::new(vec![live.clone(), live, Some(bystander())]);
    assert_eq!(
        wait_group_empty(&table, id(GROUP), 3, Duration::ZERO),
        Ok(())
    );
}

#[test]
fn group_wait_gives_up_after_its_attempts() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'S')])]);
    assert_eq!(
        wait_group_empty(&table, id(GROUP), 2, Duration::ZERO),
        Err(WaitError::Remains)
    );
    assert_eq!(table.scanned.get(), 3, "the first look plus two attempts");
}

#[test]
fn group_wait_stops_at_an_inspection_failure() {
    let table = Scripted::new(vec![None]);
    assert_eq!(
        wait_group_empty(&table, id(GROUP), 5, Duration::ZERO),
        Err(WaitError::Indeterminate)
    );
    assert_eq!(table.scanned.get(), 1);
}

#[test]
fn exit_wake_needs_two_complete_scans() {
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(bystander()),
        Some(bystander()),
    ]);
    let woke_at = std::cell::Cell::new(None);
    assert_eq!(
        wait_group_empty_with(
            &table,
            id(GROUP),
            1,
            Duration::from_millis(10),
            Some(|_| {
                woke_at.set(Some(table.scanned.get()));
                Ok(true)
            })
        ),
        Ok(())
    );
    assert_eq!(woke_at.get(), Some(1));
    assert_eq!(table.scanned.get(), 3);
}

#[test]
fn worker_surviving_exit_wake_gets_every_scheduled_retry() {
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(vec![process(4243, GROUP, SESSION, 'S')]),
    ]);
    let start = std::time::Instant::now();
    assert_eq!(
        wait_group_empty_with(
            &table,
            id(GROUP),
            2,
            Duration::from_millis(10),
            Some(|_| Ok(true))
        ),
        Err(WaitError::Remains)
    );
    assert_eq!(table.scanned.get(), 4, "initial, wake, and both retries");
    assert!(start.elapsed() >= Duration::from_millis(20));
}

#[test]
fn incomplete_exit_wake_scan_cannot_replace_the_scheduled_retry() {
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(bystander()),
        None,
        Some(vec![process(4243, GROUP, SESSION, 'S')]),
    ]);
    let start = std::time::Instant::now();
    assert_eq!(
        wait_group_empty_with(
            &table,
            id(GROUP),
            1,
            Duration::from_millis(10),
            Some(|_| Ok(true))
        ),
        Err(WaitError::Remains)
    );
    assert_eq!(table.scanned.get(), 4);
    assert!(start.elapsed() >= Duration::from_millis(10));
}

#[test]
fn interrupted_exit_watch_falls_back_to_polling() {
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(vec![process(4243, GROUP, SESSION, 'S')]),
        Some(bystander()),
    ]);
    let calls = std::cell::Cell::new(0);
    let start = std::time::Instant::now();
    assert_eq!(
        wait_group_empty_with(
            &table,
            id(GROUP),
            2,
            Duration::from_millis(10),
            Some(|_| {
                calls.set(calls.get() + 1);
                Err(std::io::ErrorKind::Interrupted.into())
            })
        ),
        Ok(())
    );
    assert_eq!(calls.get(), 1, "disable the interrupted watch");
    assert_eq!(table.scanned.get(), 4);
    assert!(start.elapsed() >= Duration::from_millis(20));
}

#[test]
fn exit_watch_timeout_keeps_the_watch_for_the_next_wait() {
    let table = Scripted::new(vec![
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(vec![process(GROUP, GROUP, SESSION, 'S')]),
        Some(bystander()),
    ]);
    let calls = std::cell::Cell::new(0);
    assert_eq!(
        wait_group_empty_with(
            &table,
            id(GROUP),
            2,
            Duration::from_millis(10),
            Some(|_| {
                calls.set(calls.get() + 1);
                Ok(calls.get() == 2)
            })
        ),
        Ok(())
    );
    assert_eq!(calls.get(), 2);
    assert_eq!(table.scanned.get(), 4);
}

#[test]
fn session_wait_retries_a_transient_inspection_failure() {
    let table = Scripted::new(vec![
        None,
        Some(vec![process(4243, 4243, SESSION, 'S')]),
        Some(bystander()),
    ]);
    assert_eq!(
        wait_session_empty(&table, id(SESSION), 3, Duration::ZERO),
        Ok(())
    );
}

#[test]
fn session_wait_reports_a_persistent_inspection_failure() {
    let table = Scripted::new(vec![None]);
    assert_eq!(
        wait_session_empty(&table, id(SESSION), 2, Duration::ZERO),
        Err(WaitError::Indeterminate)
    );
    assert_eq!(table.scanned.get(), 3);
}

#[test]
fn session_wait_reports_remaining_members() {
    let table = Scripted::new(vec![Some(vec![process(4243, 4243, SESSION, 'S')])]);
    assert_eq!(
        wait_session_empty(&table, id(SESSION), 1, Duration::ZERO),
        Err(WaitError::Remains)
    );
}

#[test]
fn zero_retry_group_wait_looks_once() {
    let table = Scripted::new(vec![Some(vec![process(GROUP, GROUP, SESSION, 'S')])]);
    assert_eq!(
        wait_group_empty(&table, id(GROUP), 0, Duration::ZERO),
        Err(WaitError::Remains)
    );
    assert_eq!(table.scanned.get(), 1);
}

#[test]
fn zero_retry_session_wait_looks_once() {
    let table = Scripted::new(vec![Some(vec![process(4243, 4243, SESSION, 'S')])]);
    assert_eq!(
        wait_session_empty(&table, id(SESSION), 0, Duration::ZERO),
        Err(WaitError::Remains)
    );
    assert_eq!(table.scanned.get(), 1);
}
