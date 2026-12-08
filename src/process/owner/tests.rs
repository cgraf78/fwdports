use super::*;
use crate::process::Process;
use crate::process::scripted::{START, Scripted, process};

/// Distinct IDs, so a rule that reads the wrong one fails: the leader's
/// PID is its session, but job control has moved it to another group.
const LEADER: u32 = 4242;
const PGID: u32 = 4300;
const TTY: u64 = 0x8803;
const OTHER_TTY: u64 = 0x8804;

fn id(value: u32) -> Id {
    Id::new(value).unwrap()
}

fn leader() -> Leader {
    Leader {
        pid: id(LEADER),
        start: StartIdentity::parse(START).unwrap(),
        tty: TTY,
        pgid: id(PGID),
    }
}

/// A process in the leader's session on its terminal.
fn member(pid: u32, pgid: u32) -> Process {
    Process {
        tty: Some(TTY),
        ..process(pid, pgid, LEADER, 'S')
    }
}

/// A table whose every scan shows `members` and whose leader is live.
fn table(members: Vec<Process>) -> Scripted {
    Scripted::new(vec![Some(members)]).inspecting(LEADER, &[Some(Some(START))])
}

// group

#[test]
fn group_with_the_leader_and_matching_members_verifies() {
    let table = table(vec![member(LEADER, PGID), member(4243, PGID)]);
    assert_eq!(verify_group(&table, &leader()), Ok(id(PGID)));
}

#[test]
fn group_verification_inspects_the_leader_pid() {
    let table = table(vec![member(LEADER, PGID)]);
    verify_group(&table, &leader()).unwrap();
    assert_eq!(table.inspected.get(), 1);
}

#[test]
fn group_verification_needs_the_leader_alive() {
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(None)]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::LeaderGone)
    );
}

#[test]
fn failed_leader_inspection_is_uninspectable() {
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[None]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::LeaderUninspectable)
    );
}

#[test]
fn group_verification_needs_the_same_leader_lifetime() {
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(Some("linux:999"))]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::LeaderChanged)
    );
}

#[test]
fn leader_without_a_readable_start_identity_changed() {
    // macOS withholds the start of a process running as another user;
    // the scripted table models it as a start that fails to parse.
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(Some(""))]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::LeaderChanged)
    );
}

#[test]
fn vanished_group_is_gone() {
    let table = table(vec![process(1, 1, 1, 'S')]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::GroupGone)
    );
}

#[test]
fn unreadable_group_is_uninspectable() {
    let table = Scripted::new(vec![None]).inspecting(LEADER, &[Some(Some(START))]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::GroupUninspectable)
    );
}

#[test]
fn group_is_selected_by_the_recorded_group_not_the_leader_pid() {
    // Members of a group numbered like the leader's PID are not its group.
    let table = table(vec![member(LEADER, PGID), member(4250, LEADER)]);
    assert_eq!(verify_group(&table, &leader()), Ok(id(PGID)));
}

#[test]
fn group_member_in_another_session_is_unverifiable() {
    let stray = Process {
        sid: Some(5000),
        ..member(4243, PGID)
    };
    let table = table(vec![member(LEADER, PGID), stray]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::UnverifiableGroupMember)
    );
}

#[test]
fn group_member_without_a_readable_session_is_unverifiable() {
    let foreign = Process {
        sid: None,
        ..member(4243, PGID)
    };
    let table = table(vec![member(LEADER, PGID), foreign]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::UnverifiableGroupMember)
    );
}

#[test]
fn group_member_on_another_terminal_is_unverifiable() {
    let stray = Process {
        tty: Some(OTHER_TTY),
        ..member(4243, PGID)
    };
    let table = table(vec![member(LEADER, PGID), stray]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::UnverifiableGroupMember)
    );
}

#[test]
fn group_member_without_a_terminal_is_unverifiable() {
    let stray = Process {
        tty: None,
        ..member(4243, PGID)
    };
    let table = table(vec![member(LEADER, PGID), stray]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::UnverifiableGroupMember)
    );
}

#[test]
fn zombie_group_member_is_not_checked() {
    // A zombie has lost its terminal and, on macOS, its readable session.
    let zombie = Process {
        tty: None,
        sid: None,
        state: 'Z',
        ..member(4243, PGID)
    };
    let table = table(vec![member(LEADER, PGID), zombie]);
    assert_eq!(verify_group(&table, &leader()), Ok(id(PGID)));
}

#[test]
fn group_without_its_leader_is_refused() {
    let table = table(vec![member(4243, PGID)]);
    assert_eq!(
        verify_group(&table, &leader()),
        Err(OwnershipError::LeaderAbsentFromGroup)
    );
}

// session

#[test]
fn session_with_its_leader_verifies() {
    let table = table(vec![member(LEADER, PGID), member(4243, 4243)]);
    assert_eq!(
        verify_session(&table, &leader()),
        Ok(SessionScope {
            sid: id(LEADER),
            pgid: id(PGID)
        })
    );
}

#[test]
fn session_is_selected_by_the_leader_pid() {
    // A process in a session numbered like the group is not a member.
    let elsewhere = Process {
        tty: Some(TTY),
        ..process(LEADER, PGID, PGID, 'S')
    };
    let table = table(vec![elsewhere]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::SessionGone)
    );
}

#[test]
fn session_members_on_other_terminals_are_allowed() {
    // Only the leader's own scope is checked; a session member may have
    // detached from the terminal.
    let detached = Process {
        tty: None,
        ..member(4243, 4243)
    };
    let table = table(vec![member(LEADER, PGID), detached]);
    assert!(verify_session(&table, &leader()).is_ok());
}

#[test]
fn session_verification_checks_the_leader_before_and_after() {
    let table = table(vec![member(LEADER, PGID)]);
    verify_session(&table, &leader()).unwrap();
    assert_eq!(table.inspected.get(), 2);
}

#[test]
fn session_verification_needs_the_leader_alive() {
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(None)]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderGone)
    );
}

#[test]
fn session_verification_needs_the_same_leader_lifetime() {
    let table = table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(Some("linux:999"))]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderChanged)
    );
}

#[test]
fn empty_session_is_gone() {
    let table = table(vec![process(1, 1, 1, 'S')]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::SessionGone)
    );
}

#[test]
fn unreadable_session_is_uninspectable() {
    let table = Scripted::new(vec![None]).inspecting(LEADER, &[Some(Some(START))]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::SessionUninspectable)
    );
}

#[test]
fn session_without_its_leader_is_refused() {
    let table = table(vec![member(4243, 4243)]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderAbsentFromSession)
    );
}

#[test]
fn leader_in_another_group_changed_scope() {
    let table = table(vec![member(LEADER, 4243)]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderChangedScope)
    );
}

#[test]
fn leader_on_another_terminal_changed_scope() {
    let moved = Process {
        tty: Some(OTHER_TTY),
        ..member(LEADER, PGID)
    };
    let table = table(vec![moved]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderChangedScope)
    );
}

#[test]
fn leader_exiting_while_the_session_is_read_is_refused() {
    let table =
        table(vec![member(LEADER, PGID)]).inspecting(LEADER, &[Some(Some(START)), Some(None)]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderExitedDuringObservation)
    );
}

#[test]
fn leader_replaced_while_the_session_is_read_is_refused() {
    let table = table(vec![member(LEADER, PGID)])
        .inspecting(LEADER, &[Some(Some(START)), Some(Some("linux:999"))]);
    assert_eq!(
        verify_session(&table, &leader()),
        Err(OwnershipError::LeaderChangedDuringObservation)
    );
}

#[test]
fn bounded_session_verification_retries_a_failed_snapshot() {
    let table = Scripted::new(vec![None, Some(vec![member(LEADER, PGID)])])
        .inspecting(LEADER, &[Some(Some(START))]);
    assert!(verify_session_bounded(&table, &leader(), 3, Duration::ZERO).is_ok());
    assert_eq!(table.scanned.get(), 2);
}

#[test]
fn bounded_session_verification_returns_the_last_failure() {
    let table = Scripted::new(vec![None]).inspecting(LEADER, &[Some(Some(START))]);
    let err = verify_session_bounded(&table, &leader(), 3, Duration::ZERO).unwrap_err();
    assert_eq!(err, OwnershipError::SessionUninspectable);
    assert_eq!(table.scanned.get(), 3);
}

#[test]
fn zero_attempts_still_verify_once() {
    let table = table(vec![member(LEADER, PGID)]);
    assert!(verify_session_bounded(&table, &leader(), 0, Duration::ZERO).is_ok());
}

#[test]
fn diagnostics_match_bash() {
    use OwnershipError::*;
    let cases = [
        (LeaderGone, "recorded leader is no longer live"),
        (LeaderUninspectable, "recorded leader is no longer live"),
        (LeaderChanged, "recorded leader process identity changed"),
        (GroupGone, "recorded process group is no longer live"),
        (
            GroupUninspectable,
            "recorded process group is no longer live",
        ),
        (
            UnverifiableGroupMember,
            "process group contains an unverifiable member",
        ),
        (
            LeaderAbsentFromGroup,
            "recorded leader is absent from its process group",
        ),
        (SessionGone, "recorded process session is no longer live"),
        (
            SessionUninspectable,
            "cannot inspect the recorded process session",
        ),
        (LeaderChangedScope, "recorded leader changed process scope"),
        (
            LeaderAbsentFromSession,
            "recorded leader is absent from its process session",
        ),
        (
            LeaderExitedDuringObservation,
            "recorded leader exited during session observation",
        ),
        (
            LeaderChangedDuringObservation,
            "recorded leader changed during session observation",
        ),
    ];
    for (err, message) in cases {
        assert_eq!(err.to_string(), message, "{err:?}");
    }
}
