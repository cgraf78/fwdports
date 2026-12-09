use super::*;
use crate::runtime::test_fixture::{Fixture, chmod, mode};
use std::os::unix::fs::symlink;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

fn lock_path(fixture: &Fixture) -> PathBuf {
    fixture.root.join(LOCK_FILE)
}

/// [`acquire`] after this process gave the lock up, allowing a moment for
/// a child another test thread is starting. Between `fork` and `exec` the
/// child holds a copy of every descriptor, close-on-exec ones included,
/// and an `flock` lasts while any copy is open, so a lock given up in that
/// window stays held until the child execs.
fn reacquire(fixture: &Fixture) -> LifecycleLock {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match acquire(&fixture.root, &fixture.ctx) {
            Err(LockError::AlreadyLocked) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            result => return result.unwrap(),
        }
    }
}

#[test]
fn acquire_creates_a_private_lock_file() {
    let fixture = Fixture::new("lock-create");
    let _lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    let path = lock_path(&fixture);
    assert!(fs::symlink_metadata(&path).unwrap().is_file());
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn held_lock_refuses_another_operation() {
    let fixture = Fixture::new("lock-held");
    let _lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::AlreadyLocked), "{err:?}");
    assert_eq!(err.status(), STATUS_BUSY);
}

#[test]
fn brief_acquisition_still_fails_on_a_lock_held_past_its_window() {
    let fixture = Fixture::new("lock-brief-held");
    let _lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    let started = Instant::now();
    let err = acquire_briefly(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::AlreadyLocked), "{err:?}");
    assert_eq!(err.status(), STATUS_BUSY);
    assert!(started.elapsed() >= BRIEF_WAIT, "{:?}", started.elapsed());
}

// A real short hold is not timed here: a child another test thread forks
// can keep a released lock held for an unbounded moment (see
// `reacquire`), so success after contention is pinned on the retry loop.
#[test]
fn contention_is_retried_in_steps_until_the_window_closes() {
    let mut calls = 0;
    let result: Result<(), _> =
        retry_contended(Duration::from_millis(50), Duration::from_millis(10), || {
            calls += 1;
            Err(LockError::AlreadyLocked)
        });
    assert!(matches!(result, Err(LockError::AlreadyLocked)));
    // About five steps; the bound only guards against spinning.
    assert!((2..=10).contains(&calls), "{calls}");

    let mut calls = 0;
    let result = retry_contended(BRIEF_WAIT, Duration::from_millis(1), || {
        calls += 1;
        if calls < 3 {
            Err(LockError::AlreadyLocked)
        } else {
            Ok(calls)
        }
    });
    assert_eq!(result.unwrap(), 3);
}

#[test]
fn only_contention_is_retried() {
    for err in [
        LockError::Changed,
        LockError::InvalidOwnership,
        LockError::OwnershipLost,
        LockError::RootUnavailable,
    ] {
        let mut first = Some(err);
        let mut calls = 0;
        let result: Result<(), _> = retry_contended(BRIEF_WAIT, Duration::from_millis(1), || {
            calls += 1;
            Err(first.take().unwrap_or(LockError::AlreadyLocked))
        });
        assert!(
            !matches!(result, Err(LockError::AlreadyLocked)),
            "{result:?}"
        );
        assert_eq!(calls, 1);
    }
}

#[test]
fn dropping_the_lock_releases_it() {
    // What a crashed holder leaves: the kernel drops the lock with the
    // descriptor, so no stale state needs recovery.
    let fixture = Fixture::new("lock-drop");
    drop(acquire(&fixture.root, &fixture.ctx).unwrap());
    reacquire(&fixture);
}

#[test]
fn release_succeeds_and_frees_the_lock() {
    let fixture = Fixture::new("lock-release");
    acquire(&fixture.root, &fixture.ctx)
        .unwrap()
        .release()
        .unwrap();
    reacquire(&fixture);
}

#[test]
fn existing_lock_file_is_reused() {
    let fixture = Fixture::new("lock-reuse");
    fs::write(lock_path(&fixture), b"").unwrap();
    chmod(&lock_path(&fixture), 0o600);
    acquire(&fixture.root, &fixture.ctx).unwrap();
}

#[test]
fn concurrent_contenders_admit_exactly_one() {
    const CONTENDERS: usize = 8;
    let fixture = Fixture::new("lock-contenders");
    let root = Arc::new(fixture.root.clone());
    // Every contender holds what it got until all have tried, so a winner
    // cannot release early and let a second one in.
    let tried = Arc::new(Barrier::new(CONTENDERS));
    let start = Arc::new(Barrier::new(CONTENDERS));
    let threads: Vec<_> = (0..CONTENDERS)
        .map(|_| {
            let (root, tried, start) = (root.clone(), tried.clone(), start.clone());
            std::thread::spawn(move || {
                start.wait();
                let result = acquire(&root, &TrustContext::current());
                tried.wait();
                result.is_ok()
            })
        })
        .collect();
    let winners = threads
        .into_iter()
        .map(|t| t.join().unwrap())
        .filter(|won| *won)
        .count();
    assert_eq!(winners, 1);
}

#[test]
fn lock_descriptor_is_not_inherited_by_children() {
    let fixture = Fixture::new("lock-cloexec");
    let lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    // SAFETY: the descriptor is owned by the lock and open for the call.
    let flags = unsafe { libc::fcntl(lock.file.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
}

#[test]
fn symlink_at_the_lock_path_is_invalid_ownership() {
    let fixture = Fixture::new("lock-symlink");
    let target = fixture.dir.join("target");
    symlink(&target, lock_path(&fixture)).unwrap();
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::InvalidOwnership), "{err:?}");
    assert_eq!(err.status(), STATUS_INVALID);
    assert!(
        !target.exists(),
        "the symlink is not followed to create its target"
    );
}

#[test]
fn directory_at_the_lock_path_is_invalid_ownership() {
    let fixture = Fixture::new("lock-directory");
    fs::create_dir(lock_path(&fixture)).unwrap();
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::InvalidOwnership), "{err:?}");
}

#[test]
fn fifo_at_the_lock_path_is_invalid_ownership_without_blocking() {
    let fixture = Fixture::new("lock-fifo");
    let c_path = CString::new(lock_path(&fixture).as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::InvalidOwnership), "{err:?}");
}

#[test]
fn group_writable_lock_file_is_invalid_ownership() {
    let fixture = Fixture::new("lock-writable");
    fs::write(lock_path(&fixture), b"").unwrap();
    chmod(&lock_path(&fixture), 0o620);
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::InvalidOwnership), "{err:?}");
}

#[test]
fn missing_root_is_unavailable() {
    let fixture = Fixture::new("lock-missing-root");
    let err = acquire(&fixture.root.join("missing"), &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::RootUnavailable), "{err:?}");
    assert_eq!(err.status(), 1);
}

#[test]
fn symlinked_root_is_unavailable() {
    let fixture = Fixture::new("lock-symlink-root");
    let link = fixture.dir.join("root-link");
    symlink(&fixture.root, &link).unwrap();
    let err = acquire(&link, &fixture.ctx).unwrap_err();
    assert!(matches!(err, LockError::RootUnavailable), "{err:?}");
}

#[test]
fn untrusted_root_is_refused() {
    let fixture = Fixture::new("lock-untrusted-root");
    chmod(&fixture.root, 0o770);
    let err = acquire(&fixture.root, &fixture.ctx).unwrap_err();
    chmod(&fixture.root, 0o700);
    assert!(matches!(err, LockError::Untrusted(_)), "{err:?}");
    assert_eq!(err.status(), 1);
}

#[test]
fn lock_file_replaced_while_locking_is_reported_busy() {
    let fixture = Fixture::new("lock-replaced");
    let err = acquire_with(&fixture.root, &fixture.ctx, |path| {
        fs::remove_file(path).unwrap();
        fs::write(path, b"").unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, LockError::Changed), "{err:?}");
    assert_eq!(err.status(), STATUS_BUSY);
}

#[test]
fn release_after_retargeting_reports_lost_ownership() {
    let fixture = Fixture::new("lock-retargeted");
    let lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    let replacement = fixture.root.join("replacement");
    fs::write(&replacement, b"").unwrap();
    fs::rename(&replacement, lock_path(&fixture)).unwrap();
    let err = lock.release().unwrap_err();
    assert!(matches!(err, LockError::OwnershipLost), "{err:?}");
    assert_eq!(
        err.to_string(),
        "lifecycle lock ownership no longer matches"
    );
}

#[test]
fn release_after_removal_reports_lost_ownership() {
    let fixture = Fixture::new("lock-removed");
    let lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    fs::remove_file(lock_path(&fixture)).unwrap();
    assert!(matches!(lock.release(), Err(LockError::OwnershipLost)));
}

#[test]
fn open_failure_on_a_special_file_is_invalid_ownership() {
    // A socket at the path fails with ENXIO on Linux and EOPNOTSUPP on
    // macOS; the path's type decides, whatever the error.
    let fixture = Fixture::new("lock-classify-special");
    let path = lock_path(&fixture);
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path.
    assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    let err = classify(&path, io::Error::from_raw_os_error(libc::EOPNOTSUPP));
    assert!(matches!(err, LockError::InvalidOwnership), "{err:?}");
}

#[test]
fn open_failure_on_a_regular_file_is_an_open_error() {
    let fixture = Fixture::new("lock-classify-regular");
    let path = lock_path(&fixture);
    fs::write(&path, b"").unwrap();
    let err = classify(&path, io::Error::from_raw_os_error(libc::EACCES));
    assert!(matches!(err, LockError::Open(_)), "{err:?}");
    assert_eq!(err.status(), 1);
}

#[test]
fn lock_descriptor_is_writable() {
    // NFS emulates flock with a byte-range lock that needs write access.
    let fixture = Fixture::new("lock-writable-fd");
    let lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    // SAFETY: the descriptor is owned by the lock and open for the call.
    let flags = unsafe { libc::fcntl(lock.file.as_raw_fd(), libc::F_GETFL) };
    assert_eq!(flags & libc::O_ACCMODE, libc::O_RDWR);
}

#[test]
fn owner_read_only_lock_file_is_repaired() {
    let fixture = Fixture::new("lock-readonly-repaired");
    fs::write(lock_path(&fixture), b"").unwrap();
    chmod(&lock_path(&fixture), 0o400);
    let _lock = acquire(&fixture.root, &fixture.ctx).unwrap();
    assert_eq!(mode(&lock_path(&fixture)), 0o600);
}

#[test]
fn lock_file_created_under_a_restrictive_umask_stays_usable() {
    crate::isolated_test!(lock_file_created_under_a_restrictive_umask_stays_usable, {
        // 0577 would create the file with no owner bits at all.
        let fixture = Fixture::new("lock-umask");
        // SAFETY: umask has no preconditions; this runs in its own process.
        unsafe { libc::umask(0o577) };
        drop(acquire(&fixture.root, &fixture.ctx).unwrap());
        assert_eq!(mode(&lock_path(&fixture)), 0o600);
        acquire(&fixture.root, &fixture.ctx).unwrap();
    });
}
