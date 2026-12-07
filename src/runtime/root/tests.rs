use super::*;
use crate::runtime::test_fixture::{chmod, is_root, mode, private_dir};
use crate::test_support::test_dir;
use std::os::unix::fs::symlink;

fn env<'a>(xdg: Option<&'a Path>, home: Option<&'a Path>) -> StateEnv<'a> {
    StateEnv {
        xdg_state_home: xdg.map(Path::as_os_str),
        home: home.map(Path::as_os_str),
    }
}

/// A test directory with a private `state` subdirectory.
fn state_dir(name: &str) -> PathBuf {
    let dir = test_dir(name);
    private_dir(&dir.join("state"))
}

#[test]
fn follows_an_absolute_xdg_state_home() {
    let state = state_dir("root-xdg");
    let root = init(env(Some(&state), None)).unwrap();
    assert_eq!(root, fs::canonicalize(&state).unwrap().join("fwdports"));
}

#[test]
fn creates_the_root_as_a_private_real_directory() {
    let state = state_dir("root-private");
    let root = init(env(Some(&state), None)).unwrap();
    assert!(trust::is_real_dir(&root));
    assert_eq!(mode(&root), 0o700);
}

#[test]
fn relative_xdg_state_home_falls_back_to_home() {
    let home = state_dir("root-relative-xdg");
    let root = init(env(Some(Path::new("relative/state")), Some(&home))).unwrap();
    assert_eq!(
        root,
        fs::canonicalize(&home)
            .unwrap()
            .join(".local/state/fwdports")
    );
}

#[test]
fn empty_xdg_state_home_falls_back_to_home() {
    let home = state_dir("root-empty-xdg");
    let root = init(env(Some(Path::new("")), Some(&home))).unwrap();
    assert_eq!(
        root,
        fs::canonicalize(&home)
            .unwrap()
            .join(".local/state/fwdports")
    );
}

#[test]
fn missing_state_directories_under_home_are_created_private() {
    let home = state_dir("root-home-dirs");
    init(env(None, Some(&home))).unwrap();
    assert_eq!(mode(&home.join(".local")), 0o700);
    assert_eq!(mode(&home.join(".local/state")), 0o700);
}

#[test]
fn existing_state_directories_keep_their_mode() {
    let home = state_dir("root-home-existing");
    fs::create_dir(home.join(".local")).unwrap();
    chmod(&home.join(".local"), 0o755);
    init(env(None, Some(&home))).unwrap();
    assert_eq!(mode(&home.join(".local")), 0o755);
}

#[test]
fn relative_home_is_refused() {
    let err = init(env(None, Some(Path::new("home")))).unwrap_err();
    assert!(matches!(err, RuntimeError::HomeNotAbsolute), "{err:?}");
}

#[test]
fn unset_home_without_xdg_is_refused() {
    let err = init(env(None, None)).unwrap_err();
    assert!(matches!(err, RuntimeError::HomeNotAbsolute), "{err:?}");
}

#[test]
fn existing_root_is_made_private() {
    let state = state_dir("root-reprotect");
    fs::create_dir(state.join("fwdports")).unwrap();
    chmod(&state.join("fwdports"), 0o755);
    let root = init(env(Some(&state), None)).unwrap();
    assert_eq!(mode(&root), 0o700);
}

#[test]
fn root_that_is_a_file_is_refused() {
    let state = state_dir("root-file");
    fs::write(state.join("fwdports"), b"").unwrap();
    let err = init(env(Some(&state), None)).unwrap_err();
    assert!(
        matches!(err, RuntimeError::StateRootNotDirectory(_)),
        "{err:?}"
    );
}

#[test]
fn root_that_is_a_symlink_is_refused() {
    let state = state_dir("root-symlink");
    let elsewhere = private_dir(&state.join("elsewhere"));
    symlink(&elsewhere, state.join("fwdports")).unwrap();
    let err = init(env(Some(&state), None)).unwrap_err();
    assert!(
        matches!(err, RuntimeError::StateRootNotDirectory(_)),
        "{err:?}"
    );
    assert_eq!(mode(&elsewhere), 0o700, "the target is untouched");
}

#[test]
fn symlinked_state_parent_is_refused() {
    let dir = test_dir("root-parent-symlink");
    let real = private_dir(&dir.join("real"));
    symlink(&real, dir.join("state")).unwrap();
    let err = init(env(Some(&dir.join("state")), None)).unwrap_err();
    assert!(
        matches!(err, RuntimeError::StateParentNotDirectory(_)),
        "{err:?}"
    );
}

#[test]
fn state_parent_that_is_a_file_cannot_be_created() {
    let dir = test_dir("root-parent-file");
    fs::write(dir.join("state"), b"").unwrap();
    let err = init(env(Some(&dir.join("state")), None)).unwrap_err();
    assert!(
        matches!(err, RuntimeError::CannotCreateStateParent(..)),
        "{err:?}"
    );
}

#[test]
fn state_parent_below_a_file_cannot_be_created() {
    let dir = test_dir("root-parent-under-file");
    fs::write(dir.join("file"), b"").unwrap();
    let err = init(env(Some(&dir.join("file/state")), None)).unwrap_err();
    assert!(
        matches!(err, RuntimeError::CannotCreateStateParent(..)),
        "{err:?}"
    );
}

#[test]
fn state_parent_is_canonicalized() {
    let state = state_dir("root-canonical");
    let mut spelled = state.join("..").into_os_string();
    spelled.push("/state/");
    let root = init(env(Some(Path::new(&spelled)), None)).unwrap();
    assert_eq!(root, fs::canonicalize(&state).unwrap().join("fwdports"));
}

#[test]
fn unsearchable_state_parent_cannot_be_resolved() {
    if is_root() {
        return; // root searches any directory
    }
    let state = state_dir("root-unsearchable");
    chmod(&state, 0o600);
    let err = init(env(Some(&state), None)).unwrap_err();
    chmod(&state, 0o700);
    assert!(
        matches!(err, RuntimeError::CannotResolveStateParent(_)),
        "{err:?}"
    );
}

#[test]
fn restrictive_umask_still_yields_private_directories() {
    crate::isolated_test!(restrictive_umask_still_yields_private_directories, {
        // 0277 would strip the owner's write and search bits from the
        // creation mode; Bash forced umask 077, so every directory it
        // created was 0700.
        let home = state_dir("root-umask");
        // SAFETY: umask has no preconditions; this runs in its own process.
        unsafe { libc::umask(0o277) };
        let root = init(env(None, Some(&home))).unwrap();
        assert_eq!(mode(&home.join(".local")), 0o700);
        assert_eq!(mode(&home.join(".local/state")), 0o700);
        assert_eq!(mode(&root), 0o700);
    });
}

#[test]
fn trailing_slash_on_home_is_harmless() {
    let home = state_dir("root-home-slash");
    let mut spelled = home.clone().into_os_string();
    spelled.push("/");
    let root = init(env(None, Some(Path::new(&spelled)))).unwrap();
    assert_eq!(
        root,
        fs::canonicalize(&home)
            .unwrap()
            .join(".local/state/fwdports")
    );
}

#[test]
fn relative_xdg_without_home_is_refused() {
    let err = init(env(Some(Path::new("state")), None)).unwrap_err();
    assert!(matches!(err, RuntimeError::HomeNotAbsolute), "{err:?}");
}
