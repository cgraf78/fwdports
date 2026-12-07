//! Executable-resolution tests. PATH-search expectations come from probing
//! `type -P` under `env -i` on Bash 5.3 and stock macOS Bash 3.2 (a
//! caller's `BASH_ENV` can rewrite PATH, so probes need a clean
//! environment).

use super::*;
use crate::test_support::test_dir;
use crate::trust::Platform;
use std::os::unix::fs::{PermissionsExt, symlink};

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

/// A private canonical root plus a context whose ancestor walks stop
/// there, keeping results independent of the host's real ancestors.
fn setup(name: &str) -> (PathBuf, TrustContext) {
    let root = fs::canonicalize(test_dir(name)).unwrap();
    chmod(&root, 0o700);
    let ctx = TrustContext {
        platform: Platform::Termux {
            prefix: root.clone(),
        },
        ..TrustContext::current()
    };
    (root, ctx)
}

fn dir(path: &Path) -> PathBuf {
    // One level at a time, never `create_dir_all`: intermediate
    // directories would take the runner's umask, which is group-writable
    // on some CI hosts and so (correctly) untrusted.
    fs::create_dir(path).unwrap();
    chmod(path, 0o700);
    path.to_owned()
}

fn tool(path: &Path, mode: u32) -> PathBuf {
    fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
    chmod(path, mode);
    path.to_owned()
}

fn joined(dirs: &[&Path]) -> String {
    let parts: Vec<&str> = dirs.iter().map(|d| d.to_str().unwrap()).collect();
    parts.join(":")
}

fn env<'a>(path: Option<&'a str>, cwd: &'a Path) -> SearchEnv<'a> {
    SearchEnv {
        path: path.map(OsStr::new),
        home: None,
        cwd,
    }
}

fn find(name: &str, path: &str, cwd: &Path) -> Result<PathBuf, ExecutableError> {
    find_in_path(OsStr::new(name), &env(Some(path), cwd))
}

fn find_slash(name: &str, cwd: &Path) -> Result<PathBuf, ExecutableError> {
    find_in_path(OsStr::new(name), &env(None, cwd))
}

// --- find_in_path: PATH search -------------------------------------------

#[test]
fn skips_non_executable_match_for_a_later_executable() {
    let (root, _) = setup("find-nonexec-first");
    let b = dir(&root.join("b"));
    let c = dir(&root.join("c"));
    tool(&b.join("tool"), 0o600);
    let want = tool(&c.join("tool"), 0o700);
    assert_eq!(find("tool", &joined(&[&b, &c]), &root), Ok(want));
}

#[test]
fn non_executable_only_match_is_not_found() {
    let (root, _) = setup("find-nonexec-only");
    let b = dir(&root.join("b"));
    tool(&b.join("tool"), 0o600);
    assert_eq!(
        find("tool", &joined(&[&b]), &root),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn directory_match_is_skipped() {
    let (root, _) = setup("find-dir");
    let a = dir(&root.join("a"));
    let c = dir(&root.join("c"));
    dir(&a.join("tool"));
    let want = tool(&c.join("tool"), 0o700);
    assert_eq!(find("tool", &joined(&[&a, &c]), &root), Ok(want));
}

#[test]
fn executable_fifo_stops_the_search() {
    // `type -P` accepts any executable non-directory, so an executable FIFO
    // earlier on PATH shadows a later real tool.
    let (root, _) = setup("find-fifo");
    let Some((fifo, path)) = shadowing_fifo(&root) else {
        return;
    };
    assert_eq!(find("tool", &path, &root), Ok(fifo));
}

#[test]
fn shadowing_fifo_fails_resolution_instead_of_using_a_later_tool() {
    let (root, ctx) = setup("canonical-fifo");
    let Some((fifo, path)) = shadowing_fifo(&root) else {
        return;
    };
    assert_eq!(
        canonical(OsStr::new("tool"), &env(Some(&path), &root), &ctx),
        Err(ExecutableError::NotRegularExecutable(fifo))
    );
}

#[test]
fn unexecutable_fifo_is_skipped_like_any_non_executable() {
    // A FIFO that fails `access(X_OK)` is skipped and the search moves on,
    // as `type -P` did. (CI's Termux emulator refuses X_OK even on a 0700
    // FIFO, so there this is the only FIFO behavior that exists.)
    let (root, _) = setup("find-fifo-noexec");
    let a = dir(&root.join("a"));
    let c = dir(&root.join("c"));
    make_fifo(&a.join("tool"), 0o600);
    let want = tool(&c.join("tool"), 0o700);
    assert_eq!(find("tool", &joined(&[&a, &c]), &root), Ok(want));
}

fn make_fifo(path: &Path, mode: u32) {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: c_path is a valid NUL-terminated path.
    // `mode_t` is 16 bits on macOS and 32 elsewhere.
    assert_eq!(
        unsafe { libc::mkfifo(c_path.as_ptr(), mode as libc::mode_t) },
        0
    );
    // Explicitly, since the creation mode is filtered by the umask.
    chmod(path, mode);
}

/// An executable FIFO `a/tool` before a real `c/tool`, and the PATH that
/// lists them in that order; `None` where the platform will not treat a
/// FIFO as executable, so the shadowing case cannot arise.
fn shadowing_fifo(root: &Path) -> Option<(PathBuf, String)> {
    let a = dir(&root.join("a"));
    let c = dir(&root.join("c"));
    let fifo = a.join("tool");
    make_fifo(&fifo, 0o700);
    tool(&c.join("tool"), 0o700);
    trust::is_executable(&fifo).then(|| (fifo, joined(&[&a, &c])))
}

#[test]
fn empty_leading_entry_means_the_current_directory() {
    let (root, _) = setup("find-cwd-leading");
    tool(&root.join("here"), 0o700);
    assert_eq!(
        find("here", ":/nonexistent", &root),
        Ok(PathBuf::from("./here"))
    );
}

#[test]
fn empty_trailing_entry_means_the_current_directory() {
    let (root, _) = setup("find-cwd-trailing");
    tool(&root.join("here"), 0o700);
    assert_eq!(
        find("here", "/nonexistent:", &root),
        Ok(PathBuf::from("./here"))
    );
}

#[test]
fn empty_interior_entry_means_the_current_directory() {
    let (root, _) = setup("find-cwd-interior");
    tool(&root.join("here"), 0o700);
    assert_eq!(
        find("here", "/nonexistent::/x", &root),
        Ok(PathBuf::from("./here"))
    );
}

#[test]
fn dot_entry_means_the_current_directory() {
    let (root, _) = setup("find-cwd-dot");
    tool(&root.join("here"), 0o700);
    assert_eq!(find("here", ".:/x", &root), Ok(PathBuf::from("./here")));
}

#[test]
fn cwd_entries_search_the_given_directory_only() {
    let (root, _) = setup("find-cwd-elsewhere");
    tool(&root.join("here"), 0o700);
    let other = dir(&root.join("other"));
    assert_eq!(
        find("here", ":/nonexistent", &other),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn trailing_slash_entry_adds_no_extra_slash() {
    let (root, _) = setup("find-trailing-slash");
    let a = dir(&root.join("a"));
    tool(&a.join("tool"), 0o700);
    assert_eq!(
        find("tool", &format!("{}/", a.display()), &root),
        Ok(PathBuf::from(format!("{}/tool", a.display())))
    );
}

#[test]
fn interior_double_slash_is_kept() {
    let (root, _) = setup("find-double-slash");
    let a = dir(&root.join("a"));
    tool(&a.join("tool"), 0o700);
    let found = find("tool", &format!("{}//a", root.display()), &root).unwrap();
    assert_eq!(
        found.as_os_str(),
        OsStr::new(&format!("{}//a/tool", root.display()))
    );
}

#[test]
fn relative_entry_yields_relative_result() {
    let (root, _) = setup("find-relative-entry");
    let a = dir(&root.join("a"));
    tool(&a.join("tool"), 0o700);
    assert_eq!(find("tool", "a", &root), Ok(PathBuf::from("a/tool")));
}

#[test]
fn empty_name_finds_nothing() {
    let (root, _) = setup("find-empty-name");
    assert_eq!(
        find("", root.to_str().unwrap(), &root),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn divergence_unset_path_finds_nothing() {
    // Bash would fall back to a default PATH that includes `.`.
    let (root, _) = setup("find-unset-path");
    tool(&root.join("sh"), 0o700);
    assert_eq!(find_slash("sh", &root), Err(ExecutableError::NotFound));
}

// --- find_in_path: `~` in PATH -------------------------------------------

#[test]
fn tilde_entry_expands_to_home() {
    let (root, _) = setup("find-tilde");
    let bin = dir(&root.join("bin"));
    tool(&bin.join("tool"), 0o700);
    let search = SearchEnv {
        path: Some(OsStr::new("~/bin")),
        home: Some(root.as_os_str()),
        cwd: &root,
    };
    assert_eq!(
        find_in_path(OsStr::new("tool"), &search),
        Ok(bin.join("tool"))
    );
}

#[test]
fn bare_tilde_entry_is_home() {
    let (root, _) = setup("find-tilde-bare");
    tool(&root.join("tool"), 0o700);
    let search = SearchEnv {
        path: Some(OsStr::new("~")),
        home: Some(root.as_os_str()),
        cwd: &root,
    };
    assert_eq!(
        find_in_path(OsStr::new("tool"), &search),
        Ok(root.join("tool"))
    );
}

#[test]
fn bare_tilde_with_empty_home_is_the_current_directory() {
    // `HOME= PATH='~' bash -c 'type -P tool'` prints `./tool`: an entry
    // that expands to nothing searches the working directory.
    let (root, _) = setup("find-tilde-empty-home");
    tool(&root.join("tool"), 0o700);
    let search = SearchEnv {
        path: Some(OsStr::new("~")),
        home: Some(OsStr::new("")),
        cwd: &root,
    };
    assert_eq!(
        find_in_path(OsStr::new("tool"), &search),
        Ok(PathBuf::from("./tool"))
    );
}

#[test]
fn tilde_plus_is_refused() {
    // Bash expanded `~+` to `$PWD`; refusing is safer than guessing it.
    let (root, _) = setup("find-tilde-plus");
    let search = SearchEnv {
        path: Some(OsStr::new("~+")),
        home: Some(root.as_os_str()),
        cwd: &root,
    };
    assert_eq!(
        find_in_path(OsStr::new("tool"), &search),
        Err(ExecutableError::UnexpandedPathEntry("~+".into()))
    );
}

#[test]
fn tilde_without_home_is_refused() {
    let (root, _) = setup("find-tilde-nohome");
    assert_eq!(
        find("tool", "~/bin", &root),
        Err(ExecutableError::UnexpandedPathEntry("~/bin".into()))
    );
}

#[test]
fn tilde_user_entry_is_refused() {
    // Bash looked up another user's home directory; refusing is safer than
    // guessing which directory that was.
    let (root, _) = setup("find-tilde-user");
    let search = SearchEnv {
        path: Some(OsStr::new("~root/bin")),
        home: Some(root.as_os_str()),
        cwd: &root,
    };
    assert_eq!(
        find_in_path(OsStr::new("tool"), &search),
        Err(ExecutableError::UnexpandedPathEntry("~root/bin".into()))
    );
}

#[test]
fn tilde_after_a_match_is_never_reached() {
    let (root, _) = setup("find-tilde-late");
    let a = dir(&root.join("a"));
    let want = tool(&a.join("tool"), 0o700);
    let path = format!("{}:~nobody", a.display());
    assert_eq!(find("tool", &path, &root), Ok(want));
}

#[test]
fn tilde_inside_an_entry_is_literal() {
    let (root, _) = setup("find-tilde-inner");
    let odd = dir(&root.join("x~"));
    let want = tool(&odd.join("tool"), 0o700);
    assert_eq!(find("tool", odd.to_str().unwrap(), &root), Ok(want));
}

// --- find_in_path: names with a slash ------------------------------------

#[test]
fn absolute_slash_name_is_returned_as_given() {
    let (root, _) = setup("find-slash-abs");
    let exe = tool(&root.join("tool"), 0o700);
    assert_eq!(find_slash(exe.to_str().unwrap(), &root), Ok(exe));
}

#[test]
fn relative_slash_name_is_returned_as_given() {
    let (root, _) = setup("find-slash-rel");
    tool(&root.join("tool"), 0o700);
    assert_eq!(find_slash("./tool", &root), Ok(PathBuf::from("./tool")));
}

#[test]
fn non_executable_slash_name_is_not_found() {
    let (root, _) = setup("find-slash-noexec");
    tool(&root.join("noexec"), 0o600);
    assert_eq!(
        find_slash("./noexec", &root),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn directory_slash_name_is_not_found() {
    let (root, _) = setup("find-slash-dir");
    assert_eq!(
        find_slash(root.to_str().unwrap(), &root),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn symlink_slash_name_is_returned_unresolved() {
    let (root, _) = setup("find-slash-link");
    tool(&root.join("tool"), 0o700);
    symlink("tool", root.join("link")).unwrap();
    assert_eq!(find_slash("./link", &root), Ok(PathBuf::from("./link")));
}

// --- follow_links --------------------------------------------------------

/// `l0 -> real`, `l1 -> l0`, ..., so `lN` is N+1 hops from `real`.
fn chain(root: &Path, links: usize) {
    tool(&root.join("real"), 0o700);
    let mut previous = String::from("real");
    for i in 0..links {
        let name = format!("l{i}");
        symlink(&previous, root.join(&name)).unwrap();
        previous = name;
    }
}

fn bytes_of(path: &Path) -> Vec<u8> {
    path.as_os_str().as_bytes().to_vec()
}

#[test]
fn forty_hops_are_followed() {
    let (root, _) = setup("links-forty");
    chain(&root, 40);
    assert_eq!(
        follow_links(bytes_of(&root.join("l39"))),
        Ok(bytes_of(&root.join("real")))
    );
}

#[test]
fn forty_one_hops_fail_closed() {
    // Bash bounded its walk at 40 hops.
    let (root, _) = setup("links-forty-one");
    chain(&root, 41);
    assert_eq!(
        follow_links(bytes_of(&root.join("l40"))),
        // The error names the link at which the limit was reached.
        Err(ExecutableError::LinkChain(root.join("l0")))
    );
}

#[test]
fn link_cycle_fails_closed() {
    let (root, _) = setup("links-cycle");
    symlink("b", root.join("a")).unwrap();
    symlink("a", root.join("b")).unwrap();
    assert!(matches!(
        follow_links(bytes_of(&root.join("a"))),
        Err(ExecutableError::LinkChain(_))
    ));
}

#[test]
fn relative_targets_resolve_against_the_link_directory() {
    let (root, _) = setup("links-relative");
    let sub = dir(&root.join("sub"));
    tool(&root.join("real"), 0o700);
    symlink("../real", sub.join("link")).unwrap();
    assert_eq!(
        follow_links(bytes_of(&sub.join("link"))),
        Ok(format!("{}/../real", sub.display()).into_bytes())
    );
}

// --- canonical -----------------------------------------------------------

#[test]
fn canonicalization() {
    // portability-test canonicalization_case: a relative link resolves to
    // its target without readlink -f.
    let (root, ctx) = setup("canonicalization");
    let real = tool(&root.join("real"), 0o700);
    symlink("real", root.join("link")).unwrap();
    assert_eq!(
        canonical(root.join("link").as_os_str(), &env(None, &root), &ctx),
        Ok(real)
    );
}

#[test]
fn relative_entry_result_joins_the_working_directory() {
    let (root, ctx) = setup("canonical-relative");
    let bin = dir(&root.join("bin"));
    let want = tool(&bin.join("tool"), 0o700);
    assert_eq!(
        canonical(OsStr::new("tool"), &env(Some("bin"), &root), &ctx),
        Ok(want)
    );
}

#[test]
fn cwd_entry_result_joins_the_working_directory() {
    let (root, ctx) = setup("canonical-cwd");
    tool(&root.join("here"), 0o700);
    assert_eq!(
        canonical(OsStr::new("here"), &env(Some(":"), &root), &ctx),
        Ok(root.join("here"))
    );
}

#[test]
fn link_chain_through_directories_is_followed() {
    let (root, ctx) = setup("canonical-chain");
    let real_dir = dir(&dir(&root.join("real")).join("bin"));
    let real = tool(&real_dir.join("tool"), 0o700);
    let links = dir(&root.join("links"));
    symlink(&real, links.join("abs")).unwrap();
    symlink("abs", links.join("rel")).unwrap();
    let bin = dir(&root.join("bin"));
    symlink("../links/rel", bin.join("tool")).unwrap();
    assert_eq!(
        canonical(
            OsStr::new("tool"),
            &env(Some(bin.to_str().unwrap()), &root),
            &ctx
        ),
        Ok(real)
    );
}

#[test]
fn symlinked_directory_is_canonicalized() {
    let (root, ctx) = setup("canonical-dir-link");
    let real_dir = dir(&root.join("real"));
    let real = tool(&real_dir.join("tool"), 0o700);
    symlink("real", root.join("alias")).unwrap();
    let alias = root.join("alias");
    assert_eq!(
        canonical(
            OsStr::new("tool"),
            &env(Some(alias.to_str().unwrap()), &root),
            &ctx
        ),
        Ok(real)
    );
}

#[test]
fn dangling_link_is_not_found() {
    // `type -P` stats through the link, so a dangling one never matches.
    let (root, ctx) = setup("canonical-dangling");
    symlink("missing", root.join("tool")).unwrap();
    assert_eq!(
        canonical(root.join("tool").as_os_str(), &env(None, &root), &ctx),
        Err(ExecutableError::NotFound)
    );
}

#[test]
fn untrusted_ancestor_is_reported() {
    let (root, ctx) = setup("canonical-untrusted");
    let a = dir(&root.join("a"));
    let exe = tool(&a.join("tool"), 0o700);
    chmod(&a, 0o777);
    let result = canonical(exe.as_os_str(), &env(None, &root), &ctx);
    chmod(&a, 0o700);
    assert_eq!(
        result.unwrap_err().to_string(),
        format!(
            "executable path has an untrusted parent: {} (mode 777)",
            a.display()
        )
    );
}

#[test]
fn unresolved_termux_prefix_rejects_every_executable() {
    let (root, ctx) = setup("canonical-termux-unresolved");
    let exe = tool(&root.join("tool"), 0o700);
    let ctx = TrustContext {
        platform: Platform::TermuxUnresolved,
        ..ctx
    };
    assert_eq!(
        canonical(exe.as_os_str(), &env(None, &root), &ctx),
        Err(ExecutableError::Untrusted(
            TrustError::TermuxPrefixUnresolved
        ))
    );
}

#[test]
fn missing_working_directory_is_reported() {
    crate::isolated_test!(missing_working_directory_is_reported, {
        let (root, ctx) = setup("resolve-no-cwd");
        let gone = dir(&root.join("gone"));
        std::env::set_current_dir(&gone).unwrap();
        fs::remove_dir(&gone).unwrap();
        assert_eq!(
            resolve(OsStr::new("sh"), &ctx),
            Err(ExecutableError::NoWorkingDirectory)
        );
    });
}
