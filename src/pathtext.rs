//! Textual path operations with shell semantics.
//!
//! The Bash implementation decided trust on path *text* (`${p%/*}`,
//! `${p##*/}`, link targets joined onto their directory) and only
//! canonicalized at specific points. Reproducing those decisions exactly
//! needs the same byte-level operations; `std::path` normalizes components
//! (dropping `.` and repeated slashes) and would silently change them.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

/// The shell's `${path%/*}`: everything before the last slash. It is empty
/// for `/name` and the input itself when there is no slash; callers decide
/// what each of those means, as the Bash code did.
pub(crate) fn dirname(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(path, |i| &path[..i])
}

/// [`dirname`] of an absolute path, with `/` for a root entry (whose
/// textual parent is empty).
pub(crate) fn parent_or_root(path: &[u8]) -> &[u8] {
    match dirname(path) {
        b"" => b"/",
        parent => parent,
    }
}

/// Whether `path` is `root` or lies beneath it, textually: equal, or
/// `root` followed by a slash. `/x/config2` is not within `/x/config`.
pub(crate) fn is_within(path: &[u8], root: &[u8]) -> bool {
    path == root || is_strictly_within(path, root)
}

/// Whether `path` lies strictly beneath `root`: `root` followed by a slash.
pub(crate) fn is_strictly_within(path: &[u8], root: &[u8]) -> bool {
    path.strip_prefix(root)
        .is_some_and(|rest| rest.first() == Some(&b'/'))
}

/// The shell's `${path##*/}`: everything after the last slash.
pub(crate) fn basename(path: &[u8]) -> &[u8] {
    path.iter()
        .rposition(|b| *b == b'/')
        .map_or(path, |i| &path[i + 1..])
}

/// `dir/name`, adding exactly one slash.
pub(crate) fn join(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut joined = Vec::with_capacity(dir.len() + 1 + name.len());
    joined.extend_from_slice(dir);
    joined.push(b'/');
    joined.extend_from_slice(name);
    joined
}

/// Where the symlink at `link` points, textually: an absolute target as
/// is, a relative one joined onto the link's directory.
pub(crate) fn resolve_link_target(link: &[u8], target: &[u8]) -> Vec<u8> {
    if target.starts_with(b"/") {
        target.to_vec()
    } else {
        join(dirname(link), target)
    }
}

/// The bytes of `path`.
pub(crate) fn bytes(path: &Path) -> &[u8] {
    path.as_os_str().as_bytes()
}

/// A path from raw bytes.
pub(crate) fn path(bytes: &[u8]) -> PathBuf {
    PathBuf::from(OsStr::from_bytes(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirname_strips_the_last_component() {
        assert_eq!(dirname(b"/a/b/c"), b"/a/b");
    }

    #[test]
    fn dirname_of_a_root_entry_is_empty() {
        assert_eq!(dirname(b"/a"), b"");
    }

    #[test]
    fn dirname_without_a_slash_is_the_input() {
        assert_eq!(dirname(b"name"), b"name");
    }

    #[test]
    fn dirname_keeps_repeated_slashes() {
        assert_eq!(dirname(b"/a//b"), b"/a/");
    }

    #[test]
    fn parent_of_a_root_entry_is_root() {
        assert_eq!(parent_or_root(b"/a"), b"/");
    }

    #[test]
    fn parent_of_a_nested_path_is_its_dirname() {
        assert_eq!(parent_or_root(b"/a/b"), b"/a");
    }

    #[test]
    fn a_path_is_within_itself() {
        assert!(is_within(b"/x/config", b"/x/config"));
        assert!(!is_strictly_within(b"/x/config", b"/x/config"));
    }

    #[test]
    fn a_child_is_within_its_root() {
        assert!(is_strictly_within(b"/x/config/f", b"/x/config"));
    }

    #[test]
    fn a_shared_prefix_is_not_containment() {
        assert!(!is_within(b"/x/config2", b"/x/config"));
    }

    #[test]
    fn nothing_single_slashed_is_strictly_within_root() {
        // Textually `/` plus a slash is `//`, as Bash's `"$root"/*` pattern
        // was; a link target root of `/` therefore admits nothing.
        assert!(!is_strictly_within(b"/a", b"/"));
    }

    #[test]
    fn basename_takes_the_last_component() {
        assert_eq!(basename(b"/a/b/c"), b"c");
    }

    #[test]
    fn basename_without_a_slash_is_the_input() {
        assert_eq!(basename(b"name"), b"name");
    }

    #[test]
    fn basename_of_a_trailing_slash_is_empty() {
        assert_eq!(basename(b"/a/"), b"");
    }

    #[test]
    fn absolute_link_target_is_kept() {
        assert_eq!(resolve_link_target(b"/x/link", b"/y/t"), b"/y/t");
    }

    #[test]
    fn relative_link_target_joins_the_link_directory() {
        assert_eq!(resolve_link_target(b"/x/link", b"../t"), b"/x/../t");
    }
}
