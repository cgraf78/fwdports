//! Trust-policy parity tests.
//!
//! Cases named after a `test/runtime-security-test` or `test/portability-test`
//! case port it. Owner, group, and platform rules are tested through the pure
//! policy functions with synthetic contexts, so they run unprivileged on
//! every host.

use super::*;
use crate::test_support::test_dir;
use std::os::unix::fs::{PermissionsExt, symlink};

/// A UID no test host assigns to the current user.
const FOREIGN_UID: u32 = 424242;

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn me() -> TrustContext {
    TrustContext {
        platform: Platform::Other,
        ..TrustContext::current()
    }
}

/// A context whose executable walks stop at `root`, keeping them
/// independent of the host's real ancestors (on Android `/data/data` is
/// owned by `system`, so a real walk to `/` cannot pass).
fn anchored_at(root: &Path) -> TrustContext {
    TrustContext {
        platform: Platform::Termux {
            prefix: fs::canonicalize(root).unwrap(),
        },
        ..TrustContext::current()
    }
}

fn info(uid: u32, gid: u32, mode: u32) -> NodeInfo {
    NodeInfo { uid, gid, mode }
}

/// A private, canonical directory tree root for one test.
fn root(name: &str) -> PathBuf {
    let dir = fs::canonicalize(test_dir(name)).unwrap();
    chmod(&dir, 0o700);
    dir
}

fn write_file(path: &Path, mode: u32) {
    fs::write(path, "profile demo\n").unwrap();
    chmod(path, mode);
}

fn mkdir(path: &Path) -> PathBuf {
    fs::create_dir(path).unwrap();
    chmod(path, 0o700);
    path.to_owned()
}

// --- record rule -------------------------------------------------------------

#[test]
fn foreign_owned_file() {
    assert_eq!(
        check_record(info(FOREIGN_UID, 0, 0o600), &me()),
        Err(RecordViolation::UntrustedOwner)
    );
}

#[test]
fn writable_file() {
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0o666), &ctx),
        Err(RecordViolation::UntrustedWrite)
    );
}

#[test]
fn group_write_alone_is_untrusted() {
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0o620), &ctx),
        Err(RecordViolation::UntrustedWrite)
    );
}

#[test]
fn other_write_alone_is_untrusted() {
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0o602), &ctx),
        Err(RecordViolation::UntrustedWrite)
    );
}

#[test]
fn root_owned_private_node_is_trusted() {
    assert_eq!(check_record(info(0, 0, 0o755), &me()), Ok(()));
}

#[test]
fn self_owned_private_node_is_trusted() {
    let ctx = me();
    assert_eq!(check_record(info(ctx.euid, 0, 0o700), &ctx), Ok(()));
}

#[test]
fn record_ignores_special_bits_without_write() {
    let ctx = me();
    assert_eq!(check_record(info(ctx.euid, 0, 0o4755), &ctx), Ok(()));
}

#[test]
fn mode_without_owner_bits_is_invalid() {
    // `stat` prints 0o044 as `44`, which fails Bash's `^[0-7]{3,4}$`.
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0o044), &ctx),
        Err(RecordViolation::InvalidMode)
    );
}

#[test]
fn zero_mode_is_invalid() {
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0), &ctx),
        Err(RecordViolation::InvalidMode)
    );
}

#[test]
fn divergence_special_bits_do_not_rescue_a_low_mode() {
    // GNU `stat %a` printed 0o1044 as `1044` and passed the regex; macOS
    // dropped the sticky bit and failed it. Both platforms now fail.
    let ctx = me();
    assert_eq!(
        check_record(info(ctx.euid, 0, 0o1044), &ctx),
        Err(RecordViolation::InvalidMode)
    );
}

#[test]
fn owner_bit_alone_is_a_valid_mode() {
    let ctx = me();
    assert_eq!(check_record(info(ctx.euid, 0, 0o100), &ctx), Ok(()));
}

#[test]
fn owner_is_checked_before_mode() {
    assert_eq!(
        check_record(info(FOREIGN_UID, 0, 0o044), &me()),
        Err(RecordViolation::UntrustedOwner)
    );
}

#[test]
fn validated_node_reports_role_and_path_not_the_rule() {
    let root = root("node-role");
    let path = root.join("f");
    write_file(&path, 0o666);
    let err = validate_node(&path, NodeRole::Path, &me()).unwrap_err();
    assert_eq!(
        err,
        TrustError::UntrustedNode(
            NodeRole::Path,
            path.clone(),
            RecordViolation::UntrustedWrite
        )
    );
    assert_eq!(
        err.to_string(),
        format!("untrusted path: {}", path.display())
    );
}

#[test]
fn uninspectable_node_is_reported_as_untrusted() {
    // Bash's `read` of a failed `stat` succeeded with empty fields, so the
    // owner check failed and printed "untrusted", never "cannot inspect".
    let root = root("node-missing");
    let path = root.join("absent");
    let err = validate_node(&path, NodeRole::Parent, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted parent: {}", path.display())
    );
    assert_eq!(
        err,
        TrustError::UntrustedNode(NodeRole::Parent, path, RecordViolation::Uninspectable)
    );
}

#[test]
fn snapshot_parent_role_is_named() {
    assert_eq!(NodeRole::SnapshotParent.to_string(), "snapshot parent");
}

// --- link owner --------------------------------------------------------------

#[test]
fn foreign_link_owner_is_untrusted() {
    let err = check_link_owner(info(FOREIGN_UID, 0, 0o777), &me()).unwrap_err();
    assert_eq!(err.to_string(), "symbolic link has an untrusted owner");
}

#[test]
fn link_mode_bits_are_ignored() {
    // Symlink modes are commonly 0777; only the owner counts.
    let ctx = me();
    assert_eq!(check_link_owner(info(ctx.euid, 0, 0o777), &ctx), Ok(()));
}

#[test]
fn root_owned_link_is_trusted() {
    assert_eq!(check_link_owner(info(0, 0, 0o777), &me()), Ok(()));
}

// --- trusted paths -----------------------------------------------------------

#[test]
fn unsafe_parent() {
    let root = root("unsafe-parent");
    let anchor = mkdir(&root.join("config"));
    let path = anchor.join("tunnels.conf");
    write_file(&path, 0o600);
    chmod(&anchor, 0o777);
    let err = validate_trusted_path(&path, PathKind::File, &anchor, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted parent: {}", anchor.display())
    );
}

#[test]
fn unsafe_intermediate_parent() {
    let root = root("unsafe-mid");
    let anchor = mkdir(&root.join("config"));
    let mid = mkdir(&anchor.join("sub"));
    let path = mid.join("tunnels.conf");
    write_file(&path, 0o600);
    chmod(&mid, 0o770);
    let err = validate_trusted_path(&path, PathKind::File, &anchor, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted parent: {}", mid.display())
    );
}

#[test]
fn trusted_file_returns_its_path() {
    let root = root("trusted-file");
    let path = root.join("tunnels.conf");
    write_file(&path, 0o600);
    assert_eq!(
        validate_trusted_path(&path, PathKind::File, &root, None, &me()),
        Ok(path)
    );
}

#[test]
fn trusted_executable_kind() {
    let root = root("kind-executable");
    let exe = root.join("tool");
    write_file(&exe, 0o700);
    assert_eq!(
        validate_trusted_path(&exe, PathKind::Executable, &root, None, &me()),
        Ok(exe)
    );
}

#[test]
fn trusted_directory_kind() {
    let root = root("kind-directory");
    let dir = mkdir(&root.join("dir"));
    assert_eq!(
        validate_trusted_path(&dir, PathKind::Directory, &root, None, &me()),
        Ok(dir)
    );
}

#[test]
fn writable_path_is_untrusted() {
    let root = root("writable-path");
    let path = root.join("tunnels.conf");
    write_file(&path, 0o666);
    let err = validate_trusted_path(&path, PathKind::File, &root, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted path: {}", path.display())
    );
}

#[test]
fn safe_overlay_symlink() {
    let root = root("safe-overlay");
    let anchor = mkdir(&root.join("config"));
    let sources = mkdir(&anchor.join("sources"));
    let source = sources.join("tunnels.conf");
    write_file(&source, 0o600);
    let link = anchor.join("tunnels.conf");
    symlink("sources/tunnels.conf", &link).unwrap();
    assert_eq!(
        validate_trusted_path(&link, PathKind::File, &anchor, None, &me()),
        Ok(source)
    );
}

#[test]
fn overlay_symlink_into_separate_allowed_root() {
    let root = root("allowed-root");
    let anchor = mkdir(&root.join("config"));
    let overlay = mkdir(&root.join("overlay"));
    let source = overlay.join("tunnels.conf");
    write_file(&source, 0o600);
    let link = anchor.join("tunnels.conf");
    symlink(&source, &link).unwrap();
    assert_eq!(
        validate_trusted_path(&link, PathKind::File, &anchor, Some(&overlay), &me()),
        Ok(source)
    );
}

#[test]
fn unsafe_symlink() {
    let root = root("unsafe-symlink");
    let anchor = mkdir(&root.join("config"));
    let outside = root.join("outside.conf");
    write_file(&outside, 0o600);
    let link = anchor.join("tunnels.conf");
    symlink(&outside, &link).unwrap();
    let err = validate_trusted_path(&link, PathKind::File, &anchor, None, &me()).unwrap_err();
    assert_eq!(err.to_string(), "symbolic-link target escapes allowed root");
}

#[test]
fn symlink_to_symlink_is_rejected() {
    let root = root("link-chain");
    let real = root.join("real.conf");
    write_file(&real, 0o600);
    symlink(&real, root.join("middle.conf")).unwrap();
    let link = root.join("tunnels.conf");
    symlink("middle.conf", &link).unwrap();
    let err = validate_trusted_path(&link, PathKind::File, &root, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "symbolic-link target must not be another link"
    );
}

#[test]
fn dangling_symlink_target_has_wrong_type() {
    let root = root("dangling");
    let link = root.join("tunnels.conf");
    symlink("missing.conf", &link).unwrap();
    let err = validate_trusted_path(&link, PathKind::File, &root, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "trusted path has the wrong type: {}",
            root.join("missing.conf").display()
        )
    );
}

#[test]
fn symlink_with_missing_target_parent() {
    let root = root("missing-target-parent");
    let link = root.join("tunnels.conf");
    symlink("nowhere/tunnels.conf", &link).unwrap();
    let err = validate_trusted_path(&link, PathKind::File, &root, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        "symbolic-link target parent is unavailable"
    );
}

#[test]
fn symlinked_parent_component_is_rejected() {
    let root = root("symlinked-parent");
    let real = mkdir(&root.join("real"));
    write_file(&real.join("tunnels.conf"), 0o600);
    symlink("real", root.join("via")).unwrap();
    let path = root.join("via").join("tunnels.conf");
    let err = validate_trusted_path(&path, PathKind::File, &root, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted parent type: {}", root.join("via").display())
    );
}

#[test]
fn directory_is_the_wrong_type_for_a_file() {
    let root = root("wrong-type-dir");
    let dir = mkdir(&root.join("dir"));
    assert_eq!(
        validate_trusted_path(&dir, PathKind::File, &root, None, &me()),
        Err(TrustError::WrongType(dir))
    );
}

#[test]
fn non_executable_file_is_the_wrong_type_for_an_executable() {
    let root = root("wrong-type-exec");
    let file = root.join("file");
    write_file(&file, 0o600);
    assert_eq!(
        validate_trusted_path(&file, PathKind::Executable, &root, None, &me()),
        Err(TrustError::WrongType(file))
    );
}

#[test]
fn file_is_the_wrong_type_for_a_directory() {
    let root = root("wrong-type-file");
    let file = root.join("file");
    write_file(&file, 0o600);
    assert_eq!(
        validate_trusted_path(&file, PathKind::Directory, &root, None, &me()),
        Err(TrustError::WrongType(file))
    );
}

fn trusted_at_root(path: &str) -> Result<PathBuf, TrustError> {
    validate_trusted_path(Path::new(path), PathKind::File, Path::new("/"), None, &me())
}

#[test]
fn empty_path_is_not_normalized() {
    assert_eq!(trusted_at_root(""), Err(TrustError::NotNormalized));
}

#[test]
fn root_path_is_not_normalized() {
    assert_eq!(trusted_at_root("/"), Err(TrustError::NotNormalized));
}

#[test]
fn doubled_slash_is_not_normalized() {
    assert_eq!(trusted_at_root("/a//b"), Err(TrustError::NotNormalized));
}

#[test]
fn dot_components_are_not_normalized() {
    for path in ["/a/./b", "/a/."] {
        assert_eq!(
            trusted_at_root(path),
            Err(TrustError::NotNormalized),
            "{path:?}"
        );
    }
}

#[test]
fn dot_dot_components_are_not_normalized() {
    for path in ["/a/../b", "/a/.."] {
        assert_eq!(
            trusted_at_root(path),
            Err(TrustError::NotNormalized),
            "{path:?}"
        );
    }
}

#[test]
fn control_separators_are_not_normalized() {
    for path in ["/a\tb", "/a\nb", "/a\rb"] {
        assert_eq!(
            trusted_at_root(path),
            Err(TrustError::NotNormalized),
            "{path:?}"
        );
    }
}

#[test]
fn normalization_is_checked_before_absoluteness() {
    assert_eq!(trusted_at_root("a/../b"), Err(TrustError::NotNormalized));
}

#[test]
fn relative_path_is_not_absolute() {
    assert_eq!(trusted_at_root("a/b"), Err(TrustError::NotAbsolute));
}

#[test]
fn unresolvable_anchor() {
    let root = root("anchor-missing");
    let path = root.join("tunnels.conf");
    write_file(&path, 0o600);
    let missing = root.join("missing");
    let err = validate_trusted_path(&path, PathKind::File, &missing, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("cannot resolve trusted parent: {}", missing.display())
    );
}

#[test]
fn unresolvable_allowed_root() {
    let root = root("allowed-missing");
    let path = root.join("tunnels.conf");
    write_file(&path, 0o600);
    let missing = root.join("missing");
    let err =
        validate_trusted_path(&path, PathKind::File, &root, Some(&missing), &me()).unwrap_err();
    assert_eq!(err.to_string(), "cannot resolve allowed target root");
}

#[test]
fn unsearchable_anchor_does_not_resolve() {
    // `cd -P` needs search permission, so Bash could not resolve it either.
    // Root bypasses search permission; the case only exists for others.
    if me().euid == 0 {
        return;
    }
    let root = root("anchor-unsearchable");
    let anchor = mkdir(&root.join("config"));
    let path = anchor.join("tunnels.conf");
    write_file(&path, 0o600);
    chmod(&anchor, 0o600);
    let result = validate_trusted_path(&path, PathKind::File, &anchor, None, &me());
    chmod(&anchor, 0o700);
    assert_eq!(result, Err(TrustError::CannotResolveAnchor(anchor)));
}

#[test]
fn path_outside_anchor_escapes() {
    let root = root("escape");
    let anchor = mkdir(&root.join("config"));
    let path = root.join("tunnels.conf");
    write_file(&path, 0o600);
    let err = validate_trusted_path(&path, PathKind::File, &anchor, None, &me()).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("path escapes trusted parent: {}", path.display())
    );
}

#[test]
fn anchor_prefix_is_not_containment() {
    // `/x/config2/f` is not beneath `/x/config`.
    let root = root("prefix");
    let anchor = mkdir(&root.join("config"));
    let sibling = mkdir(&root.join("config2"));
    let path = sibling.join("f");
    write_file(&path, 0o600);
    assert_eq!(
        validate_parents(&path, &anchor, &me()),
        Err(TrustError::EscapesParent(path))
    );
}

#[test]
fn anchor_symlink_is_not_a_regular_directory() {
    let root = root("anchor-link");
    mkdir(&root.join("real"));
    let anchor = root.join("anchor");
    symlink("real", &anchor).unwrap();
    let path = anchor.join("f");
    assert_eq!(
        validate_parents(&path, &anchor, &me()),
        Err(TrustError::AnchorNotDirectory(anchor))
    );
}

#[test]
fn empty_parent_component_is_unsafe() {
    let root = root("empty-component");
    let path = PathBuf::from(format!("{}//f", root.display()));
    assert_eq!(
        validate_parents(&path, &root, &me()),
        Err(TrustError::UnsafeParentComponent)
    );
}

#[test]
fn dot_parent_component_is_unsafe() {
    let root = root("dot-component");
    let path = PathBuf::from(format!("{}/./f", root.display()));
    assert_eq!(
        validate_parents(&path, &root, &me()),
        Err(TrustError::UnsafeParentComponent)
    );
}

#[test]
fn dot_dot_parent_component_is_unsafe() {
    let root = root("dotdot-component");
    mkdir(&root.join("a"));
    let path = PathBuf::from(format!("{}/a/../f", root.display()));
    assert_eq!(
        validate_parents(&path, &root, &me()),
        Err(TrustError::UnsafeParentComponent)
    );
}

#[test]
fn missing_intermediate_parent_has_untrusted_type() {
    let root = root("missing-component");
    let missing = root.join("missing");
    assert_eq!(
        validate_parents(&missing.join("f"), &root, &me()),
        Err(TrustError::UntrustedParentType(missing))
    );
}

// --- executable ancestors ----------------------------------------------------

#[test]
fn sticky_writable_ancestor_is_trusted() {
    assert_eq!(
        check_executable_ancestor(Path::new("/tmp"), info(0, 0, 0o1777), &me()),
        Ok(())
    );
}

#[test]
fn divergence_sticky_exception_applies_on_darwin() {
    // Bash on macOS read modes with BSD `stat %Lp`, which drops the sticky
    // bit, so it rejected `/private/tmp`; docs/design.md keeps the
    // sticky-directory exception on every platform.
    assert_eq!(
        check_executable_ancestor(
            Path::new("/private/tmp"),
            info(0, 0, 0o1777),
            &darwin(vec![20])
        ),
        Ok(())
    );
}

#[test]
fn sticky_exception_requires_a_trusted_owner() {
    assert_eq!(
        check_executable_ancestor(Path::new("/shared"), info(FOREIGN_UID, 0, 0o1777), &me()),
        Err(TrustError::UntrustedExecutableParentOwner(
            PathBuf::from("/shared"),
            FOREIGN_UID
        ))
    );
}

#[test]
fn ancestor_with_invalid_mode_is_untrusted_before_its_owner_is_checked() {
    // Bash's walk rejected a malformed mode with the bare diagnostic
    // before it compared owners.
    assert_eq!(
        check_executable_ancestor(Path::new("/x/a"), info(FOREIGN_UID, 0, 0o055), &me()),
        Err(TrustError::UntrustedExecutableParent(PathBuf::from("/x/a")))
    );
}

#[test]
fn writable_ancestor_names_mode() {
    let ctx = me();
    let err =
        check_executable_ancestor(Path::new("/x/a"), info(ctx.euid, 0, 0o777), &ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        "executable path has an untrusted parent: /x/a (mode 777)"
    );
}

#[test]
fn foreign_ancestor_names_owner() {
    let err = check_executable_ancestor(Path::new("/x/a"), info(FOREIGN_UID, 0, 0o755), &me())
        .unwrap_err();
    assert_eq!(
        err.to_string(),
        "executable path has an untrusted parent: /x/a (owner 424242)"
    );
}

fn darwin(groups: Vec<u32>) -> TrustContext {
    TrustContext {
        euid: 501,
        groups,
        platform: Platform::Darwin,
    }
}

fn mode_error(dir: &str, mode: u32) -> Result<(), TrustError> {
    Err(TrustError::UntrustedExecutableParentMode(
        PathBuf::from(dir),
        mode,
    ))
}

#[test]
fn darwin_admin_group_writable_ancestor_is_trusted_for_members() {
    let dir = Path::new("/Applications");
    assert_eq!(
        check_executable_ancestor(dir, info(0, 80, 0o775), &darwin(vec![20, 80])),
        Ok(())
    );
}

#[test]
fn darwin_admin_exception_requires_membership() {
    let dir = Path::new("/Applications");
    assert_eq!(
        check_executable_ancestor(dir, info(0, 80, 0o775), &darwin(vec![20])),
        mode_error("/Applications", 0o775)
    );
}

#[test]
fn darwin_admin_exception_excludes_other_write() {
    let dir = Path::new("/Applications");
    assert_eq!(
        check_executable_ancestor(dir, info(0, 80, 0o777), &darwin(vec![80])),
        mode_error("/Applications", 0o777)
    );
}

#[test]
fn darwin_admin_exception_excludes_other_groups() {
    let dir = Path::new("/opt/shared");
    assert_eq!(
        check_executable_ancestor(dir, info(0, 20, 0o775), &darwin(vec![20])),
        mode_error("/opt/shared", 0o775)
    );
}

#[test]
fn admin_exception_is_darwin_only() {
    let ctx = TrustContext {
        platform: Platform::Other,
        ..darwin(vec![80])
    };
    assert_eq!(
        check_executable_ancestor(Path::new("/opt"), info(0, 80, 0o775), &ctx),
        mode_error("/opt", 0o775)
    );
}

#[test]
#[cfg(target_os = "macos")]
fn current_context_lists_the_users_groups_like_id() {
    // `id -G` is the Bash source of truth; it includes the effective GID.
    let ctx = TrustContext::current();
    let output = std::process::Command::new("id").arg("-G").output().unwrap();
    let mut want: Vec<u32> = String::from_utf8(output.stdout)
        .unwrap()
        .split_whitespace()
        .map(|g| g.parse().unwrap())
        .collect();
    let mut have = ctx.groups.clone();
    want.sort_unstable();
    want.dedup();
    have.sort_unstable();
    have.dedup();
    assert_eq!(have, want);
}

// --- platform ----------------------------------------------------------------

const TERMUX_PREFIX: &str = "/data/data/com.termux/files/usr";

#[test]
fn termux_prefix_shape_matches_the_app_data_layout() {
    assert!(is_termux_prefix_shape(OsStr::new(TERMUX_PREFIX)));
}

#[test]
fn termux_prefix_shape_rejects_other_prefixes() {
    for bad in [
        "/usr",
        "/data/data/com.termux/files",
        "/opt/data/data/x/files/usr",
    ] {
        assert!(!is_termux_prefix_shape(OsStr::new(bad)), "{bad}");
    }
}

#[test]
fn termux_prefix_shape_allows_an_empty_package_segment() {
    // The `case` glob's `*` matches the empty string.
    assert!(is_termux_prefix_shape(OsStr::new("/data/data//files/usr")));
}

#[test]
fn darwin_build_uses_darwin_rules_whatever_the_prefix() {
    assert_eq!(
        platform_for(Os::Darwin, Some(OsStr::new(TERMUX_PREFIX))),
        Platform::Darwin
    );
}

#[test]
fn other_build_ignores_a_termux_shaped_prefix() {
    // Only an Android build honors the prefix: a caller-set PREFIX on Linux
    // must never excuse an ancestor.
    assert_eq!(
        platform_for(Os::Other, Some(OsStr::new(TERMUX_PREFIX))),
        Platform::Other
    );
}

#[test]
fn android_build_without_prefix_uses_plain_rules() {
    assert_eq!(platform_for(Os::Android, None), Platform::Other);
}

#[test]
fn android_build_ignores_a_wrongly_shaped_prefix() {
    let dir = root("platform-shape");
    assert_eq!(
        platform_for(Os::Android, Some(dir.as_os_str())),
        Platform::Other
    );
}

#[test]
fn android_build_with_unresolvable_prefix_trusts_nothing() {
    assert_eq!(
        platform_for(
            Os::Android,
            Some(OsStr::new("/data/data/absent.pkg/files/usr"))
        ),
        Platform::TermuxUnresolved
    );
}

fn termux() -> TrustContext {
    TrustContext {
        platform: Platform::Termux {
            prefix: PathBuf::from(TERMUX_PREFIX),
        },
        ..me()
    }
}

#[test]
fn ancestors_stop_at_termux_prefix() {
    assert_eq!(
        executable_ancestors(b"/data/data/com.termux/files/usr/bin", &termux()),
        [
            PathBuf::from("/data/data/com.termux/files/usr/bin"),
            PathBuf::from("/data/data/com.termux/files/usr"),
        ]
    );
}

#[test]
fn ancestors_outside_prefix_walk_to_root() {
    assert_eq!(
        executable_ancestors(b"/system/bin", &termux()),
        [
            PathBuf::from("/system/bin"),
            PathBuf::from("/system"),
            PathBuf::from("/")
        ]
    );
}

#[test]
fn prefix_sibling_is_not_beneath_the_prefix() {
    // `/data/data/com.termux/files/usr2` only shares a textual prefix.
    let ancestors = executable_ancestors(b"/data/data/com.termux/files/usr2", &termux());
    assert_eq!(ancestors.last(), Some(&PathBuf::from("/")));
}

#[test]
fn executable_directly_under_root_is_rejected() {
    // Bash's walk started from the empty `${path%/*}` and failed.
    assert_eq!(
        validate_executable_parents(Path::new("/tool"), &me()),
        Err(TrustError::UntrustedExecutableParent(PathBuf::new()))
    );
}

#[test]
fn relative_executable_path_is_not_absolute() {
    // A relative path has no `/` to stop the ancestor walk at.
    assert_eq!(
        validate_executable_parents(Path::new("bin/tool"), &me()),
        Err(TrustError::NotAbsolute)
    );
}

#[test]
fn unresolved_termux_prefix_rejects_the_walk() {
    let ctx = TrustContext {
        platform: Platform::TermuxUnresolved,
        ..me()
    };
    assert_eq!(
        validate_executable_parents(Path::new("/bin/sh"), &ctx),
        Err(TrustError::TermuxPrefixUnresolved)
    );
}

// --- executable ancestor walk ------------------------------------------------

#[test]
fn chain_walk_rejects_writable_ancestor() {
    let root = root("chain-writable");
    let a = mkdir(&root.join("a"));
    let b = mkdir(&a.join("b"));
    let tool = b.join("tool");
    write_file(&tool, 0o700);
    chmod(&a, 0o777);
    let err = validate_executable_parents(&tool, &anchored_at(&root)).unwrap_err();
    chmod(&a, 0o700);
    assert_eq!(
        err.to_string(),
        format!(
            "executable path has an untrusted parent: {} (mode 777)",
            a.display()
        )
    );
}

#[test]
fn chain_walk_accepts_trusted_chain() {
    let root = root("chain-ok");
    let b = mkdir(&mkdir(&root.join("a")).join("b"));
    let tool = b.join("tool");
    write_file(&tool, 0o700);
    assert_eq!(
        validate_executable_parents(&tool, &anchored_at(&root)),
        Ok(())
    );
}

#[test]
fn chain_walk_rejects_symlinked_ancestor() {
    let root = root("chain-link");
    mkdir(&root.join("real"));
    symlink("real", root.join("via")).unwrap();
    let tool = root.join("via").join("tool");
    let err = validate_executable_parents(&tool, &anchored_at(&root)).unwrap_err();
    assert_eq!(err, TrustError::UntrustedExecutableParent(root.join("via")));
}

#[test]
fn chain_walk_rejects_missing_ancestor() {
    let root = root("chain-missing");
    let missing = root.join("missing");
    let err = validate_executable_parents(&missing.join("tool"), &anchored_at(&root)).unwrap_err();
    assert_eq!(err, TrustError::UntrustedExecutableParent(missing));
}

#[test]
fn chain_walk_rejects_non_directory_ancestor() {
    let root = root("chain-file");
    let file = root.join("file");
    write_file(&file, 0o700);
    let err = validate_executable_parents(&file.join("tool"), &anchored_at(&root)).unwrap_err();
    assert_eq!(err, TrustError::UntrustedExecutableParent(file));
}

#[test]
#[cfg(not(target_os = "android"))]
fn real_system_chain_is_trusted() {
    // The directories holding the system shell are root-owned and not
    // writable by others on every supported desktop platform. Callers only
    // walk canonical paths (`/bin` is a symlink on merged-/usr systems).
    let shell = fs::canonicalize("/bin/sh").unwrap();
    assert_eq!(
        validate_executable_parents(&shell, &TrustContext::current()),
        Ok(())
    );
}

#[test]
fn identity_record_changes_with_every_compared_field() {
    let base = FileIdentity {
        uid: 1000,
        mode: 0o755,
        dev: 66,
        ino: 4242,
        size: 1024,
        mtime: (1_700_000_000, 5),
        ctime: (1_700_000_001, 7),
    };
    assert_eq!(
        base.record(),
        "66:4242:755:1024:1700000000.5:1700000001.7:1000"
    );
    let variants = [
        FileIdentity { uid: 0, ..base },
        FileIdentity {
            mode: 0o750,
            ..base
        },
        FileIdentity { dev: 67, ..base },
        FileIdentity { ino: 4243, ..base },
        FileIdentity { size: 1025, ..base },
        FileIdentity {
            mtime: (1_700_000_000, 6),
            ..base
        },
        FileIdentity {
            mtime: (1_700_000_002, 5),
            ..base
        },
        FileIdentity {
            ctime: (1_700_000_001, 8),
            ..base
        },
        FileIdentity {
            ctime: (1_700_000_003, 7),
            ..base
        },
    ];
    for variant in variants {
        assert_ne!(variant.record(), base.record(), "{variant:?}");
    }
}
