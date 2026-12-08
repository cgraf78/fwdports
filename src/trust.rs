//! Filesystem trust checks.
//!
//! Configuration, driver directories, drivers, runtime state, and the
//! executables fwdports launches are accepted only when their ownership and
//! modes show that no other identity could have written them
//! (`docs/security.md`, "Filesystem trust"). Symlinks are accepted only after
//! separate link and canonical-target checks, so a dotfiles-managed link
//! cannot bypass parent-chain validation.
//!
//! Policy is kept in pure functions over `lstat` results and [`TrustContext`] so
//! it can be tested for identities and platforms the test host does not have
//! (a foreign owner, the macOS admin group, a Termux prefix). Only the thin
//! `stat` and path-walking edges touch the filesystem.
//!
//! Diagnostics match the Bash implementation (`lib/fwdports/runtime.sh` and
//! the executable checks in `drivers.sh`) word for word, except where the
//! divergence ledger in `docs/rust-port.md` says otherwise.

use crate::pathtext;
use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// macOS reserves gid 80 for the local `admin` group.
const DARWIN_ADMIN_GID: u32 = 80;
const GROUP_WRITE: u32 = 0o020;
const OTHER_WRITE: u32 = 0o002;
/// Group- or other-write.
const UNTRUSTED_WRITE_BITS: u32 = GROUP_WRITE | OTHER_WRITE;
const STICKY: u32 = 0o1000;
/// Permission and special bits, as `stat` prints them.
const MODE_BITS: u32 = 0o7777;
const PERMISSION_BITS: u32 = 0o777;

/// The operating system family whose trust rules apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Os {
    Darwin,
    Android,
    Other,
}

impl Os {
    /// The family this binary was built for. The build target, not an
    /// environment variable, decides, as Bash's compiled-in `OSTYPE` did.
    fn current() -> Self {
        if cfg!(target_os = "macos") {
            Self::Darwin
        } else if cfg!(target_os = "android") {
            Self::Android
        } else {
            Self::Other
        }
    }
}

/// The platform rules that change which ancestors are trusted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Platform {
    /// macOS: an `admin`-group-writable ancestor is trusted when the
    /// current user belongs to that root-capable group.
    Darwin,
    /// A real Termux runtime. Android's app sandbox protects the ancestors
    /// of `$PREFIX` with policy that Unix mode bits cannot express, so the
    /// canonical prefix is a trust anchor for the executable walk.
    Termux {
        /// The canonical Termux prefix.
        prefix: PathBuf,
    },
    /// Termux whose `$PREFIX` has the right shape but does not resolve to a
    /// searchable directory. Bash rejected every executable then; falling
    /// back to the plain Unix walk would accept or reject only by accident
    /// of Android's layout.
    TermuxUnresolved,
    /// Every other Unix: owner and mode bits alone decide.
    Other,
}

/// The identity and platform every trust decision is made against.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustContext {
    /// The effective UID: owners other than it and root are untrusted.
    pub euid: u32,
    /// The effective GID and supplementary groups.
    pub groups: Vec<u32>,
    /// Platform-specific ancestor rules.
    pub platform: Platform,
}

impl TrustContext {
    /// The context of the running process.
    ///
    /// The UID comes from `geteuid(2)`, never from the environment, so an
    /// imported `EUID` variable cannot change who is trusted.
    pub fn current() -> Self {
        // SAFETY: geteuid and getegid have no preconditions and cannot fail.
        let (euid, egid) = unsafe { (libc::geteuid(), libc::getegid()) };
        let mut groups = vec![egid];
        groups.extend(
            supplementary_groups(euid, egid)
                .into_iter()
                .filter(|g| *g != egid),
        );
        Self {
            euid,
            groups,
            platform: platform_for(Os::current(), std::env::var_os("PREFIX").as_deref()),
        }
    }
}

/// The user's group memberships on macOS, as Bash's `id -G` listed them.
/// An error yields no groups, which can only withhold the admin exception.
///
/// `getgroups(2)` is not usable here: the binding Rust links is the
/// classic one, which reports at most 16 groups, so a user in many
/// directory groups could silently lose `admin`. `getgrouplist(3)` asks
/// the directory service for the full list.
#[cfg(target_os = "macos")]
fn supplementary_groups(euid: u32, egid: u32) -> Vec<u32> {
    const MAX_GROUPS: libc::c_int = 1 << 16;
    let Some(name) = user_name(euid) else {
        return Vec::new();
    };
    let mut capacity: libc::c_int = 64;
    while capacity <= MAX_GROUPS {
        let mut groups = vec![0 as libc::c_int; capacity as usize];
        let mut count = capacity;
        // SAFETY: `name` is NUL-terminated and `groups` holds `count`
        // entries; on success `count` is updated to the number written.
        let status = unsafe {
            libc::getgrouplist(
                name.as_ptr(),
                egid as libc::c_int,
                groups.as_mut_ptr(),
                &mut count,
            )
        };
        if status == 0 {
            groups.truncate(count.max(0) as usize);
            return groups.into_iter().map(|g| g as u32).collect();
        }
        // -1 means the buffer was too small; try a larger one.
        capacity *= 4;
    }
    Vec::new()
}

/// The login name of `uid`, from the password database.
#[cfg(target_os = "macos")]
fn user_name(uid: u32) -> Option<std::ffi::CString> {
    let mut buffer = vec![0 as libc::c_char; 4096];
    loop {
        // SAFETY: `passwd` and `buffer` outlive the call, and `buffer`'s
        // length is passed with it; `result` is set to null or `&passwd`.
        let mut passwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result = std::ptr::null_mut();
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                &mut passwd,
                buffer.as_mut_ptr(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE && buffer.len() < 1 << 20 {
            buffer.resize(buffer.len() * 4, 0);
            continue;
        }
        if status != 0 || result.is_null() {
            return None;
        }
        // SAFETY: on success `pw_name` points to a NUL-terminated string
        // inside `buffer`, which is still alive.
        return Some(unsafe { std::ffi::CStr::from_ptr(passwd.pw_name) }.to_owned());
    }
}

/// The supplementary groups of the running process. An error yields no
/// groups. Only macOS consults them (for the admin exception), so the
/// kernel list is exact enough everywhere else.
#[cfg(not(target_os = "macos"))]
fn supplementary_groups(_euid: u32, _egid: u32) -> Vec<u32> {
    // SAFETY: a zero-length call only returns the count; the second call
    // writes at most `count` entries into a buffer of that length.
    unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        if count <= 0 {
            return Vec::new();
        }
        let mut groups = vec![0 as libc::gid_t; count as usize];
        let written = libc::getgroups(count, groups.as_mut_ptr());
        if written < 0 {
            return Vec::new();
        }
        groups.truncate(written as usize);
        groups
    }
}

/// Which platform rules apply on `os` with `prefix` as `$PREFIX`.
///
/// The Termux anchor requires both an Android build and a `PREFIX` of the
/// app-data shape `/data/data/*/files/usr`: a caller-supplied `PREFIX` on
/// ordinary Unix must never excuse a writable ancestor.
fn platform_for(os: Os, prefix: Option<&OsStr>) -> Platform {
    match os {
        Os::Darwin => Platform::Darwin,
        // Resolved as Bash's `cd -P -- "$PREFIX" && pwd -P` did: a regular
        // file or unsearchable directory does not resolve.
        Os::Android => match prefix.filter(|p| is_termux_prefix_shape(p)) {
            Some(prefix) => match canonical_dir(Path::new(prefix)) {
                Some(canonical) => Platform::Termux { prefix: canonical },
                None => Platform::TermuxUnresolved,
            },
            None => Platform::Other,
        },
        Os::Other => Platform::Other,
    }
}

/// Whether `prefix` matches the shell glob `/data/data/*/files/usr`, where
/// `*` may span slashes (and be empty) as it does in a `case` pattern.
fn is_termux_prefix_shape(prefix: &OsStr) -> bool {
    let bytes = prefix.as_bytes();
    let (head, tail) = (b"/data/data/".as_slice(), b"/files/usr".as_slice());
    bytes.len() >= head.len() + tail.len() && bytes.starts_with(head) && bytes.ends_with(tail)
}

/// Owner, group, and mode of one filesystem node, as `lstat` reports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NodeInfo {
    uid: u32,
    gid: u32,
    /// Permission and special bits.
    mode: u32,
}

impl NodeInfo {
    /// `lstat` the node at `path`; a symlink describes itself.
    fn lstat(path: &Path) -> Option<Self> {
        fs::symlink_metadata(path).ok().map(|m| Self::from(&m))
    }
}

impl From<&fs::Metadata> for NodeInfo {
    fn from(m: &fs::Metadata) -> Self {
        Self {
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode() & MODE_BITS,
        }
    }
}

/// What a trusted read compares before and after to detect replacement.
///
/// Bash compared owner, mode, device, inode, size, and whole-second mtime,
/// the most its `stat` formats offered portably. The change time and the
/// sub-second fields are added here because they can only detect more:
/// the kernel stamps ctime on every content or metadata change and
/// unprivileged code cannot set it back. (Timestamp granularity is coarse
/// on some filesystems, so they narrow the window rather than close it.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileIdentity {
    uid: u32,
    mode: u32,
    dev: u64,
    ino: u64,
    size: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileIdentity {
    /// `lstat` the node at `path`.
    pub fn lstat(path: &Path) -> std::io::Result<Self> {
        fs::symlink_metadata(path).map(|m| Self::from(&m))
    }

    /// Whether `other` is the same inode, whatever its metadata.
    pub fn same_inode(&self, other: &Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }

    /// Every compared field as one line of text, for a record a later
    /// process compares against a fresh `lstat`: equal text means equal
    /// identities.
    pub fn record(&self) -> String {
        let Self {
            uid,
            mode,
            dev,
            ino,
            size,
            mtime,
            ctime,
        } = self;
        format!(
            "{dev}:{ino}:{mode:o}:{size}:{}.{}:{}.{}:{uid}",
            mtime.0, mtime.1, ctime.0, ctime.1
        )
    }
}

impl From<&fs::Metadata> for FileIdentity {
    fn from(m: &fs::Metadata) -> Self {
        Self {
            uid: m.uid(),
            mode: m.mode() & MODE_BITS,
            dev: m.dev(),
            ino: m.ino(),
            size: m.size(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// The mode as `stat` prints it: octal, no leading zero.
fn mode_text(mode: u32) -> String {
    format!("{mode:o}")
}

/// What a validated node is, for diagnostics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeRole {
    /// The node being validated.
    Path,
    /// A directory above it.
    Parent,
    /// The directory a snapshot is written into.
    SnapshotParent,
    /// The root of the user's external-driver configuration tree.
    DriverConfigRoot,
    /// The per-user runtime state directory.
    RuntimeRoot,
    /// The directory holding every generation.
    Generations,
    /// One generation directory.
    Generation,
    /// A generation's immutable manifest.
    Manifest,
    /// A generation's mutable control record.
    Control,
    /// The pointer to the generation being started.
    PendingPointer,
    /// The pointer to the running generation.
    ActivePointer,
    /// The directory a pane evidence record is written into.
    PaneEvidenceParent,
    /// A pane evidence record.
    PaneEvidence,
}

impl fmt::Display for NodeRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Path => "path",
            Self::Parent => "parent",
            Self::SnapshotParent => "snapshot parent",
            Self::DriverConfigRoot => "driver configuration root",
            Self::RuntimeRoot => "runtime root",
            Self::Generations => "generations",
            Self::Generation => "generation",
            Self::Manifest => "manifest",
            Self::Control => "control",
            Self::PendingPointer => "pending pointer",
            Self::ActivePointer => "active pointer",
            Self::PaneEvidenceParent => "pane evidence parent",
            Self::PaneEvidence => "pane evidence",
        })
    }
}

/// The type a trusted path must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// A regular file.
    File,
    /// A regular file the caller may execute.
    Executable,
    /// A directory.
    Directory,
}

/// Which part of the basic owner-and-mode rule a node broke. It has no
/// `Display`: Bash never printed these reasons (it reported only the role
/// and path), but keeping them lets callers and tests tell the cases apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordViolation {
    /// An owner other than root or the effective UID.
    UntrustedOwner,
    /// No owner permission bits: Bash's mode text failed `^[0-7]{3,4}$`.
    InvalidMode,
    /// Group- or other-writable.
    UntrustedWrite,
    /// The node could not be `lstat`ed (it vanished after a type check).
    /// Bash's `read <<<"$(stat ...)"` succeeded with empty fields then, so
    /// it reported this as untrusted, never as "cannot inspect".
    Uninspectable,
}

/// Why a trust check failed. `Display` omits the `fwdports: ` prefix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TrustError {
    /// A node failed the owner or mode rule, or could not be inspected.
    UntrustedNode(NodeRole, PathBuf, RecordViolation),
    /// The path's parent is outside the trusted anchor.
    EscapesParent(PathBuf),
    /// The anchor is missing, not a directory, or a symlink.
    AnchorNotDirectory(PathBuf),
    /// A parent component is empty, `.`, or `..`.
    UnsafeParentComponent,
    /// A parent below the anchor is missing, not a directory, or a symlink.
    UntrustedParentType(PathBuf),
    /// The path is empty, `/`, or not normalized.
    NotNormalized,
    /// The path is relative.
    NotAbsolute,
    /// The anchor does not resolve to a searchable directory.
    CannotResolveAnchor(PathBuf),
    /// The allowed target root does not resolve to a searchable directory.
    CannotResolveAllowedRoot,
    /// A symlink is owned by another identity (or vanished before its
    /// owner could be read).
    UntrustedLinkOwner,
    /// A symlink could not be read.
    CannotReadLink(PathBuf),
    /// A symlink's target directory does not resolve.
    LinkTargetParentUnavailable,
    /// A symlink's canonical target is outside the allowed root.
    LinkTargetEscapes,
    /// A symlink's canonical target is itself a symlink.
    LinkTargetIsLink,
    /// The path is not of the required [`PathKind`].
    WrongType(PathBuf),
    /// An executable's ancestor is missing, a symlink, not a directory, or
    /// has an invalid mode; or the executable lies directly under `/` (the
    /// path is then empty, as Bash printed it).
    UntrustedExecutableParent(PathBuf),
    /// An executable's ancestor has an untrusted owner.
    UntrustedExecutableParentOwner(PathBuf, u32),
    /// An executable's ancestor is writable by others.
    UntrustedExecutableParentMode(PathBuf, u32),
    /// Termux's `$PREFIX` does not resolve, so no executable is trusted.
    TermuxPrefixUnresolved,
}

impl fmt::Display for TrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UntrustedNode(role, path, _) => {
                write!(f, "untrusted {role}: {}", path.display())
            }
            Self::EscapesParent(path) => {
                write!(f, "path escapes trusted parent: {}", path.display())
            }
            Self::AnchorNotDirectory(path) => write!(
                f,
                "trusted parent is not a regular directory: {}",
                path.display()
            ),
            Self::UnsafeParentComponent => f.write_str("path has an unsafe parent component"),
            Self::UntrustedParentType(path) => {
                write!(f, "untrusted parent type: {}", path.display())
            }
            Self::NotNormalized => f.write_str("path is not a normalized absolute path"),
            Self::NotAbsolute => f.write_str("path is not absolute"),
            Self::CannotResolveAnchor(path) => {
                write!(f, "cannot resolve trusted parent: {}", path.display())
            }
            Self::CannotResolveAllowedRoot => f.write_str("cannot resolve allowed target root"),
            Self::UntrustedLinkOwner => f.write_str("symbolic link has an untrusted owner"),
            Self::CannotReadLink(path) => {
                write!(f, "cannot read symbolic link: {}", path.display())
            }
            Self::LinkTargetParentUnavailable => {
                f.write_str("symbolic-link target parent is unavailable")
            }
            Self::LinkTargetEscapes => f.write_str("symbolic-link target escapes allowed root"),
            Self::LinkTargetIsLink => f.write_str("symbolic-link target must not be another link"),
            Self::WrongType(path) => {
                write!(f, "trusted path has the wrong type: {}", path.display())
            }
            Self::UntrustedExecutableParent(path) => write!(
                f,
                "executable path has an untrusted parent: {}",
                path.display()
            ),
            Self::UntrustedExecutableParentOwner(path, owner) => write!(
                f,
                "executable path has an untrusted parent: {} (owner {owner})",
                path.display()
            ),
            Self::UntrustedExecutableParentMode(path, mode) => write!(
                f,
                "executable path has an untrusted parent: {} (mode {})",
                path.display(),
                mode_text(*mode)
            ),
            Self::TermuxPrefixUnresolved => f.write_str("cannot resolve the Termux prefix"),
        }
    }
}

impl std::error::Error for TrustError {}

/// Whether `uid` may own a trusted node: root or the effective UID.
fn is_trusted_owner(uid: u32, ctx: &TrustContext) -> bool {
    uid == 0 || uid == ctx.euid
}

/// Whether `mode` passes Bash's mode-text check, `^[0-7]{3,4}$` over
/// `stat`'s octal output. Without an owner bit the text is one or two
/// digits and fails. macOS `stat %Lp` omitted special bits, so this is
/// exactly its rule; GNU `stat %a` printed `1044` as four digits and
/// passed it (see the divergence ledger).
fn has_valid_mode(mode: u32) -> bool {
    mode & PERMISSION_BITS >= 0o100
}

/// The basic rule for any trusted node, in Bash's order: owned by root or
/// the effective UID, a valid mode, and not writable by group or other.
fn check_record(info: NodeInfo, ctx: &TrustContext) -> Result<(), RecordViolation> {
    if !is_trusted_owner(info.uid, ctx) {
        return Err(RecordViolation::UntrustedOwner);
    }
    if !has_valid_mode(info.mode) {
        return Err(RecordViolation::InvalidMode);
    }
    if info.mode & UNTRUSTED_WRITE_BITS != 0 {
        return Err(RecordViolation::UntrustedWrite);
    }
    Ok(())
}

/// The basic rule applied to metadata the caller already holds, such as an
/// open descriptor's `fstat`, so a check cannot race a path replacement.
pub(crate) fn check_metadata(
    meta: &fs::Metadata,
    ctx: &TrustContext,
) -> Result<(), RecordViolation> {
    check_record(NodeInfo::from(meta), ctx)
}

/// The rule for a symlink itself: only its owner counts. Symlink mode bits
/// are not portable (commonly 0777); the separately validated target
/// carries the rest.
fn check_link_owner(info: NodeInfo, ctx: &TrustContext) -> Result<(), TrustError> {
    if is_trusted_owner(info.uid, ctx) {
        Ok(())
    } else {
        Err(TrustError::UntrustedLinkOwner)
    }
}

/// Validate one node by role, reporting the role and path as Bash did so
/// the user learns which node failed.
pub fn validate_node(path: &Path, role: NodeRole, ctx: &TrustContext) -> Result<(), TrustError> {
    validate_node_identity(path, role, ctx).map(drop)
}

/// [`validate_node`], returning the identity from the same `lstat`.
///
/// A read that compares identities before and after must start from the
/// metadata that was authenticated, not from a second `lstat` a
/// replacement could slip in front of. (Bash got the same guarantee by
/// printing both from one `stat` process.)
pub fn validate_node_identity(
    path: &Path,
    role: NodeRole,
    ctx: &TrustContext,
) -> Result<FileIdentity, TrustError> {
    let untrusted = |violation| TrustError::UntrustedNode(role, path.to_owned(), violation);
    let meta = fs::symlink_metadata(path).map_err(|_| untrusted(RecordViolation::Uninspectable))?;
    check_record(NodeInfo::from(&meta), ctx).map_err(untrusted)?;
    Ok(FileIdentity::from(&meta))
}

/// Whether `path` is a directory and not a symlink (the shell's
/// `-d PATH && ! -L PATH`).
pub(crate) fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_dir())
}

/// Validate `anchor` and every directory between it and `path`'s parent.
///
/// The comparison is textual against the already-canonical anchor, and
/// every directory below it must be a real directory, not a symlink, so a
/// symlinked component cannot redirect the walk.
fn validate_parents(path: &Path, anchor: &Path, ctx: &TrustContext) -> Result<(), TrustError> {
    let path_bytes = pathtext::bytes(path);
    let anchor_bytes = pathtext::bytes(anchor);
    let mut parent = pathtext::dirname(path_bytes);
    if parent == path_bytes {
        parent = b"/";
    }
    if !pathtext::is_within(parent, anchor_bytes) {
        return Err(TrustError::EscapesParent(path.to_owned()));
    }
    // The components below the anchor, if any (skipping the separator).
    let relative = parent.get(anchor_bytes.len() + 1..);
    if !is_real_dir(anchor) {
        return Err(TrustError::AnchorNotDirectory(anchor.to_owned()));
    }
    validate_node(anchor, NodeRole::Parent, ctx)?;
    let Some(relative) = relative else {
        return Ok(());
    };
    let mut current = anchor_bytes.to_vec();
    for component in relative.split(|b| *b == b'/') {
        if component.is_empty() || component == b"." || component == b".." {
            return Err(TrustError::UnsafeParentComponent);
        }
        current = pathtext::join(&current, component);
        let dir = pathtext::path(&current);
        if !is_real_dir(&dir) {
            return Err(TrustError::UntrustedParentType(dir));
        }
        validate_node(&dir, NodeRole::Parent, ctx)?;
    }
    Ok(())
}

/// Whether `path` is empty, `/`, contains a control separator, or has an
/// empty, `.`, or `..` component.
fn is_unnormalized(path: &[u8]) -> bool {
    let contains = |needle: &[u8]| path.windows(needle.len()).any(|w| w == needle);
    path.is_empty()
        || path == b"/"
        || path.iter().any(|b| matches!(b, b'\n' | b'\r' | b'\t'))
        || contains(b"//")
        || contains(b"/./")
        || path.ends_with(b"/.")
        || contains(b"/../")
        || path.ends_with(b"/..")
}

/// The shell's `cd -P -- DIR && pwd -P`: the canonical path of an existing
/// directory the caller may search (`cd` needs search permission).
pub(crate) fn canonical_dir(dir: &Path) -> Option<PathBuf> {
    let canonical = fs::canonicalize(dir).ok()?;
    (is_real_dir(&canonical) && is_executable(&canonical)).then_some(canonical)
}

/// Validate `path` as a trusted node of `kind` beneath `anchor` and return
/// the canonical path that should be used.
///
/// A symlink is accepted when the link itself is trusted and its canonical
/// target, which must not be another link, lies beneath `allowed_root`
/// (default: the anchor) and passes the same checks rooted there. That lets
/// a dotfiles-managed link point at a trusted overlay checkout.
pub fn validate_trusted_path(
    path: &Path,
    kind: PathKind,
    anchor: &Path,
    allowed_root: Option<&Path>,
    ctx: &TrustContext,
) -> Result<PathBuf, TrustError> {
    let bytes = pathtext::bytes(path);
    if is_unnormalized(bytes) {
        return Err(TrustError::NotNormalized);
    }
    if !bytes.starts_with(b"/") {
        return Err(TrustError::NotAbsolute);
    }
    let canonical_anchor =
        canonical_dir(anchor).ok_or_else(|| TrustError::CannotResolveAnchor(anchor.to_owned()))?;
    let canonical_allowed = canonical_dir(allowed_root.unwrap_or(anchor))
        .ok_or(TrustError::CannotResolveAllowedRoot)?;
    validate_parents(path, &canonical_anchor, ctx)?;

    let link_info = fs::symlink_metadata(path).ok();
    if link_info
        .as_ref()
        .is_some_and(|m| m.file_type().is_symlink())
    {
        return validate_link(path, kind, &canonical_allowed, ctx);
    }

    let meta = fs::metadata(path).ok();
    let kind_ok = match kind {
        PathKind::File => meta.as_ref().is_some_and(|m| m.is_file()),
        PathKind::Executable => meta.as_ref().is_some_and(|m| m.is_file()) && is_executable(path),
        PathKind::Directory => meta.as_ref().is_some_and(|m| m.is_dir()),
    };
    if !kind_ok {
        return Err(TrustError::WrongType(path.to_owned()));
    }
    validate_node(path, NodeRole::Path, ctx)?;
    Ok(path.to_owned())
}

/// The symlink half of [`validate_trusted_path`].
fn validate_link(
    path: &Path,
    kind: PathKind,
    canonical_allowed: &Path,
    ctx: &TrustContext,
) -> Result<PathBuf, TrustError> {
    // A link that vanished after the type check reads as an untrusted owner,
    // as Bash's empty `stat` fields did.
    let info = NodeInfo::lstat(path).ok_or(TrustError::UntrustedLinkOwner)?;
    check_link_owner(info, ctx)?;
    let target = fs::read_link(path).map_err(|_| TrustError::CannotReadLink(path.to_owned()))?;
    let combined = pathtext::resolve_link_target(pathtext::bytes(path), pathtext::bytes(&target));
    // `${combined%/*}` is empty for a target directly under `/`; `cd ''`
    // fails in Bash, and the empty path fails to canonicalize here.
    let target_parent = canonical_dir(&pathtext::path(pathtext::dirname(&combined)))
        .ok_or(TrustError::LinkTargetParentUnavailable)?;
    let canonical_target = pathtext::join(
        &target_parent.into_os_string().into_vec(),
        pathtext::basename(&combined),
    );

    // Bash's `"$allowed"/*` pattern: strictly beneath, so a root of `/`
    // (pattern `//*`) admits nothing.
    if !pathtext::is_strictly_within(&canonical_target, pathtext::bytes(canonical_allowed)) {
        return Err(TrustError::LinkTargetEscapes);
    }
    let canonical_target = pathtext::path(&canonical_target);
    if fs::symlink_metadata(&canonical_target).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(TrustError::LinkTargetIsLink);
    }
    validate_trusted_path(
        &canonical_target,
        kind,
        canonical_allowed,
        Some(canonical_allowed),
        ctx,
    )
}

/// Whether the caller may execute (or, for a directory, search) `path`,
/// the shell's `-x`.
///
/// `access(2)` checks the real IDs, which equal the effective IDs for
/// fwdports (it is never setuid); it also gives root's "any execute bit"
/// rule. `faccessat(AT_EACCESS)` would be the literal equivalent of Bash's
/// test, but Bionic rejects that flag.
pub(crate) fn is_executable(path: &Path) -> bool {
    let Ok(c_path) = std::ffi::CString::new(pathtext::bytes(path)) else {
        return false;
    };
    // SAFETY: c_path is a valid NUL-terminated string for the call.
    unsafe { libc::access(c_path.as_ptr(), libc::X_OK) == 0 }
}

/// The ancestors of an executable that must be trusted, nearest first,
/// starting at `first` (its directory, absolute and non-empty): every
/// directory up to `/`, or up to and including the Termux prefix when the
/// executable lies beneath it.
fn executable_ancestors(first: &[u8], ctx: &TrustContext) -> Vec<PathBuf> {
    debug_assert!(first.starts_with(b"/"), "callers pass absolute paths");
    let anchor = match &ctx.platform {
        Platform::Termux { prefix } => {
            let prefix = pathtext::bytes(prefix);
            pathtext::is_within(first, prefix).then_some(prefix)
        }
        _ => None,
    };
    let mut directories = Vec::new();
    let mut directory = first;
    loop {
        directories.push(pathtext::path(directory));
        if anchor == Some(directory) || directory == b"/" {
            break;
        }
        directory = pathtext::parent_or_root(directory);
    }
    directories
}

/// The ancestor rule for executables, given one ancestor's `lstat` result,
/// in Bash's order: a valid mode, a trusted owner, then the write rule.
///
/// A trusted-owner sticky directory such as `/tmp` keeps another UID from
/// replacing this user's entry, and on macOS the caller's root-capable
/// `admin` group may write; any other writable ancestor leaves a cross-UID
/// rename seam between the digest and the exec.
fn check_executable_ancestor(
    dir: &Path,
    info: NodeInfo,
    ctx: &TrustContext,
) -> Result<(), TrustError> {
    if !has_valid_mode(info.mode) {
        return Err(TrustError::UntrustedExecutableParent(dir.to_owned()));
    }
    if !is_trusted_owner(info.uid, ctx) {
        return Err(TrustError::UntrustedExecutableParentOwner(
            dir.to_owned(),
            info.uid,
        ));
    }
    if info.mode & UNTRUSTED_WRITE_BITS != 0
        && info.mode & STICKY == 0
        && !darwin_admin_writable(info, ctx)
    {
        return Err(TrustError::UntrustedExecutableParentMode(
            dir.to_owned(),
            info.mode,
        ));
    }
    Ok(())
}

/// The macOS exception: group-writable but not other-writable, owned by the
/// `admin` group, and the caller is a member. Local admins already share a
/// root-capable trust boundary.
fn darwin_admin_writable(info: NodeInfo, ctx: &TrustContext) -> bool {
    ctx.platform == Platform::Darwin
        && info.mode & GROUP_WRITE != 0
        && info.mode & OTHER_WRITE == 0
        && info.gid == DARWIN_ADMIN_GID
        && ctx.groups.contains(&DARWIN_ADMIN_GID)
}

/// Validate every ancestor of the executable at `path`, which must be
/// absolute: the walk's stopping rule (`/` or the Termux prefix) only
/// exists for absolute paths.
pub fn validate_executable_parents(path: &Path, ctx: &TrustContext) -> Result<(), TrustError> {
    if ctx.platform == Platform::TermuxUnresolved {
        return Err(TrustError::TermuxPrefixUnresolved);
    }
    let bytes = pathtext::bytes(path);
    if !bytes.starts_with(b"/") {
        return Err(TrustError::NotAbsolute);
    }
    let first = pathtext::dirname(bytes);
    if first.is_empty() {
        // An executable directly under `/`: Bash's walk started from the
        // empty `${path%/*}`, which no `stat` can inspect, and rejected it.
        return Err(TrustError::UntrustedExecutableParent(PathBuf::new()));
    }
    for dir in executable_ancestors(first, ctx) {
        let info = fs::symlink_metadata(&dir)
            .ok()
            .filter(|m| m.is_dir())
            .map(|m| NodeInfo::from(&m))
            .ok_or_else(|| TrustError::UntrustedExecutableParent(dir.clone()))?;
        check_executable_ancestor(&dir, info, ctx)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
