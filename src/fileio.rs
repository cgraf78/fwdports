//! Private file publication.
//!
//! Every generated record (resolved configuration now, manifests and control
//! records later) is published the same way: written completely to an
//! invocation-unique sibling, given its final mode, then renamed over the
//! destination. Readers therefore see either the previous file or the
//! complete new one, never a partial write.
//!
//! Crash durability is not claimed: file data is synced before the rename so
//! deferred write errors surface, but the directory is not synced, so a
//! power loss can still lose the rename itself. Bash made the same tradeoff.

use std::collections::hash_map::RandomState;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions, Permissions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Mode of every generated record: readable and writable by the owner only.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Characters used for temporary-name suffixes, matching `mktemp`'s alphabet.
const SUFFIX_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const SUFFIX_LEN: usize = 8;
/// Bound on name collisions before giving up. A collision needs another
/// writer using the same eight random characters, so even a handful of
/// retries means something other than chance is wrong.
const CREATE_ATTEMPTS: usize = 16;

/// Which step of [`publish_private`] failed.
///
/// Callers that need their own wording match on the stage; `Display` gives a
/// generic description for everyone else.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublishStage {
    /// The temporary sibling could not be created.
    Create,
    /// The content could not be written and synced completely.
    Write,
    /// The final private mode could not be applied.
    Protect,
    /// The rename over the destination failed.
    Rename,
}

impl fmt::Display for PublishStage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Create => "cannot create temporary file",
            Self::Write => "cannot write temporary file",
            Self::Protect => "cannot set private mode",
            Self::Rename => "cannot rename into place",
        })
    }
}

/// A failed publication. The destination is unchanged and the temporary
/// sibling, if one was created, has been removed.
#[derive(Debug)]
pub struct PublishError {
    /// The step that failed.
    pub stage: PublishStage,
    /// The underlying I/O failure.
    pub source: io::Error,
}

impl fmt::Display for PublishError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.stage, self.source)
    }
}

impl std::error::Error for PublishError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Atomically replace `dest` with `contents`, mode 0600.
///
/// The temporary file is created exclusively with mode 0600, so its content
/// is never readable by others, even briefly. The mode is then set to 0600
/// explicitly because a restrictive umask can strip owner bits from the
/// creation mode (0400 under umask 0277, for example).
///
/// A symlink at `dest` is replaced, never followed, and a directory at
/// `dest` is an error. Bash's `mv -f` moved the file into such a directory
/// instead (see the divergence ledger in `docs/rust-port.md`).
pub fn publish_private(dest: &Path, contents: &[u8]) -> Result<(), PublishError> {
    let fail = |stage| move |source| PublishError { stage, source };

    let (tmp, mut file) = create_sibling(dest).map_err(fail(PublishStage::Create))?;
    // From here on the temporary file belongs to this invocation; remove it on
    // every failure so a failed publish leaves nothing behind.
    let result = (|| {
        file.write_all(contents)
            .map_err(fail(PublishStage::Write))?;
        // Some filesystems (NFS, quota-limited ones) report ENOSPC, EDQUOT,
        // or EIO only at sync or close. Syncing here surfaces them before the
        // rename can publish a truncated file; close alone discards its error.
        file.sync_data().map_err(fail(PublishStage::Write))?;
        file.set_permissions(Permissions::from_mode(PRIVATE_FILE_MODE))
            .map_err(fail(PublishStage::Protect))?;
        drop(file);
        fs::rename(&tmp, dest).map_err(fail(PublishStage::Rename))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Create `DEST.tmp.XXXXXXXX` beside `dest` with `O_EXCL`, retrying on
/// collisions. Keeping the temporary in the destination directory keeps the
/// final rename on one filesystem, which is what makes it atomic.
fn create_sibling(dest: &Path) -> io::Result<(PathBuf, File)> {
    for _ in 0..CREATE_ATTEMPTS {
        let mut name = OsString::from(dest.as_os_str());
        name.push(".tmp.");
        name.push(random_suffix());
        let tmp = PathBuf::from(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(PRIVATE_FILE_MODE)
            .open(&tmp)
        {
            Ok(file) => return Ok((tmp, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no unused temporary name",
    ))
}

/// Eight unpredictable characters.
///
/// Unpredictability matters only a little: it keeps a cooperating writer
/// from guessing and pre-creating the name, and O_EXCL plus retries handle
/// collisions anyway. `RandomState` keys come from the OS random source via
/// the standard library, which already handles each platform: a direct
/// `getrandom` call does not link on Android before API 28, and reading
/// `/dev/urandom` would fail in a chroot without `/dev` where Bash's
/// `mktemp` worked. Each `RandomState::new()` yields distinct keys, and the
/// time and PID inputs separate processes that share none.
fn random_suffix() -> String {
    let mut hasher = RandomState::new().build_hasher();
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    hasher.write_u128(now);
    hasher.write_u32(std::process::id());
    // 64 bits cover 62^8 (about 2^47.6), so eight base-62 digits are all
    // drawn from fresh bits.
    let mut value = hasher.finish();
    let base = SUFFIX_ALPHABET.len() as u64;
    (0..SUFFIX_LEN)
        .map(|_| {
            let digit = SUFFIX_ALPHABET[(value % base) as usize] as char;
            value /= base;
            digit
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::test_dir;
    use std::os::unix::fs::MetadataExt;

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn publishes_complete_private_file() {
        let dir = test_dir("publish-new");
        let dest = dir.join("out");
        publish_private(&dest, b"hello\n").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"hello\n");
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
        assert_eq!(entries(&dir), ["out"]);
    }

    #[test]
    fn replaces_existing_destination() {
        let dir = test_dir("publish-replace");
        let dest = dir.join("out");
        fs::write(&dest, b"old").unwrap();
        fs::set_permissions(&dest, Permissions::from_mode(0o644)).unwrap();
        publish_private(&dest, b"new").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o777, 0o600);
        assert_eq!(entries(&dir), ["out"]);
    }

    #[test]
    fn publishes_empty_content() {
        let dir = test_dir("publish-empty");
        let dest = dir.join("out");
        publish_private(&dest, b"").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"");
    }

    #[test]
    fn create_failure_preserves_nothing_new() {
        let dir = test_dir("publish-missing-parent");
        let dest = dir.join("missing").join("out");
        let err = publish_private(&dest, b"x").unwrap_err();
        assert_eq!(err.stage, PublishStage::Create);
        assert_eq!(entries(&dir), Vec::<String>::new());
    }

    #[test]
    fn divergence_directory_destination_is_rename_failure() {
        let dir = test_dir("publish-rename-dir");
        // rename(2) never replaces a directory with a file, so this fails
        // after the temporary file was fully written. (Bash's `mv -f` moved
        // the file into the directory instead.)
        let dest = dir.join("out");
        fs::create_dir(&dest).unwrap();
        fs::write(dest.join("keep"), b"prior").unwrap();
        let err = publish_private(&dest, b"x").unwrap_err();
        assert_eq!(err.stage, PublishStage::Rename);
        assert_eq!(entries(&dir), ["out"]);
        assert_eq!(entries(&dest), ["keep"]);
        assert_eq!(fs::read(dest.join("keep")).unwrap(), b"prior");
    }

    #[test]
    fn symlink_destination_is_replaced_not_followed() {
        let dir = test_dir("publish-symlink");
        let target = dir.join("target");
        fs::write(&target, b"untouched").unwrap();
        let dest = dir.join("out");
        std::os::unix::fs::symlink(&target, &dest).unwrap();
        publish_private(&dest, b"new").unwrap();
        assert!(fs::symlink_metadata(&dest).unwrap().file_type().is_file());
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(fs::read(&target).unwrap(), b"untouched");
    }

    #[test]
    fn write_failure_preserves_destination_and_removes_temporary() {
        crate::isolated_test!(write_failure_preserves_destination_and_removes_temporary, {
            let dir = test_dir("publish-write-fail");
            let dest = dir.join("out");
            fs::write(&dest, b"prior").unwrap();
            // A file-size limit makes write(2) fail with EFBIG once the
            // temporary file reaches it. Ignore SIGXFSZ so the limit
            // surfaces as that error instead of killing the process.
            unsafe {
                libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
                let limit = libc::rlimit {
                    rlim_cur: 8,
                    rlim_max: libc::RLIM_INFINITY,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            let result = publish_private(&dest, &[b'x'; 4096]);
            // Lift the limit at once so the assertions and the harness's
            // own output cannot hit it.
            unsafe {
                let limit = libc::rlimit {
                    rlim_cur: libc::RLIM_INFINITY,
                    rlim_max: libc::RLIM_INFINITY,
                };
                assert_eq!(libc::setrlimit(libc::RLIMIT_FSIZE, &limit), 0);
            }
            assert_eq!(result.unwrap_err().stage, PublishStage::Write);
            assert_eq!(entries(&dir), ["out"]);
            assert_eq!(fs::read(&dest).unwrap(), b"prior");
        });
    }

    #[test]
    fn restrictive_umask_still_yields_private_writable_file() {
        crate::isolated_test!(restrictive_umask_still_yields_private_writable_file, {
            // 0277 strips the owner's write bit from the creation mode; the
            // explicit chmod must restore 0600. The directory is created
            // first so the umask cannot make it unwritable.
            let dir = test_dir("publish-umask-restrictive");
            let dest = dir.join("out");
            unsafe { libc::umask(0o277) };
            publish_private(&dest, b"data").unwrap();
            assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o7777, 0o600);
            assert_eq!(fs::read(&dest).unwrap(), b"data");
        });
    }

    #[test]
    fn permissive_umask_still_yields_private_file() {
        crate::isolated_test!(permissive_umask_still_yields_private_file, {
            let dir = test_dir("publish-umask-permissive");
            let dest = dir.join("out");
            unsafe { libc::umask(0) };
            publish_private(&dest, b"data").unwrap();
            assert_eq!(fs::metadata(&dest).unwrap().mode() & 0o7777, 0o600);
        });
    }

    #[test]
    fn concurrent_writers_leave_one_complete_file() {
        let dir = test_dir("publish-concurrent");
        let dest = dir.join("out");
        let writers: Vec<_> = (0..8u8)
            .map(|i| {
                let dest = dest.clone();
                std::thread::spawn(move || publish_private(&dest, &[b'a' + i; 65536]))
            })
            .collect();
        for writer in writers {
            writer.join().unwrap().unwrap();
        }
        let content = fs::read(&dest).unwrap();
        assert_eq!(content.len(), 65536);
        assert!(content.iter().all(|b| *b == content[0]));
        assert_eq!(entries(&dir), ["out"]);
    }

    // The Protect stage (fchmod on a descriptor this process just created)
    // has no reliable unprivileged failure injection, so it is covered only
    // by its error mapping, which is shared with the tested stages.

    #[test]
    fn stage_display_is_prose() {
        let err = PublishError {
            stage: PublishStage::Rename,
            source: io::Error::from_raw_os_error(libc::EISDIR),
        };
        assert!(err.to_string().starts_with("cannot rename into place: "));
    }

    #[test]
    fn suffixes_use_mktemp_alphabet() {
        let suffix = random_suffix();
        assert_eq!(suffix.len(), SUFFIX_LEN);
        assert!(suffix.bytes().all(|b| SUFFIX_ALPHABET.contains(&b)));
    }

    #[test]
    fn consecutive_suffixes_differ() {
        // Back-to-back calls in one thread share a clock tick and PID; only
        // the per-call RandomState keys separate them.
        let suffixes: std::collections::HashSet<String> =
            (0..1000).map(|_| random_suffix()).collect();
        assert_eq!(suffixes.len(), 1000);
    }
}
