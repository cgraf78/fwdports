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
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

/// Mode of every generated record: readable and writable by the owner only.
pub const PRIVATE_FILE_MODE: u32 = 0o600;

/// Mode of every runtime directory: usable by the owner only.
pub const PRIVATE_DIR_MODE: u32 = 0o700;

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

    let mut prefix = OsString::from(dest.as_os_str());
    prefix.push(".tmp.");
    let mut tmp = TempFile::create(Path::new(&prefix)).map_err(fail(PublishStage::Create))?;
    tmp.file()
        .write_all(contents)
        .map_err(fail(PublishStage::Write))?;
    let sealed = tmp.seal(PRIVATE_FILE_MODE).map_err(|err| match err {
        SealError::Sync(source) => fail(PublishStage::Write)(source),
        SealError::Protect(source) => fail(PublishStage::Protect)(source),
    })?;
    sealed.persist(dest).map_err(fail(PublishStage::Rename))
}

/// A private temporary file this invocation created. Dropping it removes
/// the file, so every early return leaves nothing behind; the only way to
/// keep it is [`seal`](Self::seal) followed by [`SealedTempFile::persist`],
/// which makes "renamed into place unsynced" unrepresentable.
///
/// Create it in the destination's directory: the final rename is atomic
/// only within one filesystem.
pub(crate) struct TempFile {
    /// `None` once ownership moved to a [`SealedTempFile`].
    path: Option<PathBuf>,
    file: File,
}

/// A [`TempFile`] whose data is synced and whose final mode is set, ready
/// to be renamed into place. Dropping it removes the file.
pub(crate) struct SealedTempFile {
    /// `None` once renamed into place.
    path: Option<PathBuf>,
}

/// Which step of [`TempFile::seal`] failed.
#[derive(Debug)]
pub(crate) enum SealError {
    /// The data could not be synced (a deferred write error).
    Sync(io::Error),
    /// The final mode could not be applied.
    Protect(io::Error),
}

/// For callers that report every staging failure the same way.
impl From<SealError> for io::Error {
    fn from(err: SealError) -> Self {
        match err {
            SealError::Sync(err) | SealError::Protect(err) => err,
        }
    }
}

impl TempFile {
    /// Create `PREFIX` followed by eight random characters with `O_EXCL`
    /// and mode 0600, retrying on collisions.
    pub(crate) fn create(prefix: &Path) -> io::Result<Self> {
        for _ in 0..CREATE_ATTEMPTS {
            let mut name = OsString::from(prefix.as_os_str());
            name.push(random_suffix());
            let path = PathBuf::from(name);
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(PRIVATE_FILE_MODE)
                .open(&path)
            {
                Ok(file) => {
                    return Ok(Self {
                        path: Some(path),
                        file,
                    });
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err),
            }
        }
        Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "no unused temporary name",
        ))
    }

    /// The open, writable file.
    pub(crate) fn file(&mut self) -> &mut File {
        &mut self.file
    }

    /// Sync the data, apply `mode` explicitly (a restrictive umask can strip
    /// owner bits from the creation mode), and close the file. On failure
    /// the temporary is removed.
    pub(crate) fn seal(mut self, mode: u32) -> Result<SealedTempFile, SealError> {
        sync(&self.file).map_err(SealError::Sync)?;
        self.file
            .set_permissions(Permissions::from_mode(mode))
            .map_err(SealError::Protect)?;
        // Closing after a sync cannot lose written data, so its error
        // (which `File` discards) carries nothing the sync did not.
        Ok(SealedTempFile {
            path: self.path.take(),
        })
    }
}

impl SealedTempFile {
    /// Rename the file over `dest`. On failure the temporary is removed.
    pub(crate) fn persist(mut self, dest: &Path) -> io::Result<()> {
        let path = self.path.as_ref().expect("set until persisted");
        fs::rename(path, dest)?;
        self.path = None;
        Ok(())
    }

    /// Publish at a name that must be new, without an existence-check race.
    /// Desktop Unix can hardlink the sealed inode and drop the temporary
    /// name. Android uses an atomic rename under the directory's publish
    /// lock, so cooperating writers cannot replace a name they did not own.
    pub(crate) fn persist_new(self, dest: &Path) -> io::Result<()> {
        #[cfg(target_os = "android")]
        {
            self.persist_new_locked(dest)
        }
        #[cfg(not(target_os = "android"))]
        {
            fs::hard_link(self.path.as_ref().expect("set until persisted"), dest)
        }
    }

    /// Android's app policy denies hardlinks and older app seccomp filters
    /// can terminate a caller of renameat2. Hold an exclusive flock on the
    /// owning directory until plain rename publishes the complete file. The
    /// directory is controlled by fwdports or its user, and every cooperating
    /// no-replace writer uses this lock. It is not protection from a same-UID
    /// process independently modifying that directory outside fwdports.
    #[cfg(any(target_os = "android", all(test, target_os = "linux")))]
    fn persist_new_locked(self, dest: &Path) -> io::Result<()> {
        use std::os::fd::AsRawFd;

        let parent = dest
            .parent()
            .filter(|parent| self.path.as_deref().and_then(Path::parent) == Some(*parent))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "publication source is not a sibling",
                )
            })?;
        let dir = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            })?;
        loop {
            // SAFETY: the open directory descriptor is live for this call
            // and remains open until the rename returns.
            if unsafe { libc::flock(dir.as_raw_fd(), libc::LOCK_EX) } == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
        match fs::symlink_metadata(dest) {
            Err(err) if err.kind() == io::ErrorKind::NotFound => self.persist(dest),
            Err(err) => Err(err),
            Ok(_) => Err(io::Error::from(io::ErrorKind::AlreadyExists)),
        }
    }
}

/// Create the directory `PREFIX` followed by eight random characters,
/// mode 0700, like `mktemp -d`, retrying on collisions.
///
/// The mode is applied explicitly after creation because the creation mode
/// is filtered by the umask, which this process cannot safely change while
/// other threads run.
pub(crate) fn create_private_dir(prefix: &Path) -> io::Result<PathBuf> {
    for _ in 0..CREATE_ATTEMPTS {
        let mut name = OsString::from(prefix.as_os_str());
        name.push(random_suffix());
        let path = PathBuf::from(name);
        match fs::DirBuilder::new().mode(PRIVATE_DIR_MODE).create(&path) {
            Ok(()) => {
                if let Err(err) =
                    fs::set_permissions(&path, Permissions::from_mode(PRIVATE_DIR_MODE))
                {
                    let _ = fs::remove_dir(&path);
                    return Err(err);
                }
                return Ok(path);
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "no unused directory name",
    ))
}

/// Remove a temporary that was never persisted. A removal failure is
/// ignored: the original error is what the caller reports, and the name is
/// random, so a leftover cannot collide with later work.
fn remove_leftover(path: Option<&PathBuf>) {
    if let Some(path) = path {
        let _ = fs::remove_file(path);
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        remove_leftover(self.path.as_ref());
    }
}

impl Drop for SealedTempFile {
    fn drop(&mut self) {
        remove_leftover(self.path.as_ref());
    }
}

/// Flush a file's data to the device before it is renamed into place.
///
/// Some filesystems (NFS, quota-limited ones) report ENOSPC, EDQUOT, or EIO
/// only at sync or close; syncing surfaces them before a rename can publish
/// a truncated file, where close would discard the error. On macOS the
/// standard library's sync issues `F_FULLFSYNC`, a full device-cache flush
/// that costs tens of milliseconds per file and buys power-loss durability
/// this module does not claim, so plain `fsync(2)` is used there.
fn sync(file: &File) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        loop {
            // SAFETY: the descriptor is owned by `file` and open for the call.
            if unsafe { libc::fsync(file.as_raw_fd()) } == 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            // Retry a signal interruption, as the standard library does.
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    file.sync_data()
}

/// Why [`open_regular`] refused a path.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The path names a symlink (refused, not followed), FIFO, device,
    /// socket, or directory.
    NotRegular,
    /// The open or `fstat` failed for another reason.
    Io(io::Error),
}

impl From<OpenError> for io::Error {
    fn from(err: OpenError) -> Self {
        match err {
            OpenError::NotRegular => {
                io::Error::new(io::ErrorKind::InvalidInput, "not a regular file")
            }
            OpenError::Io(err) => err,
        }
    }
}

/// Open `path` for reading only if it is a regular file, without following
/// a final symlink, blocking on a FIFO, or acquiring a controlling
/// terminal. The type is checked on the open descriptor, so the caller
/// inspects the very file it will read.
pub(crate) fn open_regular(path: &Path) -> Result<File, OpenError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .map_err(|err| match err.raw_os_error() {
            // O_NOFOLLOW reports a final symlink as ELOOP.
            Some(libc::ELOOP) => OpenError::NotRegular,
            _ => OpenError::Io(err),
        })?;
    let meta = file.metadata().map_err(OpenError::Io)?;
    if !meta.file_type().is_file() {
        return Err(OpenError::NotRegular);
    }
    Ok(file)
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
    fn dropped_temp_file_is_removed() {
        let dir = test_dir("tempfile-drop");
        let tmp = TempFile::create(&dir.join("x.")).unwrap();
        assert_eq!(entries(&dir).len(), 1);
        drop(tmp);
        assert_eq!(entries(&dir), Vec::<String>::new());
    }

    #[test]
    fn dropped_sealed_temp_file_is_removed() {
        let dir = test_dir("tempfile-sealed-drop");
        let sealed = TempFile::create(&dir.join("x."))
            .unwrap()
            .seal(0o600)
            .unwrap();
        drop(sealed);
        assert_eq!(entries(&dir), Vec::<String>::new());
    }

    #[test]
    fn sealed_temp_file_gets_the_requested_mode() {
        let dir = test_dir("tempfile-seal-mode");
        TempFile::create(&dir.join("x."))
            .unwrap()
            .seal(0o700)
            .unwrap()
            .persist(&dir.join("out"))
            .unwrap();
        assert_eq!(
            fs::metadata(dir.join("out")).unwrap().mode() & 0o7777,
            0o700
        );
    }

    #[test]
    fn persisted_temp_file_is_kept_at_destination() {
        let dir = test_dir("tempfile-persist");
        let mut tmp = TempFile::create(&dir.join("x.")).unwrap();
        tmp.file().write_all(b"data").unwrap();
        tmp.seal(0o600).unwrap().persist(&dir.join("out")).unwrap();
        assert_eq!(entries(&dir), ["out"]);
        assert_eq!(fs::read(dir.join("out")).unwrap(), b"data");
    }

    #[test]
    fn failed_persist_removes_the_temporary() {
        let dir = test_dir("tempfile-persist-fail");
        fs::create_dir(dir.join("out")).unwrap();
        fs::write(dir.join("out").join("keep"), b"x").unwrap();
        let sealed = TempFile::create(&dir.join("x."))
            .unwrap()
            .seal(0o600)
            .unwrap();
        assert!(sealed.persist(&dir.join("out")).is_err());
        assert_eq!(entries(&dir), ["out"]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn locked_publication_preserves_an_existing_dangling_symlink() {
        let dir = test_dir("tempfile-locked-noclobber-link");
        let dest = dir.join("out");
        std::os::unix::fs::symlink("missing", &dest).unwrap();
        let temp = TempFile::create(&dir.join("x."))
            .unwrap()
            .seal(0o600)
            .unwrap();
        assert_eq!(
            temp.persist_new_locked(&dest).unwrap_err().kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read_link(dest).unwrap(), Path::new("missing"));
        assert_eq!(entries(&dir), ["out"]);
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[test]
    fn locked_publication_admits_only_one_concurrent_writer() {
        let dir = test_dir("tempfile-locked-noclobber-race");
        let dest = dir.join("out");
        let stage = |bytes: &[u8]| {
            let mut temp = TempFile::create(&dir.join("x.")).unwrap();
            temp.file().write_all(bytes).unwrap();
            temp.seal(0o600).unwrap()
        };
        let (left, right) = (stage(b"left"), stage(b"right"));
        let gate = std::sync::Barrier::new(2);
        let [a, b] = std::thread::scope(|scope| {
            let publish = |temp: SealedTempFile| {
                gate.wait();
                temp.persist_new_locked(&dest)
            };
            let first = scope.spawn(move || publish(left));
            let second = publish(right);
            [first.join().unwrap(), second]
        });
        let (saved, error) = match (a, b) {
            (Ok(()), Err(err)) => (b"left".as_slice(), err),
            (Err(err), Ok(())) => (b"right".as_slice(), err),
            outcomes => panic!("expected exactly one new file: {outcomes:?}"),
        };
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(dest).unwrap(), saved);
        assert_eq!(entries(&dir), ["out"]);
    }

    #[test]
    fn open_regular_reads_a_regular_file() {
        let dir = test_dir("open-regular");
        fs::write(dir.join("f"), b"x").unwrap();
        assert!(open_regular(&dir.join("f")).is_ok());
    }

    #[test]
    fn open_regular_refuses_a_symlink() {
        let dir = test_dir("open-regular-link");
        fs::write(dir.join("f"), b"x").unwrap();
        std::os::unix::fs::symlink("f", dir.join("l")).unwrap();
        assert!(matches!(
            open_regular(&dir.join("l")),
            Err(OpenError::NotRegular)
        ));
    }

    #[test]
    fn open_regular_reports_a_missing_file_as_io() {
        let dir = test_dir("open-regular-missing");
        assert!(matches!(
            open_regular(&dir.join("absent")),
            Err(OpenError::Io(err)) if err.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn open_regular_refuses_a_fifo_without_blocking() {
        let dir = test_dir("open-regular-fifo");
        let fifo = dir.join("p");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: c_path is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        // Without O_NONBLOCK this open would wait forever for a writer.
        assert!(matches!(open_regular(&fifo), Err(OpenError::NotRegular)));
    }

    #[test]
    fn open_regular_refuses_a_directory() {
        let dir = test_dir("open-regular-dir");
        assert!(matches!(open_regular(&dir), Err(OpenError::NotRegular)));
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
