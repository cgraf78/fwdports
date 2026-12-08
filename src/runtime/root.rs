//! The per-user state root, `$XDG_STATE_HOME/fwdports` or
//! `$HOME/.local/state/fwdports`.

use super::RuntimeError;
use crate::fileio::PRIVATE_DIR_MODE;
use crate::pathtext;
use crate::trust::{self, NodeRole, TrustContext};
use std::ffi::{OsStr, OsString};
use std::fs::{self, DirBuilder, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// The state root's name inside the state home.
const ROOT_NAME: &str = "fwdports";

/// The environment the state root is derived from, passed explicitly so
/// tests need not change the process environment.
#[derive(Clone, Copy, Debug)]
pub struct StateEnv<'a> {
    /// `XDG_STATE_HOME`, if set.
    pub xdg_state_home: Option<&'a OsStr>,
    /// `HOME`, if set.
    pub home: Option<&'a OsStr>,
}

/// Create (if needed) and protect the state root for `env`, returning its
/// path with the parent canonicalized.
///
/// A relative or empty `XDG_STATE_HOME` is ignored, as the XDG
/// specification requires; `HOME` must then be absolute. Directories this
/// creates are mode 0700, and the root itself is set to 0700 even when it
/// already existed.
pub fn init(env: StateEnv<'_>) -> Result<PathBuf, RuntimeError> {
    let parent = state_home(env)?;
    create_private_dirs(&parent)
        .map_err(|err| RuntimeError::CannotCreateStateParent(parent.clone(), err))?;
    if !trust::is_real_dir(&parent) {
        return Err(RuntimeError::StateParentNotDirectory(parent));
    }
    let canonical = trust::canonical_dir(&parent)
        .ok_or_else(|| RuntimeError::CannotResolveStateParent(parent.clone()))?;
    // Textual, like Bash's `$canonical_parent/fwdports`: a state home of `/`
    // gives `//fwdports`, and every later path is built from this text.
    let root = pathtext::path(&pathtext::join(
        pathtext::bytes(&canonical),
        ROOT_NAME.as_bytes(),
    ));
    if super::exists(&root) {
        if !trust::is_real_dir(&root) {
            return Err(RuntimeError::StateRootNotDirectory(root));
        }
    } else if let Err(err) = DirBuilder::new().mode(PRIVATE_DIR_MODE).create(&root) {
        return Err(RuntimeError::CannotCreateStateRoot(root, err));
    }
    if let Err(err) = fs::set_permissions(&root, Permissions::from_mode(PRIVATE_DIR_MODE)) {
        return Err(RuntimeError::CannotProtectStateRoot(root, err));
    }
    Ok(root)
}

/// Check that `root` is a real directory that passes the ownership rules,
/// as every operation does before touching anything beneath it.
pub fn validate(root: &Path, ctx: &TrustContext) -> Result<(), RuntimeError> {
    if !trust::is_real_dir(root) {
        return Err(RuntimeError::RootUnavailable);
    }
    trust::validate_node(root, NodeRole::RuntimeRoot, ctx)?;
    Ok(())
}

/// [`init`] with the process environment.
pub fn init_current() -> Result<PathBuf, RuntimeError> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    init(StateEnv {
        xdg_state_home: xdg.as_deref(),
        home: home.as_deref(),
    })
}

/// Locate the runtime without creating it, for status, inspect and stop.
pub fn path_current() -> Result<PathBuf, RuntimeError> {
    let xdg = std::env::var_os("XDG_STATE_HOME");
    let home = std::env::var_os("HOME");
    let parent = state_home(StateEnv {
        xdg_state_home: xdg.as_deref(),
        home: home.as_deref(),
    })?;
    Ok(pathtext::path(&pathtext::join(
        pathtext::bytes(&parent),
        ROOT_NAME.as_bytes(),
    )))
}

/// The directory the state root goes in.
fn state_home(env: StateEnv<'_>) -> Result<PathBuf, RuntimeError> {
    fn absolute(value: Option<&OsStr>) -> Option<&OsStr> {
        value.filter(|v| v.as_bytes().starts_with(b"/"))
    }
    if let Some(xdg) = absolute(env.xdg_state_home) {
        return Ok(PathBuf::from(xdg));
    }
    let home = absolute(env.home).ok_or(RuntimeError::HomeNotAbsolute)?;
    let mut path = OsString::from(home);
    // Textual, like Bash's `$HOME/.local/state`: a trailing slash on HOME
    // gives a double slash, which the filesystem treats as one.
    path.push("/.local/state");
    Ok(PathBuf::from(path))
}

/// `mkdir -p` under `umask 077`: create each missing directory down to
/// `path` with mode 0700, leaving existing ones (and the symlinks to
/// directories that `mkdir -p` passes through) untouched.
///
/// The mode is set explicitly on each directory this creates, since the
/// creation mode is filtered by a umask this process cannot safely change.
fn create_private_dirs(path: &Path) -> io::Result<()> {
    // `mkdir -p` fails on an existing non-directory rather than accepting it.
    if fs::metadata(path).is_ok_and(|m| !m.is_dir()) {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    let mut missing = Vec::new();
    let mut current = Some(path);
    while let Some(dir) = current.filter(|dir| fs::metadata(dir).is_err()) {
        missing.push(dir);
        current = dir.parent();
    }
    for dir in missing.into_iter().rev() {
        match DirBuilder::new().mode(PRIVATE_DIR_MODE).create(dir) {
            Ok(()) => fs::set_permissions(dir, Permissions::from_mode(PRIVATE_DIR_MODE))?,
            // A concurrent creator won; `mkdir -p` accepts its directory.
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
