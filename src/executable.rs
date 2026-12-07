//! Executable resolution.
//!
//! Every external command fwdports launches (transports, adapters, drivers,
//! `tmux`) is resolved to a canonical, non-symlink path whose every ancestor
//! is trusted, so the path that is digested and recorded is the one that
//! runs. This ports Bash's `type -P` lookup and the link walk in
//! `_fwdports_canonical_executable` (`lib/fwdports/drivers.sh`).

use crate::pathtext;
use crate::trust::{self, TrustContext, TrustError};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};

/// Bound on symlink hops, matching Bash. It also rejects link cycles.
const MAX_LINK_DEPTH: usize = 40;

/// Why an executable could not be resolved. Bash reported every case but
/// [`Untrusted`](Self::Untrusted) by exit status alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecutableError {
    /// No PATH entry or explicit path names an executable.
    NotFound,
    /// A PATH entry starts with `~` in a form that is not expanded (`~user`,
    /// or `~` without `HOME`); Bash would have searched a directory this
    /// lookup cannot determine, so it refuses instead of guessing.
    UnexpandedPathEntry(OsString),
    /// The working directory, needed to resolve a relative result, is gone.
    NoWorkingDirectory,
    /// A symlink in the chain is unreadable, or the chain exceeds the hop
    /// limit (which also catches cycles).
    LinkChain(PathBuf),
    /// The chain ends somewhere that is not a regular executable file in a
    /// resolvable directory.
    NotRegularExecutable(PathBuf),
    /// The executable's ancestors are not trusted.
    Untrusted(TrustError),
}

impl fmt::Display for ExecutableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("executable not found"),
            Self::UnexpandedPathEntry(entry) => {
                write!(f, "cannot expand PATH entry: {}", entry.to_string_lossy())
            }
            Self::NoWorkingDirectory => f.write_str("cannot determine the working directory"),
            Self::LinkChain(path) => {
                write!(f, "cannot follow symbolic links: {}", path.display())
            }
            Self::NotRegularExecutable(path) => {
                write!(f, "not a regular executable file: {}", path.display())
            }
            Self::Untrusted(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for ExecutableError {}

/// The process state a lookup depends on, passed explicitly so callers and
/// tests control it.
#[derive(Clone, Copy, Debug)]
pub struct SearchEnv<'a> {
    /// `PATH`, if set.
    pub path: Option<&'a OsStr>,
    /// `HOME`, if set, for `~` in PATH entries.
    pub home: Option<&'a OsStr>,
    /// The working directory relative results are resolved against.
    pub cwd: &'a Path,
}

/// What `type -P` accepts as a match: something that exists, is not a
/// directory, and passes the execute check. A FIFO or device with execute
/// bits matches too, and then stops the search, as in Bash; [`canonical`]
/// rejects it afterwards instead of resolving a later PATH entry.
fn is_command_match(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| !m.is_dir()) && trust::is_executable(path)
}

/// One PATH entry as Bash searched it: a leading `~` or `~/` is replaced
/// by `HOME`, and an entry that is (or expands to) the empty string means
/// `.` (`HOME=` with a bare `~` entry searched the working directory).
fn expand_entry(entry: &[u8], home: Option<&OsStr>) -> Result<Vec<u8>, ExecutableError> {
    let expanded = match entry.strip_prefix(b"~") {
        None => entry.to_vec(),
        Some(rest) => match home {
            Some(home) if rest.is_empty() || rest.starts_with(b"/") => {
                let mut expanded = home.as_bytes().to_vec();
                expanded.extend_from_slice(rest);
                expanded
            }
            // `~user`, `~+`, `~-`, or `~` without HOME.
            _ => {
                return Err(ExecutableError::UnexpandedPathEntry(
                    OsStr::from_bytes(entry).to_owned(),
                ));
            }
        },
    };
    Ok(if expanded.is_empty() {
        b".".to_vec()
    } else {
        expanded
    })
}

/// Bash's `type -P NAME` in `env`.
///
/// A name containing a slash is returned as given when it matches.
/// Otherwise each PATH entry is tried in order, and `ENTRY/NAME` is
/// returned for the first match (no slash is doubled when the entry ends in
/// one; `./NAME` for an empty entry). Relative results stay relative, as
/// Bash printed them; they are tested against `env.cwd`, the same directory
/// [`canonical`] later joins them to.
///
/// Two deliberate differences, both fail closed: when only a non-executable
/// file matches Bash returned it, which `canonical` then rejected, and this
/// finds nothing; and an unset `PATH` finds nothing, where Bash fell back to
/// a compiled-in default that includes the current directory.
pub fn find_in_path(name: &OsStr, env: &SearchEnv<'_>) -> Result<PathBuf, ExecutableError> {
    // `Path::join` keeps an absolute candidate as is.
    let matches = |candidate: &Path| is_command_match(&env.cwd.join(candidate));
    let name = name.as_bytes();
    if name.is_empty() {
        return Err(ExecutableError::NotFound);
    }
    if name.contains(&b'/') {
        let path = pathtext::path(name);
        return if matches(&path) {
            Ok(path)
        } else {
            Err(ExecutableError::NotFound)
        };
    }
    let path_var = env.path.ok_or(ExecutableError::NotFound)?;
    for entry in path_var.as_bytes().split(|b| *b == b':') {
        let mut candidate = expand_entry(entry, env.home)?;
        if candidate.last() != Some(&b'/') {
            candidate.push(b'/');
        }
        candidate.extend_from_slice(name);
        let candidate = pathtext::path(&candidate);
        if matches(&candidate) {
            return Ok(candidate);
        }
    }
    Err(ExecutableError::NotFound)
}

/// Follow the symlink chain starting at the absolute path `candidate` one
/// hop at a time, textually, as Bash's walk did without GNU `readlink -f`.
fn follow_links(mut candidate: Vec<u8>) -> Result<Vec<u8>, ExecutableError> {
    let mut depth = 0;
    while fs::symlink_metadata(pathtext::path(&candidate)).is_ok_and(|m| m.is_symlink()) {
        depth += 1;
        let link_error = || ExecutableError::LinkChain(pathtext::path(&candidate));
        if depth > MAX_LINK_DEPTH {
            return Err(link_error());
        }
        let target = fs::read_link(pathtext::path(&candidate)).map_err(|_| link_error())?;
        candidate = pathtext::resolve_link_target(&candidate, pathtext::bytes(&target));
    }
    Ok(candidate)
}

/// The canonical path of the executable `requested` names in `env`, after
/// checking its ancestor chain.
///
/// Only the final directory is canonicalized, so the result is the real
/// file a link chain ends at, and it must be a regular executable that is
/// not itself a link.
pub fn canonical(
    requested: &OsStr,
    env: &SearchEnv<'_>,
    ctx: &TrustContext,
) -> Result<PathBuf, ExecutableError> {
    let found = find_in_path(requested, env)?;
    let candidate = if found.is_absolute() {
        found.into_os_string().into_vec()
    } else {
        pathtext::join(pathtext::bytes(env.cwd), pathtext::bytes(&found))
    };
    let candidate = follow_links(candidate)?;

    // An executable directly under `/` has an empty textual parent; Bash's
    // `cd -P -- ''` fails, and so does canonicalizing the empty path, so
    // both reject it.
    let not_regular = || ExecutableError::NotRegularExecutable(pathtext::path(&candidate));
    let directory = fs::canonicalize(pathtext::path(pathtext::dirname(&candidate)))
        .map_err(|_| not_regular())?;
    // Joined textually as Bash's `$directory/${candidate##*/}` was: for a
    // canonical directory of `/` the result is `//NAME`, which `Path::join`
    // would have normalized away.
    let resolved = pathtext::path(&pathtext::join(
        pathtext::bytes(&directory),
        pathtext::basename(&candidate),
    ));

    let regular = fs::symlink_metadata(&resolved).is_ok_and(|m| m.is_file());
    if !regular || !trust::is_executable(&resolved) {
        return Err(not_regular());
    }
    trust::validate_executable_parents(&resolved, ctx).map_err(ExecutableError::Untrusted)?;
    Ok(resolved)
}

/// [`canonical`] against this process's `PATH`, `HOME`, and working
/// directory.
pub fn resolve(requested: &OsStr, ctx: &TrustContext) -> Result<PathBuf, ExecutableError> {
    let cwd = std::env::current_dir().map_err(|_| ExecutableError::NoWorkingDirectory)?;
    let path = std::env::var_os("PATH");
    let home = std::env::var_os("HOME");
    let env = SearchEnv {
        path: path.as_deref(),
        home: home.as_deref(),
        cwd: &cwd,
    };
    canonical(requested, &env, ctx)
}

#[cfg(test)]
mod tests;
