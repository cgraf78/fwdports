//! autossh resolution tests, including `test/autossh-driver-test`
//! `explicit_only_case`. Its launch-environment and reaping cases belong
//! to the built-in runner and move with it.

use super::*;
use crate::driver::tests::{Bin, chmod};
use std::os::unix::fs::PermissionsExt;

#[test]
fn resolution_records_path_and_version() {
    let bin = Bin::new("autossh-resolve");
    let tool = bin.script("autossh", "echo 'autossh 1.4g'\n");
    let resolved = resolve(tool.as_os_str(), &bin.ctx).unwrap();
    assert_eq!(resolved.path, tool);
    assert_eq!(resolved.version, "autossh 1.4g");
    let want = format!("path\t{}\nversion\tautossh 1.4g\n", tool.display());
    assert_eq!(resolved.record(), want.into_bytes());
}

#[test]
fn version_on_stderr_is_read() {
    let bin = Bin::new("autossh-resolve-stderr");
    let tool = bin.script("autossh", "echo 'autossh 1.4e' >&2\n");
    assert_eq!(
        resolve(tool.as_os_str(), &bin.ctx).unwrap().version,
        "autossh 1.4e"
    );
}

#[test]
fn multi_line_version_keeps_the_autossh_line() {
    let bin = Bin::new("autossh-resolve-lines");
    let tool = bin.script("autossh", "echo 'usage notes'; echo 'autossh 1.4g  '\n");
    assert_eq!(
        resolve(tool.as_os_str(), &bin.ctx).unwrap().version,
        "autossh 1.4g"
    );
}

#[test]
fn missing_autossh_is_unavailable() {
    let bin = Bin::new("autossh-resolve-missing");
    let err = resolve(bin.root.join("autossh").as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::Unavailable(_)), "{err:?}");
    assert!(err.to_string().starts_with("autossh is not available"));
}

#[test]
fn failed_resolution_publishes_nothing() {
    let bin = Bin::new("autossh-resolve-nothing");
    let output = bin.root.join("autossh-source");
    let result = resolve(bin.root.join("autossh").as_os_str(), &bin.ctx);
    assert!(result.is_err());
    assert!(!output.exists());
}

#[test]
fn shared_writable_autossh_is_refused() {
    let bin = Bin::new("autossh-resolve-writable");
    let tool = bin.script("autossh", "echo autossh\n");
    chmod(&tool, 0o772);
    let err = resolve(tool.as_os_str(), &bin.ctx).unwrap_err();
    assert_eq!(err.to_string(), "autossh executable has untrusted metadata");
}

#[test]
fn failing_version_query_is_refused() {
    let bin = Bin::new("autossh-resolve-fails");
    let tool = bin.script("autossh", "echo autossh; exit 1\n");
    let err = resolve(tool.as_os_str(), &bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::VersionQuery), "{err:?}");
}

#[test]
fn foreign_tool_is_refused() {
    let bin = Bin::new("autossh-resolve-foreign");
    let tool = bin.script("autossh", "echo 'ssh wrapper 2.0'\n");
    let err = resolve(tool.as_os_str(), &bin.ctx).unwrap_err();
    assert_eq!(err.to_string(), "unrecognized autossh version output");
}

#[test]
fn publication_is_private() {
    let bin = Bin::new("autossh-publish");
    let tool = bin.script("autossh", "echo 'autossh 1.4g'\n");
    let resolved = resolve(tool.as_os_str(), &bin.ctx).unwrap();
    let out = bin.root.join("autossh-source");
    resolved.publish(&out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), resolved.record());
    assert_eq!(
        fs::metadata(&out).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn default_command_is_autossh() {
    assert_eq!(DEFAULT_COMMAND, "autossh");
    assert_eq!(COMMAND_ENV, "FWDPORTS_AUTOSSH_COMMAND");
}
