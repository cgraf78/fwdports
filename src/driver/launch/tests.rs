//! Launch publication tests.

use super::*;
use crate::driver::tests::Bin;
use std::os::unix::fs::PermissionsExt;

fn launch() -> Launch {
    Launch {
        argv: vec!["-N".to_owned(), "-T".to_owned()],
        target: "shell.example.com".to_owned(),
    }
}

#[test]
fn publication_writes_target_then_argv() {
    let bin = Bin::new("launch-publish");
    let launch = launch();
    let (argv, target) = (bin.root.join("ssh-argv"), bin.root.join("ssh-target"));
    launch.publish(&argv, &target).unwrap();
    let mut want = launch.argv.join("\n");
    want.push('\n');
    assert_eq!(fs::read_to_string(&argv).unwrap(), want);
    assert_eq!(fs::read_to_string(&target).unwrap(), "shell.example.com\n");
    for path in [&argv, &target] {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn failed_target_publication_publishes_no_argv() {
    let bin = Bin::new("launch-target-fails");
    let launch = launch();
    let target = bin.root.join("ssh-target");
    fs::create_dir(&target).unwrap();
    let argv = bin.root.join("ssh-argv");
    assert!(launch.publish(&argv, &target).is_err());
    assert!(!argv.exists(), "the completion marker came first");
}

#[test]
fn failed_argv_publication_removes_the_target() {
    let bin = Bin::new("launch-publish-fail");
    let launch = launch();
    let argv = bin.root.join("ssh-argv");
    fs::create_dir(&argv).unwrap();
    let target = bin.root.join("ssh-target");
    assert!(launch.publish(&argv, &target).is_err());
    assert!(!target.exists(), "a partial launch was left");
}
