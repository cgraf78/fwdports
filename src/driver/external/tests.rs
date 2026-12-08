use super::*;
use crate::digest;
use crate::runtime::{generation, root};
use crate::test_support::{test_dir, write_script};
use crate::tmux::PaneId;
use crate::trust::RecordViolation;
use std::fs::{self, DirBuilder};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt, symlink};
use std::process::{Command, ExitStatus};

/// The Bash fixtures protect each directory that participates in trust.
/// Request the same mode for every ancestor we create, even if the emulator
/// or the test caller allows group/other writes in its umask.
fn private_tree(path: &Path) {
    DirBuilder::new()
        .mode(PRIVATE_DIR_MODE)
        .recursive(true)
        .create(path)
        .unwrap();
}

struct Fixture {
    home: PathBuf,
    config: PathBuf,
    name: Identifier,
    ctx: TrustContext,
}

impl Fixture {
    /// A real, isolated configuration tree with the driver installed.
    fn new() -> Self {
        let home = test_dir("external").canonicalize().unwrap();
        // The shared scratch helper does not constrain the mode of HOME;
        // symlink tests use it as a real trust anchor, not merely a temp dir.
        fs::set_permissions(&home, fs::Permissions::from_mode(PRIVATE_DIR_MODE)).unwrap();
        let config = home.join(".config/fwdports");
        private_tree(&config.join("drivers.d"));
        let fixture = Self {
            home,
            config,
            name: Identifier::parse("example").unwrap(),
            ctx: TrustContext::current(),
        };
        write_script(&fixture.source(), "printf '1\\n'");
        fixture
    }

    fn source(&self) -> PathBuf {
        self.config.join("drivers.d/example")
    }

    fn discover(&self, allowed_root: Option<&Path>) -> Result<PathBuf, Error> {
        discover(&self.config, &self.name, allowed_root, &self.ctx)
    }

    /// Create a real private generation with an exact versioned manifest.
    fn generation(&self) -> PathBuf {
        let state = self.home.join("state with spaces");
        let root = root::init(root::StateEnv {
            home: Some(self.home.as_os_str()),
            xdg_state_home: Some(state.as_os_str()),
        })
        .unwrap();
        generation::create(
            &root,
            "version\t1\nprofile\tcontract\nleg\tfixture\texample\n",
            None,
            &self.ctx,
        )
        .unwrap()
    }

    fn snapshot(&self, generation: &Path, allowed_root: Option<&Path>) -> Result<PathBuf, Error> {
        snapshot(
            &self.config,
            &self.name,
            generation,
            allowed_root,
            &self.ctx,
        )
    }

    fn matches(&self, generation: &Path, allowed_root: Option<&Path>) -> Result<bool, Error> {
        matches_source(
            generation,
            &self.config,
            &self.name,
            allowed_root,
            &self.ctx,
        )
    }
}

#[test]
fn discovers_the_configured_executable() {
    let fixture = Fixture::new();
    assert_eq!(fixture.discover(None).unwrap(), fixture.source());
}

#[test]
fn rejects_a_writable_executable() {
    let fixture = Fixture::new();
    fs::set_permissions(fixture.source(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(matches!(
        fixture.discover(None),
        Err(Error::Trust(TrustError::UntrustedNode(
            NodeRole::Path,
            path,
            RecordViolation::UntrustedWrite,
        ))) if path == fixture.source()
    ));
}

#[test]
fn built_ins_cannot_be_shadowed() {
    let fixture = Fixture::new();
    for reserved in ["ssh", "autossh", "et", "ettun"] {
        write_script(&fixture.config.join("drivers.d").join(reserved), "exit 0");
        let name = Identifier::parse(reserved).unwrap();
        let err = discover(&fixture.config, &name, None, &fixture.ctx).unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("built-in driver name is reserved: {reserved}")
        );
    }
}

#[test]
fn keeps_the_visible_link_for_a_trusted_managed_executable() {
    let fixture = Fixture::new();
    let target = fixture
        .home
        .join(".dotfiles-overlay/home/.config/fwdports/drivers.d/example");
    private_tree(target.parent().unwrap());
    fs::rename(fixture.source(), &target).unwrap();
    symlink(
        "../../../.dotfiles-overlay/home/.config/fwdports/drivers.d/example",
        fixture.source(),
    )
    .unwrap();
    assert_eq!(
        fixture.discover(Some(&fixture.home)).unwrap(),
        fixture.source()
    );
    assert!(fixture.discover(None).is_err());
}

#[test]
fn rejects_a_symlinked_config_root() {
    let fixture = Fixture::new();
    let target = fixture.home.join("real-config");
    fs::rename(&fixture.config, &target).unwrap();
    symlink(&target, &fixture.config).unwrap();
    assert_eq!(
        fixture.discover(None).unwrap_err().to_string(),
        "driver configuration root is unavailable"
    );
}

#[test]
fn rejects_a_symlinked_driver_directory() {
    let fixture = Fixture::new();
    let drivers = fixture.config.join("drivers.d");
    let target = fixture.config.join("real-drivers");
    fs::rename(&drivers, &target).unwrap();
    symlink(&target, &drivers).unwrap();
    assert_eq!(
        fixture.discover(None).unwrap_err().to_string(),
        format!("driver directory is unavailable: {}", drivers.display())
    );
}

#[test]
fn snapshots_a_managed_symlink_and_compares_the_target_bytes() {
    let fixture = Fixture::new();
    let target = fixture.home.join("overlay/example");
    private_tree(target.parent().unwrap());
    fs::rename(fixture.source(), &target).unwrap();
    symlink(&target, fixture.source()).unwrap();
    let generation = fixture.generation();

    let copied = fixture.snapshot(&generation, Some(&fixture.home)).unwrap();
    assert_eq!(copied, generation.join("drivers/example"));
    assert!(fs::symlink_metadata(&copied).unwrap().is_file());
    assert_eq!(fs::read(&copied).unwrap(), fs::read(&target).unwrap());
    assert!(fixture.matches(&generation, Some(&fixture.home)).unwrap());
    fs::remove_file(&target).unwrap();
    assert!(fixture.matches(&generation, Some(&fixture.home)).is_err());
    assert!(copied.is_file());
}

#[test]
fn a_link_escaping_the_allowed_root_publishes_nothing() {
    let fixture = Fixture::new();
    let target = test_dir("external-escape").join("example");
    fs::rename(fixture.source(), &target).unwrap();
    symlink(&target, fixture.source()).unwrap();
    let generation = fixture.generation();

    assert!(fixture.snapshot(&generation, Some(&fixture.home)).is_err());
    assert!(!generation.join("drivers").exists());
}

#[test]
fn snapshot_and_digest_are_private_and_immutable_after_source_edits() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let source = fs::read(fixture.source()).unwrap();
    let copied = fixture.snapshot(&generation, None).unwrap();
    let digest = copied.with_extension("digest");
    assert_eq!(
        fs::metadata(copied.parent().unwrap()).unwrap().mode() & 0o777,
        0o700
    );
    assert_eq!(fs::metadata(&copied).unwrap().mode() & 0o777, 0o700);
    assert_eq!(fs::metadata(&digest).unwrap().mode() & 0o777, 0o600);
    assert_eq!(
        fs::read_to_string(&digest).unwrap(),
        format!("{}\n", digest::sha256(&source).to_hex())
    );
    assert!(fixture.matches(&generation, None).unwrap());

    write_script(&fixture.source(), "printf '1\\n'; # change source bytes");
    assert!(!fixture.matches(&generation, None).unwrap());
    assert_eq!(fs::read(copied).unwrap(), source);
}

#[test]
fn api_probe_requires_version_one_but_ignores_trailing_newlines() {
    let fixture = Fixture::new();
    write_script(
        &fixture.source(),
        "[ \"$#:$1\" = 1:api-version ] || exit 64\nprintf '1\\n\\n'",
    );
    let generation = fixture.generation();
    assert!(fixture.snapshot(&generation, None).unwrap().is_file());
}

#[test]
fn an_unsupported_version_discards_the_snapshot() {
    let fixture = Fixture::new();
    write_script(&fixture.source(), "printf '2\\n'");
    let generation = fixture.generation();
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert_eq!(err.to_string(), "driver example requires unsupported API 2");
    assert_eq!(fs::read_dir(generation.join("drivers")).unwrap().count(), 0);
}

#[test]
fn a_failed_probe_discards_the_snapshot_even_when_it_printed_one() {
    let fixture = Fixture::new();
    write_script(&fixture.source(), "printf '1\\n'; exit 12");
    let generation = fixture.generation();
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert_eq!(err.to_string(), "driver API query failed: example");
    assert_eq!(fs::read_dir(generation.join("drivers")).unwrap().count(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn api_spawn_recovers_when_an_inherited_write_descriptor_closes() {
    let fixture = Fixture::new();
    let source = fixture.source();
    let mut writer = Some(fs::OpenOptions::new().write(true).open(&source).unwrap());
    let mut calls = 0;
    let output = spawn_query(|| {
        calls += 1;
        let result = Command::new(&source).output();
        if calls == 1 {
            assert_eq!(
                result.as_ref().unwrap_err().raw_os_error(),
                Some(libc::ETXTBSY)
            );
            drop(writer.take());
        }
        result
    })
    .unwrap();
    assert!(calls >= 2);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"1\n");
}

#[test]
fn api_spawn_does_not_retry_an_unrelated_error() {
    let mut calls = 0;
    let err = spawn_query(|| {
        calls += 1;
        Err::<(), _>(io::Error::from_raw_os_error(libc::ENOEXEC))
    })
    .unwrap_err();
    assert_eq!(err.raw_os_error(), Some(libc::ENOEXEC));
    assert_eq!(calls, 1);
}

#[test]
fn an_api_probe_cannot_change_the_bytes_the_generation_pins() {
    let fixture = Fixture::new();
    write_script(
        &fixture.source(),
        "[ \"$1\" = api-version ] || exit 64\nprintf '# rewritten\\n' >>\"$0\" || exit 70\nprintf '1\\n'\n",
    );
    let generation = fixture.generation();
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert!(matches!(err, Error::SnapshotChanged(_)), "{err}");
    assert_eq!(fs::read_dir(generation.join("drivers")).unwrap().count(), 0);
}

#[test]
fn a_nul_byte_does_not_make_an_unsupported_api_look_supported() {
    let fixture = Fixture::new();
    write_script(&fixture.source(), "printf '1\\000\\n'");
    let generation = fixture.generation();
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert!(matches!(err, Error::UnsupportedApi(_, version) if version == b"1\0"));
    assert_eq!(fs::read_dir(generation.join("drivers")).unwrap().count(), 0);
}

#[test]
fn source_comparison_does_not_follow_a_symlinked_digest() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let copied = fixture.snapshot(&generation, None).unwrap();
    let digest = copied.with_extension("digest");
    let target = fixture.home.join("outside-digest");
    fs::rename(&digest, &target).unwrap();
    symlink(&target, &digest).unwrap();
    assert!(matches!(
        fixture.matches(&generation, None),
        Err(Error::ReadDigest(_, _))
    ));
}

#[test]
fn source_comparison_accepts_the_same_digest_with_extra_trailing_newlines() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let copied = fixture.snapshot(&generation, None).unwrap();
    let sidecar = copied.with_extension("digest");
    let mut digest = fs::read(&sidecar).unwrap();
    digest.extend(b"\n\n");
    fs::write(&sidecar, digest).unwrap();
    assert!(fixture.matches(&generation, None).unwrap());
}

#[test]
fn refuses_to_replace_an_existing_snapshot() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let copied = fixture.snapshot(&generation, None).unwrap();
    let original = fs::read(&copied).unwrap();
    write_script(&fixture.source(), "printf '1\\n'; # change source bytes");
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert_eq!(err.to_string(), "generation driver already exists: example");
    assert_eq!(fs::read(&copied).unwrap(), original);
}

#[test]
fn a_symlinked_snapshot_directory_is_not_used_or_chmoded() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let unrelated = fixture.home.join("unrelated");
    fs::create_dir(&unrelated).unwrap();
    fs::set_permissions(&unrelated, fs::Permissions::from_mode(0o755)).unwrap();
    symlink(&unrelated, generation.join("drivers")).unwrap();
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert!(err.to_string().contains("generation driver directory"));
    assert_eq!(fs::metadata(&unrelated).unwrap().mode() & 0o777, 0o755);
    assert_eq!(fs::read_dir(unrelated).unwrap().count(), 0);
}

#[test]
fn failed_digest_publication_discards_only_the_new_executable() {
    let fixture = Fixture::new();
    let generation = fixture.generation();
    let drivers = generation.join("drivers");
    let digest = drivers.join("example.digest");
    private_tree(&digest);
    let err = fixture.snapshot(&generation, None).unwrap_err();
    assert!(
        err.to_string()
            .contains("cannot publish generation driver digest")
    );
    assert!(digest.is_dir());
    assert_eq!(fs::read_dir(drivers).unwrap().count(), 1);
}

/// Produce a leg with a real manifest and a shell fixture that reports the
/// exact argv shape it saw, without relying on the current working directory.
fn fixture_invocation() -> (PathBuf, PathBuf, Identifier, PathBuf) {
    let fixture = Fixture::new();
    write_script(
        &fixture.source(),
        r#"
case "$1" in
  api-version) printf '1\n'; exit 0 ;;
  validate|prepare|is-live|cleanup|run) ;;
  *) exit 64 ;;
esac
[ "$2" = "${4%/*/*}/manifest" ] || exit 65
[ "$3" = fixture ] || exit 66
[ -d "$4" ] || exit 67
if [ "$1" = run ]; then
  [ "$#" -eq 4 ] || exit 64
  IFS= read -r expected <"$4/expected-pid" || exit 68
  [ "$$" = "$expected" ] || exit 69
  printf 'replaced pane\n'
  exit 0
fi
printf '%s:%s:%s\n' "$1" "$#" "${5-unset}" >>"$4/events"
[ "$1" != is-live ] || exit 2
"#,
    );
    let generation = fixture.generation();
    let driver = fixture.snapshot(&generation, None).unwrap();
    let manifest = generation.join("manifest");
    let leg = Identifier::parse("fixture").unwrap();
    let runtime = generation.join("legs/fixture");
    private_tree(&runtime);
    (driver, manifest, leg, runtime)
}

#[test]
fn operations_keep_paths_separate_and_preserve_the_driver_exit_status() {
    let (driver, manifest, leg, runtime) = fixture_invocation();
    let call = Invocation {
        driver: &driver,
        manifest: &manifest,
        leg: &leg,
        runtime: &runtime,
    };
    let pane = PaneId::parse("%14").unwrap();
    for (operation, expected_status) in [
        (Operation::Validate, 0),
        (Operation::Prepare, 0),
        (Operation::IsLive(pane), 2),
        (Operation::Cleanup(None), 0),
        (Operation::Cleanup(Some(pane)), 0),
    ] {
        assert_eq!(
            call.command(operation).unwrap().status().unwrap().code(),
            Some(expected_status)
        );
    }
    assert_eq!(
        fs::read_to_string(runtime.join("events")).unwrap(),
        "validate:4:unset\nprepare:4:unset\nis-live:5:%14\ncleanup:5:\ncleanup:5:%14\n"
    );
}

#[test]
fn only_documented_exit_codes_are_liveness_results() {
    use std::os::unix::process::ExitStatusExt;

    assert_eq!(
        Liveness::from_status(ExitStatus::from_raw(0)),
        Some(Liveness::Live)
    );
    assert_eq!(
        Liveness::from_status(ExitStatus::from_raw(1 << 8)),
        Some(Liveness::Down)
    );
    assert_eq!(
        Liveness::from_status(ExitStatus::from_raw(2 << 8)),
        Some(Liveness::PaneOnly)
    );
    assert_eq!(Liveness::from_status(ExitStatus::from_raw(3 << 8)), None);
    assert_eq!(
        Liveness::from_status(ExitStatus::from_raw(libc::SIGTERM)),
        None
    );
}

#[test]
fn a_symlinked_snapshot_is_not_invoked() {
    let (driver, manifest, leg, runtime) = fixture_invocation();
    let destination = driver.with_extension("linked");
    symlink(&driver, &destination).unwrap();
    let call = Invocation {
        driver: &destination,
        manifest: &manifest,
        leg: &leg,
        runtime: &runtime,
    };
    assert!(matches!(
        call.command(Operation::Validate),
        Err(Error::DriverUnavailable)
    ));
    assert!(!runtime.join("events").exists());
}

#[test]
fn a_symlinked_manifest_is_not_passed_to_the_driver() {
    let (driver, manifest, leg, runtime) = fixture_invocation();
    let destination = manifest.with_extension("linked");
    symlink(&manifest, &destination).unwrap();
    let call = Invocation {
        driver: &driver,
        manifest: &destination,
        leg: &leg,
        runtime: &runtime,
    };
    assert!(matches!(
        call.command(Operation::Prepare),
        Err(Error::OperationPathsUnavailable)
    ));
    assert!(!runtime.join("events").exists());
}

#[test]
fn a_symlinked_runtime_is_not_passed_to_the_driver() {
    let (driver, manifest, leg, runtime) = fixture_invocation();
    let destination = runtime.with_extension("linked");
    symlink(&runtime, &destination).unwrap();
    let call = Invocation {
        driver: &driver,
        manifest: &manifest,
        leg: &leg,
        runtime: &destination,
    };
    assert!(matches!(
        call.command(Operation::Cleanup(None)),
        Err(Error::OperationPathsUnavailable)
    ));
    assert!(!runtime.join("events").exists());
}

#[test]
fn a_relative_driver_path_is_never_a_command_program() {
    let (driver, manifest, leg, runtime) = fixture_invocation();
    // A relative spelling of the fixture must still identify a real file to
    // expose a missing absolute-path check, even with a custom test TMPDIR.
    let cwd = std::env::current_dir().unwrap();
    let from_root: PathBuf = cwd.components().skip(1).map(|_| "..").collect();
    let relative = from_root.join(driver.strip_prefix("/").unwrap());
    assert!(relative.is_file());
    let call = Invocation {
        driver: &relative,
        manifest: &manifest,
        leg: &leg,
        runtime: &runtime,
    };
    assert!(matches!(
        call.command(Operation::Validate),
        Err(Error::DriverUnavailable)
    ));
}

#[test]
fn run_replaces_the_pane_process() {
    // Success ends this child via exec, so run only this test under that
    // marker. The driver's own PID must be the PID just before exec.
    const CHILD: &str = "FWDPORTS_EXTERNAL_EXEC_TEST";
    if std::env::var_os(CHILD).is_some() {
        let (driver, manifest, leg, runtime) = fixture_invocation();
        fs::write(
            runtime.join("expected-pid"),
            format!("{}\n", std::process::id()),
        )
        .unwrap();
        let call = Invocation {
            driver: &driver,
            manifest: &manifest,
            leg: &leg,
            runtime: &runtime,
        };
        panic!("exec returned: {}", call.exec().unwrap_err());
    }
    let result = Command::new(crate::test_support::test_exe())
        .args([
            "--exact",
            "driver::external::tests::run_replaces_the_pane_process",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .unwrap();
    assert!(result.status.success(), "{:?}", result);
    assert!(String::from_utf8_lossy(&result.stdout).contains("replaced pane\n"));
}
