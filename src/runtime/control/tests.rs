use super::*;
use crate::digest;
use crate::runtime::test_fixture::{
    self, Fixture, chmod, initial_control, mode, nonce, running_control, temporaries,
};
use crate::trust::TrustError;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

fn control_path(generation: &Path) -> PathBuf {
    generation.join(CONTROL_FILE)
}

/// The record `write` produces for the initial control state.
fn initial_record(generation: &Path, digest: Sha256) -> String {
    format!(
        "version\t1\ngeneration\t{}\nmanifest-digest\t{}\nphase\tpreparing\ndesired\trunning\n\
         controller-pid\tnone\ncontroller-start\tnone\nprobe\tunknown\n",
        nonce(generation),
        digest.to_hex()
    )
}

/// Replace the control record with `text`, keeping it trusted.
fn plant(generation: &Path, text: impl AsRef<[u8]>) {
    test_fixture::plant(&control_path(generation), text);
}

fn read_error(fixture: &Fixture, generation: &Path, digest: Sha256, text: &str) -> RuntimeError {
    plant(generation, text);
    read(generation, digest, &fixture.ctx).unwrap_err()
}

// write

#[test]
fn write_publishes_the_exact_record() {
    let fixture = Fixture::new("control-write-bytes");
    let (generation, digest) = fixture.generation();
    assert_eq!(
        fs::read_to_string(control_path(&generation)).unwrap(),
        initial_record(&generation, digest)
    );
}

#[test]
fn written_record_is_a_private_regular_file() {
    let fixture = Fixture::new("control-write-mode");
    let (generation, _) = fixture.generation();
    let path = control_path(&generation);
    assert!(fs::symlink_metadata(&path).unwrap().is_file());
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn write_records_controller_and_probe() {
    let fixture = Fixture::new("control-write-running");
    let (generation, digest) = fixture.generation();
    write(&generation, digest, &running_control(), &fixture.ctx).unwrap();
    let expected = initial_record(&generation, digest)
        .replace("phase\tpreparing", "phase\trunning")
        .replace(
            "controller-pid\tnone",
            &format!("controller-pid\t{}", std::process::id()),
        )
        .replace("controller-start\tnone", "controller-start\tlinux:12345")
        .replace("probe\tunknown", "probe\tpassing");
    assert_eq!(
        fs::read_to_string(control_path(&generation)).unwrap(),
        expected
    );
}

#[test]
fn rewrite_replaces_the_inode_atomically() {
    let fixture = Fixture::new("control-write-inode");
    let (generation, digest) = fixture.generation();
    let before = FileIdentity::lstat(&control_path(&generation)).unwrap();
    write(&generation, digest, &running_control(), &fixture.ctx).unwrap();
    let after = FileIdentity::lstat(&control_path(&generation)).unwrap();
    assert!(!before.same_inode(&after));
}

#[test]
fn write_leaves_no_temporary_files() {
    let fixture = Fixture::new("control-write-no-temporaries");
    let (generation, _) = fixture.generation();
    assert!(temporaries(&generation, CONTROL_FILE).is_empty());
}

#[test]
fn wrong_manifest_digest_is_refused_and_keeps_the_record() {
    let fixture = Fixture::new("control-write-wrong-digest");
    let (generation, digest) = fixture.generation();
    let err = write(
        &generation,
        digest::sha256(b"other"),
        &running_control(),
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestChangedBeforeControl),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "generation manifest changed before control update"
    );
    assert_eq!(
        fs::read_to_string(control_path(&generation)).unwrap(),
        initial_record(&generation, digest)
    );
}

#[test]
fn manifest_changed_while_staging_is_refused() {
    let fixture = Fixture::new("control-write-race");
    let (generation, digest) = fixture.generation();
    let manifest = generation.join(MANIFEST_FILE);
    let err = write_with(
        &generation,
        digest,
        &running_control(),
        &fixture.ctx,
        || {
            let mut text = fs::read(&manifest).unwrap();
            text.extend_from_slice(b"set\tweb\thost\tchanged.example.com\n");
            fs::write(&manifest, text).unwrap();
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestChangedDuringControl),
        "{err:?}"
    );
    assert_eq!(
        fs::read_to_string(control_path(&generation)).unwrap(),
        initial_record(&generation, digest)
    );
    assert!(temporaries(&generation, CONTROL_FILE).is_empty());
}

#[test]
fn manifest_replaced_with_identical_bytes_while_staging_is_refused() {
    // Same digest, new inode: the identity comparison catches what the
    // digest cannot.
    let fixture = Fixture::new("control-write-replaced");
    let (generation, digest) = fixture.generation();
    let manifest = generation.join(MANIFEST_FILE);
    let err = write_with(
        &generation,
        digest,
        &running_control(),
        &fixture.ctx,
        || {
            let copy = generation.join("copy");
            fs::copy(&manifest, &copy).unwrap();
            chmod(&copy, 0o600);
            fs::rename(&copy, &manifest).unwrap();
        },
    )
    .unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestChangedDuringControl),
        "{err:?}"
    );
}

#[test]
fn symlink_at_the_control_path_is_an_unsafe_type() {
    let fixture = Fixture::new("control-write-symlink");
    let (generation, digest) = fixture.generation();
    let target = fixture.dir.join("target");
    fs::remove_file(control_path(&generation)).unwrap();
    symlink(&target, control_path(&generation)).unwrap();
    let err = write(&generation, digest, &running_control(), &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnsafeType), "{err:?}");
    assert!(!target.exists());
}

#[test]
fn directory_at_the_control_path_is_an_unsafe_type() {
    let fixture = Fixture::new("control-write-directory");
    let (generation, digest) = fixture.generation();
    fs::remove_file(control_path(&generation)).unwrap();
    fs::create_dir(control_path(&generation)).unwrap();
    let err = write(&generation, digest, &running_control(), &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnsafeType), "{err:?}");
}

#[test]
fn untrusted_existing_record_is_refused() {
    let fixture = Fixture::new("control-write-untrusted");
    let (generation, digest) = fixture.generation();
    chmod(&control_path(&generation), 0o620);
    let err = write(&generation, digest, &running_control(), &fixture.ctx).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Untrusted(TrustError::UntrustedNode(NodeRole::Control, ..))
        ),
        "{err:?}"
    );
}

fn start_identity_error(name: &str, start: &str) -> RuntimeError {
    let fixture = Fixture::new(name);
    let (generation, digest) = fixture.generation();
    let control = Control {
        controller_start: Some(start.to_owned()),
        ..running_control()
    };
    write(&generation, digest, &control, &fixture.ctx).unwrap_err()
}

#[test]
fn start_identity_with_a_tab_is_refused() {
    let err = start_identity_error("control-start-tab", "a\tb");
    assert!(matches!(err, RuntimeError::InvalidStartIdentity), "{err:?}");
}

#[test]
fn start_identity_with_a_newline_is_refused() {
    let err = start_identity_error("control-start-newline", "a\nb");
    assert!(matches!(err, RuntimeError::InvalidStartIdentity), "{err:?}");
}

#[test]
fn start_identity_with_a_carriage_return_is_refused() {
    let err = start_identity_error("control-start-cr", "a\r");
    assert!(matches!(err, RuntimeError::InvalidStartIdentity), "{err:?}");
}

#[test]
fn empty_start_identity_is_refused() {
    let err = start_identity_error("control-start-empty", "");
    assert!(matches!(err, RuntimeError::InvalidStartIdentity), "{err:?}");
}

#[test]
fn start_identity_with_spaces_is_kept() {
    // The BSD form is `ps -o lstart` text.
    let fixture = Fixture::new("control-start-spaces");
    let (generation, digest) = fixture.generation();
    let control = Control {
        controller_start: Some("bsd:Mon Dec  7 10:00:00 2026".to_owned()),
        ..running_control()
    };
    write(&generation, digest, &control, &fixture.ctx).unwrap();
    assert_eq!(read(&generation, digest, &fixture.ctx).unwrap(), control);
}

// read

#[test]
fn read_returns_the_initial_state() {
    let fixture = Fixture::new("control-read-initial");
    let (generation, digest) = fixture.generation();
    assert_eq!(
        read(&generation, digest, &fixture.ctx).unwrap(),
        initial_control()
    );
}

#[test]
fn read_returns_a_running_state() {
    let fixture = Fixture::new("control-read-running");
    let (generation, digest) = fixture.generation();
    write(&generation, digest, &running_control(), &fixture.ctx).unwrap();
    assert_eq!(
        read(&generation, digest, &fixture.ctx).unwrap(),
        running_control()
    );
}

fn round_trip(name: &str, control: Control) {
    let fixture = Fixture::new(name);
    let (generation, digest) = fixture.generation();
    write(&generation, digest, &control, &fixture.ctx).unwrap();
    assert_eq!(read(&generation, digest, &fixture.ctx).unwrap(), control);
}

#[test]
fn stopping_state_round_trips() {
    round_trip(
        "control-read-stopping",
        Control {
            phase: Phase::Stopping,
            desired: Desired::Stopped,
            probe: Probe::Failing,
            ..running_control()
        },
    );
}

#[test]
fn undeclared_probe_round_trips() {
    round_trip(
        "control-read-undeclared",
        Control {
            probe: Probe::Undeclared,
            ..running_control()
        },
    );
}

#[test]
fn largest_pid_round_trips() {
    round_trip(
        "control-read-max-pid",
        Control {
            controller_pid: Some(u32::MAX),
            ..running_control()
        },
    );
}

#[test]
fn record_replaced_during_a_read_is_read_again() {
    let fixture = Fixture::new("control-read-replaced");
    let (generation, digest) = fixture.generation();
    let mut replaced = false;
    let control = read_with(&generation, digest, &fixture.ctx, || {
        if !replaced {
            replaced = true;
            write(&generation, digest, &running_control(), &fixture.ctx).unwrap();
        }
    })
    .unwrap();
    assert_eq!(control, running_control(), "never the old preparing record");
}

#[test]
fn record_replaced_during_every_read_is_unstable() {
    let fixture = Fixture::new("control-read-unstable");
    let (generation, digest) = fixture.generation();
    let mut reads = 0;
    let err = read_with(&generation, digest, &fixture.ctx, || {
        reads += 1;
        write(&generation, digest, &running_control(), &fixture.ctx).unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnstable), "{err:?}");
    assert_eq!(reads, READ_ATTEMPTS);
}

#[test]
fn missing_record_is_unavailable() {
    let fixture = Fixture::new("control-read-missing");
    let (generation, digest) = fixture.generation();
    fs::remove_file(control_path(&generation)).unwrap();
    let err = read(&generation, digest, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnavailable), "{err:?}");
}

#[test]
fn symlinked_record_is_unavailable() {
    let fixture = Fixture::new("control-read-symlink");
    let (generation, digest) = fixture.generation();
    let real = fixture.dir.join("real");
    fs::rename(control_path(&generation), &real).unwrap();
    symlink(&real, control_path(&generation)).unwrap();
    let err = read(&generation, digest, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnavailable), "{err:?}");
}

#[test]
fn untrusted_record_is_refused_on_read() {
    let fixture = Fixture::new("control-read-untrusted");
    let (generation, digest) = fixture.generation();
    chmod(&control_path(&generation), 0o606);
    let err = read(&generation, digest, &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted control: {}", control_path(&generation).display())
    );
}

#[test]
fn line_without_a_value_is_an_invalid_record() {
    let fixture = Fixture::new("control-read-no-value");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace("probe\tunknown", "probe");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(matches!(err, RuntimeError::ControlInvalidRecord), "{err:?}");
}

#[test]
fn line_with_an_extra_field_is_an_invalid_record() {
    let fixture = Fixture::new("control-read-extra-field");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace("probe\tunknown", "probe\tunknown\tx");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(matches!(err, RuntimeError::ControlInvalidRecord), "{err:?}");
}

#[test]
fn keys_out_of_order_are_a_schema_error() {
    let fixture = Fixture::new("control-read-order");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace(
        "phase\tpreparing\ndesired\trunning",
        "desired\trunning\nphase\tpreparing",
    );
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(matches!(err, RuntimeError::ControlSchemaInvalid), "{err:?}");
}

#[test]
fn ninth_line_is_a_schema_error() {
    let fixture = Fixture::new("control-read-nine-lines");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest) + "failure-count\t0\n";
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(matches!(err, RuntimeError::ControlSchemaInvalid), "{err:?}");
}

#[test]
fn seven_lines_are_an_invalid_binding() {
    let fixture = Fixture::new("control-read-seven-lines");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace("probe\tunknown\n", "");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn empty_record_is_an_invalid_binding() {
    let fixture = Fixture::new("control-read-empty");
    let (generation, digest) = fixture.generation();
    let err = read_error(&fixture, &generation, digest, "");
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn other_version_is_an_invalid_binding() {
    let fixture = Fixture::new("control-read-version");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace("version\t1", "version\t2");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn other_generation_is_an_invalid_binding() {
    let fixture = Fixture::new("control-read-generation");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace(&nonce(&generation), "generation.other");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn other_digest_is_an_invalid_binding() {
    let fixture = Fixture::new("control-read-digest");
    let (generation, _) = fixture.generation();
    let err = read(&generation, digest::sha256(b"other"), &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

fn value_error(name: &str, from: &str, to: &str) -> RuntimeError {
    let fixture = Fixture::new(name);
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace(from, to);
    read_error(&fixture, &generation, digest, &text)
}

#[test]
fn unknown_phase_is_an_invalid_value() {
    let err = value_error("control-read-phase", "phase\tpreparing", "phase\tpaused");
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn unknown_desire_is_an_invalid_value() {
    let err = value_error("control-read-desired", "desired\trunning", "desired\tmaybe");
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn unknown_probe_is_an_invalid_value() {
    let err = value_error("control-read-probe", "probe\tunknown", "probe\tflaky");
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn non_numeric_pid_is_an_invalid_value() {
    let err = value_error(
        "control-read-pid-text",
        "controller-pid\tnone",
        "controller-pid\t12a",
    );
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn negative_pid_is_an_invalid_value() {
    let err = value_error(
        "control-read-pid-negative",
        "controller-pid\tnone",
        "controller-pid\t-1",
    );
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn pid_beyond_u32_is_an_invalid_value() {
    let err = value_error(
        "control-read-pid-overflow",
        "controller-pid\tnone",
        "controller-pid\t4294967296",
    );
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn pid_with_leading_zeros_is_decimal() {
    let fixture = Fixture::new("control-read-pid-zeros");
    let (generation, digest) = fixture.generation();
    plant(
        &generation,
        initial_record(&generation, digest).replace("controller-pid\tnone", "controller-pid\t0042"),
    );
    assert_eq!(
        read(&generation, digest, &fixture.ctx)
            .unwrap()
            .controller_pid,
        Some(42)
    );
}

#[test]
fn non_utf8_start_identity_is_an_invalid_value() {
    let fixture = Fixture::new("control-read-start-bytes");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest);
    let (head, tail) = text.split_once("controller-start\tnone").unwrap();
    plant(
        &generation,
        [
            head.as_bytes(),
            b"controller-start\t\xff\xfe",
            tail.as_bytes(),
        ]
        .concat(),
    );
    let err = read(&generation, digest, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn start_identity_with_a_nul_is_refused() {
    let err = start_identity_error("control-start-nul", "a\0b");
    assert!(matches!(err, RuntimeError::InvalidStartIdentity), "{err:?}");
}

#[test]
fn signed_pid_is_an_invalid_value() {
    let err = value_error(
        "control-read-pid-plus",
        "controller-pid\tnone",
        "controller-pid\t+5",
    );
    assert!(matches!(err, RuntimeError::ControlInvalidValue), "{err:?}");
}

#[test]
fn duplicate_key_is_a_schema_error() {
    let fixture = Fixture::new("control-read-duplicate");
    let (generation, digest) = fixture.generation();
    let text = initial_record(&generation, digest).replace("desired\trunning", "phase\trunning");
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(matches!(err, RuntimeError::ControlSchemaInvalid), "{err:?}");
}

#[test]
fn uppercase_digest_is_an_invalid_binding() {
    let fixture = Fixture::new("control-read-uppercase");
    let (generation, digest) = fixture.generation();
    let hex = digest.to_hex();
    let text = initial_record(&generation, digest).replace(&hex, &hex.to_uppercase());
    let err = read_error(&fixture, &generation, digest, &text);
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn write_without_a_manifest_is_refused() {
    let fixture = Fixture::new("control-write-no-manifest");
    let (generation, digest) = fixture.generation();
    fs::remove_file(generation.join(MANIFEST_FILE)).unwrap();
    let err = write(&generation, digest, &running_control(), &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ManifestUnavailable), "{err:?}");
}

#[test]
fn repeated_tabs_separate_like_bash_read() {
    let fixture = Fixture::new("control-read-tabs");
    let (generation, digest) = fixture.generation();
    plant(
        &generation,
        initial_record(&generation, digest).replace("phase\tpreparing", "phase\t\tpreparing"),
    );
    assert_eq!(
        read(&generation, digest, &fixture.ctx).unwrap(),
        initial_control()
    );
}

#[test]
fn unterminated_last_line_is_read() {
    let fixture = Fixture::new("control-read-unterminated");
    let (generation, digest) = fixture.generation();
    plant(
        &generation,
        initial_record(&generation, digest).trim_end_matches('\n'),
    );
    assert_eq!(
        read(&generation, digest, &fixture.ctx).unwrap(),
        initial_control()
    );
}
