use super::*;
use crate::digest;
use crate::runtime::control::CONTROL_FILE;
use crate::runtime::test_fixture::{self, Fixture, OTHER_PROFILE, chmod, mode, nonce};
use crate::trust::{NodeRole, TrustError};
use std::os::unix::fs::symlink;

fn pointer_path(fixture: &Fixture, kind: PointerKind) -> PathBuf {
    fixture.root.join(kind.as_str())
}

fn record(generation: &Path, digest: Sha256) -> String {
    format!(
        "version\t1\ngeneration\t{}\nmanifest-digest\t{}\n",
        nonce(generation),
        digest.to_hex()
    )
}

/// A fixture with a generation published as pending.
fn published(name: &str) -> (Fixture, PathBuf, Sha256) {
    let fixture = Fixture::new(name);
    let (generation, digest) = fixture.generation();
    publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    (fixture, generation, digest)
}

/// Replace the pending pointer with `text`, keeping it trusted.
fn plant(fixture: &Fixture, text: &str) {
    test_fixture::plant(&pointer_path(fixture, PointerKind::Pending), text);
}

fn read_pending(fixture: &Fixture) -> Result<Published, RuntimeError> {
    read(&fixture.root, PointerKind::Pending, &fixture.ctx)
}

fn temporaries(fixture: &Fixture) -> Vec<PathBuf> {
    let mut found = test_fixture::temporaries(&fixture.root, PointerKind::Pending.as_str());
    found.extend(test_fixture::temporaries(
        &fixture.root,
        PointerKind::Active.as_str(),
    ));
    found
}

// publish

#[test]
fn pending_pointer_publishes_the_exact_record() {
    let (fixture, generation, digest) = published("pointer-pending-bytes");
    let text = fs::read_to_string(pointer_path(&fixture, PointerKind::Pending)).unwrap();
    assert_eq!(text, record(&generation, digest));
}

#[test]
fn pointer_is_a_private_regular_file() {
    let (fixture, _, _) = published("pointer-pending-mode");
    let path = pointer_path(&fixture, PointerKind::Pending);
    assert!(fs::symlink_metadata(&path).unwrap().is_file());
    assert_eq!(mode(&path), 0o600);
}

#[test]
fn publish_leaves_no_temporary_files() {
    let (fixture, _, _) = published("pointer-no-temporaries");
    assert!(temporaries(&fixture).is_empty());
}

#[test]
fn active_pointer_does_not_create_pending() {
    let fixture = Fixture::new("pointer-active-only");
    let (generation, digest) = fixture.generation();
    publish(
        &fixture.root,
        PointerKind::Active,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    let published = read(&fixture.root, PointerKind::Active, &fixture.ctx).unwrap();
    assert_eq!(published, Published { generation, digest });
    assert!(!crate::runtime::exists(&pointer_path(
        &fixture,
        PointerKind::Pending
    )));
}

#[test]
fn valid_pointer_is_replaced() {
    let (fixture, _, _) = published("pointer-replace");
    let (second, second_digest) = fixture.generation_of(OTHER_PROFILE);
    publish(
        &fixture.root,
        PointerKind::Pending,
        &second,
        second_digest,
        &fixture.ctx,
    )
    .unwrap();
    assert_eq!(
        read_pending(&fixture).unwrap(),
        Published {
            generation: second,
            digest: second_digest
        }
    );
}

#[test]
fn failed_rename_keeps_the_old_pointer_and_no_temporary() {
    let (fixture, generation, digest) = published("pointer-rename-failure");
    let old = fs::read(pointer_path(&fixture, PointerKind::Pending)).unwrap();
    let (second, second_digest) = fixture.generation_of(OTHER_PROFILE);
    // Removing the staged file makes the rename fail with ENOENT.
    let err = publish_with(
        &fixture.root,
        PointerKind::Pending,
        &second,
        second_digest,
        &fixture.ctx,
        || {
            for name in temporaries(&fixture) {
                fs::remove_file(fixture.root.join(name)).unwrap();
            }
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::CannotPublishPointer(PointerKind::Pending, _)
        ),
        "{err:?}"
    );
    assert!(
        err.to_string()
            .starts_with("cannot publish pending pointer: "),
        "{err}"
    );
    assert_eq!(
        fs::read(pointer_path(&fixture, PointerKind::Pending)).unwrap(),
        old
    );
    assert!(temporaries(&fixture).is_empty());
    assert_eq!(
        read_pending(&fixture).unwrap(),
        Published { generation, digest }
    );
}

#[test]
fn invalid_existing_pointer_is_not_overwritten() {
    let fixture = Fixture::new("pointer-invalid-existing");
    let (generation, digest) = fixture.generation();
    plant(&fixture, "garbage\n");
    let err = publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerInvalidRecord(PointerKind::Pending)
        ),
        "{err:?}"
    );
    assert_eq!(
        fs::read(pointer_path(&fixture, PointerKind::Pending)).unwrap(),
        b"garbage\n"
    );
}

#[test]
fn publish_refuses_a_changed_manifest() {
    let fixture = Fixture::new("pointer-publish-wrong-digest");
    let (generation, _) = fixture.generation();
    let err = publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest::sha256(b"x"),
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestChangedBeforePointer),
        "{err:?}"
    );
}

#[test]
fn publish_needs_a_control_record() {
    let fixture = Fixture::new("pointer-publish-no-control");
    let (generation, digest) = fixture.generation();
    fs::remove_file(generation.join(CONTROL_FILE)).unwrap();
    let err = publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnavailable), "{err:?}");
}

#[test]
fn publish_refuses_a_generation_outside_the_root() {
    let fixture = Fixture::new("pointer-publish-outside");
    let other = Fixture::new("pointer-publish-outside-other");
    let (generation, digest) = other.generation();
    let err = publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
}

#[test]
fn manifest_changed_while_staging_is_reported_with_its_cause() {
    let fixture = Fixture::new("pointer-publish-race");
    let (generation, digest) = fixture.generation();
    let manifest = generation.join(MANIFEST_FILE);
    let err = publish_with(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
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
        matches!(err, RuntimeError::ChangedDuringPointerPublish(None)),
        "{err:?}"
    );
    assert!(!crate::runtime::exists(&pointer_path(
        &fixture,
        PointerKind::Pending
    )));
    assert!(temporaries(&fixture).is_empty());
}

#[test]
fn control_lost_while_staging_is_reported_with_its_cause() {
    let fixture = Fixture::new("pointer-publish-control-race");
    let (generation, digest) = fixture.generation();
    let err = publish_with(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
        || {
            fs::remove_file(generation.join(CONTROL_FILE)).unwrap();
        },
    )
    .unwrap_err();
    let RuntimeError::ChangedDuringPointerPublish(Some(cause)) = &err else {
        panic!("{err:?}");
    };
    assert!(
        matches!(**cause, RuntimeError::ControlUnavailable),
        "{cause:?}"
    );
    assert_eq!(err.to_string(), "generation changed during pointer publish");
}

// read

#[test]
fn read_resolves_the_generation_and_digest() {
    let (fixture, generation, digest) = published("pointer-read");
    assert_eq!(
        read_pending(&fixture).unwrap(),
        Published { generation, digest }
    );
}

#[test]
fn missing_pointer_is_unavailable() {
    let fixture = Fixture::new("pointer-read-missing");
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(err, RuntimeError::PointerUnavailable(PointerKind::Pending)),
        "{err:?}"
    );
    assert_eq!(err.to_string(), "pending pointer is unavailable");
}

#[test]
fn symlinked_pointer_is_unavailable() {
    let (fixture, _, _) = published("pointer-read-symlink");
    let path = pointer_path(&fixture, PointerKind::Pending);
    let real = fixture.dir.join("real");
    fs::rename(&path, &real).unwrap();
    symlink(&real, &path).unwrap();
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(err, RuntimeError::PointerUnavailable(PointerKind::Pending)),
        "{err:?}"
    );
}

#[test]
fn missing_root_is_unavailable() {
    let fixture = Fixture::new("pointer-read-no-root");
    let err = read(
        &fixture.root.join("missing"),
        PointerKind::Pending,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, RuntimeError::RootUnavailable), "{err:?}");
}

#[test]
fn untrusted_pointer_is_named_by_kind() {
    let (fixture, _, _) = published("pointer-read-untrusted");
    let path = pointer_path(&fixture, PointerKind::Pending);
    chmod(&path, 0o660);
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::Untrusted(TrustError::UntrustedNode(NodeRole::PendingPointer, ..))
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!("untrusted pending pointer: {}", path.display())
    );
}

#[test]
fn tampered_digest_is_refused_and_kept_for_diagnosis() {
    let (fixture, generation, _) = published("pointer-read-tampered");
    let zeros = Sha256::from_hex(&"0".repeat(64)).unwrap();
    plant(&fixture, &record(&generation, zeros));
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerDigestMismatch(PointerKind::Pending)
        ),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "pending pointer manifest digest does not match"
    );
    assert!(pointer_path(&fixture, PointerKind::Pending).exists());
}

#[test]
fn line_without_a_value_is_an_invalid_record() {
    let (fixture, generation, digest) = published("pointer-read-no-value");
    plant(
        &fixture,
        &record(&generation, digest).replace("version\t1", "version"),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerInvalidRecord(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn unknown_key_is_a_schema_error() {
    let (fixture, generation, digest) = published("pointer-read-schema");
    plant(
        &fixture,
        &record(&generation, digest).replace("manifest-digest", "digest"),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerSchemaInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn fourth_line_is_a_schema_error() {
    let (fixture, generation, digest) = published("pointer-read-four-lines");
    plant(&fixture, &(record(&generation, digest) + "extra\tx\n"));
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerSchemaInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn two_lines_are_an_invalid_binding() {
    let (fixture, generation, _) = published("pointer-read-two-lines");
    plant(
        &fixture,
        &format!("version\t1\ngeneration\t{}\n", nonce(&generation)),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerBindingInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn other_version_is_an_invalid_binding() {
    let (fixture, generation, digest) = published("pointer-read-version");
    plant(
        &fixture,
        &record(&generation, digest).replace("version\t1", "version\t2"),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerBindingInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn nonce_with_a_path_separator_is_an_invalid_binding() {
    let (fixture, generation, digest) = published("pointer-read-nonce");
    plant(
        &fixture,
        &record(&generation, digest).replace(&nonce(&generation), "generation.x/../y"),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerBindingInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn uppercase_digest_is_an_invalid_binding() {
    let (fixture, generation, digest) = published("pointer-read-uppercase");
    let hex = digest.to_hex();
    plant(
        &fixture,
        &record(&generation, digest).replace(&hex, &hex.to_uppercase()),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerBindingInvalid(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn pointer_to_a_missing_generation_is_outside_the_root() {
    let (fixture, generation, digest) = published("pointer-read-missing-generation");
    plant(
        &fixture,
        &record(&generation, digest).replace(&nonce(&generation), "generation.gone"),
    );
    let err = read_pending(&fixture).unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
}

#[test]
fn pointer_to_a_generation_without_control_is_refused() {
    let (fixture, generation, _) = published("pointer-read-no-control");
    fs::remove_file(generation.join(CONTROL_FILE)).unwrap();
    let err = read_pending(&fixture).unwrap_err();
    assert!(matches!(err, RuntimeError::ControlUnavailable), "{err:?}");
}

// remove

#[test]
fn remove_unlinks_a_matching_pointer() {
    let (fixture, generation, digest) = published("pointer-remove");
    remove(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    assert!(!crate::runtime::exists(&pointer_path(
        &fixture,
        PointerKind::Pending
    )));
}

#[test]
fn remove_refuses_a_pointer_to_another_generation() {
    let (fixture, _, _) = published("pointer-remove-other");
    let (second, second_digest) = fixture.generation_of(OTHER_PROFILE);
    let err = remove(
        &fixture.root,
        PointerKind::Pending,
        &second,
        second_digest,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::RefusingChangedPointer(PointerKind::Pending)
        ),
        "{err:?}"
    );
    assert!(pointer_path(&fixture, PointerKind::Pending).exists());
}

#[test]
fn remove_refuses_a_matching_generation_with_another_digest() {
    let (fixture, generation, _) = published("pointer-remove-digest");
    let err = remove(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest::sha256(b"x"),
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::RefusingChangedPointer(PointerKind::Pending)
        ),
        "{err:?}"
    );
}

#[test]
fn remove_of_a_missing_pointer_is_unavailable() {
    let fixture = Fixture::new("pointer-remove-missing");
    let (generation, digest) = fixture.generation();
    let err = remove(
        &fixture.root,
        PointerKind::Active,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(
        matches!(err, RuntimeError::PointerUnavailable(PointerKind::Active)),
        "{err:?}"
    );
}

#[test]
fn untrusted_active_pointer_is_named_by_kind() {
    let fixture = Fixture::new("pointer-read-untrusted-active");
    let (generation, digest) = fixture.generation();
    publish(
        &fixture.root,
        PointerKind::Active,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    let path = pointer_path(&fixture, PointerKind::Active);
    chmod(&path, 0o660);
    let err = read(&fixture.root, PointerKind::Active, &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted active pointer: {}", path.display())
    );
}

#[test]
fn control_bound_to_another_digest_refuses_the_pointer() {
    let (fixture, generation, digest) = published("pointer-read-control-binding");
    let control = generation.join(CONTROL_FILE);
    let hex = digest.to_hex();
    let text = fs::read_to_string(&control)
        .unwrap()
        .replace(&hex, &"0".repeat(64));
    test_fixture::plant(&control, text);
    let err = read_pending(&fixture).unwrap_err();
    assert!(
        matches!(err, RuntimeError::ControlBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn valid_active_pointer_is_replaced() {
    let fixture = Fixture::new("pointer-replace-active");
    let (first, first_digest) = fixture.generation();
    publish(
        &fixture.root,
        PointerKind::Active,
        &first,
        first_digest,
        &fixture.ctx,
    )
    .unwrap();
    let (second, second_digest) = fixture.generation_of(OTHER_PROFILE);
    publish(
        &fixture.root,
        PointerKind::Active,
        &second,
        second_digest,
        &fixture.ctx,
    )
    .unwrap();
    let published = read(&fixture.root, PointerKind::Active, &fixture.ctx).unwrap();
    assert!(published.names(&second, second_digest));
}

#[test]
fn names_needs_both_the_path_and_the_digest() {
    let fixture = Fixture::new("pointer-names");
    let (generation, digest) = fixture.generation();
    let published = Published {
        generation: generation.clone(),
        digest,
    };
    assert!(published.names(&generation, digest));
    assert!(!published.names(&generation, crate::digest::sha256(b"x")));
}

#[test]
fn names_compares_paths_textually() {
    let fixture = Fixture::new("pointer-names-textual");
    let (generation, digest) = fixture.generation();
    let published = Published {
        generation: generation.clone(),
        digest,
    };
    let mut spelled = generation.parent().unwrap().as_os_str().to_owned();
    spelled.push("//");
    spelled.push(generation.file_name().unwrap());
    assert!(!published.names(Path::new(&spelled), digest));
}
