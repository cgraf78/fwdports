use super::*;
use crate::runtime::test_fixture::{
    Fixture, OTHER_PROFILE, PROFILE, chmod, mode, nonce, plant, private_dir,
};
use crate::trust::TrustError;
use std::os::unix::fs::symlink;

fn create_in(
    fixture: &Fixture,
    profile: &str,
    target: Option<&str>,
) -> Result<PathBuf, RuntimeError> {
    create(&fixture.root, profile, target, &fixture.ctx)
}

fn generations(fixture: &Fixture) -> PathBuf {
    fixture.root.join(GENERATIONS_DIR)
}

/// Every entry of the generations directory, which a failed create must
/// leave as it found it.
fn generation_entries(fixture: &Fixture) -> Vec<PathBuf> {
    match fs::read_dir(generations(fixture)) {
        Ok(entries) => entries.map(|e| e.unwrap().path()).collect(),
        Err(_) => Vec::new(),
    }
}

fn assert_not_canonical(name: &str, profile: &str) {
    let fixture = Fixture::new(name);
    let err = create_in(&fixture, profile, None).unwrap_err();
    assert!(matches!(err, RuntimeError::NotCanonical), "{err:?}");
    assert!(generation_entries(&fixture).is_empty());
}

// create

#[test]
fn create_places_the_generation_under_generations() {
    let fixture = Fixture::new("generation-create-parent");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    assert_eq!(generation.parent().unwrap(), generations(&fixture));
}

#[test]
fn create_names_the_generation_with_a_nonce() {
    let fixture = Fixture::new("generation-create-nonce");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    assert!(
        super::nonce(&generation).is_some(),
        "{}",
        generation.display()
    );
}

#[test]
fn create_makes_a_private_real_directory() {
    let fixture = Fixture::new("generation-create-mode");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    assert!(trust::is_real_dir(&generation));
    assert_eq!(mode(&generation), 0o700);
}

#[test]
fn create_makes_the_generations_directory_private() {
    let fixture = Fixture::new("generation-generations-mode");
    create_in(&fixture, PROFILE, None).unwrap();
    assert_eq!(mode(&generations(&fixture)), 0o700);
}

#[test]
fn existing_generations_directory_is_made_private() {
    let fixture = Fixture::new("generation-generations-reprotect");
    fs::create_dir(generations(&fixture)).unwrap();
    chmod(&generations(&fixture), 0o755);
    create_in(&fixture, PROFILE, None).unwrap();
    assert_eq!(mode(&generations(&fixture)), 0o700);
}

#[test]
fn manifest_binds_the_nonce_and_records_the_profile() {
    let fixture = Fixture::new("generation-manifest-bytes");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let records = PROFILE.strip_prefix("version\t1\n").unwrap();
    let expected = format!(
        "version\t1\ngeneration\t{}\ntarget\tnone\n{records}",
        nonce(&generation)
    );
    assert_eq!(
        fs::read_to_string(generation.join(MANIFEST_FILE)).unwrap(),
        expected
    );
}

#[test]
fn manifest_is_a_private_regular_file() {
    let fixture = Fixture::new("generation-manifest-mode");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let manifest = generation.join(MANIFEST_FILE);
    assert!(crate::runtime::is_regular_file(&manifest));
    assert_eq!(mode(&manifest), 0o600);
}

#[test]
fn create_leaves_no_temporary_files() {
    let fixture = Fixture::new("generation-no-temporaries");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let names: Vec<_> = fs::read_dir(&generation)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(names, [MANIFEST_FILE]);
}

#[test]
fn manifest_records_a_target_override() {
    let fixture = Fixture::new("generation-target");
    let generation = create_in(&fixture, PROFILE, Some("user@host:2222")).unwrap();
    let manifest = fs::read_to_string(generation.join(MANIFEST_FILE)).unwrap();
    assert_eq!(manifest.lines().nth(2), Some("target\tuser@host:2222"));
}

#[test]
fn empty_target_override_records_none() {
    let fixture = Fixture::new("generation-empty-target");
    let generation = create_in(&fixture, PROFILE, Some("")).unwrap();
    let manifest = fs::read_to_string(generation.join(MANIFEST_FILE)).unwrap();
    assert_eq!(manifest.lines().nth(2), Some("target\tnone"));
}

#[test]
fn target_override_may_use_brackets_for_ipv6() {
    let fixture = Fixture::new("generation-target-brackets");
    create_in(&fixture, PROFILE, Some("[::1]")).unwrap();
}

#[test]
fn target_override_starting_with_a_dash_is_unsafe() {
    let fixture = Fixture::new("generation-target-dash");
    let err = create_in(&fixture, PROFILE, Some("-oProxyCommand=x")).unwrap_err();
    assert!(matches!(err, RuntimeError::UnsafeTarget), "{err:?}");
}

#[test]
fn target_override_with_a_space_is_unsafe() {
    let fixture = Fixture::new("generation-target-space");
    let err = create_in(&fixture, PROFILE, Some("host name")).unwrap_err();
    assert!(matches!(err, RuntimeError::UnsafeTarget), "{err:?}");
}

#[test]
fn target_override_with_a_slash_is_unsafe() {
    let fixture = Fixture::new("generation-target-slash");
    let err = create_in(&fixture, PROFILE, Some("host/x")).unwrap_err();
    assert!(matches!(err, RuntimeError::UnsafeTarget), "{err:?}");
}

#[test]
fn each_create_gets_a_distinct_path() {
    let fixture = Fixture::new("generation-distinct");
    let first = create_in(&fixture, PROFILE, None).unwrap();
    let second = create_in(&fixture, PROFILE, None).unwrap();
    assert_ne!(first, second);
}

#[test]
fn every_record_kind_is_accepted() {
    let fixture = Fixture::new("generation-record-kinds");
    let profile = "version\t1\nprofile\tp\nleg\tweb\tssh\nset\tweb\thost\th\n\
                   check\tweb\tprobe\ttcp\t127.0.0.1\t80\nfailure\tweb\tignore\n";
    create_in(&fixture, profile, None).unwrap();
}

#[test]
fn missing_version_line_is_not_canonical() {
    assert_not_canonical("generation-no-version", "profile\tdemo\nleg\tweb\tssh\n");
}

#[test]
fn other_schema_version_is_not_canonical() {
    assert_not_canonical("generation-version-2", "version\t2\nprofile\tdemo\n");
}

#[test]
fn version_line_alone_is_not_canonical() {
    assert_not_canonical("generation-version-only", "version\t1\n");
}

#[test]
fn empty_input_is_not_canonical() {
    assert_not_canonical("generation-empty", "");
}

#[test]
fn empty_record_line_is_not_canonical() {
    // The resolver's form of a profile without records, which Bash also
    // refused to turn into a generation.
    assert_not_canonical("generation-empty-line", "version\t1\nprofile\tdemo\n\n");
}

#[test]
fn carriage_return_is_not_canonical() {
    assert_not_canonical("generation-cr", "version\t1\nprofile\tdemo\r\n");
}

#[test]
fn unknown_record_kind_is_not_canonical() {
    assert_not_canonical("generation-unknown-kind", "version\t1\nbogus\tweb\n");
}

#[test]
fn profile_record_with_a_field_is_not_canonical() {
    assert_not_canonical(
        "generation-profile-extra",
        "version\t1\nprofile\tdemo\textra\n",
    );
}

#[test]
fn leg_record_without_a_driver_is_not_canonical() {
    assert_not_canonical("generation-leg-short", "version\t1\nleg\tweb\n");
}

#[test]
fn set_record_without_a_value_is_not_canonical() {
    assert_not_canonical("generation-set-short", "version\t1\nset\tweb\thost\n");
}

#[test]
fn set_record_with_an_extra_field_is_not_canonical() {
    assert_not_canonical("generation-set-extra", "version\t1\nset\tweb\thost\th\tx\n");
}

#[test]
fn check_record_with_four_fields_is_not_canonical() {
    assert_not_canonical(
        "generation-check-short",
        "version\t1\ncheck\tweb\tprobe\ttcp\n",
    );
}

#[test]
fn failure_record_with_a_value_is_not_canonical() {
    assert_not_canonical(
        "generation-failure-extra",
        "version\t1\nfailure\tweb\tignore\tx\n",
    );
}

#[test]
fn missing_root_is_unavailable() {
    let fixture = Fixture::new("generation-missing-root");
    let err = create(&fixture.root.join("missing"), PROFILE, None, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::RootUnavailable), "{err:?}");
}

#[test]
fn untrusted_root_is_refused() {
    let fixture = Fixture::new("generation-untrusted-root");
    chmod(&fixture.root, 0o770);
    let err = create_in(&fixture, PROFILE, None).unwrap_err();
    chmod(&fixture.root, 0o700);
    assert!(
        matches!(
            err,
            RuntimeError::Untrusted(TrustError::UntrustedNode(NodeRole::RuntimeRoot, ..))
        ),
        "{err:?}"
    );
}

#[test]
fn symlinked_generations_directory_is_refused() {
    let fixture = Fixture::new("generation-generations-symlink");
    let elsewhere = private_dir(&fixture.dir.join("elsewhere"));
    symlink(&elsewhere, generations(&fixture)).unwrap();
    let err = create_in(&fixture, PROFILE, None).unwrap_err();
    assert!(
        matches!(err, RuntimeError::GenerationsNotDirectory),
        "{err:?}"
    );
    assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
}

#[test]
fn unpublished_generation_is_removed_when_dropped() {
    let fixture = Fixture::new("generation-unpublished-drop");
    let dir = private_dir(&fixture.dir.join("generation.abc"));
    drop(Unpublished(Some(dir.clone())));
    assert!(!dir.exists());
}

#[test]
fn unpublished_generation_with_foreign_content_is_kept() {
    let fixture = Fixture::new("generation-unpublished-foreign");
    let dir = private_dir(&fixture.dir.join("generation.abc"));
    fs::write(dir.join("planted"), b"").unwrap();
    drop(Unpublished(Some(dir.clone())));
    assert!(dir.join("planted").exists());
}

// manifest_record

#[test]
fn manifest_record_hashes_the_manifest_bytes() {
    let fixture = Fixture::new("generation-record-digest");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let (digest, _) = manifest_record(&generation, &fixture.ctx).unwrap();
    assert_eq!(
        digest,
        digest::sha256(&fs::read(generation.join(MANIFEST_FILE)).unwrap())
    );
}

#[test]
fn manifest_record_returns_the_manifest_identity() {
    let fixture = Fixture::new("generation-record-identity");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let (_, identity) = manifest_record(&generation, &fixture.ctx).unwrap();
    assert_eq!(
        identity,
        FileIdentity::lstat(&generation.join(MANIFEST_FILE)).unwrap()
    );
}

#[test]
fn different_profiles_have_different_digests() {
    let fixture = Fixture::new("generation-record-distinct");
    let first = create_in(&fixture, PROFILE, None).unwrap();
    let second = create_in(&fixture, OTHER_PROFILE, None).unwrap();
    assert_ne!(
        manifest_digest(&first, &fixture.ctx).unwrap(),
        manifest_digest(&second, &fixture.ctx).unwrap()
    );
}

#[test]
fn generation_without_the_nonce_shape_has_no_manifest() {
    let fixture = Fixture::new("generation-record-bad-name");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let renamed = generations(&fixture).join("other.abc");
    fs::rename(&generation, &renamed).unwrap();
    let err = manifest_record(&renamed, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ManifestUnavailable), "{err:?}");
}

#[test]
fn missing_manifest_is_unavailable() {
    let fixture = Fixture::new("generation-record-missing");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    fs::remove_file(generation.join(MANIFEST_FILE)).unwrap();
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ManifestUnavailable), "{err:?}");
}

#[test]
fn symlinked_manifest_is_unavailable() {
    let fixture = Fixture::new("generation-record-symlink");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let manifest = generation.join(MANIFEST_FILE);
    fs::rename(&manifest, fixture.dir.join("real")).unwrap();
    symlink(fixture.dir.join("real"), &manifest).unwrap();
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ManifestUnavailable), "{err:?}");
}

#[test]
fn symlinked_generation_has_no_manifest() {
    let fixture = Fixture::new("generation-record-generation-symlink");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let link = generations(&fixture).join("generation.link");
    symlink(&generation, &link).unwrap();
    let err = manifest_record(&link, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::ManifestUnavailable), "{err:?}");
}

#[test]
fn untrusted_generation_is_named_in_the_error() {
    let fixture = Fixture::new("generation-record-untrusted-dir");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    chmod(&generation, 0o770);
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted generation: {}", generation.display())
    );
}

#[test]
fn untrusted_manifest_is_named_in_the_error() {
    let fixture = Fixture::new("generation-record-untrusted-file");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let manifest = generation.join(MANIFEST_FILE);
    chmod(&manifest, 0o660);
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted manifest: {}", manifest.display())
    );
}

#[test]
fn manifest_naming_another_generation_is_refused() {
    let fixture = Fixture::new("generation-record-binding");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let manifest = generation.join(MANIFEST_FILE);
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(
        &manifest,
        text.replacen(&nonce(&generation), "generation.other", 1),
    )
    .unwrap();
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn manifest_with_one_line_has_no_binding() {
    let fixture = Fixture::new("generation-record-short");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    fs::write(generation.join(MANIFEST_FILE), b"version\t1\n").unwrap();
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestBindingInvalid),
        "{err:?}"
    );
}

#[test]
fn binding_with_trailing_text_is_refused() {
    let fixture = Fixture::new("generation-record-binding-trailing");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let manifest = generation.join(MANIFEST_FILE);
    let text = fs::read_to_string(&manifest).unwrap();
    let bound = format!("generation\t{}", nonce(&generation));
    fs::write(&manifest, text.replacen(&bound, &format!("{bound}\tx"), 1)).unwrap();
    let err = manifest_record(&generation, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::ManifestBindingInvalid),
        "{err:?}"
    );
}

// validate_under_root

#[test]
fn exact_child_of_generations_is_under_root() {
    let fixture = Fixture::new("generation-under-root");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    validate_under_root(&fixture.root, &generation, &fixture.ctx).unwrap();
}

#[test]
fn doubled_slash_spelling_is_outside_root() {
    let fixture = Fixture::new("generation-under-root-slashes");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let mut spelled = generations(&fixture).into_os_string();
    spelled.push("//");
    spelled.push(nonce(&generation));
    let err = validate_under_root(&fixture.root, Path::new(&spelled), &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
}

#[test]
fn dot_dot_spelling_is_outside_root() {
    let fixture = Fixture::new("generation-under-root-dotdot");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    let spelled = generations(&fixture)
        .join("../generations")
        .join(nonce(&generation));
    let err = validate_under_root(&fixture.root, &spelled, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
}

#[test]
fn generation_in_another_root_is_outside_root() {
    let fixture = Fixture::new("generation-under-root-other");
    let other = Fixture::new("generation-under-root-other-root");
    let generation = create_in(&other, PROFILE, None).unwrap();
    let err = validate_under_root(&fixture.root, &generation, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
}

#[test]
fn untrusted_generations_directory_is_refused() {
    let fixture = Fixture::new("generation-under-root-untrusted");
    let generation = create_in(&fixture, PROFILE, None).unwrap();
    chmod(&generations(&fixture), 0o770);
    let err = validate_under_root(&fixture.root, &generation, &fixture.ctx).unwrap_err();
    chmod(&generations(&fixture), 0o700);
    assert!(
        matches!(
            err,
            RuntimeError::Untrusted(TrustError::UntrustedNode(NodeRole::Generations, ..))
        ),
        "{err:?}"
    );
}

// remove

/// A generation surrounded by things its removal must not touch: a file
/// outside the root that a link inside points at, a dangling link, a file
/// in the root, and a generation-shaped sibling.
struct Boundary {
    fixture: Fixture,
    generation: PathBuf,
    outside: PathBuf,
    dangling: PathBuf,
    root_sentinel: PathBuf,
    sibling_sentinel: PathBuf,
}

fn removed_boundary(name: &str) -> Boundary {
    let fixture = Fixture::new(name);
    let (generation, digest) = fixture.generation();
    let outside = fixture.dir.join("outside-sentinel");
    let dangling = fixture.dir.join("missing-target");
    let root_sentinel = fixture.root.join("root-sentinel");
    let sibling = private_dir(&generations(&fixture).join("generation.sibling00"));
    fs::write(&outside, b"outside").unwrap();
    fs::write(&root_sentinel, b"root").unwrap();
    fs::write(sibling.join("sentinel"), b"sibling").unwrap();
    let links = private_dir(&generation.join("links"));
    symlink(&outside, links.join("outside")).unwrap();
    symlink(&dangling, links.join("dangling")).unwrap();
    remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap();
    Boundary {
        fixture,
        generation,
        outside,
        dangling,
        root_sentinel,
        sibling_sentinel: sibling.join("sentinel"),
    }
}

#[test]
fn remove_deletes_the_generation() {
    let b = removed_boundary("generation-remove-target");
    assert!(!crate::runtime::exists(&b.generation));
}

#[test]
fn remove_keeps_a_link_target_outside_the_root() {
    let b = removed_boundary("generation-remove-outside-target");
    assert_eq!(fs::read(&b.outside).unwrap(), b"outside");
}

#[test]
fn remove_creates_nothing_at_a_dangling_link_target() {
    let b = removed_boundary("generation-remove-dangling");
    assert!(!crate::runtime::exists(&b.dangling));
}

#[test]
fn remove_keeps_other_files_in_the_root() {
    let b = removed_boundary("generation-remove-root-sibling");
    assert_eq!(fs::read(&b.root_sentinel).unwrap(), b"root");
    assert!(b.fixture.root.exists());
}

#[test]
fn remove_keeps_a_generation_shaped_sibling() {
    let b = removed_boundary("generation-remove-sibling");
    assert_eq!(fs::read(&b.sibling_sentinel).unwrap(), b"sibling");
}

#[test]
fn remove_refuses_a_changed_generation() {
    let fixture = Fixture::new("generation-remove-changed");
    let (generation, _) = fixture.generation();
    let err = remove(
        &fixture.root,
        &generation,
        digest::sha256(b"other"),
        &fixture.ctx,
    )
    .unwrap_err();
    assert!(matches!(err, RuntimeError::ChangedGeneration), "{err:?}");
    assert!(generation.exists());
}

#[test]
fn remove_refuses_a_pending_generation() {
    let fixture = Fixture::new("generation-remove-pending");
    let (generation, digest) = fixture.generation();
    pointer::publish(
        &fixture.root,
        PointerKind::Pending,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    let err = remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::StillPublished(PointerKind::Pending)),
        "{err:?}"
    );
    assert!(generation.exists());
}

#[test]
fn remove_refuses_an_active_generation() {
    let fixture = Fixture::new("generation-remove-active");
    let (generation, digest) = fixture.generation();
    pointer::publish(
        &fixture.root,
        PointerKind::Active,
        &generation,
        digest,
        &fixture.ctx,
    )
    .unwrap();
    let err = remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::StillPublished(PointerKind::Active)),
        "{err:?}"
    );
}

#[test]
fn remove_allows_a_generation_another_pointer_does_not_name() {
    let fixture = Fixture::new("generation-remove-other-published");
    let (generation, digest) = fixture.generation();
    let (other, other_digest) = fixture.generation_of(OTHER_PROFILE);
    pointer::publish(
        &fixture.root,
        PointerKind::Active,
        &other,
        other_digest,
        &fixture.ctx,
    )
    .unwrap();
    remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap();
    assert!(other.exists());
}

#[test]
fn remove_refuses_while_a_pointer_is_invalid() {
    // An unreadable pointer might name this generation, so it cannot be
    // proven unpublished.
    let fixture = Fixture::new("generation-remove-invalid-pointer");
    let (generation, digest) = fixture.generation();
    plant(
        &fixture.root.join(PointerKind::Pending.as_str()),
        "garbage\n",
    );
    let err = remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap_err();
    assert!(
        matches!(
            err,
            RuntimeError::PointerInvalidRecord(PointerKind::Pending)
        ),
        "{err:?}"
    );
    assert!(generation.exists());
}

#[test]
fn remove_refuses_a_generation_outside_the_root() {
    let fixture = Fixture::new("generation-remove-outside");
    let other = Fixture::new("generation-remove-outside-other");
    let (generation, digest) = other.generation();
    let err = remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap_err();
    assert!(matches!(err, RuntimeError::OutsideRoot), "{err:?}");
    assert!(generation.exists());
}

#[test]
fn record_with_a_tab_run_is_copied_byte_for_byte() {
    // Bash's field split accepted it, and the line itself was copied.
    let fixture = Fixture::new("generation-tab-run");
    let generation = create_in(&fixture, "version\t1\nleg\t\tweb\tssh\n", None).unwrap();
    let manifest = fs::read_to_string(generation.join(MANIFEST_FILE)).unwrap();
    assert!(
        manifest.ends_with("target\tnone\nleg\t\tweb\tssh\n"),
        "{manifest}"
    );
}

#[test]
fn target_override_with_a_tab_is_unsafe() {
    let fixture = Fixture::new("generation-target-tab");
    let err = create_in(&fixture, PROFILE, Some("host\tx")).unwrap_err();
    assert!(matches!(err, RuntimeError::UnsafeTarget), "{err:?}");
}

#[test]
fn target_override_with_a_newline_is_unsafe() {
    let fixture = Fixture::new("generation-target-newline");
    let err = create_in(&fixture, PROFILE, Some("host\nset\tx\ty\tz")).unwrap_err();
    assert!(matches!(err, RuntimeError::UnsafeTarget), "{err:?}");
}

#[test]
fn generations_path_that_is_a_file_is_refused() {
    let fixture = Fixture::new("generation-generations-file");
    fs::write(generations(&fixture), b"").unwrap();
    let err = create_in(&fixture, PROFILE, None).unwrap_err();
    assert!(
        matches!(err, RuntimeError::GenerationsNotDirectory),
        "{err:?}"
    );
}

#[test]
fn remove_refuses_while_the_active_pointer_is_invalid() {
    let fixture = Fixture::new("generation-remove-invalid-active");
    let (generation, digest) = fixture.generation();
    plant(
        &fixture.root.join(PointerKind::Active.as_str()),
        "garbage\n",
    );
    let err = remove(&fixture.root, &generation, digest, &fixture.ctx).unwrap_err();
    assert!(
        matches!(err, RuntimeError::PointerInvalidRecord(PointerKind::Active)),
        "{err:?}"
    );
}
