use super::*;
use crate::runtime::test_fixture::{Fixture, chmod, nonce, plant, private_dir};
use std::fs;
use std::os::unix::fs::symlink;

fn sample() -> Evidence {
    Evidence {
        session: SessionId::parse("$3").unwrap(),
        pane: PaneId::parse("%7").unwrap(),
        leader: Id::new(4242).unwrap(),
        start: StartIdentity::parse("linux:100").unwrap(),
        tty: "/dev/null".to_owned(),
        sid: 4242,
        pgid: Id::new(4300).unwrap(),
        parent: 1,
        state: "S".to_owned(),
    }
}

/// A generation with a `web` leg directory, and that leg's evidence path.
fn leg(fixture: &Fixture) -> (PathBuf, Sha256, PathBuf) {
    let (generation, digest) = fixture.generation();
    private_dir(&generation.join(LEGS_DIR));
    private_dir(&generation.join(LEGS_DIR).join("web"));
    let path = leg_path(&generation, &Identifier::parse("web").unwrap());
    (generation, digest, path)
}

fn binding<'a>(generation: &'a Path, digest: Sha256, path: &'a Path) -> Binding<'a> {
    Binding {
        generation,
        digest,
        path,
    }
}

/// The record Bash would write for [`sample`] in `generation`.
fn record_text(generation: &Path, digest: Sha256) -> String {
    format!(
        "version\t1\ngeneration\t{}\nmanifest-digest\t{}\nsession-id\t$3\npane-id\t%7\n\
         leader-pid\t4242\nleader-start\tlinux:100\ntty\t/dev/null\nsid\t4242\n\
         pgid\t4300\nparent-pid\t1\nprocess-state\tS\n",
        nonce(generation),
        digest.to_hex()
    )
}

#[test]
fn published_evidence_has_bash_bytes() {
    let fixture = Fixture::new("evidence-bytes");
    let (generation, digest, path) = leg(&fixture);
    publish(&binding(&generation, digest, &path), &sample()).unwrap();
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        record_text(&generation, digest)
    );
}

#[test]
fn published_evidence_is_private() {
    let fixture = Fixture::new("evidence-mode");
    let (generation, digest, path) = leg(&fixture);
    publish(&binding(&generation, digest, &path), &sample()).unwrap();
    assert_eq!(crate::runtime::test_fixture::mode(&path), 0o600);
}

#[test]
fn published_evidence_reads_back() {
    let fixture = Fixture::new("evidence-round-trip");
    let (generation, digest, path) = leg(&fixture);
    let bound = binding(&generation, digest, &path);
    publish(&bound, &sample()).unwrap();
    assert_eq!(read(&bound, &fixture.ctx).unwrap(), sample());
}

#[test]
fn controller_evidence_reads_back() {
    let fixture = Fixture::new("evidence-controller");
    let (generation, digest) = fixture.generation();
    let path = controller_path(&generation);
    let bound = binding(&generation, digest, &path);
    publish(&bound, &sample()).unwrap();
    assert_eq!(read(&bound, &fixture.ctx).unwrap(), sample());
}

#[test]
fn bash_process_state_column_is_accepted() {
    // Bash recorded ps's whole STAT column; nothing compares it.
    let fixture = Fixture::new("evidence-bash-state");
    let (generation, digest, path) = leg(&fixture);
    let text =
        record_text(&generation, digest).replace("process-state\tS\n", "process-state\tSs+\n");
    plant(&path, text);
    let evidence = read(&binding(&generation, digest, &path), &fixture.ctx).unwrap();
    assert_eq!(evidence.state, "Ss+");
}

/// Read `text` planted as the `web` leg's evidence.
fn read_planted(name: &str, edit: impl FnOnce(String) -> String) -> EvidenceError {
    let fixture = Fixture::new(name);
    let (generation, digest, path) = leg(&fixture);
    plant(&path, edit(record_text(&generation, digest)));
    read(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err()
}

#[test]
fn missing_evidence_is_unavailable() {
    let fixture = Fixture::new("evidence-missing");
    let (generation, digest, path) = leg(&fixture);
    let err = read(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert!(matches!(err, EvidenceError::Unavailable), "{err:?}");
}

#[test]
fn symlinked_evidence_is_unavailable() {
    let fixture = Fixture::new("evidence-symlink");
    let (generation, digest, path) = leg(&fixture);
    let real = generation.join("real");
    plant(&real, record_text(&generation, digest));
    symlink(&real, &path).unwrap();
    let err = read(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert!(matches!(err, EvidenceError::Unavailable), "{err:?}");
}

#[test]
fn writable_evidence_is_untrusted() {
    let fixture = Fixture::new("evidence-writable");
    let (generation, digest, path) = leg(&fixture);
    plant(&path, record_text(&generation, digest));
    chmod(&path, 0o620);
    let err = read(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!("untrusted pane evidence: {}", path.display())
    );
}

#[test]
fn a_line_without_a_value_is_an_invalid_record() {
    let err = read_planted("evidence-no-value", |t| t.replace("sid\t4242\n", "sid\n"));
    assert!(matches!(err, EvidenceError::InvalidRecord), "{err:?}");
}

#[test]
fn keys_out_of_order_are_an_invalid_record() {
    let err = read_planted("evidence-order", |t| {
        t.replace("sid\t4242\npgid\t4300\n", "pgid\t4300\nsid\t4242\n")
    });
    assert!(matches!(err, EvidenceError::InvalidRecord), "{err:?}");
}

#[test]
fn an_extra_line_is_an_invalid_record() {
    let err = read_planted("evidence-extra", |t| t + "extra\tvalue\n");
    assert!(matches!(err, EvidenceError::InvalidRecord), "{err:?}");
}

#[test]
fn a_short_record_has_an_invalid_binding() {
    let err = read_planted("evidence-short", |t| t.replace("process-state\tS\n", ""));
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
}

#[test]
fn another_version_has_an_invalid_binding() {
    let err = read_planted("evidence-version", |t| {
        t.replacen("version\t1", "version\t2", 1)
    });
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
}

#[test]
fn another_generation_has_an_invalid_binding() {
    let err = read_planted("evidence-generation", |t| {
        let line = t.lines().nth(1).unwrap().to_owned();
        t.replace(&line, "generation\tgeneration.other")
    });
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
}

#[test]
fn another_manifest_digest_has_an_invalid_binding() {
    let err = read_planted("evidence-digest", |t| {
        let line = t.lines().nth(2).unwrap().to_owned();
        t.replace(&line, &format!("manifest-digest\t{}", "0".repeat(64)))
    });
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
}

#[test]
fn evidence_replaced_while_read_has_an_invalid_binding() {
    let fixture = Fixture::new("evidence-replaced");
    let (generation, digest, path) = leg(&fixture);
    plant(&path, record_text(&generation, digest));
    let err = read_with(&binding(&generation, digest, &path), &fixture.ctx, || {
        let replacement = generation.join("replacement");
        plant(&replacement, record_text(&generation, digest));
        fs::rename(&replacement, &path).unwrap();
    })
    .unwrap_err();
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
}

#[test]
fn destination_outside_the_evidence_paths_escapes() {
    let fixture = Fixture::new("evidence-escape");
    let (generation, digest) = fixture.generation();
    let path = generation.join("legs/web/../pane");
    let err = check_destination(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert_eq!(err.to_string(), "pane evidence path escapes its generation");
}

#[test]
fn destination_without_its_leg_directory_is_unavailable() {
    let fixture = Fixture::new("evidence-no-leg");
    let (generation, digest) = fixture.generation();
    let path = leg_path(&generation, &Identifier::parse("web").unwrap());
    let err = check_destination(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert!(matches!(err, EvidenceError::ParentUnavailable), "{err:?}");
}

#[test]
fn destination_in_a_symlinked_leg_directory_is_unavailable() {
    let fixture = Fixture::new("evidence-leg-link");
    let (generation, digest) = fixture.generation();
    private_dir(&generation.join(LEGS_DIR));
    let real = private_dir(&generation.join("real"));
    symlink(&real, generation.join(LEGS_DIR).join("web")).unwrap();
    let path = leg_path(&generation, &Identifier::parse("web").unwrap());
    let err = check_destination(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert!(matches!(err, EvidenceError::ParentUnavailable), "{err:?}");
}

#[test]
fn destination_in_a_writable_leg_directory_is_untrusted() {
    let fixture = Fixture::new("evidence-leg-writable");
    let (generation, digest, path) = leg(&fixture);
    chmod(path.parent().unwrap(), 0o770);
    let err = check_destination(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "untrusted pane evidence parent: {}",
            path.parent().unwrap().display()
        )
    );
}

#[test]
fn owner_resolves_the_terminal_device() {
    let leader = sample().owner().unwrap();
    assert_eq!(leader.pid, Id::new(4242).unwrap());
    assert_eq!(leader.pgid, Id::new(4300).unwrap());
    assert_eq!(
        Some(leader.tty),
        process::tty_device(Path::new("/dev/null"))
    );
}

#[test]
fn owner_is_none_once_the_terminal_is_gone() {
    let evidence = Evidence {
        tty: "/dev/fwdports-missing-terminal".to_owned(),
        ..sample()
    };
    assert_eq!(evidence.owner(), None);
}

/// One test per path near, but not at, an evidence path.
macro_rules! paths_elsewhere {
    ($($name:ident: $relative:literal,)+) => {$(
        #[test]
        fn $name() {
            let fixture = Fixture::new(stringify!($name));
            let (generation, digest) = fixture.generation();
            let path = generation.join($relative);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            plant(&path, record_text(&generation, digest));
            let err = read(&binding(&generation, digest, &path), &fixture.ctx).unwrap_err();
            assert!(matches!(err, EvidenceError::Unavailable), "{err:?}");
        }
    )+};
}

paths_elsewhere! {
    evidence_directly_in_the_generation_is_unavailable: "pane",
    evidence_directly_in_legs_is_unavailable: "legs/pane",
    evidence_nested_under_a_leg_is_unavailable: "legs/web/nested/pane",
    evidence_under_a_non_identifier_leg_is_unavailable: "legs/1web/pane",
    another_file_in_a_leg_is_unavailable: "legs/web/log",
}

/// One test per value that breaks the binding.
macro_rules! malformed_values {
    ($($name:ident: $from:literal => $to:literal,)+) => {$(
        #[test]
        fn $name() {
            let err = read_planted(stringify!($name), |t| t.replace($from, $to));
            assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
        }
    )+};
}

malformed_values! {
    session_without_its_sigil_is_invalid: "session-id\t$3" => "session-id\t3",
    pane_without_a_number_is_invalid: "pane-id\t%7" => "pane-id\t%x",
    leader_zero_is_invalid: "leader-pid\t4242" => "leader-pid\t0",
    leader_with_a_sign_is_invalid: "leader-pid\t4242" => "leader-pid\t+4242",
    leader_with_a_leading_zero_is_invalid: "leader-pid\t4242" => "leader-pid\t04242",
    start_with_a_carriage_return_is_invalid: "leader-start\tlinux:100" => "leader-start\tlinux:\r100",
    terminal_outside_dev_is_invalid: "tty\t/dev/null" => "tty\tpts/1",
    negative_session_is_invalid: "sid\t4242" => "sid\t-1",
    session_with_a_leading_zero_is_invalid: "sid\t4242" => "sid\t004242",
    group_zero_is_invalid: "pgid\t4300" => "pgid\t0",
    parent_beyond_32_bits_is_invalid: "parent-pid\t1" => "parent-pid\t4294967296",
}

#[test]
fn owner_is_none_when_the_leader_heads_another_session() {
    let evidence = Evidence {
        sid: 4243,
        ..sample()
    };
    assert_eq!(evidence.owner(), None);
}

#[test]
fn publish_refuses_a_path_outside_the_evidence_paths() {
    let fixture = Fixture::new("evidence-publish-escape");
    let (generation, digest) = fixture.generation();
    let path = generation.join("pane");
    let err = publish(&binding(&generation, digest, &path), &sample()).unwrap_err();
    assert!(matches!(err, EvidenceError::PathEscapes), "{err:?}");
    assert!(!path.exists());
}

#[test]
fn publish_refuses_a_terminal_that_would_split_the_record() {
    let fixture = Fixture::new("evidence-publish-newline");
    let (generation, digest, path) = leg(&fixture);
    let evidence = Evidence {
        tty: "/dev/pts/1\nsid\t1".to_owned(),
        ..sample()
    };
    let err = publish(&binding(&generation, digest, &path), &evidence).unwrap_err();
    assert!(matches!(err, EvidenceError::BindingInvalid), "{err:?}");
    assert!(!path.exists());
}

#[test]
fn errors_display_their_diagnostics() {
    let cases = [
        (EvidenceError::Unavailable, "pane evidence is unavailable"),
        (
            EvidenceError::InvalidRecord,
            "pane evidence has an invalid record",
        ),
        (
            EvidenceError::BindingInvalid,
            "pane evidence binding is invalid",
        ),
        (
            EvidenceError::PathEscapes,
            "pane evidence path escapes its generation",
        ),
        (
            EvidenceError::ParentUnavailable,
            "pane evidence parent is unavailable",
        ),
    ];
    for (err, text) in cases {
        assert_eq!(err.to_string(), text);
    }
}
