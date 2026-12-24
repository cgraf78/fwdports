use super::*;
use crate::config::Identifier;
use crate::process::Id;
use crate::runtime::test_fixture::{Fixture, private_dir};
use crate::tmux::{PaneId, SessionId};
use std::path::PathBuf;

const SHORT: Duration = Duration::from_millis(50);

/// A leg runtime whose evidence names a process of the test's choice.
struct Leg {
    fixture: Fixture,
    generation: PathBuf,
    digest: Sha256,
    path: PathBuf,
}

impl Leg {
    fn new(name: &str) -> Self {
        let fixture = Fixture::new(name);
        let (generation, digest) = fixture.generation();
        let path = evidence::leg_path(&generation, &Identifier::parse("web").unwrap());
        private_dir(path.parent().unwrap().parent().unwrap());
        private_dir(path.parent().unwrap());
        Self {
            fixture,
            generation,
            digest,
            path,
        }
    }

    fn binding(&self) -> Binding<'_> {
        Binding {
            generation: &self.generation,
            digest: self.digest,
            path: &self.path,
        }
    }

    fn runtime(&self) -> &Path {
        self.path.parent().unwrap()
    }

    fn record(&self, pid: u32, start: &StartIdentity) -> Evidence {
        let evidence = Evidence {
            session: SessionId::parse("$1").unwrap(),
            pane: PaneId::parse("%1").unwrap(),
            leader: Id::new(pid).unwrap(),
            start: start.clone(),
            tty: "/dev/null".to_owned(),
            sid: pid,
            pgid: Id::new(pid).unwrap(),
            parent: 1,
            state: "S".to_owned(),
        };
        evidence::publish(&self.binding(), &evidence).unwrap();
        evidence
    }

    fn in_progress(&self) -> bool {
        in_progress(&self.binding(), &self.fixture.ctx)
    }
}

fn start(text: &str) -> StartIdentity {
    StartIdentity::parse(text).unwrap()
}

#[test]
fn a_first_start_need_not_wait() {
    let leg = Leg::new("replace-first");
    let start = start("linux:7");
    // Its evidence may not even exist yet.
    assert!(admitted_as(leg.runtime(), 77, &start, Duration::ZERO));
}

#[test]
fn a_successor_starts_only_once_the_evidence_names_it() {
    let leg = Leg::new("replace-admitted");
    let (old, new) = (start("linux:7"), start("linux:8"));
    let evidence = leg.record(77, &old);
    publish(&leg.binding(), &evidence).unwrap();
    assert!(!admitted_as(leg.runtime(), 78, &new, SHORT));
    // The same PID in another lifetime is another process.
    assert!(!admitted_as(leg.runtime(), 77, &new, SHORT));
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| admitted_as(leg.runtime(), 78, &new, ADMISSION));
        std::thread::sleep(SHORT);
        assert!(!waiting.is_finished());
        leg.record(78, &new);
        assert!(waiting.join().unwrap());
    });
}

#[test]
fn an_unfinished_replacement_ends_with_the_evidence_of_its_successor() {
    let leg = Leg::new("replace-progress");
    let evidence = leg.record(77, &start("linux:7"));
    assert!(!leg.in_progress());
    publish(&leg.binding(), &evidence).unwrap();
    assert!(leg.in_progress());
    // Whoever recorded the successor was interrupted before it could clean up.
    leg.record(78, &start("linux:8"));
    assert!(!leg.in_progress());
    clear(leg.runtime()).unwrap();
    clear(leg.runtime()).unwrap();
    assert!(!committed(leg.runtime()));
}

#[test]
fn a_record_of_another_generation_names_nothing() {
    let leg = Leg::new("replace-foreign");
    let evidence = leg.record(77, &start("linux:7"));
    publish(&leg.binding(), &evidence).unwrap();
    let path = leg.runtime().join(FILE);
    let text = fs::read_to_string(&path).unwrap();
    let nonce = generation::nonce(&leg.generation).unwrap();
    fs::write(&path, text.replace(nonce, "generation.other123")).unwrap();
    assert!(!leg.in_progress());
}
