use super::*;
use crate::controller::report;
use crate::controller::tests::{activate_for, create_pane, pending_of, pin_fixture, scene};
use crate::runtime::test_fixture::Fixture;
use crate::tmux::SessionId;
use crate::tmux::test_server::TestServer;
use std::time::Duration;

const PROFILE: &str = "version\t1\nprofile\tdemo\nleg\tweb\tssh\nleg\tmail\tssh\n";

/// A running generation of two legs, each a process that waits.
struct Pair {
    fixture: Fixture,
    tmux: TestServer,
    name: Identifier,
    published: Published,
    session: SessionId,
    pane: PaneId,
    pid: u32,
}

impl Pair {
    fn new(name: &str) -> Self {
        let fixture = Fixture::new(name);
        let tmux = TestServer::new(name);
        let published = pending_of(&fixture, PROFILE);
        pin_fixture(&published);
        let name = Identifier::parse("fwdports").unwrap();
        let (session, pane, pid) = create_pane(&fixture, &tmux, &published, &name, None, "web");
        create_pane(&fixture, &tmux, &published, &name, Some(session), "mail");
        activate_for(&published, &fixture, Probe::Unknown);
        pointer::remove(
            &fixture.root,
            PointerKind::Pending,
            &published.generation,
            published.digest,
            &fixture.ctx,
        )
        .unwrap();
        Self {
            fixture,
            tmux,
            name,
            published,
            session,
            pane,
            pid,
        }
    }

    fn controller(&self) -> Controller<'_, crate::controller::tests::UnusedDrivers> {
        Controller {
            bound: Bound::parse("100", "0.02").unwrap(),
            ..scene(&self.fixture, &self.tmux.server, &self.name)
        }
    }

    fn evidence(&self, leg: &str) -> Evidence {
        let path = evidence::leg_path(&self.published.generation, &Identifier::parse(leg).unwrap());
        evidence::read(&bind(&self.published, &path), &self.fixture.ctx).unwrap()
    }

    fn status(&self) -> String {
        let mut output = Vec::new();
        report::status(&self.controller(), &mut output).unwrap();
        String::from_utf8(output).unwrap()
    }
}

fn leg<'a>(published: &'a Published, name: &'a Identifier, ssh: &'a Identifier) -> DriverLeg<'a> {
    DriverLeg {
        published,
        leg: name,
        driver: ssh,
    }
}

fn names() -> (Identifier, Identifier) {
    let parse = |text| Identifier::parse(text).unwrap();
    (parse("web"), parse("ssh"))
}

#[test]
fn one_leg_gets_a_new_process_in_its_own_pane() {
    let pair = Pair::new("replace-one");
    let controller = pair.controller();
    let mail = pair.evidence("mail");
    let (web, ssh) = names();
    let view = leg(&pair.published, &web, &ssh);
    let held = controller.lock().unwrap();
    let retired = held.retire(view).unwrap();
    assert!(!System.signalable(pair.pid));
    assert_eq!(
        pair.status(),
        "down\n  web [ssh]: down (replacement not finished)\n  mail [ssh]: live/unverified\n"
    );

    fs::write(view.runtime().join("stale"), "").unwrap();
    fs::create_dir(view.runtime().join("directory")).unwrap();
    clear_runtime(&view.runtime()).unwrap();
    let left = fs::read_dir(view.runtime()).unwrap();
    let mut left: Vec<_> = left.map(|entry| entry.unwrap().file_name()).collect();
    left.sort();
    assert_eq!(left, [evidence::LEG_FILE, record::FILE]);

    let marker = pair.fixture.dir.join("successor");
    let command = pair.tmux.script(
        "echo \"$$ $AGENT\" >\"$1\"; while [ ! -e \"$2\" ]; do sleep 0.02; done",
        &[&marker],
    );
    held.relaunch(view, retired, &["AGENT=current".into()], &command)
        .unwrap();
    let text = crate::tmux::test_server::wait_for(&marker, |text| text.ends_with('\n'));
    let now = pair.evidence("web");
    assert_eq!(text, format!("{} current\n", now.leader));
    assert_eq!((now.session, now.pane), (pair.session, pair.pane));
    assert_eq!(pair.evidence("mail"), mail);
    assert!(!view.runtime().join(record::FILE).exists());
    assert_eq!(
        pair.status(),
        "live/unverified\n  web [ssh]: live/unverified\n  mail [ssh]: live/unverified\n"
    );
}

/// A replacement that ends between the launch and its record leaves a process
/// that no evidence names. It ends by itself, and until then nobody may take it
/// for the old one or start another beside it.
#[test]
fn an_unrecorded_successor_is_waited_out() {
    let pair = Pair::new("replace-interrupted");
    let controller = pair.controller();
    let (web, ssh) = names();
    let view = leg(&pair.published, &web, &ssh);
    let held = controller.lock().unwrap();
    held.retire(view).unwrap();
    let marker = pair.fixture.dir.join("successor");
    let command = pair.tmux.script(
        "echo $$ >\"$1\"; while [ ! -e \"$1.end\" ]; do sleep 0.02; done",
        &[&marker],
    );
    let nonce = generation::nonce(&pair.published.generation).unwrap();
    session::respawn_transport(
        &pair.tmux.server,
        pair.session,
        nonce,
        pair.pane,
        &view.runtime(),
        &[],
        &command,
    )
    .unwrap();
    let successor = pair.tmux.wait_pid(&marker);
    assert!(
        pair.status()
            .contains("web [ssh]: down (replacement not finished)")
    );

    std::thread::scope(|scope| {
        let retiring = scope.spawn(|| held.retire(view).map(drop));
        // Longer than an ordinary stop would wait.
        std::thread::sleep(controller.bound.span() + Duration::from_millis(200));
        assert!(!retiring.is_finished());
        assert!(System.signalable(successor));
        fs::write(marker.with_extension("end"), "").unwrap();
        retiring.join().unwrap().unwrap();
    });
}

#[test]
fn a_leg_whose_worker_outlived_its_pane_is_not_replaced() {
    let fixture = Fixture::new("replace-leftover");
    let tmux = TestServer::new("replace-leftover");
    let published = pending_of(&fixture, PROFILE);
    pin_fixture(&published);
    let name = Identifier::parse("fwdports").unwrap();
    let marker = fixture.dir.join("ids");
    let command = tmux.script(
        "trap '' HUP; (while [ ! -e \"$2\" ]; do sleep 0.02; done) </dev/null >/dev/null 2>&1 & \
         echo $$ >\"$1\"; while [ ! -e \"$1.end\" ]; do sleep 0.02; done",
        &[&marker],
    );
    let nonce = generation::nonce(&published.generation).unwrap();
    let (session, pane) =
        session::create(&tmux.server, &name, nonce, &fixture.dir, &command).unwrap();
    tmux.wait_pid(&marker);
    let (web, ssh) = names();
    let path = evidence::leg_path(&published.generation, &web);
    for dir in [
        path.parent().unwrap().parent().unwrap(),
        path.parent().unwrap(),
    ] {
        crate::runtime::test_fixture::private_dir(dir);
    }
    let binding = bind(&published, &path);
    pane::record(&tmux.server, &System, session, pane, &binding, &fixture.ctx).unwrap();
    activate_for(&published, &fixture, Probe::Unknown);
    fs::write(marker.with_extension("end"), "").unwrap();
    tmux.wait_dead(session, pane);

    let controller = scene(&fixture, &tmux.server, &name);
    let held = controller.lock().unwrap();
    let view = leg(&published, &web, &ssh);
    let result = held.retire(view).map(drop);
    assert!(
        matches!(result, Err(Error::Stop(StopError::GroupRemains))),
        "{result:?}"
    );
    // It was left alone, so nothing says that a replacement began.
    assert!(!view.runtime().join(record::FILE).exists());
}

#[test]
fn a_generation_that_is_stopping_replaces_nothing() {
    let pair = Pair::new("replace-stopping");
    let controller = pair.controller();
    let mut state = read_control(&pair.published, &pair.fixture.ctx).unwrap();
    (state.phase, state.desired) = (Phase::Stopping, Desired::Stopped);
    let Published { generation, digest } = &pair.published;
    control::write(generation, *digest, &state, &pair.fixture.ctx).unwrap();
    let (web, ssh) = names();
    let held = controller.lock().unwrap();
    assert!(held.retire(leg(&pair.published, &web, &ssh)).is_err());
    assert!(System.signalable(pair.pid));
}

/// Shows a process without a terminal the first times, as between tmux's fork and
/// the moment when the child has made the pane's terminal its own.
struct Early(std::cell::Cell<u32>);

impl ProcessTable for Early {
    fn scan(&self) -> Result<Vec<process::Process>, process::ScanError> {
        System.scan()
    }

    fn inspect(&self, pid: u32) -> Result<Option<process::Process>, process::ScanError> {
        let mut found = System.inspect(pid)?;
        if self.0.get() > 0 {
            self.0.set(self.0.get() - 1);
            if let Some(process) = &mut found {
                process.tty = None;
            }
        }
        Ok(found)
    }

    fn signalable(&self, pid: u32) -> bool {
        System.signalable(pid)
    }
}

#[test]
fn a_successor_without_its_terminal_yet_is_looked_at_again() {
    let pair = Pair::new("replace-early");
    let controller = pair.controller();
    let (web, ssh) = names();
    let view = leg(&pair.published, &web, &ssh);
    let held = controller.lock().unwrap();
    let retired = held.retire(view).unwrap();
    let marker = pair.fixture.dir.join("successor");
    let command = pair.tmux.waiter(&marker);
    let table = Early(std::cell::Cell::new(3));
    held.relaunch_with(view, retired, &[], &command, &table)
        .unwrap();
    assert_eq!(table.0.get(), 0);
    assert_eq!(
        pair.evidence("web").leader.get(),
        pair.tmux.wait_pid(&marker)
    );
}
