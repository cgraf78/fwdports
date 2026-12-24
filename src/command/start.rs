//! The foreground start transaction. Nothing launches until every leg is
//! validated, and the pending pointer owns rollback until it becomes active.

use super::*;
use crate::cli::{ConfigEnv, ConfigPaths, StartOptions};
use crate::config::{self, FailurePolicy, Record, ResolvedProfile};
use crate::controller::report::{self, Degradation, Waiting};
use crate::controller::{Locked, Recovery, Status};
use crate::driver::ettun::traffic;
use crate::driver::listeners::{self, Preflight, Tools};
use crate::driver::{self, Commands, et, ports, ssh};
use crate::fileio;
use crate::process::System;
use crate::runtime::control::{self, Control, Desired, Phase, Probe};
use crate::runtime::pointer::Published;
use crate::snapshot::{self, SnapshotKind, SnapshotRequest};
use crate::tmux::{SessionId, evidence, pane, session};
use std::collections::BTreeMap;

pub(super) fn run(options: &StartOptions) -> Result<u8, Error> {
    let (paths, desired) = read_config(options.config.as_deref(), |file| {
        config::resolve(file, &options.profile.to_string_lossy())
    })?;
    // Pure manifest errors cannot be repaired by stopping an active
    // generation. Only actual bind checks wait until after cutover.
    if legs(&desired.records).next().is_none() {
        return Err(Error::failure("selected profile has no legs"));
    }
    driver::ports::validate_profile_ports(&desired.records).map_err(Error::failure)?;
    let target = options
        .target
        .as_deref()
        .filter(|t| !t.is_empty())
        .map(|t| {
            t.to_str()
                .filter(|t| generation::is_safe_target(t))
                .ok_or_else(|| Error::failure(crate::runtime::RuntimeError::UnsafeTarget))
        })
        .transpose()?;
    let root = root::init_current().map_err(Error::failure)?;
    let env = Environment::new()?;
    let server = env.server(&root, true)?;
    let ctl = env.controller(&root, &server);
    let start = Start {
        ctl: &ctl,
        paths: &paths,
        desired: &desired,
        target,
        commands: Commands::from_env(),
        ettun: ettun::dependencies::Commands::from_env(),
        tools: Tools::from_env(ctl.trust),
    };
    let locked = ctl.lock()?;
    let outcome = start.perform(&locked, options.force);
    let released = locked.release();
    let outcome = outcome?;
    released?;
    print!("{outcome}");
    Ok(0)
}

/// Both startup and route lookup resolve records from one trusted private
/// snapshot. Discard it before any runtime state can be opened.
pub(super) fn read_config<T>(
    file: Option<&Path>,
    resolve: impl FnOnce(&Path) -> Result<T, config::ConfigError>,
) -> Result<(ConfigPaths, T), Error> {
    let home = std::env::var_os("HOME");
    let xdg = std::env::var_os("XDG_CONFIG_HOME");
    let paths = ConfigPaths::resolve(
        file,
        ConfigEnv {
            home: home.as_deref(),
            xdg_config_home: xdg.as_deref(),
        },
    )
    .map_err(Error::failure)?;
    let anchor = paths.file.parent().filter(|p| p.is_dir()).ok_or_else(|| {
        Error::failure(format_args!(
            "config parent is unavailable: {}",
            paths.file.display()
        ))
    })?;
    let workspace = Scratch(
        fileio::create_private_dir(&std::env::temp_dir().join("fwdports-desired."))
            .map_err(Error::failure)?,
    );
    let copied = workspace.0.join("tunnels.conf");
    snapshot::snapshot_trusted_file(
        &SnapshotRequest {
            source: &paths.file,
            destination: &copied,
            anchor,
            allowed_root: Some(&paths.allowed_root),
            kind: SnapshotKind::File,
        },
        &TrustContext::current(),
    )
    .map_err(Error::failure)?;
    Ok((paths, resolve(&copied).map_err(Error::failure)?))
}

/// Why the active generation is left alone although not every leg works, or
/// `None` if every leg does.
fn kept(waiting: &Waiting) -> Option<String> {
    let mut reasons = Vec::new();
    if !waiting.restarting.is_empty() {
        let legs: Vec<_> = waiting.restarting.iter().map(Identifier::as_str).collect();
        reasons.push(format!(
            "restarting by itself: {}\n\
             fwdports: `attach` shows why; `start --force` rebuilds every leg",
            legs.join(", ")
        ));
    }
    if !waiting.silent.is_empty() {
        let legs: Vec<_> = waiting
            .silent
            .iter()
            .map(|(leg, seconds)| format!("{leg} (for {})", traffic::span(*seconds)))
            .collect();
        reasons.push(format!(
            "no answer through: {}\n\
             fwdports: a tunnel resumes by itself when the network returns, and a large \
             upload can delay its answer; `start --force` rebuilds every leg",
            legs.join(", ")
        ));
    }
    (!reasons.is_empty()).then(|| reasons.join("\nfwdports: "))
}

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Start<'a> {
    ctl: &'a Controller<'a, DriverOps>,
    paths: &'a ConfigPaths,
    desired: &'a ResolvedProfile,
    target: Option<&'a str>,
    commands: Commands,
    ettun: ettun::dependencies::Commands,
    tools: Tools,
}

impl Start<'_> {
    fn perform(&self, locked: &Locked<'_, '_, DriverOps>, force: bool) -> Result<String, Error> {
        let Controller {
            root,
            trust,
            server,
            session_name,
            ..
        } = self.ctl;
        let mut preflighted = false;
        if force {
            if let Err(error) = self.preflight() {
                // A failed replacement cannot authorize forced teardown. It
                // must still finish an authenticated stop or pending rollback
                // committed by an earlier invocation.
                locked.recover()?;
                return Err(error);
            }
            preflighted = true;
            locked.force_reset(&self.desired.records, &self.tools)?;
        }
        if locked.recover()? == Recovery::UnownedSession {
            return Err(Error::failure(format_args!(
                "an unowned tmux session named {session_name} already exists"
            )));
        }
        let canonical = self.desired.to_canonical();
        if entry_exists(&root.join(PointerKind::Active.as_str()))? {
            let active = pointer::read(root, PointerKind::Active, trust).map_err(Error::state)?;
            if !self.matches(&active, &canonical)? {
                return Err(Error::failure(
                    "a different profile or driver is already running; use --force",
                ));
            }
            let mut state = self.ctl.status()?;
            let profile = &self.desired.name;
            let mut waiting = Waiting::default();
            if state == Status::Degraded {
                if let Degradation::Passing(legs) = report::degradation(&active)? {
                    state = legs.state();
                    waiting = legs;
                }
            } else if matches!(state, Status::Healthy | Status::LiveUnverified) {
                // The controller may not have noticed yet.
                waiting = report::waiting(&active)?;
                if state == Status::Healthy {
                    state = waiting.state();
                } else if waiting.answered()
                    && matches!(report::degradation(&active)?, Degradation::Passing(_))
                {
                    state = Status::Healthy;
                }
            }
            if let Some(reason) = kept(&waiting) {
                let summary = self.summary(&active, &canonical)?;
                return Ok(format!(
                    "fwdports: profile {profile} keeps running; {reason}\n{summary}"
                ));
            }
            match state {
                Status::Healthy | Status::LiveUnverified => {
                    let summary = self.summary(&active, &canonical)?;
                    return Ok(format!(
                        "fwdports: profile {profile} is already running ({})\n{summary}",
                        state.as_str()
                    ));
                }
                Status::Degraded if self.preserve_degraded() => {
                    let summary = self.summary(&active, &canonical)?;
                    return Ok(format!(
                        "fwdports: profile {profile} is degraded and preserved\n{summary}"
                    ));
                }
                Status::Degraded | Status::Down | Status::ControllerDown | Status::Stopping => {
                    if !preflighted {
                        self.preflight()?;
                        preflighted = true;
                    }
                    if state == Status::Degraded {
                        println!("fwdports: repairing degraded profile {profile}");
                    } else {
                        println!(
                            "fwdports: repairing profile {profile} from {}",
                            state.as_str()
                        );
                    }
                    locked.stop_generation(PointerKind::Active, &active)?;
                }
                _ => return Err(Error::silent(74)),
            }
        }
        if session::named_exists(server, session_name) {
            return Err(Error::failure(format_args!(
                "an unowned tmux session named {session_name} already exists"
            )));
        }
        if !preflighted {
            self.preflight()?;
        }
        let summary = self.activate(locked, &canonical)?;
        Ok(format!(
            "fwdports: started profile {}\n{summary}",
            self.desired.name
        ))
    }

    fn activate(
        &self,
        locked: &Locked<'_, '_, DriverOps>,
        canonical: &str,
    ) -> Result<String, Error> {
        let Controller { root, trust, .. } = self.ctl;
        let generation =
            generation::create(root, canonical, self.target, trust).map_err(Error::failure)?;
        let digest = generation::manifest_digest(&generation, trust).map_err(Error::state)?;
        let published = Published { generation, digest };
        let pending = || {
            let program = runner::pin(&published.generation).map_err(Error::failure)?;
            control::write(
                &published.generation,
                digest,
                &Control {
                    phase: Phase::Preparing,
                    desired: Desired::Running,
                    controller_pid: None,
                    controller_start: None,
                    probe: Probe::Unknown,
                },
                trust,
            )
            .map_err(Error::state)?;
            pointer::publish(
                root,
                PointerKind::Pending,
                &published.generation,
                digest,
                trust,
            )
            .map_err(Error::state)?;
            Ok(program)
        };
        let program = match pending() {
            Ok(program) => program,
            Err(error) => {
                let _ = generation::remove(root, &published.generation, digest, trust);
                return Err(error);
            }
        };
        let result = (|| {
            let session = self.launch(&published, &program)?;
            let ready = self.controller(&published, session)?;
            control::write(
                &published.generation,
                digest,
                &Control {
                    phase: Phase::Running,
                    desired: Desired::Running,
                    controller_pid: Some(ready.pid),
                    controller_start: Some(ready.start),
                    probe: Probe::Unknown,
                },
                trust,
            )
            .map_err(Error::state)?;
            let summary = self.summary(&published, canonical)?;
            pointer::publish(
                root,
                PointerKind::Active,
                &published.generation,
                digest,
                trust,
            )
            .map_err(Error::state)?;
            Ok(summary)
        })();
        match result {
            Ok(summary) => {
                // Once active is published, recovery can safely resolve a
                // leftover pending pointer without stopping the live generation.
                pointer::remove(
                    root,
                    PointerKind::Pending,
                    &published.generation,
                    digest,
                    trust,
                )
                .map_err(Error::state)?;
                Ok(summary)
            }
            Err(error) => {
                if let Err(rollback) = locked.stop_generation(PointerKind::Pending, &published) {
                    eprintln!("fwdports: candidate rollback: {rollback}");
                }
                Err(error)
            }
        }
    }

    fn preflight(&self) -> Result<(), Error> {
        let trust = self.ctl.trust;
        let records = &self.desired.records;
        for (leg, driver) in self.legs() {
            match driver.as_str() {
                driver::SSH | driver::AUTOSSH => {
                    ssh::prepare::check_dependencies(records, leg, &self.commands, trust)
                        .map_err(Error::failure)?
                }
                driver::ET => et::prepare::check_dependencies(records, leg, &self.commands, trust)
                    .map_err(Error::failure)?,
                driver::ETTUN => ettun::prepare::check_dependencies(
                    self.ettun_request(leg),
                    &self.ettun,
                    &self.commands,
                    trust,
                )
                .map_err(Error::failure)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn launch(&self, published: &Published, program: &Path) -> Result<SessionId, Error> {
        let Controller {
            root,
            trust,
            server,
            session_name,
            ..
        } = self.ctl;
        let nonce = generation::nonce(&published.generation).ok_or_else(|| Error::silent(74))?;
        let mut prepared = Vec::new();
        let mut snapshots = BTreeMap::new();
        let runtime_root = published.generation.join(evidence::LEGS_DIR);
        private_directory(&runtime_root, trust)?;
        // Any forced teardown and repair stop have already run, so the
        // ports now belong to whatever will hold them at bind time. One
        // stock macOS lsof answers for every leg instead of one per port
        // (about 0.2 s each). It is advice only: anything but a silent
        // no-match leaves each leg on its own per-port checks, and a
        // covered port still gets its loopback check at prepare time.
        let clear = if self
            .legs()
            .any(|(_, driver)| driver::is_builtin(driver.as_str()))
        {
            listeners::clear_batch(ports::local_forwards(&self.desired.records), &self.tools)
        } else {
            None
        };
        let check = Preflight {
            tools: &self.tools,
            clear: clear.as_ref(),
        };
        for (leg, driver) in self.legs() {
            let view = DriverLeg {
                published,
                leg,
                driver,
            };
            let runtime = view.runtime();
            private_directory(&runtime, trust)?;
            let argv = if let Some(kind) = self.prepare_builtin(view, &runtime, check)? {
                let path = runner::publish(program, &runtime, kind).map_err(Error::failure)?;
                runner::launch_argv(&path).into()
            } else {
                if !snapshots.contains_key(driver.as_str()) {
                    let snapshot = external::snapshot(
                        &self.paths.root,
                        driver,
                        &published.generation,
                        Some(&self.paths.allowed_root),
                        trust,
                    )
                    .map_err(Error::failure)?;
                    snapshots.insert(driver.as_str(), snapshot);
                }
                if !operation(view, external::Operation::Validate, Stdio::inherit())
                    .map_err(Error::failure)?
                    .success()
                {
                    return Err(Error::silent(1));
                }
                let mut argv = internal_argv(root, published, EXTERNAL_MODE);
                argv.extend([leg.as_str().into(), driver.as_str().into()]);
                argv
            };
            prepared.push((view, runtime, argv));
        }
        for (view, runtime, _) in &prepared {
            if view.driver.as_str() == driver::ETTUN {
                let status = ettun::prepare::interactive(&view.manifest(), view.leg, runtime)
                    .map_err(Error::failure)?;
                if let Some(status) = status.filter(|status| !status.success()) {
                    return Err(Error::silent(status_code(status)));
                }
            } else if !driver::is_builtin(view.driver.as_str())
                && !operation(*view, external::Operation::Prepare, Stdio::inherit())
                    .map_err(Error::failure)?
                    .success()
            {
                return Err(Error::silent(1));
            }
        }
        let mut owned = None;
        let result = (|| {
            for (view, runtime, argv) in &prepared {
                let (session, transport) = match owned {
                    Some(id) => (
                        id,
                        session::split_transport(server, id, nonce, runtime, argv)
                            .map_err(Error::failure)?,
                    ),
                    None => {
                        let pair =
                            session::create_transport(server, session_name, nonce, runtime, argv)
                                .map_err(Error::failure)?;
                        owned = Some(pair.0);
                        pair
                    }
                };
                let pane_id = transport
                    .configure(view.leg, view.driver)
                    .map_err(Error::failure)?;
                pane::record(
                    server,
                    &System,
                    session,
                    pane_id,
                    &evidence::Binding {
                        generation: &published.generation,
                        digest: published.digest,
                        path: &evidence::leg_path(&published.generation, view.leg),
                    },
                    trust,
                )
                .map_err(Error::failure)?;
            }
            owned.ok_or_else(|| Error::failure("selected profile has no legs"))
        })();
        // A pane may have been created before evidence could be recorded.
        // Abort only this start's verified session in that window.
        if result.is_err() {
            if let Some(id) = owned {
                let _ = session::abort_created(server, id, nonce);
            }
        }
        result
    }

    fn controller(
        &self,
        published: &Published,
        session: SessionId,
    ) -> Result<controller::Ready, Error> {
        let Controller {
            root,
            trust,
            server,
            ..
        } = self.ctl;
        let nonce = generation::nonce(&published.generation).ok_or_else(|| Error::silent(74))?;
        let argv = internal_argv(root, published, CONTROLLER_MODE);
        let pane_id =
            session::create_control_window(server, session, nonce, &published.generation, &argv)
                .map_err(Error::failure)?;
        if let Err(error) = pane::record(
            server,
            &System,
            session,
            pane_id,
            &evidence::Binding {
                generation: &published.generation,
                digest: published.digest,
                path: &evidence::controller_path(&published.generation),
            },
            trust,
        ) {
            let _ = session::abort_created(server, session, nonce);
            return Err(Error::failure(error));
        }
        Ok(controller::wait_ready(server, published, trust)?)
    }

    fn prepare_builtin(
        &self,
        leg: DriverLeg<'_>,
        runtime: &Path,
        check: Preflight<'_>,
    ) -> Result<Option<runner::Kind>, Error> {
        let ctx = self.ctl.trust;
        let records = &self.desired.records;
        Ok(Some(match leg.driver.as_str() {
            driver::SSH | driver::AUTOSSH => {
                ssh::prepare::prepare(
                    records,
                    leg.leg,
                    runtime,
                    self.target,
                    &self.commands,
                    ctx,
                    check,
                )
                .map_err(Error::failure)?;
                if leg.driver.as_str() == driver::SSH {
                    runner::Kind::Ssh
                } else {
                    runner::Kind::Autossh
                }
            }
            driver::ET => {
                et::prepare::prepare(
                    records,
                    leg.leg,
                    runtime,
                    self.target,
                    &self.commands,
                    ctx,
                    check,
                )
                .map_err(Error::failure)?;
                runner::Kind::Et
            }
            driver::ETTUN => {
                let prepared = ettun::prepare::prepare(
                    self.ettun_request(leg.leg),
                    &leg.published.digest,
                    runtime,
                    &self.ettun,
                    &self.commands,
                    ctx,
                    check,
                )
                .map_err(Error::failure)?;
                runner::Kind::Ettun {
                    stock_et: prepared.stock_et(),
                }
            }
            _ => return Ok(None),
        }))
    }

    fn ettun_request<'a>(&'a self, leg: &'a Identifier) -> ettun::prepare::Request<'a> {
        ettun::prepare::Request {
            records: &self.desired.records,
            leg,
            override_host: self.target,
        }
    }

    fn legs(&self) -> impl Iterator<Item = (&Identifier, &Identifier)> {
        legs(&self.desired.records)
    }

    fn preserve_degraded(&self) -> bool {
        self.legs().next().is_some()
            && self.legs().all(|(leg, _)| {
                self.desired.records.iter().rev().find_map(|r| match r {
                    Record::Failure { leg: name, policy } if name == leg => Some(*policy),
                    _ => None,
                }) == Some(FailurePolicy::Preserve)
            })
    }

    fn matches(&self, active: &Published, canonical: &str) -> Result<bool, Error> {
        if !self.manifest_matches(active, canonical)? {
            return Ok(false);
        }
        for (_, driver) in self
            .legs()
            .filter(|(_, driver)| !driver::is_builtin(driver.as_str()))
        {
            if !external::matches_source(
                &active.generation,
                &self.paths.root,
                driver,
                Some(&self.paths.allowed_root),
                self.ctl.trust,
            )
            .unwrap_or(false)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn manifest_matches(&self, active: &Published, canonical: &str) -> Result<bool, Error> {
        if generation::manifest_digest(&active.generation, self.ctl.trust).map_err(Error::state)?
            != active.digest
        {
            return Err(Error::new(74, "generation manifest changed"));
        }
        let bytes =
            crate::runtime::read_regular(&active.generation.join(generation::MANIFEST_FILE))
                .map_err(|err| Error::new(74, io::Error::from(err)))?;
        if crate::digest::sha256(&bytes) != active.digest {
            return Err(Error::new(74, "generation manifest changed"));
        }
        let mut fields = bytes.splitn(4, |b| *b == b'\n');
        let target = fields
            .nth(2)
            .and_then(|line| line.strip_prefix(b"target\t"));
        let records = fields.next();
        Ok(target == Some(self.target.unwrap_or("none").as_bytes())
            && records
                == canonical
                    .split_once('\n')
                    .map(|(_, records)| records.as_bytes()))
    }

    fn summary(&self, active: &Published, canonical: &str) -> Result<String, Error> {
        use std::fmt::Write as _;
        if !self.manifest_matches(active, canonical)? {
            return Err(Error::new(74, "generation manifest changed before summary"));
        }
        let mut report = "fwdports: forwards\n".to_owned();
        for record in &self.desired.records {
            let Record::Set { leg, key, value } = record else {
                continue;
            };
            let direction = match key.as_str() {
                driver::keys::LOCAL_FORWARD => "local",
                driver::keys::REMOTE_FORWARD => "remote",
                _ => continue,
            };
            let driver = driver::driver(&self.desired.records, leg)
                .ok_or_else(|| Error::new(74, "forward refers to an unknown leg"))?;
            let _ = writeln!(report, "  {leg} [{driver}] {direction} {value}");
        }
        if report == "fwdports: forwards\n" {
            report.push_str("  no standard forwards declared\n");
        }
        Ok(report)
    }
}

fn legs(records: &[Record]) -> impl Iterator<Item = (&Identifier, &Identifier)> {
    records.iter().filter_map(|record| match record {
        Record::Leg { leg, driver } => Some((leg, driver)),
        _ => None,
    })
}
