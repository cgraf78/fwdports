//! ET client resolution tests, porting `test/et-driver-test`'s
//! `resolve_case` and `compatibility_case`, and the fixture the ET
//! modules' tests share.

use super::*;
use crate::config::{Check, CheckKind, Identifier, Port, Record, Value};
use crate::driver::tests::{Bin, chmod};
use std::fs;

pub(crate) fn id(text: &str) -> Identifier {
    Identifier::parse(text).unwrap()
}

pub(crate) fn set(key: &str, value: &str) -> Record {
    Record::Set {
        leg: id("edge"),
        key: id(key),
        value: Value::parse(value).unwrap(),
    }
}

pub(crate) fn check(host: &str, port: u16) -> Record {
    Record::Check(Check {
        leg: id("edge"),
        kind: CheckKind::Loopback,
        host: Value::parse(host).unwrap(),
        port: Port::parse(&port.to_string()).unwrap(),
        label: id("edge"),
    })
}

/// Bash's `write_et_manifest`: an `et` leg named `edge` with a server
/// port, one forward each way, and the check its local forward needs,
/// bound at `local_port`.
pub(crate) fn records(local_port: u16) -> Vec<Record> {
    vec![
        Record::Leg {
            leg: id("edge"),
            driver: id("et"),
        },
        set("host", "shell.example.com"),
        set("port", "2202"),
        set(
            "local-forward",
            &format!("127.0.0.1:{local_port}:127.0.0.1:8080"),
        ),
        set("remote-forward", "127.0.0.1:19090:127.0.0.1:9090"),
        check("127.0.0.1", local_port),
    ]
}

/// Another `et` leg, `other`, whose records must never leak into
/// `edge`'s: its own host and server port, forwards bound at `port`, and
/// a key the ET driver does not know.
pub(crate) fn other_leg(port: u16) -> Vec<Record> {
    let set = |key: &str, value: &str| Record::Set {
        leg: id("other"),
        key: id(key),
        value: Value::parse(value).unwrap(),
    };
    vec![
        Record::Leg {
            leg: id("other"),
            driver: id("et"),
        },
        set("host", "other.example.com"),
        set("port", "2299"),
        set("local-forward", &format!("127.0.0.1:{port}:127.0.0.1:80")),
        set("remote-forward", "127.0.0.1:19091:127.0.0.1:91"),
        set("identity-file", "/tmp/id"),
    ]
}

/// The routed fixture's view of the destination alias: it jumps through
/// `jump`.
pub(crate) const TARGET: &str =
    "hostname gateway.example.net\nuser example\nport 22\nproxyjump jump\n";

/// The routed fixture's view of the jump alias.
pub(crate) const JUMP: &str = "hostname jump.example.net\nuser jumper\nport 22\n";

/// The routed fixture's view of the jump endpoint the alias expands to,
/// which differs from the alias's, so a gate bound to the wrong one of
/// the two is caught.
pub(crate) const JUMP_ENDPOINT: &str =
    "hostname jump.example.net\nuser jumper\nport 22\nhostkeyalias jump-endpoint\n";

/// A fixture with a fake ET client and a fake OpenSSH whose `ssh -G`
/// prints, for the last argument that names a file in `config/`, that
/// file, and otherwise `effective`. The value after `-J` is not a
/// destination: as real OpenSSH does, it replaces the file's
/// `proxyjump`. Every `-G` call's arguments are appended to `ssh-log`,
/// and any other call to `launches`.
pub(crate) struct Fakes {
    pub bin: Bin,
    pub et: PathBuf,
    pub ssh: PathBuf,
}

impl Fakes {
    pub fn new(name: &str) -> Self {
        let bin = Bin::new(name);
        let root = bin.root.display().to_string();
        fs::create_dir(bin.root.join("config")).unwrap();
        fs::write(
            bin.root.join("effective"),
            "hostname shell.example.com\nuser example\nport 22\nforwardagent no\n",
        )
        .unwrap();
        let ssh = bin.script(
            "ssh",
            &format!(
                "case $1 in\n\
                 -V) echo 'OpenSSH_9.9p1 test' >&2 ;;\n\
                 -G) cfg='{root}/effective'; jump=; prev=\n\
                     for a; do\n\
                       if [ \"$prev\" = -J ]; then jump=$a\n\
                       elif [ -f '{root}/config/'\"$a\" ]; then cfg='{root}/config/'\"$a\"; fi\n\
                       prev=$a\n\
                     done\n\
                     printf '%s\\n' \"$@\" >>'{root}/ssh-log'\n\
                     if [ -n \"$jump\" ]; then\n\
                       grep -v '^proxyjump ' \"$cfg\"; echo \"proxyjump $jump\"\n\
                     else cat \"$cfg\"; fi ;;\n\
                 *) echo \"$*\" >>'{root}/launches' ;;\n\
                 esac\n"
            ),
        );
        let et = bin.root.join("et");
        let fakes = Self { bin, et, ssh };
        fakes.write_et("et version 7.0.0", &CAPABILITIES);
        fakes
    }

    /// Rewrite the fake ET to answer `--version` with `version` and
    /// `--help` with `capabilities`, one per line. A launch, which starts
    /// with `--no-terminal`, creates `et-ran`.
    pub fn write_et(&self, version: &str, capabilities: &[&str]) {
        let help: String = capabilities.iter().flat_map(|c| ["  ", c, "\n"]).collect();
        let root = self.bin.root.display();
        let _ = fs::remove_file(&self.et);
        self.bin.script(
            "et",
            &format!(
                "case $1 in\n\
                 --version) printf '%s\\n' '{version}' ;;\n\
                 --help) printf '%s' '{help}' ;;\n\
                 --no-terminal) : >'{root}/et-ran' ;;\n\
                 esac\n"
            ),
        );
    }

    /// A fixture whose destination alias `edge-alias` jumps through
    /// `jump`, mapped as Bash's fixture mapped them: the alias and the
    /// destination with its user (`example@edge-alias`) print [`TARGET`],
    /// the jump alias [`JUMP`], and its endpoint [`JUMP_ENDPOINT`].
    pub fn routed(name: &str) -> Self {
        let fakes = Self::new(name);
        fakes.configure("edge-alias", TARGET);
        fakes.configure("example@edge-alias", TARGET);
        fakes.configure("jump", JUMP);
        fakes.configure("jumper@jump.example.net", JUMP_ENDPOINT);
        fakes
    }

    /// Make `ssh -G` print `text` when its arguments include `name`.
    pub fn configure(&self, name: &str, text: &str) {
        fs::write(self.bin.root.join("config").join(name), text).unwrap();
    }

    /// Make `ssh -G` print `text` when no configured name matches.
    pub fn set_effective(&self, text: &str) {
        fs::write(self.bin.root.join("effective"), text).unwrap();
    }

    pub fn commands(&self) -> crate::driver::Commands {
        crate::driver::Commands {
            ssh: Some(self.ssh.clone().into_os_string()),
            autossh: "autossh".into(),
            et: self.et.clone().into_os_string(),
        }
    }

    pub fn resolve(&self) -> Result<Et, ResolveError> {
        resolve(self.et.as_os_str(), &self.bin.ctx)
    }

    /// A new private runtime directory.
    pub fn runtime(&self, name: &str) -> PathBuf {
        let runtime = self.bin.root.join(name);
        fs::create_dir(&runtime).unwrap();
        chmod(&runtime, 0o700);
        runtime
    }
}

#[test]
fn a_supported_client_is_recorded() {
    let fakes = Fakes::new("et-resolve");
    let et = fakes.resolve().unwrap();
    assert_eq!(et.path(), fakes.et);
    assert_eq!(et.version(), "7.0.0");
    let digest = crate::digest::sha256_file(&fakes.et).unwrap().to_hex();
    let identity = FileIdentity::lstat(&fakes.et).unwrap().record();
    let want = format!(
        "path\t{}\nidentity\t{identity}\ndigest\t{digest}\nversion\t7.0.0\n",
        fakes.et.display()
    );
    assert_eq!(String::from_utf8(et.record()).unwrap(), want);
}

#[test]
fn the_record_is_published_private() {
    use std::os::unix::fs::PermissionsExt;
    let fakes = Fakes::new("et-resolve-publish");
    let et = fakes.resolve().unwrap();
    let out = fakes.bin.root.join("et-source");
    et.publish(&out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), et.record());
    let mode = fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn newer_stable_releases_are_accepted() {
    let fakes = Fakes::new("et-compatible");
    for version in [
        "7.0.0+1",
        "7.0.1",
        "7.1.0",
        "8.0.0",
        "10.0.0",
        "7.0.0+build.2-x",
        "123456789012345678901.0.0",
    ] {
        fakes.write_et(&format!("et version {version}"), &CAPABILITIES);
        let et = fakes
            .resolve()
            .unwrap_or_else(|err| panic!("{version}: {err}"));
        assert_eq!(et.version(), version);
    }
}

#[test]
fn a_release_before_7_is_refused_with_the_minimum() {
    let fakes = Fakes::new("et-too-old");
    for major in 0..=6 {
        let version = format!("{major}.2.9");
        fakes.write_et(&format!("et version {version}"), &CAPABILITIES);
        let err = fakes.resolve().unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("ET 7.0.0 or newer is required (found {version})")
        );
    }
}

#[test]
fn version_output_other_than_one_release_is_unrecognized() {
    let fakes = Fakes::new("et-version-shape");
    for text in [
        "et version 7.0.0.1",
        "et version 7.1.0-rc.1",
        "et version 07.0.0",
        "et version 7.00.0",
        "et version 7.0",
        "et version 7.0.0+",
        "et version 7.0.0+a..b",
        "et version 7.0.0+a_b",
        "et version 7.0.0 ",
        "et version7.0.0",
        "etversion 7.0.0",
        "ET version 7.0.0",
        "x et version 7.0.0",
        "",
    ] {
        fakes.write_et(text, &CAPABILITIES);
        let err = fakes.resolve().unwrap_err();
        assert!(
            matches!(err, ResolveError::UnrecognizedVersion),
            "{text:?}: {err:?}"
        );
        assert_eq!(
            err.to_string(),
            "unrecognized Eternal Terminal version output"
        );
    }
}

#[test]
fn version_whitespace_is_any_posix_space() {
    // Bash's `[[:space:]]+` matched tabs and even newlines between words.
    let fakes = Fakes::new("et-version-space");
    fakes.bin.script(
        "et",
        "case $1 in\n\
         --version) printf 'et\\tversion\\n 7.0.0\\n\\n' ;;\n\
         --help) printf '%s\\n' --port --tunnel --reversetunnel --jumphost --logdir --logtostdout --no-terminal --telemetry ;;\n\
         esac\n",
    );
    assert_eq!(fakes.resolve().unwrap().version(), "7.0.0");
    for spaces in [r"\v", r"\f", r"\r"] {
        fakes.bin.script(
            "et",
            &format!(
                "case $1 in\n\
                 --version) printf 'et{spaces}version{spaces}7.0.0\\n' ;;\n\
                 --help) printf '%s\\n' --port --tunnel --reversetunnel --jumphost --logdir --logtostdout --no-terminal --telemetry ;;\n\
                 esac\n"
            ),
        );
        assert_eq!(fakes.resolve().unwrap().version(), "7.0.0", "{spaces}");
    }
}

#[test]
fn a_version_on_stderr_is_read() {
    let fakes = Fakes::new("et-version-stderr");
    fakes.bin.script(
        "et",
        "case $1 in\n\
         --version) echo 'et version 7.2.0' >&2 ;;\n\
         --help) printf '%s\\n' --port --tunnel --reversetunnel --jumphost --logdir --logtostdout --no-terminal --telemetry >&2 ;;\n\
         esac\n",
    );
    assert_eq!(fakes.resolve().unwrap().version(), "7.2.0");
}

#[test]
fn each_missing_capability_is_named() {
    let fakes = Fakes::new("et-capability");
    for missing in CAPABILITIES {
        let rest: Vec<&str> = CAPABILITIES.into_iter().filter(|c| *c != missing).collect();
        fakes.write_et("et version 8.0.0", &rest);
        let err = fakes.resolve().unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("Eternal Terminal lacks required option {missing}")
        );
    }
}

#[test]
fn a_failing_version_query_is_reported() {
    let fakes = Fakes::new("et-version-fails");
    fakes.bin.script("et", "echo 'et version 7.0.0'; exit 1\n");
    let err = fakes.resolve().unwrap_err();
    assert_eq!(err.to_string(), "cannot query Eternal Terminal version");
}

#[test]
fn a_failing_help_query_is_reported() {
    let fakes = Fakes::new("et-help-fails");
    fakes.bin.script(
        "et",
        "case $1 in --version) echo 'et version 7.0.0' ;; *) exit 2 ;; esac\n",
    );
    let err = fakes.resolve().unwrap_err();
    assert_eq!(
        err.to_string(),
        "cannot query Eternal Terminal capabilities"
    );
}

#[test]
fn an_untrusted_client_is_refused_before_it_runs() {
    let fakes = Fakes::new("et-untrusted");
    chmod(&fakes.et, 0o720);
    let err = fakes.resolve().unwrap_err();
    assert_eq!(
        err.to_string(),
        "Eternal Terminal executable is group/other writable"
    );
}

#[test]
fn a_missing_client_names_the_request() {
    let fakes = Fakes::new("et-missing");
    let missing = fakes.bin.root.join("nowhere");
    let err = resolve(missing.as_os_str(), &fakes.bin.ctx).unwrap_err();
    assert!(matches!(err, ResolveError::Unavailable(..)), "{err:?}");
    let prefix = format!(
        "Eternal Terminal executable is not available: {}: ",
        missing.display()
    );
    assert!(err.to_string().starts_with(&prefix), "{err}");
}

#[test]
fn the_command_comes_from_the_environment() {
    crate::isolated_test!(the_command_comes_from_the_environment, {
        // SAFETY: the isolated child runs this one test on one thread.
        unsafe { std::env::set_var(COMMAND_ENV, "/opt/et") };
        assert_eq!(command_from_env(), "/opt/et");
        unsafe { std::env::set_var(COMMAND_ENV, "") };
        assert_eq!(command_from_env(), DEFAULT_COMMAND);
        unsafe { std::env::remove_var(COMMAND_ENV) };
        assert_eq!(command_from_env(), DEFAULT_COMMAND);
    });
}
