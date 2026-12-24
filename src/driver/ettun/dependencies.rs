//! Resolve the ettun provider and its optional adapter before a tunnel starts.
//! A resolved executable is pinned by both file identity and contents.

use crate::digest::{self, Sha256};
use crate::driver::et;
use crate::driver::restart;
use crate::driver::{LocateError, locate, record, run_captured};
use crate::executable::{self, SearchEnv};
use crate::fileio::{self, PublishError};
use crate::snapshot::{self, SnapshotError};
use crate::trust::{FileIdentity, TrustContext};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// The provider protocol required for reverse forwards with an adapter.
pub const CONNECT_V2: &str = "connect-v2";
/// The adapter can share one transport invocation across the route.
pub const SINGLE_INVOCATION: &str = "single-invocation-v1";
/// The adapter never prompts, and exits 78 if it would have to, when
/// [`restart::UNATTENDED_ENV`] is set.
pub const UNATTENDED_RESTART: &str = "unattended-restart-v1";
/// The engine can restart a session that ended.
pub const SESSION_RESTART: &str = "session-restart-v1";
/// The engine can record whether its tunnel carries traffic.
pub const SESSION_TRAFFIC: &str = "session-traffic-v1";
/// Environment key selecting a non-default engine.
pub const ENGINE_COMMAND_ENV: &str = "FWDPORTS_ETTUN_COMMAND";
/// Environment key selecting a non-default stock ET client for ettun.
pub const ET_COMMAND_ENV: &str = "FWDPORTS_ETTUN_ET_COMMAND";
/// Bootstrap coordination is always reset rather than inherited.
pub const BOOTSTRAP_TIMEOUT_ENV: &str = "ETTUN_BOOTSTRAP_TIMEOUT";
/// The generation chooses the transport, not the invoking environment.
pub const TRANSPORT_ENV: &str = "ETTUN_TRANSPORT";
/// The generation chooses the ET executable passed to ettun.
pub const ET_ENV: &str = "ETTUN_ET";
/// The engine manages its identity itself.
pub const CLIENT_ID_ENV: &str = "ETTUN_CLIENT_ID";
/// Remote port slot agreed with the provider.
pub const SLOT_ENV: &str = "ETTUN_REMOTE_PORT_SLOT_V1";
/// Single-invocation agreement between fwdports, the adapter, and ettun.
pub const SINGLE_INVOCATION_ENV: &str = "ETTUN_TRANSPORT_SINGLE_INVOCATION_V1";

/// Turns on [`SESSION_RESTART`], and names the engine's restart record.
pub const SESSION_RESTART_ENV: &str = "ETTUN_SESSION_RESTART_V1";
/// Turns on [`SESSION_TRAFFIC`], and names the engine's traffic record.
pub const SESSION_TRAFFIC_ENV: &str = "ETTUN_SESSION_TRAFFIC_V1";

const VALIDATE: &str = "--fwdports-validate";
const CAPABILITIES: &str = "--ettun-capabilities";
const LIMIT_BYTES: usize = 4096;
const LIMIT_CAPABILITIES: usize = 32;
const LIMIT_TOKEN: usize = 64;
const LOCAL_DEPENDENCIES: [&str; 5] = ["base64", "gzip", "mkfifo", "od", "tee"];

/// Selected executables (separate from the top-level stock ET driver).
#[derive(Clone, Debug)]
pub struct Commands {
    /// The engine implementing ettun's provider contract.
    pub engine: OsString,
    /// The ET executable used if the manifest does not select an adapter.
    pub et: et::Selection,
}

impl Commands {
    /// Read the established command overrides once for the caller.
    pub fn from_env() -> Self {
        let get = |name, fallback: &str| {
            std::env::var_os(name)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| fallback.into())
        };
        Self {
            engine: get(ENGINE_COMMAND_ENV, "ettun"),
            et: et::Selection::from_env(ET_COMMAND_ENV),
        }
    }
}

/// Which executable failed resolution or changed during its probes.
#[derive(Clone, Copy, Debug)]
pub enum Source {
    /// The ettun provider.
    Engine,
    /// A manifest-selected transport adapter.
    Adapter,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Engine => "ettun executable",
            Self::Adapter => "ettun transport adapter",
        })
    }
}

/// Why a provider or adapter cannot be used for the selected route.
#[derive(Debug)]
pub enum ResolveError {
    /// The dependency could not be found or was untrusted.
    Unavailable(Source, OsString, crate::executable::ExecutableError),
    /// The path is not representable in a dependency record.
    Record(Source),
    /// The file could not be inspected.
    Identity(Source),
    /// The file owner was neither root nor this user.
    Owner(Source),
    /// Group or other users could alter the program.
    Writable(Source),
    /// The contents could not be hashed.
    Hash(Source, std::io::Error),
    /// The program changed during resolution, including while probing it.
    Changed(Source),
    /// The engine's help did not run successfully.
    Help,
    /// The help text was missing a required provider contract line.
    Contract(&'static str),
    /// A command the engine uses could not be found.
    LocalDependency(&'static str),
    /// The adapter's noninteractive validation failed.
    Validate,
    /// The adapter could not be started for validation.
    ValidateSpawn(std::io::Error),
    /// The adapter could not be started for capability discovery.
    CapabilitySpawn(std::io::Error),
    /// The adapter's capability answer is malformed.
    Capabilities,
    /// A reverse route requires an explicit capability.
    ConnectV2,
}

impl fmt::Display for ResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unavailable(source, requested, err) => {
                write!(
                    f,
                    "{source} is not available: {}: {err}",
                    requested.to_string_lossy()
                )
            }
            Self::Record(source) => write!(f, "{source} path cannot be recorded"),
            Self::Identity(source) => write!(f, "cannot identify {source}"),
            Self::Owner(Source::Adapter) | Self::Writable(Source::Adapter) => {
                f.write_str("ettun transport adapter has untrusted metadata")
            }
            Self::Owner(source) => write!(f, "{source} has an untrusted owner"),
            Self::Writable(source) => write!(f, "{source} is group/other writable"),
            Self::Hash(source, err) => write!(f, "cannot hash {source}: {err}"),
            Self::Changed(source) => write!(f, "{source} changed during resolution"),
            Self::Help => f.write_str("cannot query ettun command contract"),
            Self::Contract(text) => f.write_str(text),
            Self::LocalDependency(name) => {
                write!(f, "ettun local dependency is not available: {name}")
            }
            Self::Validate => f.write_str("ettun transport adapter dependency validation failed"),
            Self::ValidateSpawn(err) => {
                write!(
                    f,
                    "ettun transport adapter dependency validation failed: {err}"
                )
            }
            Self::CapabilitySpawn(err) => {
                write!(
                    f,
                    "cannot query ettun transport adapter capabilities: {err}"
                )
            }
            Self::Capabilities => {
                f.write_str("ettun transport adapter capability output is invalid")
            }
            Self::ConnectV2 => write!(
                f,
                "ettun transport adapter required capability is unavailable: {CONNECT_V2}"
            ),
        }
    }
}

impl std::error::Error for ResolveError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Unavailable(_, _, err) => Some(err),
            Self::Hash(_, err) | Self::ValidateSpawn(err) | Self::CapabilitySpawn(err) => Some(err),
            _ => None,
        }
    }
}

/// Identity and bytes of a trusted dependency, recorded before generation launch.
#[derive(Clone, Debug)]
pub struct Pinned {
    path: PathBuf,
    identity: FileIdentity,
    digest: Sha256,
}

impl Pinned {
    /// Publish the canonical executable path, file identity, and content digest.
    pub fn publish(&self, output: &Path) -> Result<(), PublishError> {
        let mut bytes = Vec::new();
        record::push(
            &mut bytes,
            record::PATH,
            self.path.as_os_str().as_encoded_bytes(),
        );
        record::push(
            &mut bytes,
            record::IDENTITY,
            self.identity.record().as_bytes(),
        );
        record::push(&mut bytes, record::DIGEST, self.digest.to_hex().as_bytes());
        fileio::publish_private(output, &bytes)
    }

    /// Snapshot only the exact resolved dependency. The source must still
    /// match, even though the resulting generation executes the private copy.
    pub fn snapshot(&self, output: &Path, ctx: &TrustContext) -> Result<(), SnapshotError> {
        snapshot::snapshot_pinned(&self.path, &self.identity, &self.digest, output, ctx)
    }
}

/// Capability tokens in the adapter's published order. Order is kept for
/// the source-to-snapshot comparison required by preparation.
#[derive(Debug, PartialEq, Eq)]
pub struct Capabilities(Vec<String>);

impl Capabilities {
    /// Parse an adapter answer or a generation record.
    pub fn parse(output: &[u8]) -> Result<Self, ResolveError> {
        let text =
            std::str::from_utf8(strip_newlines(output)).map_err(|_| ResolveError::Capabilities)?;
        if text.len() > LIMIT_BYTES {
            return Err(ResolveError::Capabilities);
        }
        let mut tokens = Vec::new();
        if !text.is_empty() {
            for token in text.split('\n') {
                let mut bytes = token.bytes();
                if token.len() > LIMIT_TOKEN
                    || !bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                    || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                    || tokens.len() == LIMIT_CAPABILITIES
                    || tokens.iter().any(|saved| saved == token)
                {
                    return Err(ResolveError::Capabilities);
                }
                tokens.push(token.to_owned());
            }
        }
        Ok(Self(tokens))
    }

    /// Does the adapter explicitly advertise this capability?
    pub fn has(&self, token: &str) -> bool {
        self.0.iter().any(|saved| saved == token)
    }

    /// Exact newline-delimited records read by the launch gate.
    pub fn bytes(&self) -> Vec<u8> {
        if self.0.is_empty() {
            return Vec::new();
        }
        let mut text = self.0.join("\n");
        text.push('\n');
        text.into_bytes()
    }
}

/// Match command substitution: discard only final newlines. Spaces and
/// other trailing bytes still count against the capability answer limit.
fn strip_newlines(output: &[u8]) -> &[u8] {
    let end = output
        .iter()
        .rposition(|b| *b != b'\n')
        .map_or(0, |index| index + 1);
    &output[..end]
}

/// Remove ambient values that would change transport or process ownership.
pub(super) fn scrub(command: &mut Command) -> &mut Command {
    for name in [
        ET_ENV,
        TRANSPORT_ENV,
        CLIENT_ID_ENV,
        BOOTSTRAP_TIMEOUT_ENV,
        SLOT_ENV,
        SINGLE_INVOCATION_ENV,
        SESSION_RESTART_ENV,
        SESSION_TRAFFIC_ENV,
        restart::UNATTENDED_ENV,
    ] {
        command.env_remove(name);
    }
    command
}

/// Validate an adapter and obtain its declared capabilities. An unsuccessful
/// capability query (as with older adapters) means local-only support.
pub fn probe_adapter(path: &Path) -> Result<Capabilities, ResolveError> {
    let mut check = Command::new(path);
    scrub(&mut check)
        .arg(VALIDATE)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    let status =
        crate::driver::retry_exec_busy(|| check.status()).map_err(ResolveError::ValidateSpawn)?;
    if !status.success() {
        return Err(ResolveError::Validate);
    }
    let mut query = Command::new(path);
    scrub(&mut query)
        .arg(CAPABILITIES)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    let output =
        crate::driver::retry_exec_busy(|| query.output()).map_err(ResolveError::CapabilitySpawn)?;
    if output.status.success() {
        Capabilities::parse(&output.stdout)
    } else if strip_newlines(&output.stdout).len() > LIMIT_BYTES {
        Err(ResolveError::Capabilities)
    } else {
        Ok(Capabilities(Vec::new()))
    }
}

/// Vet a configured adapter and require the reverse capability when needed.
pub fn adapter(
    requested: &OsStr,
    reverse: bool,
    ctx: &TrustContext,
) -> Result<(Pinned, Capabilities), ResolveError> {
    pin(requested, Source::Adapter, ctx, |path| {
        let capabilities = probe_adapter(path)?;
        if reverse && !capabilities.has(CONNECT_V2) {
            return Err(ResolveError::ConnectV2);
        }
        Ok(capabilities)
    })
}

/// Vet the provider executable and check the exact help contracts used by
/// the fwdports engine boundary and its remaining external dependencies.
/// Also report the optional contracts it offers.
pub fn engine(
    requested: &OsStr,
    ctx: &TrustContext,
) -> Result<(Pinned, Capabilities), ResolveError> {
    pin(requested, Source::Engine, ctx, |path| {
        let output = run_captured(path, ["--help"]).map_err(|_| ResolveError::Help)?;
        if !output.status.success() {
            return Err(ResolveError::Help);
        }
        let mut bytes = output.stdout;
        bytes.extend_from_slice(&output.stderr);
        let help = String::from_utf8_lossy(&bytes);
        for (needle, message) in [
            (
                "Usage: ettun VIA LOCAL_PORT TARGET TARGET_PORT",
                "executable does not provide the expected ettun contract",
            ),
            (
                "Provider contract: remote-port-slot-v1",
                "executable does not support the remote-port-slot-v1 contract",
            ),
            (
                "ettun VIA [--jump-host JUMP_HOST]",
                "executable does not support the jump-host contract",
            ),
        ] {
            if !help.contains(needle) {
                return Err(ResolveError::Contract(message));
            }
        }
        let path = std::env::var_os("PATH");
        let home = std::env::var_os("HOME");
        let cwd = std::env::current_dir()
            .map_err(|_| ResolveError::LocalDependency(LOCAL_DEPENDENCIES[0]))?;
        let env = SearchEnv {
            path: path.as_deref(),
            home: home.as_deref(),
            cwd: &cwd,
        };
        for name in LOCAL_DEPENDENCIES {
            executable::find_in_path(OsStr::new(name), &env)
                .map_err(|_| ResolveError::LocalDependency(name))?;
        }
        let offered = |contract: &&str| {
            let line = format!("Provider contract: {contract}");
            help.lines().any(|text| text.trim() == line)
        };
        Ok(Capabilities(
            [SESSION_RESTART, SESSION_TRAFFIC]
                .iter()
                .filter(|contract| offered(contract))
                .map(|contract| (*contract).to_owned())
                .collect(),
        ))
    })
}

fn pin<T>(
    requested: &OsStr,
    kind: Source,
    ctx: &TrustContext,
    probe: impl FnOnce(&Path) -> Result<T, ResolveError>,
) -> Result<(Pinned, T), ResolveError> {
    let (path, metadata) = locate(requested, ctx).map_err(|error| match error {
        LocateError::Unavailable(err) => ResolveError::Unavailable(kind, requested.to_owned(), err),
        LocateError::Unrecordable(_) => ResolveError::Record(kind),
        LocateError::Unidentified(_) => ResolveError::Identity(kind),
        LocateError::UntrustedOwner(_) => ResolveError::Owner(kind),
        LocateError::Writable(_) => ResolveError::Writable(kind),
    })?;
    let identity = FileIdentity::from(&metadata);
    let result = probe(&path)?;
    let digest = digest::sha256_file(&path).map_err(|err| ResolveError::Hash(kind, err))?;
    if !FileIdentity::lstat(&path).is_ok_and(|current| current == identity) {
        return Err(ResolveError::Changed(kind));
    }
    Ok((
        Pinned {
            path,
            identity,
            digest,
        },
        result,
    ))
}
