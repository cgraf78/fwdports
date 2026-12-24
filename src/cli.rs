//! The public command line, its static output, and start's config paths.

use crate::{config::Port, driver, pathtext};
use std::ffi::{OsStr, OsString};
use std::fmt;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

const DEFAULT_PROFILE: &str = "default";
const PROFILE: &str = "--profile";
const CONFIG: &str = "--config";
const ET_ROUTE: &str = "--et-route";
const FORCE: &str = "--force";
const UNKNOWN_OPTION: &str = "unknown option: ";
const USAGE_STATUS: i32 = 64;

/// A public command after argument parsing, before any runtime I/O.
#[derive(Debug, Eq, PartialEq)]
pub enum Command {
    /// Start one profile, with optional overrides.
    Start(StartOptions),
    /// Replace the named leg of the running profile, not yet validated.
    Repair(OsString, StartOptions),
    /// Look up an ET server by local port across configured profiles.
    EtRoute(Port, Option<PathBuf>),
    /// Run a command that does not accept options or positional arguments.
    Action(Action),
    /// Print static information without touching the runtime.
    Print(Info),
}

/// A non-start lifecycle command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Report machine-readable status.
    Status,
    /// Report a human-oriented account of the current generation.
    Inspect,
    /// Stop the current active generation.
    Stop,
    /// Attach to the first declared transport pane.
    Attach,
}

impl Action {
    const ALL: [Self; 4] = [Self::Status, Self::Inspect, Self::Stop, Self::Attach];

    /// The command's public spelling, also used in argument errors.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Inspect => "inspect",
            Self::Stop => "stop",
            Self::Attach => "attach",
        }
    }

    /// A first argument naming a non-start command, if it does.
    fn parse(arg: &OsStr) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|command| arg == command.as_str())
    }
}

/// Informational flags recognized in the first argument only.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Info {
    /// The command usage and configuration defaults.
    Help,
    /// The command's package version.
    Version,
    /// The external driver protocol version.
    DriverApiVersion,
}

impl Info {
    /// Write the public text, including its final newline.
    pub fn write(self, mut out: impl Write) -> io::Result<()> {
        match self {
            Self::Help => out.write_all(include_bytes!("cli/usage.txt")),
            Self::Version => {
                let version =
                    option_env!("FWDPORTS_BUILD_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"));
                writeln!(out, "fwdports {version}")
            }
            Self::DriverApiVersion => writeln!(out, "{}", driver::EXTERNAL_API_VERSION),
        }
    }
}

/// Inputs for a start. Keep their original bytes until the consumer can report
/// errors in the same order as the installed CLI, which parses values first.
#[derive(Debug, Eq, PartialEq)]
pub struct StartOptions {
    /// The selected profile name, not yet validated.
    pub profile: OsString,
    /// An explicitly supplied configuration path, if any.
    pub config: Option<PathBuf>,
    /// The optional positional override, not yet validated.
    pub target: Option<OsString>,
    /// Whether to replace any running generation, or for a repair, a leg that may
    /// still resume by itself.
    pub force: bool,
}

impl Default for StartOptions {
    fn default() -> Self {
        Self {
            profile: DEFAULT_PROFILE.into(),
            config: None,
            target: None,
            force: false,
        }
    }
}

/// The start-time environment values that select the configuration root.
pub struct ConfigEnv<'a> {
    /// The value of `HOME`.
    pub home: Option<&'a OsStr>,
    /// The value of `XDG_CONFIG_HOME`.
    pub xdg_config_home: Option<&'a OsStr>,
}

/// Resolved configuration locations, before path trust checks.
#[derive(Debug, Eq, PartialEq)]
pub struct ConfigPaths {
    /// The application directory, which also holds external drivers.
    pub root: PathBuf,
    /// The selected `tunnels.conf` or explicit override.
    pub file: PathBuf,
    /// The existing home directory that bounds managed symlink targets.
    pub allowed_root: PathBuf,
}

/// A required start-time path could not be selected from the environment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConfigError {
    /// Neither environment value named an absolute configuration root.
    ConfigRootUnavailable,
    /// `HOME` did not name an existing absolute directory.
    HomeUnavailable,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::ConfigRootUnavailable => "HOME or XDG_CONFIG_HOME must be absolute",
            Self::HomeUnavailable => "HOME must name an existing absolute directory",
        })
    }
}

impl std::error::Error for ConfigError {}

impl StartOptions {
    /// Resolve the profile config path and trust anchors.
    pub fn resolve_config(&self, env: ConfigEnv<'_>) -> Result<ConfigPaths, ConfigError> {
        ConfigPaths::resolve(self.config.as_deref(), env)
    }
}

impl ConfigPaths {
    /// Select the same trust anchors for a start and a read-only query.
    pub(crate) fn resolve(config: Option<&Path>, env: ConfigEnv<'_>) -> Result<Self, ConfigError> {
        let home = env.home.map(Path::new).filter(|p| p.is_absolute());
        let base = env
            .xdg_config_home
            .map(Path::new)
            .filter(|p| p.is_absolute())
            .map(Path::to_owned)
            .or_else(|| home.map(|dir| append(dir, b".config")))
            .ok_or(ConfigError::ConfigRootUnavailable)?;
        let root = append(&base, b"fwdports");
        // An explicit file changes only the data source, never the allowed
        // symlink target root or where we look for executable drivers.
        let allowed_root = home
            .filter(|dir| dir.is_dir())
            .ok_or(ConfigError::HomeUnavailable)?
            .to_owned();
        let file = config
            .map(Path::to_owned)
            .unwrap_or_else(|| append(&root, b"tunnels.conf"));
        Ok(ConfigPaths {
            root,
            file,
            allowed_root,
        })
    }
}

/// The shell concatenated these paths instead of normalizing them. Keep that
/// spelling for the trust layer, which refuses unsafe lexical components.
fn append(directory: &Path, name: &[u8]) -> PathBuf {
    pathtext::path(&pathtext::join(pathtext::bytes(directory), name))
}

/// A syntax error. The entry point reports it with usage status 64.
#[derive(Debug, Eq, PartialEq)]
pub enum ParseError {
    /// The route query requires one port and accepts only a config override.
    InvalidEtRoute,
    /// A lifecycle subcommand that accepts no arguments received one.
    UnexpectedArguments(Action),
    /// `repair` was not followed by a leg.
    MissingLeg,
    /// `--profile` was not followed by a value.
    MissingProfile,
    /// `--config` was not followed by a value.
    MissingConfig,
    /// A token starting with `-` was not a start option.
    UnknownOption(OsString),
    /// A positional argument followed a nonempty target.
    ExtraTarget,
}

impl ParseError {
    /// Exit status used for all invalid command lines.
    pub const fn status(&self) -> i32 {
        USAGE_STATUS
    }

    /// Write the exact diagnostic bytes, including the application prefix.
    pub fn write_diagnostic(&self, mut out: impl Write) -> io::Result<()> {
        write!(out, "fwdports: ")?;
        if let Self::UnknownOption(option) = self {
            // Do not replace byte sequences Bash could print unchanged.
            write!(out, "{UNKNOWN_OPTION}")?;
            out.write_all(option.as_encoded_bytes())?;
            writeln!(out)
        } else {
            writeln!(out, "{self}")
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnexpectedArguments(command) => {
                write!(f, "{} accepts no arguments", command.as_str())
            }
            Self::MissingLeg => f.write_str("repair requires a leg"),
            Self::MissingProfile => write!(f, "{PROFILE} requires a value"),
            Self::InvalidEtRoute => write!(f, "expected {ET_ROUTE} PORT [{CONFIG} FILE]"),
            Self::MissingConfig => write!(f, "{CONFIG} requires a value"),
            Self::UnknownOption(option) => {
                write!(f, "{UNKNOWN_OPTION}{}", option.to_string_lossy())
            }
            Self::ExtraTarget => f.write_str("only one target override is accepted"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Parse the arguments after `argv[0]`. Informational flags short-circuit only
/// in the first position, before inspecting any following arguments.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, ParseError> {
    let mut args = args.into_iter();
    let first = args.next();
    if let Some(name) = first.as_deref() {
        match name.to_str() {
            Some("-h" | "--help") => return Ok(Command::Print(Info::Help)),
            Some("--version") => return Ok(Command::Print(Info::Version)),
            Some("--driver-api-version") => return Ok(Command::Print(Info::DriverApiVersion)),
            Some(ET_ROUTE) => {
                let port = args
                    .next()
                    .and_then(|arg| Port::parse(arg.to_str()?))
                    .ok_or(ParseError::InvalidEtRoute)?;
                let file = match args.next() {
                    None => None,
                    Some(arg) if arg == CONFIG => {
                        Some(args.next().ok_or(ParseError::MissingConfig)?.into())
                    }
                    _ => return Err(ParseError::InvalidEtRoute),
                };
                if args.next().is_some() {
                    return Err(ParseError::InvalidEtRoute);
                }
                return Ok(Command::EtRoute(port, file));
            }
            Some("start") => return parse_start(args).map(Command::Start),
            Some("repair") => {
                let leg = args
                    .next()
                    .filter(|leg| !leg.is_empty() && !leg.as_encoded_bytes().starts_with(b"-"))
                    .ok_or(ParseError::MissingLeg)?;
                return parse_start(args).map(|options| Command::Repair(leg, options));
            }
            _ => {}
        }
        if let Some(command) = Action::parse(name) {
            if args.next().is_some() {
                return Err(ParseError::UnexpectedArguments(command));
            }
            return Ok(Command::Action(command));
        }
    }
    parse_start(first.into_iter().chain(args)).map(Command::Start)
}

/// Read options left to right. A value after a value-taking option is data
/// even if it starts with `-`, and duplicate named options use the last value.
fn parse_start(mut args: impl Iterator<Item = OsString>) -> Result<StartOptions, ParseError> {
    let mut start = StartOptions::default();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some(PROFILE) => start.profile = args.next().ok_or(ParseError::MissingProfile)?,
            Some(CONFIG) => {
                start.config = Some(args.next().ok_or(ParseError::MissingConfig)?.into())
            }
            Some(FORCE) => start.force = true,
            _ if arg.as_encoded_bytes().starts_with(b"-") => {
                return Err(ParseError::UnknownOption(arg));
            }
            _ if start.target.is_some() => return Err(ParseError::ExtraTarget),
            // Bash tracked the previous target in a string whose empty value
            // meant none, even if an empty positional had been supplied.
            _ if !arg.is_empty() => start.target = Some(arg),
            _ => {}
        }
    }
    Ok(start)
}

#[cfg(test)]
mod tests;
