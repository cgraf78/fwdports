//! Data-only profile configuration.
//!
//! A configuration file is a list of whitespace-delimited records grouped
//! into profiles (`docs/design.md`, "Data grammar"). It is parsed as data and
//! never evaluated: names and values use restricted ASCII token grammars, so
//! no quoting, expansion, or include language exists to get wrong.
//!
//! Parsing validates every line before resolution, and resolution validates
//! the whole inheritance chain before anything is serialized. A malformed
//! record anywhere therefore fails before any caller can observe a partially
//! resolved profile.
//!
//! Diagnostics match the Bash implementation word for word, including which
//! error wins when a line has several problems, because users and tests rely
//! on them. Where Bash accepted malformed input by accident, this module fails
//! closed instead; `docs/rust-port.md` lists those divergences.

use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use crate::fileio::{self, PublishError, PublishStage};

/// Deepest allowed `extends` chain, counted in parent hops.
pub const MAX_INHERITANCE_DEPTH: usize = 20;
/// Schema version written on the first line of a resolved profile.
pub const RESOLVED_SCHEMA_VERSION: u32 = 1;
/// Driver assigned to a `leg` record that names none.
pub const DEFAULT_DRIVER: &str = crate::driver::SSH;
/// Host every `loopback` check probes.
pub const LOOPBACK_HOST: &str = "127.0.0.1";

/// Record and header keywords, shared by the configuration grammar and the
/// resolved serialization so the two spellings cannot drift.
pub mod keyword {
    /// Starts a profile; also the resolved header's profile line.
    pub const PROFILE: &str = "profile";
    /// Introduces a profile's parent.
    pub const EXTENDS: &str = "extends";
    /// Declares a leg.
    pub const LEG: &str = "leg";
    /// Sets a leg option.
    pub const SET: &str = "set";
    /// Clears a leg's inherited policy.
    pub const RESET: &str = "reset";
    /// Declares a service check.
    pub const CHECK: &str = "check";
    /// Sets a leg's failure policy.
    pub const FAILURE: &str = "failure";
    /// The resolved header's schema version line.
    pub const VERSION: &str = "version";
}

/// [`DEFAULT_DRIVER`] as an identifier. Constructed through validation so
/// editing the constant cannot smuggle an invalid name past the grammar.
fn default_driver() -> Identifier {
    Identifier::parse(DEFAULT_DRIVER).expect("DEFAULT_DRIVER is a valid identifier")
}

/// [`LOOPBACK_HOST`] as a value, validated like [`default_driver`].
fn loopback_host() -> Value {
    Value::parse(LOOPBACK_HOST).expect("LOOPBACK_HOST is a valid value")
}

/// A profile, leg, driver, option key, or check label:
/// `[A-Za-z][A-Za-z0-9_-]*`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Identifier(String);

impl Identifier {
    /// Validate `token` as an identifier.
    pub fn parse(token: &str) -> Option<Self> {
        let mut bytes = token.bytes();
        let valid = bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
            && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        valid.then(|| Self(token.to_owned()))
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// An option value or TCP check host: one or more of
/// `A-Z a-z 0-9 . _ / : @ % + , = - [ ]`, not starting with `-`.
///
/// The allowlist excludes every shell metacharacter, control byte, and
/// whitespace byte, so a value can never change meaning when it reaches an
/// argv. The leading-dash rule keeps data from becoming an option if a
/// driver ever misplaced an argv boundary.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Value(String);

impl Value {
    /// Validate `token` as a value.
    pub fn parse(token: &str) -> Option<Self> {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._/:@%+,=-[]".contains(&b);
        let valid = !token.is_empty() && !token.starts_with('-') && token.bytes().all(allowed);
        valid.then(|| Self(token.to_owned()))
    }

    /// The value text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A TCP port, 1 through 65535, written in canonical decimal.
///
/// Leading zeros are rejected rather than interpreted: Bash range-checked
/// them as octal while recording the original text, so `010` meant 8 to the
/// validator and 10 to every consumer. Requiring the canonical form removes
/// the ambiguity instead of picking one reading.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Port(u16);

impl Port {
    /// Validate `token` as a port.
    pub fn parse(token: &str) -> Option<Self> {
        // `u16::from_str` alone would also accept a leading `+`.
        let canonical = !token.is_empty()
            && token.bytes().all(|b| b.is_ascii_digit())
            && !token.starts_with('0');
        if !canonical {
            return None;
        }
        token.parse::<u16>().ok().map(Self)
    }

    /// The port number.
    pub fn get(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Port {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// What a leg's failure means for an explicit matching `start`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FailurePolicy {
    /// Rebuild the generation when this leg is degraded.
    Restart,
    /// Keep a still-live degraded generation if every leg preserves.
    Preserve,
}

impl FailurePolicy {
    const ALL: [Self; 2] = [Self::Restart, Self::Preserve];

    /// The configuration and manifest spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Restart => "restart",
            Self::Preserve => "preserve",
        }
    }

    /// The policy spelled `token`, if any.
    pub fn parse(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|p| p.as_str() == token)
    }
}

/// The kind of a service check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CheckKind {
    /// A local TCP connect to [`LOOPBACK_HOST`].
    Loopback,
    /// A TCP connect to a configured host.
    Tcp,
}

impl CheckKind {
    const ALL: [Self; 2] = [Self::Loopback, Self::Tcp];

    /// The configuration and manifest spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Loopback => "loopback",
            Self::Tcp => "tcp",
        }
    }

    /// The check kind spelled `token`, if any.
    pub fn parse(token: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == token)
    }
}

/// A normalized service check. Loopback checks carry their implied host and
/// every check carries a label, defaulting to its leg's name, so consumers
/// never re-derive either.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Check {
    /// The leg the check belongs to.
    pub leg: Identifier,
    /// Loopback or TCP.
    pub kind: CheckKind,
    /// The probed host.
    pub host: Value,
    /// The probed port.
    pub port: Port,
    /// The name reported when the check fails.
    pub label: Identifier,
}

/// One resolved record. `reset` is absent: it is consumed by resolution.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Record {
    /// Declares a leg and its driver.
    Leg {
        /// The leg name.
        leg: Identifier,
        /// The driver name.
        driver: Identifier,
    },
    /// Sets one driver option on a leg.
    Set {
        /// The leg name.
        leg: Identifier,
        /// The option key.
        key: Identifier,
        /// The option value.
        value: Value,
    },
    /// A service check.
    Check(Check),
    /// A leg's failure policy.
    Failure {
        /// The leg name.
        leg: Identifier,
        /// The policy.
        policy: FailurePolicy,
    },
}

impl Record {
    /// The leg every record refers to.
    pub fn leg(&self) -> &Identifier {
        match self {
            Self::Leg { leg, .. } | Self::Set { leg, .. } | Self::Failure { leg, .. } => leg,
            Self::Check(check) => &check.leg,
        }
    }

    /// Whether `reset` removes this record. Leg declarations survive so
    /// inheritance can never change a leg's driver indirectly.
    fn is_leg_policy(&self) -> bool {
        !matches!(self, Self::Leg { .. })
    }

    /// The tab-delimited canonical line.
    fn canonical(&self) -> String {
        use keyword::{CHECK, FAILURE, LEG, SET};
        match self {
            Self::Leg { leg, driver } => format!("{LEG}\t{leg}\t{driver}"),
            Self::Set { leg, key, value } => format!("{SET}\t{leg}\t{key}\t{value}"),
            Self::Check(c) => format!(
                "{CHECK}\t{}\t{}\t{}\t{}\t{}",
                c.leg,
                c.kind.as_str(),
                c.host,
                c.port,
                c.label
            ),
            Self::Failure { leg, policy } => format!("{FAILURE}\t{leg}\t{}", policy.as_str()),
        }
    }
}

/// A profile with its inheritance chain applied, parents first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedProfile {
    /// The selected profile's name.
    pub name: Identifier,
    /// Every surviving record in resolution order.
    pub records: Vec<Record>,
}

impl ResolvedProfile {
    /// The canonical serialization: a version line, a profile line, then one
    /// line per record.
    ///
    /// A profile with no records keeps one empty line after the header. Bash
    /// produced that line, and the resolved text feeds the desired-state
    /// fingerprint, so its exact bytes are part of the contract.
    pub fn to_canonical(&self) -> String {
        use keyword::{PROFILE, VERSION};
        let mut out = format!(
            "{VERSION}\t{RESOLVED_SCHEMA_VERSION}\n{PROFILE}\t{}\n",
            self.name
        );
        if self.records.is_empty() {
            out.push('\n');
        }
        for record in &self.records {
            out.push_str(&record.canonical());
            out.push('\n');
        }
        out
    }
}

/// Why a configuration line was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LineError {
    /// A malformed `profile` record.
    InvalidProfile,
    /// A `profile ... extends PARENT` with an invalid parent name.
    InvalidParentName,
    /// A profile declared twice.
    DuplicateProfile(Identifier),
    /// A malformed `leg` record, or one before any profile.
    InvalidLeg,
    /// A leg declared twice in one profile.
    DuplicateLeg(Identifier),
    /// A malformed `set` record.
    InvalidSet,
    /// A malformed `reset` record.
    InvalidReset,
    /// A malformed `check` record.
    InvalidCheck,
    /// A malformed `loopback` check.
    InvalidLoopbackCheck,
    /// A malformed `tcp` check.
    InvalidTcpCheck,
    /// A check label that is not an identifier.
    InvalidCheckLabel,
    /// A check type other than `loopback` or `tcp`.
    UnknownCheckType,
    /// A malformed `failure` record.
    InvalidFailure,
    /// A record type that does not exist.
    UnknownDirective,
    /// A NUL byte, which Bash silently deleted.
    NulByte,
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidProfile => f.write_str("invalid profile record"),
            Self::InvalidParentName => f.write_str("invalid parent profile name"),
            Self::DuplicateProfile(name) => write!(f, "duplicate profile: {name}"),
            Self::InvalidLeg => f.write_str("invalid leg record"),
            Self::DuplicateLeg(leg) => write!(f, "duplicate leg: {leg}"),
            Self::InvalidSet => f.write_str("invalid set record"),
            Self::InvalidReset => f.write_str("invalid reset record"),
            Self::InvalidCheck => f.write_str("invalid check record"),
            Self::InvalidLoopbackCheck => f.write_str("invalid loopback check record"),
            Self::InvalidTcpCheck => f.write_str("invalid TCP check record"),
            Self::InvalidCheckLabel => f.write_str("invalid check label"),
            Self::UnknownCheckType => f.write_str("unknown check type"),
            Self::InvalidFailure => f.write_str("invalid failure record"),
            Self::UnknownDirective => f.write_str("unknown directive"),
            Self::NulByte => f.write_str("invalid NUL byte"),
        }
    }
}

/// Why a configuration could not be resolved.
///
/// `Display` renders the diagnostic without the `fwdports: ` prefix, which
/// the command adds at its output boundary.
#[derive(Debug)]
pub enum ConfigError {
    /// The path is missing, a symlink, or not a regular file.
    NotRegularFile(PathBuf),
    /// The selected profile name is not an identifier.
    InvalidProfileName(String),
    /// The file could not be read.
    Read(PathBuf, io::Error),
    /// A line failed validation.
    Line(usize, LineError),
    /// The selected profile does not exist.
    ProfileNotFound(Identifier),
    /// An `extends` parent does not exist.
    InheritedProfileNotFound(Identifier),
    /// The `extends` chain is deeper than [`MAX_INHERITANCE_DEPTH`].
    InheritanceTooDeep(Identifier),
    /// The `extends` chain revisits a profile.
    InheritanceCycle(Identifier),
    /// A child redeclares an inherited leg.
    DuplicateInheritedLeg(Identifier),
    /// A record names a leg no profile in the chain declared.
    UndeclaredLeg(Identifier),
    /// A `reset` names a leg no profile in the chain declared.
    ResetUndeclaredLeg(Identifier),
    /// The resolved profile could not be published.
    Publish(PathBuf, PublishError),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotRegularFile(path) => {
                write!(f, "config is not a regular file: {}", path.display())
            }
            Self::InvalidProfileName(name) => write!(f, "invalid profile name: {name}"),
            Self::Read(path, _) => write!(f, "cannot read config: {}", path.display()),
            Self::Line(line, err) => write!(f, "config line {line}: {err}"),
            Self::ProfileNotFound(name) => write!(f, "profile not found: {name}"),
            Self::InheritedProfileNotFound(name) => {
                write!(f, "inherited profile not found: {name}")
            }
            Self::InheritanceTooDeep(name) => write!(
                f,
                "profile inheritance exceeds depth {MAX_INHERITANCE_DEPTH}: {name}"
            ),
            Self::InheritanceCycle(name) => {
                write!(f, "profile inheritance cycle includes: {name}")
            }
            Self::DuplicateInheritedLeg(leg) => write!(f, "duplicate inherited leg: {leg}"),
            Self::UndeclaredLeg(leg) => write!(f, "record refers to undeclared leg: {leg}"),
            Self::ResetUndeclaredLeg(leg) => {
                write!(f, "reset refers to undeclared leg: {leg}")
            }
            Self::Publish(path, err) => {
                let path = path.display();
                match err.stage {
                    PublishStage::Create => {
                        write!(f, "cannot create resolved config beside {path}")
                    }
                    PublishStage::Write => write!(f, "cannot write resolved config: {path}"),
                    PublishStage::Protect => write!(f, "cannot protect resolved config: {path}"),
                    PublishStage::Rename => write!(f, "cannot publish resolved config: {path}"),
                }
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Read(_, err) => Some(err),
            Self::Publish(_, err) => Some(err),
            _ => None,
        }
    }
}

/// A profile body before resolution. `reset` is kept in order because its
/// effect depends on what the parents contributed.
#[derive(Debug)]
enum Directive {
    Record(Record),
    Reset(Identifier),
}

/// One `profile` block as written: its optional parent and the leg,
/// record, and reset directives in file order. Inheritance is applied only
/// when the selected profile is resolved, so unselected profiles may refer
/// to parents declared later in the file.
#[derive(Debug)]
struct ProfileDecl {
    name: Identifier,
    parent: Option<Identifier>,
    body: Vec<Directive>,
}

/// Every profile in a file, in declaration order.
#[derive(Debug, Default)]
struct Declarations {
    profiles: Vec<ProfileDecl>,
}

impl Declarations {
    fn find(&self, name: &Identifier) -> Option<&ProfileDecl> {
        self.profiles.iter().find(|p| &p.name == name)
    }
}

/// Read, validate, and resolve `profile` from the file at `config`.
///
/// The path must be a regular file, not a symlink; callers that accept a
/// managed symlink resolve and trust-check its target first.
pub fn resolve(config: &Path, profile: &str) -> Result<ResolvedProfile, ConfigError> {
    let checked = regular_file(config)?;
    // The file type is checked before the profile name, matching Bash's
    // diagnostic precedence.
    let selected = Identifier::parse(profile)
        .ok_or_else(|| ConfigError::InvalidProfileName(profile.to_owned()))?;
    let bytes = read_checked(config, &checked)?;
    let declarations = parse(&bytes)?;
    resolve_declarations(&declarations, selected)
}

/// Resolve every profile from a single read so a query cannot mix versions.
pub(crate) fn resolve_all(config: &Path) -> Result<Vec<ResolvedProfile>, ConfigError> {
    let declarations = parse(&read_checked(config, &regular_file(config)?)?)?;
    declarations
        .profiles
        .iter()
        .map(|profile| resolve_declarations(&declarations, profile.name.clone()))
        .collect()
}

fn regular_file(config: &Path) -> Result<fs::Metadata, ConfigError> {
    fs::symlink_metadata(config)
        .ok()
        .filter(|m| m.file_type().is_file())
        .ok_or_else(|| ConfigError::NotRegularFile(config.to_owned()))
}

/// Read the file that `checked` described, refusing a swapped path.
///
/// The path is opened without following a final symlink, without blocking
/// (so a FIFO swapped in cannot hang the read), and without acquiring a
/// controlling terminal, then the open file must still be the regular file
/// that was checked. A path swapped for a symlink or another file between
/// the check and the open is reported as not a regular file; one removed in
/// that window is reported as unreadable.
fn read_checked(config: &Path, checked: &fs::Metadata) -> Result<Vec<u8>, ConfigError> {
    let read_error = |err| ConfigError::Read(config.to_owned(), err);
    let mut file = fileio::open_regular(config).map_err(|err| match err {
        fileio::OpenError::NotRegular => ConfigError::NotRegularFile(config.to_owned()),
        fileio::OpenError::Io(err) => read_error(err),
    })?;
    let opened = file.metadata().map_err(read_error)?;
    if opened.dev() != checked.dev() || opened.ino() != checked.ino() {
        return Err(ConfigError::NotRegularFile(config.to_owned()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(read_error)?;
    Ok(bytes)
}

/// [`resolve`], then atomically publish the canonical text at `output`.
pub fn resolve_to_file(config: &Path, profile: &str, output: &Path) -> Result<(), ConfigError> {
    let resolved = resolve(config, profile)?;
    fileio::publish_private(output, resolved.to_canonical().as_bytes())
        .map_err(|err| ConfigError::Publish(output.to_owned(), err))
}

/// Whether `line` is blank or a whole-line comment. Only whole-line comments
/// exist: treating `#` as data elsewhere avoids a second quoting language.
/// "Blank" uses the POSIX `space` class, so a lone CR from a CRLF file is
/// blank even though CR is not a field separator.
fn is_blank_or_comment(line: &[u8]) -> bool {
    let is_space = |b: &u8| matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r');
    match line.iter().find(|b| !is_space(b)) {
        None => true,
        Some(b) => *b == b'#',
    }
}

/// Split on spaces and tabs only, matching the shell's default field
/// splitting. Other whitespace, CR included, stays inside a token and makes
/// it invalid rather than silently disappearing.
fn fields(line: &[u8]) -> Vec<&[u8]> {
    line.split(|b| *b == b' ' || *b == b'\t')
        .filter(|f| !f.is_empty())
        .collect()
}

/// Parse the whole config into profile declarations without resolving
/// inheritance.
///
/// Lines split on `\n` only, one trailing newline ends the last line rather
/// than starting an empty one, and any NUL byte is an error (Bash silently
/// dropped them). Blank and comment lines use the POSIX space class, while
/// fields split on space and tab only, as Bash's `read` did with its
/// default `IFS`. Errors carry the 1-based line number.
fn parse(bytes: &[u8]) -> Result<Declarations, ConfigError> {
    let mut decls = Declarations::default();
    // A trailing newline ends the last line; it does not start an empty one.
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    for (index, line) in body.split(|b| *b == b'\n').enumerate() {
        let number = index + 1;
        if line.contains(&0) {
            return Err(ConfigError::Line(number, LineError::NulByte));
        }
        if is_blank_or_comment(line) {
            continue;
        }
        // Non-UTF-8 bytes can never satisfy the ASCII token grammars, so a
        // lossy conversion only changes text that is about to be rejected.
        let text: Vec<String> = fields(line)
            .into_iter()
            .map(|f| String::from_utf8_lossy(f).into_owned())
            .collect();
        let tokens: Vec<&str> = text.iter().map(String::as_str).collect();
        // A line that is not blank has at least one non-space byte, and the
        // separators are a subset of the blank class, so a field exists.
        let Some((&keyword, args)) = tokens.split_first() else {
            continue;
        };
        parse_line(&mut decls, keyword, args).map_err(|err| ConfigError::Line(number, err))?;
    }
    Ok(decls)
}

/// The diagnostic for a record of type `keyword` that is malformed or that
/// appears before any `profile` record. Bash reported both the same way.
fn malformed(keyword: &str) -> LineError {
    match keyword {
        keyword::LEG => LineError::InvalidLeg,
        keyword::SET => LineError::InvalidSet,
        keyword::RESET => LineError::InvalidReset,
        keyword::CHECK => LineError::InvalidCheck,
        keyword::FAILURE => LineError::InvalidFailure,
        _ => LineError::UnknownDirective,
    }
}

/// Validate one record. `args` are the fields after the record keyword.
fn parse_line(decls: &mut Declarations, keyword: &str, args: &[&str]) -> Result<(), LineError> {
    if keyword == keyword::PROFILE {
        return parse_profile(decls, args);
    }
    // Every other record belongs to the current profile; requiring it here,
    // once, means no arm below can forget the check.
    let Some(current) = decls.profiles.last_mut() else {
        return Err(malformed(keyword));
    };
    let ident = |token: &&str| Identifier::parse(token);
    let invalid = || malformed(keyword);
    let directive = match (keyword, args) {
        (keyword::LEG, [leg, driver @ ..]) if driver.len() <= 1 => {
            let leg = ident(leg).ok_or_else(invalid)?;
            let driver = match driver.first() {
                Some(token) => ident(token).ok_or_else(invalid)?,
                None => default_driver(),
            };
            let duplicate = current
                .body
                .iter()
                .any(|d| matches!(d, Directive::Record(Record::Leg { leg: l, .. }) if *l == leg));
            if duplicate {
                return Err(LineError::DuplicateLeg(leg));
            }
            Directive::Record(Record::Leg { leg, driver })
        }
        (keyword::SET, [leg, key, value]) => match (ident(leg), ident(key), Value::parse(value)) {
            (Some(leg), Some(key), Some(value)) => {
                Directive::Record(Record::Set { leg, key, value })
            }
            _ => return Err(invalid()),
        },
        (keyword::RESET, [leg]) => Directive::Reset(ident(leg).ok_or_else(invalid)?),
        (keyword::CHECK, [leg, kind, rest @ ..]) if (1..=3).contains(&rest.len()) => {
            let leg = ident(leg).ok_or_else(invalid)?;
            Directive::Record(Record::Check(parse_check(leg, kind, rest)?))
        }
        (keyword::FAILURE, [leg, policy]) => match (ident(leg), FailurePolicy::parse(policy)) {
            (Some(leg), Some(policy)) => Directive::Record(Record::Failure { leg, policy }),
            _ => return Err(invalid()),
        },
        _ => return Err(invalid()),
    };
    current.body.push(directive);
    Ok(())
}

/// Validate `profile NAME [extends PARENT]`; `args` follow the keyword.
fn parse_profile(decls: &mut Declarations, args: &[&str]) -> Result<(), LineError> {
    let (name, parent_token) = match args {
        [name, keyword::EXTENDS, parent] => (name, Some(parent)),
        [name] => (name, None),
        _ => return Err(LineError::InvalidProfile),
    };
    let name = Identifier::parse(name).ok_or(LineError::InvalidProfile)?;
    let parent = match parent_token {
        Some(token) => Some(Identifier::parse(token).ok_or(LineError::InvalidParentName)?),
        None => None,
    };
    if decls.find(&name).is_some() {
        return Err(LineError::DuplicateProfile(name));
    }
    decls.profiles.push(ProfileDecl {
        name,
        parent,
        body: Vec::new(),
    });
    Ok(())
}

/// Parse a check's `TYPE ARGS...` once the record's outer shape is valid:
/// `rest` holds one to three fields after the type.
fn parse_check(leg: Identifier, kind: &str, rest: &[&str]) -> Result<Check, LineError> {
    let label = |token: Option<&&str>| match token {
        None => Ok(leg.clone()),
        Some(token) => Identifier::parse(token).ok_or(LineError::InvalidCheckLabel),
    };
    match CheckKind::parse(kind) {
        Some(CheckKind::Loopback) => {
            let [port, label_token @ ..] = rest else {
                return Err(LineError::InvalidLoopbackCheck);
            };
            let port = Port::parse(port)
                .filter(|_| label_token.len() <= 1)
                .ok_or(LineError::InvalidLoopbackCheck)?;
            Ok(Check {
                label: label(label_token.first())?,
                leg,
                kind: CheckKind::Loopback,
                host: loopback_host(),
                port,
            })
        }
        Some(CheckKind::Tcp) => {
            let [host, port, label_token @ ..] = rest else {
                return Err(LineError::InvalidTcpCheck);
            };
            let (Some(host), Some(port)) = (Value::parse(host), Port::parse(port)) else {
                return Err(LineError::InvalidTcpCheck);
            };
            Ok(Check {
                label: label(label_token.first())?,
                leg,
                kind: CheckKind::Tcp,
                host,
                port,
            })
        }
        None => Err(LineError::UnknownCheckType),
    }
}

/// Flatten `selected` and its ancestors into one record list.
///
/// Parents apply first, so a child's `reset` and records override what it
/// inherits; afterwards every record must name a declared leg. Errors keep
/// Bash's precedence: depth, then cycle, then a missing parent.
fn resolve_declarations(
    decls: &Declarations,
    selected: Identifier,
) -> Result<ResolvedProfile, ConfigError> {
    if decls.find(&selected).is_none() {
        return Err(ConfigError::ProfileNotFound(selected));
    }
    let mut records = Vec::new();
    let mut chain = Vec::new();
    apply_profile(decls, &selected, 0, &mut chain, &mut records)?;
    Ok(ResolvedProfile {
        name: selected,
        records,
    })
}

/// Append `name`'s records to `out`, after recursively applying its parents.
fn apply_profile(
    decls: &Declarations,
    name: &Identifier,
    depth: usize,
    chain: &mut Vec<Identifier>,
    out: &mut Vec<Record>,
) -> Result<(), ConfigError> {
    // Depth is checked before cycles so an over-long chain reports depth
    // even when it would also have cycled, matching Bash's precedence.
    if depth > MAX_INHERITANCE_DEPTH {
        return Err(ConfigError::InheritanceTooDeep(name.clone()));
    }
    if chain.contains(name) {
        return Err(ConfigError::InheritanceCycle(name.clone()));
    }
    let decl = decls
        .find(name)
        .ok_or_else(|| ConfigError::InheritedProfileNotFound(name.clone()))?;
    if let Some(parent) = &decl.parent {
        chain.push(name.clone());
        apply_profile(decls, parent, depth + 1, chain, out)?;
        chain.pop();
    }

    let declared = |out: &[Record], leg: &Identifier| {
        out.iter()
            .any(|r| matches!(r, Record::Leg { leg: l, .. } if l == leg))
    };
    for directive in &decl.body {
        match directive {
            Directive::Record(record @ Record::Leg { leg, .. }) => {
                if declared(out, leg) {
                    return Err(ConfigError::DuplicateInheritedLeg(leg.clone()));
                }
                out.push(record.clone());
            }
            Directive::Record(record) => {
                if !declared(out, record.leg()) {
                    return Err(ConfigError::UndeclaredLeg(record.leg().clone()));
                }
                out.push(record.clone());
            }
            Directive::Reset(leg) => {
                if !declared(out, leg) {
                    return Err(ConfigError::ResetUndeclaredLeg(leg.clone()));
                }
                out.retain(|r| !(r.leg() == leg && r.is_leg_policy()));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
