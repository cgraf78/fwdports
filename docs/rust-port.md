# Rust port

`fwdports` was ported from Bash to a single Rust binary. This migration
record tracks the CLI, configuration grammar, executable driver protocol,
status vocabulary, exit codes, diagnostics, and ownership rules described
in `design.md`, `drivers.md`, and `security.md`. The divergence ledger
records deliberate changes in behavior.

## Why

Lifecycle commands spend almost all of their time starting processes, not
running Bash. A four-leg ettun start runs about 600 external commands
(`stat`, `mktemp`, `mv`, `chmod`, `sha256sum`, `cp`, `sleep`, `ps`, ...) and a
stop runs hundreds more. On hosts where endpoint security makes each exec cost
on the order of 100 ms, that is a minute or more per `start --force`. Bash has no built-ins for those checks, so the
remaining spawns are a floor that more Bash tuning cannot cross. In Rust they
are system calls. What remains external is inherent: `tmux`, the transports
themselves (`ssh`, `et`, `ettun`), and external drivers.

## Delivery

The crate grew next to the installed Bash implementation in small,
reviewed slices. The final cutover switches the public installer only
after a native release is verified and the managed Shdeps dependency has
switched. The table names historical Bash sources and suites from before
retirement. Their product behavior is checked by the Rust unit and
integration suites, while tests for the examples, license, archive,
installer, and workflow survive as support contracts. The pinned stock ET
artifact remains the upstream check that local fakes cannot replace.

| Slice | Area | Bash sources | Pinning suites |
| --- | --- | --- | --- |
| 1 | Crate, CI, configuration grammar and resolution, private-file publication | `config.sh` | `config-test`, `examples-test` (config half) |
| 2 | Filesystem trust, snapshots, digests | `fileio.sh`, trust parts of `runtime.sh`/`drivers.sh` | `runtime-security-test` (trust half) |
| 3 | Runtime state: generations, locks, pointers, manifests, control | `runtime.sh` | `runtime-security-test` |
| 4 | Process inspection and health transitions | process parts of `tmux.sh`, `session-enumerator.py`, `health.sh` | `process-tree-test`, `health-test` |
| 5 | tmux session and pane operations | `tmux.sh` | `tmux-integration-test` |
| 6 | OpenSSH and autossh drivers, SSH gate | `drivers.sh` (SSH), `ssh-gate.sh` | `ssh-driver-test`, `autossh-driver-test` (resolution) |
| 7 | Eternal Terminal driver and gates | `drivers.sh` (ET), `et-gate.sh`, `et-ssh-wrapper.sh` | `et-driver-test` |
| 8 | ettun driver, gates, remote-port slots, built-in runner | `drivers.sh` (ettun), `ettun-gate.sh`, `ettun-et-gate.sh`, `builtin-runner.sh` | `ettun-driver-test`, `builtin-runner-test`, `autossh-driver-test` (launch) |
| 9 | External driver API | `driver-api.sh` | `driver-api-test` |
| 10 | Controller | `controller.sh` | `controller-test` |
| 11 | Command composition and CLI | `core.sh`, `bin/fwdports` | `cli-test`, `cli-integration-test` |
| 12 | Cutover: release binaries, installer, Bash removal | `install.sh`, `support/` | `release-test`, `portability-test` |

Slice 5 lands as two pull requests: tmux session, window, and pane
operations with the pane evidence record first, then pane termination and
session removal. The two termination cases that run ettun through the
built-in runner (`ettun-runner-graceful`, `ettun-runner-force`) move to
slice 8 with the runner itself, as do autossh's launch-environment and
reaping cases.

Slice 6 also lands as two pull requests: OpenSSH and autossh resolution,
argv construction, the effective-configuration digest, the launch gate's
check, and profile port validation first; then local-port preflight,
listener eviction, and the `ssh` and `autossh` legs' preparation and
dependency check. The cross-driver entry points that dispatch on a leg's
driver and record its kind wait until every built-in driver exists.
Bash's gate was a script copied into each generation, whose existence
marked the gate ready; here the check is a function of the
binary, and the generation-local executable that enters it is published
with the runner in slice 8, which decides how a gate reaches the binary.
The digest covers what OpenSSH expands for the gate's arguments, which
does not include a remote command or options such as `-E`, so the runner
must pass the gate the generation's own published argv and target rather
than arguments it receives. The command a passed gate returns sets umask
077 in the child, as Bash's gate script did before its exec.

Slice 7 ports ET resolution, argv construction, the ProxyJump route, the
SSH bootstrap gates, the `et` leg's preparation and dependency check, and
the ET launch gate and bootstrap shim as functions of the binary. As with
the SSH gate, the generation-local executables that enter them (Bash's
copied `et-gate` and `et-bin/ssh`) are published with the runner in slice
8; preparation creates the shim and temporary directories, and the launch
gate refuses a generation whose shim is missing. ET and the bootstrap SSH
run under umask 077, set by the commands the gates return. The shim entry
must find its runtime from its own location (the parent of the `et-bin`
directory holding it), as Bash's wrapper did, never from the environment
ET passes down, which a launch does not set and would otherwise name
another generation's gates. The assertions on the recorded driver kind,
on those two executables, and on ET's exit status passing through the
launch move with them.

Generation-time helpers that Bash ships as separate scripts (the SSH, ET, and
ettun gates, the ET SSH wrapper, the built-in runner, and the Darwin session
enumerator) become internal modes of the one binary. They are not a public
interface.

The generation pins the binary that prepared it and publishes each leg's
runner and gates before the leg's `driver-kind` record. Desktop systems use
hardlinks. Android's app policy blocks them, so Termux uses private regular
copies and verifies their bytes against the pinned file. The entries must
keep their own executable names so ET can reach the SSH bootstrap shim.
Replacing the installed command therefore cannot change a running
generation's launch behavior. The runner is passed
to tmux as direct argv, supervises one child for SSH, autossh, and ET, and
replaces itself for ettun so the actual tunnel retains the pane's PID and tty.

Slice 9 preserves executable driver API v1 and the `drivers/NAME` and
`drivers/NAME.digest` generation records. The API module checks and snapshots
each executable once and builds the fixed argv for each leg. The controller
and command composition slices own the order of calls and pane authentication.
The executable driver's foreground entry replaces the pane process, so the
evidence still names the driver's PID rather than an intermediary process.

## Decisions

- **Distribution:** tagged release binaries built by the shared
  `cgraf78/actions` `rust-release.yml`, installed through the dotfiles shdeps
  stack as a `github:release` dependency.
- **No live handoff:** the Rust binary may change the on-disk runtime format.
  A session started by the Bash version is treated as unowned after the
  upgrade; run `fwdports start --force` once to replace it. The manifest,
  control, and pointer records nonetheless keep Bash's exact bytes: the
  manifest is part of the driver ABI, and unchanged records let the suites
  that pin them carry over.
- **Lifecycle lock:** `flock(2)` on `lifecycle.flock` in the runtime root,
  held on a close-on-exec descriptor. The kernel releases it when the holder
  exits, so Bash's symlink pointers, owner records, and stale-lock recovery
  (`lifecycle.lock`, `reclaim.lock`, `lock-candidates/`) have no counterpart,
  and the suite cases that pinned their internals are not ported. Exit
  statuses keep Bash's meaning: 74 for an untrustworthy lock file, 75 for a
  held lock.
- **Process inspection:** the kernel's own records replace `ps`: one read of
  `/proc/PID/stat` on Linux and Android, libproc's `proc_pidinfo` with
  `getsid(2)` on macOS. Terminals are compared by device number rather than
  by name, and the macOS session enumerator (a Python helper snapshotted into
  every ettun generation with its interpreter's identity and digest) has no
  counterpart: `getsid` is called directly, so the suite cases that pinned
  the helper's integrity checks, probe, and device drift are not ported.
  Start identities are `linux:TICKS` as before and `darwin:SECONDS.MICROS`
  on macOS, replacing `bsd:` plus `ps`'s whole-second `lstart` text, so a
  macOS generation started by Bash is unowned after the upgrade like any
  other (see *No live handoff*). Pane evidence records the kernel's
  one-letter process state where Bash recorded `ps`'s whole `STAT` column;
  nothing compares that informational field, and either form reads back.
- **Termux:** kept while it stays cheap. CI builds the Android target and runs
  the Rust test executables inside the Termux emulator.

## Intentional divergences

Bash behaviors that are defects rather than contract. Each one fails closed
where Bash silently accepted or rewrote input, except where the documented
contract was stricter in Bash than written, which the table says.

The CLI rejects unusable manifest input (no legs, ambiguous local ports, or
an unsafe target override) before a forced replacement can tear anything
down. It also reports an unowned active session on stop without signaling
it, instead of printing a successful stopped status for unowned state.
The standalone Rust command sets umask 077 so even callers with owner bits
masked can use newly created private runtime directories and sockets.

| Area | Bash behavior | Rust behavior |
| --- | --- | --- |
| Check ports | `08`/`09` print an arithmetic error and are accepted; leading-zero ports are range-checked as octal (`0177777` passes) but recorded as written; values past 2^63 wrap and can pass | Ports are canonical decimal `1`-`65535` with no leading zero |
| NUL bytes | Silently dropped from a configuration line, joining its neighbors, and from runtime records by `read` | Rejected as `config line N: invalid NUL byte`; a runtime record containing one fails as an invalid record or binding |
| Non-ASCII values | The value allowlist's letter ranges follow the locale, so `hé` passes under a UTF-8 locale and fails under `LC_ALL=C`; so did the target-override and generation-nonce patterns | Names, values, target overrides, and nonces are ASCII-only in every locale, matching Bash under `LC_ALL=C` |
| Unicode blank lines | Under a UTF-8 locale, a line of Unicode whitespace (U+2003, U+3000, ...) is blank, and one followed by `#` is a comment | Only ASCII whitespace makes a line blank, matching Bash under `LC_ALL=C` |
| Unicode digits | Under a UTF-8 locale, digits such as U+FF11 or U+0661 pass the port check (with an arithmetic error) and are recorded raw | Ports are ASCII digits only |
| Unreadable configuration | The read error is printed by the shell and resolution continues with no profiles, reporting `profile not found` | Reported as `cannot read config: PATH` |
| Directory at a published path | `mv -f` moves the new record or snapshot into the directory (or into a symlinked directory) and reports success | Publication fails; a symlink at the path is replaced, never followed |
| Helper-tool stderr | Failing `mktemp`, `mkdir`, `mv`, `cp`, `rm`, `chmod`, `stat`, `readlink`, or `cd` print their own error line before any fwdports diagnostic | Only the fwdports diagnostic is printed, ending with the operating-system error where there is one |
| Silent failures | Several trust, resolution, and snapshot failures returned a status with no fwdports message: an unreadable link, an executable that is not found, a link chain that is too deep or broken, a result that is not a regular executable, a Termux prefix that does not resolve, a snapshot whose temporary file cannot be created (Linux printed only `mktemp`'s error; macOS printed `cannot create temporary file: TEMPLATE`), protected, or renamed into place, a source that cannot be identified after the copy, a control record with a phase, desire, PID, or probe outside its set, a pointer read whose runtime root is missing, a runtime node whose metadata cannot be reread mid-operation, and an eviction whose forward names no readable port | Each failure carries a diagnostic (`cannot read symbolic link: PATH`, `executable not found`, `cannot follow symbolic links: PATH`, `not a regular executable file: PATH`, `cannot resolve the Termux prefix`, `cannot create snapshot in DIR: ERROR`, `cannot protect snapshot: PATH: ERROR`, `cannot publish snapshot: PATH: ERROR`, `trusted source changed while being copied`, `generation control has an invalid value`, `runtime root is unavailable`, `cannot inspect PATH: ERROR`, and `cannot parse local-forward port`) that callers may print; the outcome is unchanged |
| Sticky ancestors on macOS | BSD `stat -f %Lp` omits special bits, so the sticky-directory exception never applied and an executable under `/private/tmp` was rejected; ancestor diagnostics showed `777` for a `1777` directory | The exception in `docs/design.md` applies on every platform, as it did on Linux; this is the one entry that accepts more than shipped Bash, and only on macOS. Modes in diagnostics include special bits everywhere |
| Modes without owner bits | The mode text had to match `^[0-7]{3,4}$`: GNU `stat %a` printed `1044` and passed it, while macOS printed `44` and failed it as `path mode is invalid` | A mode with no owner permission bit is invalid on every platform, whatever its special bits; Linux is stricter than before |
| Unset `PATH` | `type -P` fell back to a compiled-in default path that includes `.` | Nothing is found |
| `~user` and other tilde forms in `PATH` | `type -P` searched `~user` as that user's home, `~+` as `$PWD`, `~-` as `$OLDPWD`, and `~` with `HOME` unset as the current user's home from the password database | `~` and `~/...` expand from `HOME` (an empty expansion means the working directory, as in Bash); any other tilde form, or `~` without `HOME`, fails with `cannot expand PATH entry: ENTRY` when the search reaches it |
| Trailing newlines in paths | Command substitution stripped trailing newlines from `readlink` targets, `type -P` results, and the `cd -P ... && pwd -P` canonicalization of anchors, link-target directories, executable directories, and the Termux prefix, so a link to `tool<newline>` was resolved as `tool` | Paths are used byte for byte |
| Non-UTF-8 paths in diagnostics | Printed as raw bytes | Invalid UTF-8 is shown as U+FFFD; the check itself still uses the exact bytes |
| Snapshot source | `cp` read whatever the path named; only a before/after comparison of owner, mode, device, inode, size, and whole-second mtime caught a swap | The source's final component is opened without following a link and must be the inode identified before the copy, and the comparison adds ctime and sub-second timestamps |
| Symlinked generations directory | `mkdir -p` and `chmod` passed through it, so a start created its generation in the link's target, where every later check refused it | Refused when the generation is created, as `generations directory is not a regular directory` |
| External driver snapshot directory | `mkdir -p` and `chmod` followed a link at `generation/drivers`, even before snapshot publication refused it | The generation and the snapshot directory must be real and trusted before fwdports modifies the directory or writes a copy |
| External driver API query | Command substitution discarded NUL bytes, and the digest was made after the query, so a query could rewrite the executable it was meant to describe | A NUL is not a version digit, and a changed snapshot is discarded instead of recording the new bytes |
| External driver scripts without a shebang | Bash could interpret an executable text file even when the OS returned `ENOEXEC` | The Rust binary does not provide an implicit Bash interpreter; scripts should declare theirs in a shebang |
| External driver operation paths | The shell's internal launcher accepted relative paths, and an executable name without a slash could be checked in the working directory but executed from `PATH` | The launcher requires absolute snapshot, manifest, and runtime paths; the lifecycle already supplies those |
| External driver digest record | The desired-state comparison read a link at `drivers/NAME.digest` and let command substitution discard NUL bytes | Only a real regular record with the exact lowercase SHA-256 digits, allowing trailing linefeeds, can match the configured source |
| Controller fields in the control record | An empty controller start identity was written, producing a record the reader then rejected; any run of digits was accepted as a controller PID, and the start identity could be any bytes | A start identity must be non-empty UTF-8 without a carriage return (one cannot be written otherwise), and a PID must fit in 32 bits; a record breaking either fails the read with `generation control has an invalid value` |
| Lock filesystems without `flock` | The symlink lock worked on any filesystem with symlinks | Where `flock` is unsupported (some network filesystems), every lifecycle command fails with `cannot lock lifecycle lock: ERROR` |
| Health check tool | Checks ran `nc -z -w 5`; without `nc` a check reported `unavailable (nc not installed)` and counted as failing | Checks connect natively with the same five-second bound per address, so they never report unavailable |
| Unreadable group members | macOS `ps` showed every session as `0` and listed every process, so a group member running as another user (a setuid program, say) passed the same-session check | A live member whose session, terminal, or start the kernel withholds (on macOS, one running with another effective user) makes the group unverifiable; it is still a member, never silently dropped |
| Zombie group members | Every member was compared, so an unreaped zombie that had lost its terminal made the group unverifiable and refused the signal | Zombies are skipped when a group is verified: they cannot receive a signal |
| Vanished pane terminal | Terminals were compared by name, so members could still be verified after the pane's terminal device was removed | Terminals are compared by device number, which the caller resolves from the recorded path; a terminal that no longer exists verifies nothing |
| Zombie-only process group | One scan showing only zombies proved the group empty | Absence of live members needs two scans, as absence of any member did |
| Silent tmux and evidence failures | A tmux command's failure returned a status with no fwdports message (only tmux's own error, if any), and so did a session holding another nonce when a pane was configured, focused, or its window aborted, a pane or window tmux placed elsewhere, an empty pane command for a split or the controller window, an unusable controller start directory, a controller identity whose session was then aborted, an evidence record with a malformed line, a pane leader whose start identity could not be read, an unreadable session nonce during verification, and evidence that could not be written | Each carries a diagnostic, such as `tmux command failed`, `tmux session nonce does not match generation`, `tmux returned an unexpected reply`, `tmux returned invalid controller identity`, `pane evidence has an invalid record`, `cannot inspect tmux pane leader`, `cannot read the tmux session nonce`, and `cannot write pane evidence: ERROR`; the outcome is unchanged |
| Evidence paths | The reader matched `legs/*/pane` as a glob, so evidence at `legs/a/b/pane` or under a leg name the writer refused was read | Evidence is read only where it is written: `controller.pane` or `legs/LEG/pane` with `LEG` an identifier |
| Panes no longer shown live | tmux marks a pane dead (before 3.8) or clears its PID (since 3.8) when its terminal closes, and Bash took either, or a killed pane, session, or server, as a dead pane, even while the recorded leader, having redirected its output and ignored the hangup, kept running | Such a pane is down only once the recorded leader lifetime has ended or only its zombie remains; a leader still running is reported as `recorded leader outlived its pane terminal`, and a process at its PID whose start the kernel withholds, unless it is in another group or session, as `cannot inspect tmux pane leader`; neither proves liveness or death |
| tmux that cannot run | A tmux client that could not be started (status 126 or 127) or was killed by a signal answered the session and pane queries like a missing session | A client that exits unsuccessfully (a missing server, session, or pane, but also an unreachable or incompatible server) means the pane is gone; one that cannot be started (`cannot run tmux: ERROR`) or is killed (`tmux was killed by a signal`) is ambiguous |
| Session creation rollback | A session that failed its read-back was killed by ID, whatever nonce it then held | It is killed only while it holds the new generation's nonce; one reading back another may be another generation's session on a restarted server |
| Numbers in pane evidence | Leading zeros were accepted, then compared as text with tmux's and the kernel's canonical numbers, so a live pane's never matched; with the pane gone, such evidence (or a leader PID of 0) read as down before any comparison | Numbers must be canonical, and a nonzero PID and group; anything else makes the evidence binding invalid, which is ambiguous even when the pane is gone |
| Leader session in pane evidence | The group stop compared members with the recorded session ID, whatever it was, and the session stop ignored it (accepting the `0` Bash recorded on macOS) | Evidence whose leader is not its own session (as tmux's `setsid` makes it) proves no ownership |
| Stopping an ambiguous pane | A pane that could be proven neither live nor down was refused with `recorded leader is no longer live; its group remains`, as if it were down | It is refused with `pane ownership cannot be verified: REASON`, giving what made it ambiguous; nothing is signaled either way |
| Withdrawn stop authority | Only the first check printed `generation no longer authorizes cleanup`; a withdrawal found at a later signal boundary failed silently, and authority was not rechecked between the group verification and KILL | Every withdrawal carries that diagnostic, and KILL waits on the same recheck as TERM |
| Retried session verification | Each failed attempt of the bounded session verification printed its diagnostic, even when a later attempt succeeded | Only the last failure of an exhausted bound is reported |
| Removing a session tmux cannot answer for | A tmux client that could not start or was killed by a signal answered `has-session` like a missing session, so the session was taken as removed and the generation deleted; an unreadable nonce failed silently | Such a client is an error (`cannot run tmux: ERROR`, `tmux was killed by a signal`), and so is an unreadable nonce (`cannot read the tmux session nonce`); the generation is kept |
| Evidence in a directory that is no leg | Session removal read `legs/*/pane` under any name the glob matched (dot names aside), and counted the pane it recorded | Evidence under a name that is not a leg's refuses removal (`pane evidence found outside any leg`), since the reader would refuse it and skipping it could leave a recorded pane unaccounted for; an unlistable `legs` directory refuses it too, where Bash's glob found nothing |
| Synchronized panes | A Ctrl-C typed into a pane whose window had `synchronize-panes` on was copied into every pane of the window, including unrecorded ones and other ettun legs | The interrupt first turns `synchronize-panes` off for the recorded pane, in the same tmux command sequence; a stop that fails leaves it off on that pane |
| Empty window names | `read` collapsed the empty field, so a pane in a window renamed to the empty string had no reported location | The window is reported with the name `custom`, as any other non-identifier name is |
| SSH gate identity | The SSH and ET gates compared the `ssh` or `et` file's device, inode, mode, size, and whole-second modification time | It also compares the owner, the sub-second modification time, and the change time, so a replacement that restores the old metadata, or a `chmod` and back, is drift too |
| Duplicate local ports | Built-in local forwards were compared as written, so `8080` and `08080` passed as different ports although both bind 8080 | Ports are compared as numbers, and the diagnostic names the port in plain decimal (`local forward port 8080 is claimed more than once`, where Bash echoed `08080`) |
| autossh version record | The whole `autossh -V` output was recorded, so a multi-line answer broke the one-line `version` record | The first line naming autossh is recorded, without trailing whitespace; output that is not UTF-8 is read lossily |
| Unrecordable executable paths | An `ssh`, autossh, or `et` path containing a newline was written into its record and split it | Resolution refuses it (`OpenSSH executable path cannot be recorded`, `Eternal Terminal executable path cannot be recorded`) |
| Dependency diagnostics | An unavailable `ssh` or `et` reported only the requested name; an autossh that could not be inspected, an ET binary that could not be hashed, an ET log directory or runtime directory that could not be created, and a write of an ET record failed silently or with only the tool's error | The cause is reported (`OpenSSH executable is not available: ssh: executable not found`, `autossh is not available: executable not found`, `cannot identify autossh executable`, `Eternal Terminal executable is not available: et: executable not found`, `cannot hash Eternal Terminal executable: ERROR`, `cannot create ET log directory: ERROR`, `cannot prepare ET runtime directories: ERROR`, `cannot write ET launch: ERROR`) |
| Version probes | `ssh -V`, `autossh -V`, `ssh -G`, `et --version`, and `et --help` inherited the caller's standard input | They run with no input, so a probe can never read from or block on the user's terminal |
| Oversized OpenSSH versions | A version number beyond signed 64 bits wrapped in Bash's arithmetic to an arbitrary value, usually negative and so refused, sometimes positive and accepted | Any number beyond signed 64 bits is refused (`OpenSSH 7.6 or newer is required`) |
| SSH gate records and arguments | The gate followed a symlink at `ssh-identity` or `ssh-digest`, and passed arguments that are not text through to `ssh -G` | A linked record is binary drift, and an argument that is not text (the argv grammar is ASCII) is configuration drift |
| ET gate records | The ET launch gate and the bootstrap shim followed a symlink at `et-source`, `et-target`, `et-argv`, or `et-ssh-argv` (only the route file was checked), and the shim exited 70 without a message when they were unusable | A linked record is binary drift (`et-source`) or generation drift; the shim reports `ET SSH bootstrap files are unusable`, still with status 70 |
| ET log path | A log path holding a tab or line break was written into `et-argv`, which the launch gate then refused as generation drift | Preparation refuses it (`ET log path cannot be recorded`) |
| ET version output | `et --version` and `et --help` were read with stdout and stderr interleaved | stdout is read before stderr. ET answers on one stream; for `--version` output on both is refused by the whole-output match either way, and the `--help` check looks for each option on its own, so the order cannot matter |
| ET runtime path | A runtime below a state directory whose name holds `:` split ET's `PATH` there, so ET found the ambient `ssh` instead of the shim and bootstrapped with no hardening and no gate | Preparation refuses the runtime (`ET runtime path cannot lead PATH: it must be absolute without ':'`), and the launch gate treats one as generation drift |
| ET bootstrap shim shape | A direct-route call needed only two arguments, and the hardened options were whatever `et-ssh-argv` held | The destination may not be empty or start with `-`, the remote command may not be empty (as for a ProxyJump call), and `et-ssh-argv` must hold exactly the compiled-in options; anything else fails closed |
| ET `PATH` fallback | With `PATH` unset, `${PATH:-/usr/bin:/bin}` gave Bash's compiled-in default, which on some builds includes `.` | `/usr/bin:/bin` follows the shim directory whether `PATH` is unset or empty |
| Loopback listener probe | `nc -z` decided whether an empty or failed inspection hid a listener, and whether eviction had freed the port; without `nc` the probe reported the port closed, so eviction succeeded even with a listener still bound | A native TCP connection to `127.0.0.1` decides, so the probe always runs; diagnostics say `listener details (connect)` instead of `(nc)` |
| `/proc` listener lookup | Eviction's fallback needed `ls` and parsed its listing of `/proc/*/fd` | `/proc` is read directly, so the fallback needs no `ls` |
| Eviction diagnostics | Inspector failures and surviving PIDs were printed as they happened, even when a later phase reclaimed the port | Only a failed eviction is reported: the surviving PIDs if any were seen, otherwise that the listener has no visible PID, followed by the inspector failure when there was one |
| Process-group PIDs | A discovered PID of `0` would have signalled fwdports's own process group | Zero and negative PIDs are never signalled |
| Intermediate SSH records | Preparation wrote `ssh-source` and `ssh-effective-digest` and copied them into the gate; ET preparation also wrote `et-ssh-source` and each bootstrap endpoint's argv and digest files; and the forced-rebuild dependency check wrote records nobody read | The gates' `ssh-identity` and `ssh-digest` are written directly, and the dependency check writes nothing |
| Listener inspectors | `ss` and `lsof` were whatever `command -v` found on `PATH`: a non-executable one failed with status 126 (`ss failed while checking local port N`), and an unexpandable `PATH` entry was searched | They pass the same trust checks as the transports, since their output decides what eviction signals; one that is missing or untrusted counts as absent (`lsof or ss is required to check local ports`). They run from their canonical path under their own name, so a multi-call binary's applet still answers |
| Port numbers in diagnostics | Listener diagnostics echoed the port as the forward wrote it (`local forward port 02020 already has a listener`) | Every listener and eviction diagnostic names the port in plain decimal (`2020`), the port the inspectors were asked about |
| Listener diagnostic lines | Each line of an occupied-port diagnostic carried its own `fwdports:` prefix | The message is two lines and the report; a caller prefixes only the first |
| Listener discovery output | Discovery lines that were not PIDs (`14x`, an overflowing number) counted as listeners still present, PIDs from `/proc` came in text order, inspectors read the caller's standard input, and their output was shown byte for byte | Lines that are not PIDs are ignored, `/proc` order is numeric, inspectors run with no input, and output that is not UTF-8 is shown lossily |
| Built-in launcher provenance | The runner executed the named generation gate script, and the direct SSH gate used the argv supplied by its caller | Runner and gate aliases must match the generation's private image, and the direct SSH gate reads only the prepared argv and target, including when called by autossh |
| ettun generation records | Shell commands normalized some malformed fields, and an argument of the right length could still hold an option where a forward port belonged | The outer gate validates the complete provider shape, numeric ports, and recorded capabilities again. Invalid records are generation drift |
| ettun snapshots | A destination created after the existence check could be overwritten by the final rename | Publication does not replace an existing destination, even if it appeared during the copy |
| Busy adapter executable | Validation and capability discovery invoked the snapshot directly, and a capability query that could not even spawn was treated as a legacy adapter declining the option | A transient `ETXTBSY` before spawning is retried within a short bound, including during foreground preparation. Other launch errors, or a persistently busy executable, retain the actual error |
| SSH retry after a stable connection | After a 60-second connection exited, Bash reset its consecutive failures to zero and passed negative one to the delay helper. That helper refused it and the runner exited | Rust resets the failure count and retries after the first-step delay without treating a stable connection as a launch failure |
| Runner image selection | The installed launcher and its shell modules were opened by path | A generation pins one image and binds all leg entry points to it. On Linux the pin copies the running inode via procfs. On macOS, where a running executable has no procfs handle, the pin opens its reported path and checks the opened image for changes while copying. Install before starting a generation, rather than replacing that path during startup |
| Built-in runner backoff interruption | A synchronous shell `sleep` could delay responding to a stop until the backoff elapsed | A stop wakes the retry wait immediately, without launching another child |
| Native generation format | Bash did not distinguish generations another implementation wrote in the same layout | The generation's private pinned executable must be present before normal status or recovery treats its pointers as native. A Bash-started session remains unowned until an explicit forced start |
| Controller readiness | Start read the PID and start time but did not authenticate the readiness record's complete binding. A writer could replace the record another controller had just published | Readiness is published once, with an atomic no-replacement operation. Start verifies its schema, generation, manifest digest, and live pane identity before activation |
| Controller lifetime | A successful `kill -0` and matching start time counted an exited, unreaped controller as live | An inert process does not count as a live controller |
| Cleanup changing evidence | Stop rechecked paths captured before live cleanup, then rescanned on final session removal. A driver could change the evidence set during cleanup | Stop checks that the evidence set and its records are unchanged across both advisory passes and revalidates the lifecycle lock. Withdrawal of authority keeps the generation |
| Session-name matching | An existing session with a matching prefix could be mistaken for the configured session. Forced reset removed the match by name | Discovery requires the exact name. Only for explicit forced replacement, the exact session ID is rechecked against the same socket, server lifetime, and session creation time before it is removed by ID |
| Forced generation removal | Forced reset globbed beneath `generations`, following a directory symlink. It left dotfiles in the owned generations directory | Forced reset removes the private generations directory as one tree, never following a symlink to a different directory |
| Controller timing | Bash's arithmetic could interpret zero-prefixed tick counts as octal or wrap oversized values | Durations use canonical decimal seconds, tick counts are decimal within the unsigned 64-bit range, and out-of-range values are refused |
| Unsafe attach evidence | The attach selector skipped a linked or non-regular pane record while looking for the first declared leg | Only an absent record is skipped. An existing record that cannot be authenticated aborts attach rather than focusing a different leg |
