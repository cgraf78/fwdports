# Security and trust model

`fwdports` narrows lifecycle authority; it is not a sandbox for code the user
chooses to install. User SSH configuration and external driver executables are
trusted same-user inputs. The user's normal tmux configuration is trusted too:
the private server loads it for consistent interaction, while the private
socket and cleared inherited client variables keep it separate from the
ordinary tmux server. Lifecycle-critical `destroy-unattached`,
`exit-unattached`, and `exit-empty` values are overridden on that private
server so a presentation preference cannot end supervision or retain a stale
server. Profile data is non-executable but can intentionally expose network
ports, so it still receives strict syntax and path validation.
The private runtime protocol prevents stale cooperating instances from
claiming one another's state; it does not defend against malicious same-UID
code racing filesystem operations, because that code already has authority to
replace the user's configuration, drivers, and state.

## Filesystem trust

Configuration, driver directories, drivers, and canonical targets are checked
for trusted ownership and mode before use. Symlinks are accepted only after
separate link and canonical-target checks so a dotfiles-managed link does not
bypass parent-chain validation. Driver bytes are copied only after before/after
identity checks; replacement during the copy fails before tmux creation.

Built-in executable parents are checked back to the filesystem root. A
structurally recognized `$PREFIX` in an actual Termux runtime is a trust anchor
because Android's app sandbox protects ancestors using policy that ordinary
Unix mode bits cannot represent; the prefix node and every descendant are still
validated. Both the Android build target and the app-data prefix shape must
match; a generic caller-supplied `PREFIX` grants no such exception. Darwin also
accepts an `admin`-group-writable, non-world-writable ancestor only when its
owner is root or the current user and the current user belongs to that standard
root-capable group. This matches standard macOS `/Applications` and
package-manager layouts without extending trust to arbitrary shared groups.

State and runtime roots are mode 0700, generated files use a restrictive
umask, and manifests/control records are mode 0600. Atomic same-directory
renames publish files only after complete content is available.

## Process ownership

Core never kills by program name, argv substring, port number, `pgrep -f`, or a
bare recorded PID. A generation nonce, tmux relationship, PID start identity,
and the relevant tty and process scope must still agree before TERM is sent.
Most drivers are bounded by the pane leader's process group; KILL is used only
after a bounded condition wait and a second ownership check. Public ettun
deliberately creates additional worker process groups, so its boundary is the
complete kernel process session anchored by the authenticated tmux pane leader
PID. Linux and Termux read process data under `/proc`. On macOS, the native
enumerator reads the process table with libproc and calls `getsid(2)` because
`ps sess` is a sanitized kernel pointer. Every
platform requires two complete scans with no live member, or another process
lifetime at the leader's PID: the kernel gives a PID to a new process only
while no session or process group has that ID. Zombie and dead rows
remain ownership evidence but are inert for cleanup because they cannot execute,
fork, receive another signal, or retain a forwarding socket. Its first terminal
Ctrl-C gets a bounded graceful wait, and a still-authenticated pane receives
ettun's second-Ctrl-C force request. A generation stop interrupts every ettun
leg before waiting on any of them; overlapping the waits grants no extra
authority, because each interrupt and escalation reauthenticates its own pane
and session at the signal boundary. Active copy mode is cancelled in the same
tmux command sequence so it cannot swallow either interrupt. fwdports reports
success only with that proof of an empty session and never
substitutes KILL for ettun's cleanup contract. A missing leader, changed session scope,
surviving session, or incomplete enumeration fails closed. An ettun adapter is
trusted to remain foreground and must not call `setsid`, daemonize, change real
user identity, or otherwise escape that process session.

Local-listener discovery is diagnostic only. `lsof` or `ss` can explain a
conflict; when Android hides another process from `lsof`, a bounded loopback
TCP connect probe can still identify the occupied endpoint. On stock macOS
without `ss`, start first asks `/usr/sbin/lsof` once about every leg's local
ports, when there are at least two distinct ports and at least one built-in
leg. Only a silent no-match counts, and it only lets each built-in leg skip its
own inspector call: each of those ports still gets its loopback probe when its
leg is prepared, and any other answer falls back to the per-port checks and
diagnostics. None of those results grants authority to stop the owner, except
through an explicit forced start:
`--force` evicts listeners on the desired local-forward ports (SIGTERM, then
SIGKILL) after its dependency checks pass, so the rebuild cannot observe a
residual bind. Where the platform exposes no owner-resolution method
(Android hides sockets from lsof and /proc alike), eviction refuses loudly
instead of rebuilding into the conflict.

## SSH consistency

Each generation records one canonical SSH executable identity and a digest of
the complete normalized `ssh -G` result. Direct retries and autossh children
pass through a generation-owned gate that rechecks both immediately before
exec. Drift refuses the retry until an explicit start replaces the leg, which
records both again; the refusal itself does not churn a live connection.

SSH multiplex reuse, tunnel devices, local commands, remote commands, and
ambient forwards are disabled or rejected so the manifest describes every
managed resource. Values are always argv elements—no shell command string is
constructed.

## Eternal Terminal consistency

The ET built-in accepts stable releases from 7.0.0 onward, then records one
canonical executable identity and SHA-256 digest. A generation-owned gate
rechecks both immediately before exec, forces a fixed safe `TERM`, disables
telemetry, and points generic temporary state into a private directory. ET logs
remain visible in its tmux pane.

ET parses SSH configuration itself and later invokes a command named `ssh`.
Preparation therefore rejects ambient configuration that ET would turn into
undeclared forwarding, environment, agent, or remote-command behavior. The
plain effective SSH view is bound before launch and checked both before ET exec
and again after ET has parsed it. A private PATH shim then passes ET's argv
unchanged to a second gate for the exact trusted OpenSSH executable with
forwarding, local commands, multiplexing, agent forwarding, and tunnel devices
disabled.

A single `ProxyJump` alias receives a narrower equivalent treatment. The
destination and jump-host effective configurations are authenticated
separately, and the shim accepts only ET's reviewed destination-bootstrap and
jump-relay argument shapes. For the ettun driver, the validated selector is
also present as the public `ettun --jump-host` argument; the nested ET gate
requires the resulting `--jumphost` value to match the same prepared plan. The
jump must itself be direct and use its default SSH port; `ProxyCommand`, nested
routes, and multi-hop lists remain rejected.

A restart after a session ended runs with nobody at the terminal. The shim
checks the unchanged arguments against the same gates and only then adds
options that stop OpenSSH from prompting, so these options cannot hide drift.
They exclude security-key algorithms. No refused launch ever runs, but a leg
tries again until 20 launches in a row were refused by a gate or the server,
instead of filling a server's log for ever.

## ettun consistency

The ettun built-in records canonical identities and SHA-256 digests for the
public `ettun` engine and its selected transport: stock ET 7.0.0 by default or
an explicitly declared adapter. An adapter must pass its noninteractive nested
dependency validation during transaction preparation. Preparation copies the
engine and any adapter into generation-owned executable snapshots only after
before/after identity and digest checks. The launch gate reauthenticates the
installed sources immediately before launch, then executes the engine snapshot
and exports only the adapter snapshot. Engine worker re-execs and repeated
adapter calls therefore stay on the same reviewed bytes for the generation.
Capability discovery and dependency validation are repeated against the
immutable snapshot before it may receive a foreground preparation call.
All legs validate before any such call, and all calls finish before tmux can
start. The gate also removes ambient transport and client-identity overrides
that are absent from the manifest, replaces any ambient remote-port slot with
the generation-assigned value, pins an authenticated single-invocation adapter
assertion, turns on session restarts only for a transport that cannot prompt,
and keeps temporary state beneath the generation. Distinct slots are
allocated without replacement and exclude declared route endpoint residues;
malformed or missing slot evidence fails closed before the engine runs. Only
loopback-bound local and reverse forwards are accepted by this built-in.

The default stock-ET route never exposes the raw ET executable to ettun. It
exports a generation-owned wrapper that accepts only ettun's reviewed local and
reverse argv shapes, with no option-like values. Those shapes pin one remote
`--terminal-path` literally, which starts the remote login shell with
`NO_TMUX=1`. The wrapper fixes `TERM`, disables telemetry, uses private
temporary state, and places the same authenticated SSH shim used by the direct
ET driver first on `PATH`. Ambient SSH forwarding, remote commands, agents,
environment, and proxy routing are rejected before ET starts and rechecked at
its bootstrap.

## Replacing one leg

A running generation authorizes no signal. To replace a leg, `start` or `repair`
first records which process it replaces, and only that process can then be stopped:
the authority to signal is checked again immediately before each signal, and needs
the active pointer, a running control record, and a `replacing` record that names the
PID and start in the pane's current evidence. A record left over from an interrupted
replacement cannot authorize a stop of the successor, whose start differs.

## Crash behavior

Apart from an interrupted replacement, which leaves its leg down, recovery operates
on an entire authenticated generation. A verified incomplete
pending generation can be rolled back; an active generation remains
authoritative unless its authenticated control record already committed stop
intent. Committed `stopping` cleanup resumes before replacement dependencies
are inspected. Unverifiable remnants are reported and retained rather than
adopted or deleted. This conservative choice favors not signalling an unrelated
process over automatic cleanup in ambiguous states.

The command cannot guarantee cleanup after SIGKILL, host loss, or power failure.
Those limits are documented rather than hidden behind unsafe PID guesses.
