# Design contract

## Scope

`fwdports` supervises one selected profile in one owned tmux session. Profiles
are alternative desired states, not concurrent instances. The public core owns
configuration, lifecycle, observation, repair, and built-in transport behavior;
consumer-specific policy belongs in profile data or a trusted executable
driver.

The built-ins are `ssh`, explicit `autossh`, explicit stock Eternal Terminal
(`et`), and explicit public `ettun`. Extensions are executable boundaries: the
versioned driver API adds a complete driver, while an ettun `transport` adapter
supplies ettun's legacy or capability-negotiated connection contract and may
opt into one foreground preparation operation. There are no sourced plug-ins,
raw shell command options, or evaluated configuration fragments.

## Commands

```text
fwdports [start] [TARGET] [--profile NAME] [--config FILE] [--force]
fwdports repair LEG [TARGET] [--profile NAME] [--config FILE] [--force]
fwdports --et-route PORT [--config FILE]
fwdports status
fwdports inspect
fwdports stop
fwdports attach
fwdports --version
fwdports --driver-api-version
fwdports --help
```

`start` is implied when the first token is a target or a start option. `TARGET`
overrides the selected leg target where its driver supports that concept.
Repeated start with an identical fingerprint reconciles the current generation.
A different fingerprint is refused unless `--force`; force checks the
replacement dependencies first, then resets unconditionally (best-effort
authenticated stop, raw removal of stale pointers and generations,
residual session kill, eviction of listeners on desired local-forward
ports) before creating the new one. A matching fingerprint under `--force`
rebuilds as well; only a plain repeated start is a no-churn success.

### ET route lookup

`--et-route PORT` resolves every profile from the same trusted configuration
snapshot used by `start`. The caller supplies a known local SSH port. The
matching built-in `et` leg must forward between loopback addresses
(`127.0.0.1`, `localhost` or `[::1]`). The forwarded service may use any port.
The query prints the leg's `host`, a tab, its ET server `port` (default
`2022`) and a newline. Identical inherited mappings agree. Another claim on
the local port with a different forward, server or driver makes it ambiguous.

The query describes configuration only. It ignores running generations and
target overrides, runs no drivers and makes no connections. A missing route,
ambiguous mapping or configuration error returns status 1 with a diagnostic
on stderr and empty stdout. Invalid arguments return status 64.

## Data grammar

Each non-comment line is one whitespace-delimited record:

```text
profile NAME [extends PARENT]
leg LEG [DRIVER]
set LEG KEY VALUE
reset LEG
check LEG loopback PORT [LABEL]
check LEG tcp HOST PORT [LABEL]
failure LEG restart|preserve
```

Names and values use deliberately restricted printable token grammars. V1 has
no quoting, substitutions, includes, or multiline values. Duplicate profiles
or legs, unknown records, unsafe tokens, inheritance cycles, and excessive
inheritance depth fail before any tmux or runtime mutation.

An omitted leg driver means `ssh`. Inheritance resolves parents first. `reset`
clears a previously declared leg's inherited options, checks, and failure
policy while retaining its driver identity. Driver identity cannot change
through inheritance.

## Built-in SSH records

The two SSH-family built-ins understand:

```text
host
local-forward
remote-forward
identity-file
connect-timeout
server-alive-interval
server-alive-count-max
tcp-keep-alive
batch-mode
```

Forward records may repeat; scalar records use the last resolved value. At
least one local or remote forward is required. Core forces foreground,
no-session operation, forward-failure detection, disabled multiplex reuse,
disabled tunnel devices, and disabled local commands. Raw SSH options are not
accepted because they would bypass validation and desired-state fingerprinting.
Built-in legs must use distinct local bind ports across the complete resolved
profile so one successful leg cannot mask another leg's deterministic bind
failure.

## Built-in Eternal Terminal records

The `et` built-in understands:

```text
host
port
local-forward
remote-forward
```

`port` is the ET server port and is deliberately separate from `host`; it
defaults to ET's standard 2022 when omitted. SSH bootstrap ports still come
from SSH configuration, and the remote host must run a compatible `etserver`.
The initial implementation
supports at most one local and one remote forward per leg because ET 7.0.0
accepts one value for each option and does not correctly combine multiple
four-part values. ET forwards therefore use the explicit
`BIND_HOST:BIND_PORT:DESTINATION_HOST:DESTINATION_PORT` network form with
numeric, nonzero ports; its range, socket, and two-part forms are outside the
shared configuration surface. A local forward must have a matching `loopback`
or `tcp` check for its bind host and port. ET can remain alive after a local
bind error, so requiring that check prevents process liveness from being
mistaken for endpoint health.

The driver requires stable ET 7.0.0 or newer and treats later releases as
backward compatible with that command and SSH-bootstrap contract. It rejects
older, prerelease, and malformed versions, then verifies every required public
option before launch. It runs with no terminal, disables telemetry, sends logs
to the owned tmux pane, and keeps temporary state under the private generation.
Hostnames, IPv4 addresses, SSH aliases, users, and an optional ET server `port`
are supported. Raw IPv6 literals are deliberately deferred; an SSH alias may
resolve to IPv6 without exposing ET's ambiguous literal parsing to the
configuration surface. One single-hop `ProxyJump` SSH alias is supported when
the jump resolves directly over its default SSH port. The destination and jump
configurations are bound independently, as are ET's destination-bootstrap and
jump-relay SSH call shapes. `ProxyCommand`, nested or multi-hop jumps,
forwarding, remote commands, agent forwarding, and `SetEnv` remain rejected.

## Built-in ettun records

The `ettun` built-in understands:

```text
host
local-forward (optional)
remote-forward (optional)
transport (optional)
```

`host` is the ET-accessible relay host. At most one `local-forward` and at most
one `remote-forward` may use the explicit
`127.0.0.1:BIND_PORT:TARGET:TARGET_PORT` form; at least one route is required.
Direct local-only profiles retain the public
`ettun VIA LOCAL_PORT TARGET TARGET_PORT` interface. ProxyJump, reverse-only,
and mixed profiles use ettun's explicit option groups. Non-loopback
binds, sockets, ranges, and raw IPv6 literals are rejected. A matching local
check is required whenever a local route exists so process liveness cannot be
reported as endpoint health.

Preparation resolves and authenticates both the public `ettun` executable and
its selected transport before any tmux session or earlier leg starts. With no
`transport` record, fwdports selects stock ET 7.0.0 plus the exact OpenSSH
bootstrap and requires a direct-host-safe `host`. When that host resolves to a
validated single-hop `ProxyJump`, fwdports records `--jump-host` in the public
ettun argv rather than hiding route selection inside the nested ET executable.
The nested gate still verifies that ettun's resulting `--jumphost` argument and
both SSH configurations match the prepared route. It accepts only ettun's
reviewed ET argv shapes: the long-option form, whose
`--terminal-path 'env NO_TMUX=1 etterminal'` is pinned literally because it
runs as remote shell text, and, while installed ettun versions catch up, the
earlier short-option form. It also checks ettun's non-core local commands
(base64, gzip, mkfifo, od, and tee) during dependency preflight. Standard
`admin`-group-writable macOS application and package-manager ancestry is
accepted only when the current user belongs to that root-capable group; other
shared groups and non-sticky world-writable ancestry remain invalid. The
ordinary trusted-owner sticky-directory exception is unchanged. A declared
adapter must be one executable token, must remain in the foreground when called
by ettun, must not call `setsid`, daemonize, change real user identity, or
otherwise escape the pane process session, and must implement a noninteractive
`--fwdports-validate` call that returns success only when all of its own nested
dependencies are usable. Validation may write actionable diagnostics to
standard error; its standard output is ignored.

Adapter capabilities are queried noninteractively with
`--ettun-capabilities` and retained as a bounded, validated generation record.
A reverse route requires `connect-v2`. If the adapter also declares
`fwdports-prepare-v1`, fwdports invokes the immutable adapter snapshot as
`ADAPTER --fwdports-prepare-v1 MANIFEST LEG RUNTIME_DIR` after every leg has
validated and before creating tmux. That operation inherits the invoking
terminal, may write private state only beneath its runtime directory, and must
return synchronously without surviving descendants. Adapters without the
capability retain the existing noninteractive start path. An adapter declares
`unattended-restart-v1` to have its leg
[restart an ended session](#restarting-an-ended-session). It must then never
prompt while `ETTUN_UNATTENDED=1` is set, and exit 78 if it would have to.

The public engine must advertise `remote-port-slot-v1`. Before foreground
preparation, fwdports assigns every ettun leg one distinct slot from 0 through
818 in canonical manifest order. Assignment starts from the manifest digest,
uses deterministic open addressing, and excludes the slot residue of every
declared route endpoint port in the generated range. The engine maps
attempt, role, and slot as
`49152 + (attempt * 4 + role) * 819 + slot`, partitioning 16,380 ports across
five attempts and four remote roles. Its local control listener remains in the
same slot while avoiding the current remote tuple. Exhaustion fails before any
interactive preparation or tmux creation.

Preparation copies the engine and any selected adapter into generation-owned
snapshots after before/after identity and digest checks. The generation gate
rechecks the installed executable identities and hashes immediately before
launch, executes the engine snapshot, removes ambient ettun transport and
identity and allocation overrides, exports only the generation's slot and
adapter snapshot, and keeps temporary state generation-private. An authenticated
`single-invocation-v1` capability is converted into a pinned engine assertion;
ambient assertions are removed. That keeps worker re-execs and later adapter
calls on one immutable set of bytes and one prepared retry policy. The stock-ET
path exports a generation-owned ET
wrapper instead of the raw executable. That wrapper fixes `TERM`, disables
telemetry, binds and rechecks ET's effective SSH view, and routes the reviewed
bootstrap shape through the private hardened SSH shim. `ettun` owns its
reconnect and authenticated relay-cleanup policy; fwdports adds no second
retry loop.

## Restarting an ended session

An ET client survives a network change, but not a restart of its server: the
new server does not know the session, and the client exits, usually with
status 0. A leg whose session worked and then ended starts another one in the
same pane, so its tmux identity and the other legs do not change.

- `ettun` does this itself. The gate turns it on with
  `ETTUN_SESSION_RESTART_V1` when the engine's help lists
  `session-restart-v1` and the transport cannot prompt: stock ET, or an adapter
  that declares `unattended-restart-v1`. Without either, the leg ends with its
  session, as before.
- The runner does it for `et`, once a session has worked for 60 seconds. The
  SSH shim records when the login succeeded, so time spent at a password prompt
  or waiting for a dead host does not count. A client that ends earlier fails
  its leg, as before.

Waits double from 1 to 30 seconds. While a restart waits or connects, the leg
runtime's `session-restarts` record holds its number for `status`. The record
goes away when ettun's tunnel is ready or, for `et`, when the SSH login has
succeeded.

Restarts are unattended (`ETTUN_UNATTENDED=1`). The SSH shim first passes the
same gate with the same arguments, then adds its own options: batch mode,
connection and total time limits, and no security-key algorithms, because those
wait for a touch even in batch mode. A jump route is given as an explicit proxy
command with the same options, since `-J` would start a second client without
them.

A refusal in a restart can pass: a server that is still booting can refuse
every login, and a failed name lookup can look like a changed SSH
configuration. So a gate refusal, a refused login, or a login that reaches the
time limit is tried again. After 20 of them without a successful login in
between, the gates return status 78, which ends the leg. Network failures do
not count, but do not start the count again either. The leg's pane then names
the reason. With `CanonicalizeHostname`, a name lookup that fails for longer
than that ends the leg too, because the gate cannot tell it from drift.

A key in an SSH agent can still ask by itself, for example for a touch or a
confirmation. OpenSSH cannot tell, so each attempt then waits for the time
limit, and the count above ends the leg.

## Whether a tunnel carries traffic

A connect to a local forward proves little: the local ET client accepts it even
without a network. When the engine's help lists `session-traffic-v1`, the gate
sets `ETTUN_SESSION_TRAFFIC_V1`. ettun then asks the far side through the ready
tunnel every 15 seconds and keeps the outcome in the leg runtime's
`session-traffic` record. An `ettun` leg counts as

- working only when the far side answered and the record is at most 30 seconds
  old,
- silent only when the far side has not answered for 60 seconds without a sleep
  in between, and the record says so freshly,
- unverified in every other case: a shorter wait, the time right after a sleep, a
  session that is not ready yet, or an engine that cannot report.

An answer also proves a leg without a local check, such as a reverse one. It does
not prove that a service behind the tunnel runs.

A stock `et` leg has no such record, and its client also accepts connections
without a network. Its checks therefore wait up to 2 seconds for a first byte. A
login banner, as SSH servers send, proves the tunnel. Without one the leg is
`live/unverified`: the tunnel may be down, or its service waits for the client to
speak first, as web servers do. Such a check runs again after one interval, and
then backs off, doubling to 10 minutes: ET keeps connections made during an outage
open and delivers all of them afterwards. `status` makes its own checks, so it shows
the recovery at once. `start` can take as long as the current period to notice that
the port of such a leg is refused now.

Silence never makes fwdports replace a leg. ET resumes its session when the
network returns, without another login, and a large upload can delay an answer
for as long as it lasts. `start` therefore keeps silent legs and says so.

## Status vocabulary

- `starting`: a verified pending generation has not become active, or the
  active generation is still preparing.
- `healthy`: the driver is live, every configured service check passes, and the
  far side of every `ettun` leg answers.
- `live/unverified`: the driver is live and has no configured service check,
  its checks have not passed yet during the startup grace period, the far side of
  an `ettun` leg has not answered recently, or nothing answered through the port
  of an `et` leg.
- `degraded`: the driver is live but a configured service check fails, the far
  side of an `ettun` leg is silent, or a leg is restarting its ended session.
- `down`: the driver is not live.
- `controller-down`: active legs may remain, but observation needs an explicit
  `start` to rebuild the generation. Before the rebuild, `start`
  prints the last lines of the controller's pane, which say how it ended.
- `stopping`: replacement is disabled while authenticated cleanup is incomplete.
- `stopped`: no generation is active or pending, and no tmux session uses the
  fwdports session name.
- `unowned-session`: a tmux session uses the fwdports session name without an
  authenticated generation pointer; `status` exits 1 because ownership cannot
  be proven.

Process or monitor liveness is never reported as endpoint health.

`status` prints one vocabulary token on its first line when it can determine
state: it exits 0, or 1 for `unowned-session`. When state cannot be
authenticated or a dependency is missing, it prints no token and exits nonzero,
for example 74 for unauthenticated state or 69 when tmux is unavailable.

For an active running generation (`healthy`, `live/unverified`, `degraded`,
`down`, or `controller-down`), one `  LEG [DRIVER]: STATE` line per leg
follows in manifest order, and is printed only if the generation stayed active
while it was observed. A leg's state uses the same vocabulary, scoped to that
leg:

- `healthy`: the leg is live, each of its checks passes, and the far side of an
  `ettun` leg answers.
- `live/unverified`: the leg is live and has no configured check.
- `live/unverified (REASON)`: the far side of an `ettun` leg has not answered
  recently, or its ettun cannot tell.
- `live/unverified (no answer through: LABEL, ...)`: the named checks of an `et`
  leg connect, but nothing arrives.
- `degraded (no answer for TIME)`: the far side of an `ettun` leg is silent.
- `degraded (failing: LABEL, ...)`: the leg is live but the named checks fail.
- `restarting (restart N)`: the leg is live, its session ended, and it is
  starting another one.
- `down (pane exited)`, `down (driver-reported)`, or `down (no pane)`: the
  leg's pane is dead, its external driver reports it not live, or no pane was
  published.
- `down (replacement not finished)`: the leg is being replaced now, or its
  replacement failed or was interrupted. The next `start` replaces it.

Leg checks are point-in-time local TCP connects like `inspect`'s, and for an `et` leg
wait for a first answer. `status` runs
them itself, in parallel, and while every leg is live the overall token follows
what it just saw rather than the controller's last result. Failures during the
startup grace keep `live/unverified`. Reading status never changes the
controller's result or schedule.

`inspect` is the human-readable companion; like `status`, it corrects the
controller's last result by what it just saw. It authenticates the active pointer
and manifest before emitting a report, then shows controller and leg tmux
identities, supervisor or driver-reported liveness, standard forwards, and a
bounded point-in-time result for every normalized check. A configured check is
always labeled as a local TCP connect probe, for an `et` leg one that waits for an
answer. It is not described as end-to-end
tunnel or application health because the probe sends no payload and cannot
establish either claim. Built-in panes are labeled as live supervisors rather
than live transports because direct SSH may be between retry attempts.

## Reconciliation

Each foreground transport owns reconnect behavior while its tmux pane remains
alive. Direct SSH retries with a 1, 2, 4, 8, 16, 30-second cap and resets its
backoff after stable operation. Autossh owns child retries while its monitor is
live; ET and ettun own reconnects inside their single foreground processes, and
a session that ended for good is restarted as described above; an external
driver owns retry policy inside its foreground `run` process.

The controller observes configured service checks and publishes status; it does
not mutate transport panes in the background. An explicit matching `start`
retains a live healthy or unchecked (`live/unverified`) generation, including one
still in its startup grace, and one whose failed checks have all recovered since.
Otherwise it looks at every leg and replaces only the broken ones:

- a leg whose pane has exited;
- a live leg whose check fails, unless its policy is `preserve`, it is restarting
  its ended session, or it is still connecting. That is so within the startup grace
  of its process, while the login of an `et` leg has not succeeded yet, and while an
  `ettun` leg that records traffic had no ready session yet. OpenSSH and an ettun
  without that record cannot tell, so such a leg is replaced after its grace even if
  it waits for a login.

`start` names every leg it leaves alone for one of these reasons. A silent leg is not
broken. Ending its session would drop connections that can resume, and could ask for
a login.

The complete generation is authenticated, removed and started again when no leg is
left, when its controller is dead, when a leg of an external driver is down or its
check fails under the same rules, when a down leg's pane was closed, when its pinned
program predates the replacement of single legs, and with `--force`.

### Replacing one leg

`fwdports repair LEG` replaces a leg in any state. For a silent leg it first looks
for an answer through another leg with the same `host` and `transport`. The same goes
for an `et` leg through which nothing answers. Without one
the network is the likely cause, and it asks for `--force`.

A replacement keeps the generation, the tmux session and the pane. It holds the
lifecycle lock, and completes each leg before the next one:

1. It checks the dependencies of every broken leg. If one is missing, nothing is
   touched.
2. It proves the recorded process of the leg, or that all of its processes are gone,
   and writes a `replacing` record that names that process by PID and start. The
   record authorizes a stop of only that process while the generation keeps running.
3. It stops the process as `stop` would, and proves its group or session empty. A
   dead pane alone is no such proof.
4. It clears the leg's runtime except for the pane evidence and the `replacing`
   record, prepares it like a first start, and asks for a login if the leg's
   transport adapter needs one.
5. It starts the new process in the same pane, records it as the pane's evidence and
   removes the `replacing` record. The new process waits for that evidence before it
   starts a transport, and ends by itself after 10 seconds without it.

Whatever fails or is interrupted leaves that leg down and all others alone. `start`
goes on with the next broken leg, reports each failure and returns the status of the
first. It leaves alone a leg whose process it can prove neither alive nor gone, says
so, and returns 74. It never falls back to a rebuild. A later `start` or `stop` waits until a
process that was never recorded has ended.

Every leg runs the program that its generation pinned. A `start` or `repair` by
another version of fwdports therefore hands a replacement over to that program. That
program only replaces legs. If the last leg ended meanwhile, it asks for another
`start`, which then rebuilds the generation with the new version.

Health probes are scheduled by monotonic elapsed time since the controller
activated, never by wall-clock arithmetic, so clock changes cannot skip or
extend observations. The controller probes at activation and then every 250 ms
(or every tick, if shorter) until control state reads back a passing result
(or the profile declares no checks), the startup grace (5 ticks by default)
ends, or 20 s pass; a longer grace probes once per tick until it ends. A
failing result is not published during grace until a passing result has
been published, so a generation whose connections are still coming up reports
`live/unverified` rather than `degraded`; once a pass has been published, a
later failure is published at once. A fresh probe at grace expiry publishes the failure at once. After
that, probes run every interval (30 ticks by default) from that moment, except
that while the latest probe fails, the next one runs a tick after it finishes,
or as long as that probe took if longer (up to the interval), so a slow check
to an unreachable host never runs back to back. Each check keeps its own
schedule: a check that passes runs once per interval even while another one
fails, because every connection it makes reaches the service behind the tunnel,
and some servers penalize sources that connect without logging in. A connection
that comes up after grace, or recovers from an outage, then reports `healthy`
within about a tick rather than an interval; its first passing probe restores
its interval from that probe. A check that has failed for three minutes without
a pass backs off from two ticks, doubling to the interval, so a recovery after a
long outage can take up to an interval to be reported. The same holds for an
answer from the far side of an `ettun` leg, and an unanswered check of an `et` leg
backs off further, as described above. `status` does not wait for that: it runs the
checks itself, and so does `start` when it finds the generation down or degraded. A
result the controller could not publish because a lifecycle command held the
lock is retried at the fast cadence until it reads back. So is one it could not
write, for example because the disk is full: the controller says so in its pane and
keeps running, and the previous record stays in place. The controller never
waits for the lock; foreground commands retry a busy lock for about 250 ms, so
they outlast a probe publication but still fail against another lifecycle
command. Generation invalidation cancels every pending wait.

## State model

Each start creates a stable, never-renamed random generation directory. Its
manifest is immutable; its control file is atomically replaceable observed
state. It stores only the lifecycle phase, desired state, controller identity,
and latest probe result; transport retry counters stay local to the transport
that actually owns them. Small `pending` and `active` files identify a
generation plus manifest digest. A fully written owner record is published by
an atomic, relative symlink to claim the lifecycle lock. The pointer is
accepted only when its in-root candidate name, protected file, embedded nonce,
and repeated target read agree. This avoids both an ownerless lock state and a
hard-link dependency that Android application filesystems cannot provide.

Tmux sessions carry a random generation nonce at creation. Core records pane,
session, PID/start identity, tty, platform session metadata, and PGID evidence.
Cleanup revalidates that evidence before signalling the owned foreground
process group. For ettun, which creates additional worker process groups in
the same session, tmux's authenticated pane leader PID is the kernel SID
anchor. Linux and Termux read the kernel process information under `/proc`.
On macOS, the native process enumerator reads the process table with libproc
and calls `getsid(2)` because the `ps sess` value is not a POSIX SID.
Two complete scans with no live member
are required before absence is accepted, unless another process has the
leader's PID now: a PID is reused only once no session or process group has
that ID, as after a reboot. Zombie and dead rows remain ownership
evidence but are excluded from liveness because they cannot execute or retain a
forwarding socket. Cleanup then uses ettun's bounded first- and second-Ctrl-C
contract through the authenticated tmux pane. It exits copy mode before each
interrupt so tmux cannot consume the stop request as a mode key. A generation
stop delivers every ettun leg's first Ctrl-C, each after its own pane and
session authentication, before waiting on any ettun leg, so their graceful
remote cleanups overlap; legs of other drivers are still terminated in place.
It then waits for and, if needed, escalates each interrupted leg, even after
another leg fails closed. The wait has one deadline for all legs, 4 seconds
after the last first Ctrl-C, and forced exits overlap too, so legs that cannot
drain without a network do not add up. A stop interrupted after that first pass leaves
every ettun leg draining, so a resumed stop's first Ctrl-C can reach ettun as
its second, force-cleanup request. The generation
is removable only with that proof of an empty session.
Ambiguous evidence is retained for manual diagnosis rather than guessed away.

The explicit tmux socket, cleared inherited client variables, session nonce,
and recorded IDs provide isolation and lifecycle authority. The private server
still loads the user's normal tmux configuration so copy-mode, mouse, keys, and
styles behave consistently with their other sessions. Lifecycle-owned display
structure is narrower: labeled transport panes share an even vertical
`forwards` window, while the controller occupies a separate `control` window.
Attach authenticates a recorded transport pane and selects its window before
connecting. The private server forces `destroy-unattached` and
`exit-unattached` off and `exit-empty` on because detached supervision and
server retirement are lifecycle invariants, not presentation preferences.

## Compatibility

The native command runs on Linux (including WSL), macOS, and Android/Termux.
Tests cover native filesystem, process, and socket behavior, with real tmux
on each platform. The release produces x86_64 and AArch64 archives for Linux,
macOS, and Android. Published numeric tool minimums remain conditional on
exact-version CI lanes covering every relied-on feature.
