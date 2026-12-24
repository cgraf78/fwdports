# fwdports

[![Tests](https://github.com/cgraf78/fwdports/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/cgraf78/fwdports/actions/workflows/test.yml?query=branch%3Amain)
[![License](https://img.shields.io/badge/license-MIT-67ac09)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20WSL%20%7C%20Termux-lightgrey)](#requirements)

`fwdports` keeps the port forwards you depend on declared in one config file
and running in one tmux session you can `attach` to and `inspect`. Each leg
picks a driver: plain OpenSSH `-L`/`-R` forwards, autossh, Eternal Terminal
7.0.0 or newer for resilient direct-host tunnels,
[ettun](https://github.com/cgraf78/ettun) relays for destinations reached
through an ET host, or a trusted local executable you provide.

Re-running `fwdports` is idempotent: working legs are left alone, and so is a leg
that is restarting its ended session by itself or whose far side does not answer.
A leg that is down, or whose check fails without opting to `preserve`, is replaced in
its own pane without touching the others, and a changed configuration needs
`--force`. Compared with a handful of `ssh -fN` or autossh commands, you get
one place to see what is forwarded, whether each leg is alive, and whether
each checked local port accepts connections, or for an `et` leg answers.

## Install

```bash
curl -fsSL https://raw.githubusercontent.com/cgraf78/fwdports/main/install.sh | bash
```

The installer selects a native archive from the
[GitHub releases](https://github.com/cgraf78/fwdports/releases), verifies its
SHA-256 checksum, and publishes a command link at `$HOME/.local/bin/fwdports`
or `$PREFIX/bin/fwdports` on Termux. The release lives under the installer's
private directory in `${XDG_DATA_HOME:-$HOME/.local/share}/cgraf78`. Rerun
the same command to update. Pass `--version TAG` to install a specific
release, or `--bin-dir /absolute/path` to select a different command directory.
With a supported, authenticated GitHub CLI, online installs also verify the
release attestation. Pass `--require-attestation` to require that check.

For a local or offline archive, pass `--archive PATH` and keep its
`PATH.sha256` sidecar alongside it. Use only an archive you trust. To install
from a source checkout instead, build the binary with Cargo:

```bash
git clone https://github.com/cgraf78/fwdports.git
cd fwdports
cargo install --locked --path .
```

### Upgrade from the Bash checkout

Run `fwdports stop` with the old command before switching. The native
command recognizes the configuration but does not adopt a live Bash
generation. If only the native command is available, `fwdports start --force`
explicitly replaces the old generation after checking the replacement's
dependencies. The standalone installer refuses to replace an independently
managed command link, including one from the old checkout.
If you installed from the checkout yourself, move its command link aside
after checking its target, or choose a separate `--bin-dir`. If Shdeps
manages the command, update it through Shdeps instead of running this
installer over its paths.

## Configuration

The default data-only configuration is
`${XDG_CONFIG_HOME:-$HOME/.config}/fwdports/tunnels.conf`:

```text
profile local-dev
leg web
set web host shell.example.com
set web local-forward 127.0.0.1:8080:127.0.0.1:8080
check web loopback 8080 web
```

Configuration is parsed as records, never evaluated as shell. Omitted drivers
mean `ssh`; select `autossh` explicitly when its monitor semantics are wanted,
select `et` for an Eternal Terminal 7.0.0-or-newer direct connection, or
select `ettun` for relay-backed local and/or reverse forwards through an ET
host.
See [the design contract](docs/design.md) and the directly tested
[examples](examples/README.md) for the complete grammar.

## Usage

```bash
fwdports                       # start the default profile
fwdports host.example.com      # override the profile target
fwdports --profile local-dev
fwdports --et-route 10022      # look up the ET server for a local SSH port
fwdports status
fwdports inspect
fwdports attach
fwdports stop
```

`fwdports --et-route PORT [--config FILE]` reads all configured profiles and
prints the ET host and server port separated by a tab. Use it when you know
the local port forwards SSH to the ET server itself. It requires an unambiguous
loopback-to-loopback `et` forward and works even when fwdports is stopped.

After a successful start, `fwdports` prints the normalized standard forward
records from the immutable generation manifest, without guessing at endpoint
direction beyond the declared `local` or `remote` kind:

```text
fwdports: started profile local-dev
fwdports: forwards
  web [ssh] local 127.0.0.1:8080:127.0.0.1:8080
```

The same compact summary is printed when a matching start is a no-churn
success, so it still describes the active generation. A profile with no standard
forward records says so explicitly; an executable driver may still implement
additional behavior through its own manifest keys.

One owned tmux session is supported. Repeating `start` with the same desired
state is a no-churn success while the generation is live and its checks pass.
Otherwise `start` replaces the broken legs one after another: those that are down,
and live ones with the `restart` policy whose check fails, unless they are still
connecting. All other legs keep their sessions and logins, and `start` names those it
leaves alone although something is wrong with them. A leg that cannot be replaced
stays down, its reason is printed, `start` returns its status, and the next `start`
tries it again. `fwdports repair LEG` replaces one leg on request, for example one
whose far side is silent while the network works. The whole generation is rebuilt only
when no leg or no controller is left, when somebody closed a leg's pane, or for an
external driver's leg. After an upgrade a replaced leg runs the same version as the
others, until `start --force` or a stop and start moves all of them.
A differing configuration requires `--force`, which checks the replacement
dependencies first, then deliberately resets the configured private scope.
It stops a residual session only when it can establish ownership, retires
stale generation state, and evicts listeners on the desired local-forward
ports only after revalidating their process identity. A matching
configuration under `--force` rebuilds as well. Two generations never
overlap. Where the platform exposes no way to identify a listener owner
(Android), force refuses instead of starting a replacement in conflict.

`fwdports attach` connects to that session through its private socket while
retaining the user's normal tmux configuration, including mouse, copy-mode,
key, and style settings. Transport panes live in a `forwards` window, use an
even vertical layout, and show `LEG [DRIVER]` on their borders. The lifecycle
controller runs separately in a `control` window, and each attach refocuses an
authenticated transport pane instead of presenting controller output.
The private server overrides only lifecycle-critical tmux settings:
`destroy-unattached` and `exit-unattached` cannot end supervision when a client
disconnects, while `exit-empty` retires the server after its last owned session
ends.

`fwdports status` prints the overall state token on its first line. While a
generation is active, one line per leg follows in declaration order, so a
partial outage shows which legs are still healthy:

```text
down
  web [ssh]: healthy
  api [ettun]: down (pane exited)
  db [ssh]: degraded (failing: db-listener)
```

An `et` or `ettun` leg whose session ended for good, for example because its ET
server rebooted, starts a new session by itself. Until that works it shows
`restarting (restart N)`, and the overall state is `degraded`. The other legs
keep running. OpenSSH never asks for a password, a passphrase or a security key
touch in a restart. If a login needs one, the leg ends after several attempts,
and `fwdports start` starts it with you there. Until then a plain `start` leaves
the leg alone, and `fwdports repair LEG` replaces it at once. See
[the design](docs/design.md#restarting-an-ended-session).

An `ettun` leg is `healthy` only while its far side answers through the tunnel,
because the local end accepts connections even without a network. After a short
silence, or right after a sleep, it is `live/unverified`; after a minute it is
`degraded (no answer for 1m)`. It resumes by itself when the network returns, so
a plain `start` keeps it. This needs an ettun with `session-traffic-v1`. An `et` leg
is `healthy` when something answers through its checked port, such as an SSH
server's banner, and `live/unverified` when nothing does. See
[the design](docs/design.md#whether-a-tunnel-carries-traffic).

Scripts that only need the overall state can read the first line. For deeper
diagnosis, `fwdports inspect` authenticates the active
generation and reports the overall state, controller and transport pane/window
identities, per-leg supervisor or driver liveness, declared standard forwards,
and a bounded point-in-time result for each configured check. Checks are
described as local TCP connect probes: they show whether the configured address
accepted a connection from the machine running `fwdports`, and for an `et` leg
whether anything answered, not that an application works.

## Drivers

Built-in `ssh`, `autossh`, `et`, and `ettun` share the standard forward record
names where their transport semantics overlap.

The built-in drivers use the platform OpenSSH executable directly by default
instead of an `ssh` wrapper found through PATH; `FWDPORTS_SSH_COMMAND` remains
the explicit override.

Within one start, the ET and stock-ET-backed ettun drivers share successful
version and capability probes for an unchanged native client found by default
on PATH. Scripts are probed each time. Set `FWDPORTS_ET_COMMAND` (or
`FWDPORTS_ETTUN_ET_COMMAND` for ettun) to explicitly select a wrapper or client
whose probes should always run. SSH configuration and launch guards still
check their inputs at the same points.

During automatic client discovery both ET drivers skip a delegating `et`
launcher whose first two lines are exactly `#!/usr/bin/env bash` and
`# fwdports: et route launcher v1`. This lets the launch gate verify and pin
the underlying client. Explicit executable overrides still take precedence.

ET uses an explicit four-part network form. It accepts a direct host or one
single-hop `ProxyJump` SSH alias; the destination and jump-host configurations
and ET's two SSH call shapes are bound separately. `ProxyCommand`, multi-hop
jumps, and other configuration that ET would turn into undeclared behavior are
rejected.
Literal IPv6 targets are deferred; use an SSH alias for an IPv6 host. The
`ettun` built-in accepts at most one loopback-bound `local-forward` and at most
one loopback-bound `remote-forward`, with at least one route required.
Direct local-only profiles retain `ettun VIA LOCAL_PORT TARGET TARGET_PORT`;
ProxyJump, reverse, and mixed profiles use ettun's explicit route form. It
resolves and pins both
`ettun` and its selected transport before creating a tmux session. The
engine and any custom adapter run from generation-owned snapshots, so worker
re-execs and later reconnects cannot adopt an upgrade halfway through the
generation. By default the transport is stock ET 7.0.0 behind the same fixed
`TERM`, private SSH gate, ambient-configuration checks, and telemetry controls
as the direct ET built-in. A validated single-hop `ProxyJump` is passed through
ettun's public `--jump-host` option; the generation gates still bind and check
the destination and jump-host SSH configurations before ET runs. An optional
`transport` setting may name an executable adapter that supports the
noninteractive `--fwdports-validate` dependency check described in the design
contract.
Reverse routes additionally require the adapter's `connect-v2` capability.
An adapter may declare `fwdports-prepare-v1` to receive a foreground
preparation call after every leg validates and before tmux starts; this keeps
interactive authentication on the invoking terminal.
For every generation, fwdports assigns each ettun leg a distinct version-one
remote-port slot and excludes slots implied by every declared route endpoint
port. The immutable launch gate pins that allocation, so concurrently started
legs cannot select overlapping generated relay/control palettes. Adapters that
declare `single-invocation-v1` are also pinned to one invocation; an external
authenticated collision then asks the owning command to restart instead of
repeating adapter authentication. An adapter that never prompts when
`ETTUN_UNATTENDED=1` is set, and exits 78 if it would have to, may declare
`unattended-restart-v1`; only then does its leg restart an ended session.
See the exact transport limits in [the design contract](docs/design.md).
Additional drivers are trusted, single-file executables under
`${XDG_CONFIG_HOME:-$HOME/.config}/fwdports/drivers.d/`. Their versioned argv
protocol is documented in [docs/drivers.md](docs/drivers.md).

## State and safety

Runtime ownership is recorded under
`${XDG_STATE_HOME:-$HOME/.local/state}/fwdports`. Stable generation directories,
an owner-bearing lock, immutable manifests, atomic pointer files, and tmux
nonces keep cleanup scoped to processes that `fwdports` can reauthenticate.
Unknown or incomplete ownership evidence fails closed rather than killing by
name, port, or a stale PID. See [docs/security.md](docs/security.md).

## Requirements

- tmux
- OpenSSH for `ssh`, `autossh`, `et`, and stock-ET-backed `ettun` profiles
- `lsof` or `ss` for local-listener diagnostics
- autossh only for profiles that select it
- Eternal Terminal 7.0.0 or newer only for profiles that select `et`
- `ettun` and either Eternal Terminal 7.0.0 or newer, or a validated adapter,
  only for profiles that select `ettun`
- base64, gzip, mkfifo, od, and tee for profiles that select `ettun`

No Bash, Python, or netcat is needed by the native command itself. The
standalone installer uses Bash and system archive tools. Numeric minimums
are claimed only for versions exercised by CI. See the design document for
the supported platforms and intentional limitations.

## Development

```bash
cargo test --locked
bash test/run
```

The Rust tests use isolated HOME/XDG roots, tmux sockets, and loopback
listeners. The remaining shell suites check the installer, release
packaging, examples, and support tooling. See [test/README.md](test/README.md).

## License

MIT — see [LICENSE](LICENSE).
