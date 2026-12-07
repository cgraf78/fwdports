# Rust port

`fwdports` is being ported from Bash to a single Rust binary with full
behavioral parity: the same CLI, configuration grammar, executable driver
protocol, status vocabulary, exit codes, diagnostics, and fail-closed
ownership rules described in `design.md`, `drivers.md`, and `security.md`.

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

Each slice is one pull request against `main`, merged once CI is green and
adversarial review findings are resolved. The Rust crate grows beside the
shipped Bash implementation, which stays the installed command until the
cutover slice. Each slice ports one ownership area together with the behavior
its Bash suites pin, rewritten as Rust tests; a Bash suite is deleted only in
the slice that ports all of its cases.

| Slice | Area | Bash sources | Pinning suites |
| --- | --- | --- | --- |
| 1 | Crate, CI, configuration grammar and resolution, private-file publication | `config.sh` | `config-test`, `examples-test` (config half) |
| 2 | Filesystem trust, snapshots, digests | `fileio.sh`, trust parts of `runtime.sh`/`drivers.sh` | `runtime-security-test` (trust half) |
| 3 | Runtime state: generations, locks, pointers, manifests, control | `runtime.sh` | `runtime-security-test` |
| 4 | Process inspection and health transitions | process parts of `tmux.sh`, `session-enumerator.py`, `health.sh` | `process-tree-test`, `health-test` |
| 5 | tmux session and pane operations | `tmux.sh` | `tmux-integration-test` |
| 6 | OpenSSH and autossh drivers, SSH gate, built-in runner | `drivers.sh` (SSH), `ssh-gate.sh`, `builtin-runner.sh` | `ssh-driver-test`, `autossh-driver-test`, `builtin-runner-test` |
| 7 | Eternal Terminal driver and gates | `drivers.sh` (ET), `et-gate.sh`, `et-ssh-wrapper.sh` | `et-driver-test` |
| 8 | ettun driver, gates, remote-port slots | `drivers.sh` (ettun), `ettun-gate.sh`, `ettun-et-gate.sh` | `ettun-driver-test` |
| 9 | External driver API | `driver-api.sh` | `driver-api-test` |
| 10 | Controller | `controller.sh` | `controller-test` |
| 11 | Command composition and CLI | `core.sh`, `bin/fwdports` | `cli-test`, `cli-integration-test` |
| 12 | Cutover: release binaries, installer, Bash removal | `install.sh`, `support/` | `install-test`, `portability-test` |

Generation-time helpers that Bash ships as separate scripts (the SSH, ET, and
ettun gates, the ET SSH wrapper, the built-in runner, and the Darwin session
enumerator) become internal modes of the one binary. They are not a public
interface.

## Decisions

- **Distribution:** tagged release binaries built by the shared
  `cgraf78/actions` `rust-release.yml`, installed through the dotfiles shdeps
  stack as a `github:release` dependency.
- **No live handoff:** the Rust binary may change the on-disk runtime format.
  A session started by the Bash version is treated as unowned after the
  upgrade; run `fwdports start --force` once to replace it.
- **Termux:** kept while it stays cheap. CI builds the Android target and runs
  the Rust test executables inside the Termux emulator.

## Intentional divergences

Bash behaviors that are defects rather than contract. Each one fails closed
where Bash silently accepted or rewrote input.

| Area | Bash behavior | Rust behavior |
| --- | --- | --- |
| Check ports | `08`/`09` print an arithmetic error and are accepted; leading-zero ports are range-checked as octal (`0177777` passes) but recorded as written; values past 2^63 wrap and can pass | Ports are canonical decimal `1`-`65535` with no leading zero |
| NUL bytes | Silently dropped from a configuration line, joining its neighbors | Rejected as `config line N: invalid NUL byte` |
| Non-ASCII values | The value allowlist's letter ranges follow the locale, so `hé` passes under a UTF-8 locale and fails under `LC_ALL=C` | Names and values are ASCII-only in every locale, matching Bash under `LC_ALL=C` |
| Unicode blank lines | Under a UTF-8 locale, a line of Unicode whitespace (U+2003, U+3000, ...) is blank, and one followed by `#` is a comment | Only ASCII whitespace makes a line blank, matching Bash under `LC_ALL=C` |
| Unicode digits | Under a UTF-8 locale, digits such as U+FF11 or U+0661 pass the port check (with an arithmetic error) and are recorded raw | Ports are ASCII digits only |
| Unreadable configuration | The read error is printed by the shell and resolution continues with no profiles, reporting `profile not found` | Reported as `cannot read config: PATH` |
| Directory at a published path | `mv -f` moves the new file into the directory (or into a symlinked directory) and reports success | Publication fails; a symlink at the path is replaced, never followed |
| Helper-tool stderr | Failing `mktemp`/`mv`/`stat` print their own error line before the fwdports diagnostic | Only the fwdports diagnostic is printed |
