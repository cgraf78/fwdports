# AGENTS.md

## About

`fwdports` is a native Rust CLI that keeps declared port forwards running in a
private tmux session. Configuration is parsed as records and never evaluated
as shell. `docs/rust-port.md` records the Bash migration and its intentional
fail-closed differences.

## Layout

- `src/main.rs`, `src/cli.rs`, and `src/command/`: public CLI and command
  composition. `src/controller/`, `src/runtime/`, `src/tmux/`, and
  `src/process/` own lifecycle behavior and authority.
- `src/driver/`: built-in drivers, generation-pinned runner, and the external
  process ABI. `tests/`: real binary and private tmux integration.
- `docs/`: design and configuration grammar, driver API, security, and releases.
- `examples/`: copyable configuration and external driver tested by Rust and
  `test/examples-test`.
- `support/verify-stock-et-contract.sh`: CI's real-ET gate.
- `scripts/` and `test/`: release and Termux tooling and their shell tests.

## Invariants

- Fail closed on unknown or incomplete ownership evidence. Never kill by name,
  bare port, or stale PID (`docs/security.md`).
- Claim numeric version minimums only when CI exercises them.
- External drivers stay behind the process ABI in `docs/drivers.md`.
- Never adopt a live generation from the retired Bash implementation. The
  ordinary migration is to stop it with the old command before switching.
- The `ettun` driver checks the engine's three help markers (`Usage:`,
  `ettun VIA [--jump-host JUMP_HOST]`, and
  `Provider contract: remote-port-slot-v1`). Two more are optional:
  `Provider contract: session-restart-v1` and
  `Provider contract: session-traffic-v1`. An adapter must pass
  `--fwdports-validate`; the driver's `--ettun-capabilities` query requires
  `connect-v2` for reverse routes but permits absent capabilities for local-only
  routes. The ettun repository documents its side of this contract.

## Testing

- Run `cargo test --locked`, `cargo fmt --check`, and
  `cargo clippy --locked --all-targets --all-features -- -D warnings`.
  Use `test_support::test_dir` for unit fixtures. CI may mount the system
  temporary directory noexec, so executable fixtures live beside the test
  binary or in the suite's explicit test root. Do not rely on ambient HOME,
  SSH config, tmux sockets, or network destinations.
- Tmux tests use private sockets; never touch the default server. Linux and
  macOS use shared `tmux-pinned`, and Termux runs its native tmux against the
  transported Rust binaries. See the shared
  [tmux update procedure](https://github.com/cgraf78/actions/blob/main/docs/workflow-api.md#updating-the-managed-tmux-build).
- Every shell suite and every cargo test binary starts through
  `test/lib/clean-env.sh` with the variables listed there and no others. Add a
  new test switch to that list by its exact name, never a prefix, and never a
  variable that holds or names a credential.
- Run `bash test/run` for the offline release/installer, examples, license,
  CI contract, and shell harness suites. It runs every executable
  `test/*-test` sequentially; new suites must have the executable bit.
  Run one case with `bash test/<suite>-test <case>`; an unknown case fails.
- Shell support tooling also runs under stock macOS /bin/bash 3.2. Keep new
  cases in that lane compatible with its nounset behavior.
- Changes to ET argv must pass `bash support/verify-stock-et-contract.sh
  <absolute et>` in CI against the checksummed upstream ET 7.0.0 arm64
  package. The ettun driver shares that contract.

## CI and generated files

- Before pushing run `bash <actions@lock>/.github/actions/shellcheck-inventory/run.sh
  "$PWD" .github/shellcheck-files.txt` from the fwdports checkout. The inventory
  must match all shell files, including untracked ones.
- Do not edit the generated `install.sh` or vendored release scripts. Change
  `scripts/release.conf` or the shared producer and run
  `consumer-ci/sync.sh <this checkout>` from a clean cgraf78/actions checkout
  at the SHA in `.github/cgraf78-actions.lock`.
- `.github/cgraf78-actions.lock` and every `uses: cgraf78/actions/...@sha`
  move together, only via `consumer-ci/sync.sh`.
- Keep the workflow/check names `Tests`, `Required`, and
  `cgraf78/actions sync`. `retry-infrastructure.yml` watches `Tests` and
  the required gate must still wait for shell, native Rust, stock Bash
  tooling, and stock ET. `test/portability-test` pins these contracts;
  `test/license-test` pins the LICENSE text.

## Release

Follow `docs/release.md` for native archives, version stamping, and
verification. The public installer consumes already-published release
archives, not source checkouts.
