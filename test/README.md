# Test ownership

Run both suites from the repository root:

```bash
cargo test --locked
bash test/run
```

Every shell suite and every cargo test binary starts through
`test/lib/clean-env.sh` with the variables listed there and no others, so that
no test sees a credential of whoever runs it. A new switch for a test needs its
exact name in that list.

The Rust unit tests cover the configuration, ownership, process, tmux, and
driver state machines. Integration tests exercise the public binary, private
tmux server, and deterministic transports. They use isolated HOME/XDG paths
and sockets and never use the user's normal tmux server or SSH sessions.
CI runs the native suites on Linux and macOS with the shared pinned tmux and
in Termux with its native tmux. Use `cargo test --locked <filter>` to scope a
Rust run. Transported CLI integration tests receive the executable path
through `FWDPORTS_TEST_CLI`.

The remaining shell suites cover support surfaces:

- `release-test` checks the archive, checksum, metadata, executable version
  and driver API, and generated installer's offline publication and refusal
  rules. Its fake Cargo produces fixture bytes. Actual native release smoke
  is separate.
- `examples-test` invokes the public example driver's non-lifetime operations.
  The Rust configuration tests load the checked-in example profiles.
- `license-test`, `portability-test`, and `harness-test` protect the license,
  platform workflow, and shell fixture isolation.

`test/run` executes these suites sequentially. Run one named case with
`bash test/release-test offline-installer`. An unknown case or a suite that
exits before printing its summary fails, even under stock macOS Bash 3.2.
The harness only signals fixture processes attached to explicitly scoped test
sockets and retains the socket if it cannot verify teardown.

CI separately downloads the checksummed ET 7.0.0 arm64 package and runs
`support/verify-stock-et-contract.sh` against the real client. That gate proves
the CLI options, PATH-based direct SSH bootstrap, both tunnel option forms,
configured ET port, and bounded TERM behavior. It also checks that the
terminal path in ettun's stock ET option prefix reaches the SSH bootstrap
verbatim. Rust tests exercise executable/config drift and the ProxyJump
destination and relay shapes hermetically. Live ProxyJump validation must
use an installed SSH configuration because ET resolves it from the invoking
user's passwd home.
