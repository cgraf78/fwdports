#!/usr/bin/env bash
# Cross-build the Rust test executables for the Termux emulator.
#
# Runs on the CI host with RUST_TARGET set to the emulator's Android target
# by the shared rust-ci workflow. The emulator has no Cargo, so this builds
# the test harness binaries here and stages them in .termux-ci/tests for
# scripts/termux-ci.sh to run inside the Termux app sandbox.

set -euo pipefail

: "${RUST_TARGET:?RUST_TARGET must name the Android target}"
# Build outside the checkout: the emulator copy step archives the whole
# caller tree, and in-tree target/ hardlinks break that copy.
target_dir=${RUNNER_TEMP:?RUNNER_TEMP must be set}/fwdports-termux-target
stage=.termux-ci/tests
bin_stage=.termux-ci/bin

# json-render-diagnostics keeps compiler errors readable on stderr; plain
# json would hide them inside the captured artifact stream.
artifacts=$(cargo test --locked --no-run --target "$RUST_TARGET" \
  --target-dir "$target_dir" --message-format=json-render-diagnostics)
# Keep only test harnesses. `--no-run` also reports ordinary binary targets
# with an executable path, and running those with no arguments is not a test.
executables=$(printf '%s\n' "$artifacts" |
  jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable != null)
    | .executable')
cli=$(printf '%s\n' "$artifacts" |
  jq -r 'select(.reason == "compiler-artifact" and (.profile.test | not)
    and .target.name == "fwdports" and (.target.kind | index("bin"))
    and .executable != null) | .executable')
if [[ -z $executables ]]; then
  printf 'termux-build-tests: cargo built no test executables\n' >&2
  exit 1
fi

mkdir -p "$stage" "$bin_stage"
# Integration tests run the device binary, not Cargo's embedded host path.
[[ -n $cli && $cli != *$'\n'* ]] || {
  printf 'termux-build-tests: cargo did not identify exactly one fwdports binary\n' >&2
  exit 1
}
install -m 0755 "$cli" "$bin_stage/fwdports"
while IFS= read -r executable; do
  install -m 0755 "$executable" "$stage/"
done <<<"$executables"
ls -l "$stage"
