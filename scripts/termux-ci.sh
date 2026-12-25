#!/data/data/com.termux/files/usr/bin/bash
# Run the transported Rust test executables inside the Termux app sandbox.
#
# scripts/termux-build-tests.sh stages them on the CI host. Running them here
# exercises Bionic libc and Android's app filesystem, which compiling for the
# Android target alone cannot prove.

set -euo pipefail

stage=.termux-ci/tests
# Keep test scratch directories out of the transported stage: the app's own
# TMPDIR is writable and, unlike Debian's /tmp, allows exec.
FWDPORTS_TEST_TMPDIR=$(mktemp -d "${TMPDIR:?TMPDIR must be set}/fwdports-tests.XXXXXXXX")
export FWDPORTS_TEST_TMPDIR
trap 'rm -rf -- "$FWDPORTS_TEST_TMPDIR"' EXIT
FWDPORTS_TEST_CLI=$(pwd -P)/.termux-ci/bin/fwdports
export FWDPORTS_TEST_CLI
[[ -x $FWDPORTS_TEST_CLI ]]
"$FWDPORTS_TEST_CLI" --driver-api-version
ran=0
for executable in "$stage"/*; do
  [[ -f $executable && -x $executable ]] || continue
  printf '== %s\n' "$executable"
  # Cargo is not here to start them through its runner.
  bash test/lib/clean-env.sh "$executable"
  ran=$((ran + 1))
done
# An empty or unexecutable stage must not pass as a green run.
if ((ran == 0)); then
  printf 'termux-ci: no test executables ran from %s\n' "$stage" >&2
  exit 1
fi
