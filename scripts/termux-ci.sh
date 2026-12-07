#!/data/data/com.termux/files/usr/bin/bash
# Run the transported Rust test executables inside the Termux app sandbox.
#
# scripts/termux-build-tests.sh stages them on the CI host. Running them here
# exercises Bionic libc and Android's app filesystem, which compiling for the
# Android target alone cannot prove.

set -euo pipefail

stage=.termux-ci/tests
ran=0
for executable in "$stage"/*; do
  # Test scratch directories are created beside each executable; skip them.
  [[ -f $executable && -x $executable ]] || continue
  printf '== %s\n' "$executable"
  "$executable"
  ran=$((ran + 1))
done
# An empty or unexecutable stage must not pass as a green run.
if ((ran == 0)); then
  printf 'termux-ci: no test executables ran from %s\n' "$stage" >&2
  exit 1
fi
