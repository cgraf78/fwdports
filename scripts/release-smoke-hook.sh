# shellcheck shell=bash

# The shared smoke runner invokes this only where the selected artifact can
# execute natively. Android gets its ELF check and separate Termux runtime CI.
release_smoke_check() {
  local root=$1 expected version api
  expected=$(release_compute_tag) || return 1
  version=$("$root/bin/fwdports" --version) || return 1
  [[ $version == "fwdports $expected" ]] || {
    printf 'release smoke: expected fwdports %s, got %s\n' "$expected" "$version" >&2
    return 1
  }

  # The archive has no source checkout or runtime scripts to fall back to.
  # Keep smoke independent of a real tmux server and the caller's config.
  "$root/bin/fwdports" --help >/dev/null || return 1
  api=$("$root/bin/fwdports" --driver-api-version) || return 1
  [[ $api == 1 ]] || return 1
  api=$("$root/examples/drivers.d/example" api-version) || return 1
  [[ $api == 1 ]]
}
