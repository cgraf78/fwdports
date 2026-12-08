#!/usr/bin/env bash
# Minimal Bash 3.2-compatible behavior-test harness. Tests intentionally own
# their temporary roots so process, tmux, and filesystem assertions never use
# the developer's live HOME or runtime directories.

set -uo pipefail

# CI runners and callers can inherit a permissive umask.  The fixtures contain
# generated owner records and executable drivers, so make privacy the harness
# default instead of relying on every test to remember a chmod immediately.
umask 077

PASS=0
FAIL=0
RUN=0
_FWDPORTS_TEST_SUMMARIZED=
CURRENT_TEST_CASE=

_pass() {
  PASS=$((PASS + 1))
  printf '  PASS: %s\n' "$1"
}

_fail() {
  FAIL=$((FAIL + 1))
  printf '  FAIL: %s\n' "$1" >&2
}

_assert_eq() {
  local description=$1 expected=$2 actual=$3
  if [[ "$expected" == "$actual" ]]; then
    _pass "$description"
  else
    _fail "$description (expected '$expected', got '$actual')"
  fi
}

_assert_ne() {
  local description=$1 unexpected=$2 actual=$3
  if [[ "$unexpected" != "$actual" ]]; then
    _pass "$description"
  else
    _fail "$description (unexpected '$unexpected')"
  fi
}

_assert_contains() {
  local description=$1 needle=$2 haystack=$3
  if [[ "$haystack" == *"$needle"* ]]; then
    _pass "$description"
  else
    _fail "$description (expected to contain '$needle')"
  fi
}

_assert_not_contains() {
  local description=$1 needle=$2 haystack=$3
  if [[ "$haystack" != *"$needle"* ]]; then
    _pass "$description"
  else
    _fail "$description (unexpectedly contained '$needle')"
  fi
}

_assert_file() {
  local description=$1 path=$2
  if [[ -f "$path" && ! -L "$path" ]]; then
    _pass "$description"
  else
    _fail "$description (not a regular file: $path)"
  fi
}

_assert_not_exists() {
  local description=$1 path=$2
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    _pass "$description"
  else
    _fail "$description (path exists: $path)"
  fi
}

_assert_exit() {
  local description=$1 expected=$2 actual=$3
  if [[ "$expected" -eq "$actual" ]]; then
    _pass "$description"
  else
    _fail "$description (expected exit $expected, got $actual)"
  fi
}

_FWDPORTS_TEST_TMP_BASE=${TMPDIR:-/tmp}
[[ -d "$_FWDPORTS_TEST_TMP_BASE" ]] || {
  printf 'fwdports test: temporary base is not a directory: %s\n' \
    "$_FWDPORTS_TEST_TMP_BASE" >&2
  exit 1
}
# macOS exposes /var through a /private/var symlink, and TMPDIR commonly ends
# in a slash.  Resolve that spelling once so production path normalization and
# the harness agree about the same physical test root.
_FWDPORTS_TEST_TMP_BASE=$(cd -P -- "$_FWDPORTS_TEST_TMP_BASE" && pwd -P) || {
  printf 'fwdports test: cannot resolve temporary base\n' >&2
  exit 1
}
# The physical directory holds mock commands that must be one PATH entry.
if [[ $_FWDPORTS_TEST_TMP_BASE == *:* ]]; then
  printf '%s\n' 'fwdports test: TMPDIR must resolve to a path without a colon' >&2
  exit 1
fi
_FWDPORTS_TEST_TMP_ROOT=$(mktemp -d \
  "$_FWDPORTS_TEST_TMP_BASE/f.XXXXXX") || {
    printf 'fwdports test: cannot create temporary root\n' >&2
    exit 1
  }
case "$_FWDPORTS_TEST_TMP_ROOT" in
  "$_FWDPORTS_TEST_TMP_BASE"/f.*) ;;
  *)
    printf 'fwdports test: unsafe temporary root: %s\n' \
      "$_FWDPORTS_TEST_TMP_ROOT" >&2
    exit 1
    ;;
esac
[[ -d "$_FWDPORTS_TEST_TMP_ROOT" && ! -L "$_FWDPORTS_TEST_TMP_ROOT" ]] || {
  printf 'fwdports test: temporary root is not a directory\n' >&2
  exit 1
}

_tmpdir() {
  local path
  # tmux sockets use a small sockaddr path on macOS. Keep both random
  # directory components short so physically canonical /private/var paths do
  # not make otherwise valid lifecycle tests exceed that operating-system ABI.
  path=$(mktemp -d "$_FWDPORTS_TEST_TMP_ROOT/s.XXXXXX") || {
    printf 'fwdports test: cannot create suite directory\n' >&2
    return 1
  }
  case "$path" in
    "$_FWDPORTS_TEST_TMP_ROOT"/s.*) ;;
    *)
      printf 'fwdports test: unsafe suite directory: %s\n' "$path" >&2
      return 1
      ;;
  esac
  printf '%s\n' "$path"
}

# Resolve tmux before suites can shadow PATH with fakes, so teardown talks to
# the same binary the fixtures used. Absence only matters once a socket exists.
_FWDPORTS_TEST_TMUX=${FWDPORTS_TEST_TMUX_BIN:-$(command -v tmux 2>/dev/null)}

_test_tmux() {
  local socket=$1
  shift
  TMUX='' TMUX_PANE='' "$_FWDPORTS_TEST_TMUX" -S "$socket" -f /dev/null "$@"
}

_FWDPORTS_TEST_PANE_FORMAT='#{pid}:#{start_time} #{pane_id} #{pane_dead} #{pane_pid}'

# Compare the fixture worker's group and process start time without
# depending on the installed CLI. Tests here also run without Cargo.
_test_tmux_worker_identity() {
  local worker=$1 group=$2 observed state extra stat_line
  local -a fields
  observed=$(LC_ALL=C ps -o pgid= -o stat= -p "$worker" 2>/dev/null) || return 1
  read -r observed state extra <<<"$observed"
  [[ $observed == "$group" && -n $state && $state != [ZX]* && -z $extra ]] || return 1
  if [[ -r /proc/$worker/stat ]]; then
    IFS= read -r stat_line </proc/"$worker"/stat || return 1
    # Field 22 is at index 19 after removing PID and the parenthesized command.
    IFS=' ' read -r -a fields <<<"${stat_line##*) }" || return 1
    [[ ${fields[19]:-} =~ ^[0-9]+$ ]] || return 1
    printf 'linux:%s\n' "${fields[19]}"
  else
    observed=$(LC_ALL=C ps -o lstart= -p "$worker" 2>/dev/null) || return 1
    [[ $observed == *[![:space:]]* ]] || return 1
    printf 'bsd:%s\n' "$observed"
  fi
}

# A fixture that can outlive its pane must register a persistent worker
# while tmux still identifies that pane's process group. The record lives
# beside the socket so cleanup can read it even after a callback/subshell exits.
record_test_tmux_worker() {
  local socket=$1 pane=$2 worker=${3:-} snapshot server observed dead group identity
  [[ $socket == "$_FWDPORTS_TEST_TMP_ROOT/"* && -S $socket && ! -L $socket &&
    $pane =~ ^%[0-9]+$ ]] || return 1
  snapshot=$(_test_tmux "$socket" display-message -p -t "$pane" \
    "$_FWDPORTS_TEST_PANE_FORMAT") || return 1
  read -r server observed dead group <<<"$snapshot"
  [[ $server =~ ^[1-9][0-9]*:[1-9][0-9]*$ && $observed == "$pane" &&
    $dead == 0 && $group =~ ^[1-9][0-9]*$ ]] || return 1
  worker=${worker:-$group}
  [[ $worker =~ ^[1-9][0-9]*$ ]] || return 1
  identity=$(_test_tmux_worker_identity "$worker" "$group") || return 1
  [[ $snapshot == "$(_test_tmux "$socket" display-message -p -t "$pane" \
    "$_FWDPORTS_TEST_PANE_FORMAT")" ]] || return 1
  (
    set -C
    printf '%s\t%s\t%s\t%s\n' "$server" "$group" "$worker" "$identity" \
      >"$socket.pane.${pane#%}"
  )
}

# Return 0 for a runnable group, 1 for confirmed absence, and 2 when the
# process census could not establish either condition.
_test_tmux_group_census() {
  local group=$1 table live
  table=$(LC_ALL=C ps -e -o pid= -o pgid= -o stat= 2>/dev/null) || return 2
  [[ -n $table ]] || return 2
  live=$(awk -v group="$group" '
    NF != 3 || $1 !~ /^[0-9]+$/ || $2 !~ /^[0-9]+$/ { invalid = 1 }
    $2 == group && $3 !~ /^[ZX]/ { live = 1 }
    END { if (invalid) exit 2; print live + 0 }
  ' <<<"$table") || return 2
  [[ $live == [01] ]] || return 2
  [[ $live == 1 ]]
}

# Return 0 for a live authenticated group, 1 if no member can run, and 2
# when ownership or liveness cannot be verified. A bare saved PGID is never
# enough to signal after the pane dies because that group ID can be reused.
_test_tmux_registered_group() {
  local socket=$1 server=$2 pane=$3 record group worker start extra observed
  local probes=1 attempt status
  record=$socket.pane.${pane#%}
  [[ -f $record && ! -L $record ]] || return 2
  IFS=$'\t' read -r observed group worker start extra <"$record" || return 2
  [[ $observed == "$server" && $group =~ ^[1-9][0-9]*$ &&
    $worker =~ ^[1-9][0-9]*$ && -n $start && -z $extra ]] || return 2
  _test_tmux_group_census "$group" || return $?
  if observed=$(_test_tmux_worker_identity "$worker" "$group"); then
    if [[ $observed == "$start" ]]; then
      printf '%s\n' "$group"
      return 0
    fi
  else
    # A departing worker can leave its last short-lived child behind. Wait
    # briefly for that group to empty without sending it any signal.
    probes=10
  fi
  # The last member can exit after the first census but before its identity
  # is read. Only a fresh, complete empty census proves that no signal is
  # needed. A live mismatched group or a failed census still fails closed.
  for ((attempt = 0; attempt < probes; attempt++)); do
    status=0
    _test_tmux_group_census "$group" || status=$?
    case $status in
      0) ;;
      1) return 1 ;;
      *) return 2 ;;
    esac
    ((attempt + 1 == probes)) || sleep 0.01
  done
  return 2
}

# Succeed while a process, or with a leading `-` a process group, still has a
# member that can run. Zombies keep their IDs until a parent reaps them, and a
# container whose PID 1 never reaps keeps orphaned zombies forever, so
# `kill -0` alone would report them live and wait out every deadline there.
# If ps is unavailable, trust `kill -0` rather than declare a process gone.
_test_process_live() {
  local target=$1 column=pid table
  kill -0 -- "$target" 2>/dev/null || return 1
  [[ $target == -* ]] && column=pgid
  table=$(LC_ALL=C ps -e -o "$column=" -o stat= 2>/dev/null) || return 0
  [[ -n "$table" ]] || return 0
  awk -v id="${target#-}" \
    '$1 == id && $2 !~ /^[ZX]/ { live = 1 } END { exit !live }' <<<"$table"
}

_test_process_exists() {
  kill -0 -- "$1" 2>/dev/null
}

# Poll up to LIMIT times until PROBE reports every given pane process group
# empty. A group ID stays reserved while any member lives; the window in which
# an emptied group's ID could be reused by an unrelated process is tiny next
# to PID wraparound.
_test_tmux_groups_gone() {
  local limit=$1 probe=$2 attempts=0 pid live
  shift 2
  while [[ $attempts -lt $limit ]]; do
    live=0
    for pid in "$@"; do
      "$probe" "-$pid" && live=1
    done
    [[ $live -eq 0 ]] && return 0
    sleep 0.01
    attempts=$((attempts + 1))
  done
  return 1
}

# Refresh a pane's identity immediately before signalling. If tmux no longer
# reports the original live PID, require the registered worker's identity.
_signal_test_tmux_group() {
  local socket=$1 signal=$2 owner=$3 server pane group snapshot now status=0
  read -r server pane group <<<"$owner"
  _test_process_live "-$group" || return 0
  snapshot=$(_test_tmux "$socket" display-message -p -t "$pane" \
    "$_FWDPORTS_TEST_PANE_FORMAT" 2>/dev/null) || snapshot=
  if [[ $snapshot != "$server $pane 0 $group" ]]; then
    now=$(_test_tmux_registered_group "$socket" "$server" "$pane") || status=$?
    [[ $status -ne 1 ]] || return 0
    if [[ $status -ne 0 || $now != "$group" ]]; then
      # The last member can exit while the pane and its evidence are read.
      _test_process_live "-$group" && return 2
      return 0
    fi
  fi
  kill -s "$signal" -- "-$group" 2>/dev/null || ! _test_process_live "-$group"
}

# Stop a test tmux server that still owns panes; fail when there is none.
# A server whose last session is already gone is exiting on its own, so it is
# not reported as a leak. kill-server alone only hangs up pane terminals, so
# fixtures and drivers that ignore HUP would outlive their server and keep
# running from a deleted root. Signal each pane's process group first (tmux
# makes every pane a session and group leader), escalate after a bounded wait,
# and only then stop the server. Descendants that leave the pane's group are
# the owning case's responsibility.
_stop_test_tmux_server() {
  local socket=$1 panes server pane dead pid owner status attempts=0
  local -a pids=() owners=()
  panes=$(_test_tmux "$socket" list-panes -a \
    -F "$_FWDPORTS_TEST_PANE_FORMAT" 2>/dev/null) || return 1
  if [[ -z "$panes" ]]; then
    _test_tmux "$socket" kill-server >/dev/null 2>&1
    return 1
  fi
  while read -r server pane dead pid; do
    [[ $server =~ ^[1-9][0-9]*:[1-9][0-9]*$ && $pane =~ ^%[0-9]+$ ]] || return 2
    # tmux 3.8 can clear pane_pid when the terminal closes before it sets
    # pane_dead. Neither snapshot identifies a live group by itself.
    if [[ $dead == 1 || ($dead == 0 && -z $pid) ]]; then
      status=0
      pid=$(_test_tmux_registered_group "$socket" "$server" "$pane") || status=$?
      [[ $status -ne 1 ]] || continue
      [[ $status -eq 0 ]] || return 2
    fi
    [[ $dead == [01] && $pid =~ ^[1-9][0-9]*$ ]] || return 2
    pids+=("$pid")
    owners+=("$server $pane $pid")
  done <<<"$panes"
  for owner in ${owners[@]+"${owners[@]}"}; do
    _signal_test_tmux_group "$socket" TERM "$owner" || return 2
  done
  # Teardown needs no long grace period, and several fixtures ignore TERM on
  # purpose. The cheap probe suffices here; only zombies can outlast KILL, so
  # the costlier zombie-aware scan runs only after escalation.
  if ! _test_tmux_groups_gone 50 _test_process_exists \
    ${pids[@]+"${pids[@]}"}; then
    for owner in ${owners[@]+"${owners[@]}"}; do
      _signal_test_tmux_group "$socket" KILL "$owner" || return 2
    done
    _test_tmux_groups_gone 200 _test_process_live ${pids[@]+"${pids[@]}"} || return 2
  fi
  _test_tmux "$socket" kill-server >/dev/null 2>&1
  while _test_tmux "$socket" list-sessions >/dev/null 2>&1; do
    [[ $attempts -lt 200 ]] || return 2
    sleep 0.01
    attempts=$((attempts + 1))
  done
  return 0
}

# The one teardown path for a suite's own tmux servers. Suites call this where
# their case is done with a server; it is quiet because stopping an owned
# server there is expected, not a leak. Cases may run under errexit, and the
# stop sequence expects some signals and probes to fail, so invoke it from an
# `||` list, where Bash suspends errexit for the whole function body.
kill_test_server() {
  local status=0
  [[ -n "$_FWDPORTS_TEST_TMUX" ]] || return 0
  _stop_test_tmux_server "$1" || status=$?
  if [[ $status -gt 1 ]]; then
    _fail "could not verify tmux teardown: $1"
    return "$status"
  fi
}

# Stop every tmux server still listening under this suite's root and record
# each socket that had one in _FWDPORTS_TEST_LEAKED. Suites own
# their servers, but a failed assertion, early return, or interrupt can skip a
# suite's own teardown; deleting the root afterwards would orphan the server
# with an unreachable socket. This runs in the calling shell rather than a
# command substitution because subshells reset caught signals to defaults,
# which would let a second interrupt abandon the teardown sweep.
_stop_test_tmux_servers() {
  local socket socket_list scan_status=0 stop_status
  _FWDPORTS_TEST_LEAKED=()
  _FWDPORTS_TEST_UNVERIFIED=()
  [[ -n "$_FWDPORTS_TEST_TMUX" && -d "$_FWDPORTS_TEST_TMP_ROOT" ]] || return 0
  # Keep find's status and process its NUL-delimited results even if part of
  # the tree was unreadable. Process substitution would discard that status.
  socket_list=$(mktemp "$_FWDPORTS_TEST_TMP_ROOT/sockets.XXXXXX") || return 1
  find "$_FWDPORTS_TEST_TMP_ROOT" -type s -print0 >"$socket_list" || scan_status=$?
  while IFS= read -r -d '' socket; do
    [[ -n "$socket" ]] || continue
    stop_status=0
    _stop_test_tmux_server "$socket" || stop_status=$?
    case $stop_status in
      0) _FWDPORTS_TEST_LEAKED+=("$socket") ;;
      1) ;;
      *) _FWDPORTS_TEST_UNVERIFIED+=("$socket") ;;
    esac
  done <"$socket_list"
  rm -f -- "$socket_list" || return 1
  return "$scan_status"
}

# Signal traps pass the conventional 128+N status. Inside a trap, `$?` is the
# status of the interrupted command, which would let a killed suite exit 0.
_cleanup_test_root() {
  local status=$? socket scan_failed=0
  [[ -z "${1:-}" ]] || status=$1
  # Bash 3.2 can reach this trap with status 0 after a nounset abort, which
  # would pass a suite that never reached its summary. A probe that sources
  # the harness only to read its settings marks itself summarized.
  if [[ $status -eq 0 && -z "${1:-}" && -z $_FWDPORTS_TEST_SUMMARIZED ]]; then
    printf 'fwdports test: suite exited before its summary\n' >&2
    status=1
  fi
  # Finish teardown even if another signal arrives: an abandoned teardown
  # recreates the orphaned-server leak it prevents. Ignoring (rather than
  # catching) the signals also shields `find` and `rm`, which would otherwise
  # die at their defaults, skipping servers or leaving the root behind. A tmux
  # client stuck on an unresponsive socket still exits on TERM or HUP, which
  # tmux handles itself; INT does not stop it.
  trap - EXIT
  trap '' HUP INT TERM
  set +e
  if ! _stop_test_tmux_servers; then
    # Leave any undiscovered sockets reachable for inspection and cleanup.
    printf 'fwdports test: could not scan tmux sockets during teardown: %s\n' \
      "$_FWDPORTS_TEST_TMP_ROOT" >&2
    scan_failed=1
    [[ $status -ne 0 ]] || status=1
  fi
  # A server outside a case, or one left by an interrupted case, is also a leak.
  for socket in ${_FWDPORTS_TEST_LEAKED[@]+"${_FWDPORTS_TEST_LEAKED[@]}"}; do
    printf 'fwdports test: stopped leaked tmux server: %s\n' "$socket" >&2
    [[ $status -ne 0 ]] || status=1
  done
  for socket in ${_FWDPORTS_TEST_UNVERIFIED[@]+"${_FWDPORTS_TEST_UNVERIFIED[@]}"}; do
    printf 'fwdports test: could not verify tmux teardown, retained socket: %s\n' "$socket" >&2
    scan_failed=1
    [[ $status -ne 0 ]] || status=1
  done
  if [[ $scan_failed -eq 0 ]]; then
    case "$_FWDPORTS_TEST_TMP_ROOT" in
      "$_FWDPORTS_TEST_TMP_BASE"/f.*)
        rm -rf -- "$_FWDPORTS_TEST_TMP_ROOT"
        ;;
    esac
  fi
  exit "$status"
}
trap _cleanup_test_root EXIT
trap '_cleanup_test_root 129' HUP
trap '_cleanup_test_root 130' INT
trap '_cleanup_test_root 143' TERM

run_case() {
  local name=$1 function_name=$2 callback_status socket
  if [[ -n "${TEST_CASE:-}" && "${TEST_CASE:-}" != "$name" ]]; then
    return 0
  fi
  RUN=$((RUN + 1))
  # Sourced suites inspect this value; standalone analysis cannot see them.
  # shellcheck disable=SC2034
  CURRENT_TEST_CASE=$name
  printf '=== %s ===\n' "$name"
  # Do not invoke the callback as an `if` condition: Bash suppresses errexit
  # throughout functions called from a conditional, which can let a failed
  # setup command fall through to a later successful command. Start each case
  # without inherited errexit, while allowing the callback to enable it when
  # that is part of the case's own failure contract.
  set +e
  "$function_name"
  callback_status=$?
  set +e
  if [[ $callback_status -ne 0 ]]; then
    # Setup helpers often return before reaching an explicit assertion. Treat
    # that as a failed case so an unavailable tmux socket or fixture cannot
    # produce a misleading all-green summary with zero useful coverage.
    _fail "case callback failed: $name"
  fi
  # Attribute leaks to the case that made them. Stopping them here also keeps
  # a leaked fixture from perturbing timing or ownership in later cases.
  if ! _stop_test_tmux_servers; then
    _fail "case could not scan tmux sockets: $name"
  fi
  for socket in ${_FWDPORTS_TEST_LEAKED[@]+"${_FWDPORTS_TEST_LEAKED[@]}"}; do
    _fail "case leaked tmux server: $name ($socket)"
  done
  for socket in ${_FWDPORTS_TEST_UNVERIFIED[@]+"${_FWDPORTS_TEST_UNVERIFIED[@]}"}; do
    _fail "case could not verify tmux teardown: $name ($socket)"
  done
}

_test_summary() {
  _FWDPORTS_TEST_SUMMARIZED=1
  if [[ -n "${TEST_CASE:-}" && "$RUN" -eq 0 ]]; then
    _fail "unknown test case: ${TEST_CASE}"
  fi
  printf '%s\n' '================================'
  printf 'Results: %s passed, %s failed\n' "$PASS" "$FAIL"
  printf '%s\n' '================================'
  if [[ "$FAIL" -eq 0 ]]; then
    exit 0
  fi
  exit 1
}
